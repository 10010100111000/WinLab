import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const source = fs.readFileSync(new URL('../js/model/registry.js', import.meta.url), 'utf8');

function loadRegistry() {
  const domainState = {};
  const WS = {
    session: { user: { sid: 'S-1-5-21-100-200-300-1101' } },
    util: { deepClone: value => structuredClone(value) },
    store: { init: (_key, initialize) => initialize(domainState), changed: () => {}, machineDomain: key => domainState[key] }
  };
  vm.runInNewContext(source, { window: { WS }, structuredClone, JSON, Object, Array, String, Number, TypeError, Error });
  WS.store.init('registry', state => { state.registry = { machine: {}, users: {} }; });
  WS.registry.initialize();
  return { WS, registry: WS.registry, state: domainState.registry };
}

test('creates hierarchical machine keys and performs case-insensitive typed value lookup', () => {
  const { registry } = loadRegistry();
  registry.setValue('HKLM\\Software\\Policies\\Example', 'Enabled', 'REG_DWORD', 1);
  assert.deepEqual(registry.getValue('hklm\\software\\policies\\example', 'enabled'), {
    name: 'Enabled', type: 'REG_DWORD', data: 1
  });
  assert.ok(Array.from(registry.listSubKeys('HKLM\\Software')).includes('Policies'));
  assert.deepEqual(Array.from(registry.listSubKeys('HKLM\\Software\\Policies')), ['Example']);
});

test('isolates HKCU values by interactive user SID and supports explicit HKEY_USERS paths', () => {
  const { WS, registry } = loadRegistry();
  registry.setValue('HKCU\\Software\\Example', 'Theme', 'REG_SZ', 'dark');
  assert.equal(registry.getValue('HKU\\S-1-5-21-100-200-300-1101\\Software\\Example', 'Theme').data, 'dark');
  WS.session.user.sid = 'S-1-5-21-100-200-300-1102';
  assert.equal(registry.getValue('HKCU\\Software\\Example', 'Theme'), null);
  registry.setValue('HKCU\\Software\\Example', 'Theme', 'REG_SZ', 'light');
  assert.equal(registry.getValue('HKU\\S-1-5-21-100-200-300-1101\\Software\\Example', 'Theme').data, 'dark');
});

test('supports binary, multi-string and QWORD values with JSON-safe data', () => {
  const { registry } = loadRegistry();
  registry.setValue('HKLM\\Software\\Example', 'Blob', 'REG_BINARY', [0, 1, 255]);
  registry.setValue('HKLM\\Software\\Example', 'Names', 'REG_MULTI_SZ', ['one', 'two']);
  registry.setValue('HKLM\\Software\\Example', 'Large', 'REG_QWORD', '1311768467463790320');
  assert.deepEqual(registry.getValue('HKLM\\Software\\Example', 'Blob').data, [0, 1, 255]);
  assert.deepEqual(registry.getValue('HKLM\\Software\\Example', 'Names').data, ['one', 'two']);
  assert.equal(registry.getValue('HKLM\\Software\\Example', 'Large').data, '1311768467463790320');
  assert.doesNotThrow(() => JSON.stringify(registry));
});

test('deletes values and keys with Windows-like non-recursive key protection', () => {
  const { registry } = loadRegistry();
  registry.setValue('HKLM\\Software\\Parent', 'A', 'REG_SZ', 'a');
  registry.setValue('HKLM\\Software\\Parent\\Child', 'B', 'REG_SZ', 'b');
  assert.throws(() => registry.deleteKey('HKLM\\Software\\Parent'), /subkeys/);
  assert.equal(registry.deleteValue('HKLM\\Software\\Parent', 'A'), true);
  assert.equal(registry.deleteKey('HKLM\\Software\\Parent', true), true);
  assert.equal(registry.getValue('HKLM\\Software\\Parent\\Child', 'B'), null);
});

test('captures and restores values for policy rollback without overwriting unrelated values', () => {
  const { registry } = loadRegistry();
  registry.setValue('HKLM\\Software\\Policies\\Example', 'Local', 'REG_SZ', 'keep');
  const baseline = registry.snapshotValue('HKLM\\Software\\Policies\\Example', 'Managed');
  registry.setValue('HKLM\\Software\\Policies\\Example', 'Managed', 'REG_DWORD', 1);
  registry.restoreValue('HKLM\\Software\\Policies\\Example', 'Managed', baseline);
  assert.equal(registry.getValue('HKLM\\Software\\Policies\\Example', 'Managed'), null);
  assert.equal(registry.getValue('HKLM\\Software\\Policies\\Example', 'Local').data, 'keep');
});

test('rejects unsupported hives and malformed typed data', () => {
  const { registry } = loadRegistry();
  assert.throws(() => registry.getValue('HKXX\\Software\\Example', 'x'), /Unsupported registry hive/);
  assert.throws(() => registry.setValue('HKLM\\Software\\Example', 'x', 'REG_DWORD', -1), /unsigned 32-bit/);
  assert.throws(() => registry.setValue('HKLM\\Software\\Example', 'x', 'REG_BINARY', [256]), /array of bytes/);
});
test('resolves HKCU from a local interactive account name instead of SYSTEM', () => {
  const { WS, registry } = loadRegistry();
  WS.session.user = 'Administrator';
  WS.sam = { user: name => name.toLowerCase() === 'administrator'
    ? { name: 'Administrator', sid: 'S-1-5-21-100-200-300-500' } : null };
  assert.equal(registry.currentUserSid(), 'S-1-5-21-100-200-300-500');
  registry.setValue('HKCU\\Software\\Identity', 'Owner', 'REG_SZ', 'Administrator');
  assert.equal(registry.getValue('HKU\\S-1-5-21-100-200-300-500\\Software\\Identity', 'Owner').data, 'Administrator');
});

test('does not resolve a domain-qualified user to a same-named local account', () => {
  const { WS, registry } = loadRegistry();
  WS.session.user = 'CONTOSO\\Administrator';
  WS.sys = { name: 'WINLAB-01' };
  WS.sam = { user: name => name === 'Administrator'
    ? { name: 'Administrator', sid: 'S-1-5-21-100-200-300-500' } : null };
  assert.throws(() => registry.currentUserSid(), /qualified interactive identity is not a local account/);
});

test('does not silently map an unknown interactive user to SYSTEM', () => {
  const { WS, registry } = loadRegistry();
  WS.session.user = 'unknown-user';
  WS.sam = { user: () => null };
  assert.throws(() => registry.currentUserSid(), /Cannot resolve the current interactive user SID/);
});


test('WOW64 view redirects HKLM\\SOFTWARE only for the 32-bit view', () => {
  const { registry } = loadRegistry();
  registry.setValue('HKLM\\SOFTWARE\\WinLab\\ViewDemo', 'Architecture', 'REG_SZ', 'Native64', { view: 64 });
  registry.setValue('HKLM\\SOFTWARE\\WinLab\\ViewDemo', 'Architecture', 'REG_SZ', 'Compat32', { view: 32 });
  assert.equal(registry.getValue('HKLM\\SOFTWARE\\WinLab\\ViewDemo', 'Architecture', { view: 64 }).data, 'Native64');
  assert.equal(registry.getValue('HKLM\\SOFTWARE\\WinLab\\ViewDemo', 'Architecture', { view: 32 }).data, 'Compat32');
  assert.equal(registry.getValue('HKLM\\SOFTWARE\\WOW6432Node\\WinLab\\ViewDemo', 'Architecture').data, 'Compat32');
});

test('key DACL: Users read HKLM but cannot set values; explicit SetValue grant works', () => {
  const { WS, registry } = loadRegistry();
  const aliceSid = 'S-1-5-21-100-200-300-1103';
  WS.fs = { currentIdentity: () => ({ principalSid: aliceSid, tokenSids: [aliceSid, 'S-1-5-32-545', 'S-1-1-0', 'S-1-5-11'] }) };
  registry.setValue('HKLM\\SOFTWARE\\WinLab\\Registry', 'Policy', 'REG_SZ', 'ReadOnly');
  assert.equal(registry.getValue('HKLM\\SOFTWARE\\WinLab\\Registry', 'Policy', { user: true }).data, 'ReadOnly');
  assert.throws(() => registry.setValue('HKLM\\SOFTWARE\\WinLab\\Registry', 'Policy', 'REG_SZ', 'Changed', { user: true }), /Access is denied/);
  assert.equal(registry.getValue('HKLM\\SOFTWARE\\WinLab\\Registry', 'Policy').data, 'ReadOnly');
  const sec = registry.getSecurity('HKLM\\SOFTWARE\\WinLab\\Registry');
  registry.setSecurity('HKLM\\SOFTWARE\\WinLab\\Registry', {
    aces: [...sec.aces.filter(a => !a.inherited), { sid: aliceSid, type: 'allow', rights: ['SetValue'] }]
  });
  registry.setValue('HKLM\\SOFTWARE\\WinLab\\Registry', 'Policy', 'REG_SZ', 'Changed', { user: true });
  assert.equal(registry.getValue('HKLM\\SOFTWARE\\WinLab\\Registry', 'Policy').data, 'Changed');
  assert.throws(() => registry.createKey('HKLM\\SOFTWARE\\WinLab\\Registry\\Sub', { user: true }), /Access is denied/);
});

test('export/import merges and preserves types without deleting extra values', () => {
  const { registry } = loadRegistry();
  registry.setValue('HKCU\\Software\\WinLab\\Registry', 'Theme', 'REG_SZ', 'Blue');
  registry.setValue('HKCU\\Software\\WinLab\\Registry', 'RetryCount', 'REG_DWORD', 10);
  registry.setValue('HKCU\\Software\\WinLab\\Registry', 'LogPath', 'REG_EXPAND_SZ', '%TEMP%\\WinLab.log');
  const text = registry.exportReg('HKCU\\Software\\WinLab\\Registry');
  assert.match(text, /Windows Registry Editor Version 5\.00/);
  assert.match(text, /"RetryCount"=dword:0000000a/);
  registry.setValue('HKCU\\Software\\WinLab\\Registry', 'Theme', 'REG_SZ', 'Orange');
  registry.setValue('HKCU\\Software\\WinLab\\Registry', 'Extra', 'REG_SZ', 'keep');
  registry.importReg(text);
  assert.equal(registry.getValue('HKCU\\Software\\WinLab\\Registry', 'Theme').data, 'Blue');
  assert.equal(registry.getValue('HKCU\\Software\\WinLab\\Registry', 'Extra').data, 'keep');
  assert.equal(registry.getValue('HKCU\\Software\\WinLab\\Registry', 'LogPath').data, '%TEMP%\\WinLab.log');
});

test('registry queries and subsequent startup do not restore deleted LSA values or SAM keys', () => {
  const { registry } = loadRegistry();
  const lsa = 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa';
  assert.equal(registry.getValue(lsa, 'RunAsPPL').data, 0);
  assert.equal(registry.deleteValue(lsa, 'RunAsPPL'), true);
  assert.equal(registry.getValue(lsa, 'RunAsPPL'), null);
  assert.equal(registry.keyExists('HKLM\\SAM'), true);
  registry.deleteKey('HKLM\\SAM', true);
  assert.equal(registry.keyExists('HKLM\\SAM'), false);
  registry.initialize();
  assert.equal(registry.getValue(lsa, 'RunAsPPL'), null);
  assert.equal(registry.keyExists('HKLM\\SAM'), false);
});

test('invalid value data cannot create ancestors and QWORD is bounded to 64 bits', () => {
  const { registry } = loadRegistry();
  const path = 'HKLM\\SOFTWARE\\NewInvalidParent\\Child';
  assert.throws(() => registry.setValue(path, 'Test', 'REG_DWORD', -1), /unsigned 32-bit/);
  assert.equal(registry.keyExists('HKLM\\SOFTWARE\\NewInvalidParent'), false);
  assert.throws(() => registry.setValue(path, 'Test', 'REG_QWORD', '18446744073709551616'), /unsigned 64-bit/);
  assert.equal(registry.keyExists(path), false);
  registry.setValue(path, 'Test', 'REG_QWORD', '18446744073709551615');
  assert.equal(registry.getValue(path, 'Test').data, '18446744073709551615');
});

test('HKCR per-user values override machine classes consistently for query and enumeration', () => {
  const { registry } = loadRegistry();
  registry.setValue('HKLM\\SOFTWARE\\Classes\\WinLab.Test', 'Name', 'REG_SZ', 'machine');
  registry.setValue('HKCU\\SOFTWARE\\Classes\\WinLab.Test', 'Name', 'REG_SZ', 'user');
  registry.setValue('HKCU\\SOFTWARE\\Classes\\WinLab.UserOnly', 'Name', 'REG_SZ', 'only');
  assert.equal(registry.getValue('HKCR\\WinLab.Test', 'Name').data, 'user');
  assert.equal(registry.listValues('HKCR\\WinLab.Test')[0].data, 'user');
  assert.equal(registry.keyExists('HKCR\\WinLab.UserOnly'), true);
  assert.equal(registry.getValue('HKCR\\WinLab.UserOnly', 'Name').data, 'only');
});

test('protected ancestor stops inherited ACEs from its parent for deeper descendants', () => {
  const { WS, registry } = loadRegistry();
  const alice = 'S-1-5-21-100-200-300-1103';
  WS.fs = { currentIdentity: () => ({ principalSid: alice, tokenSids: [alice, 'S-1-5-32-545'] }) };
  const parent = 'HKLM\\SOFTWARE\\WinLab\\Boundary';
  const child = parent + '\\Protected';
  const grandchild = child + '\\Grandchild';
  registry.createKey(grandchild);
  registry.setSecurity(parent, { aces: [{ sid: alice, type: 'allow', rights: ['SetValue'] }] });
  assert.equal(registry.accessAllowed(grandchild, 'SetValue', { user: true }), true);
  registry.setSecurity(child, { protected: true, aces: [] });
  assert.equal(registry.accessAllowed(grandchild, 'SetValue', { user: true }), false);
});

test('invalid guest writes do not create keys before validation', () => {
  const { WS, registry } = loadRegistry();
  WS.fs = { currentIdentity: () => ({ principalSid: 'S-1-5-21-100-200-300-1101', tokenSids: ['S-1-5-32-544'] }) };
  const path = 'HKLM\\Software\\InvalidGuestWrite\\Child';
  assert.throws(() => registry.setValue(path, 'Bad', 'REG_DWORD', -1, { user: true }), /unsigned 32-bit/);
  assert.equal(registry.keyExists(path), false);
  assert.equal(registry.keyExists('HKLM\\Software\\InvalidGuestWrite'), false);
});
