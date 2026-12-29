import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const source = fs.readFileSync(new URL('../js/model/registry.js', import.meta.url), 'utf8');

function loadRegistry() {
  const WS = {
    session: { user: { sid: 'S-1-5-21-100-200-300-1101' } },
    util: { deepClone: value => structuredClone(value) },
    store: { init: (_key, initialize) => initialize(defaultState), changed: () => {}, machineDomain: key => WS.state[key] }
  };
  const defaultState = {};
  vm.runInNewContext(source, { window: { WS }, structuredClone, JSON, Object, Array, String, Number, TypeError, Error });
  WS.state = defaultState;
  WS.store.init = (_key, initialize) => initialize(WS.state);
  WS.store.init('registry', state => { state.registry = { machine: {}, users: {} }; });
  return { WS, registry: WS.registry };
}

test('creates hierarchical machine keys and performs case-insensitive typed value lookup', () => {
  const { registry } = loadRegistry();
  registry.setValue('HKLM\\Software\\Policies\\Example', 'Enabled', 'REG_DWORD', 1);
  assert.deepEqual(registry.getValue('hklm\\software\\policies\\example', 'enabled'), {
    name: 'Enabled', type: 'REG_DWORD', data: 1
  });
  assert.deepEqual(Array.from(registry.listSubKeys('HKLM\\Software')), ['Policies']);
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
  WS.local = { user: name => name.toLowerCase() === 'administrator'
    ? { name: 'Administrator', sid: 'S-1-5-21-100-200-300-500' } : null };
  assert.equal(registry.currentUserSid(), 'S-1-5-21-100-200-300-500');
  registry.setValue('HKCU\\Software\\Identity', 'Owner', 'REG_SZ', 'Administrator');
  assert.equal(registry.getValue('HKU\\S-1-5-21-100-200-300-500\\Software\\Identity', 'Owner').data, 'Administrator');
});

test('does not resolve a domain-qualified user to a same-named local account', () => {
  const { WS, registry } = loadRegistry();
  WS.session.user = 'CONTOSO\\Administrator';
  WS.sys = { name: 'WINLAB-01' };
  WS.local = { user: name => name === 'Administrator'
    ? { name: 'Administrator', sid: 'S-1-5-21-100-200-300-500' } : null };
  assert.throws(() => registry.currentUserSid(), /qualified interactive identity is not a local account/);
});

test('does not silently map an unknown interactive user to SYSTEM', () => {
  const { WS, registry } = loadRegistry();
  WS.session.user = 'unknown-user';
  WS.local = { user: () => null };
  assert.throws(() => registry.currentUserSid(), /Cannot resolve the current interactive user SID/);
});

