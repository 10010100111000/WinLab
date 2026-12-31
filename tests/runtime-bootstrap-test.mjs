import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const bootstrapSource = fs.readFileSync(path.join(here, '../js/core/runtime-bootstrap.js'), 'utf8');
const stateSource = fs.readFileSync(path.join(here, '../js/core/state.js'), 'utf8');
const mainSource = fs.readFileSync(path.join(here, '../js/main.js'), 'utf8');
const shellSource = fs.readFileSync(path.join(here, '../js/shell/shell.js'), 'utf8');
const securitySource = fs.readFileSync(path.join(here, '../js/model/security.js'), 'utf8');
const manifest = fs.readFileSync(path.join(here, '../host/src/kvm/DesktopAssets.ts'), 'utf8');


function createDesktop(id, overrides = {}) {
  let onWindowsChanged;
  const calls = [];
  const extensions = new Map();
  const volatile = new Map();
  const machine = {
    id, displayName: id.toUpperCase(), kind: 'windows-server',
    identity: { computerName: id.toUpperCase() },
    events: { onAny: () => () => {} },
    getExtensionState: key => extensions.get(key),
    setExtensionState: (key, value) => extensions.set(key, value),
    getOrCreatePluginState(key, initialize) {
      if (!extensions.has(key)) extensions.set(key, initialize());
      return extensions.get(key);
    },
    markPluginStateDirty() {},
    setVolatile: (key, value) => volatile.set(key, value)
  };
  const controller = new AbortController();
  const WS = {
    context: {
      machine, labId: 'lab-1', signal: controller.signal, capabilities: ['AD'],
      credentials: [{ machine: 'server-01', username: 'Administrator', password: 'Password123!' }],
      client: { network: async request => { calls.push({ machine: id, request }); return { ok: true }; } },
      flush: async () => {}, reportError() {}, ...overrides
    },
    wm: { windows: [], on: fn => { onWindowsChanged = fn; } }
  };
  const context = { window: { WS }, setTimeout, clearTimeout, structuredClone };
  vm.runInNewContext(bootstrapSource, context);
  vm.runInNewContext(stateSource, context);
  WS.store.load(WS.runtime.start().desktopState);
  return { WS, machine, extensions, volatile, controller, calls, windowsChanged: () => onWindowsChanged() };
}

test('startup shows sign-in without using the local credential, including after promotion', async () => {
  for (const isDC of [false, true]) {
    const { WS, calls } = createDesktop('server-01');
    let prompts = 0;
    let registryInitializations = 0;
    WS.registry = { initialize: () => { assert.equal(prompts, 0); registryInitializations++; } };
    WS.runtime.reportError = error => { throw error; };
    WS.sys = { isDC: () => isDC };
    WS.sam = { available: () => false };
    WS.shell = { lock: () => { prompts++; } };
    WS.directory = { signIn: () => assert.fail('unexpected domain sign-in') };
    vm.runInNewContext(mainSource, { window: { WS } });
    await WS.startDesktop();
    assert.equal(prompts, 1);
    assert.equal(registryInitializations, 1);
    assert.deepEqual(calls, []);
  }
  // A preset username is a sign-in hint, not an authentication credential.
  const presetReferences = shellSource.split('\n').filter(line => /autoLogon/.test(line));
  assert.equal(presetReferences.length, 1);
  assert.match(presetReferences[0], /^\s*const presetUser = WS\.runtime\.autoLogon && WS\.runtime\.autoLogon\.username;\s*$/);
  assert.doesNotMatch(shellSource, /preset\.password/);
  assert.ok(manifest.indexOf('js/core/runtime-bootstrap.js') < manifest.indexOf('js/core/state.js'));
});

test('desktops bind clients and UI state to their own machines', async () => {
  const first = createDesktop('server-01');
  const second = createDesktop('server-02');
  const operation = { engine: 'network', operation: 'interface.list' };
  await first.WS.runtime.requestEngine(operation);
  await second.WS.runtime.requestEngine(operation);
  assert.equal(first.calls[0].machine, 'server-01');
  assert.equal(second.calls[0].machine, 'server-02');
  assert.equal(first.WS.kvm.machine(), first.machine);
  assert.equal(second.WS.kvm.machine(), second.machine);
  first.WS.wm.windows.push({ app: 'notepad' });
  second.WS.wm.windows.push({ app: 'cmd' });
  first.windowsChanged();
  second.windowsChanged();
  assert.deepEqual(Array.from(first.volatile.get('ui.openWindows')), ['notepad']);
  assert.deepEqual(Array.from(second.volatile.get('ui.openWindows')), ['cmd']);
  first.WS.session.user = 'Administrator';
  assert.equal(second.WS.session.user, null);
  assert.equal(first.WS.runtime.autoLogon.username, 'Administrator');
  assert.equal(second.WS.runtime.autoLogon, null);
  first.controller.abort();
  await assert.rejects(first.WS.runtime.requestEngine(operation), { code: 'RuntimeNotReady' });
  await second.WS.runtime.requestEngine(operation);
});

test('desktop preference persistence excludes machine state and shared browser storage', async () => {
  let flushed = false;
  const desktop = createDesktop('server-01', { flush: async () => { flushed = true; } });
  desktop.WS.store.load({ taskmgr: { tab: 'memory' }, system: { computerName: 'stale' }, ad: {}, network: {}, features: {}, services: {}, registry: { keys: [] } });
  assert.equal(desktop.WS.kvm.machine().identity.computerName, 'SERVER-01');
  assert.equal(desktop.WS.store.machineDomain('registry').keys.length, 0);
  await desktop.WS.store.save();
  assert.deepEqual(desktop.extensions.get('desktop.state'), { taskmgr: { tab: 'memory' } });
  assert.equal(flushed, true);
  assert.doesNotMatch(bootstrapSource + stateSource, /localStorage|__WINLAB_KVM__/);
});

test('persistence errors reach the calling desktop', async () => {
  const failure = new Error('save failed');
  const errors = [];
  const { WS } = createDesktop('server-01', { flush: async () => { throw failure; }, reportError: error => errors.push(error) });
  await assert.rejects(WS.store.save(), /save failed/);
  assert.deepEqual(errors, [failure]);
  assert.equal(WS.store.persistenceOk, false);
});

test('power actions do not wait for disk writes or fixed delays', () => {
  const shutdown = shellSource.slice(shellSource.indexOf('async function shutdown('));
  assert.doesNotMatch(shutdown.split('  WS.store.on')[0], /runtime\.flush|store\.save|U\.sleep/);
  assert.match(shutdown, /await machine\.reboot\(\)[\s\S]*await machine\.shutdown\(\)/);
});

test('member-local logon derives BUILTIN alias membership from the local group configuration', async () => {
  const group = { sid: 'S-1-5-32-544', name: 'Administrators', members: [] };
  const WS = { util: {}, store: { init() {}, changed() {} }, features: { on() {} },
    runtime: { requestEngine: async () => ({ ok: true, result: { groups: [group], users: [] } }) } };
  const scope = { window: { WS } };
  vm.runInNewContext(securitySource, scope, { filename: 'security.js' });
  vm.runInNewContext(fs.readFileSync(path.join(here, '../js/model/sam.js'), 'utf8'), scope, { filename: 'sam.js' });
  await WS.sam.refresh();
  const domainUser = 'S-1-5-21-1-2-3-500';
  const domainAdmins = 'S-1-5-21-1-2-3-512';
  const dcToken = [domainUser, domainAdmins, 'S-1-5-11', 'S-1-5-32-544', 'S-1-5-32-545'];
  const expected = [domainUser, domainAdmins, 'S-1-5-11'];
  assert.deepEqual(Array.from(WS.sec.memberLogonTokenSids(dcToken)), expected);
  group.members.push(domainAdmins);
  await WS.sam.refresh();
  assert.deepEqual(Array.from(WS.sec.memberLogonTokenSids(dcToken)), [...expected, 'S-1-5-32-544']);
  group.members.length = 0;
  await WS.sam.refresh();
  assert.deepEqual(Array.from(WS.sec.memberLogonTokenSids(dcToken)), expected);
  assert.equal(dcToken.length, 5, 'The original Host token must remain untouched');
});

test('joined member logon uses the machine membership without rewriting identity', () => {
  const login = shellSource.slice(shellSource.indexOf('function login()'), shellSource.indexOf('async function resetLab()'));
  assert.match(login, /WS\.directory\.joinStatus\(\)/);
  assert.doesNotMatch(login, /system\.domain\s*=[^=]/);
  assert.match(login, /await memberNetbios;\s+const attemptedName/);
  assert.match(login, /defaultUser = netbiosName \+ '\\\\Administrator'/);
});
