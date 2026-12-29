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
const indexSource = fs.readFileSync(path.join(here, '../index.html'), 'utf8');
const modelSource = name => fs.readFileSync(path.join(here, '../js/model', name), 'utf8');

// Single-runtime KVM architecture: no iframe, no MessageChannel handshake.
// The desktop shell reads window.__WINLAB_KVM__ and talks directly to the
// live LabWorld / MachineKernel / WorldEngineDispatcher in the same JS space.

function createFakeMachine(overrides = {}) {
  const listeners = new Set();
  const machine = {
    id: 'server-01',
    displayName: 'SERVER01',
    identity: { computerName: 'SERVER01', workgroup: 'WORKGROUP', domain: null },
    roles: ['AD-Domain-Services', 'DNS'],
    serviceList: [
      { name: 'NTDS', startupType: 'auto', status: 'running' },
      { name: 'DNS', startupType: 'auto', status: 'stopped' }
    ],
    nics: [{
      id: 'nic-1', name: 'Ethernet', macAddress: '02-AD-00-00-00-01', enabled: true,
      dhcp: false, ip: '10.10.0.10', prefixLength: 24, gateway: '10.10.0.1',
      dnsServers: ['10.10.0.10'], searchSuffixes: ['corp.local']
    }],
    extensionState: new Map(),
    volatile: new Map(),
    listRoles() { return [...this.roles]; },
    hasRole(roleId) { return this.roles.includes(roleId); },
    services: {
      list: () => machine.serviceList.map(s => ({ ...s })),
      start(name) { const s = machine.serviceList.find(x => x.name === name); if (s) s.status = 'running'; return { ok: true }; },
      stop(name) { const s = machine.serviceList.find(x => x.name === name); if (s) s.status = 'stopped'; return { ok: true }; }
    },
    net: {
      listNics: () => machine.nics.map(n => ({ ...n, dnsServers: [...n.dnsServers], searchSuffixes: [...n.searchSuffixes] })),
      configureNic(id, patch) { Object.assign(machine.nics.find(n => n.id === id), patch); return { ok: true }; }
    },
    events: {
      onAny(fn) { listeners.add(fn); return () => listeners.delete(fn); },
      emit(topic) { for (const fn of [...listeners]) fn(topic); }
    },
    setExtensionState(key, value) { this.extensionState.set(key, value); },
    getExtensionState(key) { return this.extensionState.get(key) ?? null; },
    setVolatile(key, value) { this.volatile.set(key, value); },
    setComputerName(name) { this.identity.computerName = name; return { ok: true }; },
    setWorkgroup(name) { this.identity.workgroup = name; return { ok: true }; },
    async installRole(plugin) { this.roles.push(plugin.id); },
    async uninstallRole(roleId) { this.roles = this.roles.filter(r => r !== roleId); },
    ...overrides
  };
  return machine;
}

function createKvm(machine, overrides = {}) {
  const kvm = {
    world: { id: 'lab-1', persistence: { flushCount: 0, async flush() { this.flushCount += 1; } } },
    credentials: [{ machine: 'SERVER01', username: 'Administrator', password: 'Password123!' }],
    engineRequests: [],
    errors: [],
    getActiveMachine: () => machine,
    getCapabilities: () => ['ad', 'dns'],
    async requestEngine(machineId, request) {
      kvm.engineRequests.push({ machineId, request });
      return { ok: true, result: { address: '10.10.0.10' } };
    },
    registry: { getRolePlugin: id => ({ id }) },
    reportError(err) { kvm.errors.push(err); },
    ...overrides
  };
  return kvm;
}

function createRuntime(options = {}) {
  const window = {
    WS: { util: { deepClone: value => JSON.parse(JSON.stringify(value)) } },
    location: { search: options.search || '', protocol: 'https:', origin: 'https://winlab.example.test' }
  };
  if (options.kvm) window.__WINLAB_KVM__ = options.kvm;
  const context = {
    window, URL, URLSearchParams, Date, Math, JSON, Map, Set, Promise,
    Object, Array, String, Number, RegExp, Error, structuredClone,
    setTimeout, clearTimeout, console
  };
  vm.runInNewContext(bootstrapSource, context, { filename: 'runtime-bootstrap.js' });
  return { window, context };
}

test('KVM startup authenticates through the real logon engine, never a fake session', () => {
  const startKvm = mainSource.slice(
    mainSource.indexOf('async function startKvm()'),
    mainSource.indexOf('if (WS.kvm')
  );
  assert.match(startKvm, /await WS\.runtime\.start\(\)/);
  assert.match(startKvm, /WS\.store\.load\(/);
  assert.match(startKvm, /engine: 'auth'/);
  assert.match(startKvm, /operation: 'interactive\.logon'/);
  assert.match(startKvm, /principalSid: principal\.sid/);
  // Failed or absent auto-logon falls back to the real login screen.
  assert.match(startKvm, /WS\.shell\.lock\(\)/);
  assert.doesNotMatch(startKvm, /P@ssw0rd/);
  assert.ok(indexSource.indexOf('js/core/runtime-bootstrap.js') < indexSource.indexOf('js/core/state.js'));
});

test('hosted is derived from window.__WINLAB_KVM__, no handshake or origin whitelist', async () => {
  const machine = createFakeMachine();
  const { window } = createRuntime({ kvm: createKvm(machine) });
  assert.equal(window.WS.runtime.hosted, true);
  assert.equal(window.WS.kvm.isActive(), true);

  const init = await window.WS.runtime.start();
  assert.equal(window.WS.runtime.status, 'ready');
  assert.deepEqual([...init.labCapabilities], ['ad', 'dns']);
  assert.equal(init.machineState.machineId, 'server-01');
  assert.equal(init.machineState.computerName, 'SERVER01');
  assert.equal(init.providerSnapshot, null);

  const payload = window.WS.runtime.initPayload;
  assert.equal(payload.labId, 'lab-1');
  assert.equal(payload.machineId, 'server-01');
  assert.equal(payload.runtimeId, 'kvm-server-01');

  const standalone = createRuntime();
  assert.equal(standalone.window.WS.runtime.hosted, false);
  assert.equal(standalone.window.WS.runtime.initPayload, null);
  const standaloneInit = await standalone.window.WS.runtime.start();
  assert.equal(standaloneInit.machineState, null);
});

test('requestEngine dispatches in-memory to the WorldEngineDispatcher for the active machine', async () => {
  const machine = createFakeMachine();
  const kvm = createKvm(machine);
  const { window } = createRuntime({ kvm });
  await window.WS.runtime.start();

  const result = await window.WS.runtime.requestEngine({
    engine: 'network', operation: 'resolve', arguments: { name: 'dc01.corp.local' }
  });
  assert.equal(result.result.address, '10.10.0.10');
  assert.equal(kvm.engineRequests.length, 1);
  assert.equal(kvm.engineRequests[0].machineId, 'server-01');
  assert.equal(kvm.engineRequests[0].request.operation, 'resolve');

  const noDispatcher = createRuntime({ kvm: createKvm(machine, { requestEngine: undefined }) });
  await assert.rejects(
    noDispatcher.window.WS.runtime.requestEngine({ engine: 'auth', operation: 'interactive.logon' }),
    { code: 'RuntimeNotReady' }
  );
});

test('persistState writes the desktop slice to machine extension state and flushes', async () => {
  const machine = createFakeMachine();
  const kvm = createKvm(machine);
  const { window } = createRuntime({ kvm });
  await window.WS.runtime.start();

  const state = {
    meta: { version: 1, oobeDone: true },
    notepad: { open: ['notes.txt'] },
    system: { computerName: 'SERVER01' },
    features: { installed: { DNS: true } },
    services: { state: { NTDS: { status: 'Running' } } },
    network: { adapters: [{ ip: '10.10.0.10' }] },
    ad: { objects: [{ cn: 'must-not-duplicate' }] }
  };
  assert.equal(await window.WS.runtime.persistState(state), true);
  const saved = machine.getExtensionState('desktop.state');
  // Machine-owned domains are physically stripped: only pure desktop UI
  // state may enter desktop.state, the MachineKernel stays authoritative.
  for (const domain of ['system', 'features', 'services', 'network', 'ad']) {
    assert.equal(domain in saved, false, domain + ' is never duplicated into the desktop slice');
  }
  assert.deepEqual([...saved.notepad.open], ['notes.txt']);
  assert.equal(saved.meta.oobeDone, true);
  assert.equal(kvm.world.persistence.flushCount, 1);
  assert.equal(window.WS.runtime.persistenceOk, true);
  assert.equal(window.WS.runtime.snapshotRevision, 1);

  // start() returns the persisted desktop slice as the provider snapshot.
  const init = await window.WS.runtime.start();
  assert.deepEqual([...init.providerSnapshot.data.notepad.open], ['notes.txt']);
  assert.equal('system' in init.providerSnapshot.data, false);
});

test('persistState failure is reported, never reported as saved', async () => {
  const machine = createFakeMachine();
  const kvm = createKvm(machine);
  kvm.world.persistence.flush = async () => { throw new Error('IndexedDB quota exceeded'); };
  const { window } = createRuntime({ kvm });
  await window.WS.runtime.start();

  await assert.rejects(
    window.WS.runtime.persistState({ meta: { version: 1 }, system: { computerName: 'SERVER01' } }),
    /IndexedDB quota exceeded/
  );
  assert.equal(window.WS.runtime.persistenceOk, false);
  assert.equal(kvm.errors.length, 1);
});

test('machine domains are read-only getters over the live MachineKernel, never a cached copy', async () => {
  const machine = createFakeMachine();
  machine.identity.domain = 'corp.local';
  const { window, context } = createRuntime({ kvm: createKvm(machine) });
  Object.assign(window.WS.util, {
    randomAlnum: () => 'TESTTESTTES', randomMac: () => '02-AD-00-00-00-01',
    randInt: () => 1, uid: prefix => prefix + '-test', fmtDateTime: () => 'test-time',
    wildcardToRegex: () => /.*/
  });
  // Production load order: bootstrap, state store, catalog, thin adapters.
  for (const [source, filename] of [
    [stateSource, 'state.js'],
    [modelSource('catalog.js'), 'catalog.js'],
    [modelSource('system.js'), 'system.js'],
    [modelSource('features.js'), 'features.js'],
    [modelSource('services.js'), 'services.js'],
    [modelSource('network.js'), 'network.js']
  ]) vm.runInNewContext(source, context, { filename });
  await window.WS.runtime.start();

  // Stale domain data in a loaded slice is stripped, not trusted.
  window.WS.store.load({
    meta: { version: 1 },
    system: { computerName: 'WIN-FAKE', workgroup: 'WORKGROUP', domain: null },
    features: { installed: {} }, services: { state: {} }, network: { adapters: [] },
    ad: { objects: [{ cn: 'stale' }] }
  });
  assert.equal(window.WS.state.system.computerName, 'SERVER01');
  assert.equal(window.WS.state.system.domain, 'corp.local');
  assert.equal(window.WS.state.features.installed['AD-Domain-Services'], true);
  assert.equal(window.WS.state.features.installed.DNS, true);
  assert.equal(window.WS.state.services.state.NTDS.status, 'Running');
  assert.equal(window.WS.state.services.state.DNS.status, 'Stopped');
  assert.equal(window.WS.state.network.adapters[0].ip, '10.10.0.10');
  assert.deepEqual([...window.WS.state.network.adapters[0].dnsServers], ['10.10.0.10']);
  assert.equal(window.WS.state.ad, undefined);

  // Direct writes to machine-owned domains are intercepted.
  for (const domain of ['system', 'features', 'services', 'network']) {
    assert.throws(() => { window.WS.state[domain] = {}; }, /owned by MachineKernel/);
  }
  assert.throws(() => { window.WS.state.system.computerName = 'HACKED'; }, /read-only/);
  assert.throws(() => { window.WS.state.network.adapters[0].ip = '10.10.0.99'; }, /read-only/);

  // No cache to resync: kernel changes are visible on the very next read.
  await machine.uninstallRole('DNS');
  assert.equal(window.WS.state.features.installed.DNS, undefined);
  machine.serviceList.find(s => s.name === 'NTDS').status = 'stopped';
  assert.equal(window.WS.state.services.state.NTDS.status, 'Stopped');
  machine.setComputerName('DC01');
  assert.equal(window.WS.state.system.computerName, 'DC01');
});

test('callMachine operates directly on the active MachineKernel', async () => {
  const machine = createFakeMachine();
  const { window } = createRuntime({ kvm: createKvm(machine) });
  await window.WS.runtime.start();

  const state = await window.WS.runtime.callMachine('machine.get-state', {});
  assert.equal(state.machineId, 'server-01');
  assert.deepEqual([...state.installedRoles], ['AD-Domain-Services', 'DNS']);

  await window.WS.runtime.callMachine('machine.set-service-state', { serviceName: 'DNS', status: 'running' });
  assert.equal(machine.serviceList.find(s => s.name === 'DNS').status, 'running');

  await window.WS.runtime.callMachine('machine.configure-nic', { interfaceId: 'nic-1', ip: '10.10.0.20' });
  assert.equal(machine.nics[0].ip, '10.10.0.20');

  await assert.rejects(window.WS.runtime.callMachine('machine.nope', {}), /NotSupported/);
});

test('autoLogon resolves the provisioned credential for the active machine only', async () => {
  const machine = createFakeMachine();
  const { window } = createRuntime({ kvm: createKvm(machine) });
  await window.WS.runtime.start();
  assert.deepEqual({ ...window.WS.runtime.autoLogon }, { username: 'Administrator', password: 'Password123!' });

  const other = createFakeMachine({ id: 'server-02', displayName: 'SERVER02' });
  other.identity.computerName = 'SERVER02';
  const kvm = createKvm(other);
  const second = createRuntime({ kvm });
  await second.window.WS.runtime.start();
  assert.equal(second.window.WS.runtime.autoLogon, null);
});

test('attachMachine switch records open windows on the previous machine volatile state', async () => {
  const first = createFakeMachine();
  const second = createFakeMachine({ id: 'server-02', displayName: 'SERVER02' });
  second.identity.computerName = 'SERVER02';
  const { window } = createRuntime({ kvm: createKvm(first) });
  window.WS.wm = { windows: [{ app: 'dsa' }, { app: 'dnsmgmt' }] };
  await window.WS.runtime.start();

  window.WS.kvm.attachMachine(second);
  assert.deepEqual([...first.volatile.get('ui.openWindows')], ['dsa', 'dnsmgmt']);
  assert.equal(window.WS.kvm.machine(), second);
  assert.equal(window.WS.runtime.initPayload.machineId, 'server-02');
});

test('Hosted shell publishes lifecycle and persists before reboot and shutdown transitions', () => {
  assert.match(shellSource, /publishRuntimeLifecycle\('starting', 'booting', 'boot-started'\)/);
  assert.match(shellSource, /publishRuntimeLifecycle\('running', 'ready', 'boot-complete'\)/);
  assert.match(shellSource, /publishRuntimeLifecycle\('stopped', 'off', 'powered-off'\)/);
  assert.match(shellSource, /await WS\.store\.save\(\)/);
  assert.match(shellSource, /function lockSession\(\)/);
});

test('member-local logon derives BUILTIN alias membership from the local group configuration', () => {
  const state = { local: { groups: [{ sid: 'S-1-5-32-544', domainMembers: [] }] } };
  const WS = { state, util: {}, store: { init() {}, changed() {}, machineDomain: key => state[key] }, features: { on() {} } };
  vm.runInNewContext(securitySource, { window: { WS } }, { filename: 'security.js' });
  const domainUser = 'S-1-5-21-1-2-3-500';
  const domainAdmins = 'S-1-5-21-1-2-3-512';
  const dcToken = [domainUser, domainAdmins, 'S-1-5-11', 'S-1-5-32-544', 'S-1-5-32-545'];
  const expected = [domainUser, domainAdmins, 'S-1-5-11'];
  assert.deepEqual(Array.from(WS.sec.memberLogonTokenSids(dcToken)), expected);
  state.local.groups[0].domainMembers.push({ sid: domainAdmins });
  assert.deepEqual(Array.from(WS.sec.memberLogonTokenSids(dcToken)), [...expected, 'S-1-5-32-544']);
  state.local.groups[0].domainMembers.length = 0;
  assert.deepEqual(Array.from(WS.sec.memberLogonTokenSids(dcToken)), expected);
  assert.equal(dcToken.length, 5, 'The original Host token must remain untouched');
});

test('replacing or clearing a lock screen removes stale keyboard handlers and timers', () => {
  const listeners = new Map(), timeouts = new Map(), intervals = new Set(), nodes = new Map();
  let nextId = 0;
  const document = {
    getElementById(id) {
      if (!nodes.has(id)) nodes.set(id, { style: {}, children: [], appendChild(child) { this.children.push(child); } });
      return nodes.get(id);
    },
    addEventListener(type, listener) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(listener);
    },
    removeEventListener(type, listener) { listeners.get(type)?.delete(listener); }
  };
  const WS = {
    h() { return { addEventListener() {}, removeEventListener() {} }; },
    icons: {}, util: { clear(node) { node.children = []; }, fmtTime: () => '12:00', fmtLongDate: () => 'Today' },
    sys: {}, session: {}, store: { on() {} }
  };
  vm.runInNewContext(shellSource, {
    window: { WS }, document, getComputedStyle: () => ({ background: '' }),
    setTimeout(fn) { const id = ++nextId; timeouts.set(id, fn); return id; },
    clearTimeout(id) { timeouts.delete(id); },
    setInterval() { const id = ++nextId; intervals.add(id); return id; },
    clearInterval(id) { intervals.delete(id); }
  }, { filename: 'shell.js' });
  const baseline = listeners.get('keydown').size;
  const activate = () => { for (const [id, fn] of [...timeouts]) { timeouts.delete(id); fn(); } };
  WS.shell.lock();
  activate();
  assert.equal(listeners.get('keydown').size, baseline + 1);
  assert.equal(intervals.size, 1);
  WS.shell.lock();
  activate();
  assert.equal(listeners.get('keydown').size, baseline + 1);
  assert.equal(intervals.size, 1);
  assert.equal(WS.shell.isLocked(), true);
  WS.shell.clearOverlay();
  assert.equal(listeners.get('keydown').size, baseline);
  assert.equal(intervals.size, 0);
  assert.equal(WS.shell.isLocked(), false);
});

test('standalone mode does not start a Host handshake', () => {
  const runtime = createRuntime({ search: '?hosted=0', hostOrigins: [] });
  assert.equal(runtime.window.WS.runtime.hosted, false);
});

test('Hosted state store never reads or writes shared localStorage', async () => {
  // Production load order: runtime-bootstrap defines WS.kvm (bindDesktopState)
  // before state.js runs; hosted is derived from window.__WINLAB_KVM__.
  const machine = createFakeMachine();
  const kvm = createKvm(machine);
  const { window, context } = createRuntime({ kvm });
  Object.defineProperty(context, 'localStorage', {
    get() { throw new Error('localStorage must not be accessed in Hosted mode'); }
  });
  Object.assign(window.WS.util, { uid: prefix => prefix + '-test', fmtDateTime: () => 'test-time' });
  vm.runInNewContext(stateSource, context, { filename: 'state.js' });
  window.WS.store.init('sample', state => { state.sample = { value: 1 }; });
  await window.WS.runtime.start();

  window.WS.store.load({ meta: { version: 1 }, sample: { value: 2 } });
  assert.equal(window.WS.state.sample.value, 2);
  assert.equal(await window.WS.store.save(), true);
  assert.equal(machine.getExtensionState('desktop.state').sample.value, 2);
  assert.equal(kvm.world.persistence.flushCount, 1);

  assert.equal(window.WS.store.listCheckpoints().length, 0);
  assert.throws(() => window.WS.store.createCheckpoint(), /managed by the AD Lab Host/);
  assert.throws(() => window.WS.store.reset(), /Reset Hosted Labs/);
  assert.throws(() => window.WS.store.importJSON(JSON.stringify({ meta: {}, ad: {} })), /Import Hosted Labs/);
  assert.equal(window.WS.state.sample.value, 2);
  assert.equal(kvm.world.persistence.flushCount, 1);

  // Machine-owned domains in a loaded slice are stripped and ignored,
  // never trusted and never re-persisted.
  window.WS.store.load({ meta: { version: 1 }, sample: { value: 4 }, ad: { objects: [1] }, system: { computerName: 'STALE' } });
  assert.equal(window.WS.state.sample.value, 4);
  assert.equal(window.WS.state.ad, undefined);
  assert.equal(await window.WS.store.save(), true);
  const saved = machine.getExtensionState('desktop.state');
  assert.equal(saved.sample.value, 4);
  assert.equal('ad' in saved, false);
  assert.equal('system' in saved, false);

  // The normal Host Machine snapshot restore remains available.
  assert.equal(await window.WS.store.applyState({ meta: { version: 1 }, ad: null, sample: { value: 3 } }), true);
  assert.equal(window.WS.state.sample.value, 3);
  assert.equal(machine.getExtensionState('desktop.state').sample.value, 3);
});

test('joined member logon defaults to the domain even if Guest state lost it', () => {
  const login = shellSource.slice(
    shellSource.indexOf('function login(preset)'),
    shellSource.indexOf('async function resetLab()')
  );
  // Join status is queried on any hosted non-DC, not only when the Guest
  // snapshot already knows the domain (that gate caused bare local logon).
  assert.match(login, /WS\.runtime\?\.hosted && !WS\.sys\.isDC\(\) && WS\.directory\?\.available\(\)/);
  assert.doesNotMatch(login, /hostedMember && WS\.directory/);
  // Authoritative membership restores Guest identity and the default user.
  assert.doesNotMatch(login, /system\.domain = status\.domainDnsName\.toLowerCase\(\)/);
  assert.match(login, /defaultUser = netbiosName \+ '\\\\Administrator'/);
  assert.match(login, /Log on to/);
  // Submit waits for the authority, so a bare name is a domain account.
  assert.match(login, /await memberNetbios;\s+const attemptedName/);
  assert.match(login, /else domainUser = raw;/);
  // Empty-password submit is a UI no-op: no 4625 audit, no dirty snapshot.
  assert.doesNotMatch(login, /if \(!pw\.value\) \{ genericFailure\(\); return; \}/);
  assert.match(login, /if \(!pw\.value\) \{[\s\S]*?msg\.textContent = 'The user name or password is incorrect\. Try again\.';/);
});
