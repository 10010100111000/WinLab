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

class FakePort {
  constructor() {
    this.sent = [];
    this.onmessage = null;
    this.onmessageerror = null;
    this.closed = false;
  }
  postMessage(message) { this.sent.push(message); }
  start() {}
  close() { this.closed = true; }
  receive(data) {
    if (this.onmessage) this.onmessage({ data });
  }
}

function createRuntime(options = {}) {
  const search = options.search || '?hosted=1&labId=lab-1&machineId=server-1&runtimeId=runtime-1';
  const protocol = options.protocol || 'https:';
  const hostOrigins = options.hostOrigins || ['https://adlab.example.test'];
  const listeners = new Map();
  const postedToParent = [];
  const parent = {
    postMessage(message, targetOrigin) {
      postedToParent.push({ message, targetOrigin });
    }
  };
  const window = {
    WS: { util: { deepClone: value => JSON.parse(JSON.stringify(value)) } },
    WS_RUNTIME_CONFIG: { hostOrigins, handshakeTimeoutMs: 1000, requestTimeoutMs: 1000 },
    location: { search, protocol, origin: protocol === 'file:' ? 'null' : 'https://winlab.example.test' },
    parent,
    addEventListener(type, listener) {
      const list = listeners.get(type) || [];
      list.push(listener);
      listeners.set(type, list);
    },
    removeEventListener(type, listener) {
      listeners.set(type, (listeners.get(type) || []).filter(item => item !== listener));
    }
  };
  const context = {
    window,
    URL,
    URLSearchParams,
    Date,
    Math,
    JSON,
    Map,
    Set,
    Promise,
    Object,
    Array,
    String,
    Number,
    RegExp,
    Error,
    setTimeout,
    clearTimeout
  };
  vm.runInNewContext(bootstrapSource, context, { filename: 'runtime-bootstrap.js' });
  return {
    window,
    postedToParent,
    dispatch(type, event) {
      for (const listener of (listeners.get(type) || []).slice()) listener(event);
    }
  };
}

function hostEnvelope(ids, sequence, type, payload, requestId) {
  return {
    protocolVersion: 1,
    messageId: 'host-message-' + sequence,
    labId: ids.labId,
    machineId: ids.machineId,
    runtimeId: ids.runtimeId,
    sequence,
    type,
    payload,
    ...(requestId ? { requestId } : {})
  };
}

function initPayload(ids, overrides = {}) {
  return {
    protocolVersion: 1,
    labId: ids.labId,
    machineId: ids.machineId,
    runtimeId: ids.runtimeId,
    osProfile: { profileId: 'windows-server-2025', version: '1', provider: 'winlab' },
    machinePowerState: 'stopped',
    ownershipMode: 'legacy-isolated',
    startupMode: 'first-boot',
    capabilities: [],
    ...overrides
  };
}


test('Hosted startup waits for Host initialization and uses the exported lockSession API', () => {
  const hostedStart = mainSource.slice(
    mainSource.indexOf('async function startHosted()'),
    mainSource.indexOf("if (WS.runtime && WS.runtime.hosted)")
  );
  assert.match(hostedStart, /await WS\.runtime\.start\(\)/);
  assert.match(hostedStart, /WS\.store\.load\(/);
  assert.match(hostedStart, /WS\.shell\.lockSession\(\)/);
  assert.doesNotMatch(hostedStart, /WS\.shell\.lock\(\)/);
  assert.doesNotMatch(hostedStart, /P@ssw0rd/);
  assert.ok(indexSource.indexOf('js/core/runtime-bootstrap.js') < indexSource.indexOf('js/core/state.js'));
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
  const WS = { state, util: {}, store: { init() {}, changed() {} }, features: { on() {} } };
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

test('Hosted mode starts without a configured Host origin whitelist', async () => {
  const runtime = createRuntime({ hostOrigins: [] });
  const startPromise = runtime.window.WS.runtime.start();
  startPromise.catch(() => {});
  assert.equal(runtime.postedToParent.length, 1);
  assert.equal(runtime.postedToParent[0].message.type, 'runtime.hello');
});

test('Hosted mode validates URL identifiers before sending hello', async () => {
  const runtime = createRuntime({ search: '?hosted=1&labId=bad%20id&machineId=server-1&runtimeId=runtime-1' });
  await assert.rejects(runtime.window.WS.runtime.start(), /valid labId/);
  assert.equal(runtime.postedToParent.length, 0);
});

test('Hosted Runtime completes handshake, persists snapshots and correlates Engine requests', async () => {
  const ids = { labId: 'lab-1', machineId: 'server-1', runtimeId: 'runtime-1' };
  const runtime = createRuntime();
  const startPromise = runtime.window.WS.runtime.start();

  assert.equal(runtime.postedToParent.length, 1);
  assert.equal(runtime.postedToParent[0].message.type, 'runtime.hello');
  assert.equal(runtime.postedToParent[0].targetOrigin, '*');

  const port = new FakePort();
  const parent = runtime.window.parent;
  runtime.dispatch('message', {
    source: parent,
    origin: 'https://adlab.example.test',
    data: { type: 'runtime.connect', protocolVersion: 1, ...ids, requestId: 'connect-1' },
    ports: [port]
  });
  assert.equal(port.sent[0].type, 'runtime.ack');
  assert.equal(port.sent[0].payload.phase, 'connected');

  port.receive(hostEnvelope(ids, 1, 'runtime.init', initPayload(ids)));
  const init = await startPromise;
  assert.equal(init.ownershipMode, 'legacy-isolated');
  assert.equal(runtime.window.WS.runtime.status, 'awaiting-init');

  const state = {
    meta: { version: 1, oobeDone: false, bootCount: 0 },
    system: { computerName: 'SERVER01', adminPassword: 'simulated-only' }
  };
  const attachPromise = runtime.window.WS.runtime.attachStore(state);
  const initialized = port.sent.find(message => message.type === 'runtime.initialized');
  const firstSnapshot = port.sent.find(message => message.type === 'runtime.state.snapshot');
  assert.ok(initialized);
  assert.equal(initialized.payload.ownershipMode, 'legacy-isolated');
  assert.equal(firstSnapshot.payload.providerSnapshot.machineId, ids.machineId);
  assert.equal(firstSnapshot.payload.providerSnapshot.providerId, 'winlab');
  assert.equal(JSON.stringify(firstSnapshot.payload.providerSnapshot.data.system), JSON.stringify(state.system));

  port.receive(hostEnvelope(ids, 2, 'runtime.state.persisted', { revision: 1 }));
  await attachPromise;
  assert.equal(runtime.window.WS.runtime.persistenceOk, true);
  assert.equal(runtime.window.WS.runtime.lastPersistedRevision, 1);

  const beforeRejectedSnapshot = port.sent.length;
  await assert.rejects(runtime.window.WS.runtime.persistState({ ...state, ad: { objects: [] } }),
    { code: 'LegacyDirectoryNotSupported' });
  assert.equal(port.sent.length, beforeRejectedSnapshot);
  assert.equal(runtime.window.WS.runtime.lastPersistedRevision, 1);

  const enginePromise = runtime.window.WS.runtime.requestEngine({
    engine: 'network',
    operation: 'resolve',
    arguments: { name: 'dc01.contoso.test' }
  });
  const engineRequest = port.sent.find(message => message.type === 'runtime.engine.request');
  assert.ok(engineRequest);
  port.receive(hostEnvelope(ids, 3, 'runtime.engine.response', {
    ok: true,
    result: { address: '192.168.10.10' }
  }, engineRequest.requestId));
  assert.deepEqual(await enginePromise, { address: '192.168.10.10' });

  const factsPromise = runtime.window.WS.runtime.publishMachineFactsAndWait();
  const factsRequest = port.sent.filter(message => message.type === 'runtime.machine-facts').at(-1);
  assert.ok(factsRequest.requestId);
  let factsAcknowledged = false;
  factsPromise.then(() => { factsAcknowledged = true; });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(factsAcknowledged, false);
  port.receive(hostEnvelope(ids, 4, 'runtime.machine-facts.persisted', {
    ok: true, result: { revision: factsRequest.payload.revision }
  }, factsRequest.requestId));
  assert.equal(await factsPromise, factsRequest.payload.revision);


  // Dirty notices carry the revision they precede so the Host can drop a
  // stale notice that arrives after that snapshot persisted.
  runtime.window.WS.runtime.markDirty(['events']);
  const dirtyNotice = port.sent.filter(message => message.type === 'runtime.state.dirty').at(-1);
  assert.equal(dirtyNotice.payload.revision, 1);

  // A real state change still sends a new snapshot with the next revision.
  const changedPromise = runtime.window.WS.runtime.persistState({ ...state, system: { ...state.system, computerName: 'SERVER02' } });
  const changedSnapshot = port.sent.filter(message => message.type === 'runtime.state.snapshot').at(-1);
  assert.equal(changedSnapshot.payload.providerSnapshot.revision, 2);
  port.receive(hostEnvelope(ids, 5, 'runtime.state.persisted', { revision: 2 }));
  assert.equal(await changedPromise, 2);
  state.system.computerName = 'SERVER02';

  runtime.window.WS.store = { save: () => runtime.window.WS.runtime.persistState(state) };
  runtime.window.WS.shell = {};
  const snapshotsBeforeFlush = port.sent.filter(message => message.type === 'runtime.state.snapshot').length;
  port.receive(hostEnvelope(ids, 6, 'runtime.control', { operation: 'flush' }, 'flush-1'));
  await new Promise(resolve => setImmediate(resolve));
  // Identical state: flush must not send a new snapshot or bump revision.
  assert.equal(port.sent.filter(message => message.type === 'runtime.state.snapshot').length, snapshotsBeforeFlush);
  assert.equal(runtime.window.WS.runtime.snapshotRevision, 2);
  port.receive(hostEnvelope(ids, 7, 'runtime.state.persisted', { revision: 2 }));
  await new Promise(resolve => setImmediate(resolve));
  const flushAck = port.sent.find(message => message.type === 'runtime.ack' && message.requestId === 'flush-1');
  assert.ok(flushAck);
  assert.equal(flushAck.payload.ok, true);
  assert.equal(runtime.window.WS.runtime.persistenceOk, true);

  port.receive({
    ...hostEnvelope(ids, 8, 'runtime.control', { operation: 'flush' }, 'stale-runtime'),
    runtimeId: 'runtime-old'
  });
  const error = port.sent.at(-1);
  assert.equal(error.type, 'runtime.error');
  assert.equal(error.payload.code, 'InvalidMessage');

  const snapshotsBeforeDispose = port.sent.filter(message => message.type === 'runtime.state.snapshot').length;
  port.receive(hostEnvelope(ids, 9, 'runtime.control', { operation: 'dispose' }, 'dispose-1'));
  await new Promise(resolve => setImmediate(resolve));
  // Dispose with unchanged state also reuses the persisted revision.
  assert.equal(port.sent.filter(message => message.type === 'runtime.state.snapshot').length, snapshotsBeforeDispose);
  assert.equal(runtime.window.WS.runtime.snapshotRevision, 2);
  port.receive(hostEnvelope(ids, 10, 'runtime.state.persisted', { revision: 2 }));
  await new Promise(resolve => setImmediate(resolve));
  const disposeAck = port.sent.find(message => message.type === 'runtime.ack' && message.requestId === 'dispose-1');
  assert.ok(disposeAck);
  assert.equal(disposeAck.payload.operation, 'dispose');
  assert.equal(runtime.window.WS.runtime.status, 'unmounted');
  assert.equal(port.closed, false, 'The Host owns closing the MessagePort after receiving the acknowledgement.');
});


test('Hosted Runtime does not report a snapshot saved when the Host rejects persistence', async () => {
  const ids = { labId: 'lab-1', machineId: 'server-1', runtimeId: 'runtime-1' };
  const runtime = createRuntime();
  const startPromise = runtime.window.WS.runtime.start();
  const port = new FakePort();

  runtime.dispatch('message', {
    source: runtime.window.parent,
    origin: 'https://adlab.example.test',
    data: { type: 'runtime.connect', protocolVersion: 1, ...ids },
    ports: [port]
  });
  port.receive(hostEnvelope(ids, 1, 'runtime.init', initPayload(ids)));
  await startPromise;

  const attachPromise = runtime.window.WS.runtime.attachStore({
    meta: { version: 1 },
    system: { computerName: 'SERVER01' }
  });
  port.receive(hostEnvelope(ids, 2, 'runtime.state.persisted', {
    revision: 1,
    ok: false,
    error: { message: 'IndexedDB quota exceeded' }
  }));
  await assert.rejects(attachPromise, /IndexedDB quota exceeded/);
  assert.equal(runtime.window.WS.runtime.persistenceOk, false);
});

test('Runtime accepts a connect message from any embedding parent origin', async () => {
  const runtime = createRuntime();
  const startPromise = runtime.window.WS.runtime.start();
  const ids = { labId: 'lab-1', machineId: 'server-1', runtimeId: 'runtime-1' };
  const port = new FakePort();

  runtime.dispatch('message', {
    source: runtime.window.parent,
    origin: 'https://evil.example.test',
    data: { type: 'runtime.connect', protocolVersion: 1, ...ids },
    ports: [port]
  });
  assert.equal(port.sent.length, 1);
  assert.equal(port.sent[0].type, 'runtime.ack');
  port.receive(hostEnvelope(ids, 1, 'runtime.init', initPayload(ids)));
  await startPromise;
  assert.equal(runtime.window.WS.runtime.status, 'awaiting-init');
});

test('Hosted state store never reads or writes shared localStorage', async () => {
  const persisted = [];
  const window = {
    WS: {
      util: {
        deepClone: value => JSON.parse(JSON.stringify(value)),
        uid: prefix => prefix + '-test',
        fmtDateTime: () => 'test-time'
      },
      runtime: {
        hosted: true,
        markDirty() {},
        persistState(state) {
          persisted.push(JSON.parse(JSON.stringify(state)));
          return Promise.resolve(persisted.length);
        },
        get persistenceOk() { return true; }
      }
    }
  };
  const context = {
    window,
    setTimeout,
    clearTimeout,
    Date,
    JSON,
    Object,
    Array,
    Set,
    Promise,
    Error,
    get localStorage() { throw new Error('localStorage must not be accessed in Hosted mode'); }
  };
  vm.runInNewContext(stateSource, context, { filename: 'state.js' });
  window.WS.store.init('sample', state => { state.sample = { value: 1 }; });

  window.WS.store.load({ meta: { version: 1 }, sample: { value: 2 } });
  assert.equal(window.WS.state.sample.value, 2);
  assert.equal(await window.WS.store.save(), true);
  assert.equal(persisted.length, 1);
  assert.equal(persisted[0].sample.value, 2);

  assert.equal(window.WS.store.listCheckpoints().length, 0);
  assert.throws(() => window.WS.store.createCheckpoint(), /managed by the AD Lab Host/);
  const previous = window.WS.state;
  assert.throws(() => window.WS.store.reset(), /Reset Hosted Labs/);
  assert.throws(() => window.WS.store.importJSON(JSON.stringify({ meta: {}, ad: {} })), /Import Hosted Labs/);
  assert.throws(() => window.WS.store.load({ meta: {}, ad: {} }), /standalone AD directory/);
  assert.throws(() => window.WS.store.applyState({ meta: {}, ad: {} }), /standalone AD directory/);
  assert.equal(window.WS.state, previous);
  assert.equal(window.WS.state.sample.value, 2);
  assert.equal(persisted.length, 1);

  // The normal Host Machine snapshot restore remains available.
  assert.equal(await window.WS.store.applyState({ meta: { version: 1 }, ad: null, sample: { value: 3 } }), true);
  assert.equal(window.WS.state.sample.value, 3);
  assert.equal(persisted.length, 2);
});

test('Guest hydrates system, network, roles, and services from Host MachineStateProjection and live runtime.machine.sync', async () => {
  const ids = { labId: 'lab-1', machineId: 'server-1', runtimeId: 'runtime-1' };
  const runtime = createRuntime();
  const changedTopics = [];
  runtime.window.WS.state = {
    meta: { version: 1 },
    system: {
      computerName: 'WIN-FAKE12345',
      pendingComputerName: null,
      workgroup: 'WORKGROUP',
      domain: null,
      domainRole: 'StandaloneServer'
    },
    features: { installed: { 'FileAndStorage-Services': true }, pending: {} },
    services: { state: { NTDS: { startup: 'Automatic', status: 'Stopped', logon: 'Local System', logonIdentity: null } }, custom: [] },
    network: { adapters: [{ name: 'Ethernet', ifIndex: 6, mac: '00-00-00-00-00-00', enabled: true, connected: true, dhcp: true, ip: '192.168.1.100', prefix: 24, gateway: '192.168.1.1', dnsServers: ['192.168.1.1'], dnsSuffix: '' }] }
  };
  runtime.window.WS.store = {
    changed(...topics) { changedTopics.push(...topics.flat()); }
  };

  const startPromise = runtime.window.WS.runtime.start();
  const port = new FakePort();
  runtime.dispatch('message', {
    source: runtime.window.parent,
    origin: 'https://adlab.example.test',
    data: { type: 'runtime.connect', protocolVersion: 1, ...ids },
    ports: [port]
  });

  const dcProjection = {
    machineId: 'server-1',
    revision: 3,
    computerName: 'DC01',
    workgroup: 'WORKGROUP',
    domain: 'corp.local',
    netbiosName: 'CORP',
    domainRole: 'PrimaryDomainController',
    domainId: 'dom-1',
    domainControllerId: 'dc-1',
    nics: [{
      interfaceId: 'nic-server-1',
      interfaceIndex: 1,
      name: 'Ethernet',
      macAddress: '02-AD-00-00-00-01',
      enabled: true,
      dhcp: false,
      ip: '10.10.0.10',
      prefixLength: 24,
      gateway: '10.10.0.1',
      dnsServers: ['10.10.0.10'],
      searchSuffixes: ['corp.local']
    }],
    installedRoles: ['AD-Domain-Services', 'DNS'],
    windowsServices: { NTDS: 'running', DNS: 'running' }
  };

  port.receive(hostEnvelope(ids, 1, 'runtime.init', initPayload(ids, { machineState: dcProjection })));
  const init = await startPromise;
  assert.equal(init.machineState.computerName, 'DC01');

  runtime.window.WS.runtime.applyMachineProjection(init.machineState, { notify: false });
  assert.equal(runtime.window.WS.state.system.computerName, 'DC01');
  assert.equal(runtime.window.WS.state.system.domain, 'corp.local');
  assert.equal(runtime.window.WS.state.system.domainRole, 'PrimaryDomainController');
  assert.equal(runtime.window.WS.state.system.hostedPromotion.netbiosName, 'CORP');
  assert.equal(runtime.window.WS.state.features.installed['AD-Domain-Services'], true);
  assert.equal(runtime.window.WS.state.features.installed['DNS'], true);
  assert.equal(runtime.window.WS.state.services.state.NTDS.status, 'Running');
  assert.equal(runtime.window.WS.state.network.adapters[0].ip, '10.10.0.10');
  assert.deepEqual(runtime.window.WS.state.network.adapters[0].dnsServers, ['10.10.0.10']);
  assert.equal(changedTopics.length, 0);

  // Attach store and acknowledge snapshot
  const attachPromise = runtime.window.WS.runtime.attachStore(runtime.window.WS.state);
  const snapMsg = port.sent.find(m => m.type === 'runtime.state.snapshot');
  assert.ok(snapMsg);
  port.receive(hostEnvelope(ids, 2, 'runtime.state.persisted', { revision: snapMsg.payload.providerSnapshot.revision, ok: true }));
  await attachPromise;

  // Live runtime.machine.sync from Host updates Guest state and emits store change topics
  port.receive(hostEnvelope(ids, 3, 'runtime.machine.sync', {
    machineState: {
      ...dcProjection,
      revision: 4,
      windowsServices: { NTDS: 'stopped', DNS: 'running' }
    }
  }));
  assert.equal(runtime.window.WS.state.services.state.NTDS.status, 'Stopped');
  assert.deepEqual(changedTopics, ['system', 'network', 'features', 'services']);

  // callMachine sends engine: 'machine' request over MessagePort
  const callPromise = runtime.window.WS.runtime.callMachine('machine.set-service-state', { serviceName: 'NTDS', status: 'running' });
  const reqMsg = port.sent.find(m => m.type === 'runtime.engine.request' && m.payload.engine === 'machine');
  assert.ok(reqMsg);
  assert.equal(reqMsg.payload.operation, 'machine.set-service-state');
  port.receive(hostEnvelope(ids, 4, 'runtime.engine.response', { ok: true, result: dcProjection }, reqMsg.requestId));
  const res = await callPromise;
  assert.equal(res.computerName, 'DC01');

  // Mid-promotion the Host projection still reports domain: null (the DC is
  // not active yet). That must not delete the Guest's pending promotion
  // record, or promotion completion dereferences undefined (.status).
  const sys = runtime.window.WS.state.system;
  sys.hostedPromotion = { status: 'pending', domainId: 'dom-2', domainControllerId: 'dc-2', dnsName: 'new.local', netbiosName: 'NEW' };
  runtime.window.WS.runtime.applyMachineProjection(
    { ...dcProjection, revision: 5, domain: null, netbiosName: null, domainId: null, domainControllerId: null, domainRole: 'StandaloneServer' },
    { notify: false }
  );
  assert.equal(sys.hostedPromotion.status, 'pending');
  assert.equal(sys.hostedPromotion.domainControllerId, 'dc-2');

  // Once promotion completes, a no-domain projection is a real demotion/reset
  // signal and clears the stale record.
  sys.hostedPromotion.status = 'complete';
  runtime.window.WS.runtime.applyMachineProjection(
    { ...dcProjection, revision: 6, domain: null, netbiosName: null, domainId: null, domainControllerId: null, domainRole: 'StandaloneServer' },
    { notify: false }
  );
  assert.equal(sys.hostedPromotion, undefined);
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
  assert.match(login, /system\.domain = status\.domainDnsName\.toLowerCase\(\)/);
  assert.match(login, /defaultUser = netbiosName \+ '\\\\Administrator'/);
  assert.match(login, /Log on to/);
  // Submit waits for the authority, so a bare name is a domain account.
  assert.match(login, /await memberNetbios;\s+const attemptedName/);
  assert.match(login, /else domainUser = raw;/);
  // Empty-password submit is a UI no-op: no 4625 audit, no dirty snapshot.
  assert.doesNotMatch(login, /if \(!pw\.value\) \{ genericFailure\(\); return; \}/);
  assert.match(login, /if \(!pw\.value\) \{[\s\S]*?msg\.textContent = 'The user name or password is incorrect\. Try again\.';/);
});
