import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { makeSecStub } from './srm-host-stub.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const source = fs.readFileSync(path.join(here, '../js/model/processes.js'), 'utf8');

const LABADMIN = 'S-1-5-21-111-222-333-1002';
const ALICE = 'S-1-5-21-111-222-333-1003';

function identity(name, sid, { elevated = false } = {}) {
  const tokenSids = [sid, 'S-1-5-32-544', 'S-1-5-32-545', 'S-1-5-11'];
  return {
    loggedIn: true, user: name, principalName: name, principalSid: sid,
    accountAuthority: 'local', logonTypeName: 'Interactive',
    uac: { currentToken: {
      principalSid: sid, principalName: name, tokenSids,
      denyOnlySids: elevated ? [] : ['S-1-5-32-544'],
      integrityLevel: elevated ? 'High' : 'Medium',
      integrityRid: elevated ? 12288 : 8192,
      isElevated: elevated, elevationType: elevated ? 'Full' : 'Limited',
      tokenType: 'Primary', tokenId: elevated ? 'token-full' : 'token-limited',
      authenticationId: { lowPart: 7, highPart: 0 },
      privileges: [{ name: 'SeDebugPrivilege', enabled: elevated }]
    } }
  };
}

function loadProc() {
  const domains = {};
  const WS = {
    util: { hashStr: s => [...String(s)].reduce((n, c) => n + c.charCodeAt(0), 0) },
    store: {
      init(key, fn) { const d = {}; fn(d); domains[key] = d[key]; },
      machineDomain: key => domains[key],
      machineRuntime: (key, fresh) => domains[key + ':runtime'] ??= fresh(),
      changed() {}
    },
    sys: {
      instant: () => new Date(), isDC: () => false, on() {},
      view: () => ({ domain: null }), name: 'WS01', netbiosDomain: () => 'WS01'
    },
    session: identity('labadmin', LABADMIN),
    sec: makeSecStub(),
    svc: { list: () => [], on() {}, get: () => null, pathOf: () => '', isRunning: () => false },
    context: { accessTokens: { wellKnown: name => ({
      principalSid: name === 'SYSTEM' ? 'S-1-5-18' : 'S-1-5-19',
      principalName: name, tokenSids: [name === 'SYSTEM' ? 'S-1-5-18' : 'S-1-5-19'],
      denyOnlySids: [], integrityLevel: 'System', integrityRid: 16384,
      isElevated: true, elevationType: 'Default', tokenType: 'Primary',
      tokenId: 'token-' + name, privileges: []
    }) } },
    kvm: { machine: () => null },
    wm: { windows: [] }
  };
  const sandbox = { window: { WS }, console, structuredClone };
  vm.createContext(sandbox);
  vm.runInContext(source, sandbox);
  return WS;
}

test('child process inherits the parent primary token; query returns the bound projection', () => {
  const WS = loadProc();
  const parent = WS.proc.spawn({ image: 'powershell.exe', identity: identity('alice', ALICE) });
  assert.equal(parent.token.principalSid, ALICE);
  assert.equal(parent.token.elevationType, 'Limited');

  // No identity specified: CreateProcess inherits the parent token,
  // not the desktop session token.
  const child = WS.proc.spawn({ image: 'cmd.exe', parentPid: parent.pid });
  assert.equal(child.ppid, parent.pid);
  assert.equal(child.token.principalSid, ALICE);
  assert.equal(child.token.tokenId, parent.token.tokenId);

  // The bound projection is stable across queries.
  const again = WS.proc.get(child.pid);
  assert.equal(again.token, child.token);
});

test('elevated process carries the Full token, distinct from the filtered parent', () => {
  const WS = loadProc();
  const parent = WS.proc.spawn({ image: 'explorer.exe', identity: identity('labadmin', LABADMIN) });
  assert.equal(parent.token.elevationType, 'Limited');
  assert.deepEqual([...parent.token.denyOnlySids], ['S-1-5-32-544']);

  const elevated = WS.proc.spawn({ image: 'mmc.exe', parentPid: parent.pid,
    identity: identity('labadmin', LABADMIN, { elevated: true }) });
  assert.equal(elevated.token.elevationType, 'Full');
  assert.equal(elevated.token.isElevated, true);
  assert.equal(elevated.token.integrityLevel, 'High');
  assert.deepEqual([...elevated.token.denyOnlySids], []);
  // The parent process token is unchanged by the child's elevation.
  assert.equal(WS.proc.get(parent.pid).token.elevationType, 'Limited');
});

test('terminate check goes through the SRM: filtered admin denied, elevated allowed', () => {
  const WS = loadProc();
  const target = WS.proc.spawn({ image: 'notepad.exe', identity: identity('alice', ALICE) });
  const filtered = WS.proc.canTerminate(target, { callerIdentity: identity('labadmin', LABADMIN) });
  assert.equal(filtered.ok, false);
  const elevated = WS.proc.canTerminate(target,
    { callerIdentity: identity('labadmin', LABADMIN, { elevated: true }) });
  assert.equal(elevated.ok, true);
  // Same account at lower integrity cannot terminate its High process.
  const high = WS.proc.spawn({ image: 'mmc.exe',
    identity: identity('labadmin', LABADMIN, { elevated: true }) });
  const medium = WS.proc.canTerminate(high, { callerIdentity: identity('labadmin', LABADMIN) });
  assert.equal(medium.ok, false);
  assert.equal(medium.reason, 'integrity');
});
