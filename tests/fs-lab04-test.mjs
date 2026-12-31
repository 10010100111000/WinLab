import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { makeSecStub } from './srm-host-stub.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const source = fs.readFileSync(path.join(here, '../js/plugins/filesystem-fixtures.js'), 'utf8') + '\n' + fs.readFileSync(path.join(here, '../js/model/fs.js'), 'utf8');

const MACHINE_SID = 'S-1-5-21-111-222-333';
const LABADMIN = `${MACHINE_SID}-1002`;
const ALICE = `${MACHINE_SID}-1003`;
const BOB = `${MACHINE_SID}-1004`;
const CHARLIE = `${MACHINE_SID}-1005`;
const READERS = `${MACHINE_SID}-1006`;
const EDITORS = `${MACHINE_SID}-1007`;

function identity(name, sid, groups, elevated = false) {
  const tokenSids = ['S-1-1-0', ...groups, sid, 'S-1-5-4', 'S-1-2-1', 'S-1-5-11', 'S-1-5-113', 'S-1-2-0'];
  return {
    loggedIn: true, user: name, principalName: name, principalSid: sid,
    accountAuthority: 'local', tokenSids,
    uac: { currentToken: {
      tokenSids,
      denyOnlySids: !elevated && groups.includes('S-1-5-32-544') ? ['S-1-5-32-544', 'S-1-5-114'] : [],
      isElevated: elevated
    } }
  };
}
const admin = elevated => identity('labadmin', LABADMIN, ['S-1-5-32-544', 'S-1-5-32-545'], elevated);
const alice = () => identity('alice', ALICE, ['S-1-5-32-545', EDITORS]);
const bob = (editors = false) => identity('bob', BOB, ['S-1-5-32-545', READERS, ...(editors ? [EDITORS] : [])]);
const charlie = () => identity('charlie', CHARLIE, ['S-1-5-32-545']);

function loadFs(labId = 'windows-access') {
  const domains = {};
  const users = [
    { name: 'labadmin', sid: LABADMIN }, { name: 'alice', sid: ALICE },
    { name: 'bob', sid: BOB }, { name: 'charlie', sid: CHARLIE }
  ];
  const groups = [
    { name: 'Administrators', sid: 'S-1-5-32-544', builtin: true },
    { name: 'Users', sid: 'S-1-5-32-545', builtin: true },
    { name: 'ResearchReaders', sid: READERS, builtin: false },
    { name: 'ResearchEditors', sid: EDITORS, builtin: false }
  ];
  const WS = {
    util: { guid: () => 'guid-1', deepClone: value => structuredClone(value), hashStr: () => 12345 },
    store: {
      init(key, fn) { const defaults = {}; fn(defaults); domains[key] = defaults[key]; },
      machineDomain: key => domains[key],
      changed() {}
    },
    sys: { name: 'WS01', instant: () => new Date(), now: () => new Date(), view: () => ({ installDate: '2026-01-01T00:00:00.000Z', domain: null }),
      isDC: () => false, on() {} },
    context: { labId, machine: { id: 'ws-01', identity: { computerName: 'WS01' } },
      credentials: users.map(u => ({ machine: 'WS01', username: u.name })) },
    session: admin(false),
    sam: { users: () => users, groups: () => groups },
    sec: makeSecStub(),
    features: { on() {}, isInstalled: () => false },
    net: { isLocalHost: () => false },
    storage: null
  };
  const sandbox = { window: { WS }, console, Blob, structuredClone, TextEncoder };
  vm.createContext(sandbox);
  vm.runInContext(source, sandbox);
  WS.fs.ensureLabFixtures();
  return { WS };
}

const denied = error => error.code === 'AccessDenied';

test('Lab 04 seed: bob reads but cannot write; filtered admin cannot change the DACL', async () => {
  const { WS } = loadFs();
  await WS.fs.withIdentity(bob(), () => {
    assert.match(WS.fs.readFile('C:\\WinLab\\Research\\note.txt'), /Research draft/);
    assert.throws(() => WS.fs.writeFile('C:\\WinLab\\Research\\note.txt', 'Bob edit', null, { append: true }), denied);
  });
  // Owner is Administrators; the filtered token has Administrators
  // deny-only, so WRITE_DAC is refused until elevation.
  assert.throws(() => WS.fs.grantAccess('C:\\WinLab\\Research', null, READERS, 'RX', true, true, false), denied);
  await WS.fs.withIdentity(admin(true), () => {
    WS.fs.grantAccess('C:\\WinLab\\Research', null, READERS, 'RX', true, true, false);
    WS.fs.grantAccess('C:\\WinLab\\Research', null, EDITORS, 'M', true, true, false);
    WS.fs.removeAccess('C:\\WinLab\\Research', null, 'S-1-5-32-545', 'allow');
  });
  const note = WS.fs.getSecurity('C:\\WinLab\\Research\\note.txt');
  assert.equal(note.owner, 'S-1-5-32-544');
  assert.ok(note.aces.some(a => a.sid === READERS && a.rights === 'RX' && a.inherited));
  assert.ok(!note.aces.some(a => a.sid === 'S-1-5-32-545'));
});

test('Lab 04 department access: alice writes, bob read-only, charlie denied, alice no WRITE_DAC', async () => {
  const { WS } = loadFs();
  await WS.fs.withIdentity(admin(true), () => {
    WS.fs.grantAccess('C:\\WinLab\\Research', null, READERS, 'RX', true, true, false);
    WS.fs.grantAccess('C:\\WinLab\\Research', null, EDITORS, 'M', true, true, false);
    WS.fs.removeAccess('C:\\WinLab\\Research', null, 'S-1-5-32-545', 'allow');
  });
  await WS.fs.withIdentity(alice(), () => {
    WS.fs.writeFile('C:\\WinLab\\Research\\note.txt', 'alice edit\r\n', null, { append: true });
    WS.fs.writeFile('C:\\WinLab\\Research\\alice-test.txt', 'test');
    WS.fs.remove('C:\\WinLab\\Research\\alice-test.txt');
    // Modify is not Full control: no WRITE_DAC on the admin-owned file.
    assert.throws(() => WS.fs.grantAccess('C:\\WinLab\\Research\\note.txt', null, CHARLIE, 'RX', false, false, false), denied);
    const eff = WS.fs.effectiveAccess('C:\\WinLab\\Research\\note.txt', null,
      [ALICE, 'S-1-5-32-545', EDITORS, 'S-1-1-0', 'S-1-5-11'], ALICE);
    assert.deepEqual([eff.read, eff.write, eff.delete, eff.readControl, eff.writeDac],
      [true, true, true, true, false]);
  });
  await WS.fs.withIdentity(bob(), () => {
    assert.match(WS.fs.readFile('C:\\WinLab\\Research\\note.txt'), /alice edit/);
    assert.throws(() => WS.fs.writeFile('C:\\WinLab\\Research\\note.txt', 'x', null, { append: true }), denied);
    assert.throws(() => WS.fs.remove('C:\\WinLab\\Research\\note.txt'), denied);
  });
  await WS.fs.withIdentity(charlie(), () => {
    assert.throws(() => WS.fs.readFile('C:\\WinLab\\Research\\note.txt'), denied);
    assert.throws(() => WS.fs.list('C:\\WinLab\\Research'), denied);
    // No READ_CONTROL: charlie cannot even inspect the DACL.
    assert.throws(() => WS.fs.getSecurity('C:\\WinLab\\Research\\note.txt'), denied);
  });
});

test('Lab 04 inheritance: convert keeps ACEs, protected branch misses later grants', async () => {
  const { WS } = loadFs();
  await WS.fs.withIdentity(admin(true), () => {
    WS.fs.grantAccess('C:\\WinLab\\Research', null, READERS, 'RX', true, true, false);
    WS.fs.grantAccess('C:\\WinLab\\Research', null, EDITORS, 'M', true, true, false);
    WS.fs.removeAccess('C:\\WinLab\\Research', null, 'S-1-5-32-545', 'allow');
    WS.fs.mkdir('C:\\WinLab\\Research\\Archive');
    WS.fs.writeFile('C:\\WinLab\\Research\\Archive\\old.txt', 'old research\r\n');
    WS.fs.setInheritance('C:\\WinLab\\Research\\Archive', null, 'disable-convert');
    WS.fs.grantAccess('C:\\WinLab\\Research', null, CHARLIE, 'RX', true, true, false);
  });
  const archive = WS.fs.getSecurity('C:\\WinLab\\Research\\Archive');
  assert.equal(archive.protected, true);
  assert.ok(archive.aces.some(a => a.sid === READERS && !a.inherited));
  assert.ok(!archive.aces.some(a => a.sid === CHARLIE));
  await WS.fs.withIdentity(charlie(), () => {
    assert.match(WS.fs.readFile('C:\\WinLab\\Research\\note.txt'), /Research draft/);
    assert.throws(() => WS.fs.readFile('C:\\WinLab\\Research\\Archive\\old.txt'), denied);
  });
  // Re-enabling inheritance re-inherits the parent's current ACEs.
  await WS.fs.withIdentity(admin(true), () =>
    WS.fs.setInheritance('C:\\WinLab\\Research\\Archive', null, 'enable'));
  assert.equal(WS.fs.getSecurity('C:\\WinLab\\Research\\Archive').protected, false);
  await WS.fs.withIdentity(charlie(), () =>
    assert.match(WS.fs.readFile('C:\\WinLab\\Research\\Archive\\old.txt'), /old research/));
});

test('Lab 04 deny write: explicit deny blocks write only, cleanup restores', async () => {
  const { WS } = loadFs();
  await WS.fs.withIdentity(admin(true), () => {
    WS.fs.grantAccess('C:\\WinLab\\Research', null, READERS, 'RX', true, true, false);
    WS.fs.grantAccess('C:\\WinLab\\Research', null, EDITORS, 'M', true, true, false);
    WS.fs.removeAccess('C:\\WinLab\\Research', null, 'S-1-5-32-545', 'allow');
    WS.fs.denyAccess('C:\\WinLab\\Research\\note.txt', null, BOB, 'W', false, false, false);
  });
  // Bob in both groups: Modify allow, but explicit Deny Write wins for write.
  await WS.fs.withIdentity(bob(true), () => {
    assert.match(WS.fs.readFile('C:\\WinLab\\Research\\note.txt'), /Research draft/);
    assert.throws(() => WS.fs.writeFile('C:\\WinLab\\Research\\note.txt', 'x', null, { append: true }), denied);
  });
  await WS.fs.withIdentity(admin(true), () =>
    WS.fs.removeAccess('C:\\WinLab\\Research\\note.txt', null, BOB, 'deny'));
  await WS.fs.withIdentity(bob(true), () =>
    WS.fs.writeFile('C:\\WinLab\\Research\\note.txt', 'bob edit\r\n', null, { append: true }));
});

test('Lab 04 review fixture: list without file inheritance, draft writable, archive denied', async () => {
  const { WS } = loadFs();
  await WS.fs.withIdentity(bob(), () => {
    assert.equal(WS.fs.list('C:\\WinLab\\Review').map(x => x.name).sort().join(','),
      'archive,draft.txt,public.txt');
    assert.match(WS.fs.readFile('C:\\WinLab\\Review\\public.txt'), /public review/);
    assert.throws(() => WS.fs.writeFile('C:\\WinLab\\Review\\public.txt', 'x', null, { append: true }), denied);
    WS.fs.writeFile('C:\\WinLab\\Review\\draft.txt', 'review-test\r\n', null, { append: true });
    assert.throws(() => WS.fs.readFile('C:\\WinLab\\Review\\archive\\old.txt'), denied);
    assert.throws(() => WS.fs.list('C:\\WinLab\\Review\\archive'), denied);
  });
  // Fixture is lab-gated.
  const other = loadFs('windows-filesystem');
  assert.equal(other.WS.fs.exists('C:\\WinLab\\Research'), false);
});

test('Lab 04 does not restore a removed fixture on subsequent SAM initialization', () => {
  const { WS } = loadFs();
  const fs = WS.store.machineDomain('fs');
  delete fs.drives.C.children.winlab;
  WS.fs.ensureLabFixtures();
  assert.equal(fs.drives.C.children.winlab, undefined);
  // Older saves only recorded completion inside the removed review folder.
  delete fs.fixtureCompleted;
  WS.fs.ensureLabFixtures();
  assert.equal(fs.drives.C.children.winlab, undefined);
});
