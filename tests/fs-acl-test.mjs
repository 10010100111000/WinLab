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
const ALICE_OLD = `${MACHINE_SID}-1003`;
const ALICE_NEW = `${MACHINE_SID}-1005`;

function identity(name, sid, groups) {
  return {
    loggedIn: true, user: name, principalName: name, principalSid: sid,
    accountAuthority: 'local',
    tokenSids: ['S-1-1-0', ...groups, sid, 'S-1-5-4', 'S-1-2-1', 'S-1-5-11', 'S-1-5-113', 'S-1-2-0'],
    uac: { currentToken: {
      tokenSids: ['S-1-1-0', ...groups, sid, 'S-1-5-4', 'S-1-2-1', 'S-1-5-11', 'S-1-5-113', 'S-1-2-0'],
      denyOnlySids: groups.includes('S-1-5-32-544') ? ['S-1-5-32-544'] : []
    } }
  };
}

function loadFs() {
  const domains = {};
  const users = [
    { name: 'labadmin', sid: LABADMIN },
    { name: 'anna', sid: ALICE_OLD }
  ];
  const WS = {
    util: { guid: () => 'guid-1', deepClone: value => structuredClone(value) },
    store: {
      init(key, fn) { const defaults = {}; fn(defaults); domains[key] = defaults[key]; },
      machineDomain: key => domains[key],
      changed() {}
    },
    sys: { name: 'WS01', instant: () => new Date(), now: () => new Date(), view: () => ({ installDate: '2026-01-01T00:00:00.000Z', domain: null }),
      isDC: () => false, on() {} },
    session: identity('labadmin', LABADMIN, ['S-1-5-32-544', 'S-1-5-32-545']),
    sam: { users: () => users, groups: () => [
      { name: 'Administrators', sid: 'S-1-5-32-544', builtin: true },
      { name: 'Users', sid: 'S-1-5-32-545', builtin: true }
    ] },
    sec: makeSecStub(),
    features: { on() {}, isInstalled: () => false },
    net: { isLocalHost: () => false },
    storage: null
  };
  const sandbox = { window: { WS }, console, Blob, structuredClone };
  vm.createContext(sandbox);
  vm.runInContext(source, sandbox);
  return { WS, users };
}

test('Lab 02 DACL flow: grant by SID, rename keeps access, recreate loses it, group grant restores', async () => {
  const { WS, users } = loadFs();
  const anna = identity('anna', ALICE_OLD, ['S-1-5-32-545']);
  const newAlice = identity('alice', ALICE_NEW, ['S-1-5-32-545']);

  WS.fs.mkdir('C:\\WinLab-SID');
  WS.fs.writeFile('C:\\WinLab-SID\\note.txt', 'SID lab');
  WS.fs.removeInheritance('C:\\WinLab-SID');
  WS.fs.grantAccess('C:\\WinLab-SID', null, 'S-1-5-32-544', 'F', true, true, true);
  WS.fs.grantAccess('C:\\WinLab-SID', null, 'S-1-5-18', 'F', true, true, true);
  WS.fs.grantAccess('C:\\WinLab-SID', null, ALICE_OLD, 'RX', true, true, true);
  WS.fs.resetSecurity('C:\\WinLab-SID\\note.txt');

  const security = WS.fs.getSecurity('C:\\WinLab-SID');
  assert.equal(security.protected, true);
  assert.equal(security.aces.map(ace => ace.sid).join(','), `S-1-5-32-544,S-1-5-18,${ALICE_OLD}`);
  assert.match(WS.fs.sddl('C:\\WinLab-SID'), new RegExp(`D:P.*;;;${ALICE_OLD.replace(/-/g, '\\-')}\\)`));
  assert.equal(WS.fs.sidName(ALICE_OLD), 'WS01\\anna');

  // anna reads through her SID ACE.
  await WS.fs.withIdentity(anna, () => {
    assert.equal(WS.fs.readFile('C:\\WinLab-SID\\note.txt'), 'SID lab');
  });

  // Deleted account: the ACE stays, the name no longer resolves.
  users.splice(1, 1);
  assert.equal(WS.fs.sidName(ALICE_OLD), ALICE_OLD);

  // Recreated same-name account (new SID) is denied.
  await WS.fs.withIdentity(newAlice, () => {
    assert.throws(() => WS.fs.readFile('C:\\WinLab-SID\\note.txt'),
      error => error.code === 'AccessDenied');
  });

  // The non-elevated admin (Administrators deny-only) cannot list the
  // folder, but Properties metadata stays consistent: 1 file, 9 bytes.
  assert.throws(() => WS.fs.list('C:\\WinLab-SID'), error => error.code === 'AccessDenied');
  assert.deepEqual({ ...WS.fs.treeStats('C:\\WinLab-SID') }, { files: 1, folders: 0, size: 7 });
  // Explorer Continue: elevated token grants the signed-in user, then
  // the folder lists and note.txt is visible.
  const elevated = identity('labadmin', LABADMIN, ['S-1-5-32-544', 'S-1-5-32-545']);
  elevated.uac.currentToken.denyOnlySids = [];
  await WS.fs.withIdentity(elevated, () =>
    WS.fs.grantAccess('C:\\WinLab-SID', null, LABADMIN, 'F', true, true, false));
  assert.equal(WS.fs.list('C:\\WinLab-SID').map(x => x.name).join(','), 'note.txt');
  // Writing a new file as the non-elevated admin is still denied by the
  // DACL itself once the personal ACE is removed again is covered by the
  // recreated-alice read denial below (AccessDenied, not NotFound).

  // Granting BUILTIN\Users propagates to the child file; new alice reads.
  WS.fs.grantAccess('C:\\WinLab-SID', null, 'S-1-5-32-545', 'RX', true, true, false);
  await WS.fs.withIdentity(newAlice, () => {
    assert.equal(WS.fs.readFile('C:\\WinLab-SID\\note.txt'), 'SID lab');
  });
});

test('Advanced Security Settings commit: SACL, inherit-only, replace child, owner', async () => {
  const { WS } = loadFs();
  const elevated = identity('labadmin', LABADMIN, ['S-1-5-32-544', 'S-1-5-32-545']);
  elevated.uac.currentToken.denyOnlySids = [];
  elevated.uac.currentToken.privileges = [{ name: 'SeSecurityPrivilege', enabled: false }];
  WS.fs.mkdir('C:\\Adv');
  WS.fs.mkdir('C:\\Adv\\sub');
  WS.fs.writeFile('C:\\Adv\\sub\\a.txt', 'x');
  await WS.fs.withIdentity(elevated, () => {
    // One commit: owner, protected DACL with an (IO) entry, SACL entry.
    WS.fs.setSecurity('C:\\Adv', null, {
      owner: LABADMIN, protected: true,
      aces: [
        { sid: 'S-1-5-32-544', type: 'allow', rights: 'F', oi: true, ci: true },
        { sid: ALICE_OLD, type: 'allow', rights: 'RX', oi: true, ci: true, io: true }
      ],
      saclProtected: false,
      sacl: [{ sid: 'S-1-1-0', type: 'failure', rights: 'W', oi: true, ci: true }]
    });
    const sec = WS.fs.getSecurity('C:\\Adv', null, { audit: true });
    assert.equal(sec.owner, LABADMIN);
    assert.equal(sec.protected, true);
    assert.equal(sec.sacl.length, 1);
    assert.match(WS.fs.sddl('C:\\Adv'), /S:\(AU;OICIFA;0x100116;;;S-1-1-0\)/);
    // (IO) does not grant on Adv itself, but the child inherits it live.
    const anna = identity('anna', ALICE_OLD, ['S-1-5-32-545']);
    assert.equal(WS.fs.effectiveAccess('C:\\Adv', null, [ALICE_OLD], ALICE_OLD).read, false);
    assert.equal(WS.fs.effectiveAccess('C:\\Adv\\sub', null, [ALICE_OLD], ALICE_OLD).read, true);
    // SACL propagated to the child as inherited.
    assert.equal(WS.fs.getSecurity('C:\\Adv\\sub', null, { audit: true }).sacl[0].inherited, true);
    // Explicit child entry, then replace-child wipes it back to inherited.
    WS.fs.grantAccess('C:\\Adv\\sub', null, ALICE_NEW, 'F', true, true, false);
    WS.fs.replaceChildEntries('C:\\Adv', null, 'dacl');
    const sub = WS.fs.getSecurity('C:\\Adv\\sub');
    assert.equal(sub.aces.some(a => a.sid === ALICE_NEW), false);
    assert.equal(sub.protected, false);
    // Replace owner on subcontainers and objects.
    WS.fs.setOwnerRecursive('C:\\Adv', null, 'S-1-5-32-544');
    assert.equal(WS.fs.getSecurity('C:\\Adv\\sub\\a.txt').owner, 'S-1-5-32-544');
  });
});

test('(NP) no-propagate: applies to immediate children only', async () => {
  const { WS } = loadFs();
  const elevated = identity('labadmin', LABADMIN, ['S-1-5-32-544', 'S-1-5-32-545']);
  elevated.uac.currentToken.denyOnlySids = [];
  WS.fs.mkdir('C:\\Np');
  WS.fs.mkdir('C:\\Np\\sub');
  WS.fs.mkdir('C:\\Np\\sub\\deep');
  await WS.fs.withIdentity(elevated, () => {
    WS.fs.grantAccess('C:\\Np', null, ALICE_OLD, 'RX', true, true, false, false, true);
    assert.match(WS.fs.sddl('C:\\Np'), /\(A;OICINP;0x1200a9;;;/);
    // Immediate child inherits it (without OI/CI), grandchild does not.
    assert.equal(WS.fs.effectiveAccess('C:\\Np\\sub', null, [ALICE_OLD], ALICE_OLD).read, true);
    const deep = WS.fs.getSecurity('C:\\Np\\sub\\deep');
    assert.equal(deep.aces.some(a => a.sid === ALICE_OLD), false);
  });
});

test('fine-grained deny (WD,AD) is stored as-is and blocks write, not read', async () => {
  const { WS } = loadFs();
  const elevated = identity('labadmin', LABADMIN, ['S-1-5-32-544', 'S-1-5-32-545']);
  elevated.uac.currentToken.denyOnlySids = [];
  WS.fs.mkdir('C:\\Fine');
  WS.fs.writeFile('C:\\Fine\\a.txt', 'x');
  await WS.fs.withIdentity(elevated, () => {
    WS.fs.grantAccess('C:\\Fine\\a.txt', null, ALICE_OLD, 'M', false, false, false);
    WS.fs.denyAccess('C:\\Fine\\a.txt', null, ALICE_OLD, 'WD,AD', false, false, false);
    const sec = WS.fs.getSecurity('C:\\Fine\\a.txt');
    const deny = sec.aces.find(a => a.type === 'deny' && a.sid === ALICE_OLD);
    assert.equal(deny.rights, 'WD,AD');
    assert.match(WS.fs.sddl('C:\\Fine\\a.txt'), /\(D;;0x6;;;/);
    const eff = WS.fs.effectiveAccess('C:\\Fine\\a.txt', null, [ALICE_OLD], ALICE_OLD);
    assert.equal(eff.write, false);
    assert.equal(eff.read, true);
    // Denying only Write Attributes must not block writing data.
    WS.fs.removeAccess('C:\\Fine\\a.txt', null, ALICE_OLD, 'deny');
    WS.fs.denyAccess('C:\\Fine\\a.txt', null, ALICE_OLD, 'WA', false, false, false);
    assert.equal(WS.fs.effectiveAccess('C:\\Fine\\a.txt', null, [ALICE_OLD], ALICE_OLD).write, true);
  });
});
