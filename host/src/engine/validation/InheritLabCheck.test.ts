
import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';
registerBuiltinPlugins(hostPlugins);
const ALICE = 'S-1-5-21-111-222-333-1003';
const BOB = 'S-1-5-21-111-222-333-1004';
const ADMIN_USER = 'S-1-5-21-111-222-333-1002';
const READERS = 'S-1-5-21-111-222-333-1005';
const EDITORS = 'S-1-5-21-111-222-333-1006';
const OPERATORS = 'S-1-5-21-111-222-333-1007';
const ADMIN = 'S-1-5-32-544'; const SYSTEM = 'S-1-5-18'; const USERS = 'S-1-5-32-545';
const users = [{ name: 'alice', sid: ALICE }, { name: 'bob', sid: BOB },
  { name: 'labadmin', sid: ADMIN_USER }];
function answersFs(file: string, text: string) {
  return { drives: { C: { type: 'dir', name: '', children: { users: {
    type: 'dir', name: 'Users', children: { labadmin: {
      type: 'dir', name: 'labadmin', children: {
        [file]: { type: 'file', name: file, content: text } } } } } } } } };
}
const priv = (name: string, enabled = true, luid = 23, attributes = 3) =>
  ({ name, enabled, luid, attributes });
const e = (action: string, name: string, sid: string, detail: string,
  extra: Record<string, unknown> = {}) => ({
  action, detail, ok: true, principalName: name, principalSid: sid,
  tokenSids: [USERS, sid], denyOnlySids: [] as string[],
  integrityLevel: 'Medium', isElevated: false,
  authenticationId: { lowPart: 1001, highPart: 0 },
  privileges: [priv('SeChangeNotifyPrivilege')], ...extra });
const auth = (n: number) => ({ authenticationId: { lowPart: n, highPart: 0 } });


const B = 'c:\\winlab-inherit';
const secPriv = [priv('SeChangeNotifyPrivilege'), priv('SeSecurityPrivilege', true, 8, 3)];
const rd = (action: string, name: string, sid: string, path: string, ok = true) =>
  e(action, name, sid, path, { ok });
const audit = [
  rd('read', 'alice', ALICE, 'C:\\WinLab-Inherit\\Department\\Reports\\january.txt'),
  rd('get-acl', 'labadmin', ADMIN_USER, 'C:\\WinLab-Inherit\\Department\\Reports\\january.txt'),
  e('security-edit', 'labadmin', ADMIN_USER, 'C:\\WinLab-Inherit\\Department\\Reports',
    { oldSddl: 'O:BAG:BAD:AI', newSddl: `O:BAG:BAD:AI(A;;0x1301bf;;;${EDITORS})` }),
  rd('read', 'bob', BOB, 'C:\\WinLab-Inherit\\Department\\Reports\\january.txt', false),
  e('demo-order', 'labadmin', ADMIN_USER, 'explicit-allow-vs-inherited-deny'),
  rd('read', 'alice', ALICE, 'C:\\WinLab-Inherit\\Department\\PrivateConvert\\test.txt'),
  rd('read', 'alice', ALICE, 'C:\\WinLab-Inherit\\Department\\PrivateRemove\\test.txt', false),
  e('security-edit', 'labadmin', ADMIN_USER, 'C:\\WinLab-Inherit\\Department',
    { oldSddl: 'O:BAG:BAD:P', newSddl: `O:BAG:BAD:P(A;OICI;FRFX;;;${EDITORS})` }),
  rd('read', 'bob', BOB, 'C:\\WinLab-Inherit\\Department\\Reports\\january.txt'),
  rd('create', 'labadmin', ADMIN_USER, 'C:\\WinLab-Inherit\\Department\\Reports\\new.txt'),
  rd('create', 'labadmin', ADMIN_USER, 'C:\\WinLab-Inherit\\Department\\PrivateConvert\\new.txt'),
  rd('create', 'alice', ALICE, 'C:\\WinLab-Inherit\\DropBox\\alice.txt'),
  rd('create', 'bob', BOB, 'C:\\WinLab-Inherit\\DropBox\\bob.txt'),
  rd('read', 'alice', ALICE, 'C:\\WinLab-Inherit\\DropBox\\alice.txt'),
  rd('read', 'alice', ALICE, 'C:\\WinLab-Inherit\\DropBox\\bob.txt', false),
  rd('read', 'bob', BOB, 'C:\\WinLab-Inherit\\DropBox\\bob.txt'),
  rd('read', 'bob', BOB, 'C:\\WinLab-Inherit\\DropBox\\alice.txt', false),
  e('copy', 'labadmin', ADMIN_USER, 'C:\\WinLab-Inherit\\Source\\sample-copy.txt -> C:\\WinLab-Inherit\\Destination\\sample-copy.txt'),
  e('move', 'labadmin', ADMIN_USER, 'C:\\WinLab-Inherit\\Source\\sample-move.txt -> C:\\WinLab-Inherit\\Destination\\sample-move.txt', { sameVolume: true }),
  e('move', 'labadmin', ADMIN_USER, 'C:\\WinLab-Inherit\\Source\\sample-cross.txt -> D:\\Destination\\sample-cross.txt', { sameVolume: false }),
  rd('read', 'alice', ALICE, 'C:\\WinLab-Inherit\\Destination\\sample-copy.txt', false),
  rd('read', 'alice', ALICE, 'C:\\WinLab-Inherit\\Destination\\sample-move.txt'),
  rd('read', 'bob', BOB, 'C:\\WinLab-Inherit\\Destination\\sample-copy.txt'),
  rd('create', 'labadmin', ADMIN_USER, 'C:\\WinLab-Inherit\\AuditDemo\\child.txt'),
  e('get-acl-audit', 'labadmin', ADMIN_USER, 'C:\\WinLab-Inherit\\AuditDemo\\child.txt',
    { isElevated: true, privileges: secPriv }),
  rd('read', 'alice', ALICE, 'C:\\WinLab-Inherit\\AuditDemo\\child.txt'),
  rd('read', 'alice', ALICE, 'C:\\WinLab-Inherit\\CaseStudy\\Current\\report.txt'),
  rd('read', 'alice', ALICE, 'C:\\WinLab-Inherit\\CaseStudy\\Drop\\report.txt'),
  rd('read', 'alice', ALICE, 'C:\\WinLab-Inherit\\CaseStudy\\Legacy\\report.txt', false),
  rd('read', 'alice', ALICE, 'C:\\WinLab-Inherit\\CaseStudy\\Restricted\\report.txt', false),
  rd('get-acl', 'labadmin', ADMIN_USER, 'C:\\WinLab-Inherit\\CaseStudy\\Current'),
  rd('get-acl', 'labadmin', ADMIN_USER, 'C:\\WinLab-Inherit\\CaseStudy\\Legacy'),
  rd('get-acl', 'labadmin', ADMIN_USER, 'C:\\WinLab-Inherit\\CaseStudy\\Restricted'),
  rd('get-acl', 'labadmin', ADMIN_USER, 'C:\\WinLab-Inherit\\CaseStudy\\Drop'),
  e('auditpol-set', 'labadmin', ADMIN_USER, 'File System', { isElevated: true, privileges: secPriv }),
  e('auditpol-get', 'labadmin', ADMIN_USER, 'File System'),
  rd('read', 'alice', ALICE, 'C:\\WinLab-Inherit\\Department\\Reports\\january.txt'),
  rd('read', 'bob', BOB, 'C:\\WinLab-Inherit\\Department\\Reports\\january.txt', false)
];
const ace = (sid: string, rights: string, extra = {}) =>
  ({ sid, type: 'allow', rights, ...extra });
const rxInh = ace(READERS, 'RX', { inherited: true });
const matrix: Record<string, boolean[]> = {
  both: [true, true, true, true, true],
  folderonly: [false, false, true, false, true],
  fileonly: [false, true, false, true, false],
  childrenonly: [false, true, true, true, true],
  onelevel: [true, true, true, false, false] };
const spots = ['', '\\direct.txt', '\\sub', '\\sub\\deep.txt', '\\sub\\deep'];
const tree: Record<string, unknown> = {};
for (const [name, expected] of Object.entries(matrix)) {
  spots.forEach((spot, i) => {
    tree[`${B}\\flags\\${name}${spot}`] = { aces: expected[i] ? [rxInh] : [] };
  });
}
tree[`${B}\\flags\\fileonly\\sub`] = { aces: [
  ace(READERS, 'RX', { io: true, oi: true, inherited: true })] };
Object.assign(tree, {
  [`${B}\\department`]: { aces: [ace(READERS, 'RX', { oi: true, ci: true })] },
  [`${B}\\department\\reports`]: { aces: [rxInh] },
  [`${B}\\department\\reports\\january.txt`]: { aces: [rxInh] },
  [`${B}\\department\\privateconvert`]: { protected: true,
    aces: [ace(READERS, 'RX')] },
  [`${B}\\department\\privateremove`]: { protected: true, aces: [] },
  [`${B}\\department\\privateconvert\\new.txt`]: { aces: [] },
  [`${B}\\dropbox\\alice.txt`]: { owner: ALICE,
    aces: [ace(ALICE, 'M', { inherited: true })] },
  [`${B}\\dropbox\\bob.txt`]: { owner: BOB,
    aces: [ace(BOB, 'M', { inherited: true })] },
  [`${B}\\destination\\sample-copy.txt`]: { aces: [ace(EDITORS, 'RX', { inherited: true })] },
  [`${B}\\destination\\sample-move.txt`]: { aces: [ace(READERS, 'R')] },
  'd:\\destination\\sample-cross.txt': { aces: [ace(EDITORS, 'RX', { inherited: true })] },
  [`${B}\\auditdemo\\child.txt`]: { aces: [rxInh],
    sacl: [{ sid: READERS, type: 'success', rights: 'R', inherited: true }] },
  [`${B}\\auditparent\\daclchild`]: { protected: true, saclProtected: false,
    aces: [], sacl: [{ sid: EDITORS, type: 'success', rights: 'R', inherited: true }] },
  [`${B}\\auditparent\\saclchild`]: { protected: false, saclProtected: true,
    aces: [ace(EDITORS, 'RX', { inherited: true })], sacl: [] },
  [`${B}\\casestudy\\current\\report.txt`]: { aces: [rxInh] },
  [`${B}\\casestudy\\drop`]: { protected: true, aces: [ace(READERS, 'RX')] },
  [`${B}\\casestudy\\legacy`]: { protected: true, aces: [ace(EDITORS, 'RX')] },
  [`${B}\\casestudy\\legacy\\report.txt`]: { aces: [ace(EDITORS, 'RX', { inherited: true })] },
  [`${B}\\casestudy\\restricted`]: { protected: true, aces: [] }
});
const snap = { audit, users, tree, policy: 0,
  groups: [
    { name: 'WinLabReaders', sid: READERS, memberSids: [ALICE] },
    { name: 'WinLabEditors', sid: EDITORS, memberSids: [BOB] }],
  events: [{ id: 4663, level: 'Success', data: {
    SubjectUserName: 'alice',
    ObjectName: 'C:\\WinLab-Inherit\\AuditDemo\\child.txt' } }],
  demos: { order: { read: { granted: true },
    readWrite: { granted: false, remaining: 2 }, denyFirst: { granted: false } } } };
const sam = { audit: [] };
const answerText = [
  'T3 explicit ACEs evaluated before inherited ACEs',
  'T9 Current inherited, Legacy foreign rule, Restricted removed, Drop converted'
].join('\n');

import { WINDOWS_INHERITANCE_LAB } from '../../labs/presets/windows-inheritance';
async function checkMode(mode: string, snapshot: unknown = snap,
  answers: string | null = answerText, samAudit: unknown = sam) {
  const lab = buildLabRecordFromSpec(WINDOWS_INHERITANCE_LAB);
  const world = new LabWorld({ id: 'lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation',
    osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.inherit', snapshot);
  machine.setVolatile('lab.sam', samAudit);
  if (answers != null) machine.setExtensionState('os.fs', answersFs('lab18-answers.txt', answers));
  const t = WINDOWS_INHERITANCE_LAB.tasks.find(x =>
    x.check.type === 'custom' && (x.check.parameters as { mode?: string }).mode === mode);
  if (!t) throw new Error('no task for mode ' + mode);
  return evaluateCheckRule(t.check, { lab, world, capabilities: ['local-sam'] });
}
const MODES = ['source','flags','explicit-inherited','convert-remove','propagation','creator-owner','copy-move','dacl-sacl','investigate','restore'];

describe('Lab 18 inheritance checks', () => {
  it('all modes pass; explicit-inherited/propagation judged historically after restore', async () => {
    for (const mode of MODES) {
      const r = await checkMode(mode);
      expect(r.items.filter(i => !i.passed), mode).toEqual([]);
    }
  });
  it('restore fails when editors rules remain', async () => {
    const dirty = { ...snap, tree: { ...snap.tree,
      'c:\\winlab-inherit\\department': { aces: [
        { sid: READERS, type: 'allow', rights: 'RX', oi: true, ci: true },
        { sid: EDITORS, type: 'allow', rights: 'RX', oi: true, ci: true }] } } };
    expect((await checkMode('restore', dirty)).passed).toBe(false);
  });
});
