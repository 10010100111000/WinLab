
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

const secPriv = [priv('SeChangeNotifyPrivilege'), priv('SeSecurityPrivilege', true, 8, 3)];
const audit = [
  e('read', 'alice', ALICE, 'C:\\WinLab-SD\\report.txt'),
  e('read', 'bob', BOB, 'C:\\WinLab-SD\\report.txt', { ok: false }),
  e('get-acl', 'labadmin', ADMIN_USER, 'C:\\WinLab-SD\\report.txt'),
  e('inspector', 'labadmin', ADMIN_USER, 'open'),
  e('read', 'alice', ALICE, 'C:\\WinLab-SD\\owner-test.txt', { ok: false }),
  e('get-acl', 'alice', ALICE, 'C:\\WinLab-SD\\owner-test.txt'),
  e('write', 'alice', ALICE, 'C:\\WinLab-SD\\report.txt', { ok: false }),
  e('virtual-demo', 'labadmin', ADMIN_USER, 'demo'),
  e('read', 'alice', ALICE, 'C:\\WinLab-SD\\audit.txt'),
  e('read', 'bob', BOB, 'C:\\WinLab-SD\\audit.txt', { ok: false }),
  e('get-acl-audit', 'alice', ALICE, 'C:\\WinLab-SD\\audit.txt', { ok: false }),
  e('get-acl-audit', 'labadmin', ADMIN_USER, 'C:\\WinLab-SD\\audit.txt',
    { isElevated: true, privileges: secPriv }),
  e('get-winevent', 'labadmin', ADMIN_USER, '4663'),
  e('sddl-parse', 'labadmin', ADMIN_USER, 'O:BAG:SYD:P(A;;FA;;;SY)(A;;FR;;;BU)'),
  e('security-edit', 'labadmin', ADMIN_USER, 'C:\\WinLab-SD\\inherit-test.txt',
    { oldSddl: 'O:BAG:BAD:AI(A;;FA;;;SY)', newSddl: 'O:BAG:BAD:P(A;;FA;;;SY)' }),
  e('read', 'alice', ALICE, 'C:\\WinLab-SD\\inherit-test.txt'),
  e('binary-form', 'labadmin', ADMIN_USER, '20'),
  e('read', 'alice', ALICE, 'C:\\WinLab-SD\\private.txt', { ok: false }),
  e('get-acl-registry', 'labadmin', ADMIN_USER, 'HKLM\\SOFTWARE'),
  e('sdshow', 'labadmin', ADMIN_USER, 'WinLabDemo')
];
const fileSec = (aces: unknown[], extra = {}) => ({ owner: ADMIN_USER, group: ADMIN, aces, sacl: [], ...extra });
const snap = { audit, users,
  groups: [{ name: 'WinLabReaders', sid: READERS, memberSids: [ALICE] }],
  report: fileSec([{ sid: SYSTEM, type: 'allow', rights: 'F' },
    { sid: ADMIN, type: 'allow', rights: 'F' },
    { sid: READERS, type: 'allow', rights: 'R' }]),
  auditFile: fileSec([{ sid: SYSTEM, type: 'allow', rights: 'F' },
    { sid: READERS, type: 'allow', rights: 'R' }],
    { sacl: [{ sid: READERS, type: 'success', rights: 'R' }] }),
  ownerTest: { owner: ALICE, group: USERS, aces: [
    { sid: SYSTEM, type: 'allow', rights: 'F' }], sacl: [] },
  inheritTest: { owner: ADMIN_USER, protected: true, aces: [
    { sid: ADMIN, type: 'allow', rights: 'F', inherited: false },
    { sid: READERS, type: 'allow', rights: 'R', inherited: false }], sacl: [] },
  events: [{ id: 4663, message: 'ObjectName C:\\WinLab-SD\\audit.txt' }],
  demos: {
    virtual: { subject: BOB, objects: [
      { name: 'absent-dacl', daclPresent: false, daclPointer: 'absent', aceCount: null, readAllowed: true },
      { name: 'null-dacl', daclPresent: true, daclPointer: 'null', aceCount: null, readAllowed: true },
      { name: 'empty-dacl', daclPresent: true, daclPointer: 'present', aceCount: 0, readAllowed: false }] },
    sddl: { owner: ADMIN, group: SYSTEM, controlFlags: 0x9004, aceCount: 2, invalidRejected: true },
    binary: { length: 76, revision: 1, controlFlags: 0x8000,
      offsets: { owner: 20, group: 36, sacl: 0, dacl: 52 },
      owner: ADMIN, group: SYSTEM, daclAceCount: 2 } } };
const sam = { audit: [] };
const answerText = [
  'T3 owner implicit READ_CONTROL and WRITE_DAC, no data right',
  'T4 FILE_READ_DATA 0x1 granted, append 0x2 denied',
  'T5 NULL DACL grants, empty DACL denies',
  'T7 BA=S-1-5-32-544 SY=S-1-5-18',
  'T10 report readable, private denied, owner-test owner no data; HKLM registry, WinLabDemo service'
].join('\n');

import { WINDOWS_SECURITY_DESCRIPTOR_LAB } from '../../labs/presets/windows-security-descriptor';
async function checkMode(mode: string, snapshot: unknown = snap,
  answers: string | null = answerText, samAudit: unknown = sam) {
  const lab = buildLabRecordFromSpec(WINDOWS_SECURITY_DESCRIPTOR_LAB);
  const world = new LabWorld({ id: 'lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation',
    osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.sd', snapshot);
  machine.setVolatile('lab.sam', samAudit);
  if (answers != null) machine.setExtensionState('os.fs', answersFs('lab15-answers.txt', answers));
  const t = WINDOWS_SECURITY_DESCRIPTOR_LAB.tasks.find(x =>
    x.check.type === 'custom' && (x.check.parameters as { mode?: string }).mode === mode);
  if (!t) throw new Error('no task for mode ' + mode);
  return evaluateCheckRule(t.check, { lab, world, capabilities: ['local-sam'] });
}
const MODES = ['identity','gui-sd','owner','mask','three-states','sacl','sddl','control','binary','review'];

describe('Lab 15 security descriptor checks', () => {
  it('all modes pass on real-operation evidence', async () => {
    for (const mode of MODES) {
      const r = await checkMode(mode);
      expect(r.items.filter(i => !i.passed), mode).toEqual([]);
    }
  });
  it('sacl judges SeSecurityPrivilege, not elevation alone', async () => {
    const proxy = { ...snap, audit: snap.audit.map(a =>
      a.action === 'get-acl-audit' && a.ok
        ? { ...a, privileges: [priv('SeChangeNotifyPrivilege')] } : a) };
    expect((await checkMode('sacl', proxy)).passed).toBe(false);
  });
  it('review needs its investigation record', async () => {
    expect((await checkMode('review', snap, null)).passed).toBe(false);
  });
});
