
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
const op = (action: string, name: string, sid: string, file: string,
  ok: boolean, policy: number, events: number[] = []) =>
  e(action, name, sid, `C:\\WinLab-Audit\\${file}`, { ok, policy, events });
const edit = (newSddl: string, oldSddl = 'O:BAG:BAD:P(A;;RD;;;)') =>
  e('security-edit', 'labadmin', ADMIN_USER, 'C:\\WinLab-Audit\\report.txt',
    { oldSddl, newSddl });
const audit = [
  op('read', 'alice', ALICE, 'report.txt', true, 0),
  op('write', 'alice', ALICE, 'report.txt', false, 0),
  edit(`O:BAG:BAD:P(A;;RD;;;${ALICE})S:(AU;SAFA;RDWDAD;;;${ALICE})`),
  e('get-acl-audit', 'labadmin', ADMIN_USER, 'C:\\WinLab-Audit\\report.txt',
    { isElevated: true, privileges: secPriv }),
  op('read', 'alice', ALICE, 'report.txt', true, 0),
  op('write', 'alice', ALICE, 'report.txt', false, 0),
  e('auditpol-set', 'labadmin', ADMIN_USER, 'File System',
    { isElevated: true, privileges: secPriv }),
  e('auditpol-get', 'labadmin', ADMIN_USER, 'File System'),
  op('read', 'alice', ALICE, 'report.txt', true, 3, [4663]),
  op('write', 'alice', ALICE, 'report.txt', false, 3, [4656]),
  op('read', 'alice', ALICE, 'quiet.txt', true, 3),
  e('get-winevent', 'labadmin', ADMIN_USER, '4656,4663'),
  e('inspector', 'labadmin', ADMIN_USER, 'open'),
  op('write', 'bob', BOB, 'report.txt', true, 3),
  edit(`O:BAG:BAD:P(A;;RD;;;${ALICE})S:(AU;SAFA;RDWDAD;;;${ALICE})(AU;SA;WDAD;;;${BOB})`),
  op('read', 'bob', BOB, 'report.txt', true, 3),
  op('write', 'bob', BOB, 'report.txt', true, 3, [4663]),
  edit(`O:BAG:BAD:P(A;;RD;;;${ALICE})S:(AU;FA;RDWDAD;;;${ALICE})(AU;SA;WDAD;;;${BOB})`),
  op('read', 'alice', ALICE, 'report.txt', true, 3),
  op('write', 'alice', ALICE, 'report.txt', false, 3, [4656]),
  e('whoami', 'alice', ALICE, '/priv'),
  e('get-acl', 'alice', ALICE, 'C:\\WinLab-Audit\\report.txt'),
  e('get-acl-audit', 'alice', ALICE, 'C:\\WinLab-Audit\\report.txt', { ok: false }),
  e('whoami', 'labadmin', ADMIN_USER, '/priv', { isElevated: true, privileges: secPriv }),
  e('sddl-parse', 'labadmin', ADMIN_USER,
    `O:BAG:BAD:P(A;;RD;;;${ALICE})S:(AU;FA;RDWDAD;;;${ALICE})(AU;SA;WDAD;;;${BOB})`),
  edit(`O:BAG:BAD:P(A;;RD;;;${ALICE})S:(AU;SA;WDAC;;;${ADMIN_USER})`),
  edit(`O:BAG:BAD:P(A;;RDRA;;;${ALICE})S:(AU;SA;WDAC;;;${ADMIN_USER})`),
  e('get-winevent', 'labadmin', ADMIN_USER, '4670'),
  op('read', 'alice', ALICE, 'practice.txt', true, 3, [4663]),
  op('write', 'alice', ALICE, 'practice.txt', false, 3, [4656]),
  op('write', 'bob', BOB, 'practice.txt', true, 3, [4663]),
  e('get-winevent', 'labadmin', ADMIN_USER, '4656,4663,4670'),
  e('auditpol-set', 'labadmin', ADMIN_USER, 'File System',
    { isElevated: true, privileges: secPriv }),
  e('auditpol-get', 'labadmin', ADMIN_USER, 'File System'),
  op('read', 'alice', ALICE, 'report.txt', true, 0),
  op('write', 'bob', BOB, 'report.txt', true, 0)
];
const evt = (id: number, record: number, name: string, file: string,
  mask: string, extra = {}) => ({ id, record, message: file,
    data: { SubjectUserName: name, ObjectName: `C:\\WinLab-Audit\\${file}`,
      AccessMask: mask, ...extra } });
const snap = { audit, users, policy: 0,
  report: { aces: [
      { sid: ALICE, type: 'allow', rights: 'RD,RC' },
      { sid: BOB, type: 'allow', rights: 'RD,WD,AD,RC' }],
    sacl: [] as unknown[] },
  quiet: { aces: [], sacl: [] },
  practice: { aces: [], sacl: [] },
  events: [
    evt(4663, 101, 'alice', 'report.txt', '0x1'),
    evt(4656, 102, 'alice', 'report.txt', '0x2'),
    evt(4663, 103, 'bob', 'report.txt', '0x6'),
    evt(4670, 104, 'labadmin', 'report.txt', '0x40000',
      { OldSd: 'O:BAG:BAD:P(A;;RD)', NewSd: 'O:BAG:BAD:P(A;;RDRA)' }),
    evt(4663, 201, 'alice', 'practice.txt', '0x1'),
    evt(4656, 202, 'alice', 'practice.txt', '0x2'),
    evt(4663, 203, 'bob', 'practice.txt', '0x6')] };
const sam = { audit: [] };
const answerText = [
  'T7 bob SA success write, alice FA failure',
  'T9 alice-read=201 alice-fail=202 bob-write=203 quiet none'
].join('\n');

import { WINDOWS_SACL_LAB } from '../../labs/presets/windows-sacl';
async function checkMode(mode: string, snapshot: unknown = snap,
  answers: string | null = answerText, samAudit: unknown = sam) {
  const lab = buildLabRecordFromSpec(WINDOWS_SACL_LAB);
  const world = new LabWorld({ id: 'lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation',
    osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.sacl', snapshot);
  machine.setVolatile('lab.sam', samAudit);
  if (answers != null) machine.setExtensionState('os.fs', answersFs('lab17-answers.txt', answers));
  const t = WINDOWS_SACL_LAB.tasks.find(x =>
    x.check.type === 'custom' && (x.check.parameters as { mode?: string }).mode === mode);
  if (!t) throw new Error('no task for mode ' + mode);
  return evaluateCheckRule(t.check, { lab, world, capabilities: ['local-sam'] });
}
const MODES = ['allow-vs-record','audit-ace','policy','read-events','subject-bits','who-can-read','sddl','permission-change','investigate','restore'];

describe('Lab 17 SACL checks', () => {
  it('all modes pass; audit-ace judged historically after narrowing and restore', async () => {
    for (const mode of MODES) {
      const r = await checkMode(mode);
      expect(r.items.filter(i => !i.passed), mode).toEqual([]);
    }
  });
  it('investigate fails without the RecordId record', async () => {
    expect((await checkMode('investigate', snap, 'T9 quiet none')).passed).toBe(false);
  });
  it('restore fails when audit ACEs remain', async () => {
    const dirty = { ...snap, report: { ...snap.report,
      sacl: [{ sid: ALICE, type: 'failure', rights: 'RD,WD,AD' }] } };
    expect((await checkMode('restore', dirty)).passed).toBe(false);
  });
});
