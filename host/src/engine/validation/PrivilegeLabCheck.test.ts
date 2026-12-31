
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

const tz = priv('SeTimeZonePrivilege', true, 22, 3);
const audit = [
  e('whoami', 'alice', ALICE, '/user', auth(2001)),
  e('whoami', 'alice', ALICE, '/priv', auth(2001)),
  e('get-acl', 'alice', ALICE, 'C:\\WinLab-Privileges\\readme.txt'),
  e('read', 'alice', ALICE, 'C:\\WinLab-Privileges\\readme.txt'),
  e('secedit-export', 'labadmin', ADMIN_USER, 'rights.inf', { isElevated: true }),
  e('select-string', 'labadmin', ADMIN_USER, 'C:\\WinLab-Privileges\\rights.inf|^SeTimeZonePrivilege'),
  e('user-rights-change', 'labadmin', ADMIN_USER,
    JSON.stringify({ SeTimeZonePrivilege: ['*' + ADMIN, '*S-1-5-19', '*' + OPERATORS] })),
  e('whoami', 'alice', ALICE, '/priv', auth(2001)),
  e('whoami', 'alice', ALICE, '/priv', { ...auth(2002),
    privileges: [priv('SeChangeNotifyPrivilege'), tz] }),
  e('user-rights-change', 'labadmin', ADMIN_USER,
    JSON.stringify({ SeTimeZonePrivilege: ['*' + ADMIN, '*S-1-5-19'] })),
  e('whoami', 'alice', ALICE, '/priv', { ...auth(2002),
    privileges: [priv('SeChangeNotifyPrivilege'), tz] }),
  e('whoami', 'alice', ALICE, '/priv', auth(2003)),
  e('privilege-inspector', 'labadmin', ADMIN_USER, 'open'),
  e('whoami', 'labadmin', ADMIN_USER, '/priv', { denyOnlySids: [ADMIN] }),
  e('whoami', 'labadmin', ADMIN_USER, '/priv', { isElevated: true, integrityLevel: 'High',
    privileges: [priv('SeChangeNotifyPrivilege'),
      priv('SeDebugPrivilege', false, 20, 0),
      priv('SeLoadDriverPrivilege', false, 10, 0),
      priv('SeTakeOwnershipPrivilege', false, 9, 0)] }),
  e('adjust-demo', 'labadmin', ADMIN_USER, 'demo', { isElevated: true }),
  e('list', 'alice', ALICE, 'C:\\WinLab-Privileges\\Traverse', { ok: false }),
  e('read', 'alice', ALICE, 'C:\\WinLab-Privileges\\Traverse\\Known\\note.txt'),
  e('traverse-demo', 'alice', ALICE, 'demo'),
  e('whoami', 'bob', BOB, '/priv', { privileges: [
    priv('SeChangeNotifyPrivilege'),
    priv('SeBackupPrivilege', false, 17, 0),
    priv('SeRestorePrivilege', false, 18, 0)] }),
  e('read', 'bob', BOB, 'C:\\WinLab-Privileges\\BackupDemo.txt', { ok: false }),
  e('backup-demo', 'bob', BOB, 'demo'),
  e('service-contexts', 'labadmin', ADMIN_USER, 'demo'),
  e('whoami', 'alice', ALICE, '/groups'),
  e('whoami', 'labadmin', ADMIN_USER, '/groups'),
  e('delete', 'labadmin', ADMIN_USER, 'C:\\WinLab-Privileges\\rights.inf')
];
const snap = { audit, users,
  groups: [
    { name: 'WinLabOperators', sid: OPERATORS, members: ['alice'], memberSids: [ALICE] },
    { name: 'Backup Operators', sid: 'S-1-5-32-551', members: [] as string[], memberSids: [] as string[] }],
  userRights: { SeTimeZonePrivilege: [ADMIN, 'S-1-5-19'] },
  readme: { aces: [{ sid: USERS, type: 'allow', rights: 'RX' }] },
  traverse: { aces: [{ sid: ADMIN, type: 'allow', rights: 'F' }] },
  note: { aces: [{ sid: USERS, type: 'allow', rights: 'R' }] },
  backupDemo: { aces: [{ sid: ADMIN, type: 'allow', rights: 'F' },
    { sid: SYSTEM, type: 'allow', rights: 'F' }] },
  rightsInfPresent: false, rightsInfHasTimeZone: false,
  demos: {
    adjust: { held: 'SeChangeNotifyPrivilege', absent: 'SeDebugPrivilege',
      mixedPartial: true, handleDenied: true, removedIrreversible: true },
    traverse: { listEnabled: false, readEnabled: true, readDisabled: false, readRestored: true },
    backup: { held: true, normalDisabled: false, backupDisabled: false,
      normalEnabled: false, backupEnabled: true, restoreNormal: false, restoreIntent: true },
    services: { contexts: [
      { name: 'Local Service', privileges: ['SeImpersonatePrivilege'] },
      { name: 'Network Service', privileges: ['SeImpersonatePrivilege'] }] } } };
const sam = { audit: [
  { action: 'sam-group.add-member', detail: 'Backup Operators', groupName: 'Backup Operators', ok: true },
  { action: 'sam-group.remove-member', detail: 'Backup Operators', groupName: 'Backup Operators', ok: true }] };
const answerText = [
  'T2 SeNetworkLogonRight is a logon right, absent from whoami /priv',
  'T5 absent privilege: ERROR_NOT_ALL_ASSIGNED 1300, not added',
  'T8 SeImpersonatePrivilege in service contexts; verify reachable interface',
  `T9 alice=${ALICE} Medium; labadmin=${ADMIN_USER} Medium deny-only / High SeDebugPrivilege`
].join('\n');

import { WINDOWS_PRIVILEGES_LAB } from '../../labs/presets/windows-privileges';
async function checkMode(mode: string, snapshot: unknown = snap,
  answers: string | null = answerText, samAudit: unknown = sam) {
  const lab = buildLabRecordFromSpec(WINDOWS_PRIVILEGES_LAB);
  const world = new LabWorld({ id: 'lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation',
    osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.privileges', snapshot);
  machine.setVolatile('lab.sam', samAudit);
  if (answers != null) machine.setExtensionState('os.fs', answersFs('lab14-answers.txt', answers));
  const t = WINDOWS_PRIVILEGES_LAB.tasks.find(x =>
    x.check.type === 'custom' && (x.check.parameters as { mode?: string }).mode === mode);
  if (!t) throw new Error('no task for mode ' + mode);
  return evaluateCheckRule(t.check, { lab, world, capabilities: ['local-sam'] });
}
const MODES = ['distinction','rights-source','policy-token','luid-state','adjust','traverse','backup','sensitive','review','restore'];

describe('Lab 14 privilege checks', () => {
  it('all modes pass; rights-source survives rights.inf deletion, backup survives bob removal', async () => {
    // Final state already has rights.inf deleted and bob removed.
    for (const mode of MODES) {
      const r = await checkMode(mode);
      expect(r.items.filter(i => !i.passed), mode).toEqual([]);
    }
  });
  it('policy-token fails without a fresh logon after revocation', async () => {
    const noFresh = { ...snap, audit: snap.audit.filter((a, i) =>
      !(a.action === 'whoami' && a.principalName === 'alice'
        && a.authenticationId.lowPart === 2003)) };
    expect((await checkMode('policy-token', noFresh)).passed).toBe(false);
  });
  it('review needs its own record', async () => {
    expect((await checkMode('review', snap, null)).passed).toBe(false);
  });
});
