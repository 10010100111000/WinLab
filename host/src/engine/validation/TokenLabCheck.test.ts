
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
const ADMIN = 'S-1-5-32-544'; const SYSTEM = 'S-1-5-18'; const USERS = 'S-1-5-32-545';
const users = [{ name: 'alice', sid: ALICE }, { name: 'bob', sid: BOB },
  { name: 'labadmin', sid: ADMIN_USER }];
function answersFs(file: string, text: string) {
  return { drives: { C: { type: 'dir', name: '', children: { users: {
    type: 'dir', name: 'Users', children: { labadmin: {
      type: 'dir', name: 'labadmin', children: {
        [file]: { type: 'file', name: file, content: text } } } } } } } } };
}

import { WINDOWS_TOKEN_LAB } from '../../labs/presets/windows-token';
const e = (action: string, name: string, sid: string, detail: string,
  extra: Record<string, unknown> = {}) => ({
  action, detail, ok: true, principalName: name, principalSid: sid,
  tokenSids: [USERS, sid], denyOnlySids: [] as string[],
  integrityLevel: 'Medium', isElevated: false, elevationType: 'Default',
  tokenId: 'token-1', ownerSid: sid, primaryGroupSid: USERS,
  defaultDacl: [{ sid: SYSTEM, rights: 'F' }, { sid, rights: 'F' }],
  logonSid: 'S-1-5-5-0-1001', authenticationId: { lowPart: 1001, highPart: 0 },
  privileges: [{ name: 'SeChangeNotifyPrivilege', enabled: true }], ...extra });
const who = (name: string, sid: string, detail: string, extra = {}) =>
  e('whoami', name, sid, detail, extra);
const read = (name: string, sid: string, ok: boolean, extra = {}) =>
  e('read', name, sid, 'C:\\WinLab-Token\\report.txt', { ok, ...extra });
const auth = (n: number) => ({ authenticationId: { lowPart: n, highPart: 0 },
  logonSid: `S-1-5-5-0-${n}` });
const filtered = { denyOnlySids: [ADMIN], tokenSids: [ADMIN, USERS, ADMIN_USER] };
const elevated = { isElevated: true, integrityLevel: 'High', elevationType: 'Full',
  tokenSids: [ADMIN, USERS, ADMIN_USER],
  privileges: [{ name: 'SeChangeNotifyPrivilege', enabled: true },
    { name: 'SeDebugPrivilege', enabled: false }] };
const audit = [
  who('alice', ALICE, '(none)'), who('alice', ALICE, '/user'),
  who('alice', ALICE, '/groups'), who('alice', ALICE, '/priv'),
  who('alice', ALICE, '(none)'), who('alice', ALICE, '/all'),
  e('windows-identity', 'alice', ALICE, ''),
  e('token-inspector', 'alice', ALICE, 'open'),
  read('alice', ALICE, false, auth(1001)),
  who('alice', ALICE, '/groups', { ...auth(1002), tokenSids: [USERS, READERS, ALICE] }),
  read('alice', ALICE, true, { ...auth(1002), tokenSids: [USERS, READERS, ALICE] }),
  read('bob', BOB, false, auth(1003)),
  read('alice', ALICE, true, { ...auth(1002), tokenSids: [USERS, READERS, ALICE] }),
  read('alice', ALICE, false, auth(1004)),
  who('labadmin', ADMIN_USER, '/user', filtered),
  who('labadmin', ADMIN_USER, '/groups', filtered),
  who('labadmin', ADMIN_USER, '/priv', filtered),
  read('labadmin', ADMIN_USER, false, filtered),
  who('labadmin', ADMIN_USER, '/user', elevated),
  who('labadmin', ADMIN_USER, '/groups', elevated),
  who('labadmin', ADMIN_USER, '/priv', elevated),
  read('labadmin', ADMIN_USER, true, elevated),
  e('adjust-privilege', 'labadmin', ADMIN_USER, 'SeChangeNotifyPrivilege=disable'),
  e('adjust-privilege', 'labadmin', ADMIN_USER, 'SeChangeNotifyPrivilege=enable'),
  e('adjust-privilege', 'labadmin', ADMIN_USER, 'SeDebugPrivilege ERROR_NOT_ALL_ASSIGNED(1300)', { ok: false }),
  e('start-process', 'alice', ALICE, 'cmd.exe', auth(1002)),
  who('alice', ALICE, '/all', auth(1002)),
  who('bob', BOB, '/user', auth(1003)),
  e('impersonation-demo', 'alice', ALICE, 'demo'),
  who('alice', ALICE, '/logonid', auth(1001)),
  who('alice', ALICE, '/logonid', auth(1002)),
  who('bob', BOB, '/logonid', auth(1003)),
  who('labadmin', ADMIN_USER, '/logonid', auth(1005)),
  e('query-session', 'alice', ALICE, ''),
  e('create', 'labadmin', ADMIN_USER, 'C:\\Users\\labadmin\\AppData\\Local\\Temp\\WinLab-token-demo.txt'),
  e('get-acl', 'labadmin', ADMIN_USER, 'C:\\Users\\labadmin\\AppData\\Local\\Temp\\WinLab-token-demo.txt'),
  e('delete', 'labadmin', ADMIN_USER, 'C:\\Users\\labadmin\\AppData\\Local\\Temp\\WinLab-token-demo.txt')
];
const snap = { audit, users,
  groups: [{ name: 'WinLabReaders', sid: READERS, members: [] as string[] }],
  report: { owner: ADMIN, aces: [
    { sid: SYSTEM, type: 'allow', rights: 'F' },
    { sid: ADMIN, type: 'allow', rights: 'F' },
    { sid: READERS, type: 'allow', rights: 'RX' }] },
  clientReport: { aces: [
    { sid: SYSTEM, type: 'allow', rights: 'F' },
    { sid: ADMIN, type: 'allow', rights: 'F' },
    { sid: BOB, type: 'allow', rights: 'R' }] },
  impersonation: { processUser: 'alice', threadARead: true, threadBRead: false,
    afterRevertRead: false, identificationRefused: true },
  demoFilePresent: false };
const sam = { audit: [
  { action: 'sam-group.add-member', detail: 'WinLabReaders', groupName: 'WinLabReaders', ok: true },
  { action: 'sam-group.remove-member', detail: 'WinLabReaders', groupName: 'WinLabReaders', ok: true }] };
const answerText = [
  `T1 alice SID=${ALICE} integrity=Medium`,
  'T7 thread A as bob read ok; Identification refused',
  'T8 same SessionId, different AuthenticationId per logon',
  `T10 alice=${ALICE} Medium; labadmin=${ADMIN_USER} Medium deny-only / High elevated`
].join('\n');
async function checkMode(mode: string, snapshot: unknown = snap,
  answers: string | null = answerText) {
  const lab = buildLabRecordFromSpec(WINDOWS_TOKEN_LAB);
  const world = new LabWorld({ id: 'token-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation',
    osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.token', snapshot);
  machine.setVolatile('lab.sam', sam);
  if (answers != null) machine.setExtensionState('os.fs', answersFs('lab13-answers.txt', answers));
  const t = WINDOWS_TOKEN_LAB.tasks.find(x =>
    x.check.type === 'custom' && (x.check.parameters as { mode?: string }).mode === mode);
  if (!t) throw new Error('no task for mode ' + mode);
  return evaluateCheckRule(t.check, { lab, world, capabilities: ['local-sam'] });
}
describe('Lab 13 access token checks', () => {
  it('all modes pass on the full evidence sequence', async () => {
    for (const mode of ['identity', 'structure', 'group-token', 'deny-only',
      'privileges', 'primary', 'impersonation', 'sessions', 'default-dacl', 'review']) {
      const r = await checkMode(mode);
      expect(r.items.filter(i => !i.passed), mode).toEqual([]);
      expect(r.passed, mode).toBe(true);
    }
  });
  it('group-token fails when the "fresh" logon is the same AuthenticationId', async () => {
    const bypass = { ...snap, audit: audit.map(a =>
      a.action === 'read' && a.principalName === 'alice'
        ? { ...a, ...auth(1001) } : a) };
    expect((await checkMode('group-token', bypass)).passed).toBe(false);
  });
  it('review does not auto-pass from earlier evidence without its record', async () => {
    expect((await checkMode('review', snap, null)).passed).toBe(false);
    expect((await checkMode('identity', snap, null)).passed).toBe(false);
  });
});
