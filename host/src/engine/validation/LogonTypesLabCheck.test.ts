import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_LOGON_TYPES_LAB } from '../../labs/presets/windows-logon-types';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

const M = 'S-1-5-21-111-222-333';
const ALICE = `${M}-1003`, BOB = `${M}-1004`, BATCH = `${M}-1005`, SVC = `${M}-1006`;
const entry = (action: string, detail: string | null, ok: boolean, extra = {}) => ({
  action, detail, ok, principalName: 'labadmin', principalSid: `${M}-1002`, ...extra
});
const ctx = (type: number, name: string, sid: string, id: string, extra = {}) => ({
  id: `logon-${type}-${name}`, state: 'Active', userName: name, userSid: sid,
  logonType: type, logonTypeName: String(type), targetLogonId: id,
  logonSid: 'S-1-5-5-0-1', desktop: [2, 9, 10].includes(type),
  sessionId: type === 10 ? 2 : type === 2 || type === 9 ? 1 : 0,
  tokenType: 'Primary', tokenSids: [sid, 'S-1-5-32-545'], denyOnlySids: [], ...extra
});
const ev = (record: number, id: number, type: string, name: string, extra = {}) => ({
  record, id, data: { TargetUserName: name, LogonType: type,
    AuthenticationPackageName: 'Negotiate', TargetLogonId: '0x0',
    Status: id === 4624 ? '0x0' : '0xC000006D', SubStatus: '0x0', ...extra }
});

const base = {
  audit: [
    entry('runas', 'alice', true, { targetName: 'alice', logonType: 2, tokenIssued: true }),
    entry('hostname', 'WS01', true, { principalName: 'alice', principalSid: ALICE }),
    entry('secpol', 'open', true),
    entry('get-scheduledtask', '\\WinLab\\BatchReport', true),
    entry('get-scheduledtaskinfo', '\\WinLab\\BatchReport', true),
    entry('get-ciminstance', "Win32_Service|Name='WinLabReport'", true),
    entry('whoami', '/user', true, { principalName: 'alice', principalSid: ALICE }),
    entry('whoami', '/logonid', true, { principalName: 'alice', principalSid: ALICE }),
    entry('get-winevent', '4624,4625', true, { eventIds: [4624, 4625],
      eventData: [{ LogonType: '2', TargetUserName: 'alice' }] }),
    entry('runas', 'alice', false, { targetName: 'alice', tokenIssued: false }),
    entry('smb-connect', 'Reports', true, { targetName: 'alice', logonType: 3 }),
    entry('get-smb-connection', 'Get-SmbConnection', true,
      { connections: [{ serverName: 'WS01', shareName: 'Reports', userName: 'WS01\\alice' }] }),
    entry('get-smb-session', 'Get-SmbSession', true, { sessions: [] }),
    entry('rdp-connect', 'alice', true, { targetName: 'alice', logonType: 10 }),
    entry('rdp-disconnect', 'alice', true, { targetName: 'alice' }),
    entry('rdp-reconnect', 'alice', true, { targetName: 'alice', logonType: 7 }),
    entry('query-user', 'quser', true,
      { sessions: [{ user: 'alice', sessionName: 'rdp-tcp#2', id: '2', state: 'Active' }] }),
    entry('batch-logon', 'BatchReport', true, { targetName: 'batchstudent', logonType: 4 }),
    entry('batch-logon', 'BatchReport', false, { targetName: 'batchstudent', logonType: 4, code: 'LogonTypeDenied' }),
    entry('batch-logon', 'BatchReport', true, { targetName: 'batchstudent', logonType: 4 }),
    entry('whoami', '/user', true, { principalName: 'labadmin', outboundUserName: 'alice' }),
    entry('netonly-share-access', 'Reports', true, { targetName: 'alice', logonType: 3 }),
    entry('smb-connect', 'Reports', false, { targetName: 'alice', code: 'INVALID_CREDENTIALS' }),
    entry('logon-inspector', 'open', true),
    entry('rdp-logoff', 'alice', true, { targetName: 'alice' }),
    entry('smb-close', 'Reports', true, {})
  ] as unknown[],
  rows: [0, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13]
    .map(type => ({ type, name: String(type), observed: [2, 3, 4, 5, 9, 10].includes(type) })),
  contexts: [
    ctx(2, 'alice', ALICE, '0x101'),
    ctx(3, 'alice', ALICE, '0x102'),
    ctx(10, 'alice', ALICE, '0x103'),
    ctx(4, 'batchstudent', BATCH, '0x104'),
    ctx(5, 'svcreport', SVC, '0x105'),
    ctx(9, 'labadmin', `${M}-1002`, '0x106', { outboundUserName: 'alice' }),
    ctx(9, 'labadmin', `${M}-1002`, '0x107', { outboundUserName: 'alice' })
  ],
  smbConnections: [] as unknown[],
  rdpSessions: [] as unknown[],
  desktop: { principalName: 'labadmin', principalSid: `${M}-1002` },
  users: [
    { name: 'labadmin', sid: `${M}-1002`, enabled: true },
    { name: 'alice', sid: ALICE, enabled: true },
    { name: 'bob', sid: BOB, enabled: true },
    { name: 'batchstudent', sid: BATCH, enabled: true },
    { name: 'svcreport', sid: SVC, enabled: true }
  ],
  groups: [
    { name: 'Administrators', sid: 'S-1-5-32-544', memberSids: [`${M}-1002`] },
    { name: 'Remote Desktop Users', sid: 'S-1-5-32-555', memberSids: [ALICE] }
  ],
  userRights: {
    SeInteractiveLogonRight: ['S-1-5-32-544', 'S-1-5-32-545'],
    SeNetworkLogonRight: ['S-1-5-32-544', 'S-1-5-32-545', 'S-1-1-0'],
    SeBatchLogonRight: ['S-1-5-32-544', BATCH],
    SeServiceLogonRight: ['S-1-5-80-0', SVC],
    SeRemoteInteractiveLogonRight: ['S-1-5-32-544', 'S-1-5-32-555'],
    SeDenyInteractiveLogonRight: [] as string[],
    SeDenyNetworkLogonRight: [] as string[],
    SeDenyBatchLogonRight: [] as string[],
    SeDenyServiceLogonRight: [] as string[],
    SeDenyRemoteInteractiveLogonRight: [] as string[]
  },
  events: [
    ev(1, 4624, '2', 'alice', { TargetLogonId: '0x101', TargetUserSid: ALICE }),
    ev(2, 4625, '2', 'alice', { SubStatus: '0xC000006A' }),
    ev(3, 4624, '3', 'alice', { TargetLogonId: '0x102', TargetUserSid: ALICE }),
    ev(4, 4624, '10', 'alice', { TargetLogonId: '0x103', TargetUserSid: ALICE }),
    ev(5, 4625, '10', 'bob', { Status: '0xC000015B' }),
    ev(6, 4624, '4', 'batchstudent', { TargetLogonId: '0x104' }),
    ev(7, 4625, '4', 'batchstudent', { Status: '0xC000015B' }),
    ev(8, 4624, '5', 'svcreport', { TargetLogonId: '0x105' }),
    ev(9, 4624, '9', 'labadmin', { TargetLogonId: '0x106', TargetOutboundUserName: 'alice' })
  ],
  rightsInf: `SeBatchLogonRight = *S-1-5-32-544,*${BATCH}\nSeDenyBatchLogonRight = *${BATCH}\n`,
  rightsInfPresent: false,
  batchLog: '12/31/2026 batchstudent\n',
  reportPresent: true,
  share: { name: 'Reports', path: 'C:\\WinLab-Logon\\Reports',
    access: [{ account: 'WS01\\alice', right: 'Read', type: 'Allow' }] },
  task: { principal: { userId: 'WS01\\batchstudent', logonType: 'Password',
      credentialRef: 'task:BatchReport' },
    state: 'Ready', lastTaskResult: 0, instances: [{ state: 'Completed', result: 0 }] },
  service: { name: 'WinLabReport', status: 'Stopped', startType: 'Manual', logon: 'WS01\\svcreport' }
};

async function run(mode: string, snap: unknown) {
  const lab = buildLabRecordFromSpec(WINDOWS_LOGON_TYPES_LAB);
  const world = new LabWorld({ id: 'logon-types-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation',
    osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.logonTypes', snap);
  const task = WINDOWS_LOGON_TYPES_LAB.tasks.find(t =>
    t.check.type === 'custom'
    && (t.check.parameters as { mode?: string }).mode === mode)!;
  return evaluateCheckRule(task.check, { lab, world, capabilities: ['local-sam'] });
}

describe('Lab 22 logon types checker', () => {
  it('passes every mode on the completed snapshot', async () => {
    // network/batch-service need the live connection/service states.
    const live = structuredClone(base);
    (live as { smbConnections: unknown[] }).smbConnections = [{
      state: 'Connected', shareName: 'Reports', userName: 'WS01\\alice',
      sessionId: '0x1001', targetLogonId: '0x102', numOpens: 1, reportRead: true }];
    (live as { service: { status: string } }).service.status = 'Running';
    (live as { rightsInfPresent: boolean }).rightsInfPresent = true;
    for (const mode of ['interactive', 'structured-events', 'network',
      'remote-interactive', 'batch-service', 'logon-rights',
      'new-credentials', 'concept-types', 'investigate']) {
      const result = await run(mode, live);
      expect(result.passed, `${mode}: ${JSON.stringify(result.items)}`).toBe(true);
    }
    const restored = await run('restore', base);
    expect(restored.passed, JSON.stringify(restored.items)).toBe(true);
  });

  it('rejects a fabricated 4625 LogonId and a bob remote session', async () => {
    const bad = structuredClone(base);
    (bad.events[1].data as Record<string, string>).TargetLogonId = '0x999';
    expect((await run('structured-events', bad)).passed).toBe(false);
    const bad2 = structuredClone(base);
    bad2.contexts.push(ctx(10, 'bob', BOB, '0x108'));
    expect((await run('remote-interactive', bad2)).passed).toBe(false);
  });

  it('rejects unrecovered deny and unclosed SMB/RDP on restore', async () => {
    const bad = structuredClone(base);
    bad.userRights.SeDenyBatchLogonRight = [BATCH];
    expect((await run('logon-rights', bad)).passed).toBe(false);
    const bad2 = structuredClone(base);
    (bad2 as { smbConnections: unknown[] }).smbConnections = [{
      state: 'Connected', shareName: 'Reports', userName: 'WS01\\alice',
      sessionId: '0x1001', targetLogonId: '0x102', numOpens: 1, reportRead: true }];
    (bad2 as { rdpSessions: unknown[] }).rdpSessions = [{
      state: 'Disconnected', userName: 'alice', sessionId: 2,
      sessionName: 'rdp-tcp#2', targetLogonId: '0x103' }];
    expect((await run('restore', bad2)).passed).toBe(false);
  });
});
