import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_LOGON_AUDIT_LAB } from '../../labs/presets/windows-logon-audit';
import { LabWorld } from '../world/LabWorld';
import { checkLogonAuditLab } from './LogonAuditLabCheck';
import { LOGON_AUDIT_SUBCATEGORIES } from './logon-audit-events';

const M = 'S-1-5-21-111-222-333';
const ALICE = `${M}-1003`, ADMIN = `${M}-1002`;
let record = 0;
const ev = (id: number, data: Record<string, string>, computer = 'SERVER01') => ({
  record: ++record, id, level: id === 4625 ? 'Audit Failure' : 'Audit Success',
  source: 'Microsoft-Windows-Security-Auditing',
  time: `2027-01-02T0${Math.min(9, Math.floor(record / 10))}:${String(record % 60).padStart(2, '0')}:00.000Z`,
  message: '', task: 'Logon', computer, data
});
const logon = (user: string, sid: string, type: number, logonId: string,
  extra: Record<string, string> = {}) => ev(4624, {
  SubjectUserSid: 'S-1-5-18', SubjectUserName: 'SERVER01$',
  SubjectDomainName: 'WORKGROUP', SubjectLogonId: '0x3e7',
  TargetUserSid: sid, TargetUserName: user, TargetDomainName: 'SERVER01',
  TargetLogonId: logonId, LogonType: String(type),
  LogonProcessName: type === 3 ? 'NtLmSsp' : 'User32',
  AuthenticationPackageName: type === 3 ? 'NTLM' : 'Negotiate',
  WorkstationName: type >= 3 ? 'WS01' : 'SERVER01',
  IpAddress: type >= 3 ? '192.168.50.20' : '-', Status: '0x0', SubStatus: '0x0',
  ...extra
});
const failed = (user: string, type: number, subStatus: string,
  extra: Record<string, string> = {}) => ev(4625, {
  SubjectUserSid: 'S-1-5-18', SubjectUserName: 'SERVER01$',
  SubjectDomainName: 'WORKGROUP', SubjectLogonId: '0x3e7',
  TargetUserSid: 'S-1-0-0', TargetUserName: user, TargetDomainName: 'SERVER01',
  TargetLogonId: '0x0', LogonType: String(type),
  LogonProcessName: 'seclogon', AuthenticationPackageName: 'Negotiate',
  WorkstationName: type === 3 ? 'WS01' : 'SERVER01',
  IpAddress: type === 3 ? '192.168.50.20' : '-',
  Status: '0xc000006d', SubStatus: subStatus, ...extra
});

/** The full event sequence a completed run produces, in record order. */
function completedEvents() {
  record = 0;
  return [
    logon('alice', ALICE, 2, '0x101'),                       // Task 1 desktop
    failed('alice', 2, '0xC000006A'),                        // Task 3 wrong pw
    failed('carol', 2, '0xC0000072'),                        // Task 3 disabled
    logon('alice', ALICE, 2, '0x102',                        // Task 3 runas retry
      { SubjectUserName: 'labadmin', SubjectLogonId: '0x100' }),
    logon('alice', ALICE, 3, '0x103'),                       // Task 4 SMB
    logon('alice', ALICE, 10, '0x104'),                      // Task 4 RDP
    logon('labadmin', ADMIN, 2, '0x105'),                    // Task 5 admin
    ev(4672, { SubjectUserSid: ADMIN, SubjectUserName: 'labadmin',
      SubjectDomainName: 'SERVER01', SubjectLogonId: '0x105',
      PrivilegeList: 'SeSecurityPrivilege\nSeBackupPrivilege\nSeRestorePrivilege' }),
    ev(4779, { TargetUserName: 'alice', TargetDomainName: 'SERVER01',
      TargetLogonId: '0x104', SessionName: 'RDP-Tcp#2',
      ClientName: 'WS01', ClientAddress: '192.168.50.20' }),
    ev(4778, { TargetUserName: 'alice', TargetDomainName: 'SERVER01',
      TargetLogonId: '0x104', SessionName: 'RDP-Tcp#2',
      ClientName: 'WS01', ClientAddress: '192.168.50.20' }),
    ev(4647, { TargetUserSid: ALICE, TargetUserName: 'alice',
      TargetDomainName: 'SERVER01', TargetLogonId: '0x104' }),
    ev(4634, { TargetUserSid: ALICE, TargetUserName: 'alice',
      TargetDomainName: 'SERVER01', TargetLogonId: '0x104', LogonType: '10' }),
    ev(4648, { SubjectUserSid: ADMIN, SubjectUserName: 'labadmin',
      SubjectDomainName: 'SERVER01', SubjectLogonId: '0x105',
      TargetUserName: 'alice', TargetDomainName: 'SERVER01',
      TargetServerName: 'localhost',
      ProcessId: '0x1234', ProcessName: 'C:\\Windows\\System32\\runas.exe' }),
    logon('labadmin', ADMIN, 9, '0x106',                     // Task 6 netonly
      { TargetOutboundUserName: 'alice', TargetOutboundDomainName: 'SERVER01',
        SubjectUserName: 'labadmin', SubjectLogonId: '0x105' }),
    ev(4776, { PackageName: 'MICROSOFT_AUTHENTICATION_PACKAGE_V1_0',
      TargetUserName: 'alice', Workstation: 'WS01', Status: '0x0' }),
    ev(4776, { PackageName: 'MICROSOFT_AUTHENTICATION_PACKAGE_V1_0',
      TargetUserName: 'bob', Workstation: 'WS01', Status: '0xC000006A' }),
    failed('bob', 3, '0xC000006A'),                          // Task 7 SMB fail
    logon('alice', ALICE, 10, '0x107'),                      // Task 9 RDP again
    ev(4779, { TargetUserName: 'alice', TargetDomainName: 'SERVER01',
      TargetLogonId: '0x107', SessionName: 'RDP-Tcp#3',
      ClientName: 'WS01', ClientAddress: '192.168.50.20' })
  ];
}
const query = (action: string, detail: string, principalName: string) => ({
  action, detail, ok: true, principalName, principalSid: ADMIN,
  at: '2027-01-02T09:00:00.000Z'
});
const serverQuery = [
  query('hostname', 'SERVER01', 'alice'),
  query('whoami', '', 'alice'),
  query('whoami', '/user', 'alice'),
  query('whoami', '/logonid', 'alice'),
  query('get-winevent', 'Security|Microsoft-Windows-Security-Auditing|4624,4625', 'labadmin'),
  query('get-winevent', 'Security||4625', 'labadmin'),
  query('get-winevent', 'Security||4624,4672,4634,4647', 'labadmin'),
  query('get-winevent', 'Security||4776', 'labadmin'),
  query('whoami', '', 'labadmin'),
  query('wevtutil', 'qe Security 4624,4625', 'labadmin'),
  query('get-winevent', "Security|FilterXPath TargetUserName='Alice'|4624", 'labadmin')
];
const clientQuery = [
  query('net-use', '\\\\SERVER01\\Reports SERVER01\\alice', 'labadmin'),
  query('net-use-delete', '\\\\SERVER01\\Reports', 'labadmin')
];
const investigation = [
  'Bob type 3 failed logon from 192.168.50.20, SubStatus 0xc000006a.',
  'Alice network logon type 3 from 192.168.50.20, Logon ID 0x103.',
  'Alice remote interactive Logon ID 0x107, 4779 disconnect; no 4634, not logged off.',
  'LabAdmin 4672 SubjectLogonId matches the 4624 TargetLogonId 0x105.',
  '4624 alone does not prove a Reports file was read; need 5140/5145 and SACL object-access evidence.'
].join('\n');

interface Fixture {
  events?: unknown[];
  auditSubcategories?: Record<string, number>;
  report?: string;
  smbSessions?: unknown[];
}
async function run(mode: string, fixture: Fixture = {}) {
  const lab = buildLabRecordFromSpec(WINDOWS_LOGON_AUDIT_LAB);
  const world = new LabWorld({ id: 'logon-audit-lab-check' });
  const server = world.createMachine({ id: 'server-01', kind: 'windows-server',
    osProfileId: 'windows-server-2025', computerName: 'SERVER01' });
  const client = world.createMachine({ id: 'ws-01', kind: 'windows-workstation',
    osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  const events = fixture.events ?? completedEvents();
  server.setExtensionState('os.events', {
    nextRecord: events.length + 1, auditPolicy: {},
    auditSubcategories: fixture.auditSubcategories ?? {
      [LOGON_AUDIT_SUBCATEGORIES.logon]: 3,
      [LOGON_AUDIT_SUBCATEGORIES.logoff]: 1,
      [LOGON_AUDIT_SUBCATEGORIES.specialLogon]: 1,
      [LOGON_AUDIT_SUBCATEGORIES.otherLogonLogoff]: 3,
      [LOGON_AUDIT_SUBCATEGORIES.credentialValidation]: 3
    },
    logs: { Security: events }
  });
  client.setExtensionState('os.events', {
    nextRecord: 1, auditPolicy: {}, auditSubcategories: {}, logs: { Security: [] }
  });
  server.setVolatile('lab.query', { audit: serverQuery });
  client.setVolatile('lab.query', { audit: clientQuery });
  server.setVolatile('lab.smbServer', { sessions: fixture.smbSessions ?? [] });
  server.setExtensionState('os.fs', { drives: { C: { type: 'dir', name: '', children: {
    winlab: { type: 'dir', name: 'WinLab', children: {
      logonaudit: { type: 'dir', name: 'LogonAudit', children: {
        'investigation.txt': { type: 'file', name: 'investigation.txt',
          content: fixture.report ?? investigation }
      } }
    } }
  } } } });
  const task = WINDOWS_LOGON_AUDIT_LAB.tasks.find(t =>
    t.check.type === 'custom'
    && (t.check.parameters as { mode?: string }).mode === mode)!;
  return checkLogonAuditLab(
    (task.check as { parameters: Record<string, unknown> }).parameters,
    { lab, world, capabilities: ['local-sam'] } as never);
}

describe('Lab 33 logon audit checker', () => {
  it('preset has 10 tasks with doc and cheatsheet sections', () => {
    expect(WINDOWS_LOGON_AUDIT_LAB.tasks).toHaveLength(10);
    for (const task of WINDOWS_LOGON_AUDIT_LAB.tasks) {
      expect(task.docHtml, task.id).toBeTruthy();
      expect(task.cheatsheetHtml, task.id).toBeTruthy();
    }
  });

  it('passes Tasks 1-9 on the completed evidence', async () => {
    for (const mode of ['interactive-logon', 'structured-query', 'failed-logon',
      'logon-types-compare', 'special-logoff', 'explicit-credentials',
      'credential-validation', 'xpath-wevtutil', 'investigate']) {
      const result = await run(mode);
      expect(result.passed, `${mode}: ${JSON.stringify(result.items)}`).toBe(true);
    }
  });

  it('restore passes only after the disconnected session logs off', async () => {
    expect((await run('restore')).passed).toBe(false);
    const events = completedEvents();
    events.push(
      ev(4647, { TargetUserSid: ALICE, TargetUserName: 'alice',
        TargetDomainName: 'SERVER01', TargetLogonId: '0x107' }),
      ev(4634, { TargetUserSid: ALICE, TargetUserName: 'alice',
        TargetDomainName: 'SERVER01', TargetLogonId: '0x107', LogonType: '10' }));
    const result = await run('restore', { events });
    expect(result.passed, JSON.stringify(result.items)).toBe(true);
    // Investigate must now fail: the session is no longer merely disconnected.
    expect((await run('investigate', { events })).passed).toBe(false);
  });

  it('rejects a 4672 whose Logon ID matches no admin 4624', async () => {
    const events = completedEvents();
    const special = events.find(e => (e as { id: number }).id === 4672) as
      { data: Record<string, string> };
    special.data.SubjectLogonId = '0x999';
    expect((await run('special-logoff', { events })).passed).toBe(false);
    expect((await run('investigate', { events })).passed).toBe(false);
  });

  it('rejects fabricated failure Logon IDs and disabled-account confusion', async () => {
    const events = completedEvents();
    const carol = events.find(e => (e as { data: Record<string, string> })
      .data.TargetUserName === 'carol') as { data: Record<string, string> };
    carol.data.SubStatus = '0xC000006A';
    expect((await run('failed-logon', { events })).passed).toBe(false);
    const events2 = completedEvents();
    const aliceFail = events2.find(e => (e as { id: number }).id === 4625) as
      { data: Record<string, string> };
    aliceFail.data.TargetLogonId = '0x555';
    expect((await run('failed-logon', { events: events2 })).passed).toBe(false);
  });

  it('rejects audit policy left disabled and a cleared Security log', async () => {
    expect((await run('interactive-logon', {
      auditSubcategories: { [LOGON_AUDIT_SUBCATEGORIES.logon]: 0 }
    })).passed).toBe(false);
    const events = completedEvents();
    events.push(ev(1102, {}));
    expect((await run('restore', { events })).passed).toBe(false);
  });

  it('reads the host SMB type-3 4624 message when EventData is absent', async () => {
    const events = completedEvents() as Array<Record<string, unknown>>;
    const smb = events.find(e => (e.data as Record<string, string>).LogonType === '3'
      && (e.data as Record<string, string>).TargetUserName === 'alice')!;
    delete smb.data;
    smb.message = 'An account was successfully logged on.\n\nSubject:\n'
      + '\tSecurity ID:\t\tS-1-5-18\n\tAccount Name:\t\tSERVER01$\n'
      + '\tAccount Domain:\t\tWORKGROUP\n\tLogon ID:\t\t0x3E7\n\n'
      + 'Logon Information:\n\tLogon Type:\t\t3\n\nNew Logon:\n'
      + '\tSecurity ID:\t\t-\n\tAccount Name:\t\talice\n'
      + '\tAccount Domain:\t\tSERVER01\n\tLogon ID:\t\t0x103\n\n'
      + 'Network Information:\n\tWorkstation Name:\tWS01\n'
      + '\tSource Network Address:\t192.168.50.20\n\tSource Port:\t\t-\n\n'
      + 'Detailed Authentication Information:\n\tLogon Process:\t\tNtLmSsp\n'
      + '\tAuthentication Package:\tNTLM\n\tPackage Name (NTLM only):\tNTLM V2';
    const result = await run('logon-types-compare', { events });
    expect(result.passed, JSON.stringify(result.items)).toBe(true);
  });

  it('rejects an investigation report with invented Logon IDs', async () => {
    const report = investigation.replace('0x103', '0x999').replace('0x107', '0x998');
    expect((await run('investigate', { report })).passed).toBe(false);
  });
});
