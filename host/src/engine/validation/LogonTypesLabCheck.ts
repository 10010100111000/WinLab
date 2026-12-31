import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

export const LOGON_TYPES_LAB_CHECK = 'machine.logonTypesLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'interactive', 'structured-events', 'network', 'remote-interactive',
    'batch-service', 'logon-rights', 'new-credentials', 'concept-types',
    'investigate', 'restore'
  ])
});

interface AuthId { lowPart: number; highPart: number }
interface AuditEntry {
  action: string; detail: string | null; ok: boolean;
  principalName?: string | null; principalSid?: string | null;
  authenticationId?: AuthId | null; logonSid?: string | null;
  targetName?: string | null; targetSid?: string | null;
  logonType?: number; logonTypeName?: string; code?: string | null;
  tokenIssued?: boolean; contextId?: string | null;
  outboundUserName?: string | null; smbSessionId?: string;
  sessionId?: number; eventIds?: number[];
  eventData?: Array<Record<string, string>>;
  sessions?: Array<{ user: string; sessionName: string; id: string; state: string }>;
  connections?: Array<{ serverName: string; shareName: string; userName: string }>;
}
interface Context {
  id: string; state: string; userName: string; userSid: string;
  logonType: number; logonTypeName: string; targetLogonId: string;
  logonSid: string | null; desktop: boolean; sessionId: number;
  tokenType: string; tokenSids: string[]; denyOnlySids: string[];
  outboundUserName?: string | null; related?: Record<string, unknown> | null;
}
interface Snapshot {
  audit?: AuditEntry[];
  rows?: Array<{ type: number; name: string; observed: boolean }>;
  contexts?: Context[];
  smbConnections?: Array<{ state: string; shareName: string; userName: string;
    sessionId: string; targetLogonId: string; numOpens: number; reportRead: boolean }>;
  rdpSessions?: Array<{ state: string; userName: string; sessionId: number;
    sessionName: string; targetLogonId: string }>;
  desktop?: { principalName?: string; principalSid?: string };
  users?: Array<{ name: string; sid: string; enabled: boolean }>;
  groups?: Array<{ name: string; sid: string; memberSids: string[] }>;
  userRights?: Record<string, string[]>;
  events?: Array<{ record: number; id: number; data: Record<string, string> }>;
  rightsInf?: string | null; rightsInfPresent?: boolean;
  batchLog?: string | null; reportPresent?: boolean;
  share?: { name: string; path: string;
    access: Array<{ account: string; right: string; type: string }> } | null;
  task?: { principal: { userId: string; logonType: string; credentialRef?: string | null };
    state: string; lastTaskResult: number;
    instances: Array<{ state: string; result: number | null }> } | null;
  service?: { name: string; status: string; startType: string; logon: string } | null;
}

const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();
const ADMIN = 'S-1-5-32-544';

/**
 * Lab 22 (logon types) checkpoints. Reads lab.logonTypes: real logon
 * contexts created by the LSA state machine (Interactive/Network/
 * Batch/Service/NewCredentials/RemoteInteractive), SMB connection and
 * session state, RDP session state, effective logon rights, the
 * BatchReport task, the WinLabReport service and the structured
 * 4624/4625 events. No credential material is recorded.
 */
export const checkLogonTypesLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<Snapshot>('lab.logonTypes');
  if (!machine || !snap || !snap.audit) {
    item('WS01 logon-types state is available', false,
      'Log on to WS01 and open logon-inspector first.');
    return done();
  }
  const audit = snap.audit;
  const contexts = snap.contexts ?? [];
  const events = snap.events ?? [];
  const user = (name: string) => (snap.users ?? []).find(u => same(u.name, name));
  const alice = user('alice'), bob = user('bob');
  const batch = user('batchstudent'), svc = user('svcreport');
  const did = (action: string, ok: boolean, extra?: (a: AuditEntry) => boolean) =>
    audit.some(a => a.action === action && a.ok === ok && (!extra || extra(a)));
  const ctxOf = (type: number, name: string) =>
    contexts.filter(c => c.logonType === type && same(c.userName, name));
  const eventOf = (id: number, type: string, name: string) =>
    events.filter(e => e.id === id && e.data.LogonType === type
      && same(e.data.TargetUserName, name));
  const desktopName = snap.desktop?.principalName;

  if (mode === 'interactive') {
    const aliceCtx = ctxOf(2, 'alice')[0];
    item('runas alice created an Interactive (type 2) context with her SAM SID',
      !!aliceCtx && same(aliceCtx.userSid, alice?.sid) && aliceCtx.desktop
      && did('runas', true, a => same(a.targetName, 'alice') && a.logonType === 2),
      'runas /user:WS01\\alice cmd.exe, then whoami there.');
    item('alice window queried hostname/whoami /user /logonid',
      did('hostname', true, a => same(a.principalName, 'alice'))
      && did('whoami', true, a => same(a.principalName, 'alice') && /\/user/.test(a.detail || ''))
      && did('whoami', true, a => same(a.principalName, 'alice') && /\/logonid/.test(a.detail || '')),
      'In the alice window: hostname, whoami, whoami /user, whoami /logonid.');
    item('4624 type 2 for alice matches the context TargetLogonId; desktop stays labadmin',
      !!aliceCtx && eventOf(4624, '2', 'alice')
        .some(e => e.data.TargetLogonId === aliceCtx.targetLogonId
          && same(e.data.TargetUserSid, alice?.sid)
          && !!e.data.AuthenticationPackageName)
      && same(desktopName, 'labadmin'),
      'Find the alice 4624 in the Security log; Subject is not the new logon.');
  } else if (mode === 'structured-events') {
    item('Get-WinEvent queried Security 4624/4625 with structured fields',
      did('get-winevent', true, a => (a.eventIds ?? []).includes(4624)
        && (a.eventIds ?? []).includes(4625)
        && (a.eventData ?? []).some(d => d.LogonType === '2'
          && same(d.TargetUserName, 'alice'))),
      'Get-WinEvent -FilterHashtable @{LogName=\'Security\';Id=4624,4625;StartTime=$start} and read ToXml().');
    item('one controlled failure produced 4625 without a fabricated LogonId',
      events.some(e => e.id === 4625 && e.data.TargetLogonId === '0x0'
        && /^0xC00000/i.test(e.data.Status || ''))
      && did('runas', false, a => a.tokenIssued === false),
      'Try runas once with a wrong password; TargetLogonId must stay 0x0.');
    item('success and failure fields are distinguishable (Status/SubStatus)',
      eventOf(4624, '2', 'alice').some(e => e.data.Status === '0x0')
      && events.some(e => e.id === 4625 && !!e.data.SubStatus),
      'Compare Status/SubStatus of the 4624 and the 4625.');
  } else if (mode === 'network') {
    const conn = (snap.smbConnections ?? []).find(c => c.state === 'Connected'
      && same(c.shareName, 'Reports'));
    const netCtx = ctxOf(3, 'alice')[0];
    item('SMB loopback connection to Reports as alice, report read',
      !!conn && /alice/i.test(conn.userName) && conn.reportRead && conn.numOpens >= 1
      && did('smb-connect', true, a => same(a.targetName, 'alice')),
      'net use \\\\WS01\\Reports /user:WS01\\alice *, then type \\\\WS01\\Reports\\report.txt.');
    item('Network (type 3) context: no desktop, 4624 matches, SMB SessionId distinct',
      !!netCtx && !netCtx.desktop && !!conn
      && conn.targetLogonId === netCtx.targetLogonId
      && conn.sessionId !== netCtx.targetLogonId
      && eventOf(4624, '3', 'alice')
        .some(e => e.data.TargetLogonId === netCtx.targetLogonId),
      'Get-SmbConnection and Get-SmbSession; compare SessionId with TargetLogonId.');
    item('Get-SmbConnection and Get-SmbSession queried real state',
      did('get-smb-connection', true, a => (a.connections ?? [])
        .some(c => same(c.shareName, 'Reports')))
      && did('get-smb-session', true),
      'Run Get-SmbConnection and Get-SmbSession.');
    item('share ACL grants alice Read (not Full); desktop identity unchanged',
      !!snap.share && snap.share.access.some(a => /alice/i.test(a.account)
        && /read/i.test(a.right) && /allow/i.test(a.type))
      && same(desktopName, 'labadmin'),
      'The Reports share is read-only for alice; whoami still shows labadmin.');
  } else if (mode === 'remote-interactive') {
    const rdpCtx = ctxOf(10, 'alice')[0];
    const rdpGroup = (snap.groups ?? []).find(g => g.sid === 'S-1-5-32-555');
    item('alice is in Remote Desktop Users (not via Administrators)',
      !!rdpGroup && !!alice && rdpGroup.memberSids.includes(alice.sid)
      && !(snap.groups ?? []).find(g => g.sid === ADMIN)?.memberSids.includes(alice.sid),
      'net localgroup "Remote Desktop Users" should list alice.');
    item('mstsc created a RemoteInteractive (type 10) desktop session for alice',
      !!rdpCtx && rdpCtx.desktop && rdpCtx.sessionId > 1
      && eventOf(4624, '10', 'alice')
        .some(e => e.data.TargetLogonId === rdpCtx.targetLogonId)
      && did('rdp-connect', true, a => same(a.targetName, 'alice')),
      'mstsc, connect to WS01 as WS01\\alice.');
    item('bob without the right was refused (4625 type 10, 0xC000015B)',
      eventOf(4625, '10', 'bob').some(e => e.data.Status === '0xC000015B'
        && e.data.TargetLogonId === '0x0')
      && ctxOf(10, 'bob').length === 0,
      'Try mstsc as WS01\\bob; correct password, missing logon right.');
    item('disconnect kept the session, reconnect reused it, query user observed it',
      (() => {
        const discAt = audit.findIndex(a => a.action === 'rdp-disconnect' && a.ok);
        return discAt >= 0
          && audit.some((a, i) => i > discAt && a.action === 'rdp-reconnect' && a.ok);
      })()
      && did('query-user', true, a => (a.sessions ?? [])
        .some(s => same(s.user, 'alice') && /^rdp-tcp#/.test(s.sessionName))),
      'Disconnect in mstsc, query user, reconnect, query user again. Log off only in Task 10.');
  } else if (mode === 'batch-service') {
    const batchCtx = ctxOf(4, 'batchstudent')[0];
    const svcCtx = ctxOf(5, 'svcreport')[0];
    item('BatchReport is a Password-principal task for batchstudent',
      !!snap.task && /batchstudent/i.test(snap.task.principal.userId)
      && snap.task.principal.logonType === 'Password'
      && !!snap.task.principal.credentialRef,
      'Get-ScheduledTask -TaskPath \'\\WinLab\\\' -TaskName BatchReport | Select-Object -ExpandProperty Principal.');
    item('task ran as Batch (type 4), appended batch.log, no desktop, not admin',
      !!batchCtx && !batchCtx.desktop && same(batchCtx.userSid, batch?.sid)
      && !batchCtx.tokenSids.includes(ADMIN)
      && eventOf(4624, '4', 'batchstudent')
        .some(e => e.data.TargetLogonId === batchCtx.targetLogonId)
      && /batchstudent/.test(snap.batchLog || ''),
      'Start-ScheduledTask BatchReport, then Get-ScheduledTaskInfo and read batch.log.');
    item('task and service definitions observed (Get-ScheduledTask/Info, CIM Win32_Service)',
      did('get-scheduledtask', true, a => /BatchReport/i.test(a.detail || ''))
      && did('get-scheduledtaskinfo', true, a => /BatchReport/i.test(a.detail || ''))
      && did('get-ciminstance', true, a => /Win32_Service/i.test(a.detail || '')
        && /WinLabReport/i.test(a.detail || '')),
      'Get-ScheduledTask, Get-ScheduledTaskInfo and Get-CimInstance Win32_Service for WinLabReport.');
    item('WinLabReport service runs as svcreport (Service, type 5), not admin',
      !!snap.service && same(snap.service.logon, 'WS01\\svcreport')
      && snap.service.status === 'Running'
      && !!svcCtx && !svcCtx.desktop && same(svcCtx.userSid, svc?.sid)
      && !svcCtx.tokenSids.includes(ADMIN)
      && eventOf(4624, '5', 'svcreport')
        .some(e => e.data.TargetLogonId === svcCtx.targetLogonId),
      'Get-CimInstance Win32_Service WinLabReport, then Start-Service WinLabReport.');
  } else if (mode === 'logon-rights') {
    const rights = snap.userRights ?? {};
    const seq = audit.map((a, i) => ({ a, i }))
      .filter(x => x.a.action === 'batch-logon');
    const failIdx = seq.findIndex(x => !x.a.ok);
    const okAfter = failIdx >= 0
      && seq.slice(failIdx + 1).some(x => x.a.ok);
    item('five allow/deny logon-right pairs exist in effective policy',
      ['SeInteractiveLogonRight', 'SeDenyInteractiveLogonRight',
        'SeNetworkLogonRight', 'SeDenyNetworkLogonRight',
        'SeBatchLogonRight', 'SeDenyBatchLogonRight',
        'SeServiceLogonRight', 'SeDenyServiceLogonRight',
        'SeRemoteInteractiveLogonRight', 'SeDenyRemoteInteractiveLogonRight']
        .every(k => Array.isArray(rights[k]))
      && did('secpol', true),
      'secpol.msc → User Rights Assignment; compare with logon-inspector.');
    item('Deny batch right made the task fail with 4625 type 4 / 0xC000015B',
      failIdx >= 0
      && eventOf(4625, '4', 'batchstudent')
        .some(e => e.data.Status === '0xC000015B' && e.data.TargetLogonId === '0x0'),
      'Set SeDenyBatchLogonRight for batchstudent, run BatchReport, read the 4625.');
    item('secedit export shows Batch allow/deny SIDs',
      !!snap.rightsInfPresent
      && /^SeBatchLogonRight\s*=.*\*S-1-5-/m.test(snap.rightsInf || '')
      && /^SeDenyBatchLogonRight\s*=.*\*S-1-5-/m.test(snap.rightsInf || ''),
      'secedit /export /cfg C:\\WinLab\\rights.inf /areas USER_RIGHTS while the deny is set.');
    item('deny removed and task succeeded again (password never changed)',
      okAfter && !!batch
      && !(rights.SeDenyBatchLogonRight ?? []).includes(batch.sid)
      && (rights.SeBatchLogonRight ?? []).includes(batch.sid),
      'Remove the deny entry and run BatchReport again.');
  } else if (mode === 'new-credentials') {
    const netonly = contexts.find(c => c.logonType === 9);
    item('runas /netonly created NewCredentials (type 9); local identity stays labadmin',
      !!netonly && same(netonly.userName, 'labadmin')
      && same(netonly.outboundUserName, 'alice')
      && eventOf(4624, '9', 'labadmin')
        .some(e => same(e.data.TargetOutboundUserName, 'alice'))
      && did('whoami', true, a => same(a.principalName, 'labadmin')
        && same(a.outboundUserName, 'alice')),
      'runas /netonly /user:WS01\\alice cmd.exe, then whoami /user in that window.');
    item('outbound alice credential accessed the share (server-side type 3)',
      did('netonly-share-access', true, a => same(a.targetName, 'alice'))
      && ctxOf(3, 'alice').length >= 1,
      'In the /netonly window: type \\\\WS01\\Reports\\report.txt.');
    item('wrong outbound password opened a window but failed at share access',
      contexts.filter(c => c.logonType === 9).length >= 2
      && did('smb-connect', false, a => same(a.targetName, 'alice')),
      'runas /netonly with a wrong password, then type the report: access must fail.');
    item('ordinary runas alice is a different local SID from /netonly labadmin',
      !!alice && ctxOf(2, 'alice').some(c => same(c.userSid, alice.sid))
      && !!netonly && !same(netonly.userSid, alice.sid),
      'Compare whoami /user in the ordinary runas window and the /netonly window.');
  } else if (mode === 'concept-types') {
    const rows = snap.rows ?? [];
    item('logon-inspector opened; type table covers 0,2,3,4,5,7,8,9,10,11,12,13',
      did('logon-inspector', true)
      && [0, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13]
        .every(t => rows.some(r => r.type === t)),
      'Open logon-inspector and read the type table.');
    // Type 7 (Unlock) is legitimately produced by the Task 4 RDP
    // disconnect/reconnect, so it is not in the concept-only set.
    item('types 0/8/11/12/13 are concept-only (no fabricated contexts or events)',
      [0, 8, 11, 12, 13].every(t => !contexts.some(c => c.logonType === t)
        && !events.some(e => e.data.LogonType === String(t))),
      'Type 8 is not proof of cleartext on the wire; 11 is cached domain logon, not workgroup SAM.');
    item('observed contexts keep logon type distinct from token type',
      contexts.length >= 5
      && contexts.every(c => c.tokenType === 'Primary')
      && new Set(contexts.map(c => c.logonType)).size >= 5,
      'Compare User SID, AuthenticationId, TokenType, SessionId in logon-inspector.');
  } else if (mode === 'investigate') {
    item('four logons correlate: interactive 2, network 3, batch 4, remote 10',
      ctxOf(2, 'alice').length >= 1 && ctxOf(3, 'alice').length >= 1
      && ctxOf(4, 'batchstudent').length >= 1 && ctxOf(10, 'alice').length >= 1
      && [2, 3, 4, 10].every(t => events.some(e => e.id === 4624
        && e.data.LogonType === String(t))),
      'Correlate the four operations by time window, SID, LogonType, TargetLogonId.');
    item('same alice SID, distinct logon sessions (TargetLogonIds differ)',
      !!alice && [2, 3, 10].every(t => ctxOf(t, 'alice')
        .every(c => same(c.userSid, alice.sid)))
      && new Set([2, 3, 10].flatMap(t => ctxOf(t, 'alice').map(c => c.targetLogonId))).size >= 3,
      'One SID can own many logon sessions; missing fields stay "not recorded".');
    item('investigation tools used (logon-inspector + query user)',
      did('logon-inspector', true) && did('query-user', true),
      'Open logon-inspector and run query user.');
    item('desktop identity is still labadmin; bob never got a remote session',
      same(desktopName, 'labadmin') && ctxOf(10, 'bob').length === 0 && !!bob?.enabled,
      'whoami on the desktop; bob\'s 4625 is not a session.');
  } else if (mode === 'restore') {
    item('RDP session logged off (not merely disconnected)',
      did('rdp-logoff', true)
      && !(snap.rdpSessions ?? []).some(s => s.state !== 'LoggedOff'),
      'Log off in mstsc; query user must no longer list alice.');
    item('SMB connection closed; desktop unaffected',
      did('smb-close', true)
      && !(snap.smbConnections ?? []).some(c => c.state === 'Connected')
      && same(desktopName, 'labadmin'),
      'net use \\\\WS01\\Reports /delete.');
    item('teaching service stopped; batch deny removed; rights.inf deleted',
      snap.service?.status === 'Stopped'
      && !!batch
      && !(snap.userRights?.SeDenyBatchLogonRight ?? []).includes(batch.sid)
      && !snap.rightsInfPresent,
      'Stop-Service WinLabReport; remove C:\\WinLab\\rights.inf; do not clear the Security log.');
    item('share and task still usable after restore',
      !!snap.share && !!snap.reportPresent && !!snap.task
      && snap.task.principal.logonType === 'Password'
      && events.length > 0,
      'Reports share and BatchReport remain; audit history is retained.');
  }
  return done();
};
