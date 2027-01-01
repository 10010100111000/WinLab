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
    item('WS01 登录类型状态可用', false,
      '先登录 WS01 并打开 logon-inspector。');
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
    item('runas alice 以其 SAM SID 创建了 Interactive（类型 2）上下文',
      !!aliceCtx && same(aliceCtx.userSid, alice?.sid) && aliceCtx.desktop
      && did('runas', true, a => same(a.targetName, 'alice') && a.logonType === 2),
      'runas /user:WS01\\alice cmd.exe，然后在其中 whoami。');
    item('alice 窗口已查询 hostname/whoami /user /logonid',
      did('hostname', true, a => same(a.principalName, 'alice'))
      && did('whoami', true, a => same(a.principalName, 'alice') && /\/user/.test(a.detail || ''))
      && did('whoami', true, a => same(a.principalName, 'alice') && /\/logonid/.test(a.detail || '')),
      '在 alice 窗口：hostname、whoami、whoami /user、whoami /logonid。');
    item('alice 的 4624 类型 2 与上下文 TargetLogonId 一致；桌面仍为 labadmin',
      !!aliceCtx && eventOf(4624, '2', 'alice')
        .some(e => e.data.TargetLogonId === aliceCtx.targetLogonId
          && same(e.data.TargetUserSid, alice?.sid)
          && !!e.data.AuthenticationPackageName)
      && same(desktopName, 'labadmin'),
      '在安全日志中找到 alice 4624；主题不是新登录。');
  } else if (mode === 'structured-events') {
    item('Get-WinEvent 已查询安全日志 4624/4625 并含结构化字段',
      did('get-winevent', true, a => (a.eventIds ?? []).includes(4624)
        && (a.eventIds ?? []).includes(4625)
        && (a.eventData ?? []).some(d => d.LogonType === '2'
          && same(d.TargetUserName, 'alice'))),
      'Get-WinEvent -FilterHashtable @{LogName=\'Security\';Id=4624,4625;StartTime=$start} and read ToXml().');
    item('一次受控失败产生了 4625 且无虚构 LogonId',
      events.some(e => e.id === 4625 && e.data.TargetLogonId === '0x0'
        && /^0xC00000/i.test(e.data.Status || ''))
      && did('runas', false, a => a.tokenIssued === false),
      '以错误密码尝试一次 runas；TargetLogonId 必须保持 0x0。');
    item('成功与失败字段可区分（Status/SubStatus）',
      eventOf(4624, '2', 'alice').some(e => e.data.Status === '0x0')
      && events.some(e => e.id === 4625 && !!e.data.SubStatus),
      '比较 4624 与 4625 的 Status/SubStatus。');
  } else if (mode === 'network') {
    const conn = (snap.smbConnections ?? []).find(c => c.state === 'Connected'
      && same(c.shareName, 'Reports'));
    const netCtx = ctxOf(3, 'alice')[0];
    item('以 alice 身份 SMB loopback 连接 Reports，报告已读',
      !!conn && /alice/i.test(conn.userName) && conn.reportRead && conn.numOpens >= 1
      && did('smb-connect', true, a => same(a.targetName, 'alice')),
      'net use \\\\WS01\\Reports /user:WS01\\alice *，然后 type \\\\WS01\\Reports\\report.txt。');
    item('Network（类型 3）上下文：无桌面、4624 一致、SMB SessionId 不同',
      !!netCtx && !netCtx.desktop && !!conn
      && conn.targetLogonId === netCtx.targetLogonId
      && conn.sessionId !== netCtx.targetLogonId
      && eventOf(4624, '3', 'alice')
        .some(e => e.data.TargetLogonId === netCtx.targetLogonId),
      'Get-SmbConnection 与 Get-SmbSession；比较 SessionId 与 TargetLogonId。');
    item('Get-SmbConnection 与 Get-SmbSession 已查询真实状态',
      did('get-smb-connection', true, a => (a.connections ?? [])
        .some(c => same(c.shareName, 'Reports')))
      && did('get-smb-session', true),
      '运行 Get-SmbConnection 与 Get-SmbSession。');
    item('共享 ACL 授予 alice 读取（不是完全控制）；桌面身份未变',
      !!snap.share && snap.share.access.some(a => /alice/i.test(a.account)
        && /read/i.test(a.right) && /allow/i.test(a.type))
      && same(desktopName, 'labadmin'),
      'Reports 共享对 alice 只读；whoami 仍显示 labadmin。');
  } else if (mode === 'remote-interactive') {
    const rdpCtx = ctxOf(10, 'alice')[0];
    const rdpGroup = (snap.groups ?? []).find(g => g.sid === 'S-1-5-32-555');
    item('alice 在 Remote Desktop Users 中（不是通过 Administrators）',
      !!rdpGroup && !!alice && rdpGroup.memberSids.includes(alice.sid)
      && !(snap.groups ?? []).find(g => g.sid === ADMIN)?.memberSids.includes(alice.sid),
      'net localgroup "Remote Desktop Users" 应列出 alice。');
    item('mstsc 为 alice 创建了 RemoteInteractive（类型 10）桌面会话',
      !!rdpCtx && rdpCtx.desktop && rdpCtx.sessionId > 1
      && eventOf(4624, '10', 'alice')
        .some(e => e.data.TargetLogonId === rdpCtx.targetLogonId)
      && did('rdp-connect', true, a => same(a.targetName, 'alice')),
      'mstsc，以 WS01\\alice 连接 WS01。');
    item('无权利的 bob 被拒绝（4625 类型 10，0xC000015B）',
      eventOf(4625, '10', 'bob').some(e => e.data.Status === '0xC000015B'
        && e.data.TargetLogonId === '0x0')
      && ctxOf(10, 'bob').length === 0,
      '以 WS01\\bob 尝试 mstsc；密码正确，缺登录权利。');
    item('断开保留会话、重连复用它、query user 已观察',
      (() => {
        const discAt = audit.findIndex(a => a.action === 'rdp-disconnect' && a.ok);
        return discAt >= 0
          && audit.some((a, i) => i > discAt && a.action === 'rdp-reconnect' && a.ok);
      })()
      && did('query-user', true, a => (a.sessions ?? [])
        .some(s => same(s.user, 'alice') && /^rdp-tcp#/.test(s.sessionName))),
      '在 mstsc 断开、query user、重连、再 query user。只在 Task 10 注销。');
  } else if (mode === 'batch-service') {
    const batchCtx = ctxOf(4, 'batchstudent')[0];
    const svcCtx = ctxOf(5, 'svcreport')[0];
    item('BatchReport 为 batchstudent 的 Password 主体任务',
      !!snap.task && /batchstudent/i.test(snap.task.principal.userId)
      && snap.task.principal.logonType === 'Password'
      && !!snap.task.principal.credentialRef,
      'Get-ScheduledTask -TaskPath \'\\WinLab\\\' -TaskName BatchReport | Select-Object -ExpandProperty Principal.');
    item('任务以 Batch（类型 4）运行、追加 batch.log、无桌面、非管理员',
      !!batchCtx && !batchCtx.desktop && same(batchCtx.userSid, batch?.sid)
      && !batchCtx.tokenSids.includes(ADMIN)
      && eventOf(4624, '4', 'batchstudent')
        .some(e => e.data.TargetLogonId === batchCtx.targetLogonId)
      && /batchstudent/.test(snap.batchLog || ''),
      'Start-ScheduledTask BatchReport，然后 Get-ScheduledTaskInfo 并读取 batch.log。');
    item('已观察任务与服务定义（Get-ScheduledTask/Info、CIM Win32_Service）',
      did('get-scheduledtask', true, a => /BatchReport/i.test(a.detail || ''))
      && did('get-scheduledtaskinfo', true, a => /BatchReport/i.test(a.detail || ''))
      && did('get-ciminstance', true, a => /Win32_Service/i.test(a.detail || '')
        && /WinLabReport/i.test(a.detail || '')),
      '对 WinLabReport 运行 Get-ScheduledTask、Get-ScheduledTaskInfo 与 Get-CimInstance Win32_Service。');
    item('WinLabReport 服务以 svcreport 运行（Service，类型 5），非管理员',
      !!snap.service && same(snap.service.logon, 'WS01\\svcreport')
      && snap.service.status === 'Running'
      && !!svcCtx && !svcCtx.desktop && same(svcCtx.userSid, svc?.sid)
      && !svcCtx.tokenSids.includes(ADMIN)
      && eventOf(4624, '5', 'svcreport')
        .some(e => e.data.TargetLogonId === svcCtx.targetLogonId),
      'Get-CimInstance Win32_Service WinLabReport，然后 Start-Service WinLabReport。');
  } else if (mode === 'logon-rights') {
    const rights = snap.userRights ?? {};
    const seq = audit.map((a, i) => ({ a, i }))
      .filter(x => x.a.action === 'batch-logon');
    const failIdx = seq.findIndex(x => !x.a.ok);
    const okAfter = failIdx >= 0
      && seq.slice(failIdx + 1).some(x => x.a.ok);
    item('有效策略中存在五对允许/拒绝登录权利',
      ['SeInteractiveLogonRight', 'SeDenyInteractiveLogonRight',
        'SeNetworkLogonRight', 'SeDenyNetworkLogonRight',
        'SeBatchLogonRight', 'SeDenyBatchLogonRight',
        'SeServiceLogonRight', 'SeDenyServiceLogonRight',
        'SeRemoteInteractiveLogonRight', 'SeDenyRemoteInteractiveLogonRight']
        .every(k => Array.isArray(rights[k]))
      && did('secpol', true),
      'secpol.msc → 用户权限分配；与 logon-inspector 比较。');
    item('拒绝批处理权利使任务以 4625 类型 4 / 0xC000015B 失败',
      failIdx >= 0
      && eventOf(4625, '4', 'batchstudent')
        .some(e => e.data.Status === '0xC000015B' && e.data.TargetLogonId === '0x0'),
      '为 batchstudent 设置 SeDenyBatchLogonRight，运行 BatchReport，读取 4625。');
    item('secedit 导出显示批处理允许/拒绝 SID',
      !!snap.rightsInfPresent
      && /^SeBatchLogonRight\s*=.*\*S-1-5-/m.test(snap.rightsInf || '')
      && /^SeDenyBatchLogonRight\s*=.*\*S-1-5-/m.test(snap.rightsInf || ''),
      '拒绝设置期间 secedit /export /cfg C:\\WinLab\\rights.inf /areas USER_RIGHTS。');
    item('拒绝已移除且任务再次成功（密码从未更改）',
      okAfter && !!batch
      && !(rights.SeDenyBatchLogonRight ?? []).includes(batch.sid)
      && (rights.SeBatchLogonRight ?? []).includes(batch.sid),
      '移除拒绝条目并再次运行 BatchReport。');
  } else if (mode === 'new-credentials') {
    const netonly = contexts.find(c => c.logonType === 9);
    item('runas /netonly 创建了 NewCredentials（类型 9）；本地身份仍为 labadmin',
      !!netonly && same(netonly.userName, 'labadmin')
      && same(netonly.outboundUserName, 'alice')
      && eventOf(4624, '9', 'labadmin')
        .some(e => same(e.data.TargetOutboundUserName, 'alice'))
      && did('whoami', true, a => same(a.principalName, 'labadmin')
        && same(a.outboundUserName, 'alice')),
      'runas /netonly /user:WS01\\alice cmd.exe，然后在该窗口 whoami /user。');
    item('出站 alice 凭据访问了共享（服务器端类型 3）',
      did('netonly-share-access', true, a => same(a.targetName, 'alice'))
      && ctxOf(3, 'alice').length >= 1,
      '在 /netonly 窗口：type \\\\WS01\\Reports\\report.txt。');
    item('错误出站密码打开了窗口但共享访问失败',
      contexts.filter(c => c.logonType === 9).length >= 2
      && did('smb-connect', false, a => same(a.targetName, 'alice')),
      '以错误密码 runas /netonly，然后 type 报告：访问必须失败。');
    item('普通 runas alice 与 /netonly labadmin 的本地 SID 不同',
      !!alice && ctxOf(2, 'alice').some(c => same(c.userSid, alice.sid))
      && !!netonly && !same(netonly.userSid, alice.sid),
      '比较普通 runas 窗口与 /netonly 窗口的 whoami /user。');
  } else if (mode === 'concept-types') {
    const rows = snap.rows ?? [];
    item('已打开 logon-inspector；类型表涵盖 0,2,3,4,5,7,8,9,10,11,12,13',
      did('logon-inspector', true)
      && [0, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13]
        .every(t => rows.some(r => r.type === t)),
      '打开 logon-inspector 并阅读类型表。');
    // Type 7 (Unlock) is legitimately produced by the Task 4 RDP
    // disconnect/reconnect, so it is not in the concept-only set.
    item('类型 0/8/11/12/13 仅为概念（无虚构上下文或事件）',
      [0, 8, 11, 12, 13].every(t => !contexts.some(c => c.logonType === t)
        && !events.some(e => e.data.LogonType === String(t))),
      '类型 8 不是线路明文的证明；11 是缓存域登录，不是工作组 SAM。');
    item('观察到的上下文将登录类型与令牌类型区分',
      contexts.length >= 5
      && contexts.every(c => c.tokenType === 'Primary')
      && new Set(contexts.map(c => c.logonType)).size >= 5,
      '在 logon-inspector 中比较 User SID、AuthenticationId、TokenType、SessionId。');
  } else if (mode === 'investigate') {
    item('四种登录关联：交互 2、网络 3、批处理 4、远程 10',
      ctxOf(2, 'alice').length >= 1 && ctxOf(3, 'alice').length >= 1
      && ctxOf(4, 'batchstudent').length >= 1 && ctxOf(10, 'alice').length >= 1
      && [2, 3, 4, 10].every(t => events.some(e => e.id === 4624
        && e.data.LogonType === String(t))),
      '按时间窗口、SID、LogonType、TargetLogonId 关联四次操作。');
    item('相同 alice SID、不同登录会话（TargetLogonId 不同）',
      !!alice && [2, 3, 10].every(t => ctxOf(t, 'alice')
        .every(c => same(c.userSid, alice.sid)))
      && new Set([2, 3, 10].flatMap(t => ctxOf(t, 'alice').map(c => c.targetLogonId))).size >= 3,
      '一个 SID 可拥有多个登录会话；缺失字段保持“未记录”。');
    item('已使用调查工具（logon-inspector + query user）',
      did('logon-inspector', true) && did('query-user', true),
      '打开 logon-inspector 并运行 query user。');
    item('桌面身份仍为 labadmin；bob 从未获得远程会话',
      same(desktopName, 'labadmin') && ctxOf(10, 'bob').length === 0 && !!bob?.enabled,
      '在桌面 whoami；bob 的 4625 不是会话。');
  } else if (mode === 'restore') {
    item('RDP 会话已注销（不只是断开）',
      did('rdp-logoff', true)
      && !(snap.rdpSessions ?? []).some(s => s.state !== 'LoggedOff'),
      '在 mstsc 中注销；query user 不得再列出 alice。');
    item('SMB 连接已关闭；桌面未受影响',
      did('smb-close', true)
      && !(snap.smbConnections ?? []).some(c => c.state === 'Connected')
      && same(desktopName, 'labadmin'),
      'net use \\\\WS01\\Reports /delete。');
    item('教学服务已停止；批处理拒绝已移除；rights.inf 已删除',
      snap.service?.status === 'Stopped'
      && !!batch
      && !(snap.userRights?.SeDenyBatchLogonRight ?? []).includes(batch.sid)
      && !snap.rightsInfPresent,
      'Stop-Service WinLabReport；删除 C:\\WinLab\\rights.inf；不要清除安全日志。');
    item('恢复后共享与任务仍可用',
      !!snap.share && !!snap.reportPresent && !!snap.task
      && snap.task.principal.logonType === 'Password'
      && events.length > 0,
      'Reports 共享与 BatchReport 保留；审计历史保留。');
  }
  return done();
};
