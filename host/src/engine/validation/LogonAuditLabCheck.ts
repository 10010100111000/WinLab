import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import { itemCollector } from './RemoteLabSnapshot';
import { fsFileText, fsState, queryAudit, type QueryAuditEntry } from './labAudit';
import {
  auditSubcategoryMode, eventsOf, isRealLogonId, normalizeLogonId, osEvents,
  sameLogonName, securityEvents, sessionEvents, targetLogons,
  type LogonEvent
} from './logon-audit-events';

export const LOGON_AUDIT_LAB_CHECK = 'machine.logonAuditLab';
const parametersSchema = z.object({
  clientId: z.string().min(1),
  serverId: z.string().min(1),
  mode: z.enum(['interactive-logon', 'structured-query', 'failed-logon',
    'logon-types-compare', 'special-logoff', 'explicit-credentials',
    'credential-validation', 'xpath-wevtutil', 'investigate', 'restore'])
});

const WS01_IP = '192.168.50.20';
const subStatus = (e: LogonEvent) => (e.fields.SubStatus || '').toLowerCase();
const fromWs01 = (e: LogonEvent) => e.fields.IpAddress === WS01_IP
  || sameLogonName(e.fields.WorkstationName, 'WS01');

/**
 * Lab 33 checkpoints. Evidence is the machines' real Security log
 * (os.events, written by desktop sign-in, runas/netonly, SMB session
 * setup, RDP and credential validation through the audit subcategory
 * gating) plus the generic tool-query audit (lab.query: hostname /
 * whoami / Get-WinEvent / wevtutil / net use as actually run, with
 * the caller's identity). Nothing is read from preset state: a task
 * passes only when the student's own logon behaviour produced the
 * events, with Target/Subject and Logon ID correlation intact.
 */
export const checkLogonAuditLab: CustomCheckHandler = async (input, { world }) => {
  const { clientId, serverId, mode } = parametersSchema.parse(input);
  const { item, done } = itemCollector();
  const serverEvents = securityEvents(world, serverId);
  const clientEvents = securityEvents(world, clientId);
  const serverState = osEvents(world, serverId);
  const serverQuery = queryAudit(world, serverId);
  const clientQuery = queryAudit(world, clientId);
  if (!serverState?.logs) {
    item('模拟状态已发布', false,
      '先打开 SERVER01 与 WS01 桌面，等待两台机器启动完成。');
    return done();
  }
  const ran = (audit: QueryAuditEntry[], action: string,
    pred?: (a: QueryAuditEntry) => boolean) =>
    audit.some(a => a.action === action && a.ok && (!pred || pred(a)));
  const aliceType = (type: number) => targetLogons(serverEvents, 4624, 'alice', type);
  const aliceInteractive = aliceType(2);
  const aliceNetwork = aliceType(3).filter(fromWs01);
  const aliceRemote = aliceType(10).filter(fromWs01);
  const logonMode = auditSubcategoryMode(serverState, 'logon');

  if (mode === 'interactive-logon') {
    item('Alice 桌面已执行 hostname/whoami（身份为 Alice）',
      ran(serverQuery, 'hostname', a => a.detail === 'SERVER01'
        && sameLogonName(a.principalName, 'alice'))
      && ran(serverQuery, 'whoami', a => sameLogonName(a.principalName, 'alice')),
      '在 SERVER01 以 Alice 登录桌面，执行 hostname 与 whoami。');
    item('Alice 桌面已执行 whoami /user 与 /logonid',
      ran(serverQuery, 'whoami', a => /\/user/i.test(a.detail || '')
        && sameLogonName(a.principalName, 'alice'))
      && ran(serverQuery, 'whoami', a => /\/logonid/i.test(a.detail || '')
        && sameLogonName(a.principalName, 'alice')),
      '在 Alice 的命令提示符执行 whoami /user 与 whoami /logonid。');
    item('guard：Security 有 Alice 类型 2 的 4624（Target 字段完整）',
      aliceInteractive.some(e => sameLogonName(e.fields.TargetDomainName, 'SERVER01')
        && isRealLogonId(e.fields.TargetLogonId)
        && !!e.fields.TargetUserSid && e.fields.TargetUserSid !== 'S-1-0-0'
        && !!e.fields.AuthenticationPackageName
        && sameLogonName(e.computer, 'SERVER01')));
    item('guard：Logon 审核子类别记录成功（事件非预置）',
      logonMode != null && (logonMode & 1) !== 0);
  }

  if (mode === 'structured-query') {
    item('管理员已用 Get-WinEvent 结构化查询 Security 4624/4625',
      ran(serverQuery, 'get-winevent', a =>
        sameLogonName(a.principalName, 'labadmin')
        && /security/i.test(a.detail || '')
        && (a.detail || '').includes('4624')),
      '在 SERVER01 管理员 PowerShell 执行教案的 Get-WinEvent -FilterHashtable 查询。');
    const alice = aliceInteractive[0];
    item('guard：查询命中的 Alice 4624 有 RecordId 与独立 TargetLogonId',
      !!alice && alice.record > 0 && isRealLogonId(alice.fields.TargetLogonId)
      && normalizeLogonId(alice.fields.TargetLogonId) !== '0x' + alice.record.toString(16));
    item('guard：4624 的 Subject 与 Target 已区分（Subject 不是 Alice 本人冒充）',
      serverEvents.some(e => e.id === 4624
        && sameLogonName(e.fields.TargetUserName, 'alice')
        && !!e.fields.SubjectUserName
        && !sameLogonName(e.fields.SubjectUserName, 'alice')));
  }

  if (mode === 'failed-logon') {
    const aliceFail = targetLogons(serverEvents, 4625, 'alice', 2)
      .filter(e => subStatus(e) === '0xc000006a');
    const carolFail = targetLogons(serverEvents, 4625, 'carol')
      .filter(e => subStatus(e) === '0xc0000072');
    item('Alice 错误密码产生 4625（SubStatus 0xC000006A）',
      aliceFail.length > 0,
      'runas /user:SERVER01\\Alice 先输一次错误密码。');
    item('禁用账户 Carol 产生可区分的 4625（SubStatus 0xC0000072）',
      carolFail.length > 0,
      'runas /user:SERVER01\\Carol 执行一次，观察禁用账户的失败原因。');
    item('guard：失败事件未伪造会话（TargetLogonId 为 0x0）',
      [...aliceFail, ...carolFail].length > 0
      && [...aliceFail, ...carolFail].every(e =>
        normalizeLogonId(e.fields.TargetLogonId) === '0x0'));
    item('错误密码之后 Alice 正确登录成功（4624 记录在失败之后）',
      aliceFail.length > 0 && aliceInteractive.some(e =>
        e.record > Math.min(...aliceFail.map(f => f.record))),
      '错误密码后用正确密码重试 runas Alice。');
    item('已查询 4625 失败记录',
      ran(serverQuery, 'get-winevent', a => (a.detail || '').includes('4625')),
      '在管理员 PowerShell 查询最近的 4625。');
  }

  if (mode === 'logon-types-compare') {
    item('WS01 已用 Alice 凭据连接 Reports 共享',
      ran(clientQuery, 'net-use', a => /reports/i.test(a.detail || '')
        && /alice/i.test(a.detail || '')),
      '在 WS01 执行 net use \\\\SERVER01\\Reports /user:SERVER01\\Alice *。');
    item('guard：SERVER01 有 Alice 类型 3 的 4624（来源 WS01）',
      aliceNetwork.length > 0
      && aliceNetwork.every(e => sameLogonName(e.computer, 'SERVER01')));
    item('guard：SERVER01 有 Alice 类型 10 的 4624（RDP，来源 WS01）',
      aliceRemote.length > 0);
    const ids = [aliceInteractive[0], aliceNetwork[0], aliceRemote[0]]
      .map(e => e && normalizeLogonId(e.fields.TargetLogonId));
    item('guard：类型 2/3/10 是三个不同登录会话（Logon ID 分离）',
      ids.every(id => !!id && isRealLogonId(id))
      && new Set(ids).size === 3);
    item('guard：网络登录事件记在目标机而非客户端',
      targetLogons(clientEvents, 4624, 'alice', 3).length === 0
      && aliceNetwork.length > 0);
  }

  if (mode === 'special-logoff') {
    const adminLogons = targetLogons(serverEvents, 4624, 'labadmin');
    const special = eventsOf(serverEvents, 4672)
      .filter(e => sameLogonName(e.fields.SubjectUserName, 'labadmin'));
    const correlated = special.find(e => adminLogons.some(a =>
      normalizeLogonId(a.fields.TargetLogonId)
        === normalizeLogonId(e.fields.SubjectLogonId)));
    item('4672 与 LabAdmin 的 4624 同一 Logon ID 关联',
      !!correlated,
      '以 LabAdmin 新建管理员登录会话，查找 4624 与 4672 并按 Logon ID 关联。');
    item('guard：4672 记录实际授予的敏感特权（PrivilegeList）',
      !!correlated && /Se\w+Privilege/.test(correlated.fields.PrivilegeList || ''));
    item('guard：Alice 普通登录无对应 4672',
      aliceInteractive.length > 0 && aliceInteractive.every(a =>
        !eventsOf(serverEvents, 4672).some(e =>
          normalizeLogonId(e.fields.SubjectLogonId)
            === normalizeLogonId(a.fields.TargetLogonId))));
    const rdp = aliceRemote.find(e => {
      const session = sessionEvents(serverEvents, e.fields.TargetLogonId);
      const disconnect = session.find(s => s.id === 4779);
      const reconnect = session.find(s => s.id === 4778);
      const userLogoff = session.find(s => s.id === 4647);
      const logoff = session.find(s => s.id === 4634);
      return !!disconnect && !!reconnect && !!userLogoff && !!logoff
        && disconnect.record < reconnect.record
        && reconnect.record < userLogoff.record
        && userLogoff.record <= logoff.record
        && logoff.fields.LogonType === '10';
    });
    item('Alice RDP 断开(4779)→重连(4778)→注销(4647/4634) 同一 Logon ID',
      !!rdp,
      'Alice 的 RDP 会话先断开、重连，最后注销；四条事件应与 Type 10 的 4624 同 Logon ID。');
    item('已按事件 ID 查询 4624/4672/4634/4647 关联',
      ran(serverQuery, 'get-winevent', a => (a.detail || '').includes('4672')
        || (a.detail || '').includes('4634')),
      '用教案的 XPath 或 FilterHashtable 查询 4624,4672,4634,4647。');
  }

  if (mode === 'explicit-credentials') {
    const explicit = eventsOf(serverEvents, 4648)
      .filter(e => sameLogonName(e.fields.TargetUserName, 'alice')
        && !!e.fields.SubjectUserName
        && !sameLogonName(e.fields.SubjectUserName, 'alice'));
    item('4648 区分 Subject（调用者）与 Target（Alice）',
      explicit.length > 0,
      'runas /user:SERVER01\\Alice 后在管理员会话查询 4648。');
    item('guard：4648 带 SubjectLogonId 与进程信息',
      explicit.some(e => isRealLogonId(e.fields.SubjectLogonId)
        && !!e.fields.ProcessName));
    const netonly = serverEvents.filter(e => e.id === 4624
      && e.fields.LogonType === '9'
      && sameLogonName(e.fields.TargetOutboundUserName, 'alice'));
    item('runas /netonly 产生类型 9 记录（Target 为调用者，出站为 Alice）',
      netonly.length > 0
      && netonly.every(e => !sameLogonName(e.fields.TargetUserName, 'alice')),
      '执行 runas /netonly /user:SERVER01\\Alice cmd.exe 后查询 Type 9。');
    item('netonly 窗口内 whoami 本地身份仍是调用者而非 Alice',
      netonly.length > 0 && ran(serverQuery, 'whoami', a =>
        sameLogonName(a.principalName, netonly[0].fields.TargetUserName)
        && !!a.at && !!netonly[0].time && a.at >= netonly[0].time),
      '在 netonly 新窗口执行 whoami，确认本地身份没有切换。');
  }

  if (mode === 'credential-validation') {
    const validated = eventsOf(serverEvents, 4776);
    const aliceOk = validated.filter(e =>
      sameLogonName(e.fields.TargetUserName, 'alice')
      && normalizeLogonId(e.fields.Status) === '0x0'
      && sameLogonName(e.fields.Workstation, 'WS01'));
    const bobFail = validated.filter(e =>
      sameLogonName(e.fields.TargetUserName, 'bob')
      && (subStatus(e) === '0xc000006a'
        || (e.fields.Status || '').toLowerCase() === '0xc000006a'));
    item('4776 在验证方 SERVER01 记录 Alice NTLM 凭据验证成功',
      aliceOk.some(e => /MICROSOFT_AUTHENTICATION_PACKAGE_V1_0/i
        .test(e.fields.PackageName || '')),
      '查询 SERVER01 的 4776，核对 PackageName/TargetUserName/Workstation/Status。');
    item('Bob 错误密码产生 4776 失败与类型 3 的 4625',
      bobFail.length > 0
      && targetLogons(serverEvents, 4625, 'bob', 3).filter(fromWs01).length > 0,
      '在 WS01 用 Bob 错误密码尝试 net use \\\\SERVER01\\Reports 一次。');
    item('guard：Alice 类型 3 的 4624 认证包不是 Kerberos',
      aliceNetwork.length > 0 && aliceNetwork.every(e =>
        !/kerberos/i.test(e.fields.AuthenticationPackageName || '')));
    item('guard：工作组本地认证未伪造 Kerberos 事件（4768/4769/4771）',
      eventsOf(serverEvents, 4768, 4769, 4771).length === 0
      && eventsOf(clientEvents, 4768, 4769, 4771).length === 0);
    item('已查询 4776 凭据验证事件',
      ran(serverQuery, 'get-winevent', a => (a.detail || '').includes('4776')),
      '在管理员 PowerShell 查询 4776。');
  }

  if (mode === 'xpath-wevtutil') {
    item('已用 wevtutil qe 查询 Security 4624/4625',
      ran(serverQuery, 'wevtutil', a => /security/i.test(a.detail || '')
        && (a.detail || '').includes('4624')),
      '执行 wevtutil qe Security /q:"*[System[(EventID=4624 or EventID=4625)]]" /rd:true /c:10 /f:text。');
    item('已用 FilterXPath 精确匹配 TargetUserName=Alice',
      ran(serverQuery, 'get-winevent', a =>
        /TargetUserName/.test(a.detail || '') && /alice/i.test(a.detail || '')),
      "执行 Get-WinEvent -FilterXPath \"*[System[EventID=4624] and EventData[Data[@Name='TargetUserName']='Alice']]\"。");
    item('已分别查询 Alice 失败登录与类型 3 成功登录',
      ran(serverQuery, 'get-winevent', a => (a.detail || '').includes('4625'))
      && aliceNetwork.length > 0,
      '再查 Alice 的 4625 与 Type 3 的 4624，写出查询条件含义。');
    item('guard：精确字段匹配有真实命中（Target=Alice 且 Subject 非 Alice）',
      serverEvents.some(e => e.id === 4624
        && sameLogonName(e.fields.TargetUserName, 'alice')
        && !sameLogonName(e.fields.SubjectUserName, 'alice')));
  }

  if (mode === 'investigate') {
    const bobFail = targetLogons(serverEvents, 4625, 'bob', 3)
      .filter(e => fromWs01(e) && subStatus(e) === '0xc000006a');
    const disconnected = aliceRemote.find(e => {
      const session = sessionEvents(serverEvents, e.fields.TargetLogonId);
      return session.some(s => s.id === 4779)
        && !session.some(s => s.id === 4634 || s.id === 4647);
    });
    const special = eventsOf(serverEvents, 4672).find(e =>
      targetLogons(serverEvents, 4624, 'labadmin').some(a =>
        normalizeLogonId(a.fields.TargetLogonId)
          === normalizeLogonId(e.fields.SubjectLogonId)));
    item('证据：Bob 类型 3 失败登录（来源 WS01，SubStatus 0xC000006A）',
      bobFail.length > 0);
    item('证据：Alice 类型 3 网络登录（来源 WS01，有 Logon ID）',
      aliceNetwork.some(e => isRealLogonId(e.fields.TargetLogonId)));
    item('证据：Alice 远程交互登录已断开但未注销（4779 无 4634/4647）',
      !!disconnected,
      '让 Alice 重新 RDP 登录并断开（不要注销），再做调查。');
    item('证据：LabAdmin 4672 与对应 4624 可按 Logon ID 关联',
      !!special);
    const report = fsFileText(fsState(world, serverId),
      'C:\\WinLab\\LogonAudit\\investigation.txt') || '';
    const mentions = (needle?: string | null) => !!needle
      && report.toLowerCase().includes(needle.toLowerCase());
    item('调查结论已写入 investigation.txt 且 Logon ID 为实际观察值',
      mentions('bob') && mentions('0xc000006a')
      && aliceNetwork.some(e => mentions(normalizeLogonId(e.fields.TargetLogonId)))
      && !!disconnected
      && mentions(normalizeLogonId(disconnected.fields.TargetLogonId))
      && mentions('4779') && mentions('4672'),
      '把五项结论写入 C:\\WinLab\\LogonAudit\\investigation.txt，Logon ID 用实际值。');
    item('结论指出 4624 不能证明文件被读取（需 5140/5145 或 SACL 证据）',
      /5140|5145|SACL/i.test(report),
      '在结论中说明共享/文件访问需要 5140/5145 与文件审核 SACL 的对象访问证据。');
  }

  if (mode === 'restore') {
    item('WS01 已删除本实验 Reports 连接',
      ran(clientQuery, 'net-use-delete', a => /reports/i.test(a.detail || '')),
      '在 WS01 执行 net use \\\\SERVER01\\Reports /delete。');
    const smb = world?.getMachine(serverId)?.getVolatile<{
      sessions?: Array<{ trees?: Record<string, unknown> }>;
    }>('lab.smbServer');
    item('guard：SERVER01 无仍连接 Reports 的 SMB 会话树',
      !!smb && (smb.sessions || []).every(s =>
        !Object.keys(s.trees || {}).some(t => t.toLowerCase() === 'reports')));
    const disconnectedSessions = aliceRemote.filter(e =>
      sessionEvents(serverEvents, e.fields.TargetLogonId)
        .some(s => s.id === 4779));
    item('Alice 断开的远程会话已注销（4634 与 Type 10 的 4624 同 Logon ID）',
      disconnectedSessions.length > 0
      && disconnectedSessions.every(e =>
        sessionEvents(serverEvents, e.fields.TargetLogonId)
          .some(s => s.id === 4634 && s.record > e.record)),
      '注销 Task 9 断开的 Alice 远程会话。');
    item('guard：审核子类别保持预置（Logon 成功+失败、Logoff 成功）',
      logonMode === 3 && auditSubcategoryMode(serverState, 'logoff') === 1
      && (auditSubcategoryMode(serverState, 'specialLogon') ?? 0) >= 1
      && auditSubcategoryMode(serverState, 'credentialValidation') === 3);
    item('guard：历史日志保留且未清空 Security（无 1102，4624 仍在）',
      eventsOf(serverEvents, 4624).length > 0
      && eventsOf(serverEvents, 1102).length === 0);
  }
  return done();
};
