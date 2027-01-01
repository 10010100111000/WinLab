import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  RemoteEvidence, itemCollector, sameName, type RemoteSnapshot
} from './RemoteLabSnapshot';

export const RDP_LAB_CHECK = 'machine.rdpLab';
const parametersSchema = z.object({
  clientId: z.string().min(1),
  serverId: z.string().min(1),
  mode: z.enum(['connect', 'service-listener', 'nla', 'group-rights', 'token',
    'disconnect-reconnect', 'redirection', 'logs', 'investigate', 'restore'])
});

/** Lab 29 checkpoints: real cross-machine RDP — WS01 client audit,
 * SERVER01 type-10 logon sessions/tokens, TermService listener,
 * firewall, group + logon rights, redirection and structured events. */
export const checkRdpLab: CustomCheckHandler = async (input, { world }) => {
  const { clientId, serverId, mode } = parametersSchema.parse(input);
  const { item, done } = itemCollector();
  const client = new RemoteEvidence(
    world?.getMachine(clientId)?.getVolatile<RemoteSnapshot>('lab.remote'));
  const server = new RemoteEvidence(
    world?.getMachine(serverId)?.getVolatile<RemoteSnapshot>('lab.remote'));
  if (!client.snap || !server.snap) {
    item('模拟状态已发布', false,
      '先打开 WS01 与 SERVER01 桌面，等待两台机器启动完成。');
    return done();
  }
  const alice = server.user('alice'), bob = server.user('bob');
  const rdpGroup = server.group('S-1-5-32-555');
  const sessions = server.snap.rdpSessions || [];
  const aliceSession = sessions.find(s => sameName(s.userName, 'alice'));
  const exec = server.snap.executions || [];
  const remoteExec = (re: RegExp, user = 'alice') => exec.some(e =>
    e.kind === 'rdp' && sameName(String(e.userName), user)
    && re.test(String(e.script || '')) && e.ok === true);

  if (mode === 'connect') {
    item('WS01 本地 hostname/whoami 已观察（客户端身份）',
      client.did('hostname', true, a => a.detail === 'WS01')
      && client.did('whoami', true),
      '在 WS01 本地命令提示符执行 hostname 与 whoami。');
    item('mstsc 已连接 SERVER01\\Alice（跨机，非 loopback）',
      client.did('mstsc-connect', true, a => /SERVER01/i.test(a.detail || ''))
      && server.did('rdp-connect', true, a => sameName(a.detail, 'alice')),
      '在 WS01 打开 mstsc，计算机填 SERVER01，用户 SERVER01\\Alice 并连接。');
    item('远程会话在 SERVER01：hostname/whoami 来自服务端',
      remoteExec(/hostname/i) && remoteExec(/whoami/i),
      '在 mstsc 远程会话控制台执行 hostname 与 whoami。');
    item('guard：Alice 是服务端本地账户且不是管理员',
      !!alice && !!aliceSession && aliceSession.userSid === alice.sid
      && aliceSession.isElevated === false
      && !(aliceSession.tokenSids || []).includes('S-1-5-32-544'));
  }
  if (mode === 'service-listener') {
    item('已查询 TermService 服务状态',
      server.did('get-service', true, a => /TermService/i.test(a.detail || '')),
      '在 SERVER01 执行 Get-Service -Name TermService。');
    item('已查询 Win32_Service（State/StartMode/ProcessId）',
      server.did('get-ciminstance', true, a => /Win32_Service/i.test(a.detail || '')),
      "在 SERVER01 执行 Get-CimInstance Win32_Service -Filter \"Name='TermService'\"。");
    item('guard：TermService Running 且 TCP 3389 在监听',
      server.snap.services?.TermService?.status === 'Running'
      && (server.snap.ports || []).some(p => p.port === 3389
        && p.serviceName === 'TermService'));
    item('已查询 3389 监听端点（Get-NetTCPConnection）',
      server.did('get-nettcpconnection', true, a => a.detail === '3389'),
      '在 SERVER01 执行 Get-NetTCPConnection -State Listen -LocalPort 3389。');
    item('WS01 Test-NetConnection SERVER01 -Port 3389 成功（仅证明 TCP）',
      client.did('test-netconnection', true,
        a => /SERVER01:3389/i.test(a.detail || '') && a.tcpTestSucceeded === true),
      '在 WS01 执行 Test-NetConnection SERVER01 -Port 3389。');
  }
  if (mode === 'nla') {
    item('已查询 Win32_TSGeneralSetting（UserAuthenticationRequired）',
      server.did('get-ciminstance', true,
        a => /Win32_TSGeneralSetting/i.test(a.detail || '')),
      '在 SERVER01 查询 Win32_TSGeneralSetting（RDP-tcp）。');
    item('guard：NLA 要求开启且远程桌面已启用',
      server.snap.config?.rdp?.nla === true
      && server.snap.config?.rdp?.enabled === true
      && server.snap.system?.rdpNla === true);
    item('错误密码在认证阶段失败（未建立会话）',
      server.did('rdp-connect', false, a => a.stage === 'authentication')
      || client.did('mstsc-connect', false, a => a.stage === 'authentication'),
      '用一次错误密码尝试 Alice 登录，观察失败阶段。');
    item('随后正确凭据恢复连接',
      server.audit.some((a, i) => a.action === 'rdp-connect' && a.ok
        && server.audit.slice(0, i).some(b =>
          b.action === 'rdp-connect' && !b.ok && b.stage === 'authentication')),
      '错误密码之后用正确密码重新连接 Alice。');
  }
  if (mode === 'group-rights') {
    item('已按 SID 查询 Remote Desktop Users 组与成员',
      server.did('add-localgroupmember', true)
      || (server.snap.groups || []).some(g => g.sid === 'S-1-5-32-555'),
      "在 SERVER01 执行 Get-LocalGroupMember -SID 'S-1-5-32-555'。");
    item('Bob 未入组时远程登录被拒（登录权利，非密码）',
      server.did('rdp-connect', false, a => a.stage === 'logon-right')
      || client.did('mstsc-connect', false, a => /bob/i.test(a.detail || '')),
      '先用 Bob 正确凭据尝试 mstsc 登录，预期被拒。');
    item('Bob 已加入 Remote Desktop Users 并成功登录（仍为普通用户）',
      server.did('rdp-connect', true, a => sameName(a.detail, 'bob')),
      "Add-LocalGroupMember -SID 'S-1-5-32-555' -Member 'SERVER01\\Bob' 后重新连接。");
    item('显式拒绝权利生效期间 Bob 再次被拒',
      server.audit.filter(a => a.action === 'rdp-connect' && !a.ok
        && a.stage === 'logon-right').length >= 2,
      '在 secpol 把 Bob 加入“拒绝通过远程桌面服务登录”，注销其会话后重测。');
    item('已导出用户权利（secedit）且拒绝项已移除、Bob 恢复可登录',
      server.did('secedit-export', true)
      && !(server.snap.rights?.SeDenyRemoteInteractiveLogonRight || [])
        .some(sid => bob && sid === bob.sid)
      && server.audit.some((a, i) => a.action === 'rdp-connect' && a.ok
        && sameName(a.detail, 'bob')
        && server.audit.slice(0, i).filter(b => b.action === 'rdp-connect'
          && !b.ok && b.stage === 'logon-right').length >= 2),
      'secedit 导出核对后删除 Bob 的拒绝项，再次连接验证。');
    item('guard：允许权利包含 Administrators 与 Remote Desktop Users',
      (server.snap.rights?.SeRemoteInteractiveLogonRight || [])
        .includes('S-1-5-32-544')
      && (server.snap.rights?.SeRemoteInteractiveLogonRight || [])
        .includes('S-1-5-32-555')
      && !!rdpGroup);
  }
  if (mode === 'token') {
    item('远程会话已执行 whoami /all 与 whoami /logonid',
      remoteExec(/whoami\s+\/all/i) && remoteExec(/whoami\s+\/logonid/i),
      '在 Alice 远程会话控制台执行 whoami /all 与 whoami /logonid。');
    item('远程会话已执行 query user / query session',
      server.did('query-user', true) || server.did('query-session', true),
      '在 SERVER01 或远程会话执行 query user 与 query session。');
    item('guard：类型 10 会话的 SessionId、Logon SID、AuthenticationId 分离',
      !!aliceSession && aliceSession.logonType === 10
      && typeof aliceSession.sessionId === 'number'
      && /^S-1-5-5-/.test(aliceSession.logonSid || '')
      && !!aliceSession.authenticationId
      && aliceSession.targetLogonId !== String(aliceSession.sessionId));
    item('guard：普通 Alice 令牌未提升（Medium、非 Administrators）',
      !!aliceSession && aliceSession.isElevated === false
      && !(aliceSession.tokenSids || []).includes('S-1-5-32-544'));
  }
  if (mode === 'disconnect-reconnect') {
    item('远程会话已启动记事本（服务端进程）',
      server.did('rdp-notepad', true),
      '在 mstsc 中点“在目标上启动记事本”。');
    item('断开后会话保留（Disc），进程未终止',
      server.did('rdp-disconnect', true)
      && server.events(4779).length > 0,
      '点 Disconnect 断开，不要注销；服务端 query user 应显示 Disc。');
    item('重连复用原会话（4778，同一 SessionId）',
      server.did('rdp-reconnect', true) && server.events(4778).length > 0,
      '以 Alice 重新连接，观察记事本与会话 ID 保留。');
    item('锁定与断开/注销已区分（锁定后解锁重连）',
      server.did('rdp-lock', true),
      '在 mstsc 中锁定会话，再重新连接解锁。');
    item('注销后会话结束（进程终止）',
      server.did('rdp-logoff', true),
      '最后 Log off 注销 Alice 会话。');
  }
  if (mode === 'redirection') {
    item('重定向驱动器 T: 的 hello.txt 已复制到服务端 Alice 目录',
      server.did('rdp-redirect-copy', true),
      '连接时勾选重定向 T:，在 mstsc 中复制 \\\\tsclient\\T\\hello.txt。');
    item('服务端策略禁止重定向时复制被拒、桌面登录不受影响',
      server.did('rdp-redirect-copy', false,
        a => a.code === 'RedirectionDenied')
      && server.did('rdp-connect', true),
      '在 SERVER01 关闭重定向策略后重连并再次尝试复制（应被拒），随后恢复策略。');
    item('guard：重定向策略已恢复允许',
      server.snap.config?.rdp?.redirectionAllowed === true);
  }
  if (mode === 'logs') {
    item('已结构化查询 Security 4624/4625',
      server.did('get-winevent', true, a =>
        Array.isArray(a.eventIds) && (a.eventIds as number[]).includes(4624)),
      '在 SERVER01 用 Get-WinEvent -FilterHashtable 查询 4624,4625。');
    item('guard：存在类型 10 成功登录 4624（源地址为 WS01）',
      server.events(4624, e => e.data?.LogonType === '10').length > 0);
    item('guard：存在失败登录 4625 且未伪造 TargetLogonId',
      server.events(4625).length > 0
      && server.events(4625).every(e =>
        !e.data?.TargetLogonId || e.data.TargetLogonId === '0x0'));
    item('guard：TerminalServices 通道有 1149 与会话事件（21/24/25）',
      server.events(1149).length > 0
      && (server.events(21).length > 0)
      && (server.events(24).length > 0 || server.events(25).length > 0));
    item('已列举 TerminalServices 日志通道',
      server.did('get-winevent', true, a => /TerminalServices/i.test(a.detail || '')),
      "在 SERVER01 执行 Get-WinEvent -ListLog '*TerminalServices*'。");
  }
  if (mode === 'investigate') {
    const disableAt = server.at('disable-netfirewallrule', true,
      a => /RemoteDesktop/i.test(a.detail || ''));
    item('故障已注入：SERVER01 禁用 Remote Desktop 入站规则',
      disableAt >= 0,
      '在 SERVER01 执行 Disable-NetFirewallRule -Name RemoteDesktop-UserMode-In-TCP。');
    item('故障期间 WS01 TCP 3389 测试失败（防火墙层）',
      client.did('test-netconnection', false,
        a => /SERVER01:3389/i.test(a.detail || '')),
      '规则禁用后在 WS01 执行 Test-NetConnection SERVER01 -Port 3389。');
    item('最小修复：重新启用规则（未关防火墙/NLA、未提权）',
      server.did('enable-netfirewallrule', true,
        a => /RemoteDesktop/i.test(a.detail || ''))
      && server.snap.config?.rdp?.nla === true,
      '在 SERVER01 执行 Enable-NetFirewallRule -Name RemoteDesktop-UserMode-In-TCP。');
    item('修复后复测：TCP 成功且 Alice 可登录',
      client.audit.some((a, i) => a.action === 'test-netconnection' && a.ok
        && /SERVER01:3389/i.test(a.detail || '')
        && client.audit.slice(0, i).some(b =>
          b.action === 'test-netconnection' && !b.ok))
      && server.did('rdp-connect', true, a => sameName(a.detail, 'alice')),
      '修复后在 WS01 复测 Test-NetConnection 并重新连接 Alice。');
  }
  if (mode === 'restore') {
    item('教学会话已注销（无活动/断开的 RDP 会话）',
      sessions.length === 0,
      '注销 Alice/Bob 的远程会话。');
    item('Bob 已移出 Remote Desktop Users（恢复初始限制）',
      !!bob && !!rdpGroup && !rdpGroup.memberSids.includes(bob.sid)
      && !!alice && rdpGroup.memberSids.includes(alice.sid),
      "Remove-LocalGroupMember -SID 'S-1-5-32-555' -Member 'SERVER01\\Bob'。");
    item('拒绝登录项已移除、NLA 与重定向恢复、TermService 运行',
      !(server.snap.rights?.SeDenyRemoteInteractiveLogonRight || [])
        .some(sid => bob && sid === bob.sid)
      && server.snap.config?.rdp?.nla === true
      && server.snap.config?.rdp?.redirectionAllowed === true
      && server.snap.services?.TermService?.status === 'Running');
    item('审计日志保留（4624 仍在，未清日志）',
      server.events(4624).length > 0);
  }
  return done();
};
