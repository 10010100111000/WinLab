import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  RemoteEvidence, itemCollector, sameName, type RemoteSnapshot
} from './RemoteLabSnapshot';

export const WINRM_LAB_CHECK = 'machine.winrmLab';
const parametersSchema = z.object({
  clientId: z.string().min(1),
  serverId: z.string().min(1),
  fileId: z.string().min(1),
  mode: z.enum(['where', 'service-listener', 'wsman-layers', 'cert-trustedhosts',
    'endpoint', 'sessions', 'objects', 'second-hop', 'logs', 'investigate-restore'])
});

/** Lab 30 checkpoints: real cross-machine WinRM — WS01 client audit,
 * SERVER01 type-3 logons, wsmprovhost host processes, endpoint ACL,
 * persistent runspace state, serialized objects, FILE01 second hop. */
export const checkWinrmLab: CustomCheckHandler = async (input, { world }) => {
  const { clientId, serverId, fileId, mode } = parametersSchema.parse(input);
  const { item, done } = itemCollector();
  const client = new RemoteEvidence(
    world?.getMachine(clientId)?.getVolatile<RemoteSnapshot>('lab.remote'));
  const server = new RemoteEvidence(
    world?.getMachine(serverId)?.getVolatile<RemoteSnapshot>('lab.remote'));
  const file = new RemoteEvidence(
    world?.getMachine(fileId)?.getVolatile<RemoteSnapshot>('lab.remote'));
  if (!client.snap || !server.snap) {
    item('模拟状态已发布', false,
      '先打开 WS01 与 SERVER01 桌面，等待两台机器启动完成。');
    return done();
  }
  const alice = server.user('alice'), bob = server.user('bob');
  const exec = server.snap.executions || [];
  const remoteExec = (re: RegExp, kind?: string) => exec.some(e =>
    (!kind || e.kind === kind) && re.test(String(e.script || '')) && e.ok === true);
  const invokeOk = client.did('invoke-command', true);

  if (mode === 'where') {
    item('WS01 本地 hostname/whoami 已观察',
      client.did('hostname', true, a => a.detail === 'WS01')
      && client.did('whoami', true),
      '在 WS01 PowerShell 执行 hostname 与 whoami。');
    item('Invoke-Command -UseSSL 已在 SERVER01 以 Alice 执行',
      invokeOk && server.did('winrm-invoke', true,
        a => sameName(a.principalName, 'alice')),
      "Invoke-Command -ComputerName SERVER01 -UseSSL -Credential $cred -ScriptBlock { hostname; whoami; $PID }");
    item('远程脚本块查询 hostname/whoami/$PID（服务端求值）',
      remoteExec(/hostname/i) && remoteExec(/whoami/i),
      '远程脚本块中包含 hostname 与 whoami。');
    item('guard：远程宿主进程在 SERVER01 且身份为普通 Alice',
      exec.some(e => Number(e.hostPid) > 0 && sameName(String(e.userName), 'alice'))
      && !!alice);
  }
  if (mode === 'service-listener') {
    item('已查询 WinRM 服务状态',
      server.did('get-service', true, a => /WinRM/i.test(a.detail || '')),
      '在 SERVER01 执行 Get-Service WinRM。');
    item('已枚举 WinRM 监听器（Transport/Port/Hostname/Thumbprint）',
      server.did('winrm-enumerate', true),
      '在 SERVER01 执行 winrm enumerate winrm/config/listener。');
    item('guard：WinRM Running、HTTPS 5986 监听器启用且证书名 SERVER01',
      server.snap.services?.WinRM?.status === 'Running'
      && (server.snap.config?.winrm?.listeners || []).some(l =>
        l.transport === 'HTTPS' && l.port === 5986 && l.enabled
        && sameName(l.hostname, 'SERVER01') && !!l.thumbprint)
      && (server.snap.ports || []).some(p => p.port === 5986
        && p.serviceName === 'WinRM'));
    item('WS01 Test-NetConnection SERVER01 -Port 5986 成功（仅 TCP）',
      client.did('test-netconnection', true,
        a => /SERVER01:5986/i.test(a.detail || '') && a.tcpTestSucceeded === true),
      '在 WS01 执行 Test-NetConnection SERVER01 -Port 5986。');
  }
  if (mode === 'wsman-layers') {
    item('匿名 Test-WSMan 成功（不代表有执行权）',
      client.did('test-wsman', true, a => a.authenticated === false),
      '在 WS01 执行 Test-WSMan -ComputerName SERVER01 -UseSSL。');
    item('带凭据 Test-WSMan 成功（认证层）',
      client.did('test-wsman', true, a => a.authenticated === true),
      'Test-WSMan -ComputerName SERVER01 -UseSSL -Authentication Negotiate -Credential $cred');
    item('已核对 WinRM 防火墙入站规则',
      server.did('get-netfirewallrule', true)
      || client.did('get-netfirewallrule', true),
      "在 SERVER01 执行 Get-NetFirewallRule -Enabled True -Direction Inbound | Where-Object DisplayName -Match 'Remote Management'。");
    item('监听器禁用时 TCP/WS-Man 失败、恢复后成功（分层证据）',
      server.did('winrm-set', true, a => a.enabled === false)
      && (client.did('test-wsman', false) || client.did('test-netconnection', false,
        a => /5986/.test(a.detail || '')))
      && server.did('winrm-set', true, a => a.enabled === true),
      '在 SERVER01 用 winrm set 禁用 HTTPS 监听器，WS01 复测失败后恢复启用。');
  }
  if (mode === 'cert-trustedhosts') {
    item('已查询客户端 TrustedHosts 与 Auth',
      client.did('wsman-get', true, a => /TrustedHosts/i.test(a.detail || ''))
      && client.did('wsman-get', true, a => /Client\\Auth/i.test(a.detail || '')),
      'Get-Item WSMan:\\localhost\\Client\\TrustedHosts 与 ...\\Client\\Auth\\*');
    item('已查询服务端 Auth（winrm get / WSMan:）',
      server.did('winrm-get', true, a => a.detail === 'service')
      || server.did('wsman-get', true, a => /Service\\Auth/i.test(a.detail || '')),
      '在 SERVER01 执行 winrm get winrm/config/service。');
    item('用 IP 连接因证书名不匹配被拒（未跳过证书检查）',
      client.did('invoke-command', false, a => a.stage === 'certificate')
      || client.did('test-wsman', false, a => a.stage === 'certificate'),
      '用 Invoke-Command -ComputerName 192.168.50.10 -UseSSL 尝试，观察证书名错误。');
    item('guard：TrustedHosts 未使用通配符、HTTPS 监听器证书名正确',
      !(client.snap.config?.winrm?.trustedHosts || '').includes('*')
      && (server.snap.config?.winrm?.listeners || []).some(l =>
        l.transport === 'HTTPS' && sameName(l.hostname, 'SERVER01')));
  }
  if (mode === 'endpoint') {
    item('已查询会话配置端点（Get-PSSessionConfiguration）',
      server.did('get-pssessionconfiguration', true),
      '在 SERVER01 执行 Get-PSSessionConfiguration。');
    item('Alice 可用 WinLab.ReadOnly 端点执行 whoami',
      server.did('winrm-invoke', true,
        a => a.endpoint === 'WinLab.ReadOnly'
          && sameName(a.principalName, 'alice')),
      'Invoke-Command ... -ConfigurationName WinLab.ReadOnly -ScriptBlock { whoami }');
    item('Bob 被同一端点拒绝（认证成功但端点 ACL 拒绝）',
      server.did('winrm-endpoint', false,
        a => sameName(a.principalName, 'bob')),
      '用 Bob 凭据对 WinLab.ReadOnly 端点执行 whoami，预期拒绝。');
    item('guard：Remote Management Users 含 Alice 不含 Bob，宿主身份为连接用户',
      !!alice && !!bob
      && (server.group('S-1-5-32-580')?.memberSids || []).includes(alice.sid)
      && !(server.group('S-1-5-32-580')?.memberSids || []).includes(bob.sid)
      && exec.some(e => sameName(String(e.userName), 'alice')
        && Number(e.hostPid) > 0));
  }
  if (mode === 'sessions') {
    item('一次性 Invoke-Command 变量不跨调用保留（两次独立调用）',
      exec.filter(e => e.kind === 'winrm-invoke'
        && /lesson/.test(String(e.script || ''))).length >= 2,
      '两次 Invoke-Command 分别设置与读取 $lesson，第二次应为空。');
    item('New-PSSession 已创建持久会话',
      client.did('new-pssession', true) && server.did('winrm-session', true),
      '$s = New-PSSession -ComputerName SERVER01 -UseSSL -Credential $cred');
    item('持久会话全局变量跨 Invoke-Command -Session 保留',
      exec.filter(e => e.kind === 'winrm-session'
        && /global:lesson/.test(String(e.script || ''))).length >= 2,
      "Invoke-Command -Session $s -ScriptBlock { $global:lesson = 'persistent' } 后再读取。");
    item('Enter-PSSession 交互执行且 Exit 后会话保留',
      client.did('enter-pssession', true)
      && client.did('exit-pssession', true, a => a.sessionRetained === true),
      'Enter-PSSession -Session $s，执行 hostname，Exit-PSSession 返回。');
    item('Remove-PSSession 后旧会话调用失败',
      client.did('remove-pssession', true)
      && client.did('invoke-command', false),
      'Remove-PSSession $s 后再 Invoke-Command -Session $s 应失败；随后重建 $s。');
  }
  if (mode === 'objects') {
    item('远程 Get-Process 对象已返回（序列化快照）',
      remoteExec(/Get-Process/i),
      '$remote = Invoke-Command -Session $s -ScriptBlock { Get-Process -Id $PID }');
    item('已用 $using: 按值传递本地变量',
      remoteExec(/\$using:/i),
      "Invoke-Command -Session $s -ScriptBlock { $using:label }");
    item('已用 -ArgumentList 传参',
      server.did('winrm-session-invoke', true,
        a => /param\(/i.test(a.detail || ''))
      || remoteExec(/param\(/i),
      'Invoke-Command -Session $s -ScriptBlock { param($name) $name } -ArgumentList $label');
    item('guard：远程执行宿主 PID 与本地进程不同（来源元数据）',
      exec.some(e => Number(e.hostPid) > 0));
  }
  if (mode === 'second-hop') {
    item('WS01 到 FILE01 TCP 445 可达',
      client.did('test-netconnection', true,
        a => /FILE01:445/i.test(a.detail || '')),
      '在 WS01 执行 Test-NetConnection FILE01 -Port 445。');
    item('第一跳会话内访问 \\\\FILE01\\Public 被拒（无可复用凭据）',
      server.did('smb-list', false, a => a.explicitCredential === false)
      || file.did('smb-list', false, a => a.stage === 'second-hop'),
      "Invoke-Command -Session $s -ScriptBlock { Get-ChildItem '\\\\FILE01\\Public' }");
    item('显式 FILE01 凭据对照访问成功（共享本身正常）',
      file.did('smb-list', true)
      || client.did('smb-list', true, a => a.explicitCredential === true),
      "Get-ChildItem '\\\\FILE01\\Public' -Credential $fileCred（FILE01\\shareuser）。");
    item('guard：第一跳 WinRM 会话本身仍可用（失败在第二跳认证层）',
      server.did('winrm-session-invoke', true)
      || server.did('winrm-invoke', true));
  }
  if (mode === 'logs') {
    item('已列举 WinRM/PowerShell 日志通道',
      server.did('get-winevent', true, a => /WinRM|PowerShell/i.test(a.detail || '')),
      "Get-WinEvent -ListLog '*WinRM*','*PowerShell*'。");
    item('已查询 WinRM Operational 日志',
      server.did('get-winevent', true,
        a => /WinRM\/Operational/i.test(a.detail || '')),
      "Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-WinRM/Operational' }。");
    item('guard：Security 有类型 3 网络登录 4624（WinRM）',
      server.events(4624, e => e.data?.LogonType === '3').length > 0);
    item('guard：WinRM Operational 有会话建立事件',
      server.events(6).length > 0);
  }
  if (mode === 'investigate-restore') {
    item('案例一：防火墙规则禁用导致 TCP 5986 失败、恢复后成功',
      server.did('disable-netfirewallrule', true,
        a => /WINRM/i.test(a.detail || ''))
      && client.did('test-netconnection', false,
        a => /5986/.test(a.detail || ''))
      && server.did('enable-netfirewallrule', true,
        a => /WINRM/i.test(a.detail || '')),
      '禁用 WINRM-HTTPS-In-TCP 后复测，再重新启用。');
    item('案例二：证书名不匹配已定位（IP 连接被拒）',
      client.did('invoke-command', false, a => a.stage === 'certificate')
      || client.did('test-wsman', false, a => a.stage === 'certificate'),
      '用 IP 连接观察证书阶段失败，不要跳过证书检查。');
    item('案例三：端点授权拒绝已定位（Bob）',
      server.did('winrm-endpoint', false,
        a => sameName(a.principalName, 'bob')),
      '用 Bob 对 WinLab.ReadOnly 端点执行，定位到端点 ACL 层。');
    item('恢复：PSSession 已移除、监听器启用、WinRM 运行、日志保留',
      client.did('remove-pssession', true)
      && (server.snap.config?.winrm?.listeners || []).some(l =>
        l.transport === 'HTTPS' && l.enabled)
      && server.snap.services?.WinRM?.status === 'Running'
      && server.events(4624).length > 0,
      'Remove-PSSession 全部会话，确认监听器/防火墙恢复，不清日志。');
  }
  return done();
};
