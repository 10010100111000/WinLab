import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB30_DOC_SECTIONS } from '../generated/lab30Doc';

/**
 * Lab 30：WinRM 与 PowerShell Remoting (docs/labs/WinLab-Lab30.md).
 * WS01 client, SERVER01 target (HTTPS listener 5986, certificate name
 * SERVER01, WinLab.ReadOnly endpoint for Alice), FILE01 second-hop
 * share. The host gates resolution/TCP/firewall/service/listener/
 * certificate name; SERVER01's guest authenticates (type 3 logon),
 * checks endpoint ACL and runs the scriptblock in a wsmprovhost
 * process under the connection user's token. Adaptations: Task 3/10
 * faults are injected by the student toggling listener/firewall;
 * the second-hop contrast uses an explicit FILE01 credential.
 */
const clientId = 'ws-01';
const serverId = 'server-01';
const fileId = 'file-01';
function winrmLab(mode: string, label: string): CheckRule {
  return { type: 'custom', capability: 'local-sam', handler: 'machine.winrmLab',
    parameters: { clientId, serverId, fileId, mode }, label };
}
const task = (id: string, title: string, targetMachine: string, body: string,
  code: string, mode: string, label: string) => ({
  id, title, targetMachine,
  docHtml: LAB30_DOC_SECTIONS[title], body, code, check: winrmLab(mode, label)
});
const machine = (id: string, name: string, kind: 'windows-workstation' | 'windows-server',
  ip: string, badge: string, services?: Record<string, 'running' | 'stopped'>) => ({
  id, displayName: name, kind,
  osProfileId: kind === 'windows-server' ? 'windows-server-2025' : 'windows-11-workstation',
  osProfileVersion: 'winlab-1', roleBadge: badge,
  nics: [{ name: 'Ethernet', segmentId: 'seg-lan-01', ip, prefixLength: 24, dns: [] }],
  ...(services ? { initialServices: services } : {}),
  initialPower: 'running' as const
});

export const WINDOWS_WINRM_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-winrm',
  title: 'Lab 30：WinRM 与 PowerShell Remoting',
  summary: 'WS01 通过 WinRM HTTPS 在 SERVER01 以连接用户令牌执行脚本：TCP、WS-Man、证书、认证、端点 ACL 分层；一次性调用不保留变量，持久 PSSession 保留；第一跳成功不自动授权第二跳。',
  difficulty: 'intermediate',
  estimatedMinutes: 135,
  capabilities: ['local-sam', 'filesystem'],
  topology: {
    segments: [{ id: 'seg-lan-01', name: 'Teaching LAN', cidr: '192.168.50.0/24', gateway: '192.168.50.1' }],
    machines: [
      machine(clientId, 'WS01', 'windows-workstation', '192.168.50.20', 'Client'),
      machine(serverId, 'SERVER01', 'windows-server', '192.168.50.10', 'Server', { WinRM: 'running' }),
      machine(fileId, 'FILE01', 'windows-server', '192.168.50.30', 'File Server', { LanmanServer: 'running' })
    ]
  },
  credentials: [
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: 'WS01 客户端桌面账户' },
    { machine: 'SERVER01', username: 'LabAdmin', password: 'Password123!', administrator: true, note: 'SERVER01 教学管理员' },
    { machine: 'SERVER01', username: 'alice', password: 'WinLab2026!', note: '普通用户，Remote Management Users + WinLab.ReadOnly 端点' },
    { machine: 'SERVER01', username: 'bob', password: 'WinLab2026!', note: '普通用户，无端点授权' },
    { machine: 'FILE01', username: 'LabAdmin', password: 'Password123!', administrator: true, note: 'FILE01 教学管理员' },
    { machine: 'FILE01', username: 'shareuser', password: 'WinLab2026!', note: 'FILE01 Public 共享只读账户' }
  ],
  localGroups: [
    { machine: 'SERVER01', name: 'Remote Management Users', description: 'Members can access WMI resources over management protocols', members: ['alice'] }
  ],
  setup: {
    steps: [
      { action: 'machine.setIdentity', machineId: clientId,
        parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true } },
      { action: 'machine.setIdentity', machineId: serverId,
        parameters: { computerName: 'SERVER01', adminPassword: 'Password123!', skipOobe: true } },
      { action: 'machine.setIdentity', machineId: fileId,
        parameters: { computerName: 'FILE01', adminPassword: 'Password123!', skipOobe: true } }
    ]
  },
  tasks: [
    task('where', 'Task 1：命令究竟在哪里运行', clientId,
      'WS01 PowerShell 先本地 hostname、whoami、$PID；Get-Credential SERVER01\\Alice 后 Invoke-Command -UseSSL 远程执行 hostname、whoami、$PID。本地身份不变；远程脚本在 SERVER01 的宿主进程以 Alice 令牌运行，输出流返回客户端。变量在哪端求值看 $env:COMPUTERNAME。',
      "hostname\nwhoami\n$PID\n$cred = Get-Credential 'SERVER01\\Alice'\nInvoke-Command -ComputerName SERVER01 -UseSSL -Credential $cred -ScriptBlock { hostname; whoami; $PID; $env:COMPUTERNAME }",
      'where', '本地与远程机器/身份/PID 分离'),
    task('service-listener', 'Task 2：认识 WinRM 服务与监听器', serverId,
      'SERVER01：Get-Service WinRM、winrm enumerate winrm/config/listener（Transport/Address/Port/Hostname/CertificateThumbprint/ListeningOn）、Get-NetTCPConnection 看 5986。服务运行不保证有可用监听器。WS01 Test-NetConnection SERVER01 -Port 5986 只证明 TCP。',
      "Get-Service WinRM\nwinrm enumerate winrm/config/listener\nGet-NetTCPConnection -State Listen -LocalPort 5985,5986\n# WS01:\nTest-NetConnection SERVER01 -Port 5986",
      'service-listener', '服务/监听器/TCP 分层'),
    task('wsman-layers', 'Task 3：从 TCP 连通性到 WS-Man 响应', clientId,
      'WS01 依次 Test-WSMan 匿名与带凭据（匿名 Identify 成功不代表有执行权）。SERVER01 核对 WinRM 防火墙规则。然后故障注入：SERVER01 提升 PowerShell 用 winrm set 禁用 HTTPS 监听器，WS01 复测 Test-WSMan/Test-NetConnection 失败并判断层次；恢复启用监听器后再测成功。',
      "Test-WSMan -ComputerName SERVER01 -UseSSL\nTest-WSMan -ComputerName SERVER01 -UseSSL -Authentication Negotiate -Credential $cred\n# SERVER01 提升 PowerShell:\nwinrm set winrm/config/listener?Address=*+Transport=HTTPS '@{Enabled=\"false\"}'\n# WS01 复测后 SERVER01 恢复:\nwinrm set winrm/config/listener?Address=*+Transport=HTTPS '@{Enabled=\"true\"}'",
      'wsman-layers', 'TCP/WS-Man/认证失败层次可区分'),
    task('cert-trustedhosts', 'Task 4：认证、证书与 TrustedHosts', clientId,
      'WS01 查询 WSMan: 客户端 TrustedHosts 与 Auth；SERVER01 winrm get winrm/config/service。Negotiate 不等于 Kerberos（工作组通常 NTLM）。用 IP 192.168.50.10 -UseSSL 连接应因证书名不匹配被拒——不许跳过证书检查。TrustedHosts 不授予服务端登录权限，本实验 HTTPS 不改它、不用通配符。',
      "Get-Item WSMan:\\localhost\\Client\\TrustedHosts\nGet-Item WSMan:\\localhost\\Client\\Auth\\*\n# SERVER01:\nwinrm get winrm/config/service\n# WS01 证书名对照（预期失败）:\nInvoke-Command -ComputerName 192.168.50.10 -UseSSL -Credential $cred -ScriptBlock { whoami }",
      'cert-trustedhosts', '证书验证与用户认证分离'),
    task('endpoint', 'Task 5：端点授权与远程执行身份', serverId,
      'SERVER01 Get-PSSessionConfiguration 看端点 Permission/RunAsUser，按 SID 查 Remote Management Users。WS01 用 Alice 对 WinLab.ReadOnly 端点执行 whoami 成功；用 Bob 凭据（Get-Credential SERVER01\\Bob）对同一端点执行应被端点 ACL 拒绝。组成员不等于所有端点可访问；连接成功不等于管理员。',
      "Get-PSSessionConfiguration | Select-Object Name,Permission,RunAsUser\nGet-LocalGroupMember -SID 'S-1-5-32-580'\n# WS01:\nInvoke-Command -ComputerName SERVER01 -UseSSL -Credential $cred -ConfigurationName WinLab.ReadOnly -ScriptBlock { whoami }",
      'endpoint', 'Alice/Bob 端点授权不同，宿主身份为连接用户'),
    task('sessions', 'Task 6：一次性命令与持久会话', clientId,
      '两次独立 Invoke-Command 设置/读取 $lesson（第二次为空）。New-PSSession 建 $s，Invoke-Command -Session 设置并读取 $global:lesson；Enter-PSSession -Session $s 执行 hostname 后 Exit-PSSession（$s 仍可用）；Get-PSSession 记录状态；Remove-PSSession $s 后再调用应失败；最后重建 $s 供后续任务。',
      "Invoke-Command -ComputerName SERVER01 -UseSSL -Credential $cred -ScriptBlock { $lesson = 'first'; $lesson }\nInvoke-Command -ComputerName SERVER01 -UseSSL -Credential $cred -ScriptBlock { Get-Variable lesson -ErrorAction SilentlyContinue }\n$s = New-PSSession -ComputerName SERVER01 -UseSSL -Credential $cred\nGet-PSSession\nInvoke-Command -Session $s -ScriptBlock { $global:lesson = 'persistent' }\nInvoke-Command -Session $s -ScriptBlock { $global:lesson }\nEnter-PSSession -Session $s\n# 远程提示符内: hostname 然后 Exit-PSSession\nRemove-PSSession $s\nInvoke-Command -Session $s -ScriptBlock { hostname }\n$s = New-PSSession -ComputerName SERVER01 -UseSSL -Credential $cred",
      'sessions', '临时/持久/交互/移除会话语义分离'),
    task('objects', 'Task 7：远程对象与变量传递', clientId,
      '本地与远程 Get-Process -Id $PID 对照 PSObject.TypeNames（远程为 Deserialized.* 快照，带 PSComputerName/RunspaceId，不是本机进程句柄）。$label 用 $using: 与 -ArgumentList 按值传入；远程直接 $label 在远程作用域查找。',
      "$local = Get-Process -Id $PID\n$remote = Invoke-Command -Session $s -ScriptBlock { Get-Process -Id $PID }\n$local.PSObject.TypeNames\n$remote.PSObject.TypeNames\n$remote | Select-Object Id,ProcessName,PSComputerName,RunspaceId\n$label = 'WinLab'\nInvoke-Command -Session $s -ScriptBlock { $using:label }\nInvoke-Command -Session $s -ScriptBlock { param($name) $name } -ArgumentList $label",
      'objects', '序列化快照与按值传递'),
    task('second-hop', 'Task 8：第二跳问题与凭据边界', clientId,
      'WS01 先 Test-NetConnection FILE01 -Port 445。从第一跳会话内 Get-ChildItem \\\\FILE01\\Public 应被拒（远程上下文不携带可复用凭据；工作组独立 SAM 也是身份边界）。对照：WS01 用显式 FILE01\\shareuser 凭据访问同一共享成功，证明共享正常。区分网络可达、第一跳认证、第二跳认证、文件授权；本课不启用委派/CredSSP。',
      "Test-NetConnection FILE01 -Port 445\nInvoke-Command -Session $s -ScriptBlock { Test-NetConnection FILE01 -Port 445; Get-ChildItem '\\\\FILE01\\Public' -ErrorAction Stop }\n$fileCred = Get-Credential 'FILE01\\shareuser'\nGet-ChildItem '\\\\FILE01\\Public' -Credential $fileCred",
      'second-hop', '第一跳成功不自动授权第二跳'),
    task('logs', 'Task 9：通过日志重建远程管理活动', serverId,
      'SERVER01 列举 WinRM/PowerShell 通道，查询 WinRM Operational 与 Security 4624/4625 结构化字段（TargetUserName、LogonType、IpAddress）。WinRM 通常为类型 3 网络登录；不是每条命令都产生新 4624；无日志不证明未执行。',
      "Get-WinEvent -ListLog '*WinRM*','*PowerShell*' | Select-Object LogName,IsEnabled,RecordCount\nGet-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-WinRM/Operational'; StartTime=(Get-Date).AddMinutes(-60) } -MaxEvents 30 | Select-Object TimeCreated,Id,Message\nGet-WinEvent -FilterHashtable @{ LogName='Security'; Id=4624,4625; StartTime=(Get-Date).AddMinutes(-60) } -MaxEvents 50",
      'logs', 'WinRM 与类型 3 登录证据关联'),
    task('investigate-restore', 'Task 10：独立调查与恢复', serverId,
      '三案例依次定位：①SERVER01 禁用 WINRM-HTTPS-In-TCP 规则，WS01 TCP 5986 失败后重新启用复测；②IP 连接证书名失败（已在 Task 4 定位，不要跳过证书检查）；③Bob 端点拒绝（Task 5）。不得关防火墙/跳证书/授所有人管理员。最后 Remove-PSSession 全部会话，确认监听器与防火墙恢复、日志保留。',
      "# SERVER01 提升 PowerShell:\nDisable-NetFirewallRule -Name WINRM-HTTPS-In-TCP\n# WS01:\nTest-NetConnection SERVER01 -Port 5986\n# SERVER01 修复:\nEnable-NetFirewallRule -Name WINRM-HTTPS-In-TCP\n# WS01:\nRemove-PSSession $s",
      'investigate-restore', '三层故障定位与环境恢复')
  ]
});
