import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB29_DOC_SECTIONS } from '../generated/lab29Doc';

/**
 * Lab 29：RDP 远程桌面 (docs/labs/WinLab-Lab29.md). Two real machines:
 * WS01 (client) and SERVER01 (target) on 192.168.50.0/24. The host
 * protocol handler gates resolution/TCP 3389/firewall/TermService;
 * SERVER01's guest authenticates against its SAM, checks the
 * RemoteInteractive logon right and creates a type 10 session/token.
 * Adaptations vs the lesson: the remote desktop is rendered as a
 * teaching session console inside mstsc (commands really run on
 * SERVER01 under Alice's token); drive redirection copies through
 * the mstsc virtual-channel button; the Task 9 fault is injected by
 * the student disabling the firewall rule (no random teacher fault).
 */
const clientId = 'ws-01';
const serverId = 'server-01';
function rdpLab(mode: string, label: string): CheckRule {
  return { type: 'custom', capability: 'local-sam', handler: 'machine.rdpLab',
    parameters: { clientId, serverId, mode }, label };
}
const task = (id: string, title: string, targetMachine: string, body: string,
  code: string, mode: string, label: string) => ({
  id, title, targetMachine,
  docHtml: LAB29_DOC_SECTIONS[title], body, code, check: rdpLab(mode, label)
});

export const WINDOWS_RDP_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-rdp',
  title: 'Lab 29：RDP 远程桌面',
  summary: 'WS01 用 mstsc 连接 SERVER01：TCP 3389、防火墙、TermService、NLA、Remote Desktop Users 与登录权利分层决定结果；远程会话是服务端类型 10 登录，断开不等于注销，重定向资源来自客户端。',
  difficulty: 'intermediate',
  estimatedMinutes: 135,
  capabilities: ['local-sam', 'filesystem'],
  topology: {
    segments: [{ id: 'seg-lan-01', name: 'Teaching LAN', cidr: '192.168.50.0/24', gateway: '192.168.50.1' }],
    machines: [
      {
        id: clientId, displayName: 'WS01', kind: 'windows-workstation',
        osProfileId: 'windows-11-workstation', osProfileVersion: 'winlab-1', roleBadge: 'Client',
        nics: [{ name: 'Ethernet', segmentId: 'seg-lan-01', ip: '192.168.50.20', prefixLength: 24, dns: [] }],
        initialPower: 'running'
      },
      {
        id: serverId, displayName: 'SERVER01', kind: 'windows-server',
        osProfileId: 'windows-server-2025', osProfileVersion: 'winlab-1', roleBadge: 'Server',
        nics: [{ name: 'Ethernet', segmentId: 'seg-lan-01', ip: '192.168.50.10', prefixLength: 24, dns: [] }],
        initialServices: { TermService: 'running' },
        initialPower: 'running'
      }
    ]
  },
  credentials: [
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: 'WS01 客户端桌面账户' },
    { machine: 'SERVER01', username: 'LabAdmin', password: 'Password123!', administrator: true, note: 'SERVER01 教学管理员（管理控制台）' },
    { machine: 'SERVER01', username: 'alice', password: 'WinLab2026!', note: '普通用户，Remote Desktop Users 成员' },
    { machine: 'SERVER01', username: 'bob', password: 'WinLab2026!', note: '普通用户，初始无远程桌面登录权利' }
  ],
  localGroups: [
    { machine: 'SERVER01', name: 'Remote Desktop Users', description: 'Members can log on remotely', members: ['alice'] }
  ],
  setup: {
    steps: [
      { action: 'machine.setIdentity', machineId: clientId,
        parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true } },
      { action: 'machine.setIdentity', machineId: serverId,
        parameters: { computerName: 'SERVER01', adminPassword: 'Password123!', skipOobe: true } }
    ]
  },
  tasks: [
    task('connect', 'Task 1：从客户端建立第一次远程桌面连接', clientId,
      'WS01 本地命令提示符执行 hostname、whoami。打开 mstsc（Win+R 输入 mstsc），计算机 SERVER01、用户 SERVER01\\Alice，勾选重定向 T: 与剪贴板，输入实验密码连接（不保存密码）。远程会话控制台是教学渲染，命令真实在 SERVER01 以 Alice 令牌执行：在其中执行 hostname、whoami、whoami /user，再回 WS01 本地 whoami 对照。',
      'hostname\nwhoami\nmstsc /v:SERVER01\n# 远程会话控制台内:\nhostname\nwhoami\nwhoami /user',
      'connect', '客户端与服务端主机名/身份分离，远程进程在 SERVER01'),
    task('service-listener', 'Task 2：找到 RDP 服务与网络监听端点', serverId,
      '切到 SERVER01（LabAdmin 管理控制台）：Get-Service TermService、Win32_Service 查询、Get-NetTCPConnection 看 3389 监听与 OwningProcess。回 WS01 执行 Test-NetConnection SERVER01 -Port 3389。服务状态、监听端点、TCP 测试是三类不同证据；TCP 成功不证明可登录。',
      "Get-Service -Name TermService\nGet-CimInstance Win32_Service -Filter \"Name='TermService'\" | Select-Object Name,State,StartMode,ProcessId,StartName\nGet-NetTCPConnection -State Listen -LocalPort 3389 | Select-Object LocalAddress,LocalPort,State,OwningProcess\n# WS01:\nTest-NetConnection SERVER01 -Port 3389",
      'service-listener', '服务/监听/TCP 三类证据分离'),
    task('nla', 'Task 3：理解 NLA 与 CredSSP', serverId,
      'SERVER01 查询 Win32_TSGeneralSetting 的 UserAuthenticationRequired（1=要求 NLA）与 SecurityLayer。回 WS01 用一次错误密码尝试 Alice（记录失败阶段，不要反复试错），再用正确密码恢复。保持 NLA 启用；证书不可信时即使有 NLA 也不应提供凭据。',
      "Get-CimInstance -Namespace root/cimv2/TerminalServices -ClassName Win32_TSGeneralSetting -Filter \"TerminalName='RDP-tcp'\" | Select-Object TerminalName,UserAuthenticationRequired,SecurityLayer",
      'nla', 'NLA 要求开启，错误凭据在认证阶段失败'),
    task('group-rights', 'Task 4：远程桌面用户组不等于登录权利', serverId,
      '顺序不能颠倒：先在 WS01 用 Bob 正确凭据 mstsc 登录（预期因无登录权利被拒）；SERVER01 提升 PowerShell 按 SID 查组并把 Bob 加入 Remote Desktop Users，WS01 重连 Bob 成功（whoami /groups 看组 SID，仍非管理员）；SERVER01 secpol.msc 把 Bob 单独加入“拒绝通过远程桌面服务登录”，注销 Bob 会话后 WS01 重测被拒；提升 PowerShell secedit 导出核对（拒绝仍生效时导出）；最后删除拒绝项并重连 Bob 成功。',
      "Get-LocalGroup -SID 'S-1-5-32-555'\nGet-LocalGroupMember -SID 'S-1-5-32-555'\nAdd-LocalGroupMember -SID 'S-1-5-32-555' -Member 'SERVER01\\Bob'\nsecedit /export /cfg \"$env:TEMP\\winlab-rights.inf\" /areas USER_RIGHTS\nSelect-String -Path \"$env:TEMP\\winlab-rights.inf\" -Pattern '^Se(RemoteInteractive|DenyRemoteInteractive)LogonRight\\s*='",
      'group-rights', '未入组拒绝、入组成功、显式拒绝优先、移除恢复'),
    task('token', 'Task 5：观察远程交互登录与访问令牌', clientId,
      'Alice 远程会话控制台执行 whoami /all、whoami /logonid；SERVER01 执行 query user、query session。区分终端 SessionId、Logon SID、AuthenticationId（LUID）：三者不是同一个值。普通 Alice 远程桌面仍是普通用户令牌，不自动提升。',
      'whoami /all\nwhoami /logonid\nquery user\nquery session',
      'token', '类型 10 会话标识分离且未提升'),
    task('disconnect-reconnect', 'Task 6：断开、重连、锁定与注销', clientId,
      'Alice 连接后在 mstsc 点“在目标上启动记事本”记录 PID；Disconnect 断开（不注销），SERVER01 query user 看 Disc；WS01 重连 Alice 复用原会话；再锁定会话并重连解锁；最后 Log off 注销。断开保留进程，注销终止会话进程。',
      'query user\n# mstsc: Start Notepad on target -> Disconnect -> reconnect -> Lock session -> reconnect -> Log off',
      'disconnect-reconnect', '活动/断开/重连/锁定/注销状态分离'),
    task('redirection', 'Task 7：资源重定向与远程安全边界', clientId,
      'Alice 连接时勾选重定向 T:，在 mstsc 点复制 \\\\tsclient\\T\\hello.txt，文件经虚拟通道写入 SERVER01 的 C:\\Users\\alice\\hello.txt。然后 SERVER01 提升 PowerShell 设置策略 fDisableCdm=1 禁止驱动器重定向，重连 Alice 再复制应被拒（桌面登录不受影响）；最后恢复 fDisableCdm=0。重定向不等于服务器新增 SMB 共享。',
      "# SERVER01 提升 PowerShell:\nNew-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services' -Force\nNew-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services' -Name fDisableCdm -PropertyType DWord -Value 1 -Force\n# 恢复:\nSet-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services' -Name fDisableCdm -Value 0",
      'redirection', '允许时可见、策略禁止时拒绝、登录不受影响'),
    task('logs', 'Task 8：从日志重建远程登录过程', serverId,
      'SERVER01 提升 PowerShell 结构化查询 Security 4624/4625（读 LogonType、TargetLogonId、IpAddress、Status/SubStatus），列举 TerminalServices 通道并看 RemoteConnectionManager 1149 与 LocalSessionManager 21/24/25。1149 单独出现不证明已进入桌面；不同命名空间的 ID 不要等同。',
      "Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4624,4625; StartTime=(Get-Date).AddMinutes(-60) } | Select-Object TimeCreated,Id,Message\nGet-WinEvent -ListLog '*TerminalServices*' | Select-Object LogName,IsEnabled,RecordCount",
      'logs', '成功/失败/断开/重连证据可关联'),
    task('investigate', 'Task 9：独立调查远程桌面故障', serverId,
      '本实验故障由你注入（教案为教师随机分配）：SERVER01 提升 PowerShell 禁用 RemoteDesktop-UserMode-In-TCP 入站规则；WS01 记录现象并 Test-NetConnection SERVER01 -Port 3389（应失败，故障在防火墙层）；最小修复是重新启用该规则——不许关整个防火墙、关 NLA 或授予管理员权限；修复后 WS01 复测 TCP 并重连 Alice。',
      "# SERVER01 提升 PowerShell:\nDisable-NetFirewallRule -Name RemoteDesktop-UserMode-In-TCP\n# WS01:\nTest-NetConnection SERVER01 -Port 3389\n# SERVER01 修复:\nEnable-NetFirewallRule -Name RemoteDesktop-UserMode-In-TCP",
      'investigate', '故障定位到防火墙层并最小修复复测'),
    task('restore', 'Task 10：恢复环境与总结', serverId,
      '注销全部教学会话；SERVER01 提升 PowerShell 把 Bob 移出 Remote Desktop Users，确认拒绝项已删、NLA 与重定向恢复、防火墙规则启用；保留审核日志不清。Alice 恢复初始可登录、Bob 恢复初始限制。',
      "Remove-LocalGroupMember -SID 'S-1-5-32-555' -Member 'SERVER01\\Bob'\nGet-LocalGroupMember -SID 'S-1-5-32-555'",
      'restore', '账户/策略/服务恢复初始且日志保留')
  ]
});
