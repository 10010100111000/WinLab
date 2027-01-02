import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB33_CHEATSHEET_SECTIONS, LAB33_DOC_SECTIONS } from '../generated/lab33Doc';

/**
 * Lab 33：Windows 登录审计 (docs/labs/WinLab-Lab33.md).
 * SERVER01 (192.168.50.10) + WS01 (192.168.50.20), workgroup.
 * Every event the checker reads comes from the machine's real
 * Security log (os.events): desktop sign-in, runas / netonly, SMB
 * session setup, RDP logon/disconnect/logoff and credential
 * validation all write through the audit subcategory gating.
 * Adaptations vs the lesson: the disabled-account failure is a real
 * runas attempt against the preset disabled account Carol (not a
 * teacher-seeded record); Bob's wrong-password SMB attempt from WS01
 * is made in Task 7 so 4776 failure and type-3 4625 can be compared
 * there and reused in the Task 9 investigation; the investigation
 * conclusions are written to C:\WinLab\LogonAudit\investigation.txt
 * with the actual Logon IDs observed.
 */
const clientId = 'ws-01';
const serverId = 'server-01';
function logonAuditLab(mode: string, label: string): CheckRule {
  return { type: 'custom', capability: 'local-sam', handler: 'machine.logonAuditLab',
    parameters: { clientId, serverId, mode }, label };
}
const task = (id: string, title: string, targetMachine: string, body: string,
  code: string, mode: string, label: string) => ({
  id, title, targetMachine,
  docHtml: LAB33_DOC_SECTIONS[title],
  cheatsheetHtml: LAB33_CHEATSHEET_SECTIONS[title] ?? LAB33_CHEATSHEET_SECTIONS['__lab__'],
  body, code, check: logonAuditLab(mode, label)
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

export const WINDOWS_LOGON_AUDIT_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-logon-audit',
  title: 'Lab 33：Windows 登录审计',
  summary: 'SERVER01 与 WS01 工作组：真实登录、失败、SMB 网络登录、RDP 远程交互登录、特殊登录、显式凭据与 NTLM 凭据验证在 Security 日志中留下的结构化事件，用 Target/Subject 与 Logon ID 关联，而不是看事件标题猜。',
  difficulty: 'intermediate',
  estimatedMinutes: 135,
  capabilities: ['local-sam', 'filesystem'],
  topology: {
    segments: [{ id: 'seg-lan-01', name: 'Teaching LAN', cidr: '192.168.50.0/24', gateway: '192.168.50.1' }],
    machines: [
      machine(clientId, 'WS01', 'windows-workstation', '192.168.50.20', 'Client'),
      machine(serverId, 'SERVER01', 'windows-server', '192.168.50.10', 'Server',
        { TermService: 'running', LanmanServer: 'running' })
    ]
  },
  credentials: [
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: 'WS01 客户端桌面账户' },
    { machine: 'SERVER01', username: 'LabAdmin', password: 'Password123!', administrator: true, note: 'SERVER01 教学管理员（读 Security 日志）' },
    { machine: 'SERVER01', username: 'alice', password: 'WinLab2026!', note: '普通用户，Remote Desktop Users 成员，Reports 只读' },
    { machine: 'SERVER01', username: 'bob', password: 'WinLab2026!', note: '普通用户，无 Reports 授权' },
    { machine: 'SERVER01', username: 'carol', password: 'WinLab2026!', enabled: false, note: '已禁用账户（Task 3 失败原因对照）' }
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
    task('interactive-logon', 'Task 1：从一次真实登录开始', serverId,
      'SERVER01 以 Alice 登录桌面，命令提示符执行 hostname、whoami、whoami /user、whoami /logonid（登录 SID 不是事件中的十六进制 Logon ID）。注销后以 LabAdmin 登录，eventvwr.msc 筛选 Security 4624，打开 Alice 记录的 XML 视图看 TargetUserName、TargetDomainName、TargetUserSid、TargetLogonId、LogonType=2、AuthenticationPackageName；Subject 是发起/报告登录的上下文，不一定是 Alice。',
      'hostname\nwhoami\nwhoami /user\nwhoami /logonid\n# 注销后以 LabAdmin 登录，Win+R: eventvwr.msc，筛选 Security 事件 ID 4624',
      'interactive-logon', 'Alice 类型 2 登录事件与桌面身份对应'),
    task('structured-query', 'Task 2：建立可复用的结构化查询', serverId,
      'SERVER01 管理员 PowerShell 用 Get-WinEvent -FilterHashtable 查最近 30 分钟 Security 4624,4625（ProviderName 为 Microsoft-Windows-Security-Auditing），再用教案的 Convert-LogonEvent 把 ToXml() 的命名字段转成对象。找到 Alice 的记录并与事件查看器核对 RecordId；RecordId 是日志内序号，不能代替 Logon ID。',
      "$since = (Get-Date).AddMinutes(-30)\nGet-WinEvent -FilterHashtable @{ LogName='Security'; ProviderName='Microsoft-Windows-Security-Auditing'; Id=4624,4625; StartTime=$since } -MaxEvents 30 | Select-Object TimeCreated,Id,RecordId,MachineName",
      'structured-query', '结构化查询命中真实 4624/4625 记录'),
    task('failed-logon', 'Task 3：调查失败登录', serverId,
      'SERVER01 普通会话 runas /user:SERVER01\\Alice cmd.exe 先输一次错误密码、再用正确密码重试（不要连续猜测）。再对预置的禁用账户 Carol 执行一次 runas /user:SERVER01\\Carol cmd.exe。管理员会话查询 4625 对比两条：错误密码 SubStatus 0xC000006A，禁用账户 0xC0000072；失败事件 TargetLogonId 为 0x0，不证明建立了会话。',
      'runas /user:SERVER01\\Alice cmd.exe\nrunas /user:SERVER01\\Carol cmd.exe\n# 管理员 PowerShell:\nGet-WinEvent -FilterHashtable @{ LogName=\'Security\'; Id=4625; StartTime=(Get-Date).AddMinutes(-30) } -MaxEvents 10',
      'failed-logon', '错误密码与禁用账户的 4625 原因可区分'),
    task('logon-types-compare', 'Task 4：比较交互登录、网络登录和远程交互登录', clientId,
      'WS01 命令提示符 net use \\\\SERVER01\\Reports /user:SERVER01\\Alice * 后 dir \\\\SERVER01\\Reports。SERVER01 查询 4624：Type 3、来源地址 192.168.50.20、目标 Alice，事件记在服务器。再在 WS01 用 mstsc 连接 SERVER01 以 Alice 登录，SERVER01 查找 Type 10。三种登录的 TargetLogonId 各不相同；Type 3 本身不证明协议一定是 SMB。',
      'net use \\\\SERVER01\\Reports /user:SERVER01\\Alice *\ndir \\\\SERVER01\\Reports\nmstsc /v:SERVER01',
      'logon-types-compare', '类型 2/3/10 记录在目标机且 Logon ID 分离'),
    task('special-logoff', 'Task 5：关联登录、特殊登录和注销', serverId,
      'SERVER01 以 LabAdmin 新建管理员登录会话，查 4624 与 4672：4672 的 SubjectLogonId 应等于该 4624 的 TargetLogonId，PrivilegeList 是新登录获得的敏感特权，不等于特权已被使用；Alice 的普通登录不应有对应 4672。用教案 XPath 按 Logon ID 关联 4624/4672/4634/4647。然后 Alice 的 RDP 会话先断开（4779）、重连（4778）、最后注销，观察 4647 与 4634 且 Logon ID 与 Type 10 的 4624 一致；断开不等于注销。',
      "Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4624,4672,4634,4647; StartTime=(Get-Date).AddMinutes(-60) } | Select-Object TimeCreated,Id,RecordId",
      'special-logoff', '4672 与管理员 4624 同 Logon ID，断开/注销分离'),
    task('explicit-credentials', 'Task 6：显式凭据与 4648', serverId,
      'SERVER01 LabAdmin 会话 runas /user:SERVER01\\Alice cmd.exe 输正确密码，管理员查询 4648：Subject 是 LabAdmin、Target 是 Alice，4648 不证明远端登录成功。再执行 runas /netonly /user:SERVER01\\Alice cmd.exe，在新窗口 whoami——本地身份仍是 LabAdmin；查 Type 9 记录，Target 是调用者、TargetOutboundUserName 是 Alice，启动成功不证明远端密码已验证。',
      'runas /user:SERVER01\\Alice cmd.exe\nrunas /netonly /user:SERVER01\\Alice cmd.exe\n# netonly 新窗口内:\nwhoami',
      'explicit-credentials', '4648 区分 Subject/Target，netonly 本地身份不变'),
    task('credential-validation', 'Task 7：认证包与凭据验证事件', serverId,
      'SERVER01 查看 Alice Type 3 的 4624：AuthenticationPackageName、LogonProcessName、LmPackageName；Negotiate 不等于已用 Kerberos。再查 4776（PackageName、TargetUserName、Workstation、Status）。对照失败：在 WS01 先 net use \\\\SERVER01\\Reports /delete 断开 Alice 的连接（同一客户端上下文持有 Alice 会话时以 Bob 连接会被 1219 拒绝、不到达服务器），再用 Bob 错误密码 net use \\\\SERVER01\\Reports /user:SERVER01\\Bob * 尝试一次，然后以 Alice 重新连接；SERVER01 应有 Bob 的 4776 失败与 Type 3 的 4625。工作组本地认证不产生 Kerberos 的 4768/4769/4771，不要伪造域控制器日志。',
      "Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4776; StartTime=(Get-Date).AddMinutes(-60) } | Select-Object TimeCreated,Id,RecordId,Message\n# WS01:\nnet use \\\\SERVER01\\Reports /delete\nnet use \\\\SERVER01\\Reports /user:SERVER01\\Bob *\nnet use \\\\SERVER01\\Reports /user:SERVER01\\Alice *",
      'credential-validation', '4776 在验证方产生，成功/失败与 4624/4625 对应'),
    task('xpath-wevtutil', 'Task 8：使用 wevtutil 和 XPath 检索', serverId,
      'SERVER01 管理员命令提示符 wevtutil qe Security 用 XPath 查 4624/4625（/rd:true /c:10 /f:text）。PowerShell 用 -FilterXPath 精确匹配 TargetUserName=Alice 的 4624，再分别查 Alice 失败登录（4625）与 Type 3 成功登录。XPath 精确匹配目标字段，不会误匹配 Subject；文本搜索 Message 则可能。无匹配时先查时间范围、审核策略与读取权限。',
      'wevtutil qe Security /q:"*[System[(EventID=4624 or EventID=4625)]]" /rd:true /c:10 /f:text\nGet-WinEvent -LogName Security -FilterXPath "*[System[EventID=4624] and EventData[Data[@Name=\'TargetUserName\']=\'Alice\']]" -MaxEvents 10',
      'xpath-wevtutil', 'wevtutil 与 XPath 精确字段检索'),
    task('investigate', 'Task 9：独立调查——一次报表访问', serverId,
      '用前面真实行为产生的事件序列完成调查（不给 RecordId）：Bob 错误密码、Alice 从 WS01 访问 Reports、LabAdmin 本地登录、Alice RDP 登录。先让 Alice 重新 RDP 登录并断开（不要注销）。然后在 SERVER01 把结论写入 C:\\WinLab\\LogonAudit\\investigation.txt，至少包含：Bob 失败的目标账户与 SubStatus、Alice 网络登录的来源地址/类型/Logon ID、Alice 远程交互登录的 Logon ID 与断开证据（4779，不能证明已注销）、LabAdmin 4672 与对应 4624 的关联依据、以及为什么 4624 不能证明 Reports 文件被读取（需要 5140/5145 与文件审核 SACL 的对象访问证据）。Logon ID 写实际观察值。',
      '# WS01: mstsc 连接 SERVER01 以 Alice 登录后断开（Disconnect，不要注销）\n# SERVER01 管理员 PowerShell 查询后写入调查结论:\nGet-WinEvent -FilterHashtable @{ LogName=\'Security\'; Id=4624,4625,4672,4779; StartTime=(Get-Date).AddMinutes(-120) }',
      'investigate', '调查结论与真实事件字段/Logon ID 一致'),
    task('restore', 'Task 10：恢复与结课', serverId,
      '注销 Alice 的远程会话（Task 9 断开的那个）；WS01 执行 net use \\\\SERVER01\\Reports /delete 清理本实验连接；关闭 runas 窗口。审核策略保持实验预置（登录成功/失败、注销成功、特殊登录成功、凭据验证成功/失败），保留日志、不清空 Security。不要删除其他用户的会话或连接。',
      '# WS01:\nnet use \\\\SERVER01\\Reports /delete\n# SERVER01 管理员:\nauditpol /get "/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}"',
      'restore', '会话/连接清理，审核策略与历史日志保留')
  ]
});
