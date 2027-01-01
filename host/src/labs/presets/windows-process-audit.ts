import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB34_DOC_SECTIONS, LAB34_CHEATSHEET_SECTIONS } from '../generated/lab34Doc';

/**
 * Lab 34：Windows 进程创建审计 (docs/labs/WinLab-Lab34.md).
 * Single SERVER01 workgroup machine; LabAdmin configures auditing,
 * Alice produces ordinary-user activity. 4688/4689 are written by the
 * real spawn/exit paths gated by the Detailed Tracking subcategories;
 * CommandLine is sampled from the include-command-line policy at
 * creation time and never backfilled. Adaptations: Task 9's three
 * Report activities are teacher-preset by the guest fixture (tagged
 * fixture, excluded from student policy actions) and the evidence
 * table is submitted as C:\WinLab\L34\evidence.txt; Task 7 markers
 * are WinLab-L34-limited / WinLab-L34-elevated. Checks read
 * machine.processAuditLab over the lab.processAudit snapshot and
 * cross-validate every 4688 against the real process/token and the
 * policy timeline.
 */
const machineId = 'server-01';
function processAuditLab(mode: string, label: string): CheckRule {
  return { type: 'custom', capability: 'local-sam',
    handler: 'machine.processAuditLab',
    parameters: { machineId, mode }, label };
}
const task = (id: string, title: string, body: string, code: string,
  mode: string, label: string, cheatsheetTitle?: string) => ({
  id, title, targetMachine: machineId,
  docHtml: LAB34_DOC_SECTIONS[title],
  cheatsheetHtml: LAB34_CHEATSHEET_SECTIONS[cheatsheetTitle || title]
    || LAB34_CHEATSHEET_SECTIONS['__lab__'],
  body, code, check: processAuditLab(mode, label)
});

export const WINDOWS_PROCESS_AUDIT_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-process-audit',
  title: 'Lab 34：Windows 进程创建审计',
  summary: 'SERVER01 上启用 Detailed Tracking 进程创建/终止审核：4688 记录创建者、登录 ID、新 PID 与令牌提升/完整性，命令行需要额外策略且只对新事件生效；4689 与 4624 关联退出与登录会话。日志缺失不能证明行为未发生。',
  difficulty: 'advanced',
  estimatedMinutes: 135,
  capabilities: ['local-sam', 'filesystem'],
  topology: {
    segments: [{ id: 'seg-lan-01', name: 'Teaching LAN', cidr: '192.168.50.0/24', gateway: '192.168.50.1' }],
    machines: [{
      id: machineId, displayName: 'SERVER01', kind: 'windows-server',
      osProfileId: 'windows-server-2025', osProfileVersion: 'winlab-1',
      roleBadge: 'Server',
      nics: [{ name: 'Ethernet', segmentId: 'seg-lan-01', ip: '192.168.50.10', prefixLength: 24, dns: [] }],
      initialPower: 'running'
    }]
  },
  credentials: [
    { machine: 'SERVER01', username: 'LabAdmin', password: 'Password123!', administrator: true, note: '本地管理员，负责配置审核' },
    { machine: 'SERVER01', username: 'alice', password: 'WinLab2026!', note: '普通用户，负责产生普通用户活动' }
  ],
  setup: { steps: [{ action: 'machine.setIdentity', machineId,
    parameters: { computerName: 'SERVER01', adminPassword: 'Password123!', skipOobe: true } }] },
  tasks: [
    task('process-exit-history', 'Task 1：进程退出后还能找到它吗？',
      'Alice 的 PowerShell 运行 Start-Process notepad.exe -PassThru，记录 PID，在任务管理器详细信息页核对；关闭记事本后 Get-Process -Id $p.Id 应找不到。提升的管理员在事件查看器 Security 筛选 4688 寻找该程序（预置调查活动产生的历史事件不算本次活动，以自己启动的 PID 为准）。任务管理器是当前状态，不是历史记录；查不到 4688 不等于程序没有执行。',
      "$p = Start-Process notepad.exe -PassThru\n$p | Select-Object Id, ProcessName, StartTime\n# 关闭记事本后:\nGet-Process -Id $p.Id\n# 管理员 PowerShell:\nGet-WinEvent -FilterHashtable @{LogName='Security'; Id=4688} -MaxEvents 20",
      'process-exit-history', '记事本退出后进程列表消失，历史保留，已筛选 4688'),
    task('enable-audit', 'Task 2：启用进程创建与终止审核',
      '提升的管理员 PowerShell 先 auditpol /backup 到 C:\\WinLab\\audit-before.csv，/list /subcategory:* /v 看 GUID，/get 查询 Process Creation。用 GUID 启用 Process Creation 与 Process Termination 成功审核（secpol.msc 高级审核策略 → 详细跟踪亦可）。启动并关闭记事本，Get-WinEvent 查询 4688,4689。对照：关闭创建审核后启动一次记事本（进程照常运行、无新 4688），再恢复开启并启动一次。开启审核不会补生成过去的事件。',
      "auditpol /backup /file:C:\\WinLab\\audit-before.csv\nauditpol /list /subcategory:* /v\nauditpol /get /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}'\nauditpol /set /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable\nauditpol /set /subcategory:'{0CCE922C-69AE-11D9-BED3-505054503030}' /success:enable\nGet-WinEvent -FilterHashtable @{LogName='Security'; Id=4688,4689} -MaxEvents 20 | Select-Object TimeCreated, Id, RecordId, Message",
      'enable-audit', '创建/终止审核独立启用，关/开对照与 4688/4689 成对'),
    task('dissect-4688', 'Task 3：拆开一条 4688',
      '事件查看器 Security 选中一条 4688，切换详细信息 → XML 视图（或 PowerShell 对事件对象调用 ToXml()），逐字段核对 SubjectUserName/SubjectLogonId、NewProcessId（十六进制）、NewProcessName、ProcessId（创建者 PID）、ParentProcessName、TokenElevationType、MandatoryLabel。System/Execution 的 ProcessID 是提供程序上下文，不是 NewProcessId。把 NewProcessId 换算为十进制与实际进程 PID 比较。',
      "$e = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688} -MaxEvents 1\n$e.ToXml()\n[Convert]::ToInt64('12c0',16)  # 示例换算，替换为事件中的值",
      'dissect-4688', '4688 XML 字段完整且与实际进程/创建者一致'),
    task('cmdline-policy', 'Task 4：命令行为什么是空的？',
      '进程创建审核与命令行记录是两个配置。gpedit.msc → 计算机配置 → 管理模板 → 系统 → 审核进程创建 → 在进程创建事件中包括命令行：记录原始设置，先禁用，gpupdate /target:computer /force 后 Alice 运行 marker 命令，查 4688 的 CommandLine（预期为空）；再启用、gpupdate、重跑同一命令（预期含 marker）。历史事件不会被改写。reg query 核对 ProcessCreationIncludeCmdLine_Enabled。命令行可能含敏感信息，本实验只用 marker。',
      "# 第一轮（策略禁用并 gpupdate 后）Alice:\ncmd.exe /d /c \"echo WinLab-L34-marker\"\n# 管理员启用策略后:\ngpupdate /target:computer /force\nreg query \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit\" /v ProcessCreationIncludeCmdLine_Enabled\n# Alice 重跑同一命令，再查 4688",
      'cmdline-policy', 'CommandLine 由策略门控：关闭为空、启用含 marker、历史不改写'),
    task('search-events', 'Task 5：用命令检索，而不是逐条翻阅',
      '管理员用 wevtutil qe 按 XPath 查询 Security 4688，再用 Get-WinEvent -FilterHashtable 按 LogName/ProviderName/Id/StartTime 查询。-MaxEvents 只限制返回数量；文本搜索受本地化消息与字段缺失影响，下一节改用 XML 命名字段。',
      "wevtutil qe Security /q:\"*[System[(EventID=4688)]]\" /rd:true /c:20 /f:text\n$since = (Get-Date).AddMinutes(-10)\nGet-WinEvent -FilterHashtable @{LogName='Security'; ProviderName='Microsoft-Windows-Security-Auditing'; Id=4688; StartTime=$since} -MaxEvents 100 | Select-Object TimeCreated, RecordId, Message",
      'search-events', 'wevtutil XPath 与 FilterHashtable 两种检索'),
    task('structured-parent', 'Task 6：提取结构化字段并重建进程关系',
      '按教案的 Convert-ProcessEvent 用 ToXml() 命名字段提取 4688，筛选 CommandLine 含 WinLab-L34-marker 的事件。Alice 运行 cmd.exe /d /c "whoami & hostname"，观察 PowerShell→CMD→whoami.exe/hostname.exe 的 CreatorPID 链。用 CreatorPID 匹配较早事件 NewProcessId 时必须同时核对计算机、时间、映像与生命周期，PID 会复用。',
      "cmd.exe /d /c \"whoami & hostname\"\nGet-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=$since} | ForEach-Object { Convert-ProcessEvent $_ } | Where-Object { $_.CommandLine -like '*WinLab-L34-marker*' } | Format-List",
      'structured-parent', '结构化字段筛选与 PowerShell→CMD→whoami/hostname 父子链'),
    task('uac-integrity', 'Task 7：从 4688 观察 UAC 和完整性级别',
      'LabAdmin 普通 PowerShell 与“以管理员身份运行”的 PowerShell 分别 whoami /groups，并启动带不同 marker 的 CMD：未提升用 WinLab-L34-limited，提升用 WinLab-L34-elevated。比较 4688 的 TokenElevationType（%%1936 默认/%%1937 完整提升/%%1938 受限）与 MandatoryLabel（Medium S-1-16-8192 / High S-1-16-12288）。Type 1 不表示一定是管理员，Alice 的普通令牌也是 %%1936+Medium；高完整性不证明漏洞利用。',
      "# LabAdmin 普通 PowerShell:\nwhoami /groups\ncmd.exe /d /c \"echo WinLab-L34-limited\"\n# LabAdmin 提升 PowerShell:\nwhoami /groups\ncmd.exe /d /c \"echo WinLab-L34-elevated\"",
      'uac-integrity', '受限/提升/普通三种令牌的提升类型与完整性标签分离'),
    task('exit-logon-correlation', 'Task 8：关联进程退出与登录会话',
      '合并查询 4688,4689,4624,4634 并按时间/RecordId 排序。4689 的 ProcessId 是退出进程、ProcessName 是映像、Status 是退出状态，与 4688 NewProcessId 对照（同机、时间顺序、PID 复用）。4624 TargetLogonId 与 4688 SubjectLogonId 关联登录会话；找不到 4689 可能是审核未启用、日志覆盖或进程仍运行，不能直接断言进程仍存在。',
      "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688,4689,4624,4634; StartTime=$since} | Sort-Object TimeCreated, RecordId | Select-Object TimeCreated, Id, RecordId",
      'exit-logon-correlation', '4689 退出关联与 4624 登录 ID 关联'),
    task('investigate-report', 'Task 9：独立调查——报表生成程序',
      '教师已预置三次无害活动：Alice 带 Report-A marker 的 CMD、LabAdmin 提升环境带 Report-B marker 的 CMD、第三次发生在命令行记录关闭期间。只能用日志与当前配置调查。把证据表写入 C:\\WinLab\\L34\\evidence.txt：计算机、时间、RecordId、创建者、登录 ID、进程路径、PID、创建者 PID、命令行、完整性标签、是否找到退出事件，并回答哪次是普通用户、哪次用提升令牌、第三次能否确认具体参数（不能确认就写明无法确认及需补充的证据）。不要求固定 PID/RecordId。',
      "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688,4689} -MaxEvents 100 | Select-Object TimeCreated, Id, RecordId, Message\n# 证据表写入 C:\\WinLab\\L34\\evidence.txt",
      'investigate-report', 'Report-A/B/C 证据链与证据不足结论', '__lab__'),
    task('restore', 'Task 10：恢复与结课',
      '提升的管理员 auditpol /restore 恢复审核策略备份，通过组策略编辑器恢复命令行记录策略原始状态（未配置/启用/禁用），gpupdate /target:computer /force 后 auditpol /get 复查。备份只覆盖审核策略，不替代组策略恢复。保留实验日志，不清空 Security 通道。',
      "auditpol /restore /file:C:\\WinLab\\audit-before.csv\ngpupdate /target:computer /force\nauditpol /get /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}'",
      'restore', '策略恢复到实验前，日志保留')
  ]
});
