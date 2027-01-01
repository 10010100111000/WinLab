import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB32_CHEATSHEET_SECTIONS, LAB32_DOC_SECTIONS } from '../generated/lab32Doc';

/**
 * Lab 32：Windows 审核策略 (docs/labs/WinLab-Lab32.md). SERVER01
 * workgroup + WS01 client; all tasks run on SERVER01 (LabAdmin
 * desktop, Alice via runas). Initial effective policy: Logon
 * success+failure on, File System and Audit Policy Change off.
 * C:\WinLab\Audit\report.txt: Alice read-only DACL, no audit ACE;
 * investigation.txt same shape for Task 9; scratch.txt admin-only.
 * 4624/4625 are gated by the Logon subcategory on the real logon
 * path; 4656/4663 need File System subcategory AND a matching SACL
 * audit ACE; 4719 is emitted on auditpol policy change regardless
 * of the Audit Policy Change switch. Checks read machine
 * lab.auditPolicy (operation evidence with policy in force).
 * Adaptations: Task 9 cause is deterministic (investigation.txt
 * has no audit ACE) instead of randomised; secpol advanced-audit
 * GUI edits the same policy where modelled, auditpol is canonical.
 */
const serverId = 'server-01';
const clientId = 'ws-01';
const LOGON = '{0CCE9215-69AE-11D9-BED3-505054503030}';
const FILE_SYSTEM = '{0CCE921D-69AE-11D9-BED3-505054503030}';
const POLICY_CHANGE = '{0CCE922F-69AE-11D9-BED3-505054503030}';

function auditLab(mode: string, label: string): CheckRule {
  return { type: 'custom', capability: 'local-sam', handler: 'machine.auditPolicyLab',
    parameters: { machineId: serverId, mode }, label };
}
const task = (id: string, title: string, body: string, code: string,
  mode: string, label: string) => ({
  id, title, targetMachine: serverId,
  docHtml: LAB32_DOC_SECTIONS[title],
  cheatsheetHtml: LAB32_CHEATSHEET_SECTIONS[title] ?? LAB32_CHEATSHEET_SECTIONS['__lab__'],
  body, code, check: auditLab(mode, label)
});
const machine = (id: string, name: string, kind: 'windows-workstation' | 'windows-server',
  ip: string, badge: string) => ({
  id, displayName: name, kind,
  osProfileId: kind === 'windows-server' ? 'windows-server-2025' : 'windows-11-workstation',
  osProfileVersion: 'winlab-1', roleBadge: badge,
  nics: [{ name: 'Ethernet', segmentId: 'seg-lan-01', ip, prefixLength: 24, dns: [] }],
  initialPower: 'running' as const
});

export const WINDOWS_AUDIT_POLICY_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-audit-policy',
  title: 'Lab 32：Windows 审核策略',
  summary: '审核策略决定记什么：登录子类别门控 4624/4625，文件访问还要对象 SACL 匹配才有 4656/4663，4719 记录策略变更本身。成功/失败位独立，关审核不删旧记录、不改变访问授权；日志缺失不能证明操作未发生。',
  difficulty: 'intermediate',
  estimatedMinutes: 135,
  capabilities: ['local-sam', 'filesystem'],
  topology: {
    segments: [{ id: 'seg-lan-01', name: 'Teaching LAN', cidr: '192.168.50.0/24', gateway: '192.168.50.1' }],
    machines: [
      machine(serverId, 'SERVER01', 'windows-server', '192.168.50.10', 'Server'),
      machine(clientId, 'WS01', 'windows-workstation', '192.168.50.20', 'Client')
    ]
  },
  credentials: [
    { machine: 'SERVER01', username: 'LabAdmin', password: 'Password123!', administrator: true, note: 'SERVER01 教学管理员（桌面账户）' },
    { machine: 'SERVER01', username: 'alice', password: 'WinLab2026!', note: '普通用户，report.txt 只读' },
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: 'WS01 客户端桌面账户' }
  ],
  setup: {
    steps: [
      { action: 'machine.setIdentity', machineId: serverId,
        parameters: { computerName: 'SERVER01', adminPassword: 'Password123!', skipOobe: true } },
      { action: 'machine.setIdentity', machineId: clientId,
        parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true } }
    ]
  },
  tasks: [
    task('missing-log', 'Task 1：为什么发生了操作却没有日志',
      '先以 alice 读一次 C:\\WinLab\\Audit\\report.txt（runas 打开 PowerShell 后 Get-Content），再回管理员会话查 Security 中对应的文件访问事件：此时文件系统子类别关闭且文件无审核 ACE，不应有 4656/4663——没有日志不能断言没读过。提升 PowerShell 查 Security 通道配置（IsEnabled/RecordCount/LogMode）。顺序重要：先做本任务再开策略。',
      'runas /user:SERVER01\\alice powershell\n# alice 窗口:\nGet-Content C:\\WinLab\\Audit\\report.txt\n# 管理员提升 PowerShell:\nGet-WinEvent -ListLog Security | Format-List LogName,IsEnabled,RecordCount,MaximumSizeInBytes,LogMode\nGet-WinEvent -FilterHashtable @{LogName=\'Security\'; Id=4656,4663; StartTime=(Get-Date).AddMinutes(-10)}',
      'missing-log', '操作成功但无审计事件，通道本身启用'),
    task('policy-kinds', 'Task 2：认识基础审核策略与高级审核策略',
      '打开 secpol.msc 看「本地策略 → 审核策略」基础类别与「高级审核策略配置」子类别树，再看安全选项中“强制审核策略子类别设置替代类别设置”。提升终端 auditpol /get /category:* 与 /list /subcategory:* /v 对照类别标题、子类别行与 GUID。对象访问类别不等于所有文件读取都记录。',
      'secpol.msc\nauditpol /get /category:*\nauditpol /list /subcategory:* /v',
      'policy-kinds', '基础类别与高级子类别、GUID 映射'),
    task('success-failure', 'Task 3：成功审核与失败审核',
      '先 auditpol /backup 到 C:\\WinLab\\Audit\\baseline.csv，再用 GUID 把登录子类别设为成功+失败并 /get 核实。runas 以 Alice 正确密码登录一次（关闭窗口），再故意错密码一次（不要反复试）。管理员查最近 5 分钟 4624/4625，按账户与时间确认是本次操作。',
      `auditpol /backup /file:C:\\WinLab\\Audit\\baseline.csv\nauditpol /set /subcategory:"${LOGON}" /success:enable /failure:enable\nauditpol /get /subcategory:"${LOGON}"\nrunas /user:SERVER01\\Alice cmd\nGet-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625; StartTime=(Get-Date).AddMinutes(-5)} | Select-Object TimeCreated,Id,RecordId`,
      'success-failure', '备份、登录成功/失败事件由真实认证产生'),
    task('control-variable', 'Task 4：控制变量，验证审核策略的作用',
      '只改登录子类别成功/失败位，其余不变，每轮用新 runas 尝试（正确+错误密码各一次）：A 开/开、B 开/关、C 关/开、D 关/关。认证结果不受审核开关影响；关掉的一侧不产生新事件，旧记录不消失。D 轮后立即恢复成功+失败并 /get 核实。把观察表写入 C:\\WinLab\\Audit\\lab32-observations.txt（每轮注明事件有无）。',
      `auditpol /set /subcategory:"${LOGON}" /success:enable /failure:disable\n# B 轮 runas 正确+错误各一次后:\nauditpol /set /subcategory:"${LOGON}" /success:disable /failure:enable\n# C 轮后:\nauditpol /set /subcategory:"${LOGON}" /success:disable /failure:disable\n# D 轮后立即恢复:\nauditpol /set /subcategory:"${LOGON}" /success:enable /failure:enable\nauditpol /get /subcategory:"${LOGON}"`,
      'control-variable', '四组对照：开关只影响记录不影响认证'),
    task('file-sacl', 'Task 5：文件系统审核为什么还需要 SACL',
      '管理员在 report.txt 属性→安全→高级→审核添加 Alice 审核条目：类型全部（成功+失败），高级权限勾选读取数据、写入数据。auditpol 启用文件系统子类别成功+失败。alice 读 report.txt 成功、Add-Content 追加被 DACL 拒绝（审核 ACE 不授权）。管理员查 4656/4663：读取有 4663，拒绝写入关注失败 4656，不期待失败 4663。',
      `auditpol /set /subcategory:"${FILE_SYSTEM}" /success:enable /failure:enable\n# alice 窗口:\nGet-Content C:\\WinLab\\Audit\\report.txt\nAdd-Content C:\\WinLab\\Audit\\report.txt -Value 'audit-test' -ErrorAction Stop\n# 管理员:\nGet-WinEvent -FilterHashtable @{LogName='Security';Id=4656,4663;StartTime=(Get-Date).AddMinutes(-5)} | Select-Object TimeCreated,Id,RecordId,KeywordsDisplayNames`,
      'file-sacl', '策略+SACL 双条件，拒绝写入不伪造 4663'),
    task('four-groups', 'Task 6：四组文件审核对照实验',
      '保持 DACL 不变对照四组（每次新命令打开文件）：①策略开+ACE 有（Task 5 已证）②策略开、读无 ACE 的 investigation.txt 无事件 ③auditpol 关文件系统成功审核后 alice 读 report.txt 成功但无新事件 ④策略关+无 ACE 读 investigation.txt 无事件。之后恢复文件系统成功+失败。最后按教案脚本提取 4656/4663 的 ObjectName/AccessMask/SubjectLogonId 字段。',
      `# alice 读 investigation.txt（无 ACE）后管理员:\nauditpol /set /subcategory:"${FILE_SYSTEM}" /success:disable /failure:disable\n# alice 再读 report.txt 与 investigation.txt 后恢复:\nauditpol /set /subcategory:"${FILE_SYSTEM}" /success:enable /failure:enable\nGet-WinEvent -FilterHashtable @{LogName='Security';Id=4656,4663;StartTime=(Get-Date).AddMinutes(-15)} -MaxEvents 20`,
      'four-groups', '策略与 ACE 缺一不可，字段绑定真实对象'),
    task('policy-change', 'Task 7：审核策略本身也可以被审核',
      `auditpol 启用审核策略更改子类别成功审核（GUID ${POLICY_CHANGE}），记录时间，把登录失败审核暂时关闭再立即启用，查 4719 并看 Subject/SubcategoryGuid/AuditPolicyChanges 字段。4719 不依赖该子类别开关，不能当普通成功审核对照样本。`,
      `auditpol /set /subcategory:"${POLICY_CHANGE}" /success:enable\nauditpol /set /subcategory:"${LOGON}" /failure:disable\nauditpol /set /subcategory:"${LOGON}" /failure:enable\nGet-WinEvent -FilterHashtable @{LogName='Security';Id=4719;StartTime=(Get-Date).AddMinutes(-5)} | Select-Object TimeCreated,Id,RecordId,Message`,
      'policy-change', '4719 记录策略变化与修改主体'),
    task('scope-capacity', 'Task 8：审核范围、日志容量与证据边界',
      '事件查看器右键「安全 → 属性」观察最大大小与满时处理，不修改、不清空。wevtutil gl Security 看 enabled/maxSize/retention/autoBackup。alice 窗口读 Security 应被拒绝（权限限制不是零条事件），管理员读成功对照。不要给普通用户 SeSecurityPrivilege。',
      'wevtutil gl Security\n# alice 窗口:\nGet-WinEvent -LogName Security -MaxEvents 1\n# 管理员:\nGet-WinEvent -LogName Security -MaxEvents 1',
      'scope-capacity', '容量/保留可观察，读取拒绝与空结果分离'),
    task('investigate', 'Task 9：独立调查——缺失的报表访问记录',
      '报告称 Alice 读了 C:\\WinLab\\Audit\\investigation.txt 但安全日志无对应事件。先以 alice 实读一次确认操作成功，管理员依次查：文件系统子类别当前状态、investigation.txt 审核条目、Security 通道与读取权限、查询时间范围。定位原因后做最小修复（补审核 ACE），alice 再读验证新事件产生。结论写入 C:\\WinLab\\Audit\\lab32-investigation.txt，区分已观察证据与无法追溯的历史。修复只影响后续操作，不补生成旧日志。',
      `auditpol /get /subcategory:"${FILE_SYSTEM}"\nGet-WinEvent -FilterHashtable @{LogName='Security';Id=4656,4663;StartTime=(Get-Date).AddMinutes(-15)} -MaxEvents 20`,
      'investigate', '定位缺失原因、最小修复、复测有事件'),
    task('restore', 'Task 10：恢复与结课',
      'auditpol /restore 从 baseline.csv 恢复并 /get /category:* 核对与基线一致；在高级安全审核中删除 report.txt 与 investigation.txt 上自己添加的审核条目。不要删除安全日志。结课问题答案写入 C:\\WinLab\\Audit\\lab32-answers.txt：成功审核与访问授权的区别、文件审核为何需要对象规则、当前策略为何不能证明过去状态、日志缺失为何不能证明未发生。',
      'auditpol /restore /file:C:\\WinLab\\Audit\\baseline.csv\nauditpol /get /category:*',
      'restore', '策略恢复基线，SACL 清理，历史事件保留')
  ]
});
