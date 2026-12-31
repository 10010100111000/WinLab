import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB17_DOC_SECTIONS } from '../generated/lab17Doc';

/**
 * Lab 17：系统访问控制列表 SACL (docs/labs/WinLab-Lab17.md, adapted
 * to the single WS01 workstation: Windows 11 Pro, workgroup, labadmin
 * desktop with alice/bob runas logons). C:\WinLab-Audit fixtures:
 * report/quiet/practice share one DACL (alice read-only, bob read+
 * write); practice carries preset audit ACEs, report starts with
 * none, quiet never gets one. Initial File System advanced audit
 * subcategory is No Auditing. Checks read machine lab.sacl (real
 * operation audit with policy in force + events produced, fixture
 * descriptors, Security 4656/4663/4670 records).
 */
const machineId = 'ws-01';

function saclLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: 'machine.saclLab',
    parameters: { machineId, mode },
    label
  };
}

const task = (id: string, title: string, body: string, code: string, mode: string, label: string) => ({
  id, title, targetMachine: machineId,
  docHtml: LAB17_DOC_SECTIONS[title], body, code, check: saclLab(mode, label)
});

export const WINDOWS_SACL_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-sacl',
  title: 'Lab 17：系统访问控制列表（SACL）',
  summary: 'DACL 决定是否允许，SACL 表达对象级审计要求，高级审计策略决定是否生成事件：三者缺一不可。4656 是句柄请求，4663 是访问权被实际使用，4670 是权限变更；没有日志不等于操作未发生。',
  difficulty: 'intermediate',
  estimatedMinutes: 135,
  capabilities: ['local-sam', 'filesystem'],
  topology: {
    segments: [{ id: 'seg-lan-01', name: 'Default LAN', cidr: '192.168.10.0/24', gateway: '192.168.10.1' }],
    machines: [{
      id: machineId, displayName: 'WS01', kind: 'windows-workstation',
      osProfileId: 'windows-11-workstation', osProfileVersion: 'winlab-1', roleBadge: 'Workstation',
      nics: [{ name: 'Ethernet', segmentId: 'seg-lan-01', ip: '192.168.10.10', prefixLength: 24, dns: [] }],
      initialPower: 'running'
    }]
  },
  credentials: [
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: '预置本地管理员（桌面主体）' },
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: '预置普通本地用户，可读报告不可写' },
    { machine: 'WS01', username: 'bob', password: 'WinLab2026!', note: '预置标准用户，可读可写报告' }
  ],
  setup: {
    steps: [{
      action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true }
    }]
  },
  tasks: [
    task('allow-vs-record', 'Task 1：允许访问和记录访问是两回事',
      'runas 以 alice 打开 PowerShell：whoami、Get-Content report.txt 成功，Add-Content 追加被拒绝。此时文件系统审计策略关闭，不应产生对应 4656/4663。先完成本任务再开启策略，否则策略关闭期的证据无法补造。',
      'runas /user:WS01\\alice powershell\nwhoami\nGet-Content -LiteralPath C:\\WinLab-Audit\\report.txt\nAdd-Content -LiteralPath C:\\WinLab-Audit\\report.txt -Value \'Alice test\'',
      'allow-vs-record', 'alice 可读不可写，策略关闭无审计事件'),
    task('audit-ace', 'Task 2：在图形界面中配置审计 ACE',
      '管理员在 report.txt 属性→安全→高级→Auditing 添加 Alice 审计条目：类型 All，高级权限勾选读取数据、写入数据、追加数据。提升 PowerShell 用 Get-Acl -Audit 核实；alice 再读/追加，结果不变且仍无事件（策略仍关闭）。',
      '$acl = Get-Acl -LiteralPath C:\\WinLab-Audit\\report.txt -Audit\n$acl.Audit | Format-Table IdentityReference,FileSystemRights,AuditFlags,IsInherited',
      'audit-ace', '审计 ACE 已配置但不授权、策略关闭不产生事件'),
    task('policy', 'Task 3：高级审计策略与对象 SACL',
      '提升命令行 auditpol 查看子类别 GUID，启用 File System 成功+失败审计并 /get 核实（WinLab 未建模组策略高级审计 GUI 路径，用 auditpol）。alice 读 report.txt、尝试追加、读 quiet.txt：只有 report 命中审计规则。',
      'auditpol /list /subcategory:* /v\nauditpol /set /subcategory:{0CCE921D-69AE-11D9-BED3-505054503030} /success:enable /failure:enable\nauditpol /get /subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}\n# alice 窗口:\nGet-Content -LiteralPath C:\\WinLab-Audit\\report.txt\nAdd-Content -LiteralPath C:\\WinLab-Audit\\report.txt -Value \'x\'\nGet-Content -LiteralPath C:\\WinLab-Audit\\quiet.txt',
      'policy', '策略开启后匹配 ACE 产生事件，quiet 无事件'),
    task('read-events', 'Task 4：读取安全事件，而不是只记事件 ID',
      '提升 PowerShell 用 Get-WinEvent 筛选 Security 4656/4663，核对 alice 读取的 4663（ObjectName/AccessMask 0x1）与失败追加的失败 4656；sacl-inspector 对照同一批事件。',
      '$since = (Get-Date).AddMinutes(-10)\nGet-WinEvent -FilterHashtable @{ LogName = \'Security\'; Id = 4656,4663; StartTime = $since } | Select-Object TimeCreated,Id,RecordId,Message\nsacl-inspector',
      'read-events', '4663 证明使用、失败 4656 证明被拒请求'),
    task('subject-bits', 'Task 5：按访问位和主体进行对照实验',
      'bob 先追加 report（成功但无事件，原 ACE 只匹配 alice）；管理员在高级安全 Auditing 新增 bob 成功审计（仅写入/追加数据），bob 再读（不命中）再追加（4663）。再把 alice 审计改为仅失败，alice 成功读取不产生成功事件、失败追加产生失败 4656。顺序不可颠倒：先造无 ACE 的对照，再加 ACE。',
      '# bob 窗口先追加（无事件）:\nAdd-Content -LiteralPath C:\\WinLab-Audit\\report.txt -Value \'Bob before\'\n# GUI 添加 bob 成功审计后 bob 再读、再追加；GUI 把 alice 改仅失败后 alice 再读、再追加',
      'subject-bits', '主体、访问位、成功/失败三维独立匹配'),
    task('who-can-read', 'Task 6：谁可以读取和修改 SACL',
      'alice 普通窗口 whoami /priv、Get-Acl 成功、Get-Acl -Audit 失败；提升 labadmin whoami /priv 后 Get-Acl -Audit 成功。ACCESS_SYSTEM_SECURITY 0x01000000 与 READ_CONTROL 不是同一权限。',
      'whoami /priv\nGet-Acl -LiteralPath C:\\WinLab-Audit\\report.txt\nGet-Acl -LiteralPath C:\\WinLab-Audit\\report.txt -Audit',
      'who-can-read', '普通用户读 DACL 可、读 SACL 不可'),
    task('sddl', 'Task 7：用 PowerShell 阅读审计规则与 SDDL',
      '提升查询 Get-Acl -Audit、GetSecurityDescriptorSddlForm(All) 与 RawSecurityDescriptor.SystemAcl，找出 alice/bob 的 AU 条目、SA/FA 标志与掩码；ML 标签 ACE 与 AU 用途不同。把 SA/FA 与主体的对应写入 lab17-answers.txt 的 T7 行。',
      '$acl = Get-Acl -LiteralPath C:\\WinLab-Audit\\report.txt -Audit\n$sddl = $acl.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::All)\n$sddl\n$raw = [System.Security.AccessControl.RawSecurityDescriptor]::new($sddl)\n$raw.SystemAcl | Format-List AceType,AceFlags,AccessMask,SecurityIdentifier\nAdd-Content C:\\Users\\labadmin\\lab17-answers.txt \'T7 bob SA success write, alice FA failure\'',
      'sddl', 'SDDL S: 段与 SystemAcl 一致'),
    task('permission-change', 'Task 8：权限变更事件与句柄关联',
      '管理员在高级安全 Auditing 给 report.txt 新增 labadmin 成功审计（类型 Success，高级权限勾选更改权限 WRITE_DAC），再在权限页给 Alice 增加读取属性（Read attributes）权限，查询 4670 并比较 OldSd/NewSd。',
      'Get-WinEvent -FilterHashtable @{ LogName = \'Security\'; Id = 4670; StartTime = (Get-Date).AddMinutes(-10) } | Select-Object TimeCreated,RecordId,Message',
      'permission-change', '真实 DACL 变更产生 4670 旧新描述符'),
    task('investigate', 'Task 9：独立调查——谁访问了报告？',
      'practice.txt 已预置审计规则（alice 成功读取/失败追加、bob 成功追加），策略成功+失败开启。分别以 alice 读取、失败追加，bob 成功追加，alice 读 quiet.txt；再从安全事件字段调查三条证据，把三条事件的 RecordId 与 quiet 无记录写入 C:\\Users\\labadmin\\lab17-answers.txt 的 T9 行。',
      '# alice 读/追加 practice.txt、bob 追加、alice 读 quiet.txt 后:\nGet-WinEvent -FilterHashtable @{ LogName=\'Security\'; Id=4656,4663,4670; StartTime=(Get-Date).AddMinutes(-30) } | Select-Object TimeCreated,Id,RecordId,Message\nAdd-Content C:\\Users\\labadmin\\lab17-answers.txt \'T9 alice-read=<RecordId> alice-fail=<RecordId> bob-write=<RecordId> quiet none\'',
      'investigate', '从事件证据还原三项操作，quiet 为干扰项'),
    task('restore', 'Task 10：恢复实验与总结',
      '恢复不只关策略：auditpol 关闭 File System 成功+失败并核实；在高级安全 Auditing 删除 report.txt 的 alice/bob/labadmin 审计条目；权限页去掉 Alice 的读取属性（恢复只读）；alice 再读、bob 再追加复测。不要清空安全日志，历史事件保留。',
      'auditpol /set /subcategory:{0CCE921D-69AE-11D9-BED3-505054503030} /success:disable /failure:disable\nauditpol /get /subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}\n# GUI 删除审计条目与 Alice 读取属性后，alice 读、bob 追加复测',
      'restore', '策略恢复关闭，DACL 授权不变，历史事件保留')
  ]
});
