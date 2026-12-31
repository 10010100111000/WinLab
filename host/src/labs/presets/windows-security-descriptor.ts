import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB15_DOC_SECTIONS } from '../generated/lab15Doc';

/**
 * Lab 15：Windows 安全描述符 (docs/labs/WinLab-Lab15.md, adapted to
 * the single WS01 workstation: Windows 11 Pro, workgroup, labadmin
 * desktop with alice/bob runas logons). C:\WinLab-SD fixtures:
 * report/audit share a DACL (SYSTEM/Administrators F, WinLabReaders
 * R; alice in the group, bob not), audit adds a success-read SACL
 * ACE, private grants no ordinary user, owner-test is owned by alice
 * with no alice data grant, inherit-test starts unprotected.
 * Checks read machine lab.sd (real operation audit + descriptors +
 * 4663 events + inspector demos).
 */
const machineId = 'ws-01';

function sdLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: 'machine.securityDescriptorLab',
    parameters: { machineId, mode },
    label
  };
}

const task = (id: string, title: string, body: string, code: string, mode: string, label: string) => ({
  id, title, targetMachine: machineId,
  docHtml: LAB15_DOC_SECTIONS[title], body, code, check: sdLab(mode, label)
});

export const WINDOWS_SECURITY_DESCRIPTOR_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-security-descriptor',
  title: 'Lab 15：Windows 安全描述符（Security Descriptor）',
  summary: '安全描述符由 Owner、Group、DACL、SACL 与 Control Flags 组成：所有者不必然能读数据，NULL DACL 与空 DACL 不是一回事，SACL 只审计不授权，SDDL 与自相对二进制是同一结构的不同表示。',
  difficulty: 'intermediate',
  estimatedMinutes: 120,
  capabilities: ['local-sam', 'filesystem'],
  topology: {
    segments: [{ id: 'seg-lan-01', name: 'Default LAN', cidr: '192.168.10.0/24', gateway: '192.168.10.1' }],
    machines: [{
      id: machineId, displayName: 'WS01', kind: 'windows-workstation',
      osProfileId: 'windows-11-workstation', osProfileVersion: 'winlab-1', roleBadge: 'Workstation',
      nics: [{ name: 'Ethernet', segmentId: 'seg-lan-01', ip: '192.168.10.10', prefixLength: 24, dns: [] }],
      initialServices: { WinLabDemo: 'stopped', WinLabReport: 'running', WinLabHostA: 'running', WinLabHostB: 'running' },
      initialPower: 'running'
    }]
  },
  credentials: [
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: '预置本地管理员（桌面主体）' },
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: '预置普通本地用户，WinLabReaders 成员' },
    { machine: 'WS01', username: 'bob', password: 'WinLab2026!', note: '预置标准用户，非 WinLabReaders 成员' }
  ],
  localGroups: [
    { machine: 'WS01', name: 'WinLabReaders', description: 'WinLab security descriptor readers', members: ['alice'] }
  ],
  setup: {
    steps: [{
      action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true }
    }]
  },
  tasks: [
    task('identity', 'Task 1：一个文件如何知道谁可以访问它？',
      'runas 分别以 alice、bob 打开 PowerShell，whoami /user、/groups 后 Get-Content report.txt。alice 成功（WinLabReaders 在令牌中），bob 拒绝。差异来自令牌与文件安全描述符，不是文件内容。',
      'runas /user:WS01\\alice powershell\nwhoami /user\nwhoami /groups\nGet-Content C:\\WinLab-SD\\report.txt',
      'identity', '同一文件，alice 可读 bob 不可读'),
    task('gui-sd', 'Task 2：在图形界面中认识安全描述符',
      'labadmin 在资源管理器打开 report.txt 属性 → 安全 → 高级，看所有者与权限/审核/有效访问页签；PowerShell Get-Acl 看 Owner/Group/AccessToString/Sddl；sd-inspector 对照同一描述符。有效访问是计算界面，不是描述符字段。',
      '$sd = Get-Acl -LiteralPath \'C:\\WinLab-SD\\report.txt\'\n$sd | Format-List Owner,Group,AccessToString,Sddl\nsd-inspector',
      'gui-sd', 'GUI、Get-Acl、观察器读同一描述符'),
    task('owner', 'Task 3：所有者与主要组',
      'alice 窗口 Get-Content owner-test.txt（失败：DACL 无 alice 读取授权），再 Get-Acl 同一文件（成功：所有者隐含 READ_CONTROL，另有 WRITE_DAC；若存在 OWNER RIGHTS ACE 则以其为准）。主要组字段不自动授予访问权。结论写入 lab15-answers.txt 的 T3 行。',
      'Get-Content C:\\WinLab-SD\\owner-test.txt\nGet-Acl C:\\WinLab-SD\\owner-test.txt | Format-List Owner,AccessToString\nAdd-Content C:\\Users\\labadmin\\lab15-answers.txt \'T3 owner implicit READ_CONTROL and WRITE_DAC, no data right\'',
      'owner', '所有者可读描述符但不能读数据'),
    task('mask', 'Task 4：DACL、ACE 与访问掩码',
      'icacls 看 report.txt；alice 读取成功、Add-Content 追加失败：同一对象，请求的访问掩码不同（FILE_READ_DATA 0x1 与写/追加位 0x2）。READ_CONTROL 不等于 FILE_READ_DATA。掩码结论写入 lab15-answers.txt 的 T4 行。',
      'icacls C:\\WinLab-SD\\report.txt\n# alice 窗口:\nGet-Content C:\\WinLab-SD\\report.txt\nAdd-Content C:\\WinLab-SD\\report.txt \'extra\'\nAdd-Content C:\\Users\\labadmin\\lab15-answers.txt \'T4 FILE_READ_DATA 0x1 granted, append 0x2 denied\'',
      'mask', '读掩码与写掩码分别判定'),
    task('three-states', 'Task 5：不存在的 DACL、NULL DACL 与空 DACL',
      'sd-inspector 点「DACL 三种状态」（DACL three states）：三个隔离虚拟对象，普通非所有者 bob 请求 FILE_READ_DATA。前两种（不存在/NULL DACL）通过 DACL 检查，空 DACL 失败。界面显示 0 条规则不足以判断结果。结论写入 lab15-answers.txt 的 T5 行。',
      'sd-inspector\nAdd-Content C:\\Users\\labadmin\\lab15-answers.txt \'T5 NULL DACL grants, empty DACL denies\'',
      'three-states', 'absent/null/empty 三态可区分'),
    task('sacl', 'Task 6：SACL 与审计不是访问授权',
      '本实验预置 File System 成功审计已开启（真实机器需管理员自行启用）。alice 读 audit.txt 成功、bob 读被拒（SACL 不赋予读取权）；无 SeSecurityPrivilege 的令牌 Get-Acl -Audit 被拒，提升窗口（持有该特权）成功；Get-WinEvent 查 4663。',
      '# alice 窗口读成功，bob 窗口读被拒:\nGet-Content C:\\WinLab-SD\\audit.txt\n# 非提升窗口先查（被拒），提升窗口再查:\nGet-Acl -LiteralPath \'C:\\WinLab-SD\\audit.txt\' -Audit\nGet-WinEvent -FilterHashtable @{LogName=\'Security\';Id=4663}',
      'sacl', 'SACL 查询需特权，4663 由策略+SACL+访问共同产生'),
    task('sddl', 'Task 7：阅读 SDDL',
      'RawSecurityDescriptor 解析示例 O:BAG:SYD:P(A;;FA;;;SY)(A;;FR;;;BU)，看 Owner/Group/ControlFlags/DiscretionaryAcl；sd-inspector 跑「SDDL 与二进制演示」（SDDL + binary demo）（含非法输入拒绝）；再看真实文件 (Get-Acl report.txt).Sddl 的 O/G/D 段。把 BA/SY 展开的 SID 写入 lab15-answers.txt 的 T7 行。',
      '$raw = [System.Security.AccessControl.RawSecurityDescriptor]::new(\'O:BAG:SYD:P(A;;FA;;;SY)(A;;FR;;;BU)\')\n(Get-Acl C:\\WinLab-SD\\report.txt).Sddl\nAdd-Content C:\\Users\\labadmin\\lab15-answers.txt \'T7 BA=S-1-5-32-544 SY=S-1-5-18\'',
      'sddl', 'SDDL 解析保留 SID/掩码/类型，非法输入拒绝'),
    task('control', 'Task 8：Control Flags 与继承保护',
      'Get-Acl 看 inherit-test.txt 的 AreAccessRulesProtected；提升窗口 icacls /inheritance:d 禁用继承并转换显式 ACE；alice 再读仍成功。禁用继承不等于清空 DACL。',
      'icacls C:\\WinLab-SD\\inherit-test.txt /inheritance:d\n(Get-Acl C:\\WinLab-SD\\inherit-test.txt).AreAccessRulesProtected',
      'control', '保护状态与 ACE 属性变化，等价授权保留'),
    task('binary', 'Task 9：绝对格式与自相对格式',
      'RawSecurityDescriptor GetBinaryForm 写入 byte[]，Format-Hex 看 20 字节头与偏移，BitConverter 读 Control/OwnerOffset/DaclOffset；sd-inspector demo 验证往返解析。偏移为零要结合 PRESENT 标志解释。',
      '$bytes = New-Object byte[] $raw.BinaryLength\n$raw.GetBinaryForm($bytes,0)\nFormat-Hex -InputObject $bytes',
      'binary', '自相对偏移有效，往返保留语义'),
    task('review', 'Task 10：独立调查三个对象',
      'alice 调查 report/private/owner-test（可读/拒绝/所有者无数据权），管理员提供审核信息；只读看注册表项与服务描述符：Get-Acl HKLM:\\SOFTWARE、sc.exe sdshow WinLabDemo，服务掩码按服务权限解释，不能套用 NTFS 名称。调查记录写入 C:\\Users\\labadmin\\lab15-answers.txt 的 T10 行，覆盖 report/private/owner-test 与 HKLM/WinLabDemo；未获取字段标未获取，不能填无。',
      'Get-Acl \'HKLM:\\SOFTWARE\' | Format-List Owner,Group,Sddl\nsc.exe sdshow WinLabDemo\nAdd-Content C:\\Users\\labadmin\\lab15-answers.txt \'T10 report readable, private denied, owner-test owner no data; HKLM registry, WinLabDemo service\'',
      'review', '三对象调查与跨对象类型对照完成')
  ]
});
