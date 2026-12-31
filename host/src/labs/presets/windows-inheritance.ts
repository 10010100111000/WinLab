import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB18_DOC_SECTIONS } from '../generated/lab18Doc';

/**
 * Lab 18：权限继承 (docs/labs/WinLab-Lab18.md, adapted to the
 * single WS01 workstation: Windows 11 Pro, workgroup, labadmin
 * desktop with alice/bob runas logons; WinLabReaders contains
 * alice, WinLabEditors contains bob). C:\WinLab-Inherit fixtures
 * plus D:\Destination for the cross-volume move. Inherited ACEs
 * are computed by the real propagation engine (OI/CI/IO/NP,
 * CREATOR OWNER substitution, DACL/SACL independent protection,
 * copy inherits destination, same-volume move keeps descriptor).
 * Checks read machine lab.inherit (descriptor tree + operation
 * audit + events).
 */
const machineId = 'ws-01';

function inheritLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: 'machine.inheritLab',
    parameters: { machineId, mode },
    label
  };
}

const task = (id: string, title: string, body: string, code: string, mode: string, label: string) => ({
  id, title, targetMachine: machineId,
  docHtml: LAB18_DOC_SECTIONS[title], body, code, check: inheritLab(mode, label)
});

export const WINDOWS_INHERITANCE_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-inheritance',
  title: 'Lab 18：Windows 权限继承（Inheritance）',
  summary: 'OI/CI/IO/NP 决定 ACE 如何传播，保护是继承边界，CREATOR OWNER 在继承时替换为所有者，复制继承目标、同卷移动保留原描述符，DACL 与 SACL 继承相互独立。',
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
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: '预置普通本地用户，WinLabReaders 成员' },
    { machine: 'WS01', username: 'bob', password: 'WinLab2026!', note: '预置标准用户，WinLabEditors 成员' }
  ],
  localGroups: [
    { machine: 'WS01', name: 'WinLabReaders', description: 'WinLab inheritance readers', members: ['alice'] },
    { machine: 'WS01', name: 'WinLabEditors', description: 'WinLab inheritance editors', members: ['bob'] }
  ],
  setup: {
    steps: [{
      action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true }
    }]
  },
  tasks: [
    task('source', 'Task 1：从父目录找到一条权限的来源',
      'alice 读取 Department\\Reports\\january.txt；管理员 Get-Acl 对照 Department（显式 WinLabReaders RX OI+CI）、Reports 与 january.txt（继承 I），icacls 看 (I)(RX)。',
      "runas /user:WS01\\alice powershell\nGet-Content -LiteralPath C:\\WinLab-Inherit\\Department\\Reports\\january.txt\n$p = 'C:\\WinLab-Inherit\\Department'\n(Get-Acl -LiteralPath $p).Access | Format-Table IdentityReference,AccessControlType,FileSystemRights,IsInherited,InheritanceFlags,PropagationFlags -AutoSize\nGet-Acl -LiteralPath \"$p\\Reports\\january.txt\"\nicacls \"$p\\Reports\\january.txt\"",
      'source', '显式规则在父目录，子对象为继承副本'),
    task('flags', 'Task 2：认识 OI、CI、IO、NP',
      '提升命令行对 Flags 五个案例目录分别授予 WinLabReaders 读取，标志依次 (OI)(CI)、(CI)(IO)、(OI)(IO)、(OI)(CI)(IO)、(OI)(CI)(NP)，再 Get-Acl 检查每一级有效 ACE 与标志。',
      "$base = 'C:\\WinLab-Inherit\\Flags'\nicacls \"$base\\Both\" /grant 'WS01\\WinLabReaders:(OI)(CI)(RX)'\nicacls \"$base\\FolderOnly\" /grant 'WS01\\WinLabReaders:(CI)(IO)(RX)'\nicacls \"$base\\FileOnly\" /grant 'WS01\\WinLabReaders:(OI)(IO)(RX)'\nicacls \"$base\\ChildrenOnly\" /grant 'WS01\\WinLabReaders:(OI)(CI)(IO)(RX)'\nicacls \"$base\\OneLevel\" /grant 'WS01\\WinLabReaders:(OI)(CI)(NP)(RX)'",
      'flags', '五种标志组合的有效 ACE 矩阵'),
    task('explicit-inherited', 'Task 3：显式规则与继承规则同时存在',
      '提升命令行在 Reports 显式授予 WinLabEditors 修改（仅本文件夹，无 OI/CI）；bob 读取 january.txt 应被拒绝（须在 Task 5 给 Department 加规则之前测）。再开 inherit-inspector 做显式允许 vs 继承拒绝的顺序实验。结论写入 lab18-answers.txt 的 T3 行。',
      "icacls C:\\WinLab-Inherit\\Department\\Reports /grant 'WS01\\WinLabEditors:(M)'\n# bob 窗口:\nGet-Content C:\\WinLab-Inherit\\Department\\Reports\\january.txt\ninherit-inspector\nAdd-Content C:\\Users\\labadmin\\lab18-answers.txt 'T3 explicit ACEs evaluated before inherited ACEs'",
      'explicit-inherited', '无传播标志不向下传播；访问检查按存储顺序'),
    task('convert-remove', 'Task 4：关闭继承时的两个选项',
      '两个副本初始均继承 WinLabReaders 读取规则、保留显式 SYSTEM/Administrators 完全控制，各含预置 test.txt。提升命令行 PrivateConvert 用 icacls /inheritance:d（转换），PrivateRemove 用 /inheritance:r（删除）——真实 Windows 开关是 /inheritance:e|d|r。Get-Acl 核对保护状态；alice 分别读取两个 test.txt。',
      "$p = 'C:\\WinLab-Inherit\\Department'\nicacls \"$p\\PrivateConvert\" /inheritance:d\nicacls \"$p\\PrivateRemove\" /inheritance:r\n(Get-Acl \"$p\\PrivateConvert\").AreAccessRulesProtected\n(Get-Acl \"$p\\PrivateRemove\").AreAccessRulesProtected\n# alice 窗口分别读两个 test.txt",
      'convert-remove', '转换保留权限，删除不保留；两者都受保护'),
    task('propagation', 'Task 5：父目录修改如何传播',
      '提升命令行在 Department 新增 WinLabEditors 读取 (OI)(CI)（Reports 的显式修改规则保留）；bob 再读 january.txt 应成功，两个受保护目录不获得规则。labadmin 在 Reports 与 PrivateConvert 各创建 new.txt 比较 ACL。',
      "icacls C:\\WinLab-Inherit\\Department /grant 'WS01\\WinLabEditors:(OI)(CI)(RX)'\n# bob 窗口再读 january.txt（成功）:\nGet-Content C:\\WinLab-Inherit\\Department\\Reports\\january.txt\nNew-Item -ItemType File C:\\WinLab-Inherit\\Department\\Reports\\new.txt\nNew-Item -ItemType File C:\\WinLab-Inherit\\Department\\PrivateConvert\\new.txt",
      'propagation', '父规则传播到未保护子对象，保护边界阻断'),
    task('creator-owner', 'Task 6：CREATOR OWNER 与新对象的所有者',
      'alice、bob 分别在 DropBox 创建 alice.txt、bob.txt；管理员 Get-Acl 看 Owner 与替换后的 Modify ACE（无 S-1-3-0 残留）；两人互读对方文件应被拒绝、读自己成功。',
      "# alice 窗口:\nSet-Content -LiteralPath C:\\WinLab-Inherit\\DropBox\\alice.txt -Value 'Alice file'\nGet-Content C:\\WinLab-Inherit\\DropBox\\alice.txt\nGet-Content C:\\WinLab-Inherit\\DropBox\\bob.txt\n# bob 窗口:\nSet-Content -LiteralPath C:\\WinLab-Inherit\\DropBox\\bob.txt -Value 'Bob file'\nGet-Content C:\\WinLab-Inherit\\DropBox\\bob.txt\nGet-Content C:\\WinLab-Inherit\\DropBox\\alice.txt\nGet-Acl C:\\WinLab-Inherit\\DropBox\\alice.txt | Format-List Owner,AccessToString,Sddl",
      'creator-owner', 'CREATOR OWNER 继承时替换为文件所有者'),
    task('copy-move', 'Task 7：复制与移动为什么可能改变权限',
      'Source 三个样本的 WinLabReaders 读取规则是显式 ACE。管理员依次：复制 sample-copy.txt 到 Destination、同卷移动 sample-move.txt 到 Destination、跨卷移动 sample-cross.txt 到 D:\\Destination；alice/bob 实测读取。注意不同工具对移动的处理可能不同（资源管理器同卷移动保留描述符）。',
      "Copy-Item C:\\WinLab-Inherit\\Source\\sample-copy.txt C:\\WinLab-Inherit\\Destination\\\nMove-Item C:\\WinLab-Inherit\\Source\\sample-move.txt C:\\WinLab-Inherit\\Destination\\\nMove-Item C:\\WinLab-Inherit\\Source\\sample-cross.txt D:\\Destination\\\nGet-Acl C:\\WinLab-Inherit\\Destination\\sample-copy.txt | Format-List Owner,Sddl",
      'copy-move', '复制/跨卷继承目标，同卷移动保留原描述符'),
    task('dacl-sacl', 'Task 8：DACL 与 SACL 的继承相互独立',
      '本实验预置 File System 成功审计已开启。提升窗口在 AuditDemo 创建 child.txt，Get-Acl -Audit 核对继承的成功读取审计 ACE；DaclChild 用 icacls /inheritance:d 禁用 DACL 继承、SaclChild 在高级安全审核页禁用审核继承（保留现有）；再给 AuditParent 新增 WinLabEditors DACL 读取 (OI)(CI) 与审计条目（Success、读取数据、适用于此文件夹/子文件夹/文件），检查独立传播；alice 读取 child.txt 查 4663。',
      "New-Item -ItemType File C:\\WinLab-Inherit\\AuditDemo\\child.txt\n$sd = Get-Acl -LiteralPath C:\\WinLab-Inherit\\AuditDemo\\child.txt -Audit\n$sd | Format-List AreAccessRulesProtected,AreAuditRulesProtected\nicacls C:\\WinLab-Inherit\\AuditParent\\DaclChild /inheritance:d\n# GUI: SaclChild 禁用审核继承（保留）；AuditParent 添加 editors 审计条目 Success/读取数据/子文件夹和文件\nicacls C:\\WinLab-Inherit\\AuditParent /grant 'WS01\\WinLabEditors:(OI)(CI)(RX)'\n# alice 窗口读 child.txt",
      'dacl-sacl', 'DACL/SACL 保护与传播互不影响'),
    task('investigate', 'Task 9：独立调查——部门目录权限为什么不一致',
      'alice whoami /groups 后依次读取 CaseStudy 下 Current、Legacy、Restricted、Drop 的 report.txt；管理员 Get-Acl 检查四处所有者、保护状态与 ACE 来源。调查记录写入 C:\\Users\\labadmin\\lab18-answers.txt 的 T9 行，解释四处不一致原因。',
      '# alice 窗口:\nwhoami /groups\nGet-Content C:\\WinLab-Inherit\\CaseStudy\\Current\\report.txt\nGet-Content C:\\WinLab-Inherit\\CaseStudy\\Legacy\\report.txt\nGet-Content C:\\WinLab-Inherit\\CaseStudy\\Restricted\\report.txt\nGet-Content C:\\WinLab-Inherit\\CaseStudy\\Drop\\report.txt\n# labadmin 窗口:\nGet-Acl C:\\WinLab-Inherit\\CaseStudy\\Current\nGet-Acl C:\\WinLab-Inherit\\CaseStudy\\Legacy\nGet-Acl C:\\WinLab-Inherit\\CaseStudy\\Restricted\nGet-Acl C:\\WinLab-Inherit\\CaseStudy\\Drop\nAdd-Content C:\\Users\\labadmin\\lab18-answers.txt \'T9 Current inherited, Legacy foreign rule, Restricted removed, Drop converted\'',
      'investigate', '正常继承/保留外来规则/保护删除/保护转换四案例'),
    task('restore', 'Task 10：恢复环境与知识检查',
      '恢复范围：auditpol 关闭 File System 成功审计并核实；移除 Task 3/5 添加的 WinLabEditors 规则（Department 与 Reports）；alice 再读 january.txt 成功、bob 被拒。不要清空安全日志。其余实验产物（Flags、DropBox 等）完整恢复用实验重置。',
      'auditpol /set "/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}" /success:disable /failure:disable\nauditpol /get "/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}"\nicacls C:\\WinLab-Inherit\\Department /remove:g \'WS01\\WinLabEditors\'\nicacls C:\\WinLab-Inherit\\Department\\Reports /remove:g \'WS01\\WinLabEditors\'\n# alice 读 january.txt 成功，bob 被拒',
      'restore', '审计策略恢复，授权与组关系完好')
  ]
});
