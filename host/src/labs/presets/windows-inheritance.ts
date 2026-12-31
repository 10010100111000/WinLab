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
      "runas /user:WS01\\alice powershell\nGet-Content -LiteralPath C:\\WinLab-Inherit\\Department\\Reports\\january.txt\n$p = 'C:\\WinLab-Inherit\\Department'\n(Get-Acl -LiteralPath $p).Access | Format-Table IdentityReference,AccessControlType,FileSystemRights,IsInherited,InheritanceFlags,PropagationFlags -AutoSize\nicacls \"$p\\Reports\\january.txt\"",
      'source', '显式规则在父目录，子对象为继承副本'),
    task('flags', 'Task 2：认识 OI、CI、IO、NP',
      '提升命令行对 Flags 五个案例目录分别授予 WinLabReaders 读取，标志依次 (OI)(CI)、(CI)(IO)、(OI)(IO)、(OI)(CI)(IO)、(OI)(CI)(NP)，再 Get-Acl 检查每一级有效 ACE 与标志。',
      "$base = 'C:\\WinLab-Inherit\\Flags'\nicacls \"$base\\Both\" /grant 'WS01\\WinLabReaders:(OI)(CI)(RX)'\nicacls \"$base\\FolderOnly\" /grant 'WS01\\WinLabReaders:(CI)(IO)(RX)'\nicacls \"$base\\FileOnly\" /grant 'WS01\\WinLabReaders:(OI)(IO)(RX)'\nicacls \"$base\\ChildrenOnly\" /grant 'WS01\\WinLabReaders:(OI)(CI)(IO)(RX)'\nicacls \"$base\\OneLevel\" /grant 'WS01\\WinLabReaders:(OI)(CI)(NP)(RX)'",
      'flags', '五种标志组合的有效 ACE 矩阵'),
    task('explicit-inherited', 'Task 3：显式规则与继承规则同时存在',
      '提升命令行在 Reports 显式授予 WinLabEditors 修改（仅本文件夹，无 OI/CI）；bob 读取 january.txt 应被拒绝。再开 inherit-inspector 做显式允许 vs 继承拒绝的顺序实验（READ 与 READ|WRITE）。',
      "icacls C:\\WinLab-Inherit\\Department\\Reports /grant 'WS01\\WinLabEditors:(M)'\nicacls C:\\WinLab-Inherit\\Department\\Reports\\january.txt\ninherit-inspector",
      'explicit-inherited', '无传播标志不向下传播；访问检查按存储顺序'),
    task('convert-remove', 'Task 4：关闭继承时的两个选项',
      '提升命令行 PrivateConvert 用 /inheritancelevel:d（转换），PrivateRemove 用 /inheritancelevel:r（删除）；Get-Acl 核对 AreAccessRulesProtected 与 SDDL 的 D:P；alice 分别读取两个 test.txt。',
      "$p = 'C:\\WinLab-Inherit\\Department'\nicacls \"$p\\PrivateConvert\" /inheritancelevel:d\nicacls \"$p\\PrivateRemove\" /inheritancelevel:r\n(Get-Acl \"$p\\PrivateConvert\").AreAccessRulesProtected\n(Get-Acl \"$p\\PrivateRemove\").AreAccessRulesProtected",
      'convert-remove', '转换保留权限，删除不保留；两者都受保护'),
    task('propagation', 'Task 5：父目录修改如何传播',
      '提升命令行在 Department 新增 WinLabEditors 读取 (OI)(CI)；检查 Reports 获得继承规则、两个受保护目录没有。再在 Reports 与 PrivateConvert 各创建 new.txt 比较 ACL。',
      "icacls C:\\WinLab-Inherit\\Department /grant 'WS01\\WinLabEditors:(OI)(CI)(RX)'\nNew-Item -ItemType File C:\\WinLab-Inherit\\Department\\Reports\\new.txt\nNew-Item -ItemType File C:\\WinLab-Inherit\\Department\\PrivateConvert\\new.txt",
      'propagation', '父规则传播到未保护子对象，保护边界阻断'),
    task('creator-owner', 'Task 6：CREATOR OWNER 与新对象的所有者',
      'alice、bob 分别在 DropBox 创建 alice.txt、bob.txt；管理员 Get-Acl 看 Owner 与替换后的 Modify ACE（无 S-1-3-0 残留）；两人互读对方文件应被拒绝、读自己成功。',
      "runas /user:WS01\\alice powershell\nSet-Content -LiteralPath C:\\WinLab-Inherit\\DropBox\\alice.txt -Value 'Alice file'\nGet-Acl C:\\WinLab-Inherit\\DropBox\\alice.txt | Format-List Owner,AccessToString,Sddl",
      'creator-owner', 'CREATOR OWNER 继承时替换为文件所有者'),
    task('copy-move', 'Task 7：复制与移动为什么可能改变权限',
      '管理员依次：复制 sample-copy.txt 到 Destination、同卷移动 sample-move.txt 到 Destination、跨卷移动 sample-cross.txt 到 D:\\Destination；Get-Acl/Get-FileHash 对照，alice/bob 实测读取。',
      "Copy-Item C:\\WinLab-Inherit\\Source\\sample-copy.txt C:\\WinLab-Inherit\\Destination\\\nMove-Item C:\\WinLab-Inherit\\Source\\sample-move.txt C:\\WinLab-Inherit\\Destination\\\nMove-Item C:\\WinLab-Inherit\\Source\\sample-cross.txt D:\\Destination\\\nGet-Acl C:\\WinLab-Inherit\\Destination\\sample-copy.txt | Format-List Owner,Sddl",
      'copy-move', '复制/跨卷继承目标，同卷移动保留原描述符'),
    task('dacl-sacl', 'Task 8：DACL 与 SACL 的继承相互独立',
      '提升窗口在 AuditDemo 创建 child.txt，Get-Acl -Audit 核对继承的成功读取审计 ACE；DaclChild 禁用 DACL 继承（保留）、SaclChild 在高级安全审核页禁用审核继承（保留）；再给 AuditParent 新增 WinLabEditors DACL 与审计规则，检查独立传播；alice 读取 child.txt 查 4663。',
      "New-Item -ItemType File C:\\WinLab-Inherit\\AuditDemo\\child.txt\n$sd = Get-Acl -LiteralPath C:\\WinLab-Inherit\\AuditDemo\\child.txt -Audit\n$sd | Format-List AreAccessRulesProtected,AreAuditRulesProtected\nicacls C:\\WinLab-Inherit\\AuditParent\\DaclChild /inheritancelevel:d\nicacls C:\\WinLab-Inherit\\AuditParent /grant 'WS01\\WinLabEditors:(OI)(CI)(RX)'",
      'dacl-sacl', 'DACL/SACL 保护与传播互不影响'),
    task('investigate', 'Task 9：独立调查——部门目录权限为什么不一致',
      'alice whoami /groups 后依次读取 CaseStudy 下 Current、Legacy、Restricted、Drop 的 report.txt；管理员只读检查四处所有者、保护状态与 ACE 来源，解释不一致原因。',
      'whoami /groups\nGet-Content C:\\WinLab-Inherit\\CaseStudy\\Current\\report.txt\nGet-Content C:\\WinLab-Inherit\\CaseStudy\\Legacy\\report.txt\nGet-Content C:\\WinLab-Inherit\\CaseStudy\\Restricted\\report.txt\nGet-Content C:\\WinLab-Inherit\\CaseStudy\\Drop\\report.txt',
      'investigate', '正常继承/保留外来规则/保护删除/保护转换四案例'),
    task('restore', 'Task 10：恢复环境与知识检查',
      '提升命令行 auditpol 关闭 File System 成功审计并核实；alice 再读 january.txt 确认授权不变；不要清空安全日志。完整恢复用实验重置。',
      'auditpol /set "/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}" /success:disable /failure:disable\nauditpol /get "/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}"',
      'restore', '审计策略恢复，授权与组关系完好')
  ]
});
