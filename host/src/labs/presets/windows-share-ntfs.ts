import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB27_DOC_SECTIONS } from '../generated/lab27Doc';

/**
 * Lab 27：共享权限与 NTFS 权限 (docs/labs/WinLab-Lab27.md, adapted to
 * the single SERVER01 loopback machine, as Lab 22 adapted its SMB
 * chain: the client side is the SMB session identity established by
 * net use /user, the server side is the share DACL and the NTFS DACL
 * on this machine; there is no second WS01 desktop). Share access is
 * checked first against the stored share DACL with the session's
 * Network-logon token, then the NTFS DACL under that same identity;
 * local disk paths skip the share layer. Checks read machine
 * lab.shareNtfs (real accesses with the deciding layer, sessions,
 * open files, descriptors, 5140/5145/4656/4663 events).
 */
const machineId = 'server-01';
function shareLab(mode: string, label: string): CheckRule {
  return { type: 'custom', capability: 'local-sam', handler: 'machine.shareNtfsLab',
    parameters: { machineId, mode }, label };
}
const task = (id: string, title: string, body: string, code: string, mode: string, label: string) => ({
  id, title, targetMachine: machineId,
  docHtml: LAB27_DOC_SECTIONS[title], body, code, check: shareLab(mode, label)
});

export const WINDOWS_SHARE_NTFS_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-share-ntfs',
  title: 'Lab 27：共享权限与 NTFS 权限',
  summary: '远程访问先过共享 DACL、再过 NTFS DACL，两层是独立的安全描述符；本地磁盘访问不查共享层；组成员变化不改已有 SMB 会话令牌；隐藏共享不等于访问控制。WinLab 单机 loopback 适配：客户端身份是 net use 建立的 SMB 会话，服务端是本机 SERVER01 的共享与文件系统。',
  difficulty: 'advanced',
  estimatedMinutes: 135,
  capabilities: ['local-sam', 'filesystem'],
  topology: {
    segments: [{ id: 'seg-lan-01', name: 'Default LAN', cidr: '192.168.50.0/24', gateway: '192.168.50.1' }],
    machines: [{
      id: machineId, displayName: 'SERVER01', kind: 'windows-server',
      osProfileId: 'windows-server-2025', osProfileVersion: 'winlab-1', roleBadge: 'Server',
      nics: [{ name: 'Ethernet', segmentId: 'seg-lan-01', ip: '192.168.50.10', prefixLength: 24, dns: [] }],
      initialPower: 'running'
    }]
  },
  credentials: [
    { machine: 'SERVER01', username: 'labadmin', password: 'Password123!', administrator: true, note: '预置本地管理员（桌面主体，管理共享与 DACL）' },
    { machine: 'SERVER01', username: 'alice', password: 'WinLab2026!', note: '普通用户，ReportReaders + ReportEditors' },
    { machine: 'SERVER01', username: 'bob', password: 'WinLab2026!', note: '普通用户，仅 ReportReaders' }
  ],
  localGroups: [
    { machine: 'SERVER01', name: 'ReportReaders', description: 'Reports share readers', members: ['alice', 'bob'] },
    { machine: 'SERVER01', name: 'ReportEditors', description: 'Reports share editors', members: ['alice'] }
  ],
  setup: { steps: [{ action: 'machine.setIdentity', machineId,
    parameters: { computerName: 'SERVER01', adminPassword: 'Password123!', skipOobe: true } }] },
  tasks: [
    task('connect-vs-permission', 'Task 1：连接成功为什么不代表有文件权限',
      '单机 loopback 适配：客户端身份用 net use 显式指定服务器账户。先以 alice 连接并读 notice.txt、创建临时文件；断开后以 bob 连接重复（同一登录上下文换凭据会报 1219，必须先断开）。share-inspector 可完成同样操作并显示决定结果的层。最后 Get-SmbSession 看服务端识别的身份。',
      'net use \\\\SERVER01\\Reports * /user:SERVER01\\alice\nGet-Content \\\\SERVER01\\Reports\\notice.txt\nNew-Item \\\\SERVER01\\Reports\\alice-temp.txt -ItemType File\nnet use \\\\SERVER01\\Reports /delete\nnet use \\\\SERVER01\\Reports * /user:SERVER01\\bob\nGet-Content \\\\SERVER01\\Reports\\notice.txt\nNew-Item \\\\SERVER01\\Reports\\bob-temp.txt -ItemType File\nGet-SmbSession | Select-Object ClientComputerName,ClientUserName,NumOpens\nshare-inspector',
      'connect-vs-permission', 'alice 可读可写，bob 可读不可写，会话身份为服务端账户'),
    task('share-dacl', 'Task 2：找到共享权限',
      '计算机管理 → 共享文件夹 → 共享，打开 Reports 属性的共享权限；或用命令查询。共享名、实际路径、授权主体、Allow/Deny 与 Read/Change/Full 是共享 DACL 的内容，它不修改 NTFS DACL。',
      'Get-SmbShare -Name Reports | Select-Object Name,Path,Description\nGet-SmbShareAccess -Name Reports',
      'share-dacl', '共享映射与共享 DACL 条目已查，主体与级别正确'),
    task('ntfs-dacl', 'Task 3：找到 NTFS 权限',
      '对实际目录和 draft.txt 分别 icacls / Get-Acl：NTFS ACE 是 SID + 细粒度权利，与共享 DACL 是两个独立描述符；draft.txt 有自己的显式 DACL。',
      "icacls 'C:\\WinLab\\ShareLab\\Reports'\nGet-Acl -LiteralPath 'C:\\WinLab\\ShareLab\\Reports' | Select-Object -ExpandProperty Access\nicacls 'C:\\WinLab\\ShareLab\\Reports\\draft.txt'",
      'ntfs-dacl', '目录与子文件 NTFS DACL 已查且与共享层分离'),
    task('two-layer', 'Task 4：两层访问检查的对照实验',
      '以 alice 会话做四轮：A 共享 Change + NTFS Modify 创建成功；B 把 ReportEditors 共享降为 Read（命令如下）后重新连接，创建被共享层拒绝；C 恢复共享 Change、把 NTFS ReportEditors 改为 Read & Execute（高级安全设置或 icacls），创建被 NTFS 层拒绝；D 两层只读仍拒绝。观察器显示每轮决定层。完成后恢复 NTFS Modify。',
      "Revoke-SmbShareAccess -Name Reports -AccountName 'SERVER01\\ReportEditors' -Force\nGrant-SmbShareAccess -Name Reports -AccountName 'SERVER01\\ReportEditors' -AccessRight Read -Force\nGet-SmbShareAccess -Name Reports\nshare-inspector",
      'two-layer', '共享层拒绝与 NTFS 层拒绝分别出现，两层均允许时创建成功'),
    task('local-vs-remote', 'Task 5：本地访问与远程访问',
      '保持 B 轮配置（共享 Read、NTFS Modify）。runas 以 alice 打开终端，直接在本地磁盘路径创建 local-test.txt（不查共享层）；再以 alice 的 SMB 会话经 UNC 创建 remote-test.txt（被共享层拒绝）。顺序不要颠倒。',
      'runas /user:SERVER01\\alice "powershell.exe"\nNew-Item C:\\WinLab\\ShareLab\\Reports\\local-test.txt -ItemType File\nNew-Item \\\\SERVER01\\Reports\\remote-test.txt -ItemType File',
      'local-vs-remote', 'alice 本地创建成功、远程创建被共享层拒绝'),
    task('group-token', 'Task 6：组成员变化与已有安全上下文',
      '恢复共享 Change。bob 先连接并尝试创建（拒绝）；管理员把 bob 加入 ReportEditors 后，用 bob 原有会话再试（旧令牌不更新，仍拒绝）；断开并重新连接 bob 后再试（新令牌反映新组关系，成功）。最后把 bob 移出 ReportEditors 并断开会话。',
      'Add-LocalGroupMember -Group ReportEditors -Member bob\nGet-LocalGroupMember -Group ReportEditors\nnet use \\\\SERVER01\\Reports /delete\nnet use \\\\SERVER01\\Reports * /user:SERVER01\\bob\nRemove-LocalGroupMember -Group ReportEditors -Member bob',
      'group-token', '旧会话令牌不随组变化更新，新登录反映新组关系'),
    task('delete-handle', 'Task 7：删除权限与文件句柄',
      '以 alice 会话经 UNC 删除 DeleteDemo\\ByFile\\delete-by-file.txt（文件自身 DELETE）与 ByParent\\delete-by-parent.txt（父目录 FILE_DELETE_CHILD）。再在观察器打开 notice.txt 句柄、Get-SmbOpenFile 查询、改共享权限后读已打开句柄（授权在打开时决定），最后关闭句柄。',
      'Remove-Item \\\\SERVER01\\Reports\\DeleteDemo\\ByFile\\delete-by-file.txt\nRemove-Item \\\\SERVER01\\Reports\\DeleteDemo\\ByParent\\delete-by-parent.txt\nGet-SmbOpenFile | Select-Object FileId,SessionId,Path,ClientUserName\nshare-inspector',
      'delete-handle', '两种删除授权路径均成功，已打开句柄与新请求分别建模'),
    task('hidden-admin', 'Task 8：隐藏共享与管理共享',
      'Get-SmbShare 查看 C$、ADMIN$、IPC$。以 bob 连接 IPC$（进程间通信，无文件路径）与 C$（管理共享，普通账户拒绝）；隐藏名称不构成访问控制。不要放宽管理共享权限。',
      'Get-SmbShare\nnet use \\\\SERVER01\\IPC$ * /user:SERVER01\\bob\nnet use \\\\SERVER01\\IPC$ /delete\nnet use \\\\SERVER01\\C$ * /user:SERVER01\\bob',
      'hidden-admin', '管理共享对普通账户拒绝，IPC$ 与磁盘共享区分'),
    task('logs', 'Task 9：通过日志定位拒绝发生在哪一层',
      '审核已由教师预置（File Share、Detailed File Share、File System 成功+失败，目标带 SACL）。提升 PowerShell 按结构化字段查 5140/5145/4656/4663，关联 SubjectUserName、ShareName、RelativeTargetName、AccessMask 与自己的测试。5145 成功不证明 NTFS 写入成功。',
      "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5140,5145,4656,4663; StartTime=(Get-Date).AddMinutes(-15)} | Select-Object TimeCreated,Id,RecordId",
      'logs', '共享层与文件系统层事件均来自真实请求且可关联账户'),
    task('investigate-restore', 'Task 10：独立调查与恢复',
      '以 alice 会话在观察器探测 CaseA/CaseB/CaseC（读、创建、写目标文件），判断每个案例的拒绝层：共享只读、NTFS 只读、子文件独立限制。随后恢复共享基线、确认 bob 不在 ReportEditors、断开会话、删除自己创建的临时文件。',
      'share-inspector\nGet-SmbShareAccess -Name Reports\nGet-LocalGroupMember -Group ReportEditors',
      'investigate-restore', '三案例拒绝层定位正确且基线恢复')
  ]
});
