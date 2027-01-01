import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB26_DOC_SECTIONS } from '../generated/lab26Doc';

/**
 * Lab 26：SMB 协议与文件共享 (docs/labs/WinLab-Lab26.md).
 * Workgroup topology: WS01 .50.20, SERVER01 .50.10 (LanmanServer,
 * Public/Reports shares, Handouts folder pre-created with NTFS for
 * Alice; the share itself is created by the learner in Task 4),
 * DNS01 .50.53 for name resolution (lab.test). Adaptations,
 * examination points unchanged: Handouts directory/lesson.txt and
 * its NTFS DACL are pre-seeded so Task 4 focuses on the share;
 * Alice/Bob passwords are the preset credentials below; the SMB
 * observer is the labelled WinLab Teaching Controller (labctl)
 * showing simulated stages, not a packet capture; Task 10 random
 * faults exclude wrong-credential injection (passwords are not
 * mutated behind the learner's back). Checks bind to SMB stage
 * traces, tool audit, live share/session state and 4624 events.
 */
function smbLab(mode: string, label: string): CheckRule {
  return { type: 'custom', capability: 'local-sam', handler: 'machine.smbLab',
    parameters: { mode }, label };
}
const task = (id: string, title: string, targetMachine: string,
  body: string, code: string, mode: string, label: string) => ({
  id, title, targetMachine,
  docHtml: LAB26_DOC_SECTIONS[title], body, code, check: smbLab(mode, label)
});

export const WINDOWS_SMB_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-smb',
  title: 'Lab 26：SMB 协议与文件共享',
  summary: 'UNC 访问与凭据、LanmanServer/Workstation、共享与 NTFS 两层授权、协议阶段、服务端会话身份、打开文件句柄、映射驱动器、签名与加密。',
  difficulty: 'intermediate',
  estimatedMinutes: 135,
  capabilities: ['local-sam', 'filesystem'],
  topology: {
    segments: [
      { id: 'seg-lan', name: 'Lab LAN 192.168.50.0/24', cidr: '192.168.50.0/24', gateway: '192.168.50.1' }
    ],
    machines: [
      { id: 'ws-01', displayName: 'WS01', kind: 'windows-workstation',
        osProfileId: 'windows-11-workstation', osProfileVersion: 'winlab-1', roleBadge: 'Workstation',
        nics: [{ name: 'Ethernet', segmentId: 'seg-lan', ip: '192.168.50.20', prefixLength: 24,
          gateway: '192.168.50.1', dns: ['192.168.50.53'] }],
        initialPower: 'running' },
      { id: 'server-01', displayName: 'SERVER01', kind: 'windows-server',
        osProfileId: 'windows-server-2025', osProfileVersion: 'winlab-1', roleBadge: 'Server',
        nics: [{ name: 'Ethernet', segmentId: 'seg-lan', ip: '192.168.50.10', prefixLength: 24,
          gateway: '192.168.50.1', dns: ['192.168.50.53'] }],
        initialRoles: ['file-server'],
        initialServices: { LanmanServer: 'running' },
        initialPower: 'running' },
      { id: 'dns-01', displayName: 'DNS01', kind: 'windows-server',
        osProfileId: 'windows-server-2025', osProfileVersion: 'winlab-1', roleBadge: 'Server',
        nics: [{ name: 'Ethernet', segmentId: 'seg-lan', ip: '192.168.50.53', prefixLength: 24,
          gateway: '192.168.50.1', dns: [] }],
        initialRoles: ['dns'], initialServices: { DNS: 'running' },
        initialPower: 'running' }
    ]
  },
  credentials: [
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: 'WS01 本机管理员' },
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: 'WS01 普通用户（客户端登录）' },
    { machine: 'SERVER01', username: 'labadmin', password: 'Password123!', administrator: true, note: 'SERVER01 本机管理员' },
    { machine: 'SERVER01', username: 'Alice', password: 'WinLab2026!', note: 'SERVER01 本地账户，Public/Reports 可读' },
    { machine: 'SERVER01', username: 'Bob', password: 'WinLab2026!', note: 'SERVER01 本地账户，仅 Public 可读' },
    { machine: 'DNS01', username: 'labadmin', password: 'Password123!', administrator: true, note: '本机管理员' }
  ],
  setup: { steps: [
    { action: 'machine.setIdentity', machineId: 'ws-01',
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true } },
    { action: 'machine.setIdentity', machineId: 'server-01',
      parameters: { computerName: 'SERVER01', adminPassword: 'Password123!', skipOobe: true } },
    { action: 'machine.setIdentity', machineId: 'dns-01',
      parameters: { computerName: 'DNS01', adminPassword: 'Password123!', skipOobe: true } }
  ] },
  tasks: [
    task('access', 'Task 1：从资源管理器访问另一台计算机', 'ws-01',
      '资源管理器打开 \\\\SERVER01\\Public，凭据 SERVER01\\Alice（密码见凭据表），打开 welcome.txt；对照 WS01 本地 C:\\WinLab\\Public。TCP 445 通不等于认证/授权通。',
      'Resolve-DnsName SERVER01\nTest-NetConnection SERVER01 -Port 445',
      'access', 'UNC 访问与凭据认证完成'),
    task('services', 'Task 2：找到 SMB 服务端和客户端', 'server-01',
      'SERVER01 找 Server（LanmanServer），WS01 找 Workstation（LanmanWorkstation）；看 445 监听与客户端 Established 连接的临时源端口。',
      'Get-Service -Name LanmanServer,LanmanWorkstation\nGet-NetTCPConnection -LocalPort 445 -State Listen\nGet-NetTCPConnection -RemotePort 445 -State Established',
      'services', '服务端/客户端服务与 445 连接已核对'),
    task('shares', 'Task 3：共享名称与实际文件系统', 'server-01',
      '计算机管理→共享文件夹看共享/会话/打开的文件；区分 Public/Reports/C$/ADMIN$/IPC$，$ 隐藏不等于访问控制。',
      'Get-SmbShare | Select-Object Name,Path,Description,Special\nnet share\nnet view \\\\SERVER01',
      'shares', '共享表与系统共享已核对'),
    task('create-share', 'Task 4：创建一个只读教学共享', 'server-01',
      'C:\\WinLab\\Handouts 与 lesson.txt 已预置 NTFS（Alice 读）。高级共享 GUI 或 New-SmbShare 二选一创建 Handouts，权限仅 Alice 读取+必要管理；WS01 读 lesson.txt 成功、写 test.txt 失败。共享授权不改 NTFS。',
      "New-SmbShare -Name Handouts -Path 'C:\\WinLab\\Handouts' -ReadAccess 'SERVER01\\Alice'\nGet-SmbShare -Name Handouts\nGet-SmbShareAccess -Name Handouts",
      'create-share', '只读共享创建且写被拒'),
    task('stages', 'Task 5：SMB 连接是如何建立的', 'ws-01',
      '教学控制器观察器看 NEGOTIATE→SESSION_SETUP→TREE_CONNECT→CREATE/READ 阶段（模拟阶段，非抓包）；访问不存在共享 NotPresent 比较失败阶段。',
      'Get-SmbConnection | Select-Object ServerName,ShareName,UserName,Credential,Dialect,NumOpens\nlabctl',
      'stages', '协议阶段与失败阶段已区分'),
    task('identity', 'Task 6：服务器识别的是哪个用户', 'server-01',
      'WS01 whoami 与 net use 凭据对照；SERVER01 Get-SmbSession 看 ClientUserName，安全日志 4624 LogonType 3。Bob 独立上下文 Public 成功、Reports 授权失败：认证与授权分开。',
      'whoami\nnet use \\\\SERVER01\\Public /user:SERVER01\\Alice *\nGet-SmbSession | Select-Object SessionId,ClientComputerName,ClientUserName,NumOpens,Dialect',
      'identity', '服务端身份与 4624 已核对'),
    task('open-files', 'Task 7：会话、共享连接与打开的文件', 'ws-01',
      'WS01 保持 welcome.txt 句柄；SERVER01 打开的文件与 Get-SmbOpenFile 按 FileId/SessionId 关联；Dispose 后打开对象消失、会话不必结束。',
      "$f = [System.IO.File]::OpenRead('\\\\SERVER01\\Public\\welcome.txt')\nGet-SmbOpenFile | Select-Object FileId,SessionId,ClientComputerName,ClientUserName,Path\n$f.Dispose()",
      'open-files', '句柄与会话生命周期分离'),
    task('mapping', 'Task 8：映射网络驱动器', 'ws-01',
      '映射 R: 到 \\\\SERVER01\\Public 不勾登录时重新连接；盘符不是本地副本，不同登录上下文映射可能不可见；删除映射后其他连接不必全关。',
      'net use R: \\\\SERVER01\\Public /persistent:no\nnet use\nGet-SmbMapping\nGet-ChildItem R:\\\nnet use R: /delete',
      'mapping', '映射创建与删除完成'),
    task('signing', 'Task 9：SMB 签名与加密', 'server-01',
      '配置要求与协商状态分开看；Set-SmbShare Handouts 加密后断开重连看 Encrypted。加密连接仍可能 Access Denied，方言 3.1.1 不证明已加密。不关签名、不降安全。',
      'Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol,EnableSMB2Protocol,RequireSecuritySignature,EncryptData\nGet-SmbClientConfiguration | Select-Object RequireSecuritySignature\nSet-SmbShare -Name Handouts -EncryptData $true -Force',
      'signing', '签名/加密配置与协商状态已核对'),
    task('investigate', 'Task 10：独立调查与恢复', 'ws-01',
      '教学控制器注入随机故障（在对应机器打开 labctl）。调查记录写到 WS01 的 C:\\WinLab\\smb-investigation.txt：目标名与地址、TCP 445、共享名、客户端/服务端身份、可见会话、失败阶段、证据与最小修复。不得关防火墙或扩大所有人权限。恢复：释放句柄、删映射、Remove-SmbShare Handouts，不得删 Public/Reports/系统共享。',
      'labctl\nRemove-SmbShare -Name Handouts',
      'investigate', '调查、最小修复与清理完成')
  ]
});
