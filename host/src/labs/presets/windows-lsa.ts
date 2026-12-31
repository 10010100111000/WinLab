import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB21_DOC_SECTIONS } from '../generated/lab21Doc';

/**
 * Lab 21：LSA 与 LSASS (docs/labs/WinLab-Lab21.md, adapted to the
 * single WS01 workstation: Windows 11 Pro, workgroup, labadmin
 * desktop, alice/bob standard users). Checks read machine lab.lsa
 * (lsass process, desktop token, effective user rights, registry
 * package config vs runtime registrations, logon audit and the
 * structured 4624/4625 events). No credential material is recorded.
 */
const machineId = 'ws-01';

function lsaLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: 'machine.lsaLab',
    parameters: { machineId, mode },
    label
  };
}

const task = (id: string, title: string, body: string, code: string, mode: string, label: string) => ({
  id, title, targetMachine: machineId,
  docHtml: LAB21_DOC_SECTIONS[title], body, code, check: lsaLab(mode, label)
});

export const WINDOWS_LSA_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-lsa',
  title: 'Lab 21：LSA 与 LSASS',
  summary: 'LSA 是本地安全逻辑机构，lsass.exe 是承载它的系统进程；登录经身份验证包与登录权利检查后建立登录会话并签发令牌，失败登录不产生令牌，4624/4625 记录结果。',
  difficulty: 'intermediate',
  estimatedMinutes: 110,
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
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: '预置普通本地用户' },
    { machine: 'WS01', username: 'bob', password: 'WinLab2026!', note: '预置普通本地用户' }
  ],
  setup: {
    steps: [{
      action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true }
    }]
  },
  tasks: [
    task('process', 'Task 1：找到负责本地安全的进程',
      '任务管理器详细信息找 lsass.exe；Get-Process 对照 lsass 与当前 PowerShell 的 PID/SessionId；CIM 查映像路径。不要结束 LSASS。',
      "Get-Process -Name lsass | Select-Object Id,ProcessName,SessionId\nGet-Process -Id $PID | Select-Object Id,ProcessName,SessionId\nGet-CimInstance -ClassName Win32_Process -Filter \"Name='lsass.exe'\" | Select-Object Name,ProcessId,ExecutablePath",
      'process', 'lsass 进程记录与 SessionId 区分'),
    task('rights', 'Task 2：本地安全策略由谁管理',
      'secpol.msc 用户权限分配观察允许/拒绝本地登录、作为服务登录，whoami /priv 对照（登录权利不是令牌特权）；提升窗口 secedit 导出 USER_RIGHTS 并 Select-String 三项。',
      "secpol.msc\nwhoami /priv\nNew-Item -ItemType Directory -Path C:\\WinLab-LSA -Force\nsecedit.exe /export /cfg C:\\WinLab-LSA\\rights.inf /areas USER_RIGHTS\nSelect-String -Path C:\\WinLab-LSA\\rights.inf -Pattern '^SeInteractiveLogonRight','^SeDenyInteractiveLogonRight','^SeServiceLogonRight'",
      'rights', '用户权限分配与 secedit 导出一致'),
    task('token-session', 'Task 3：从登录界面到访问令牌',
      'whoami /user、/groups、/logonid；lsa-inspector 对照 TokenUser、TokenGroups、AuthenticationId、TokenType，区分用户 SID/登录 SID/LUID。',
      'whoami /user\nwhoami /groups\nwhoami /logonid\nlsa-inspector',
      'token-session', '进程、令牌与登录会话关联'),
    task('packages', 'Task 4：身份验证包与安全支持提供程序',
      '提升窗口只读查询 Control\\Lsa 三个 Packages 配置；lsa-inspector 对照配置记录与运行时注册包。不要修改注册表。',
      "Get-ItemProperty -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' | Select-Object 'Authentication Packages','Security Packages','Notification Packages'\nlsa-inspector",
      'packages', '配置包列表不冒充运行时清单'),
    task('lsa-logon', 'Task 5：理解 LsaLogonUser 的边界',
      'lsa-inspector 中依次：alice 正确凭据登录观察令牌输出；错误密码观察失败无令牌；Untrusted + LocalGroups 被拒；启动不存在程序（认证成功与进程启动失败分离）。',
      'lsa-inspector',
      'lsa-logon', '身份验证、令牌与进程启动三件事分离'),
    task('runas', 'Task 6：用 runas 建立另一个安全上下文',
      'runas /user:WS01\\alice 打开 cmd，whoami 对照原窗口；再试一次错误密码无新窗口；查 seclogon 与 alice 账户状态。',
      'runas /user:WS01\\alice "cmd.exe"\nwhoami /user\nwhoami /logonid\nGet-Service -Name seclogon\nGet-LocalUser -Name alice | Select-Object Name,Enabled,SID',
      'runas', '独立安全上下文，原窗口身份不变'),
    task('events', 'Task 7：用安全日志核对身份验证结果',
      '提升窗口 Get-WinEvent 查近 15 分钟 4624/4625，读 XML 字段 TargetUserName/LogonType/Package/TargetLogonId/Status/SubStatus。',
      "$start = (Get-Date).AddMinutes(-15)\nGet-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625;StartTime=$start} | Select-Object TimeCreated,Id,RecordId",
      'events', '成功/失败事件与登录会话关联'),
    task('protection', 'Task 8：为什么 LSASS 需要保护',
      'msinfo32 看虚拟化安全性；查询 Win32_DeviceGuard 的 Configured/Running；区分 LSA Protection 与 Credential Guard，不改保护配置。',
      'msinfo32\nGet-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard -ClassName Win32_DeviceGuard | Select-Object VirtualizationBasedSecurityStatus,SecurityServicesConfigured,SecurityServicesRunning',
      'protection', '保护证据与局限如实记录'),
    task('investigate', 'Task 9：独立调查与结课',
      '调查三条记录：alice runas 成功、bob 一次受控失败登录（错误密码 runas）、labadmin 原窗口；核对账户/进程/会话/事件证据；删除 rights.inf，不清安全日志。',
      'runas /user:WS01\\bob cmd.exe\n# 输入错误密码，产生 bob 的 4625\nGet-LocalUser -Name alice,bob | Select-Object Name,Enabled,SID\nGet-Process -Name lsass | Select-Object Id,SessionId\nRemove-Item C:\\WinLab-LSA\\rights.inf',
      'investigate', '独立调查报告证据链完整')
  ]
});
