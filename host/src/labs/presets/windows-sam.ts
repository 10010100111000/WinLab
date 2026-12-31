import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB20_DOC_SECTIONS } from '../generated/lab20Doc';

/**
 * Lab 20：SAM 安全账户管理器 (docs/labs/WinLab-Lab20.md, adapted
 * to the single WS01 workstation: Windows 11 Pro, workgroup,
 * labadmin desktop, alice/bob standard users). SamStudent is the
 * mutation fixture; MaintAdmin is the renamed RID 500 built-in
 * (disabled on a workstation), MaintSvc enabled ordinary, OldMaint
 * disabled, HelpDesk an ordinary name in Administrators. Checks
 * read machine lab.sam (real SAM snapshot + operation audit).
 */
const machineId = 'ws-01';

function samLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: 'machine.samLab',
    parameters: { machineId, mode },
    label
  };
}

const task = (id: string, title: string, body: string, code: string, mode: string, label: string) => ({
  id, title, targetMachine: machineId,
  docHtml: LAB20_DOC_SECTIONS[title], body, code, check: samLab(mode, label)
});

export const WINDOWS_SAM_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-sam',
  title: 'Lab 20：SAM 安全账户管理器',
  summary: 'SAM 保存本地账户记录：名称/RID/SID/启用状态/组关系与受保护凭据；改名与重置密码不改变 SID，禁用阻止新登录但不删除已有令牌，受保护 hive 不等于账户枚举接口。',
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
    { machine: 'WS01', username: 'bob', password: 'WinLab2026!', note: '预置普通本地用户' },
    { machine: 'WS01', username: 'SamStudent', password: 'WinLab2026!', fullName: 'SAM Training Account', description: 'SAM lab mutation account', note: '修改实验专用普通账户' },
    { machine: 'WS01', username: 'MaintAdmin', password: 'WinLab2026!', builtInRid: 500, enabled: false, note: '改名的内置管理员（RID 500，工作站禁用）' },
    { machine: 'WS01', username: 'MaintSvc', password: 'WinLab2026!', description: 'Maintenance service account', note: '启用的普通维护账户' },
    { machine: 'WS01', username: 'OldMaint', password: 'WinLab2026!', enabled: false, description: 'Retired maintenance account', note: '禁用的旧维护账户' },
    { machine: 'WS01', username: 'HelpDesk', password: 'WinLab2026!', administrator: true, description: 'Help desk support', note: '普通名称，Administrators 直接成员' }
  ],
  setup: {
    steps: [{
      action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true }
    }]
  },
  tasks: [
    task('account-query', 'Task 1：账户关闭了，为什么文件还认识它？',
      'lusrmgr.msc 查看 SamStudent 常规/隶属于；Get-LocalUser 与 net user SamStudent 对照同一逻辑账户，找出 SID、Enabled 与所属组。',
      'lusrmgr.msc\nGet-LocalUser -Name SamStudent | Format-List Name,FullName,Description,Enabled,SID,PasswordLastSet,LastLogon\nnet user SamStudent',
      'account-query', '两种接口查询同一 SAM 账户记录'),
    task('hive', 'Task 2：SAM 数据库在哪里？',
      'reg query HKLM\\SAM 应被拒绝（提升窗口同样）；Get-Item 查看 config\\SAM hive 文件元数据；账户枚举仍可通过 Get-LocalUser。不要复制/导出/修改 hive。',
      'reg query HKLM\\SAM\n# 提升窗口再执行一次（同样被拒绝）:\nreg query HKLM\\SAM\nGet-Item -LiteralPath "$env:SystemRoot\\System32\\config\\SAM" -Force | Select-Object FullName,Length,LastWriteTime,Attributes\nGet-LocalUser -Name SamStudent',
      'hive', '受保护 hive 拒绝枚举，账户 API 正常'),
    task('rid-rename', 'Task 3：账户名称、RID 与组关系',
      'Get-LocalUser/Get-LocalGroup 枚举，Get-LocalGroupMember -SID S-1-5-32-544 查管理员组；提升窗口记录 SamStudent SID，改名 SamStudent2 比较 SID，再改回。',
      "Get-LocalUser | Select-Object Name,SID,Enabled\nGet-LocalGroup\nGet-LocalGroupMember -SID 'S-1-5-32-544'\n$before = (Get-LocalUser -Name SamStudent).SID.Value\nRename-LocalUser -Name SamStudent -NewName SamStudent2\n$after = (Get-LocalUser -Name SamStudent2).SID.Value\n$before -eq $after\nRename-LocalUser -Name SamStudent2 -NewName SamStudent",
      'rid-rename', '改名不改变 SID，内置组用 S-1-5-32 命名空间'),
    task('password', 'Task 4：密码不是账户的 SID',
      '打开 sam-inspector 看 CredentialPresent（无 Hash）；提升窗口先用弱密码重置被策略拒绝，再用符合策略密码 Set-LocalUser 重置，SID 不变、PasswordLastSet 更新。记下新密码：Task 5/6 的 runas 要用它（预置密码已失效），Task 9 再恢复预置密码。',
      "sam-inspector\n$pw = Read-Host '输入新的实验密码' -AsSecureString\nSet-LocalUser -Name SamStudent -Password $pw\nGet-LocalUser -Name SamStudent | Select-Object SID,PasswordLastSet",
      'password', '重置密码不改变 SID，弱密码被策略拒绝'),
    task('disable-enable', 'Task 5：账户状态与身份验证',
      'net user SamStudent 看状态；提升窗口 Disable-LocalUser 后 runas 新登录失败（1331）；Enable-LocalUser 后 runas 成功并 whoami /user。runas 输入 Task 4 设置的新密码。',
      'Disable-LocalUser -Name SamStudent\nrunas /user:WS01\\SamStudent cmd.exe\nEnable-LocalUser -Name SamStudent\nrunas /user:WS01\\SamStudent cmd.exe',
      'disable-enable', '禁用阻止新登录，启用恢复，SID 不变'),
    task('token-persistence', 'Task 6：账户数据库不是访问令牌',
      '先 runas 打开 SamStudent 窗口并 whoami /all 保持打开（输入 Task 4 的新密码）；管理员禁用 SamStudent；已有窗口 whoami /user 仍是 SamStudent；新 runas 失败；重新启用。',
      'runas /user:WS01\\SamStudent cmd.exe\nwhoami /all\nDisable-LocalUser -Name SamStudent\nwhoami /user\nEnable-LocalUser -Name SamStudent',
      'token-persistence', '已有令牌不因禁用消失，新登录被拒'),
    task('boundary', 'Task 7：本地账户与域账户的边界',
      'Get-CimInstance Win32_ComputerSystem 确认工作组（PartOfDomain False）；WS01\\SamStudent 与 .\\SamStudent 是本机命名空间，与域账户不是同一主体。',
      "Get-CimInstance -ClassName Win32_ComputerSystem | Select-Object Name,Domain,PartOfDomain,DomainRole\nGet-LocalGroupMember -SID 'S-1-5-32-544'",
      'boundary', '本机 SAM 命名空间与域账户边界'),
    task('investigate', 'Task 8：独立调查——识别账户配置问题',
      '只调查不修改：识别改名 RID 500、禁用旧维护账户、普通名称的 Administrators 成员、启用普通维护账户；至少两种查询界面取证。',
      "Get-LocalUser | Select-Object Name,SID,Enabled,PasswordLastSet\nGet-LocalGroupMember -SID 'S-1-5-32-544'\nnet user OldMaint\nnet user HelpDesk",
      'investigate', '按 SID/状态/组关系识别，不按名称猜测'),
    task('restore', 'Task 9：恢复与知识检查',
      '恢复 SamStudent 名称/启用状态；提升窗口把密码重置回预置密码 WinLab2026!，再 Get-LocalUser 复查；关闭额外窗口，核对调查 fixture 未被修改。',
      "# 提升窗口:\n$pw = ConvertTo-SecureString 'WinLab2026!' -AsPlainText -Force\nSet-LocalUser -Name SamStudent -Password $pw\nGet-LocalUser -Name SamStudent | Select-Object Name,Enabled,SID",
      'restore', 'SamStudent 与 fixture 恢复初始状态')
  ]
});
