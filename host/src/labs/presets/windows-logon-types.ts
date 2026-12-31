import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB22_DOC_SECTIONS } from '../generated/lab22Doc';

/**
 * Lab 22：Windows 登录类型 (docs/labs/WinLab-Lab22.md, adapted to the
 * single WS01 workstation: Windows 11 Pro, workgroup, labadmin
 * desktop; alice in Remote Desktop Users, bob without the right;
 * batchstudent/svcreport dedicated accounts). SMB and RDP run over
 * the explicitly labelled WinLab loopback logon chain. Checks read
 * machine lab.logonTypes (real logon contexts, SMB connection/session,
 * RDP sessions, effective logon rights, task, service and the
 * structured 4624/4625 events). No credential material is recorded.
 */
const machineId = 'ws-01';

function logonTypesLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: 'machine.logonTypesLab',
    parameters: { machineId, mode },
    label
  };
}

const task = (id: string, title: string, body: string, code: string, mode: string, label: string) => ({
  id, title, targetMachine: machineId,
  docHtml: LAB22_DOC_SECTIONS[title], body, code, check: logonTypesLab(mode, label)
});

export const WINDOWS_LOGON_TYPES_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-logon-types',
  title: 'Lab 22：Windows 登录类型（Logon Types）',
  summary: '登录不等于打开桌面：Interactive/Network/Batch/Service/NewCredentials/RemoteInteractive 是不同的登录会话建立方式，4624/4625 的 LogonType、TargetLogonId 与登录权利共同决定结果。',
  difficulty: 'intermediate',
  estimatedMinutes: 135,
  capabilities: ['local-sam', 'filesystem'],
  topology: {
    segments: [{ id: 'seg-lan-01', name: 'Default LAN', cidr: '192.168.10.0/24', gateway: '192.168.10.1' }],
    machines: [{
      id: machineId, displayName: 'WS01', kind: 'windows-workstation',
      osProfileId: 'windows-11-workstation', osProfileVersion: 'winlab-1', roleBadge: 'Workstation',
      nics: [{ name: 'Ethernet', segmentId: 'seg-lan-01', ip: '192.168.10.10', prefixLength: 24, dns: [] }],
      serviceAccounts: { WinLabReport: 'WS01\\svcreport' },
      initialServices: { WinLabReport: 'stopped' },
      initialPower: 'running'
    }]
  },
  credentials: [
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: '预置本地管理员（桌面主体）' },
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: '普通用户，Remote Desktop Users 成员，Reports 只读' },
    { machine: 'WS01', username: 'bob', password: 'WinLab2026!', note: '普通用户，无远程桌面登录权利' },
    { machine: 'WS01', username: 'batchstudent', password: 'WinLab2026!', note: 'BatchReport 任务专用账户' },
    { machine: 'WS01', username: 'svcreport', password: 'WinLab2026!', note: 'WinLabReport 服务专用账户' }
  ],
  localGroups: [
    { machine: 'WS01', name: 'Remote Desktop Users', description: 'Members can log on remotely', members: ['alice'] }
  ],
  setup: {
    steps: [{
      action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true }
    }]
  },
  tasks: [
    task('interactive', 'Task 1：登录并不一定意味着打开桌面',
      'runas /user:WS01\\alice 打开 cmd，新窗口 hostname、whoami、whoami /user、whoami /logonid；回 labadmin 查 4624，区分 Subject 与新登录字段。',
      'runas /user:WS01\\alice cmd.exe\nhostname\nwhoami\nwhoami /user\nwhoami /logonid',
      'interactive', 'Interactive 类型 2 上下文与 4624 对应'),
    task('structured-events', 'Task 2：使用结构化字段调查登录',
      '记录 $start，Get-WinEvent 查 Security 4624/4625 并读 ToXml() 字段；一次受控错误密码 runas 对照 4625，TargetLogonId 不得伪造。',
      "$start = Get-Date\nGet-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625;StartTime=$start} | Select-Object TimeCreated,Id,RecordId",
      'structured-events', '结构化字段区分成功与失败登录'),
    task('network', 'Task 3：通过 SMB 观察 Network 登录（类型 3）',
      'net use \\\\WS01\\Reports /user:WS01\\alice * 连接 loopback 共享并 type report.txt；Get-SmbConnection 与 Get-SmbSession 对照，区分 SMB SessionId 与 TargetLogonId。',
      'net use \\\\WS01\\Reports /user:WS01\\alice *\ntype \\\\WS01\\Reports\\report.txt\nGet-SmbConnection\nGet-SmbSession',
      'network', 'Network 类型 3，无桌面，标识不混用'),
    task('remote-interactive', 'Task 4：远程桌面与网络登录的区别',
      'mstsc 连接 WS01 以 alice 登录（类型 10），query user 观察；bob 试连应被拒（0xC000015B）；Disconnect 后重连复用会话。本 task 不要 Log off，注销留到 Task 10。',
      'mstsc\nquery user',
      'remote-interactive', 'RemoteInteractive 类型 10，断开/重连/注销分离'),
    task('batch-service', 'Task 5：没有人坐在电脑前，程序如何运行？',
      'Get-ScheduledTask 看 BatchReport 的 Password 主体，Start-ScheduledTask 运行（Batch 类型 4）；Get-CimInstance 看 WinLabReport 的 StartName，Start-Service 启动（Service 类型 5）。',
      "Get-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'BatchReport' | Select-Object -ExpandProperty Principal\nStart-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'BatchReport'\nGet-ScheduledTaskInfo -TaskPath '\\WinLab\\' -TaskName 'BatchReport'\nGet-CimInstance Win32_Service -Filter \"Name='WinLabReport'\" | Select-Object Name,StartName,State,ProcessId\nStart-Service -Name WinLabReport",
      'batch-service', 'Batch 类型 4 与 Service 类型 5 均非管理员'),
    task('logon-rights', 'Task 6：密码正确，为什么仍然无法登录？',
      'secpol.msc 给 batchstudent 设置拒绝批处理登录，任务失败（4625 类型 4，0xC000015B）；拒绝仍生效时 secedit 导出 rights.inf 核对允许/拒绝 SID；最后移除拒绝并重跑成功。顺序不能颠倒：先移除再导出，导出文件里就没有拒绝行。',
      'secedit /export /cfg C:\\WinLab\\rights.inf /areas USER_RIGHTS\nSelect-String -Path C:\\WinLab\\rights.inf -Pattern \'SeBatchLogonRight\',\'SeDenyBatchLogonRight\'',
      'logon-rights', '拒绝权利优先于允许权利'),
    task('new-credentials', 'Task 7：NewCredentials（类型 9）与普通 runas',
      '比较普通 runas alice 与 runas /netonly alice：后者 whoami 仍是 labadmin，访问共享才验证出站凭据；错误密码窗口能开、访问共享失败。',
      'runas /user:WS01\\alice cmd.exe\nrunas /netonly /user:WS01\\alice cmd.exe\nwhoami /user\nwhoami /logonid\ntype \\\\WS01\\Reports\\report.txt',
      'new-credentials', '本地身份与出站凭据分离'),
    task('concept-types', 'Task 8：其余登录类型与凭据边界',
      'logon-inspector 对照类型表与实际上下文；0/8/11/12/13 只作概念说明，类型 8 不等于明文过网，类型 11 不是工作组 SAM 登录。',
      'logon-inspector',
      'concept-types', '概念类型不伪造事件，登录类型不等于令牌类型'),
    task('investigate', 'Task 9：独立调查——四次登录的证据关联',
      '按时间窗口关联 alice 交互、SMB 网络、batchstudent 批处理、alice 远程桌面四次登录的 SID/LogonType/TargetLogonId；缺失字段写未记录。',
      'logon-inspector\nquery user',
      'investigate', '四次登录证据关联完整'),
    task('restore', 'Task 10：恢复环境与总结',
      'mstsc 注销 alice 会话，net use /delete 关闭共享，Stop-Service WinLabReport，确认拒绝权利已移除，删除 rights.inf，不清安全日志。',
      'net use \\\\WS01\\Reports /delete\nStop-Service -Name WinLabReport\nRemove-Item C:\\WinLab\\rights.inf',
      'restore', '环境恢复且审计保留')
  ]
});
