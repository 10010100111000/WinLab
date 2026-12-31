import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB23_DOC_SECTIONS } from '../generated/lab23Doc';

/**
 * Lab 23：Windows 登录会话 (docs/labs/WinLab-Lab23.md, adapted to
 * the single WS01 workstation: Windows 11 Pro, workgroup, labadmin
 * desktop; alice/bob standard users). Logon (success+failure) and
 * Logoff (success) audit are preset; C:\WinLab-Session holds the
 * UserScope/LogonScope objects. Checks read machine lab.logonSession
 * (real logon-session registry, process primary tokens, DACLs,
 * structured 4624/4634/4647 events, audit policy). Session/Token
 * Inspector are labelled WinLab teaching tools. No credential
 * material is recorded.
 */
const machineId = 'ws-01';

function logonSessionLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: 'machine.logonSessionLab',
    parameters: { machineId, mode },
    label
  };
}

const task = (id: string, title: string, body: string, code: string, mode: string, label: string) => ({
  id, title, targetMachine: machineId,
  docHtml: LAB23_DOC_SECTIONS[title], body, code, check: logonSessionLab(mode, label)
});

export const WINDOWS_LOGON_SESSION_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-logon-session',
  title: 'Lab 23：Windows 登录会话（Logon Session）',
  summary: '用户 SID 相同不等于登录会话相同：AuthenticationId（LUID）、Logon SID、TokenId 与终端服务 SessionId 各自标识不同对象，登录会话在最后令牌引用释放后结束。',
  difficulty: 'intermediate',
  estimatedMinutes: 120,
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
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: '普通用户，两次独立登录的主体' },
    { machine: 'WS01', username: 'bob', password: 'WinLab2026!', note: '普通用户，logoff 事件主体' }
  ],
  setup: {
    steps: [{
      action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true }
    }]
  },
  tasks: [
    task('multiple-logons', 'Task 1：同一个用户可以登录多少次？',
      'runas alice 原始窗口，start 两个子窗口，再 runas alice 独立窗口；两个 alice 上下文各跑 whoami /user 与 /logonid 对照。注意：Task 3 前不要把原始窗口和子窗口全部关掉；若已全关，重新 runas alice 会重新绑定 LogonScope，按新原始窗口重做子窗口与独立窗口。',
      'runas /user:WS01\\alice "cmd.exe /d /k title SessionAlice"\nstart cmd.exe /d /k title SessionChildA\nstart cmd.exe /d /k title SessionChildB\nrunas /user:WS01\\alice "cmd.exe /d /k title SessionAliceIndependent"\nwhoami /user\nwhoami /logonid',
      'multiple-logons', '同用户 SID、不同登录会话，子进程共享原始会话'),
    task('token-statistics', 'Task 2：认识 LUID 与 AuthenticationId',
      'session-inspector 对照进程 TokenId/AuthenticationId/ModifiedId，token-inspector 看桌面令牌统计。',
      'session-inspector\ntoken-inspector',
      'token-statistics', '令牌统计字段与会话标识对应'),
    task('logon-sid-scope', 'Task 3：Logon SID 与登录会话的访问控制',
      '两个 alice 上下文分别 type UserScope/LogonScope；独立登录读 LogonScope 应被真实 DACL 拒绝。原始登录的窗口（或其子窗口）必须还活着；若已全部关闭，重新 runas alice 后 LogonScope 会绑定新登录，重做 Task 1 的子窗口/独立窗口再查本 task。',
      'whoami /groups\nwhoami /logonid\ntype C:\\WinLab-Session\\UserScope.txt\ntype C:\\WinLab-Session\\LogonScope.txt',
      'logon-sid-scope', '用户 SID 作用域与登录 SID 作用域分离'),
    task('enumerate', 'Task 4：枚举登录会话',
      '提升 PowerShell 查 Win32_LogonSession，做十进制/十六进制转换，再用 Win32_LoggedOnUser 关联账户。',
      "Get-CimInstance Win32_LogonSession | Select-Object LogonId,LogonType,StartTime,AuthenticationPackage\n$s = Get-CimInstance Win32_LogonSession | Where-Object LogonType -eq 2 | Select-Object -First 1\n'{0:X}' -f [uint64]$s.LogonId\nGet-CimInstance Win32_LogonSession | Where-Object LogonType -eq 2 | ForEach-Object { Get-CimAssociatedInstance -InputObject $_ -Association Win32_LoggedOnUser }",
      'enumerate', 'CIM 枚举与账户关联真实'),
    task('terminal-vs-logon', 'Task 5：登录会话不是终端服务会话',
      '任务管理器 Session ID、query user、query session 与 alice 窗口 Get-Process SessionId 对照 AuthenticationId。',
      'query user\nquery session\n# alice PowerShell 窗口:\nGet-Process -Id $PID | Select-Object Id,ProcessName,SessionId',
      'terminal-vs-logon', '终端会话与登录会话不混用'),
    task('lifecycle', 'Task 6：关闭窗口、断开连接和注销',
      '关闭 SessionAlice 保留子窗口，原始会话仍 Active；关闭独立窗口最后进程，刷新观察器看 Ended 与 4634。',
      'session-inspector',
      'lifecycle', '最后令牌引用释放才结束会话'),
    task('events', 'Task 7：用安全日志还原登录会话',
      'runas bob 后 logoff；提升 PowerShell 用结构化字段查 4624/4634/4647，4647 无 LogonType。',
      'runas /user:WS01\\bob "cmd.exe /d /k title SessionBob"\nwhoami /user\nwhoami /logonid\nlogoff\nGet-WinEvent -FilterHashtable @{LogName=\'Security\';Id=4624,4634,4647}',
      'events', '事件按 TargetLogonId 关联'),
    task('netonly-cache', 'Task 8：登录会话与凭据缓存',
      'runas /netonly alice，本地 whoami /user、/logonid 仍为 labadmin；klist 在工作组无票据为正常。',
      'runas /netonly /user:WS01\\alice "cmd.exe /d /k title SessionNetonly"\nwhoami /user\nwhoami /logonid\nklist',
      'netonly-cache', 'NewCredentials 本地身份不变'),
    task('investigate', 'Task 9：独立调查',
      '结合 Session Inspector、CIM 与安全事件，关联两个 alice 子进程、已结束的独立 alice/bob 与 netonly。',
      'session-inspector\nGet-CimInstance Win32_LogonSession | Select-Object LogonId,LogonType,StartTime,AuthenticationPackage',
      'investigate', '多源证据关联一致'),
    task('restore', 'Task 10：恢复环境',
      '关闭子窗口与 netonly，删除 C:\\WinLab-Session，提升窗口禁用 Logoff 成功审计，不清安全日志。',
      'Remove-Item C:\\WinLab-Session -Recurse -Force\nauditpol /set /subcategory:Logoff /success:disable',
      'restore', '环境恢复且审计历史保留')
  ]
});
