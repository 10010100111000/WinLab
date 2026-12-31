import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB13_DOC_SECTIONS } from '../generated/lab13Doc';

/**
 * Lab 13：Windows 访问令牌 (docs/labs/WinLab-Lab13.md, adapted to the
 * single WS01 workstation: Windows 11 Pro, workgroup, labadmin desktop
 * with alice/bob runas logons). C:\WinLab-Token\report.txt is seeded
 * SYSTEM/Administrators-only; the learner grants WinLabReaders RX.
 * Token Inspector is the WinLab teaching tool from the lesson appendix.
 * Checks read machine.tokenLab (captured-token audit + SAM + DACL).
 */
const machineId = 'ws-01';

function tokenLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: 'machine.tokenLab',
    parameters: { machineId, mode },
    label
  };
}

export const WINDOWS_TOKEN_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-token',
  title: 'Lab 13：Windows 访问令牌',
  summary: '令牌是登录时造好的运行时对象：用户 SID、组 SID 及属性、特权、完整性、登录会话。组成员变化不改旧令牌，deny-only 组只匹配拒绝 ACE，特权存在不等于启用，线程模拟不等于进程换用户。',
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
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: '预置普通本地用户' },
    { machine: 'WS01', username: 'bob', password: 'WinLab2026!', note: '预置标准用户' }
  ],
  setup: {
    steps: [{
      action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true }
    }]
  },
  tasks: [
    {
      id: 'identity', title: 'Task 1：Windows 如何知道你是谁？', targetMachine: machineId,
      docHtml: LAB13_DOC_SECTIONS['Task 1：Windows 如何知道你是谁？'],
      body: 'runas 以 alice 打开 CMD，执行 whoami、whoami /user、/groups、/priv。再 set "USERNAME=Bob" 后 whoami：环境变量只是字符串，令牌身份不变。SID 是主体标识，不是密码也不是令牌本身。最后在 labadmin PowerShell 把 alice 的 SID 与完整性级别写入 C:\\Users\\labadmin\\lab13-answers.txt 的 T1 行（格式见 code 末行，SID 换成你查到的值）。',
      code: 'runas /user:WS01\\alice cmd\nwhoami\nwhoami /user\nwhoami /groups\nwhoami /priv\nset "USERNAME=Bob"\necho %USERNAME%\nwhoami\n# labadmin PowerShell:\nAdd-Content C:\\Users\\labadmin\\lab13-answers.txt "T1 alice SID=<alice SID> integrity=Medium"',
      check: tokenLab('identity', 'alice 令牌身份确认，改 USERNAME 不改变 whoami')
    },
    {
      id: 'structure', title: 'Task 2：阅读一个访问令牌', targetMachine: machineId,
      docHtml: LAB13_DOC_SECTIONS['Task 2：阅读一个访问令牌'],
      body: 'alice 窗口执行 whoami /all；PowerShell 用 WindowsIdentity::GetCurrent() 看 Name/User/Owner/Groups，Groups 不显示组属性。在 alice 窗口执行 token-inspector 打开教学观察器（观察器读启动窗口的令牌），对照 TokenId/AuthenticationId/Owner/PrimaryGroup/DefaultDacl/完整性/提升类型。',
      code: "whoami /all\n$id = [System.Security.Principal.WindowsIdentity]::GetCurrent()\n$id | Select-Object Name, User, Owner, AuthenticationType, ImpersonationLevel\n$id.Groups | ForEach-Object { $_.Value }\n$id.Dispose()\ntoken-inspector",
      check: tokenLab('structure', 'whoami/WindowsIdentity/Inspector 读同一令牌结构')
    },
    {
      id: 'group-token', title: 'Task 3：组成员身份与令牌中的组不是同一回事', targetMachine: machineId,
      docHtml: LAB13_DOC_SECTIONS['Task 3：组成员身份与令牌中的组不是同一回事'],
      body: '保留 alice 旧窗口。提升 CMD 建组 WinLabReaders、加 alice、给 C:\\WinLab-Token 授该组 (OI)(CI)RX。alice 旧窗口 whoami /groups 无新组且读 report.txt 被拒；新 runas alice 窗口有新组且可读；bob 被拒。移除 alice 后，含组登录的窗口仍可读（旧令牌不刷新），再新 runas 一个 alice 窗口则被拒——必须新登录，只在旧窗口重读不算。DACL 全程不变。',
      code: '# 提升 CMD:\nnet localgroup WinLabReaders /add\nnet localgroup WinLabReaders alice /add\nicacls C:\\WinLab-Token /grant "WS01\\WinLabReaders:(OI)(CI)RX"\n# alice 旧窗口:\nwhoami /groups\ntype C:\\WinLab-Token\\report.txt\n# 新 runas alice 窗口:\nwhoami /groups\ntype C:\\WinLab-Token\\report.txt\n# bob 窗口:\ntype C:\\WinLab-Token\\report.txt\n# 提升 CMD 移除后，含组 alice 窗口再读（仍可读），再新 runas alice 读（被拒）:\nnet localgroup WinLabReaders alice /delete',
      check: tokenLab('group-token', '旧令牌不变、新登录令牌含新组、移除后新令牌失去组')
    },
    {
      id: 'deny-only', title: 'Task 4：组 SID 的属性决定如何参与访问检查', targetMachine: machineId,
      docHtml: LAB13_DOC_SECTIONS['Task 4：组 SID 的属性决定如何参与访问检查'],
      body: 'labadmin 普通窗口与提升窗口分别 whoami /user、/groups、/priv。普通窗口 Administrators 为 Group used for deny only、Medium，读 report.txt 被拒；提升窗口 Enabled、High，可读。用户 SID 相同，SAM 成员关系没变，变的是令牌中 SID 属性。',
      code: 'whoami /user\nwhoami /groups\nwhoami /priv\ntype C:\\WinLab-Token\\report.txt',
      check: tokenLab('deny-only', '过滤令牌 deny-only/Medium 与提升令牌 Enabled/High 对照')
    },
    {
      id: 'privileges', title: 'Task 5：特权存在与特权启用', targetMachine: machineId,
      docHtml: LAB13_DOC_SECTIONS['Task 5：特权存在与特权启用'],
      body: '比较两窗口 whoami /priv：SeChangeNotifyPrivilege 默认启用，提升令牌多出 SeDebugPrivilege 等且多为 Disabled。Token Inspector 点 「特权调整演示」（Privilege adjust demo）：已有特权可禁用/启用，不存在的 SeDebugPrivilege 调整失败——AdjustTokenPrivileges 不能添加特权。',
      code: 'whoami /priv\ntoken-inspector',
      check: tokenLab('privileges', '特权启用/禁用/不存在三种状态可区分')
    },
    {
      id: 'primary', title: 'Task 6：主令牌与进程创建', targetMachine: machineId,
      docHtml: LAB13_DOC_SECTIONS['Task 6：主令牌与进程创建'],
      body: 'alice PowerShell 看 $PID 与 Win32_Process，Start-Process cmd.exe 子窗口 whoami /all 与父进程同上下文。runas bob 窗口 whoami /user：不同 SID、不同登录会话。runas 是换账户凭据，不是 UAC 同意提升。',
      code: '# alice PowerShell:\n$PID\nGet-CimInstance Win32_Process -Filter "ProcessId=$PID" | Select-Object ProcessId, ParentProcessId, SessionId, Name\nStart-Process cmd.exe\n# 子 CMD 窗口:\nwhoami /all\n# 另开 bob 窗口:\nrunas /user:WS01\\bob cmd.exe\nwhoami /user',
      check: tokenLab('primary', '子进程继承上下文，runas 为另一账户登录会话')
    },
    {
      id: 'impersonation', title: 'Task 7：线程模拟为什么不等于整个进程切换用户', targetMachine: machineId,
      docHtml: LAB13_DOC_SECTIONS['Task 7：线程模拟为什么不等于整个进程切换用户'],
      body: 'Token Inspector 点 「模拟演示」（Impersonation demo）：进程主令牌 alice，线程 A 模拟 bob 读 client-report.txt 成功，线程 B（alice）被拒，Identification 级别被拒，恢复后线程 A 仍被拒。模拟只影响目标线程；Delegation 级别不等于已配置 Kerberos 委派。把结论写入 lab13-answers.txt 的 T7 行（须提到 bob 与 Identification）。',
      code: 'token-inspector\n# labadmin PowerShell:\nAdd-Content C:\\Users\\labadmin\\lab13-answers.txt "T7 thread A as bob read ok; Identification refused"',
      check: tokenLab('impersonation', '模拟仅影响目标线程，Identification 不可当 Impersonation')
    },
    {
      id: 'sessions', title: 'Task 8：登录会话、桌面会话与令牌标识', targetMachine: machineId,
      docHtml: LAB13_DOC_SECTIONS['Task 8：登录会话、桌面会话与令牌标识'],
      body: 'alice 两个不同 runas 窗口与 bob 窗口分别 whoami /logonid（S-1-5-5-X-Y 登录 SID），再 query session。两个 alice 登录 SID 不同、SessionId 相同。区分 AuthenticationId（登录会话 LUID）、TokenId（令牌对象）、SessionId（终端服务会话）、登录 SID；LUID 只在本地有意义。结论写入 lab13-answers.txt 的 T8 行（须提到 SessionId 与 AuthenticationId）。',
      code: '# alice 窗口 1、alice 窗口 2、bob 窗口分别:\nwhoami /logonid\nquery session\n# labadmin PowerShell:\nAdd-Content C:\\Users\\labadmin\\lab13-answers.txt "T8 same SessionId, different AuthenticationId per logon"',
      check: tokenLab('sessions', '登录 SID 与 AuthenticationId 对应，不同会话不同标识')
    },
    {
      id: 'default-dacl', title: 'Task 9：默认 DACL 与对象访问检查', targetMachine: machineId,
      docHtml: LAB13_DOC_SECTIONS['Task 9：默认 DACL 与对象访问检查'],
      body: 'Inspector 看 TokenOwner/PrimaryGroup/DefaultDacl。新建 TEMP 文件 Get-Acl 对照：文件 DACL 可能继承父目录，不必与 DefaultDacl 一致。DefaultDacl 是创建某些对象时的默认授权来源，不是可访问对象清单。删测试文件。',
      code: "Set-Content \"$env:TEMP\\WinLab-token-demo.txt\" 'demo'\nGet-Acl \"$env:TEMP\\WinLab-token-demo.txt\" | Format-List Owner,AccessToString,Sddl\nRemove-Item \"$env:TEMP\\WinLab-token-demo.txt\"",
      check: tokenLab('default-dacl', '令牌 DefaultDacl 与文件实际 DACL 分开')
    },
    {
      id: 'review', title: 'Task 10：独立调查——三个窗口，三种安全上下文', targetMachine: machineId,
      docHtml: LAB13_DOC_SECTIONS['Task 10：独立调查——三个窗口，三种安全上下文'],
      body: '不凭标题，分别在 alice、labadmin 普通、labadmin 提升窗口查 whoami /user、/groups、/priv、/logonid 并尝试读 report.txt。调查记录写入 C:\\Users\\labadmin\\lab13-answers.txt 的 T10 行：alice 与 labadmin 的 SID、Medium/High、deny-only 的含义。哪两个同账户不同权限？为什么特权数量不能排序访问能力？',
      code: 'whoami /user\nwhoami /groups\nwhoami /priv\nwhoami /logonid\ntype C:\\WinLab-Token\\report.txt\n# labadmin PowerShell:\nAdd-Content C:\\Users\\labadmin\\lab13-answers.txt "T10 alice=<SID> Medium; labadmin=<SID> Medium deny-only / High elevated"',
      check: tokenLab('review', '三种安全上下文调查完成，同账户双令牌证据齐全')
    }
  ]
});
