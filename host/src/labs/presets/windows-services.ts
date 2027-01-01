import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB07_DOC_SECTIONS, LAB07_CHEATSHEET_SECTIONS } from '../generated/lab07Doc';

/**
 * Lab 07：Windows 服务 (docs/labs/WinLab-Lab07.md).
 * Single standalone WS01. The kernel ServiceManager is the SCM:
 * EventLog (Automatic, shared svchost), WinLabDemo (Manual, stopped,
 * LocalService, C:\WinLab\Service\WinLabDemo.exe), WinLabReport
 * (Manual, running, NetworkService, depends on EventLog) and
 * WinLabHostA/B sharing one svchost -k WinLabShared host process.
 * Service-object DACL: Administrators/SYSTEM full, Users query +
 * read security descriptor; a filtered admin token cannot control
 * services, an elevated one can. Registry mirror under
 * HKLM\SYSTEM\CurrentControlSet\Services\<name> follows SCM config.
 * Checks read real SCM records + audit + registry/file DACL via
 * machine.serviceLab.
 */
const machineId = 'ws-01';

function serviceLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: 'machine.serviceLab',
    parameters: { machineId, mode },
    label
  };
}

export const WINDOWS_SERVICES_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-services',
  title: 'Lab 07：Windows 服务',
  summary: '服务是 SCM 管理的对象、进程是运行实例：services.msc、Get-Service、sc.exe 与 Win32_Service 读同一状态；启动类型与当前状态分开；服务以配置账户运行；配置在注册表与 SCM 一致；依赖、故障证据与服务对象 DACL。教案中的「练习/思考」为自查、不计分，验收以各 task 的真实落点为准。',
  difficulty: 'beginner',
  estimatedMinutes: 105,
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
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: '预置本地管理员（提升后控制服务）' },
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: '预置普通本地用户（只能查询服务）' },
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
      id: 'scm-observe', title: 'Task 1：为什么关闭窗口以后服务还在运行？', targetMachine: machineId,
      docHtml: LAB07_DOC_SECTIONS['Task 1：为什么关闭窗口以后服务还在运行？'],
      cheatsheetHtml: LAB07_CHEATSHEET_SECTIONS['Task 1：为什么关闭窗口以后服务还在运行？'],
      body: 'Win+R 输入 services.msc 打开“服务”，找到 Windows Event Log 双击看属性（不要修改）：服务名称 EventLog、显示名称、路径、启动类型、状态。再在 CMD 执行 sc.exe query EventLog，TYPE 20 WIN32_SHARE_PROCESS、STATE 4 RUNNING。关闭服务管理器不会停止服务——SCM（services.exe）才是管理者，管理器只是界面。',
      code: 'sc.exe query EventLog',
      check: serviceLab('scm-observe', 'EventLog 自动/运行/共享进程，WinLabDemo 手动/独立进程对象存在')
    },
    {
      id: 'enumerate', title: 'Task 2：使用不同工具枚举服务', targetMachine: machineId,
      docHtml: LAB07_DOC_SECTIONS['Task 2：使用不同工具枚举服务'],
      cheatsheetHtml: LAB07_CHEATSHEET_SECTIONS['Task 2：使用不同工具枚举服务'],
      body: 'sc.exe query type= service state= all 枚举全部（含停止）；PowerShell Get-Service -Name WinLabDemo 看 Status，Get-CimInstance Win32_Service 看 State/StartMode/StartName/PathName/ProcessId（停止时 ProcessId 为 0）。PowerShell 里用 sc.exe 不要用 sc（别名冲突）。停止不等于删除。',
      code: "sc.exe query type= service state= all\nGet-Service -Name WinLabDemo | Format-List Name, DisplayName, Status\nGet-CimInstance -ClassName Win32_Service -Filter \"Name='WinLabDemo'\" | Select-Object Name, DisplayName, State, StartMode, StartName, PathName, ProcessId",
      check: serviceLab('enumerate', '至少两种工具枚举过服务，WinLabDemo 配置为 LocalService + 程序路径')
    },
    {
      id: 'service-process', title: 'Task 3：服务对象与服务进程', targetMachine: machineId,
      docHtml: LAB07_DOC_SECTIONS['Task 3：服务对象与服务进程'],
      cheatsheetHtml: LAB07_CHEATSHEET_SECTIONS['Task 3：服务对象与服务进程'],
      body: '提升 PowerShell（以管理员身份运行）执行 Start-Service -Name WinLabDemo，再 sc.exe queryex WinLabDemo 看 PID；用 Win32_Service 的 ProcessId 关联 Get-Process 与 Win32_Process。tasklist /svc /fi "imagename eq svchost.exe" 看共享宿主：WinLabHostA/B 同一 PID。服务对象是配置与状态，进程是运行实例，停止后对象还在、PID 变 0。',
      code: 'Start-Service -Name WinLabDemo\nsc.exe queryex WinLabDemo\ntasklist /svc /fi "imagename eq svchost.exe"',
      check: serviceLab('service-process', 'WinLabDemo 运行中，HostA/B 同一宿主 PID，进程关联已查询')
    },
    {
      id: 'startup-vs-state', title: 'Task 4：启动类型与当前状态不是一回事', targetMachine: machineId,
      docHtml: LAB07_DOC_SECTIONS['Task 4：启动类型与当前状态不是一回事'],
      cheatsheetHtml: LAB07_CHEATSHEET_SECTIONS['Task 4：启动类型与当前状态不是一回事'],
      body: '提升窗口依次：Stop-Service WinLabDemo；Set-Service -StartupType Automatic（仍停止，改配置不等于启动）；sc.exe qc WinLabDemo 看 START_TYPE；Set-Service -StartupType Disabled 后 Start-Service 应失败（1058）；最后恢复 Manual 并 Start-Service。自动/自动（延迟）/手动/禁用回答何时启动，状态回答现在是否运行。注意验收看完整序列并要求终态为手动+运行：停在「自动但停止」阶段点检查会失败，先走完序列再检查。',
      code: 'Stop-Service -Name WinLabDemo\nSet-Service -Name WinLabDemo -StartupType Automatic\nGet-Service WinLabDemo | Select-Object Name, Status, StartType\nsc.exe qc WinLabDemo\nSet-Service -Name WinLabDemo -StartupType Disabled\nStart-Service -Name WinLabDemo -ErrorAction Stop\nSet-Service -Name WinLabDemo -StartupType Manual\nStart-Service -Name WinLabDemo',
      check: serviceLab('startup-vs-state', '恢复手动+运行，禁用启动被 SCM 拒绝（1058 审计），配置经 SCM 修改')
    },
    {
      id: 'service-identity', title: 'Task 5：服务使用谁的身份运行？', targetMachine: machineId,
      docHtml: LAB07_DOC_SECTIONS['Task 5：服务使用谁的身份运行？'],
      cheatsheetHtml: LAB07_CHEATSHEET_SECTIONS['Task 5：服务使用谁的身份运行？'],
      body: '服务属性“登录”页看 WinLabDemo 的登录身份。若 WinLabDemo 未运行，先在提升窗口 Start-Service WinLabDemo。管理员 PowerShell 用 Win32_Service 取 ProcessId，再 Invoke-CimMethod Win32_Process GetOwner，应为 NT AUTHORITY\\LOCAL SERVICE；whoami 是 labadmin。管理员启动服务不等于服务继承管理员身份，SCM 按配置账户建运行上下文（登录类型 5、Session 0）。',
      code: "$s = Get-CimInstance Win32_Service -Filter \"Name='WinLabDemo'\"\n$p = Get-CimInstance Win32_Process -Filter \"ProcessId=$($s.ProcessId)\"\nInvoke-CimMethod -InputObject $p -MethodName GetOwner\nwhoami /user",
      check: serviceLab('service-identity', 'WinLabDemo 以 Local Service 运行，WinLabReport 以 Network Service 运行')
    },
    {
      id: 'config-storage', title: 'Task 6：服务配置存储在哪里？', targetMachine: machineId,
      docHtml: LAB07_DOC_SECTIONS['Task 6：服务配置存储在哪里？'],
      cheatsheetHtml: LAB07_CHEATSHEET_SECTIONS['Task 6：服务配置存储在哪里？'],
      body: 'sc.exe qc WinLabDemo 与 reg query "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinLabDemo" 对照：BINARY_PATH_NAME/ImagePath、SERVICE_START_NAME/ObjectName、START_TYPE/Start（2 自动、3 按需、4 禁用，延迟自动另有 DelayedAutoStart）。只读不改注册表，管理走 SCM 接口。',
      code: 'sc.exe qc WinLabDemo\nreg query "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinLabDemo"',
      check: serviceLab('config-storage', '注册表 ImagePath/ObjectName/Start 与 SCM 配置一致')
    },
    {
      id: 'dependencies-failure', title: 'Task 7：依赖关系与服务故障', targetMachine: machineId,
      docHtml: LAB07_DOC_SECTIONS['Task 7：依赖关系与服务故障'],
      cheatsheetHtml: LAB07_CHEATSHEET_SECTIONS['Task 7：依赖关系与服务故障'],
      body: 'Get-Service -Name EventLog -DependentServices 应含 WinLabReport；Get-Service -Name WinLabReport -RequiredServices 应含 EventLog，两者方向相反。故障证据在本 task 内产生（不依赖 Task 4 是否做过）：提升窗口把 WinLabDemo 设为 Disabled 后尝试启动应失败（1058），证据是命令错误与 SCM 审计，不要编造事件；随后恢复 Manual 并启动。排查顺序：启动类型、依赖、路径、账户、错误信息，再看日志。',
      code: 'Get-Service -Name EventLog -DependentServices\nGet-Service -Name WinLabReport -RequiredServices\nSet-Service -Name WinLabDemo -StartupType Disabled\nStart-Service -Name WinLabDemo -ErrorAction Stop\nSet-Service -Name WinLabDemo -StartupType Manual\nStart-Service -Name WinLabDemo',
      check: serviceLab('dependencies-failure', 'WinLabReport 依赖 EventLog，禁用失败有审计证据，WinLabDemo 已恢复')
    },
    {
      id: 'service-dacl', title: 'Task 8：服务对象权限与文件权限', targetMachine: machineId,
      docHtml: LAB07_DOC_SECTIONS['Task 8：服务对象权限与文件权限'],
      cheatsheetHtml: LAB07_CHEATSHEET_SECTIONS['Task 8：服务对象权限与文件权限'],
      body: '以 alice 身份（runas /user:WS01\\alice cmd 或注销切换）执行 sc.exe query WinLabDemo（可查）、sc.exe sdshow WinLabDemo（服务对象 SDDL）、icacls C:\\WinLab\\Service\\WinLabDemo.exe（文件 DACL，Users 只有 RX）。再 sc.exe stop WinLabDemo 应访问被拒绝、服务继续运行。回 labadmin 提升窗口 sc.exe stop 后再 sc.exe start 恢复运行。服务对象权限与文件权限是两套。',
      code: '# alice 窗口（runas /user:WS01\\alice cmd）:\nsc.exe query WinLabDemo\nsc.exe sdshow WinLabDemo\nicacls C:\\WinLab\\Service\\WinLabDemo.exe\nsc.exe stop WinLabDemo\n# labadmin 提升窗口:\nsc.exe stop WinLabDemo\nsc.exe start WinLabDemo',
      check: serviceLab('service-dacl', '普通用户停止被拒绝（审计 5），管理员恢复运行，程序文件 Users 仅 RX')
    },
    {
      id: 'review-investigation', title: 'Task 9：独立服务调查', targetMachine: machineId,
      docHtml: LAB07_DOC_SECTIONS['Task 9：独立服务调查'],
      cheatsheetHtml: LAB07_CHEATSHEET_SECTIONS['__lab__'],
      body: '独立调查 WinLabReport：名称/显示名称、状态、启动类型、配置账户、程序路径、PID 与进程身份、服务对象与程序文件权限，结论对应实际状态，并把状态/启动类型/账户/程序路径写入提交文件 C:\\Users\\labadmin\\lab07-answers.txt 的 T9 行（验收与真实 SCM 状态核对）。不得修改系统服务或替换程序。停止时不虚构 PID，文件可读不推导可写。',
      code: "Get-CimInstance -ClassName Win32_Service -Filter \"Name='WinLabReport'\" | Select-Object Name, DisplayName, State, StartMode, StartName, PathName, ProcessId\nsc.exe sdshow WinLabReport\nicacls C:\\WinLab\\Service\\WinLabReport.exe\necho T9 <状态> <启动类型> <配置账户> <程序路径> >> C:\\Users\\labadmin\\lab07-answers.txt",
      check: serviceLab('review-investigation', 'WinLabReport 手动/运行/Network Service/独立进程，WinLabDemo 与共享宿主完好')
    }
  ]
});
