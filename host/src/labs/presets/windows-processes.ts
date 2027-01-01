import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB05_DOC_SECTIONS, LAB05_CHEATSHEET_SECTIONS } from '../generated/lab05Doc';

/**
 * Lab 05：Windows 进程 (docs/labs/WinLab-Lab05.md).
 * Single standalone WS01 (Windows 11 Pro) in WORKGROUP. Preset local
 * admin labadmin and ordinary users alice/bob. Every process in the
 * guest carries a complete primary token (principal SID, token SIDs,
 * deny-only SIDs, integrity level, privileges); Task Manager,
 * tasklist, Get-Process and Win32_Process read the same process model.
 * Task 9's three review processes are pre-started by the process model
 * on first logon. Checks read the real process snapshot (live
 * processes + exited history + terminate/handle audit), the
 * file-operation audit and submission files through
 * machine.processLab; no PID is hard-coded.
 */
const machineId = 'ws-01';

function processLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: 'machine.processLab',
    parameters: { machineId, mode },
    label
  };
}

export const WINDOWS_PROCESSES_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-processes',
  title: 'Lab 05：Windows 进程',
  summary: '在独立工作站上认识 Windows 进程：程序文件与进程实例、tasklist 与 Get-Process 枚举、映像路径与命令行、父子进程关系、运行身份与主令牌、会话与完整性级别、线程句柄与文件共享冲突、进程对象的终止访问检查，最后独立调查预置进程。',
  difficulty: 'beginner',
  estimatedMinutes: 105,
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
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: '预置本地管理员帐户' },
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
    {
      id: 'program-file-vs-process', title: 'Task 1：从程序文件认识进程', targetMachine: machineId,
      docHtml: LAB05_DOC_SECTIONS['Task 1：从程序文件认识进程'],
      cheatsheetHtml: LAB05_CHEATSHEET_SECTIONS['Task 1：从程序文件认识进程'],
      body: '以 labadmin 登录。按 Win+R 分别运行 cmd.exe /d /k title WinLab-A 和 cmd.exe /d /k title WinLab-B，打开两个 CMD 实例。在任务管理器「详细信息」页找到两个 cmd.exe：映像名称相同，PID 不同。再在 PowerShell 中用 Get-Process -Name cmd 查看 Id、ProcessName、StartTime、Path。关闭 WinLab-A 后再次查询，确认消失的是哪个 PID，WinLab-B 保持打开。程序文件是磁盘上的数据，进程是操作系统为正在执行的程序建立的运行环境；关闭一个实例不会删除磁盘上的 cmd.exe。',
      code: "cmd.exe /d /k title WinLab-A\ncmd.exe /d /k title WinLab-B\nGet-Process -Name cmd | Select-Object Id, ProcessName, StartTime, Path",
      check: processLab('two-cmd-instances', 'WinLab-A 已创建并关闭（仅在历史中），WinLab-B 仍运行，不同 PID 同一映像')
    },
    {
      id: 'enumerate-processes', title: 'Task 2：使用 CMD 和 PowerShell 枚举进程', targetMachine: machineId,
      docHtml: LAB05_DOC_SECTIONS['Task 2：使用 CMD 和 PowerShell 枚举进程'],
      cheatsheetHtml: LAB05_CHEATSHEET_SECTIONS['Task 2：使用 CMD 和 PowerShell 枚举进程'],
      body: '保持 WinLab-B 打开。在 CMD 中运行 tasklist、tasklist /fi "IMAGENAME eq cmd.exe" 和带 /v 的版本，观察映像名称、PID、会话名称、会话编号、内存使用量、用户名与 CPU 时间。在 PowerShell 中运行 Get-Process -Name cmd、Get-Member 和 Select-Object Id, ProcessName, SessionId, WorkingSet64, CPU，再用记录的 PID 运行 Get-Process -Id。tasklist 输出的是格式化文本，PowerShell 管道传递的是进程对象；内存使用量不是程序文件大小，也不能据此判断进程是否恶意。把枚举到的 WinLab-B 的 PID 与会话 ID 写入提交文件 C:\\Users\\labadmin\\lab05-answers.txt 的 T2 行，验收与真实进程核对。',
      code: 'tasklist /fi "IMAGENAME eq cmd.exe"\ntasklist /v /fi "IMAGENAME eq cmd.exe"\nGet-Process -Name cmd | Select-Object Id, ProcessName, SessionId, WorkingSet64, CPU',
      check: processLab('enumerate-cmd', 'WinLab-B 可枚举，提交文件 T2 行记录其真实 PID 与会话')
    },
    {
      id: 'image-path-command-line', title: 'Task 3：映像路径与命令行', targetMachine: machineId,
      docHtml: LAB05_DOC_SECTIONS['Task 3：映像路径与命令行'],
      cheatsheetHtml: LAB05_CHEATSHEET_SECTIONS['Task 3：映像路径与命令行'],
      body: 'Get-Process 不直接提供完整启动命令行。用 Get-CimInstance 查询 Win32_Process 的 ProcessId、Name、ExecutablePath、CommandLine，根据命令行区分 WinLab-A 与 WinLab-B。在任务管理器中对 WinLab-B 右键「打开文件所在的位置」查看文件属性详细信息；签名状态用 Get-AuthenticodeSignature 查询（模拟的文件属性对话框没有“数字签名”页，不要在 GUI 里找）。把命令行、映像路径与签名状态写入提交文件 T3 行。签名有效只说明签名验证结果，不代表每次使用都安全；进程名称相同不代表用途相同。',
      code: "Get-CimInstance -ClassName Win32_Process -Filter \"Name = 'cmd.exe'\" | Select-Object ProcessId, Name, ExecutablePath, CommandLine\nGet-AuthenticodeSignature -FilePath \"$env:windir\\System32\\cmd.exe\" | Select-Object Status, SignerCertificate",
      check: processLab('cmdline-path', 'WinLab-B 命令行/路径正确，提交文件 T3 行记录 CIM 命令行与签名状态')
    },
    {
      id: 'parent-child', title: 'Task 4：父进程、子进程与时间关系', targetMachine: machineId,
      docHtml: LAB05_DOC_SECTIONS['Task 4：父进程、子进程与时间关系'],
      cheatsheetHtml: LAB05_CHEATSHEET_SECTIONS['Task 4：父进程、子进程与时间关系'],
      body: '在 WinLab-B 的 CMD 窗口中运行 powershell.exe -NoProfile -NoExit。在新会话中执行 $PID，并用 CIM 查询当前进程与父进程的 ProcessId、ParentProcessId、CreationDate、CommandLine，确认父进程是 WinLab-B 的 CMD 且启动更早。ParentProcessId 记录创建关系，不是权限的同义词；父进程可以先于子进程退出，PID 退出后可被重用。退出子 PowerShell（exit）后确认父 CMD 仍在运行，WinLab-B 保持打开。',
      code: "powershell.exe -NoProfile -NoExit\n$PID\n$p = Get-CimInstance Win32_Process -Filter \"ProcessId = $PID\"\n$p | Select-Object ProcessId, ParentProcessId, CreationDate, CommandLine",
      check: processLab('parent-child', 'WinLab-B 的 powershell 子进程已创建并退出，父进程仍运行')
    },
    {
      id: 'process-identity', title: 'Task 5：进程与运行身份', targetMachine: machineId,
      docHtml: LAB05_DOC_SECTIONS['Task 5：进程与运行身份'],
      cheatsheetHtml: LAB05_CHEATSHEET_SECTIONS['Task 5：进程与运行身份'],
      body: '进程关联主访问令牌，whoami 查看的是执行命令的安全上下文。用 runas 以 bob 身份启动测试 CMD：runas /user:%COMPUTERNAME%\\bob "cmd.exe /d /k title WinLab-Bob"，按提示输入 bob 密码（见凭据面板），不要把密码写进命令行。在 bob 窗口执行 whoami /user 比较 SID。管理员窗口可用 Invoke-CimMethod 对 Win32_Process 调用 GetOwner 查询运行账户；GetOwner 返回运行账户，不是进程对象安全描述符的 Owner。WinLab-Bob 保持打开，后面还要用。',
      code: 'runas /user:%COMPUTERNAME%\\bob "cmd.exe /d /k title WinLab-Bob"\nwhoami /user\n$p = Get-CimInstance Win32_Process -Filter "Name = \'cmd.exe\'"\nInvoke-CimMethod -InputObject $p[0] -MethodName GetOwner',
      check: processLab('bob-token', '存在以 bob 令牌运行的 cmd.exe（SID 与 SAM 一致、交互会话、未提升）')
    },
    {
      id: 'session-integrity', title: 'Task 6：会话与完整性级别', targetMachine: machineId,
      docHtml: LAB05_DOC_SECTIONS['Task 6：会话与完整性级别'],
      cheatsheetHtml: LAB05_CHEATSHEET_SECTIONS['Task 6：会话与完整性级别'],
      body: '在任务管理器「用户」页查看登录用户，在「详细信息」页查看会话 ID。用 Get-Process -Name cmd 查看 SessionId：服务通常在 Session 0，交互登录使用非零会话；runas 的进程仍在原交互会话，会话 ID 与用户 SID、登录会话 LUID 不是同一概念。以 labadmin 分别打开普通 CMD（WinLab-B 即是）和提升的 CMD（Start-Process cmd -Verb RunAs，同意 UAC），在两者中执行 whoami /groups，比较 Mandatory Label：S-1-16-8192 中完整性、S-1-16-12288 高完整性。同一账户可以有不同令牌，用户名相同不代表权限相同。两个 CMD 都保持打开。',
      code: 'Get-Process -Name cmd | Select-Object Id, SessionId, ProcessName\nStart-Process cmd -Verb RunAs\nwhoami /groups',
      check: processLab('integrity-levels', 'WinLab-B 本身为 Medium 过滤令牌，提升 CMD 为 High，同 SID 不同令牌')
    },
    {
      id: 'threads-handles', title: 'Task 7：线程、句柄与资源', targetMachine: machineId,
      docHtml: LAB05_DOC_SECTIONS['Task 7：线程、句柄与资源'],
      cheatsheetHtml: LAB05_CHEATSHEET_SECTIONS['Task 7：线程、句柄与资源'],
      body: '在 PowerShell 中查看当前进程的 HandleCount、ThreadCount、WorkingSet64、PrivateMemorySize64。句柄是进程通过操作系统访问对象的引用，不是文件路径。创建测试文件后用 [System.IO.File]::Open 以 FileShare.None 独占打开，在另一个窗口尝试 Get-Content 读取，预期因共享冲突失败——这与 DACL 拒绝不同（代码块中标明哪行在另一个窗口执行，不要在同一窗口照抄整段）。回到原窗口执行 $f.Dispose() 后再读取应成功。最后删除测试文件。验收核对共享失败→释放→读成功→删除的完整记录。',
      code: "$path = Join-Path $env:TEMP 'winlab-handle.txt'\nSet-Content -LiteralPath $path -Value 'training'\n$f = [System.IO.File]::Open($path, 'Open', 'Read', 'None')\n# 在另一个窗口执行下一行，预期共享冲突失败\nGet-Content -LiteralPath $path\n# 回到原窗口执行\n$f.Dispose()\nGet-Content -LiteralPath $path\nRemove-Item -LiteralPath $path",
      check: processLab('handle-sharing', '独占打开后共享冲突失败、Dispose 后读成功、测试文件已删除')
    },
    {
      id: 'process-access', title: 'Task 8：进程对象的访问权限', targetMachine: machineId,
      docHtml: LAB05_DOC_SECTIONS['Task 8：进程对象的访问权限'],
      cheatsheetHtml: LAB05_CHEATSHEET_SECTIONS['Task 8：进程对象的访问权限'],
      body: '进程同样是可保护对象：能看到 PID 不等于能终止它。用 runas 以 alice 身份打开 PowerShell，对 WinLab-Bob 的 PID 执行 Get-Process -Id（应能看到基本信息）和 Stop-Process -Id -ErrorAction Stop（预期 Access is denied）。只允许操作本实验的测试 CMD。先点检查确认拒绝结果且 bob 进程仍在，再由 bob 在自己窗口输入 exit 正常结束。进程访问检查涉及对象 DACL、调用者令牌与完整性级别；枚举权限与终止权限不能混为一谈。',
      code: 'runas /user:%COMPUTERNAME%\\alice powershell.exe\nGet-Process -Id <WinLab-Bob的PID>\nStop-Process -Id <WinLab-Bob的PID> -ErrorAction Stop',
      check: processLab('terminate-denied', 'alice 对 bob 进程的终止请求被拒绝，且 bob 进程仍在运行（检查后再让 bob exit）')
    },
    {
      id: 'review-investigation', title: 'Task 9：独立进程调查', targetMachine: machineId,
      docHtml: LAB05_DOC_SECTIONS['Task 9：独立进程调查'],
      cheatsheetHtml: LAB05_CHEATSHEET_SECTIONS['__lab__'],
      body: '实验环境预先启动了三个无害测试进程：两个命令解释器具有不同命令行，一个由另一普通账户运行，PID 不提前给出。使用任务管理器、tasklist、Get-Process 和 CIM 完成调查，不要终止任何进程。把证据表写入 C:\\Users\\labadmin\\lab05-investigation.txt，每进程一行：映像名称、PID、启动时间、映像路径、命令行、父 PID、运行账户、会话 ID。验收逐行核对 PID、命令行与运行账户。两个同名进程是否同一实例？父 PID 能否独立证明创建者身份？运行账户是否足以判断已提升？命令行缺失能否证明没有参数？',
      code: 'tasklist /v /fi "IMAGENAME eq cmd.exe"\nGet-CimInstance -ClassName Win32_Process -Filter "Name = \'cmd.exe\'" | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, SessionId, CreationDate',
      check: processLab('review-investigation', '三个预置进程仍运行，证据表逐行覆盖其 PID/命令行/运行账户')
    }
  ]
});
