# Lab 05：Windows 进程

预计时间：90–120 分钟。前置课程：Lab 01–04。环境：独立工作站 WS01（Windows 11 Pro，工作组），Windows PowerShell 5.1，预置本地管理员 labadmin 与普通账户 alice、bob（密码见实验面板“凭据”）。所有操作仅针对本实验计算机及自行启动的测试进程；Task 9 的三个调查进程由实验环境预先启动，不要终止它们。

打开记事本，再打开一个记事本窗口。磁盘上并没有因此多出一份 notepad.exe，但系统可能启动了新的进程，也可能让已有进程处理新窗口。程序文件、进程和窗口并不是同一种对象。今天我们就从这些看得见的现象开始认识 Windows 的运行环境。

## Task 1：从程序文件认识进程

程序文件是保存在磁盘上的数据。进程则是操作系统为正在执行的程序建立的运行环境，其中包含虚拟地址空间、句柄表、安全上下文等资源。线程才是系统调度执行的基本单位，一个进程至少需要线程才能执行用户代码。

按 Ctrl+Shift+Esc 打开任务管理器，进入「详细信息」页。如果当前版本显示简略界面，先展开详细信息。右键列标题，选择「选择列」，勾选 PID、用户名、线程、命令行和映像路径名称（具体名称随系统版本略有差异）。

为了避免新版记事本的窗口复用影响实验，按 Win+R，输入 `cmd.exe /d /k title WinLab-A`，再以同样方式打开 `cmd.exe /d /k title WinLab-B`。

- `/d`：禁用 CMD 的 AutoRun 命令，减少环境差异。
- `/k`：执行后面的命令并保留命令解释器。
- `title`：设置控制台窗口标题，不会改变进程映像名称。

在详细信息页找到 cmd.exe。两个实例的映像名称相同，但 PID 不同。现代 Windows 可能由 Windows Terminal 或 conhost.exe 承载控制台界面，因此不要把终端窗口的宿主进程误认为 CMD 本身。

在另一个 PowerShell 窗口执行：

```powershell
Get-Process -Name cmd | Select-Object Id, ProcessName, StartTime, Path
```

`-Name` 按进程名称筛选，不需要写 `.exe`；`Select-Object` 选择要展示的属性。Id 是进程标识符，StartTime 是启动时间，Path 是映像路径。部分进程的属性可能因权限不足而不可读。

示意输出（PID 和时间不是固定答案）：

```text
Id    ProcessName StartTime           Path
--    ----------- ---------           ----
4120  cmd         2026/12/31 09:01:00 C:\Windows\System32\cmd.exe
5864  cmd         2026/12/31 09:02:00 C:\Windows\System32\cmd.exe
```

关闭 WinLab-A，再查询一次。确认消失的是哪个 PID，而不是仅仅确认 cmd.exe 是否仍存在。PID 在进程存活期间用于标识进程，退出后可以被系统重新使用。记录进程时最好同时记录启动时间。

**完成任务：** 找出两个测试进程的 PID、映像路径和启动时间，解释为什么关闭其中一个不会删除磁盘上的 cmd.exe。

## Task 2：使用 CMD 和 PowerShell 枚举进程

在 CMD 中运行：

```cmd
tasklist
tasklist /fi "IMAGENAME eq cmd.exe"
tasklist /v /fi "IMAGENAME eq cmd.exe"
```

- `/fi`：指定筛选条件，`eq` 表示等于。
- `/v`：显示详细信息，包括用户名、CPU 时间等；某些字段可能显示 N/A。
- `/fo csv`：以 CSV 格式输出，适合交给其他工具处理。

默认输出包括映像名称、PID、会话名称、会话编号、内存使用量。内存使用量不是程序文件的大小；CPU 时间也不是当前 CPU 使用百分比。

在 PowerShell 中比较：

```powershell
Get-Process -Name cmd
Get-Process -Name cmd | Get-Member
Get-Process -Name cmd | Select-Object Id, ProcessName, SessionId, WorkingSet64, CPU
```

PowerShell 管道传递的是对象，而不是单纯的屏幕文字。Get-Member 可以查看对象的属性和方法；WorkingSet64 以字节表示工作集大小，CPU 表示累计处理器时间（秒）。多线程进程的累计 CPU 时间可能超过实际经过的时间。

再运行 `Get-Process -Id 5864`，将数字替换为自己记录的 PID。按名称查询可能返回多个对象，按 PID 查询通常更适合定位某个实例。

**完成任务：** 分别用 tasklist 和 Get-Process 找到 WinLab-B，比较两者的字段，并说明为什么不能根据内存使用量判断进程是否恶意。

## Task 3：映像路径与命令行

同一个程序可以接受不同参数。前面两个 CMD 的区别就体现在启动命令行中。Get-Process 不直接提供完整启动命令行，可以通过 CIM 查询 Win32_Process：

```powershell
Get-CimInstance -ClassName Win32_Process -Filter "Name = 'cmd.exe'" |
    Select-Object ProcessId, Name, ExecutablePath, CommandLine
```

- `-ClassName`：指定 CIM 类，Win32_Process 描述 Windows 进程。
- `-Filter`：使用 WQL 条件在提供程序端筛选对象，不是 PowerShell 的脚本块语法。
- `ExecutablePath`：可执行映像路径；`CommandLine`：进程启动命令行。

示意输出：

```text
ProcessId      : 5864
Name           : cmd.exe
ExecutablePath : C:\Windows\System32\cmd.exe
CommandLine    : cmd.exe /d /k title WinLab-B
```

路径与命令行可能为空，尤其是查询其他身份或受保护进程时。空值不能直接解释为进程没有映像或没有参数。命令行也可能被进程修改，不能视为不可篡改的审计证据。

在任务管理器中对自己的测试 CMD 右键选择「打开文件所在的位置」，再打开文件属性查看「详细信息」。签名状态用下面的命令查询（模拟的文件属性对话框没有「数字签名」页，不要在 GUI 里找）：

```powershell
Get-AuthenticodeSignature -FilePath "$env:windir\System32\cmd.exe" |
    Select-Object Status, SignerCertificate
```

签名有效只能说明签名验证结果，不代表该程序的每次使用都安全。合法程序也可以被用于不符合预期的操作。反过来，没有签名也不能单独证明恶意。

**完成任务：** 根据命令行区分两个自行启动的实例，记录映像路径和签名状态。解释为什么进程名称相同不代表用途相同。

## Task 4：父进程、子进程与时间关系

在 WinLab-B 的 CMD 中运行 `powershell.exe -NoProfile -NoExit`。`-NoProfile` 不加载用户配置脚本，`-NoExit` 保留 PowerShell 会话。在新会话中执行：

```powershell
$PID
$p = Get-CimInstance Win32_Process -Filter "ProcessId = $PID"
$p | Select-Object ProcessId, ParentProcessId, CreationDate, CommandLine
Get-CimInstance Win32_Process -Filter "ProcessId = $($p.ParentProcessId)" |
    Select-Object ProcessId, Name, CreationDate, CommandLine
```

`$PID` 是 PowerShell 自动变量，代表当前 PowerShell 进程。`ParentProcessId` 是创建关系中记录的父进程编号。`CreationDate` 可以辅助判断父进程是否确实早于子进程启动。

在本实验的直接启动场景中，父进程通常是 WinLab-B 的 CMD。父进程不是权限的同义词：创建者可以在满足条件时使用其他安全上下文创建进程。父进程也可以先于子进程退出；Windows 不会因为普通父进程退出就必然终止所有子进程。父 PID 还可能被重用，因此仅靠这个数字无法永久重建进程树。

如果环境提供进程创建审计，可在「事件查看器 → Windows 日志 → 安全」中查看事件 4688。它是创建时记录，而 CIM 是当前状态查询，两者互补。审计未启用时不要求出现该事件，详细配置留到 Lab 34。

**完成任务：** 记录当前 PowerShell 的 PID 和父 PID，核对父进程启动时间，画出本次直接创建关系。退出子 PowerShell 后确认父 CMD 仍在运行。

## Task 5：进程与运行身份

使用 alice 登录（或 runas 以 alice 身份打开 PowerShell），打开普通 CMD，执行：

```cmd
whoami
whoami /user
whoami /groups
whoami /priv
```

这些命令查看的是执行命令的安全上下文，不是任意目标进程的令牌。回忆 Lab 02：账户名称可以变化，SID 才是安全主体标识。进程通常关联主访问令牌，线程还可能使用模拟令牌，因此进程账户名称不能完整描述每次访问检查使用的身份。

在管理员准备好的 Bob 账户下启动一个测试 CMD：

```cmd
runas /user:%COMPUTERNAME%\bob "cmd.exe /d /k title WinLab-Bob"
```

`/user` 指定运行身份；按提示交互输入 Bob 的实验密码，不要把密码写入命令行。需要 Secondary Logon 服务可用且 Bob 具备相应登录权限。若环境不支持 runas，可切换用户登录后启动测试进程。

在 bob 窗口中执行 whoami /user，比较 alice 与 bob 的 SID。WinLab-Bob 窗口保持打开，Task 8 还要用。管理员观察窗口中可查询测试进程的账户：

```powershell
$p = Get-CimInstance Win32_Process -Filter 'ProcessId = 5864'
Invoke-CimMethod -InputObject $p -MethodName GetOwner
```

将 PID 替换为 Bob 测试进程编号。GetOwner 返回 Domain、User、ReturnValue；ReturnValue 为 0 表示方法成功，其他值需要结合错误判断。GetOwner 返回运行账户信息，不是进程对象安全描述符的 Owner 字段。

**完成任务：** 比较 Alice 与 Bob 的运行身份。说明为什么管理员查询到 Bob 的进程信息，并不意味着该进程以管理员身份运行。

## Task 6：会话与完整性级别

在任务管理器「用户」页查看登录用户，再回到「详细信息」查看会话 ID。执行：

```powershell
Get-Process -Name cmd | Select-Object Id, SessionId, ProcessName
```

会话用于隔离交互环境。服务通常运行于 Session 0，交互登录通常使用非零会话。runas 创建不同身份的进程时可能仍处于原来的交互会话，所以会话 ID 与用户 SID、登录会话 LUID 都不是同一个概念。

以 labadmin 分别打开普通 CMD（Task 1 的 WinLab-B 即是）和提升的 CMD（Start-Process cmd -Verb RunAs，同意 UAC），执行 `whoami /groups`。两个 CMD 都保持打开。观察 Mandatory Label 对应的 SID：S-1-16-8192 为中完整性，S-1-16-12288 为高完整性。具体结果取决于 UAC 配置和账户类型；本实验预设 UAC 开启且使用普通 Administrators 成员，而不是特殊配置的内置 Administrator。

同一个账户可以拥有不同的令牌。用户名相同不代表权限相同。完整性级别也不是管理员组成员关系本身；它是强制完整性控制的一部分。UAC 的详细机制留到 Lab 06。

**完成任务：** 比较两个管理员 CMD 的用户 SID、完整性级别和会话 ID，指出哪些相同、哪些不同。

## Task 7：线程、句柄与资源

在 PowerShell 中运行：

```powershell
Get-Process -Id $PID | Select-Object Id, HandleCount, @{Name='ThreadCount';Expression={$_.Threads.Count}}, WorkingSet64, PrivateMemorySize64
```

计算属性中的 Expression 对当前对象求值。HandleCount 是进程持有的句柄数量；线程数量是当前线程集合的数量；工作集是当前驻留物理内存的页面集合，私有内存指标与其不是同一概念。

句柄可以理解为进程通过操作系统访问对象的引用，可能关联文件、事件、进程等对象。句柄不是文件路径，也不是任意对象的访问许可证：获得句柄时的访问权限决定可以通过它执行哪些操作。

在自己的 PowerShell 中打开一个测试文件：

```powershell
$path = Join-Path $env:TEMP 'winlab-handle.txt'
Set-Content -LiteralPath $path -Value 'training'
$f = [System.IO.File]::Open($path, 'Open', 'Read', 'None')
```

在另一个同身份窗口尝试 `Get-Content -LiteralPath` 读取该完整路径。预期由于独占共享模式而失败。回到原窗口执行 `$f.Dispose()`，再读取。此时预期成功。这个实验说明文件访问失败不一定是 DACL 拒绝，也可能是共享冲突。句柄总数会受后台活动影响，不要求恰好增加一个。

**完成任务：** 释放句柄前后分别读取文件，解释两次结果。最后删除自己创建的测试文件。

## Task 8：进程对象的访问权限

文件是可保护对象，进程同样是可保护对象。查询进程信息、等待进程结束、终止进程、读取进程内存是不同的操作，需要不同的访问权限。能看到 PID 不等于能够执行这些操作。

使用 Bob 的测试 CMD 作为目标，在 Alice 的普通 PowerShell 中执行：

```powershell
Get-Process -Id 5864
Stop-Process -Id 5864 -ErrorAction Stop
```

替换为明确核对过的 Bob 测试 PID。`Stop-Process` 请求终止进程；`-ErrorAction Stop` 将非终止错误提升为终止错误，方便观察失败。只允许操作本实验创建的空闲 CMD，不得选择系统进程。预设普通用户之间没有额外进程终止授权，预期 Alice 可以看到基本信息，但终止 Bob 的进程失败。若实际结果不同，检查目标 PID、运行身份和实验权限配置，不要强行认定输出错误。

先点任务检查确认拒绝结果、bob 进程仍在，再由 bob 在自己的窗口输入 `exit` 正常结束测试 CMD。正常退出与外部强制终止不同，后者可能导致未保存的数据丢失。

进程访问检查可能涉及对象 DACL、调用者令牌、完整性级别以及受保护进程等额外限制。管理员身份也不保证能访问所有进程。SeDebugPrivilege 的作用与限制将在特权课程中单独讲解。

**完成任务：** 记录查询与终止的实际结果，解释为何枚举权限与终止权限不能混为一谈。

## Task 9：独立进程调查

实验管理员预先启动三个无害测试进程：两个命令解释器具有不同命令行，一个由另一普通账户运行。学员不提前获得 PID。使用任务管理器、tasklist、Get-Process 和 CIM 完成调查，不需要终止任何进程。

把证据表写入 `C:\Users\labadmin\lab05-investigation.txt`，每进程一行：映像名称、PID、启动时间、映像路径、命令行、父 PID、运行账户、会话 ID。无法读取的字段标注原因或待核实，不填造数据。

回答以下问题：两个同名进程是否属于同一实例？父 PID 能否独立证明创建者身份？运行账户是否足以判断进程已经提升？命令行缺失能否证明没有参数？如果 PID 在第二次调查时仍存在，如何判断是不是原来的进程？

验收重点是证据与结论一致，而不是匹配固定 PID。建议同时记录查询时间和查询者身份。

## 开发者附录（不展示给学员）

本课以真实 Windows 行为为目标，不假设当前 WinLab 已经实现全部能力。初始化应提供 Alice、Bob、独立管理员账户及普通和提升令牌。进程模型至少包含实例标识、PID、创建时间、父 PID、映像路径、命令行、主令牌引用、会话 ID、线程及句柄引用。PID 分配与回收应独立于程序名称。GUI、tasklist、PowerShell 和 CIM 必须读取同一进程状态，而非各自生成固定输出。

验收：启动两个同名实例得到不同 PID；退出一个只移除对应实例；父子关系来自实际创建行为；不同账户启动产生不同主令牌；同账户普通与提升进程保留相同用户 SID 但令牌状态不同；文件独占共享冲突与 ACL 拒绝可区分；跨账户终止请求由访问检查决定，失败不改变目标存活状态；查询字段不可读时保留真实错误或空值。进程审计若实现，应由实际创建事件触发，不由打开查看器触发。独立任务根据真实状态与学员证据验收，不硬编码 PID。

清理：关闭自行创建的 CMD 和 PowerShell，释放测试文件句柄并删除测试文件。所有示意输出均为教学示例，未在 Windows 或 WinLab 实机执行验证。
