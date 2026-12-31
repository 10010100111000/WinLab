# Lab 07：Windows 服务（Windows Services）

预计时间：90–120 分钟。前置知识：Lab 01–06，特别是进程、SID、文件权限和 UAC。

## 实验环境

使用独立的 Windows 11 Pro 实验机 WS01，Windows PowerShell 5.1。普通用户 alice、bob 和管理员 labadmin 见凭据面板。实验预置一个无业务依赖的教学服务 WinLabDemo，显示名称为 WinLab 教学服务，使用 LocalService 账户，手动启动，初始停止。它是能够响应 SCM 控制请求的真实服务程序，而不是普通控制台程序。其程序位于 `C:\WinLab\Service\WinLabDemo.exe`，目录由管理员控制，普通用户只有读取和执行权限。服务不访问外部网络。另预置 WinLabHostA、WinLabHostB 两个共享同一 svchost 宿主进程的教学服务供观察，WinLabReport 依赖 EventLog。所有修改仅针对教学服务，不修改系统服务。每个 Task 的输出均为预期或示意，不是实测记录。

## Task 1：为什么关闭窗口以后服务还在运行？

打开记事本，随后关闭窗口。在任务管理器的“详细信息”中观察对应进程是否消失。普通桌面应用通常由交互用户启动，但 Windows 还需要在无人登录时完成网络、日志记录等工作。服务就是由系统统一管理的一类后台程序。并不是所有后台进程都是服务，也不是所有服务都必须持续运行。

按 Win+R，输入 `services.msc`，打开“服务”。找到“Windows Event Log”，双击查看属性，不要修改它。观察服务名称、显示名称、描述、可执行文件路径、启动类型和服务状态。服务名称是管理接口使用的标识，显示名称则方便人阅读。例如 Windows Event Log 的服务名称为 EventLog。本实验界面显示名称为英文，与中文资料中的译名不一定一致，因此记录服务名称比记录显示名称更可靠。

Windows 使用服务控制管理器（Service Control Manager，SCM）维护服务数据库，处理启动、停止、状态查询等请求。SCM 本身由 services.exe 承载。服务管理器只是管理界面，并不是实际启动服务的程序。关闭管理器不会停止服务。

在 CMD 中执行：

```cmd
sc.exe query EventLog
```

- `query`：查询服务当前状态。
- `EventLog`：服务名称，不是显示名称。

典型输出（节选）：

```text
SERVICE_NAME: EventLog
        TYPE               : 20  WIN32_SHARE_PROCESS
        STATE              : 4  RUNNING
```

`TYPE` 描述服务类型，`STATE` 描述当前状态。这里的 20 是十六进制类型值，表示共享进程服务；4 是运行状态编号。不要把它们理解为 PID。

练习：从服务管理器任选一个正在运行的服务，找到其服务名称，再用命令查询状态。解释为什么关闭服务管理器不会停止它。

## Task 2：使用不同工具枚举服务

在 CMD 中执行：

```cmd
sc.exe query type= service state= all
```

- `type= service`：枚举 Win32 服务，而非驱动程序。
- `state= all`：同时包含活动和非活动服务。
- `sc.exe` 的选项等号后需要空格，这是其命令行语法的一部分。

默认查询不一定包含停止的服务。安全调查中只查看运行中的服务会遗漏尚未启动但仍存在的配置。

在 Windows PowerShell 中执行：

```powershell
Get-Service | Sort-Object Status, Name
Get-Service -Name WinLabDemo | Format-List Name, DisplayName, Status
Get-CimInstance -ClassName Win32_Service -Filter "Name='WinLabDemo'" |
    Select-Object Name, DisplayName, State, StartMode, StartName, PathName, ProcessId
```

- `Get-Service`：返回服务控制器对象，适合查看状态和管理服务。
- `-Name`：按服务名称查询，支持通配符。
- `Sort-Object`：按指定属性排序。
- `Format-List`：将属性格式化为列表，适合人工阅读。
- `Get-CimInstance`：查询 CIM 管理类实例。
- `-ClassName Win32_Service`：指定服务管理类。
- `-Filter`：使用 WQL 条件筛选实例，不是 PowerShell 表达式。
- `Select-Object`：选择需要的属性。

示意结果：

```text
Name       : WinLabDemo
State      : Stopped
StartMode  : Manual
StartName  : NT AUTHORITY\LocalService
PathName   : C:\WinLab\Service\WinLabDemo.exe
ProcessId  : 0
```

注意 ProcessId 为 0 在这里表示服务未运行，并不是说服务由系统空闲进程承载。StartName 是配置的运行账户，不是当前查询者。PathName 是服务启动命令行，可能包含参数，不能一律视为纯文件路径。

在 PowerShell 中始终使用 `sc.exe` 而不是 `sc`，因为 Windows PowerShell 5.1 中 sc 可能解析为 Set-Content 的别名。可以用 `Get-Command sc -All` 检查命令解析结果。

练习：筛选所有停止的服务，记录其中一个服务的名称、启动方式和运行账户。解释为什么停止状态不代表该服务已经被删除。

## Task 3：服务对象与服务进程

使用 labadmin 打开提升后的 PowerShell，执行：

```powershell
Start-Service -Name WinLabDemo
sc.exe queryex WinLabDemo
```

`Start-Service` 向 SCM 发送启动请求。`queryex` 在普通状态查询之外提供 PID 等信息。等待服务进入 Running 状态后，再查询：

```powershell
$s = Get-CimInstance Win32_Service -Filter "Name='WinLabDemo'"
Get-Process -Id $s.ProcessId
Get-CimInstance Win32_Process -Filter "ProcessId=$($s.ProcessId)" |
    Select-Object ProcessId, ParentProcessId, ExecutablePath, CommandLine
```

- `-Id`：指定进程 ID。
- `$s`：保存服务查询返回的对象。
- `$()`：在字符串中计算表达式。

在任务管理器的“服务”选项卡中找到 WinLabDemo，右键选择“转到详细信息”（不同版本名称可能略有差异），比较 PID。

服务对象是 SCM 管理的配置与运行状态；进程则是内核管理的执行实例。停止服务后再次查询，服务对象仍然存在，但其运行 PID 通常变为 0。重新启动时可能得到新的 PID。PID 可能被重用，不能当作永久服务标识。

再执行：

```cmd
tasklist /svc /fi "imagename eq svchost.exe"
```

- `/svc`：显示进程承载的服务。
- `/fi`：按条件筛选，`imagename eq` 表示映像名称等于指定值。

svchost.exe 可以承载一个或多个服务。现代 Windows 可能将许多服务拆分到独立宿主中，具体取决于配置。不要仅凭 svchost.exe 的名称判断其用途，也不要为了停止其中一个服务直接终止共享宿主。

练习：记录 WinLabDemo 停止前后的 PID 和状态，解释为什么服务列表仍然有该条目。再找一个宿主进程，记录它实际承载的服务。

## Task 4：启动类型与当前状态不是一回事

在“服务”中打开 WinLab 教学服务的属性，观察“启动类型”和“服务状态”。启动类型回答系统何时尝试启动服务；状态回答服务现在是否正在运行。

常见启动类型：自动、自动（延迟启动）、手动、禁用。手动服务也可能由应用或触发器启动，不一定需要用户点击启动。自动服务也可能因为错误、依赖关系或主动停止而处于停止状态。

在提升后的 PowerShell 中执行：

```powershell
Stop-Service -Name WinLabDemo
Set-Service -Name WinLabDemo -StartupType Automatic
Get-Service WinLabDemo | Select-Object Name, Status, StartType
sc.exe qc WinLabDemo
```

- `Stop-Service`：请求服务停止。
- `-StartupType Automatic`：修改启动类型为自动。
- `qc`：查询服务配置，而非当前运行状态。

此时预期服务仍然停止。修改启动类型不会自动等同于执行启动操作。接着执行：

```powershell
Set-Service -Name WinLabDemo -StartupType Disabled
Start-Service -Name WinLabDemo -ErrorAction Stop
```

预期启动失败，因为服务已被禁用。错误文本随系统语言和版本变化，不要依赖固定英文字符串。恢复实验状态：

```powershell
Set-Service -Name WinLabDemo -StartupType Manual
Start-Service -Name WinLabDemo
```

观察服务状态可能经历 StartPending、Running、StopPending、Stopped。启动请求成功提交与服务已经完成初始化也不是同一个概念。

练习：将服务设为自动但保持停止，记录两个字段并解释它们为什么不矛盾。完成后恢复手动启动。

## Task 5：服务使用谁的身份运行？

在服务属性中打开“登录”选项卡，查看“登录身份”。不要把此处的账户改成自己的账户。Windows 服务可以使用内置服务账户、虚拟账户或指定的本地/域账户运行。不同账户具有不同的令牌和网络身份。

| 账户 | 本地身份特点 | 网络身份的一般行为 |
|---|---|---|
| LocalSystem | 高权限系统账户 | 在域环境通常使用计算机账户 |
| LocalService | 较低本地权限 | 通常使用匿名凭据 |
| NetworkService | 较低本地权限 | 在域环境通常使用计算机账户 |
| 指定用户 | 取决于账户与服务配置 | 取决于账户、认证协议与环境 |

这些是一般行为，不表示所有服务都拥有完全相同的令牌。服务 SID、特权限制和其他配置也会影响实际访问能力。

在管理员 PowerShell 中执行：

```powershell
$s = Get-CimInstance Win32_Service -Filter "Name='WinLabDemo'"
$p = Get-CimInstance Win32_Process -Filter "ProcessId=$($s.ProcessId)"
Invoke-CimMethod -InputObject $p -MethodName GetOwner
whoami /user
```

- `-InputObject`：指定要调用方法的 CIM 实例。
- `-MethodName GetOwner`：查询进程所有者账户信息。
- `ReturnValue`：方法返回状态，0 表示成功；失败时不能把空用户名解释为 SYSTEM。

预期服务进程显示 NT AUTHORITY\LOCAL SERVICE，而当前管理员命令行显示 labadmin。管理员启动服务不意味着服务继承管理员的身份；SCM 根据服务配置建立服务运行上下文。

服务登录通常属于登录类型 5（Service）。服务通常在 Session 0 中运行，而交互桌面在其他会话中。Session ID 与安全登录会话标识符不是同一概念。后续审计课程将介绍如何从安全日志观察登录类型。

练习：对比服务配置账户、服务进程所有者和当前命令行身份。解释三者分别回答什么问题。

## Task 6：服务配置存储在哪里？

在服务属性的“常规”选项卡查看可执行文件路径，再执行：

```cmd
sc.exe qc WinLabDemo
reg query "HKLM\SYSTEM\CurrentControlSet\Services\WinLabDemo"
```

- `qc`：查询 SCM 中的服务配置。
- `reg query`：读取注册表项及其值。
- `HKLM`：HKEY_LOCAL_MACHINE 的缩写。
- `CurrentControlSet`：当前使用的控制集映射。

关注 `BINARY_PATH_NAME` 与 `ImagePath`、`SERVICE_START_NAME` 与 `ObjectName`、`START_TYPE` 与 `Start` 的对应关系。常见 Win32 服务 Start 值为 2（自动）、3（按需）、4（禁用）；驱动还有其他启动类型。延迟自动启动还有额外配置，不能只凭 Start 值区分。

注册表中保存了服务配置，但不应通过直接编辑注册表代替 SCM 管理接口。SCM 可能维护内存状态，直接编辑也可能绕开正常校验。此处只读取，不修改。

服务路径可能包含引号、环境变量和命令行参数。分析时应先识别实际程序路径，再检查文件是否存在。路径中有空格不等于存在安全问题；需要结合引号、实际解析行为和目录权限判断。不要将完整命令行直接作为 Get-Item 的文件路径。

练习：记录教学服务的配置字段，并比较 GUI、SCM 查询和注册表显示的内容。解释为什么服务配置与当前进程命令行可能暂时不同，例如配置修改后服务尚未重新启动。

## Task 7：依赖关系与服务故障

打开“服务”属性中的“依存关系”选项卡。观察某个系统服务依赖哪些组件，但不要停止这些组件。

```powershell
Get-Service -Name EventLog -RequiredServices
Get-Service -Name EventLog -DependentServices
```

- `-RequiredServices`：查询该服务所依赖的服务。
- `-DependentServices`：查询依赖该服务的其他服务。

两者方向相反。某些服务没有显式依赖项，这不意味着它完全不依赖操作系统其他功能。

在教学环境中将 WinLabDemo 设置为禁用后尝试启动，再恢复手动。打开“事件查看器 → Windows 日志 → 系统”，筛选来源为 Service Control Manager 的事件。也可执行：

```powershell
Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'; StartTime=(Get-Date).AddMinutes(-30)} -MaxEvents 20 |
    Select-Object TimeCreated, Id, LevelDisplayName, Message
```

- `LogName`：日志通道。
- `ProviderName`：事件提供程序。
- `StartTime`：限定时间范围。
- `-MaxEvents`：最多返回的事件数量。

不同失败路径不一定生成相同事件，甚至可能没有匹配事件。没有日志时记录命令错误、时间和当前配置，不要编造事件。排查服务启动失败时先检查启动类型、依赖、程序路径、账户和错误信息，再结合日志缩小范围。

练习：根据禁用导致的启动失败写出一段排查记录，说明证据、原因和恢复方法。

## Task 8：服务对象权限与文件权限

Lab 04 中我们学习了文件的 DACL。服务对象也具有安全描述符，但服务对象的访问权限与文件权限是两套不同的权限集合。

在普通用户 alice 的命令行中执行：

```cmd
sc.exe query WinLabDemo
sc.exe sdshow WinLabDemo
icacls C:\WinLab\Service\WinLabDemo.exe
icacls C:\WinLab\Service
```

- `sdshow`：请求读取服务安全描述符，以 SDDL 形式显示；需要相应读取权限。
- `icacls`：显示文件或目录的 DACL。

预置实验中 alice 可以查询服务状态，但不能修改服务配置或停止服务；可以读取程序文件，但不能修改程序文件。若 sdshow 被拒绝，记录结果并由管理员查看，不将读取失败解释为没有 DACL。

服务对象常见访问权包括 SERVICE_QUERY_STATUS、SERVICE_QUERY_CONFIG、SERVICE_START、SERVICE_STOP、SERVICE_CHANGE_CONFIG，以及 READ_CONTROL、WRITE_DAC 等标准访问权。它们分别控制不同操作。读取服务状态不意味着可以停止服务；能够停止服务也不意味着可以修改配置。

SDDL 中的 ACE 包含类型、标志、访问权、对象 GUID（如适用）和主体 SID。服务对象的访问权缩写必须按服务对象语义解释，不能套用文件权限名称。此课只要求识别主体与访问权类别，详细 SDDL 解码留到安全描述符课程。

在 alice 会话中尝试停止正在运行的教学服务：

```cmd
sc.exe stop WinLabDemo
```

预期访问被拒绝，服务继续运行。再由 labadmin 在提升后的终端执行相同命令，预期服务停止。随后恢复运行状态。若普通用户操作成功，应检查预置服务 DACL，而不是将异常当成正常 Windows 行为。

安全调查中应分别记录：服务运行身份、服务对象管理权限、程序文件及父目录权限。单独一个字段不足以判断风险。这里仅进行授权检查，不替换程序、不改变服务运行身份、不执行提权。

## Task 9：独立服务调查

实验额外预置 WinLabReport 服务，使用独立的无害教学程序和明确的访问控制配置。学员以 alice 登录，不预先告知服务的显示名称、状态或启动类型。管理员终端仅用于最后复核。

完成一份调查记录：找到服务名称和显示名称；记录当前状态、启动类型、配置账户、程序路径；如果运行，关联 PID 并核对进程身份；检查是否能够查询服务配置和安全描述符；检查程序文件及父目录权限；解释哪些结论已经有证据、哪些还不能确认。不得修改系统服务或尝试替换服务程序。

验收不要求固定命令组合。GUI、CMD、PowerShell 均可，但结论必须能对应实际状态。特别注意：服务停止时不应虚构 PID；查询失败时应保留错误；文件可读不能推导为可写；高权限运行账户不能单独证明存在漏洞。

## 课程回顾

服务是 SCM 管理的对象，进程是运行实例。启动类型是配置，状态是运行结果。服务运行账户与操作者身份不同。服务对象、注册表项、程序文件和目录分别具有自己的访问控制。下一课将深入学习注册表的结构、值类型和权限。

---

## 开发者附录（不向学员展示）

### 数据模型与统一状态

服务对象至少包含内部名称、显示名称、描述、服务类型、启动类型、延迟启动标志、运行账户 SID、启动命令行、依赖列表、安全描述符、状态、退出码和当前进程引用。服务名称大小写不敏感；显示名称不是主键。停止服务保留配置对象。共享宿主允许多个服务引用同一进程，不能以 PID 作为服务主键。

SCM 应作为统一管理入口；services.msc、sc.exe、Get-Service、Win32_Service 和任务管理器读取同一状态。注册表映射与 SCM 配置需要一致，不能分别维护互不关联的固定输出。服务程序必须具备服务生命周期语义，普通控制台程序不能无条件模拟启动成功。

### 权限与身份

使用调用者有效令牌执行服务对象访问检查，区分查询状态、查询配置、启动、停止、修改配置和读取安全描述符。服务启动使用配置账户创建运行上下文，不继承管理者令牌。文件访问检查复用 Lab 04 的文件系统 ACL 引擎；进程查询复用 Lab 05 的进程模型。服务账户、服务 SID 和登录会话应独立建模，不能将 LocalService 与 SYSTEM 混为一谈。

### 验收矩阵

| 场景 | 状态断言 |
|---|---|
| 普通用户查询教学服务 | 返回实际状态 |
| 普通用户停止服务 | 拒绝，状态与 PID 不变 |
| 提升管理员停止服务 | 服务进入停止状态，独占进程退出 |
| 停止状态查询 | 对象仍存在，运行 PID 为 0 |
| 禁用后启动 | 拒绝启动，不创建进程 |
| 修改为自动 | 配置变化，不立即创建进程 |
| 恢复手动并启动 | 创建符合配置身份的进程 |
| 共享宿主停止单个服务 | 其他服务不被错误停止 |
| 查询服务文件 ACL | 与文件系统真实状态一致 |
| GUI 与命令交叉查询 | 同一对象、同一状态 |

日志根据实际事件产生，禁止为每次查询或失败硬编码事件编号。独立练习使用实际对象字段和访问检查结果验收，不以学员是否输入某个固定命令作为完成依据。当前教案为设计稿，未进行 Windows 或 WinLab 实机验证。
