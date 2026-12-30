# Lab 10：Windows 环境变量

打开命令提示符，输入 `whoami`。Windows 返回了当前账户的名称。我们没有告诉它程序存放在哪个目录，也没有输入 `.exe` 后缀，它为什么能够找到这个程序？

再打开两个命令提示符，在其中一个窗口中修改环境变量，另一个窗口却没有发生变化。环境变量究竟属于计算机、用户，还是正在运行的进程？这就是本实验要解决的问题。

**标签：** Windows 基础、系统管理、环境变量、进程、程序搜索

**建议时间：** 90–120 分钟

**前置知识：** Lab 03 文件系统、Lab 05 进程、Lab 06 UAC、Lab 08 注册表。

## 实验环境

SERVER01，Windows Server 2025 Desktop Experience，64 位 Windows PowerShell 5.1 和 CMD。Alice 为普通本地用户，另有 LabAdmin 管理员账户。Alice 的用户配置文件已初始化。实验目录为 `C:\WinLab-Env`，管理员预先授予 Alice 对其 Modify 权限；除此之外不改变系统目录权限。目录中预置两个无害批处理文件，内容见 Task 6。实验使用独立快照，不修改真实业务程序的搜索路径。

正文中的用户名、路径和输出为教学环境示例；PID、系统 PATH、用户目录及实际输出可能不同。除明确说明外，均使用 Alice 的非提升窗口。不要在生产计算机上修改系统 PATH。

## Task 1：认识环境变量

环境变量是进程可以读取的一组名称与字符串值。例如，程序需要知道 Windows 安装在哪里、当前用户的配置文件位于何处、临时文件应该存放在哪里。如果每个程序都把这些路径写死在代码中，换一台计算机就可能无法正常运行。

打开「开始」菜单，搜索「命令提示符」，直接打开，不选择以管理员身份运行。

```cmd
whoami
echo %COMPUTERNAME%
echo %USERNAME%
echo %USERPROFILE%
echo %SystemRoot%
echo %TEMP%
```

示例：

```text
server01\alice
SERVER01
Alice
C:\Users\Alice
C:\Windows
C:\Users\Alice\AppData\Local\Temp
```

`echo` 输出文本；CMD 在执行命令前将 `%变量名%` 展开为当前环境中的值。百分号是 CMD 的变量引用语法，并不是变量名的一部分。

打开文件资源管理器，在地址栏输入 `%USERPROFILE%` 并回车，再输入 `%TEMP%`。观察实际打开的目录。环境变量只是字符串，目录是否存在、能否访问，仍由文件系统决定。

在 CMD 中使用 `set` 查看环境：

```cmd
set
set USER
set PATH
```

- 不带参数：列出当前 CMD 进程的环境变量。
- `USER`：按名称前缀筛选，例如 USERNAME、USERPROFILE。
- `PATH`：列出以 PATH 开头的变量，通常也会包含 PATHEXT。

注意 `set PATH` 并不是只精确查询 PATH。需要精确查看时，可以使用 `echo %PATH%`（变量已定义的情况下）。

### 环境变量不是身份凭据

```cmd
set "USERNAME=TrainingName"
echo %USERNAME%
whoami
```

示例：

```text
TrainingName
server01\alice
```

为什么两个结果不同？`USERNAME` 是进程环境中的字符串，`whoami` 查询的是当前安全上下文。修改字符串不会修改 SAM 中的账户，也不会改变访问令牌中的 SID。

关闭这个 CMD 窗口，重新打开一个普通 CMD，确认 USERNAME 恢复为原值。后续不要继续使用修改过 USERNAME 的窗口。

**动手检查：** 找到当前计算机名、用户配置文件目录、Windows 目录和临时目录；说明哪条命令能用于确认真实运行身份。

## Task 2：CMD 与 PowerShell 中的变量

打开 Windows PowerShell：开始菜单搜索「Windows PowerShell」，普通方式运行。

```powershell
Get-ChildItem Env:
Get-Item Env:USERPROFILE
$env:USERPROFILE
$env:Path -split ';'
```

- `Env:`：PowerShell 环境变量提供程序的驱动器，不是磁盘卷。
- `Get-ChildItem`：枚举该驱动器中的项目。
- `Get-Item`：查询指定项目。
- `$env:变量名`：读取或设置当前 PowerShell 进程中的环境变量。
- `-split ';'`：将字符串按分号拆分，便于逐项阅读 PATH。

在 Windows 上，环境变量名称通常不区分大小写。`$env:Path` 与 `$env:PATH` 指向同一环境变量。值本身仍然是字符串。

创建一个临时变量：

```powershell
$env:WINLAB_MODE = 'Training'
$env:WINLAB_MODE
Get-Item Env:WINLAB_MODE
Remove-Item Env:WINLAB_MODE
Test-Path Env:WINLAB_MODE
```

最后返回 `False`，说明当前进程中已经不存在该变量。这里删除的是环境变量，不是文件。

PowerShell 自己的变量与环境变量不同：

```powershell
$WinLabMode = 'LocalVariable'
$env:WINLAB_MODE = 'EnvironmentVariable'
$WinLabMode
$env:WINLAB_MODE
```

前者属于 PowerShell 的变量作用域；后者属于进程环境，可以被新创建的子进程继承。

**动手检查：** 在 CMD 和 PowerShell 中分别读取 TEMP。解释为什么在 PowerShell 中不能直接用 `%TEMP%` 代替 `$env:TEMP`。

## Task 3：进程环境块与父子进程继承

每个 Windows 进程都有自己的环境。环境块由名称和值组成，通常在创建进程时由父进程提供或继承。父子进程不是共同操作同一个可变字典。

打开 CMD A：

```cmd
set "WINLAB_SCOPE=Parent"
set WINLAB_SCOPE
cmd.exe
```

现在进入子 CMD B。虽然仍然使用同一个控制台窗口，但已经运行了另一个命令解释器进程。

```cmd
set WINLAB_SCOPE
set "WINLAB_SCOPE=Child"
set WINLAB_SCOPE
exit
```

回到 CMD A：

```cmd
set WINLAB_SCOPE
```

预期结果：子进程开始时读取到 Parent，修改后读取到 Child；退出子进程后，父进程仍然读取到 Parent。

再从开始菜单独立打开 CMD C：

```cmd
set WINLAB_SCOPE
```

在没有同名持久化变量的实验环境中，CMD C 不存在该变量。它不是由 CMD A 创建的。

使用 PowerShell 观察父子关系：

```powershell
$PID
$env:WINLAB_SCOPE = 'PowerShellParent'
cmd.exe /d /c 'set WINLAB_SCOPE'
```

- `$PID`：当前 PowerShell 进程的 PID。
- `/d`：禁用 CMD AutoRun 命令，减少其他配置对实验的干扰。
- `/c`：执行指定命令后退出。

输出应包含 `WINLAB_SCOPE=PowerShellParent`。

父进程也可以显式为子进程提供不同的环境，因此继承是默认行为，而不是无法改变的规则。运行账户、工作目录、环境块是不同的进程创建属性。

**动手检查：** 在父进程中将 WINLAB_SCOPE 改为 Second，再创建子进程，比较两次创建时的值。解释为什么已经运行的进程不会自动获得新的值。

## Task 4：用户变量、系统变量与持久化配置

在「开始」菜单搜索「编辑系统环境变量」，打开「系统属性」的「高级」选项卡，选择「环境变量」。普通用户若遇到管理员凭据提示，可以搜索「编辑帐户的环境变量」，直接打开自己的变量设置。

窗口通常分为两部分：

- Alice 的用户变量：用于该用户的环境配置。
- 系统变量：计算机范围的环境配置，修改通常需要相应权限。

这两组配置不是所有运行中进程共同读取的实时字典。Windows 在构建用户环境时会使用这些配置，已经创建的进程仍然持有自己的环境块。

先在普通 PowerShell 中记录当前状态：

```powershell
[Environment]::GetEnvironmentVariable('WINLAB_PROFILE','Process')
[Environment]::GetEnvironmentVariable('WINLAB_PROFILE','User')
[Environment]::GetEnvironmentVariable('WINLAB_PROFILE','Machine')
```

实验初始状态三个查询均无值。使用图形界面在用户变量区域选择「新建」，变量名填写 WINLAB_PROFILE，变量值填写 AliceProfile，确认保存。

回到原来的 PowerShell，再执行三个查询。预期 User 返回 AliceProfile，而原进程的 Process 仍为空。不要用这个旧 PowerShell 创建子进程来验证持久化变量是否已经生效，因为它可能继续传递旧环境。

注销 Alice 后重新登录，打开新的 PowerShell：

```powershell
$env:WINLAB_PROFILE
reg.exe query HKCU\Environment /v WINLAB_PROFILE
```

示例：

```text
AliceProfile

HKEY_CURRENT_USER\Environment
    WINLAB_PROFILE    REG_SZ    AliceProfile
```

系统变量的持久化配置位于：

```cmd
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
```

`/v` 用于查询指定名称的注册表值；不带 `/v` 时查询该键下的值。此处只读取系统配置。

使用 `setx` 创建另一个用户变量：

```cmd
setx WINLAB_PERSIST SavedValue
reg query HKCU\Environment /v WINLAB_PERSIST
```

`setx` 修改持久化环境配置，不会直接修改调用它的 CMD 进程的环境。`/M` 表示系统范围，本实验不要求普通用户使用该参数。不要使用 `setx PATH ...` 修改 PATH：它可能展开原有变量引用，并存在长度限制，造成配置丢失。

环境设置界面保存后可能广播设置变化通知，部分应用（如资源管理器）可以刷新环境；并非所有应用都会处理通知。注销并重新登录是本实验统一采用的验证方式。

**动手检查：** 比较 Process、User、Machine 三种查询结果。说明为什么注册表中的值已经存在，而旧窗口中仍然查不到。

## Task 5：PATH 与 PATHEXT

在 CMD 中执行：

```cmd
where.exe whoami
where.exe cmd.exe
echo %PATHEXT%
```

示例：

```text
C:\Windows\System32\whoami.exe
C:\Windows\System32\cmd.exe
.COM;.EXE;.BAT;.CMD;...
```

PATH 是以分号分隔的目录列表。PATHEXT 则是某些命令搜索机制使用的可执行文件扩展名列表。两者不是同一回事：前者回答去哪些目录寻找，后者影响省略扩展名时考虑哪些文件类型。

`where.exe` 默认在当前目录和 PATH 中查找匹配文件，省略扩展名时使用 PATHEXT。它可以返回多个候选路径，不保证每个调用方式都会执行第一个结果。

在 PowerShell 中执行：

```powershell
Get-Command whoami -All | Select-Object CommandType,Name,Source,Definition
Get-Command where -All
where.exe whoami
```

- `-All`：列出匹配的命令，而不仅是默认解析结果。
- `Select-Object`：选择需要阅读的属性。
- `CommandType`：区分别名、函数、Cmdlet、外部程序等。
- `Source`、`Definition`：帮助确定命令来源和定义，含义随命令类型变化。

Windows PowerShell 中 `where` 通常是 `Where-Object` 的别名，因此明确输入 `where.exe` 才是在调用 Windows 的文件搜索工具。

PowerShell 的命令解析还涉及别名、函数、Cmdlet 与外部命令的优先关系；默认不会仅因为外部程序位于当前目录就执行它，需要 `./` 或 `.\` 等显式路径，除非当前目录本身通过 PATH 等方式参与搜索。

**动手检查：** 比较 `Get-Command where -All` 与 `where.exe where.exe` 的结果，解释为什么两条命令回答的问题不同。

## Task 6：观察搜索顺序

管理员已在实验目录准备两个同名的无害教学文件：

`C:\WinLab-Env\ToolsA\winlab-report.cmd`：

```bat
@echo off
echo Report source: ToolsA
```

`C:\WinLab-Env\ToolsB\winlab-report.cmd`：

```bat
@echo off
echo Report source: ToolsB
```

另有空目录 `C:\WinLab-Env\Work`。使用普通 CMD，进入 Work，避免当前目录中的同名文件影响实验。

```cmd
cd /d C:\WinLab-Env\Work
set "WINLAB_OLD_PATH=%PATH%"
set "PATH=C:\WinLab-Env\ToolsA;C:\WinLab-Env\ToolsB;%WINLAB_OLD_PATH%"
where.exe winlab-report.cmd
winlab-report.cmd
```

`cd /d` 同时切换驱动器和目录。`set "名称=值"` 的外层引号用于避免意外的尾随空格，不属于变量值。

示例：

```text
C:\WinLab-Env\ToolsA\winlab-report.cmd
C:\WinLab-Env\ToolsB\winlab-report.cmd
Report source: ToolsA
```

交换两个目录的顺序：

```cmd
set "PATH=C:\WinLab-Env\ToolsB;C:\WinLab-Env\ToolsA;%WINLAB_OLD_PATH%"
where.exe winlab-report.cmd
winlab-report.cmd
C:\WinLab-Env\ToolsA\winlab-report.cmd
```

现在不带路径的调用预期输出 ToolsB，而显式指定 ToolsA 的调用仍然输出 ToolsA。程序内容没有变化，改变的是搜索环境。

恢复当前窗口的 PATH：

```cmd
set "PATH=%WINLAB_OLD_PATH%"
set "WINLAB_OLD_PATH="
```

关闭实验窗口也会丢弃这些临时修改。这里没有修改用户或系统 PATH，也没有替换任何系统命令。

### 不同调用机制不能套用同一条搜索规则

CMD、PowerShell、CreateProcess、ShellExecute 以及 DLL 加载器各有自己的解析规则。CreateProcess 的行为还取决于调用者是否指定应用程序名称及路径；ShellExecute 可能涉及文件关联和 App Paths。DLL 搜索属于另一套机制，本课不展开。

因此，发现 PATH 中存在某个目录，并不能直接断言所有程序都会从那里加载文件。分析时必须确认实际调用方式、工作目录、候选文件和运行身份。

**动手检查：** 记录两次 `where.exe` 的候选顺序和两次实际输出，解释显式绝对路径为什么不受此次 PATH 顺序变化影响。

## Task 7：变量展开与路径安全

在 PowerShell 中执行：

```powershell
$env:WINLAB_ROOT = 'C:\WinLab-Env'
"$env:WINLAB_ROOT\ToolsA"
'$env:WINLAB_ROOT\ToolsA'
[Environment]::ExpandEnvironmentVariables('%WINLAB_ROOT%\ToolsA')
```

双引号字符串会展开 PowerShell 变量；单引号字符串通常按字面保留。`ExpandEnvironmentVariables` 使用 Windows 风格的百分号引用，并根据当前进程环境展开。

使用管理员预置的目录（名称包含空格）`C:\WinLab-Env\Report Files`：

```powershell
$folder = Join-Path $env:WINLAB_ROOT 'Report Files'
Test-Path -LiteralPath $folder
Get-ChildItem -LiteralPath $folder
```

- `Join-Path`：组合路径。
- `-LiteralPath`：按字面解释路径，不把其中的字符当作通配符。

CMD 的路径参数包含空格时应正确引用：

```cmd
dir "C:\WinLab-Env\Report Files"
```

在 Lab 08 中学习过 REG_SZ 与 REG_EXPAND_SZ。现在查看管理员预置的教学键：

```cmd
reg query HKCU\Software\WinLab\Env /v ReportDirectory
```

预置类型 REG_EXPAND_SZ，原始数据 `%USERPROFILE%\Reports`。该类型表示数据可以包含环境变量引用，但并不意味着所有读取 API 都会以同样方式展开。

```powershell
$key = Get-Item HKCU:\Software\WinLab\Env
$key.GetValue('ReportDirectory',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
$key.GetValue('ReportDirectory')
```

第一条 GetValue 返回原始字符串，第二条通常返回使用当前进程环境展开后的字符串。目录是否存在仍需单独验证。

**动手检查：** 记录原始值与展开值。说明为什么仅看到注册表里的 `%USERPROFILE%` 不能断言另一个账户使用的最终路径。

## Task 8：从环境变量调查过渡到安全分析

在普通 PowerShell 中查看当前 PATH 的目录，并检查目录是否存在：

```powershell
$env:Path -split ';' | Where-Object { $_ } | ForEach-Object {
    [pscustomobject]@{ Directory = $_; Exists = (Test-Path -LiteralPath $_ -PathType Container) }
}
```

`Where-Object` 排除空字符串；`ForEach-Object` 逐项处理；`-PathType Container` 检查目录类型。这只是初步盘点：带引号、未展开引用或其他特殊格式的条目需要另行分析，不应将此脚本当作完整的 Windows 搜索解析器。

检查教学目录和系统目录的 ACL：

```cmd
icacls "C:\WinLab-Env\ToolsA"
icacls "%SystemRoot%\System32"
```

结合 Lab 04 的知识阅读 ACE。注意当前账户是否直接获得权限、是否通过组获得权限，以及父目录和继承的影响。不要向系统目录写入测试文件。

管理员预置的教学目录允许 Alice 修改，而 System32 在标准配置下不允许普通用户随意修改。前者是有意提供的实验工作区，不是漏洞结论。

再查看一个服务的配置（只读）：

```cmd
sc.exe qc Winmgmt
```

关注 BINARY_PATH_NAME 与 SERVICE_START_NAME。服务运行环境不等于 Alice 当前 CMD 的环境；不能拿自己的 PATH 推断服务一定使用哪些目录。服务账户、启动机制、进程环境以及实际程序路径都需要独立证据。

安全调查应区分以下事实：

1. 某个目录存在于某个进程的搜索环境中。
2. 当前用户对目录具有某种访问权限。
3. 某个程序实际使用了特定的搜索机制。
4. 该程序以何种安全上下文运行。

仅有前两项不足以证明存在权限提升风险。本实验只做配置和权限调查，不修改服务或高权限程序。

**动手检查：** 选择两个 PATH 条目，记录路径、是否存在及 ACL 中与当前账户有关的权限；区分已确认事实和仍待验证的问题。

## Task 9：独立调查与清理

实验环境另外预置 `C:\WinLab-Env\AuditA\winlab-check.cmd` 和 `C:\WinLab-Env\AuditB\winlab-check.cmd`，两个脚本只输出各自目录标识。调查窗口的 PATH 预先包含这两个目录，顺序由实验实例决定。用户变量 WINLAB_AUDIT_TAG 也由实例设置。

不直接给出候选目录顺序或变量值。请完成以下调查：

- 确认当前账户与用户 SID。
- 查询 WINLAB_AUDIT_TAG 的进程值和用户持久化值。
- 找到 winlab-check.cmd 的全部候选路径，并记录当前调用的实际输出。
- 使用绝对路径分别运行两个教学脚本，确认输出来源。
- 在当前窗口中交换两个教学目录的搜索顺序，验证变化；不得修改系统 PATH。
- 创建子 CMD，验证它继承修改后的环境；在子进程中修改教学变量，确认父进程不变。
- 检查两个候选目录的 ACL，说明能否仅凭这些信息得出高权限程序存在安全问题的结论。

提交调查记录：身份、变量作用域、候选路径顺序、实际输出、目录权限、结论及证据限制。完成后关闭调查窗口。

清理本课自己创建的持久化变量：

```powershell
[Environment]::SetEnvironmentVariable('WINLAB_PROFILE',$null,'User')
[Environment]::SetEnvironmentVariable('WINLAB_PERSIST',$null,'User')
Remove-Item Env:WINLAB_MODE -ErrorAction SilentlyContinue
Remove-Item Env:WINLAB_ROOT -ErrorAction SilentlyContinue
```

`$null` 在这里用于删除指定持久化变量；`-ErrorAction SilentlyContinue` 仅抑制变量不存在等非终止错误。不要删除实验预置的变量或整个 Environment 注册表键。注销并重新登录，验证自己创建的两个持久化变量已不存在。

## 本课回顾

环境变量是进程环境中的字符串，不是访问令牌。用户和系统环境配置用于构建进程环境；进程之间默认通过创建时的复制实现继承。PATH 和 PATHEXT 参与特定命令搜索，但不同 API 的搜索规则并不相同。安全调查必须将路径、实际调用、访问权限与运行身份联系起来。

---

## 开发者附录（不向学员展示）

以下为教学所需能力，不代表 WinLab 当前已经实现。不得通过固定输出或仅检测命令文本来代替实际行为。

### 初始状态

- SERVER01、Alice 普通用户、LabAdmin 管理员；真实模拟 SID、令牌及用户配置文件。
- 教学目录 Work、ToolsA、ToolsB、Report Files、AuditA、AuditB；批处理内容与正文一致，Audit 脚本分别输出 AuditA、AuditB。
- 教学目录 ACL 允许 Alice 修改；系统目录保持正常受保护状态。
- Alice 的 HKCU 教学键 Env 包含 REG_EXPAND_SZ ReportDirectory；WINLAB_PROFILE、WINLAB_PERSIST、WINLAB_SCOPE 初始不存在。
- 独立调查实例预置 WINLAB_AUDIT_TAG 和 Audit 目录顺序，答案从实际实例状态计算，不硬编码。

### 底层模型

进程对象持有独立环境映射，Windows 名称比较不区分大小写，值为字符串；区分不存在与空值的 API 语义。创建子进程时复制父环境，支持显式环境块；进程退出后释放其环境。环境变量不得反向修改访问令牌、机器名称或 SAM。

用户与系统持久化环境配置由注册表模型提供，GUI、reg、setx、.NET Environment 接口共享状态。用户配置按 SID 隔离；构建登录环境时处理用户与系统变量及 PATH 的合并规则、REG_EXPAND_SZ 展开。设置变化通知与资源管理器刷新若尚未实现，应明确标记，不能直接更新所有现有进程。注销重登应创建新环境。

CMD 支持 set 枚举、前缀查询、赋值、删除、百分号展开、子解释器及 exit；PowerShell 支持 Env 提供程序、环境变量语法、本文所需查询及路径操作。CMD 与 PowerShell 的命令解析独立实现，共享文件系统。where.exe 返回真实候选文件；Get-Command 区分命令类型。批处理执行应读取实际文件内容，不能按文件名返回固定字符串。若尚不支持通用批处理，可先实现本课所需的 echo 与调用子集，并明确限制。

注册表视图、数据类型、ACL 和文件 ACL 复用此前 Lab 的模型。服务查询复用 SCM；不能把当前终端环境直接赋给服务对象。

### 验收条件

| 验收点 | 正向与负向行为 |
|---|---|
| 身份独立 | 修改 USERNAME 后 echo 改变，whoami 与 SID 不变 |
| 环境隔离 | 父变量被新子进程继承；子修改不影响父；独立进程不继承该临时值 |
| 持久化 | GUI 与注册表查询一致；旧进程不自动变化；新登录环境包含新值 |
| 权限 | 普通用户可修改自己的持久化变量；未经授权不能修改系统变量 |
| 用户隔离 | LabAdmin 与 Alice 的 HKCU 环境配置不混用 |
| 搜索顺序 | 交换 PATH 后候选顺序及实际脚本输出改变；绝对路径输出不变 |
| 命令类型 | PowerShell 的 where 别名与 where.exe 外部程序可区分 |
| 展开 | REG_EXPAND_SZ 原始读取保留引用，默认读取按调用环境展开 |
| 文件权限 | 教学目录与系统目录的访问检查来自实际 ACL；查询不改变权限 |
| 清理 | 删除指定用户变量后新登录环境不再包含它，其他变量保持不变 |

Task 检查优先使用状态断言和实际操作结果。对调查型任务，可结合命令结果、实例状态及学员提交答案；不强制唯一命令。对短暂的父子进程实验，可记录真实进程创建及环境变更事件用于验收，不能要求已经退出的子进程仍存在。

### 验证状态

本教案依据 Windows 行为编写，尚未在真实 Windows 或 WinLab 中逐步执行。需要实机核对环境通知、登录环境构建、命令解析和 PowerShell 5.1 输出细节后再发布。本文不包含仓库实现代码。
