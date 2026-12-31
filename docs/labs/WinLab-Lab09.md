# Lab 09：Windows 计划任务

**标签：** Windows 基础、系统管理、安全评估  
**参考环境：** Windows 11 Pro，Windows PowerShell 5.1  
**建议时间：** 90–120 分钟

每天凌晨生成报表、用户登录时启动办公软件、计算机空闲时执行维护，这些工作不需要管理员每天打开命令提示符手动执行。Windows 的任务计划程序（Task Scheduler）负责根据预先保存的任务定义安排这些工作。

本课使用一个生成时间记录的教学任务。我们先找到任务，再阅读定义、手动运行、检查结果，最后使用不同账户验证任务管理权限。完成实验后，你应该能够独立调查一个陌生计划任务，而不只是判断它是否正在运行。

## 实验环境

本课独立初始化，不要求保留前一课的文件。WS01 为工作组计算机；labadmin 是本地管理员，bob 是普通用户。labadmin 使用提升后的 Windows PowerShell 执行管理操作；bob 使用自己的普通交互登录会话。任务计划程序服务正常运行。所有可修改对象限定在 `\WinLab\` 任务文件夹和 `C:\WinLab-Tasks` 目录内。

实验预置如下对象：

| 对象 | 配置 |
|---|---|
| `\WinLab\DailyReport` | 每天 09:00，运行主体 labadmin，仅在 labadmin 登录时运行，普通运行级别 |
| `\WinLab\MaintenanceReport` | 每天 03:00，运行主体 SYSTEM，受保护的无害记录程序 |
| `\WinLab\InventoryCheck` | 每天 07:15，运行主体 SYSTEM，独立调查对象（Task 9） |
| `C:\WinLab-Tasks\Daily` | labadmin 可修改，bob 可读取，不可修改 |
| `C:\WinLab-Tasks\Maintenance` | SYSTEM 和 Administrators 可修改，bob 可读取，不可修改 |

DailyReport 的操作为 `C:\Windows\System32\cmd.exe`，参数 `/d /c "echo %DATE% %TIME% >> C:\WinLab-Tasks\Daily\report.log"`，起始位置 `C:\WinLab-Tasks\Daily`。MaintenanceReport 使用同样的记录方式，但输出到 Maintenance 目录。任务历史记录已启用。预置任务没有待执行实例；允许按需运行；没有空闲、电源或网络条件阻止本课操作。预置任务 DACL 允许 labadmin 的提升令牌管理任务，bob 可以读取定义但不能运行或修改。父任务文件夹也允许 bob 枚举。

以下输出均为教学示例，时间、PID、账户显示格式和本地化文本以实际环境为准。

## Task 1：找到计划任务

按 `Win + R`，输入 `taskschd.msc`，打开 **任务计划程序**。左侧展开“任务计划程序库”，选择 WinLab 文件夹。

中间列表显示任务名称、状态、触发器、下次运行时间、上次运行时间和上次运行结果。选择 DailyReport，在下方查看“常规”“触发器”“操作”“条件”“设置”和“历史记录”。

不要把任务名称当成程序名称。DailyReport 是一个任务定义的名称，真正执行的程序需要在“操作”中查看。任务文件夹也是逻辑命名空间，并不是资源管理器中可以直接使用的普通目录路径。

打开命令提示符：

```cmd
schtasks /query /tn "\WinLab\DailyReport" /fo LIST /v
```

参数：

- `/query`：查询已注册任务。
- `/tn`：指定任务的完整名称，包含任务文件夹。
- `/fo LIST`：以列表格式输出；也可以使用 TABLE 或 CSV。
- `/v`：显示详细属性。

如果只执行 `schtasks /query`，得到的是当前调用者能够查询的任务列表。调查时应保留完整任务路径：不同文件夹中可以存在同名任务。

再查询任务计划程序服务：

```cmd
sc.exe query Schedule
```

`Schedule` 是服务名称。回顾 Lab 07：服务负责提供调度能力，而 DailyReport 是由该服务管理的任务定义。服务正在运行，并不表示每个任务都正在运行。

**练习：** 找到两个教学任务，记录完整路径、状态和下次运行时间。解释为什么任务名称不足以确定执行的程序。

## Task 2：阅读任务定义

双击 DailyReport，打开属性。在“常规”中找到运行账户和安全选项，在“触发器”中查看每天的运行时间，在“操作”中查看程序、参数和起始位置。

打开 PowerShell：

```powershell
$t = Get-ScheduledTask -TaskPath '\WinLab\' -TaskName 'DailyReport'
$t | Select-Object TaskName, TaskPath, State
$t.Principal | Format-List UserId, LogonType, RunLevel
$t.Actions | Format-List Execute, Arguments, WorkingDirectory
$t.Triggers | Format-List *
```

参数与表达式：

- `-TaskPath`：任务所在文件夹，注意末尾反斜杠。
- `-TaskName`：文件夹内的任务名称。
- `Select-Object`：选择输出属性，不会修改任务。
- `$t.Principal`：访问任务运行主体对象。
- `Format-List`：改变显示形式，不会改变底层数据。

示例：

```text
UserId    : WS01\labadmin
LogonType : Interactive
RunLevel  : Limited

Execute          : C:\Windows\System32\cmd.exe
Arguments        : /d /c "echo %DATE% %TIME% >> C:\WinLab-Tasks\Daily\report.log"
WorkingDirectory : C:\WinLab-Tasks\Daily
```

`Execute` 是程序路径，`Arguments` 是传给程序的参数。这里 `cmd.exe /d` 禁止执行 CMD AutoRun 配置，`/c` 执行命令后退出；`>>` 是 CMD 的追加重定向运算符。任务计划程序本身不负责解释这个运算符，而是由 CMD 解释。

起始位置是新进程的工作目录。即使程序路径是绝对路径，程序内部仍可能根据当前目录读取相对路径配置。调查任务时，不应只复制 Execute 字段而忽略 Arguments 和 WorkingDirectory。

还可以查看 XML 定义：

```cmd
schtasks /query /tn "\WinLab\DailyReport" /xml
```

XML 中的 Principals、Triggers、Actions、Settings 分别描述运行主体、触发条件、操作和运行设置。RegistrationInfo 中的 Author 是注册信息中的作者字段，不是可信的实际运行身份或创建者审计证据。

**练习：** 不运行任务，写出它预计修改哪个文件、由谁运行、何时触发，并说明依据来自哪些字段。

## Task 3：手动运行与执行结果

先确认 labadmin 已登录。选择 DailyReport，右键单击“运行”。任务可能在列表刷新前已经执行完毕，因此不一定能观察到“正在运行”。

也可以使用：

```cmd
schtasks /run /tn "\WinLab\DailyReport"
```

`/run` 请求立即运行任务，不需要等待原来的时间触发器；它不会永久改变任务的计划时间。命令报告成功提交请求，不代表操作已经成功完成。

在 PowerShell 中查询：

```powershell
Get-ScheduledTaskInfo -TaskPath '\WinLab\' -TaskName 'DailyReport' |
    Format-List LastRunTime, LastTaskResult, NextRunTime, NumberOfMissedRuns
Get-Content C:\WinLab-Tasks\Daily\report.log
```

- `LastRunTime`：最近一次运行时间。
- `LastTaskResult`：最近一次任务结果代码。
- `NextRunTime`：下一次计划运行时间。
- `NumberOfMissedRuns`：任务记录的错过运行次数。

等待任务结束后，示例结果为 `LastTaskResult : 0`，日志增加一行日期与时间。结果为 0 通常表示任务操作报告成功，但不能单凭这一字段证明业务输出正确；还需要检查文件等实际结果。

再次运行，观察文件新增一行，而不是覆盖旧内容。若任务还在运行，先等待其完成，避免多个实例策略影响实验。

**练习：** 分别记录运行请求、最终结果代码和文件内容变化。说明三者为什么是不同证据。

## Task 4：创建自己的任务，区分触发器与操作

在 WinLab 文件夹右侧选择“创建任务”（不是必须使用“创建基本任务”）。名称填写 `PracticeReport`，运行账户选择 labadmin，选择“只在用户登录时运行”，不勾选“使用最高权限运行”。

在“触发器”中新建一个每天运行的触发器，开始时间设置为未来的某个时间。在“操作”中新建“启动程序”：

- 程序或脚本：`C:\Windows\System32\cmd.exe`
- 添加参数：`/d /c "echo practice >> C:\WinLab-Tasks\Daily\practice.log"`
- 起始于：`C:\WinLab-Tasks\Daily`

保存后，手动运行并检查 practice.log。不要等待一天来验证操作；手动运行和定时触发是两个独立的测试。

下面是等价的 PowerShell 创建方式。若已经通过界面创建，无需重复注册。

```powershell
$a = New-ScheduledTaskAction -Execute 'C:\Windows\System32\cmd.exe' `
    -Argument '/d /c "echo practice >> C:\WinLab-Tasks\Daily\practice.log"' `
    -WorkingDirectory 'C:\WinLab-Tasks\Daily'
$g = New-ScheduledTaskTrigger -Daily -At 9am
$p = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\labadmin" `
    -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName 'PracticeReport' -TaskPath '\WinLab\' `
    -Action $a -Trigger $g -Principal $p
```

`New-ScheduledTaskAction`、`New-ScheduledTaskTrigger` 和 `New-ScheduledTaskPrincipal` 创建定义对象；只有 `Register-ScheduledTask` 才将定义注册到调度服务。`-Daily -At 9am` 表示每天本地时间上午九点。`-LogonType Interactive` 要求相应用户具有交互登录会话。

回到属性，将触发器禁用但保持任务启用，观察触发器不再安排运行，而按需运行仍可工作（本实验允许按需启动）。恢复触发器，然后禁用整个任务：

```powershell
Disable-ScheduledTask -TaskPath '\WinLab\' -TaskName 'PracticeReport'
```

尝试运行，预期任务因禁用而无法启动。最后恢复：

```powershell
Enable-ScheduledTask -TaskPath '\WinLab\' -TaskName 'PracticeReport'
```

**练习：** 解释禁用触发器与禁用任务的区别，并分别验证。注意禁用任务不是终止已经运行的进程。

## Task 5：运行主体、登录类型与运行级别

分别查询两个预置任务的 Principal：

```powershell
Get-ScheduledTask -TaskPath '\WinLab\' | ForEach-Object {
    [pscustomobject]@{
        Task = $_.TaskName
        User = $_.Principal.UserId
        LogonType = $_.Principal.LogonType
        RunLevel = $_.Principal.RunLevel
    }
}
```

这里 `ForEach-Object` 逐个处理任务，`$_` 代表当前任务对象。结果中的 User 不是执行查询命令的账户。

| 登录方式 | 含义 |
|---|---|
| Interactive | 使用已登录用户的交互令牌，依赖其登录状态 |
| Password | 使用注册时提供的账户凭据进行登录，可在用户未交互登录时运行 |
| S4U | 不保存用户密码的登录方式；任务通常不能访问网络资源或 EFS 加密文件 |
| ServiceAccount | 使用 LocalSystem、LocalService 或 NetworkService 等内置服务账户 |

这些是任务主体的登录方式，不是安全日志中数字形式的 Logon Type。Password 或 S4U 等方式还受批处理登录权限及账户策略限制。

RunLevel 的 Limited 和 Highest 分别表示普通运行级别和该主体可用的最高运行级别。回顾 Lab 06：Highest 不会让普通用户凭空获得管理员身份。对 SYSTEM 等内置服务账户，运行级别设置不具有普通管理员双令牌的同样含义。

使用 PracticeReport 做身份实验：将操作参数临时改为 `/d /c "whoami /all > C:\WinLab-Tasks\Daily\identity-limited.txt"`，先不勾选“使用最高权限运行”，保存、运行并查看 identity-limited.txt。然后把输出改到 identity.txt 并勾选该选项，重新保存并运行，再比较两个文件中的用户 SID、Administrators 组属性、特权和完整性级别。实验要求 labadmin 是启用管理员审批模式的普通管理员账户，而非默认特殊配置的内置 Administrator。

预期用户 SID 相同，普通和提升令牌的组属性、完整性级别等存在差异。若不符合预期，检查 UAC 策略和任务主体，不要根据勾选框直接推断令牌内容。恢复 PracticeReport 原始操作和 Limited 设置。

**练习：** 说明为什么 labadmin 提交运行请求不代表 MaintenanceReport 会以 labadmin 身份运行；解释任务运行级别和运行账户的区别。

## Task 6：任务状态、实例和进程

任务定义可以长期存在，运行实例只在执行期间存在。为了观察这一点，将 PracticeReport 的操作临时改为 PowerShell，程序路径为 `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`，参数为 `-NoProfile -NonInteractive -Command "Start-Sleep -Seconds 30"`。

`-NoProfile` 不加载用户配置脚本；`-NonInteractive` 不允许交互提示；`Start-Sleep -Seconds 30` 让进程保留足够时间供观察。

运行任务后立即查询：

```powershell
Get-ScheduledTask -TaskPath '\WinLab\' -TaskName 'PracticeReport' |
    Select-Object TaskName, State
Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" |
    Select-Object ProcessId, ParentProcessId, SessionId, CommandLine
```

`-Filter` 使用 WQL 条件在提供程序侧筛选进程。根据完整命令行识别本课实例，不要把所有 powershell.exe 当成同一个任务。PID 会变化，父进程也可能随 Windows 版本和调度实现而不同。

在任务属性的“设置”中查看“如果任务已在运行，则以下规则适用”。常见策略包括不启动新实例、并行运行、排队和停止现有实例。本课先设置“不启动新实例”，连续请求两次运行，观察是否只有一个教学实例。第二次请求可能仍报告已提交，实际实例数量才是验证依据。

使用任务计划程序右键“结束”或 `Stop-ScheduledTask -TaskPath '\WinLab\' -TaskName 'PracticeReport'` 结束本课实例。确认任务定义仍存在。恢复原始操作。

**练习：** 解释任务 Ready、Running、Disabled 状态与进程存在之间的关系，以及为什么不能仅凭任务名称定位 PID。

## Task 7：任务权限与文件权限

切换到 bob 的普通登录会话，先执行 `whoami` 确认身份，再查询 MaintenanceReport：

```cmd
schtasks /query /tn "\WinLab\MaintenanceReport" /fo LIST /v
schtasks /run /tn "\WinLab\MaintenanceReport"
icacls C:\WinLab-Tasks\Maintenance
```

预设权限下，查询成功，运行请求因权限不足被拒绝。目录 ACL 显示 bob 只有读取权限。尝试在该教学目录创建一个无害的 `bob-test.txt`，预期失败。不要修改系统任务文件或系统目录。

这涉及三个独立问题：

1. 任务对象的安全描述符决定谁可以读取、运行、修改或删除任务。
2. 运行主体的令牌决定任务进程能够访问哪些资源。
3. 文件和目录的 ACL 决定其他用户能否修改任务依赖的内容。

任务 XML 并不完整表达任务对象的 DACL。提升后的管理员可以通过任务计划程序 COM 接口读取任务 DACL：

```powershell
$s = New-Object -ComObject 'Schedule.Service'
$s.Connect()
$r = $s.GetFolder('\WinLab').GetTask('MaintenanceReport')
$r.GetSecurityDescriptor(4)
```

参数 `4` 是 DACL_SECURITY_INFORMATION，表示请求 DACL 信息。返回的是 SDDL 字符串；回顾 Lab 04 中的允许 ACE、拒绝 ACE 和 SID。任务对象的访问权不能直接套用文件对象的权限名称。此处只读取，不修改任务安全描述符。

对于安全评估，先记录主体、操作、工作目录、参数中引用的文件和相应 ACL。单凭 SYSTEM、Highest 或任务名称不能判定存在提权漏洞。也不能因为程序文件不可写，就断言所有依赖都不可写。本课仅分析预设对象，不执行高权限任务劫持。

**练习：** 写出 bob 能读取任务但不能运行任务的证据；区分任务 DACL 与 Maintenance 目录 DACL。

## Task 8：任务历史与故障调查

切回 labadmin。在事件查看器中展开“应用程序和服务日志 → Microsoft → Windows → TaskScheduler → Operational”。如果日志未启用，管理员可在该日志上右键选择“启用日志”。启用日志不会补回过去未记录的事件。

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-TaskScheduler/Operational'
    Id = 100,102,200,201
    StartTime = (Get-Date).AddMinutes(-30)
} | Select-Object TimeCreated, Id, Message
```

- `-FilterHashtable`：使用哈希表在事件查询阶段筛选。
- `LogName`：指定日志通道。
- `Id`：筛选事件 ID，可提供数组。
- `StartTime`：限定时间范围。

常见事件包括任务开始（100）、任务完成（102）、操作开始（200）和操作完成（201）。通过事件中的任务路径、实例标识和时间关联同一次执行，不要仅凭相邻时间认定属于同一任务。失败场景可能产生其他事件，因此排查时应扩大事件 ID 范围。

将 PracticeReport 的程序路径临时设置为不存在的 `C:\WinLab-Tasks\Daily\missing.exe`，保存并运行。等待请求处理完成，查看 LastTaskResult 和历史记录，确认没有生成新的业务输出。具体错误代码取决于失败阶段；文件不存在常见 Win32 错误为 2，其 HRESULT 表示可能为 `0x80070002`。

恢复正确程序路径并运行，再次检查结果。区分任务没有启动、操作启动失败、操作返回非零和操作返回零但业务输出不正确四种情况。

**练习：** 提交一条失败记录与一条恢复成功记录，包含时间、任务路径、结果代码及文件变化。

## Task 9：独立调查

实验额外预置 `\WinLab\InventoryCheck`，任务定义与无害输出目录由初始化器提供。学员不需要猜测密码或执行未知程序。先静态阅读定义，确认操作只涉及教学目录，再使用授权管理员运行。

请提交一份简短调查记录，回答：完整任务路径是什么？何时触发？运行主体、登录方式、运行级别分别是什么？执行文件、参数、工作目录是什么？当前状态和最近结果是什么？普通用户可以读取、运行或修改哪些对象？有哪些证据能够证明一次实际执行？哪些结论仍然无法从现有证据得出？

最后删除自己创建的 PracticeReport：

```powershell
Unregister-ScheduledTask -TaskPath '\WinLab\' -TaskName 'PracticeReport' -Confirm
```

确认提示中的任务名称再同意。删除任务定义不会自动删除它生成的日志。保留调查证据，不删除预置任务。

---

## 开发者附录（不展示给学员）

### 底层模拟要求

- 任务以机器、规范化任务文件夹和任务名称作为标识；支持同名不同路径。GUI、schtasks、ScheduledTasks PowerShell 和 COM 查询必须读取同一状态。
- 定义包含主体 SID、登录方式、运行级别、触发器集合、操作集合、条件、设置、安全描述符和注册元数据。作者字段与真实审计主体分离。
- 调度器根据模拟时钟计算触发时间，区分任务启用、触发器启用、按需启动和运行条件；支持至少 IgnoreNew 实例策略。时间推进不得依赖真实等待一天。
- 运行请求与实例创建分离。实例关联任务标识、实例 ID、开始结束时间、进程及操作结果。执行无害命令应通过现有进程与文件模型产生实际状态变化，而非固定回显。
- 通过登录会话与令牌模型选择主体。Interactive 无对应会话时不能假装成功；Limited/Highest 使用既有 UAC 模型，普通账户不得因此成为管理员。未实现的 Password/S4U 行为明确标为未支持，不伪造凭据或登录结果。
- 任务文件夹及任务对象的访问检查与文件 ACL 分离；任务运行时对文件的访问仍使用实际进程令牌。预置 bob 读任务、不能运行或修改的权限需要真实检查。
- 事件日志由实例状态变化产生；日志关闭时不补录。结果代码、时间、文件输出应能够交叉验证。
- 预置 InventoryCheck 使用受保护目录、无害记录操作和明确的 ACL；任务答案从初始化状态推导，不依赖写死的显示文本。

### 验收条件

| 检查 | 正向与负向验收 |
|---|---|
| 查询 | GUI 与 CLI 一致；同名任务不串数据；不存在的路径报错 |
| 注册 | PracticeReport 实际存在；重复注册未指定覆盖时不静默替换 |
| 执行 | 每次完成后日志追加；禁用任务不产生实例或文件变化 |
| 触发器 | 禁用触发器不自动触发；允许按需启动时仍可手动运行 |
| 身份 | Limited/Highest 的 labadmin SID 一致且令牌属性符合策略；bob 不会因 Highest 获得管理员权限 |
| 实例 | IgnoreNew 不创建第二个并行实例；结束实例不删除定义 |
| 权限 | bob 可查询但不可运行或修改 MaintenanceReport；文件写入也被独立拒绝 |
| 故障 | 不存在的程序不能产生成功业务输出；恢复配置后正常执行 |
| 历史 | 事件与实例、时间和结果一致；关闭日志不产生新历史 |
| 清理 | 删除 PracticeReport 后查询失败，预置任务和输出文件不受影响 |

独立调查的阅读类问题可采用答题校验，不应强迫学员使用某一种工具。操作类任务应检查底层状态及实际执行结果。以上为教学设计与预期行为，尚未进行真实 Windows 或 WinLab E2E 验证。
