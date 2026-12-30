# Lab 22：Windows 登录类型（Logon Types）

> 模块：Windows 身份验证 | 前置：Lab 13、14、20、21 | 建议时间：120–150 分钟

你在办公室登录一台计算机，然后打开另一台计算机上的共享文件夹。两台计算机都可能记录你的登录，但只有第一台显示你的桌面。第二台为什么也认为你登录了？如果你关闭共享连接，第一台的桌面会消失吗？本课从这个问题开始。

## 实验环境

以 Windows Server 2025 Desktop Experience、Windows PowerShell 5.1 为参考。SERVER01 与 WS01 位于隔离工作组网络，分别预置 LabAdmin（管理员）和 Alice（普通用户）。两机 Alice 是不同 SID 的本地账户，教学环境可预置相同的实验密码以观察工作组 SMB 身份验证。SERVER01 提供只读共享 Reports，内含无敏感信息的 report.txt。管理员可查看安全日志；Alice 不应获得额外管理员权限。预置一个以 Alice 运行的无害批处理任务及一个以专用普通账户运行的教学服务。RDP、SMB、登录审计和必要防火墙规则由实验环境预配置，不向公网开放。

下文输出均为预期教学示例，不是实机采集结果。实际事件数量、身份验证包名称和字段取值可能随系统配置变化。每个任务先记录开始时间，避免将历史事件误认为本次操作结果。若模拟器尚不支持某个原生功能，使用明确标识的教学观察器展示对应模型，不伪造命令成功结果。

## Task 1：登录并不一定意味着打开桌面

在 WS01 以 Alice 登录，打开 PowerShell：

```powershell
hostname
whoami
whoami /user
whoami /logonid
```

- `hostname`：确认命令实际在哪台计算机运行。
- `whoami`：查看当前命令的有效用户身份。
- `/user`：显示用户 SID。
- `/logonid`：显示登录 SID，不要将它直接当作日志中的十六进制 Logon ID。

切换到 SERVER01 的管理员桌面，打开「事件查看器 → Windows 日志 → 安全」，选择右侧「筛选当前日志」，输入事件 ID 4624。在 WS01 上重复一次新的交互登录，并在 WS01 的安全日志中寻找对应事件。注意：WS01 的本地登录不应凭空在 SERVER01 产生相同的本地交互登录事件。

4624 中重点查看「新登录」部分，而不是只看事件顶部的 Subject。Subject 可能是发起登录的系统组件，TargetUserName 才是本次成功登录的目标账户。

| 字段 | 含义 |
|---|---|
| TargetUserName | 新登录的账户名称 |
| TargetDomainName | 账户所属命名空间 |
| TargetUserSid | 目标安全主体 SID |
| TargetLogonId | 本机登录会话 LUID |
| LogonType | 登录类型 |
| AuthenticationPackageName | 使用的身份验证包信息 |

本地控制台密码登录通常对应类型 2（Interactive）。锁屏后重新输入密码可能产生解锁相关事件，不应将其与完整注销后重新登录混为一谈。

**任务检查：**指出登录发生在哪台机器，记录 Alice 的 SID、登录类型和 TargetLogonId，并解释为什么登录会话不等于桌面。

## Task 2：使用结构化字段调查登录

在有安全日志读取权限的管理员 PowerShell 中记录时间，再执行待观察操作：

```powershell
$start = Get-Date
```

完成登录操作后，在同一台记录事件的机器查询：

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4624,4625
    StartTime = $start
} | ForEach-Object {
    $event = $_
    $xml = [xml]$event.ToXml()
    $data = @{}
    foreach ($item in $xml.Event.EventData.Data) {
        $data[[string]$item.Name] = [string]$item.'#text'
    }
    [pscustomobject]@{
        Time = $event.TimeCreated
        EventId = $event.Id
        User = $data.TargetUserName
        Domain = $data.TargetDomainName
        Type = $data.LogonType
        LogonId = $data.TargetLogonId
        Package = $data.AuthenticationPackageName
        Source = $data.IpAddress
        Status = $data.Status
        SubStatus = $data.SubStatus
    }
} | Format-Table -AutoSize
```

- `-FilterHashtable`：在事件查询阶段按日志、编号和时间筛选。
- `LogName`：日志通道名称。
- `Id`：事件编号集合，4624 为成功登录，4625 为失败登录。
- `StartTime`：查询时间下界。
- `ToXml()`：取得事件结构化 XML，避免依赖中文或英文显示文本。
- `Format-Table -AutoSize`：调整展示列宽，不改变原始事件数据。

4625 不一定具有 TargetLogonId；空字段不能自行补成成功会话 ID。没有匹配事件时，应检查查询机器、时间、权限、有效审计策略及操作是否真的触发新登录。网络地址也可能为空或为 `-`，不能据此断言没有网络活动。

**任务检查：**分别找到一次成功与一次预置的失败登录事件，说明两者字段的区别。只进行一次受控错误密码尝试，避免触发账户锁定。

## Task 3：通过 SMB 观察 Network 登录（类型 3）

在 WS01 打开文件资源管理器，在地址栏输入 `\\SERVER01\Reports`。如果需要凭据，使用实验账户 `SERVER01\Alice`。打开 report.txt。随后在 WS01 执行：

```powershell
Get-SmbConnection | Format-Table ServerName,ShareName,UserName,Dialect
whoami /user
```

`Get-SmbConnection` 查看客户端现有 SMB 连接；`Format-Table` 后列出的名称是需要展示的对象属性。再在 SERVER01 的管理员 PowerShell 执行：

```powershell
Get-SmbSession | Format-Table SessionId,ClientComputerName,ClientUserName,NumOpens
```

`Get-SmbSession` 查看服务器端 SMB 会话。这里的 SessionId 是 SMB 会话标识，不是 LSA 登录会话 LUID，也不是远程桌面 SessionId。

在 SERVER01 查询本次操作对应的 4624，通常能观察到类型 3。WS01 的 `whoami` 仍然显示原来的本地用户 SID；SERVER01 按自己识别的账户建立服务器端安全上下文，并结合共享权限和 NTFS 权限检查访问。两个 Alice 的名字相同并不意味着 SID 相同。

网络登录通常不需要建立交互桌面。服务可以使用客户端安全上下文执行访问检查，典型网络登录不会像交互登录一样自动提供可用于任意后续网络身份验证的凭据。具体委派能力取决于协议、令牌模拟级别和配置，不能仅凭类型 3 推断。

如果没有新 4624，先检查是否复用了既有 SMB 会话。关闭实验文件及连接后，由管理员确认会话状态，再使用干净的客户端会话复测。不要断开其他用户的连接。

**任务检查：**同时展示客户端身份、服务器端 SMB 会话和服务器端登录事件，并说明三个标识为什么不能互换。

## Task 4：远程桌面与网络登录的区别

在 WS01 打开「远程桌面连接」（`mstsc.exe`），输入 SERVER01，使用被允许远程桌面登录的教学账户。若 Alice 没有该权利，由管理员按实验预置配置授权，不要通过加入 Administrators 来替代。

在远程桌面内运行：

```powershell
hostname
whoami
query user
```

- `mstsc.exe`：启动远程桌面客户端。
- `query user`：显示本机可查询的用户会话、会话 ID 和状态；查询其他用户可能需要权限。

在 SERVER01 安全日志寻找 RemoteInteractive（类型 10）。启用网络级别身份验证时，连接过程可能还产生类型 3 等事件。不能把所有 RDP 相关事件都归类为类型 10，也不能仅凭类型 3 判定存在 RDP 桌面。

关闭远程桌面窗口通常只是断开连接。通过控制台观察会话状态，再重新连接；最后使用「开始 → 用户菜单 → 注销」结束自己的教学会话。断开、重连、注销是不同操作，重连可能复用已有会话。

**任务检查：**比较 SMB 和 RDP 是否产生桌面、服务器端登录类型以及断开连接后的会话状态。

## Task 5：没有人坐在电脑前，程序如何运行？

打开「任务计划程序 → 任务计划程序库 → WinLab」，查看预置 BatchReport 的「常规」选项卡。观察运行账户，以及「不管用户是否登录都要运行」设置。任务采用 Password 登录方式，仅向教学目录写入一条时间记录。

```powershell
Get-ScheduledTask -TaskPath '\WinLab\' -TaskName 'BatchReport' |
    Select-Object -ExpandProperty Principal
Start-ScheduledTask -TaskPath '\WinLab\' -TaskName 'BatchReport'
Get-ScheduledTaskInfo -TaskPath '\WinLab\' -TaskName 'BatchReport'
```

- `-TaskPath`：任务所在文件夹，包含首尾反斜杠。
- `-TaskName`：任务名称。
- `-ExpandProperty Principal`：展开运行主体配置。
- `Start-ScheduledTask`：请求运行已存在的任务，不保证任务已经完成。
- `Get-ScheduledTaskInfo`：查询上次运行时间和结果等信息。

Password 类型的后台任务通常使用 Batch（类型 4）登录。使用现有交互令牌的任务则可能复用登录上下文；不能将所有计划任务都归为类型 4。S4U 任务也有自己的凭据与网络访问限制。

再打开「服务」，找到预置 WinLabReport 服务，在「属性 → 登录」查看账户。在管理员终端运行：

```powershell
Get-CimInstance Win32_Service -Filter "Name='WinLabReport'" |
    Select-Object Name,StartName,State,ProcessId
Start-Service -Name WinLabReport
```

- `-Filter`：WMI 查询条件，限制返回的服务。
- `StartName`：配置的服务运行账户，不是当前调查者的身份。
- `Start-Service -Name`：请求 SCM 启动指定服务。

使用专用账户启动的服务通常涉及 Service（类型 5）登录；系统内置账户、共享进程及已有登录上下文可能表现不同。不要修改真实系统服务的账户或启动配置。

**任务检查：**对比任务与服务的运行身份、实际运行结果、日志类型和是否需要用户桌面。解释为什么类型 4 或 5 不代表管理员权限。

## Task 6：密码正确，为什么仍然无法登录？

打开「本地安全策略 → 本地策略 → 用户权限分配」。观察以下策略，不要修改 LabAdmin 或系统账户的权限。

| 登录场景 | 对应允许权利 | 对应拒绝权利 |
|---|---|---|
| 本地交互 | SeInteractiveLogonRight | SeDenyInteractiveLogonRight |
| 网络 | SeNetworkLogonRight | SeDenyNetworkLogonRight |
| 批处理 | SeBatchLogonRight | SeDenyBatchLogonRight |
| 服务 | SeServiceLogonRight | SeDenyServiceLogonRight |
| 远程桌面 | SeRemoteInteractiveLogonRight | SeDenyRemoteInteractiveLogonRight |

这些是账户登录权利，不是 `whoami /priv` 中可启用的令牌特权。拒绝登录权利优先于对应的允许登录权利，组成员关系也可能影响结果。

由管理员对专用实验账户 BatchStudent 设置「拒绝作为批处理作业登录」，保持其密码和允许权利不变。运行预置任务，观察任务结果与安全日志；再恢复拒绝策略并重新运行。保留原始配置，禁止影响其他账户。

```powershell
secedit /export /cfg C:\WinLab\rights.inf /areas USER_RIGHTS
Select-String -Path C:\WinLab\rights.inf -Pattern 'SeBatchLogonRight','SeDenyBatchLogonRight'
```

- `/export`：导出安全配置。
- `/cfg`：指定输出文件。
- `/areas USER_RIGHTS`：限定用户权限分配区域。
- `-Path`：读取的文件路径。
- `-Pattern`：需要匹配的策略名称。

导出文件中的 SID 可能带星号前缀。它是策略配置证据，不是对某个进程令牌的实时检查。4625 中 `0xC000015B` 表示请求的登录类型未获授予；错误密码常见状态组合与此不同，需结合 Status 和 SubStatus 判断。

**任务检查：**证明密码不变时登录权利也能改变结果，并恢复实验策略。

## Task 7：NewCredentials（类型 9）与普通 runas

在 WS01 观察普通 `runas` 与 `/netonly` 的差别。仅使用预置的教学账户和共享，不访问其他系统。

```cmd
runas /user:WS01\Alice cmd.exe
runas /netonly /user:SERVER01\Alice cmd.exe
```

- `/user`：指定账户命名空间和名称。
- `/netonly`：保留调用者的本地安全身份，为适用的出站网络身份验证提供另一个凭据上下文。
- `cmd.exe`：要启动的程序。

在两个新窗口分别运行 `whoami /user`、`whoami /logonid`，然后在第二个窗口访问教学共享 `dir \\SERVER01\Reports`。为避免既有连接干扰，使用预置干净会话。

普通 runas 通常在本地验证目标账户并创建相应进程；`/netonly` 对应 NewCredentials 登录语义，本地用户 SID 保持调用者身份。输入的网络凭据通常不会在进程创建时由目标服务器验证，真正访问网络资源时才可能失败。因此窗口打开不能证明远程密码正确。WS01 的类型 9 与 SERVER01 后续的类型 3 是不同机器上的不同事件。

本地令牌权限不会因指定远程管理员名称而提升。出站凭据也不是所有协议和应用都会使用；不能据此保证任意远程访问成功。

**任务检查：**记录两种窗口的本地 SID 和登录事件，并解释本地身份与出站凭据为什么可以不同。

## Task 8：其余登录类型与凭据边界

| 编号 | 名称 | 典型含义 |
|---|---|---|
| 0 | System | 系统相关登录 |
| 2 | Interactive | 本地交互登录 |
| 3 | Network | 网络访问登录 |
| 4 | Batch | 批处理登录 |
| 5 | Service | 服务登录 |
| 7 | Unlock | 解锁工作站 |
| 8 | NetworkCleartext | 身份验证包收到未散列形式的凭据 |
| 9 | NewCredentials | 本地身份与出站凭据上下文分离 |
| 10 | RemoteInteractive | 远程交互登录 |
| 11 | CachedInteractive | 使用缓存域登录信息进行交互登录 |
| 12 | CachedRemoteInteractive | 缓存远程交互相关类型 |
| 13 | CachedUnlock | 缓存解锁相关类型 |

类型 8 不代表密码必然以明文经过网络。例如应用层可使用 TLS 保护传输，而身份验证包仍收到未散列的密码。类型 11 不是普通工作组 SAM 登录；它涉及域成员机在适用条件下使用缓存登录信息。类型 12、13 不应在本实验中强行制造，留到域环境模块核实。

使用教学观察器比较同一账户的交互、网络、批处理、服务和 NewCredentials 上下文。观察 User SID、AuthenticationId、TokenType、ImpersonationLevel（仅适用于模拟令牌）、SessionId、组属性与出站凭据可用性。不要将登录类型直接等同于令牌类型：一次登录会话可关联多个令牌，网络服务也可能产生或使用不同形式的令牌。日志编号不是权限等级，也不能单独证明 LSASS 中存在某种可提取凭据。

**任务检查：**解释类型 8 与网络明文传输的区别，以及为什么类型 9 不能证明远程凭据有效。

## Task 9：独立调查——同一个名字的四次登录

实验管理员提供四次已知操作的时间窗口：本地控制台登录、SMB 读取、后台任务、远程桌面登录。学员不查看预设答案，使用两台机器的安全日志及实际会话信息完成调查。

报告字段：记录机器、时间、事件 ID、目标账户、SID、LogonType、TargetLogonId、身份验证包、源地址（如有）、支持判断的其他证据。对于缺失字段写「未记录」而非猜测。分别说明哪次操作创建了交互桌面，哪次只是服务器端网络上下文，哪次无需用户在场。说明不能从这些证据直接推断的事项，例如具体密码、任意远程访问能力和管理员权限。

验收以证据关联为准，不要求固定事件条数。若出现额外类型 3 或系统事件，解释它们为何不能单独作为 RDP 或任务运行的证据。

## Task 10：恢复环境与总结

注销自己的远程桌面会话，关闭教学共享连接，停止专用教学服务，恢复 BatchStudent 的登录权利和任务初始状态。不要清除安全日志。检查实验管理员仍可登录，教学共享与正常任务仍可用。

思考：为什么同一 SID 可以对应多个登录会话？为什么一次登录失败不能直接说明密码错误？为什么 `whoami` 无法告诉你所有出站凭据？下一课将专门研究登录会话 LUID、引用生命周期和令牌之间的关系。

---

## 开发者附录（不属于学员正文）

### 模拟能力与数据边界

以 Machine/LabWorld 的统一状态为准。账户数据库、登录会话、令牌、终端会话、SMB 会话分别建模，标识符不得混用。每次登录请求记录目标机器、账户命名空间、登录类型、身份验证包、请求来源、策略检查结果；成功时按实际语义创建或复用登录会话及令牌。失败时不生成虚假的成功上下文。密码仅使用隔离实验数据，日志与观察器不展示真实密码或凭据材料。

登录权利应根据用户及有效组关系计算，对应拒绝权利优先。NewCredentials 单独维护出站身份验证上下文，不改变本地用户 SID；目标验证延迟至适用的网络请求。服务和任务通过各自运行机制产生真实模拟状态，不能因用户输入某条命令直接插入预设事件。事件查询应支持 XML 字段、时间、ID 和机器范围。教学观察器必须明确区分原生 Windows 界面与模拟专用界面。

### 验收条件

1. WS01 本地登录生成 WS01 的成功交互事件，不污染 SERVER01 日志。
2. 两机同名本地账户 SID 不同。
3. SMB 访问产生服务器端网络安全上下文，不创建桌面。
4. 已有 SMB 会话复用不强制生成新的 4624。
5. RDP 登录建立适用远程交互会话，断开与注销状态不同。
6. Password 后台任务按批处理权利检查，运行结果来自实际模拟任务。
7. 使用现有交互令牌的任务不强制生成类型 4。
8. 专用服务账户启动按服务登录权利检查。
9. 拒绝批处理权利优先于允许权利，正确密码也不能绕过。
10. 恢复策略后新的合法登录可以成功，旧日志保持不变。
11. 失败登录不创建成功令牌，状态与失败原因一致。
12. 普通 runas 与 NewCredentials 的本地身份行为不同。
13. NewCredentials 进程创建不等于远程凭据已验证。
14. NewCredentials 不增加本地管理员权限。
15. 登录会话 LUID、终端 SessionId、SMB SessionId 分别维护。
16. 事件筛选按机器、时间和编号返回实际状态产生的记录。
17. 不支持的命令或登录类型明确提示能力缺失，不伪造成功。
18. 恢复实验后正常登录、共享和任务仍然可用，审计记录保留。

### 实现阶段核对资料

Microsoft Learn：4624、4625 安全审计事件；SECURITY_LOGON_TYPE 枚举；LogonUserW；账户登录权利；runas；TASK_LOGON_TYPE。本文尚未进行 Windows 实机或 WinLab E2E 验证，特别需要核实 RDP/NLA 事件组合、任务登录方式、SMB 会话复用和 NewCredentials 的具体事件字段。
