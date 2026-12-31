# Lab 21：LSA 与 LSASS

**模块：Windows 身份验证 | 建议时长：100–120 分钟**
> 验收说明：各 task 以实际操作证据（查询、访问结果、事件、状态改变）验收；文中练习/思考及完成条件中的解释部分为自查，不提交报告、不计验收。

你在登录界面输入密码，随后进入桌面。打开命令提示符执行 `whoami`，程序便知道你是谁。但命令提示符并没有再次询问密码。为什么？

上一课介绍的 SAM 保存本地账户信息，却不是所有程序直接查询密码的接口。本课沿着一次正常登录的路径，观察身份验证、登录会话与访问令牌之间的关系。

## 实验环境

- WS01：Windows 11 Pro，工作组成员，64 位 Windows PowerShell 5.1。
- labadmin：本地管理员；alice、bob：已启用的普通本地账户，具有本地交互登录权限，密码见实验凭据面板。
- Secondary Logon 服务可用；实验使用独立模拟环境，不涉及生产账户。
- 教学观察器 LSA Inspector（`lsa-inspector`）是 WinLab 模拟工具，并非 Windows 自带程序。正文标明使用它的步骤；原生命令与观察器结果不得混淆。
- 下文输出为示意，PID、登录 ID、时间和包列表随系统变化。没有要求读取 LSASS 内存、导出凭据或关闭系统保护。

## Task 1：找到负责本地安全的进程

打开「任务管理器 → 详细信息」，找到 `lsass.exe`。右键列表标题，选择列，添加 PID、用户名等可用列。观察它与自己启动的 `powershell.exe` 有什么区别。

在 PowerShell 中执行：

```powershell
Get-Process -Name lsass | Select-Object Id,ProcessName,SessionId
Get-Process -Id $PID | Select-Object Id,ProcessName,SessionId
```

参数说明：

- `-Name`：按照进程名称筛选，不需要 `.exe` 后缀。
- `-Id`：按照进程 ID 筛选。
- `$PID`：当前 PowerShell 进程的 ID。
- `Select-Object`：选择需要观察的属性，不改变进程本身。

示意输出：

```text
 Id ProcessName SessionId
 -- ----------- ---------
768 lsass               0
4120 powershell          1
```

SessionId 是终端服务会话编号，不是登录会话 LUID。Session 0 通常承载系统服务，交互桌面通常位于其他会话。不要从编号直接推断账户身份或权限。

再查询进程映像路径：

```powershell
Get-CimInstance -ClassName Win32_Process -Filter "Name='lsass.exe'" |
    Select-Object Name,ProcessId,ExecutablePath
```

`-ClassName` 指定 CIM 类；`-Filter` 在提供程序侧筛选实例。受进程保护及查询者权限影响，ExecutablePath 可能为空。空值不代表文件不存在。

LSA（Local Security Authority，本地安全机构）是 Windows 本地安全体系中的逻辑机构；LSASS（Local Security Authority Subsystem Service）是承载相关用户态安全功能的系统进程。二者不是两套独立的身份验证服务。LSA 的工作还依赖内核安全机制、账户数据库以及相关组件。

**完成条件：** 找到真实进程记录，区分 PID、SessionId 和进程名称；说明 LSA 与 LSASS 的关系。不要结束 LSASS 进程。

## Task 2：本地安全策略由谁管理

打开「本地安全策略」（`secpol.msc`，也可用 `lsa-inspector` 对照有效用户权利），进入「本地策略 → 用户权限分配」。找到「允许本地登录」「拒绝本地登录」「作为服务登录」。只观察，不修改。

这些策略不是文件 DACL。它们描述账户或组是否具有特定登录权利，以及某些系统级特权的分配。拥有正确密码不等于能够采用任意登录方式。

在提升后的 PowerShell 中导出用户权限分配：

```powershell
New-Item -ItemType Directory -Path C:\WinLab-LSA -Force
secedit.exe /export /cfg C:\WinLab-LSA\rights.inf /areas USER_RIGHTS
Select-String -Path C:\WinLab-LSA\rights.inf -Pattern '^SeInteractiveLogonRight','^SeDenyInteractiveLogonRight','^SeServiceLogonRight'
```

- `/export`：导出安全配置。
- `/cfg`：指定输出配置文件。
- `/areas USER_RIGHTS`：仅导出用户权限分配区域。
- `-Pattern`：正则表达式；`^` 匹配行首。

示意：`SeInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-545`。星号是该配置格式中 SID 的表示方式，不是 SID 本身的一部分。544 是内置 Administrators 组的 RID，545 是 Users 组的 RID。实际配置可能不同。

将结果与 `whoami /priv` 对照。后者显示当前令牌中的特权，不是整个系统的用户权限分配，也不列出所有登录权利。拒绝某种登录方式与拒绝读取某个文件是不同阶段的决策。

**完成条件：** 从策略中找到三种登录权利，并解释为什么不能用 `whoami /priv` 判断所有账户是否允许本地登录。

## Task 3：从登录界面到访问令牌

一次典型的密码交互登录可以概括为：

1. 登录界面的凭据提供程序收集并序列化凭据。
2. Winlogon 等登录组件将登录请求交给 LSA。
3. LSA 调用适用的身份验证包，验证账户凭据及相关账户限制。
4. 成功时建立或关联登录会话，形成用于构建令牌的身份和授权信息。
5. 系统生成访问令牌，登录组件使用适当的令牌启动用户环境。
6. 后续程序使用令牌访问对象，通常不需要再次输入登录密码。

这是逻辑路径，不是所有 Windows 登录方式的固定调用栈。域登录、缓存登录、智能卡以及 Windows Hello 等方式具有不同路径。

使用当前普通 PowerShell：

```powershell
whoami /user
whoami /groups
whoami /logonid
```

- `/user`：显示当前安全上下文的用户 SID。
- `/groups`：显示令牌组及其属性。
- `/logonid`：显示当前登录 SID，通常为 `S-1-5-5-X-Y`，不要把它当成十六进制 AuthenticationId 的直接文本输出。

打开 `lsa-inspector`，查看当前令牌的 `TokenUser`、`TokenGroups`、`TokenStatistics.AuthenticationId` 和 `TokenType`。AuthenticationId 是关联登录会话的 LUID，在本机当前启动周期内解释；不是账户 SID，也不是跨机器全局标识。

**思考（自查，不计验收）：** alice 的密码被重置后，已经运行的记事本为什么不会立即失去用户 SID？因为令牌记录的是已经建立的安全上下文，而不是每次访问文件时重新验证密码。

**完成条件：** 正确关联当前进程、令牌和登录会话，区分用户 SID、登录 SID 与 AuthenticationId。

## Task 4：身份验证包与安全支持提供程序

身份验证包（Authentication Package）是 LSA 用于处理登录请求的组件。安全支持提供程序（Security Support Provider，SSP）通过 SSPI 为应用提供安全上下文建立、身份验证等服务。一些组件同时实现两类接口，因此不能简单按 DLL 名称将它们划分为互不相交的集合。

在提升后的 PowerShell 中只读查询配置：

```powershell
Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' |
    Select-Object 'Authentication Packages','Security Packages','Notification Packages'
```

- `-LiteralPath`：按字面路径访问注册表项。
- `Select-Object`：选择三个属性；含空格的属性名称需要引号。

这些配置项是不同类别的配置入口，不是完整的运行时包清单。Windows 内置组件也可能通过其他机制加载；属性为空不证明系统没有相应功能。Notification Packages 属于通知机制，不能直接等同于身份验证包。

| 名称 | 本课需要理解的作用 |
|---|---|
| MSV1_0 | 处理相关本地账户及 NTLM 身份验证场景 |
| Kerberos | 支持 Kerberos 身份验证及相关安全上下文 |
| Negotiate | 根据条件协商适用的安全机制，例如 Kerberos 或 NTLM |
| Schannel | 为 TLS 等场景提供安全支持 |
| Credential Provider | 登录界面收集、序列化凭据的组件，不等于验证密码的身份验证包 |

`lsa-inspector` 分别显示配置记录与模拟运行时注册包，标明每项数据来源。不要修改上述注册表配置。

**完成条件：** 能够解释为什么应用使用 Negotiate 并不能直接证明最终使用了 Kerberos，以及为什么注册表列表不能证明所有包均已加载。

## Task 5：理解 LsaLogonUser 的边界

Windows 提供 `LsaLogonUser` API，使适当的调用者向 LSA 提交身份验证信息并请求建立登录安全上下文。本课不要求编写 C 程序，而是在教学观察器中观察其逻辑输入输出。

| 参数或输出 | 含义 |
|---|---|
| LsaHandle | 与 LSA 的连接句柄 |
| OriginName | 调用者提供的登录来源名称 |
| LogonType | 请求的登录类型 |
| AuthenticationPackage | 目标身份验证包的标识 |
| AuthenticationInformation | 与该包匹配的身份验证数据 |
| LocalGroups | 在适用授权条件下提供的附加组信息 |
| LogonId | 返回的登录会话标识 |
| Token | 成功时返回的令牌句柄 |
| SubStatus | 补充失败原因等状态信息 |

`LsaConnectUntrusted` 可以建立非受信任连接；`LsaRegisterLogonProcess` 用于受信任登录进程注册，需要相应权限（SeTcbPrivilege）。调用 LSA 不意味着自动取得该特权，也不意味着可以任意指定用户 SID、组或令牌类型。具体限制取决于登录类型、包及调用方式。

`LsaLogonUser` 不负责直接创建桌面或启动应用程序。取得令牌与使用令牌创建进程是两个操作；后者还需要满足相应 API 的令牌类型、访问权和调用者权限要求。

在 `lsa-inspector` 中选择 alice、Interactive 和实验提供的正确凭据，观察验证、账户限制、会话和令牌输出。再使用错误密码，观察失败状态，不应产生成功登录的可用令牌。观察器不得显示明文密码或凭据派生值。

**完成条件：** 分别解释身份验证成功、返回令牌、启动进程三件事；比较成功与失败请求的输出。

## Task 6：用 runas 建立另一个安全上下文

在 labadmin 的普通命令提示符中执行：

```cmd
runas /user:WS01\alice "cmd.exe"
```

- `/user:`：指定目标账户的命名空间和名称。
- `"cmd.exe"`：身份验证成功后请求启动的程序。
- 密码在提示时输入，不写在命令行中。

在新窗口执行 `whoami /user`、`whoami /logonid`，并与原窗口对照。`lsa-inspector` 应能显示新进程的令牌与登录会话。普通 runas 不是 UAC 提升命令，也不会让普通用户自动成为管理员。

接着尝试一次错误密码（避免触发账户锁定阈值），观察没有新的目标命令窗口。若正确密码也失败，检查账户是否启用、Secondary Logon 服务状态和登录权利，不要立即认定是密码错误。

```powershell
Get-Service -Name seclogon
Get-LocalUser -Name alice | Select-Object Name,Enabled,SID
```

`Get-Service -Name` 使用服务内部名称；`Get-LocalUser -Name` 查询指定本地账户。服务采用按需启动时，操作前显示 Stopped 并不一定是异常。

**完成条件：** 使用 alice 成功建立独立安全上下文，并验证原窗口仍保持原身份；失败尝试不得产生成功登录令牌。

## Task 7：用安全日志核对身份验证结果

在提升后的管理员 PowerShell 中执行：

```powershell
$start = (Get-Date).AddMinutes(-15)
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625;StartTime=$start} |
    Select-Object TimeCreated,Id,RecordId
```

- `-FilterHashtable`：在事件查询阶段指定筛选条件。
- `LogName`：日志名称；`Id`：事件编号集合；`StartTime`：起始时间。
- `RecordId`：日志中的记录编号，不是登录会话 ID。

4624 表示成功登录，4625 表示失败登录。需要启用适用的成功或失败登录审计，并具有安全日志读取权限。没有查到事件时，应先检查审计配置与时间范围。

打开「事件查看器 → Windows 日志 → 安全」，选中对应记录，查看「详细信息 → XML 视图」。也可以读取结构化字段：

```powershell
$events = Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625;StartTime=$start}
foreach ($event in $events) {
    $xml = [xml]$event.ToXml()
    $fields = @{}
    foreach ($field in $xml.Event.EventData.Data) {
        $fields[[string]$field.Name] = [string]$field.'#text'
    }
    if ($fields['TargetUserName'] -eq 'alice') {
        [pscustomobject]@{
            Time = $event.TimeCreated
            Id = $event.Id
            User = $fields['TargetUserName']
            LogonType = $fields['LogonType']
            Package = $fields['AuthenticationPackageName']
            LogonId = $fields['TargetLogonId']
            Status = $fields['Status']
            SubStatus = $fields['SubStatus']
        }
    }
}
```

不同事件的字段不完全相同，空值应保留为空。TargetLogonId 在成功登录事件中可用于关联目标登录会话；失败事件不应被解释为已经创建成功会话。AuthenticationPackageName 是事件记录的包名称，Negotiate 等名称本身不足以证明最终协议。Status 与 SubStatus 应结合具体事件解释，不能仅凭一个错误码推断所有失败原因。

**完成条件：** 找到与实验时间和账户相符的记录，解释登录类型、包名称及登录 ID 的意义；若审计未启用，记录原因并由实验环境恢复适当配置后重试。

## Task 8：为什么 LSASS 需要保护

LSASS 承载敏感安全功能，可能处理或持有与身份验证相关的敏感材料。具体内容取决于登录方式、系统版本和安全配置，并非每个账户的明文密码都保存在其中。

认识两种不同的保护：LSA Protection 使用受保护进程机制限制不符合要求的进程访问与代码加载；Credential Guard 利用基于虚拟化的安全机制隔离特定凭据材料。二者不是同一个开关，也不意味着所有凭据都受到完全相同的保护。

打开 `msinfo32`（系统信息），查看系统摘要中基于虚拟化的安全性相关项目。若项目不存在或未运行，应如实记录，不要改变保护配置。可在支持的系统中查询：

```powershell
Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard |
    Select-Object VirtualizationBasedSecurityStatus,SecurityServicesConfigured,SecurityServicesRunning
```

`-Namespace` 指定 CIM 命名空间。Configured 与 Running 分别描述配置和实际运行状态；数组中的数值需要按照对应系统版本的定义解释。查询失败也不等于保护已关闭。

调查时应区分配置证据、运行状态和实际访问结果。仅凭进程名、注册表值或管理员身份，不能断定某种保护已生效或可被绕过。

**完成条件：** 说明 LSA Protection 与 Credential Guard 的区别，并记录当前环境能提供的证据及其局限。

## Task 9：独立调查与结课

三条记录：alice 成功通过 runas 建立新上下文；bob 由学员做一次受控失败登录（错误密码 runas，产生 4625）；labadmin 原窗口继续运行。需要完成以下调查：

1. 确认本机账户命名空间和三个账户的状态。
2. 找到 LSASS 的进程记录，记录 PID 与终端服务会话编号。
3. 从 alice 的窗口记录用户 SID、登录 SID；从 `lsa-inspector` 记录 AuthenticationId。
4. 从安全日志中找出与实验相关的成功、失败事件，说明关联依据。
5. 解释为什么失败登录不应产生成功登录令牌，以及原窗口为何没有改变身份。
6. 写出当前系统保护状态的证据，标记无法确认的项目。

调查结论为自查，不提交报告；验收以账户/进程查询、alice 成功与 bob 失败事件、rights.inf 删除为准。关闭 runas 启动的教学窗口；不要清空安全日志或修改系统保护。

## 开发者附录（不向学员展示）

### 模型要求

使用统一 Machine/LabWorld 状态。SAM 是本地账户数据源，LSA 是登录与安全策略协调层；进程、令牌、登录会话和事件日志共享真实模拟状态。GUI、命令和观察器均读取相同模型。禁止为固定命令硬编码成功输出。

- 登录请求包含账户命名空间、包、登录类型和受控凭据输入；凭据不得进入事件、调试输出或教学检查结果。
- 账户状态、凭据验证、登录权利和拒绝权利分别建模；拒绝登录权利优先于相应允许权利。
- 登录会话使用本机唯一 LUID；令牌记录 AuthenticationId、用户 SID、组及属性、类型等；终端服务 SessionId 独立。
- 成功登录创建或关联适用会话及令牌；失败请求不得创建可用成功令牌。进程启动是独立操作，可单独失败。
- 配置包列表与运行时包注册分开；Negotiate 的协商结果不能仅由显示名称推断。
- 审计事件由真实登录行为产生，遵守有效审计策略；事件字段按类型区分，不能为失败事件伪造成功会话。
- 观察器只显示教学元数据，不提供内存读取、凭据导出或保护绕过功能。未模拟的保护能力标为未实现，不伪装为真实 Windows 保护。

### 验收条件

| 编号 | 验收行为 |
|---|---|
| 1 | GUI 与 Get-Process 返回同一 LSASS 进程记录 |
| 2 | PID、SessionId、AuthenticationId 独立，不能互相替代 |
| 3 | 用户权限分配 GUI 与 secedit 导出一致 |
| 4 | 正确密码但拒绝登录权利生效时，登录失败 |
| 5 | 错误密码不产生成功令牌或目标进程 |
| 6 | 成功 runas 的用户 SID 与目标 SAM 账户一致 |
| 7 | 原进程令牌在 runas 后保持不变 |
| 8 | 同账户不同登录会话具有不同适用 AuthenticationId |
| 9 | 登录 SID 与会话关联，不能误用为账户 SID |
| 10 | 成功身份验证与进程启动失败可分别表示 |
| 11 | 非受信任调用不能任意添加特权组 |
| 12 | 配置包列表不冒充运行时完整清单 |
| 13 | 成功审计关闭时不生成对应成功审计事件 |
| 14 | 失败审计开启时生成适用失败事件，不伪造成功 LogonId |
| 15 | Get-WinEvent 与事件查看器读取相同事件数据 |
| 16 | 密码及派生凭据不进入观察器、事件和验收输出 |
| 17 | 未实现的保护状态明确标识，不能宣称已实际运行 |

### 参考与验证边界

建议实现阶段核对 Microsoft Learn 的 LsaLogonUser、LsaConnectUntrusted、LsaRegisterLogonProcess、Authentication Packages、SSPI、事件 4624/4625、LSA Protection 和 Credential Guard 文档。本教案依据 Windows 通用行为设计，未在 Windows Server 2025 实机或 WinLab E2E 中执行；尤其需核实具体 runas 登录事件、包名称、审计策略及系统保护状态查询。教学观察器为新增能力建议，不是现有功能承诺。

下一课：Lab 22 Windows 登录类型。
