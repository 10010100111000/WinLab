# Lab 29：RDP 远程桌面

预计时间：120–150 分钟。前置知识：Lab 06、13、14、22、23、25。

## 实验环境

WS01（Windows 11 Pro，192.168.50.20）作为客户端；SERVER01（Windows Server 2025 Desktop Experience，192.168.50.10）作为服务端。两机处于隔离工作组网络，名称解析已配置。使用 Windows PowerShell 5.1。服务端 LabAdmin 是教学管理员，Alice 和 Bob 是普通本地账户，密码由实验面板提供，不在命令行中输入明文密码。Alice 初始属于 Remote Desktop Users，Bob 不属于；服务端允许 RDP、要求 NLA，防火墙仅允许教学网络。保留独立管理控制台，避免修改策略后无法恢复。所有输出均为教学示例，不是实测记录。

## Task 1：从客户端建立第一次远程桌面连接

在 WS01 打开命令提示符，执行 `hostname` 和 `whoami`，记录本机名称和账户。按 Win+R，输入 `mstsc`，打开“远程桌面连接”。在“计算机”中输入 SERVER01，选择“显示选项”，填写 `SERVER01\Alice`，连接并在凭据界面输入实验密码。不要将密码保存到客户端。实验应提供受信任的服务端证书；如果出现证书警告，核对实验面板给出的证书指纹和目标身份，不要习惯性忽略警告。

进入远程桌面后，再执行：

```cmd
hostname
whoami
whoami /user
```

示例：

```text
SERVER01
server01\alice
USER INFORMATION
User Name       SID
server01\alice  S-1-5-21-...-1002
```

这里的 SID 是服务端本地账户的 SID。远程桌面窗口显示在 WS01，但窗口中的命令在 SERVER01 执行。关闭窗口与关闭服务端计算机也不是同一件事。

返回客户端，在本地命令提示符再次执行 `whoami`。两个窗口的输出为什么不同？记录客户端身份、服务端身份、执行命令的计算机三个字段。以后调查远程管理活动时，首先明确命令在哪里执行，不要仅根据眼前的桌面判断。

命令形式：`mstsc /v:SERVER01`。`/v` 指定目标服务器，可附带端口；`/f` 请求全屏。普通远程连接不需要 `/admin`，该参数也不会授予管理员权限。

验收：分别从两台计算机取得主机名和当前用户，正确指出远程进程运行的位置。

## Task 2：找到 RDP 服务与网络监听端点

在 SERVER01 管理控制台打开“服务器管理器 → 本地服务器”，查看“远程桌面”状态；也可通过“系统属性 → 远程”查看远程连接设置。打开“服务”（services.msc），定位“远程桌面服务”（TermService）。不要停止服务。

```powershell
Get-Service -Name TermService
Get-CimInstance Win32_Service -Filter "Name='TermService'" |
    Select-Object Name,State,StartMode,ProcessId,StartName
Get-NetTCPConnection -State Listen -LocalPort 3389 |
    Select-Object LocalAddress,LocalPort,State,OwningProcess
```

- `-Name` 指定服务内部名称，而非本地化显示名称。
- `-Filter` 使用 WQL 条件筛选管理对象。
- `-State Listen` 仅查询 TCP 监听端点；`-LocalPort` 筛选本地端口。
- `OwningProcess` 是端点所属 PID，可与服务的 ProcessId 交叉调查，但一个宿主进程可能承载多个服务。

在 WS01 执行：

```powershell
Test-NetConnection SERVER01 -Port 3389
```

观察 `RemoteAddress`、`SourceAddress`、`InterfaceAlias` 和 `TcpTestSucceeded`。最后一项为 True 表示 TCP 连接测试成功，不证明账户可登录，也不证明 RDP 协议协商成功。

RDP 通常使用 TCP 3389，也可协商 UDP 传输。端口可以改变，UDP 不可用也不一定阻止 TCP 远程桌面。检查防火墙时打开“高级安全 Windows Defender 防火墙 → 入站规则”，查看远程桌面相关规则的启用状态、配置文件、协议和远程地址范围。不要关闭整个防火墙。

验收：将服务状态、监听端点、客户端 TCP 测试分别记录为三类证据。

## Task 3：理解 NLA 与 CredSSP

远程桌面并非单纯传输屏幕截图。它建立受保护的通信通道，处理身份验证、会话建立以及图形、输入和其他虚拟通道的数据。

本实验采用 NLA（网络级别身份验证）。简化流程：TCP 连接 → RDP 安全协商及 TLS → CredSSP 身份验证 → 服务端登录授权及会话建立或重连 → 桌面交互。实际消息可能交织，不应将该图理解为逐包记录。

CredSSP 是凭据安全支持提供程序，结合 TLS 和 SPNEGO 等机制，支持向经过身份验证的目标提供远程登录所需凭据。域环境中可以使用 Kerberos，工作组实验通常使用 NTLM；不能仅凭使用了 RDP 或 NLA 就断定具体认证包。NLA 将认证提前，不代表登录授权被取消，也不保证目标主机可信。

在 SERVER01 查看“系统属性 → 远程”中的网络级别身份验证选项。使用管理 PowerShell 查询配置：

```powershell
Get-CimInstance -Namespace root/cimv2/TerminalServices `
    -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'" |
    Select-Object TerminalName,UserAuthenticationRequired,SecurityLayer
```

`-Namespace` 指定 WMI 命名空间；`-ClassName` 指定类；`UserAuthenticationRequired` 为 1 表示要求 NLA。SecurityLayer 是配置值，不是当前连接实际协商结果。该查询需要相应权限及提供程序支持。

分别使用正确密码和一次错误密码尝试登录 Alice，记录失败出现的阶段。不要反复试错触发锁定。随后使用正确凭据恢复。保持 NLA 启用。

思考：如果服务器的证书不可信，即使 NLA 已启用，是否应该直接提供凭据？为什么？

验收：解释 NLA、CredSSP、TLS 与登录授权各自解决的问题。

## Task 4：远程桌面用户组不等于登录权利

使用 LabAdmin 打开“计算机管理 → 系统工具 → 本地用户和组 → 组”，查看 Remote Desktop Users（远程桌面用户）。不同语言系统的组显示名称可能不同；内置组 SID S-1-5-32-555 保持一致。

```powershell
Get-LocalGroup -SID 'S-1-5-32-555'
Get-LocalGroupMember -SID 'S-1-5-32-555'
```

使用 Bob 的正确凭据尝试远程登录。预期失败，因为初始策略没有给 Bob 远程交互登录权利。通过图形界面将 Bob 加入远程桌面用户组，或由管理员执行：

```powershell
Add-LocalGroupMember -SID 'S-1-5-32-555' -Member 'SERVER01\Bob'
```

重新建立连接，验证 Bob 能登录且仍是普通用户。使用 `whoami /groups` 查看组 SID；远程桌面用户组成员身份并不赋予管理员权限。

打开“本地安全策略 → 本地策略 → 用户权限分配”，找到“允许通过远程桌面服务登录”（SeRemoteInteractiveLogonRight）和“拒绝通过远程桌面服务登录”（SeDenyRemoteInteractiveLogonRight）。观察允许列表中通常包含 Administrators 和 Remote Desktop Users；实际结果以实验有效策略为准。

将 Bob 单独加入拒绝列表（不要修改管理员或整个 Users 组），注销 Bob 的已有会话后重新测试。即使 Bob 仍属于允许组，拒绝登录权利也优先。测试后删除新增的拒绝项。

```powershell
secedit /export /cfg "$env:TEMP\winlab-rights.inf" /areas USER_RIGHTS
Select-String -Path "$env:TEMP\winlab-rights.inf" `
    -Pattern '^Se(RemoteInteractive|DenyRemoteInteractive)LogonRight\s*='
```

`/export` 导出安全配置；`/cfg` 指定文件；`/areas USER_RIGHTS` 限定用户权利。输出可能包含 SID，不应将其误认为令牌中的 Privileges。登录权利控制能否以指定方式登录；特权控制已建立安全上下文中的特定系统操作。

验收：记录 Bob 未入组、入组、被显式拒绝、移除拒绝四次结果。每次使用新登录，不依赖已有会话。

## Task 5：观察远程交互登录与访问令牌

在 Alice 的远程桌面中执行：

```cmd
whoami /all
whoami /logonid
```

在 PowerShell 中执行：

```powershell
Get-Process -Id $PID | Select-Object Id,ProcessName,SessionId
query user
query session
```

`$PID` 是当前 PowerShell 进程 ID；SessionId 是终端服务会话编号。`whoami /logonid` 显示登录 SID，不是终端会话编号。结合 Lab 23 回忆 AuthenticationId（LUID）、Logon SID 和 SessionId 的区别。

在教学观察器中查看当前进程主令牌的 User SID、AuthenticationId、Groups、Privileges、Integrity Level 和 SessionId。观察器是拟新增功能，不是 Windows 内置命令。真实 Windows 可通过适当令牌 API 或受信任的诊断工具获取这些字段。

远程交互登录通常产生 Logon Type 10（RemoteInteractive）。NLA 及相关组件也可能产生其他登录事件，不能假设一次连接只对应一个事件。普通 Alice 的远程桌面通常仍使用普通用户令牌，不会因为远程连接而提升权限。

验收：从 Alice 的进程、令牌和日志分别找到终端会话编号、用户 SID 和登录上下文标识，并解释它们为何不是同一个值。

## Task 6：断开、重连、锁定与注销

在 Alice 的远程桌面启动记事本，输入一段不含秘密的教学文本，记录进程 PID。关闭远程桌面客户端窗口（断开连接），不要注销。

从 LabAdmin 控制台运行 `query user`，观察 Alice 的会话状态。示例：

```text
 USERNAME  SESSIONNAME  ID  STATE
 alice                  2   Disc
```

Disc 表示断开；Active 表示活动会话。输出会因语言和系统状态变化。使用 `Get-Process -Id <记录的PID>` 检查进程是否仍存在。重新连接 Alice，在实验配置允许重连原会话的前提下，观察记事本内容和 PID 是否保留。

接着在远程桌面中锁定会话，观察锁定与断开的区别。最后保存或丢弃教学文本，使用“开始 → 用户账户 → 注销”，或在 Alice 自己的会话执行 `logoff`。管理员再次检查会话与进程。

断开不会必然终止进程；注销通常终止该交互会话的用户进程，但不代表所有同账户的服务或其他登录会话均终止。会话超时策略也可能自动结束断开的会话。重连是否复用原会话受服务器策略、账户和会话状态影响。

不要使用带其他会话 ID 的 logoff 命令结束其他人的工作。

验收：记录活动、断开、重连、注销四个阶段的 SessionId、进程 PID 和状态。

## Task 7：资源重定向与远程安全边界

在 WS01 的“远程桌面连接 → 显示选项 → 本地资源”查看剪贴板、打印机及“详细信息”中的驱动器选项。仅选择预置的无敏感数据教学驱动器（例如 T:），重新连接 Alice。

在远程资源管理器的“此电脑”中查看重定向驱动器；也可在实验允许时访问 `\\tsclient\T`。复制预置的 hello.txt 到 Alice 的教学目录，确认文件实际来源。关闭重定向选项并重新连接，观察该资源是否消失。服务端组策略可以禁止客户端请求的重定向功能。

剪贴板、驱动器、打印机等通过 RDP 虚拟通道提供能力；它们不等于服务器上新增了普通 SMB 共享。远程会话中的应用可能接触重定向的本地资源，因此不要将包含私人文件的真实磁盘暴露给不可信远程计算机。

介绍普通 CredSSP、Restricted Admin 和 Remote Credential Guard 的区别：普通模式可能将可供远端使用的登录凭据交给目标；Restricted Admin 不向目标提供可复用的用户凭据，且具有管理员等适用条件；Remote Credential Guard 通过 Kerberos 请求重定向保护凭据，需要满足域及 Kerberos 等前提。本工作组实验仅讲概念，不要求启用这些模式或读取任何凭据材料。

验收：比较允许和禁止重定向时的资源可见性，说明本地资源为什么会出现在远程桌面中。

## Task 8：从日志重建远程登录过程

在 SERVER01 打开“事件查看器 → Windows 日志 → 安全”，筛选 4624、4625、4634、4647、4778、4779。确保实验已配置相应高级审核子类别（登录、注销及其他登录/注销事件）。不同事件需要不同审核设置，缺少事件不能直接证明没有发生操作。

| 事件 ID | 含义 |
|---|---|
| 4624 | 成功登录 |
| 4625 | 登录失败 |
| 4634 | 登录会话结束 |
| 4647 | 用户发起注销 |
| 4778 | 会话重新连接 |
| 4779 | 会话断开 |

使用结构化查询避免依赖本地化消息文字：

```powershell
Get-WinEvent -FilterHashtable @{
    LogName='Security'; Id=4624,4625; StartTime=(Get-Date).AddMinutes(-30)
} | ForEach-Object {
    $xml = [xml]$_.ToXml()
    $d = @{}
    foreach ($item in $xml.Event.EventData.Data) {
        $d[[string]$item.Name] = [string]$item.'#text'
    }
    [pscustomobject]@{
        Time=$_.TimeCreated; Id=$_.Id; User=$d.TargetUserName
        Domain=$d.TargetDomainName; Type=$d.LogonType
        LogonId=$d.TargetLogonId; Source=$d.IpAddress
        AuthPackage=$d.AuthenticationPackageName
        Status=$d.Status; SubStatus=$d.SubStatus
    }
} | Format-Table -AutoSize
```

`-FilterHashtable` 在日志查询阶段限定日志、事件 ID 和时间；ToXml 提供结构化字段。4625 不一定有 TargetLogonId；字段缺失时保留空值。IpAddress 可能为空、为回环地址或中间节点地址，不能无条件当作真实用户位置。Status 和 SubStatus 需要结合事件与策略解释。

再打开“应用程序和服务日志 → Microsoft → Windows → TerminalServices-RemoteConnectionManager → Operational”以及“TerminalServices-LocalSessionManager → Operational”。查询可用日志：

```powershell
Get-WinEvent -ListLog '*TerminalServices*' |
    Select-Object LogName,IsEnabled,RecordCount
```

在相应通道中观察 1149（远程连接管理器的身份验证相关事件）、21（会话登录成功）、22（Shell 启动通知）、23（会话注销）、24（会话断开）、25（会话重连）等适用事件。事件含义和产生条件以系统版本及提供程序为准。1149 单独出现不能证明用户已经进入桌面。

关联账户、源地址、时间、登录 ID 和终端会话 ID。不要将不同命名空间的数字直接等同，也不要仅靠时间相近就断言同一会话。

验收：提交一次成功登录、一次失败登录、一次断开和重连的证据表；缺少事件时注明审核配置或其他可验证证据。

## Task 9：独立调查远程桌面故障

实验随机分配一个故障：教学网络入站规则阻断、远程桌面未启用、Bob 缺少登录权利、Bob 被显式拒绝，或客户端重定向被策略禁止。每轮仅设置一个主要故障，管理控制台始终可用。

先记录现象，再检查名称解析、TCP 连接、服务端监听、NLA/凭据、用户权利和会话状态。若桌面已正常建立但资源不可见，应调查重定向策略，而不是重新配置登录权利。

提交报告：目标及账户；原始现象；至少三条来自不同层的证据；故障所在层；最小修复；修复后的复测结果。不得关闭整个防火墙、关闭 NLA 或授予管理员权限作为通用修复。

## Task 10：恢复环境与总结

注销教学会话；移除 Bob 新增的组成员关系及拒绝登录项；恢复实验防火墙、远程桌面和重定向配置；删除教学复制文件及临时导出文件。使用管理控制台验证 Alice 可按初始配置登录，Bob 恢复初始限制。保留审核日志作为实验记录，不清除安全日志。

结课问题：TCP 3389 成功能证明什么？为什么组成员仍可能无法登录？断开为何不等于注销？为什么 1149 不能独立证明桌面登录成功？普通远程登录是否自动获得管理员权限？

---

## 开发者附录（不属于学员正文）

本教案以真实 Windows 行为为目标，不要求现有 WinLab 已实现全部能力。建议由统一 Machine/LabWorld 状态驱动 GUI、命令、日志及验收，不使用固定命令输出冒充状态。教学远程桌面可通过现有桌面渲染器呈现目标机器会话，不必实现真实网络 RDP 协议；协议观察器必须标记为模拟。

模型至少包含：目标机器监听及防火墙状态、RDP 安全配置、认证结果、有效登录权利、服务端登录会话及令牌、终端会话状态、进程归属、客户端重定向请求与服务端策略、审核配置及事件。登录 LUID 与终端 SessionId 分别建模。密码验证复用账户模型，不保存明文到日志。管理员恢复控制台不受教学 RDP 故障影响。

验收条件（建议）：

1. 客户端和远端 hostname、whoami 来自各自机器状态。
2. 服务停止或远程桌面禁用时不允许新连接；监听状态与真实模型一致。
3. 防火墙阻断时 TCP 测试失败，不能进入认证阶段。
4. TCP 成功不自动代表 RDP 登录成功。
5. NLA 要求与客户端能力不匹配时按模型拒绝。
6. 错误凭据不建立已认证桌面会话。
7. 正确凭据但无登录权利时拒绝。
8. 添加远程桌面用户组后新登录获得适用权利。
9. 显式拒绝登录权利优先于允许。
10. 普通用户成功登录后不自动提升权限。
11. 登录 SID、AuthenticationId、终端 SessionId 分开维护。
12. 远程进程属于服务端及相应终端会话。
13. 断开后会话及教学进程保留（无超时策略时）。
14. 满足重连条件时复用原会话及进程。
15. 注销后对应会话进程终止，不影响其他会话。
16. 客户端请求且服务端允许时才呈现教学重定向资源。
17. 禁止重定向不影响基本桌面登录。
18. 日志从实际模拟状态转换产生，审核关闭时不得伪造事件。
19. 独立故障可通过证据定位，修复仅改变对应配置。
20. 恢复后账户、策略、资源及服务状态与初始快照一致。

尚未执行 Windows 实机测试或 WinLab E2E；命令输出和事件关联需在实现后按目标版本验证。没有修改项目仓库。
