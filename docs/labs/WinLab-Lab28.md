# Lab 28：RPC 远程过程调用

建议用时：120–150 分钟。前置课程：Lab 07、13、22、25–27。

## 实验环境

WS01（192.168.50.20）为 Windows 11 Pro 客户端，SERVER01（192.168.50.10）为 Windows Server 2025 桌面体验服务器。两机处于隔离工作组网络，使用 64 位 Windows PowerShell 5.1。服务器预置普通账户 Alice、管理账户 LabAdmin，以及只提供无害状态查询的教学服务 WinLabReport。管理操作由教师预置的授权管理会话完成，不要求学员关闭防火墙或修改系统安全基线。所有输出均为教学示例，实际 PID、端口、错误码和事件记录以环境为准。

## Task 1：远程管理究竟在做什么

打开 WS01 的「计算机管理」，在左侧根节点右键选择「连接到另一台计算机」，输入 SERVER01。在具备相应权限的会话中展开「服务和应用程序 → 服务」。观察远程服务列表与本机列表的区别。若连接失败，先记录错误，不要直接关闭防火墙。

计算机管理并没有把服务器的桌面传输给客户端。客户端调用远端管理接口，服务器执行查询并返回结构化结果。RPC（Remote Procedure Call，远程过程调用）提供了这种调用机制。调用者不必知道服务器内部如何组织服务数据库，但必须遵循接口规定的数据格式和操作语义。

在授权管理终端执行：

```cmd
sc.exe \\SERVER01 query WinLabReport
```

- `\\SERVER01`：目标计算机，省略时查询本机。
- `query`：查询服务状态，不改变服务配置。
- `WinLabReport`：服务名称，不一定等于图形界面显示名称。

示例：`STATE : 4 RUNNING` 表示服务器报告服务正在运行。它不表示该服务自身提供的应用功能已经通过健康检查。

练习：分别查询本机与远端同名服务，记录结果及目标计算机。解释为什么本机没有该服务也不妨碍远端查询。

## Task 2：认识 RPC Endpoint Mapper

在 SERVER01 打开「服务」，观察 Remote Procedure Call (RPC)、RPC Endpoint Mapper、DCOM Server Process Launcher。不要停止这些系统服务。

```powershell
Get-Service RpcSs,RpcEptMapper,DcomLaunch
Get-NetTCPConnection -State Listen -LocalPort 135
```

- `-State Listen`：只选择监听中的 TCP 端点。
- `-LocalPort 135`：筛选本地端口，而非远端端口。

在 WS01 执行：

```powershell
Test-NetConnection SERVER01 -Port 135
```

`TcpTestSucceeded : True` 仅说明此次 TCP 连接成功。它不证明某个 RPC 接口已经注册，也不证明身份验证或远程管理权限通过。

Endpoint Mapper（端点映射器）可以帮助客户端找到指定 RPC 接口的端点。对于使用动态 TCP 端点的接口，客户端通常先联系映射器，再连接返回的端点。已知固定端点的客户端并不一定需要这一步。

练习：画出客户端、映射器和实际 RPC 服务之间的关系，标明 TCP 135 只是其中一个可能的通信端点。

## Task 3：接口 UUID、版本和绑定

一个端口可以承载多个 RPC 接口，一个接口也可能通过不同传输方式提供。接口 UUID 用于标识接口，版本用于描述接口契约；它不是账户 SID，也不是进程 PID。

教学观察器显示以下虚构接口：

| 字段 | 示例 |
|---|---|
| Interface UUID | 9f1e0001-1234-4567-89ab-0123456789ab |
| Version | 1.0 |
| Protocol sequence | ncacn_ip_tcp |
| Network address | SERVER01 |
| Endpoint | 51042 |
| Operation | QueryReportStatus |

绑定（Binding）描述客户端如何联系远端 RPC 服务。示例字符串 `ncacn_ip_tcp:SERVER01[51042]` 描述 TCP 传输地址和端点，并不单独证明接口存在或调用已获授权。接口绑定协商还涉及接口及传输语法等信息。

观察器应展示映射查询、返回端点、连接、绑定及调用结果。端口 51042 仅为示例，不能硬编码为 Windows RPC 的固定端口。

练习：在观察器中分别选择正确接口版本和不受支持的版本，记录失败阶段。解释为什么端口相同不代表接口相同。

## Task 4：动态端口与防火墙

现代 Windows 默认动态 TCP 端口范围通常为 49152–65535，但 RPC 服务可以采用其他配置或固定端点；动态客户端源端口也不能直接等同于 RPC 服务端监听端口。

```cmd
netsh int ipv4 show dynamicport tcp
```

该命令显示 IPv4 TCP 动态端口配置，不是 RPC 接口清单。

在服务器查询监听端点及其所属进程：

```powershell
Get-NetTCPConnection -State Listen |
    Select-Object LocalAddress,LocalPort,OwningProcess
```

使用 `Get-Process -Id <实际PID>` 核对进程。共享宿主进程可能承载多个服务，PID 不能直接确定接口 UUID。

教师预置两个教学网络状态：A 允许映射器及教学 RPC 端点；B 允许映射器但阻断教学 RPC 端点。学员在两种状态下重复端口测试和教学状态查询，记录映射成功与调用成功的区别。不要修改生产式防火墙规则。

练习：如果 TCP 135 成功但调用返回 RPC 服务器不可用，列出需要继续核对的证据：端点注册、目标监听、路由、防火墙和服务状态。错误 1722（0x6BA）不是某一种故障的唯一证明。

## Task 5：RPC 不只使用 TCP 135

复习 Lab 26 的 IPC$。命名管道可以通过 SMB 提供远程通信，RPC 也可以使用这种传输方式。

| 协议序列 | 含义 |
|---|---|
| ncacn_ip_tcp | 面向连接的 TCP RPC |
| ncacn_np | 命名管道 RPC，远程访问通常依赖 SMB |
| ncalrpc | 本机 RPC |

教学观察器展示同一无害查询接口通过 TCP 和命名管道提供的两种绑定。学员比较传输连接、接口标识和操作返回值。

```powershell
Test-NetConnection SERVER01 -Port 445
Get-SmbConnection
```

前者检查 TCP 可达性，后者观察当前用户上下文中的 SMB 客户端连接；两者均不能单独证明某个 RPC 命名管道已经成功打开。

注意：不要根据工具名称推断其一定使用 TCP 135。具体传输取决于协议、客户端实现和配置。

## Task 6：身份验证、保护级别和操作权限

RPC 接口可要求身份验证，并在接口或具体操作中实施授权。身份验证回答“调用者是谁”，授权回答“是否允许执行这项操作”。

| RPC 身份验证级别 | 教学含义 |
|---|---|
| None | 不提供 RPC 层身份验证 |
| Connect | 在建立连接时进行身份验证 |
| Call | 调用级身份验证，具体支持依赖传输 |
| Packet | 对数据包提供身份验证相关保护 |
| Packet Integrity | 保护消息完整性 |
| Packet Privacy | 提供完整性及机密性保护 |

Default 由运行时选择适用级别，不应解释为固定安全强度。底层传输也可能提供额外保护。现代 DCOM 强化策略对激活身份验证级别有额外要求，不应通过降低安全设置完成实验。

教学接口预置两个只读操作：QueryReportStatus 对 Alice 和 LabAdmin 开放；QueryServiceDiagnostics 仅向 LabAdmin 开放。两人分别通过已验证会话调用，观察身份验证成功但第二项操作对 Alice 拒绝的现象。

结合 Lab 24：服务器线程可以在适用条件下模拟客户端，但模拟成功不代表客户端获得服务器账户权限。身份验证级别与身份模拟级别也不是同一个概念。

练习：分别记录账户、认证结果、保护级别、操作名称和授权结果。

## Task 7：WMI、DCOM 与 WinRM 的关系

WMI 是 Windows 管理基础设施，DCOM 是分布式组件通信机制，RPC 是其底层通信机制之一。现代 CIM 命令也可以通过 WS-Management 访问管理数据，因此不能将所有 WMI/CIM 查询都称为 DCOM 流量。

在教师配置好的授权环境中执行：

```powershell
Get-WmiObject -Class Win32_OperatingSystem -ComputerName SERVER01
```

- `-Class`：指定 WMI 类。
- `-ComputerName`：指定目标计算机。

该传统命令适用于 Windows PowerShell 5.1，通常通过 DCOM 进行远程查询；PowerShell 7 不提供此旧命令。

再使用显式 DCOM CIM 会话：

```powershell
$opt = New-CimSessionOption -Protocol Dcom
$s = New-CimSession -ComputerName SERVER01 -SessionOption $opt
Get-CimInstance -ClassName Win32_OperatingSystem -CimSession $s |
    Select-Object CSName,Caption,Version
Remove-CimSession $s
```

`-SessionOption` 指定传输选项，`-CimSession` 选择已建立的会话。`CSName` 是返回对象所报告的计算机名称。远程查询还受 DCOM、WMI 命名空间权限和防火墙等条件约束。

在「计算机管理 → 服务和应用程序 → WMI 控制 → 属性 → 安全」观察命名空间权限，不修改系统命名空间授权。

练习：解释为什么两种命令返回相似的操作系统信息，并不能证明所有 CIM 查询都采用相同传输协议。WS-Man 的实验将在 Lab 30 展开。

## Task 8：从客户端和服务端调查失败

先记录请求时间、目标名称、实际地址、调用工具和目标接口。客户端检查名称解析与传输连接；服务端检查监听、服务状态及适用权限。

打开「事件查看器 → Windows 日志 → 系统」，按时间查看 DistributedCOM 等相关来源；在「Windows 日志 → 安全」查看适用的登录审计。

```powershell
Get-WinEvent -FilterHashtable @{
    LogName='Security'; Id=4624,4625; StartTime=(Get-Date).AddMinutes(-10)
} | Select-Object TimeCreated,Id,RecordId
```

- `-FilterHashtable`：在查询阶段指定筛选条件。
- `LogName`：日志名称。
- `Id`：事件编号集合。
- `StartTime`：查询时间下限。

安全日志读取需要相应权限，事件生成取决于审计策略和登录上下文复用情况。4624 不能证明具体 RPC 方法成功；DistributedCOM 事件也不能直接证明所有远程管理故障由 DCOM 引起。教学观察器的接口调用记录应明确标注为模拟遥测，而非 Windows 原生事件。

练习：将一次成功查询与一次权限拒绝按时间关联，指出哪些证据能够证明身份验证，哪些能够证明操作结果。

## Task 9：独立调查

教师提供四个独立的无害查询场景，学员不预先知道故障原因。场景分别涉及名称解析错误、动态端点不可达、接口版本不匹配、操作权限不足。每个场景只设置一个主要故障。

提交调查表：目标地址、传输协议、映射结果、接口绑定结果、身份验证结果、操作授权结果、最终结论及证据。不能把尚未观察的阶段写成失败，也不能仅凭错误码断定根因。

## Task 10：恢复与结课

关闭远程管理窗口，释放自己建立的 CIM 会话，恢复教学网络状态。不得停止 RpcSs、删除系统服务或修改全局 DCOM 安全策略。

回答：135 可达为什么不代表 RPC 可用？UUID 与端口有什么区别？命名管道 RPC 是否必须使用动态 TCP 端口？身份验证成功为何仍可能拒绝操作？CIM 是否一定使用 DCOM？

## 开发者附录（不向学员展示）

建议新增 RPC 教学观察器，明确区分模拟接口与真实 Windows 系统接口。网络状态复用 Lab 25，SMB 传输复用 Lab 26，身份与令牌复用 Lab 20–24。接口注册表应包含 UUID、版本、传输、端点、操作及授权规则；调用状态由真实模拟对象推导，不能根据命令字符串返回预制成功结果。

验收条件：

1. 本地与远程服务查询读取不同机器的服务数据库。
2. TCP 135 监听与接口注册独立。
3. 正确 UUID 和版本能够解析对应端点。
4. 未注册接口不能凭端口可达而成功。
5. 动态端点阻断时映射可成功而调用失败。
6. 固定端点模式不强制依赖映射器。
7. 命名管道传输依赖适用 SMB 状态。
8. 本机 RPC 不要求远端网络连接。
9. 不支持的接口版本不能完成相应绑定。
10. 无效凭据不能进入受保护操作。
11. Alice 可执行普通查询。
12. Alice 的受限查询被拒绝。
13. LabAdmin 的授权查询成功。
14. 保护级别不足时受保护接口拒绝请求。
15. 身份模拟不改变服务进程主令牌。
16. DCOM 与 WS-Man 传输状态独立。
17. CIM 会话释放后不再作为有效会话使用。
18. 原生安全事件与教学遥测分别标识。
19. 独立调查按实际故障状态验收，而非匹配命令文本。
20. 重置实验只清理教学对象，不影响系统基础服务。

验证状态：本教案依据 Windows 通用机制设计，未在 Windows Server 2025 或 WinLab 中执行 E2E。具体 DCOM 工作组认证、远程管理权限、事件组合及接口观察器实现需要后续核实。未修改项目代码。
