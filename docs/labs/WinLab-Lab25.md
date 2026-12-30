# Lab 25：Windows 网络配置

> 模块五 · Windows 网络服务 | 建议时长：120–150 分钟

## 实验环境

使用隔离的虚拟网络，不连接生产网络。SERVER01 为 Windows Server 2025 Desktop Experience，WS01 为 Windows 11 Pro，使用 Windows PowerShell 5.1。LabAdmin 具有本机管理权限，Alice 为普通用户。查询操作优先使用普通用户，修改网络配置时使用提升的控制台。所有输出均为教学示例，接口编号、名称和时间以实际环境为准。

| 对象 | IPv4 | 用途 |
|---|---|---|
| WS01 | 192.168.50.20/24 | 客户端 |
| SERVER01 | 192.168.50.10/24 | HTTP 教学服务，TCP 8080 |
| GW01 | 192.168.50.1/24 | 教学路由器 |
| DNS01 | 192.168.50.53/24 | 教学 DNS |
| REMOTE01 | 192.168.60.10/24 | 远端 HTTP 教学服务 |

GW01 连接两个子网；远端网络具有返回路由。DNS01 提供 server01.lab.test 和 remote01.lab.test 的 A 记录。WS01 初始使用静态地址。所有服务和地址均为实验专用。预置第二块网卡但不配置默认网关。实验通过本地控制台操作，避免修改网络导致远程连接中断。

## Task 1：先认识自己的网络接口

打开一台陌生 Windows 计算机时，不要急着判断它是否能访问互联网。首先需要知道它连接了哪些网络，以及每块网卡处于什么状态。一台机器可以同时拥有物理网卡、虚拟网卡和 VPN 接口。

按 Win+R，输入 `ncpa.cpl`，打开「网络连接」。查看以太网接口，双击已连接的接口，选择「详细信息」。记录 IPv4 地址、子网掩码、默认网关、DNS 服务器和物理地址。不要将界面中的连接名称误认为网络设备型号。

在 PowerShell 中执行：

```powershell
Get-NetAdapter | Format-Table Name, InterfaceDescription, ifIndex, Status, MacAddress, LinkSpeed
ipconfig /all
```

- `Name`：接口别名，可以由管理员修改。
- `InterfaceDescription`：设备或驱动描述。
- `ifIndex`：本机接口索引，用于关联其他网络对象；不能当作跨机器唯一标识。
- `Status`：接口状态，Up 不代表远端服务可达。
- `MacAddress`：链路层地址，不是 IP 地址。
- `/all`：显示较完整的 IP 配置，包括 DHCP 和 DNS 信息。

示例：Ethernet 的 ifIndex 为 12，状态 Up，地址为 192.168.50.20。第二块网卡可能显示 Disconnected。使用 `Get-NetIPConfiguration -InterfaceIndex 12` 查询指定接口（实际编号不同则替换）。

**练习：** 找出承载 192.168.50.20 的接口，记录名称和索引。说明为什么仅看到 LinkSpeed 为 1 Gbps 不能证明网络吞吐量达到 1 Gbps。

## Task 2：IPv4 地址与子网前缀

IPv4 地址用于标识网络层接口。前缀长度描述地址的网络部分，并不是计算机数量。192.168.50.20/24 对应掩码 255.255.255.0；网络地址为 192.168.50.0，广播地址为 192.168.50.255。常规 /24 子网中可用主机地址为 .1 至 .254。

```powershell
Get-NetIPAddress -AddressFamily IPv4 |
    Format-Table InterfaceAlias, InterfaceIndex, IPAddress, PrefixLength, AddressState
```

`-AddressFamily IPv4` 只选择 IPv4；`PrefixLength` 是网络前缀位数；`AddressState` 表示地址状态，例如 Preferred 或 Duplicate。不要把一个接口的多个地址误认为多块网卡。

比较三个目标：192.168.50.10 与 WS01 同一 /24；192.168.60.10 不同子网；127.0.0.1 为本机回环地址。对直连目标，系统通常直接解析下一跳链路层地址；对远端目标，通常交给路由选定的下一跳。实际选择仍以路由表为准。

在「网络连接」中右键以太网→属性→Internet 协议版本 4 (TCP/IPv4)→属性，查看静态地址与自动获取地址的选项，先不修改。

**练习：** 判断 192.168.50.200 与 192.168.50.20 在 /24 和 /25 两种前缀下是否属于同一子网。答案：/24 是，/25 否。说明错误掩码可能导致系统错误地尝试直接交付数据。

## Task 3：默认网关与路由选择

默认网关不是所有流量的必经之路。系统先查找匹配目标地址的路由，优先使用最长匹配前缀；对于相同前缀长度的候选路由，再考虑有效跃点数等条件。

```powershell
route print -4
Get-NetRoute -AddressFamily IPv4 |
    Format-Table DestinationPrefix, NextHop, InterfaceIndex, RouteMetric
Get-NetIPInterface -AddressFamily IPv4 |
    Format-Table InterfaceIndex, InterfaceAlias, InterfaceMetric
Find-NetRoute -RemoteIPAddress 192.168.60.10
```

- `route print -4`：显示 IPv4 路由表。
- `DestinationPrefix`：路由匹配的目标前缀。
- `NextHop`：下一跳；0.0.0.0 在相应直连路由中表示 on-link。
- `RouteMetric` 与 `InterfaceMetric`：共同参与 Windows 路由成本计算。
- `Find-NetRoute`：查询到指定远端地址的最佳路由及本地地址选择。

预期可见 192.168.50.0/24 直连路由和 0.0.0.0/0 经 192.168.50.1 的默认路由。分别查询 .50.10 与 .60.10，记录下一跳。

由管理员在本地控制台通过 IPv4 属性暂时清空默认网关。再次检查路由，并测试两个 HTTP 服务：

```powershell
Test-NetConnection 192.168.50.10 -Port 8080
Test-NetConnection 192.168.60.10 -Port 8080
```

在没有其他匹配远端路由的前提下，本地服务仍可达，远端服务失败。恢复网关 192.168.50.1 后复测。不要在真实远程管理会话中进行此操作。

**练习：** 解释为什么删除默认网关不等于禁用网卡。若存在更具体的远端静态路由，远端访问是否一定失败？不一定。

## Task 4：ARP 与下一跳

以太网中的 IPv4 通信需要知道下一跳的 MAC 地址。ARP 用于在本地链路解析 IPv4 地址。访问远端子网时，通常解析的是网关的 MAC，而不是远端服务器的 MAC。

```powershell
ping -4 -n 2 192.168.50.10
arp -a
Get-NetNeighbor -AddressFamily IPv4 |
    Format-Table InterfaceIndex, IPAddress, LinkLayerAddress, State
```

`-4` 强制 IPv4；`-n 2` 发送两次 ICMP Echo 请求；`arp -a` 查看 ARP 缓存；`State` 表示邻居状态，例如 Reachable、Stale 或 Incomplete。Stale 不等于目标离线，缓存也不是完整的设备清单。

再访问远端 HTTP 服务并查看邻居表。比较本地服务器与网关的条目。即使目标不回应 ICMP，也可能已经发生 ARP 解析；是否出现条目取决于实际流量与缓存状态。

**练习：** 从邻居表找出网关的 MAC，说明为什么不能从该表直接得知远端服务器的 MAC。IPv6 使用邻居发现协议，而非 ARP。

## Task 5：DNS、名称解析与 hosts

应用通常使用名称而非固定 IP。DNS 负责查询名称对应的记录，但名称解析并不建立 TCP 连接，也不授予访问权限。

```powershell
Get-DnsClientServerAddress -AddressFamily IPv4
Resolve-DnsName server01.lab.test -Type A
Resolve-DnsName server01.lab.test -Type A -Server 192.168.50.53 -DnsOnly -NoHostsFile
nslookup server01.lab.test 192.168.50.53
```

- `-Type A`：查询 IPv4 地址记录。
- `-Server`：指定查询服务器。
- `-DnsOnly`：只使用 DNS 查询方式，不回退到 LLMNR 或 NetBIOS。
- `-NoHostsFile`：跳过 hosts 文件。

正常结果示例：server01.lab.test 对应 192.168.50.10。DNS 服务器与默认网关可以是不同设备。

Windows hosts 文件位于 `%SystemRoot%\System32\drivers\etc\hosts`。在隔离环境中由管理员使用记事本临时添加 `192.168.50.10 localalias.lab.test`，保存后执行 `ipconfig /flushdns`。使用 `Test-NetConnection localalias.lab.test -Port 8080` 观察名称解析及 TCP 结果，再用指定 DNS 服务器的 nslookup 对照。该别名没有 DNS 记录，因此直接 DNS 查询预期返回不存在。删除新增行并再次清理缓存。

**练习：** 比较 `ipconfig /displaydns`、hosts 和 DNS 服务器查询结果。解释为什么它们不必完全一致。不要修改已有 hosts 内容。

## Task 6：静态配置、DHCP 与地址异常

DHCP 可以分配地址、前缀、网关和 DNS 等参数。常见初始租约过程为 Discover、Offer、Request、ACK，但续租不必重复完整过程。DHCP 与 DNS 是不同协议。

```powershell
Get-NetIPInterface -AddressFamily IPv4 |
    Select-Object InterfaceAlias, Dhcp, ConnectionState
ipconfig /all
```

观察 DHCP Enabled、DHCP Server、Lease Obtained、Lease Expires 等字段。静态接口不一定显示租约字段。

使用预置的独立 DHCP 教学网卡，在 IPv4 属性中选择「自动获得 IP 地址」和「自动获得 DNS 服务器地址」。教学 DHCP 服务器提供 192.168.70.0/24 地址池，不提供默认网关，避免干扰主接口。观察租约，再由管理员对该接口执行 `ipconfig /release "LabDHCP"` 与 `ipconfig /renew "LabDHCP"`（替换为实际接口别名）。关闭教学 DHCP 服务后重新请求租约；如果启用自动专用 IP 地址配置且无其他可用配置，可能得到 169.254.0.0/16 链路本地地址。恢复服务并续租。

**练习：** 看到 169.254 地址时应检查什么？检查 DHCP 配置、链路状态、租约及服务器可达性，而不是直接断言网卡损坏。静态配置、缓存租约及系统设置可能导致不同结果。

## Task 7：TCP、UDP、监听地址与端口

IP 地址用于定位网络接口，端口用于区分传输层通信端点。TCP 与 UDP 的端口空间独立。服务运行不等于一定监听网络端口。

在 SERVER01 上打开任务管理器→详细信息，查看教学 HTTP 服务的 PID。随后执行：

```powershell
Get-NetTCPConnection -State Listen |
    Select-Object LocalAddress, LocalPort, OwningProcess
Get-NetUDPEndpoint |
    Select-Object LocalAddress, LocalPort, OwningProcess
netstat -ano
```

`-a` 显示连接和监听端点，`-n` 使用数字地址及端口，`-o` 显示 PID。使用 `Get-Process -Id <实际PID>` 关联进程（尖括号为占位符）。UDP 没有 TCP 的 Listen/Established 状态模型。

教学服务初始绑定 0.0.0.0:8080，表示监听本机所有 IPv4 地址。由教学控制器改为 127.0.0.1:8080 后，分别在 SERVER01 与 WS01 测试端口。回环访问成功而远端访问失败。恢复原绑定。IPv6 的 `::` 与 IPv4 通配绑定关系取决于套接字配置，不应一概而论。

**练习：** 判断 127.0.0.1:8080、192.168.50.10:8080、0.0.0.0:8080 的监听范围。不要将监听端口直接等同于已对外开放的端口。

## Task 8：分层诊断网络故障

从 WS01 依次执行：

```powershell
Resolve-DnsName server01.lab.test -Type A
ping -4 -n 2 server01.lab.test
Test-NetConnection server01.lab.test -Port 8080 -InformationLevel Detailed
Invoke-WebRequest -Uri http://server01.lab.test:8080/ -UseBasicParsing
tracert -d 192.168.60.10
```

`-Port` 检查指定 TCP 端口；`-InformationLevel Detailed` 展示较详细的连接信息；`-UseBasicParsing` 避免 Windows PowerShell 5.1 依赖旧版浏览器解析；`tracert -d` 不对中间跳点执行反向名称解析。

观察 RemoteAddress、SourceAddress、InterfaceAlias、TcpTestSucceeded。HTTP 响应状态码进一步反映应用层结果。TCP 成功不代表应用认证成功；ICMP 失败也不代表 TCP 失败；tracert 中的星号不必然代表路由中断。

由教学控制器依次设置三种独立故障：DNS 记录错误、服务停止、仅阻断 ICMP Echo。每次先记录原始状态，再执行同样的检查，比较结果并恢复。不要通过关闭整个防火墙来排查。

**练习：** DNS 成功、ping 失败、TCP 8080 成功、HTTP 200。能确认什么？能确认该 HTTP 请求成功；不能确认所有网络协议均可用，也不能单凭此断定 ICMP 失败原因。

## Task 9：认识 Windows 防火墙与网络配置文件

打开「高级安全 Windows Defender 防火墙」（`wf.msc`），查看入站规则、出站规则和监视。Windows 使用域、专用、公用网络配置文件。域配置文件由系统根据域网络识别等条件确定，不是随意指定的信任标签。

```powershell
Get-NetConnectionProfile
Get-NetFirewallProfile |
    Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction
Get-NetFirewallRule -DisplayName 'WinLab HTTP 8080' |
    Select-Object DisplayName, Enabled, Direction, Action, Profile
Get-NetFirewallRule -DisplayName 'WinLab HTTP 8080' | Get-NetFirewallPortFilter
```

观察规则是否启用、方向、动作、适用配置文件以及协议和端口。规则显示名称可能本地化，教学规则使用固定名称。单条允许规则不能证明实际连接必然通过，因为还存在其他规则、作用域和策略来源。

在预置隔离环境中，由管理员禁用专门允许 TCP 8080 的教学规则（预置默认入站阻止，且无其他允许规则），保持服务监听。比较 SERVER01 的监听状态与 WS01 的 TCP 测试。重新启用规则并复测。

**练习：** 服务正在监听但远端 TCP 失败，列出至少三个可能原因：防火墙、路由或返回路径、目标地址错误、绑定范围等。不能仅凭客户端失败结果断言是防火墙。

## Task 10：独立调查与恢复

教学控制器随机选择一种故障：错误 DNS 记录、缺少默认路由、服务仅绑定回环、服务停止、教学防火墙规则禁用。学生不预先知道故障类型。

提交调查记录：本机接口及地址、目标名称解析结果、选定路由与源地址、TCP 测试、服务端监听和规则状态、故障证据、修复后复测结果。每条结论注明来自哪台机器。要求至少提供一条能排除其他假设的证据。不得直接重置所有网络配置。

恢复静态地址、网关、DNS、hosts、服务绑定、教学防火墙规则和 DHCP 教学接口至初始状态。验证本地及远端 HTTP 均可访问。

结课问题：同网段访问是否一定经过网关？DNS 成功是否等于 TCP 成功？监听 0.0.0.0 是否意味着防火墙放行？为什么应同时检查客户端和服务端？

---

## 开发者附录（不属于学员正文）

### 模拟能力要求

以 Machine/LabWorld 的统一状态为基础，GUI 与 CLI 读取相同接口、地址、路由、DNS、邻居、监听端点和防火墙模型。不得为指定命令硬编码成功输出。IPv4 路由应考虑最长前缀、有效 metric、接口状态及源地址选择；连接模型应考虑双向路径、监听绑定和防火墙。DHCP 租约、DNS 缓存和邻居缓存应具有独立生命周期。IPv6 可在本课仅提供观察，不假装实现完整协议。教学控制器只负责配置可解释的初始状态和故障，不替代实际检查逻辑。

### 验收条件

1. GUI 修改接口地址后，CLI 查询同步反映；反向亦然。
2. 多地址接口保持同一接口索引，断开接口不再提供有效路径。
3. /24 与 /25 的直连判断正确。
4. 更具体路由优先于默认路由，即使 metric 较大。
5. 相同前缀候选按有效成本选择，输出与实际连接一致。
6. 删除唯一默认路由不影响同网段通信，但阻断无其他路由的远端通信。
7. 远端通信解析下一跳而非远端主机的 MAC。
8. DNS 查询与 hosts 覆盖可区分，缓存清理不删除 DNS 记录。
9. DHCP 租约与静态配置互斥行为符合所建模场景；无租约场景不得伪造成功。
10. TCP 与 UDP 端点独立，PID 引用真实进程模型。
11. 回环绑定不接受来自其他机器的连接。
12. 服务停止后监听消失，防火墙阻断不应删除监听。
13. ICMP 被阻断时允许的 TCP 服务仍可访问。
14. TCP 成功与 HTTP 状态独立。
15. 防火墙规则的方向、配置文件、协议、端口及作用域参与判断。
16. 客户端和服务端的观测一致，返回路径缺失可导致失败。
17. 独立调查的检查器验证真实修复状态和复测，而非命令输入字符串。
18. 重置后所有教学状态恢复，不影响其他实验。

### 验证状态

本稿为教学设计，未执行真实 Windows 或 WinLab E2E。DHCP/APIPA 时间行为、路由成本平局、DNS 缓存细节、防火墙策略合并和 IPv6 双栈绑定需要实现时对照真实系统。未修改仓库代码。
