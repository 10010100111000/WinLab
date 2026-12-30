# Lab 38：Active Directory DNS

在上一节中，我们通过域控制器提供目录和认证服务。但是，当一台客户端只知道域名 corp.example.com 时，它如何知道应该联系哪台服务器？域名并不是域控制器的计算机名，一个域也可能有多台域控制器。客户端需要一种能够发现服务的机制。

Active Directory 使用 DNS 保存主机名称与服务位置的信息。本节将从普通名称解析开始，逐步观察客户端如何找到域控制器，并通过一次 DNS 配置故障理解名称解析与域认证的区别。

> 本教案以 Windows Server 2019 为参考。WinLab 的命令、图形界面和协议行为尚未逐项验证；下列预期现象是教学与模拟实现要求，而非实测记录。

## 实验环境

| 对象 | 配置 |
|---|---|
| SRV01 | 192.168.10.10，域控制器、DNS 服务器 |
| WS01 | 192.168.10.20，已加入域的客户端 |
| FS01 | 192.168.10.30，成员文件服务器 |
| 域 | corp.example.com（CORP） |
| DNS 区域 | corp.example.com、_msdcs.corp.example.com |

使用独立快照。初始状态下 WS01 使用 SRV01 作为 DNS 服务器。实验中的错误 DNS 地址 192.0.2.53 为模拟的不可达地址，不需要访问互联网。

## Task 1：从 IP 地址到主机名称

IP 地址用于网络层寻址，而主机名称为用户和程序提供易于使用的标识。DNS（Domain Name System，域名系统）能够将名称解析为地址，也能够提供邮件服务器、服务位置等其他信息。

完全限定域名（Fully Qualified Domain Name，FQDN）包含主机名称及其所属 DNS 域。例如，srv01.corp.example.com 表示 corp.example.com 下名为 srv01 的主机。DNS 域名与 AD 域名可以相同，但 DNS 区域中的记录并不等同于 AD 中的计算机对象。

### 查看客户端网络配置

在 WS01 上打开命令提示符：

```cmd
ipconfig /all
```

- `/all`：显示所有网络适配器的详细 TCP/IP 配置，包括 DNS 服务器、DNS 后缀和 DHCP 状态。

找到当前使用的网络适配器，记录 IPv4 地址、DNS 服务器和主 DNS 后缀。主 DNS 后缀通常与加入的 AD 域一致，但它本身不能证明计算机已经加入域。

```powershell
Resolve-DnsName srv01.corp.example.com -Type A
```

- `-Type A`：查询 IPv4 地址记录。

预期返回 192.168.10.10。再查询 `fs01.corp.example.com`，比较两个名称对应的地址。

### 练习

1. WS01 当前使用哪台 DNS 服务器？
2. srv01.corp.example.com 的 IPv4 地址是什么？
3. 仅凭一条 A 记录能否证明对应计算机是域控制器？为什么？

## Task 2：认识 DNS 区域与资源记录

DNS 服务器通过区域（Zone）管理一部分 DNS 名称空间。区域是管理和存储记录的边界，并不一定包含该名称空间下的所有子域，因为子域可以委派给其他服务器管理。

在域控制器上打开“服务器管理器”→“工具”→“DNS”，也可以运行 `dnsmgmt.msc` 打开 DNS 管理器。

展开 SRV01 的“正向查找区域”，选择 corp.example.com。观察记录名称、类型和数据。

| 类型 | 用途 |
|---|---|
| A | 名称到 IPv4 地址 |
| AAAA | 名称到 IPv6 地址 |
| CNAME | 名称别名，指向另一个 DNS 名称 |
| PTR | 反向查询，通常由地址得到名称 |
| NS | 区域的权威名称服务器 |
| SOA | 区域的管理与版本信息 |
| SRV | 指定服务所在主机及端口 |

### 使用命令查看区域

在 SRV01 的 PowerShell 中执行：

```powershell
Get-DnsServerZone
Get-DnsServerResourceRecord -ZoneName corp.example.com
```

- `-ZoneName`：指定需要读取记录的区域。

这两个命令属于 DnsServer 模块，需要相应管理权限及管理工具。普通客户端查询 DNS 记录不需要拥有 DNS 管理权限。

### 创建并验证一条记录

在 corp.example.com 区域中右键选择“新建主机(A 或 AAAA)”，输入名称 `training`、地址 `192.168.10.30`。本实验不要求同时创建 PTR 记录。

返回 WS01：

```powershell
Resolve-DnsName training.corp.example.com -Type A
```

确认新记录指向 FS01 的地址。创建 DNS 记录没有创建新的计算机对象，也没有在该地址启动新的服务。

### 练习

1. 哪种记录用于表示 IPv4 地址？
2. 创建 training 记录后，AD 中是否会自动出现一台名为 training 的计算机？
3. 为什么普通 DNS 查询与 DNS 管理操作需要区分权限？

## Task 3：正向解析、反向解析与 DNS 缓存

正向查询根据名称获取记录；反向查询通常根据 IP 地址获取 PTR 记录。两者使用不同的记录，存在 A 记录不意味着一定存在 PTR 记录。

```cmd
nslookup fs01.corp.example.com
nslookup 192.168.10.30
```

`nslookup` 可以直接向 DNS 服务器发起查询。第二条命令用于观察反向解析。若没有配置对应的反向查找区域或 PTR 记录，反向查询可能失败，而正向查询仍然正常。

### 观察缓存

在 WS01 上执行：

```cmd
ipconfig /displaydns
ipconfig /flushdns
ipconfig /displaydns
```

- `/displaydns`：显示 DNS 客户端解析器缓存。
- `/flushdns`：清除 DNS 客户端解析器缓存，需要相应权限。

缓存可以减少重复查询，但旧记录也可能导致客户端暂时使用已经变更的地址。清除客户端缓存不会删除服务器中的 DNS 记录，也不会清除 DNS 服务器自身的缓存。

注意：nslookup 直接查询 DNS 服务器，不能用它单独证明 Windows DNS 客户端缓存的命中情况。WinLab 应通过普通系统名称解析操作产生可观察的客户端缓存状态。

### 练习

1. 正向查询成功、反向查询失败是否必然意味着 DNS 服务故障？
2. 清除 WS01 的缓存后，SRV01 上的 training 记录是否仍然存在？

## Task 4：通过 SRV 记录发现域服务

A 记录只能告诉客户端某个名称对应哪个地址。假设客户端不知道域控制器叫 SRV01，它就无法直接根据这个主机名进行查询。

SRV（Service Locator）记录用于描述服务的位置。记录名称包含服务名称、传输协议及 DNS 名称；记录数据包含优先级、权重、端口和目标主机名。

在 WS01 上执行：

```powershell
Resolve-DnsName _ldap._tcp.dc._msdcs.corp.example.com -Type SRV
Resolve-DnsName _kerberos._tcp.corp.example.com -Type SRV
```

也可以使用命令提示符：

```cmd
nslookup -type=SRV _ldap._tcp.dc._msdcs.corp.example.com
```

- `-type=SRV`：指定查询 SRV 资源记录。

第一条查询寻找域控制器提供的 LDAP 服务，第二条查询寻找域中的 Kerberos 服务。

| 字段 | 含义 |
|---|---|
| Priority | 优先级，数值较小的目标优先 |
| Weight | 相同优先级目标之间的相对选择权重 |
| Port | 服务端口 |
| NameTarget | 提供服务的目标主机名 |

预期 LDAP 查询包含目标 srv01.corp.example.com、端口 389；Kerberos 查询包含端口 88。实际环境可能返回多个目标。SRV 记录描述服务位置，并不能保证目标当前可用。

继续查询返回目标的 A 记录，建立完整关系：

```text
AD 域名 → SRV 记录 → 域控制器主机名 → A/AAAA 记录 → IP 地址
```

### 练习

1. 客户端为什么不能只查询域名的 A 记录来可靠发现 DC？
2. LDAP SRV 记录的目标主机和端口分别是什么？
3. 两台服务器具有相同优先级时，Weight 有什么作用？

## Task 5：域控制器发现（DC Locator）

DNS 查询只是域控制器发现过程的一部分。Windows 客户端还需要判断候选服务器是否满足要求，例如是否提供所需的目录服务，以及是否适合当前站点。

DC Locator 由 Netlogon 等组件参与实现。典型的 DNS 发现过程会查询 SRV 记录，再向候选域控制器发送 LDAP Ping（通常使用 UDP 389），获得域、站点和服务能力等信息。客户端还可能使用缓存的发现结果。

```cmd
nltest /dsgetdc:corp.example.com /force
```

- `/dsgetdc:corp.example.com`：查找指定域的域控制器。
- `/force`：强制重新进行发现，而不是直接采用缓存的 DC Locator 结果。

观察输出中的 DC、Address、Dom Name、Forest Name、DC Site Name 和 Flags。具体字段取决于环境。

在图形化 DNS 管理器中找到对应 SRV 记录，比较记录目标与 nltest 返回的 DC。两者并非同一种数据：前者是服务位置声明，后者是发现过程的结果。

### 练习

1. 当前发现的 DC 是哪台主机？
2. DNS 返回候选 DC 后，为什么还需要验证候选服务器？
3. `/force` 是否等同于清除全部 DNS 缓存？

## Task 6：AD 集成 DNS 与动态更新

普通 DNS 区域可以使用文件保存记录。AD 集成区域则将区域数据存储在 Active Directory 中，并通过 AD 复制机制传播到相应复制范围内的 DNS 服务器。

在 DNS 管理器中右键 corp.example.com，选择“属性”，查看“常规”选项卡中的区域类型、复制范围和动态更新配置。

```powershell
Get-DnsServerZone -Name corp.example.com |
    Select-Object ZoneName, ZoneType, IsDsIntegrated, DynamicUpdate
```

- `-Name`：指定区域名称。
- `Select-Object`：仅显示指定属性。

动态更新允许客户端或服务自动注册、刷新 DNS 记录。安全动态更新使用身份验证及记录权限控制更新行为，并不意味着所有已加入域的用户都能修改任意记录。

在 WS01 上以管理员身份执行：

```cmd
ipconfig /registerdns
```

该命令启动计算机已配置名称和地址的 DNS 动态注册。注册可能异步完成，不能将命令返回直接视为服务器已经接受更新。

在 SRV01 的 DNS 管理器中刷新区域并检查 WS01 的主机记录。域控制器的定位记录主要由 Netlogon 等相关组件负责注册，不应把客户端的 `/registerdns` 描述为注册全部 DC SRV 记录的命令。

### 练习

1. 当前区域是否为 AD 集成区域？
2. AD 集成 DNS 与文件存储区域有什么区别？
3. 安全动态更新是否意味着普通域用户可以修改所有记录？

## Task 7：排查错误的客户端 DNS 配置

本任务模拟企业中常见的故障：客户端的 IP 配置正常，但 DNS 服务器设置错误。网络连通性与名称解析是不同层次的问题。

首先记录当前适配器名称及 DNS 地址：

```powershell
Get-DnsClientServerAddress -AddressFamily IPv4
```

以下示例假定适配器名为 Ethernet；操作前应以实际名称为准。

```powershell
Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses 192.0.2.53
Clear-DnsClientCache
```

- `-InterfaceAlias`：指定需要修改的网络适配器。
- `-ServerAddresses`：设置该适配器使用的 DNS 服务器地址。

这些修改需要本地管理员权限，仅在实验快照中执行。

依次检查：

```powershell
Test-NetConnection 192.168.10.10 -Port 389
Resolve-DnsName srv01.corp.example.com -Type A -DnsOnly
Resolve-DnsName _ldap._tcp.dc._msdcs.corp.example.com -Type SRV -DnsOnly
```

```cmd
nltest /dsgetdc:corp.example.com /force
```

预期在无备用解析路径的实验环境中，IP 直连 LDAP 端口仍可成功，而 DNS 查询超时或失败，重新发现 DC 也可能失败。`-DnsOnly` 限制名称查询使用 DNS，不采用 LLMNR 或 NetBIOS 名称解析。

已有登录会话、Kerberos 票据或缓存域登录可能继续工作。因此不能仅凭桌面仍然可用判断域服务正常，也不应宣称 DNS 故障必然导致所有域用户立即退出。

### 恢复配置

```powershell
Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses 192.168.10.10
Clear-DnsClientCache
Resolve-DnsName _ldap._tcp.dc._msdcs.corp.example.com -Type SRV
```

```cmd
nltest /dsgetdc:corp.example.com /force
```

确认 DNS 查询与 DC 发现恢复。若真实环境原先使用 DHCP 下发 DNS，应恢复原配置方式，而不是一律写入静态地址。

### 练习

1. IP 直连成功但名称查询失败，优先检查哪项配置？
2. 为什么 DNS 故障不一定立即影响已经登录的用户？
3. 恢复后应使用什么命令验证 DC 发现？

## Task 8：从安全评估角度认识域 DNS

在授权的企业安全评估中，DNS 查询能够帮助我们建立对域环境的初步认识。与直接猜测服务器名称相比，查询服务记录能够提供更有依据的候选目标。

使用普通域用户在 WS01 上完成以下信息收集，不修改 DNS 配置或记录：

```cmd
ipconfig /all
nslookup -type=SRV _ldap._tcp.dc._msdcs.corp.example.com
nslookup -type=SRV _kerberos._tcp.corp.example.com
```

```powershell
Resolve-DnsName corp.example.com -Type NS
Resolve-DnsName srv01.corp.example.com -Type A
```

填写调查记录：域名、DNS 服务器地址、候选 DC 主机名、LDAP 和 Kerberos 服务端口、候选 DC 地址。

注意区分证据：NS 记录表明区域的权威名称服务器，不一定代表域控制器；SRV 记录表明服务位置，不证明服务正在运行；A 记录不证明主机身份。多个查询结果相互印证，才能形成更可靠的环境判断。

### 练习

1. 哪类记录可以提供域控制器候选名单？
2. DNS 服务器是否必然是域控制器？
3. DNS 查询能否直接证明某个域账户拥有管理员权限？

## 教师参考答案

| Task | 答案要点 |
|---|---|
| 1 | 192.168.10.10；192.168.10.10；不能，A 记录仅映射名称与地址 |
| 2 | A；不会；查询与修改是不同权限边界 |
| 3 | 不必然；仍存在 |
| 4 | A 记录没有服务定位语义；srv01.corp.example.com:389；相同优先级下相对选择权重 |
| 5 | SRV01；需要验证候选服务与能力；不等同 |
| 6 | 建议初始状态为 AD 集成；目录存储与 AD 复制；不能任意修改 |
| 7 | DNS 服务器配置；现有会话和缓存；nltest /dsgetdc:corp.example.com /force |
| 8 | SRV；不必然；不能 |

## WinLab 开发者附录

### 状态与行为契约

DNS 区域、资源记录、适配器 DNS 配置、客户端缓存和 DC Locator 缓存应分别建模。不能将 DNS 查询写成针对固定命令字符串返回预制文本的功能。

建议最小实现：区域包含名称、类型、集成状态、动态更新策略及记录集合；记录包含所有者名称、类型、TTL 和对应数据。客户端解析器依据适配器配置访问可用 DNS 服务，并维护独立缓存。DC Locator 使用 SRV 候选和服务验证结果，失败时返回合理错误。若尚未实现 LDAP Ping，可明确标记为逻辑模拟，不宣称真实协议兼容。

### 自动判题

| Task | 判题依据 |
|---|---|
| 1 | 学员答案与当前适配器、A 记录状态一致 |
| 2 | training A 记录真实写入区域，查询返回正确地址 |
| 3 | 清除客户端缓存后服务器记录仍存在 |
| 4 | SRV 查询结果包含正确目标、端口，答案来自当前记录 |
| 5 | DC Locator 返回符合候选验证条件的 DC |
| 6 | 区域属性正确；动态更新依据身份与记录权限处理 |
| 7 | 错误配置导致查询失败，恢复后查询与发现成功 |
| 8 | 调查答案与当前环境一致，无未授权修改 |

### E2E 验收

1. 初始化域、DNS 区域和主机记录，验证正常查询。
2. 通过图形界面新增 A 记录，命令行立即查询同一状态；删除记录后验证变化。
3. 验证 A、SRV、PTR 的独立语义；不存在的记录不得返回伪造成功。
4. 验证客户端缓存清除不影响服务器数据；DC Locator 缓存独立处理。
5. 设置不可达 DNS 地址，验证 IP 连通性与 DNS 查询结果分离；恢复配置后重新发现 DC。
6. 验证普通用户可以查询，但不能未经授权修改区域或任意记录。
7. 重置实验快照，确认记录、适配器配置与缓存恢复初始状态。

本节不要求实现完整 DNS 网络协议、真实 AD 复制或多站点拓扑。若相关功能未实现，应将对应任务标记为待支持，不能以固定输出替代行为验收。
