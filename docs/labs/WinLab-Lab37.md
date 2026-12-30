# Lab 37：域控制器

上一节中，我们认识了域用户、域成员计算机以及 Active Directory 的逻辑结构。但是，域并不是在每台计算机上分别创建的一套账户。成员计算机需要能够找到提供目录和认证服务的服务器，这类服务器就是域控制器（Domain Controller，DC）。

本节从一台尚未配置 AD DS 的 Windows Server 开始，观察它成为域控制器前后的变化。学习重点不是记住安装向导的每一个按钮，而是理解每一步改变了什么，以及如何判断域控制器是否正常提供服务。

> WinLab 是模拟环境。本教案描述真实 Windows Server 2019 的参考行为；主机、命令、界面及状态转换均为建议实现契约，尚未在 WinLab 中验证。未实现的操作不应伪造成功输出。

## 实验环境

| 主机 | 地址（建议） | 初始状态 |
|---|---|---|
| SRV01 | 192.168.10.10 | 独立 Windows Server，本地管理员登录 |
| WS01 | 192.168.10.20 | 工作组客户端 |
| corp.example.com | — | 本节新建的林根域 |
| CORP | — | NetBIOS 域名 |

本节使用独立快照，不修改 Lab 36 的既有域。安装完成后 SRV01 仍叫 SRV01；提升域控制器不会自动修改计算机名。实验密码由环境提供，不在教案中硬编码。

## Task 1：普通服务器与域控制器

Windows Server 是操作系统，域控制器则是服务器在 AD 环境中承担的角色。安装 Windows Server 不代表已经部署 Active Directory。普通服务器可以提供文件共享、Web 服务或其他服务，却不一定保存域目录数据库。

域控制器保存本域的目录数据，并提供 LDAP 目录访问、Kerberos 认证等服务。一个域可以有多台域控制器；它们通过复制机制保持目录数据的一致性，而不是要求所有客户端始终联系同一台服务器。

### 查看服务器当前状态

在 SRV01 上打开 PowerShell：

```powershell
hostname
whoami
Get-CimInstance Win32_ComputerSystem |
    Select-Object Name, Domain, PartOfDomain, DomainRole
```

`DomainRole` 是计算机的域角色编号：

| 值 | 含义 |
|---|---|
| 0 | 独立工作站 |
| 1 | 成员工作站 |
| 2 | 独立服务器 |
| 3 | 成员服务器 |
| 4 | 备用域控制器（WMI 历史命名） |
| 5 | 主域控制器（WMI 历史命名） |

现代 AD 并不是传统 NT 域的主备模型。4 和 5 不应被理解为只有一台 DC 能够接受目录写入。

预期初始状态：`Name` 为 SRV01，`PartOfDomain` 为 False，`DomainRole` 为 2。通过 `sysdm.cpl` 打开“系统属性”，在“计算机名”选项卡中对照工作组信息。

### 练习

1. 当前服务器是否已经加入域？
2. Windows Server 与域控制器是否是同一个概念？
3. 一个域是否只能拥有一台域控制器？

## Task 2：安装 Active Directory 域服务角色

服务器角色是 Windows Server 提供的一组功能组件。AD DS 角色包含运行目录服务所需的组件，但安装这些组件之后，仍需要配置目录实例。

### 使用服务器管理器

1. 打开“服务器管理器”，选择“管理”→“添加角色和功能”。
2. 选择“基于角色或基于功能的安装”，选中 SRV01。
3. 勾选“Active Directory 域服务”，接受所需管理工具，完成安装。
4. 返回服务器管理器，观察通知区域中的后续配置提示。暂不执行提升操作。

### 使用 PowerShell 检查角色

```powershell
Get-WindowsFeature AD-Domain-Services
```

- `Get-WindowsFeature`：查询 Windows Server 的角色和功能。
- `AD-Domain-Services`：AD DS 角色的内部名称。

也可以用以下命令替代图形化安装，而不是重复安装：

```powershell
Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools
```

- `-Name`：指定角色名称。
- `-IncludeManagementTools`：同时安装适用的管理工具。

再次执行 Task 1 的 CIM 查询。预期角色已安装，但服务器仍为独立服务器，尚未成为域控制器。

### 练习

1. 安装 AD DS 角色后，服务器是否已经拥有可用的域？
2. 哪个属性可以用于检查计算机是否加入域？
3. 为什么安装管理工具并不意味着当前计算机就是 DC？

## Task 3：创建林并提升域控制器

提升（Promotion）是将服务器配置为域控制器的过程。部署向导提供三类不同操作：向现有域添加域控制器、向现有林添加域、添加新林。本实验没有现有目录，因此选择添加新林。

林根域是林中创建的第一个域。新林部署会建立目录数据库、域及林的初始配置，并创建相应的目录分区。域名应采用合理的 DNS 名称，而不是随意使用单标签名称。

### 图形化配置

在“服务器管理器”通知区域选择“将此服务器提升为域控制器”。

1. 选择“添加新林”，根域名输入 `corp.example.com`。
2. 在“域控制器选项”中保留适用的 DNS 服务器和全局编录选项；观察林与域功能级别。Windows Server 2019 不存在名为 Windows Server 2019 的 AD 功能级别，常见最高选项为 Windows Server 2016。
3. 设置目录服务还原模式（DSRM）密码。它用于目录服务恢复场景，不是普通域用户密码。
4. 检查 NetBIOS 域名 CORP，查看数据库、日志及 SYSVOL 路径。
5. 完成先决条件检查，确认无阻断错误后安装并重启。

PowerShell 等价操作（与图形化方式二选一）：

```powershell
Install-ADDSForest -DomainName 'corp.example.com' `
    -DomainNetbiosName 'CORP' -InstallDns
```

- `-DomainName`：指定新林的根域 DNS 名称。
- `-DomainNetbiosName`：指定域的 NetBIOS 名称。
- `-InstallDns`：安装并配置 DNS 服务。

命令会要求提供必要的 DSRM 密码并确认操作。实验不应跳过先决条件检查。

### 重启后验证

使用实验提供的域管理员账户登录，再执行：

```powershell
whoami
Get-ADDomain | Select-Object DNSRoot, NetBIOSName, DomainSID
Get-ADForest | Select-Object Name, RootDomain, Domains
```

预期 `DNSRoot` 为 corp.example.com，`NetBIOSName` 为 CORP，林根域为 corp.example.com。SID 应来自实际模拟目录，不能使用固定示例冒充查询结果。

### 练习

1. 为什么本实验选择添加新林而非添加域控制器到现有域？
2. DSRM 密码与域管理员密码有什么区别？
3. 提升操作是否自动把 SRV01 改名为 DC01？

## Task 4：目录数据库与目录对象

AD DS 使用目录数据库保存目录对象及其属性。默认数据库文件为 `%SystemRoot%\NTDS\ntds.dit`，事务日志通常也位于 NTDS 目录。目录服务运行期间应通过受支持的目录接口访问对象，而不是直接编辑数据库文件。

目录数据库并不只是用户密码的集合。用户、计算机、组、组织单位以及目录配置等数据共同构成 AD 的管理基础。不同目录分区具有不同的复制范围。

### 查看目录服务

```powershell
Get-Service NTDS
Get-ADRootDSE | Select-Object defaultNamingContext, configurationNamingContext, schemaNamingContext
```

`Get-Service NTDS` 查询 AD DS 服务状态；`Get-ADRootDSE` 查询 LDAP RootDSE 提供的目录信息。预期默认命名上下文为 `DC=corp,DC=example,DC=com`。

打开“服务器管理器”→“工具”→“Active Directory 用户和计算机”，展开 corp.example.com，观察 Users、Computers 和 Domain Controllers 等容器或组织单位。注意 Users 和 Computers 默认是容器，而 Domain Controllers 是组织单位。

```powershell
Get-ADComputer -Filter * | Select-Object Name, DistinguishedName
```

- `-Filter *`：查询符合范围内全部计算机对象。
- `DistinguishedName`：对象在目录中的可分辨名称。

### 练习

1. 目录数据库默认文件名是什么？
2. 默认命名上下文对应哪个域？
3. 找出 SRV01 计算机对象所在的组织单位。

## Task 5：SYSVOL 与 NETLOGON

目录数据库并不负责保存所有组策略文件。SYSVOL 是域控制器上用于分发组策略文件及相关脚本的共享目录树。组策略的目录对象和文件内容分别保存在 AD 与 SYSVOL 中，两者共同构成策略。

NETLOGON 共享通常指向 SYSVOL 域目录下的 scripts 文件夹，用于提供登录脚本等内容。现代新建域使用 DFS Replication（DFSR）复制 SYSVOL。

```powershell
Get-SmbShare -Name SYSVOL,NETLOGON |
    Select-Object Name, Path
```

- `-Name`：指定需要查询的共享名称。
- `Path`：共享对应的服务器本地路径。

在文件资源管理器地址栏输入 `\\SRV01\SYSVOL`，观察域目录和 Policies、scripts 文件夹。不要修改默认策略文件。

共享存在是 DC 初始化的重要信号，但不能单凭共享存在就认定整个域健康。

### 练习

1. SYSVOL 与 ntds.dit 的职责有什么区别？
2. NETLOGON 共享是否等同于 Netlogon 服务？
3. 为什么只检查 SYSVOL 共享不足以证明域控制器健康？

## Task 6：域控制器提供哪些网络服务

客户端需要通过网络访问目录、认证及相关服务。常见端口如下（并非完整防火墙规则）：

| 服务 | 常见端口 | 作用 |
|---|---|---|
| DNS | TCP/UDP 53 | 名称解析及服务发现 |
| Kerberos | TCP/UDP 88 | 身份认证及票据服务 |
| LDAP | TCP/UDP 389 | 目录访问；UDP 用于部分发现操作 |
| LDAPS | TCP 636 | TLS 保护的 LDAP，需要适当证书 |
| SMB | TCP 445 | 共享访问等 |
| RPC Endpoint Mapper | TCP 135 | RPC 端点发现，另需动态端口 |
| Global Catalog | TCP 3268/3269 | 全局编录查询，后者使用 TLS |

在 SRV01 上查看服务：

```powershell
Get-Service NTDS,KDC,Netlogon,DNS,DFSR |
    Select-Object Name, Status
```

在 WS01 上测试 TCP 连通性：

```powershell
Test-NetConnection 192.168.10.10 -Port 389
Test-NetConnection 192.168.10.10 -Port 88
```

`-Port` 指定 TCP 目标端口。`TcpTestSucceeded` 为 True 只说明 TCP 连接成功，不代表 LDAP 查询或 Kerberos 认证已经成功。该命令不测试 UDP。

### 练习

1. LDAP 与 Kerberos 分别承担什么职责？
2. TCP 636 不可达是否必然表示 AD DS 故障？
3. 为什么不能仅凭开放 389 端口就确定目标是域控制器？

## Task 7：客户端如何发现域控制器

客户端通常通过 DNS SRV 记录发现能够提供指定服务的服务器。SRV 记录包含服务目标、端口、优先级和权重等信息。发现过程与域账户认证是不同的阶段。

在 WS01 的 DNS 客户端设置中，将实验 DNS 指向 192.168.10.10，然后执行：

```powershell
Resolve-DnsName -Name '_ldap._tcp.dc._msdcs.corp.example.com' -Type SRV -Server 192.168.10.10
nltest /dsgetdc:corp.example.com /force
```

- `-Type SRV`：查询服务定位记录。
- `-Server`：指定本次查询使用的 DNS 服务器。
- `/dsgetdc:`：通过 DC Locator 查找指定域的域控制器。
- `/force`：强制重新发现，避免仅使用已有缓存。

观察 SRV 记录的目标主机和端口，以及 nltest 返回的 DC 名称、域名、地址和能力标志。预期目标为 SRV01.corp.example.com。发现成功不表示 WS01 已加入域。

### 对照实验

在隔离快照中将 WS01 的 DNS 改为不掌握实验域记录的解析器，重新执行发现操作。观察失败现象；恢复正确 DNS 后重新验证。若模拟环境尚未实现 DNS 负向路径，本任务标记待实现，不以固定报错代替真实状态变化。

### 练习

1. SRV 记录与普通 A 记录有什么区别？
2. 为什么能 ping 通服务器仍可能找不到域控制器？
3. 发现 DC 成功是否代表客户端已加入域？

## Task 8：检查域控制器健康状态

域控制器提升完成后，需要分别检查目录服务、DNS 注册、共享及发现能力。Windows 提供 dcdiag 进行诊断。

在 SRV01 的提升权限终端中执行：

```cmd
dcdiag /test:Advertising
dcdiag /test:NetLogons
dcdiag /test:DNS
```

- `/test:Advertising`：检查 DC 是否正常通告其服务能力。
- `/test:NetLogons`：检查相关共享访问等条件。
- `/test:DNS`：检查 DNS 相关配置和注册情况。

阅读每项测试的实际结果，不要求所有环境输出完全相同。通过测试也不意味着整个域不存在安全问题。单 DC 环境无法证明多 DC 复制正常；复制验证留给后续课程。

从安全评估角度，域控制器是集中身份基础设施。识别它应综合域发现、目录信息、服务与主机角色，而非只依赖主机名或单个开放端口。健康检查与权限评估也应分别进行。

### 独立练习

使用新的终端，不查看前面操作记录，确认：

1. 当前域的 DNS 名称和 NetBIOS 名称。
2. 域控制器的主机名和目录对象 DN。
3. AD DS 服务是否运行。
4. SYSVOL 和 NETLOGON 是否存在。
5. WS01 能否发现该域的 DC，以及 WS01 是否已经加入域。
6. 说明角色安装成功、DC 提升成功、客户端发现成功三者的区别。

## 教师参考答案与判题

| Task | 核心答案或验收条件 |
|---|---|
| 1 | 初始独立服务器，DomainRole=2；一个域可有多个 DC |
| 2 | 角色已安装但未提升，域状态不应提前变化 |
| 3 | 创建新林及根域，目录可查询，SRV01 名称不变；DSRM 用于恢复 |
| 4 | ntds.dit；默认命名上下文对应 corp.example.com；DC 对象位于 Domain Controllers OU |
| 5 | SYSVOL/NETLOGON 共享存在；共享与服务不是同一概念 |
| 6 | LDAP 目录访问、Kerberos 认证；TCP 连通不等于应用层成功 |
| 7 | 正确 DNS 可发现 DC；错误 DNS 产生真实失败；客户端仍可处于工作组 |
| 8 | 独立诊断结果由实际状态生成，不能只返回统一成功 |

## WinLab 开发者附录（不展示给学员）

建议将本节实现为可重置的独立场景。以下为待验证能力清单，不代表仓库已经具备这些功能。

- 服务器角色状态与域角色状态分离：安装 AD DS 不得直接创建域或 DC。
- 提升操作具备先决条件、待重启及生效状态；成功后创建林、域、目录分区、DC 计算机对象及服务状态。失败不应留下可查询的半成品域。
- 目录对象 SID、DN、域名与 PowerShell、GUI 查询共享同一数据源；不模拟真实密码材料或可导出的凭据数据库。
- DSRM 凭据与普通域身份分离；不在界面、日志或判题接口回显密码。
- SYSVOL、NETLOGON、服务状态及 DNS SRV 记录由实际模拟状态派生；DNS 错配必须影响发现结果。
- 判题读取结构化状态而非匹配学员命令字符串；GUI 和命令行完成同一操作应得到相同判题结果。
- 最小 E2E：初始独立服务器→角色安装→仍未提升→创建新林→重启生效→目录查询→共享检查→正确 DNS 发现→错误 DNS 发现失败→恢复 DNS→重置场景。
- 不要求本节实现真实 NTDS 数据库格式、真实网络监听或多 DC 复制；如果这些能力仅为教学模拟，界面与诊断结果必须明确反映模拟边界。

下一节：Lab 38 — AD DNS。
