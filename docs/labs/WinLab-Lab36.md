# Lab 36：Active Directory 域与林

在前面的实验中，我们主要使用 Windows 本地账户登录计算机，并通过本地用户组、访问令牌和访问控制列表了解 Windows 如何管理身份与权限。这些机制在企业环境中仍然存在，但当计算机数量增加时，仅依赖本地账户会带来大量重复的管理工作。

假设一家企业拥有 200 台计算机。如果每台计算机都独立维护员工账户，那么员工入职、离职、密码修改和权限调整都可能涉及多台计算机。Active Directory 域服务（Active Directory Domain Services，AD DS）提供了一套集中管理身份、计算机和目录资源的机制。

本实验将建立对 AD 环境的基本认识，为后续学习域用户、Kerberos、LDAP、组策略和域权限打下基础。

> 本实验使用 WinLab 模拟环境。以下主机名、域名及初始状态为教案建议配置，并非已经验证存在的 WinLab 功能。命令以真实 Windows 为参考，涉及尚未实现的行为应在底层能力补齐后开放对应任务。

## 实验环境

| 名称 | 用途 |
| --- | --- |
| DC01 | 域控制器、DNS 服务器 |
| WS01 | Windows 客户端，初始处于工作组 |
| corp.example.com | AD DNS 域名 |
| CORP | NetBIOS 域名 |
| alice | 普通域用户 |
| WS01\\Administrator | 客户端本地管理员 |

建议预置一个域加入授权账户，由实验提供凭据。无需让普通学员持有 Domain Admins 成员凭据。

## Task 1：工作组与本地账户

### 计算机如何识别用户

在未加入域的 Windows 计算机中，本地账户由该计算机维护。对于普通成员计算机，本地账户信息保存在安全账户管理器（Security Accounts Manager，SAM）数据库中。

假设 WS01 和 WS02 都存在名为 alice 的本地账户。虽然用户名相同，但它们属于不同的安全主体，拥有不同的安全标识符（SID）。WS01 上的 alice 并不会因为名称相同而自动获得 WS02 上 alice 的权限。

工作组（Workgroup）是一种不依赖 AD 域成员关系的计算机组织方式。工作组名称本身不建立统一的身份认证体系，也不会自动授予成员计算机之间的访问权限。

### 查看当前计算机状态

在 WS01 中打开 PowerShell，执行：

```powershell
hostname
whoami
whoami /user
Get-CimInstance Win32_ComputerSystem |
    Select-Object Name, Domain, PartOfDomain
```

- `hostname`：显示当前计算机名称。
- `whoami`：显示当前安全上下文中的账户名称。
- `whoami /user`：显示当前用户的 SID。
- `PartOfDomain`：表示计算机是否加入 AD 域。
- `Domain`：在未加入域时通常显示工作组名称。

也可以通过 `sysdm.cpl` 打开“系统属性”，在“计算机名”选项卡中查看计算机名称和工作组信息。

此时应观察到 `PartOfDomain` 为 `False`。不要将工作组名称误认为 AD 域名。

### 练习

1. 当前计算机的名称是什么？
2. 当前登录账户属于哪台计算机？
3. 当前计算机是否已加入 AD 域？
4. 两台计算机上的同名本地账户是否必然具有相同 SID？

## Task 2：认识 Active Directory 域

AD 域（Domain）是一种逻辑管理和身份认证范围。域中可以保存用户、计算机、组等目录对象，并由域控制器提供相关目录和认证服务。

域用户不需要在每台成员计算机上分别创建同名本地账户。但是，拥有域账户并不意味着可以访问所有域成员计算机。登录权限、资源 ACL、组成员关系以及其他安全策略仍然决定实际访问能力。

例如，alice 可以使用 CORP 域账户在允许其登录的 WS01 上建立会话。当她访问文件服务器时，服务器仍需要判断她是否具有访问对应文件的权限。

需要区分三个过程：

| 过程 | 含义 |
| --- | --- |
| 身份识别 | 确定账户声称自己是谁 |
| 身份验证 | 验证账户身份是否可信 |
| 授权 | 判断该身份可以执行哪些操作 |

域集中管理身份，并不等于集中取消所有访问控制。

### 域名的不同表示

同一个域可以具有不同形式的名称：

- DNS 域名：`corp.example.com`。
- NetBIOS 域名：`CORP`。
- LDAP 可分辨名称（DN）：`DC=corp,DC=example,DC=com`。

用户登录名也可以采用不同形式，例如 `CORP\alice` 和 `alice@corp.example.com`。后者属于用户主体名称（UPN）形式。UPN 后缀可以独立配置，并非始终等于账户所在域的 DNS 名称。

### 练习

1. 写出实验域的 DNS 域名和 NetBIOS 域名。
2. 将 alice 的账户名称写成两种常见的域登录形式。
3. 一个员工拥有域账户，是否意味着他自动拥有域内所有文件的读取权限？

## Task 3：域控制器与目录服务

域控制器（Domain Controller，DC）是运行 AD DS 的服务器。它保存目录数据，并为域环境提供目录查询和身份认证等服务。

一个域可以拥有多个域控制器。多个可写域控制器通过复制机制同步目录数据，而只读域控制器（RODC）具有不同的写入和凭据缓存限制。

不要将域与域控制器混为一谈。域是逻辑结构，域控制器是提供服务的服务器。增加一台域控制器不意味着创建了一个新域。

在 DC01 上，通过“服务器管理器”中的“工具”菜单打开“Active Directory 用户和计算机”（`dsa.msc`）。展开 `corp.example.com`，观察目录树中的对象和容器。

在安装 Active Directory PowerShell 模块且能够连接目录服务的环境中，可以执行：

```powershell
Get-ADDomain
Get-ADDomainController -Filter * |
    Select-Object HostName, Domain, Site, IsReadOnly
```

`Get-ADDomain` 返回域的属性；`Get-ADDomainController` 返回域控制器信息。它们查询的是不同类型的数据。

### 练习

1. 实验环境中哪台服务器是域控制器？
2. 当前域有多少台域控制器？
3. 增加第二台同域域控制器是否会创建第二个域？

## Task 4：DNS 与域控制器发现

域成员计算机不能仅凭域名猜测域控制器的地址。AD 使用 DNS 中的服务定位记录（SRV）帮助客户端发现提供 LDAP、Kerberos 等服务的服务器。

在 WS01 中执行：

```powershell
ipconfig /all
nslookup -type=SRV _ldap._tcp.dc._msdcs.corp.example.com
```

观察 DNS 服务器配置以及 SRV 查询结果。SRV 记录包含目标主机名、端口、优先级和权重。随后客户端还需要解析目标主机名对应的地址。

也可以使用 PowerShell：

```powershell
Resolve-DnsName -Name _ldap._tcp.dc._msdcs.corp.example.com -Type SRV
```

进一步使用 Windows 域控制器定位工具：

```cmd
nltest /dsgetdc:corp.example.com
```

`nltest /dsgetdc` 请求定位指定域的域控制器。它不是单纯的 DNS 查询；真实 Windows 的 DC Locator 还会结合定位过程中的其他信息选择合适的域控制器。

### 对照实验

建议由 WinLab 提供一个可恢复的 DNS 配置错误场景：将客户端 DNS 指向不能解析实验 AD 域记录的服务器，观察定位失败，再恢复正确 DNS 配置并重新验证。应控制缓存因素，不能保证每次修改 DNS 后所有查询立即失败。

这解释了为什么企业中能够访问互联网，并不代表客户端一定能够正常加入域。

### 练习

1. 客户端当前使用哪台 DNS 服务器？
2. LDAP SRV 记录指向哪台主机？
3. SRV 记录与普通 A 记录有什么区别？
4. 客户端能够访问域控制器 IP，但无法发现域服务时，应优先检查哪项配置？

## Task 5：将计算机加入域

加入域并不只是修改计算机所属的组织名称。正常加入 AD 域时，客户端需要发现域控制器，使用具备相应权限的凭据建立或复用计算机账户，并建立与域之间的安全通道关系。

计算机账户也是一种安全主体，拥有自己的 SID 和账户密码。计算机账户的密码通常由系统自动管理，不是普通员工的登录密码。

### 图形化操作

在 WS01 中使用本地管理员登录：

1. 按下 `Win + R`，输入 `sysdm.cpl`。
2. 在“计算机名”选项卡中选择“更改”。
3. 在“隶属于”区域选择“域”。
4. 输入 `corp.example.com`。
5. 根据提示输入具有域加入权限的账户凭据。
6. 加入成功后重新启动计算机。

真实 Windows 中也可以通过管理员 PowerShell 完成操作：

```powershell
Add-Computer -DomainName corp.example.com -Credential (Get-Credential) -Restart
```

- `-DomainName`：指定目标 AD 域。
- `-Credential`：提供有权执行域加入操作的凭据。
- `-Restart`：完成操作后重新启动计算机。

### 验证域成员关系

重新启动后执行：

```powershell
Get-CimInstance Win32_ComputerSystem |
    Select-Object Name, Domain, PartOfDomain
Test-ComputerSecureChannel
```

在正常的成员计算机上，预期 `PartOfDomain` 为 `True`，安全通道检查成功。`Test-ComputerSecureChannel` 在域控制器上的行为不适合作为同样的验证依据。

在 DC01 中查询计算机对象：

```powershell
Get-ADComputer -Identity WS01 -Properties DNSHostName |
    Select-Object Name, SamAccountName, DNSHostName, SID, DistinguishedName
```

注意 `SamAccountName` 通常为 `WS01$`。末尾的 `$` 是常见的计算机账户命名形式，不代表该账户是域管理员。

### 练习

1. WS01 加入域后，`PartOfDomain` 的值是什么？
2. 在目录中找到 WS01 的计算机账户，记录其 SID。
3. 加入域是否会自动删除原来的本地账户？
4. 计算机账户与普通用户账户是否是同一个安全主体？

## Task 6：使用域账户登录

在 WS01 的登录界面选择“其他用户”，使用实验提供的 `CORP\alice` 凭据登录。

执行：

```cmd
whoami
whoami /user
whoami /groups
```

观察账户名称、用户 SID 和当前访问令牌中的组信息。然后退出会话，使用 `WS01\Administrator` 登录并重复检查。

两种登录方式使用的是不同的账户体系。域账户由 AD 管理，本地账户由成员计算机管理。加入域并不会使本地账户失去存在意义。

还可以观察环境变量：

```cmd
echo %USERDOMAIN%
echo %LOGONSERVER%
```

这些变量提供当前会话的环境信息，但不能单独证明每一次认证请求都由某台域控制器实时处理。例如，域成员计算机可能支持缓存域登录。

### 练习

1. 两次登录的 `whoami` 输出有何区别？
2. 两个账户的 SID 是否相同？
3. 普通域用户是否因为使用域账户登录而自动成为本地管理员？
4. 为什么不能仅凭用户名判断账户的权限？

## Task 7：目录对象与组织单位

Active Directory 使用对象表示目录中的资源。每个对象具有所属类及相应属性，例如用户对象可以包含登录名称，计算机对象可以包含 DNS 主机名。

组织单位（Organizational Unit，OU）用于在域内组织对象、委派管理权限以及作为组策略链接目标。OU 可以嵌套，但它本身不是安全组，也不会因为用户位于某个 OU 就自动授予文件访问权限。

打开“Active Directory 用户和计算机”，观察默认的 Users、Computers 和 Domain Controllers 节点。Users 和 Computers 通常是普通容器，而 Domain Controllers 是 OU。

使用具备相应权限的账户创建名为 Workstations 的 OU，并将 WS01 的计算机对象移动到该 OU。

在真实 AD PowerShell 环境中，对应操作为：

```powershell
New-ADOrganizationalUnit -Name Workstations -Path 'DC=corp,DC=example,DC=com'
Get-ADComputer WS01 | Move-ADObject -TargetPath 'OU=Workstations,DC=corp,DC=example,DC=com'
Get-ADComputer WS01 | Select-Object Name, SID, DistinguishedName
```

移动前后分别记录 SID 和 DistinguishedName。对象的 DN 会随着目录位置变化；同域内普通对象移动不会改变其 SID。

### 练习

1. WS01 移动后的完整 DN 是什么？
2. 移动操作是否改变了 WS01 的 SID？
3. OU 和安全组分别解决什么问题？
4. 将用户移动到名为 Administrators 的 OU，是否自动赋予管理员权限？

## Task 8：域树与林

域树（Domain Tree）由共享连续 DNS 命名空间的一个或多个域组成。例如 `corp.example.com` 与 `eu.corp.example.com` 可以构成父子域关系。

林（Forest）是 AD DS 中包含一个或多个域的最高层逻辑结构。同一林中的域共享架构和配置分区，并通过全局编录及林内信任关系支持跨域目录操作。

```text
Forest: corp.example.com
|
+-- Tree: corp.example.com
|   +-- Domain: corp.example.com
|   +-- Domain: eu.corp.example.com
|
+-- Tree: research.example.net
    +-- Domain: research.example.net
```

以上是概念示例，不表示当前实验已部署多个域。

父子域不是 OU。父子域具有各自的域目录分区和域级管理结构；OU 只是某个域内部的目录组织结构。

在 AD DS 安全设计中，林是重要的安全边界。同林不同域之间存在管理与认证上的关联，不能将同林子域视为与其他域完全隔离的安全环境。

在 DC01 中打开“Active Directory 域和信任关系”（`domain.msc`），查看当前域结构。也可以执行：

```powershell
Get-ADForest | Select-Object Name, RootDomain, Domains, GlobalCatalogs
Get-ADDomain | Select-Object DNSRoot, ParentDomain, ChildDomains, Forest
```

单域林仍然是一个完整的 AD 林，不需要存在子域才能称为林。

### 练习

1. 当前林的根域是什么？
2. 当前林包含多少个域？
3. `eu.corp.example.com` 如果被创建为子域，它是否只是一个 OU？
4. 一个林是否可以包含不连续的 DNS 域名？

## Task 9：从安全评估角度识别 AD 环境

在后续域安全实验中，首先需要确认当前身份、计算机成员关系、域名和域控制器。否则容易将本地权限误认为域权限，或将普通成员服务器误认为域控制器。

在 WS01 的普通域用户会话中，完成以下基础信息收集：

```cmd
hostname
whoami /all
ipconfig /all
nltest /dsgetdc:corp.example.com
```

结合前面使用过的 `Get-CimInstance Win32_ComputerSystem`，填写实验记录：

| 信息 | 学员记录 |
| --- | --- |
| 当前主机名 | |
| 当前账户及所属域 | |
| 当前用户 SID | |
| 计算机是否为域成员 | |
| AD DNS 域名 | |
| 域控制器主机名 | |
| 客户端 DNS 服务器 | |

这些信息是后续分析身份与访问权限的基础。当前任务只要求识别环境，不要求进行漏洞利用。

## 教师参考答案与验收

| Task | 核心验收 |
| --- | --- |
| 1 | 初始工作组状态；同名本地账户不等于同一 SID |
| 2 | 区分域名形式、认证与授权 |
| 3 | 识别 DC01；区分域与域控制器 |
| 4 | 正确查询 LDAP SRV 记录并识别目标主机 |
| 5 | WS01 成为域成员，目录中存在 WS01$，安全通道正常 |
| 6 | 正确区分域用户和本地账户的身份与 SID |
| 7 | WS01 位于 Workstations OU，DN 改变而 SID 不变 |
| 8 | 识别单域林，区分域、域树、林与 OU |
| 9 | 根据实际会话填写环境信息，而非照抄预设答案 |

## WinLab 实现与验收要求（不展示给学员）

- 本地 SAM 与 AD 目录身份分离，账户 SID 保持独立。
- 提供初始工作组状态、域加入权限检查、计算机账户及域成员关系。
- 域加入成功后，图形化系统属性、PowerShell 和目录查询应读取同一状态。
- DNS SRV 查询与域控制器定位应具有一致的服务发现结果；错误 DNS 场景应可恢复。
- 域登录与本地登录产生不同身份上下文；组信息应来自实际模拟令牌。
- OU 移动应更新 DN，保留 SID；OU 名称不得隐式赋权。
- 单域林查询应返回真实模拟状态；多域林与父子域本节仅要求概念教学，不强制实现。
- 自动判题应读取目录对象、成员状态及身份上下文，不应仅检查学员是否输入过某条命令。
- 重置实验后恢复 WS01 的初始工作组状态及目录初始数据，避免上一次实验影响后续学员。
- 所有命令和图形化入口均须在 WinLab 中单独验证；尚未支持的命令不得伪造成功输出。
