# Lab 50 — 服务账户与 SPN

## 实验介绍

企业中的应用程序往往需要长期运行。例如，数据库服务需要在无人登录时继续接受连接，Web 应用需要读取文件服务器中的数据。Windows 服务可以在指定账户的安全上下文中运行，不必依赖某个员工的桌面登录会话。

本节将配置一个模拟数据库服务，观察服务运行身份、目录账户、SPN 和 Kerberos 服务票据之间的关系。所有操作均限定在 WinLab 独立教学环境中。

## 实验环境

| 对象 | 用途 |
|---|---|
| corp.example.com / CORP | 实验域 |
| DC01 | 域控制器、DNS、KDC |
| WS01 | 域成员客户端 |
| SQL01 | 模拟数据库服务器 |
| alice | 普通域用户 |
| svc_sql | 专用域服务账户 |
| LabDatabase | 模拟 Windows 服务名称 |

实验预置 SQL01 的 DNS 记录、TCP 1433 模拟监听及数据库连接测试器。测试器属于 WinLab 教学工具，不是 Windows 原生命令。初始服务使用 NetworkService，专用账户尚未绑定服务。管理员操作和普通用户操作应使用独立会话。密码通过实验界面设置，不在命令行明文输入。

## Task 01 — 服务为什么需要账户？

Windows 服务是由服务控制管理器（SCM）管理的程序。服务启动时，系统为服务进程建立安全上下文。服务访问文件、注册表或网络资源时，使用的是相应安全上下文，而不是当前桌面用户的身份。

常见服务身份：

- LocalSystem：本机权限很高，访问域网络资源时通常使用计算机账户身份。
- LocalService：本机权限较低，访问网络时通常呈现匿名身份。
- NetworkService：本机权限较低，访问域网络资源时通常使用计算机账户身份。
- 专用域用户：可以使用独立的域身份访问被授权的网络资源。
- 虚拟服务账户：由系统管理的本机服务身份，访问域网络资源时通常使用计算机账户。
- gMSA：由 AD 管理密码的组托管服务账户，适用于受支持的服务和主机。

### 实际操作

在 SQL01 打开“服务”（services.msc），找到 LabDatabase，打开“属性 → 登录”。记录当前登录身份。再打开 PowerShell：

```powershell
Get-CimInstance Win32_Service -Filter "Name='LabDatabase'" |
    Select-Object Name, StartName, State, ProcessId
```

参数说明：

- `Win32_Service`：用于查询 Windows 服务配置和状态的 CIM 类。
- `-Filter`：限制返回的服务对象。
- `StartName`：服务配置的启动账户，不保证等于尚未重启的进程身份。
- `ProcessId`：运行中服务对应的进程标识。

使用 WinLab 进程观察器查看实际进程令牌。不要把服务配置字段当作运行时令牌的证据。

### 练习

1. 当前服务使用哪个账户运行？
2. Alice 注销桌面会话是否必然导致该服务停止？
3. NetworkService 与 LocalSystem 使用相同网络身份时，本机权限是否也相同？

## Task 02 — 创建专用服务账户

专用服务账户本质上仍然可以是普通 AD 用户对象。“服务账户”描述其用途，并不自动授予管理权限。将多个服务放在同一个高权限账户下运行，会扩大账户泄露或配置错误的影响范围。

### 实际操作

在 DC01 打开“Active Directory 用户和计算机”（dsa.msc），在预置的 Service Accounts OU 中创建 svc_sql。也可以使用以下命令完成同一操作（二选一）：

```powershell
$password = Read-Host '输入实验账户密码' -AsSecureString
New-ADUser -Name 'SQL Service' -SamAccountName svc_sql `
    -UserPrincipalName svc_sql@corp.example.com `
    -Path 'OU=Service Accounts,DC=corp,DC=example,DC=com' `
    -AccountPassword $password -Enabled $true
Get-ADUser svc_sql -Properties ServicePrincipalName,Enabled,PasswordLastSet
```

- `-SamAccountName`：传统域登录名称。
- `-UserPrincipalName`：UPN 登录名称。
- `-Path`：新对象所在的容器 DN。
- `-AccountPassword`：安全字符串形式的初始密码。
- `-Enabled`：启用账户；密码仍需满足有效密码策略。
- `-Properties`：请求默认属性集之外的目录属性。

在 SQL01 的“本地安全策略 → 本地策略 → 用户权限分配”中检查“作为服务登录”。为实验账户配置所需登录权利，确认没有适用的“拒绝作为服务登录”。服务管理界面也可能在配置账户时自动授予该权利；应观察实际结果。

在服务属性的“登录”选项卡中设置 CORP\svc_sql，保存后先观察旧进程，再重启服务。通过 CIM 查询和进程观察器分别检查配置与运行身份。

```powershell
Restart-Service -Name LabDatabase
Get-Service -Name LabDatabase
```

`-Name` 指服务内部名称，不一定等于显示名称。

### 预期现象

配置保存后，旧进程不会因此自动获得新的访问令牌。服务成功重启后，新进程才使用 svc_sql 的安全上下文。若密码或登录权利不满足要求，应出现启动失败，而不是自动回退到 LocalSystem。

### 练习

为什么不需要将 svc_sql 加入 Domain Admins？配置服务身份与授权服务访问数据目录有什么区别？

## Task 03 — SPN 标识的是什么？

DNS 帮助客户端找到服务器，SPN 帮助 Kerberos 找到服务身份。两者不是同一个数据库，也不承担相同职责。

以 `MSSQLSvc/sql01.corp.example.com:1433` 为例：

- MSSQLSvc：服务类别。
- sql01.corp.example.com：服务实例使用的主机名称。
- 1433：此实验中用于区分 SQL 服务实例的端口。

不同服务类别的 SPN 格式可能不同，不能认为所有 SPN 都必须包含端口。SPN 是 AD 账户的多值属性；一个账户可以关联多个服务名称。KDC 根据请求的服务名称查找对应账户，而不是通过扫描端口寻找服务进程。

### 实际操作

在 DC01 使用管理员会话查询初始状态：

```cmd
setspn -L CORP\svc_sql
setspn -Q MSSQLSvc/sql01.corp.example.com:1433
```

- `-L`：列出指定账户已注册的 SPN。
- `-Q`：查询匹配指定 SPN 的目录对象。

本实验初始不应存在该 MSSQLSvc 注册。真实 SQL Server 可能在启动时自动注册 SPN，取决于运行身份及目录权限；本实验采用手工注册以展示因果关系。

```cmd
setspn -S MSSQLSvc/sql01.corp.example.com:1433 CORP\svc_sql
setspn -L CORP\svc_sql
```

`-S` 在添加前检查重复注册。不要使用不检查重复的旧式添加方式。注册 SPN 需要相应目录写入权限。

### 练习

1. SPN 注册后是否会自动创建 DNS 记录？
2. SPN 注册后是否会自动启动数据库服务？
3. 这个 SPN 当前属于哪个目录账户？

## Task 04 — 从 SPN 到服务票据

当 Alice 使用 Kerberos 连接数据库时，客户端根据服务类型和目标名称构造 SPN，向 KDC 请求服务票据。KDC 查找对应账户，并使用该服务身份对应的长期密钥保护票据的加密部分。客户端获得票据及会话密钥，但不会获得服务账户的长期密钥。

### 实际操作

在 WS01 以 Alice 登录：

```cmd
whoami
klist
klist get MSSQLSvc/sql01.corp.example.com:1433
klist
```

- `whoami`：确认当前用户身份。
- `klist`：查看当前登录会话的 Kerberos 票据缓存。
- `klist get`：主动请求指定 SPN 的服务票据。

使用数据库连接测试器连接 SQL01，指定 Windows 集成身份验证，并检查实际认证协议。测试器在本实验中强制 Kerberos，不允许 NTLM 回退，以便区分故障阶段。

初始资源 ACL 只允许预置数据库读取组，Alice 尚未加入该组。因此票据申请应成功，但数据库资源读取被拒绝。由管理员授予 Alice 预定读取权限，注销并重新登录、重新连接后再次验证。

### 练习

为什么 klist 中存在服务票据，仍然可能无法读取数据库？服务账户密码是否会发送给 Alice？

## Task 05 — SPN 缺失与服务身份不匹配

名称解析、网络连通性、票据签发、服务端验证和资源授权是不同阶段。任何一处失败都可能表现为应用连接失败，但原因并不相同。

### 实际操作 A：缺少 SPN

管理员删除本实验的注册：

```cmd
setspn -D MSSQLSvc/sql01.corp.example.com:1433 CORP\svc_sql
```

`-D` 删除指定账户上的指定 SPN，不删除账户本身。

Alice 断开旧数据库会话，在自己的登录会话中执行 `klist purge`，再申请该服务票据。`purge` 清除当前会话的票据缓存，不直接关闭既有应用连接。

预期：DNS 和端口连通性仍正常，但新的 Kerberos 票据申请因服务主体无法找到而失败。恢复 SPN 后重新验证。

### 实际操作 B：身份不匹配

教师使用实验快照，将模拟服务运行身份改回 NetworkService 并重启，保留 svc_sql 上的 MSSQLSvc 注册。Alice 清除旧票据并重新连接。

预期：KDC 可以签发票据，但服务端不能使用当前配置的服务身份验证该票据。在真实环境中，这类错误可能表现为 KRB_AP_ERR_MODIFIED；具体应用提示并不固定。

恢复 svc_sql 运行身份并重启服务，再次建立新连接。整个实验不修改真实生产服务。

### 练习

填写故障表：DNS 是否成功、票据是否签发、服务端是否接受、资源是否允许。说明两种故障发生在哪一层。

## Task 06 — 服务别名与重复 SPN

同一服务器可以通过多个名称访问，但 DNS 别名存在不代表相应 Kerberos 服务名称已经注册。客户端如何构造 SPN 还取决于应用及名称规范化行为。

### 实际操作

在实验 DNS 中预置 `database.corp.example.com` 指向 SQL01。测试器明确请求别名对应的 SPN，先观察未注册时的结果，再由管理员注册：

```cmd
setspn -S MSSQLSvc/database.corp.example.com:1433 CORP\svc_sql
setspn -L CORP\svc_sql
```

在隔离环境中，使用预置的普通测试账户 svc_other 尝试通过 `setspn -S` 注册同一名称，观察重复检查拒绝。不得为了制造重复而绕过检查。

### 练习

一个账户能否拥有多个 SPN？同一个 SPN 为什么不应属于两个账户？为什么不能仅根据 DNS 别名推断真实应用请求的 SPN？

## Task 07 — 服务账户的生命周期

普通域服务账户的密码由管理员管理。密码轮换后，服务配置中的凭据可能需要同步更新；已有进程、旧票据和新登录请求的生命周期也不相同。

在教师控制的快照中重置 svc_sql 密码，保持服务配置不变，观察旧进程状态，然后尝试重启。实验规定旧密码已不可用于新服务登录，以避免真实环境中密码历史兼容行为干扰教学。更新服务凭据后恢复运行。

组托管服务账户（gMSA）提供由 AD 管理的密码生命周期，并限制哪些主机可以获取所需凭据。它不是无密码账户，也不自动具备管理员权限。部署涉及 KDS 根密钥、受支持的域环境和主机授权。

本节只要求通过教学观察器比较普通服务账户与 gMSA 的管理方式；完整 gMSA 配置留待后续实验。

### 练习

为什么密码轮换后不能只检查服务当前是否运行？gMSA 是否能够替代最小权限配置？

## Task 08 — 从安全评估角度检查服务账户

在授权的实验域中，普通域用户通常可以读取大量目录属性。目录中存在 SPN 的账户值得纳入服务身份资产清单，但不能仅凭 SPN 判定账户存在漏洞。

```powershell
Get-ADUser -LDAPFilter '(servicePrincipalName=*)' `
    -Properties ServicePrincipalName,Enabled,PasswordLastSet |
    Select-Object SamAccountName,Enabled,PasswordLastSet,ServicePrincipalName
```

- `-LDAPFilter`：使用 LDAP 过滤表达式；星号在这里表示属性存在。
- `-Properties`：请求服务名称及账户状态等属性。
- `Select-Object`：选择输出字段，不改变目录数据。

此命令只查询用户对象，不覆盖计算机账户和全部托管服务账户。完整资产检查应分别覆盖相关对象类别。

结合服务配置、目录组成员关系和实际资源权限，记录 svc_sql 的用途、SPN、运行主机、密码管理方式及授权范围。对比 DC01 的 4769 事件与客户端票据缓存，理解事件反映的是票据请求，而不是数据库读取成功。审核策略必须启用相应子类别；缓存复用也不保证产生新事件。

Kerberoasting 的风险与服务票据保护方式及服务账户密钥强度有关，并不意味着所有带 SPN 的账户均可被轻易破解。本节不进行凭据破解，重点是识别风险条件及合理的账户管理方式。

## 教师参考答案

- Task 01：初始 NetworkService；桌面注销通常不停止独立服务；网络身份相同不代表本机令牌相同。
- Task 02：服务只需运行所需权利及资源授权；配置身份不等于授予资源权限。
- Task 03：SPN 不创建 DNS 记录或服务进程；注册属于 svc_sql。
- Task 04：票据用于认证，资源 ACL 决定授权；客户端不会得到服务长期密钥。
- Task 05：缺少 SPN 在 KDC 查找阶段失败；身份不匹配在服务端验证阶段失败。
- Task 06：一个账户可有多个 SPN；同一服务名称需要唯一身份映射；客户端构造规则依应用而异。
- Task 07：旧进程可能继续运行；新登录可能失败；gMSA 不能替代最小权限。
- Task 08：SPN 是资产线索，不是漏洞结论；4769 不能证明资源访问成功。

## WinLab 开发与自动判题附录

### 状态模型

分别维护目录对象及 SID、SPN 索引、DNS 记录、服务配置身份、运行进程令牌、服务登录权利、凭据版本、KDC 票据、客户端缓存、服务会话、资源 ACL 和审核事件。教学观察器必须读取这些真实模拟状态，不得伪装成原生命令。

服务配置保存不应直接替换运行进程令牌；重启时执行服务登录检查。KDC 根据 SPN 索引查找账户，票据绑定对应服务身份和模拟密钥版本；服务端验证与资源授权分开执行。基础版本可使用抽象密钥标识，不需要实现真实密码学或暴露密码材料。

### E2E 验收标准

1. 初始服务配置和实际进程身份一致。
2. 创建普通服务账户不自动授予域管理权限。
3. 修改服务配置不直接改变旧进程令牌。
4. 正确凭据和登录权利允许服务重启。
5. 缺少必要登录权利时新服务登录失败。
6. SPN 注册不改变 DNS 或服务状态。
7. setspn -L 与 AD 属性查询返回一致状态。
8. 重复注册被拒绝且原映射保持不变。
9. 正常 SPN 可签发服务票据。
10. 有效票据不绕过数据库 ACL。
11. 删除 SPN 后，新票据请求失败，DNS 仍正常。
12. 服务身份不匹配时，票据签发与服务验证结果不同。
13. 恢复身份及注册后，新连接成功。
14. 清除票据缓存不直接删除已建立服务会话。
15. 密码轮换后按实验凭据规则验证新服务登录。
16. 4769 根据实际票据请求及审核配置生成。
17. 普通用户读取 SPN 不自动获得修改 SPN 的权限。
18. 教师重置快照后所有对象、票据和会话恢复初始状态。

### 实现边界

本教案以 Windows Server 2019 行为为参考，采用单域单 DC、明确指定 SPN 的模拟数据库服务。暂不要求真实 SQL Server、真实 Kerberos 网络互操作、跨域 SPN 唯一性检查或完整 gMSA 密码派生。当前仓库支持程度与实机兼容性尚未验证；上述结果为设计及验收预期，而非已通过的测试记录。
