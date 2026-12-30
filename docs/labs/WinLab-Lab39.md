# Lab 39：Active Directory 用户账户

在工作组中，每台计算机独立管理自己的本地账户。即使两台计算机上都有名为 alice 的用户，它们也不是同一个安全主体。加入域之后，用户可以使用由 Active Directory 管理的身份访问不同的域成员计算机和网络资源，而不必在每台计算机上重复创建账户。

本节从创建一名新员工的账户开始，观察账户属性、登录名称、安全标识符以及账户状态如何影响实际登录。最后，我们将从安全评估的角度重新审视这些信息。

> 以 Windows Server 2019 为参考。命令输出与界面行为为预期教学结果，尚未在 WinLab 中逐项验证。

## 实验环境

| 对象 | 配置 |
|---|---|
| SRV01 | 192.168.10.10，域控制器、DNS 服务器 |
| WS01 | 192.168.10.20，域成员客户端 |
| FS01 | 192.168.10.30，成员文件服务器 |
| 域 | corp.example.com（CORP） |
| 组织单位 | OU=Employees,DC=corp,DC=example,DC=com |
| 初始账户 | 域管理员、普通域用户 bob、WS01 本地用户 alice |

使用独立实验快照。管理员操作在 SRV01 上完成；普通用户登录和身份检查在 WS01 上完成。客户端能够正常发现域控制器。实验密码由环境提供，仅用于本实验，不使用真实账户凭据。

## Task 1：本地用户与域用户

Windows 使用安全主体（Security Principal）表示能够参与身份验证和访问控制的身份。用户账户是其中一种安全主体。账户名便于人类识别身份，而系统使用安全标识符（Security Identifier，SID）区分安全主体。

本地用户保存在计算机的本地账户数据库中；域用户是 Active Directory 中的目录对象。域成员仍然可以拥有本地用户，加入域并不会删除原有本地账户。

### 查看本地账户

在 WS01 上打开“计算机管理”→“系统工具”→“本地用户和组”→“用户”。也可以运行 `lusrmgr.msc` 打开管理单元。

在 PowerShell 中执行：

```powershell
Get-LocalUser | Select-Object Name,Enabled,SID
```

- `Get-LocalUser`：读取当前计算机的本地用户。
- `Select-Object`：选择需要显示的属性，不修改账户。
- `Enabled`：账户是否启用。
- `SID`：账户的安全标识符。

找到本地 alice。注意，这个命令不会列出域中所有用户。域控制器也不具有与普通成员计算机相同的本地账户管理方式。

### 查看域账户

在 SRV01 上打开“服务器管理器”→“工具”→“Active Directory 用户和计算机”，或者运行 `dsa.msc`。展开 corp.example.com，查看 Users 容器与 Employees 组织单位。

```powershell
Get-ADUser -Filter * | Select-Object Name,SamAccountName,SID
```

- `-Filter *`：匹配搜索范围内的所有用户对象。
- `SamAccountName`：兼容旧式 Windows 登录方式的账户名称。

此命令需要 ActiveDirectory PowerShell 模块以及可用的目录服务连接。普通域用户通常也能够读取许多目录属性，并不需要为了查询而授予域管理员权限。

### 练习

1. 本地 alice 保存在哪台计算机的账户数据库中？
2. `Get-LocalUser` 能否用于列出所有域用户？
3. 加入域之后，WS01 原有的本地账户是否消失？

## Task 2：创建域用户

企业为新员工创建账户时，通常需要填写姓名、登录名、初始密码和组织归属。姓名用于展示，登录名用于定位账户，密码用于证明身份。这些字段承担不同职责。

### 使用图形化工具创建账户

在“Active Directory 用户和计算机”中右键单击 Employees 组织单位，选择“新建”→“用户”。填写以下信息：

| 字段 | 值 |
|---|---|
| 名 | Alice |
| 姓 | Chen |
| 用户登录名 | alice |
| UPN 后缀 | corp.example.com |
| 旧式登录名 | CORP\alice |

设置实验初始密码。本节暂不勾选“用户下次登录时须更改密码”，以便先观察正常登录；在 Task 6 中单独测试该选项。保持账户启用，不勾选“密码永不过期”。

创建完成后打开用户属性，观察“常规”“账户”“隶属于”和“对象”等选项卡。“对象”选项卡可能需要先在“查看”菜单中启用“高级功能”。

### 使用 PowerShell 创建第二个用户

```powershell
$password = Read-Host '输入实验初始密码' -AsSecureString
New-ADUser -Name 'David Lin' `
  -GivenName David -Surname Lin `
  -SamAccountName david `
  -UserPrincipalName david@corp.example.com `
  -Path 'OU=Employees,DC=corp,DC=example,DC=com' `
  -AccountPassword $password -Enabled $true
```

- `-AsSecureString`：以 SecureString 接收输入，不直接回显密码。
- `-Name`：目录对象名称，通常对应用户对象的 CN。
- `-GivenName`、`-Surname`：名和姓。
- `-SamAccountName`：旧式登录名。
- `-UserPrincipalName`：用户主体名称（UPN）。
- `-Path`：指定对象所在的容器或组织单位。
- `-AccountPassword`：设置初始密码，仍需满足有效密码策略。
- `-Enabled`：指定账户是否启用。

```powershell
Get-ADUser david | Format-List Name,SamAccountName,UserPrincipalName,Enabled,DistinguishedName
```

确认 david 已创建并启用。不要重复运行创建命令；相同命名位置下的同名对象会发生冲突。

### 练习

1. Alice 的 UPN 是什么？
2. David 位于哪个组织单位？
3. 创建用户是否意味着该用户自动成为域管理员？

## Task 3：认识用户对象的属性

AD 不只是用户名和密码的集合。每个用户都是具有对象类和一组属性的目录对象。管理工具通过这些属性展示账户信息，目录服务也根据其中一些属性执行身份验证和账户管理。

```powershell
Get-ADUser alice -Properties DisplayName,Department,Title,UserPrincipalName,ObjectGUID |
  Format-List Name,DisplayName,Department,Title,SamAccountName,UserPrincipalName,DistinguishedName,SID,ObjectGUID
```

- `-Properties`：请求默认返回集合之外的属性。
- `Format-List`：按属性列表显示结果。

| 属性 | 含义 |
|---|---|
| cn / Name | 对象名称 |
| displayName | 展示名称 |
| sAMAccountName | 旧式登录名 |
| userPrincipalName | UPN 登录名 |
| distinguishedName | 对象在目录中的完整名称（DN） |
| objectGUID | 对象的全局唯一标识符 |
| objectSid | 安全主体的 SID |
| department / title | 部门和职位信息 |

DN 由一系列相对可分辨名称组成。例如 `CN=Alice Chen,OU=Employees,DC=corp,DC=example,DC=com` 表示对象所在的目录位置。它不是文件系统路径，也不是登录名。

### 修改业务属性

```powershell
Set-ADUser alice -Department Finance -Title Analyst -DisplayName 'Alice Chen'
Get-ADUser alice -Properties Department,Title,DisplayName
```

- `-Department`：部门。
- `-Title`：职位。
- `-DisplayName`：显示名称。

观察图形化工具中的对应字段。将部门设为 Finance 不会自动授予财务共享目录权限；除非另外配置了基于属性的授权机制，否则这些业务属性只是目录信息。

### 练习

1. 写出 Alice 的 DN。
2. 修改 DisplayName 会不会自动修改 UPN？
3. 为什么不能仅凭 Department 判断用户拥有某个文件夹的访问权限？

## Task 4：登录名称与 SID

在 WS01 登录界面选择“其他用户”。Windows 支持通过不同的名称形式指定账户所属的身份范围。

| 输入 | 目标身份 |
|---|---|
| `CORP\alice` | CORP 域中的 alice |
| `alice@corp.example.com` | 通过 UPN 指定的域用户 |
| `.\alice` | 当前计算机的本地 alice |
| `WS01\alice` | WS01 的本地 alice |

实际输入时使用单个反斜杠。依次使用本地 alice 和域 alice 登录，每次切换前注销当前会话。

```cmd
whoami
whoami /user
whoami /groups
```

- `/user`：显示当前身份及其 SID。
- `/groups`：显示当前访问令牌中的组 SID 和相关属性。

记录两个 alice 的 SID。SID 常见形式为 `S-1-5-21-...-RID`，其中域 SID 或计算机账户域 SID 标识所属安全范围，末尾的 RID 标识该范围中的主体。不要将示例中的数字当成固定值。

### 比较改名前后的身份

在 SRV01 上先记录域 alice 的 SID 与 ObjectGUID，再修改对象名称：

```powershell
$before = Get-ADUser alice
Rename-ADObject -Identity $before.DistinguishedName -NewName 'Alice Chen Updated'
$after = Get-ADUser alice
$before.SID -eq $after.SID
$before.ObjectGUID -eq $after.ObjectGUID
$after.DistinguishedName
```

- `-Identity`：指定需要修改的目录对象。
- `-NewName`：指定新的相对对象名称。

预期两项比较均为 True，而 DN 中的 CN 发生变化。该操作不会自动修改 sAMAccountName 或 UPN。实验后将对象名称恢复为 Alice Chen。

如果删除一个用户再创建同名用户，新对象通常具有不同的 SID 和 ObjectGUID。因此同名不代表同一个安全主体，原先授予旧 SID 的权限也不会仅凭名称自动转移。

### 练习

1. 两个 alice 的 SID 是否相同？
2. 重命名 CN 后，哪些标识发生变化？
3. 删除并重新创建同名账户能否自动继承原账户的访问权限？

## Task 5：域用户登录与访问令牌

用户提交登录凭据后，系统需要验证身份，并建立登录会话。成功登录并不意味着用户拥有所有资源的访问权限。Windows 使用访问令牌描述当前进程的安全上下文，其中包括用户 SID、组 SID 和特权等信息。

在正常的域交互式登录场景中，客户端可以联系域控制器完成域身份验证。Kerberos 是 AD 域中的主要认证协议；某些场景可能使用其他机制或缓存登录。这里先观察结果，不把所有成功登录都解释为一次新的 Kerberos 认证。

在 WS01 使用 CORP\alice 登录：

```cmd
whoami /all
klist
```

- `/all`：显示当前令牌的用户、组和特权等信息。
- `klist`：查看当前登录会话的 Kerberos 票据缓存。

在正常在线 Kerberos 登录的实验配置中，预期能够观察到域用户身份和 TGT。TGT 用于后续向 KDC 请求服务票据，它不是访问令牌，也不是用户密码。

### 访问资源

在资源管理器地址栏输入 `\\fs01.corp.example.com\Public`。该共享预先允许普通域用户读取。

```cmd
dir \\fs01.corp.example.com\Public
klist
```

观察访问是否成功，以及缓存中是否出现或已有 CIFS 服务票据。若服务票据之前已经取得，不应要求每次访问都生成新票据。

再尝试打开预先仅授权给财务组的 `\\fs01.corp.example.com\Finance`。初始 alice 不属于该组，预期拒绝访问。

身份验证回答“你是谁”，授权回答“你能做什么”。两个共享使用同一个域身份，访问结果仍然可以不同。

### 练习

1. 当前访问令牌中的用户 SID 属于本地还是域账户？
2. TGT 与访问令牌是否是同一个对象？
3. 为什么能够登录域却无法打开 Finance 共享？

## Task 6：密码管理与账户状态

管理员可以禁用账户、重置密码、设置账户到期时间或要求用户下次登录时修改密码。这些操作的作用不同，不能统一理解为“删除账户”。

### 禁用与启用账户

在 SRV01 的用户管理界面右键单击 Alice，选择“禁用账户”。也可以执行：

```powershell
Disable-ADAccount -Identity alice
Get-ADUser alice | Select-Object SamAccountName,Enabled
```

- `-Identity`：指定目标账户。

在 WS01 注销 Alice，并在域控制器可达的情况下重新尝试域登录。预期新的在线登录失败。禁用账户不会保证立即终止所有已有会话，也不会直接删除客户端已有的访问令牌。

```powershell
Enable-ADAccount -Identity alice
```

重新登录验证恢复。

### 重置密码与强制修改密码

```powershell
$newPassword = Read-Host '输入新的实验密码' -AsSecureString
Set-ADAccountPassword -Identity alice -Reset -NewPassword $newPassword
Set-ADUser alice -ChangePasswordAtLogon $true
```

- `-Reset`：管理员重置密码，不要求提供用户旧密码；需要相应权限。
- `-NewPassword`：新的密码。
- `-ChangePasswordAtLogon`：要求用户下次登录时修改密码。

使用支持密码修改的在线交互式登录界面登录 Alice，按提示修改密码。再次查询账户状态，观察 `pwdLastSet` 的变化。设置下次登录修改密码通常会将该属性置为 0，完成密码修改后更新为实际时间值。

### 查看密码策略

```powershell
Get-ADDefaultDomainPasswordPolicy | Format-List MinPasswordLength,ComplexityEnabled,MaxPasswordAge,LockoutThreshold,LockoutDuration
Get-ADUserResultantPasswordPolicy -Identity alice
```

第一条命令读取默认域密码策略；第二条命令查询适用于用户的结果细粒度密码策略。如果没有适用的细粒度策略，应结合默认域策略理解结果。

| 状态 | 含义 |
|---|---|
| Disabled | 管理员禁用账户 |
| LockedOut | 账户因锁定策略进入锁定状态 |
| PasswordExpired | 密码已过期 |
| AccountExpirationDate | 账户本身的到期时间 |

这些状态需要分别判断。密码到期与账户到期不是同一件事。

### 练习

1. 禁用账户是否删除目录对象？
2. 管理员重置密码与用户修改密码有什么区别？
3. 默认域密码策略是否一定是所有用户的最终有效策略？

## Task 7：从目录属性理解账户安全状态

`userAccountControl` 是 AD 用户账户的位标志属性。多个标志可以同时存在，因此不能把整个数值简单理解为一个枚举值。

```powershell
Get-ADUser alice -Properties userAccountControl,LockedOut,PasswordNeverExpires,PasswordLastSet,AccountExpirationDate |
  Format-List SamAccountName,Enabled,userAccountControl,LockedOut,PasswordNeverExpires,PasswordLastSet,AccountExpirationDate
```

| 标志 | 十六进制值 | 含义 |
|---|---|---|
| ACCOUNTDISABLE | 0x0002 | 账户禁用 |
| NORMAL_ACCOUNT | 0x0200 | 普通用户账户类型 |
| DONT_EXPIRE_PASSWORD | 0x10000 | 密码不受通常的到期要求限制 |
| SMARTCARD_REQUIRED | 0x40000 | 要求智能卡交互式登录 |

```powershell
$u = Get-ADUser alice -Properties userAccountControl
($u.userAccountControl -band 0x0002) -ne 0
```

- `-band`：按位与运算，用于提取特定位。
- `-ne 0`：判断该位是否存在。

禁用 Alice 后再次查询，观察禁用位的变化，随后恢复账户。其他标志应保持原状。锁定和密码过期等计算状态应通过对应的计算属性或有效状态读取，不应仅从静态 userAccountControl 数值推断。

### 练习

1. 0x0202 同时包含哪些标志？
2. 为什么查询某个标志时需要按位运算？
3. 为什么密码永不过期并不意味着密码为空？

## Task 8：从安全评估角度查看域用户

在经过授权的域安全评估中，普通域账户往往可以读取目录中的大量基础信息。这些信息有助于理解组织结构和账户管理情况，但目录可读并不等于拥有修改权限。

在 WS01 使用普通域用户登录，实验镜像需预装 AD 管理工具。执行：

```powershell
Get-ADUser -Filter 'Enabled -eq $true' -SearchBase 'OU=Employees,DC=corp,DC=example,DC=com' -Properties Department,PasswordNeverExpires |
  Select-Object SamAccountName,Department,PasswordNeverExpires
```

- `-Filter`：指定目录搜索条件。
- `-SearchBase`：限定搜索起始位置。
- `-Properties`：读取额外属性。

观察哪些用户启用、属于哪些部门、是否设置密码永不过期。密码永不过期可以是需要进一步核实的管理风险，但不能据此证明账户已被入侵。

尝试以普通 Alice 身份修改 David 的部门属性。实验初始 ACL 未委派该权限，预期操作被拒绝：

```powershell
Set-ADUser david -Department Finance
```

使用管理员身份确认 David 的属性未被修改。这里的重点是读取与写入权限的区别，而不是寻找绕过授权的方法。

### 综合练习

提交 Alice 的 UPN、SID、DN、启用状态，以及本地 Alice 与域 Alice 的 SID 比较结果。解释为什么目录可读、域登录成功和共享访问成功分别属于不同的安全判断。

## 教师参考答案

| Task | 关键答案 |
|---|---|
| 1 | WS01 本地账户数据库；不能；不会消失 |
| 2 | alice@corp.example.com；Employees OU；不会自动成为管理员 |
| 3 | CN=Alice Chen,OU=Employees,DC=corp,DC=example,DC=com；不会；部门属性本身不是授权 |
| 4 | SID 不同；DN 改变而 SID/GUID 不变；新账户不自动继承旧 SID 权限 |
| 5 | 域 SID 范围；不是；共享授权不满足 |
| 6 | 不删除；重置与凭旧密码修改不同；细粒度策略可能覆盖默认策略 |
| 7 | NORMAL_ACCOUNT 与 ACCOUNTDISABLE；标志可组合；到期策略与密码内容无关 |
| 8 | 读取权限不代表写入权限；普通用户修改 David 失败且属性不变 |

## WinLab 开发与验收附录（不展示给学员）

### 状态模型

- 本地账户与域账户使用独立身份存储，允许同名，SID 不得相同。
- 用户对象至少保存 GUID、SID、CN、DN、sAMAccountName、UPN、业务属性、账户控制位、密码更新时间与有效状态。密码不得以明文形式出现在目录查询、日志或判题数据中。
- CN 重命名更新 DN，不重新生成 SID/GUID；删除后重新创建应生成新标识。
- 图形化管理工具和命令行共享同一目录状态，权限检查位于共同服务层。
- 登录会话、访问令牌、票据缓存与账户对象分别建模。禁用账户影响新的在线登录，不直接重写已有令牌。
- 共享访问依据实际身份和权限判断，不根据用户名或部门字符串硬编码。

### 自动判题与 E2E

| 验收项 | 状态断言 |
|---|---|
| 创建用户 | OU 中存在 alice 和 david，标识唯一，账户启用 |
| 属性修改 | GUI 与命令读取一致，部门与职位持久化 |
| 登录身份 | 本地及域 alice 的令牌 SID 分别匹配各自账户 |
| 重命名 | DN 更新，SID/GUID 不变，登录名不变 |
| 资源访问 | Public 允许读取，Finance 拒绝未授权用户 |
| 禁用恢复 | 在线新登录失败，启用后恢复，已有会话行为独立 |
| 密码修改 | 强制修改状态可观察，修改完成后清除要求 |
| 位标志 | 禁用位正确切换，不破坏其他位 |
| 权限边界 | 普通用户可读允许属性，未授权写入失败且无副作用 |

E2E 应从独立快照开始，使用真实模拟操作驱动状态变化，并通过第二个接口交叉验证。判题不得仅匹配终端输出字符串。若当前版本缺少 AD PowerShell 模块、密码修改界面或票据模型，应登记为实现缺口，不使用预制成功输出代替功能。此附录是开发目标，未核对当前仓库实现。
