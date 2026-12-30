# Lab 42：Active Directory 组织单位与权限委派

企业的 IT 服务台经常收到员工忘记密码的工单。如果每个服务台员工都必须使用域管理员账户重置密码，那么一次普通的账户维护工作就会涉及整个域的管理权限。实际上，AD 可以只授予某个部门的密码重置权限，而不授予其他管理权限。

本节将建立两个部门的组织单位，为服务台安全组委派权限，再分别使用管理员和普通用户身份执行相同的操作。通过成功与失败的对照，理解目录对象的位置、访问控制列表和权限继承如何共同决定授权结果。

> 参考 Windows Server 2019。实验仅在 WinLab 独立模拟快照中进行。以下预期结果是教学及开发验收依据，尚未验证当前模拟器的兼容性。

## 实验环境

| 对象 | 配置 |
|---|---|
| SRV01 | 域控制器、DNS，192.168.10.10 |
| WS01 | 域成员客户端，192.168.10.20，预装 RSAT |
| 域 | corp.example.com（CORP） |
| 管理账户 | 独立预置域管理会话 |
| 普通用户 | alice、bob、helpdesk01、helpdesk02 |
| 安全组 | GG_Helpdesk，初始仅包含 helpdesk01 |
| 组织单位 | Employees、IT、Groups |

所有账户均为可丢弃的实验对象，不包含真实员工信息。管理员操作在 SRV01 执行；权限验证在 WS01 的普通用户会话中执行。图形化工具和命令行是等价操作路径，不需要重复创建对象。每次改变组成员关系后，使用新的登录会话验证权限。

## Task 1：认识组织单位

组织单位（Organizational Unit，OU）是 AD 中用于组织目录对象的一类容器。管理员可以按照部门、地理位置或管理职责建立 OU，将用户、计算机、组及其他 OU 放入其中。

OU 与文件系统目录有一定相似性：对象可以位于不同层级，管理者可以从父级向下查找对象。但是 OU 并不是文件夹，也不是安全组。把 Alice 放入 Finance OU 不会自动让 Alice 获得财务共享目录的访问权限。

OU 的主要用途是组织目录对象、划分管理范围，以及提供组策略链接位置。OU 不是域级安全边界，也不负责身份验证。

### 查看现有目录结构

在 SRV01 打开“服务器管理器”→“工具”→“Active Directory 用户和计算机”（`dsa.msc`），展开 corp.example.com。

观察 Employees、IT、Groups，以及系统预置的 Users 和 Computers 容器。Users 和 Computers 默认是普通容器，不是 OU；不能像 OU 一样直接链接 GPO，但它们仍然可以具有目录访问控制权限。

```powershell
Get-ADOrganizationalUnit -Filter * |
    Select-Object Name,DistinguishedName
Get-ADObject -Identity 'CN=Users,DC=corp,DC=example,DC=com'
```

- `Get-ADOrganizationalUnit`：查询 OU 对象。
- `-Filter *`：匹配查询范围内所有对应类型的对象。
- `DistinguishedName`：对象在目录中的可分辨名称（DN）。
- `Get-ADObject`：查询通用目录对象，不限于用户或 OU。

注意 DN 中的 `OU=` 与 `CN=`。CN 是常用的命名属性，并不表示所有以 CN 命名的对象都是容器。用户和组也经常使用 CN。

### 练习

1. Users 容器与 Employees OU 有什么区别？
2. 将用户移动到 Finance OU 是否等于加入 Finance 安全组？
3. 找出当前 Employees OU 的完整 DN。

## Task 2：建立部门层级

将所有员工放在同一个 OU 中虽然便于初期管理，但当不同部门需要不同的管理人员或策略时，管理员需要建立更细的管理范围。

本实验采用以下目录结构：

```text
corp.example.com
├── Employees
│   ├── Finance
│   │   └── alice
│   └── Sales
│       └── bob
├── IT
│   ├── helpdesk01
│   └── helpdesk02
└── Groups
    └── GG_Helpdesk
```

### 创建 OU

在“Active Directory 用户和计算机”中右击 Employees，选择“新建”→“组织单位”，分别创建 Finance 和 Sales。保留“防止容器被意外删除”选项。

也可以在管理会话执行：

```powershell
$base = 'OU=Employees,DC=corp,DC=example,DC=com'
New-ADOrganizationalUnit -Name Finance -Path $base -ProtectedFromAccidentalDeletion $true
New-ADOrganizationalUnit -Name Sales -Path $base -ProtectedFromAccidentalDeletion $true
```

- `-Name`：新 OU 的名称。
- `-Path`：新对象的父容器 DN。
- `-ProtectedFromAccidentalDeletion`：配置防止意外删除的保护设置；它不是永久不可删除的锁。

### 移动用户

右击 Alice，选择“移动”，指定 Finance OU。将 Bob 移入 Sales OU。命令行等价操作如下：

```powershell
Get-ADUser alice | Move-ADObject -TargetPath "OU=Finance,$base"
Get-ADUser bob | Move-ADObject -TargetPath "OU=Sales,$base"
Get-ADUser alice | Select-Object DistinguishedName,SID,ObjectGUID
```

- `Move-ADObject`：移动目录对象。
- `-TargetPath`：目标父容器 DN。
- 管道 `|`：将查询到的对象传递给移动命令。

移动前后比较 Alice 的 DN、SID 和 ObjectGUID。同域内移动对象会改变 DN，但不会因此创建新的安全主体。原来以 SID 为依据的资源授权仍然指向 Alice；目录继承权限和适用的组策略则可能改变。

### 练习

1. 写出移动后 Alice 的 DN。
2. 移动 Alice 后，她的 SID 是否改变？
3. 为什么不能只用 DN 作为模拟器中账户的永久主键？

## Task 3：理解目录查询范围

管理员经常只需要查看某个部门的员工，而不是整个域中的所有账户。LDAP 查询可以指定搜索起点与搜索范围。

搜索起点（Search Base）是目录树中的一个对象。搜索范围（Search Scope）决定是否检查起点本身、直接子对象或整个子树。

```powershell
$base = 'OU=Employees,DC=corp,DC=example,DC=com'
Get-ADUser -Filter * -SearchBase $base -SearchScope OneLevel
Get-ADUser -Filter * -SearchBase $base -SearchScope Subtree
Get-ADObject -Filter * -SearchBase $base -SearchScope Base
```

- `-SearchBase`：指定搜索起点。
- `-SearchScope Base`：仅检查起点对象。
- `-SearchScope OneLevel`：仅检查直接子对象。
- `-SearchScope Subtree`：检查起点及其全部后代。

在本实验结构中，Employees 下没有直接用户，因此第一个查询预期不返回用户；第二个查询应返回 Alice 和 Bob；第三个查询应返回 Employees OU 本身。

搜索范围不是访问权限。能够查询某个 OU 不代表能够修改其中的对象。查询结果还受到对象类型、过滤条件和目录读取权限的影响。

### 练习

1. 如何仅查询 Finance OU 下的用户？
2. 为什么 OneLevel 与 Subtree 的结果不同？
3. 普通用户能够查询 Alice 的名称，是否意味着能够重置其密码？

## Task 4：认识目录对象的访问控制

Windows 使用安全描述符描述对象的安全设置。AD 中的用户、组和 OU 也具有安全描述符。与文件访问控制类似，目录对象的 DACL 包含若干访问控制项（ACE），用于描述哪些安全主体可以执行哪些操作。

目录权限不仅包含读取和写入，还可以细化到某个属性、某类子对象或特定扩展权限。例如，读取用户名称、修改用户描述、创建用户对象和重置密码属于不同的操作。

| 概念 | 含义 |
|---|---|
| Trustee | ACE 所针对的安全主体，通常由 SID 标识 |
| DACL | 用于控制访问的 ACE 列表 |
| ACE | 一项具体的允许或拒绝规则 |
| ObjectType | 在对象特定 ACE 中限定属性、对象类或扩展权限 |
| InheritedObjectType | 限定哪些类型的后代对象可以继承该 ACE |
| IsInherited | 表示当前 ACE 是否来自继承 |

### 查看 OU 的安全设置

在“Active Directory 用户和计算机”中选择“查看”→“高级功能”。右击 Finance OU，打开“属性”→“安全”→“高级”。观察权限条目、主体、访问类型及应用范围。

使用 PowerShell 读取同一对象的 DACL：

```powershell
Import-Module ActiveDirectory
$finance = 'OU=Finance,OU=Employees,DC=corp,DC=example,DC=com'
(Get-Acl "AD:\$finance").Access |
    Select-Object IdentityReference,ActiveDirectoryRights,AccessControlType,
        ObjectType,InheritedObjectType,InheritanceType,IsInherited
```

- `AD:`：Active Directory PowerShell 提供程序的驱动器。
- `Get-Acl`：读取对象安全描述符。
- `.Access`：取得访问控制规则集合。
- `ActiveDirectoryRights`：目录访问权限集合。

如果 AD 驱动器不存在，应先检查 AD 模块和连接状态，而不是把空输出当成没有权限条目。

### 练习

1. 在 Finance OU 中找出一条继承的 ACE。
2. 记录该 ACE 的主体和权限。
3. 为什么仅查看组成员关系不足以确定目录对象的管理权限？

## Task 5：为服务台委派密码重置权限

权限委派的含义是将某项管理职责交给其他安全主体，而不必将其加入域管理员组。推荐向安全组授权，再通过组成员关系管理人员变动。

本实验只允许 GG_Helpdesk 成员重置 Finance OU 中普通用户的密码，不允许创建用户、修改组成员或管理 Sales OU。

### 检查授权前的状态

```powershell
Get-ADGroupMember GG_Helpdesk
Get-ADPrincipalGroupMembership helpdesk01 | Select-Object Name
```

- `Get-ADGroupMember`：查询组的直接成员。
- `Get-ADPrincipalGroupMembership`：查询主体的组成员关系；不能将其输出视为完整的当前访问令牌。

确认 helpdesk01 是 GG_Helpdesk 成员，且没有其他会影响本实验的管理授权。helpdesk02 不属于该组。

### 使用委派控制向导

1. 在“Active Directory 用户和计算机”中右击 Finance OU，选择“委派控制”。
2. 添加 GG_Helpdesk 安全组。
3. 在常见任务中选择“重置用户密码并强制在下次登录时更改密码”。
4. 完成向导，重新打开 Finance 的高级安全设置。
5. 找到 GG_Helpdesk 对应的权限条目，检查其应用范围。

密码重置属于扩展权限（Reset Password），而要求下次登录修改密码涉及 pwdLastSet 属性。向导可能设置多条 ACE；不能将整个委派任务简化为一条 GenericAll 权限。

本实验采用图形化向导进行写入，使用 PowerShell 检查结果，避免要求初学者直接构造复杂的 ACE。

```powershell
(Get-Acl "AD:\$finance").Access |
    Where-Object { $_.IdentityReference -like '*GG_Helpdesk' } |
    Format-List *
```

- `Where-Object`：按条件筛选输出对象。
- `-like`：通配符匹配。
- `Format-List *`：以列表形式显示属性。

生产级工具应使用 SID 识别受托主体；这里按名称筛选仅用于便于阅读。

### 练习

1. 委派操作改变了 GG_Helpdesk 的组作用域吗？
2. 为什么应该向组授权，而不是逐个向员工授权？
3. 记录委派产生的权限条目及继承范围。

## Task 6：验证权限的实际边界

看到 ACE 不等于已经验证授权成功。需要使用被委派的身份执行真实操作，同时确认不在授权范围内的操作仍然失败。

在 WS01 使用 CORP\helpdesk01 登录，打开 PowerShell。先检查身份：

```powershell
whoami
whoami /groups
```

- `whoami`：显示当前身份。
- `/groups`：显示当前令牌中的组及其属性。

以下命令只针对预置的可丢弃实验账户。输入密码时使用安全字符串，不在命令历史中保存明文密码。

```powershell
$password = Read-Host '输入实验账户的新密码' -AsSecureString
Set-ADAccountPassword -Identity alice -Reset -NewPassword $password
Set-ADUser -Identity alice -ChangePasswordAtLogon $true
```

- `Read-Host -AsSecureString`：交互读取安全字符串。
- `-Reset`：执行管理员式密码重置，不要求提供旧密码。
- `-NewPassword`：指定新密码，仍须符合适用的密码策略。
- `-ChangePasswordAtLogon`：要求用户在下次登录时修改密码。

预期两项操作均成功。管理员另行检查 Alice 的账户状态；如模拟器支持交互登录，则验证新密码和下次登录改密流程。

再使用同一身份尝试重置 Bob 的密码：

```powershell
Set-ADAccountPassword -Identity bob -Reset -NewPassword $password
Set-ADUser -Identity alice -Description 'Delegation test'
```

在本实验的最小权限配置中，两项操作均应被拒绝。第一项超出 OU 范围，第二项超出已授予的操作类型。若失败原因是密码复杂度、连接错误或对象不存在，不能将其视为权限拒绝。

切换至 helpdesk02 的独立会话，再尝试重置 Alice 的密码，预期被拒绝。

| 身份 | 操作 | 预期 |
|---|---|---|
| helpdesk01 | 重置 Alice 密码 | 成功 |
| helpdesk01 | 要求 Alice 下次登录改密 | 成功 |
| helpdesk01 | 重置 Bob 密码 | 拒绝 |
| helpdesk01 | 修改 Alice 描述 | 拒绝 |
| helpdesk02 | 重置 Alice 密码 | 拒绝 |

### 练习

1. 为什么 helpdesk01 能重置 Alice 的密码，却不能修改其描述？
2. 为什么 Bob 和 Alice 同属 Employees，授权结果仍然不同？
3. 如何区分密码策略失败与访问控制失败？

## Task 7：观察继承、移动与撤销

委派通常在 OU 上设置，并通过继承作用于符合条件的后代对象。这样管理员不必为每个新员工重复配置权限。

### 验证新对象继承权限

使用管理员身份在 Finance 下创建测试用户 finance-test（禁用账户即可用于目录操作验证），然后检查其安全描述符。

```powershell
New-ADUser -Name finance-test -SamAccountName finance-test -Path $finance
$user = Get-ADUser finance-test
(Get-Acl "AD:\$($user.DistinguishedName)").Access |
    Where-Object { $_.IdentityReference -like '*GG_Helpdesk' }
```

预期存在适用于该用户的继承权限。使用 helpdesk01 重置其密码，验证新对象无需单独授权。

### 验证移动后的权限

管理员将 finance-test 移入 Sales OU，等待目录状态更新后重新查询其安全描述符，并使用 helpdesk01 再次尝试重置密码。对于本实验中没有显式额外授权、继承正常的普通对象，预期原 Finance 继承授权不再生效。

### 撤销委派

在 Finance 的高级安全设置中，仅删除本节向 GG_Helpdesk 添加的显式 ACE，保留其他默认条目。再次检查 Alice 的继承权限，并使用新的 helpdesk01 会话执行重置操作，预期被拒绝。

注意区分两种撤销：删除 ACE 改变资源的授权规则；移除组成员改变主体的组关系。后者还可能受到已有令牌、票据和会话的影响。不能假设所有已有会话会立即刷新。

受保护账户可能具有不同的继承行为，本实验不使用域管理员等受 AdminSDHolder 机制影响的对象验证普通 OU 继承。

### 练习

1. 为什么新建 Finance 用户可以自动获得相同的管理规则？
2. 对象移动后，显式 ACE 和继承 ACE 是否一定同时消失？
3. 删除委派 ACE 与移除服务台组成员有什么区别？

## Task 8：从安全评估角度分析委派关系

在企业授权的安全评估中，分析人员不能仅根据用户是否属于 Domain Admins 判断其管理能力。一个普通安全组可能通过目录 ACL 获得某个部门的管理权限。

本节只分析预置实验对象的合法授权关系，不涉及真实账户或外部目录。

恢复委派实验快照，分别记录：GG_Helpdesk 的成员、Finance OU 的权限条目、Alice 对象上的继承权限，以及实际操作结果。将证据整理为以下关系：

```text
helpdesk01 → GG_Helpdesk → Finance OU 委派
                           ↓ 继承至用户对象
                         alice（密码重置）
```

这条关系说明服务台拥有一项限定范围的目录管理能力，并不表示它拥有整个域的管理权限。能够读取 ACL 也不代表能够修改 ACL。

### 综合练习

1. 给出 helpdesk01 可以管理 Alice 的三类证据：成员关系、ACL、实际授权结果。
2. 解释为什么同一关系不适用于 Bob。
3. 如果发现某组具有比业务职责更广的权限，应如何描述风险并建议缩小授权范围？

## 教师参考答案

| Task | 答案要点 |
|---|---|
| 1 | OU 是组织及管理范围，不是组；Users 是普通容器；Employees DN 为 OU=Employees,DC=corp,DC=example,DC=com。 |
| 2 | Alice DN 为 CN=alice,OU=Finance,OU=Employees,DC=corp,DC=example,DC=com（假设初始 CN 为 alice）；同域移动保持 SID 和 GUID；DN 会随位置变化。 |
| 3 | 使用 Finance DN 作为 SearchBase；OneLevel 只查直接子对象；读取不等于修改。 |
| 4 | 以实际 ACL 为准；ACE 还包含权限类型、对象范围与继承条件。 |
| 5 | 委派不改变组作用域；组授权便于管理；密码重置与 pwdLastSet 写入是不同权限。 |
| 6 | 目标范围和操作类型均须匹配；应检查具体错误类别及对象状态。 |
| 7 | 继承可覆盖新对象；显式 ACE 不会仅因移动而自动消失；撤销 ACL 与改变令牌成员关系是不同机制。 |
| 8 | 三类证据应相互印证；报告应明确主体、对象、权限范围、影响及最小权限建议。 |

## WinLab 开发与验收附录

### 底层状态模型

- 目录对象：稳定 GUID、对象类、父对象标识、RDN、属性、SID（适用时）。DN 根据目录层级生成。
- 安全描述符：所有者、DACL、继承保护状态；ACE 保存受托 SID、允许或拒绝类型、访问掩码、对象类型 GUID、继承标志及继承对象类型 GUID。
- 组成员与登录上下文：独立保存目录成员关系和当前身份的有效组 SID。
- 密码状态：独立保存密码验证状态与 pwdLastSet 语义，不向普通查询暴露明文密码。
- 目录操作：查询、创建、移动、修改属性、重置密码均通过统一授权层执行；图形界面与命令行共享状态。

### 自动判题与 E2E

| 验收项 | 判题依据 |
|---|---|
| OU 创建 | 父对象关系、对象类正确 |
| 用户移动 | 父对象变化，GUID 和 SID 不变 |
| 查询范围 | Base、OneLevel、Subtree 返回正确对象集合 |
| 委派 | GG_Helpdesk 获得限定对象类和操作的权限，不获得全控制 |
| 正向操作 | Alice 密码状态实际更新，改密标志实际生效 |
| 反向操作 | Bob 密码、Alice 描述保持原状，返回访问拒绝 |
| 非成员 | helpdesk02 操作被拒绝且状态不变 |
| 新对象 | finance-test 继承权限并通过授权检查 |
| 移动对象 | 普通对象继承规则重新计算，原范围授权不再适用 |
| 撤销 | 删除委派后重置失败，其他默认 ACE 保持不变 |

验收必须检查后端状态，而不是匹配固定的终端输出。失败操作不得产生部分状态修改。测试使用独立快照，确保密码策略、对象存在性及连接状态正常，避免将其他错误误判为授权成功。

### 实现边界

本节优先实现单域 OU 层级、LDAP 查询范围、对象特定 ACE、继承和实际授权。无需实现真实 NTDS 文件格式或完整 LDAP 网络协议。若暂不支持完整 Windows 访问检查算法，应明确记录支持的 ACE 类型与限制，不得将简化的允许规则描述为完整 Windows DACL 语义。委派向导、密码重置和继承计算尚需对照当前仓库逐项验证。

下一节：Lab 43 — Active Directory 目录对象 ACL 与 ACE。
