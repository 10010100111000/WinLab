# Lab 43：Active Directory 目录对象 ACL 与 ACE

## 实验介绍

上一节使用委派控制向导允许服务台重置财务部门用户的密码。关闭向导以后，这项授权保存在哪里？为什么服务台可以重置密码，却不能修改同一个用户的其他属性？本节通过查看和修改目录对象的安全描述符回答这些问题。

建议学习时间：90–120 分钟。前置课程：Lab 39–42。

## 实验环境

使用独立的 WinLab 实验快照，域为 `corp.example.com`，域控制器 DC01，管理客户端 WS01。准备管理员、普通用户 alice、bob，以及服务台用户 helpdesk01。Finance 和 Sales 位于 Employees OU 下。GG_Helpdesk 包含 helpdesk01。所有对象均为教学对象，不涉及真实企业目录。

以下命令参考 Windows Server 2019 与 ActiveDirectory PowerShell 模块；WinLab 尚未验证的能力属于开发要求。不同身份的操作应在独立登录会话中执行。

## Task 01：目录对象也有访问权限

在 Windows 中，文件具有访问控制列表。AD 用户、组、计算机和 OU 同样具有安全描述符。但目录对象不仅可以被读取或删除，还具有属性、子对象和特定操作，因此目录权限比文件权限更细致。

例如，读取 Alice 的姓名与修改 Alice 的部门是不同操作。重置密码又不同于普通属性写入。

### 实验操作

1. 以管理员身份打开“Active Directory 用户和计算机”（`dsa.msc`）。
2. 在“查看”菜单中启用“高级功能”。
3. 找到 Finance OU 中的 Alice，打开“属性”→“安全”→“高级”。
4. 查看所有者、权限条目及继承来源。不要修改默认权限。

使用 PowerShell 查看同一个对象：

```powershell
Import-Module ActiveDirectory
$dn = (Get-ADUser alice).DistinguishedName
$path = "AD:\$dn"
$acl = Get-Acl -Path $path
$acl | Format-List Owner,Group,AreAccessRulesProtected
```

- `Get-ADUser`：读取域用户对象。
- `DistinguishedName`：对象在目录中的完整可分辨名称。
- `AD:`：Active Directory PowerShell 提供程序驱动器。
- `Get-Acl -Path`：读取指定对象的安全描述符相关信息。
- `AreAccessRulesProtected`：表示 DACL 是否受到保护而不接收通常的父级权限继承。

预期：图形界面与命令行显示同一对象的所有者及权限继承状态。具体所有者取决于对象创建方式，不应硬编码。

### 练习

1. 为什么能够读取用户对象不代表能够修改它？
2. `AD:` 与 `C:` 有什么区别？

## Task 02：安全描述符的组成

安全描述符（Security Descriptor）描述一个可保护对象的安全信息。它不是单独一张用户权限表。

| 组成 | 含义 |
|---|---|
| Owner | 对象所有者的 SID |
| Group | 主组 SID，不等同于拥有对象访问权限的组 |
| DACL | 自主访问控制列表，用于访问授权 |
| SACL | 系统访问控制列表，可包含审计规则等系统安全信息 |
| Control | 描述符控制标志，例如 DACL 保护状态 |

DACL 中包含多条 ACE（访问控制项）。空 DACL 不授予任何访问权限；NULL DACL 则不提供 DACL 层面的访问限制。二者不能混淆，实验不应通过清空真实对象的 DACL 来演示。

所有者通常具有读取和修改 DACL 的隐式权限，但 OWNER RIGHTS ACE 等机制可以限制这一行为。所有者并不天然拥有全部对象操作权限。

### 实验操作

```powershell
$acl.Access | Format-Table IdentityReference,ActiveDirectoryRights,AccessControlType,IsInherited -AutoSize
```

- `IdentityReference`：ACE 对应的安全主体。
- `ActiveDirectoryRights`：目录访问权限掩码对应的权限名称。
- `AccessControlType`：Allow 或 Deny。
- `IsInherited`：该 ACE 是否继承而来。

选择一条 ACE，在图形界面找到对应条目，比较其主体、权限和继承来源。

### 练习

DACL 与 SACL 分别解决什么问题？为什么不能把所有者字段当成完全控制权限？

## Task 03：理解一条 ACE

一条目录 ACE 不仅描述谁可以访问，还可以描述访问哪一种属性、哪一类对象或哪一种扩展操作。

```powershell
$acl.Access | Select-Object IdentityReference,AccessControlType,ActiveDirectoryRights,ObjectType,InheritedObjectType,InheritanceType,IsInherited | Format-List
```

- `ObjectType`：在对象特定 ACE 中，可表示属性、属性集、扩展权限或子对象类别的 GUID，具体含义取决于权限掩码。
- `InheritedObjectType`：限制继承所针对的对象类别。
- `InheritanceType`：描述 ACE 的继承范围。

GUID 并不是 SID。SID 标识安全主体，GUID 在这里用于标识目录架构元素或权限定义。

### 实验操作

读取目录架构中的 department 属性定义：

```powershell
$schema = (Get-ADRootDSE).schemaNamingContext
Get-ADObject -SearchBase $schema -LDAPFilter '(lDAPDisplayName=department)' -Properties schemaIDGUID | Select-Object Name,schemaIDGUID
```

- `-SearchBase`：指定查询起点。
- `-LDAPFilter`：使用 LDAP 筛选表达式。
- `-Properties`：请求额外属性。

记录 department 的架构 GUID；真实 PowerShell 可能将 schemaIDGUID 显示为字节数组，比较时需按 GUID 的字节表示转换。

### 练习

如果一条 ACE 只允许写 department，是否意味着可以写 description？说明原因。

## Task 04：目录权限的种类

| 权限 | 含义 |
|---|---|
| ReadProperty | 读取属性 |
| WriteProperty | 写入属性 |
| CreateChild / DeleteChild | 创建或删除指定子对象 |
| Delete | 删除对象，仍受其他适用检查影响 |
| ExtendedRight | 执行特定扩展权限操作 |
| Self | 执行经过验证的写入 |
| ReadControl | 读取安全描述符的相关部分 |
| WriteDacl | 修改 DACL |
| WriteOwner | 修改所有者，仍受所有者设置规则约束 |
| GenericRead | 通用读取权限组合 |
| GenericWrite | 通用写入权限组合 |
| GenericAll | 广泛的目录对象控制权限组合 |

GenericWrite 不等于 GenericAll，也不自动包含 WriteDacl 或所有扩展权限。经过验证的写入（validated write）与普通属性写入不同，目录服务会检查写入值是否满足相应规则。

### 实验操作

在 Alice 的“高级安全设置”中打开一个权限条目，观察基本权限与高级权限。取消编辑，不改变默认授权。

比较上一节密码重置委派产生的权限与普通 WriteProperty 权限。密码重置使用 Reset Password 扩展权限；要求下次登录修改密码还涉及 pwdLastSet 属性。

### 练习

为什么不能只看到 ExtendedRight 就断定某个用户能够重置密码？

## Task 05：只授权修改一个属性

服务台需要更新财务员工的部门字段，但不应获得修改所有属性的权限。我们在教学对象 Alice 上配置一条直接 ACE，以便先排除继承因素。

### 实验操作

1. 管理员打开 Alice 的“高级安全设置”，选择“添加”。
2. 主体选择 GG_Helpdesk，类型选择“允许”，应用范围为此对象。
3. 在属性权限中仅选择写入 department 对应的权限。界面显示名称可能因语言和版本而异，应以属性定义为准。
4. 保存后重新读取 `$acl = Get-Acl -Path $path`，检查新增条目的主体、权限和 ObjectType。
5. 切换到 helpdesk01 的独立会话。

```powershell
whoami
Set-ADUser -Identity alice -Department 'Finance Operations'
Get-ADUser alice -Properties department | Select-Object SamAccountName,department
Set-ADUser -Identity alice -Description 'Unauthorized test'
```

- `-Identity`：指定目标用户。
- `-Department`：修改 department 属性。
- `-Description`：修改 description 属性。

预期：department 修改成功，description 修改被拒绝，原 description 保持不变。若初始环境已有其他授权，应先检查并修正实验快照，而不是伪造拒绝结果。

再以 bob 执行相同的 department 修改，预期拒绝。最后由管理员恢复初始 department 值。

### 练习

为什么 Alice 对象上的这条 ACE 不会自动允许服务台修改其他用户？

## Task 06：权限继承与对象移动

直接 ACE 保存在对象自身。继承 ACE 来自父级目录对象。继承不仅取决于层级，还取决于 ACE 的继承标志、对象类别及目标 DACL 的保护状态。

### 实验操作

1. 删除 Task 05 添加的直接 ACE，保留其他条目。
2. 在 Finance OU 上添加 GG_Helpdesk 的 department 写入授权，应用于后代用户对象。
3. 创建普通测试用户 finance02，并检查其继承权限。
4. 以 helpdesk01 修改 alice 和 finance02 的 department，再尝试修改 Sales 中 bob 的 department。
5. 管理员将 finance02 移动至 Sales OU。

```powershell
$before = Get-ADUser finance02
Move-ADObject -Identity $before.DistinguishedName -TargetPath 'OU=Sales,OU=Employees,DC=corp,DC=example,DC=com'
$after = Get-ADUser finance02
$before | Select-Object DistinguishedName,SID,ObjectGUID
$after | Select-Object DistinguishedName,SID,ObjectGUID
```

- `Move-ADObject`：移动目录对象。
- `-TargetPath`：指定目标容器的 DN。

预期：同域移动后 SID 和 ObjectGUID 不变，DN 改变。待继承更新完成后，来自 Finance 的继承授权不再适用。服务台再次修改 finance02 应被拒绝。若有独立直接授权则需另行分析。

### 练习

为什么不能只根据用户所在 OU 的名称推断其有效权限？

## Task 07：允许、拒绝与有效权限

有效权限需要结合请求的操作、调用者安全上下文、对象安全描述符、适用的 ACE 以及目录服务的额外约束来判断。

Windows 的访问检查按 DACL 中 ACE 的顺序处理尚未满足的请求权限。不能简单概括为“拒绝永远优先”。规范排序通常将显式拒绝放在显式允许之前，显式条目通常位于继承条目前。

### 实验操作

在独立测试用户 acltest 上配置 GG_Helpdesk 的 department 写入允许 ACE，并为 helpdesk01 配置针对同一属性的显式拒绝 ACE。不要修改域根或内置特权组。

以 helpdesk01 请求修改 department，预期拒绝。管理员删除该实验拒绝 ACE，再次执行同一请求，预期成功。检查对象最终属性值，不能仅凭命令退出状态判断。

在客户端使用：

```powershell
whoami /user
whoami /groups
```

- `/user`：显示当前用户及 SID。
- `/groups`：显示当前访问令牌中的组及属性。

注意：客户端令牌是分析身份的线索，不是域控制器实际 LDAP 授权上下文的完整替代品。组成员关系变化后，应建立新的认证会话再验证。

### 练习

为什么一条 Allow ACE 不一定意味着请求成功？为什么也不能把所有 Deny ACE 一概视为覆盖所有 Allow ACE？

## Task 08：从安全评估角度阅读目录 ACL

安全评估人员需要回答的是：哪个主体对哪个对象具有什么权限，这项权限来自哪里，是否真正适用于所讨论的操作？

### 实验操作

以具备读取目标 DACL 权限的普通域账户读取 Alice 的 ACL：

```powershell
$target = (Get-ADUser alice).DistinguishedName
(Get-Acl -Path "AD:\$target").Access | Where-Object { $_.IdentityReference -like '*GG_Helpdesk*' } | Format-List IdentityReference,ActiveDirectoryRights,AccessControlType,ObjectType,InheritedObjectType,IsInherited
```

- `Where-Object`：按条件筛选输出对象。
- `-like`：通配符匹配。这里只用于实验展示，正式分析应以 SID 匹配主体，避免重名和名称解析问题。

记录主体 SID、目标 DN、权限类型、属性或扩展权限 GUID、继承来源和实际操作验证结果。

区分以下三种发现：能够修改普通属性；能够修改 DACL；能够修改所有者。三者的影响和前置条件不同，不应统一写成“完全控制”。本节只分析授权关系，不修改特权账户或生产目录。

### 练习

写出 GG_Helpdesk 对 Alice 的权限说明，并解释为什么同样的结论不一定适用于 Bob。

## 教师参考答案

1. 读取和修改对应不同访问请求；AD: 是目录提供程序，C: 是文件系统驱动器。
2. DACL 用于授权，SACL 可用于审计等系统安全信息；所有者并不自动拥有全部权限。
3. 不可以，属性特定 ACE 的适用范围由权限掩码与 ObjectType 决定。
4. ExtendedRight 还需结合对应 GUID 和有效授权判断。
5. 直接 ACE 的作用对象是 Alice，未配置适当继承或其他授权时不适用于其他用户。
6. 还需要检查直接 ACE、继承限制、DACL 保护状态以及调用者身份。
7. 需要检查完整请求、适用 ACE、顺序及额外目录约束。
8. 示例结论：GG_Helpdesk 通过 Finance OU 的继承授权获得 Alice 的 department 写入权限；Bob 位于 Sales，且没有对应授权，因此实验中的同类请求被拒绝。

## WinLab 开发者附录

### 状态模型

- 目录对象：GUID、SID（适用时）、DN、父对象、对象类别、属性集合、安全描述符。
- 安全描述符：Owner、Group、DACL、SACL、控制标志，区分 NULL 与空 ACL。
- ACE：主体 SID、类型、权限掩码、对象 GUID、继承对象 GUID、继承标志及来源。
- 认证上下文：调用者 SID、有效组 SID、认证会话标识。
- 架构：属性 GUID、类别 GUID、扩展权限 GUID 的映射。

授权判断必须发生在目录操作的服务端模拟层，而非仅在按钮显示层。图形界面与 PowerShell 应使用同一状态和授权引擎。对未实现的权限类型返回明确的未支持状态，不伪造成功。

### 自动判题与 E2E 验收

| 编号 | 验收行为 | 预期 |
|---|---|---|
| ACL-01 | GUI 与命令读取同一对象 | 权限及所有者一致 |
| ACL-02 | 添加属性特定允许 ACE | 持久化主体 SID 与属性 GUID |
| ACL-03 | 服务台修改 department | 成功且值改变 |
| ACL-04 | 服务台修改 description | 拒绝且值不变 |
| ACL-05 | 非授权用户修改 department | 拒绝且值不变 |
| ACL-06 | 创建 Finance 后代用户 | 获得适用继承 ACE |
| ACL-07 | 移动至 Sales | DN 更新、身份不变、继承重新计算 |
| ACL-08 | 添加显式拒绝并请求相同权限 | 按规范顺序拒绝 |
| ACL-09 | 删除实验拒绝 ACE | 原允许权限恢复 |
| ACL-10 | 普通用户尝试未经授权修改 DACL | 拒绝且描述符不变 |
| ACL-11 | 刷新页面或重启会话 | 目录状态仍然一致 |

每个验收用例使用独立快照或明确恢复步骤，记录调用者、目标、操作、授权结果与最终状态。不得通过固定命令字符串匹配来判题。

### 实现边界

基础发布要求：对象特定 ACE、属性写入检查、继承及移动后的重新计算、独立身份验证、GUI 与命令共享状态。完整 SACL 审计、OWNER RIGHTS、所有扩展权限及跨域授权可以分阶段实现，但教学页面应明确标注未实现功能。当前教案未对 WinLab 仓库或真实 Windows 实验环境执行验证。

## 下一节

Lab 44：组策略（Group Policy）基础。
