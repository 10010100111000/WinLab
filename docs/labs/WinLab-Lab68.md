# Lab 68 — Active Directory 安全描述符与访问控制列表（ACL）

建议用时：60–90 分钟。前置知识：SID、安全组、访问令牌、OU、GPO 委派。

## 实验环境

本节使用独立快照，避免此前 GPO 限制干扰操作。示例域为 corp.example.com，DC 为 DC01，管理工作站为 WS01。alice 为普通员工，bob 为普通运维人员，另提供域管理员会话。Employees OU 中包含测试用户 alice，初始 description 为 Employee。创建全局安全组 GG-DirectoryOperators，bob 初始不是成员。以上为教案所需环境，并非已验证的 WinLab 功能。

所有命令均在模拟实验域中执行。管理端需要 ActiveDirectory PowerShell 模块及 AD 管理工具。普通用户会话与管理员会话应明确区分。以下输出均为预期现象，不是实测记录。

## Task 1 — 为什么能够读取对象，却不能修改对象？

域用户通常可以读取许多目录对象的普通属性，但读取权限不等于写入权限。目录服务会针对请求的操作进行访问检查。

以 bob 登录，打开 PowerShell：

```powershell
whoami
Get-ADUser -Identity alice -Properties Description | Select-Object Name,Description
Set-ADUser -Identity alice -Description 'Managed by IT'
```

- `-Identity`：指定目标目录对象，本例使用账户名。
- `-Properties`：请求默认属性集合之外的属性。
- `-Description`：指定要写入的描述属性。

预期读取成功，修改因权限不足而失败。再以管理员身份执行相同修改，随后恢复原描述。比较两次操作：目标对象与请求完全相同，变化的是请求者身份及其权限。

**知识验证：** bob 能看到 alice 的 description，是否意味着他可以修改它？为什么？

## Task 2 — 查看目录对象的安全描述符

安全描述符（Security Descriptor）是 Windows 用来保存对象安全信息的数据结构。在 AD 中，对象的安全描述符存储在 `nTSecurityDescriptor` 属性中。

打开“Active Directory 用户和计算机”（`dsa.msc`），在“查看”菜单中启用“高级功能”。找到 alice，打开“属性 → 安全 → 高级”。观察所有者和权限条目。

| 组成 | 含义 |
|---|---|
| Owner | 对象所有者 |
| Primary Group | 主组 SID，属于安全描述符结构 |
| DACL | 自主访问控制列表，决定访问授权 |
| SACL | 系统访问控制列表，可包含审计规则等 |
| Control | 描述安全描述符状态的控制标志 |

Owner 不是一份权限列表。对象所有者通常具有读取和修改 DACL 的隐含权利，但不因此自动获得全部对象操作权限；OWNER RIGHTS ACE 等机制可以影响该行为。

SACL 不负责普通的允许或拒绝授权。查看或修改审计 SACL 通常需要相应特权；产生审计事件还依赖审计策略等条件。

**操作：** 记录 alice 的所有者、任意两项权限条目及其是否继承。不要假定所有环境的默认 ACL 完全相同。

**知识验证：** Owner 和 DACL 分别回答什么问题？

## Task 3 — 从命令行读取 DACL

管理员 PowerShell：

```powershell
$dn = (Get-ADUser -Identity alice).DistinguishedName
$acl = Get-Acl -Path "AD:\$dn"
$acl | Select-Object Owner,AreAccessRulesProtected
$acl.Access | Format-Table IdentityReference,ActiveDirectoryRights,AccessControlType,IsInherited -AutoSize
```

`AD:` 是 ActiveDirectory 模块提供的 PowerShell 驱动器，不是磁盘路径。DN 是对象在目录中的可分辨名称。

- `IdentityReference`：权限条目关联的安全主体。
- `ActiveDirectoryRights`：允许或拒绝的目录访问权限。
- `AccessControlType`：Allow 或 Deny。
- `IsInherited`：条目是否来自继承。
- `AreAccessRulesProtected`：DACL 是否受到继承保护。

将命令输出与图形界面逐项对照。一个 ACL 由多个 ACE（Access Control Entry，访问控制条目）组成。ACE 可以针对用户、组或其他安全主体，而不只是用户名。

```powershell
$acl.Access | Select-Object IdentityReference,ObjectType,InheritedObjectType,InheritanceType
```

ObjectType 可以标识特定属性、属性集、对象类别或扩展权限，具体含义取决于 ACE 权限类型。空 GUID 不应直接解释为“没有权限”。InheritedObjectType 可限制继承该条目的对象类别。

**知识验证：** ACL 和 ACE 是什么关系？为什么仅看 IdentityReference 不足以判断有效权限？

## Task 4 — 为安全组授予单一属性写入权限

管理员创建实验组（若环境已提供则跳过）：

```powershell
New-ADGroup -Name GG-DirectoryOperators -GroupScope Global -GroupCategory Security -Path 'OU=Employees,DC=corp,DC=example,DC=com'
Add-ADGroupMember -Identity GG-DirectoryOperators -Members bob
```

在 alice 的“属性 → 安全 → 高级”中添加权限条目：主体为 GG-DirectoryOperators，类型为允许，应用于仅此对象，选择“写入 description”对应的属性权限（具体中文显示名称随管理工具版本变化）。不要授予完全控制或写入所有属性。

保存后再次执行 Task 3 的 ACL 查询，确认新增显式 Allow ACE。可通过 schema 查询理解属性 GUID：

```powershell
$schema = (Get-ADRootDSE).schemaNamingContext
Get-ADObject -SearchBase $schema -LDAPFilter '(lDAPDisplayName=description)' -Properties schemaIDGUID
```

`-SearchBase` 指定搜索起点；`-LDAPFilter` 使用 LDAP 过滤器。schemaIDGUID 在真实工具中可能显示为字节数组，应按 GUID 类型转换后再与 ACE ObjectType 比较。

**知识验证：** 为什么不直接给 bob 完全控制？

## Task 5 — 通过实际操作验证授权边界

让 bob 注销并重新登录，避免旧登录令牌或 Kerberos 授权信息影响实验。

```powershell
whoami /groups
Set-ADUser -Identity alice -Description 'Managed by IT'
Get-ADUser -Identity alice -Properties Description | Select-Object Description
Set-ADUser -Identity alice -Office 'Room 201'
```

预期 description 写入成功，office 写入失败（前提是没有其他 ACE 授予该权限）。`-Office` 对应 physicalDeliveryOfficeName 属性。

| 操作 | 预期 |
|---|---|
| 读取普通属性 | 成功 |
| 修改 description | 成功 |
| 修改 office | 拒绝 |
| 修改对象 DACL | 不因本次授权而获得权限 |

管理员检查持久化状态，确认失败操作没有修改 office。学员应理解访问检查针对具体请求，而非简单判断用户是否属于管理员组。

## Task 6 — 理解权限继承

在 Employees OU 中创建两个普通测试用户 acl-test1 和 acl-test2。管理员打开 OU 的高级安全设置，为 GG-DirectoryOperators 添加允许写入 description 的 ACE，应用范围选择后代用户对象。

分别检查两个测试用户的高级安全设置及 Get-Acl 输出，确认继承条目。再以 bob 修改两个测试用户的 description。

将 acl-test2 移至一个不具有该委派的测试 OU，等待目录安全描述符继承更新完成，再查询其 ACL 并尝试修改。预期原 OU 的继承权限不再存在；若存在其他授权，需要先排除。

显式 ACE 与继承 ACE 的区别在于来源。移动对象不会自动删除所有显式 ACE。OU 委派也不是 GPO 链接，二者使用不同机制。

**知识验证：** 为什么在 OU 上配置一次委派，就可以管理多个后代用户？

## Task 7 — 阻止继承与显式权限

在 acl-test1 的高级安全设置中选择“禁用继承”。观察两个选项：将继承权限转换为显式权限，或者删除继承权限。

先使用转换选项，查看原条目的 IsInherited 变化。恢复快照后，再使用删除选项观察差异。删除继承权限可能影响正常管理，因此只在一次性测试对象上执行，并确保管理员保留恢复路径。

预期转换后原有授权仍可存在，删除后则需要依据剩余 ACE 重新判断。不能把禁用继承直接等同于拒绝访问。

## Task 8 — 理解 Allow 与 Deny

在独立测试对象上，为 GG-DirectoryOperators 添加显式 Allow 写入 description，再为 bob 添加针对同一属性的显式 Deny。以 bob 验证写入被拒绝，移除 Deny 后再次验证。

Windows 访问检查会结合请求的权限、令牌 SID、ACE 类型、适用范围及顺序处理 DACL。典型规范排序中显式拒绝位于显式允许之前，但不能将所有 ACL 简化为“Deny 永远覆盖 Allow”。显式与继承条目的顺序及对象特定权限同样重要。

补充概念：空 DACL 不授予访问权限；NULL DACL 不提供通常的 DACL 访问限制。二者不是同一种状态。本节仅讲解，不要求学员创建 NULL DACL。

## Task 9 — 从安全审计角度阅读 ACL

管理员对测试用户运行：

```powershell
(Get-Acl -Path "AD:\$dn").Access |
    Format-Table IdentityReference,ActiveDirectoryRights,AccessControlType,ObjectType,IsInherited -AutoSize
```

识别以下常见权限的含义：

| 权限 | 含义 |
|---|---|
| ReadProperty | 读取属性 |
| WriteProperty | 写入属性，可能限定具体属性 |
| ExtendedRight | 扩展权限，需结合 ObjectType 判断 |
| WriteDacl | 修改 DACL |
| WriteOwner | 修改所有者，仍受所有者设置规则约束 |
| GenericAll | 广泛的对象访问权限 |

从红队初学者的角度，阅读 ACL 的第一步是确定主体、目标对象和具体授权，而不是看到某个权限名称就断定可以控制整个域。记录每项授权的来源和范围，并指出哪些权限超出桌面运维职责。

## Task 10 — 综合练习

提供一个新的测试 OU 和两个普通用户。要求学员通过安全组委派，使 bob 可以修改两个用户的 description，但不能修改 office，也不能修改 DACL。随后将其中一个用户移动至未委派的 OU，验证权限变化。

提交证据：组成员关系、OU 委派条目、目标对象 ACE、成功及失败操作结果、移动前后权限变化。不得使用域管理员身份代替 bob 完成验证。

## 教师参考答案

1. 读取与写入是不同访问请求，读取成功不能证明写入权限存在。
2. Owner 标识所有者；DACL 保存访问控制规则。
3. ACL 包含 ACE；还需检查权限掩码、类型、对象 GUID、继承及请求者令牌。
4. 单属性授权满足任务需求，避免不必要的权限扩大。
5. bob 的新组成员关系需要在有效授权上下文中体现；重新登录是本实验的控制条件。
6. 后代对象可继承 OU 的适用 ACE，移动后应重新计算继承权限。
7. 转换继承条目与删除继承条目结果不同。
8. 显式 Deny 实验应拒绝对应属性写入，但不能据此概括所有访问检查。

## 环境恢复

恢复实验快照为首选。若手工恢复，使用管理员删除本节新增 ACE、实验组及测试用户，恢复 alice 的 description 和原 OU 状态。不要删除系统默认权限条目。检查 bob 重新登录后的组成员关系。

## WinLab 底层实现与验收要求

以下为设计要求，尚未核对仓库及 CI。

- 每个目录对象拥有持久化安全描述符，包含所有者、DACL、控制标志；SACL 未实现时应明确标注。
- ACE 支持主体 SID、Allow/Deny、访问掩码、对象类型 GUID、继承范围及来源。
- GUI 与 PowerShell 查询同一份安全描述符数据。
- 写属性时按请求者有效授权上下文和属性 GUID 执行访问检查。
- 普通用户无权写入时，后端拒绝且不产生持久化变更。
- 组成员变更与登录授权上下文分离，不直接篡改现有令牌。
- 支持 OU 到后代用户对象的继承，以及移动对象后的继承更新。
- 支持禁用继承时转换或删除继承 ACE 两种行为。
- 支持针对同一属性的显式 Allow/Deny 对照测试。
- 测试必须验证真实状态及授权结果，不能仅验证按钮状态或固定命令输出。
- SACL 审计事件及完整 Windows 访问检查兼容性应作为独立能力验收，不因 DACL 基础通过而宣称完成。

下一节：Lab 69 — Active Directory 对象权限委派与最小权限管理。
