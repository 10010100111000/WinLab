# Lab 73 — Active Directory 访问检查与有效权限分析

## 实验介绍

在 Active Directory 中，权限属于安全主体，而一次操作是否成功取决于请求的权限、访问令牌、目标对象的安全描述符以及目录服务的额外约束。本实验使用普通属性 description 作为观察对象，不涉及生产环境或真实账户。

预计时间：60–90 分钟。前置知识：Lab 68–72。

## 实验环境

使用独立快照，域为 corp.example.com，Employees OU 中存在 alice 和 bob。管理员负责配置权限，bob 负责验证。创建 GG-ProfileEditors 和 GG-ProfileReaders 两个全局安全组。确保 bob 初始不是 alice 的所有者，也没有其他写入授权。以下结果均为预期结果，需在模拟器中验收。

## Task 1 — 从一次失败的操作开始

使用 bob 登录工作站，打开 PowerShell（需要 ActiveDirectory 模块）。

```powershell
whoami /user
whoami /groups
Get-ADUser alice -Properties description
Set-ADUser alice -Description 'Training profile'
```

`/user` 显示当前身份的 SID；`/groups` 显示令牌中的组及其属性。`-Properties` 请求额外属性；`-Description` 指定要写入的描述。

预期读取成功，写入被拒绝。读取成功并不意味着写入成功：两次请求需要不同的访问权限。记录错误信息，并由管理员确认 description 未改变。

知识验证：为什么不能仅凭能够查询 alice 就认定 bob 可以管理 alice？

## Task 2 — 认识访问检查的输入

以管理员身份打开“Active Directory 用户和计算机”，在“查看”菜单启用“高级功能”。打开 alice 的属性，进入“安全”→“高级”。观察所有者、权限主体、访问类型、应用范围和继承来源。

```powershell
$dn = (Get-ADUser alice).DistinguishedName
$acl = Get-Acl -Path "AD:\$dn"
$acl.Owner
$acl.Access | Format-Table IdentityReference,ActiveDirectoryRights,AccessControlType,ObjectType,IsInherited
```

`-Path` 指定 AD PowerShell 驱动器中的目录对象。`ObjectType` 需要结合访问掩码解释，不能一律视为对象类别。记录一条允许读取的 ACE。

一次访问检查至少涉及主体 SID、有效组 SID、请求访问掩码、目标 DACL，以及属性或操作的 GUID。对于实际 AD，还需要考虑所有者规则、特权及目录服务约束。

知识验证：ACE 中的主体是组时，域控制器如何判断该 ACE 是否与 bob 有关？

## Task 3 — 通过组获得属性写入权限

管理员将 bob 加入 GG-ProfileEditors，并在 alice 的高级安全设置中为该组添加允许写入 description 的权限，应用范围选择“仅此对象”。不要授予写入所有属性。

```powershell
Add-ADGroupMember -Identity GG-ProfileEditors -Members bob
Get-ADGroupMember -Identity GG-ProfileEditors
```

`-Identity` 指定组，`-Members` 指定成员。目录中的成员关系与现有登录令牌不是同一份数据。让 bob 注销并重新登录，确保测试连接使用更新后的身份上下文。

```powershell
whoami /groups
Set-ADUser alice -Description 'Updated by helpdesk'
Get-ADUser alice -Properties description
Set-ADUser alice -Office 'Room 201'
```

预期 description 写入成功，Office 写入失败。管理员检查 physicalDeliveryOfficeName 未改变。

知识验证：为什么两项操作都是写属性，却得到不同结果？

## Task 4 — 对照显式允许与显式拒绝

管理员将 bob 加入 GG-ProfileReaders，并为该组在 alice 对象上添加显式拒绝写入 description 的 ACE。保留上一任务的允许 ACE。重新登录 bob 并再次尝试修改 description。

预期在规范排序的 DACL 中，匹配该请求的显式拒绝先于显式允许，写入失败。读取仍应成功，因为拒绝仅针对写入该属性。

注意：不能将此现象概括为“任何 Deny 永远覆盖任何 Allow”。访问检查按 ACE 顺序处理尚未满足的请求权限，继承与显式 ACE 的顺序也会影响结果。

删除本任务新增的拒绝 ACE，重新验证写入恢复成功。不要删除其他原有 ACE。

## Task 5 — 比较显式权限与继承权限

管理员在 Employees OU 上为 GG-ProfileEditors 添加仅由后代用户对象继承的 description 写入允许 ACE，删除 alice 上本实验创建的直接允许 ACE。

查看 alice 的高级安全设置，确认该权限来自 Employees OU。以 bob 身份验证写入。

随后在 alice 上添加针对相同组和属性的显式拒绝 ACE，再次测试。预期写入失败。检查 IsInherited 字段并记录两条 ACE 的来源。

知识验证：为什么不能只检查 OU 的权限就得出某个用户对象的最终权限？

## Task 6 — 理解多个访问位与对象特定权限

管理员撤销实验拒绝 ACE。分别观察 ReadProperty 和 WriteProperty 的访问位，以及 description 的 Schema GUID。

```powershell
$schema = (Get-ADRootDSE).schemaNamingContext
Get-ADObject -SearchBase $schema -LDAPFilter '(lDAPDisplayName=description)' -Properties schemaIDGUID,attributeSecurityGUID
```

`-SearchBase` 指定搜索起点；`-LDAPFilter` 使用 LDAP 过滤器；`-Properties` 请求额外属性。

比较 description 与 physicalDeliveryOfficeName 的 Schema 定义。对象特定 ACE 的 GUID 必须与请求的属性或适用属性集匹配。拥有某项属性的写权限不代表拥有全部属性的写权限。

使用 WinLab 教学检查器分别提交读取、写入 description、写入 office 三种模拟请求。该检查器是教学辅助功能，不是 Windows 原生命令。

## Task 7 — 有效权限与实际操作

在 alice 的高级安全设置中打开“有效访问”选项卡（若目标版本提供），选择 bob，查看计算结果。对照前面实际操作记录。

有效访问界面提供辅助判断，不保证所有 LDAP 操作都成功。属性语法、对象类别约束、验证写入规则及服务器状态仍可能导致请求失败。

记录主体、目标 DN、请求权限、属性 GUID、匹配 ACE、最终访问决定以及实际操作结果。区分授权失败与数据验证失败。

## Task 8 — 访问检查过程

在教学检查器中逐步观察以下过程：

1. 获取请求主体及适用的组 SID。
2. 将通用访问权限映射为目录服务的具体权限。
3. 确定目标对象、请求权限和适用 GUID。
4. 考虑所有者隐含权限及适用的特权规则。
5. 按 DACL 实际顺序检查匹配主体、权限位及对象类型的 ACE。
6. 对尚未满足的权限处理允许或拒绝，判断请求是否得到完整授权。
7. 授权通过后继续检查目录操作的其他约束。

此流程是本实验普通属性访问的简化模型，不是完整 Windows AccessCheck 实现。NULL DACL、空 DACL、限制令牌、OWNER RIGHTS 等特殊情况需要独立处理。

## Task 9 — 综合练习

管理员准备三份独立快照，不向学员公开配置：A 仅有继承的属性允许；B 同时存在显式拒绝；C 允许 ACE 对应另一属性。学员使用 bob 的身份完成查询、实际操作和证据记录，判断失败或成功原因。

提交：当前主体及组、目标对象 DN、请求属性、相关 ACE、继承来源、实际结果和解释。不得只提交“权限不足”。

## 教师参考答案

- Task 1：读取和写入属于不同的访问请求。
- Task 2：检查令牌中适用的组 SID，而不是只比较用户名。
- Task 3：对象特定 ACE 限制了可写入属性的范围。
- Task 4：规范排序下匹配的显式拒绝阻止尚未满足的写入请求。
- Task 5：对象自身显式 ACE 与继承 ACE 共同构成实际 DACL。
- Task 6：GUID 的解释取决于访问掩码；属性集也可能提供匹配授权。
- Task 7：访问授权与目录操作的数据约束是不同层次。
- Task 9：A 成功；B 拒绝；C 拒绝，前提是没有其他授权。

## 环境恢复

恢复实验快照，或仅删除本实验新增的 ACE、组成员关系和安全组，并恢复 alice 的原始属性。验证原有 DACL 与继承保护状态未改变。

## WinLab 底层验收要求

- GUI、PowerShell 与目录操作共享访问检查引擎。
- 使用 SID 而不是显示名称匹配主体。
- 区分目录成员关系与身份上下文中的组成员关系。
- 支持 AD 通用权限映射及多访问位请求。
- 支持属性 GUID 与属性集 GUID 匹配。
- 按实际 ACE 顺序处理显式与继承规则。
- 正确区分空 DACL 与 NULL DACL。
- 支持对象所有者规则及 OWNER RIGHTS 的适用边界。
- 拒绝的写入不得改变持久化数据。
- 授权检查与目录数据约束分别报告。
- 教学检查器使用真实引擎的判定轨迹，不生成固定答案。
- 自动测试覆盖允许、拒绝、GUID 不匹配、继承、组变化和多权限请求。

本教案尚未核对当前 WinLab 源码、CI 或 Windows Server 2019 实机结果。教学检查器、快照及相关命令支持属于待验收设计。
