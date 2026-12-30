# Lab 70 — AD 对象所有权与安全描述符控制权限

## 实验介绍

能够修改用户的办公地点，不代表能够修改该用户的访问控制列表。能够管理访问控制列表，也不等于当前已经拥有所有业务操作权限。理解这些区别，是阅读 AD 权限关系的基础。

本实验建议用时 60–90 分钟。所有操作仅针对 WinLab 隔离教学目录，不使用生产域账户。

## 实验环境

沿用前序实验的 corp.example.com 域。管理员准备独立的 ACL-Lab OU、普通账户 bob、测试用户 acl-test，以及用于对照的测试组 GG-ACL-Test。bob 不属于任何特权管理组。每个实验使用独立快照，避免前一项授权影响后一项结果。以下输出均为预期现象，并非已执行记录。

## Task 1 — 认识对象所有者

打开“Active Directory 用户和计算机”，在“查看”菜单中启用“高级功能”。找到 acl-test，打开“属性 → 安全 → 高级”。观察顶部的所有者字段，以及下方的权限条目。

所有者是安全描述符记录的安全主体，通常以 SID 表示。它不是用户对象的登录身份，也不是创建者历史记录。一个用户对象可以由其他用户或组拥有。

在管理员 PowerShell 中读取同一对象：

```powershell
Import-Module ActiveDirectory
$dn = (Get-ADUser acl-test).DistinguishedName
$acl = Get-Acl -Path "AD:\$dn"
$acl | Format-List Owner,Group,AreAccessRulesProtected
```

参数说明：`-Path` 指定 AD PowerShell 驱动器中的对象路径；`Owner` 表示所有者；`AreAccessRulesProtected` 表示 DACL 是否受到继承保护。

记录所有者名称。不要假定所有对象的默认所有者都相同。

知识验证：acl-test 的所有者与 acl-test 的 SID 是否必须相同？为什么？

## Task 2 — 区分所有权与业务权限

由教师加载所有者为 bob 的独立快照。该快照不授予 bob 对 acl-test 的普通属性写入权限，也不设置 OWNER RIGHTS ACE。

使用 bob 登录，打开该对象的高级安全设置，观察所有者字段。尝试在对象属性窗口修改办公地点，记录是否成功；不要改变权限列表。

通常，所有者隐含拥有 READ_CONTROL 和 WRITE_DAC，但不会仅因为所有权而直接获得 WriteProperty、密码重置或删除权限。OWNER RIGHTS SID 对应的 ACE 可以改变默认的隐含权限行为。

预期：bob 能够读取安全描述符的 DACL，并具有管理 DACL 的能力，但本次办公地点写入仍被拒绝。

知识验证：为什么所有者不等于 Full Control？

## Task 3 — 认识标准访问权限

回到管理员身份，打开测试对象的高级安全设置，查看“权限”条目中的高级权限列表。

| 权限 | 访问掩码 | 含义 |
|---|---|---|
| READ_CONTROL | 0x00020000 | 读取所有者、组和 DACL 等安全信息，不包含 SACL |
| WRITE_DAC | 0x00040000 | 修改 DACL |
| WRITE_OWNER | 0x00080000 | 修改所有者，受所有者 SID 赋值规则限制 |
| DELETE | 0x00010000 | 删除对象的标准权限之一 |

在 .NET 的 ActiveDirectoryRights 枚举中，WRITE_DAC 表示为 WriteDacl，WRITE_OWNER 表示为 WriteOwner。

读取现有 ACE：

```powershell
$acl = Get-Acl -Path "AD:\$dn"
$acl.Access | Format-Table IdentityReference,ActiveDirectoryRights,AccessControlType,IsInherited -AutoSize
```

`IdentityReference` 是授权主体；`AccessControlType` 是允许或拒绝；`IsInherited` 表示条目是否来自继承。一个主体可能拥有多个 ACE，单独一行不能代表完整有效权限。

知识验证：读取 DACL 与读取对象的普通属性是否属于同一种访问权？

## Task 4 — 对照 WriteOwner 与 WriteDacl

教师提供两个互相独立的快照：A 仅向 bob 授予 WriteOwner，B 仅向 bob 授予 WriteDacl。两个快照均保持原有读取权限，且 bob 初始不是所有者。

学员以 bob 身份查看高级安全设置，记录当前所有者和 ACE，并在模拟器的权限检查面板分别检查 WRITE_OWNER、WRITE_DAC 和 WriteProperty 请求。此任务仅检查授权结果，不要求实际转移所有权或扩大授权。

| 请求 | A | B |
|---|---|---|
| WRITE_OWNER | 允许 | 拒绝 |
| WRITE_DAC | 拒绝 | 允许 |
| WriteProperty（office） | 拒绝 | 拒绝 |

WriteOwner 不意味着可以任意指定任何 SID 为所有者。正常赋值受令牌中可作为所有者的 SID 等规则约束；特权及目录服务的特殊规则需要单独考虑。

知识验证：为什么只检查对象是否允许写入普通属性，会遗漏重要的安全风险？

## Task 5 — 理解 GenericWrite

教师加载 GenericWrite 对照快照。使用管理员读取 ACE，再以 bob 身份检查办公地点写入和 DACL 修改的权限。

```powershell
Get-ADUser acl-test -Properties Office,Description |
    Format-List Name,Office,Description
```

在测试对象属性中将办公地点修改为 Lab Room 70，然后重新查询。观察持久化结果。GenericWrite 是通用访问权限映射，不是某个单独的目录属性。AD 的通用写入映射包含 READ_CONTROL、WriteProperty 和 Self（验证写入），但不包含 WRITE_DAC、WRITE_OWNER 或全部扩展权限。

预期：普通 office 属性修改成功，DACL 修改权限检查失败。受保护属性、验证写入约束和其他服务端规则仍须独立检查。

知识验证：GenericWrite 是否等于可以修改任意属性？

## Task 6 — 理解 GenericAll

教师加载 GenericAll 对照快照。使用相同对象、相同账户和相同查询命令观察 ACE 的差异。

GenericAll 在 AD 中映射到广泛的目录对象访问权限，包括标准权限、属性读写、子对象相关权限及控制访问权限等。它不等于操作系统的所有特权，也不绕过所有目录服务约束。

本任务只进行有效权限检查和普通描述属性修改，不执行密码重置、删除对象或其他高影响操作。

比较四个独立快照：

| 权限 | 普通属性写入 | DACL 修改 | 所有者修改请求 |
|---|---|---|---|
| WriteOwner | 否 | 否 | 是 |
| WriteDacl | 否 | 是 | 否 |
| GenericWrite | 通常是 | 否 | 否 |
| GenericAll | 通常是 | 是 | 是 |

表格假设没有额外 ACE、所有权变化或特殊约束；所有者修改请求仍需验证目标 SID。

知识验证：GenericAll 是否意味着获得域管理员身份？

## Task 7 — 阅读对象特定 ACE

在管理员 PowerShell 中执行：

```powershell
(Get-Acl -Path "AD:\$dn").Access |
    Format-List IdentityReference,ActiveDirectoryRights,AccessControlType,ObjectType,InheritedObjectType,InheritanceType,IsInherited
```

ObjectType 可以限定属性、属性集、扩展权限或其他对象特定权利的 GUID；InheritedObjectType 可以限定继承适用的对象类。具体含义取决于 ACE 类型及标志，不能仅凭 GUID 非空判断。

对比 Lab 68 的单一属性写入 ACE 和本节 GenericWrite ACE。记录两者在权利范围上的差异。

知识验证：两个都显示 WriteProperty 的 ACE 是否一定具有相同作用范围？

## Task 8 — 从安全审计角度分析权限

教师提供包含直接授权、组授权和继承授权的测试快照。学员只读分析，不修改安全描述符。

```powershell
whoami /user
whoami /groups
Get-ADGroupMember GG-ACL-Test
(Get-Acl -Path "AD:\$dn").Access |
    Format-Table IdentityReference,ActiveDirectoryRights,AccessControlType,IsInherited -AutoSize
```

先确认当前用户 SID 和令牌中的组，再识别与该主体有关的 ACE。目录中的实时组成员关系与当前登录令牌可能不同。不要把 ACE 列表直接当成最终有效权限；还需要考虑拒绝条目、继承顺序、对象类型、所有权以及请求的访问掩码。

提交审计记录：对象 DN、所有者、授权主体、权限来源、可能影响和建议复核事项。

## Task 9 — 综合练习

教师准备三个未知授权快照。学员通过高级安全设置和只读命令判断：

1. 哪个账户是对象所有者？
2. 哪些主体具有管理 DACL 的权限？
3. 哪些主体仅能修改普通属性？
4. 哪些权限来自父 OU？
5. 哪些结论需要有效访问检查才能确认？

提交证据和解释，不以成功修改权限或获得更高权限作为完成条件。

## 教师参考答案

- Task 1：不必相同；所有者是安全描述符中的独立字段。
- Task 2：所有权通常带来隐含的安全描述符控制权，而非所有业务权限；OWNER RIGHTS 是重要例外。
- Task 3：不是，READ_CONTROL 与 ReadProperty 是不同访问权。
- Task 4：安全描述符控制权限具有独立的安全影响，不能只审计属性写入。
- Task 5：不是，属性约束、对象特定 ACE 和服务端规则仍然有效。
- Task 6：不是，授权针对特定对象，并不自动改变用户组成员关系。
- Task 7：不一定，需要检查 ObjectType、继承和适用范围。
- Task 8–9：以快照真实 ACL 和有效访问检查为准，不使用固定答案替代引擎结果。

## 环境恢复

由教师恢复各实验快照，核对测试对象所有者、DACL、属性值及测试组成员关系。确认 bob 未获得额外权限。各任务不得共享已经发生权限变更的状态。

## WinLab 底层实现与验收要求

以下为教学设计要求，尚未核对仓库源码或 CI。

1. 安全描述符独立保存 Owner、Group、DACL、SACL 和控制标志。
2. SID 是授权主体的稳定标识，显示名称变化不改变授权。
3. 支持 READ_CONTROL、WRITE_DAC、WRITE_OWNER 与目录专用权限的独立检查。
4. 支持 AD 通用权限映射，不能将 GenericWrite 等同 GenericAll。
5. 所有者隐含权限与 OWNER RIGHTS ACE 行为应有独立测试。
6. 所有者赋值请求需要验证合法目标 SID；未实现的特权规则应明确标注。
7. 属性级 ACE、对象类型 GUID 和继承范围参与访问检查。
8. GUI 与 PowerShell 读取同一安全描述符；拒绝操作不改变持久化数据。
9. 提供只读有效权限检查面板，显示请求掩码、匹配依据及结果；明确它是 WinLab 教学工具，而非 Windows 原生界面。
10. 独立快照验证四类权限的正反例，避免测试之间权限污染。
11. SACL 读取与 DACL 读取分离；未模拟的权限和特权不得伪装成已支持。
12. 测试普通属性写入后重新读取，确认真实持久化而非前端假状态。
