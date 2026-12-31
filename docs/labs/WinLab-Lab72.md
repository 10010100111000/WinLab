# Lab 72 — Active Directory 对象特定权限与扩展权限

## 实验介绍

同样是修改用户对象，修改办公地点、重置密码和修改组成员关系所需的权限并不相同。本实验学习如何从目录架构与 ACE 中识别这些权限，而不是仅凭权限名称判断授权范围。

建议时长：90 分钟。前置知识：Lab 68–71。

## 实验环境

使用独立快照，示例域为 corp.example.com。DC01 提供目录服务，WS01 为管理工作站。alice 是普通测试用户，bob 是普通运维用户，GG-Helpdesk 是实验安全组。所有账户和对象均为模拟数据。每个授权实验从干净基线开始，避免前一项授权影响结果。管理操作由实验管理员完成，验证操作使用 bob 的独立会话。

## Task 1 — 从普通属性开始

打开“Active Directory 用户和计算机”，在“查看”菜单启用“高级功能”。打开 alice 的属性，在“属性编辑器”中找到 description、physicalDeliveryOfficeName 和 telephoneNumber。

这些字段是目录属性，而不是独立的目录对象。界面中的“办公室”对应 physicalDeliveryOfficeName，界面名称与 LDAP 属性名称不一定相同。

在 PowerShell 中执行：

```powershell
Get-ADUser alice -Properties description,physicalDeliveryOfficeName,telephoneNumber |
    Select-Object SamAccountName,description,physicalDeliveryOfficeName,telephoneNumber
```

- `-Properties`：请求默认属性集合之外的属性。
- `Select-Object`：选择需要显示的字段，不改变目录数据。

记录三个属性的当前值。空值不代表没有读取权限，也可能表示属性尚未设置。

知识验证：为什么只读取用户名称不足以判断账户具有哪些属性写入权限？

## Task 2 — 查询 Schema 中的属性定义

AD Schema 定义对象类别和属性。每个属性具有自己的 schemaIDGUID，目录服务可利用该标识符识别对象特定权限所针对的属性。

```powershell
$root = Get-ADRootDSE
$schema = $root.schemaNamingContext
$attr = Get-ADObject -SearchBase $schema `
    -LDAPFilter '(lDAPDisplayName=description)' `
    -Properties lDAPDisplayName,schemaIDGUID,attributeSecurityGUID
$attr | Select-Object lDAPDisplayName,schemaIDGUID,attributeSecurityGUID
[guid]::new([byte[]]$attr.schemaIDGUID)
```

- `-SearchBase`：限定查询起点为架构命名上下文。
- `-LDAPFilter`：使用 LDAP 筛选语法定位属性定义。
- `schemaIDGUID`：属性或类别的架构 GUID。
- `attributeSecurityGUID`：属性所属属性集的 GUID（如果已设置）。

GUID 是标识符，不是权限掩码。不要把 schemaIDGUID 与对象实例的 objectGUID 混淆。

练习：将筛选条件换成 telephoneNumber，比较两者的 schemaIDGUID。预期为不同的 GUID。

## Task 3 — 阅读对象特定 ACE

在 alice 的属性中打开“安全”→“高级”。由管理员为 GG-Helpdesk 添加仅适用于该对象的 description 写入权限。不要选择完全控制或写入所有属性。

```powershell
$dn = (Get-ADUser alice).DistinguishedName
$acl = Get-Acl -Path "AD:\$dn"
$acl.Access | Select-Object IdentityReference,ActiveDirectoryRights,AccessControlType,ObjectType,InheritedObjectType,IsInherited
```

观察新 ACE 的主体、允许或拒绝类型、访问权限和 ObjectType。将 ObjectType 与 Task 2 得到的 GUID 比较。

ObjectType 的含义取决于 ACE 的权限类型；InheritedObjectType 用于限制继承该 ACE 的对象类别，两者不能互换。空 GUID 在常见情形下表示未限定相应对象类型，而不是无权限。

以 bob 身份尝试修改 description，再尝试修改办公室字段。预期前者成功，后者被拒绝。使用管理员重新读取属性，确认失败的操作没有改变目录数据。

## Task 4 — 理解属性集（Property Set）

逐个授权大量属性会增加管理成本。AD 使用属性集将相关属性归为一组，属性集权限可覆盖属于该集合的多个属性。

```powershell
$base = "CN=Extended-Rights,$($root.configurationNamingContext)"
Get-ADObject -SearchBase $base -LDAPFilter '(objectClass=controlAccessRight)' `
    -Properties displayName,rightsGuid,validAccesses |
    Select-Object displayName,rightsGuid,validAccesses
```

选择 Personal Information 属性集，在模拟环境的 Schema 中查找其成员属性。将成员的 attributeSecurityGUID 与属性集 rightsGuid 比较。注意 GUID 的字节数组与字符串表示需要先转换再比较。

由管理员撤销上一 Task 的单属性授权，改为对该属性集的写入授权。选取两个已确认属于该集合的普通属性及一个不属于集合的属性，使用 bob 的会话分别验证。

预期：集合内属性在没有其他限制时可以修改；集合外属性不因这条 ACE 获得写入权限。具体成员以实验 Schema 为准，不硬编码猜测。

知识验证：为什么属性集权限比单属性权限的影响范围更大？

## Task 5 — 理解扩展权限（Extended Rights）

某些目录操作不是普通的属性写入。目录服务通过 Control Access Rights 对这些操作进行专门授权。例如 Change Password 和 Reset Password 是不同的扩展权限。

打开“安全”→“高级”，观察用户对象上的“更改密码”和“重置密码”权限项。使用 Task 4 的查询结果找到对应的 rightsGuid。

对照以下场景：

| 操作 | 权限或条件 |
|---|---|
| 更改自己的密码 | Change Password、旧密码及密码策略等条件 |
| 管理员重置测试账户密码 | Reset Password、密码策略等条件 |
| 要求下次登录更改密码 | 相应的 pwdLastSet 写入权限 |

使用独立测试账户，在图形界面完成自己的密码更改；再由具有合法委派权限的实验管理员执行密码重置。不要使用真实账户密码。记录两个操作是否要求提供旧密码。

扩展权限 ACE 通常使用 ExtendedRight（CONTROL_ACCESS）及对应的 rightsGuid。它不等于 WriteProperty，也不会自动授予所有属性的写入权限。

## Task 6 — 理解 Validated Write（验证写入）

验证写入允许主体在目录服务规定的约束下修改特定数据。它与普通 WriteProperty 不同：即使访问检查允许，目录服务仍需要检查提交的数据是否符合该操作的规则。

在计算机对象的高级安全设置中观察“Validated write to DNS host name”和“Validated write to service principal name”（中文界面译名可能因版本而异）。

在 Extended-Rights 容器中查找对应的定义，比较 validAccesses。常见值包括：

| 值 | 含义 |
|---|---|
| 8 | SELF / Validated Write |
| 48 | ReadProperty 与 WriteProperty，常用于属性集定义 |
| 256 | CONTROL_ACCESS，常用于扩展权限定义 |

这里的 SELF 访问掩码与代表对象自身的 SELF SID 是不同概念。

使用 WinLab 的教学验证面板，在隔离的计算机测试对象上提交一组符合规则和一组不符合规则的模拟属性值。观察授权检查与数据约束检查的独立结果。该面板为教学辅助功能，不是 Windows 原生管理工具。

预期：有验证写入权限不意味着任意值都能通过。真实 Windows 的具体校验规则依属性、对象类别和版本而定。

## Task 7 — 综合阅读权限

根据以下独立 ACE 判断权限含义。假设没有其他授权，主体不是对象所有者。

| 权限类型 | ObjectType 指向 | 含义 |
|---|---|---|
| WriteProperty | description 的 schemaIDGUID | 指定属性写入 |
| WriteProperty | 某属性集 rightsGuid | 集合内属性写入 |
| ExtendedRight | Reset Password 的 rightsGuid | 特定密码重置操作 |
| Self | 某验证写入 rightsGuid | 受约束的写入操作 |

为每项记录：授权主体、目标对象、操作类型、GUID 对应名称、是否继承。若无法解析 GUID，标记为未知，不将其视为完全控制。

## Task 8 — 综合练习

帮助台只需要维护员工办公地点和电话号码。请设计最小权限方案，并说明是否有必要授予整个属性集的写入权限。

要求：

1. 查询两个属性的架构 GUID。
2. 由管理员通过高级安全设置进行精确授权。
3. 验证 bob 能维护这两个属性。
4. 验证 bob 不能修改其他未授权属性或安全描述符。
5. 使用 Get-Acl 记录授权证据，并撤销实验授权。

## 教师参考答案

- Task 1：读取与写入是不同的访问权限，属性存在也不代表可以修改。
- Task 2：schemaIDGUID 标识架构定义，objectGUID 标识对象实例。
- Task 3：ACE 的 ObjectType 必须结合访问掩码解释。
- Task 4：属性集覆盖多个成员属性；最小权限场景应评估是否存在额外授权。
- Task 5：更改密码与重置密码是不同操作；强制下次更改密码还涉及 pwdLastSet。
- Task 6：访问检查通过后仍可能因数据约束失败。
- Task 7：不能脱离目标对象、主体令牌和其他 ACE 判断最终有效权限。
- Task 8：只授予两个属性的 WriteProperty 通常比授予整个属性集更符合题设。

## 环境恢复

恢复实验快照或由管理员撤销本节新增 ACE，恢复测试属性值与测试账户密码状态。检查 GG-Helpdesk 的成员关系及对象继承状态未被意外改变。不要修改真实 Schema 或系统默认扩展权限定义。

## WinLab 底层实现与验收要求

以下为教学能力设计，尚未核对仓库实现，不代表已经支持。

1. RootDSE 提供 Schema 与 Configuration 命名上下文。
2. Schema 属性具有稳定且唯一的 schemaIDGUID，并支持 attributeSecurityGUID。
3. Extended-Rights 容器提供 rightsGuid、validAccesses 与显示名称。
4. ACE 持久化 ObjectType、InheritedObjectType、访问掩码和继承标志。
5. 单属性授权不得扩展到其他属性。
6. 属性集授权通过 Schema 成员关系匹配，不依赖前端硬编码。
7. 扩展权限与普通属性写入权限独立检查。
8. 验证写入区分授权失败与数据约束失败。
9. 图形界面与命令行读取同一目录状态。
10. 未授权写入不改变持久化数据。
11. 支持独立账户会话及真实模拟令牌组成员关系。
12. 支持快照恢复，并验证撤销授权后的行为。

下一节：Lab 73 — Active Directory 访问检查与有效权限分析。
