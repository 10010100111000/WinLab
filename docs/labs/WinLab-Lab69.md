# Lab 69 — Active Directory 对象权限委派与最小权限管理

## 实验介绍

员工忘记密码时，通常由帮助台处理，而不是由域管理员亲自操作。AD 可以将特定目录操作授权给普通安全组，并将权限限制在指定 OU 内。这个过程称为委派（Delegation）。

本节使用 WinLab 模拟域。所有结果均为教学预期，不代表当前模拟器已实现。

## 实验环境

以下为本节独立初始化的建议环境，域名沿用 corp.example.com。

| 对象 | 用途 |
|---|---|
| Employees OU | 普通员工账户 |
| IT OU | 不属于帮助台管理范围的账户 |
| alice | Employees 中的测试用户 |
| bob | IT 中的测试用户 |
| helpdesk01 | 普通域用户，帮助台操作员 |
| GG-Helpdesk | 全局安全组 |
| 域管理员 | 初始化与授权 |

每个 Task 使用前一 Task 的状态，除非明确要求恢复。测试账户不得使用真实员工凭据。

## Task 1 — 观察普通用户的权限边界

普通域用户通常能够读取许多目录属性，但读取对象并不意味着可以修改对象。域控制器会针对具体操作执行访问检查。

使用 helpdesk01 登录管理工作站，打开 PowerShell：

```powershell
whoami
whoami /groups
Get-ADUser alice -Properties Description,LockedOut
Set-ADUser alice -Description 'Helpdesk test'
```

`-Properties` 指定需要额外读取的属性；`-Description` 指定要写入的描述。

预期：读取成功，修改被拒绝。若修改成功，教师应先检查既有授权，不应继续在错误基线上实验。

打开“Active Directory 用户和计算机”，定位 alice，查看属性。界面是否允许编辑并不能代替服务端权限检查。

**知识验证：** 能够查询用户的 DN 是否代表能够修改该用户？为什么？

## Task 2 — 创建帮助台安全组

不建议将相同权限逐一授予每个帮助台账户。将权限授予安全组，再通过组成员关系管理人员，可以减少重复配置。

使用域管理员打开“Active Directory 用户和计算机”，在 IT OU 中新建组 GG-Helpdesk，组作用域选择“全局”，组类型选择“安全”。将 helpdesk01 加入该组。

对应 PowerShell 操作：

```powershell
New-ADGroup -Name 'GG-Helpdesk' -GroupScope Global -GroupCategory Security -Path 'OU=IT,DC=corp,DC=example,DC=com'
Add-ADGroupMember -Identity 'GG-Helpdesk' -Members helpdesk01
Get-ADGroupMember -Identity 'GG-Helpdesk'
```

- `-GroupScope`：组作用域。
- `-GroupCategory`：安全组或通讯组。
- `-Path`：新对象所在容器的 DN。
- `-Members`：要加入的成员。

让 helpdesk01 注销并重新登录，使用 `whoami /groups` 观察组成员身份。域内远程访问还可能涉及 Kerberos 票据中的组信息；本实验使用重新登录建立一致的测试基线。

再次尝试 Task 1 的修改。预期仍然被拒绝：加入一个尚未获得授权的组，不会自动产生管理权限。

**知识验证：** 为什么创建安全组与授予对象权限是两个不同步骤？

## Task 3 — 使用委派控制向导授予密码重置权限

使用域管理员打开“Active Directory 用户和计算机”。右键 Employees OU，选择“委派控制”。添加 GG-Helpdesk，选择常见任务中的“重置用户密码并强制下次登录时更改密码”。完成向导。

该操作不是将帮助台加入管理员组，而是在 OU 上配置可继承的 ACE。密码重置涉及 Reset Password 扩展权限；强制下次登录更改密码涉及 pwdLastSet 属性的写入权限。

切换至 helpdesk01，右键 alice，选择“重置密码”。输入符合实验域密码策略的临时密码，并勾选下次登录时更改密码。

预期：操作成功。使用教师提供的测试账户登录流程验证 alice 需要更改密码。不要在报告中记录密码。

尝试对 IT OU 中的 bob 执行同样操作。预期：拒绝。

**知识验证：** 为什么同一个帮助台账户能够重置 alice 的密码，却不能重置 bob 的密码？

## Task 4 — 区分更改密码与重置密码

更改密码（Change Password）通常需要提供旧密码；重置密码（Reset Password）是授权主体在不知道旧密码的情况下设置新密码。这是两个不同的目录扩展权限。

使用 helpdesk01 在 PowerShell 中执行：

```powershell
$newPassword = Read-Host '输入实验临时密码' -AsSecureString
Set-ADAccountPassword -Identity alice -Reset -NewPassword $newPassword
Set-ADUser -Identity alice -ChangePasswordAtLogon $true
Get-ADUser alice -Properties pwdLastSet | Select-Object SamAccountName,pwdLastSet
```

- `-Reset`：执行密码重置，而非使用旧密码更改密码。
- `-NewPassword`：新的 SecureString 密码。
- `-ChangePasswordAtLogon`：设置下次登录时更改密码的状态。

预期：重置与设置成功，pwdLastSet 为 0。密码必须符合域密码策略；权限通过不代表密码策略检查必然通过。

**知识验证：** 只授予 Reset Password 是否必然允许写入 pwdLastSet？

## Task 5 — 单独委派账户解锁权限

账户锁定和账户禁用不是同一种状态。账户锁定通常由错误登录次数触发；禁用是账户管理操作。

由教师通过模拟器测试夹具将 alice 设置为锁定状态。不要依赖大量失败登录来制造锁定。

使用 helpdesk01：

```powershell
Get-ADUser alice -Properties LockedOut,lockoutTime
Unlock-ADAccount -Identity alice
```

在未授予额外权限的基线下，预期解锁失败。

域管理员在 Employees OU 的“委派控制”向导中选择自定义任务，限制对象类型为用户对象，授予 lockoutTime 属性的写入权限，并保留必要的读取权限。具体中文菜单名称可能随 RSAT 版本变化。

再次执行解锁，查询 LockedOut 和 lockoutTime。预期锁定解除，lockoutTime 为 0。

随后尝试：

```powershell
Disable-ADAccount -Identity alice
```

预期拒绝，因为账户禁用涉及 userAccountControl 的修改，而不是 lockoutTime。

**知识验证：** 解锁账户为什么不应该自动获得启用或禁用账户的权限？

## Task 6 — 委派用户信息维护

帮助台还需要维护员工的办公地点和描述，但不需要修改所有用户属性。

域管理员在 Employees OU 的高级安全设置中，为 GG-Helpdesk 添加针对后代用户对象的属性级写入 ACE，分别授权 description 和 physicalDeliveryOfficeName。

切换至 helpdesk01：

```powershell
Set-ADUser alice -Description 'Helpdesk verified'
Set-ADUser alice -Office 'Building A'
Get-ADUser alice -Properties Description,Office
Set-ADUser alice -Title 'Manager'
```

预期：前两项修改成功，Title 修改被拒绝。`-Office` 对应目录属性 physicalDeliveryOfficeName。

若所有修改均成功，应检查是否意外授予了 Write all properties、GenericWrite 或更广泛权限。

**知识验证：** 为什么应优先授予具体属性写入权限，而不是所有属性写入权限？

## Task 7 — 对象创建与删除权限

创建用户涉及父容器上的 Create Child 权限，而不是尚未存在的用户对象上的写入权限。

先让 helpdesk01 尝试在 Employees OU 中创建测试用户，预期拒绝。域管理员随后通过自定义委派，为 GG-Helpdesk 授予仅针对 user 类的 Create Child 权限，不授予 Delete Child。

```powershell
New-ADUser -Name 'Lab Temp User' -SamAccountName labtemp69 -Path 'OU=Employees,DC=corp,DC=example,DC=com' -Enabled $false
```

预期：在满足必要目录访问权限的实验基线下，可以创建禁用的测试用户。创建对象不等于可以随意删除现有用户。

由教师检查新对象的所有者和 DACL。创建者可能因所有权或默认安全描述符获得额外权限，因此不能简单断言创建者一定无法删除自己创建的对象。

使用一个由域管理员预先创建、未授予删除权限的独立测试对象验证删除边界。实验结束后由管理员清理测试对象。

**知识验证：** Create Child 与 Delete Child 为什么配置在父容器上？对象自身的 DELETE 权限又有什么作用？

## Task 8 — 检查委派产生的 ACE

在“Active Directory 用户和计算机”中启用“高级功能”，打开 Employees OU 的“属性 → 安全 → 高级”。找到 GG-Helpdesk 对应的权限条目，检查应用范围、权限类型和继承状态。

```powershell
Import-Module ActiveDirectory
$ou = 'OU=Employees,DC=corp,DC=example,DC=com'
(Get-Acl -Path "AD:$ou").Access |
    Where-Object { $_.IdentityReference -like '*GG-Helpdesk' } |
    Format-List IdentityReference,ActiveDirectoryRights,AccessControlType,ObjectType,InheritedObjectType,InheritanceType,IsInherited
```

| 字段 | 含义 |
|---|---|
| IdentityReference | 权限授予的主体 |
| ActiveDirectoryRights | 权限掩码对应的目录权限 |
| ObjectType | 属性、对象类或扩展权限 GUID，含义取决于权限类型 |
| InheritedObjectType | 限制继承到哪类对象 |
| InheritanceType | 继承范围 |
| IsInherited | 当前 ACE 是否来自继承 |

继续查看 alice 的 DACL，比较 OU 上的显式 ACE 与用户对象上的继承 ACE。普通 ACL 查询不等于完整有效权限计算，仍需考虑令牌、拒绝规则和对象类型。

**知识验证：** 为什么同一个 GUID 字段在不同 ACE 中可能具有不同含义？

## Task 9 — 验证委派范围变化与撤销

由域管理员将 alice 移至 IT OU，检查继承权限重新计算后的 DACL。待目录状态稳定后，由 helpdesk01 再次尝试修改描述，预期拒绝（前提是没有其他授权或保留的显式 ACE）。

将 alice 移回 Employees OU，验证权限恢复。随后由管理员从 GG-Helpdesk 移除 helpdesk01，让操作员重新登录，再次测试。

```powershell
Remove-ADGroupMember -Identity GG-Helpdesk -Members helpdesk01 -Confirm:$false
```

预期：新的身份上下文不再具有该组授予的权限，但 OU 上的委派 ACE 仍然存在。撤销组成员身份与删除委派规则是两种不同操作。

**知识验证：** 为什么撤销组成员身份后，不能只检查 OU 的 DACL 来判断撤销是否成功？

## Task 10 — 综合练习

教师创建独立的 Sales OU 和两个测试用户。要求学员设计一个销售部门帮助台角色：可以重置密码、要求下次登录更改密码、解锁账户和维护办公地点；不能禁用账户、修改安全组成员、管理其他 OU 或修改 DACL。

提交一张权限矩阵，列出操作、目标对象、预期结果、实际结果及证据。每个允许操作至少有一个对应的拒绝测试。不得通过加入 Domain Admins 或授予完全控制完成任务。

## 教师参考答案

1. 读取与写入是独立的访问权限。
2. 安全组提供授权主体，ACE 才定义该主体可以执行的操作。
3. 委派作用于指定 OU 及满足继承条件的后代对象。
4. Reset Password 与 pwdLastSet 写入是独立权限。
5. lockoutTime 与 userAccountControl 对应不同的账户状态。
6. 属性级授权减少无关的目录写入能力。
7. Create Child 控制容器内对象创建；删除还需考虑对象 DELETE 或父容器 Delete Child 等权限。
8. GUID 的解释依赖 ACE 的权限类型及对象类型标志。
9. 权限计算还依赖当前身份上下文，DACL 本身不能证明某用户仍属于授权组。
10. 综合练习应按具体任务授予扩展权限和属性写入权限，并限制继承范围。

## 环境恢复

由域管理员恢复 alice 的原始 OU、描述、办公地点及账户状态；重置实验密码；清理 labtemp69 与综合练习对象；移除本节新增的委派 ACE 和测试组。保留其他 Lab 的原有 ACE，不使用整份 DACL 覆盖作为通用恢复手段。

## WinLab 底层能力与验收要求

以下是实现要求，不是现有能力声明。

| 能力 | 验收标准 |
|---|---|
| 统一身份上下文 | GUI 与 PowerShell 使用同一操作主体和组 SID |
| 委派控制向导 | 保存真实 ACE，而非单独维护前端授权标记 |
| 对象类限制 | user 类的继承规则不误授权其他对象类 |
| 属性级访问检查 | description 与 office 成功，未授权 title 拒绝 |
| 扩展权限 | Reset Password 与普通属性写入独立判断 |
| 密码策略 | 已授权的重置仍执行密码策略校验 |
| 账户状态 | lockoutTime、LockedOut 与禁用状态独立且一致 |
| 容器权限 | 创建与删除分别检查相应权限 |
| 继承更新 | 移动对象后正确重新计算继承 ACE |
| 所有权 | 新对象所有者及默认 DACL 可查询，不硬编码删除结果 |
| 撤销 | 新登录身份反映组成员变化 |
| 持久化与拒绝 | 未授权操作不得改变目录状态，重新加载后授权状态一致 |

验收时应分别运行允许和拒绝用例，检查实际目录状态，而不是仅检查界面提示。当前教案未核对仓库源码、真实 RSAT 中文界面版本或 CI；如模拟器尚不支持某项操作，应记录能力缺口，而非伪造成功输出。
