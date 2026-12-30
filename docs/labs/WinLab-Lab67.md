# Lab 67 — GPO 委派与访问控制权限

## 实验介绍

组策略管理并不要求所有运维人员都成为 Domain Admins 成员。Active Directory 可以通过委派，将特定对象的管理权限授予普通用户或安全组。本节使用桌面运维场景，观察不同权限所允许的操作，并区分管理 GPO、应用 GPO 和管理链接三个独立的权限边界。

## 实验环境

建议沿用 Lab 66 的域及客户端。以下名称是教学预置要求，而非已验证的 WinLab 功能。

| 对象 | 用途 |
|---|---|
| corp.example.com | 实验域 |
| Employees OU | 普通员工所在 OU |
| Employee Desktop Policy | 专用测试 GPO |
| alice | 普通员工 |
| bob | 桌面运维人员，初始无额外管理权限 |
| GG-DesktopPolicyOperators | 用于委派的全局安全组 |
| 域管理员会话 | 配置实验权限 |

建议独立快照，清除前序实验残留的强制链接、环回设置及冲突策略。测试 GPO 链接至 Employees OU。不要修改默认域策略或默认域控制器策略。

## Task 1 — 管理权限与应用权限

打开“组策略管理”（gpmc.msc），展开林、域和“组策略对象”，选择 Employee Desktop Policy。

在“作用域”选项卡观察安全筛选，在“委派”选项卡观察管理权限。两者都与 GPO 的访问控制有关，但用途不同。应用权限决定策略是否能够作用于目标主体；编辑权限决定主体是否能够修改策略内容。

切换到 bob 的会话，尝试查看并编辑测试 GPO。预期能够读取具有默认读取权限的 GPO，但无法保存修改。

在 bob 的命令提示符中执行：

```cmd
whoami
whoami /groups
```

`/groups` 显示当前访问令牌中的组及其属性。确认 bob 不属于 Domain Admins，也没有其他意外的管理权限。

**知识验证：** 能够读取 GPO 的用户是否一定能够修改 GPO？

## Task 2 — 创建用于委派的安全组

使用域管理员打开“Active Directory 用户和计算机”（dsa.msc）。创建全局安全组 GG-DesktopPolicyOperators，将 bob 加入该组。

也可以使用安装了 ActiveDirectory 模块的 PowerShell 完成操作：

```powershell
New-ADGroup -Name 'GG-DesktopPolicyOperators' -GroupScope Global -GroupCategory Security -Path 'OU=Employees,DC=corp,DC=example,DC=com'
Add-ADGroupMember -Identity 'GG-DesktopPolicyOperators' -Members bob
Get-ADGroupMember -Identity 'GG-DesktopPolicyOperators'
```

- `-GroupScope`：组作用域。
- `-GroupCategory`：组类别，Security 表示可用于访问控制的安全组。
- `-Path`：新对象所在容器的可分辨名称。
- `-Identity`：要操作的组。
- `-Members`：需要添加的成员。

让 bob 注销并重新登录，执行 `whoami /groups`，确认新组出现在令牌中。

此时尚未给该组授予 GPO 权限。再次尝试编辑，预期仍然失败。创建组和授予权限是两个不同的操作。

## Task 3 — 委派编辑权限

以域管理员身份，在测试 GPO 的“委派”选项卡中单击“添加”，选择 GG-DesktopPolicyOperators，授予“编辑设置”（Edit settings）。

切换到 bob 会话，右键测试 GPO，选择“编辑”。进入：

用户配置 → 策略 → 管理模板 → 控制面板 → 禁止访问控制面板和 PC 设置。

将该设置设为“已启用”并保存。使用域管理员会话重新打开编辑器，确认修改确实被保存，而不是仅改变了 bob 的界面状态。

在 alice 的客户端会话执行：

```cmd
gpupdate /target:user /force
gpresult /r /scope user
```

- `/target:user`：仅刷新用户策略。
- `/force`：重新应用策略设置。
- `/r`：显示策略结果摘要。
- `/scope user`：仅查询用户范围的策略结果。

确认测试 GPO 已应用，再尝试打开控制面板。预期访问受到限制。

**知识验证：** bob 并非域管理员，为什么仍然可以改变 alice 的桌面限制？

## Task 4 — 编辑设置不等于完全控制

保持 bob 的权限不变，分别尝试编辑测试 GPO、修改委派权限以及删除测试 GPO。删除操作仅在独立快照中测试；若权限异常导致成功，立即恢复快照。

| 操作 | 预期结果 |
|---|---|
| 读取测试 GPO | 允许 |
| 修改策略设置 | 允许 |
| 修改 GPO 委派权限 | 拒绝 |
| 删除测试 GPO | 拒绝 |
| 编辑其他未委派的 GPO | 拒绝 |

观察错误提示。不能仅凭菜单是否灰显判断权限是否真正受到限制，模拟器还应在操作执行时检查授权。

## Task 5 — 比较 GPO 委派级别

以域管理员身份查看委派选项，并使用 GroupPolicy PowerShell 模块查询权限：

```powershell
Get-GPPermission -Name 'Employee Desktop Policy' -All
```

`-Name` 指定 GPO 显示名称，`-All` 返回该 GPO 的权限主体。重点观察 Trustee 和 Permission 字段。

| 权限级别 | 含义 |
|---|---|
| GpoRead | 读取 GPO |
| GpoApply | 读取并应用 GPO |
| GpoEdit | 编辑设置 |
| GpoEditDeleteModifySecurity | 编辑、删除和修改安全权限 |
| GpoCustom | 不符合预定义级别的自定义权限组合 |

将运维组的权限暂时提升为“编辑设置、删除、修改安全性”，观察权限列表变化，再恢复为“编辑设置”。无需实际删除对象。

注意：编辑权限不自动意味着拥有 Apply Group Policy 权限。管理权限和策略筛选应分别分析。

## Task 6 — GPO 链接权限属于谁

使用 bob 的会话尝试将测试 GPO 链接到另一个预置测试 OU。预期拒绝。

原因是 GPO 对象与 OU 对象是不同的目录对象。链接信息保存在链接目标的 gPLink 属性中，而不是仅保存在 GPO 本身。

使用域管理员在测试 OU 的“委派”选项卡中选择“链接 GPO”，向运维组授予相应权限。确保 bob 对测试 GPO 具有读取权限。

重新以 bob 身份选择“链接现有 GPO”，将测试 GPO 链接到该 OU。预期成功。再尝试对另一个未委派的 OU 执行相同操作，预期拒绝。

查询链接信息：

```powershell
Get-GPInheritance -Target 'OU=Employees,DC=corp,DC=example,DC=com'
```

`-Target` 指定要查询的域或 OU 的可分辨名称。观察 GpoLinks 和 InheritedGpoLinks，区分直接链接与继承链接。

**知识验证：** 为什么一个用户能够编辑 GPO，却不一定能够改变该 GPO 的作用范围？

## Task 7 — 从目录对象理解 GPO 权限

GPO 由两个主要部分组成：Active Directory 中的 Group Policy Container（GPC）以及 SYSVOL 中的 Group Policy Template（GPT）。管理工具需要协调两部分的权限和内容。

以具有读取权限的账户执行：

```powershell
$gpo = Get-GPO -Name 'Employee Desktop Policy'
$dn = 'CN={' + $gpo.Id.ToString() + '},CN=Policies,CN=System,DC=corp,DC=example,DC=com'
Get-ADObject -Identity $dn -Properties gPCFileSysPath,versionNumber
(Get-Acl -Path "AD:\$dn").Access | Format-Table IdentityReference,ActiveDirectoryRights,AccessControlType,IsInherited
```

- `-Properties`：请求额外的目录属性。
- `gPCFileSysPath`：GPT 对应的 SYSVOL 路径。
- `versionNumber`：GPC 中的版本信息。
- `Get-Acl`：读取对象安全描述符。
- `Access`：访问控制项集合。
- `IsInherited`：该访问控制项是否继承而来。

观察运维组对应的访问控制项。不要将单条 ACE 直接等同于最终有效权限；还需要考虑组成员关系、拒绝项和对象特定权限等因素。

本任务需要 AD PowerShell 驱动器和相关模块。WinLab 若未实现，应明确提示不支持，而不是返回伪造的 ACL。

## Task 8 — 从安全审计角度分析委派

假设审计人员发现一个普通运维组能够编辑链接到多个部门的 GPO。仅凭这一条信息，不能直接认定该组拥有域管理员权限。

请记录测试 GPO 的名称、GUID、管理主体、委派级别、链接位置及安全筛选。分析哪些用户或计算机可能受到策略修改影响，并区分潜在影响与已观察到的实际策略结果。

建议使用 Get-GPO、Get-GPPermission、Get-GPInheritance 和 gpresult 交叉核对。无需实施攻击或修改生产策略。

## Task 9 — 综合练习

为桌面运维人员设计最小权限方案：允许 bob 编辑员工桌面策略，但不能删除该 GPO、修改其安全权限或链接到其他部门。

学员自行配置并提交以下证据：

1. bob 的组成员关系。
2. 测试 GPO 的委派权限。
3. 成功保存一次测试策略修改的结果。
4. 修改安全权限和未授权链接操作被拒绝的结果。
5. alice 客户端的实际策略结果。

## 教师参考答案

- Task 1：读取不代表编辑，应用权限也不代表管理权限。
- Task 2：组成员关系本身不授予 GPO 管理权限。
- Task 3：bob 通过安全组获得测试 GPO 的编辑权限；alice 通过链接范围和筛选获得策略。
- Task 4：编辑设置级别不包含删除及修改安全权限。
- Task 6：链接权限检查目标 OU，不能仅检查 GPO 编辑权限。
- Task 8：应根据链接、筛选、策略内容及客户端结果分析影响范围。
- Task 9：运维组只保留测试 GPO 的 GpoEdit 权限，不授予 OU 链接权限。

## 环境恢复

使用域管理员撤销实验新增的 OU 链接委派，移除额外测试链接，将测试策略及 GPO 权限恢复到实验初始状态。若安全组为本节专用，可在确认没有其他引用后删除。让 bob 重新登录，让 alice 刷新用户策略，确认限制状态恢复。优先使用实验快照恢复。

## WinLab 底层实现与验收要求

以下均为教学设计要求，尚未核对仓库实现。

1. GPO、OU、用户、安全组具有独立且稳定的对象标识。
2. 委派界面和 PowerShell 查询使用同一安全描述符数据源。
3. GPO 读取、应用、编辑、删除、修改安全权限分别检查授权。
4. 链接操作检查目标 OU 的权限，并验证 GPO 可读取性。
5. 未授权操作不得改变持久化数据，即使绕过界面限制。
6. 组成员关系与登录令牌行为保持一致。
7. GPC 与 GPT 权限和版本状态在模拟范围内保持一致；未实现部分明确标注。
8. 编辑成功后，策略处理引擎能够读取新设置并生成实际客户端结果。
9. 支持对不同主体、不同 GPO 和不同 OU 的正反向权限测试。
10. 恢复快照后，委派、链接、策略设置和客户端状态均可复原。
