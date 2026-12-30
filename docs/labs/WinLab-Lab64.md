# Lab 64 — GPO 安全筛选（Security Filtering）

## 实验介绍

OU 决定哪些 GPO 进入用户或计算机的候选策略范围，安全筛选则进一步决定目标是否有权应用这些 GPO。安全筛选不能让 OU 范围之外的对象直接获得策略。

本节以 Windows Server 2019 域环境为参考，使用 WinLab 模拟环境。以下操作结果均为预期行为，尚未进行模拟器实测。

## 实验环境

沿用 corp.example.com 域、Employees OU、alice、bob 和 Employee Desktop Policy。将两名用户置于 Employees OU，使用同一台域成员计算机分别登录。确保此前实验的其他 GPO 不再配置控制面板限制，避免干扰。管理员负责修改 AD 和 GPO，普通用户负责验证。以下 PowerShell 管理命令需要相应模块和权限。

## Task 1：建立对照环境

打开“组策略管理”，定位 Employees OU，确认 Employee Desktop Policy 的链接已启用。编辑该 GPO，在“用户配置 → 策略 → 管理模板 → 控制面板”中启用“禁止访问控制面板和 PC 设置”。确认安全筛选中存在 Authenticated Users。

分别以 alice 和 bob 登录，执行：

```cmd
gpupdate /target:user /force
gpresult /r /scope user
```

尝试打开控制面板。预期两人均受限制，并且 GPO 出现在已应用列表中。

`/target:user` 只刷新用户策略；`/force` 重新应用策略设置；`/r` 输出摘要；`/scope user` 只查看用户范围的结果。

思考：两名用户使用同一台计算机，为什么都受到限制？是计算机的位置决定的，还是用户对象的位置决定的？

## Task 2：创建用于筛选的安全组

打开“Active Directory 用户和计算机”，在 Employees OU 中新建组 `GG-RestrictedDesktop`，选择“全局”和“安全组”。将 alice 加入组，bob 保持不变。

也可以在管理 PowerShell 中执行以下等效操作（不要重复创建）：

```powershell
New-ADGroup -Name 'GG-RestrictedDesktop' -GroupScope Global -GroupCategory Security -Path 'OU=Employees,DC=corp,DC=example,DC=com'
Add-ADGroupMember -Identity 'GG-RestrictedDesktop' -Members alice
Get-ADGroupMember -Identity 'GG-RestrictedDesktop'
```

`-GroupScope` 指定组作用域；`-GroupCategory` 指定安全组或通讯组；`-Path` 指定对象创建位置；`-Members` 指定成员。

观察：组成员只有 alice，但此时两人仍然受原策略限制。创建组不会自动改变 GPO 权限。

## Task 3：认识 GPO 的两项权限

在“组策略管理”中选择 Employee Desktop Policy，打开“委派”选项卡，再打开“高级”。查看 Authenticated Users 的权限。

- Read（读取）：允许读取 GPO。
- Apply Group Policy（应用组策略）：允许目标应用 GPO。

目标通常需要同时具备有效的 Read 和 Apply Group Policy 权限，并满足链接范围等其他条件。权限可能来自多个组，不要求两项权限由同一条 ACE 授予。

安全筛选并不是额外维护的一份用户名单，而是 GPO 权限的管理视图。Authenticated Users 包含经过身份验证的用户和计算机账户，并不等同于 Domain Users。

知识验证：仅授予 Read 是否足以使策略生效？仅授予 Apply Group Policy 呢？

## Task 4：修改安全筛选

在 GPO 的“范围”选项卡中，向“安全筛选”添加 GG-RestrictedDesktop，然后移除 Authenticated Users。

接着打开“委派”，重新添加 Authenticated Users，并仅授予“读取”权限，不授予“应用组策略”。这是为了保留计算机账户读取用户 GPO 所需的权限。现代 Windows 的用户组策略检索涉及计算机安全上下文（MS16-072 后的行为）。也可使用适当的计算机安全组提供读取权限。

在“高级”权限界面确认：

| 主体 | Read | Apply Group Policy |
|---|---|---|
| Authenticated Users | 允许 | 未授予 |
| GG-RestrictedDesktop | 允许 | 允许 |

保留原有管理员和系统管理权限，不要清空整个 DACL。

使用管理 PowerShell 检查：

```powershell
Get-GPPermission -Name 'Employee Desktop Policy' -All
```

`-Name` 指定 GPO 显示名称；`-All` 返回所有相关权限主体。预期筛选组具有 GpoApply，Authenticated Users 具有 GpoRead。

## Task 5：验证同一 OU 内的不同策略结果

alice 和 bob 分别注销并重新登录，避免旧登录令牌中的组成员信息影响结果。分别执行：

```cmd
whoami /groups
gpupdate /target:user /force
gpresult /r /scope user
```

`whoami /groups` 显示当前登录令牌中的组 SID、名称和属性。它与查询目录中当前组成员关系不是同一个操作。

| 用户 | 所在 OU | 筛选组成员 | 控制面板预期结果 |
|---|---|---|---|
| alice | Employees | 是 | 禁止访问 |
| bob | Employees | 否 | 允许访问 |

观察 bob 的策略结果：在能够读取该 GPO 且报告包含被拒绝策略时，应看到安全筛选导致的不应用状态。不要把 GPO 不可读取与安全筛选拒绝混为一谈。

## Task 6：改变组成员关系

将 bob 加入 GG-RestrictedDesktop：

```powershell
Add-ADGroupMember -Identity 'GG-RestrictedDesktop' -Members bob
Get-ADGroupMember -Identity 'GG-RestrictedDesktop'
```

先检查 bob 原有会话的 `whoami /groups`，再注销并重新登录，刷新策略并再次检查控制面板。记录目录成员关系、登录令牌和策略结果三个层面的变化。

预期重新登录后 bob 获得限制。单纯运行 gpupdate 不保证更新既有登录令牌中的组成员信息。

然后移除 bob：

```powershell
Remove-ADGroupMember -Identity 'GG-RestrictedDesktop' -Members bob
```

确认提示后重新登录并刷新策略。预期限制撤销（假设不存在其他限制来源）。

## Task 7：验证安全筛选不能扩大链接范围

将 alice 移动到未链接该 GPO 的 IT OU，保留其筛选组成员关系。确认该 GPO 没有域级或其他祖先链接，也没有环回处理干扰。

重新登录并刷新策略，观察控制面板。预期 alice 不再受该 GPO 限制。

将 alice 移回 Employees OU，再次验证限制恢复。

结论：安全筛选是对候选 GPO 的进一步限制，而不是独立于链接的策略分发机制。

## Task 8：理解显式拒绝权限

在隔离教学环境中，为 bob 临时创建一个测试安全组 GG-DesktopException，将 bob 同时加入筛选组和例外组。在 GPO 高级权限中，仅对例外组设置 Apply Group Policy 的显式拒绝，不拒绝 Read。

重新登录后检查 bob 的策略结果。对于本实验的同一对象、显式允许和显式拒绝组合，预期拒绝应用生效。

实验结束后立即删除测试拒绝 ACE，并恢复 bob 的组成员关系。不要把显式拒绝作为日常安全筛选的默认做法；它会增加权限排查复杂度。

## Task 9：从目录对象观察 GPO 权限

在管理 PowerShell 中查询 GPO 对应的目录对象：

```powershell
$gpo = Get-GPO -Name 'Employee Desktop Policy'
$dn = 'CN={' + $gpo.Id.ToString() + '},CN=Policies,CN=System,DC=corp,DC=example,DC=com'
Get-ADObject -Identity $dn -Properties gPCFileSysPath,nTSecurityDescriptor
(Get-Acl -Path ('AD:\' + $dn)).Access
```

如果 AD 提供程序不可用，可使用“组策略管理 → 委派 → 高级”完成观察。

GPO 的目录部分称为 Group Policy Container（GPC），文件部分称为 Group Policy Template（GPT）。GPC 的安全描述符包含访问控制列表。Apply Group Policy 是 AD 扩展权限，其 GUID 为 `edacfd8f-ffb3-11d1-b41d-00a0c968f939`。读取策略还涉及 SYSVOL 文件访问权限。

对于红队初学者，重要的是区分 GPO 的应用权限和修改权限。能应用 GPO 不代表能够编辑 GPO；能读取 GPO 也不代表拥有链接 GPO 的权限。

## Task 10：综合练习

要求：alice 受到控制面板限制，bob 不受限制，两人仍在同一 OU；不得通过移动对象或禁用整个 GPO 完成。保留计算机读取 GPO 的能力。

提交：OU 链接状态、筛选组成员列表、GPO 权限列表、两名用户的策略结果及控制面板访问结果。

## 教师参考答案

1. OU 链接提供候选范围，用户配置通常按用户对象位置处理。
2. Read 和 Apply Group Policy 都需要满足；单独一项不足。
3. 组成员变化可能尚未进入现有登录令牌，应重新登录验证。
4. alice 移出链接范围后，即使仍属于筛选组也不能获得该 GPO。
5. Authenticated Users 保留 Read 是为了避免破坏现代 Windows 用户策略检索所需的计算机读取权限。
6. 综合练习应保留启用的链接，仅 alice 属于 GG-RestrictedDesktop，且没有额外拒绝 ACE。

## 环境恢复

删除 Task 8 临时拒绝 ACE 和测试组；将两名用户恢复至 Employees OU；仅 alice 保留筛选组成员身份；确认 Authenticated Users 为 GpoRead，筛选组为 GpoApply。记录此状态供后续实验使用。

## WinLab 底层实现与验收

以下是教学需求，不代表当前仓库已经实现。

| 能力 | 验收标准 |
|---|---|
| 安全组成员管理 | 支持加入、移除、查询及 SID 关联 |
| GPO 权限管理 | 区分 Read、Apply Group Policy 和管理权限 |
| 安全筛选界面 | 与实际权限数据一致，不维护独立的虚假筛选列表 |
| 策略候选计算 | 先考虑链接范围、继承及链接状态，再进行适用性检查 |
| 登录令牌 | 组成员变化与既有令牌分离，重新登录后重新构建 |
| 权限判断 | 正确处理本实验中的显式拒绝和允许组合 |
| 用户策略读取 | 区分计算机读取策略与用户应用策略的安全上下文 |
| 策略撤销 | 不再适用时移除本实验的受管注册表策略设置 |
| 结果报告 | 区分已应用、安全筛选拒绝、不可读取和不在链接范围 |
| 命令与图形界面 | 使用同一底层目录及策略状态 |

建议 E2E 顺序：两人受限 → 仅 alice 受限 → bob 加组并重新登录后受限 → bob 退组后恢复 → alice 移出 OU 后恢复 → 显式拒绝实验 → 恢复环境。

参考技术主题：Microsoft Group Policy Security Filtering、MS16-072、GroupPolicy PowerShell 模块、AD 安全描述符。本教案未核对最新 WinLab 源码或执行 CI。
