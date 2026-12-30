# Lab 63 — LSDOU 处理顺序与策略继承

## 实验介绍

公司希望普通员工不能访问控制面板，但 IT 部门需要使用控制面板进行维护。如果域级策略与部门策略配置了相反的设置，客户端最终采用哪一项？本节通过反复修改链接而非反复修改用户权限，观察策略优先级。

## 实验环境

沿用 Lab 62 的 corp.example.com、DC01、WS01、alice 和 bob。alice 位于 Employees OU，bob 位于 IT OU。管理员在 DC01 操作，两个普通用户在 WS01 验证。恢复上一节的对象位置，移除 Employee Desktop Policy 的所有实验链接（保留对象）。

新增以下 GPO，均保留默认安全筛选，不设置 WMI 筛选，不启用环回处理。其他策略不得配置同一测试设置。

| GPO | 用户配置：禁止访问控制面板和电脑设置 |
|---|---|
| Corporate Desktop Policy | 已启用 |
| IT Desktop Policy | 已禁用 |
| IT Restriction Policy | 已启用 |

这里的“已禁用”指禁用禁止访问的设置，并不是禁用整个 GPO。每次验证在目标用户的交互式会话中执行 `gpupdate /force`，必要时注销并重新登录，再打开控制面板。记录 `gpresult /r /scope user` 的结果。以下均为预期结果，不是已执行的模拟器测试。

## Task 1 — 理解 LSDOU

组策略按照本地、站点、域、组织单位的顺序处理，通常简称 LSDOU（Local、Site、Domain、Organizational Unit）。嵌套 OU 按父 OU 到子 OU 的顺序处理。对于本实验使用的普通管理模板设置，后处理的冲突设置通常具有更高优先级。并非所有策略扩展都采用简单的覆盖规则，例如部分安全设置和组策略首选项具有自己的处理规则。

### 实际操作

1. 在 WS01 运行 `gpedit.msc`，认识本地组策略编辑器（若模拟器支持）。
2. 在 DC01 运行 `gpmc.msc`，展开站点、域及 OU。
3. 找到域根、Employees OU 和 IT OU，分别查看组策略继承选项卡（适用时）。
4. 在纸上写出 bob 的策略处理路径：本地 → 所属站点 → corp.example.com → IT OU。

本地策略存储在客户端，而域 GPO 由 AD 和 SYSVOL 提供。站点由客户端的网络位置决定，并非用户对象所在 OU。本节不要求构建额外站点，也不修改本地策略。

### 知识验证

- 用户位于 IT OU，计算机位于 Workstations OU，在未启用环回处理时，用户配置主要依据哪一个 OU 路径？
- LSDOU 是否意味着所有策略都简单地采用最后一个 GPO 的全部内容？

## Task 2 — 建立域级基线

域级链接适合建立覆盖整个域的通用配置，但仍须满足策略适用条件。

### 实际操作

1. 打开「组策略管理」，在域根右键选择「在这个域中创建 GPO 并在此处链接」，命名为 Corporate Desktop Policy（若已预建则链接现有 GPO）。
2. 编辑该 GPO，进入「用户配置 → 策略 → 管理模板 → 控制面板」。
3. 将「禁止访问控制面板和电脑设置」设置为已启用。
4. 分别以 alice、bob 登录 WS01，刷新策略并尝试打开控制面板。

```cmd
gpupdate /force
gpresult /r /scope user
control.exe
```

- `/force`：重新应用所有适用的策略设置。
- `/r`：输出策略结果摘要。
- `/scope user`：仅显示用户范围的结果。

### 结果观察

两名用户均应受到限制。Corporate Desktop Policy 应出现在已应用 GPO 列表中。此时没有部门级冲突策略。

### 知识验证

为什么无需分别给 Employees 和 IT 建立链接？域级链接是否会无条件应用给所有用户？

## Task 3 — 使用 OU 策略覆盖域级设置

IT 部门需要例外配置。无需解除整个域的基线策略，只需在更具体的管理范围内配置冲突设置。

### 实际操作

1. 创建 IT Desktop Policy，并将同一控制面板设置设为「已禁用」。
2. 将它链接到 IT OU。
3. 在 IT OU 的「组策略继承」选项卡查看两个 GPO 的优先级。
4. 分别以 bob 和 alice 登录，刷新策略并打开控制面板。

| 用户 | 预期结果 | 原因 |
|---|---|---|
| alice | 禁止访问 | 只有域级测试策略适用 |
| bob | 允许访问 | IT OU 的冲突设置优先 |

注意 bob 的策略结果中可以同时出现两个 GPO。已应用不等于该 GPO 中每一项设置都是最终生效值。

### 对照实验

将 IT Desktop Policy 中的设置改为「未配置」，刷新 bob 的策略。此时应恢复禁止访问，因为未配置并不提供相反的设置。随后恢复为「已禁用」。

### 知识验证

为什么已禁用与未配置在这里产生不同结果？为什么不应仅凭 gpresult 摘要判断某项设置的最终值？

## Task 4 — 父 OU 与子 OU

在 IT 部门下建立 Helpdesk 子 OU，模拟需要进一步细分的管理范围。

### 实际操作

1. 在「Active Directory 用户和计算机」中，在 IT OU 下新建 Helpdesk OU。
2. 将 bob 移入 Helpdesk，不修改其组成员身份。
3. 刷新策略，确认仍可打开控制面板。
4. 将 IT Restriction Policy 链接到 Helpdesk OU，再次刷新策略。
5. 查看 Helpdesk 的组策略继承列表。

预期：移动后继承 IT Desktop Policy，控制面板仍可访问；添加子 OU 限制策略后，控制面板被禁止访问。

### 命令补充

```powershell
Get-GPInheritance -Target 'OU=Helpdesk,OU=IT,DC=corp,DC=example,DC=com' |
    Select-Object -ExpandProperty InheritedGpoLinks
```

`-Target` 指定查询的域或 OU DN；`InheritedGpoLinks` 提供该位置的有效链接继承信息，不等于某个用户实际通过安全筛选后的策略结果。

### 知识验证

子 OU 是否需要重新链接父 OU 的 GPO 才能继承？移动用户是否改变其 SID？

实验结束后移回 bob 到 IT OU，删除 Helpdesk 上的测试链接。

## Task 5 — 同一 OU 的链接顺序

一个 OU 可以链接多个 GPO。此时 OU 层级相同，需要用链接顺序决定优先级。在组策略管理中，链接顺序 1 具有最高优先级，通常最后处理。

### 实际操作

1. 将 IT Restriction Policy 也链接到 IT OU。
2. 在 IT OU 的「链接的组策略对象」列表中，将 IT Restriction Policy 调整为顺序 1。
3. 刷新 bob 的策略，确认控制面板被禁止。
4. 将 IT Desktop Policy 调整为顺序 1，再次刷新。
5. 确认控制面板恢复访问。

```powershell
Set-GPLink -Name 'IT Desktop Policy' `
    -Target 'OU=IT,DC=corp,DC=example,DC=com' -Order 1
```

`-Order` 指定同一目标内的链接顺序，而不是全域统一的 GPO 优先级。

### 知识验证

顺序 1 是否代表最先处理？修改 IT OU 的链接顺序会不会同时修改该 GPO 在其他 OU 上的链接顺序？

删除 IT Restriction Policy 在 IT OU 的链接，保留 GPO 对象。

## Task 6 — 阻止继承

阻止继承是域或 OU 的属性，用于阻止上级普通链接的策略继承。它不会删除上级链接，也不会阻止当前 OU 自己的链接。

### 实际操作

1. 在 IT OU 上禁用 IT Desktop Policy 的链接，使 bob 暂时只受到域级限制。
2. 刷新并确认控制面板不可访问。
3. 在 IT OU 上右键选择「阻止继承」。
4. 刷新 bob 的策略，观察控制面板及策略结果。
5. 对 alice 做同样的验证，确认域级限制仍存在。

```powershell
Set-GPInheritance -Target 'OU=IT,DC=corp,DC=example,DC=com' -IsBlocked Yes
```

`-IsBlocked Yes` 启用阻止继承；`No` 恢复正常继承。

预期：bob 不再受到普通域级测试链接限制，alice 仍受到限制。实验依赖管理模板设置在退出作用范围后正确撤销；不能推广为所有类型策略都会自动恢复原值。

### 知识验证

阻止继承是否会删除域级 GPO？是否会阻止当前 OU 自己的链接？

## Task 7 — 强制链接

强制是单个 GPO 链接的属性。上级强制链接可以穿过下级阻止继承，并使其冲突设置不被普通下级链接覆盖。

### 实际操作

1. 保留 IT OU 的阻止继承状态。
2. 在域根右键 Corporate Desktop Policy 的链接，选择「强制」。
3. 刷新 bob 的策略，确认控制面板重新受到限制。
4. 重新启用 IT Desktop Policy 的链接（设置仍为已禁用）。
5. 再次刷新，确认普通 OU 策略无法覆盖强制域级设置。

```powershell
Set-GPLink -Name 'Corporate Desktop Policy' `
    -Target 'DC=corp,DC=example,DC=com' -Enforced Yes
```

`-Enforced Yes` 设置该链接为强制；`No` 取消强制。它不是 GPO 对象的全局属性，也不会绕过安全筛选或 WMI 筛选。

### 知识验证

强制链接与阻止继承分别配置在哪里？强制链接是否可以让没有 Apply Group Policy 权限的用户获得该策略？

## Task 8 — 从目录属性观察策略继承

组策略管理界面中的链接与继承状态可以通过目录属性观察。对于红队初学者，这一步的价值在于理解配置存储与客户端结果之间的区别，而不是只会操作管理界面。

```powershell
Get-ADOrganizationalUnit -Identity 'OU=IT,DC=corp,DC=example,DC=com' `
    -Properties gPLink,gPOptions | Format-List Name,gPLink,gPOptions

Get-ADDomain -Identity 'corp.example.com' |
    Select-Object DistinguishedName

Get-ADObject -Identity 'DC=corp,DC=example,DC=com' `
    -Properties gPLink,gPOptions | Format-List gPLink,gPOptions
```

- `gPLink`：保存链接到当前位置的 GPO 引用和链接选项。
- 链接选项的位 0 表示禁用链接，位 1 表示强制链接；常见值为 0、1、2、3（两位组合）。
- `gPOptions`：位 0 表示阻止继承；常见值 0 为正常继承，1 为阻止继承。
- `-Properties`：请求默认属性集之外的属性。

分别取消和恢复域级强制链接、IT OU 阻止继承，重复查询并记录属性变化。不要直接编辑 LDAP 属性。

注意：这些属性可以用于分析潜在策略作用范围，但无法单独证明客户端已应用某个设置。

## Task 9 — 综合练习

管理员要求 alice 始终无法打开控制面板，bob 在普通情况下允许访问，但在域级紧急限制启用强制链接后也必须受到限制。学员独立配置并填写以下结果。

| 场景 | alice | bob | 原因 |
|---|---|---|---|
| 普通域级限制，无 IT 例外 | | | |
| IT 例外启用 | | | |
| IT 阻止继承，IT 例外链接禁用 | | | |
| 域级限制强制，IT 阻止继承 | | | |
| 域级限制强制，IT 例外启用 | | | |

提交每个场景的链接状态、策略摘要和控制面板实际访问结果。若结果不符，先检查用户 DN、链接是否启用、设置三态及策略刷新，再检查强制和阻止继承状态。

## 教师参考答案

- Task 1：用户 OU 路径；不是所有扩展都采用覆盖规则。
- Task 2：域级普通链接可由下级继承，但仍受适用条件约束。
- Task 3：已禁用提供明确的反向配置，未配置不提供该项设置；摘要不能确定单项胜出者。
- Task 4：子 OU 默认继承；移动不改变 SID。
- Task 5：顺序 1 通常最后处理；顺序属于链接目标。
- Task 6：不删除 GPO，也不阻止自身链接。
- Task 7：强制属于链接，阻止继承属于域或 OU；强制不绕过筛选。
- Task 9：依次为 禁止/禁止、禁止/允许、禁止/允许、禁止/禁止、禁止/禁止。

## 环境恢复

取消 Corporate Desktop Policy 的强制状态，取消 IT OU 阻止继承，删除本节新增测试链接。将 bob 恢复到 IT OU。保留 GPO 对象供后续实验复用；确认两个用户不再受本节测试策略限制。若下一节需要基线限制，可由教师明确重新链接。

## WinLab 实现与验收要求（教师及开发者）

以下是设计目标，未核对当前仓库实现。

1. 链接模型应独立于 GPO 对象，记录目标 DN、顺序、启用和强制状态；阻止继承属于目录容器。
2. 根据用户或计算机对象路径构建候选链，支持父子 OU，普通链接按 LSDOU 与同容器链接顺序处理。
3. 阻止继承只过滤上级普通链接；强制链接保留并正确处理冲突。多级强制链接之间的优先级也应单独测试，不应简单把所有强制链接按普通顺序追加。
4. 保留未配置、已启用、已禁用三态；未配置不能覆盖前序明确设置。
5. 策略刷新后计算实际用户设置，撤销不再适用的本实验管理模板限制。控制面板入口应读取实际有效策略，而非直接检查某个 GPO 是否存在。
6. 组策略管理界面、LDAP 属性和命令输出应读取同一份状态；gpresult 摘要区分适用 GPO 与最终设置。
7. 对 Task 9 五种场景逐项自动化验收，并补充同机不同用户、父子 OU、同 OU 顺序交换、禁用链接、重复刷新幂等性测试。
8. 若尚未实现本地或站点策略，可将其明确标记为概念教学，不伪造可操作界面或命令结果。安全筛选和环回处理留待后续实验。
