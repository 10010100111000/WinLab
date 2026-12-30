# Lab 62 — GPO 链接与作用范围

## 实验介绍

公司希望限制普通员工访问控制面板，但 IT 部门仍然需要使用控制面板进行日常维护。上一节已经创建 Employee Desktop Policy，并配置了禁止访问控制面板和电脑设置的用户策略。然而，没有链接的 GPO 不会仅凭其存在就应用到域用户。

本节学习如何将同一个 GPO 链接到不同位置，以及用户和计算机对象在目录中的位置如何影响策略处理。实验暂不涉及安全筛选的自定义配置、WMI 筛选、强制链接及环回处理。

## 实验环境

沿用 Lab 61，并增加对照用户和 OU。以下是教学环境要求，不代表当前 WinLab 已实现全部功能。

| 对象 | 名称或位置 |
|---|---|
| 域 | corp.example.com |
| 域控制器 | DC01 |
| 域成员计算机 | WS01，位于 Workstations OU |
| 普通员工 | alice，位于 Employees OU |
| IT 员工 | bob，位于 IT OU |
| 管理账户 | Administrator |
| GPO | Employee Desktop Policy |
| 策略 | 用户配置：禁止访问控制面板和电脑设置（已启用） |

两个测试用户均应为普通域用户，能够登录 WS01。实验初始状态下 GPO 无链接，两个用户均可打开控制面板。其他 GPO 不应配置相同设置；测试 GPO 保留默认的适用权限，不配置 WMI 筛选。

## Task 1 — 认识组策略的链接位置

在 Active Directory 中，GPO 是独立存储的对象。链接负责建立 GPO 与管理范围之间的关联。

GPO 可以链接到站点（Site）、域（Domain）和组织单位（OU）。不能直接链接到单个用户、计算机或安全组。默认 Users 和 Computers 容器也不是 OU，不能像 OU 一样建立 GPO 链接。

### 实际操作

在 DC01 打开「服务器管理器」→「工具」→「组策略管理」，或运行：

```cmd
 gpmc.msc
```

展开林、域及 corp.example.com。分别选中域根、Employees OU 和 Workstations OU，观察「链接的组策略对象」列表。再进入「组策略对象」，找到 Employee Desktop Policy。

注意区分目录树中的链接和「组策略对象」中的对象本身。

### 知识验证

1. 能否直接把 GPO 链接到 alice？
2. 为什么 Users 容器与 Employees OU 的管理能力不同？

## Task 2 — 将现有 GPO 链接到 Employees OU

我们只希望普通员工受到限制，因此不需要把策略链接到整个域。

### 实际操作

1. 在「组策略管理」中右键单击 Employees OU。
2. 选择「链接现有 GPO」（Link an Existing GPO）。
3. 选择 Employee Desktop Policy，单击「确定」。
4. 展开 Employees OU，确认出现该 GPO 的链接。
5. 在「组策略对象」中选中原 GPO，查看「范围」选项卡中的链接位置。

### 结果观察

Employees OU 下出现一个链接，原 GPO 仍位于「组策略对象」中。链接没有创建新的 GPO，也没有复制策略设置。

### 命令行补充

真实 Windows 环境安装 GroupPolicy 模块后，可以使用以下等效命令。图形界面已完成链接时不要重复执行。

```powershell
New-GPLink -Name 'Employee Desktop Policy' `
    -Target 'OU=Employees,DC=corp,DC=example,DC=com'
```

- `-Name`：指定现有 GPO 的显示名称。
- `-Target`：指定链接目标的可分辨名称（DN）。

### 知识验证

如果在此时编辑原 GPO，是否还需要重新建立链接才能让客户端读取更新后的配置？

## Task 3 — 验证用户策略的作用范围

用户配置通常依据用户对象所在的目录位置处理，而不是依据用户正在使用哪台计算机。我们使用同一台 WS01 登录两个不同的用户，以排除计算机位置差异。

### 实际操作

以 alice 登录 WS01，在命令提示符中执行：

```cmd
whoami
gpupdate /force
control.exe
```

`whoami` 显示当前安全上下文中的用户身份；`gpupdate /force` 请求重新应用适用策略；`control.exe` 用于打开控制面板。

记录结果。注销 alice，再以 bob 登录同一台 WS01，重复上述操作。

### 预期结果

| 用户 | 用户所在 OU | 登录计算机 | 控制面板 |
|---|---|---|---|
| alice | Employees | WS01 | 被策略限制 |
| bob | IT | WS01 | 可以打开 |

如果刷新提示需要注销，按提示注销后重新登录再验证。不能仅凭 gpupdate 返回成功判断某项设置已生效。

### 查看策略结果

分别在两个用户自己的登录会话中执行：

```cmd
gpresult /r /scope user
```

- `/r`：显示组策略结果摘要。
- `/scope user`：仅显示用户范围的结果。

观察已应用的组策略对象列表。alice 应包含 Employee Desktop Policy，bob 不应包含它。未进入适用范围的 GPO 不一定出现在拒绝应用列表中。

### 知识验证

为什么同一台计算机上的两个用户可以获得不同的用户策略？

## Task 4 — 将用户配置链接到计算机所在 OU

这是一个容易出现的管理错误：管理员希望限制 WS01 上的所有用户，于是把仅包含用户配置的 GPO 链接到 Workstations OU。

### 实际操作

1. 在 Employees OU 下右键单击 Employee Desktop Policy 的链接，选择「删除」，确认删除的是链接而不是 GPO 对象。
2. 在 Workstations OU 上链接现有的 Employee Desktop Policy。
3. 确认 Employees OU 不再存在该链接。
4. 以 alice 和 bob 分别登录 WS01，刷新策略并检查控制面板及用户策略结果。

### 预期结果

在没有环回处理的前提下，两个用户均不应因该 GPO 受到控制面板限制。虽然 WS01 位于 Workstations OU，但禁止访问控制面板属于用户配置，而两个用户对象均不在该 OU 的管理范围内。

客户端应重新计算策略结果；本实验所用管理模板设置应随其不再适用而解除。不要将这一行为推广到所有安全设置、脚本或组策略首选项。

### 恢复环境

删除 Workstations OU 下的测试链接，重新将 GPO 链接到 Employees OU。以 alice 刷新策略，确认限制恢复。

### 知识验证

为什么不能简单地认为链接到计算机 OU 的所有用户配置都会应用给登录该计算机的用户？

## Task 5 — 移动用户对象并观察策略变化

组策略的管理范围并不是永久记录在用户对象上的一份 GPO 清单。用户对象所在的位置发生变化后，后续策略处理会重新确定适用范围。

### 实际操作

在 DC01 打开「Active Directory 用户和计算机」，或运行：

```cmd
dsa.msc
```

1. 在 Employees OU 中找到 alice。
2. 右键单击 alice，选择「移动」。
3. 选择 IT OU 并确认。
4. 在 WS01 上以 alice 重新登录并执行 gpupdate /force。
5. 使用 gpresult /r /scope user 查看结果，再尝试打开控制面板。

### 结果观察

alice 不再处于 Employees OU 的管理范围内，因此该测试 GPO 不应继续应用。用户的登录名和 SID 不会因为同一域内的普通 OU 移动而改变。

在具备 ActiveDirectory 模块的环境中，可以使用以下命令查看当前对象位置：

```powershell
Get-ADUser -Identity alice | Select-Object SamAccountName, SID, DistinguishedName
```

- `-Identity`：指定需要查询的用户。
- `DistinguishedName`：显示用户在目录中的完整位置。
- `SID`：显示用户的安全标识符。

### 恢复环境

将 alice 移回 Employees OU，重新登录并刷新策略，验证限制再次生效。

### 知识验证

移动用户对象与删除后重新创建同名用户有什么区别？为什么 OU 位置变化能够影响 GPO 而不必改变用户 SID？

## Task 6 — 禁用链接与删除链接

管理员有时只需要暂时停止某个 OU 使用 GPO，而不是删除整个策略对象。

### 实际操作

1. 在组策略管理中右键单击 Employees OU 下的测试链接。
2. 取消「已启用链接」（Link Enabled）。
3. 查看链接状态，确认 GPO 对象及其设置仍然存在。
4. 以 alice 刷新策略并验证限制解除。
5. 重新启用链接，再次刷新并验证限制恢复。

### 三种操作的区别

| 操作 | 链接是否保留 | GPO 对象是否保留 | 影响 |
|---|---|---|---|
| 禁用链接 | 是 | 是 | 当前链接不参与处理 |
| 删除链接 | 否 | 是 | 移除当前位置的关联 |
| 删除 GPO | 相关链接被移除或需清理 | 否 | 删除策略对象，影响其全部引用位置 |

本实验不要删除 GPO。注意「已启用链接」与 GPO 的用户/计算机配置分支状态不是同一个开关。

### 知识验证

如果同一个 GPO 链接到两个 OU，只禁用其中一个链接，另一个链接是否仍可生效？

## Task 7 — 一个 GPO 的多个链接

假设 IT 部门临时也需要采用同样的限制。无需创建一份同名策略，只需引用已有对象。

### 实际操作

1. 保留 Employees OU 的链接。
2. 在 IT OU 上选择「链接现有 GPO」，选择 Employee Desktop Policy。
3. 查看原 GPO 的「范围」选项卡，确认存在两个链接。
4. 以 bob 登录 WS01，刷新策略并验证控制面板受到限制。
5. 在原 GPO 中将禁止访问控制面板和电脑设置改为「已禁用」。
6. 分别以 alice、bob 登录并刷新策略，验证两个用户均可访问控制面板。

### 结果观察

修改一次 GPO 设置，两个引用位置都读取更新后的策略。链接不是策略副本。

### 恢复环境

删除 IT OU 下的链接，将策略重新设置为「已启用」，保留 Employees OU 的启用链接。确认 alice 受限而 bob 不受限。

## Task 8 — 使用命令查看 OU 的 GPO 链接

图形化管理工具适合修改配置，但在域环境调查中，通常需要通过命令快速确认策略链接的位置。

### 实际操作

在具备 GroupPolicy 模块的 DC01 上执行：

```powershell
Get-GPInheritance -Target 'OU=Employees,DC=corp,DC=example,DC=com' |
    Select-Object -ExpandProperty GpoLinks
```

- `Get-GPInheritance`：获取指定域或 OU 的组策略继承信息。
- `-Target`：指定目标域或 OU 的 DN。
- `-ExpandProperty GpoLinks`：展开直接链接的 GPO 集合。

观察 DisplayName、GpoId、Enabled、Enforced、Order 等属性。继承和优先级将在下一节讲解。

### 进一步观察目录属性

```powershell
Get-ADOrganizationalUnit -Identity 'OU=Employees,DC=corp,DC=example,DC=com' `
    -Properties gPLink | Select-Object DistinguishedName, gPLink
```

`gPLink` 是目录对象用于保存 GPO 链接信息的属性，其中包含 GPC 的 LDAP 路径及链接选项。真实环境中可观察到类似以下结构（GUID 为占位符）：

```text
[LDAP://CN={GPO-GUID},CN=Policies,CN=System,DC=corp,DC=example,DC=com;0]
```

常见选项值：0 为启用且未强制，1 为禁用，2 为强制，3 为两个标志同时设置。此处只读取属性，不直接修改 LDAP 数据。

对红队初学者而言，GPO 枚举回答的是有哪些配置对象，而链接枚举进一步回答这些配置可能影响哪些目录范围。两者都不能单独证明客户端最终应用了什么策略。

## Task 9 — 综合练习

不参考前面的操作步骤，完成以下要求：

1. 确认 Employee Desktop Policy 仅有一个启用的 Employees OU 链接。
2. 验证 alice 和 bob 在同一台 WS01 上的不同策略结果。
3. 暂时禁用链接，证明 GPO 对象仍然存在且 alice 不再受到该设置限制。
4. 恢复链接并重新验证限制。
5. 使用命令分别记录 GPO GUID、Employees OU 的链接信息和 alice 的实际用户策略结果。

提交实验记录：GPO 名称与 GUID、用户 DN、链接位置与状态、两个用户的策略结果，以及控制面板实际行为。不能仅提交一张 GPO 创建成功的截图。

## 教师参考答案

- GPO 链接的目标是站点、域或 OU，而不是单个用户、安全组或普通容器。
- 修改已有 GPO 不需要重新建立已有链接；客户端在后续策略处理中读取更新。
- 默认用户策略依据用户对象所在范围处理；计算机 OU 中的用户配置不会仅因用户登录该计算机而生效。
- 同域内移动用户保留其 SID，但改变 DN 和 OU 管理范围；重新创建用户通常产生新的 SID。
- 禁用一个链接不会删除 GPO，也不会禁用其他位置的链接。
- 链接存在不代表最终应用，还需考虑配置分支、权限、筛选及处理规则。

## WinLab 模拟器实现与验收要求

以下为教学设计要求，尚未对照当前源码或 CI 验证。

| 能力 | 验收标准 |
|---|---|
| 独立 GPO 与链接模型 | 多个链接引用同一 GPO ID，删除链接不删除对象 |
| OU 管理 | 支持移动用户，DN 更新而 SID 保持不变 |
| 链接状态 | 启用/禁用状态按链接独立保存 |
| 用户策略处理 | 按用户目录范围计算，不错误采用计算机 OU 的用户配置 |
| 策略刷新 | 重新计算适用 GPO，并解除不再适用的本实验管理模板设置 |
| 行为验证 | 控制面板访问结果由有效策略决定，而不是由任务进度决定 |
| 命令一致性 | 如实现上述命令，输出应与目录、GPO、链接和实际策略状态一致 |
| 目录属性 | 如支持 LDAP 属性查询，gPLink 应反映真实链接关系和选项 |

最低验收应覆盖：无链接、正确 OU 链接、错误 OU 链接、用户移动、禁用链接、多 OU 引用及恢复环境。每种场景均应验证正向与反向结果。若尚未实现命令或图形界面，应明确标注为待实现，不能使用固定的成功输出代替策略引擎。

## 下一节

Lab 63 — LSDOU 处理顺序与策略继承。下一节将在多个目录层级配置相互冲突的策略，观察最终结果，并学习链接顺序、阻止继承与强制链接。
