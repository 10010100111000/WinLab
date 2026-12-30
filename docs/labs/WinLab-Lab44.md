# Lab 44：组策略（Group Policy）基础

在企业中，管理员不可能逐台计算机修改安全设置。假设公司要求所有财务部门计算机在无人操作十分钟后锁定屏幕，并统一员工的桌面配置。如果有一百台计算机，逐台设置不仅耗费时间，还容易出现遗漏。Active Directory 提供了组策略机制，让管理员能够集中定义配置，由域成员按照规则获取并应用。

本节将创建一条组策略，观察它从域控制器到客户端的完整应用过程，并通过对照实验理解为什么某些计算机没有收到策略。

## 实验环境

| 对象 | 用途 |
|---|---|
| corp.example.com | 实验域 |
| DC01 | 域控制器，安装组策略管理工具 |
| WS01 | 财务部门域成员计算机 |
| WS02 | 销售部门域成员计算机，对照组 |
| CORP\alice | 财务部门普通用户 |
| CORP\bob | 销售部门普通用户 |
| CORP\Administrator | 实验管理账户 |

使用独立实验快照。预置 Finance 和 Sales 两个 OU，各自包含对应用户和计算机。所有操作仅针对 WinLab 模拟环境。以下结果是依据 Windows 行为设计的预期结果，不是已经执行的测试记录。

## Task 01：认识组策略

组策略是一套集中管理 Windows 配置的机制。它可以控制安全选项、用户权限分配、审核策略、桌面行为以及许多应用程序设置。

组策略对象（Group Policy Object，GPO）是承载这些配置的对象。一个 GPO 可以包含多项设置，也可以同时包含计算机配置和用户配置。

需要区分三个概念：

- GPO：保存策略配置的对象。
- GPO 链接：建立 GPO 与站点、域或 OU 之间的关联。
- 策略应用：客户端根据作用范围、权限和处理规则读取配置，并由相应的客户端扩展执行。

创建 GPO 不意味着域内所有计算机立即受到影响。即使已经建立链接，也需要满足适用条件并完成客户端处理。

### 查看现有组策略

在 DC01 上打开“服务器管理器 → 工具 → 组策略管理”，也可以运行：

```cmd
gpmc.msc
```

展开林、域和 corp.example.com，查看“组策略对象”。观察 Default Domain Policy 和 Default Domain Controllers Policy。

前者通常链接在域级别，后者通常链接在 Domain Controllers OU。不要在本节直接修改这两个默认对象。

### 练习

1. GPO 与 GPO 链接有什么区别？
2. 一个没有任何链接的 GPO 是否会通过普通域策略处理自动应用？
3. Default Domain Controllers Policy 默认链接在哪里？

## Task 02：计算机配置与用户配置

打开任意实验 GPO 的“编辑”窗口，观察两个主要分支：

- 计算机配置：根据计算机账户所在位置及适用条件处理，通常与登录的是谁无关。
- 用户配置：通常根据用户账户所在位置及适用条件处理。

例如，计算机空闲锁定时间属于计算机安全设置，而禁止访问控制面板属于用户设置。两者不能因为都能在桌面上观察到，就认为它们属于同一种策略。

计算机策略通常在启动时处理，用户策略通常在登录时处理，两者也可能在后台刷新。某些设置需要重新启动或重新登录。用户组策略环回处理是例外机制，本节保持关闭。

### 检查对象位置

在 DC01 的 PowerShell 中执行：

```powershell
Get-ADComputer WS01 | Select-Object Name,DistinguishedName
Get-ADUser alice | Select-Object SamAccountName,DistinguishedName
```

- `Get-ADComputer`：读取 AD 计算机对象。
- `Get-ADUser`：读取 AD 用户对象。
- `Select-Object`：选择需要显示的属性。
- `DistinguishedName`：对象在目录中的完整可分辨名称。

确认 WS01 和 alice 位于 Finance OU。注意，用户登录到哪台计算机并不改变其 AD 对象的位置。

### 练习

如果 Alice 登录 WS02，链接到 Finance OU 的用户策略是否仍可能适用于 Alice？计算机策略又应该依据哪个对象判断？

## Task 03：创建并链接 GPO

在组策略管理中右击“组策略对象”，选择“新建”，名称填写 `Finance-Workstation-Baseline`。

右击该 GPO，选择“编辑”，进入：

计算机配置 → 策略 → Windows 设置 → 安全设置 → 本地策略 → 安全选项。

找到“交互式登录: 计算机不活动限制”，设置为 600 秒。

这个设置用于限制交互式会话允许的不活动时间。达到限制后系统锁定会话，而不是注销用户或关闭应用程序。

此时仅保存了配置，还没有建立链接。先在 WS01 执行一次策略刷新，确认该 GPO 尚未出现在已应用列表中。

随后在组策略管理中右击 Finance OU，选择“链接现有 GPO”，选择刚创建的对象。

### 使用 PowerShell 查看配置

```powershell
Get-GPO -Name 'Finance-Workstation-Baseline'
Get-GPInheritance -Target 'OU=Finance,DC=corp,DC=example,DC=com'
```

- `-Name`：指定 GPO 显示名称。
- `-Target`：指定要检查的域或 OU 的 DN。
- `Get-GPInheritance`：查看目标位置的直接链接及继承相关信息，不代表客户端最终应用结果。

若需要通过命令创建链接，可在尚未建立链接的快照中执行：

```powershell
New-GPLink -Name 'Finance-Workstation-Baseline' -Target 'OU=Finance,DC=corp,DC=example,DC=com'
```

不要重复创建同一链接。图形化操作与命令操作是两种替代方式。

### 练习

记录 GPO 的 GUID 和链接位置。解释为什么只知道 GPO 的名称不足以确定受影响的计算机。

## Task 04：GPO 保存在哪里？

一个域 GPO 包含两个逻辑部分：

| 部分 | 保存位置 | 职责 |
|---|---|---|
| Group Policy Container（GPC） | AD 目录 | 对象属性、版本、文件路径、权限等 |
| Group Policy Template（GPT） | SYSVOL | 策略文件及客户端扩展所需数据 |

客户端需要能够访问目录和相应的策略文件。仅有一个目录对象，并不足以完成所有策略设置的应用。

在 DC01 执行：

```powershell
$gpo = Get-GPO -Name 'Finance-Workstation-Baseline'
$dn = 'CN={' + $gpo.Id.ToString() + '},CN=Policies,CN=System,DC=corp,DC=example,DC=com'
Get-ADObject -Identity $dn -Properties displayName,gPCFileSysPath,versionNumber |
    Select-Object displayName,gPCFileSysPath,versionNumber
```

- `-Identity`：指定要查询的目录对象。
- `-Properties`：额外读取指定属性。
- `gPCFileSysPath`：指向策略模板的 UNC 路径。
- `versionNumber`：GPC 中的版本信息。

使用“文件资源管理器”打开 `\\corp.example.com\SYSVOL\corp.example.com\Policies`，找到对应 GUID 的目录，查看 GPT.INI 和 Machine 目录。

```powershell
Get-Content ('\\corp.example.com\SYSVOL\corp.example.com\Policies\{' + $gpo.Id.ToString() + '}\GPT.INI')
```

GPO 的版本值包含用户和计算机部分，不能简单理解为全域统一的策略编号。AD 复制和 SYSVOL 复制也是不同的过程；多 DC 环境中可能暂时出现不一致。本节采用单 DC，暂不模拟复制延迟。

### 练习

指出 GPC 的 DN、GPT 的 UNC 路径以及两者共同使用的 GPO GUID。不要手工修改 SYSVOL 文件。

## Task 05：刷新并验证计算机策略

切换到 WS01，使用具备实验管理权限的账户打开命令提示符：

```cmd
gpupdate /target:computer /force
```

- `/target:computer`：只刷新计算机策略。
- `/force`：重新应用所有适用的策略设置，而不仅是发生变化的设置。

刷新成功并不意味着指定的 GPO 一定适用。还需要查看结果：

```cmd
gpresult /scope computer /r
```

- `/scope computer`：查看计算机范围的结果。
- `/r`：以摘要形式显示结果，包括已应用 GPO。

确认 `Finance-Workstation-Baseline` 出现在已应用列表中。然后读取实际配置：

```cmd
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v InactivityTimeoutSecs
```

- `reg query`：查询注册表。
- `/v`：指定值名称。

预期值为 REG_DWORD 类型的 600（十六进制 0x258）。如果需要重新登录或重启才能观察实际锁屏行为，应按照实验环境提示完成。WinLab 可以提供受控虚拟时间推进，不必让学员真实等待十分钟。

在 WS02 重复检查。由于该 GPO 未链接到 Sales OU 或其祖先，预期不出现在 WS02 的已应用列表。预置环境中不得有其他 GPO 设置相同的值，以免干扰对照。

### 练习

分别记录两台计算机的已应用 GPO 和实际设置。为什么只检查 gpupdate 的成功提示是不够的？

## Task 06：应用用户策略

创建第二个 GPO：`Finance-User-Desktop`，链接到 Finance OU。

进入“用户配置 → 策略 → 管理模板 → 控制面板”，启用“禁止访问控制面板和 PC 设置”。

使用 Alice 登录 WS01，执行：

```cmd
gpupdate /target:user /force
gpresult /scope user /r
```

尝试打开控制面板，并查询：

```cmd
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v NoControlPanel
```

预期 Alice 的用户配置中存在 NoControlPanel=1，且控制面板访问受到限制。若界面需要重新登录才更新，重新登录后再验证。

随后使用 Bob 登录 WS01。Bob 的用户对象位于 Sales OU，预期不应用该用户 GPO。计算机的空闲锁定策略仍适用，因为 WS01 的计算机对象位置没有变化。

再使用 Alice 登录 WS02。预期 Alice 仍收到 Finance 用户 GPO，但 WS02 不收到 Finance 计算机 GPO。

| 登录组合 | 财务计算机策略 | 财务用户策略 |
|---|---|---|
| Alice / WS01 | 应用 | 应用 |
| Bob / WS01 | 应用 | 不应用 |
| Alice / WS02 | 不应用 | 应用 |
| Bob / WS02 | 不应用 | 不应用 |

上述矩阵假设默认安全筛选允许处理、没有 WMI 筛选及环回处理。

### 练习

为什么 Bob 在 WS01 上仍然受到计算机锁屏策略约束，却能够打开控制面板？

## Task 07：链接、继承与优先级

组策略通常按照本地、站点、域、OU 的顺序处理，简称 LSDOU。存在多层 OU 时，通常从父 OU 到子 OU。同一容器中链接顺序 1 具有较高优先级。对于本实验使用的可覆盖单值设置，后处理的适用配置通常覆盖先前配置。

不要将这一规则推广到所有客户端扩展：有些设置会合并，有些设置具有特殊处理规则。

创建 `Domain-Workstation-Baseline`，链接到域，设置计算机不活动限制为 900 秒。保留 Finance OU 中的 600 秒设置。

刷新两台计算机：预期 WS01 为 600，WS02 为 900。

在 Finance OU 中禁用 `Finance-Workstation-Baseline` 的链接，再刷新 WS01。预期 WS01 改为 900 秒。恢复链接并刷新，预期回到 600 秒。

链接禁用与 GPO 禁用不同：前者影响一个链接位置，后者可以禁用整个 GPO 的计算机部分、用户部分或全部设置。删除链接也不等于删除 GPO。

强制链接（Enforced）和阻止继承（Block Inheritance）会影响上述规则；强制链接不能被阻止继承屏蔽。本节先保持两者关闭，后续专门实验再深入讨论。

注意：撤销策略后，某些设置可能保留先前写入的值。本实验通过另一条仍然适用的策略提供明确的替代值，避免把所有策略都错误理解为自动恢复默认值。

### 练习

1. 为什么 WS01 最初得到 600 而不是 900？
2. 禁用 Finance 链接后，为什么 GPO 对象仍然存在？
3. 如果某个设置没有其他适用策略，能否断言取消链接一定恢复系统默认值？

## Task 08：从安全评估角度理解组策略

安全评估人员需要区分三个问题：域中定义了哪些策略、策略链接在哪里、目标计算机或用户实际应用了什么。

在实验管理终端执行：

```powershell
Get-GPO -All | Select-Object DisplayName,Id,GpoStatus
Get-GPInheritance -Target 'OU=Finance,DC=corp,DC=example,DC=com'
Get-GPOReport -Name 'Finance-Workstation-Baseline' -ReportType Html -Path C:\Lab\Finance-GPO.html
```

提前创建 C:\Lab 目录。

- `-All`：读取当前域中可访问的 GPO。
- `GpoStatus`：GPO 用户及计算机配置部分的启用状态。
- `-ReportType Html`：生成 HTML 格式报告。
- `-Path`：指定报告输出路径。

在 WS01 查看“事件查看器 → 应用程序和服务日志 → Microsoft → Windows → GroupPolicy → Operational”。如果模拟环境提供事件日志，检查本次处理的时间、处理范围、结果和错误。

尝试使用普通域用户读取允许访问的 GPO 信息，比较管理账户和普通用户的读取范围。不要将能够读取策略误认为能够修改策略，也不要假定所有 GPO 都向所有用户开放。

### 综合练习

给出 WS01、WS02 的策略结果，并说明每项配置的来源。若某条 GPO 未应用，按以下顺序检查：对象位置、链接状态、GPO 部分状态、安全筛选、其他适用条件、客户端处理结果、实际配置。记录证据，不凭名称猜测影响范围。

## 教师参考答案

- Task 01：GPO 保存配置，链接建立作用位置；未链接对象不会经普通域策略处理自动应用；默认 DC 策略链接在 Domain Controllers OU。
- Task 02：Alice 的用户策略依据其用户对象位置，WS02 的计算机策略依据 WS02 对象位置。
- Task 03：GUID 标识对象，链接及适用条件决定候选范围。
- Task 04：GPC 位于目录，GPT 位于 SYSVOL，两者通过 GUID 和路径关联。
- Task 05：刷新成功仅说明处理操作结果，需要检查已应用列表及实际设置。
- Task 06：计算机与用户策略独立处理，符合四组合矩阵。
- Task 07：Finance OU 的适用单值配置覆盖域配置；禁用链接不删除对象；撤销不保证所有设置自动恢复。
- Task 08：目录报告、链接信息、客户端结果和实际状态应相互印证。

## WinLab 开发附录

### 状态模型

- GPO：GUID、名称、用户/计算机部分状态、配置集合、版本、ACL。
- GPC/GPT：独立逻辑记录，使用 GUID 关联；不要求真实 SYSVOL 文件系统，但目录查询和文件视图必须一致。
- 链接：目标 DN、GPO GUID、启用状态、顺序、强制标记。
- 客户端：计算机身份、用户会话、策略处理记录、实际配置、虚拟时间。
- 策略处理：分别计算用户和计算机候选集合，检查读取与应用权限，再由设置处理器执行；记录来源及未应用原因。

### 自动判题

| Task | 判题依据 |
|---|---|
| 01–02 | 正确识别默认链接及对象位置 |
| 03 | GPO 实际存在、设置正确且链接到 Finance OU |
| 04 | GPC 与 GPT 标识和版本一致 |
| 05 | WS01 已应用且值为 600；WS02 不应用 |
| 06 | 四种登录组合的用户和计算机状态符合矩阵 |
| 07 | 600 → 900 → 600 的状态变化由真实链接操作产生 |
| 08 | 能根据实际查询和处理记录解释策略来源 |

### E2E 验收

1. 新建未链接 GPO，刷新后不应用。
2. 链接 Finance OU 后刷新，WS01 应用而 WS02 不应用。
3. GUI 编辑与 PowerShell 查询读取同一配置。
4. GPC/GPT 查询返回同一 GUID 和相符版本。
5. 用户切换不改变计算机策略的适用范围。
6. 用户在不同计算机登录时仍按用户对象位置处理策略。
7. 控制面板限制必须影响实际模拟操作，而不只是注册表显示。
8. 虚拟时间达到锁定阈值时产生锁定状态，而不是注销。
9. 域与 OU 冲突实验产生正确的单值结果。
10. 禁用链接不删除 GPO，恢复链接后重新应用。
11. 普通用户没有管理授权时不能修改 GPO 或链接。
12. gpresult 与实际应用状态一致；未实现的命令明确提示不支持。
13. 重置实验快照后清除学员创建的 GPO、链接、策略结果和客户端状态。

### 实现边界

基础版本采用单域、单 DC、默认安全筛选、无环回及 WMI 筛选。强制链接、阻止继承、复制延迟、复杂客户端扩展和完整 RSoP 报告可分阶段实现。不得使用固定成功输出代替策略计算。当前未核对 WinLab 仓库，也未在真实 Windows 或模拟环境运行本教案；命令和预期行为需要在发布前验收。
