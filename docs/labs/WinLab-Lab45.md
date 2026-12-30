# Lab 45 — 组策略继承、优先级与安全筛选

## 实验介绍

企业通常在域级别配置统一的安全基线，再针对部门设置更具体的要求。例如所有计算机默认空闲 900 秒锁屏，财务部门则要求 600 秒。如果财务部门还有一批共享终端，可能需要进一步缩短至 300 秒。管理员不必为每台计算机重复配置，而是通过 GPO 链接和筛选控制配置来源。

本节将使用 Windows Server 2019 的行为作为参考。WinLab 是模拟环境，以下输出均为预期行为，不是已经执行的测试记录。

## 实验环境

| 对象 | 用途 |
|---|---|
| corp.example.com | AD 域 |
| DC01 | 域控制器、DNS |
| WS01、WS02 | Finance OU 中的成员计算机 |
| WS03 | Finance 下 Kiosks OU 中的成员计算机 |
| WS04 | Sales OU 中的成员计算机 |
| alice、bob | 普通域用户 |
| GG_Finance_Strict | 用于安全筛选的安全组 |

使用独立快照；初始不存在其他影响实验设置的 GPO。管理员负责配置，普通用户负责验证。所有时间单位为秒。

## Task 01 — 理解策略处理顺序

组策略处理通常遵循 LSDOU：本地、站点、域、组织单位。存在多层 OU 时，通常从父 OU 向子 OU 处理。对于本实验的单值安全设置，后处理的适用策略覆盖先前值。并非所有策略扩展都使用简单覆盖规则，例如某些设置可能合并。

打开“服务器管理器 → 工具 → 组策略管理”。展开林、域和 corp.example.com。注意左侧目录层级与“组策略对象”节点的区别：前者显示链接位置，后者存放 GPO 本身。

创建三个 GPO，分别链接到域、Finance OU、Kiosks OU。在“计算机配置 → 策略 → Windows 设置 → 安全设置 → 本地策略 → 安全选项”中配置“交互式登录：计算机不活动限制”。

| GPO | 链接位置 | 值 |
|---|---|---:|
| Domain-Baseline | 域 | 900 |
| Finance-Lock | Finance | 600 |
| Kiosk-Lock | Kiosks | 300 |

在每台客户端以适当权限运行：

```cmd
gpupdate /target:computer /force
gpresult /scope computer /r
```

- `/target:computer`：只刷新计算机策略。
- `/force`：重新应用全部适用策略，而不只处理变化。
- `/scope computer`：查看计算机范围的结果。
- `/r`：输出结果摘要。

查询实际设置：

```cmd
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v InactivityTimeoutSecs
```

`/v` 指定要读取的注册表值。注意 REG_DWORD 默认可能以十六进制显示：0x384 为 900，0x258 为 600，0x12c 为 300。

预期 WS01、WS02 为 600，WS03 为 300，WS04 为 900。使用虚拟时间验证锁屏行为；若真实系统提示需要重新登录或重启，按提示完成后再验证。

**练习：** 为什么 WS03 同时处于 Finance 的下级，却不使用 600 秒？

## Task 02 — 同一位置的链接顺序

当两个 GPO 链接在同一 OU 上时，仅知道 OU 层级不足以确定结果。组策略管理中的链接顺序 1 具有该位置最高优先级，通常最后处理。

创建 Finance-Alternative，将不活动限制设为 450，链接至 Finance。选中 Finance，在“链接的组策略对象”选项卡调整链接顺序。

先将 Finance-Alternative 置于顺序 1，刷新 WS01；再将 Finance-Lock 置于顺序 1，重新刷新。预期分别为 450 和 600。WS03 的子 OU 配置仍为 300。

在 DC01 使用 PowerShell 查看链接：

```powershell
Get-GPInheritance -Target 'OU=Finance,DC=corp,DC=example,DC=com' | Select-Object -ExpandProperty GpoLinks
```

- `-Target`：指定目标 OU 的可分辨名称（DN）。
- `-ExpandProperty GpoLinks`：展开直接链接集合，而不是仅显示集合名称。

此命令需要 GroupPolicy 模块。它用于查看链接结构，不是某台客户端最终应用结果的证明。

**练习：** 链接顺序 1 是否意味着它能覆盖所有子 OU 的策略？

恢复 Finance-Lock 为顺序 1，禁用 Finance-Alternative 的链接。

## Task 03 — 禁用链接与禁用配置

GPO 本身和 GPO 链接具有独立状态。禁用链接只影响该链接位置；禁用 GPO 的计算机配置部分，则会影响该 GPO 的计算机设置在所有链接位置的处理。

在 Finance 上右键 Finance-Lock，取消“链接已启用”。刷新 WS01，预期回到域基线 900；WS03 仍有自身的 300 秒设置。

重新启用链接。选中“组策略对象”中的 Finance-Lock，在详细信息中将 GPO 状态改为“计算机配置设置已禁用”。再次刷新，WS01 预期为 900。

```powershell
Get-GPO -Name 'Finance-Lock' | Select-Object DisplayName,Id,GpoStatus
```

- `-Name`：按显示名称选择 GPO。
- `Id`：GPO 的 GUID。
- `GpoStatus`：GPO 的配置启用状态。

恢复全部配置启用。比较两次实验中 GPO 的 GUID 是否改变。

**练习：** 同一 GPO 同时链接 Finance 和 Sales，怎样只停止 Finance 的应用？

## Task 04 — 阻止继承

阻止继承是容器的属性，不是某条 GPO 的属性。它阻止来自上级位置的普通继承链接，但不会阻止当前容器直接链接的策略，也不会阻止上级强制链接。

为了让实验结果明确，先禁用 Finance-Lock 和 Finance-Alternative 的链接。在 Finance 上右键选择“阻止继承”。观察“组策略继承”选项卡。

```powershell
Get-GPInheritance -Target 'OU=Finance,DC=corp,DC=example,DC=com' | Select-Object GpoInheritanceBlocked,InheritedGpoLinks
```

- `GpoInheritanceBlocked`：目标容器是否阻止继承。
- `InheritedGpoLinks`：组策略继承视图中的链接集合。

刷新 WS01 和 WS04，比较 Domain-Baseline 是否仍出现在应用列表中。WS01 不再适用普通域链接，WS04 仍然适用。不要根据残留注册表值判断策略是否仍适用：安全设置可能保留先前状态。使用应用结果与干净快照交叉验证。

重新启用 Finance-Lock，刷新 WS01，预期 600。WS03 的直接链接仍可应用。

**练习：** 阻止继承是否等于禁止该 OU 应用任何域组策略？

## Task 05 — 强制链接

强制（Enforced）属于 GPO 链接。上级强制链接不会被下级的阻止继承排除，其冲突设置也不能被下级普通链接覆盖。

保持 Finance 阻止继承，在域节点右键 Domain-Baseline 的链接，选择“强制”。刷新 WS01、WS03、WS04。预期三台均使用 900 秒。

```powershell
Get-GPInheritance -Target 'DC=corp,DC=example,DC=com' | Select-Object -ExpandProperty GpoLinks
```

查看链接的 Enforced 状态。再在客户端运行 gpresult，确认策略实际适用。强制链接并不绕过安全筛选或 WMI 筛选，也不会重新启用被禁用的配置部分。

取消强制并取消 Finance 的阻止继承，恢复 WS01 为 600、WS03 为 300。

**练习：** 如果强制链接对应的 GPO 禁用了计算机配置，是否仍会应用计算机锁屏设置？

## Task 06 — 安全筛选

链接决定候选范围，安全筛选决定范围内哪些安全主体具备应用资格。目标主体通常需要对 GPO 同时具有 Read（读取）和 Apply Group Policy（应用组策略）权限。安全筛选不能把 GPO 扩展到链接范围之外。

创建 Finance-Strict，设置锁屏时间为 120，链接 Finance 并置于顺序 1。将 WS01 的计算机账户加入 GG_Finance_Strict；WS02 不加入。

在“组策略管理 → Finance-Strict → 作用域 → 安全筛选”中移除默认 Authenticated Users 的应用资格，添加 GG_Finance_Strict。在“委派 → 高级”中确认目标组具备读取和应用组策略权限，并保留必要的读取权限。若涉及用户策略，还需保证计算机能够读取 GPO；不要把读取权限与应用权限混为一谈。

```powershell
Get-GPPermission -Name 'Finance-Strict' -All
Get-ADGroupMember -Identity 'GG_Finance_Strict'
```

- `-All`：列出 GPO 的权限主体。
- `-Identity`：指定要查询的组。

计算机组成员关系变化后，重启客户端以建立新的计算机身份验证上下文，再刷新策略。预期 WS01 为 120，WS02 为 600，WS04 为 900。将 WS04 也加入该组并重启，仍应为 900，因为它不在链接范围内。

**练习：** 为什么把 Alice 加入该组不等于 WS02 可以应用这个计算机 GPO？

## Task 07 — 策略结果与故障排查

管理员看到的链接结构与客户端实际获得的结果并不相同。诊断应先确认对象位置，再确认链接状态、配置部分、继承规则、安全筛选以及刷新是否完成。

```cmd
gpresult /scope computer /v
gpresult /h C:\Temp\gpo-report.html /f
```

- `/v`：详细结果。
- `/h`：生成 HTML 报告；先确保目标目录存在。
- `/f`：允许覆盖已有报告。

在“事件查看器 → 应用程序和服务日志 → Microsoft → Windows → GroupPolicy → Operational”检查策略处理记录。报告和日志提供处理证据，最终还需要检查实际配置及锁屏行为。

教师设置三个独立故障快照：链接禁用、计算机配置禁用、目标计算机缺少应用权限。学员不得先修改配置，必须先写出证据和原因，再由管理员修复。WMI 筛选作为扩展知识：它依据目标计算机上的 WMI 查询结果进一步筛选 GPO，本节不要求实现完整 WMI 查询引擎。

**练习：** gpupdate 成功返回，但 Finance-Strict 没有应用，应该检查哪些信息？

## Task 08 — 从安全评估角度理解 GPO

组策略是集中管理机制，因此评估时不仅要识别 GPO 的名称，还要理解其配置、链接范围、应用资格和管理权限。一个 GPO 的名称包含 Admin 并不证明它具有高权限影响；同样，一个普通名称的 GPO 也可能影响大量计算机。

使用只读查询整理实验域的策略清单：

```powershell
Get-GPO -All | Select-Object DisplayName,Id,GpoStatus
Get-GPPermission -Name 'Finance-Strict' -All
Get-GPInheritance -Target 'OU=Finance,DC=corp,DC=example,DC=com'
```

分别记录 GPO 标识、链接位置、适用主体和可管理该 GPO 的主体。普通用户查询受目录与 GPO 实际读取权限限制；不能假定所有查询均成功。GPO 编辑权限与 OU 上管理链接的权限也是不同的授权。

提交一份简短分析：Finance-Strict 影响哪些计算机？哪些证据能证明？为什么 WS04 即使属于筛选组仍不适用？不进行未经授权的策略修改。

## 教师参考答案

1. WS03 的子 OU 链接在普通继承条件下后处理，覆盖父 OU 的同一单值设置。
2. 顺序 1 只表示同一链接位置的优先级，不自动覆盖子 OU。
3. 禁用 Finance 上的链接，不禁用整个 GPO。
4. 阻止继承不排除直接链接和上级强制链接。
5. 强制不能使已禁用的计算机配置重新启用。
6. 计算机配置依据计算机身份及其应用资格；用户组成员身份不能替代计算机身份。
7. 检查对象 DN、链接状态、GPO 状态、继承、筛选权限、身份上下文和处理记录。
8. 需要链接结构、权限信息、客户端应用结果及实际行为四类证据。

## WinLab 开发者附录

### 状态模型

- GPO：GUID、名称、用户与计算机配置、各部分启用状态、版本、权限列表。
- 链接：目标容器、GPO GUID、顺序、启用状态、强制状态。
- 容器：父节点、阻止继承属性。
- 计算机：目录 DN、组成员关系、身份验证上下文、已应用策略与有效配置。
- 策略结果：处理轮次、候选链接、排除原因、获胜配置来源、实际配置值。

图形界面与命令行必须共享状态。处理引擎先收集候选链接，处理继承和强制规则，再检查配置部分与筛选资格，最后按具体策略扩展的语义计算结果。不能用固定的 OU 名称或用户名直接决定结果。

安全设置的撤销行为需要独立建模，不应把所有设置统一恢复默认值。虚拟时间驱动锁屏；锁屏必须改变会话状态，而不是仅显示提示。

### 自动判题与 E2E 验收

| 编号 | 操作 | 验收结果 |
|---|---|---|
| 01 | 基础域与 OU 链接 | 四台计算机得到对应值 |
| 02 | 调换同级链接顺序 | WS01 在 450 与 600 间切换 |
| 03 | 禁用单个链接 | 其他链接不受影响 |
| 04 | 禁用计算机配置 | 该 GPO 的计算机部分不参与处理 |
| 05 | 阻止继承 | 普通上级链接被排除 |
| 06 | 保留直接链接 | Finance-Lock 仍适用 |
| 07 | 强制域链接 | 穿透阻止继承并覆盖冲突设置 |
| 08 | 取消强制 | 恢复普通优先级 |
| 09 | 计算机安全筛选 | WS01 适用，WS02 不适用 |
| 10 | 组成员但不在链接范围 | WS04 不适用 |
| 11 | 仅有读取权限 | 不具备应用资格 |
| 12 | 策略报告 | 显示实际处理结果及排除原因 |
| 13 | 虚拟时间达到阈值 | 会话进入锁定状态 |
| 14 | 普通用户修改 GPO | 无授权时拒绝，状态不变 |
| 15 | 重置实验 | 所有对象、链接、缓存及会话恢复初始状态 |

判题读取实际状态与处理记录，不匹配命令字符串。基础发布不要求多站点、完整 WMI、真实 SYSVOL 网络协议或多 DC 复制；这些能力应标注未模拟。当前未核对仓库支持情况，也未执行真实 Windows 或 WinLab E2E 验证。
