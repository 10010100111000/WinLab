# Lab 14：Windows 特权（Privileges）

**前置课程：** Lab 04 文件访问权限、Lab 06 UAC、Lab 13 访问令牌。  
**参考环境：** WS01，Windows 11 Pro，独立工作组，64 位 Windows PowerShell 5.1。以 labadmin 登录桌面，alice/bob 用 runas 打开独立窗口（新登录会话）；旧窗口的令牌不会因策略变化而改变，这正是 Task 3 要观察的现象。  
**建议时间：** 120–150 分钟。

你可能已经注意到，`whoami /priv` 的输出中存在不少名称以 `Se` 开头的项目。有些显示 Enabled，有些显示 Disabled。即使两个进程使用同一个账户，它们的特权也可能不同。

这一课我们要弄清楚这些项目从哪里来，以及 Windows 在什么情况下使用它们。不要把特权理解成一张可以直接用于判断管理员身份的清单。特权对应的是特定系统操作，而不是对所有对象的通用访问许可。

## 实验准备

使用独立实验快照，不在生产系统调整安全策略。labadmin 是可提升的本地管理员，alice 和 bob 是普通本地用户。预置 `WinLabOperators` 本地组，初始仅包含 Alice；该组初始没有额外用户权限分配。预置 `C:\WinLab-Privileges` 教学目录，普通用户可读取其中的说明文件。所有输出均为教学示例，实际 SID、LUID、语言和特权集合以实验环境为准。

本课使用 WinLab 特权观察器（Privilege Inspector，命令 `privilege-inspector`）。它不是 Windows 自带工具；在真实 Windows 中可使用调用相应 Win32 API 的教学辅助程序替代。观察器只操作自己的令牌和专用教学对象，不提供任意进程控制或身份获取功能。

## Task 1：特权和访问权限有什么区别？

先以 Alice 登录，打开命令提示符，执行：

```cmd
whoami /user
whoami /priv
icacls C:\WinLab-Privileges\readme.txt
```

- `/user`：显示当前用户及其 SID。
- `/priv`：列出当前安全上下文中的特权及状态。
- `icacls` 后面的路径：指定要查询安全描述符的文件。

示例（节选）：

```text
PRIVILEGES INFORMATION
Privilege Name             Description                  State
========================== ============================ ========
SeChangeNotifyPrivilege    Bypass traverse checking     Enabled
SeShutdownPrivilege        Shut down the system         Disabled
```

第二条特权是否出现取决于系统策略，不要求你的输出与示例完全一致。

`icacls` 显示的是文件 DACL 中的授权信息，例如 `BUILTIN\Users:(RX)`。它说明 Users 组在该文件上的读取和执行访问权。`whoami /priv` 显示的则是令牌中的系统特权。二者属于不同的数据结构。

例如，读取一个普通文件通常需要文件对象上的读取访问权；更改系统时间则需要相应的系统特权。某些特权也会影响特定对象访问检查，但这种影响具有明确条件，并不意味着可以跳过所有权限检查。

**动手验证：** 读取 readme.txt，然后使用 `whoami /priv` 检查令牌。回答：读取成功是否证明你拥有 SeBackupPrivilege？为什么？

预期：不证明。普通文件读取可以由 DACL 授权，不要求备份特权。

## Task 2：谁赋予用户特权？

以 labadmin 打开「开始」→「Windows 工具」→「本地安全策略」，或者运行 `secpol.msc`。

展开「安全设置」→「本地策略」→「用户权限分配」。找到「更改时区」和「从网络访问此计算机」。双击项目，观察被分配的账户或组。

这里的用户权限（User Rights）包括两类：

| 类别 | 示例 | 作用 |
|---|---|---|
| 系统特权 | SeTimeZonePrivilege | 更改时区 |
| 登录权利 | SeNetworkLogonRight | 允许网络登录 |
| 拒绝登录权利 | SeDenyNetworkLogonRight | 拒绝网络登录 |

登录权利由登录处理过程检查，不是 `whoami /priv` 中可以启用的令牌特权。拒绝登录权利可以阻止相应登录类型，即使账户也具有对应的允许登录权利。

使用提升后的命令提示符导出本地安全策略中的用户权限分配：

```cmd
secedit /export /cfg C:\WinLab-Privileges\rights.inf /areas USER_RIGHTS
```

- `/export`：导出安全配置。
- `/cfg`：指定输出文件。
- `/areas USER_RIGHTS`：仅导出用户权限分配区域。

在 PowerShell 中查询：

```powershell
Select-String -Path C:\WinLab-Privileges\rights.inf -Pattern '^SeTimeZonePrivilege\s*='
```

`-Path` 指定文件，`-Pattern` 指定正则表达式；`^` 匹配行首，`\s*` 匹配零个或多个空白字符。导出文件中的 `*S-1-...` 表示 SID 形式的主体引用。

注意：此处是独立工作组实验。域环境中还需要考虑组策略对有效用户权限分配的影响，不能把本地策略界面当作所有环境的最终证据。

**练习：** 找出一个登录权利和一个系统特权，说明为什么前者不出现在 `whoami /priv` 中。

## Task 3：策略改变后，已有令牌会发生什么？

本实验使用 SeTimeZonePrivilege（更改时区），只观察授权变化，不实际改变时区。本实验快照把该权利只分配给 Administrators 与 Local Service，移除了真实 Windows 默认分配中的 Users，否则 Alice 初始即持有该特权、变化不可观察；Task 10 的恢复目标是这一快照状态，不是真实机器默认。

1. Alice 登录，执行 `whoami /priv`，确认没有 SeTimeZonePrivilege。
2. 保留 Alice 的登录会话，管理员在「用户权限分配」→「更改时区」中添加 WinLabOperators。
3. 回到 Alice 原来的命令提示符，再次查询特权。
4. Alice 注销并重新登录，再次查询。
5. 管理员移除刚添加的组，Alice 保留新会话并查询，然后注销重新登录后再查询。

| 阶段 | 策略分配 | 当前令牌是否包含该特权 |
|---|---|---|
| 初始 | 无 | 否 |
| 添加组后，旧会话 | 有 | 否 |
| 重新登录 | 有 | 是 |
| 撤销分配，保留会话 | 无 | 是 |
| 再次重新登录 | 无 | 否 |

这些是预设环境下的预期结果。新登录时，身份验证和本地安全策略参与构建令牌。策略变化不会自动遍历并重写所有已经存在的令牌。创建普通子进程也不等同于重新登录。

**思考：** 如果管理员已经撤销了某项特权，为什么一个此前启动的服务可能仍然持有它？调查时应检查服务的实际令牌，而不是只看策略。

## Task 4：阅读特权的名称、LUID 和状态

以 labadmin 打开普通和提升后的 PowerShell，分别执行 `whoami /priv`。在教学观察器中查看自身令牌的 TokenPrivileges。

观察器展示以下字段：

| 字段 | 含义 |
|---|---|
| Name | 特权的程序化名称，例如 SeTimeZonePrivilege |
| DisplayName | 本地化说明 |
| LUID | 本地唯一标识符，用于在系统中标识该特权 |
| Attributes | 特权状态位 |

LUID 是 Locally Unique Identifier。特权 LUID 是系统定义的固定值（如 SeDebugPrivilege 为 20），不是每次登录随机分配的；但程序仍应通过 `LookupPrivilegeValue` 将名称解析为 LUID，而不是硬编码。登录会话的 AuthenticationId 才是每次登录不同的 LUID。

特权属性包含 `SE_PRIVILEGE_ENABLED_BY_DEFAULT`、`SE_PRIVILEGE_ENABLED`、`SE_PRIVILEGE_REMOVED`（用于移除操作）和 `SE_PRIVILEGE_USED_FOR_ACCESS` 等标志。最后一项用于表示特权在相应访问检查中的使用情况，不是所有系统操作的通用历史记录。

区分三种状态：

- 不存在：令牌中没有该特权，不能靠启用操作添加。
- 存在但禁用：令牌持有该特权，但需要在适当情况下启用。
- 存在且启用：特权可以参与相应操作的检查，仍须满足其他条件。

**练习：** 比较两个 LabAdmin 窗口的用户 SID、特权集合和状态。解释为什么相同 SID 不保证相同特权集合。联系 Lab 06 的筛选令牌。

## Task 5：程序如何启用已有特权？

执行 `privilege-inspector` 打开特权观察器，在提升窗口运行，演示使用令牌中实际持有的一个特权（由观察器选取）。观察器提供启用、禁用和恢复原状态操作，不改变真实系统时间。

真实 Windows 的 API 调用关系如下：

```text
OpenProcessToken（打开自身进程令牌）
    ↓
LookupPrivilegeValue（名称 → LUID）
    ↓
AdjustTokenPrivileges（调整已有特权属性）
    ↓
GetLastError（检查是否全部分配）
    ↓
GetTokenInformation（重新读取令牌）
```

打开令牌需要适当的令牌对象访问权，例如 TOKEN_ADJUST_PRIVILEGES；读取令牌或请求返回旧状态还需要 TOKEN_QUERY。令牌对象访问权本身不是系统特权。

`AdjustTokenPrivileges` 不会向令牌授予新的特权。特别注意：函数返回非零也不代表请求的所有特权都成功调整。如果 `GetLastError` 为 `ERROR_NOT_ALL_ASSIGNED`（1300），表示至少有一项请求未被分配给令牌。混合请求可能部分成功。

操作顺序：先记录状态，启用已有特权，重新读取，禁用并再次读取；然后请求启用一个明确不在当前令牌中的特权，检查错误与令牌内容。最后恢复初始状态。

观察器可以提供仅在自身复制令牌上运行的移除演示：移除与禁用不同，移除后不能再通过 AdjustTokenPrivileges 恢复。不要对日常工作的进程令牌做不可逆调整。

**验收：** 启用已有特权时状态改变；请求不存在的特权时令牌集合不增加；关闭观察器后其他进程的令牌不发生变化。

## Task 6：SeChangeNotifyPrivilege 与目录遍历

回顾 Lab 04：列出目录内容和穿过目录访问一个已知路径是不同操作。

管理员预置目录 `C:\WinLab-Privileges\Traverse\Known`，Alice 对 Traverse 不具有列目录和遍历访问权，但对 Known 中的 `note.txt` 具有读取权。父级目录其余必要访问权由实验预置。Alice 的令牌包含且启用 SeChangeNotifyPrivilege。

以 Alice 执行：

```cmd
dir C:\WinLab-Privileges\Traverse
type C:\WinLab-Privileges\Traverse\Known\note.txt
```

`dir` 尝试枚举目录；`type` 读取已知路径的文件。预期前者拒绝访问，后者成功。SeChangeNotifyPrivilege 可以绕过目录遍历检查，但不会授予目录列举权，也不会授予目标文件的读取权。

在观察器的独立测试进程中禁用该特权，再使用同一文件访问操作进行对照。观察器必须实际使用调整后的令牌进行测试，而不是启动一个继承关系不明的外部窗口。预期读取失败；恢复特权后再次成功。若目标文件本身的读取权被撤销，即使特权启用也不能读取。

**思考：** 为什么目录无法列举并不等于其中所有已知路径都无法访问？在安全评估中应记录实际操作与具体访问权，而不是只写“目录不可访问”。

## Task 7：备份和还原特权的边界

SeBackupPrivilege 与 SeRestorePrivilege 用于支持备份和还原操作。它们不是普通的文件读取或写入权限，也不意味着所有文件操作都会自动获得额外授权。

备份程序可以在适当的 API 和备份意图下使用备份特权读取受保护数据；还原程序可以在相应条件下使用还原特权写入数据或恢复安全信息。实际行为取决于对象类型、请求访问权、打开方式、文件系统和其他安全约束。

本课只使用观察器中的专用虚拟文档 `BackupDemo.txt`，不接触真实系统敏感文件。该对象 DACL 不允许教学账户普通读取，观察器显示普通读取和备份意图读取两种请求的检查结果。使用预置的隔离测试令牌进行对照：

| 请求 | 备份特权状态 | 预期 |
|---|---|---|
| 普通读取 | 禁用 | 拒绝 |
| 普通读取 | 启用 | 拒绝 |
| 备份意图读取 | 禁用 | 拒绝 |
| 备份意图读取 | 启用 | 在实验限定条件下允许 |

还原实验采用独立的无害目标对象，比较普通写入与还原意图写入，不覆盖系统文件。开发者需要实现对应访问检查，不能将备份或还原特权简化为全局管理员开关。

**练习：** 解释为什么仅从 `whoami /priv` 发现 SeBackupPrivilege 还不能证明某个具体文件已经被读取。

## Task 8：进程、模拟与安全敏感特权

回顾 Lab 05 和 Lab 13。进程对象、令牌对象以及线程模拟分别具有自己的访问约束。下表用于阅读系统配置和调查结果，不要求获取其他用户令牌或控制系统进程。

| 特权 | 对应的系统能力与边界 |
|---|---|
| SeDebugPrivilege | 调试和打开其他进程时可影响常规进程访问检查；受保护进程等仍有额外限制 |
| SeImpersonatePrivilege | 在满足身份模拟机制条件时模拟客户端；不会凭空产生任意用户令牌 |
| SeAssignPrimaryTokenPrivilege | 在适用的进程创建操作中分配主令牌；仍需有效令牌和其他必要条件 |
| SeIncreaseQuotaPrivilege | 调整进程内存配额，也是部分进程创建 API 的相关条件 |
| SeTakeOwnershipPrivilege | 在适用对象上取得所有权；所有权不等同于数据读取权限 |
| SeSecurityPrivilege | 管理审计与访问 SACL 等安全操作；不等同于任意文件读取权限 |
| SeTcbPrivilege | 作为操作系统的一部分执行特定受信任操作；不是所有 API 的万能授权 |
| SeLoadDriverPrivilege | 加载或卸载驱动相关能力；仍受驱动签名和系统策略等限制 |

特别区分 `SeImpersonatePrivilege` 与 `SeAssignPrimaryTokenPrivilege`：前者关联模拟操作，后者关联主令牌分配。线程模拟与创建新进程不是同一件事。不同 API 对调用者特权、令牌类型、访问权和例外条件的要求不同，不能从一个特权名称直接推导出任意进程创建能力。

观察器展示两个预置服务安全上下文的特权集合，学员只做比较和记录。不要将服务拥有某个特权直接定性为漏洞；应结合服务业务、可达接口、授权边界及实际行为判断。

## Task 9：独立调查

实验提供三个已经存在的上下文：普通 Alice、未提升的 LabAdmin、提升后的 LabAdmin。另提供一个教学服务的只读令牌摘要。学员不需要改变任何真实系统策略。

请提交一份调查记录，包含每个上下文的用户 SID、完整性级别、管理员组属性、三项具有代表性的特权及其状态。至少找出一项在两个上下文中状态或存在性不同的特权，解释差异可能来自哪里。对服务摘要中的一项敏感特权，写出其对应能力以及至少一个尚需验证的条件。

最后回答：策略中已分配、令牌中存在、特权已启用、特定操作成功，这四个事实之间是否可以互相直接推导？用本课至少两个实验说明理由。

## Task 10：恢复实验环境

管理员撤销本课新增的用户权限分配，核对原始快照记录；恢复教学目录 ACL，关闭观察器及其测试进程，删除仅由本课生成的 rights.inf。Alice 注销并重新登录，确认临时授予的特权不再出现在新令牌中。不要删除系统默认分配，也不要通过导入整份安全策略覆盖未知配置。真实 Windows 环境优先恢复实验快照。

---

## 开发者附录（不展示给学员）

### 数据模型与行为

用户权限分配以主体 SID 为键，区分 privilege 和 logon right；组解析与登录过程结合。令牌持有独立的特权 LUID/属性集合，策略变更不直接修改旧令牌。进程继承、UAC 筛选及服务令牌构建必须使用统一安全模型。LUID 与名称通过同一系统映射查询，显示名称允许本地化。

观察器应从实际模拟令牌读取 TokenPrivileges，不得维护第二套教学状态。AdjustTokenPrivileges 模拟需检查令牌句柄权限、处理不存在特权、部分成功、旧状态返回及移除语义。所有测试操作限定自身令牌或专用复制令牌。备份、还原、遍历等特权检查按操作类型实现，不得采用“任意特权启用即跳过 ACL”的通用逻辑。

### 验收条件

| 编号 | 正反向验收 |
|---|---|
| A01 | GUI 策略与 secedit 导出来自同一数据源 |
| A02 | 登录权利不进入 TokenPrivileges |
| A03 | 新增策略后旧令牌不变，新登录包含新增特权 |
| A04 | 撤销策略后旧令牌不变，新登录不再包含该特权 |
| A05 | 普通子进程不会因策略修改自动获得新特权 |
| A06 | 启用已有特权成功，不存在特权返回未全部分配且不新增 |
| A07 | 混合调整请求正确体现部分成功 |
| A08 | 缺少 TOKEN_ADJUST_PRIVILEGES 的句柄不能调整特权 |
| A09 | UAC 普通与提升令牌共享用户 SID 但保留不同特权集合 |
| A10 | 遍历特权不授予列目录或目标文件读取权 |
| A11 | 备份意图与普通读取采用不同的限定检查 |
| A12 | 观察器操作不修改其他进程令牌 |
| A13 | 恢复快照后策略、ACL、会话和临时对象回到预期状态 |

任务完成检查应读取真实模拟状态或操作证据，不使用固定命令输出作为通过条件。Task 9 的解释题可使用人工核对或独立教学答案，不应将自由文本答案伪装成系统状态。

### 参考文档（供后续实现核对）

Microsoft Learn：Privileges、Privilege Constants、AdjustTokenPrivileges、TOKEN_PRIVILEGES、Access Tokens、User Rights Assignment、File Security and Access Rights。本文尚未进行实机或模拟器 E2E 验证；观察器及专用测试对象为待实现教学素材。
