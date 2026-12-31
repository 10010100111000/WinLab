# Lab 19：Windows 强制完整性控制（MIC）

**模块：** Windows 安全模型　**预计时间：** 120–150 分钟
> 验收说明：各 task 以实际操作证据（查询、访问结果、事件、状态改变）验收；文中练习/思考及完成条件中的解释部分为自查，不提交报告、不计验收。

## 实验介绍

Alice 能在普通 PowerShell 中修改自己的报告，但在另一个同样以 Alice 身份运行的低完整性进程中却不能修改它。两个进程的用户 SID 相同，文件也没有针对 Alice 的拒绝 ACE。问题出在哪里？

Windows 不仅根据调用者身份和对象 DACL 决定访问结果，还使用强制完整性控制（Mandatory Integrity Control，MIC）限制不同信任级别之间的访问。本课将逐层排除身份、组成员、DACL 和完整性标签的影响。

完成本课后，你应能独立解释一次由完整性策略导致的访问失败，而不是看到 Access Denied 就认为需要管理员权限。

## 实验环境

WS01 为 Windows 11 Pro 工作组计算机，NTFS，Windows PowerShell 5.1，UAC 启用。桌面主体 labadmin 为本地 Administrators 成员，使用管理员批准模式（普通窗口为过滤令牌、Medium；提升窗口为完整令牌、High，用户 SID 不变）；alice、bob 为标准用户，用 `runas /user:WS01\alice powershell` 等方式打开各自窗口。所有文件均为无害教学数据，凭据见实验凭据面板。

实验目录 `C:\WinLab-MIC` 预先建立，父目录允许普通用户遍历。以下文件均由实验初始化器设置，文件 DACL 对 alice 授予 Modify（denied-low.txt 与 report-b.txt 只授予 Read），对 SYSTEM 和 Administrators 授予完全控制；没有额外拒绝 ACE。除明确说明外，文件共享模式、只读属性等不构成限制。

| 文件 | 完整性级别 | 强制策略 | 内容 |
|---|---|---|---|
| low.txt | Low | NW | Low report |
| medium.txt | Medium | NW | Medium report |
| high.txt | High | NW | High report |
| private.txt | High | NW + NR | Private report |
| unlabeled.txt | 无显式完整性标签 | 默认按 Medium 处理 | Default report |

实验另提供 Token Inspector（`token-inspector`）、MIC Probe（`mic-probe`）两个 WinLab 教学观察器。它们不是 Windows 原生命令。前者读取实际模拟令牌；后者在受控的教学进程中执行指定文件访问并展示结果，不提供任意程序启动或任意令牌获取功能。真实 Windows 对照实验需要教师预先准备低完整性测试进程及相应文件，不能把普通 `runas` 当作低完整性启动器。

以下输出均为预期示例，并非实机采集记录。命令默认在 labadmin 的普通 PowerShell 或 alice 的 PowerShell 中执行（任务中标明），标明提升的步骤除外。

## Task 1：同一个用户，不同的完整性级别

在 labadmin 的普通 PowerShell 中执行：

```powershell
whoami /user
whoami /groups
```

- `/user`：显示当前安全上下文的用户 SID。
- `/groups`：显示令牌中的组及属性，也可看到 Mandatory Label 对应的完整性 SID。

示例：

```text
WS01\labadmin              S-1-5-21-...-1002
Mandatory Label\Medium Mandatory Level   S-1-16-8192
```

随后执行 `Start-Process powershell -Verb RunAs` 并同意 UAC 提示，在提升窗口再执行相同命令。预期用户 SID 不变，完整性 SID 变为 `S-1-16-12288`，Administrators 组的属性和部分特权也发生变化。

不要将完整性级别误认为用户组。完整性 SID 使用 Mandatory Label Authority（S-1-16），其用途是表示信任级别，而不是普通的组成员授权。

| 级别 | SID | RID（十进制） |
|---|---|---:|
| Untrusted | S-1-16-0 | 0 |
| Low | S-1-16-4096 | 4096 |
| Medium | S-1-16-8192 | 8192 |
| Medium Plus | S-1-16-8448 | 8448 |
| High | S-1-16-12288 | 12288 |
| System | S-1-16-16384 | 16384 |
| Protected Process | S-1-16-20480 | 20480 |

最后一项是完整性 RID 常量，不代表只要具有该 RID 就成为受保护进程；进程保护机制另有独立属性和限制。

**练习（自查，不计验收）：** 记录两个窗口的用户 SID、完整性 SID 和 Administrators 组属性（普通窗口 Administrators 为 deny-only）。回答：仅凭 High 标签能否证明进程以 SYSTEM 身份运行？不能，SYSTEM 的用户 SID 为 S-1-5-18，身份和完整性级别是不同字段。

## Task 2：从进程列表观察完整性级别

打开「任务管理器 → 详细信息」，右键列标题选择列，观察 PID、用户名及提升状态（具体可用列依版本而异）。任务管理器的提升状态不能替代完整性级别查询。

如果教师提供 Microsoft Sysinternals Process Explorer，可在「View → Select Columns → Process Image」中选择 Integrity Level 列（菜单以工具实际版本为准）。WinLab 使用 Token Inspector 提供等价的教学观察能力。

在 labadmin 普通与提升两个 PowerShell 窗口分别执行，并打开 `mic-probe` 点击「显示令牌 / UIPI」（Show tokens / UIPI）查看 alice 低完整性教学进程的令牌事实：

```powershell
$PID
Get-Process -Id $PID | Select-Object Id,ProcessName,SessionId
```

- `-Id`：按进程 ID 查询。
- `Select-Object`：选择需要展示的属性。
- `$PID`：当前 PowerShell 进程 ID。

将 PID 与观察器中的 TokenUser、TokenIntegrityLevel、TokenElevationType、TokenMandatoryPolicy 对照。完整性级别来自令牌，不应由进程名称推测。

观察器应展示 TokenIntegrityLevel 返回的 TOKEN_MANDATORY_LABEL，其中 Label 是 SID_AND_ATTRIBUTES；常见属性包括 SE_GROUP_INTEGRITY 和 SE_GROUP_INTEGRITY_ENABLED。TokenMandatoryPolicy 则是另一个独立字段。

**练习（自查，不计验收）：** 找出 labadmin 的普通进程、提升进程和 MIC Probe 预置的 alice 低完整性教学进程。记录各自 PID（教学进程记录用户 SID 与完整性 RID）、用户 SID、完整性 RID。不要因为用户名相同而将令牌视为同一个对象。

## Task 3：对象的完整性标签保存在哪里

执行：

```powershell
icacls.exe 'C:\WinLab-MIC\high.txt'
Get-Acl -LiteralPath 'C:\WinLab-MIC\high.txt' | Format-List Owner,AccessToString,Sddl
```

- `icacls`：显示或修改文件系统访问控制信息。
- `-LiteralPath`：按原样解释路径，不展开通配符。
- `Format-List`：按属性逐项显示对象信息。

预期 icacls 输出包含 alice 的 `(M)` 授权，以及类似 `Mandatory Label\High Mandatory Level:(NW)` 的标签行。名称随系统语言变化。

完整性标签是安全描述符 SACL 中的 SYSTEM_MANDATORY_LABEL_ACE，不是 DACL 中的 Allow 或 Deny ACE，也不是普通审核 ACE。常规 Get-Acl 的 SDDL 不保证包含完整 SACL，不能因为输出没有 S: 就断定文件没有标签。读取标签应使用支持 LABEL_SECURITY_INFORMATION 的查询接口；普通审核 SACL 的查询权限与标签查询也不能混为一谈。

观察器展示示例：

```text
S:(ML;;NW;;;HI)
```

| 字段 | 含义 |
|---|---|
| S: | SACL 部分 |
| ML | Mandatory Label ACE |
| NW | No Write Up |
| HI | High 完整性 SID 的 SDDL 别名 |

其他常见别名为 LW（Low）、ME（Medium）、SI（System）。无显式标签的对象通常按 Medium 完整性处理，不能当成 Untrusted。

**练习（自查）：** 用 icacls 逐个查询五个教学文件，分别记录 DACL 中 alice 的授权和标签（`mic-probe` 描述符表只作对照）。找出 DACL 相同但完整性级别不同的文件。

## Task 4：No Write Up 实际限制了什么

在 alice 的 PowerShell（Medium，DACL 授予 Modify）中执行：

```powershell
Get-Content -LiteralPath 'C:\WinLab-MIC\high.txt'
Add-Content -LiteralPath 'C:\WinLab-MIC\high.txt' -Value 'medium test'
```

- `Get-Content`：读取文件内容。
- `Add-Content`：向文件追加内容。
- `-Value`：指定追加的数据。

预期读取成功，追加失败。失败通常表现为 Access Denied 或 UnauthorizedAccessException，具体错误文本随工具版本变化。

切换到 labadmin 提升后的 PowerShell（High，Administrators 完全控制），重复追加操作。预期成功。此时不是 DACL 被修改了，而是调用者的完整性级别发生了变化。

打开 `mic-probe`，点击「运行 alice Low 探针」（Run alice Low probe）：alice 的 Low 教学进程分别对 low.txt、medium.txt、high.txt、private.txt、unlabeled.txt 读取，并对 low.txt、medium.txt、high.txt、unlabeled.txt 追加。记录实际打开结果及文件内容是否变化。

| 调用者 | Low 文件写入 | Medium 文件写入 | High 文件写入 |
|---|---|---|---|
| Low | 允许 | 拒绝 | 拒绝 |
| Medium | 允许 | 允许 | 拒绝 |
| High | 允许 | 允许 | 允许 |

表格假定 DACL 允许、默认令牌强制策略有效、对象为 NW 标签且无其他限制。No Write Up 是禁止低完整性主体向更高完整性对象执行受限制的写访问，并不是禁止高完整性主体写入低完整性对象。

**思考（自查，不计验收）：** 如果低完整性进程能够读取高完整性文件，是否说明 MIC 失效？不是。默认 NW 主要限制写入，并不自动禁止读取。

## Task 5：No Read Up 与 No Execute Up

在 alice 的 PowerShell 中尝试读取 private.txt：

```powershell
Get-Content -LiteralPath 'C:\WinLab-MIC\private.txt'
```

该文件预设 High 标签及 NW、NR 策略，预期 Medium 调用者读取失败。labadmin 提升窗口（High）读取成功。与 high.txt 比较，二者的 DACL 和完整性 RID 相同，差别是标签中的策略掩码。

| 策略 | SDDL | 掩码 | 含义 |
|---|---|---|---|
| SYSTEM_MANDATORY_LABEL_NO_WRITE_UP | NW | 0x1 | 限制向上写入 |
| SYSTEM_MANDATORY_LABEL_NO_READ_UP | NR | 0x2 | 限制向上读取 |
| SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP | NX | 0x4 | 限制向上执行访问 |

组合掩码 0x3 表示 NW + NR；0x7 表示三项均设置。具体哪些访问位属于读、写、执行类别，与对象类型及其 Generic Mapping 有关。

MIC Probe 提供一个 High 标签的虚构教学映像对象（alice DACL 授予 RX），分别设置 NW 和 NW+NX，点击「运行执行演示」（Run execute demo）测试明确的执行访问请求。这里只测试访问权，不启动实际程序，也不将 FILE_EXECUTE 授权等同于完整的进程创建成功。

注意：对象标签策略掩码与 TOKEN_MANDATORY_POLICY 的常量不是同一套字段。后者包括 TOKEN_MANDATORY_POLICY_NO_WRITE_UP（0x1）和 TOKEN_MANDATORY_POLICY_NEW_PROCESS_MIN（0x2），不能把后者的 0x2 解释为 No Read Up。

**练习（自查，不计验收）：** 解释为什么两个 High 文件对同一个 Medium 进程的读取结果可以不同。

## Task 6：使用原生工具调整教学文件标签

先在 alice 的 PowerShell 中尝试同一修改，预期被拒绝（见下文 WRITE_OWNER 说明）；再在提升后的 PowerShell 中，只对预置的可恢复文件执行：

```powershell
icacls.exe 'C:\WinLab-MIC\medium.txt' /setintegritylevel L
icacls.exe 'C:\WinLab-MIC\medium.txt'
```

- `/setintegritylevel`：设置文件完整性级别。
- `L`：Low；`M`：Medium；`H`：High。

先记录原始标签（icacls 输出），再执行修改。预期 medium.txt 变为 Low 标签，DACL 中 alice 的 Modify ACE 不变。在 MIC Probe 重新点击「运行 alice Low 探针」（Run alice Low probe），低完整性教学进程追加 medium.txt 预期成功。alice 本人尝试 `icacls ... /setintegritylevel L` 应被拒绝：设置强制标签需要 WRITE_OWNER，Modify 既不含 WRITE_OWNER 也不含 WRITE_DAC。

恢复：

```powershell
icacls.exe 'C:\WinLab-MIC\medium.txt' /setintegritylevel M
```

恢复后再次在 MIC Probe 运行低完整性探针，追加 medium.txt 应再次失败。不要使用 `/T` 递归修改系统目录，也不要在真实生产环境中降低应用程序目录的完整性级别。

对目录可使用 `(OI)(CI)L` 表示可继承的 Low 标签设置；具体传播和现有子对象更新行为应独立验证。标签是 SACL 中的特殊 ACE，不能直接套用所有普通 DACL 操作的语义。

读取或设置完整性标签有专门的安全信息标志和授权要求。读取 LABEL_SECURITY_INFORMATION 通常需要 READ_CONTROL，设置通常需要 WRITE_OWNER，并受完整性标签赋值规则限制；不能简单认为只要启用 SeSecurityPrivilege 就能任意设置标签。向更高完整性赋值涉及额外限制及适用特权。实验不要求学生尝试任意提升令牌或系统对象标签。

**练习（自查，不计验收）：** 在修改前后分别记录 DACL 和标签，说明哪个字段的变化导致了低完整性写入结果改变。

## Task 7：MIC 通过不代表 DACL 通过

预置 `denied-low.txt`，标签为 Low、NW，但 DACL 仅允许 alice 读取，不允许写入。使用 alice 的 Medium 进程尝试追加；同时追加 low.txt（Low、Modify）应成功。

预期仍然失败：Medium 不低于 Low，因此本次写入没有被 NW 阻止，但 DACL 未授予所需写访问权。

| 场景 | MIC | DACL | 最终结果 |
|---|---|---|---|
| Medium 写 High，DACL 允许 | 拒绝 | 允许 | 拒绝 |
| Medium 写 Low，DACL 不允许 | 通过 | 拒绝 | 拒绝 |
| Medium 写 Low，DACL 允许 | 通过 | 允许 | 允许 |

在访问检查观察器中查看请求掩码、主体完整性 RID、对象完整性 RID、标签策略和 DACL 匹配结果。实际实现可在 MIC 拒绝时短路，不必继续执行 DACL；表中的 DACL 列表示独立分析结果。

完整性控制不是额外授予访问权的机制。即使 MIC 通过，仍需满足对象访问控制、适用特权及其他约束。不要将完整性级别高低当作管理员权限的排序表。

**练习（自查，不计验收）：** bob 的 High 教学令牌（MIC Probe「运行 bob High 探针」（Run bob High probe），仅用于观察器对照，不代表普通 bob 能自行获取该令牌）是否一定能读取 alice 的文件？不能，需要查看 bob 的实际授权——探针读取 low.txt 应被 DACL 拒绝。

## Task 8：MIC、UAC 与应用隔离

回到 Task 1 的 labadmin 普通与提升两个进程，使用 `whoami /all` 比较用户 SID、组属性、特权和完整性标签；打开 `token-inspector` 查看 TokenIntegrityLevel 与 TokenMandatoryPolicy 两个独立字段。

UAC 的管理员批准模式通常为适用管理员创建关联的完整令牌与筛选令牌。普通桌面应用一般使用 Medium 令牌，提升后使用 High 令牌。差异不仅是完整性级别，还包括管理员组属性和特权。普通用户通过凭据提示使用另一个管理员账户提升时，用户 SID 也可能改变。

MIC 与 UIPI（User Interface Privilege Isolation）相关但不相同。UIPI 限制某些低完整性进程向高完整性窗口发送消息；它不是文件 DACL，也不是禁止所有进程间通信的通用规则。AppContainer、受限令牌、进程保护等机制还具有额外约束。Low 完整性本身不是完整沙箱，不能据此认定应用无法读取敏感数据。

MIC Probe「显示令牌 / UIPI」（Show tokens / UIPI）展示令牌完整性级别和 UIPI 边界（Low 窗口向 High 窗口发消息受限，反之不受 UIPI 限制），仅解释边界，不要求构造跨进程消息或绕过限制。

**练习（自查，不计验收）：** 分别解释为什么以下推断不成立：High 等于 SYSTEM；Low 等于无权限；UAC 提升只修改完整性 SID；低完整性应用一定不能读取高完整性文件。

## Task 9：独立调查一次访问失败

实验初始化器准备三个报告文件 report-a.txt、report-b.txt、report-c.txt，名称不提示权限配置。alice 的普通进程需要读取并追加一行无害测试文字。三个文件分别对应 MIC 阻止写入、DACL 阻止写入、两者均允许。学员不应事先知道映射。

调查要求：

1. 使用 whoami 确认用户 SID、组和完整性 SID。
2. 使用 icacls 和观察器记录每个对象的 DACL 与标签。
3. 预测读取、追加结果，并写明理由。
4. 实际执行测试，记录错误与文件内容变化。
5. 对照提升进程结果，但不要仅凭提升后成功就断定原因为 MIC。
6. 给出每个文件的拒绝原因及证据，不修改权限来掩盖问题。

提交表：文件路径、调用者 SID、完整性 RID、对象标签、请求访问权、DACL 分析、实际结果、结论。若工具无法读取某字段，应标记未知而非填入猜测值。

验收依据为实际访问结果与对象状态；只填写正确术语或运行过命令不算完成。

## Task 10：恢复环境与模块回顾

核对 medium.txt 已恢复 Medium 标签、五个教学文件标签与 DACL 完好、alice 仍可读取 medium.txt。完整恢复使用实验重置功能。不要删除系统安全日志或修改全局 UAC 策略。

至此应能将 Lab 13–19 连成完整的解释链：账户和策略参与构建令牌；令牌包含 SID、组、特权和完整性信息；对象安全描述符保存 DACL、SACL 等信息；访问请求携带具体访问掩码；系统结合完整性约束、对象授权及其他机制决定访问；审计机制在满足条件时记录事件。继承负责构建和传播适用的对象规则，而不是在每次打开文件时简单查询所有祖先目录。

## 开发者附录（不进入学员正文）

### 数据与行为契约

- 令牌保存完整性 SID、属性、mandatoryPolicy，和用户 SID、组、特权、提升类型独立；不得从用户名或管理员标记动态猜测完整性级别。
- 安全描述符 SACL 支持 SYSTEM_MANDATORY_LABEL_ACE（类型 0x11），保留 SID、mask、flags；与审核 ACE 独立。无显式标签与显式 Medium 在序列化上有区别。
- 普通文件访问根据真实令牌、对象标签、对象类型访问位映射和 DACL 计算结果。默认无标签按 Medium；教学用例限定普通明确访问请求，特殊对象、特权例外、受限令牌和复杂策略不应假装已完整支持。
- MIC Probe 只使用预置教学令牌和白名单文件，执行实际模拟文件打开、读取、追加。观察器读取同一状态，不另建一套权限答案。拒绝操作不得改变文件内容。
- `icacls /setintegritylevel` 修改标签而非 DACL；按授权规则检查操作。未支持的赋值或继承场景明确报错，不静默成功。
- Token Inspector 展示真实 token 字段；LABEL_SECURITY_INFORMATION 与普通 SACL 查询区分。GUI、CLI、SDDL 与观察器使用同一安全描述符。
- UIPI 和映像执行测试仅为独立教学观察范围，不应声称完整模拟 Windows 消息过滤或进程创建。

### 正反向验收

| 编号 | 操作 | 预期 |
|---|---|---|
| 1 | 比较 Alice 普通与提升令牌 | 用户 SID 相同，完整性 RID 不同 |
| 2 | 查询 Low 教学进程 | 用户 SID 为 Alice，RID 4096 |
| 3 | 查询无显式标签文件 | 原始标签缺失，有效级别 Medium |
| 4 | Medium 读取 High/NW | 成功 |
| 5 | Medium 追加 High/NW | 拒绝且内容不变 |
| 6 | High 追加 High/NW | 成功且内容变化 |
| 7 | Low 追加 Medium/NW | 拒绝 |
| 8 | Low 追加 Low/NW | 成功 |
| 9 | Medium 读取 High/NW+NR | 拒绝 |
| 10 | High 读取 High/NW+NR | 成功 |
| 11 | 对教学映像测试 NX | 低级别执行访问受限 |
| 12 | 修改 medium.txt 为 Low | 标签变化，DACL 保持 |
| 13 | Low 追加修改后的文件 | 成功 |
| 14 | 恢复 Medium 标签 | Low 追加再次失败 |
| 15 | Medium 追加 denied-low.txt | MIC 通过但 DACL 拒绝 |
| 16 | 无授权主体尝试修改标签 | 拒绝且安全描述符不变 |
| 17 | 查询标签与审计 ACE | 两类 ACE 不混淆 |
| 18 | 重置实验 | 文件、标签、DACL、教学进程恢复初始状态 |

实现阶段应在真实 Windows 对照核实标签设置授权、工具输出、访问位映射和错误码。本教案未进行 Windows 实机或 WinLab E2E 验证，不代表当前模拟器已经支持上述功能。
