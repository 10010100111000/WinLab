# Lab 57 — Windows 强制完整性控制与 UAC

## 实验介绍

使用管理员账户登录 Windows 后，为什么打开命令提示符仍然可能无法修改系统设置？为什么一个文件已经允许当前用户写入，某些进程却仍然无法写入？本节通过实际访问检查回答这两个问题。

强制完整性控制（Mandatory Integrity Control，MIC）根据主体和对象的完整性级别限制访问。用户账户控制（User Account Control，UAC）则控制管理员权限的日常使用及提升过程。两者有关联，但不是同一个机制。

## 实验环境

以 Windows Server 2019 安全模型为参考，使用 WinLab 独立快照 WS01。CORP\alice 为标准用户，CORP\admin01 为本地 Administrators 成员（非内置 Administrator），启用管理员批准模式。预置 C:\Lab\Medium.txt、High.txt、Private.txt，均为虚构实验文件。Medium 与 High 文件分别具有 Medium、High 标签，Private 文件仅授权 alice。前两个文件 DACL 明确允许两个实验用户读写。High 文件采用 No Write Up 策略。教学观察器属于 WinLab 专用功能，不是 Windows 原生工具。

## Task 01 — 认识完整性级别

Windows 在访问令牌中记录完整性 SID。它不是用户 SID，也不是组成员资格。常见级别为 Untrusted（S-1-16-0）、Low（S-1-16-4096）、Medium（S-1-16-8192）、High（S-1-16-12288）、System（S-1-16-16384）。这些值表示完整性级别，不表示账户身份。

### 操作

使用 alice 登录，打开命令提示符，执行：

```cmd
whoami /user
whoami /groups
whoami /all
```

- `/user`：显示当前用户名称与 SID。
- `/groups`：显示令牌中的组及属性，包括完整性标签。
- `/all`：显示用户、组和特权信息。

在教学令牌观察器中找到 IntegrityLevel 和 UserSid。记录两者的值。切换到预置的低完整性实验进程，再查看相同字段。

### 观察与练习

两个进程可以拥有相同的用户 SID，但完整性 SID 不同。普通交互式桌面程序通常为 Medium；低完整性实验进程为 Low。不要把 Low 理解为另一个用户。

问题：能否根据 S-1-16-12288 判断进程属于 SYSTEM？

教师答案：不能。它只表示 High 完整性。LocalSystem 的账户 SID 是 S-1-5-18。

## Task 02 — 对象完整性标签与 DACL

文件安全描述符中的强制标签 ACE 位于 SACL 中。它记录对象完整性级别及强制策略。DACL 则记录哪些主体获得哪些访问权限。未显式标记的普通对象通常按 Medium 处理。

### 操作

```cmd
icacls C:\Lab\Medium.txt
icacls C:\Lab\High.txt
```

`icacls` 不带修改参数时显示文件访问控制信息。通过教学安全描述符观察器分别查看 DACL 与 Mandatory Label ACE；不要求原生命令输出所有内部字段。

打开文件属性 → 安全 → 高级，比较两个文件的自主访问控制权限。再使用观察器确认 High.txt 的完整性标签及 No Write Up。

### 练习

两个文件的 DACL 相同，是否保证同一个进程对它们具有相同的写权限？

教师答案：不保证。强制完整性检查可以独立限制写访问。图形界面的普通权限列表不足以解释所有拒绝原因。

## Task 03 — 验证 No Write Up

默认的 No Write Up（禁止向上写入）策略限制较低完整性主体对较高完整性对象的写访问。它不是全面禁止读取较高完整性对象。

### 操作

在 alice 的 Medium 命令提示符执行：

```cmd
type C:\Lab\High.txt
echo medium-test>>C:\Lab\Medium.txt
echo medium-test>>C:\Lab\High.txt
```

`type` 读取文本；`echo` 输出文本；`>>` 追加到文件。所有操作仅针对实验文件。

在预置 Low 实验进程中重复读取与追加 Medium.txt 的操作。观察器应显示请求的访问类型、主体和对象完整性级别、强制策略以及最终结果。

### 预期观察

| 主体 | 对象 | 读取 | 写入 |
|---|---|---|---|
| Medium | Medium | 允许 | 允许 |
| Medium | High | 允许 | 拒绝 |
| Low | Medium | 允许 | 拒绝 |

以上结果以实验 DACL 已授权、仅配置 No Write Up 且无其他限制为前提。读取允许不是 MIC 的普遍保证；No Read Up 等策略可进一步限制访问。

问题：为什么修改 DACL 为完全控制仍不能解决本实验的向上写入拒绝？

教师答案：DACL 授权不能取消独立的强制完整性限制。

## Task 04 — 管理员批准模式与双令牌

启用管理员批准模式时，符合条件的管理员交互式登录通常建立完整管理员令牌和筛选后的令牌。桌面及普通启动的程序使用筛选令牌。筛选过程会调整管理员组属性并移除部分特权，而不是简单地把所有特权禁用。

### 操作

注销 alice，使用 admin01 登录。打开普通命令提示符并执行：

```cmd
whoami /user
whoami /groups
whoami /priv
```

`/priv` 显示令牌中存在的特权及状态。记录 Administrators 组属性、完整性级别和特权列表。使用观察器查看 TokenElevationType、关联令牌引用及 AuthenticationId；这些不是 whoami 原生输出字段。

在开始菜单搜索“命令提示符”，右键选择“以管理员身份运行”，在实验同意提示中确认。重复三个命令。

### 对照

普通进程通常为 Medium、TokenElevationTypeLimited，Administrators SID 为仅用于拒绝；提升进程通常为 High、TokenElevationTypeFull，Administrators SID 可用于允许访问。具体特权集合由有效策略决定。两者用户 SID 相同。

问题：普通进程中的 Administrators SID 是否能满足允许 Administrators 写入的 ACE？

教师答案：仅用于拒绝的 SID 不用于匹配允许 ACE，但仍参与拒绝 ACE 检查。

## Task 05 — 提升请求与进程创建

UAC 提升不是把正在运行的普通命令提示符直接改成管理员进程，而是通过提升流程创建使用适当令牌的新进程。

### 操作

在 admin01 普通 PowerShell 中执行：

```powershell
Start-Process cmd.exe -Verb RunAs
```

- `Start-Process`：启动新进程。
- `cmd.exe`：本实验启动的程序。
- `-Verb RunAs`：请求以管理员身份运行的 Shell 动词。

第一次取消提示，第二次确认。比较原进程和新进程的 PID、用户 SID、完整性级别及令牌引用。原进程再次执行 `whoami /groups`。

### 观察与练习

取消后不应出现成功提升的新命令提示符。确认后原进程仍为 Medium，新进程使用完整令牌。关闭新进程不会使原进程发生令牌切换。

问题：提升后的进程是否必须属于 SYSTEM？

教师答案：不需要，本实验仍属于 admin01。

## Task 06 — 标准用户与管理员的提升差异

管理员批准模式下的管理员通常面对同意提示；标准用户在允许提升的策略下通常需要提供管理员凭据。实际提示方式取决于有效策略。

### 操作

注销 admin01，以 alice 登录。通过图形界面请求以管理员身份运行命令提示符。先取消，再使用实验提供的 admin01 凭据完成授权。不要使用真实账户或密码。

在原窗口和新窗口分别执行 `whoami /user` 与 `whoami /groups`。

### 观察

原窗口仍属于 alice；使用 admin01 凭据启动的新窗口属于 admin01。这与 admin01 自己批准提升时保持相同用户 SID 的情况不同。若策略设置为自动拒绝标准用户提升请求，则不出现可完成的凭据授权流程。

问题：alice 的所有进程是否因此成为管理员？

教师答案：不会。新进程的安全上下文不改变 alice 原有进程的令牌。

## Task 07 — UAC 安全策略

打开“本地安全策略” → 本地策略 → 安全选项。认识以下设置：以管理员批准模式运行所有管理员、管理员批准模式中管理员的提升提示行为、标准用户的提升提示行为、提升时切换到安全桌面。

### 操作

```cmd
secpol.msc
```

在 WinLab 教学策略编辑器中，将标准用户提升行为从提示凭据改为自动拒绝，再重复 Task 06 的请求。恢复原策略后验证请求恢复。观察安全桌面选项对应的教学提示状态；不把浏览器弹窗描述为真正的 Windows 安全桌面。

### 练习

为什么改变提示方式不能代替 DACL 或最小权限配置？

教师答案：UAC 控制提升流程，资源授权仍由访问检查决定。UAC 不是同一管理员账户的严格安全边界，也不是所有提权风险的通用防护。

## Task 08 — 综合访问检查与审核

分别使用 alice、admin01 普通进程和 admin01 提升进程尝试读取、写入实验文件。先预测，再操作，最后解释结果。

| 场景 | 预期 |
|---|---|
| alice Medium 写 Medium.txt | 允许 |
| admin01 Medium 写 High.txt | 拒绝：MIC |
| admin01 High 写 High.txt | 允许 |
| admin01 High 普通读取 Private.txt | 拒绝：DACL |

最后一项不使用备份语义或所有权修改。管理员身份及 High 标签不自动授予所有文件的普通读取权限。

打开“事件查看器” → Windows 日志 → 安全。预置启用进程创建审核。

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688} -MaxEvents 20
```

- `-FilterHashtable`：按日志名称和事件 ID 筛选。
- `-MaxEvents`：限制返回事件数量。

查看 4688 中可用的进程名称、创建者信息、令牌提升类型与强制标签字段。字段依赖事件版本；读取安全日志需要相应权限。事件应由实际创建行为产生，不把每次 UAC 提示都等同于一条固定事件。

### 结课问题

1. High 完整性是否等于管理员账户？否，完整性标签和账户身份独立。
2. UAC 提升是否修改原进程？本实验中不会，而是创建新进程。
3. 为什么 High 进程仍可能被拒绝读取？DACL 等其他安全条件仍有效。
4. 如何区分 MIC 与 DACL 拒绝？结合有效令牌、对象标签、访问掩码和访问检查结果，而不是仅凭“拒绝访问”文字。

## WinLab 实现约定

- 复用现有账户、登录会话、访问令牌与安全描述符模型。
- 令牌记录 userSid、groupAttributes、privileges、integritySid、elevationType、linkedTokenId；关联令牌不能由普通用户任意指定。
- 对象记录 DACL 与强制标签 ACE，分别处理强制策略与自主访问检查；本实验普通文件操作不引入特权绕过。
- 提升请求具有请求者、目标程序、策略、授权结果与新进程引用；取消或拒绝不产生成功提升进程。
- 标准用户凭据授权走独立认证流程；禁止直接修改原进程身份。
- 教学观察器展示真实模拟状态和检查原因；原生命令只输出对应 Windows 命令应有的字段。
- 策略变更按各项策略的实际生效条件处理，不统一假设立即生效。管理员批准模式切换涉及重新登录或重启的行为应另行建模。
- 审核事件由进程创建等实际行为触发，尊重审核开关与日志访问权限。

## E2E 验收标准

1. alice 普通进程为 Medium。
2. Low 实验进程与 alice 用户 SID 相同。
3. 对象标签与 DACL 独立保存。
4. Medium 可读取预置 High 文件。
5. Medium 不可追加 High 文件，内容保持不变。
6. Low 不可追加 Medium 文件。
7. Medium 可追加已授权 Medium 文件。
8. admin01 普通令牌管理员 SID 为仅用于拒绝。
9. 普通令牌与完整令牌的特权集合可区别。
10. admin01 同意提升后新进程为 High，用户 SID 不变。
11. 原进程令牌不变。
12. 取消提升不创建目标进程。
13. alice 提供有效实验管理员凭据后，新进程属于 admin01。
14. 错误凭据不创建成功提升进程。
15. 自动拒绝策略阻止标准用户提升。
16. High 普通读取未授权 Private 文件仍被拒绝。
17. 开启进程创建审核时生成与真实模拟 PID、令牌状态对应的 4688 事件。
18. 重置快照恢复文件内容、策略及实验会话状态。

## 实现边界

本教案是目标行为设计，未核对当前仓库，也未执行真实 Windows 或 WinLab E2E 验证。不要求实现真实内核、AppInfo RPC、安全桌面隔离或 UAC 虚拟化；后者应在后续兼容性专题单独介绍，不能用固定输出假装实现。

下一节：Lab 58 — Windows 服务与服务安全模型。
