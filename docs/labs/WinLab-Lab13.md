# Lab 13：Windows 访问令牌（Access Token）

**建议时间：120–150 分钟** · 前置课程：Lab 01、02、04、05、06

## 实验环境

WS01，Windows 11 Pro，64 位 Windows PowerShell 5.1。独立工作组环境，不依赖域控制器。alice 和 bob 为普通本地用户，labadmin 为启用管理员审批模式的本地管理员（不是内置 RID 500 账户）。以 labadmin 登录桌面，alice/bob 用 runas 打开独立窗口（新登录会话）；旧窗口的令牌不会因组成员变化而改变，这正是 Task 3 要观察的现象。实验使用专用目录 `C:\WinLab-Token`，不要在生产系统执行。所有输出均为说明字段含义的示例，SID、PID、LUID 和特权集合以实际环境为准。

本课的 Token Inspector 是待实现的教学观察工具，非 Windows 自带程序；其界面和数据要求见附录。基础命令可在真实 Windows 上独立完成。实验环境预置账户及密码，由平台提供，不在命令行传递密码。

## Task 1：Windows 如何知道你是谁？

登录 Alice，打开命令提示符。执行：

```cmd
whoami
whoami /user
whoami /groups
whoami /priv
```

- 不带参数：显示当前安全上下文的账户名称。
- `/user`：显示用户名称与 SID。
- `/groups`：显示令牌中的组 SID 及属性。
- `/priv`：显示令牌中存在的特权及状态。

假设 `/user` 显示 `ws01\alice`，SID 为 `S-1-5-21-111-222-333-1001`。这里的 SID 是安全主体的标识符，而不是密码，也不是令牌本身。访问令牌是 Windows 用来描述安全上下文的内核对象，包含用户 SID、组 SID、特权等信息。用户账户记录存储在 SAM 或目录服务中；访问令牌则是运行时对象。

试着修改当前 CMD 的环境变量：

```cmd
set "USERNAME=Bob"
echo %USERNAME%
whoami
```

第一条输出可以变成 Bob，第二条身份查询仍然是 Alice。原因是环境变量只是字符串，并不会修改访问令牌。关闭该窗口恢复实验环境。

**练习：** 记录当前用户 SID、一个组 SID 和一个特权名称。分别解释这三种信息用于什么目的。

## Task 2：阅读一个访问令牌

打开 PowerShell，执行：

```powershell
whoami /all
```

`/all` 汇总用户、组与特权信息，但不意味着输出了令牌对象的全部字段。下面是需要认识的结构：

| 字段 | 含义 |
|---|---|
| User | 用户 SID |
| Groups | 组 SID 及属性，包括登录 SID、完整性标签等特殊 SID |
| Privileges | 特权 LUID 与属性 |
| Owner | 创建对象时使用的默认所有者 SID |
| PrimaryGroup | 默认主要组，不能代替组成员列表 |
| DefaultDacl | 某些对象创建时使用的默认 DACL |
| TokenType | Primary 或 Impersonation |
| AuthenticationId | 关联登录会话的 LUID |
| TokenId | 令牌对象的标识 |
| SessionId | 终端服务会话编号 |
| IntegrityLevel | 完整性标签 |
| ElevationType | Default、Full 或 Limited |

在 PowerShell 中查看当前进程的安全上下文：

```powershell
$id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$id | Select-Object Name, User, Owner, AuthenticationType, ImpersonationLevel
$id.Groups | ForEach-Object { $_.Value }
```

`GetCurrent()` 获取当前 Windows 身份；如果线程正在模拟其他身份，其结果可能反映线程上下文。`Groups` 返回 SID 集合，但不会完整展示每个组的属性，因此仍需结合 `whoami /groups`。`AuthenticationType` 不是登录类型编号。完成后执行 `$id.Dispose()` 释放对象资源。

在 PowerShell 或 CMD 执行 `token-inspector` 打开 Token Inspector（WinLab 教学工具），选择当前进程，展开令牌字段。比较观察器与命令输出：哪些字段可以直接对应，哪些必须通过令牌查询接口取得？

## Task 3：组成员身份与令牌中的组不是同一回事

在 Alice 的窗口执行 `whoami /groups` 并保留窗口。由 labadmin 在提升后的 CMD 中执行：

```cmd
net localgroup WinLabReaders /add
net localgroup WinLabReaders Alice /add
net localgroup WinLabReaders
```

- `/add` 在第一条命令中创建组，在第二条中添加成员。
- 不带修改参数的第三条命令查询组成员。

回到 Alice 的旧窗口再次执行 `whoami /groups`。通常不会看到刚添加的组，因为已有令牌不是 SAM 的实时视图。

让 Alice 完整注销并重新登录，再查询。现在应出现 WinLabReaders。仅从旧 CMD 启动新的 CMD 通常仍继承原有安全上下文，不能代替重新登录。

### 验证访问结果

由 labadmin 在提升后的 PowerShell 中建立专用目录和文件：

```powershell
New-Item -ItemType Directory -Path C:\WinLab-Token -ErrorAction Stop
Set-Content C:\WinLab-Token\report.txt 'Training report'
icacls C:\WinLab-Token /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' 'WS01\WinLabReaders:(OI)(CI)RX'
icacls C:\WinLab-Token\report.txt
```

目录应为新建且没有其他显式授权。`/inheritance:r` 删除继承 ACE；`/grant:r` 替换指定主体的显式允许 ACE；`OI` 和 `CI` 分别表示对象和容器继承，`RX` 为读取和执行。若实际 ACL 不符合预期，先检查再继续，不要在其他目录套用命令。

Alice 重新登录后读取文件：

```cmd
type C:\WinLab-Token\report.txt
```

Bob 登录后执行相同命令，应被拒绝。随后由管理员移除 Alice 的组成员关系：

```cmd
net localgroup WinLabReaders Alice /delete
```

Alice 已有窗口通常仍能读取；完整注销并重新登录后应被拒绝。这里改变的是组成员记录，而不是已经创建的令牌。文件 DACL 始终没有变化。

**练习：** 用表格记录组成员记录、令牌是否包含组 SID、读取结果三列，覆盖添加前、重新登录后、移除后旧会话、再次登录四种状态。

## Task 4：组 SID 的属性决定如何参与访问检查

使用 labadmin 登录，分别打开普通 CMD 和通过右键「以管理员身份运行」打开的 CMD。两个窗口分别执行：

```cmd
whoami /user
whoami /groups
whoami /priv
```

找到 Administrators（SID `S-1-5-32-544`）。在启用管理员审批模式的预设环境中，普通窗口通常显示 `Group used for deny only`，提升窗口显示 Enabled group 等属性。

- Enabled：该 SID 可以参与允许和拒绝 ACE 的匹配。
- Deny only：该 SID 不用于允许 ACE，但仍可用于拒绝 ACE。
- Mandatory：组不能通过普通的组调整操作被禁用；不等于完整性级别。
- Enabled by default：描述默认启用属性，不等同于所有时刻都启用。

两个窗口的用户 SID 相同。尝试读取 Task 3 的报告：普通管理员窗口没有 WinLabReaders 授权，管理员组又是 deny-only，因此应被拒绝；提升窗口可以通过 Administrators 的允许 ACE 读取。

不要把 deny-only 理解成账户已退出管理员组。SAM 中的成员关系没有变化，变化的是令牌中的 SID 属性。UAC 的双令牌也不是简单地把一个布尔值从 false 改为 true。

**练习：** 指出哪个 ACE 在提升后提供了读取权限，并解释为什么普通窗口不能使用该 ACE。

## Task 5：特权存在与特权启用

在两个 labadmin 窗口分别查询 `whoami /priv`。选择实际存在的特权，例如 SeChangeNotifyPrivilege，记录其状态。再观察提升窗口中是否有处于 Disabled 状态的特权。

特权是系统授予安全主体的某类系统操作能力，不是文件 ACL 中的读取、写入权限。令牌中存在但未启用的特权，与令牌中完全不存在的特权是不同状态。某些系统操作需要调用者先启用相应特权；有些特权默认启用。具体行为由相关 API 和安全检查决定。

Token Inspector 提供一个仅针对自身实验令牌的特权调整演示（「特权调整演示」（Privilege adjust demo）按钮）：选择一个预置的、当前存在且可调整的特权，观察启用、禁用前后的属性。随后选择一个不存在的特权，观察调整失败或未全部分配的结果。不要通过演示执行特权对应的敏感系统操作。

在真实 Windows API 中，`AdjustTokenPrivileges` 不能向令牌添加原本不存在的特权。即使函数返回非零，也要检查 `GetLastError()` 是否为 `ERROR_NOT_ALL_ASSIGNED`。本课只观察属性；特权的分配策略和具体使用条件留到 Lab 14。

**练习：** 解释为什么 `whoami /priv` 中没有某个特权，不能通过简单的启用操作得到它。

## Task 6：主令牌与进程创建

在 Alice 的 PowerShell 中执行：

```powershell
$PID
Get-CimInstance Win32_Process -Filter "ProcessId=$PID" |
    Select-Object ProcessId, ParentProcessId, SessionId, Name
Start-Process cmd.exe
```

- `$PID` 是当前 PowerShell 的进程 ID。
- `-Filter` 将筛选条件交给 CIM 提供程序。
- `Start-Process` 启动新的进程；此处不请求提升，也不指定其他凭据。

在新 CMD 中执行 `whoami /all`。用户 SID、主要组属性及特权通常与父进程的安全上下文一致。使用教学观察器比较两个进程的 Primary Token、TokenId 和 AuthenticationId。不要预设 TokenId 必须相同或不同：具体令牌对象共享或复制行为应以查询结果为准。

每个进程具有主令牌。线程在没有模拟令牌时使用进程主令牌作为安全上下文。普通进程创建通常沿用调用进程的安全上下文；显式指定其他令牌或凭据的创建方式则不同。

由 Alice 使用以下命令启动 Bob 的窗口（输入平台提供的密码）：

```cmd
runas /user:WS01\Bob cmd.exe
```

在 Bob 的窗口执行 `whoami /user`，并比较 AuthenticationId。`runas` 在此用于使用另一账户的凭据启动程序，不是 UAC 同意提升。实验要求 Secondary Logon 服务可用。

**练习：** 画出 Alice 的 PowerShell、普通子 CMD 和 Bob 的 CMD，标注每个进程的用户 SID 与登录会话关系。不要仅根据父 PID 推断身份。

## Task 7：线程模拟为什么不等于整个进程切换用户

以下为 Token Inspector 提供的受控演示（「模拟演示」（Impersonation demo） 按钮），不是 Windows 自带 GUI。观察器以 alice 的令牌为进程主令牌，预置一个经过授权的 Bob 教学客户端，并在本地受控请求中建立可用于模拟的客户端上下文。

1. 选择工作线程 A，查看有效身份，初始为 Alice。
2. 让 Bob 客户端发起读取教学报告的请求，观察线程 A 在处理请求期间的模拟令牌。
3. 同时查看线程 B 和进程主令牌，两者仍为 Alice。
4. 请求结束后观察线程 A 恢复为 Alice。

在观察器中使用只读报告文件进行访问测试：预置 ACL 仅允许 Bob 读取，同时保留 SYSTEM 和管理员管理权限。线程 A 在模拟 Bob 且模拟级别允许本地访问时可以读取；恢复后 Alice 无权读取。线程 B 在整个过程中均不能读取。

模拟令牌的四种级别：

| 级别 | 含义 |
|---|---|
| Anonymous | 服务端不能取得客户端身份信息 |
| Identification | 可识别客户端并进行身份相关检查，但不能以其身份访问对象 |
| Impersonation | 可在本机以客户端安全上下文执行适当操作 |
| Delegation | 在协议、凭据和策略允许时支持跨计算机使用客户端上下文 |

不要把 Delegation 级别直接等同于已配置 Kerberos 委派，也不要认为任何线程都能任意模拟任何用户。模拟需要合法取得的上下文及满足系统授权条件。模拟的底层 API 和身份验证边界在 Lab 24 继续讲解。

**练习：** 说明为什么任务管理器仍显示进程属于 Alice，而一次文件读取却使用 Bob 的安全上下文。

## Task 8：登录会话、桌面会话与令牌标识

在 Alice 的两个普通窗口以及 Bob 的 runas 窗口分别执行：

```cmd
whoami /logonid
query session
```

`/logonid` 显示登录 SID，通常形式为 `S-1-5-5-X-Y`；它不是直接输出 AuthenticationId 字段。`query session` 显示终端服务会话信息，普通用户的查询范围可能受限。也可以在任务管理器「详细信息」中添加「会话 ID」列。

教学观察器同时展示 AuthenticationId、TokenId、SessionId 和登录 SID。记录以下区别：

- AuthenticationId：关联登录会话的 LUID；多个令牌可以关联同一个登录会话。
- TokenId：标识令牌对象，不是用户 SID。
- SessionId：终端服务会话编号；同一桌面会话中可以存在不同登录会话的进程。
- 登录 SID：用于标识登录会话的特殊 SID，可出现在令牌组中。

LUID 是本地唯一标识符，其唯一性范围不是整个网络或永久历史。不能将两台机器上的相同 LUID 直接视为同一个登录会话。

**练习：** 找到两个用户 SID 相同但进程 ID 不同的进程，以及两个 SessionId 相同但用户 SID 不同的进程（若当前环境支持 runas）。解释这两种现象。

## Task 9：默认 DACL 与对象访问检查

在观察器中查看 Alice 的 TokenOwner、TokenPrimaryGroup 和 TokenDefaultDacl。默认 DACL 是创建某些安全对象时可使用的默认授权来源，不是令牌能够访问的所有对象的 ACL 清单。

新建一个普通文件，查看其安全描述符：

```powershell
Set-Content "$env:TEMP\WinLab-token-demo.txt" 'demo'
Get-Acl "$env:TEMP\WinLab-token-demo.txt" | Format-List Owner,AccessToString,Sddl
```

`Get-Acl` 查询对象的安全描述符；`Format-List` 仅控制显示方式。比较文件的实际 DACL 与观察器中的 TokenDefaultDacl。文件可能从父目录继承 ACE，因此不能要求二者完全一致。

访问检查可以按以下简化模型理解：调用者提出具体访问请求，系统取得有效安全上下文，并结合对象类型、访问掩码、强制完整性规则、DACL、适用特权及其他约束判断是否允许。成功打开对象后，句柄通常记录已授予的访问权；后续修改 DACL 不应被简单理解为立即撤销所有已有句柄。

删除自己的测试文件：

```powershell
Remove-Item "$env:TEMP\WinLab-token-demo.txt"
```

**练习：** 解释为什么令牌中有某个组 SID，不意味着可以访问所有属于该组的文件；为什么对象的所有者也不必然拥有文件数据读取权限。

## Task 10：独立调查——三个窗口，三种安全上下文

使用前面三个窗口：alice 的 runas 窗口、labadmin 普通窗口、labadmin 提升窗口，不凭标题判断。学员不得仅凭窗口标题判断身份。分别调查用户 SID、Administrators SID 属性、完整性级别、特权状态和登录 SID；再使用观察器记录令牌类型及 AuthenticationId。对每个窗口尝试读取专用报告文件，不修改 ACL。

提交一份调查记录，至少包含：

| 字段 | 窗口 A | 窗口 B | 窗口 C |
|---|---|---|---|
| 用户 SID | | | |
| 管理员组属性 | | | |
| 完整性级别 | | | |
| 一个特权及状态 | | | |
| 登录 SID | | | |
| AuthenticationId | | | |
| 文件读取结果及原因 | | | |

最后回答：哪两个窗口可能属于同一个账户却具有不同权限？哪个证据能够排除仅凭 USERNAME 环境变量判断身份？为什么无法根据特权数量直接对三个窗口的所有访问能力排序？

实验结束后使用平台重置环境，避免残留教学组、文件和登录会话。

---

## 开发者附录（不进入学员正文）

### 状态模型

账户与组属于持久化 SAM；登录会话、令牌、进程、线程、句柄属于运行时对象。令牌应具有独立标识、用户 SID、组属性、特权属性、默认所有者/主要组/DACL、完整性、类型、模拟级别、AuthenticationId、SessionId、提升类型及关联令牌关系。组成员变化不得直接改写既有令牌。进程持有主令牌引用，线程可持有模拟令牌引用；线程结束或恢复时正确释放引用。登录会话与终端服务会话独立建模。

### 工具及行为要求

whoami、任务管理器、CIM、WindowsIdentity 和教学观察器应读取同一运行时模型。观察器是新增教学功能，不伪装成系统原生工具。观察器查询其他令牌需要适当权限，不能作为任意读取或模拟身份的后门。模拟演示使用预置合法客户端请求，限制在专用对象及线程，不提供任意令牌获取功能。特权调整仅允许教学令牌自身已有的可调整特权，并返回真实状态。文件访问检查必须使用实际有效令牌和对象 ACL，不能按任务编号返回预期文本。

### 验收条件

1. 修改 USERNAME 不改变 whoami 或访问结果。
2. 添加组成员后旧令牌不变，新登录令牌包含新组 SID。
3. 移除组成员后旧令牌仍保持原有组属性，新登录令牌不再包含该组。
4. 相同文件在不同令牌下得到不同读取结果，ACL 不因访问而改变。
5. Deny-only SID 不匹配允许 ACE，但可匹配拒绝 ACE；覆盖两种测试。
6. 提升前后用户 SID 一致，组属性和完整性级别符合预置策略。
7. 特权启用、禁用及不存在三种状态可区分，不能凭调整操作添加特权。
8. 普通子进程继承安全上下文；runas 创建对应账户上下文，不混淆 UAC。
9. 模拟仅影响目标线程，恢复后权限回到原上下文；Identification 不得被当作 Impersonation 使用。
10. AuthenticationId、TokenId、SessionId 与登录 SID 不混用；不同机器的 LUID 不做全局身份键。
11. 文件实际 DACL 与令牌默认 DACL 分开保存；继承来源可查询。
12. 独立调查使用随机窗口顺序，检查真实查询记录及访问结果；不得仅检查命令文本或固定 PID。

### 实现边界

本教案以真实 Windows 语义为目标，不声明当前 WinLab 已支持所有能力。观察器、线程模拟、令牌查询和特权调整均需后续实现并验证。实际 Windows 命令和预期输出尚未进行实机验收；发布前应在指定版本上复核账户策略、语言差异、ACL 继承及 runas 行为。
