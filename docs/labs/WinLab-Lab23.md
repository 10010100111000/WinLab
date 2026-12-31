# Lab 23：Windows 登录会话（Logon Session）

> 模块四：Windows 身份验证 | 建议时间：120–150 分钟 | 前置：Lab 13、20–22
> 验收说明：各 task 以实际操作证据（查询、访问结果、事件、状态改变）验收；文中练习/思考及完成条件中的解释部分为自查，不提交报告、不计验收。

## 实验环境

WS01：Windows 11 Pro，工作组，64 位 Windows PowerShell 5.1。桌面主体 labadmin 为本地管理员，alice、bob 为普通用户，均具有实验所需的交互登录权利，凭据见实验凭据面板。所有账户、文件及凭据均为隔离实验专用。实验预置已开启 Logon 成功与失败审计、Logoff 成功审计；保留 labadmin 管理员恢复窗口，不要注销它。以下输出均为教学示例，实际 PID、SID、LUID、时间和事件数量以环境为准。

本课使用的 Token Inspector（`token-inspector`）、Session Inspector（`session-inspector`）是 WinLab 提供的只读教学观察器，不是 Windows 自带命令。原生工具能够观察的内容优先使用原生工具；观察器用于展示原生工具不方便直接显示的字段。教学文件位于 `C:\WinLab-Session\`：`UserScope.txt` 向 alice 用户 SID 授予读取，`LogonScope.txt` 在 alice 首次登录后仅向该次登录的 Logon SID 授予读取。

## Task 1：同一个用户可以登录多少次？

先从 labadmin 的 PowerShell 建立 alice 的原始登录，再从该窗口启动两个普通子窗口。它们都是 alice，但这是否意味着 Windows 又验证了多次密码？

```powershell
runas /user:WS01\alice "cmd.exe /d /k title SessionAlice"
```

在 SessionAlice 窗口执行：

```cmd
whoami /user
whoami /logonid
```

在该窗口再执行 `start cmd.exe /d /k title SessionChildA` 与 `start cmd.exe /d /k title SessionChildB`，在子窗口重复执行。`/user` 显示当前安全主体的名称和 SID；`/logonid` 显示当前登录 SID，而不是终端服务会话编号，也不是直接以十六进制显示的 AuthenticationId。

示例：两个窗口均显示用户 SID `S-1-5-21-111111111-222222222-333333333-1105`，登录 SID 均为 `S-1-5-5-0-42001`。

`start` 是 CMD 内置命令，用于启动程序；这里不提供备用凭据。比较子窗口的两个 SID。普通子进程通常沿用父进程的登录安全上下文，并不因为出现新 PID 就建立新的身份验证会话。

接下来执行：

```cmd
runas /user:WS01\alice "cmd.exe /d /k title SessionAliceIndependent"
```

`/user` 指定目标账户；`cmd.exe` 是成功后启动的程序。按提示输入实验密码，不要将密码写进命令。需要 Secondary Logon 服务及适用登录权利。即使调用者已经是 Alice，这仍是一次独立的凭据登录请求。

在新窗口重复查询。预期用户 SID 相同，而登录 SID 不同。若启动失败，检查账户状态、登录权利和服务状态，不要将失败当成新的成功会话。

**练习（自查，不计验收）：**记录原始窗口、两个子窗口和独立窗口的用户 SID、登录 SID、PID。哪些窗口属于同一次登录？为什么不能用用户名或窗口数量回答这个问题？

## Task 2：认识 LUID 与 AuthenticationId

LSA 为登录会话分配本地唯一标识符（Locally Unique Identifier，LUID）。它是 64 位值，在本机当前系统启动期间具有唯一性；不是跨计算机或跨重启的全局身份标识。

访问令牌的 `TOKEN_STATISTICS` 包含以下字段：

| 字段 | 含义 |
|---|---|
| TokenId | 标识令牌实例的 LUID |
| AuthenticationId | 标识令牌关联的登录会话 |
| ModifiedId | 用于反映令牌修改状态的 LUID |
| TokenType | Primary 或 Impersonation |
| ImpersonationLevel | 模拟令牌的模拟级别 |
| GroupCount / PrivilegeCount | 令牌中的组和特权数量 |

在 labadmin 窗口执行 `session-inspector`，对照 Task 1 各进程的这些字段；也可执行 `token-inspector` 查看桌面令牌。示例：

| 进程 | User SID 末尾 | AuthenticationId | TokenId |
|---|---|---|---|
| cmd A | 1105 | 0xA411 | 0xB001 |
| cmd B | 1105 | 0xA411 | 0xB002 |
| runas cmd | 1105 | 0xA530 | 0xB003 |

这里的 TokenId 仅为示例；不同进程也可能引用同一个令牌对象，不能假定每个进程必有不同 TokenId。

原生 API 对应关系：`OpenProcessToken` 打开进程令牌；`GetTokenInformation(TokenStatistics)` 查询统计字段；查询通常需要 `TOKEN_QUERY`。`LsaGetLogonSessionData` 根据登录 LUID 查询适用会话信息，调用者需要满足相应访问条件。

**练习（自查，不计验收）：**如果两个令牌的 TokenId 不同而 AuthenticationId 相同，能否证明它们权限完全相同？不能。组属性、特权状态、限制 SID 等仍需分别检查。

## Task 3：Logon SID 与登录会话的访问控制

执行：

```cmd
whoami /groups
whoami /logonid
```

`/groups` 显示令牌中的组 SID 和属性，但真实 Windows 的 `whoami /groups`（及 `/all` 的 GROUP INFORMATION）会过滤掉登录 SID 组，不显示 `LogonSessionId` 行；登录 SID 要用 `whoami /logonid` 单独看。交互登录令牌内部通常包含形如 `S-1-5-5-X-Y` 的登录 SID，其组属性带有 `SE_GROUP_LOGON_ID`。它可用于将对象访问授权给特定登录上下文，而不是授权给该用户的所有登录。

执行 `session-inspector` 查看 Task 1 的原始登录和独立 runas 登录。比较 User SID、Logon SID、AuthenticationId。登录 SID 与登录 LUID 有关联，但不要把字符串形式的 SID 当成通用的 LUID 查询接口；某些登录上下文也不一定具备同样的登录 SID 表现。

### 对照实验

教学文件 `C:\WinLab-Session\UserScope.txt` 的 DACL 向 alice 用户 SID 授予读取；`LogonScope.txt` 仅向 alice 原始登录的 Logon SID 授予读取。管理员保留维护权限，其他授权不影响本实验。原始登录的窗口或其子窗口必须还活着；若已全部关闭，重新 `runas` alice 后 LogonScope 会重新绑定新登录，按新原始窗口重做 Task 1 的子窗口与独立窗口即可恢复，不需要重置实验。

分别从两个 alice 登录上下文执行 `type C:\WinLab-Session\UserScope.txt` 与 `type C:\WinLab-Session\LogonScope.txt`。预期 UserScope 两者均可读，LogonScope 仅原始登录可读。检查访问失败原因是 SID 匹配，而不是密码错误或账户被禁用。

真实 Windows 的窗口站、桌面等对象可以使用登录 SID 隔离交互上下文。本实验不要求修改系统桌面对象的权限。

## Task 4：枚举登录会话

以提升后的管理员 PowerShell 执行：

```powershell
Get-CimInstance -ClassName Win32_LogonSession |
    Select-Object LogonId, LogonType, StartTime, AuthenticationPackage
```

- `-ClassName`：指定 CIM 类。
- `Win32_LogonSession`：表示系统报告的登录会话。
- `Select-Object`：选择需要观察的属性，不会修改系统。

示例：

```text
LogonId LogonType StartTime            AuthenticationPackage
------- --------- ---------            ---------------------
42001   2         2026-12-31 09:00:00  Negotiate
42288   2         2026-12-31 09:04:00  Negotiate
```

CIM 的 LogonId 通常以十进制字符串表示，安全事件中的 TargetLogonId 通常为十六进制。转换后才能比较：

```powershell
$id = [uint64]42001
'0x{0:X}' -f $id
```

`[uint64]` 将值转换为无符号 64 位整数；格式说明符 `X` 生成十六进制字符串。示例结果为 `0xA411`。

进一步查询账户关联：

```powershell
$s = Get-CimInstance -ClassName Win32_LogonSession -Filter "LogonId='42001'"
Get-CimAssociatedInstance -InputObject $s -Association Win32_LoggedOnUser
```

`-Filter` 使用 WQL 条件，实际操作应替换为当前观察到的 ID；`-InputObject` 指定源实例；`-Association` 限定关联类。关联结果可能受提供程序和权限影响，不能把缺失记录直接解释为账户不存在。

**练习（自查，不计验收）：**找出两个 Alice 登录，记录登录类型、开始时间、身份验证包。为什么仅枚举本地账户无法得到这些信息？

## Task 5：登录会话不是终端服务会话

打开「任务管理器 → 详细信息」，右键列标题，选择列，启用「会话 ID」；在「用户」页查看交互用户。界面名称可能随系统语言和版本略有差异。

```cmd
query user
query session
```

`query user` 显示适用的交互用户会话及状态；`query session` 显示远程桌面服务会话信息。它们不是 LSA 登录会话的完整枚举工具。

```powershell
Get-Process -Id $PID | Select-Object Id, ProcessName, SessionId
```

`$PID` 为当前 PowerShell 进程 ID；`-Id` 按 PID 选择进程。分别在原始 Alice PowerShell 和独立 runas 启动的 PowerShell 中执行。两个进程可能位于同一终端会话，却具有不同 AuthenticationId。

| 标识 | 对象 | 典型用途 |
|---|---|---|
| PID | 进程 | 定位正在运行的程序 |
| SessionId | 终端服务会话 | 桌面与交互环境隔离 |
| AuthenticationId | LSA 登录会话 | 关联身份验证上下文 |
| User SID | 安全主体 | 对象访问控制 |
| Logon SID | 特定登录相关主体 | 隔离登录上下文 |

服务通常在 Session 0 运行。Session 0 不等于某个固定的登录 LUID，也不意味着其中所有进程都是 SYSTEM。

本课单机完成，不要求 RDP；断开与注销的区别已在 Lab 22 的 loopback 远程桌面中观察。

## Task 6：关闭窗口、断开连接和注销

在管理员窗口打开 `session-inspector`，记录原始登录与独立登录的 AuthenticationId 及引用该登录上下文的进程和令牌。

关闭原始 SessionAlice 窗口，保留 SessionChildA、SessionChildB。检查子窗口是否仍然运行、是否仍持有相同 AuthenticationId，原始登录是否仍为 Active。

再关闭独立登录窗口 SessionAliceIndependent 的最后一个教学进程，刷新 Session Inspector。登录会话生命周期取决于相关令牌和安全组件持有的引用，不能假定最后一个可见窗口关闭就立即删除所有会话状态；本实验中最后引用释放后该上下文结束并产生 4634。

对比「断开连接」和「注销」：断开通常保留交互会话及其进程；注销会结束该交互会话中的用户环境和相关进程，但不等于撤销该账户在其他独立登录上下文中的所有令牌。

注意不要注销唯一管理员恢复会话。不要结束 LSASS 或其他系统进程来验证生命周期。

**练习（自查，不计验收）：**解释为什么管理员禁用 Alice 后，仍可能看到 Alice 的已有进程。账户状态、登录会话和令牌分别发生了什么变化？

## Task 7：用安全日志还原登录会话

先用 `runas /user:WS01\bob "cmd.exe /d /k title SessionBob"` 建立 bob 登录，在其窗口执行 `whoami /user`、`whoami /logonid` 后执行 `logoff`。再打开「事件查看器 → Windows 日志 → 安全」，筛选 4624、4634、4647。实验预置已启用成功登录及注销审计。

- 4624：成功登录。
- 4634：登录会话结束的审计事件。
- 4647：用户发起注销的审计事件。

4647 与 4634 并非每次都成对出现；关闭普通程序也不一定产生用户发起注销事件。

使用提升后的 PowerShell 查询最近 30 分钟：

```powershell
$events = Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4624,4634,4647
    StartTime = (Get-Date).AddMinutes(-30)
}
$events | ForEach-Object {
    $xml = [xml]$_.ToXml()
    $data = @{}
    foreach ($field in $xml.Event.EventData.Data) {
        $data[[string]$field.Name] = [string]$field.'#text'
    }
    [pscustomobject]@{
        Time = $_.TimeCreated
        EventId = $_.Id
        User = $data.TargetUserName
        LogonId = $data.TargetLogonId
        LogonType = $data.LogonType
        Computer = $_.MachineName
    }
} | Format-Table -AutoSize
```

- `-FilterHashtable`：按日志名称、事件编号及时间筛选，避免读取全部日志后再搜索。
- `ToXml()`：读取事件结构化数据，不依赖中文或英文显示文本。
- `Format-Table -AutoSize`：仅调整显示布局。

不同事件版本的字段可能不同，缺失字段应保留为空。4647 通常没有 LogonType 字段；不要自行补造。

示例：

```text
Time      EventId User  LogonId LogonType Computer
09:00:00  4624    Alice 0xa411  2         SERVER01
09:04:00  4624    Alice 0xa530  2         SERVER01
09:12:00  4634    Alice 0xa530  2         SERVER01
```

按计算机、系统启动周期、登录 ID 和时间关联记录。4624 的 SubjectLogonId 是发起相关操作的主体上下文，不应与 TargetLogonId 混用。4624 的 LinkedLogonId 若存在，可提供关联登录信息，但不是任意两个相同用户名会话的关联证明。

没有找到事件时，检查日志读取权限、审计策略、时间范围、日志保留情况和操作是否成功。日志缺失不证明操作没有发生。

## Task 8：登录会话与凭据缓存

回顾 Lab 22 的 `runas /netonly`。它创建 NewCredentials 登录上下文，本地身份仍与调用者一致，而适用的出站身份验证使用指定凭据。不要将其理解为本地账户切换。

在 labadmin 窗口启动：

```cmd
runas /netonly /user:WS01\alice "cmd.exe /d /k title SessionNetonly"
```

在新窗口执行 `whoami /user` 和 `whoami /logonid`，通过观察器比较 AuthenticationId。新窗口启动不证明远程密码正确；本课只观察上下文，不要求访问任何非实验资源。

在域环境中，Kerberos 票据缓存通常与登录会话关联。原生 `klist` 可显示当前适用登录上下文的票据：

```cmd
klist
```

工作组环境可能没有 Kerberos 票据，这是正常现象。票据的实际获取、续订与缓存管理留到 AD 身份验证模块。不要把没有票据解释为没有登录会话，也不要把登录会话等同于一份明文密码。

凭据材料是否存在、以何种形式保存，取决于登录类型、身份验证包和系统保护机制。观察器仅展示上下文类型和缓存元数据，不展示密码、哈希或密钥。

## Task 9：独立调查

此时保留两个来自 alice 原始登录的子进程，独立 alice 登录与 bob 登录均已结束，netonly 上下文仍在。不预先给出进程与会话的对应关系。执行 `session-inspector` 并结合 CIM 与安全事件完成调查。

学员需要提交：

1. 三个进程的 PID、SessionId、User SID、AuthenticationId 和可用的 Logon SID。
2. 哪些进程共享登录会话，依据是什么。
3. 对应的 4624 事件及其登录类型，说明十进制与十六进制 ID 的转换。
4. Bob 登录结束的证据；若日志不足，明确写出不能确定的结论。
5. 解释为何相同 User SID 不代表相同登录会话，也不代表相同令牌权限。

验收以实际模拟对象及事件关联为准，不以预设 PID 或固定文本作为答案。

## Task 10：恢复环境

关闭 alice 子窗口和 netonly 教学窗口，保留管理员恢复窗口。删除专用教学对象 `C:\WinLab-Session`，在提升窗口执行 `auditpol /set /subcategory:Logoff /success:disable` 恢复本课预置的注销审计；不清空安全日志。检查 alice、bob 的账户状态未被意外修改。

本课应建立的模型：账户描述安全主体；登录会话描述一次身份验证建立的安全上下文；令牌描述进程或线程实际使用的授权信息；终端会话描述交互环境。四者关联，但不能互相替代。

---

## 开发者附录（不展示给学员）

### 数据模型与实现边界

- 每台机器维护独立的启动标识与 LUID 分配器；同一启动周期内不得复用仍有意义的登录标识。64 位 ID 使用 BigInt 或无损字符串，避免 JavaScript Number 精度问题。
- LogonSession 包含 AuthenticationId、账户 SID、登录类型、身份验证包、开始时间、生命周期状态、出站凭据上下文引用；凭据仅使用隔离实验内部表示。
- Token 对象包含独立 TokenId、AuthenticationId、User SID、组及属性、特权、类型、模拟级别、终端 SessionId。允许多个进程引用同一令牌；复制令牌不自动建立新的登录会话。
- TerminalSession 独立管理连接、断开、注销和桌面；不能使用 AuthenticationId 作为终端会话编号。
- 登录 SID 由实际登录上下文生成，按组属性参与授权；不应无条件给所有令牌添加交互登录 SID。
- 会话生命周期由令牌及相关安全上下文引用管理。进程退出释放引用；不能按窗口数量直接删除会话。
- CIM、whoami、任务管理器、query、事件查看器和观察器均从统一模型读取，不维护互相独立的预设输出。
- 审计事件由登录、注销等实际模拟状态变化触发，受审计策略控制。保留事件原始字段与时间，缺失字段不伪造。
- 教学观察器为只读界面；明确标识模拟能力与原生 Windows 工具的差别。RDP 和 Kerberos 未实现时标记对应实验待支持，不返回虚假成功结果。

### 验收条件

| 编号 | 操作 | 验收结果 |
|---|---|---|
| 1 | 普通子进程启动 | AuthenticationId 沿用适用父上下文 |
| 2 | 同账户独立 runas 成功 | User SID 相同，AuthenticationId 不同 |
| 3 | 错误凭据 runas | 不建立成功登录会话或目标进程 |
| 4 | 复制令牌 | 不因此新增登录会话 |
| 5 | 修改令牌特权状态 | 不改变其 AuthenticationId |
| 6 | 用户 SID 授权对象 | 两个适用 Alice 登录均可读 |
| 7 | 原始 Logon SID 授权对象 | 独立 Alice 登录被拒绝 |
| 8 | CIM 查询 | 与统一会话模型一致 |
| 9 | 十进制与十六进制转换 | 保留完整 64 位值 |
| 10 | 同终端会话内独立登录 | SessionId 可相同而 AuthenticationId 不同 |
| 11 | 关闭父窗口但子进程存活 | 相关登录上下文仍有效 |
| 12 | 释放最后相关引用 | 按生命周期规则结束会话 |
| 13 | RDP 断开（如支持） | 不自动注销用户环境 |
| 14 | RDP 注销（如支持） | 不撤销其他独立登录的令牌 |
| 15 | netonly 登录 | 本地 User SID 不变，独立出站上下文 |
| 16 | 关闭成功登录审计 | 登录行为不因审计关闭而改变 |
| 17 | 查询事件 XML | ID、主体、时间与真实模拟操作一致 |
| 18 | 禁用账户 | 不自动删除已有令牌，新的适用登录被拒绝 |
| 19 | 重启机器 | 新启动周期与旧日志可区分 |
| 20 | 独立调查 | 按动态对象关系判分，不匹配固定示例值 |

### 验证状态

本教案为教学设计，未执行 Windows 实机实验或 WinLab E2E，未修改仓库。重点待核：runas 的具体登录 SID 表现、令牌引用释放时机、CIM 关联结果、RDP 重连与注销事件组合，以及不同审计策略下的事件字段。实现时以实际系统行为修订示例，不为满足教案而伪造行为。
