# Lab 33：Windows 登录审计

预计用时：120–150 分钟。前置课程：Lab 20–24、26、29、31–32。

## 实验环境

SERVER01（192.168.50.10）运行 Windows Server 2025 桌面体验，WS01（192.168.50.20）为客户端，两台均处于工作组。使用 Windows PowerShell 5.1。SERVER01 预置 LabAdmin 管理员、Alice 和 Bob 普通本地账户，以及 Alice 可读取的 Reports 共享。Alice 获准远程桌面登录。密码由实验面板提供，不写入日志查询命令。管理员能够读取 Security 日志；普通用户不默认具有该权限。实验仅在隔离教学环境进行。

预置高级审核策略：登录成功及失败、注销成功、特殊登录成功、凭据验证成功及失败；需要重连实验时启用其他登录/注销事件。保留足够日志容量。所有输出均为教学示例，实际时间、SID、PID、Logon ID 和事件数量以现场为准。

## Task 1：从一次真实登录开始

在 SERVER01 使用 Alice 登录桌面，打开命令提示符：

```cmd
hostname
whoami
whoami /user
whoami /logonid
```

`hostname` 确认命令执行位置；`whoami` 显示当前身份；`/user` 显示用户 SID；`/logonid` 显示登录 SID，而不是安全事件中的十六进制 Logon ID。登录 SID 形如 S-1-5-5-X-Y，不要将它直接与事件中的字符串比较。

切换到管理员会话，按 Win+R 输入 `eventvwr.msc`，展开「Windows 日志 → 安全」，右侧选择「筛选当前日志」，在事件 ID 中输入 4624。找到 Alice 刚才登录的记录，打开「详细信息 → XML 视图」。

观察 TargetUserName、TargetDomainName、TargetUserSid、TargetLogonId、LogonType 和 AuthenticationPackageName。Target 是新登录身份；Subject 是报告或发起该登录的安全上下文，可能为 SYSTEM 或空值，不一定是 Alice。

示例：TargetUserName=Alice，TargetDomainName=SERVER01，TargetLogonId=0x52a91，LogonType=2。这里的 2 表示交互登录，而非管理员权限。

**练习：** 写出计算机、目标账户、登录类型、登录 ID 和记录时间。说明为什么不能只看事件标题判断是谁登录。

## Task 2：建立可复用的结构化查询

在 SERVER01 管理员 PowerShell 中执行：

```powershell
$since = (Get-Date).AddMinutes(-30)
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    ProviderName = 'Microsoft-Windows-Security-Auditing'
    Id = 4624,4625
    StartTime = $since
} -MaxEvents 30 | Select-Object TimeCreated,Id,RecordId,MachineName
```

参数：

- `-FilterHashtable`：在事件查询阶段应用条件，而非先读取全部日志。
- `LogName`：日志通道；`ProviderName`：事件提供程序。
- `Id`：可指定多个事件 ID。
- `StartTime`：限定起始时间，避免把旧登录混入本次实验。
- `-MaxEvents`：限制返回数量，不表示系统只记录了这些事件。

事件的 Message 是面向人的格式化文本，可能随系统语言变化。使用 XML 中的命名字段更适合自动分析：

```powershell
function Convert-LogonEvent($Event) {
    [xml]$xml = $Event.ToXml()
    $fields = @{}
    foreach ($node in $xml.Event.EventData.Data) {
        $fields[$node.GetAttribute('Name')] = $node.InnerText
    }
    [pscustomobject]@{
        Time = $Event.TimeCreated
        Computer = $Event.MachineName
        EventId = $Event.Id
        RecordId = $Event.RecordId
        User = $fields['TargetUserName']
        Domain = $fields['TargetDomainName']
        LogonId = $fields['TargetLogonId']
        Type = $fields['LogonType']
        Package = $fields['AuthenticationPackageName']
        IP = $fields['IpAddress']
        Status = $fields['Status']
        SubStatus = $fields['SubStatus']
    }
}
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625;StartTime=$since} |
    ForEach-Object { Convert-LogonEvent $_ } |
    Format-Table -AutoSize
```

此函数只针对 4624/4625 的常用字段，不是通用事件解析器。其他事件可能使用 SubjectLogonId 或不同字段名；字段缺失应保留为空，不应伪造为零。IP 为 `-` 或空值并不等于本地登录。

**练习：** 找出 Alice 的记录并与图形界面核对 RecordId。解释为什么 RecordId 不能代替 Logon ID。

## Task 3：调查失败登录

在 SERVER01 的普通会话执行：

```cmd
runas /user:SERVER01\Alice cmd.exe
```

输入一次错误密码，再用正确密码重试。不要连续猜测密码；实验账户可能受锁定策略限制。`/user` 指定目标身份，`cmd.exe` 是成功后启动的程序。runas 不是 UAC 提权命令。

查询最近的 4625，查看 TargetUserName、LogonType、Status、SubStatus、FailureReason、ProcessName、IpAddress。Status 与 SubStatus 是 NTSTATUS 值，不能把它们当作 Win32 错误码。

| 常见值 | 含义 |
|---|---|
| 0xC000006D | 登录失败，具体原因可能在 SubStatus |
| 0xC0000064 | 指定用户不存在 |
| 0xC000006A | 密码错误 |
| 0xC0000072 | 账户已禁用 |
| 0xC0000234 | 账户已锁定 |
| 0xC000015B | 未授予请求的登录类型所需权利 |

这些值可能出现在 Status 或 SubStatus 中，具体组合由认证路径决定；部分路径不会提供详细原因。不要要求所有错误密码事件都具有完全相同的字段。

教师另预置一条禁用账户的失败记录，让学生与错误密码对比，不要求反复尝试或触发真实锁定。

**练习：** 区分失败原因、目标账户和发起进程。失败事件不能证明目标账户已经建立会话。

## Task 4：比较交互登录、网络登录和远程交互登录

先保留 Task 1 的 Type 2 记录。在 WS01 使用命令提示符访问实验共享：

```cmd
net use \\SERVER01\Reports /user:SERVER01\Alice *
dir \\SERVER01\Reports
```

`/user` 指定远端认证身份；`*` 提示输入密码，避免将密码直接放在命令行。若已存在使用其他凭据的 SMB 连接，先确认并仅断开本实验连接，不要删除所有网络映射。

在 SERVER01 查询 4624，观察 Type 3、来源地址及目标身份。网络登录不意味着 Alice 在服务器上获得了交互桌面。随后在 WS01 打开「远程桌面连接」(`mstsc.exe`)，连接 SERVER01 并以 Alice 登录；在 SERVER01 查找 Type 10。NLA 等机制可能产生额外事件，不能要求一次连接只生成一条 4624。

| 类型 | 典型场景 |
|---|---|
| 2 | 本地交互登录 |
| 3 | 网络访问，例如 SMB |
| 4 | 批处理登录 |
| 5 | 服务登录 |
| 7 | 解锁 |
| 8 | NetworkCleartext，认证包接收明文凭据，不代表网络明文传输 |
| 9 | NewCredentials，例如 runas /netonly |
| 10 | 远程交互登录，例如 RDP |
| 11 | 缓存交互登录 |

**练习：** 对比三种实际记录的 Computer、TargetUserName、LogonType、IP。为什么 SMB 的安全登录事件通常在服务器而非客户端？为什么不能仅凭 Type 3 判断协议一定是 SMB？

## Task 5：关联登录、特殊登录和注销

使用 LabAdmin 新建一个管理员登录会话，查找 4624 和 4672。4672 表示新登录获得了事件定义范围内的敏感特权，不等于某项特权已被使用，也不等于 UAC 已提升某个进程。

在事件查看器中记录 4624 的 TargetLogonId；4672 使用 SubjectLogonId。使用同一台计算机、同一启动周期、合理时间范围和对应字段关联：

```powershell
$lid = '0x52a91' # 替换为实际观察到的值
$xpath = "*[System[(EventID=4624 or EventID=4672 or EventID=4634 or EventID=4647)] and EventData[(Data[@Name='TargetLogonId']='$lid' or Data[@Name='SubjectLogonId']='$lid')]]"
Get-WinEvent -LogName Security -FilterXPath $xpath |
    Sort-Object TimeCreated,RecordId |
    Select-Object TimeCreated,Id,RecordId
```

`-FilterXPath` 使用 Windows 事件日志支持的 XPath 子集；`Sort-Object` 将结果按时间排列。不要跨机器或重启周期仅凭相同 Logon ID 关联事件。

随后让 Alice 正常注销远程桌面，观察 4647（用户发起注销）和 4634（登录会话结束）。并非每个会话结束都有 4647，也不能要求所有会话立即产生 4634。断开 RDP 不等于注销，可结合 4778/4779 和终端服务日志确认。

**练习：** 绘制一次登录到注销的时间线，标注哪些事件属于同一登录 ID，哪些只是时间接近。

## Task 6：显式凭据与 4648

在普通会话中使用 `runas /user:SERVER01\Alice cmd.exe`，正确输入实验密码。在管理员会话查询 4648。该事件表示尝试使用显式指定的凭据，不代表凭据一定正确或目标访问已经成功。

查看 SubjectUserName、SubjectLogonId、TargetUserName、TargetDomainName、TargetServerName、ProcessName 和 ProcessId。Subject 是使用凭据的原有安全上下文，Target 是指定的凭据身份。目标服务器字段可能是 localhost 或其他值，取决于调用路径。

再执行以下对照：

```cmd
runas /netonly /user:SERVER01\Alice cmd.exe
```

在新窗口执行 `whoami`，观察本地身份没有因此切换为 Alice。`/netonly` 使用指定凭据进行适用的远程认证，本地令牌仍基于调用者身份；启动成功并不证明远端密码已验证。检查 Type 9 和可能产生的 4648，随后仅访问实验 Reports 共享以观察服务器端结果。

**练习：** 分别记录发起账户、指定凭据账户、本地进程身份和远端认证结果。解释为什么四者不能混为一谈。

## Task 7：认证包与凭据验证事件

在工作组实验中，使用本地账户访问 SERVER01。查看 4624 的 AuthenticationPackageName、LogonProcessName 和 LmPackageName（若有值）。Negotiate 是协商机制，不应仅凭它断言最终使用 Kerberos；NTLM 子包字段也可能为空。

在负责验证本地账户凭据的 SERVER01 查询 4776：

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4776;StartTime=$since} |
    Select-Object TimeCreated,Id,RecordId,Message
```

4776 记录 NTLM 凭据验证，查看 PackageName、TargetUserName、Workstation、Status。Workstation 是来源工作站字段，不等同于可靠的来源 IP，也不直接指出最终访问的资源服务器。

对照失败：在 WS01 先断开 Task 4 以 Alice 建立的连接，再用 Bob 的错误密码尝试一次，最后以 Alice 重新连接（Task 9、10 还要用）。同一客户端登录上下文已持有 Alice 到 SERVER01 的 SMB 会话时，再以 Bob 连接会被客户端以 1219 拒绝、根本不到达服务器，SERVER01 不会产生 Bob 的 4776/4625：

```cmd
net use \\SERVER01\Reports /delete
net use \\SERVER01\Reports /user:SERVER01\Bob *
net use \\SERVER01\Reports /user:SERVER01\Alice *
```

随后在 SERVER01 应能查到 Bob 的 4776 失败（Status 为 `0xC000006A`）与 Type 3 的 4625。

在域环境中，域账户的 NTLM 凭据验证通常由域控制器记录；目标服务器则记录自己的登录事件。Kerberos 的 4768、4769、4771 留到 AD 身份验证模块，本课不伪造域控制器日志。

**练习：** 比较 4776 与 4624/4625，指出哪个描述凭据验证，哪个描述目标系统登录结果。凭据验证成功后仍可能因登录权利而被拒绝。

## Task 8：使用 wevtutil 和 XPath 检索

在管理员命令提示符执行：

```cmd
wevtutil qe Security /q:"*[System[(EventID=4624 or EventID=4625)]]" /rd:true /c:10 /f:text
```

- `qe`：query-events，查询事件。
- `Security`：目标日志通道。
- `/q`：XPath 查询条件。
- `/rd:true`：逆序读取，优先返回较新的记录。
- `/c:10`：最多返回十条。
- `/f:text`：文本格式；`/f:xml` 返回 XML。

在 PowerShell 中使用结构化条件检索 Alice 的成功登录：

```powershell
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4624] and EventData[Data[@Name='TargetUserName']='Alice']]" -MaxEvents 10
```

比较使用 `Select-String Alice` 搜索格式化消息与 XPath 精确匹配目标字段的区别。文本搜索可能匹配 Subject 或其他字段，也会受到语言和格式影响。没有匹配记录时，应检查时间范围、审核策略、日志保留情况和读取权限，而不是直接断定没有登录。

**练习：** 分别查询 Alice 成功登录、失败登录和 Type 3 成功登录；写出查询条件的含义。

## Task 9：独立调查——一次报表访问

教师预置一段由真实实验行为生成的事件序列：Bob 一次错误密码尝试、Alice 从 WS01 访问 Reports、LabAdmin 本地登录、Alice 远程桌面登录并断开。事件时间交错，另有正常后台服务登录。不给出事件 RecordId。

学生需要提交：

1. 失败登录目标账户及可确认的失败原因。
2. Alice 网络登录的目标计算机、来源地址、登录类型、登录 ID。
3. Alice 远程交互登录的证据，以及是否能证明会话已经注销。
4. LabAdmin 特殊登录事件与对应 4624 的关联依据。
5. 哪些记录只说明认证或登录成功，不能证明 Reports 中某个文件被读取。

最后一项需要回顾 Lab 27 和 32：共享访问可参考 5140/5145，具体文件操作需要适用的文件审核策略和 SACL，以及对应的对象访问证据。不要用 4624 代替文件访问证据。

验收不以事件数量或固定 RecordId 为准，而以字段、实际行为和证据关联为准。允许学生报告证据不足，并说明缺少什么。

## Task 10：恢复与结课

注销本实验远程会话；在 WS01 执行 `net use \\SERVER01\Reports /delete` 清理本实验连接；关闭 runas 创建的窗口。由管理员恢复实验前审核策略（如曾修改，使用 Lab 32 的备份），保留日志，不清空 Security 通道。不要删除其他用户的会话或网络连接。

结课问题：4624 是否证明密码正确？并非所有登录都使用密码。4625 是否证明攻击？不能，正常误操作也会产生。4672 是否证明提权？不能。4648 是否证明远端登录成功？不能。如何关联登录活动？使用正确事件字段、计算机、启动周期、时间和其他证据。

## 开发者附录（不展示给学员）

本课依据真实 Windows 语义设计，尚未进行 Windows 实机或 WinLab E2E 验证。无需先实现完整网络协议，但事件必须由统一身份验证、登录会话、访问令牌、网络会话及审核策略状态派生，不得为命令或任务硬编码成功日志。

### 模型要求

- 每台 Machine 独立 Security 通道和 RecordId 序列，事件保留真实生成时间、Provider、Version、EventData。Logon ID 为本机启动周期内的 LUID，采用无损整数或字符串；与 SID、终端 Session ID 分离。
- 4624/4625 使用实际登录请求和结果，保留 Subject 与 Target 区分；失败原因来自账户状态、认证结果和登录权利。不同认证路径允许字段缺失。
- 4672 依据新登录实际授予的敏感特权生成；4648 依据显式凭据请求生成；4776 由 NTLM 凭据验证方生成。不得保存明文密码。
- 4634 由登录会话生命周期产生，4647 由适用的用户注销行为产生；RDP 断开与注销分别建模。SMB 会话复用不强制每次文件读取产生新登录。
- GUI、Get-WinEvent、wevtutil 共用事件存储，支持命名字段 XPath、时间范围、事件 ID、Provider、排序、读取权限和 XML 输出。独立任务检查实际事件字段及关联关系，而非匹配预设文本。

### 验收条件

| 编号 | 验收行为 |
|---|---|
| 1 | 本地交互登录产生对应 Type 2 成功记录 |
| 2 | 失败认证不建立成功登录会话 |
| 3 | 错误密码与禁用账户的失败原因可区分 |
| 4 | 关闭失败审核后不生成对应 4625，认证结果不变 |
| 5 | SMB 网络登录在目标机器产生 Type 3 |
| 6 | SMB 会话复用不为每次文件读取伪造登录 |
| 7 | RDP 完整交互登录产生 Type 10 |
| 8 | RDP 断开不自动等同于注销 |
| 9 | 4672 与实际特权及登录 ID 关联 |
| 10 | 普通用户不因普通登录无条件获得 4672 |
| 11 | 显式凭据事件区分 Subject 和 Target |
| 12 | 4648 不被当作远端认证成功 |
| 13 | netonly 本地身份保持不变 |
| 14 | NTLM 凭据验证事件在验证方产生 |
| 15 | 不为工作组本地认证伪造 Kerberos 事件 |
| 16 | 事件查看器与命令查询返回同一记录 |
| 17 | XPath 精确匹配目标字段，不误匹配 Subject |
| 18 | 普通用户无授权时不能读取 Security 日志 |
| 19 | 跨机器相同 LUID 不被误关联 |
| 20 | 恢复实验状态后保留历史日志，不补造缺失事件 |

