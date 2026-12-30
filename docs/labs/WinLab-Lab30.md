# Lab 30：WinRM 与 PowerShell Remoting

建议时长：120–150 分钟。前置知识：Lab 13、22、24、25、28、29。

## 实验环境

WS01（192.168.50.20）为客户端，SERVER01（192.168.50.10）为 Windows Server 2025 Desktop Experience，均使用 Windows PowerShell 5.1。两台机器位于隔离工作组网络。SERVER01 预置 LabAdmin 管理账户、Alice 普通账户、Bob 普通账户；Alice 获得教学端点访问权限，Bob 不获得。管理员预先配置可信 HTTPS 监听器，证书名称 SERVER01 与访问名称匹配，客户端信任实验 CA。DNS 正确解析 SERVER01。另设 FILE01 供最后的第二跳概念实验。所有输出均为教学示例，实际 PID、SID、时间和版本可能不同。不要将实验配置直接用于生产环境。

## Task 1：命令究竟在哪里运行

在 WS01 打开 Windows PowerShell，执行：

```powershell
hostname
whoami
$PID
$PSVersionTable.PSVersion
```

记录机器名、账户和进程 ID。PID 仅在所属计算机和进程生命周期内有意义，不是全网唯一标识。

```powershell
$cred = Get-Credential 'SERVER01\Alice'
Invoke-Command -ComputerName SERVER01 -UseSSL -Credential $cred -ScriptBlock {
    hostname
    whoami
    $PID
}
```

- `-ComputerName`：指定远程计算机名称。
- `-UseSSL`：使用 HTTPS 传输，默认端口 5986。
- `-Credential`：提供用于远程认证的凭据对象，不改变客户端当前进程的主令牌。
- `-ScriptBlock`：指定在远端执行的脚本块。

示例：本地显示 WS01、WS01\Student，远端显示 SERVER01、SERVER01\Alice。再次执行本地 whoami，确认本地身份没有变化。

RDP 将远程桌面呈现给用户；PowerShell Remoting 则通过远端宿主执行脚本，返回输出流。它不是将本地 PowerShell 进程移动到另一台机器。

**练习**：分别查询两台机器的 `$env:COMPUTERNAME`，说明变量在哪一端求值。记录远程 PID，后续与服务端进程对应。

## Task 2：认识 WinRM 服务与监听器

在 SERVER01 打开「服务器管理器 → 工具 → 服务」，找到 Windows Remote Management (WS-Management)。观察状态、启动类型、登录身份。服务运行并不保证已经配置可用监听器。

```powershell
Get-Service WinRM
Get-CimInstance Win32_Service -Filter "Name='WinRM'" |
    Select-Object Name,State,StartMode,StartName,ProcessId
winrm enumerate winrm/config/listener
Get-NetTCPConnection -State Listen -LocalPort 5985,5986
```

`-Filter` 使用 WQL 筛选服务；`-State Listen` 只查询监听 TCP 端点；`-LocalPort` 指定本地端口。观察监听器的 Transport、Address、Port、Hostname、CertificateThumbprint、ListeningOn。Address=* 是监听器选择条件，不等于所有网络来源都获准访问。

| 层次 | 含义 |
|---|---|
| WS-Management | 管理消息协议 |
| WinRM | Windows 的 WS-Man 实现 |
| PowerShell Remoting | 通过远程宿主执行 PowerShell 的机制之一 |
| HTTP/HTTPS | 本实验的传输方式 |

5985 和 5986 是默认端口，不是协议不可更改的常量。现代 PowerShell 也支持 SSH Remoting，本课不使用它。

**练习**：从 WS01 执行 `Test-NetConnection SERVER01 -Port 5986`。记录 TcpTestSucceeded。它只能证明 TCP 连接成功，不能证明证书、认证或端点授权成功。

## Task 3：从 TCP 连通性到 WS-Man 响应

```powershell
Test-WSMan -ComputerName SERVER01 -UseSSL
Test-WSMan -ComputerName SERVER01 -UseSSL -Authentication Negotiate -Credential $cred
```

`-Authentication` 指定认证机制。第一条默认可进行匿名 Identify 请求（取决于服务配置）；第二条使用显式认证。观察 ProductVendor、ProductVersion、ProtocolVersion 等返回字段。匿名 Identify 成功不代表用户已获远程执行权限。

在 SERVER01 查看「高级安全 Windows Defender 防火墙 → 入站规则」，核对实验 HTTPS 规则的协议、端口、配置文件、远程地址范围。不要关闭防火墙。

```powershell
Get-NetConnectionProfile
Get-NetFirewallRule -Enabled True -Direction Inbound |
    Where-Object DisplayName -Match 'WinRM|远程管理'
```

显示名称可能随语言和自定义规则变化，筛选无结果不等于没有规则。可进一步使用 Get-NetFirewallPortFilter 和 Get-NetFirewallAddressFilter 核对关联过滤条件。

教师分别切换教学防火墙规则和监听器状态。学员记录 TCP、Test-WSMan、Invoke-Command 三项结果，判断失败层次。恢复基线后再进入下一任务。

## Task 4：认证、证书与 TrustedHosts

在客户端查询：

```powershell
Get-Item WSMan:\localhost\Client\TrustedHosts
Get-Item WSMan:\localhost\Client\Auth\*
```

在服务器查询：

```powershell
Get-Item WSMan:\localhost\Service\Auth\*
winrm get winrm/config/service
```

Negotiate 可以选择 Kerberos 或 NTLM。本工作组实验不具备域 Kerberos 条件，通常使用 NTLM。不能只看 Negotiate 字样就断定实际使用 Kerberos。

HTTPS 的服务器证书验证与用户认证是不同的检查。实验使用可信 CA 签发且名称匹配的证书；使用 IP 连接可能因证书名称不匹配而失败。不要通过跳过证书验证来完成实验。

TrustedHosts 是客户端在不能使用 Kerberos 等适当服务器身份验证机制时的信任配置之一，并不授予目标服务器上的登录权限，也不证明目标身份真实。工作组 HTTP 场景可能需要显式凭据和精确 TrustedHosts 配置；本实验采用 HTTPS，不要求修改它，更不使用通配符。

HTTP 不等于 PowerShell 消息必然明文：Kerberos/NTLM 等机制可提供消息级保护；HTTPS 则提供 TLS 传输保护。Basic 认证本身不提供这种消息保护，不应在无 TLS 的连接中使用。

**练习**：教师提供名称匹配与不匹配的两种连接目标，学生根据证书信息解释差异。不得关闭证书检查。

## Task 5：端点授权与远程执行身份

在 SERVER01 以管理员身份运行：

```powershell
Get-PSSessionConfiguration |
    Select-Object Name,Permission,RunAsUser
Get-LocalGroupMember -SID 'S-1-5-32-580'
```

SID S-1-5-32-580 对应内置 Remote Management Users 组。使用 SID 可以避免中文与英文组名差异。组成员关系不等于所有 PowerShell 端点均可访问：端点安全描述符和其他策略仍然有效。

本实验预置名为 WinLab.ReadOnly 的教学端点，允许 Alice 运行规定的身份及系统信息查询，不允许 Bob 连接。该端点的实际命令可用性由配置决定，不能把端点名称当作权限保证。

```powershell
Invoke-Command -ComputerName SERVER01 -UseSSL -Credential $cred `
    -ConfigurationName WinLab.ReadOnly -ScriptBlock { whoami }
```

`-ConfigurationName` 选择服务器端注册的会话配置。教师提供允许与拒绝的账户凭据，学生比较同一端点的连接结果。若 Task 1 使用默认端点，管理员需另外明确授予 Alice 该端点执行权；不能依赖默认组成员关系碰运气。

在服务器「任务管理器 → 详细信息」中观察远程宿主进程，常见为 wsmprovhost.exe。实际宿主取决于插件及配置。使用 `Get-Process -Id <远程PID> -IncludeUserName`（管理员执行）核对所属账户。普通端点通常以连接用户的安全上下文运行；RunAs 或 JEA 端点可能使用不同身份。连接成功不意味着管理员权限。

## Task 6：一次性命令与持久会话

使用允许完整基础 PowerShell 语法的实验端点（默认端点已显式授权 Alice）。

```powershell
Invoke-Command -ComputerName SERVER01 -UseSSL -Credential $cred -ScriptBlock {
    $lesson = 'first'
    $lesson
}
Invoke-Command -ComputerName SERVER01 -UseSSL -Credential $cred -ScriptBlock {
    Get-Variable lesson -ErrorAction SilentlyContinue
}
```

第二次独立调用不应依赖第一次调用的变量状态。远端写入磁盘的文件则可能持续存在，不能把会话结束等同于撤销所有操作。

```powershell
$s = New-PSSession -ComputerName SERVER01 -UseSSL -Credential $cred
Get-PSSession
Invoke-Command -Session $s -ScriptBlock { $global:lesson = 'persistent' }
Invoke-Command -Session $s -ScriptBlock { $global:lesson }
Enter-PSSession -Session $s
```

- New-PSSession：创建可复用的远程会话。
- `-Session`：使用已有会话，而不是按计算机名新建临时上下文。
- Enter-PSSession：进入交互式远程命令环境。

观察提示符中的远程主机名，输入 `hostname`，再执行 `Exit-PSSession` 返回本地。已有 `$s` 仍可使用。`Remove-PSSession $s` 才是本任务中显式关闭该会话的操作。

**练习**：在移除会话之前和之后分别执行 Get-PSSession，记录 State、Availability、ComputerName；尝试对已关闭会话调用只读命令，解释失败原因。重新建立 `$s` 供下一任务使用。

## Task 7：远程对象与变量传递

```powershell
$local = Get-Process -Id $PID
$remote = Invoke-Command -Session $s -ScriptBlock { Get-Process -Id $PID }
$local.PSObject.TypeNames
$remote.PSObject.TypeNames
$remote | Get-Member
$remote | Select-Object Id,ProcessName,PSComputerName,RunspaceId
```

远程返回的多数复杂对象经过序列化与反序列化，通常带有 Deserialized 类型名称，保留属性快照但不保留原对象的全部方法。部分类型会被重新构造，不应概括为所有对象都失去方法。PSComputerName 与 RunspaceId 是常见远程输出元数据。

```powershell
$label = 'WinLab'
Invoke-Command -Session $s -ScriptBlock { $using:label }
Invoke-Command -Session $s -ScriptBlock { param($name) $name } -ArgumentList $label
```

`$using:` 引用调用端变量值；`-ArgumentList` 将参数传入远程脚本块。它们不是共享内存引用。远程脚本内直接使用 `$label` 则在远程作用域查找。

**练习**：在本地改变 label，观察已返回对象和远端变量是否自动变化。解释为何远程进程对象不应被当成本机可直接操作的进程句柄。

## Task 8：第二跳问题与凭据边界

拓扑：WS01 → SERVER01 → FILE01。第一跳使用 Alice 的凭据建立普通远程会话。FILE01 是独立工作组机器，预置只读教学共享及独立授权的实验账户。教师提供已授权的 FILE01 凭据供对照，禁止保存明文密码。

在 WS01 首先确认 FILE01 的 TCP 445 可达。然后从 SERVER01 的远程会话测试：

```powershell
Invoke-Command -Session $s -ScriptBlock {
    Test-NetConnection FILE01 -Port 445
    Get-ChildItem '\\FILE01\Public' -ErrorAction Stop
}
```

预期 TCP 可达但默认远程上下文不能自动以合适的用户凭据访问 FILE01。注意：工作组中独立 SAM 账户本身也是身份边界，因此此实验不能单独证明域 Kerberos 第二跳失败。域环境的严格第二跳对照留待 Kerberos 模块。

教师使用明确授权的 FILE01 账户建立单独的只读访问对照，验证共享本身正常。学员区分网络可达、第一跳认证、第二跳认证和文件授权。CredSSP、Kerberos 委派、受约束端点或独立服务身份是不同设计选择，具有不同的信任与凭据暴露边界；本课不启用委派或 CredSSP。

## Task 9：通过日志重建远程管理活动

在 SERVER01 打开「事件查看器 → 应用程序和服务日志 → Microsoft → Windows → Windows Remote Management（WinRM）→ Operational」，以及 Windows PowerShell 和 PowerShell/Operational 相关日志。实际通道以系统列举为准。

```powershell
Get-WinEvent -ListLog '*WinRM*','*PowerShell*' |
    Select-Object LogName,IsEnabled,RecordCount
Get-WinEvent -FilterHashtable @{
    LogName='Microsoft-Windows-WinRM/Operational'
    StartTime=(Get-Date).AddMinutes(-20)
} -MaxEvents 30 | Select-Object TimeCreated,Id,Message
Get-WinEvent -FilterHashtable @{
    LogName='Security'; Id=4624,4625; StartTime=(Get-Date).AddMinutes(-20)
} -MaxEvents 50
```

`-FilterHashtable` 在日志查询阶段筛选；`-MaxEvents` 限制返回数量。安全日志需要适当读取权限。通过事件 ToXml() 查看 EventData 的命名字段，避免依赖本地化消息字符串或固定属性下标。关注 TargetUserName、TargetLogonId、LogonType、IpAddress、AuthenticationPackageName（具体字段依事件版本而定）。

WinRM 登录通常可见网络登录类型 3，但不能假定每条命令均产生新的 4624。PowerShell 4103 模块日志与 4104 脚本块日志受策略和实际执行行为影响；教师若启用相应教学策略，使用无敏感信息的脚本进行对照。没有日志不能直接证明没有执行。通过时间、账户、源地址、会话和宿主进程等多项证据关联，不把单个事件当作完整证明。

## Task 10：独立调查与恢复

教师为三个隔离案例分别设置监听器或防火墙问题、证书或认证问题、端点授权问题。学生不知道具体原因，按以下顺序记录证据：名称解析、TCP 端口、WS-Man 响应、证书及认证、端点名称及权限、实际执行身份。每个案例提交失败阶段、命令输出、最小修复建议和修复后复测结果。不得通过关闭防火墙、跳过证书检查或授予所有人管理员权限完成。

最后移除自己创建的 PSSession，清理教学临时变量及映射，教师恢复预置策略、账户和防火墙规则。不要删除系统默认端点或清空安全日志。

## 开发者附录（不展示给学员）

建议复用已有 Machine、LabWorld、账户、令牌、网络、服务、日志及进程模型。无需实现真实 WS-Man 网络栈，但模拟行为必须由统一状态推导，不能按命令字符串返回固定成功输出。监听器、证书信任、端点 ACL、认证结果、会话及 runspace、变量作用域、宿主进程和日志应有独立且可关联的状态。凭据只使用实验内部引用，不在日志或持久化报告中暴露密码。

验收条件：

1. 本地与远程 hostname、SID、PID 来自对应机器状态。
2. WinRM 服务停止时不可建立新连接。
3. 服务运行但无监听器时不能连接对应端口。
4. 防火墙阻断与监听器缺失可分别观察。
5. TCP 成功不自动导致 WS-Man 或认证成功。
6. HTTPS 证书名称错误或不受信任时拒绝连接。
7. TrustedHosts 不改变服务器端授权。
8. 正确与错误凭据产生不同认证结果。
9. 认证成功但端点 ACL 拒绝时不建立可执行会话。
10. Alice 与 Bob 的端点授权结果不同。
11. 普通端点宿主身份与连接用户一致，特殊端点另建模型。
12. 临时调用不复用前次变量状态。
13. 持久 PSSession 可复用远端全局变量。
14. Exit-PSSession 不关闭预先创建的持久会话。
15. Remove-PSSession 后旧引用不能继续执行。
16. 远程返回对象保留来源元数据及快照语义。
17. using 和 ArgumentList 按值传递，不共享可变对象引用。
18. 第一跳成功不自动授权第二跳资源访问。
19. 日志由实际状态转换及审核策略生成，不伪造事件。
20. 实验恢复后重新进入可重复完成全部任务。

本教案未执行 Windows 实机或 WinLab E2E 测试。HTTPS 证书、教学端点、FILE01 和故障注入为拟预置能力，具体配置须在实现阶段验证；所有示例输出均非实测证据。
