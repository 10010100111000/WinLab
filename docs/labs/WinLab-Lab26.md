# Lab 26：SMB 协议与文件共享

## 实验介绍

公司的财务人员将报表保存在文件服务器上。员工不必登录服务器桌面，只需要在资源管理器中打开共享路径，就可以读取自己有权访问的文件。本课从这一普通操作出发，观察 SMB 客户端和服务端分别维护哪些状态。

预计用时：120–150 分钟。前置课程：Lab 04 文件权限、Lab 22 登录类型、Lab 23 登录会话、Lab 25 网络配置。

### 实验环境

| 对象 | 配置 |
|---|---|
| SERVER01 | Windows Server 2025 Desktop Experience，192.168.50.10 |
| WS01 | Windows 11 Pro，192.168.50.20 |
| 网络 | 隔离工作组网络，名称解析正常，无外部访问 |
| LabAdmin | 两台机器各自的实验管理账户 |
| Alice、Bob | SERVER01 上的普通本地账户，使用独立实验密码 |
| Reports | SERVER01 的 C:\WinLab\Reports，Alice 可读，Bob 无权读取 |
| Public | SERVER01 的 C:\WinLab\Public，Alice、Bob 可读 |

所有文件均为无敏感信息的教学数据。客户端以 WS01 的普通账户操作；服务端管理命令使用提升的 PowerShell。密码通过交互提示输入，不写入命令行。以下输出均为预期示例，并非实机采集。实验使用 SMB 2/3，不启用 SMB1 或不安全来宾登录。

## Task 1：从资源管理器访问另一台计算机

在 WS01 打开「文件资源管理器」，在地址栏输入 `\\SERVER01\Public`。如果系统提示凭据，输入 `SERVER01\Alice` 及实验密码。打开 welcome.txt。

UNC（Universal Naming Convention）路径由服务器名称、共享名称和共享内的相对路径组成。例如 `\\SERVER01\Public\welcome.txt`。Public 是共享名称，不一定与服务器上的目录名称一致。客户端无需知道服务器实际使用哪个盘符。

对照打开 `C:\WinLab\Public`：这是 WS01 自己的本地路径，不会因为服务器上存在同名目录而自动访问服务器。

在客户端运行：

```powershell
Resolve-DnsName SERVER01
Test-NetConnection SERVER01 -Port 445
```

- `-Port` 指定要测试的 TCP 端口。
- `RemoteAddress` 表示实际测试的目标地址。
- `TcpTestSucceeded` 表示 TCP 连接测试结果，不表示 SMB 身份验证或文件授权成功。

现代 SMB 通常直接使用 TCP 445。旧式 NetBIOS over TCP/IP 环境可能使用 TCP 139；本实验不启用旧式传输。SMB over QUIC 等其他传输方式不在本课范围内。

**练习：** 写出 Public 共享的 UNC 路径、服务器地址和端口，解释为什么能 ping 通服务器仍然可能无法读取共享。

## Task 2：找到 SMB 服务端和客户端

在 SERVER01 打开「计算机管理 → 服务和应用程序 → 服务」，找到 Server（服务名称 LanmanServer）。在 WS01 找到 Workstation（LanmanWorkstation）。显示名称可能随系统语言变化，服务名称相对稳定。

```powershell
Get-Service -Name LanmanServer,LanmanWorkstation
Get-NetTCPConnection -LocalPort 445 -State Listen
```

- `-Name` 使用服务内部名称筛选。
- `-LocalPort` 筛选本地端口，而不是远程端口。
- `-State Listen` 只显示 TCP 监听端点。
- `OwningProcess` 表示端点所属 PID。

示例：服务端显示 `0.0.0.0:445` 或 `[::]:445` 的监听端点。Windows SMB 涉及内核驱动，端点可能归属于 System，而不是 LanmanServer 的用户态服务宿主。不要仅凭 PID 推断完整协议实现。

客户端访问共享时运行：

```powershell
Get-NetTCPConnection -RemotePort 445 -State Established
```

记录 LocalAddress、LocalPort、RemoteAddress、RemotePort。客户端通常使用临时源端口，服务端使用 445。连接可能被复用，也可能因空闲或传输机制而改变。

**练习：** 从两端指出同一次通信的地址与端口方向，区分服务运行、端口监听和连接建立。

## Task 3：共享名称与实际文件系统

在 SERVER01 打开「计算机管理 → 系统工具 → 共享文件夹 → 共享」。查看共享名称、路径、说明及连接数量。再打开「会话」和「打开的文件」，暂时不要关闭任何对象。

```powershell
Get-SmbShare | Select-Object Name,Path,Description,Special
net share
```

Get-SmbShare 返回服务端共享对象；net share 是传统命令。两者查询的是本机提供的共享，不是本机访问过的远程共享。

典型示例：

| Name | Path | Special |
|---|---|---|
| Public | C:\WinLab\Public | False |
| Reports | C:\WinLab\Reports | False |
| C$ | C:\ | True |
| ADMIN$ | C:\Windows | True |
| IPC$ | 无普通文件目录 | True |

实际默认共享取决于系统配置。C$ 是典型卷管理共享，ADMIN$ 通常指向系统目录，IPC$ 用于进程间通信相关访问，例如命名管道。名称以 $ 结尾的共享通常不在普通浏览列表中显示，但隐藏名称不是访问控制机制。IPC$ 也不意味着允许匿名访问。

在 WS01 执行 `net view \\SERVER01`，对照服务端列表。该命令可能受身份验证、服务配置和浏览机制影响；失败不能证明没有共享。

**练习：** 找出 Reports 的真实目录，说明为什么知道 C$ 的名称并不意味着拥有访问权限。

## Task 4：创建一个只读教学共享

在 SERVER01 创建 C:\WinLab\Handouts，放入一份无敏感信息的 lesson.txt。预置目录 NTFS 权限应允许 Alice 读取，管理员管理。打开目录「属性 → 共享 → 高级共享」，勾选「共享此文件夹」，共享名设为 Handouts。在「权限」中仅为指定实验账户 Alice 授予读取权限，保留必要管理权限。

也可以在干净的实验快照中使用等价命令（GUI 与命令二选一，不重复创建）：

```powershell
New-SmbShare -Name Handouts -Path 'C:\WinLab\Handouts' -ReadAccess 'SERVER01\Alice'
Get-SmbShare -Name Handouts
Get-SmbShareAccess -Name Handouts
```

- `-Name` 是网络共享名称。
- `-Path` 是服务端已有目录。
- `-ReadAccess` 指定共享层读取授权主体。

检查实际生成的共享 ACL；不同创建方式的默认条目可能不同。共享授权不修改目录 NTFS ACL。下一课将详细讨论两层权限交集。

在 WS01 打开 `\\SERVER01\Handouts\lesson.txt`，读取文件，然后尝试在共享内创建一个无害的 test.txt。预期读取成功、写入失败。记录结果而非只检查按钮是否变灰。

**练习：** 将共享名与目录名设置为不同名称，说明客户端使用哪一个。不要修改系统管理共享。

## Task 5：SMB 连接是如何建立的

将刚才的文件访问拆成几个逻辑阶段：

1. 名称解析与传输连接：确定服务器地址，建立 TCP 连接。
2. NEGOTIATE：协商 SMB 方言及相关能力。
3. SESSION_SETUP：通过适用身份验证机制建立 SMB 会话。
4. TREE_CONNECT：连接指定共享，检查共享相关访问条件。
5. CREATE / READ：打开文件并读取数据，受对象权限及打开方式限制。
6. CLOSE：关闭文件句柄；共享连接或会话可能继续存在。

这里的 CREATE 是 SMB 打开或创建对象的协议操作名称，不代表每次都新建文件。身份验证可能需要多轮 SESSION_SETUP。连接复用时不会为每次读取重新执行全部阶段。

客户端运行：

```powershell
Get-SmbConnection | Select-Object ServerName,ShareName,UserName,Credential,Dialect,NumOpens
```

示例：SERVER01 / Public / SERVER01\Alice / 3.1.1 / 1。字段可用性随系统版本而异。Dialect 是实际协商方言，不是服务器支持的所有版本；NumOpens 是当前连接相关打开数量，不是历史读取次数。

教学观察器（拟新增）显示本次请求的协议阶段、结果与关联对象，不显示密码或认证秘密。让学员分别访问 Public 和不存在的共享 NotPresent，比较失败阶段。不存在的共享不应被解释成密码错误。

## Task 6：服务器识别的是哪个用户

WS01 上运行 `whoami`，记录本地身份。使用 Alice 的服务器凭据连接 Public：

```cmd
net use \\SERVER01\Public /user:SERVER01\Alice *
```

- `/user:` 指定用于远程连接的账户。
- `*` 请求交互输入密码，避免将密码写入命令行。
- 不指定盘符时建立无盘符连接。

如果已经建立同名服务器连接，应先确认并关闭本实验打开的文件和连接。Windows 客户端在同一登录上下文中使用不同凭据连接同一服务器时可能返回系统错误 1219。不要清理其他业务连接；本实验为每个账户准备独立快照或登录上下文。

在 SERVER01 查询：

```powershell
Get-SmbSession | Select-Object SessionId,ClientComputerName,ClientUserName,NumOpens,Dialect
```

ClientUserName 表示服务端识别的客户端账户，不必等于 WS01 的本地 whoami。工作组环境中使用本地账户的常见认证机制为 NTLM；域环境中可能使用 Kerberos，具体应通过安全日志核实，不能由 SMB 方言推断。

在 SERVER01 的「事件查看器 → Windows 日志 → 安全」查找成功登录事件 4624，观察 LogonType 3、目标账户和认证包。前提是成功登录审计已启用。会话复用时不保证每次文件打开都有新的 4624。

**练习：** 在独立 Bob 上下文访问 Public，记录两端身份；再访问 Reports，区分身份验证成功与文件授权失败。

## Task 7：会话、共享连接与打开的文件

在 WS01 使用 PowerShell 打开一个只读文件句柄并保持窗口运行：

```powershell
$f = [System.IO.File]::OpenRead('\\SERVER01\Public\welcome.txt')
```

在 SERVER01 打开「计算机管理 → 系统工具 → 共享文件夹 → 打开的文件」，并运行：

```powershell
Get-SmbOpenFile | Select-Object FileId,SessionId,ClientComputerName,ClientUserName,Path
Get-SmbSession | Select-Object SessionId,ClientUserName,NumOpens
```

FileId 标识服务端打开对象，SessionId 用于关联 SMB 会话。它不是 LSA AuthenticationId，也不是 RDP SessionId。多个打开对象可以属于同一 SMB 会话。

回到 WS01 执行 `$f.Dispose()`，再观察服务端列表。打开对象应消失或在实现允许的短暂清理期后消失；SMB 会话不必立即结束。资源管理器预览、缓存或其他程序可能另外持有文件句柄，因此以明确创建的句柄作为实验对象。

**练习：** 记录关闭前后 FileId 和 SessionId 的变化，解释为什么文件关闭不等于注销。

## Task 8：映射网络驱动器

在 WS01 的「文件资源管理器 → 此电脑 → 映射网络驱动器」中选择空闲盘符 R:，输入 `\\SERVER01\Public`，不勾选登录时重新连接。也可使用：

```cmd
net use R: \\SERVER01\Public /persistent:no
net use
```

```powershell
Get-SmbMapping
Get-ChildItem R:\
```

- `/persistent:no` 不保存为后续登录自动恢复的映射。
- Get-SmbMapping 查看当前上下文的 SMB 映射。

盘符是客户端对远程路径的映射，不会在本机创建一份完整文件副本。不同登录上下文（包括某些 UAC 提升上下文）可能看不到相同映射。

关闭本实验文件后执行 `net use R: /delete`。再次查看映射。删除盘符不保证所有其他共享连接或会话都被关闭。

## Task 9：SMB 签名与加密

签名用于保护消息完整性并验证消息来源，防止未经授权的消息篡改；加密还提供传输内容的机密性。二者都不替代文件授权，也不等于磁盘加密。

在服务端和客户端分别调查：

```powershell
Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol,EnableSMB2Protocol,RequireSecuritySignature,EncryptData
Get-SmbClientConfiguration | Select-Object RequireSecuritySignature
Get-SmbShare -Name Public | Select-Object Name,EncryptData
Get-SmbConnection | Format-List *
```

最后一个命令用于观察当前系统实际提供的连接属性。配置要求与已协商连接状态必须分开记录。若版本提供 Signed、Encrypted 等字段，记录实际值；若没有，使用受控教学观察器或协议证据，不凭空补字段。Windows 11 24H2 和 Server 2025 的签名默认要求因版本、角色及连接方向而异，不以旧系统默认值推断。

管理员在隔离实验中对 Handouts 启用共享加密：

```powershell
Set-SmbShare -Name Handouts -EncryptData $true -Force
```

关闭该共享的实验连接后重新连接，观察新连接的加密状态。`-Force` 跳过确认，仅用于指定教学共享。不要关闭签名或降低客户端安全要求。若现有连接复用导致状态未刷新，应使用独立客户端快照重新验证。

**练习：** 解释为什么加密连接仍可能返回 Access Denied，以及为什么看到 SMB 3.1.1 不足以证明某次文件访问已加密。

## Task 10：独立调查与恢复

管理员预置一个故障：名称解析错误、445 被实验防火墙规则阻断、共享不存在、账户凭据错误或账户无读取权限。每次只注入一种故障，保留管理通道。学员不得直接关闭防火墙或扩大所有人权限。

提交调查记录：目标名称及地址、TCP 测试、共享名称、客户端身份、服务端身份、可见 SMB 会话、失败阶段、证据与最小修复建议。无法取得某项证据时明确说明，不编造日志。

恢复：释放文件句柄，删除本实验映射和连接；由管理员删除 Handouts 共享（`Remove-SmbShare -Name Handouts`），确认后清理专用目录，恢复实验防火墙规则和审计设置或还原快照。不得删除 Public、Reports 或系统默认共享。

## 开发者附录（不向学员直接展示）

### 数据模型与行为要求

- 网络层沿用 Lab 25 的名称解析、路由、监听和防火墙模型。
- 每台机器维护自己的共享表，包含名称、路径、共享 ACL、加密要求和特殊共享类型；共享路径必须引用真实文件系统对象。
- SMB 客户端连接、服务端会话、Tree Connect 和打开对象分别建模，支持复用与清理；SMB SessionId 与 LSA LUID 独立分配。
- 认证调用统一账户和登录权利模型，成功后建立适用的网络登录上下文；不得由客户端声明用户名直接获得权限。
- 文件打开调用统一共享授权与 NTFS 访问检查，不为 GUI 或命令单独维护权限状态。
- GUI、net use、net share、PowerShell 查询读取同一状态；映射按登录上下文隔离。
- 协议观察器为教学抽象，明确标注模拟，不宣称真实网络包捕获；签名、加密状态来自协商模型，不由方言名称直接推断。
- 安全事件由实际模拟行为及审计策略产生，不为完成 Task 伪造输出。

### 验收条件

| 编号 | 验收 |
|---|---|
| 01 | UNC 正确解析服务器、共享和相对路径 |
| 02 | DNS 错误不产生成功 SMB 会话 |
| 03 | TCP 445 阻断时不能建立新连接 |
| 04 | TCP 可达不代表认证成功 |
| 05 | GUI 创建共享后 PowerShell 可查询同一对象 |
| 06 | 不存在的共享返回对应失败而非认证错误 |
| 07 | Alice 正确凭据建立服务端 Alice 上下文 |
| 08 | 错误凭据不建立成功登录上下文 |
| 09 | Bob 可访问 Public 但不能读取 Reports |
| 10 | 共享只读限制写入，即使 NTFS 允许写入 |
| 11 | NTFS 拒绝时共享允许也不能读取 |
| 12 | 同一会话可连接多个共享 |
| 13 | 打开文件产生可关联的 FileId 与 SessionId |
| 14 | 关闭句柄不必立即删除会话 |
| 15 | 不同登录上下文的映射独立 |
| 16 | 删除映射不删除服务端文件 |
| 17 | 加密要求与实际协商状态分别显示 |
| 18 | 不支持所需安全能力时连接失败，不静默降级 |
| 19 | 审计启用时成功网络登录产生相应事件，复用不重复伪造 |
| 20 | 清理教学共享不影响系统共享或其他实验数据 |

本教案以真实 Windows 行为为设计目标；教学观察器、协议状态模型和部分 GUI 功能可能需要新增。尚未进行 Windows 实机或 WinLab E2E 验证，不代表当前仓库已实现这些能力。
