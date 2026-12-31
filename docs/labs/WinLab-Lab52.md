# Lab 52：Windows 身份验证协议选择与安全支持提供程序

## 实验介绍

当 Alice 打开文件资源管理器并访问域内共享目录时，她不需要自己构造 Kerberos 报文，也不需要决定如何计算 NTLM 响应。应用程序通过 Windows 提供的安全接口建立安全上下文，具体协议由安全包及应用程序配置决定。

本节将 Lab 48–51 的协议知识与 Windows 内部安全架构联系起来。完成实验后，你应当能够解释一次网络登录使用了什么协议、为什么使用该协议，以及认证成功后为什么仍可能无法读取文件。

预计学习时间：60–90 分钟。

## 实验环境

| 计算机 | 角色 | 地址 |
|---|---|---|
| DC01 | 域控制器、DNS、KDC | 10.0.0.10 |
| WS01 | 域成员客户端 | 10.0.0.20 |
| FS01 | 域成员文件服务器 | 10.0.0.30 |

域：corp.example.com，NetBIOS 名称 CORP。Alice 是普通域用户，Bob 是对照用户。共享目录 Public 允许两人读取，Finance 仅允许 Alice 读取。所有账户和地址均为实验专用数据。

本实验使用 Windows Server 2019 行为作为参考。WinLab 专用观察器是教学功能，不是 Windows 原生工具。以下输出均为预期现象，不是已执行的测试记录。

## Task 01：应用程序如何使用身份验证功能？

### 概念

文件资源管理器、浏览器和数据库客户端都可能需要验证远端服务的身份。若每个程序都自行实现 Kerberos 和 NTLM，不仅开发成本高，也难以统一管理凭据和安全策略。

SSPI（Security Support Provider Interface，安全支持提供程序接口）提供统一的安全接口。SSP（Security Support Provider，安全支持提供程序）实现相应的安全机制。SSPI 是接口，不是网络协议；SSP 是实现安全功能的组件，不是用户账户。

LSA（Local Security Authority，本地安全机构）负责本地安全策略及登录相关安全工作。LSASS（Local Security Authority Subsystem Service）是承载相关安全功能的系统进程。身份验证包处理登录凭据和登录会话等工作；安全包和身份验证包的职责存在交集，但不能简单认为两者完全相同。

### 操作

在 WS01 以 Alice 登录，打开任务管理器，切换到“详细信息”，找到 lsass.exe。也可以在 PowerShell 中执行：

```powershell
Get-Process -Name lsass
whoami
```

- `-Name`：按进程名称筛选，不包含 .exe 后缀。
- `whoami`：显示当前命令进程的用户身份。

观察进程存在与当前用户身份。不要结束 LSASS，也不需要读取其内存。

打开 WinLab 身份验证观察器，访问 `\\fs01.corp.example.com\Public`，观察应用请求、安全包选择和服务端会话三个层次。

### 练习

1. SSPI 是协议还是接口？
2. 找到 LSASS 进程是否能够证明当前 SMB 连接使用 NTLM？
3. 哪一层负责判断 Alice 能否读取 Finance？

## Task 02：认识安全包与 Negotiate

### 概念

Windows 应用可以请求特定安全包，也可以请求 Negotiate（协商）。Negotiate 通常通过 SPNEGO 在可用机制之间协商，例如 Kerberos 和 NTLM。它不是第三种与两者并列的凭据验证算法。

协议选择取决于应用请求、目标名称、凭据、对端能力和安全策略。不能把 Negotiate 理解成无条件先尝试 Kerberos，失败后必然使用 NTLM。

| 名称 | 主要职责 |
|---|---|
| Kerberos | 基于票据的身份验证 |
| NTLM | 基于挑战响应的身份验证 |
| Negotiate | 协商适合当前连接的安全机制 |
| Schannel | TLS 安全通道相关功能 |

Schannel 的 TLS 握手与应用层的 Windows 集成身份验证可以同时存在。例如 HTTPS 可以保护传输，而 HTTP 应用仍通过 Negotiate 验证用户。

### 操作

在 WinLab 安全包观察器中选择同一个模拟服务，分别查看 Negotiate、Kerberos-only 和 NTLM-only 三种应用配置。记录请求的包与最终选中的机制。这里的选择器是教学工具，不代表 Windows 文件资源管理器提供这样的选项。

### 练习

如果应用请求 Negotiate，最终选择 Kerberos，应当把此次认证归类为哪一种协议？HTTPS 是否意味着应用不能再使用 Kerberos？

## Task 03：安全上下文如何建立？

### 概念

SSPI 提供一组 API，让客户端与服务器交换安全令牌。这里的安全令牌是协议交换数据，不是 Windows 访问令牌。

典型的连接式处理流程如下：

1. 客户端与服务端通过 AcquireCredentialsHandle 获取相应的凭据句柄。
2. 客户端调用 InitializeSecurityContext，生成需要发送给服务端的安全令牌。
3. 服务端调用 AcceptSecurityContext，处理收到的令牌，并可能生成响应。
4. 双方继续交换令牌，直至安全上下文建立或返回错误。
5. 应用根据协商出的能力使用签名、加密或身份模拟等功能。
6. 连接结束后释放安全上下文和凭据句柄。

凭据句柄是对安全包所管理凭据的引用，不等于明文密码。安全上下文描述特定通信双方建立的安全关系，也不等于登录会话。

`SEC_I_CONTINUE_NEEDED` 表示仍需交换数据，并非认证失败；`SEC_E_OK` 表示该次上下文操作成功。应用仍需正确处理对端响应及所需安全属性。

### 操作

在观察器中打开一次新的 Public 连接，逐步查看客户端和服务端的 API 阶段、返回状态以及所选机制。比较 Kerberos 和 NTLM 的交换次数，不要求固定次数，因为具体流程取决于协商方式。

关闭连接，再次访问共享，观察新的上下文标识。已有票据可以被复用，但新的安全上下文仍可独立建立。

### 练习

解释凭据句柄、安全上下文、协议令牌和 Windows 访问令牌的区别。为什么 CONTINUE_NEEDED 不应被当作失败？

## Task 04：通过目标名称观察协议选择

### 概念

Kerberos 需要识别目标服务。域内 SMB 通常使用 CIFS 服务主体名称，DNS 则负责定位服务器。默认 Windows 配置下，使用 IP 地址访问 SMB 通常不会使用 Kerberos；特定 IP SPN 配置是例外。

### 操作

在 WS01 使用 PowerShell：

```powershell
Resolve-DnsName fs01.corp.example.com
klist
Get-ChildItem '\\fs01.corp.example.com\Public'
klist
```

- `Resolve-DnsName`：查询目标名称的 DNS 记录。
- `klist`：查看当前登录会话的 Kerberos 票据缓存。
- `Get-ChildItem`：列出指定目录的内容。

在 FS01 打开“事件查看器 → Windows 日志 → 安全”，查看本次网络登录的 4624 事件，记录登录类型、账户、认证包和时间。

使用 WinLab 的实验会话重置功能关闭已有 SMB 会话，然后访问：

```powershell
Get-ChildItem '\\10.0.0.30\Public'
```

比较两次连接。预设环境中 FQDN 使用 Kerberos，IP 使用 NTLM；前提是服务配置正常、允许 NTLM 且没有配置 IP SPN。若实际结果不同，应检查配置而不是修改日志来匹配答案。

### 练习

为什么两个路径访问的是同一台服务器，却可能使用不同协议？存在 TGT 能否证明第二次连接使用 Kerberos？

## Task 05：认证失败是否一定回退？

### 概念

回退受到应用程序和安全策略约束。应用明确要求 Kerberos 时，不应因为 Kerberos 不可用而擅自使用 NTLM。即使使用 Negotiate，某些错误也会直接导致认证失败。

### 操作

使用教学服务配置面板执行以下独立实验，每次重置连接，保持资源 ACL 不变。

| 应用配置 | 目标条件 | 预期 |
|---|---|---|
| Kerberos-only | 正常 FQDN 和 SPN | Kerberos 成功 |
| Kerberos-only | 实验中明确不可解析的服务主体 | 失败，不回退 |
| Negotiate | 默认 IP 目标且允许 NTLM | NTLM 成功 |
| Negotiate | 默认 IP 目标且服务端禁止入站 NTLM | 失败 |

在服务器的“本地安全策略 → 本地策略 → 安全选项”中认识“网络安全：限制 NTLM：此服务器中的传入 NTLM 流量”设置。实验通过专用快照修改并恢复，不在真实企业系统执行全局禁用操作。

观察协议选择原因与服务端拒绝原因。区分未能选择机制、身份验证失败和资源访问拒绝。

### 练习

为什么禁止 NTLM 后，原本使用 IP 的连接可能失败，而正常 FQDN 连接仍成功？为什么不能只凭一次失败就判断密码错误？

## Task 06：安全上下文与访问令牌

### 概念

服务端建立安全上下文后，可以在适用条件下取得客户端身份并建立相应安全上下文或访问令牌。服务进程自身的身份与其代表客户端执行操作时的身份可能不同。

Windows 支持 Anonymous、Identification、Impersonation、Delegation 等身份模拟级别。Identification 允许识别身份，但不能像 Impersonation 一样代表客户端访问本地资源；Delegation 涉及跨计算机代表客户端的能力，仍受协议和配置限制。

### 操作

分别使用 Alice 和 Bob 访问 Public 与 Finance。使用观察器查看 FS01 服务进程身份、客户端网络登录会话、有效访问令牌及资源访问检查。

预期：两人均能通过身份验证并读取 Public；Bob 读取 Finance 时被拒绝。分别在 Kerberos 和 NTLM 条件下重复实验，保持资源 ACL 不变。

在 WS01 执行：

```cmd
whoami /user
whoami /groups
whoami /priv
```

- `/user`：当前令牌中的用户 SID。
- `/groups`：当前令牌中的组及属性。
- `/priv`：当前令牌中的特权及状态。

这些命令展示本地命令进程的令牌，不能直接展示 FS01 的远程网络登录令牌。远端令牌由 WinLab 服务会话观察器单独展示。

### 练习

Bob 的认证成功但访问失败，应该首先检查密码还是资源授权？服务进程以 SYSTEM 运行是否意味着所有客户端自动获得 SYSTEM 权限？

## Task 07：签名、加密与身份验证

### 概念

身份验证回答通信者是谁；完整性保护用于检测消息是否被篡改；机密性保护用于避免消息内容被未授权读取。三者不能相互替代。

SSPI 安全包可以提供消息保护能力，应用协议也可能使用自己的保护机制。SMB 签名和 SMB 加密由 SMB 协议处理，不能简单等同于 SSPI 的 EncryptMessage 调用。

### 操作

在 WS01 建立 SMB 连接后运行：

```powershell
Get-SmbConnection | Format-List *
```

- `Get-SmbConnection`：查询客户端 SMB 连接。
- `Format-List *`：展示返回对象的全部可用属性。

记录服务器、共享、用户、SMB 方言及可用的保护状态字段。不同 Windows 版本提供的属性可能不同；WinLab 应明确区分原生命令字段与教学观察器字段。

在教学面板分别启用签名要求和加密要求，重新建立连接。比较认证机制与消息保护状态，确认它们是不同维度。

### 练习

启用签名是否意味着数据不可被读取？启用加密是否意味着用户自动获得文件读取权限？

## Task 08：从日志判断实际身份验证过程

### 概念

安全评估不能只看客户端命令是否成功。需要结合客户端票据缓存、目标服务器登录事件以及域控制器的认证事件。

| 事件 ID | 主要含义 | 典型记录位置 |
|---|---|---|
| 4624 | 成功登录 | 建立登录会话的计算机 |
| 4625 | 失败登录 | 处理失败登录的计算机 |
| 4768 | Kerberos TGT 请求 | DC |
| 4769 | Kerberos 服务票据请求 | DC |
| 4776 | NTLM 凭据验证 | 账户验证权威计算机 |

事件是否出现取决于审核配置、缓存和具体处理阶段。一个已有连接的资源访问不一定产生新的登录事件。

### 操作

在对应计算机的 PowerShell 中执行：

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625; StartTime=(Get-Date).AddMinutes(-10)} | Select-Object TimeCreated,Id,Message
```

- `-FilterHashtable`：在事件查询阶段应用筛选条件。
- `LogName`：日志名称。
- `Id`：需要查询的事件 ID。
- `StartTime`：查询起始时间。
- `Select-Object`：选择输出属性。

在 DC01 将 Id 改为 `4768,4769,4776`。需要具有读取安全日志的权限；普通域用户不应默认能够读取远端 DC 安全日志。

分别完成一次新的 Kerberos 连接、一次新的 NTLM 连接和一次认证成功但资源授权失败的连接。记录时间、账户、目标、认证机制和最终访问结果。通过观察器关联对应的上下文与会话，不假设不同主机的 Logon ID 全局唯一。

### 综合练习

给出三组证据，说明每组使用的协议、验证权威、资源访问结果以及判断依据。若证据不足，写出需要补充的日志或状态，而不是猜测。

---

## 教师参考答案

- Task 01：SSPI 是接口；LSASS 存在不能证明具体协议；资源访问检查由目标系统执行。
- Task 02：实际机制为 Kerberos；TLS 与应用层身份验证可以共存。
- Task 03：四种对象分别对应凭据引用、通信安全关系、协议数据和系统授权主体；继续交换属于正常状态。
- Task 04：目标名称影响服务主体识别；TGT 存在不能证明具体连接协议。
- Task 05：协议限制可以阻止回退；失败也可能源于名称、服务身份或安全策略。
- Task 06：优先检查 ACL 和有效令牌；服务身份不等于客户端身份。
- Task 07：签名保护完整性，不提供机密性；加密不授予资源权限。
- Task 08：结合各主机日志和会话状态判断，不以单个事件缺失作为协议未使用的证明。

## WinLab 开发附录

### 状态模型

分别维护 applicationRequest（请求包、目标名称、目标服务）、credentialHandle（所属登录会话、包、有效状态）、securityContext（双方、所选机制、阶段、返回状态、协商属性）、serviceSession（认证主体、服务身份、令牌引用）、resourceAccess（目标、请求权限、判定结果）。复用前几节 KDC、NTLM、目录及日志模型，不创建互相独立的假数据。

安全上下文的生命周期与票据缓存、登录会话分别维护。关闭上下文不应删除域账户或自动注销用户。协议选择原因应由实际配置推导。教学观察器只读展示运行状态，不能直接修改认证结果。

### 自动判题

按 Task 记录学员执行的状态转换与实际结果。查询类任务应检查是否读取对应真实状态并正确回答问题；配置类任务必须检查最终配置和行为。不要以输入命令字符串或固定截图作为唯一通过条件。

### E2E 验收清单

1. LSASS 进程查询与当前用户查询返回各自状态。
2. Negotiate 正常选择 Kerberos。
3. 默认 IP 目标选择 NTLM。
4. Kerberos-only 不发生 NTLM 回退。
5. 禁止入站 NTLM 后新 NTLM 连接被拒绝。
6. 恢复策略后新连接成功。
7. 安全上下文支持继续交换和成功、失败终态。
8. 关闭连接释放上下文但保留适用的票据缓存。
9. 新连接获得独立上下文标识。
10. Alice 与 Bob 的服务端令牌不同。
11. Bob 认证成功但 Finance 授权失败。
12. 切换认证机制不改变预设资源 ACL。
13. 签名和加密状态分别维护。
14. 成功及失败日志根据审核设置产生。
15. 旧连接复用不伪造新的登录事件。
16. 教学观察器与命令查询读取同一底层状态。
17. 普通用户不能越权读取 DC 安全日志。
18. 重置快照恢复全部实验配置及会话状态。

### 实现边界

基础版本实现抽象 SSPI 状态机，不要求加载真实 Windows DLL、执行原生 API、实现 SPNEGO ASN.1 编码或真实密码学。Schannel、跨主机身份委派和完整消息保护算法作为后续扩展。本教案尚未核对 WinLab 当前仓库及实机行为，所有预期结果需通过实现后的 E2E 验收。

## 延伸阅读

- Microsoft Learn：Security Support Provider Interface (SSPI)
- Microsoft Learn：InitializeSecurityContext、AcceptSecurityContext
- Microsoft Learn：Microsoft Negotiate
- Microsoft Open Specifications：MS-SPNG、MS-NLMP、MS-KILE

下一节：Lab 53 — Windows 登录会话与登录类型。
