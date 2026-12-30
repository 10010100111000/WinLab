# Lab 48：Kerberos 身份验证基础

**难度：** 入门  
**建议时间：** 90–120 分钟  
**前置知识：** 域用户、SID、DNS、访问令牌、共享权限  
**标签：** Active Directory、Kerberos、Windows 基础

## 实验介绍

Alice 早上登录公司的计算机，随后打开文件服务器上的财务共享目录。整个过程中，她只输入了一次密码。文件服务器并没有收到 Alice 的明文密码，却能够确认她的身份。这是如何实现的？

Kerberos 使用由可信第三方签发的票据来完成身份验证。我们将观察票据如何产生、如何被缓存、如何被服务使用，以及身份验证成功后为什么仍可能被拒绝访问。

## 实验环境

| 对象 | 配置 |
|---|---|
| 域 | corp.example.com（CORP） |
| DC01 | 域控制器、DNS、KDC |
| WS01 | 域成员客户端 |
| FS01 | 文件服务器 |
| Alice | 普通域用户，具有 Finance 共享读取权限 |
| Bob | 普通域用户，无 Finance 共享读取权限 |
| Finance | 预置共享目录，包含虚构教学文件 report.txt |

使用独立实验快照。管理员负责准备环境，学员在指定普通用户会话中操作。下文输出均为预期现象，不是已经采集的 WinLab 实测结果。

## Task 01：为什么需要 Kerberos？

在工作组环境中，每台计算机独立管理本地账户。即使两台计算机存在同名账户，它们也不是同一个安全主体。

在域环境中，域控制器提供集中身份验证。Kerberos 的设计使客户端和服务可以借助共同信任的 KDC 建立身份信任，而不必将用户密码交给每一个服务。

KDC（Key Distribution Center，密钥分发中心）包含两个逻辑服务：

- AS（Authentication Service）：身份验证服务，负责初始票据申请。
- TGS（Ticket Granting Service）：票据授予服务，负责服务票据申请。

在 AD 中，这两项服务由域控制器提供，并不是必须部署在两台不同的服务器上。

### 实际操作

在 WS01 使用 Alice 的域账户登录，打开命令提示符：

```cmd
whoami
whoami /user
echo %LOGONSERVER%
nltest /dsgetdc:corp.example.com
```

- `whoami`：显示当前安全上下文中的用户名称。
- `/user`：显示用户 SID。
- `%LOGONSERVER%`：当前会话中的登录服务器环境变量，不能单独证明使用了 Kerberos。
- `/dsgetdc`：请求发现指定域的域控制器。

观察账户名称、SID 与域控制器信息。结合 Lab 38，说明 DNS 在域控制器发现中的作用。

### 练习

1. AS 和 TGS 是否必须位于不同的服务器？
2. `whoami` 能否证明本次登录使用 Kerberos？
3. 文件服务器是否必须保存每个域用户的密码？

## Task 02：认识 TGT

TGT（Ticket Granting Ticket，票据授予票据）用于向 TGS 申请服务票据。它不是文件服务器的访问许可证。

以常见的密码登录及 Kerberos 预身份验证为例，客户端使用由密码派生的密钥保护预身份验证数据，KDC 验证后返回 AS-REP。其中包含使用 krbtgt 账户密钥保护的 TGT，以及客户端能够解密的会话密钥相关数据。

客户端不需要解密 TGT 本身。它保存 TGT 和相应的会话密钥，随后用它们申请其他票据。

### 实际操作

```cmd
klist tgt
klist
```

- `tgt`：显示当前登录会话的 TGT 信息。
- 不带参数的 `klist`：列出当前登录会话缓存的 Kerberos 票据。

重点观察 Client、Server、Start Time、End Time、Renew Time 等字段。TGT 的服务主体通常形如 `krbtgt/CORP.EXAMPLE.COM`。票据数量和有效期取决于环境，不应要求输出与教材逐字一致。

### 练习

1. TGT 的目标服务是什么？
2. 客户端为什么不需要知道 krbtgt 的密钥？
3. TGT 是否直接赋予财务目录读取权限？

## Task 03：从 TGT 到服务票据

当 Alice 访问文件服务器时，客户端需要获得针对该服务的票据。客户端向 TGS 发送 TGT、使用会话密钥保护的认证器以及目标服务名称。KDC 验证请求后返回服务票据和客户端使用的服务会话密钥。

服务票据由目标服务对应账户的密钥保护。对于本实验的 SMB 服务，通常是 FS01 计算机账户对应的密钥。

### 实际操作

在尚未建立 SMB 连接的独立 Alice 会话中执行：

```cmd
klist
dir \\fs01.corp.example.com\Finance
klist
```

比较前后缓存，寻找 `cifs/fs01.corp.example.com` 对应的服务票据。若已有该票据，使用实验重置功能恢复初始快照后重试。

`dir` 用于列出目录内容；UNC 路径由服务器名和共享名组成。此处使用 FQDN，避免把 IP 访问的身份验证差异混入基础实验。

### 练习

1. 为什么访问 FS01 后可能出现新的票据？
2. TGT 和 CIFS 服务票据分别交给谁？
3. 再次访问同一共享是否必然重新申请票据？

## Task 04：SPN 如何标识服务？

SPN（Service Principal Name，服务主体名称）将服务实例与运行该服务的 AD 账户关联。KDC 需要知道使用哪个账户的密钥保护服务票据。

常见形式为 `服务类别/主机名`，某些服务还包含端口或实例信息。例如 `cifs/fs01.corp.example.com`。

SPN 不是 DNS 记录：DNS 解决名称到网络地址的解析，SPN 解决服务身份与账户的关联。

### 实际操作

在具有 AD 管理工具的实验计算机上执行只读查询：

```cmd
setspn -L FS01
```

`-L` 列出指定账户注册的 SPN。观察 HOST 等服务类别。Windows 内置服务类别映射可以使 CIFS 使用 HOST 注册，因此没有显式 CIFS 条目并不必然意味着 Kerberos 无法工作。

```powershell
Get-ADComputer -Identity FS01 -Properties ServicePrincipalName |
    Select-Object Name, ServicePrincipalName
```

- `-Identity`：指定计算机对象。
- `-Properties`：额外读取指定目录属性。
- `Select-Object`：选择显示字段。

### 练习

1. DNS 解析成功是否代表 SPN 一定正确？
2. SPN 与计算机账户有什么关系？
3. 为什么不能仅凭没有显式 CIFS 条目判断服务配置错误？

## Task 05：服务如何验证客户端？

客户端向 FS01 提交服务票据及认证器（AP-REQ）。服务使用自己的密钥处理票据，取得会话密钥并验证认证器。需要相互身份验证时，服务还可返回 AP-REP。

AD Kerberos 票据通常携带 PAC（Privilege Attribute Certificate，特权属性证书），其中包含用于 Windows 授权的身份和组等信息。服务依据 Windows 安全机制建立相应安全上下文，随后执行资源访问检查。PAC 验证细节将在后续章节展开。

### 实际操作

使用 Alice 访问共享，然后切换到独立的 Bob 登录会话：

```cmd
whoami
dir \\fs01.corp.example.com\Finance
klist
```

预期 Bob 可以获得 CIFS 服务票据，但共享访问被拒绝。实验环境必须保证 Bob 的身份验证正常，拒绝原因来自资源权限，而不是网络故障。

| 用户 | Kerberos 身份验证 | Finance 读取 |
|---|---|---|
| Alice | 成功 | 允许 |
| Bob | 成功 | 拒绝 |

### 练习

1. Bob 有服务票据为什么仍不能读取文件？
2. 票据是否等同于文件 ACL？
3. 身份验证与授权分别回答什么问题？

## Task 06：票据缓存与生命周期

Kerberos 票据具有有效期。Windows 按登录会话维护票据缓存，重复访问服务时可以复用有效票据。票据到期后需要重新获取或在符合条件时续订。

删除票据缓存并不等于注销账户，也不会自动关闭所有已经建立的网络连接。

### 实际操作

在专用实验会话执行：

```cmd
klist
klist purge
klist
```

`purge` 清除当前登录会话中的 Kerberos 票据。该操作可能影响当前会话的网络访问，因此仅在实验环境执行。

观察清除前后缓存差异。通过实验提供的连接重置功能关闭已有 SMB 会话，再访问共享并观察票据重新出现。后台活动可能在清除后立即申请票据，因此不将缓存始终为空作为判题条件。

使用 WinLab 虚拟时钟推进至服务票据过期后，建立新连接，观察票据重新申请。虚拟时钟是教学控制功能，不是 Windows 命令。

### 练习

1. 清除票据是否删除 AD 用户？
2. 为什么清除票据后已有共享连接可能继续工作？
3. 票据有效期与密码有效期是否是同一概念？

## Task 07：Kerberos 为什么依赖时间和名称？

认证器包含时间信息，用于限制重放。客户端、KDC 和服务之间的时间偏差超过允许范围时，身份验证可能失败。Windows 域默认常见容许偏差为五分钟，但实际值由策略决定。

### 实际操作

```cmd
w32tm /query /status
nslookup fs01.corp.example.com
nltest /dsgetdc:corp.example.com
```

- `/query /status`：查询 Windows 时间服务状态。
- `nslookup`：查询名称解析结果。
- `/dsgetdc`：发现域控制器。

在实验控制面板中将 WS01 的虚拟时钟偏移十分钟，清除实验连接和票据后尝试新的 Kerberos 请求。记录失败阶段；恢复时间后再次验证。

本实验固定容许偏差为五分钟，并关闭自动时间修复与 NTLM 回退，避免其他机制掩盖 Kerberos 故障。这些属于实验条件，不代表所有真实 Windows 环境均如此配置。

### 练习

1. 为什么仅能 ping 通服务器不能证明 Kerberos 正常？
2. 时间偏差可能影响哪个身份验证阶段？
3. 恢复时间后为什么需要重新测试新连接？

## Task 08：从日志还原身份验证过程

在域控制器启用 Kerberos 身份验证服务及服务票据操作的成功审核，在文件服务器启用登录成功审核。由教师提供只读日志视图或管理员实验会话。

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4768,4769} -MaxEvents 20
```

在 FS01 查询：

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 20
```

- `-FilterHashtable`：使用哈希表指定事件日志及事件 ID。
- `-MaxEvents`：限制返回数量。

| 事件 | 位置 | 含义 |
|---|---|---|
| 4768 | DC | TGT 请求相关审核 |
| 4769 | DC | Kerberos 服务票据请求相关审核 |
| 4624 | 目标计算机 | 成功登录；检查身份验证包与登录类型 |

检查事件时间、账户、服务名称、客户端地址及登录类型。SMB 网络登录通常为类型 3。已有票据或连接复用时，不保证每次文件读取都产生新的 4769 或 4624。

### 综合练习

根据一次新的 Alice 登录和共享访问，写出从 AS 到 TGS 再到目标服务的过程。分别指出哪一条证据支持票据申请、哪一条支持目标服务登录，以及哪一项实际操作支持资源访问成功。

## 教师参考答案

- Task 01：AS/TGS 是逻辑角色；whoami 不能证明协议；服务不需要保存每个用户密码。
- Task 02：TGT 面向 TGS；客户端保存票据及会话密钥，无需解密 TGT；TGT 不授予文件权限。
- Task 03：首次访问可能申请 CIFS 票据；TGT 提交 KDC，服务票据提交目标服务；有效票据可以复用。
- Task 04：DNS 与 SPN 独立；SPN 关联服务账户；HOST 映射可能覆盖 CIFS。
- Task 05：身份验证成功不代表授权成功；ACL 独立；两者分别回答你是谁和你能做什么。
- Task 06：清除缓存不删除账户；既有连接可复用；密码与票据生命周期独立。
- Task 07：网络连通只是前提；时间影响认证器或预身份验证；新连接才能验证新请求。
- Task 08：结合 DC 票据审核、服务登录审核及文件访问结果，不以单一日志作为完整证据。

## WinLab 开发者附录

### 状态模型

分别维护目录账户、服务主体映射、KDC 签发记录、登录会话、票据缓存、服务会话、资源 ACL、审核策略和事件记录。票据至少包含客户端主体、服务主体、签发时间、到期时间、续订边界及会话密钥引用。模拟界面不得展示真实密钥或真实用户凭据。

模拟协议可以使用不可伪造的内部票据句柄及服务绑定校验，不要求实现真实 ASN.1 编码或密码学互操作。明确区分教学模拟与真实 Kerberos 实现。

### 自动判题与 E2E 验收

1. Alice 域登录后产生独立登录会话和 TGT。
2. TGT 服务主体为对应域的 krbtgt。
3. 首次访问 CIFS 产生与目标服务绑定的票据。
4. 有效票据可复用，不重复产生签发事件。
5. 服务拒绝不属于自己的票据。
6. Alice 通过身份验证并读取教学文件。
7. Bob 通过身份验证但被 ACL 拒绝。
8. 两个用户的票据缓存互相隔离。
9. 清除缓存不删除用户或已有登录会话。
10. 已建立服务会话与票据缓存独立。
11. 过期票据不能用于建立新的服务身份验证会话。
12. 超出时间偏差限制的新 Kerberos 请求失败。
13. 恢复时间后重新申请成功。
14. SPN 查询与 KDC 服务解析使用同一目录数据。
15. 4768、4769、4624 由实际模拟操作及审核配置驱动。
16. 关闭相应审核后，协议行为不变，但对应新审核事件不再生成。

### 实现边界

基础版使用单域、单 DC、密码初始登录、CIFS 服务、虚拟时钟和明确的审核配置。暂不要求跨域 referral、PKINIT、完整 PAC 签名验证、真实网络协议互操作或 NTLM 协商。上述行为尚未对 WinLab 仓库及真实 Windows 环境执行验证，属于教案与开发验收目标。

## 延伸阅读

- RFC 4120：The Kerberos Network Authentication Service (V5)
- Microsoft Open Specifications：MS-KILE、MS-PAC
- Microsoft Learn：klist、setspn、Windows 安全审核事件 4768、4769、4624

下一节：Lab 49 — Kerberos 票据、PAC 与 Windows 授权。
