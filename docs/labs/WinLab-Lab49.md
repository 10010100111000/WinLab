# Lab 49：Kerberos 票据、PAC 与 Windows 授权

## 实验介绍

Alice 是财务部门员工。她登录域成员计算机后，可以直接打开文件服务器上的财务共享目录，而不必再次输入密码。

管理员将 Alice 从财务安全组移除后，她却可能仍然能够通过已经建立的网络会话读取文件。这并不一定意味着管理员的操作失败了：目录成员关系、Kerberos 票据、服务器上的访问令牌以及已经打开的文件句柄具有不同的生命周期。

本节将逐层观察这些状态，理解身份验证如何与 Windows 授权机制衔接。

**前置知识：** Lab 39–41、Lab 43、Lab 48。

**建议时长：** 90–120 分钟。

## 实验环境

| 对象 | 用途 |
|---|---|
| corp.example.com | AD 域，NetBIOS 名称 CORP |
| DC01 | 域控制器、KDC、DNS |
| WS01 | 域成员客户端 |
| FS01 | 域成员文件服务器 |
| alice | 普通域用户，初始属于 GG_Finance |
| bob | 普通域用户，不属于 GG_Finance |
| GG_Finance | 全局安全组 |
| DL_Finance_Read | 域本地安全组，包含 GG_Finance |
| Finance | FS01 上的共享目录 |

实验使用独立快照。Finance 共享权限允许已通过身份验证的用户读取，NTFS DACL 则只向 DL_Finance_Read 授予普通用户读取权限，保留管理员与 SYSTEM 的管理权限。目录中预置无敏感信息的 report.txt。其他 ACE 不应额外授予 Alice 或 Bob 读取权限。

以下命令以 Windows Server 2019 和 Windows PowerShell 为参考。管理命令在具有相应权限且安装 AD 管理模块的会话执行；用户测试在独立普通用户会话执行。输出为预期行为，不是已采集的 WinLab 实测记录。

---

## Task 01：票据不是访问权限

Kerberos 服务票据用于向目标服务证明客户端的身份。服务票据中包含客户端身份、目标服务、有效期、会话密钥等信息。在 Windows AD 环境中，票据通常还携带 PAC。

取得服务票据并不意味着用户可以读取服务提供的所有资源。文件服务器仍然需要检查共享权限和 NTFS 权限。

### 实际操作

在 WS01 分别使用 Alice 和 Bob 登录，在各自的 PowerShell 中执行：

```powershell
whoami
klist get cifs/fs01.corp.example.com
klist
Get-Content '\\fs01.corp.example.com\Finance\report.txt'
```

- `whoami`：显示当前命令执行身份。
- `klist get`：为指定 SPN 请求服务票据。
- `klist`：查看当前登录会话中的 Kerberos 票据缓存。
- `Get-Content`：读取指定文件的内容。

### 观察结果

Alice 与 Bob 均应能够申请 CIFS 服务票据，但只有 Alice 能够读取文件。Bob 的资源访问应因授权不足而失败，而不是因为无法获得票据。

如果两人均无法获得票据，先检查 DNS、SPN、KDC 可达性及时间配置。如果两人均能读取文件，则检查共享权限和 NTFS DACL 是否存在额外授权。

### 练习

1. Bob 能获得服务票据，是否说明他拥有财务目录读取权限？
2. 哪台计算机负责判断 report.txt 的读取权限？

---

## Task 02：认识 Kerberos 票据的结构

票据与 KDC 响应不是同一个数据结构。客户端收到的响应包含票据以及客户端能够使用的加密响应部分。票据自身的加密部分由相应的服务密钥保护。

| 信息 | 作用 |
|---|---|
| Client principal | 客户端主体 |
| Service principal | 目标服务主体 |
| Session key | 客户端与相应服务之间使用的会话密钥 |
| Start time / End time | 票据有效时间范围 |
| Renew till | 可续订票据的续订上限 |
| Flags | 可续订、可转发等票据属性 |
| Authorization data | 授权数据，可包含 PAC |

TGT 的加密部分由 krbtgt 相关密钥保护；普通服务票据由对应服务账户的密钥保护。客户端无需解密票据本身就可以使用它。

### 实际操作

以 Alice 身份执行：

```cmd
klist tgt
klist get cifs/fs01.corp.example.com
klist
```

- `tgt`：查看当前登录会话的 TGT 信息。
- `get`：请求指定服务的票据。

在输出中寻找 Client、Server、Start Time、End Time、Renew Time、Ticket Flags 等字段。比较 TGT 的服务主体与 CIFS 服务票据的服务主体。

### WinLab 教学观察器

建议提供独立的票据结构观察器，展示外层票据、受保护部分和客户端响应部分。它是教学专用界面，不是 Windows 原生工具。不得将其中展示的内部字段伪装成 klist 的真实输出，也不需要展示实际密钥值。

### 练习

1. 为什么 CIFS 服务不能直接把 TGT 当作自己的服务票据使用？
2. 票据的有效期与文件访问权限是否属于同一种信息？

---

## Task 03：PAC 携带了什么？

PAC（Privilege Attribute Certificate，特权属性证书）是微软 Kerberos 扩展中的授权数据结构。它不是 X.509 数字证书，也不是一张单独供用户登录的票据。

PAC 通常包含用户标识、域标识、组成员相关信息以及签名等数据。具体缓冲区随协议版本、账户和请求场景变化。

| 结构或信息 | 含义 |
|---|---|
| KERB_VALIDATION_INFO | 登录验证信息，包含用户 RID、域 SID、组 RID 等 |
| ExtraSids | 额外 SID 信息，具体来源依场景而定 |
| ResourceGroupIds | 在适用场景中携带资源域组信息 |
| PAC_CLIENT_INFO | 客户端名称及相关认证时间信息 |
| PAC_SERVER_CHECKSUM | 与服务密钥相关的完整性保护 |
| PAC_PRIVSVR_CHECKSUM | 与 KDC 密钥相关的完整性保护 |

上述列表不是完整 PAC 格式。现代 Windows 还存在其他签名及缓冲区要求。本节不将所有 PAC 验证过程简化成单一签名检查。

### 实际操作

管理员在 DC01 执行：

```powershell
Get-ADUser alice -Properties memberOf,primaryGroupID |
    Select-Object SamAccountName,SID,memberOf,primaryGroupID
Get-ADGroup GG_Finance | Select-Object Name,SID
Get-ADGroup DL_Finance_Read | Select-Object Name,SID
```

- `-Properties`：请求默认属性集合之外的目录属性。
- `memberOf`：直接组成员关系的反向链接，不包含所有递归关系，也不表示主组。
- `primaryGroupID`：主组 RID。
- `Select-Object`：选择需要展示的字段。

在 WinLab 票据观察器中查看 Alice 的 TGT 和 CIFS 服务票据的授权信息，比较用户 SID、组 RID、完整 SID 与目录对象之间的对应关系。

注意：真实 Windows 的 klist 不会直接列出完整 PAC 内容。资源域本地组可能在服务票据处理阶段加入，不能假设所有组都原样存在于初始 TGT 中。

### 练习

1. 为什么仅查看 memberOf 不能获得完整授权信息？
2. PAC 是否等同于文件服务器的访问令牌？

---

## Task 04：从 PAC 到访问令牌

目标服务器验证服务票据和认证器后，由 Windows 身份验证与安全子系统建立相应的登录安全上下文。访问令牌包含用户 SID、组 SID、特权及其他安全属性。

令牌并不是 PAC 的逐字节复制。目标计算机的本地组、登录类型、用户权限分配和其他安全机制也会影响最终安全上下文。

```text
目录账户及组关系
        ↓
KDC 生成授权数据
        ↓
服务票据携带 PAC
        ↓
目标服务器验证身份并建立安全上下文
        ↓
访问令牌 + 资源安全描述符
        ↓
访问检查结果
```

### 实际操作

在 WS01 的 Alice 会话中执行：

```cmd
whoami /user
whoami /groups
whoami /priv
```

- `/user`：显示当前令牌的用户 SID。
- `/groups`：显示当前令牌的组及其属性。
- `/priv`：显示当前令牌的特权及状态。

随后访问财务共享。管理员在 FS01 查看 SMB 会话：

```powershell
Get-SmbSession | Select-Object SessionId,ClientComputerName,ClientUserName,NumOpens
```

在 WinLab 的服务会话观察器中查看对应的网络登录安全上下文。比较 WS01 的交互式登录令牌和 FS01 的网络登录安全上下文。

`Get-SmbSession` 本身不会展示完整访问令牌；`whoami` 也只展示执行该命令的当前上下文，不能用于直接读取远端 SMB 令牌。

### 练习

1. 同一个域用户在不同服务器上的令牌是否必然完全相同？
2. 为什么不能用 WS01 的 whoami 输出直接证明 FS01 上的有效权限？

---

## Task 05：组成员关系变化为什么不会立即生效？

目录中的组成员关系是当前目录状态，而票据与令牌中的授权信息具有各自的生成时间。管理员修改目录对象，不会直接重写所有已经存在的票据和访问令牌。

### 实际操作

先确认 Alice 可以读取 report.txt，并保持其登录会话和 SMB 会话。管理员在 DC01 执行：

```powershell
Remove-ADGroupMember -Identity GG_Finance -Members alice -Confirm:$false
Get-ADGroupMember GG_Finance
```

- `-Identity`：指定被修改的组。
- `-Members`：指定要移除的成员。
- `-Confirm:$false`：在本实验中关闭交互式确认，仅用于指定测试对象。

回到 Alice 的原有会话，执行：

```powershell
whoami /groups
klist
Get-Content '\\fs01.corp.example.com\Finance\report.txt'
```

记录目录成员关系、现有令牌、票据签发时间以及 SMB 会话标识。

在实验预设的单 DC、未过期票据、既有 SMB 会话仍有效且 ACL 未改变的条件下，原有会话仍可读取文件。这不是所有 Windows 环境中必然出现的结果；如果连接已经重建或授权数据已刷新，应依据实际状态分析。

### 练习

1. 管理员的移除操作是否已经成功？应查看什么证据？
2. 为什么旧令牌中仍可能存在 GG_Finance 的 SID？
3. 目录成员关系变化与修改资源 DACL 有何区别？

---

## Task 06：清除票据、断开会话与重新登录

`klist purge` 清除指定登录会话的 Kerberos 票据缓存，但不会直接销毁当前进程的访问令牌，也不会保证已经建立的 SMB 会话立即断开。

### 实际操作

在 Alice 原有会话中执行：

```cmd
klist purge
whoami /groups
klist
```

记录令牌中的组是否变化。后台服务可能立即重新申请票据，因此不能仅以缓存是否完全为空作为成功条件。

接下来关闭所有访问 Finance 的窗口与文件，在 WS01 删除实验共享连接：

```cmd
net use \\fs01.corp.example.com\Finance /delete
```

如果共享连接不存在或仍有其他连接引用同一服务器，管理员应在 FS01 检查 SMB 会话状态。必要时仅关闭本实验专用会话：

```powershell
Get-SmbSession
# 将 <实验会话ID> 替换为确认属于 Alice 的会话编号
Close-SmbSession -SessionId <实验会话ID> -Force
```

最后注销 Alice，重新登录并执行：

```powershell
whoami /groups
klist get cifs/fs01.corp.example.com
Get-Content '\\fs01.corp.example.com\Finance\report.txt'
```

在单 DC 已完成成员变更、新票据与新服务会话均建立的实验条件下，Alice 应失去财务目录读取权限。

管理员恢复成员关系：

```powershell
Add-ADGroupMember -Identity GG_Finance -Members alice
```

再次注销、登录并建立新 SMB 会话，确认访问恢复。

### 练习

1. 清除票据与注销用户有什么区别？
2. 为什么仅清除票据不足以证明资源权限已撤销？
3. 如何确认访问测试使用的是新的服务会话？

---

## Task 07：票据过期与完整性验证

票据的有效时间限制了它建立新认证上下文的能力。票据过期并不自动等价于所有既有连接立即终止。服务端还需要验证票据与自身的绑定、认证器、时间及适用的完整性要求。

### 实际操作

在 WinLab 中使用虚拟时钟和教学测试夹具，分别观察以下场景：

1. 正常有效的服务票据建立新会话。
2. 服务票据过期后，尝试使用该票据建立新会话。
3. 客户端自动申请新票据后重新访问服务。
4. 由测试夹具提供完整性无效的授权数据，观察验证失败。

这里的测试夹具仅用于模拟验证器的失败分支，不提供票据伪造、真实密钥或真实协议利用功能。

必须区分“旧票据被拒绝”与“客户端自动获得新票据后访问成功”。对于已建立的会话，单独记录服务是否主动终止该会话，不预设必然断开。

### 练习

1. 票据过期后，客户端为什么可能仍能正常打开共享？
2. PAC 签名有效是否代表用户一定拥有文件读取权限？

---

## Task 08：从日志与状态还原授权过程

在真实域环境中，单条日志通常不足以证明完整的身份验证和授权过程。需要结合域控制器、资源服务器及客户端的证据。

### 实际操作

在已启用对应审核子类别的 DC01 上执行：

```powershell
Get-WinEvent -FilterHashtable @{
    LogName='Security'; Id=4768,4769,4728,4729
    StartTime=(Get-Date).AddMinutes(-30)
} | Select-Object TimeCreated,Id,Message
```

在 FS01 上执行：

```powershell
Get-WinEvent -FilterHashtable @{
    LogName='Security'; Id=4624,4625,5140,5145
    StartTime=(Get-Date).AddMinutes(-30)
} | Select-Object TimeCreated,Id,Message
```

- `-FilterHashtable`：使用哈希表指定事件筛选条件。
- `LogName`：日志名称。
- `Id`：事件编号集合。
- `StartTime`：查询起始时间。

| 事件 | 含义 |
|---|---|
| 4768 | Kerberos TGT 请求相关审核 |
| 4769 | Kerberos 服务票据请求相关审核 |
| 4728 / 4729 | 安全全局组添加 / 移除成员 |
| 4624 / 4625 | 登录成功 / 失败 |
| 5140 | 网络共享访问审核 |
| 5145 | 详细文件共享访问检查审核 |

5145 不应被当作所有 NTFS 拒绝的通用证据。文件系统审核还依赖相应审核配置及对象 SACL。成功的网络登录也不意味着文件读取成功。

### 综合练习

根据实验记录建立时间线，依次标记成员移除、旧会话访问、新票据申请、新网络登录和资源拒绝。说明每一项证据能够证明什么、不能证明什么。

---

## 教师参考答案

- Task 01：服务票据证明身份，不授予文件权限；FS01 执行资源访问检查。
- Task 02：TGT 面向票据授予服务；有效期是认证约束，不是资源 ACL。
- Task 03：memberOf 不含完整递归关系和主组；PAC 是授权数据而非最终令牌。
- Task 04：不同主机的本地安全状态可能不同；whoami 仅反映当前上下文。
- Task 05：通过目录查询确认成员已移除；已有令牌不会自动更新；修改 ACL 可能影响后续访问检查，但已有句柄另有生命周期。
- Task 06：purge 清除缓存，注销结束登录会话；通过新会话 ID、签发时间和登录事件验证状态刷新。
- Task 07：客户端可能自动续订或重新申请；完整性验证与资源授权是独立检查。
- Task 08：组变更事件证明目录操作，票据事件证明申请过程，登录事件证明登录结果，资源访问结果需结合对应审核与实际操作。

## WinLab 开发附录

### 底层状态模型

| 状态 | 必须独立维护的信息 |
|---|---|
| Directory | 用户 SID、组 SID、成员关系、对象版本 |
| Ticket | 客户端、服务、签发时间、有效期、授权数据快照、验证状态 |
| LogonSession | 主机、LUID、登录类型、身份、票据缓存引用 |
| Token | 用户 SID、组 SID 与属性、特权、生成时间 |
| ServiceSession | 服务主体、客户端、服务端安全上下文、建立时间 |
| Resource | 共享 ACL、NTFS DACL、文件及打开句柄 |
| Audit | 事件来源、时间、主体、结果、关联标识 |

票据和令牌中的授权数据必须是快照，不能在显示时直接重新查询当前目录组成员关系。服务端令牌生成需要考虑目标主机的本地组和安全配置。教学观察器应明确区分模拟内部状态与 Windows 原生命令输出。

### 自动判题依据

每个 Task 使用状态断言及真实模拟操作结果，不以命令字符串、固定输出或页面点击次数作为唯一依据。组关系变化前后应比较同一对象 SID、不同时间的票据和令牌快照，以及服务会话 ID。

### E2E 验收清单

1. Alice 与 Bob 均可获得正常 CIFS 服务票据。
2. Alice 可以读取实验文件，Bob 被拒绝。
3. TGT 与服务票据具有不同目标主体。
4. PAC 用户标识与目录用户 SID 一致。
5. 嵌套组授权可由实际成员关系计算。
6. 客户端交互式令牌与服务器网络上下文独立存在。
7. 移除组成员后目录查询立即反映单 DC 新状态。
8. 旧票据授权快照不被目录修改直接重写。
9. 旧令牌不被目录修改直接重写。
10. 保持有效旧服务会话时可验证预设的旧授权行为。
11. purge 不直接改变已有令牌。
12. purge 不直接删除服务器 SMB 会话。
13. 新登录、新票据、新服务会话建立后访问被拒绝。
14. 恢复组成员并刷新上下文后访问恢复。
15. 过期票据及完整性无效测试票据不能直接建立新认证上下文。
16. 审核事件由实际状态转换产生，并遵循审核配置。

### 实现边界

基础版本采用单域、单 DC、CIFS 服务及虚拟时钟。无需实现真实 Kerberos 密码学互操作、完整 NDR PAC 编码或全部 Windows PAC 扩展。完整性验证可以使用明确标记的模拟验证状态，但不能把模拟结果称为真实密码学验证。跨域资源组、信任过滤和完整 PAC 签名链留待后续扩展。

当前教案未核对 WinLab 仓库实现，也未执行真实 Windows 或 WinLab E2E 测试。上述内容是教学设计和验收目标。

## 延伸阅读

- Microsoft Open Specifications：[MS-PAC](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/)
- Microsoft Open Specifications：[MS-KILE](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/)
- Microsoft Learn：[klist](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/klist)

下一节：Lab 50 — 服务账户与 SPN。
