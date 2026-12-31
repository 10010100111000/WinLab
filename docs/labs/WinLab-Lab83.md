# Lab 83 — 跨域 Kerberos 身份验证与 Referral TGT

## 实验介绍

用户在自己的域完成登录后，不需要在资源域重新建立账户。跨域 Kerberos 通过信任路径获得目标域认可的票据，再由目标域签发服务票据。资源服务器最终依据访问令牌和 ACL 判断访问权限。

本实验面向已完成 Lab 82 的初学者。预计 60–90 分钟。

## 实验环境

| 主机 | 所属域 | 职责 |
|---|---|---|
| DC01 | corp.example.com | 林根域 KDC、DNS |
| DC02 | dev.corp.example.com | 子域 KDC、DNS |
| PC01 | dev.corp.example.com | Alice 的客户端 |
| FS01 | corp.example.com | SMB 文件服务器 |

- 父子域双向传递信任正常，DNS 和时间正常。
- DEV\alice 为普通用户；CORP\DL-Projects-Read 为域本地安全组，包含 Alice（也可通过全局组嵌套）。
- FS01 上 Projects 共享及 NTFS ACL 均允许该组读取，另有测试文件 readme.txt。
- 使用独立快照；不使用真实企业凭据。
- 以下输出为预期现象，不是实测记录。WinLab 专用控制项属于拟实现功能，不是 Windows 命令。

## Task 1 — 确认账户域与资源域

在 PC01 以 DEV\alice 登录，打开命令提示符：

```cmd
whoami
whoami /user
nltest /dsgetdc:dev.corp.example.com
nslookup fs01.corp.example.com
```

- `/user`：显示当前账户及 SID。
- `/dsgetdc:<域>`：通过 DC Locator 查找指定域的域控制器。
- `nslookup`：检查目标主机名能否解析。

在管理终端使用“Active Directory 用户和计算机”分别连接两个域，观察 Alice 仅存在于研发域。记录两个域的 SID 前缀。

**问题：** Alice 访问总部文件服务器时，是否需要总部域创建同名账户？

**预期：** 不需要。相同用户名也不代表相同 SID。

## Task 2 — 观察本域 TGT

在 Alice 的会话中运行：

```cmd
klist
klist tgt
```

`klist` 列出当前登录会话的缓存票据；`tgt` 显示初始 TGT 的相关信息。

记录 Client、Server、Start Time、End Time 和 KerbTicket Encryption Type。初始 TGT 的服务主体预期为 `krbtgt/DEV.CORP.EXAMPLE.COM`，客户端身份仍为 Alice。

TGT 用于向 KDC 请求其他票据，并非直接提交给文件服务器的服务票据。票据的有效期也不同于账户密码有效期。

**问题：** 文件服务器是否直接使用研发域的初始 TGT 完成 SMB 身份验证？

## Task 3 — 请求跨域服务票据

使用主机完整域名，避免以 IP 访问导致认证机制变化。在独立实验会话中执行：

```cmd
klist get cifs/fs01.corp.example.com
klist
```

- `get`：请求指定 SPN 的 Kerberos 票据。
- `cifs`：SMB 文件服务使用的服务类。
- `fs01.corp.example.com`：目标主机的完整 DNS 名称。

预期观察到跨域转介 TGT 和目标 CIFS 服务票据；实际缓存展示取决于客户端实现及既有缓存状态。若缓存未展示中间票据，使用实验协议观察器确认，不凭空补造输出。

### 协议过程

1. 客户端使用研发域 TGT 向研发域 KDC 请求目标服务。
2. 研发域 KDC 根据目标域和信任路径签发指向总部域的 Referral TGT。
3. 客户端将 Referral TGT 提交给总部域 KDC。
4. 总部域 KDC 验证转介票据，处理授权数据并签发 CIFS 服务票据。
5. 客户端使用服务票据向 FS01 进行 Kerberos 身份验证。

Referral TGT 预期服务主体为 `krbtgt/CORP.EXAMPLE.COM`，签发来源为研发域；目标服务票据的服务主体为 `cifs/fs01.corp.example.com`。

注意：这里的跨域 TGT 不代表 Alice 在总部域重新进行了 AS 登录。

## Task 4 — 理解不同票据的密钥边界

在 WinLab 协议观察器中选中本次请求，逐项查看票据类型、签发域、目标主体、加密类型及密钥用途标签。不得展示真实密钥材料。

| 票据 | 保护票据的长期密钥 |
|---|---|
| 本域 TGT | 研发域 krbtgt 账户密钥 |
| 跨域 Referral TGT | 对应信任方向的域间信任密钥 |
| CIFS 服务票据 | 目标 SPN 对应服务账户密钥（通常为 FS01 计算机账户） |

票据内部还包含会话密钥。长期密钥和会话密钥的用途不同，不应混为一谈。

**问题：** 为什么总部域 KDC 可以处理研发域签发的转介票据，却不需要研发域 krbtgt 的长期密钥？

## Task 5 — PAC 与跨域身份

在协议观察器中查看授权数据摘要（仅模拟可见字段）：

- 用户 SID 及账户域 SID。
- 账户域组成员关系。
- 目标资源域的域本地组授权信息（适用时）。
- PAC 验证状态。

PAC（Privilege Attribute Certificate，特权属性证书）携带 Windows 授权所需的信息。跨域处理可能涉及 PAC 验证、过滤及资源域组信息补充，具体取决于信任类型与配置。

在 PC01 执行：

```cmd
whoami /groups
```

这是客户端当前访问令牌的组列表，不是远程 FS01 网络登录令牌的直接转储。通过 WinLab 服务端令牌观察器对比 FS01 为本次网络登录建立的授权上下文。

**问题：** 跨域后 Alice 的原始用户 SID 是否会变成总部域 SID？

## Task 6 — 访问资源并区分认证与授权

```cmd
dir \\fs01.corp.example.com\Projects
type \\fs01.corp.example.com\Projects\readme.txt
```

`dir` 枚举目录，`type` 读取文本文件。预期读取成功。

由教师在 FS01 使用“计算机管理 → 共享文件夹 → 共享”及文件属性的“安全”选项卡检查共享和 NTFS 权限。也可使用：

```cmd
icacls D:\Shares\Projects
```

随后教师撤销测试目录对 DL-Projects-Read 的 NTFS 读取授权，保留信任、SPN 和共享配置。重新访问，预期访问被拒绝，而已有服务票据仍可能有效。必要时关闭既有文件句柄并建立新会话。

恢复 ACL 后再次验证。

**问题：** 已经取得 CIFS 服务票据，为什么仍可能收到 Access is denied？

## Task 7 — 对照故障实验

每次仅改变一个条件，使用独立快照或新的实验登录会话，避免缓存干扰。

| 故障 | 预期观察 | 排查方向 |
|---|---|---|
| 目标 DNS 记录不可解析 | 主机定位或访问失败 | DNS |
| 信任路径不可用 | 新跨域票据请求失败 | 信任状态、KDC |
| 目标服务 SPN 无法解析 | 服务票据请求失败 | SPN 注册 |
| 目标目录 ACL 不允许 | 票据可能正常，资源访问失败 | 授权 |

管理终端可执行：

```powershell
Get-ADTrust -Filter * -Server dc02.dev.corp.example.com
```

```cmd
setspn -L CORP\FS01$
klist
```

- `-Filter *`：查询全部匹配的信任对象。
- `-Server`：指定查询使用的目录服务器。
- `setspn -L`：列出指定账户的 SPN。CIFS 可能通过 HOST 服务类映射解析，不应仅因未显式列出 CIFS 就判断故障。

WinLab 中应提供受控故障开关；真实 Windows 不建议为了本实验破坏生产信任或 SPN。

## Task 8 — 综合判断

教师提供一组新的模拟记录：Alice 本域 TGT 有效，跨域 Referral TGT 已签发，目标 CIFS 票据已签发，FS01 返回访问拒绝。

学员按顺序回答：

1. 哪些 KDC 已经参与身份验证？
2. 哪个阶段已经成功？
3. 下一步应检查哪个资源的权限？
4. 为什么不应该直接重建域信任？

提交票据列表、故障判断和 ACL 检查结果。不得提交密钥或密码。

## 教师参考答案

1. 跨域访问不需要在资源域创建同名账户。
2. 本域 TGT 用于向 KDC 请求票据，不能代替 CIFS 服务票据。
3. Referral TGT 通过域间信任密钥建立目标 KDC 可验证的转介路径。
4. 用户原始 SID 保持不变，资源域可根据规则补充授权组信息。
5. 身份验证成功不代表资源访问授权成功。
6. 综合题优先检查服务端授权上下文、共享权限和 NTFS ACL，不应无证据地重建信任。

## 环境恢复

- 恢复 Projects 原始 ACL、DNS、SPN 和信任状态。
- 关闭实验 SMB 会话，使用新的登录会话重测；必要时在专用测试会话执行 `klist purge` 清除票据缓存（会影响该会话的其他 Kerberos 访问）。
- 确认 Alice 能重新获得服务票据并读取测试文件。
- 恢复实验快照，清除教学观察器的临时记录。

## WinLab 底层验收要求

1. 两个域拥有独立 SID、KDC 和 krbtgt 密钥身份。
2. 信任方向与路径参与票据请求决策。
3. 本域 TGT、Referral TGT、服务票据为不同数据类型或具有明确语义的结构。
4. 转介票据由正确来源 KDC 签发，目标 KDC 验证信任方向和密钥身份。
5. 客户端自动跟随转介，而不是直接向任意域请求服务票据。
6. 服务票据绑定目标 SPN 和对应服务账户。
7. 票据缓存按登录会话隔离，具有有效期及清理行为。
8. PAC 保留原始账户 SID，资源域组信息按实际作用域规则处理。
9. 客户端令牌与服务端网络登录令牌分别建模。
10. 服务端认证与共享、NTFS 授权检查相互独立。
11. DNS、信任、SPN、ACL 故障具有可区分的结果。
12. 协议观察器展示实际模拟事件，不使用预先写死的成功流程。
13. 提供确定性测试，覆盖成功路径、无信任路径、无服务票据和授权拒绝。
14. 实验重置恢复目录、票据缓存和服务状态，不泄露密钥材料。

当前教学范围为同林父子域。真实 ASN.1 编码、完整 PAC 签名、林间 SID 过滤和选择性身份验证可作为后续实现阶段；若尚未实现，应在界面明确标注模拟边界。本教案尚未对照 WinLab 当前源码、CI 或 Windows Server 2019 实机验证。
