# Lab 85 — 林间信任与跨林资源访问

## 实验介绍

企业合并后，两个组织可以保留独立的目录和账户，通过信任关系实现跨林身份验证。本实验要求学员分别观察信任、身份验证限制和资源授权，理解三者不是同一件事。

## 实验环境

| 主机 | 所属林 | 用途 |
|---|---|---|
| DC01 | corp.example.com | CORP 林根域 DC、GC、DNS |
| DC02 | partner.example.net | PARTNER 林根域 DC、GC、DNS |
| FS01 | corp.example.com | 项目文件服务器 |
| PC01 | partner.example.net | 员工客户端 |

预置 PARTNER 用户 carol、dave，安全全局组 GG-Project（仅 carol 为成员），CORP 域本地安全组 DL-Project-Read。FS01 提供 Projects 共享，测试文件 plan.txt。两个林使用不同的域 SID，林功能级别为 Windows Server 2016（Windows Server 2019 可使用该级别）。使用独立实验快照，预置双向 DNS 条件转发、时间同步及管理账户。初始无林间信任。

以下输出均为预期观察，不是实机采集结果。WinLab 网络开关和观察器属于拟议教学功能。

## Task 1 — 认识两个独立的林

分别在两个林的管理终端执行：

```powershell
Get-ADForest | Select-Object Name,RootDomain,ForestMode,Domains
Get-ADDomain | Select-Object DNSRoot,NetBIOSName,DomainSID
```

打开“Active Directory 域和信任关系”（`domain.msc`），观察两个林各自的域结构。

记录林根域、域 SID 和功能级别。注意 DNS 名称相似与否不能决定两个域是否属于同一林。

**知识检查：** 两个林建立信任后是否会合并目录数据库？不会。信任不改变各自的林成员关系。

## Task 2 — 建立单向林信任

在 CORP 林根域的“Active Directory 域和信任关系”中，右击域名，选择“属性”→“信任”→“新建信任”。输入 `partner.example.net`，选择林信任、单向传出信任。使用实验管理员凭据配置双方，选择林范围身份验证作为第一阶段基线。若模拟器尚无向导，可由教师加载等价信任快照。

从 CORP 的角度，传出信任表示 CORP 信任 PARTNER 的身份；PARTNER 用户可以尝试访问 CORP 资源，反向访问并不会自动成立。

在两侧分别执行：

```powershell
Get-ADTrust -Filter * | Format-Table Name,Direction,ForestTransitive,SelectiveAuthentication
```

- `-Filter *`：枚举当前查询域中的信任对象。
- `Direction`：从当前域观察的信任方向。
- `ForestTransitive`：是否具有林传递性。

预期 CORP 显示 Outbound，PARTNER 显示 Inbound。林信任可覆盖双方林中的域，但不会自动延伸至第三个独立林。

对比外部信任：外部信任建立在指定域之间，通常为非传递性；林信任建立在林根域之间，支持双方林范围的信任路径。不要将两者同时配置到本实验同一对域上。

## Task 3 — 外部安全主体与资源组

在 CORP 的“Active Directory 用户和计算机”中打开 DL-Project-Read 的属性，在“成员”选项卡添加 PARTNER 的 GG-Project。对象选择器中切换位置至受信任域。

打开“查看”→“高级功能”，观察 ForeignSecurityPrincipals 容器。使用命令查询：

```powershell
Get-ADObject -SearchBase 'CN=ForeignSecurityPrincipals,DC=corp,DC=example,DC=com' -LDAPFilter '(objectClass=foreignSecurityPrincipal)' -Properties objectSid
Get-ADGroupMember -Identity 'DL-Project-Read'
```

- `-SearchBase`：限制搜索起点。
- `-LDAPFilter`：使用 LDAP 过滤表达式。
- `-Properties objectSid`：额外读取 SID 属性。

预期出现代表外部组 SID 的 foreignSecurityPrincipal 对象。它不是新建的 CORP 用户，不具有独立的登录密码。跨林成员查询若因名称解析或 ADWS 不可用而失败，可直接读取组的 `member` 属性观察 DN。

尝试将外林全局组加入 CORP 通用组，预期因组作用域限制而失败。跨林授权使用资源域的域本地组承接外部主体。

## Task 4 — 配置资源授权并验证

在 FS01 上以管理员身份打开项目目录的“属性”→“安全”→“编辑”，为 CORP\\DL-Project-Read 授予读取和执行权限。保留 SYSTEM 和管理员权限，确认没有其他宽泛 ACE 为测试用户提供读取权限。共享权限允许测试用户读取，最终访问仍受 NTFS ACL 限制。

```cmd
icacls D:\Projects
```

分别使用 carol 和 dave 的独立登录会话访问：

```cmd
dir \\FS01.corp.example.com\Projects
type \\FS01.corp.example.com\Projects\plan.txt
```

预期 carol 成功、dave 被拒绝。两人均来自受信任林，但只有 carol 通过组嵌套获得资源授权。

在 PC01 使用 `klist` 观察跨林票据。客户端的 `whoami /groups` 不应被当作 FS01 服务端网络登录令牌的完整证据；使用 WinLab 服务端令牌观察器查看资源域组 SID。

## Task 5 — 启用选择性身份验证

在 CORP 林根域的信任属性中，将对 PARTNER 的身份验证范围改为“选择性身份验证”。保持文件 ACL 不变。

结束已有 SMB 会话，在专用测试登录会话中执行 `klist purge` 清除票据，再请求访问 FS01。注意清除票据不会自动销毁已有 SMB 会话或访问令牌。

预期 carol 的新跨林身份验证受到限制，即使文件 ACL 仍授予读取权限。

```powershell
Get-ADTrust -Identity 'partner.example.net' | Select-Object Name,Direction,SelectiveAuthentication
```

`-Identity` 指定需要查询的信任对象。

## Task 6 — Allowed to Authenticate

在 CORP 的“Active Directory 用户和计算机”中开启高级功能，找到 FS01 计算机对象，打开“属性”→“安全”→“高级”。为 PARTNER\\GG-Project 添加允许 ACE，授予“允许进行身份验证”（Allowed to Authenticate）扩展权限，作用范围为此对象。

重新建立 carol 的测试会话，访问 Projects 共享。预期成功。dave 仍不能通过该身份验证限制。

随后仅撤销 DL-Project-Read 的文件读取 ACE，保持 Allowed to Authenticate 不变，再次访问。预期身份验证可以成功，但文件访问被拒绝。

使用 `dsacls` 查看计算机对象的 ACL：

```cmd
dsacls "CN=FS01,OU=Servers,DC=corp,DC=example,DC=com"
```

实际 DN 以实验环境为准。此命令读取目录对象 ACL，不是 FS01 文件系统 ACL。

## Task 7 — 理解 SID Filtering

SID 过滤用于限制跨信任边界传递的授权 SID，避免目标林无条件接受不应由来源林声明的身份。它不是普通文件 ACL，也不等同于选择性身份验证。

使用只读命令观察信任属性：

```powershell
Get-ADTrust -Identity 'partner.example.net' | Format-List Name,TrustType,ForestTransitive,SIDFilteringForestAware,SIDFilteringQuarantined,SelectiveAuthentication
```

教师在 WinLab 协议观察器加载两组预置的合成授权数据：正常来源林用户及组 SID；不符合当前信任边界规则的目标林特权 SID。观察后者不能被作为有效授权 SID 接受。这里不要求学员构造真实票据或修改 SIDHistory，也不关闭生产安全机制。

注意：实际 SID 过滤按信任边界类型、SID 类别和协议规则处理，不能简化为“所有外林 SID 一律删除”。模拟器若仅实现有限规则，必须明确标注范围。

## Task 8 — 综合故障排查

教师依次加载四个独立故障快照，每次只改变一个条件：

| 故障 | 检查点 | 预期现象 |
|---|---|---|
| DNS 解析失败 | Resolve-DnsName | 无法定位服务或 KDC |
| 信任方向错误 | Get-ADTrust | 缺少所需跨林身份验证路径 |
| 缺少 Allowed to Authenticate | FS01 计算机对象 ACL | 选择性身份验证阻止新会话 |
| 缺少资源读取权限 | icacls、共享权限 | 身份验证成功，资源访问失败 |

```powershell
Resolve-DnsName FS01.corp.example.com
Resolve-DnsName -Type SRV _kerberos._tcp.corp.example.com
```

```cmd
klist get cifs/FS01.corp.example.com
```

`-Type SRV` 查询服务定位记录；`klist get` 请求指定 SPN 的服务票据。票据请求成功并不证明文件可读。要求学员提交每个故障的观察证据、失败层次及最小修复方案，而不是直接扩大权限。

## 教师参考答案

1. CORP 传出信任意味着 CORP 接受 PARTNER 身份；资源访问方向与信任箭头相反。
2. FSP 是外部 SID 在本地域中的目录表示，不是本地账户副本。
3. 林范围身份验证不代表自动拥有文件权限。
4. 选择性身份验证要求对目标服务对应账户具备适用的 Allowed to Authenticate 权限，本实验为 FS01 计算机对象。
5. SID 过滤约束跨边界授权数据，不能替代资源 ACL。
6. 已有票据、服务端会话和令牌可能保留旧状态，验证策略变更应使用新会话。
7. 外部信任不等于林信任，林信任也不自动传递至第三个林。

## 环境恢复

优先恢复两个林及客户端、文件服务器的同一组初始快照，清除实验会话。若采用手动恢复，撤销本节新增文件 ACE、计算机对象扩展权限和组成员关系，再通过管理工具删除本节创建的双方信任；不得删除预置系统组或任意 FSP。恢复 DNS、时间和测试账户初始状态。重新验证无跨林信任且本域访问正常。

## WinLab 底层实现与验收

- [ ] 两个独立林拥有不同域 SID、目录分区、配置与架构身份。
- [ ] 信任对象具有双方方向、类型及传递性属性，查询结果与真实状态关联。
- [ ] 林信任路径不自动跨越第三林；外部信任仅覆盖指定域。
- [ ] 外部主体通过 SID 引用及 FSP 对象表示，不复制外部账户密码。
- [ ] 组成员校验拒绝不合法的跨林通用组嵌套。
- [ ] 跨林 Kerberos 依赖有效信任路径和独立密钥身份。
- [ ] 选择性身份验证开关影响新的服务身份验证请求。
- [ ] Allowed to Authenticate 使用目录对象 ACL 扩展权限检查，而非文件 ACL。
- [ ] 资源域组展开进入服务端授权上下文。
- [ ] 共享权限与 NTFS ACL 独立判断。
- [ ] SID 过滤观察器对预置正负测试数据产生不同结果，并标注模拟范围。
- [ ] 已有会话与新会话分别维护，策略变更不凭空重写旧令牌。
- [ ] GUI、PowerShell 查询和协议观察器共享同一状态模型。
- [ ] 四类故障均可独立复现、修复及重置。

本教案为教学设计，未核对 WinLab 仓库、CI 或 Windows Server 2019 实机输出。完整林间 Kerberos、真实信任密钥协商、名称后缀路由和 MS-PAC 全部 SID 过滤规则可分阶段实现，不应将简化模型标为完整协议实现。
