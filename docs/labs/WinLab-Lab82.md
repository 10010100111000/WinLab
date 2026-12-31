# Lab 82 — Active Directory 信任关系基础

## 实验介绍

一个用户不必在每个需要访问的域中分别拥有账户。域之间可以建立信任，使资源所在域接受其他域的身份验证结果。信任并不意味着用户自动拥有资源权限。本实验将身份验证、信任方向和授权分开观察。

## 实验环境

以 Windows Server 2019 为行为参考，使用 WinLab 独立实验快照。以下名称及数据均为教学预置，不代表当前项目已实现。

| 对象 | 配置 |
|---|---|
| 林根域 | corp.example.com，DC01 |
| 子域 | dev.corp.example.com，DC02 |
| 第二子域 | sales.corp.example.com，DC03 |
| 独立林 | partner.example.net，DC04 |
| 客户端 | DEV-PC01，加入 dev 域 |
| 文件服务器 | FS01，加入 corp 域 |
| 用户 | DEV\\alice、SALES\\bob、PARTNER\\carol |
| 资源 | \\FS01.corp.example.com\Projects |

预置父子域双向可传递信任；独立林初始没有信任。Projects 共享权限允许 Authenticated Users 读取，NTFS 初始仅允许实验管理员访问。各测试使用独立登录会话，避免已有票据或 SMB 会话影响结果。所有账户均为虚构实验账户。

## Task 1 — 认识域边界

打开“Active Directory 用户和计算机”（dsa.msc），分别连接 corp 和 dev 域，找到 alice。

```powershell
Get-ADUser alice -Server DC02.dev.corp.example.com -Properties SID
Get-ADDomain -Server DC02.dev.corp.example.com | Select-Object DNSRoot,DomainSID,ParentDomain
Get-ADForest -Server DC01.corp.example.com | Select-Object RootDomain,Domains
```

参数：`-Server` 指定目录查询目标；`-Properties` 请求额外属性；`Select-Object` 选择输出字段。

观察：alice 的 SID 具有 dev 域的 SID 前缀；两个域的 DomainSID 不同，但同属一个林。父域管理员与子域普通用户不是同一个身份。

问题：加入同一个林是否会使两个域共享同一个域 SID？记录实际输出。

## Task 2 — 查看父子域信任

打开“Active Directory 域和信任关系”（domain.msc），右击 corp.example.com，选择“属性”→“信任”。查看传入和传出信任，再切换到 dev 域观察。

```powershell
Get-ADTrust -Filter * -Server DC01.corp.example.com |
    Select-Object Source,Target,Direction,IntraForest,ForestTransitive
nltest /domain_trusts /all_trusts /v
```

参数：`-Filter *` 枚举信任对象；`/domain_trusts` 查询域信任；`/all_trusts` 包含直接及间接信任相关信息；`/v` 输出详细信息。

预期：父子域之间自动建立双向、可传递信任。`ForestTransitive` 表示林信任相关属性，不能单独用来判断父子域信任是否可传递。

问题：父子域双向信任是否需要管理员逐个手工建立？

## Task 3 — 理解单向信任的方向

设 A 为资源域，B 为账户域。A 信任 B，意味着 B 中的身份可以在满足其他条件时访问 A 的资源，而不是 A 的用户自动访问 B 的资源。

从 A 的视角，这是传出信任（Outbound）；从 B 的视角，这是传入信任（Inbound）。

使用 WinLab 教学拓扑面板（拟实现功能），建立 corp 信任 partner 的单向外部信任。此操作不是 Windows 原生命令。若使用真实 Windows，需在“Active Directory 域和信任关系”中新建外部信任，并由两侧管理员完成配置。

分别从两个域查询：

```powershell
Get-ADTrust -Filter * -Server DC01.corp.example.com | Select-Object Source,Target,Direction
Get-ADTrust -Filter * -Server DC04.partner.example.net | Select-Object Source,Target,Direction
```

预期：同一关系从两侧观察方向相反。partner 用户可以尝试访问 corp 资源；反向访问不能仅凭该信任成立。实验预置域范围身份验证、DNS 可达和有效信任密钥。

问题：如果要允许 corp 用户访问 partner 的资源，应由哪一方信任哪一方？

## Task 4 — 信任不等于资源权限

恢复初始快照。在 DEV-PC01 以 alice 登录，确认当前身份：

```cmd
whoami /user
whoami /groups
 dir \\FS01.corp.example.com\Projects
```

`/user` 显示当前用户 SID；`/groups` 显示当前访问令牌中的组；`dir` 尝试列出共享目录内容。

预期：alice 具有跨域身份验证路径，但目录访问被拒绝。不能仅根据 Access Denied 判断信任失败。

在 FS01 上以实验管理员身份打开 Projects 文件夹“属性”→“安全”→“编辑”→“添加”，将位置切换到 dev 域，添加 DEV\\alice 并授予读取和执行权限。保持共享权限不变。

重新使用 alice 会话访问目录，预期可以读取但不能写入。检查：

```cmd
icacls D:\Shares\Projects
```

`icacls` 显示指定路径的 DACL。注意共享权限与 NTFS 权限均参与远程访问判断。

问题：修改 ACL 前后，信任关系是否发生了变化？

## Task 5 — 理解传递性

在拓扑中观察 dev 与 sales 两个子域。两者没有直接信任对象，但可以通过林根域建立跨域身份验证路径。

```powershell
Get-ADTrust -Filter * -Server DC02.dev.corp.example.com
Get-ADTrust -Filter * -Server DC03.sales.corp.example.com
```

使用预置的 sales 测试共享，在 dev 用户获得明确读取授权后测试访问。预期：不必创建 dev 与 sales 之间的直接信任。

再观察 corp 与 partner 的外部信任：外部信任是非传递的，不能据此推断 dev 或 sales 与 partner 之间自动形成信任。

问题：信任路径存在与直接信任对象存在有什么区别？

## Task 6 — 从目录对象观察信任

打开“ADSI 编辑器”（adsiedit.msc），连接默认命名上下文，展开 CN=System，查看 trustedDomain 对象。仅进行只读观察。

```powershell
$base = (Get-ADDomain -Server DC01.corp.example.com).DistinguishedName
Get-ADObject -Server DC01.corp.example.com -SearchBase "CN=System,$base" `
    -LDAPFilter '(objectClass=trustedDomain)' `
    -Properties trustPartner,trustDirection,trustType,trustAttributes |
    Select-Object Name,trustPartner,trustDirection,trustType,trustAttributes
```

参数：`-SearchBase` 限制搜索起点；`-LDAPFilter` 使用 LDAP 过滤器；`-Properties` 指定额外属性。

trustDirection：1 表示传入，2 表示传出，3 表示双向（从对象所在域视角）。trustAttributes 是位标志集合，不应将其当成单一枚举。

问题：为什么同一单向信任在两个域的 TDO 中方向不同？

## Task 7 — 观察跨域 Kerberos

在 alice 的独立实验会话中访问已授权的总部共享，使用完整 DNS 名称。

```cmd
klist
klist get cifs/FS01.corp.example.com
klist
```

`klist` 查看当前登录会话的 Kerberos 票据；`get` 请求指定 SPN 的服务票据。

预期：在正常 Kerberos 路径下可观察跨域 referral TGT 和目标 CIFS 服务票据。具体缓存条目依赖已有票据及实现。若发生 NTLM 回退，不应将结果当作 Kerberos 验收通过。

本节只观察票据所属域和服务名称，不涉及票据伪造、密钥提取或真实凭据。

问题：目标服务票据与跨域 referral TGT 的用途是否相同？

## Task 8 — 综合故障排查

教师依次注入以下独立故障，每次恢复基线后再进行下一项：

| 故障 | 观察与排查 |
|---|---|
| DNS 无法定位目标域 | 检查 DNS SRV 记录和 DC Locator |
| 单向信任方向错误 | 从两侧检查 Direction |
| 信任密钥不匹配 | 观察信任验证失败，不能仅凭 TDO 存在判断健康 |
| 文件 ACL 缺少用户权限 | 身份验证可成功，但资源访问被拒绝 |

```powershell
Resolve-DnsName -Type SRV _ldap._tcp.dc._msdcs.corp.example.com
Get-ADTrust -Filter * -Server DC01.corp.example.com
```

```cmd
nltest /dsgetdc:corp.example.com
klist
```

`-Type SRV` 查询服务定位记录；`/dsgetdc` 定位指定域的 DC。记录失败发生在发现、信任、身份验证还是授权阶段。不要把所有故障统一归类为密码错误。

## 教师参考答案

1. 各域具有独立 DomainSID；同林不等于同域。
2. 父子域信任在建立子域时自动创建，双向且可传递。
3. 资源域 partner 应信任账户域 corp。
4. ACL 修改不会改变信任关系。
5. 直接信任是目录中保存的关系；传递路径可以经过中间域。
6. 方向始终相对于本地域定义，因此两侧相反。
7. referral TGT 用于向其他域 KDC 继续请求票据；服务票据用于访问目标服务。
8. 应按 DNS、DC 定位、信任、身份验证、授权逐层排查。

## 环境恢复

恢复实验快照，删除本节创建的外部信任及测试授权，恢复 DNS、信任密钥和服务状态，清除实验会话及票据缓存。重新验证父子域信任和初始资源访问拒绝状态。不得删除预置父子域信任。

## WinLab 底层验收要求

- [ ] 每个域具有独立 DomainSID、命名上下文和 KDC 身份。
- [ ] 父子域自动生成双向可传递信任。
- [ ] TDO 按本地域视角存储方向和属性。
- [ ] 单向外部信任不允许反向身份验证路径。
- [ ] 非传递信任不被当作任意图路径传播。
- [ ] 同林兄弟域可通过父域建立有效路径。
- [ ] 信任状态与信任对象存在状态分离。
- [ ] DNS/DC Locator 故障独立于信任故障。
- [ ] 跨域身份保留原账户 SID，不重新创建本地用户。
- [ ] 资源授权独立检查共享权限和 NTFS DACL。
- [ ] 跨域票据与服务票据在会话中可分别观察。
- [ ] 不将 NTLM 回退冒充 Kerberos 成功。
- [ ] 实验支持独立会话和确定性快照恢复。
- [ ] GUI 与命令查询使用同一底层信任状态。

## 实现边界

本教案是目标行为设计，未核对当前 WinLab 源码、CI 或 Windows Server 2019 实机。优先实现同林父子域和信任方向模型，再扩展独立林外部信任。完整 Netlogon 信任协议、林信任名称后缀路由、SID filtering、选择性身份验证和跨林 PAC 验证留待后续实验。未实现的操作应明确标记，不得返回虚构成功结果。
