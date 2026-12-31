# Lab 81 — 只读域控制器（RODC）与密码复制策略（PRP）

## 实验介绍

分支机构需要本地身份验证，但不一定具备总部机房的安全条件。RODC 保存只读目录副本，并按照密码复制策略决定哪些账户的凭据可以缓存。只读并不意味着服务器没有敏感数据，也不意味着它不能提供 Kerberos 服务。

本实验使用独立快照。以下结果为 Windows Server 2019 语义下的教学预期，非 WinLab 已通过的实测结果。

## 实验环境

| 对象 | 用途 |
|---|---|
| corp.example.com | 单域林 |
| DC01 | 总部可写 DC、DNS、GC |
| RODC01 | 分支机构 RODC、DNS、GC |
| BR-PC01 | 已加入域的分支客户端 |
| branch-alice | 允许缓存的普通用户 |
| branch-bob | 不允许缓存的普通用户 |
| branch-tech | 分支服务器维护人员 |
| GG-Branch-Cache | 允许缓存的实验组 |
| GG-Branch-NoCache | 拒绝缓存的实验组 |

预先创建上述对象，确保测试用户不属于特权组，BR-PC01 的计算机账户允许缓存并已预填充。总部和分支之间的链路可通过 WinLab 实验控制器断开和恢复；这不是 Windows 原生命令。所有测试使用实验账户。

## Task 1 — 识别只读域控制器

打开“服务器管理器 → 工具 → Active Directory 用户和计算机”，进入 Domain Controllers OU，找到 DC01 和 RODC01。再打开“Active Directory 站点和服务”，查看两台服务器的 NTDS Settings 对象。

```powershell
Get-ADDomainController -Filter * -Server DC01 |
    Select-Object HostName,Site,IsReadOnly,IsGlobalCatalog
```

参数：
- `-Filter *`：查询所有域控制器。
- `-Server`：指定处理查询的目录服务器。
- `IsReadOnly`：是否为只读域控制器。
- `IsGlobalCatalog`：是否提供全局编录服务。

预期：DC01 的 IsReadOnly 为 False，RODC01 为 True。GC 与只读属性是两个独立概念。

**问题：** RODC 能否同时提供 GC 服务？

## Task 2 — 观察只读目录副本

在 DC01 上修改普通用户的描述，然后分别查询两台 DC。

```powershell
Set-ADUser branch-alice -Description 'Branch employee' -Server DC01
Get-ADUser branch-alice -Properties Description -Server DC01
Get-ADUser branch-alice -Properties Description -Server RODC01
```

`-Description` 指定新描述；`-Properties` 请求额外属性。等待复制后，两台 DC 应返回相同描述。

在实验控制器中断开总部链路，再尝试：

```powershell
Set-ADUser branch-alice -Description 'RODC test' -Server RODC01
```

预期：RODC 不会在自己的目录副本提交普通 LDAP 写入。具体客户端可能报告不支持写入、返回引用或因无法联系可写 DC 而失败；不要将某个固定错误字符串作为验收标准。恢复链路后继续实验。

**问题：** 只读目录为何仍会发生数据变化？

## Task 3 — 配置密码复制策略

打开“Active Directory 用户和计算机 → Domain Controllers → RODC01 → 属性 → 密码复制策略”。观察允许和拒绝条目。

在 DC01 上将 alice 加入允许组，将 bob 同时加入允许组与拒绝组，以验证拒绝优先。

```powershell
Add-ADGroupMember GG-Branch-Cache -Members branch-alice,branch-bob -Server DC01
Add-ADGroupMember GG-Branch-NoCache -Members branch-bob -Server DC01
Add-ADDomainControllerPasswordReplicationPolicy -Identity RODC01 -AllowedList GG-Branch-Cache -Server DC01
Add-ADDomainControllerPasswordReplicationPolicy -Identity RODC01 -DeniedList GG-Branch-NoCache -Server DC01
```

参数：
- `-Identity`：目标 RODC。
- `-AllowedList`：允许缓存凭据的主体。
- `-DeniedList`：拒绝缓存凭据的主体。
- `-Members`：添加到组中的成员。

等待复制后查询：

```powershell
Get-ADDomainControllerPasswordReplicationPolicy -Identity RODC01 -Allowed -Server DC01
Get-ADDomainControllerPasswordReplicationPolicy -Identity RODC01 -Denied -Server DC01
Get-ADAccountResultantPasswordReplicationPolicy -Identity branch-alice -DomainController RODC01 -Server DC01
Get-ADAccountResultantPasswordReplicationPolicy -Identity branch-bob -DomainController RODC01 -Server DC01
```

`-Allowed`、`-Denied` 分别查询策略列表；`-DomainController` 指定计算最终策略的 RODC。预期 alice 允许，bob 拒绝。保留系统默认拒绝组，不修改特权账户的默认保护。

**问题：** 允许缓存是否意味着凭据已经存在于 RODC？

## Task 4 — 区分身份验证与凭据缓存

先查看缓存清单：

```powershell
Get-ADDomainControllerPasswordReplicationPolicyUsage -Identity RODC01 -RevealedAccounts -Server DC01
Get-ADDomainControllerPasswordReplicationPolicyUsage -Identity RODC01 -AuthenticatedAccounts -Server DC01
```

- `-RevealedAccounts`：查询凭据已复制到该 RODC 的账户记录。
- `-AuthenticatedAccounts`：查询曾通过该 RODC 进行身份验证的账户记录。

总部链路保持在线。分别使用 alice 和 bob 在 BR-PC01 发起新的域身份验证，确认实际选中的 DC 为 RODC01。等待缓存处理及相关记录更新后重新查询。

预期：两名用户均可能成功登录，但 bob 的凭据不应因这次认证被缓存。alice 的凭据在允许且成功完成密码复制后才进入缓存记录。认证成功不能证明凭据已缓存。

若自动缓存尚未完成，在 RODC01 属性的“密码复制策略 → 高级”中使用预填充密码功能，仅选择 alice。再次查询 RevealedAccounts，确认状态。

**问题：** 为什么拒绝缓存的用户在总部在线时仍可登录？

## Task 5 — 总部链路中断后的身份验证

确认 alice 凭据及 BR-PC01 计算机账户凭据已缓存，bob 未缓存。使用没有 bob 本地交互式登录缓存的客户端，或者使用 WinLab 独立的新 Kerberos AS 请求实验入口。清理旧票据不等于清除 Windows 缓存交互式登录信息。

通过实验控制器断开总部链路。分别发起 alice 与 bob 的新身份验证请求，记录请求目标、是否联系可写 DC、是否签发新 TGT。

```cmd
klist purge
klist
```

`purge` 清除当前登录会话的 Kerberos 票据；无参数的 `klist` 查看票据。它不能删除本地缓存域登录凭据，也不能单独证明新身份验证已经发生。

预期：在 DNS、时间、客户端账户等前置条件满足时，alice 可由 RODC 本地认证；bob 无法通过该 RODC 完成需要可写 DC 的新认证。已存在的服务票据、已有会话或本地缓存登录可能表现不同。

恢复总部链路并再次测试 bob，确认新认证恢复。

**问题：** 为什么用户能进入桌面，不一定代表 RODC 已验证其密码？

## Task 6 — RODC 专用 krbtgt 账户与秘密属性

在 DC01 查询 RODC 计算机对象：

```powershell
$r = Get-ADComputer RODC01 -Properties 'msDS-KrbTgtLink' -Server DC01
$r.'msDS-KrbTgtLink'
Get-ADObject -Identity $r.'msDS-KrbTgtLink' -Server DC01
```

`msDS-KrbTgtLink` 指向该 RODC 对应的专用 krbtgt 账户。仅查看对象身份，不读取密钥或凭据材料。

RODC 使用独立的 krbtgt 密钥体系签发其 TGT，以限制单台 RODC 密钥泄露的影响范围。它不是普通可写 DC 的域 krbtgt 密钥副本。

区分三类机制：普通只读目录复制、受 PRP 控制的账户凭据复制，以及 RODC 过滤属性集（FAS）。FAS 由架构属性的 searchFlags 中 0x200 标志描述，并非 GC 的 PAS，也不是 PRP 允许列表。

**问题：** PRP 与 FAS 是否是同一项策略？

## Task 7 — 委派分支服务器管理权限

使用 RODC 属性的“托管者”选项卡配置 branch-tech 为该 RODC 的委派管理人员。具体界面名称可能随语言包变化。

使用 branch-tech 登录 RODC01，检查其本地管理能力；随后尝试在 DC01 修改一个未向其委派权限的测试用户描述。

```cmd
whoami /user
whoami /groups
whoami /priv
```

`/user` 显示用户 SID；`/groups` 显示令牌中的组；`/priv` 显示令牌特权。仅观察实验账户的权限。

预期：委派人员可执行授权的 RODC 本地管理任务，但不会因此成为 Domain Admins，也不会自动获得域对象写权限。WinLab 应以服务器作用域的授权检查体现这种差异。

**问题：** RODC 本地管理权限与域管理员权限有何区别？

## Task 8 — 综合排查

教师提供三种独立故障快照：

| 现象 | 学员需要验证的内容 |
|---|---|
| alice 在线可登录，断网后新认证失败 | 实际 PRP、凭据缓存记录、计算机账户缓存、认证目标 |
| bob 加入允许组仍不缓存 | 最终策略及拒绝组成员关系 |
| branch-tech 能维护 RODC，却不能修改域用户 | 本地委派与目录 ACL 的作用范围 |

每个快照提交：观察现象、查询命令、实际返回值、原因及最小修复方案。禁止通过将用户加入 Domain Admins 来绕过问题。

## 教师参考答案

1. RODC 可以提供 GC 服务，两项能力相互独立。
2. 只读限制普通本地目录写入，仍允许从可写 DC 接收复制更新。
3. 允许缓存是策略判断，已缓存是运行状态；拒绝优先。
4. 未缓存账户可以借助可写 DC 完成认证。
5. 本地缓存登录与新 Kerberos 认证不是同一个过程。
6. PRP 管理账户凭据复制，FAS 管理特定架构属性的 RODC 复制限制。
7. RODC 本地管理委派不会自动授予域级管理权限。
8. 排查应区分策略、缓存、网络、服务发现和授权，不应仅凭登录结果判断。

## 环境恢复

恢复总部链路；恢复测试客户端与 DC 的初始快照；撤销实验组成员关系和本地管理委派。优先恢复整个实验环境的协调快照，而不是仅回滚一台真实 DC。注意删除允许条目不等于立即清除已经复制的凭据；真实环境应按凭据暴露范围评估密码重置。WinLab 重置操作必须同时清除本实验缓存、票据及认证记录。

## WinLab 底层验收要求

- [ ] RODC 拥有独立只读目录副本，普通目录写入不能在其本地提交。
- [ ] 可写 DC 的目录更新能够传播至 RODC。
- [ ] RODC 的只读属性、GC 属性及站点归属独立建模。
- [ ] PRP 支持允许、拒绝和嵌套组成员关系，拒绝优先，默认未允许不缓存。
- [ ] PRP 判断与凭据缓存状态分离。
- [ ] 认证记录与已复制凭据记录分离。
- [ ] 在线时未缓存账户能够借助可写 DC 认证。
- [ ] 离线时仅在满足必要前置条件时允许缓存账户完成新认证。
- [ ] 旧票据、本地缓存登录和新认证具有不同状态及可观察结果。
- [ ] RODC 专用 krbtgt 对象及链接关系可查询，实验不暴露真实密钥。
- [ ] 本地管理委派不自动改变域组成员关系或目录 ACL。
- [ ] 模拟链路状态影响复制和认证请求，而非仅改变界面图标。
- [ ] 策略变更不自动伪造凭据清除结果。
- [ ] 实验重置可恢复一致的目录、策略、缓存与认证状态。

本节不要求真实 DRS RPC 秘密复制、完整 Kerberos 跨 KDC 转发、RODC 部署向导或 FAS 架构修改。未核对 WinLab 当前源码、CI 或 Windows Server 2019 实机；命令与界面需在实现阶段验证，未支持的功能应明确标记而不是返回伪造结果。
