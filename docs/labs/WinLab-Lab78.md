# Lab 78 — Active Directory 站点、子网与复制拓扑

## 实验介绍

域描述目录的逻辑管理边界，站点描述网络连接条件。一个域可以跨越多个站点，一个站点也可以包含多个域的域控制器。站点不是 OU，也不是独立的身份验证或权限边界。

本实验使用 WinLab 模拟 Windows Server 2019 的目录服务行为。所有输出均为预期结果，而非实机记录。

## 实验环境

| 对象 | 地址或配置 | 初始位置 |
|---|---|---|
| DC01 | 10.10.10.10/24 | Default-First-Site-Name |
| DC02 | 10.20.20.10/24 | Default-First-Site-Name |
| PC01 | 10.10.10.100/24 | 未配置子网映射 |
| PC02 | 10.20.20.100/24 | 未配置子网映射 |

域为 corp.example.com，两台 DC 均为可写域控制器，DNS 正常，两地网络可路由。使用独立实验快照，不修改生产环境。

## Task 1 — 区分站点与域

打开“服务器管理器 → 工具 → Active Directory 站点和服务”。展开 Sites、Default-First-Site-Name 和 Servers。

观察 DC01 与 DC02 的服务器对象。再打开“Active Directory 用户和计算机”，观察域与 OU。

站点配置位于 Configuration 命名上下文，而用户和 OU 位于域命名上下文。站点名称不会成为用户的登录域名。

```powershell
Get-ADReplicationSite -Filter *
Get-ADDomainController -Filter * | Select-Object HostName,Site,Domain
Get-ADRootDSE | Select-Object configurationNamingContext,defaultNamingContext
```

- `-Filter *`：查询全部匹配对象。
- `Select-Object`：选择需要观察的输出字段。

记录两台 DC 的 Site 和 Domain。回答：为什么两台 DC 可以属于同一个域却位于不同站点？

## Task 2 — 创建两个站点

在“Active Directory 站点和服务”中，右击 Sites，选择“新建站点”。创建 Beijing 和 Shanghai，暂时选择 DEFAULTIPSITELINK。

展开原站点的 Servers，右击 DC01，选择“移动”，目标为 Beijing；将 DC02 移动到 Shanghai。

这里移动的是站点配置中的服务器对象，不是“Active Directory 用户和计算机”中 Domain Controllers OU 下的计算机账户。

```powershell
Get-ADReplicationSite -Filter * | Select-Object Name,DistinguishedName
Get-ADDomainController -Filter * | Select-Object HostName,Site
```

等待配置分区复制后分别查询两台 DC。预期 DC01 位于 Beijing，DC02 位于 Shanghai，域名仍相同。

思考：移动服务器对象是否会改变 DC 的 IP 地址或计算机账户 SID？

## Task 3 — 配置子网与站点映射

右击 Subnets，选择“新建子网”。创建 10.10.10.0/24 并关联 Beijing；创建 10.20.20.0/24 并关联 Shanghai。

CIDR 中的 /24 表示前 24 位是网络前缀。子网对象用于将客户端网络地址映射到站点，并不会替客户端配置 IP 地址或路由。

```powershell
Get-ADReplicationSubnet -Filter * | Select-Object Name,Site
```

在 PC01 和 PC02 上分别执行：

```cmd
ipconfig
nltest /dsgetsite
```

- `ipconfig`：查看本机网络配置。
- `/dsgetsite`：查询本机所属的 AD 站点。

预期 PC01 返回 Beijing，PC02 返回 Shanghai。若仍返回旧站点，检查配置复制、DC Locator 缓存及客户端实际地址；不要将缓存结果误认为配置错误。

练习：10.20.20.150 应属于哪个站点？10.30.30.150 没有对应子网时，能否保证定位到最近的 DC？

## Task 4 — 观察客户端定位域控制器

在 PC01 执行：

```cmd
nltest /dsgetdc:corp.example.com /force
```

在 PC02 重复执行。

- `/dsgetdc:<域名>`：请求定位满足条件的域控制器。
- `/force`：强制重新发现，而非直接使用缓存结果。

观察 DC、DC Site Name、Our Site Name 和 Flags。健康且满足请求条件的本地站点 DC 通常优先被选择，但站点不是强制访问限制。

```powershell
Resolve-DnsName -Type SRV _ldap._tcp.Beijing._sites.dc._msdcs.corp.example.com
Resolve-DnsName -Type SRV _ldap._tcp.Shanghai._sites.dc._msdcs.corp.example.com
```

SRV 记录用于发现提供特定服务的服务器。观察 NameTarget、Port、Priority 和 Weight。DNS 返回候选服务器，DC Locator 还需要检查服务器能力和可达性。

使用 WinLab 网络控制面板暂时使 PC01 无法访问 DC01，但保持 DC02 可达。重新发现 DC，观察跨站点回退。恢复网络后再次测试。

注意：`echo %LOGONSERVER%` 显示当前登录会话相关的服务器，不保证等于新一次 DC Locator 查询的结果。

## Task 5 — 配置站点链接

展开 Inter-Site Transports → IP，查看 DEFAULTIPSITELINK。在独立快照中创建 BJ-SH 链接，将 Beijing 和 Shanghai 加入其中，确保没有其他链接为这两个站点提供意外的并行路径。

打开链接属性，观察成本（Cost）、复制间隔和计划。

```powershell
Get-ADReplicationSiteLink -Filter * | Select-Object Name,Cost,ReplicationFrequencyInMinutes,SitesIncluded
```

成本用于比较站点之间的复制路径，不是实时延迟测量值。复制间隔表示允许的计划窗口内的周期性复制频率；默认站点链接通常为 180 分钟，实验可设为 15 分钟。紧急复制、通知配置和手动同步不应简单等同于普通计划复制。

在 DC01 修改实验用户的 description，使用 Lab 76 的指定服务器查询方法观察 DC02。通过模拟时钟推进到下一次允许的复制时机，记录属性值变化。

## Task 6 — 理解 KCC 与连接对象

展开 Beijing → Servers → DC01 → NTDS Settings，再查看 DC02 的 NTDS Settings。

连接对象表示目标 DC 从来源 DC 接收入站复制的关系。站点链接描述站点间连接条件，并不直接等同于每台 DC 的复制连接。

KCC（Knowledge Consistency Checker）根据目录配置建立和维护复制拓扑。站点间拓扑生成还涉及 ISTG。自动生成的连接不应被理解为管理员手工创建的固定全连接网络。

```cmd
repadmin /showconn DC02
repadmin /showrepl DC02
repadmin /kcc DC02
```

- `/showconn`：查看连接对象。
- `/showrepl`：查看入站复制伙伴及状态。
- `/kcc`：请求指定 DC 重新计算入站复制拓扑；不等同于立即同步所有目录数据。

记录 DC02 的入站来源及最近复制结果。观察 KCC 重新计算前后连接对象是否变化。拓扑已经满足要求时，不必产生新连接。

## Task 7 — 从目录对象理解站点配置

```powershell
$config = (Get-ADRootDSE).configurationNamingContext
Get-ADObject -SearchBase "CN=Sites,$config" -LDAPFilter '(objectClass=subnet)' -Properties siteObject | Select-Object Name,siteObject
Get-ADObject -SearchBase "CN=Sites,$config" -LDAPFilter '(objectClass=siteLink)' -Properties cost,replInterval,siteList | Select-Object Name,cost,replInterval,siteList
```

- `-SearchBase`：限定搜索起点。
- `-LDAPFilter`：使用 LDAP 筛选表达式。
- `-Properties`：额外读取指定属性。

观察 siteObject 如何引用站点 DN，siteList 如何保存站点链接包含的站点。将结果与图形界面逐项核对。

对于红队初学者，站点枚举有助于理解企业网络的逻辑位置和目录服务分布，但不能仅凭站点名称推断防火墙规则或实际网络可达性。

## Task 8 — 综合故障排查

教师准备独立快照，每次仅引入一个故障：PC02 子网关联错误、DC02 不可达、站点链接计划暂不允许复制。

学员不得直接查看故障配置，应先记录客户端地址、所属站点、定位到的 DC、两台 DC 的实验属性值及复制状态，再定位原因并修复。

| 观察现象 | 优先检查 |
|---|---|
| 客户端所属站点错误 | 地址、子网对象及映射 |
| 站点正确但使用远程 DC | 本地 DC 可达性、DNS、服务能力及缓存 |
| 登录正常但目录数据不同 | 复制伙伴、计划、连接及复制错误 |

提交证据：修复前后命令结果、修改的配置、解释原因。不要以单次登录成功作为复制健康的证明。

## 教师参考答案

1. 域与站点分别描述逻辑目录结构和网络拓扑。
2. 移动站点服务器对象不改变 IP、域成员关系或计算机 SID。
3. 10.20.20.150 映射 Shanghai；未映射地址不能保证本地站点优先。
4. 本地 DC 不可用时可能回退到其他站点，具体取决于发现条件。
5. 站点链接成本影响路径选择，复制间隔不等于客户端登录间隔。
6. 连接对象具有方向性；KCC 计算拓扑与实际复制是不同过程。
7. 站点配置位于 Configuration 分区，在林内复制。
8. 客户端定位和目录复制是不同机制，必须分别收集证据。

## 环境恢复

恢复实验快照，包括站点、子网、站点链接、DC 服务器对象位置、网络可达性、模拟时钟及客户端发现缓存。确认两台 DC 的目录数据重新收敛。不要删除仍包含服务器对象的站点。

## WinLab 底层实现与验收（教师及开发者）

- Site、Subnet、SiteLink、Server、NTDS Settings、Connection 使用持久化目录对象。
- 站点配置存储在 Configuration 命名上下文，支持跨 DC 复制。
- 子网匹配使用 CIDR 最长前缀匹配；无匹配时不得伪造站点。
- 移动服务器对象不改变 DC 身份、域或 IP。
- 客户端站点由实际模拟地址及映射计算，支持缓存与重新发现。
- DNS SRV 与 DC Locator 候选状态一致，支持本地优先和可达性回退。
- 站点链接保存成本、间隔及计划，模拟时钟可验证允许窗口。
- 连接对象具有来源、目标及方向；KCC 重算具有幂等性。
- 复制调度使用 Lab 76–77 的独立副本与元数据模型。
- 网络中断不应直接删除目录对象或改变 SID。
- GUI、PowerShell、nltest、repadmin 与 LDAP 查询共享同一状态。
- 故障修复后验证定位结果及目录收敛，而非仅检查界面。

本节最低范围为双站点、两台可写 DC。完整 KCC/ISTG 算法、站点链接桥接、自动站点覆盖、DFSR 和真实 DRS RPC 留作后续扩展；简化行为必须明确标注。网络控制面板和模拟时钟是 WinLab 教学辅助功能，不是 Windows 原生工具。当前仓库能力与实机行为尚未核验。
