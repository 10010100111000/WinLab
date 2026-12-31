# Lab 80 — 全局编录（Global Catalog）与部分属性集（PAS）

## 实验准备

本实验使用独立的 Windows Server 2019 风格 WinLab 快照。所有输出均为预期结果，不是实机记录。

| 主机 | 域 | 角色 |
|---|---|---|
| DC01 | corp.example.com | 可写 DC、GC |
| DC02 | corp.example.com | 可写 DC、非 GC |
| DC03 | child.corp.example.com | 可写 DC、GC |
| PC01 | corp.example.com | 域成员计算机、RSAT |

父域包含 alice，子域包含 charlie。两者均有 displayName 和 description。使用实验管理员配置环境，使用普通域用户进行目录搜索。每个任务开始前确认复制已收敛，除非任务明确要求观察延迟。

## Task 1 — 为什么需要全局编录？

一个林可以包含多个域。域是目录数据的分区边界，而林是共享架构和配置的范围。父域 DC 不会因为与子域处于同一个林，就自动持有子域完整的域命名上下文。

打开「Active Directory 用户和计算机」，连接 DC02，展开 corp.example.com，找到 alice。尝试在当前域范围搜索 charlie。

```powershell
Get-ADUser -Filter 'SamAccountName -eq "charlie"' -Server dc02.corp.example.com -SearchBase 'DC=corp,DC=example,DC=com'
```

- `-Filter`：指定对象筛选条件。
- `-Server`：指定查询服务器。
- `-SearchBase`：指定搜索起点。

预期：当前域范围内没有 charlie。这个结果不表示 charlie 不存在，只表示本次搜索范围内没有匹配对象。

**知识验证：** 域控制器能否通过普通 LDAP referral 引导客户端访问其他域？这与本地保存其他域完整副本有什么区别？

## Task 2 — 找到全局编录服务器

GC 是域控制器承担的一项功能，不是独立于 DC 的服务器类型。可写 GC 保存本域完整域分区，并保存林内其他域的部分只读副本；此外仍具有正常的配置和架构分区。

打开「Active Directory 站点和服务」，展开站点、Servers、DC01，右击 NTDS Settings，打开属性，查看「全局编录」复选框。对 DC02 重复检查，不修改配置。

```powershell
Get-ADForest | Select-Object RootDomain,Domains,GlobalCatalogs
Get-ADDomainController -Filter * | Select-Object HostName,Site,IsGlobalCatalog
```

第二条命令默认枚举当前域的 DC，不应误认为覆盖整个林。

查询 GC 服务发现记录：

```powershell
Resolve-DnsName -Name _ldap._tcp.gc._msdcs.corp.example.com -Type SRV
nltest /dsgetdc:corp.example.com /GC /force
```

`/GC` 要求定位全局编录；`/force` 请求重新发现。DNS SRV 记录提供候选服务器，发现过程还需考虑站点和服务可用性。

**操作验收：** 记录 DC01 与 DC02 的 GC 状态，说明 GC 与 FSMO 角色有何区别。

## Task 3 — 比较普通 LDAP 与 GC 搜索

| 端口 | 用途 |
|---|---|
| TCP 389 | 普通 LDAP |
| TCP 636 | LDAP over TLS |
| TCP 3268 | GC LDAP |
| TCP 3269 | GC LDAP over TLS |

端口号不是权限边界，也不单独决定传输是否受到保护。普通 LDAP 可使用签名、封装或 StartTLS；TLS 端口需要正确的证书和服务配置。

```powershell
Get-ADUser -Filter 'SamAccountName -eq "charlie"' -Server 'dc01.corp.example.com:3268' -SearchBase '' -Properties displayName
```

空字符串搜索基准在连接 GC 端口时允许搜索所有分区；不要把它写成普通 LDAP 的通用跨域搜索方式。AD PowerShell 模块依赖 ADWS，这里的服务器端口参数表达查询目标，不代表 PowerShell 直接建立原始 LDAP 会话。

预期：返回子域 charlie 的 DN 和显示名称。使用「LDP」工具连接 DC01 的 3268 端口、绑定当前用户并执行子树搜索，观察相同对象。筛选器使用 `(sAMAccountName=charlie)`，搜索基准留空。

**知识验证：** 为什么同一台 DC01 使用不同查询范围和服务端口会得到不同结果？

## Task 4 — 理解部分属性集（PAS）

GC 不需要保存其他域对象的全部属性。Schema 中 attributeSchema 对象的 `isMemberOfPartialAttributeSet` 用于标识部分属性集成员。实际可返回属性还受目录服务规则、对象类型、权限及构造属性行为影响。

```powershell
$schema = (Get-ADRootDSE).schemaNamingContext
Get-ADObject -SearchBase $schema -LDAPFilter '(&(objectClass=attributeSchema)(isMemberOfPartialAttributeSet=TRUE))' -Properties lDAPDisplayName,isMemberOfPartialAttributeSet |
    Select-Object lDAPDisplayName,isMemberOfPartialAttributeSet
```

- `-LDAPFilter`：使用 LDAP 筛选器语法。
- `-Properties`：请求默认属性集合之外的属性。
- `schemaNamingContext`：架构分区的 DN。

从架构中选择一个适用于 user 类、未加入 PAS、非机密且可读取的普通属性，由教师预先在 charlie 上设置非空值。不要假定某个属性在所有架构版本中都具有相同 PAS 状态。

使用 LDP 分别查询 DC03:389 和 DC01:3268 上 charlie 的同一属性。请求明确的属性列表，记录返回值。

预期：本域完整副本返回该值；远端 GC 部分副本通常不返回该非 PAS 属性。再查询已确认属于 PAS 的 displayName，作为正向对照。

**知识验证：** 属性未返回是否一定代表属性为空？列出权限、查询范围和部分副本三种可能原因。

## Task 5 — GC 与目录复制

在 DC03 上由管理员修改 charlie 的 displayName。通过 WinLab 的复制暂停功能阻止该更新传播至 DC01。

```powershell
Get-ADUser charlie -Server dc03.child.corp.example.com -Properties displayName
Get-ADUser -Filter 'SamAccountName -eq "charlie"' -Server 'dc01.corp.example.com:3268' -SearchBase '' -Properties displayName
```

分别记录两个结果，恢复复制后再次查询。预期：GC 在复制完成前可能返回旧值，复制完成后收敛。GC 搜索不是每次实时访问远端域控制器。

## Task 6 — 通用组与跨域成员关系

打开「Active Directory 用户和计算机」，查看教师预建的通用安全组 UG-Project，确认它包含父域和子域测试账户。

```powershell
Get-ADGroup UG-Project -Server dc01.corp.example.com -Properties GroupScope,GroupCategory,member
```

区分全局组、域本地组和通用组。通用组可包含同一林内不同域的符合条件的成员，其成员关系可通过 GC 支持跨域查询和登录时的组成员关系计算。

使用 charlie 登录测试成员机，执行 `whoami /groups`，检查实验通用组 SID。由管理员调整成员关系，等待复制并重新登录，再比较令牌。已有令牌不会仅因目录成员变化而自动更新。

GC 并不独立签发 Kerberos 票据；KDC 和登录过程使用目录数据构建授权信息。不能简单地把 GC 不可用等同于所有登录失败，通用组成员身份缓存、已有凭据和具体登录条件都会影响结果。

## Task 7 — 配置 GC 与观察就绪状态

在独立快照中，使用「Active Directory 站点和服务」打开 DC02 的 NTDS Settings 属性，勾选「全局编录」。

观察配置已启用与服务已就绪之间的区别。新 GC 需要获得所需目录副本，不能仅凭复选框判定可以提供完整林搜索。

```powershell
Get-ADDomainController -Identity DC02 | Select-Object HostName,IsGlobalCatalog
Get-ADRootDSE -Server dc02.corp.example.com | Select-Object isGlobalCatalogReady
```

等待模拟复制完成后，再查询 GC 服务发现记录，并执行 Task 3 的搜索（服务器改为 DC02）。记录状态变化。

## Task 8 — 综合故障排查

教师准备三个独立故障快照：错误地使用当前域搜索范围；查询远端域的非 PAS 属性；GC 尚未完成复制。

学员提交：查询命令、目标服务器、搜索基准、属性名称、GC 就绪状态、实际结果和故障原因。每次只改变一个条件，避免同时修改多个配置导致无法定位原因。

## 教师参考答案

1. 普通 LDAP 可返回 referral，但 referral 不等于本地持有其他域完整副本。
2. GC 是 DC 功能，可以有多台；FSMO 是指定范围内的单主操作角色。
3. GC 支持林范围搜索，但搜索基准仍限制结果范围。
4. 非 PAS 属性在远端部分副本中缺失，不代表源对象没有该值。
5. GC 依靠复制更新，不保证即时一致。
6. 通用组成员关系与登录令牌属于不同状态，重新登录用于观察新令牌。
7. GC 配置启用不等于已经就绪。

## 环境恢复

恢复 DC02 的原始 GC 配置、charlie 的属性、UG-Project 成员关系和复制状态。确认所有 DC 可用。优先恢复独立快照，不在真实企业林中执行实验性变更。

## WinLab 底层验收要求

- [ ] 父域和子域拥有独立域命名上下文及稳定的对象 SID、GUID。
- [ ] 每台 DC 维护自己的目录副本。
- [ ] GC 配置状态与就绪状态分离。
- [ ] GC 保存远端域部分副本，本域仍保有完整副本。
- [ ] PAS 来源于 Schema 数据，而非固定前端属性列表。
- [ ] 普通 LDAP 与 GC 查询具有正确的搜索范围语义。
- [ ] 查询遵守对象及属性访问控制。
- [ ] 非 PAS 属性缺失与空值可在教学界面区分。
- [ ] GC 属性更新受复制进度影响。
- [ ] DNS 服务发现与 GC 就绪状态关联。
- [ ] 通用组跨域成员关系与登录令牌生成关联。
- [ ] 图形工具、命令和目录引擎共享状态；不使用固定答案模拟成功。

建议先实现双域目录分区和部分副本查询，再接入服务发现与登录过程。完整 LDAP referral、TLS、ADWS、通用组成员身份缓存及架构扩展传播不作为本节第一阶段验收门槛。模拟复制暂停属于 WinLab 教学辅助功能，不是 Windows 原生按钮。

本教案尚未核对 WinLab 当前源码、CI 或 Windows Server 2019 实机行为。
