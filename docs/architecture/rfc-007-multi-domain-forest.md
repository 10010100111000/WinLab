# RFC 007 — Multi-Domain Forest, Trust and Cross-Domain Authorization

> 状态：Draft（架构提案，尚未实现）  
> 版本：0.1  
> 基线：RFC 001 v0.4、RFC 004 v0.31、RFC 005  
> 目标平台基线：Windows Server 2019 行为；默认 Domain / Forest Functional Level 为 Windows Server 2016

## 1. 目的

本 RFC 将 WinLab Directory Engine 从“单 Forest、单 Root Domain”的第一阶段扩展为可验证的多域林教学模型，覆盖：

- Forest Root Domain、Child Domain、Tree-Root Domain 的层级和命名关系。
- 同一 Forest 中多个 Domain Naming Context、多个 Domain Controller。
- 父子域自动建立的双向、可传递信任，以及同林 Tree-Root Domain 的信任关系。
- Global、Universal、Domain Local Group 的跨域成员约束。
- AGDLP / AGUDLP 授权链及资源域授权。
- 跨域身份解析、Kerberos Referral、PAC / Token SID 展开和 Global Catalog 查询。
- 域级复制、GC Partial Attribute Set、DNS 委派和 DC Locator。

本 RFC 是 RFC 004 的扩展设计，不把多域林实现塞进现有单域代码，也不以 UI 展示代替底层行为。所有未实现的路径继续返回结构化 NotSupported。

## 2. 当前基线与已知限制

以下结论来自当前 `feat/directory-engine-rfc004` 分支的源码核对：

1. `ForestState` 只有一个 `rootDomainId`；`DomainState` 有 `forestId`，但没有父域关系和域树类型。
2. `createForest()` 创建一个 Forest Root Domain 及其 Schema、Configuration、Domain Naming Context。
3. `createForest()` 在已有 Forest / Domain / DC 状态时拒绝再次 Bootstrap。
4. `group.member.add` 拒绝跨 Naming Context / 跨 Domain 成员关系。
5. Foreign Security Principal 成员因 Trust 和 SID 解析未实现而被拒绝。
6. `DomainJoinEngine.inspectTarget()` 对全局 DC 数量有单 DC 限制。
7. `buildTokenSids()` 只在用户所在的一个 Domain Replica 内展开组成员，不会解析同林其他 Domain 的 Global / Universal Group。
8. Kerberos Key Scope 已包含 Domain ID / Realm，但跨域 TGT Referral 和跨域 PAC 授权链尚未形成完整闭环。

因此当前状态是：单域中的 Global / Universal / Domain Local Group 结构及部分嵌套语义已实现；同域内可以构造 AGDLP / AGUDLP 形状，但不能据此宣称支持跨域 AGUDLP、多域林或父子域。

## 3. 术语与边界

### 3.1 Forest、Domain Tree 与 Domain

- Forest 是 Schema、Configuration 和信任边界的顶层集合。
- Forest Root Domain 是 Forest 的根域。
- Child Domain 的 DNS 名称是其父域 DNS 名称的子域，例如 `cn.example.com` 的父域为 `example.com`。
- Tree-Root Domain 属于同一 Forest，但使用独立 DNS 命名空间，例如 `example.net`；它不是另一个 Forest。
- 一个 Forest 可以包含多个 Domain Tree；每个 Tree 有自己的 Tree Root Domain。
- 每个 Domain 有独立 Domain SID、Domain Naming Context、RID 分配状态和域级 FSMO 归属。
- 同一 Forest 的 Domain 共享 Schema NC 和 Configuration NC；每个 Domain 有自己的 Domain NC。

不能把 Child Domain、Tree-Root Domain、External Trust 和 Forest Trust 混为一类。

### 3.2 Trust 类型与默认关系

| 关系 | 默认方向 | 可传递性 | 本 RFC 阶段 |
|---|---|---|---|
| Parent / Child Domain | 双向 | 可传递 | 必须实现 |
| 同 Forest 不同 Tree 的 Tree-Root Trust | 双向 | 可传递 | 必须实现 |
| External Trust | 可配置单向或双向 | 不可传递 | 后续阶段 |
| Forest Trust | 可配置单向或双向 | Forest 范围可传递 | 后续阶段 |

父子域和同林 Tree-Root 之间的默认信任属于 Forest 内建信任，不要求管理员再手工创建普通 External Trust。

Trust 的方向必须使用明确的信任发起方 / 接受方语义建模，不能只保存一个含义不清的 `trusted=true`。信任密钥和凭据只保存 SecretRef，不得进入普通 Lab 导出、事件或日志。

## 4. 设计原则

1. **Forest 是共享边界，不是 Domain 的别名。** 多个 Domain 通过稳定 ID 归属同一个 Forest。
2. **Domain 层级必须显式建模。** Child Domain 与 Tree-Root Domain 可区分、可验证、可查询。
3. **Domain SID 永不跨域复用。** 每个 Domain 独立 SID 和 RID 分配器。
4. **Naming Context 是复制边界。** 不把多个 Domain 的对象合并到一个可写对象 Map。
5. **每台 DC 按其角色承载 NC。** Schema / Configuration 副本、所属 Domain NC、可选 GC Partial Replica 分别建模。
6. **Trust 对象是权威数据。** 结构化 Trust View 只能从目录中的 `trustedDomain` 对象和 SecretRef 派生，不得双写两套可独立修改的状态。
7. **Group Membership 需要跨域引用模型。** 不再以“source / target 必须存在于同一个 Replica”作为通用规则。
8. **Token 不能只由单域递归组成员得到。** 必须考虑 Domain、Forest、Trust、Group Scope、Primary Group、Universal Membership 和 SID Filtering。
9. **协议流程必须真实衔接。** 跨域 Kerberos 必须经过 KDC Referral / TGT 路径，不能直接查询远端用户对象后返回成功。
10. **按可验收能力分阶段开放。** 多域创建、信任、组嵌套、Kerberos、GC 和复制分别验收。

## 5. 目标数据模型

以下为目标模型提案，字段名称可在实现 RFC 时调整；不代表当前代码已经存在。

### 5.1 Forest 与 Domain

建议扩展：

```typescript
type DomainKind = 'forest-root' | 'child' | 'tree-root';

interface ForestState {
  id: ForestId;
  rootDomainId: DomainId;
  schemaPartitionId: DirectoryPartitionId;
  configurationPartitionId: DirectoryPartitionId;
  functionalLevel?: string;
}

interface DomainState {
  id: DomainId;
  forestId: ForestId;
  kind: DomainKind;
  parentDomainId?: DomainId;
  namingContextPartitionId: DirectoryPartitionId;
  rootObjectId: DirectoryObjectId;
  netbiosName: string;
  dnsName: string;
  domainGuid: string;
  domainSid: string;
  ridAllocation: RidAllocationState;
  functionalLevel?: string;
}
```

约束：

- `forest-root` 必须且只能是 `ForestState.rootDomainId` 指向的 Domain，且没有 `parentDomainId`。
- `child` 必须有同 Forest 的 `parentDomainId`，DNS 名称必须严格位于父域命名空间之下。
- `tree-root` 没有 `parentDomainId`，但不是 Forest Root Domain；DNS 命名空间不得与 Forest 中现有 Domain 冲突。
- 不允许循环父域关系、跨 Forest 的 parentDomainId 或重复 DNS / NetBIOS 名称。
- Tree Root 的归属可通过 parent 链派生；如性能需要增加索引，该索引必须是可重建缓存。
- `ForestState.rootDomainId` 是唯一 Forest Root，不得用多个“rootDomain”字段制造冲突。

### 5.2 Naming Context 与 Replica

继续使用 RFC 004 的顶层权威集合：

- `forests`
- `domains`
- `directoryPartitions`
- `domainControllers`
- `directoryReplicas`
- `sysvolReplicas`

每个 Domain 创建独立 Domain NC。每台 DC 至少持有：

- Forest Schema NC 副本。
- Forest Configuration NC 副本。
- 自己所属 Domain 的 writable Domain NC 副本。

Global Catalog DC 还需要持有 Forest 中其他 Domain 的 Partial Attribute Set 副本；该副本必须使用 `partial` Replica Mode，不能伪装成完整 writable Domain NC。GC 可见属性必须由 Schema 的 Partial Attribute Set 定义驱动，不能手工挑选一组临时字段。

DC 角色必须支持同一 Domain 多台 DC，以及同一 Forest 多个 Domain 各有自己的 DC。DC 与 Machine 仍然是不同实体。

### 5.3 Trust 权威来源

- Parent / Child 和 Tree-Root Trust 必须对应目录中的 Trust 对象。
- Trust View 由目录对象投影，不是第二份可写 Trust 数据库。
- Trust 记录至少需要明确：Trusting Domain、Trusted Domain、Trust Direction、Trust Type、Transitivity、Attributes、SecretRef、建立状态和版本。
- Trust Secret 由 SecretVault 管理，使用引用，不在 Directory Object Attribute Bag 中保存明文。
- Parent / Child 默认 Trust 必须在 Child Domain Provisioning 事务中与 Domain NC / Configuration NC 关系一起创建，失败时整体回滚或进入明确的 provisioning 状态。

## 6. Group Scope、AGDLP 与 AGUDLP

### 6.1 组范围约束

| 目标组范围 | 允许的成员 |
|---|---|
| Global | 同一 Domain 的 User、Computer、Global Group |
| Universal | 同一 Forest 各 Domain 的 User、Computer、Global Group、Universal Group |
| Domain Local | 受信任 Domain 的 User、Computer、Global Group、Universal Group；同一 Domain 的 Domain Local Group |

必须区分安全组和分发组。只有 Security Enabled Group 的 SID 才能参与安全授权 Token；Distribution Group 可用于通讯录 / 邮件列表语义，不得被当作授权 SID。

实际成员合法性必须同时验证 Group Scope、Domain / Forest 归属、Trust 可达性、对象生命周期和安全组属性。不能只比较 `groupType` 的低位标志。

### 6.2 AGDLP

```text
A  Account
  -> G  Global Group (account domain)
  -> DL Domain Local Group (resource domain)
  -> P  Permission (resource ACL)
```

AGDLP 是单域和跨域授权都可使用的基础组织方式。跨域时，Global Group 属于账户域，Domain Local Group 属于资源域；只有在信任和成员规则满足时，资源域才能识别该 Global Group。

### 6.3 AGUDLP

```text
Account
  -> Global Group (account domain)
  -> Universal Group (forest-wide aggregation)
  -> Domain Local Group (resource domain)
  -> Permission (resource ACL)
```

AGUDLP 的 Universal Group 聚合来自同一 Forest 不同 Domain 的 Global Group；资源域的 Domain Local Group 再承接资源权限。Universal Membership 的变化与 GC / 复制状态相关，不能仅在用户登录时临时扫描全部 Domain 后忽略复制可见性。

### 6.4 Foreign Security Principal

- 同 Forest 跨域 Global / Universal Group 成员必须使用真实目录对象引用及相应域间成员关系语义，不能无条件创建 FSP。
- 外部 Forest / External Trust 的外部 SID 可通过资源域的 ForeignSecurityPrincipals 容器表示为 FSP。
- FSP 只代表外部 SID，不自动证明该 SID 已通过 Trust 认证，也不自动授予访问权限。
- Trust 不可用、SID Filtering 拒绝或对象不可解析时必须失败关闭。

## 7. 身份、Token 与跨域认证

### 7.1 Token 构建

Token 生成必须以已验证的认证上下文为输入，并拆分以下来源：

- 用户 SID 和账户域内安全组。
- 用户的 Primary Group。
- 同林 Universal Group 成员关系。
- 由资源域授权上下文解析的 Domain Local Group。
- Well-known SID、SID History（后续阶段）和受限 / Deny-only 组属性。

不要把所有 Domain 的组 SID 无条件塞入一个扁平数组。应保留 SID 的来源、所属 Domain、Group Scope、是否启用、是否 Deny-only，以及解析所依赖的 Trust / Replica Revision。Token Snapshot 必须可以解释“为什么这个 SID 在 Token 中”。

### 7.2 Kerberos Referral

跨域 Kerberos 的最小正确路径：

1. Client 在账户域向所属 KDC 获取 TGT。
2. Client 请求资源域 Service Ticket 时，账户域 KDC 根据 Domain Tree / Trust 路径签发 Referral TGT。
3. Client 将 Referral TGT 提交给下一跳域 KDC。
4. 沿必要的信任路径逐级取得目标域服务票据。
5. 目标域 KDC / 服务端验证票据和 PAC，并在资源域安全上下文中完成授权。
6. Trust Direction、Transitivity、Ticket Lifetime、PAC 校验和 SID Filtering 任一条件不满足时拒绝访问。

必须有逐跳测试和抓取的 Kerberos 报文 / 事件证据。不能通过直接调用目标 Domain 的用户查询函数冒充 Referral。

### 7.3 PAC

PAC 至少要区分：

- 账户域的用户 SID / RID。
- 账户域的 Global Group。
- Forest 范围的 Universal Group。
- Extra SIDs / SID History（后续阶段）。
- 资源域 Domain Local Group 的授权扩展边界。
- PAC 签名、KDC 签名和 Trust 验证边界。

具体 PAC 字段与签名验证以对应 MS-PAC / MS-KILE 规范及测试向量为准。

## 8. Global Catalog、DNS 与 DC Locator

### 8.1 Global Catalog

- GC 是 Forest 范围对象查找入口，不是把所有 Domain NC 完整复制到每台 DC。
- GC 持有其他 Domain 的 Partial Attribute Set。
- GC 查询必须区分“对象存在于 GC 部分副本”与“本地 Domain NC 可执行完整写入”。
- 对 GC 缺失属性的查询必须返回明确的属性不可用 / 需要联系所属 Domain 的结果，不能编造空值。
- Universal Group Membership 与 GC 可用性 / 复制一致性需要单独测试。

### 8.2 DNS

- Child Domain 必须有正确的 DNS 子域委派和对应区域记录。
- Tree-Root Domain 使用独立 DNS Namespace，但属于同一 Forest。
- DC Locator 根据 DNS SRV、CLDAP 响应、Domain GUID、Site 和 DC Flags 选择目标 DC。
- 不允许通过用户提交的 DC ID 绕过 DNS / CLDAP 定位。
- 同林跨域名称解析必须经过模拟 DNS Service，不得读取其他 Domain 的内部状态直接返回。

## 9. Domain Controller、复制与 Domain Join

### 9.1 DC 数量和角色

移除“整个 Lab 只能存在一个 DC”的限制，改为按目标 Domain 验证：

- 同一 Domain 可有多个 DC。
- 同一 Forest 可有多个 Domain，各自部署一个或多个 DC。
- 每台 DC 的服务、机器状态、Replica、SYSVOL 和网络端点独立。
- GC 是 DC 的可配置角色；GC 不等于额外的完整 Domain NC 副本。

### 9.2 Replication

- Schema / Configuration NC 在同 Forest DC 之间复制。
- Domain NC 只在该 Domain 的 DC 之间进行完整复制。
- GC 以 PAS 维护其他 Domain 的部分副本。
- 每个 NC 有独立 Invocation ID、USN、Up-to-dateness Vector 和复制状态。
- 首阶段支持受控、显式的 NC 复制；完整 KCC 自动拓扑、调度和冲突解决另列后续里程碑。
- SYSVOL 与 Directory Replication 分离；GPC / GPT 版本一致性仍按 RFC 004 / RFC 005 验证。

### 9.3 Domain Join

- Domain Join 根据 DNS / CLDAP 选择目标 Domain 的 DC。
- 不再要求全 Lab 只有一个 Domain Controller。
- 加入 Child Domain 的成员机器必须关联该 Child Domain，而不是自动加入 Forest Root Domain。
- Secure Channel 的机器账户和 Trust Secret 必须绑定准确的 Domain / DC。
- DC Promotion 需要区分加入现有 Domain、创建 Child Domain 和创建 Tree-Root Domain 三种流程。

## 10. FSMO 与域范围管理

- Forest 级角色：Schema Master、Domain Naming Master。
- Domain 级角色：RID Master、PDC Emulator、Infrastructure Master。
- 每个 Domain 都有自己的 Domain 级 FSMO 角色。
- Forest 级 FSMO 只能有一个 Forest Owner；Domain 级 FSMO Owner 必须属于对应 Domain。
- 所有权以对应 Naming Context 根对象的 `fSMORoleOwner` 为权威来源，结构化视图只读投影。
- 角色转移 / Seize、Owner DC 不可用、复制未收敛等场景后续单独验收。

## 11. 版本与 Windows Server 2019 基线

- WinLab 教学基线按 Windows Server 2019 的 AD DS 行为建模。
- Windows Server 2019 支持的最高 Domain / Forest Functional Level 为 Windows Server 2016。
- 新 Forest 默认 Functional Level 应调整为 `WindowsServer2016`。
- Windows Server 2025 功能级别只能在明确选择相应 Server Profile 时使用，不得成为 Server 2019 默认值。
- Functional Level 决定可用功能，不等同于 DC 操作系统版本。
- 域升级、降级和混合 DC 版本限制需要独立校验。

## 12. 分阶段实施与验收

### Phase A — 模型与兼容性（先做）

- 扩展 DomainKind / Parent Domain 关系。
- 明确 Tree-Root Domain 与 Forest Root Domain 的区别。
- 设计 Trust 权威对象和 SecretRef 生命周期。
- 为 Lab schema version 4 编写显式迁移与旧单域快照兼容测试。
- 将默认 Functional Level 调整为 Windows Server 2016，并保留显式选择更高版本的路径。
- 先完成引用完整性验证，不开放 UI 创建入口。

验收：现有单域 Lab 加载、保存、导出、导入、重启和现有 CI 全部保持兼容；旧数据自动映射为一个 Forest Root Domain。

### Phase B — 多 DC 与多域创建

- 移除全局单 DC 限制，按 Domain 选择 DC。
- 支持同一 Domain 的第二台 DC。
- 支持 Child Domain Provisioning。
- 支持同 Forest 的 Tree-Root Domain Provisioning。
- 建立每域 Domain NC 和共享 Schema / Configuration NC。
- 创建父子域自动 Trust。
- 支持域级 RID / FSMO 归属。

验收：建立 `example.com` 与 `cn.example.com`，两者 Domain SID 不同；Child Domain 的 DC 和成员机可独立运行；父子 Trust 方向和可传递性正确。

### Phase C — AGDLP / AGUDLP

- 实现跨域组成员引用和组范围验证。
- 实现同林 Universal Group 跨域聚合。
- 实现资源域 Domain Local Group 授权。
- 实现 Token SID 来源追踪和资源域授权扩展。
- 实现 FSP 的适用边界与外部 SID 解析接口。

验收：
1. `cn.example.com` 用户 Alice 加入 `CN-IT-GG`。
2. `CN-IT-GG` 加入 Forest Universal Group `Enterprise-IT-UG`。
3. `Enterprise-IT-UG` 加入资源域 `eu.example.com` 的 `EU-Files-DL`。
4. `EU-Files-DL` 获得 FILE01 共享 ACL 的 Read 权限。
5. Alice 能读取文件；移除任一链路后新认证 / 新授权不再授予权限。
6. 非同林、无 Trust、错误 Trust Direction 或不允许的 Group Scope 必须拒绝。

### Phase D — Kerberos Referral、PAC 与 GC

- 跨域 TGT Referral。
- 逐跳 Trust 校验。
- PAC 的账户域与 Universal Group SID。
- 资源域授权扩展。
- GC Partial Attribute Set 查询。
- DNS SRV / CLDAP / DC Locator 跨域选择。

验收：用户从账户域访问另一域的服务，能观察完整 Referral 路径、票据域、PAC、GC 查询和资源授权结果；关闭 Trust 或目标 KDC 后按实际协议返回失败。

### Phase E — 林间与外部 Trust（后续）

- External Trust。
- Forest Trust。
- Trust Direction / Transitivity。
- Name Suffix Routing。
- SID Filtering。
- Selective Authentication。
- 外部 FSP 与外部域账户授权。
- 跨 Forest Kerberos Referral。

此阶段不阻塞同林多域 AGUDLP 的交付。

## 13. 必须覆盖的负向测试

- Child Domain DNS 名称不是父域的子命名空间。
- Tree-Root Domain 与 Forest Root Domain 被错误混淆。
- Domain Parent 形成环。
- Domain SID、DNS Name、NetBIOS Name 冲突。
- 把 Domain Local Group 加入 Global / Universal Group。
- 跨 Forest Universal Group 嵌套。
- Trust 方向错误、Trust Secret 不匹配或 Trust 过期。
- 外部 SID 未通过 SID Filtering。
- GC 部分副本被误当成 writable Domain NC。
- GC 未复制的属性被错误返回成功。
- Referral 跳数或信任链不完整。
- 子域 DC 离线时误选根域 DC 完成子域写入。
- 同一用户在不同域具有相同 sAMAccountName 时解析错域。
- 删除 / 禁用用户或组后旧 Token 继续授权。
- 复制尚未收敛时错误声称全林一致。

## 14. 非目标与明确限制

本 RFC 不承诺：

- 真实 Windows Server / DC 互操作。
- 完整 MS-DRSR 自动拓扑与 KCC。
- 第一阶段实现所有 External / Forest Trust 组合。
- 完整 SID History 攻击与防御模拟。
- 完整 Claims、Compound Authentication、资源 SID 压缩和所有 PAC 扩展。
- 完整 RODC / Read-Only GC / 跨站点复制。
- 用 UI 假装完成尚未实现的协议流程。

每项能力必须有对应数据模型、引擎逻辑、负向测试和端到端证据后，才能从 NotSupported 升级为 Supported。

## 15. 参考规范

实现时以 Microsoft Open Specifications 和 Microsoft Learn 对应版本为准，至少核对：

- MS-ADTS — Active Directory Technical Specification
- MS-DRSR — Directory Replication Service Remote Protocol
- MS-KILE — Kerberos Protocol Extensions
- MS-PAC — Privilege Attribute Certificate Data Structure
- MS-NRPC — Netlogon Remote Protocol
- MS-DNSP / DNS RFC — DNS 更新、SRV 与解析行为
- Microsoft Learn — Active Directory security groups、Group Scope、Forest / Domain Functional Levels、Global Catalog、Trusts

本 RFC 的设计决策不替代逐项协议核验。发现规范与提案不一致时，以规范和可复现行为修订 RFC，再实现代码。
