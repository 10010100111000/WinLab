# RFC 004 — Active Directory Directory Engine

> 状态：Draft  
> 版本：0.31  
> 关联文档：[RFC 001 — Core Data Model v0.4](./rfc-001-core-data-model-v0.4.md) · [RFC 002 — WinLab Runtime Isolation](./rfc-002-winlab-runtime-isolation.md) · [RFC 003 — Network Engine](./rfc-003-network-engine.md) · [RFC 005 — Protocol Services](./rfc-005-protocol-services.md)

## 1. 目的

本 RFC 定义 Host-owned Directory Engine，作为 Lab 内 Active Directory 数据、目录操作和目录安全语义的唯一权威实现。

Directory Engine 负责：

- Forest、Domain、Naming Context、Directory Partition 和 Domain Controller 的结构化状态。
- 每台 Domain Controller 对其承载 Partition 的独立 Directory Replica。
- Directory Object、Schema Attribute、DN、SID、GUID 和对象生命周期。
- User、Group、Computer、OU、Container 等目录对象及其关系。
- Group Membership、Primary Group 和嵌套组查询。
- Security Descriptor、DACL、SACL、ACE、继承和访问检查。
- GPC、GPT、SYSVOL、GPO Link 的权威归属和查询投影。
- Trust、FSMO、AD Site 等目录结构及其派生索引。
- 目录事件、Revision、引用完整性和持久化迁移。

本 RFC 不把 LDAP 或 Kerberos 协议实现塞进 Directory Engine。Directory Engine 提供受控的目录命令与查询 API；LDAP、Kerberos 等网络端点由 RFC 005 定义，并通过 Network Engine 和 Protocol Service Registry 访问目录。

**核心目标：目录对象有唯一权威来源，DC 副本有独立身份，GUI、PowerShell 和协议服务共享同一套目录语义。**

## 2. 范围与非目标

### 2.1 本 RFC 的第一阶段

第一阶段实现一个可运行、可持久化、可验证的单域目录：

- 一个 Forest。
- 一个 Forest Root Domain。
- 一台 Windows Server Domain Controller。
- Schema、Configuration、Domain Naming Context，以及为后续应用服务预留的 Application Partition。
- 每个 Partition 在该 DC 上有独立 Directory Replica。
- 默认目录容器、内置用户和组。
- User、Group、Computer、OU、Container 的创建、查询、更新、移动、重命名和删除。
- 基础 Group Membership、Primary Group 和嵌套组语义。
- 类型化 Security Descriptor 和第一版 ACL 检查。
- GPC / GPT / GPO Link 的正确数据归属。
- Hosted Runtime 到 Host Directory Engine 的受控请求边界。

### 2.2 明确暂缓

以下能力不得通过本 RFC 的数据模型被误认为已经实现：

- 完整 MS-DRSR / DRSUAPI 复制周期、多主冲突解决、复制拓扑与调度。当前 DRSUAPI 支持受限 PAS 下的既有对象属性、`nTSecurityDescriptor`、五种已实现对象类的新建对象记录、经典 Tombstone 删除对象响应、既有对象 Rename / Move 身份更新和 `member` Linked Value 增量响应。新对象响应要求 PAS 同时包含 objectClass、instanceType、name、RDN 属性和 nTSecurityDescriptor；Tombstone 响应还要求 `isDeleted`、`lastKnownParent`，并在对象具有 SID 或 `systemFlags` 时要求相应属性；PAS 请求 `isRecycled`、`msDS-LastKnownRDN` 时也会按其 Boolean / Unicode Schema 语法复制。`lastKnownParent` 使用 MS-DRSR 定义的手工封送 DSNAME ATTRVAL，不使用 NDR RPC 参数中的 DSNAME 结构。现有对象结构更新通过 REPLENTINFLIST 的 DSNAME / parent GUID 传递。Move 使用对象身份记录携带新的 parent GUID，不伪造 `name` 属性变更；Rename 则通过 `name` 与 RDN 属性的复制戳传递。内部 `replica.sync` 将 parentId 与 RDN 分别维护复制戳，使并发 Move 与 Rename 能够合并为“新父对象 + 新 RDN”，而不是互相覆盖。Recycle Bin Deleted Object / Recycled Object 转换、Tombstone 生命周期回收、LDAP Show-Deleted 控制、完整属性集、机密属性、Linked Value 多主冲突解决、Up-to-date Vector、特殊扩展操作与自动拓扑调度仍未实现。
- RODC、GC Partial Attribute Set 和跨站点复制。
- 完整 LDAP RFC 4511 Server 语义、SASL / GSSAPI / NTLM Bind、StartTLS / LDAPS、LDAP Modify / Extended Operation、Referral 和完整 Matching Rule。当前仅通过 RFC 005 实现受限 Simple Bind / Search 子集。
- 完整 Kerberos KDC、AS/TGS、PAC、跨域票据和委派认证流程。
- 多 Forest / External / Realm Trust 的完整认证和 SID Filtering。
- 完整 AD Schema Extension、Schema Master 操作和任意 classSchema / attributeSchema 修改。
- AD CS、AD LDS、AD FS、AD RMS。
- 完整 Windows Workstation Runtime。当前 WinLab Server Runtime 不得被宣传为 Windows 11 Workstation。
- 完整 Group Policy Client-side Extension 和真实 Windows GPO 处理。

未实现能力必须返回结构化 NotSupported，不得返回伪造成功。

## 3. 架构决策

1. **Lab 是 Directory 数据的持久化边界。** 不允许目录状态散落在多个 Runtime 的 localStorage。
2. **Directory Engine 由 Host 持有。** Runtime 只能通过 RFC 002 的 Engine Request 调用。
3. **Directory Replica 是目录对象的权威存储单元。** 每个 DC / Partition 组合有独立 Replica，不允许多台 DC 共用一个可变对象 Map。
4. **Directory Object 与 Machine 是不同实体。** Computer Object 可以先于 Machine 创建；Machine 也可以处于 Workgroup 状态而没有 Computer Object。
5. **结构化记录与 AD 对象属性不得双写。** Forest / Domain / DC / FSMO / Trust / Site 的查询结构必须明确哪些字段是目录属性的投影，哪些是模拟器集成元数据。
6. **反向关系必须派生。** 不持久化 memberOf、domainControllerIds、replicaIds 等重复数组。
7. **Linked Attribute 有专门的规范化存储。** member 和 GPO Link 等关系不得同时保存为多份可独立修改的正向 / 反向列表。
8. **ACL 是有序 ACE 集合。** 不得把权限简化为字符串数组或单一 isAdmin 布尔值。
9. **GPC 与 GPT 分离。** GPC 属于 Directory Replica；GPT 文件属于每台 DC 的 SYSVOL Replica。
10. **凭据只通过 SecretRef 引用。** 明文密码不得进入 Directory Object Attribute Bag、事件、日志或普通 Lab 导出。
11. **所有写入通过 Directory Command API。** ADUC、ADAC、PowerShell 和 LDAP Service Adapter 不得各自直接修改对象。
12. **所有跨机器访问都经过 Host。** Directory Engine 不得读取另一个 Machine 的 WS.state、Provider Snapshot 或 iframe 内部对象。
13. **所有持久化状态必须有 Schema、Revision、Migration 和 Reference Validation。**

## 4. 数据所有权与运行边界

### 4.1 Lab Runtime State

RFC 001 §15 已将 Forest、Domain、Partition、DC、Replica 和 SYSVOL 放在 LabRuntimeState。RFC 004 固定采用该顶层布局，不再保留第二种目录聚合形态。

LabRuntimeState 必须包含以下目录字段：

~~~typescript
interface LabRuntimeState {
  forests: Record<ForestId, ForestState>;
  domains: Record<DomainId, DomainState>;
  directoryPartitions: Record<DirectoryPartitionId, DirectoryPartitionState>;
  domainControllers: Record<DomainControllerId, DomainControllerState>;
  directoryReplicas: Record<DirectoryReplicaId, DirectoryReplicaState>;
  sysvolReplicas: Record<DomainControllerId, SysvolReplicaState>;
  directoryRevision: number;
  directoryEvents: DirectoryEvent[];
  directoryEventSequence: number;
}
~~~

- 不新增 runtimeState.directory 镜像对象，也不把同一批 Map 同时放在顶层和子对象中。
- Network / Protocol / Directory 各自拥有独立 Revision 和 Event Sequence；Lab runtimeRevision 仍作为整个 Lab 的提交版本。
- DirectoryIndexes 只存在于 Engine 内存，不写入 Lab Package。

### 4.2 权威来源

| 数据 | 权威来源 | 非权威投影 |
|---|---|---|
| User / Group / Computer / OU 属性 | 对应 Directory Replica 的 Directory Object | ADUC 列表、PowerShell 对象、拓扑关系图 |
| Group Membership | Replica 的 Linked Value | memberOf、递归成员列表 |
| Security Descriptor | Replica 的 Security Descriptor Map | Effective Access、继承 ACL 视图 |
| Forest / Domain 名称、SID、GUID | Naming Context 根对象的系统属性 | ForestState / DomainState 查询视图 |
| DC 与 Machine 的关联 | DomainControllerState 的 MachineId 集成映射 + DC 目录对象 | Server 列表、DC Locator 结果 |
| FSMO Owner | 命名上下文根对象的 fSMORoleOwner 属性 | FsmoRoleAssignment |
| Trust | trustedDomain 目录对象 | TrustRelationship |
| AD Site / Subnet | Configuration Partition 对象 | AdSiteState / AdSiteSubnetMapping |
| GPC 元数据 | Domain Partition 中的 GPC 对象 | GroupPolicyDefinition |
| GPT 文件 | 每台 DC 的 SYSVOL Replica | GPO 文件浏览视图 |
| GPO Link | Domain / OU / Site 对象的 gPLink 语义 | GroupPolicyLink |
| DNS AD-integrated Zone | 对应 Application Partition 的 Directory Replica | DNS Service 查询结果 |

### 4.3 Machine Capability Snapshot

AD DS Role 和 NTDS Service 属于 Machine-local Windows 状态，不能复制成 Directory Object，也不能让 Directory Engine 直接读取 Provider Snapshot 内部结构。

Host 为 Directory Engine 提供一个受限的 MachineCapabilitySnapshot：

~~~typescript
interface MachineCapabilitySnapshot {
  machineId: MachineId;
  runtimeId: string;
  providerId: "winlab";
  revision: number;
  capturedAt: number;
  installedRoles: string[];
  windowsServices: Record<string, "running" | "stopped" | "failed">;
}
~~~

- Snapshot 由已绑定身份的 WinLab Runtime Provider 通过专用 MessagePort 消息上报；Host 从 Runtime Adapter 身份绑定 machineId，不接受 Payload 覆盖。
- Snapshot 只是 Machine-local 状态的预检投影，不替代 Provider Snapshot，也不允许其他模块将它当作完整 Machine Runtime State。
- Role / Service 安装、卸载、启动、停止和 Runtime attach 时必须重新发布。
- Directory Engine 只使用该投影检查 AD DS Role、NTDS Service 等前置条件；不能从请求参数接受 roleInstalled=true。
- 缺失或尚未上报的 Capability 必须视为未知 / 不满足，不得推断成功。
- DSRM 凭据仍必须通过 SecretRef；Capability Snapshot 不包含密码或 Secret 内容。

### 4.3 Hosted / Standalone 边界

- Standalone WinLab 继续使用现有 WS.ad / WS.gpo 模型，不在本 RFC 中重写。
- Hosted WinLab 的 Directory Engine 不读取或修改 WS.state.ad。
- Hosted PowerShell / GUI 在接入 Directory Engine 后必须使用 Host API；不允许在 Host API 失败时回退到本地 AD 数据。
- 旧版 WS.state.ad 仍存在于历史 Provider Snapshot 时，不自动导入 Directory Engine。显式迁移需要单独的审计、SecretRef 转换、引用校验和用户确认。
- Provider Snapshot 中的 AD 数据不是共享目录副本，不能成为跨 Machine 的目录查询来源。

## 5. 结构化目录模型

### 5.1 Forest、Domain 与 Partition

RFC 001 中的 ForestState、DomainState 和 DirectoryPartitionState 保留稳定 ID 和结构关系，但重复的 AD 属性必须从 Naming Context 根对象派生。

~~~typescript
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
  namingContextPartitionId: DirectoryPartitionId;
  rootObjectId: DirectoryObjectId;
  netbiosName: string;
  dnsName: string;
  domainGuid: string;
  domainSid: string;
  ridAllocation: RidAllocationState;
  functionalLevel?: string;
}

interface DirectoryPartitionState {
  id: DirectoryPartitionId;
  forestId: ForestId;
  kind: "domain" | "schema" | "configuration" | "application";
  namingContextDn: string;
  rootObjectId: DirectoryObjectId;
  domainId?: DomainId;
}

interface RidAllocationState {
  nextRid: number;
  poolStart?: number;
  poolEnd?: number;
  ridMasterDcId?: DomainControllerId;
}
~~~

规则：

- ForestState.dnsRoot、DomainState.dnsName、netbiosName、domainSid、domainGuid 和 functionalLevel 是根对象属性的查询投影，不允许作为独立可写副本。
- DirectoryPartitionState.namingContextDn 是 Partition Root Object 的规范 DN 投影。
- DomainState.ridAllocation 是模拟器的 RID 分配器状态，不代替 AD 对象的 objectSid。
- 第一阶段只有一个 Domain 和一个 DC，RID 由单一 Host 事务分配；不能通过随机 SID 规避唯一性校验。
- Schema / Configuration / Domain Partition 必须有独立 ID 和 Replica。Application Partition 可先建立空 Replica，供后续 AD-integrated DNS 使用。

### 5.2 Domain Controller

~~~typescript
interface DomainControllerState {
  id: DomainControllerId;
  machineId: MachineId;
  domainId: DomainId;
  serverObjectId: DirectoryObjectId;
  ntdsSettingsObjectId: DirectoryObjectId;
  dsrmSecretRef: SecretRef;
  siteId?: AdSiteId;
  isGlobalCatalog: boolean;
  promotionState: "provisioning" | "active" | "failed";
  ntdsServiceState: "running" | "stopped" | "failed";
}
~~~

- machineId 是模拟器把 DC 映射到 Machine 的集成关系。
- serverObjectId 对应 Configuration Partition 中的 Server Object。
- ntdsSettingsObjectId 对应其 NTDS Settings / nTDSDSA 对象。
- siteId、isGlobalCatalog 是目录对象属性的投影。
- promotionState 区分 provisioning / active / failed。Forest Bootstrap 先创建 provisioning DC；Runtime 完成本地 Promotion 并发布 NTDS=running 的 Capability Snapshot 后，Host 才能执行 dc.activate。
- ntdsServiceState 必须与最新 MachineCapabilitySnapshot 中的 NTDS 服务状态同步；不能出现两个独立可写状态。Promotion 前可为 stopped / absent，Activation 成功后应为 running。
- DC 必须关联运行中的 Windows Server Profile、已安装 AD DS 角色和有效的本地 Machine Runtime。
- 第一阶段不支持 RODC；isGlobalCatalog 仅作为配置字段，GC Partial Attribute Set 查询行为暂不实现。

### 5.3 Directory Replica

~~~typescript
type ReplicaMode = "writable" | "read-only" | "partial";

interface DirectoryReplicaState {
  id: DirectoryReplicaId;
  partitionId: DirectoryPartitionId;
  domainControllerId: DomainControllerId;
  mode: ReplicaMode;
  objects: Record<DirectoryObjectId, DirectoryObjectRecord>;
  securityDescriptors: Record<SecurityDescriptorId, SecurityDescriptor>;
  linkedValues: Record<DirectoryLinkedValueId, DirectoryLinkedValue>;
  invocationId: string;
  highestCommittedUsn: number;
  upToDatenessVector: Record<string, number>;
  attributeReplicationMetadata: Record<string, AttributeReplicationMetadata>;
  revision: number;
}
~~~

- Replica 的对象、ACL 和 Linked Value 不能被其他 DC 直接共享引用。
- 不同 DC 的 Replica 即使初始内容相同，也必须是独立持久化副本。
- 第一阶段每个 Partition 只有一个 writable Replica；不实现真实复制队列。
- invocationId 在该 DC 的 NTDS 数据库生命周期内稳定；重建数据库时必须生成新的 Invocation ID。
- highestCommittedUsn 由 Directory Engine 在成功事务提交时递增。
- attributeReplicationMetadata 至少记录对象、属性、版本、起源 Invocation ID、起源 USN、本地 USN 和起源变更时间。
- DirectoryIndexes 是可重建内存索引，不写入 Lab Package。

### 5.4 Directory Object

~~~typescript
type DirectoryAttributeValue =
  | { type: "string"; value: string }
  | { type: "integer"; value: number }
  | { type: "boolean"; value: boolean }
  | { type: "guid"; value: string }
  | { type: "sid"; value: string }
  | { type: "dn"; value: string }
  | { type: "binary-base64"; value: string };

interface DirectoryObjectRecord {
  id: DirectoryObjectId;
  objectGuid: string;
  objectSid?: string;
  partitionId: DirectoryPartitionId;
  objectClasses: string[];
  rdnAttribute: string;
  rdnValue: string;
  namingContextRoot: boolean;
  distinguishedName: string;
  parentId?: DirectoryObjectId;
  attributes: Record<string, DirectoryAttributeValue[]>;
  securityDescriptorId?: SecurityDescriptorId;
  lifecycle: "live" | "deleted";
  createdAt: number;
  modifiedAt: number;
  usnCreated: number;
  usnChanged: number;
}
~~~

字段规则：

- id 是 Lab 内稳定引用；objectGuid 是 AD 对外暴露的 GUID。两者不可混用。
- objectSid、objectGUID、objectClass、name、distinguishedName 等系统属性通过类型化字段 / 投影提供，不允许在 attributes 中再写入第二份可变副本。
- 对普通对象，distinguishedName 是由 parentId + rdnAttribute + rdnValue 计算的派生投影；持久化字段仅作查询索引，不构成独立属性状态。Rename / Move 在同一事务中更新根对象的 parent / RDN 与结构复制元数据，并原子重建全部后代的 DN 查询索引；后代不因此产生独立的 uSNChanged 或 object replication metadata 更新。
- Naming Context Root 使用 namingContextRoot=true 且 parentId 为空；它的 DN 是完整 Naming Context DN（例如 DC=example,DC=test 或 CN=Configuration,DC=example,DC=test），不能假设其完整 DN 只由单个 RDN 拼接得到。
- parentId 只能引用同一 Partition 中允许作为容器的对象。Naming Context Root 没有 parent。
- objectClasses 保留继承顺序，查询时根据 Schema Catalog 计算对象可用属性。
- attributes 中多值属性始终是数组；属性大小写按 LDAP Display Name 规范化。
- lifecycle=deleted 表示 Tombstone，不等于物理删除。删除、恢复和回收策略由对象生命周期命令控制。
- 未知但合法的扩展属性必须保留原始类型和值；不认识的对象类不得被静默降级为普通用户对象。

### 5.5 Schema Catalog 与属性校验

Schema Catalog 是随 Engine 版本发布的只读定义，第一阶段不支持在线 Schema Extension。当前定义集中维护于 `host/src/engine/directory/schema-catalog.ts`，Directory Engine 和 ACL 检查共享相同的标识符，不再各自维护成员关系属性的 GUID。

Catalog 明确区分两层数据：

- 原生 Schema 元数据（`adSchema`）：微软公布的 Attribute OID、Syntax OID、oMSyntax、原生基数和范围；Class OID、父类及 RDN 属性；附有官方来源。
- WinLab 操作约束：当前受支持的属性类型、长度、基数、创建/更新策略、允许父容器。原生 Schema 元数据不是自动扩展写入权限的依据。

例如 description 的原生 isSingleValued 为 false，但当前模拟器保留单值操作约束；sAMAccountName、userPrincipalName、dNSHostName 的 Schema 范围与本地输入限制也分别记录。member/memberOf 继续通过 Linked Value 存储及成员关系 API 管理，不进入普通属性写入入口。当前已支持的 GUID 核对未发现需要修改的值。sn 的 Schema-ID-GUID 与范围通过 [Win32 AD Schema](https://learn.microsoft.com/en-us/windows/win32/adschema/a-sn) 核对，其语法和属性集同时参考 MS-ADLS；尚未完整验证所有未实现对象类和属性。

当前可执行目录包含 User、Group、Computer、Organizational Unit 和 Container 五种结构类，并通过 `schema.class.list/get` 与 `schema.attribute.list/get` 提供只读查询。创建和更新命令使用同一份 Class / Attribute Catalog 校验属性语法、基数、允许属性、必填属性、RDN 属性和 System Poss-Superiors。此目录是 RFC 004 第一阶段的明确子集，不代表完整 Windows AD Schema。

~~~typescript
interface DirectoryAttributeDefinition {
  ldapDisplayName: string;
  attributeSyntax: "string" | "integer" | "boolean" | "guid" | "sid" | "dn" | "binary";
  singleValued: boolean;
  systemOnly: boolean;
  indexed: boolean;
  namingAllowed: boolean;
  linkKind?: "forward" | "backlink";
  confidential?: boolean;
}

interface DirectoryClassDefinition {
  ldapDisplayName: string;
  parentClasses: string[];
  mustContain: string[];
  mayContain: string[];
  systemPossSuperiors: string[];
  category: "structural" | "abstract" | "auxiliary";
}
~~~

第一阶段至少包含以下对象类：

- top
- person
- organizationalPerson
- user
- computer
- group
- organizationalUnit
- container
- domainDNS
- builtinDomain
- foreignSecurityPrincipal
- groupPolicyContainer
- trustedDomain
- server
- nTDSDSA
- site
- subnet
- crossRef

第一阶段至少定义这些常用属性的类型、基数和约束：

- cn、ou、name、distinguishedName
- objectClass、objectCategory、objectGUID、objectSid
- sAMAccountName、userPrincipalName
- displayName、description、givenName、sn
- userAccountControl、primaryGroupID
- member、memberOf
- manager
- dNSHostName、servicePrincipalName
- gPLink、gPOptions
- fSMORoleOwner
- gPCFileSysPath、versionNumber、flags

Schema 校验必须检查：

- 必填属性、属性语法、单值 / 多值和最大长度。
- Object Class 的继承和允许父容器。
- RDN Attribute 必须允许用于命名。
- sAMAccountName 在 Domain 内唯一，且符合对应对象类约束。
- userPrincipalName 在 Forest 范围内唯一。
- objectGUID 在 Forest 范围内唯一。
- 安全主体的 objectSid 在 Forest 范围内唯一。
- DN 在对应 Naming Context 内唯一，比较时忽略大小写但保留显示大小写。
- DN / SID / GUID 引用必须能解析，或明确标记为外部 Security Principal。

### 5.6 Distinguished Name 与 Identity

Directory Engine 必须提供统一的 DN Parser / Normalizer，不得在 UI、PowerShell 和 LDAP Adapter 中各写一套字符串拼接逻辑。

- 第一阶段支持常用 RFC 4514 单值 RDN、转义字符、逗号分隔和反向层级。
- 多值 RDN、复杂 Schema Matching Rule 和完整 LDAP Filter 语法暂缓；遇到不支持的形式必须返回 NotSupported 或 InvalidDn。
- DN 比较采用规范化后的大小写不敏感比较；原始显示值保留。
- Identity Resolver 至少支持 DirectoryObjectId、objectGUID、DN、SID、sAMAccountName 和 UPN。
- sAMAccountName 的 DOMAIN\\name 前缀必须先验证 Domain，不得忽略错误 Domain 前缀。
- 对象类型不匹配时返回类型错误，不得退化为同名对象。

## 6. 目录关系模型

### 6.1 Linked Values

Group Membership 和 GPO Link 使用 Replica 内的规范化 Linked Value，不保存反向列表。

~~~typescript
type DirectoryLinkedValueId = string;
type DirectoryLinkedValueKind = "member" | "gpo-link";

interface DirectoryLinkedValue {
  id: DirectoryLinkedValueId;
  partitionId: DirectoryPartitionId;
  sourceObjectId: DirectoryObjectId;
  targetObjectId: DirectoryObjectId;
  kind: DirectoryLinkedValueKind;
  order?: number;
  options?: number;
  version: number;
  originatingInvocationId: string;
  originatingUsn: number;
}
~~~

- member：source 是 Group，target 是 User / Group / Computer / Foreign Security Principal。
- memberOf：只读反向投影，由 member Linked Value 查询得到。
- gpo-link：source 是 Domain / OU / Site，target 是 GPC Object；order 使用从 1 开始的链接顺序（1 优先级最高），options 使用 AD gPLink 位标志：0x1 = Disabled，0x2 = Enforced。
- 删除对象时，必须在同一事务清理或转换所有引用该对象的 Linked Value。
- 多 DC 复制阶段必须支持 Linked Value Replication Metadata；第一阶段只保存本地版本和起源元数据。

### 6.2 Group Membership

Group 对象必须有类型化属性：

- groupType / Security Enabled。
- sAMAccountName。
- objectSid。
- member Linked Values。
- primaryGroupToken 对应的 RID / primaryGroupID 语义。

第一阶段单域组范围约束：

- Global Group 可包含同一 Domain 的 User、Computer 和 Global Group。
- Universal Group 可包含同一 Forest 中的 User、Computer、Global Group 和 Universal Group；不得包含 Domain Local Group。
- Domain Local Group 可包含同一 Domain 的 User、Computer、Global Group、Universal Group 和 Domain Local Group。
- 跨 Domain / Forest 成员在 Trust 和跨域语义实现前返回 NotSupported。
- Distribution Group 不参与 Security Token。
- 禁止环形嵌套组；查询必须有 visited 集合和深度上限。
- primaryGroupID 不创建 member Linked Value；Get-ADGroupMember / Token Expansion 必须单独计算 Primary Group 成员。
- Builtin SID、Domain RID 和 objectSid 必须保持真实的 Authority / SubAuthority 结构，不得用显示名称推断 SID。

#### Directory Engine v1 Membership API

第一阶段将上述关系语义落实为 Host-owned 命令：

| Operation | 用途 |
|---|---|
| `group.member.add` | 创建 Group → Member Linked Value |
| `group.member.remove` | 删除指定 Linked Value |
| `group.members.list` | 查询直接成员；可选展开嵌套组 |
| `object.memberof.list` | 从 Linked Values 反向计算所属组 |
| `object.primary-group.set` | 修改 User / Computer 的 primaryGroupID |

实现约束：

- 所有写操作携带 `expectedRevision`，并在同一个 Lab Repository 事务中更新 Replica、USN、Directory Revision 和事件。
- Group Scope 约束按单域 v1 规则执行；跨 Naming Context / Domain 成员和 Foreign Security Principal 返回 NotSupported。
- 嵌套组写入执行环路检测；成员查询使用 visited 集合，并限制最大嵌套深度为 32。
- 成员投影返回 `membershipTypes`，区分 `linked` 与 `primary-group`；`viaGroupIds` / `viaObjectIds` 用于说明递归路径。
- `primaryGroupID` 只能指向同一 Domain 内 security-enabled Global Group。对象创建时校验引用；后续变更必须使用专用命令，不能通过普通属性更新绕过校验。
- 如果对象已通过 primaryGroupID 属于目标组，添加重复 member Linked Value 会被拒绝；移除 primary-group-only 关系必须先更改 Primary Group。
- Distribution Group 的成员关系可保存，但其安全组令牌语义不在本阶段实现。
- 这不是完整 LDAP matching / token expansion 实现；LDAP 查询和完整安全令牌生成仍由后续 RFC 阶段定义。

### 6.3 Trust

Trust 的权威数据是 Domain Naming Context 中的 trustedDomain Directory Object。

TrustRelationship 是只读投影，至少包含：

- sourceDomainId / targetDomainId
- direction
- trustType
- transitive
- attributes
- state
- trustedDomainObjectId
- SecretRef（如需要共享密钥）

第一阶段可以保存单域 Forest 结构，但不实现跨 Forest / 跨 Domain 认证。不得仅凭创建 TrustRelationship 就宣称 SID Filtering、Kerberos Referral 或跨域访问已经可用。

## 7. Security Descriptor 与 ACL

### 7.1 持久化结构

Security Descriptor 由 Replica 的 securityDescriptors Map 持有。Directory Object 只保存 securityDescriptorId。

~~~typescript
interface SecurityDescriptor {
  id: SecurityDescriptorId;
  revision: number;
  ownerSid?: string;
  groupSid?: string;
  controlFlags: string[];
  dacl: AccessControlEntry[];
  sacl: AccessControlEntry[];
}

interface AccessControlEntry {
  aceType: "allow" | "deny" | "audit";
  trusteeSid: string;
  accessMask: number;
  objectTypeGuid?: string;
  inheritedObjectTypeGuid?: string;
  inheritanceFlags: string[];
  propagationFlags: string[];
  inherited: boolean;
}
~~~

规则：

- ACE 顺序必须保留；禁止将 DACL 转成无序 Map。
- accessMask 是 32-bit 位掩码；Generic Rights 必须按对象类型映射。
- Object-specific ACE 的 GUID 必须保留。
- DACL 和 SACL 分开处理。
- 显式 ACE 是持久化权威数据；Inherited ACE 是从祖先 Security Descriptor 计算出的只读视图，不得被用户当成显式 ACE 修改。
- DACL_PROTECTED 等 Control Flag 决定是否继承。
- ACL 修改必须递增 Security Descriptor Revision，并产生 Directory Event。

### 7.2 Access Check v1

Access Check 输入：

- 目标 Directory Object。
- Requested Access Mask。
- Object Type GUID（可选）。
- Host 派生的 Authenticated Principal Token。

Token 至少包含：

- 当前 User / Computer SID。
- Enabled Security Group SID。
- 嵌套组展开结果。
- Primary Group SID。
- 适用的 Well-known SID。

第一阶段规则：

1. Token 由 Host Authentication Context 生成；Runtime 请求不得自行提交 principalSid 或任意 tokenSids。
2. 按对象祖先链计算适用的 Inherited ACE；Container-Inherit、Object-Inherit、No-Propagate、Inherit-Only 必须有独立语义。
3. 显式 ACE 顺序必须原样保留；继承 ACE 按继承来源和对象类型计算，不得在持久化时覆盖显式 ACE。
4. 按有效 DACL 的顺序累计 Granted / Denied Mask。Deny 不撤销已经授权的位；Allow 不覆盖已经拒绝的位。遍历后根据请求掩码计算 Remaining Access Mask；只有全部请求位满足才允许操作。
5. Object Type GUID 限定本次访问的对象类、属性或属性集；Inherited Object Type GUID 限定继承的目标对象类。两者分别在访问检查和继承计算阶段处理。
6. 只有所需权限全部满足时才允许操作；未满足的权限不能通过 UI 层绕过。
7. Owner、Creator Owner、SELF 等特殊 SID 必须有明确语义；未实现的特殊 ACE 返回 NotSupported，不得按普通 Allow 处理。
8. SACL Audit 不参与 Allow / Deny 决策。完整的访问审计事件生成尚未实现。

### 7.3 权限操作

当前可执行子集支持 Security Descriptor 读取、显式 DACL / SACL ACE 添加与删除、Control Flag 更新、继承 ACL 投影，以及 `security-descriptor.access-check`。

实现采用 Host 生成的 Authentication Context，不接受 Runtime 指定 Principal SID 或 Token SID。显式 ACE 保持原有顺序，继承 ACE 按最近祖先优先排列。计算结果提供 Granted / Remaining Access Mask 与匹配 ACE 索引。Schema Catalog 提供当前受支持对象类的 schemaIDGUID，以及受支持属性的 schemaIDGUID / attributeSecurityGUID 映射。

对象写操作的当前权限映射：

| 操作 | 所需权限 |
|---|---|
| object.create | 父对象 Create Child，限定目标 Class GUID |
| object.update | 对每项待修改属性分别检查 Write Property，使用 Class / Property Set / Attribute GUID 路径；全部通过后方可写入 |
| object.rename | 父对象 Delete Child + Create Child，限定目标 Class GUID（当前简化模型） |
| object.move | 原父对象 Delete Child + 目标父对象 Create Child，限定目标 Class GUID（当前简化模型） |
| object.delete | 父对象 Delete Child（目标 Class GUID）或对象 Delete |
| object.restore | 原父对象 Create Child，限定目标 Class GUID（当前简化模型） |
| group.member.add / remove | Group Write Property（仍为对象级） |
| object.primary-group.set | User / Computer Write Property（仍为对象级） |
| Security Descriptor 修改 | 对象 Write DACL |
| SACL 修改 | Write DACL + 模拟 SeSecurityPrivilege |

当前还支持 Owner 隐式标准权限、OWNER RIGHTS ACE、Principal Self 和 Creator Owner / Creator Group 的继承投影。普通身份创建对象时记录其 Owner SID；Domain Admins 创建对象仍使用当前模拟器的默认管理组 Owner。DACL_PRESENT 缺失时拒绝访问：WinLab v1 不支持 Null DACL，这是有意保留的 fail-closed 限制，并非 Windows 对有效 Null DACL 的原生行为。

未经认证的 Runtime 不能执行目录写入；Host 内部初始化调用与 Runtime 请求的边界仍需保持独立。认证后的新建 User / Computer 暂限默认 Primary Group。首次匿名设置密码仍仅支持一次性初始化内置 Administrator（RID 500）。普通账户的初始密码、重置与本人修改由 §12 的凭据操作管理。

**实现边界：** 这不是完整的 Windows Authz 或 AD DS 授权实现。逐属性路径检查不等同于完整对象类型树计算；Schema GUID 与 Property Set 映射需要继续以官方 Schema 数据验证。完整 Windows List Object Mode、通用 Extended Right、Validated Write、组成员属性级写入授权、完整 Owner / Privilege 规则、完整继承边界、真实审计策略、ModifyDN 和 Restore 的完整 AD 语义均尚未实现。不得将当前结果解释为 Windows ACL 的完全兼容实现。

参考规范：[MS-ADTS 5.1.3.2 Access Rights](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/990fb975-ab31-4bc1-8b75-5da132cd4584)、[5.1.3.3 Checking Access](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/dc1b0dbc-cee1-4661-aa87-810b3c6759ab)、[5.1.3.3.2 Checking Simple Access](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/c55e113e-25a2-45eb-abba-bf5a9e521a8f)、[5.1.3.3.3 Checking Object-Specific Access](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/3da5080d-de25-4ac8-9f2b-982709253dfb)。

### 7.4 Directory Read Authorization v1

Hosted Runtime 中的目录记录查询、成员关系查询和 ACL 查询均要求 Host Authentication Context；预认证仅保留 Bootstrap、拓扑元数据和静态 Schema 查询。可信 Host 内部调用不经 Runtime 的匿名权限路径。初始 Administrator 密码设置可省略 userObjectId，由 Host 仅解析当前活动 DC 所属域的 RID 500，仍然只能初始化一次。

- 对象可见性采用保守模型：祖先容器均需 List Children；目标对象需具备未限定属性的 Read Property。当前不模拟可选 List Object Mode，也不支持仅凭属性级 Allow 发现整个对象。
- 返回最小对象身份信息及已授权的 Schema Catalog 属性。身份字段属于可见性保护下的模拟器元数据；尚未映射的属性不返回，CredentialRef 不返回。此投影不是完整 LDAP Attribute Selection。
- 搜索先授权所有 Filter 叶节点，再计算过滤表达式、结果数量和分页；无法读取任一过滤属性时排除该候选对象，未支持的 Filter 属性返回 NotSupported。
- Security Descriptor 和 AccessCheck 诊断需要 READ_CONTROL；SACL 仅对具有当前模拟 SeSecurityPrivilege 的主体可读。返回 saclReadable 标志区分无权限和空 SACL。
- 成员关系查询要求 member / memberOf 的 Read Property，验证返回对象及相关路径的读取权限；涉及 Primary Group 的投影还检查 primaryGroupID。不能完整读取时返回拒绝，不返回部分成员图。
- 成功的写操作也使用读取投影；无法读取完整目标时仅返回 ID 与 redacted 标志，不能借写操作返回值获得隐藏属性。

member / memberOf GUID 来源：[MS-ADA2 member](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada2/763d0861-f4f6-4251-847e-7e8dedcfe73f) · [MS-ADA2 memberOf](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada2/cc24555b-61c7-49a2-9748-167b8ce5a512)。完整 LDAP 查询、属性安全 GUID 数据验证和 Windows 原生目录可见性仍属于后续工作。

Authentication Context 当前有效期为 30 分钟，绑定调用方 Machine / Runtime 与选定 DC Machine / Runtime。Runtime logout / unmount、成功切换身份、凭据替换、userAccountControl 版本变化或 DC 不可用都会撤销或使旧会话失效。每次目录请求重新验证调用方与 DC 的运行状态、NTDS 服务、账户状态和凭据引用；Token 的组成员关系仍是认证时快照。Token SID 集合由 Host 从 User SID、Primary Group、嵌套 Security-enabled Group 以及 Everyone、Authenticated Users、Interactive 等 Well-known SID 派生；Distribution Group 不进入 Token。成员机器可以通过 RFC 005 的 LDAP Simple Bind 子集向 Host 验证过的远程 DC 建立会话；凭据仍由 Host 使用 PBKDF2-SHA256 SecretRef 验证。这不是 Kerberos 网络认证，不实现 Kerberos Ticket、NTLM、跨域 Trust、MFA、账户锁定策略或完整 Domain Password Policy。

第一阶段至少支持：

- 读取 / 设置对象 Security Descriptor。
- 添加 / 删除 ACE。
- 查询有效权限。
- 计算对象继承 ACL。
- 检查当前主体是否有 Create Child、Delete Child、Write Property 等受支持的基础权限；Extended Right 的具体业务操作仍待实现。

Object-specific Extended Right、完整属性类型树及 Windows AccessCheck 细节可分阶段扩展，但不得退化成“Domain Admin 自动拥有所有权限”的硬编码捷径。

## 8. Forest Bootstrap 与默认目录

### 8.1 Bootstrap 前置条件

directory.forest.bootstrap 必须验证：

- Machine 存在且 Profile 支持 AD DS。
- Machine 正在运行，Boot State 为 Ready。
- Host 已收到该 Machine 的最新 MachineCapabilitySnapshot。
- Capability Snapshot 显示 AD DS Role 已安装。
- 当前 MachineCapabilitySnapshot 尚未包含 PendingReboot 投影，因此本阶段不能声称已验证“无待处理重启”；该字段必须在完整 Promotion 流程前补齐。
- NTDS Service 在提升为 DC 前不要求处于 Running；Promotion 完成后必须发布新的 Capability Snapshot，并将 NTDS 状态同步到 DomainControllerState。
- Machine 尚未是 DC。
- Machine 有可用的静态网络配置；DNS Server 配置和 DNS Service 状态满足所选部署方式。
- Domain DNS Name、NetBIOS Name 和 Forest / Domain Functional Level 合法。
- DSRM 凭据通过 SecretRef 提供，不传入事件或日志。
- Directory Partition、Domain、DC 和 Replica 引用均属于同一 Lab。

Bootstrap 不得仅修改 Machine.domainMembership 或 WS.state.ad 就返回成功。

### 8.2 Bootstrap 结果

单 DC Forest Bootstrap 必须在 Host 事务中创建：

1. Forest State。
2. Root Domain State 和 Domain Naming Context。
3. Schema Partition。
4. Configuration Partition。
5. Domain Partition。
6. 可选 Application Partition 的结构记录。
7. 每个 Partition 在首台 DC 上的独立 writable Replica。
8. Domain Root Object、Schema / Configuration Root Object。
9. Domain Controllers OU、Users、Computers、Builtin、ForeignSecurityPrincipals、System、Managed Service Accounts 等默认容器。
10. Administrator、Guest、krbtgt 等默认 User Object。
11. Domain Users、Domain Admins、Domain Computers、Domain Controllers、Enterprise Admins、Schema Admins 等默认 Group Object。
12. 首台 DC 的 Computer Object、Server Object 和 nTDSDSA Object。
13. 默认 Security Descriptor 和继承规则。
14. 默认 GPO 的 GPC 对象及对应 SYSVOL GPT 目录。
15. RID 分配器初始状态。
16. Directory Event 和 Revision。

Bootstrap 必须幂等。重复请求必须返回已有结果或明确 ForestAlreadyExists，不能生成第二个 Root Domain。

### 8.3 FSMO

FSMO Owner 的权威属性为相应 Naming Context Root Object 的 fSMORoleOwner。

FsmoRoleAssignment 是查询投影。第一阶段五个 FSMO 角色都指向唯一 DC；角色转移命令在多 DC 阶段实现。不得同时维护一份独立可写 fsmoAssignments 与 Root Object 属性。

## 9. GPO 与 SYSVOL

GPO 必须分成四个概念：

1. **GPC**：Directory Partition 中的 groupPolicyContainer Object。
2. **GPT**：每台 DC 的 SYSVOL Replica 中的文件内容。
3. **GPO Link**：Domain / OU / Site 对象的 gPLink 语义，由 Linked Value 表示。
4. **Applied Policy State**：客户端 Machine Runtime 处理策略后的本地结果。

规则：

- GPC Object 至少保存 GUID、Display Name、文件路径、Version Number、Flags、Extension GUID 等属性。
- GPT 内容只保存在 SYSVOL Replica，不复制到 Directory Object。
- GPO Link 的顺序、Enforced、Disabled 状态以目录链接属性为准。
- gPOptions 表示 Block Inheritance 等容器策略。
- GroupPolicyDefinition / GroupPolicyLink 是只读 Join Projection，不是第二份可写状态。
- GPO 版本变更必须同步更新 GPC Version Number 与 GPT.INI Version。
- 第一阶段实现 GPC / GPT / Link 的创建、查询和持久化；完整 GPO Client-side Extension 和策略应用另行验收。

## 10. AD Sites、Subnet 与 DNS Application Partition

### 10.1 AD Sites

- site 对象位于 Configuration Partition。
- subnet 对象引用 Network Subnet 的 CIDR / Prefix。
- Site / Subnet Mapping 是 Configuration Partition 对象的投影。
- AD Site Subnet 不等于 Network Segment；一个 AD Site 可以映射多个 Network Subnet。
- 第一阶段可保存 Site / Subnet 结构，站点感知 DC Locator 和复制拓扑暂缓。

### 10.2 AD-integrated DNS

- AD-integrated DNS Zone 的对象和记录位于 DomainDnsZones / ForestDnsZones 等 Application Partition。
- DNS Service 读取对应 Directory Replica，不得在 DNS Service Runtime Data 中再维护第二份可写 Zone / Record Map。
- File-backed DNS Zone 仍归 RFC 005 的 DNS Service Instance 所有。
- 动态安全更新需要 Kerberos 身份和 Directory ACL 检查；在 RFC 005 认证与访问检查未实现前必须返回 NotSupported。

## 11. Domain Join 与 Machine Membership

Machine 与 Computer Object 是不同资源。

MachineRuntimeState.domainMembership 保存 Machine 侧的 Join 生命周期和关联 ID；Directory Engine 保存 Computer Object。

Host 模拟器中的 Domain Join 生命周期必须依次满足：

- DNS Locator / CLDAP 能定位并验证唯一的可写 DC。
- Network Engine 能到达该 DC 的 Netlogon RPC endpoint。
- 凭据验证成功，并具有相应的目录授权。
- Computer Object 被创建为禁用状态，再由独立授权操作启用。
- 成员端与 DC 端持有同一代机器密码的独立 SecretRef。
- NRPC 双向认证、AES Secure RPC 保护和 GetCapabilities 两级验证成功。
- Host 在同一 Lab 事务中更新 Machine Membership 生命周期和 Directory 关联状态。

仅创建 Computer Object 不代表 Machine 已加入域；仅修改 Membership 字段也不代表 Join 成功。

## 12. 凭据与 SecretRef

- Directory Object Attribute Bag 不存储明文密码、NT Hash 或 Kerberos AES Key。
- 用户密码通过受控 SecretVault / SecretRef 管理；Computer Account 机器密码只通过 MachineTrustVault / MachineTrustReference 管理。Kerberos AES keyset 由 RFC 005 KDC Host Service 派生并存放在独立 KerberosKeyVault；Directory Engine 不读取或返回 key bytes。
- DSRM Secret 属于 DC 的 Machine-local Security State，不是域用户密码；DomainControllerState 只保存 SecretRef，不保存 Secret 内容。
- SecretVault 使用独立 IndexedDB 数据库保存 PBKDF2-SHA256 verifier；DSRM SecretRecord 同时绑定 LabId 与 owning MachineId。明文只在创建 / 验证请求期间存在于内存，不进入 LabRecord、Provider Snapshot、事件或日志。
- SecretVault 当前提供 DSRM 与域用户密码验证所需的 PBKDF2-SHA256 verifier。RFC 005 已定义受限 Kerberos AS / TGS 的 AES128 / AES256 keyset 派生；NTLM Hash、NTLM 网络认证及完整 Windows 密码认证仍未实现。
- 事件、错误、PowerShell Transcript 和常规 Lab Export 不得包含明文或可直接复用的认证材料。
- 默认 Lab Export 不包含 Secret；完整导出必须单独提示并获得确认。
- 浏览器 IndexedDB 是本地模拟数据存储，不得宣传为加密保险箱。
- Password Change / Reset 必须执行当前支持的密码策略与权限检查，并产生不含敏感材料的目录事件；当前仅校验长度（8–1024 字符），不是完整 Domain Password Policy。
- Directory Engine 只持有 SecretRef 和 MachineTrustReference，不持有 Kerberos AES keyset。Computer Account keyset 的 Key Vault scope 绑定 Lab、Domain、Computer SID、sAMAccountName、Realm 和 principal kind；其 reference ID 对应当前 DC endpoint MachineTrustReference。机器密码轮换会生成新的 key reference 和 kvno；旧 keyset 保留以支持已签发票据的有效期。原始机器密码和 AES key bytes 不进入 LabRecord、Provider Snapshot、Directory Event 或 Runtime。

### 12.1 Credential Lifecycle v1

| 操作 | 输入与授权 |
|---|---|
| auth.password.set | password、expectedRevision、可选 userObjectId；仅活动 DC 上的首次 Administrator 初始化 |
| auth.password.reset | userObjectId、password、expectedRevision；有效 Host Session、当前 Domain Admins 成员身份和目标的 Reset Password 权限 |
| auth.password.change | oldPassword、password、expectedRevision；有效 Host Session、目标固定为本人、验证原密码以及 Change Password 权限 |

两个密码权限采用微软公开的 [User-Force-Change-Password](https://learn.microsoft.com/en-us/windows/win32/adschema/r-user-force-change-password) 和 [User-Change-Password](https://learn.microsoft.com/en-us/windows/win32/adschema/r-user-change-password) 定义。新建 User 的默认 DACL 包含本人修改密码的限定权限；已有 Lab 的持久化 DACL 不会自动改写。普通用户重置他人密码的通用委派不在当前实现范围内。

凭据写入先校验权限和当前 Revision，再准备新的 verifier，在持久化事务内重新校验并替换 SecretRef；提交成功后撤销该账户的本地 Session，并尽力清理旧 verifier。其他 Runtime 在使用 Session 前比较持久化凭据引用与账户控制版本。Password Reset / Change 不会自行启用禁用的账户，启用/禁用仍通过受授权的 userAccountControl 写入。Revision 冲突、权限拒绝与旧密码错误不得改变目录状态。

当前为单 DC / 本地密码模拟，尚不支持密码历史、复杂度、期限、首次登录必须改密、真实域策略或完整 Kerberos 会话失效语义。

## 13. Directory Command API

### 13.1 Host Authentication Context（第一阶段）

- User 凭据只保存为 Secret Vault 的 PBKDF2-SHA256 SecretRef；SecretRef 位于 Directory Object 的受保护 Host 字段，不进入 LDAP Attribute Bag、Runtime Snapshot 或 Directory Event。
- 凭据操作必须通过 Host Authentication Engine；活动 DC Runtime 与 expected Directory Revision 是必要条件，但不是充分授权。首次内置 Administrator 初始化和认证后管理分开检查。
- Runtime 的 `auth.authenticate` 用于调用机器本地的认证入口；Host 根据 Lab、Machine、Runtime 绑定验证用户凭据。成员机器的远程 LDAP Simple Bind 只能通过 `WS.protocol.ldap.bind` 发起，且必须由 Host 从 Network Engine 交付路径验证目标 DC，不接受 Runtime 指定 DC ID。
- 成功后 Host 在内存中创建短期 Session，绑定 LabId、调用方 MachineId / RuntimeId、选定 DC 的 DomainControllerId / MachineId / RuntimeId、DomainId、Principal ObjectId、Principal SID 和 Host 派生的 Token SID 集合。
- 每次目录读取都重新验证调用方 Runtime 与目标 DC Runtime、AD DS / NTDS 状态、账户凭据引用和账户控制版本。Runtime logout / unmount、成功身份切换、凭据变更、账户控制版本变化或 DC 不可用都会撤销或使 Session 失效；Runtime 只能获得认证结果和非授权性 Session 摘要，不能读取 Token SID 集合或内部凭据引用。
- Security Token 当前展开 User SID、Everyone、Authenticated Users、Interactive、Primary Group 和嵌套 Security-enabled Group；Distribution Group 不进入 Token。
- LDAP Simple Bind 通过 Network Engine 发送 LDAPv3 PDU，并在 Host 使用 PBKDF2-SHA256 SecretRef 验证凭据；这不是 NTLM 或 Kerberos 网络认证。RFC 005 另行实现了受限的 Kerberos AS / TGS 与 PAC 协议子集，但该 LDAP Simple Bind / Host Session 不使用 Kerberos，也不等同于真实 Windows 域登录。完整 NTLM、跨域 Trust、MFA、完整 Domain Password Policy 继承及原生 Windows 交互式登录仍未实现。

### 13.1 请求边界

所有请求使用 RFC 002 runtime.engine.request Envelope：

~~~typescript
interface DirectoryEngineRequest {
  engine: "directory";
  operation: string;
  target?: {
    machineId?: MachineId;
    domainId?: DomainId;
    directoryReplicaId?: DirectoryReplicaId;
  };
  arguments: Record<string, unknown>;
}
~~~

Host 从 Runtime Adapter 身份中取得 caller MachineId。请求体中的 machineId 不能覆盖调用者身份。Runtime 不得指定其他 Machine 作为 caller。

Host Authentication Context 由 Host / Runtime Session 派生：

~~~typescript
interface DirectoryAuthContext {
  labId: string;
  callerMachineId: MachineId;
  runtimeId: string;
  domainControllerId: DomainControllerId;
  domainControllerMachineId: MachineId;
  domainControllerRuntimeId: string;
  domainId: DomainId;
  principalObjectId: DirectoryObjectId;
  principalSid: string;
  tokenSids: string[];
  authenticationType: "password";
  credentialRefId: string;
  accountControlVersion: number;
  sessionId: string;
  issuedAt: number;
  expiresAt: number;
}
~~~

DirectoryAuthContext 不是 Runtime 可提交的参数。tokenSids 和 principalSid 由 Host 的认证流程生成。

### 13.2 Directory Command API

| Operation | 用途 |
|---|---|
| forest.bootstrap | 创建单 Forest / Domain / 首台 DC |
| forest.get | 查询 Forest |
| domain.get | 查询 Domain |
| partition.list | 列出 Naming Context |
| dc.list | 列出 Domain Controller |
| replica.list | 列出 DC 承载的 Replica |
| dc.join.preflight / dc.promote / dc.activate | 预检、配置并激活同一 Domain 中的额外可写 DC |
| replica.sync | 由活动目标 DC Runtime 发起，对一个共享 Naming Context 执行受限的 Host-side 增量同步 |
| dc.dns.register | 在活动 DC 上注册其受管理的 AD-integrated DNS 记录 |
| object.get | 按 ID / GUID / DN / SID 查询对象 |
| object.search | 使用受限结构化过滤器搜索对象 |
| object.create | 创建受 Schema 约束的对象 |
| object.update | 修改允许写入的属性 |
| object.rename | 修改 RDN 并更新后代 DN |
| object.move | 修改 Parent 并更新后代 DN |
| object.delete | 删除 / Tombstone 对象 |
| object.restore | 从 Tombstone 恢复对象（受保留期和引用校验约束） |
| security-descriptor.access-check | 使用 Host Authentication Context 执行 DACL AccessCheck |
| group.member.add | 添加成员 Linked Value |
| group.member.remove | 删除成员 Linked Value |
| group.member.list | 查询直接 / 递归成员 |
| group.primary.set | 修改 User / Computer Primary Group |
| acl.get | 读取 Security Descriptor / Effective ACL |
| acl.set | 修改显式 ACE |
| acl.check | 对当前 Auth Context 执行 Access Check |

后续实现已加入受限的 Hosted Domain Join、额外 DC promotion、DC activation、AD-integrated DNS registration 与手动 `replica.sync`。当前 DRSUAPI 协议骨架包含 Kerberos-Privacy RPC、DsBind / DsUnbind、GetNCChanges Level 10 请求解码与 Level 6 错误响应。DsBind 拒绝 NULL client DSA GUID。非 DC 客户端使用 NTDSAPI_CLIENT_GUID，并发送 28-byte DRS_EXTENSIONS_INT；客户端在自己的 dwFlags 中设置 GETCHGREPLY_V6（请求服务端选择 V6 响应）和 STRONG_ENCRYPTION。服务端必须宣告 GETCHGREQ_V10 与 RESTORE_USN_OPTIMIZATION 才接受 V10 请求，并须宣告 GETCHGREPLY_V6 才能提供该响应；客户端自身的 GETCHGREPLY_V6 标志也不可缺少。其中 RESTORE_USN_OPTIMIZATION 在 MS-DRSR 5.39 中标为 SHOULD 置位且 MUST 忽略的兼容位，但 MS-DRSR 4.1.3.2 仍将其列为 V10 请求支持条件。请求解码器支持受限的 pPartialAttrSet 与 PrefixTableDest，按 OID 将 ATTRTYP 映射回目录 Schema；pUpToDateVecDest 与 pPartialAttrSetEx1 仍拒绝。NULL PAS 表示请求全部属性，必须同时通过 DS-Replication-Get-Changes-All 检查；非 NULL PAS 仅允许 Schema Catalog 中已实现的 string / integer 属性 OID，且只需 DS-Replication-Get-Changes，未知 OID fail closed。服务端拒绝 NULL 目标 DSA GUID，并校验源 Invocation ID 与不超过源 high-watermark 的 USN_VECTOR；不要求目标 GUID 必须对应另一台活动 DC，因为 DRSUAPI 也服务于使用 NTDSAPI_CLIENT_GUID 的非 DC 复制客户端。DS-Replication-Get-Changes-In-Filtered-Set、EXOP_REPL_SECRETS 等特殊操作尚未实现；非零 replicaFlags / extendedOp / fsmoInfo / moreFlags 一律 NotSupported，避免绕过机密数据权限检查。服务端宣告 GETCHGREQ_V10、GETCHGREPLY_V6 与 RESTORE_USN_OPTIMIZATION，并只在客户端也协商 GETCHGREPLY_V6 与 STRONG_ENCRYPTION 时处理请求。成功响应限于非 NULL PAS 中已存在对象的 string / integer 属性增量，以及 `member` 的 Linked Value 增量；每次最多返回请求上限（服务端硬上限 100）个 REPLENTINFLIST 对象，同时可返回多个 `DsReplicaLinkedAttribute`。同一 first local USN 的对象更新必须放在同一响应中；若该组超过请求对象上限则 fail closed，不拆分并推进游标。链接值使用目标对象的 DSNAME3 blob、源对象 DSNAME、ATTID、ACTIVE / tombstone 标志、originating-add-time 与属性复制元数据，并与普通属性共用 USN_VECTOR 分页。对象新增 / 删除继续 fail closed：新增对象需要 objectClass、instanceType、父 GUID、完整属性复制元数据和 Security Descriptor 投影；删除对象需要真正的 AD tombstone 投影（isDeleted、Deleted Objects 容器、delete-mangled RDN、lastKnownParent、保留属性与链接清理），不能把 DirectoryObjectRecord.lifecycle='deleted' 直接当作 tombstone。参考 [MS-DRSR AddObjToResponse](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/55f1585c-46c1-4047-8cb0-040335f7264f) 与 [MS-ADTS Tombstone Requirements](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/89e942fa-e1f4-4c2e-ac3a-fd1b770a9799)。仅支持 group.member；`memberOf` 是反向链接，不单独发送，内部 `gpo-link` 不映射为 DRS linked attribute。MS-DRSR 将 V6 响应中的该字段称为 cNumBytes；Samba 的 DRSUAPI IDL 则将同一 wire slot 建模为 ndr_size(DsGetNCChangesCtr6) + 55（包括空响应），WinLab 暂按该兼容行为编码，并用固定长度回归测试锁定。不能仅因 pObjects 为空就将其置零。参考 [Samba drsuapi.idl](https://github.com/samba-team/samba/blob/master/librpc/idl/drsuapi.idl)。USN_VECTOR 的三个 64-bit 字段按 MS-DRSR 定义为 usnHighObjUpdate、usnReserved、usnHighPropUpdate。DSNAME 末尾的 UTF-16 conformant array 在 NDR32 中先序列化 maximum count，再序列化 structLen、SID 长度、GUID、SID 与 DN；请求编解码测试固定检查该线级偏移，不能只依赖同一实现的往返测试。参考 [Impacket drsuapi.py](https://github.com/fortra/impacket/blob/master/impacket/dcerpc/v5/drsuapi.py) 的 DSNAME NDR 结构。`dc.demote`、Trust、FSMO Transfer、自动复制拓扑 / 调度和完整 GPO Client Processing 仍未实现；未实现操作必须返回 NotSupported。

### 13.3 Search Filter

Directory Engine 不接受任意 JavaScript、对象路径、Cypher 或无界 LDAP Filter 字符串。

第一阶段使用受限 Filter AST：

~~~typescript
type DirectoryFilter =
  | { op: "and" | "or"; filters: DirectoryFilter[] }
  | { op: "not"; filter: DirectoryFilter }
  | { op: "eq"; attribute: string; value: DirectoryAttributeValue }
  | { op: "present"; attribute: string }
  | { op: "prefix"; attribute: string; value: string }
  | { op: "substring"; attribute: string; initial?: string; any: string[]; final?: string };
~~~

限制：

- 最大深度 8。
- 最大条件数 64。
- 默认分页，最大 Page Size 500。
- 属性名必须存在于 Schema Catalog、Linked Attribute Schema 或明确允许的扩展属性。
- Filter 必须经过类型校验；不得把字符串直接拼接到查询表达式。
- Authenticated Search 在计算过滤表达式前，必须逐个验证所有 Filter Leaf 的 Read Property 权限；NOT / OR 不得绕过属性读取授权。
- member / memberOf 是 Linked Value 派生属性，不进入普通对象属性写入入口。Search 只投影直接 Linked Value；memberOf 不包含 Primary Group，也不把嵌套组展开成直接关系。
- 读取 Linked Attribute 时必须同时检查该属性的 Read Property 权限及关联对象的可见性。无法完整投影的关联 DN 不得泄露。
- LDAP Adapter 将受支持的 LDAP Filter 子集转换为该 AST；未支持的匹配规则和过滤器必须明确拒绝。

### 13.4 事务与并发

- 每个写操作必须有 commandId、correlationId 和 expectedRevision。
- Directory Engine 在一个 Lab Repository Mutation 中完成对象、Linked Value、Security Descriptor、USN、事件和 Revision 更新。
- DN 冲突、SAM / UPN / SID / GUID 冲突必须在提交前检测。
- Move / Rename 必须原子更新子树 DN、父子关系和索引。
- Group Membership 更新必须同时验证范围、循环和引用。
- Persistence 失败不得返回成功。
- 并发 Revision 不匹配返回 DIRECTORY_REVISION_CONFLICT。

## 14. 事件与错误

Directory Event 至少包含：

~~~typescript
interface DirectoryEvent {
  id: string;
  labId: string;
  partitionId?: DirectoryPartitionId;
  replicaId?: DirectoryReplicaId;
  domainControllerId?: DomainControllerId;
  actorSid?: string;
  correlationId: string;
  sequence: number;
  simulatedAt: number;
  recordedAt: number;
  type: string;
  payload: Record<string, unknown>;
}
~~~

事件 Payload 只能包含必要的对象 ID、属性名、操作类型和结果摘要。禁止包含密码、Secret 内容、NT Hash、Kerberos Key 或完整认证 Token。

错误码至少包括：

- DIRECTORY_NOT_FOUND
- DIRECTORY_INVALID_DN
- DIRECTORY_SCHEMA_VIOLATION
- DIRECTORY_OBJECT_EXISTS
- DIRECTORY_SAM_EXISTS
- DIRECTORY_UPN_EXISTS
- DIRECTORY_SID_EXISTS
- DIRECTORY_ACCESS_DENIED
- DIRECTORY_AUTHENTICATION_REQUIRED
- DIRECTORY_REPLICA_UNAVAILABLE
- DIRECTORY_PARTITION_NOT_FOUND
- DIRECTORY_GROUP_SCOPE_VIOLATION
- DIRECTORY_GROUP_CYCLE
- DIRECTORY_OBJECT_PROTECTED
- DIRECTORY_REVISION_CONFLICT
- DIRECTORY_NOT_SUPPORTED
- DIRECTORY_PERSISTENCE_FAILED

失败操作不得产生部分对象写入；若失败本身需要审计，应写入不含 Secret 的失败事件。

## 15. Schema Migration 与 Legacy 兼容

当前 Host Lab Package 使用 schemaVersion = 3，RFC 004 实现后升级为 v4。

v3 → v4 Migration：

1. 保留 Blueprint、Machine Runtime、Network、Protocol Service 和 Provider Snapshot 原样。
2. 初始化空 Forest / Domain / Partition / DC / Replica / SYSVOL Registry。
3. 初始化 directoryRevision = 0、空 Directory Event List 和 Event Sequence。
4. 通过完整 Zod Schema 和引用校验后原子提交。
5. 迁移失败时保留 v3 原记录，不允许部分覆盖。
6. IndexedDB 如新增 Secret Store Object Store，数据库版本同步升级；仅修改 LabRecord Schema 时不应无理由增加 IndexedDB Object Store。

Legacy AD 处理：

- 不自动把任一 Machine Provider Snapshot 的 WS.state.ad 当作 Lab Directory。
- 旧模型可能包含明文密码、单机对象 ID、GPO 状态和本地文件路径；必须经过显式迁移器。
- 显式迁移必须选择权威 DC、转换对象 ID / SID / DN / SecretRef、重建 Replica、验证 GPO / SYSVOL 和引用完整性，并输出迁移报告。
- 迁移成功后必须清除 Provider Snapshot 中共享目录的可写副本，或将 Machine 保持在明确的兼容模式；不能两边同时可写。
- Standalone 模式不受影响，原有 WS.ad / WS.gpo 回归测试必须通过。

## 16. 安全与隔离

- Host 是 Directory Engine 的唯一执行入口。
- Runtime MessagePort 的身份必须与 Runtime Adapter 已绑定的 LabId / MachineId / RuntimeId 一致。
- Caller Machine、Principal SID、Token SID 和 Domain Controller 不能由 Runtime 请求参数伪造。
- Directory Engine 不允许 Runtime 读取任意 Replica Map 或 Secret Store。
- 远程对象查询必须通过 Directory Engine 的授权 API；不能直接跨 Machine 读取 Provider Snapshot。
- 对象属性写入必须通过 Schema 和 ACL 检查。
- 管理员权限必须由实际 SID / Group Membership / ACL 计算得出，不允许只判断 isAdmin。
- 未实现的 LDAP / Kerberos / Trust / Replication 能力必须显式拒绝。

## 17. 测试与验收

### 17.1 Schema / Migration

- v3 Lab 能迁移到 v4，旧 Network / DNS / Provider Snapshot 数据不变。
- Directory Object、Partition、Replica、Security Descriptor 和 Linked Value 均通过 Schema 校验。
- 所有资源引用必须指向同一 Lab 的存在对象。
- DN、GUID、SID、SAM 和 UPN 唯一性规则有正反测试。
- Migration 中断不得损坏原始 Lab。

### 17.2 Forest Bootstrap

- 在支持 AD DS 的 Server Machine 上创建单 Forest / Domain / 首台 DC。
- 生成 Schema、Configuration、Domain Partition 及其独立 Replica。
- 生成默认容器、默认 User / Group、DC Computer Object、Server Object 和 nTDSDSA Object。
- 生成默认 GPC / GPT。
- 重复 Bootstrap 不产生重复 Forest 或对象。
- Machine 停机、AD DS Role 缺失、无效 DNS Name 或无效 SecretRef 时失败且不留下半成品。

### 17.3 Directory Object

- 按 DirectoryObjectId、GUID、DN、SID、SAM 和 UPN 查询。
- 创建、修改、重命名、移动、删除和恢复对象。
- Rename / Move 后整棵子树 DN 正确更新。
- 同级 RDN、SAM、UPN、SID、GUID 冲突被拒绝。
- 不允许跨 Partition 任意移动；不支持的操作明确返回 NotSupported。

### 17.4 Group / ACL

- Global / Universal / DomainLocal 的单域范围规则。
- 嵌套组展开、Primary Group、循环检测和 memberOf 派生。
- Explicit Allow / Deny、对象类型 ACE、继承、DACL Protected。
- ACL 不匹配时写操作返回 DIRECTORY_NOT_AUTHORIZED；被拒绝的事务不得改变对象、Replica、Revision 或目录事件。
- 覆盖 Domain Users、Domain Admins、自定义安全组与非成员身份，以及按 Class / Attribute GUID 限定的写入和拒绝行为。
- 混合属性更新必须全量授权，不允许部分提交；Move 必须通过源与目标检查。
- Runtime 不得提交伪造 Principal Token。

### 17.5 GPO / SYSVOL

- GPC 和 GPT 分别持久化。
- GPO Link 从目标对象属性派生。
- Link 顺序、Enforced、Disabled 和 Block Inheritance 正确。
- GPT.INI 与 GPC Version Number 保持一致。
- SYSVOL 不复制到 Directory Object Attribute Bag。

### 17.6 Hosted / Standalone

- 两台 Hosted Machine 看到同一个 Host Directory Engine 目录，而不是两份本地 WS.state.ad。
- 任一 Runtime 不能读取另一台 Machine 的 Provider Snapshot。
- Host Reload 后 Forest、Partition、Replica、Object、ACL 和 GPO 状态恢复。
- Hosted AD Cmdlet 不回退到 Standalone WS.ad。
- Standalone 的 ADUC、ADAC、PowerShell、GPO 和 Lab Tests 保持通过。

## 18. 实施顺序

### Phase 0 — RFC / Type Contract
- 接受 RFC 004。
- 定义 Directory Types、Schema Catalog、Zod Schema 和错误契约。
- 明确 RFC 001 v0.4 的投影字段和权威来源。

### Phase 1 — Persistence / Single DC Bootstrap
- LabRecord v4 Migration。
- Runtime Machine Capability Snapshot 消息与 Host 持久化。
- Directory Repository helpers。
- Forest / Domain / Partition / DC / Replica。
- 单 DC Forest Bootstrap 和默认目录对象。

### Phase 2 — Directory Object Engine
- DN Parser / Identity Resolver。
- Object CRUD / Search / Rename / Move / Tombstone。
- Schema Validation / Uniqueness / Reference Validation。
- Linked Value 和 Group Membership。

### Phase 3 — Security
- Security Descriptor / ACE。
- ACL Inheritance。
- Host-derived Auth Context。
- Access Check 和审计事件。

### Phase 4 — GPO / SYSVOL / Projection
- GPC / GPT / GPO Link。
- FSMO / Trust / Site 查询投影。
- 与现有 GPO 模型的显式迁移策略。

### Phase 5 — Runtime / UI Integration
- Runtime Adapter 的 directory Engine Dispatch。
- Hosted PowerShell AD Cmdlets。
- ADUC / ADAC 使用统一 Directory Command API。
- Standalone 回归。

### Phase 6 — Remaining Protocol Integration
- RFC 005 LDAP Bind / Search 与 Kerberos Service Adapter。
- 原生 Windows LogonUI / LSASS Logon Session、SAMR 和其他原生 AD 认证路径。
- \`replica.sync\` 仍是 Host-owned 的手动 Naming Context 增量同步，不等同于 MS-DRSR 数据复制，也不实现复制拓扑 / 自动调度。独立 DRSUAPI endpoint 已具备 Kerberos-Privacy RPC、DsBind / DsUnbind、V10 请求 / V6 响应能力协商，以及受限 PAS 下的既有对象属性、\`nTSecurityDescriptor\`、五种当前 Schema 对象类的新建对象记录、经典 Tombstone 状态更新和 \`group.member\` Linked Value 增量响应。新建对象记录携带 objectClass 的 ATTRTYP 值、instanceType、name / RDN、DSNAME 中的 objectGUID / objectSid、父对象 GUID、nTSecurityDescriptor 及对应属性复制元数据；结构元数据与创建 USN 不一致时拒绝响应，避免将后续 Rename / Move 错当成首次创建。Tombstone 响应携带 delete-mangled DN、Deleted Objects 父 GUID（若命中 FLAG_DISALLOW_MOVE_ON_DELETE 则为原父对象 GUID）、\`isDeleted\`、\`lastKnownParent\` DSNAME、保留属性及其复制元数据，并在对象状态更新时推进对象高水位线。链接值分别编码源对象 DSNAME 与目标对象 DSNAME3 blob，保留 ATTID、ACTIVE / tombstone、originating-add-time 和属性复制元数据，并与普通属性共用 USN_VECTOR 分页。Linked Attribute 列表按 MS-DRSR CompareLinks 规则排序（源 GUID、ATTID、非活动链接优先、目标 GUID）；同一 local USN 上来自不同源对象的链接会合并到同一响应；同页可同时携带一个普通对象属性更新与多条链接更新，避免推进 USN_VECTOR 时丢失链接。由于当前拒绝 DRS_GET_NC_SIZE，V6 响应的 nc_linked_attributes_count 保持为零。仅支持 member；不发送反向 memberOf，也不把内部 gpo-link 伪装成 DRS linked attribute。Rename / Move 等对象结构修改、Recycle Bin Deleted Object / Recycled Object 转换、Tombstone lifetime 物理回收、LDAP Show-Deleted 控制、完整属性集、机密属性、Up-to-date Vector、PASEx、特殊扩展操作、多主冲突解决及自动复制拓扑仍未实现。NRPC Secure Channel 也不等于 DRS RPC 认证。

DirectoryEngine 的删除路径按 Recycle Bin 未启用时的经典 Tombstone 处理：每个 Naming Context 创建专属 \`CN=Deleted Objects\` 特殊容器；删除对象被移动至该容器，RDN 使用 delete-mangled \`\\0ADEL:<objectGUID>\` 格式，设置 \`isDeleted=TRUE\` 和 \`lastKnownParent\`，保留 MS-ADTS Transformation into a Tombstone 列表指定的属性（包括存在时的 `isRecycled`、`msDS-LastKnownRDN`）及带有 \`fPRESERVEONDELETE\` 的属性；\`objectCategory\` 与 \`sAMAccountType\` 始终移除。所有 incoming / outgoing linked attribute values 直接清理，不产生独立的 originating link tombstone。对象设置 \`FLAG_DISALLOW_MOVE_ON_DELETE\` 时保留在原父对象下，但仍执行 Tombstone 属性和 RDN 转换；\`FLAG_DISALLOW_DELETE\` 对象受保护。普通 LDAP Search 和对象读取隐藏 Tombstone 与 Deleted Objects 容器。普通对象删除与 GPO 删除共用同一 Tombstone 转换。当前不模拟 Recycle Bin 的 Deleted Object / Recycled Object 转换；\`object.restore\` 返回 \`DIRECTORY_RECYCLE_BIN_DISABLED\`。Tombstone lifetime 的物理回收和 LDAP_SERVER_SHOW_DELETED 控制仍未实现。

参考规范：[MS-ADTS §3.1.1.5.5.6.1 Transformation into a Tombstone](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/17eabe88-5dad-4b56-831f-e2e07004ad22)、[MS-ADTS §3.1.1.5.5.1.1 Tombstone Requirements](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/89e942fa-e1f4-4c2e-ac3a-fd1b770a9799)、[MS-DRSR §5.16.3.10 Object(DS-DN)](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/20a20e57-cce2-4f33-84fe-9c41cfec394b)、[System-Flags attribute](https://learn.microsoft.com/en-us/windows/win32/adschema/a-systemflags)。

对象属性值编码参考：[MS-DRSR §5.16.3 Converting Between Abstract and Concrete Value Representations](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/0d7070d2-f716-4710-9f92-812dc4cd8a53)、[MS-DRSR §4.1.10.5.8 AddObjToResponse](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/55f1585c-46c1-4047-8cb0-040335f7264f)、[MS-ADA3 objectClass](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada3/03113baf-428a-45c5-a3e4-2002e6454b17)、[MS-ADA1 instanceType](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada1/7f9903b0-af48-4bca-98f2-dfb1cfab4d13)。

参考规范：[MS-DTYP §2.4.6 SECURITY_DESCRIPTOR](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/7d4dac05-9cef-4563-a058-f108abecce1d)、[MS-ADLS §2.257 nTSecurityDescriptor](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adls/09aea023-3917-43f7-ba84-d0a574d2c649)。

## 19. 验收边界

完成 Phase 1–3 后，可以宣称：

- Host 拥有可持久化的单 Forest / 单 Domain / 单 DC Directory Engine。
- Directory Object、Group Membership 和基础 ACL 有统一权威模型。
- 多台 Runtime 可以通过 Host 访问同一个目录服务边界。
- 状态可保存、重载、校验和迁移。

当前可以宣称：

- 单 Forest / 单 Domain / 单 DC 的 Host-managed Domain Join 生命周期已覆盖 Computer 创建、授权启用、NRPC Secure Channel 验证和机器密码轮换。
- Hosted Runtime 的 `WS.directory.joinDomain()` 已通过 Workgroup → joined 的端到端测试。
- RFC 005 提供单域 / 单 DC 的受限 Kerberos AS / TGS 交换、PAC 身份与签名验证，以及已加入域的 Computer Account Service Ticket；这不是完整 AD Kerberos，也未通过原生 Windows KDC 互操作验收。

仍不得宣称：

- 原生 Windows OS 域成员状态或完整 Windows Domain Join / Add-Computer 行为。
- 完整 LDAP / Kerberos。
- 完整多 DC 收敛与多主冲突一致性，尤其是并发删除 / 重建、事务级多属性冲突、跨站点拓扑与自动调度。
- 跨 Forest Trust 认证。
- 完整 GPO Client Processing。
- Windows 11 Workstation 域成员支持。

## 20. 开放问题

以下问题需要在进入对应实现阶段前通过测试和源码审查确认：

1. Zod v4 Schema 中如何表达大整数 / LargeInteger 与 Windows FILETIME，避免 JavaScript Number 精度损失。
2. Directory Object Tombstone、Recycle Bin 和物理回收的保留期与引用处理。
3. ACL 的 Generic Rights 映射表、Property Set GUID 和 Extended Right GUID 的版本化来源。
4. LDAP Attribute Matching Rule、排序规则和 Unicode Normalization 的支持范围。
5. 单 DC 初始默认 ACL、Builtin SID 和 Default GPO 的权威 Fixture 来源。
6. GPO GPT 内容与 Virtual File System 的引用 / 快照 / 导出策略。
7. 从旧 WS.state.ad 导入时，如何安全处理明文密码并避免把旧 Machine-local 数据误认为 Forest-wide 数据。

任何开放问题不得通过在多个模块中复制状态来绕过。


## Runtime Integration v1 — Hosted Directory Client

Hosted Runtime 的 `WS.directory` 只通过受绑定的 MessagePort 访问 Host。它不读取或写入 `WS.state.ad`，也不把 Host 对象加入 Provider Snapshot。Standalone 保留原有 `WS.ad` 模型。

Directory Engine 成功响应保留 `directoryRevision`。Runtime transport 通过可选 includeEnvelope 返回完整响应，既有 Network / DNS 客户端默认仍只接收 result。分页查询要求所有页 Revision 一致；写操作必须由调用者显式提供读到的 Revision，冲突不自动重试。凭据和身份操作之间的本地 epoch 防止正在执行的查询混合不同身份的数据。

当前接入范围：

- Hosted ADUC 使用 Host Directory 的只读结果投影，提供域账户登录、退出、刷新和可读属性查看。该投影仅存在于当前窗口，不是另一份目录数据库。
- Hosted PowerShell 支持 Get-ADUser、Get-ADGroup、Get-ADComputer、Get-ADOrganizationalUnit、Get-ADObject、Get-ADGroupMember、Get-ADPrincipalGroupMembership、Get-ADDomain。查询使用当前 Host 身份，支持有限的 Identity、Filter、LDAPFilter、SearchBase / SearchScope；不支持的过滤规则或 Server / Credential 参数明确报错。
- Directory Client 已封装对象 CRUD、成员关系和密码操作；常用 PowerShell 写命令已接入，ADUC 常用单对象写入对话框已迁移。未迁移的 Hosted ActiveDirectory 命令明确拒绝执行，不回退到本地目录。
- Hosted Domain Join 暴露 `joinPreflight`、`prepareJoin`、`enableJoinAccount`、`joinDomain` 和 `joinStatus`。Join 由 Host 验证 Domain Admin 凭据与目录权限、启用 Computer 账户，并通过 NRPC Secure RPC 完成机器信任验证；Runtime 只接收公开 Membership 状态，不接触机器密码或 MachineTrustReference。
- Browser Integration Test 通过实际 AD DS 提升模型建立目录环境，验证 Host 预检查无副作用、正常重启后保留 Forest、ADUC 和 PowerShell 可见同一 Host 对象、Revision 冲突及退出后的结果清除。
- **尚未完成**：完整 ADUC 属性页及 Security / Advanced Security Settings、完整 PowerShell 写命令参数与批量操作、ADAC / GPO 等其他 Legacy 消费者迁移。不要将本阶段解释为 Hosted AD 全部工具已完成迁移。


### Hosted AD DS Promotion v1

配置向导与 `Install-ADDSForest` 共用 `WS.ad.installForest`；Hosted 分支返回异步结果，Standalone 保持原同步模型。 `Test-ADDSForestInstallation` 与向导的 Prerequisites Check 使用同一只读 Host `forest.preflight`。预检查不创建 Forest、不分配 GUID/SID、不存储 DSRM verifier；检查当前 Machine、Runtime、AD DS 角色、静态地址及允许的 Functional Level。Runtime 必须等待 `runtime.machine-facts.persisted` 确认当前 Machine Capability Revision 后才执行 Host 前置检查和激活。

实际提升顺序为 Host Forest Bootstrap → Machine-local role/service configuration → 持久化 pending 机器配置 → Machine Facts 确认 → Host DC Activation → 一次性初始化域 Administrator → 持久化 complete 标记与重启要求。首个域 Administrator 延用既有模拟器的本地初始 Administrator 密码，Host 仅保存 SecretVault verifier；此阶段没有重构原本机 OOBE 密码存储或 Windows 交互登录。DSRM 密码不进入 Provider Snapshot。域记录、SID/GUID、默认对象及 SYSVOL Replica 由 Host 维护；Runtime 仅存储角色、服务及 Host 引用，不创建本地 `WS.state.ad`。

同一 DC 的中断提升可通过匹配域名、NetBIOS 和 Functional Level 的 Host preflight 恢复，保留原 DSRM verifier，不能以重试为由替换已有管理员凭据。已完成的提升不能再次 bootstrap。不同 Forest、其他 DC 或不匹配的保存引用拒绝继续。恢复是有限的前向恢复，不是跨 Host 与 Runtime 的原子事务。

当前限制：单 Forest、单 Domain、首个 DC，Forest/Domain 使用同一 WindowsServer2016 或 WindowsServer2025 Functional Level；不支持自定义数据库和 SYSVOL 路径、现有 Standalone 目录自动迁移或降级。DNS 选项安装并同步 DNS Server 角色/服务，但尚未将 AD-integrated zones 和 DC locator 记录接入 Host DNS Engine；不生成第二份本地 DNS 目录。域成员机现已通过 RFC 005 的 Kerberos AS 与 Host Directory Authentication Context 完成在线认证，并由 Runtime 投影交互式登录、User Rights Assignment 和 UAC Token；这仍不是原生 Windows LogonUI / LSASS / LSA 登录会话实现。


### Hosted PowerShell Directory Writes v1

支持 New-ADUser / Group / Computer / OrganizationalUnit，Set-ADUser / Group / OrganizationalUnit / Object，Remove-ADUser / Group / Computer / OrganizationalUnit / Object（仅叶对象），Move-ADObject、Rename-ADObject、Enable/Disable-ADAccount，Add/Remove-ADGroupMember、Add-ADPrincipalGroupMembership（单成员），Set-ADAccountPassword（Reset / 本人 Change）。

所有写命令首先捕获 Host session 的本地 identity epoch，读取 Domain 和目标对象，要求这些读操作的 Directory Revision 完全一致，再执行 ShouldProcess 确认。确认完成后检查 identity epoch，Host 写入仍使用原始 Revision，不以刷新后的版本重放冲突写入。所有 Schema、ACL、密码权限与持久化判断仍由 Host 执行。成功后共享 Directory Client 通知已打开的 ADUC 刷新。客户端不生成 SID、GUID、Group membership 或本地目录记录。

- New-ADUser 创建禁用账户；初始密码设置和启用必须通过独立的 Set-ADAccountPassword -Reset 与 Enable-ADAccount 完成。当前没有跨凭据与对象存储的原子创建操作，因此拒绝 New-ADUser -AccountPassword 或 -Enabled true。
- 仅支持现有 Catalog 中对应对象类的属性及有限 Replace/Clear。未支持的参数、groupType 修改、递归删除、意外删除保护标记和多成员单命令写入在修改前明确拒绝；不以多个独立写入伪装成事务。
- Password Change 仅允许当前签入 User，密码 Reset 仍使用既有受限管理员规则；改密后需要重新认证。密码不会进入目录响应或命令生成的诊断文本。
- WhatIf 不执行写入；Confirm 可在标准 PowerShell 确认流程中控制。若写入后对象不可读取，PassThru 不返回未授权属性。旧 Standalone 命令仍调用原本地模型。

端到端测试覆盖创建、修改、移动、重命名、删除、单成员增删、域用户密码设置和启停、WhatIf、拒绝不支持的参数与批量操作、普通用户 ACL 拒绝，以及已打开 ADUC 的共享状态刷新。尚未覆盖所有 Cmdlet 组合、完整 Windows PowerShell 行为及 ADUC 的交互写入。


### Hosted ADUC Management v1

Hosted ADUC 复用现有 `WS.mmc.create`、目录树、结果列表和 Win32 表单组件，不引入新的管理应用。授权视图由 Host domain.get 和完整分页 object.search 构成，所有页和域记录必须匹配同一 Directory Revision；视图只在窗口内保留，不写入 Provider Snapshot 或 `WS.state.ad`。目录树只使用当前身份可见的容器与父子关系；选中容器后右侧列出其直接子对象。手动 Refresh / F5 与 Directory Client 的修改通知都重新查询 Host。

- 支持通过 New 菜单及 MMC 工具栏创建 User、Group、OU、Computer；User 默认禁用，密码重置、启用为独立操作。
- 属性对话框显示 Host 返回的身份信息与可读属性；目前仅对支持的对象类编辑 Description，以及 User / Computer 的 Display Name，不发送未修改属性。
- 支持单对象 Rename、Move、Delete、Enable / Disable、Password Reset，以及 Members / Member Of 的直接成员关系查询及单成员增删。所有权限、对象约束与密码规则仍由 Host 检查。
- 打开写对话框时捕获身份 epoch 和 Directory Revision；提交不替换为新版本。发生身份变化时清除旧视图并关闭旧身份对话框；刷新失败或未认证时清除授权视图。
- 保留 Standalone 的现有 ADUC 与本地模型。尚不支持完整 Windows ADUC 属性页、批量操作、递归删除、意外删除保护、Security / Advanced Security Settings 和完整 MMC Advanced Features；当前仅迁移窗口级菜单及对话框，其他旧应用调用入口仍待处理。

浏览器测试覆盖真实 MMC 树导航、通过 GUI 创建 OU 和禁用用户、编辑属性、PowerShell 反查同一对象，以及退出登录清除目录树、属性对话框和结果。其他 GUI 写操作仍需更完整的交互测试。


### Hosted ADUC Security v1

ADUC 的对象属性对话框、Action 菜单和 MMC 工具栏可打开 Security / Advanced Security Settings。界面通过 Directory Client 的 security-descriptor.effective.get 查询原始显式 DACL 与继承投影，按原始顺序显示 ACE index、类型、SID、Access Mask、Object Type GUID、Inherited Object Type GUID 和继承标记。Owner 可查看并由当前身份取得；Primary Group 当前仅展示。

高级设置支持单条显式 DACL ACE 的添加（明确指定插入索引）和删除，以及 DACL_PROTECTED 的启用/关闭。禁用继承仅移除继承投影，不将继承 ACE 转为显式 ACE。所有操作都使用打开时的 Directory Revision、Host 认证上下文和已有 WRITE_DAC 检查；继承条目不可直接编辑。SACL 若有读取权限则只读展示，不模拟完整的 Audit Success/Failure 策略。SACL 控制标记权限检查基于实际标记变化：普通 Owner 可以在保持 SACL 标记不变的前提下修改 DACL_PROTECTED，但无 SeSecurityPrivilege 不能新增或移除 SACL 控制标记。

Effective Access 仅检查当前 Host 身份及其 Token，对指定 Mask 和可选 Object Type GUID 返回 Granted / Remaining Mask、匹配 ACE 索引及原因。不接受客户端提供 Token SID 或任意用户上下文；其他身份需通过正常域认证切换。尚未实现任意 Owner 分配、任意用户 Effective Access 推演、完整 Windows 高级属性页及批量 ACL 编辑。

浏览器验收通过真实 Windows 模拟桌面交互登录进入 MMC，操作 Security/Advanced 对话框、AccessCheck、单条 ACE 添加删除、继承开关，并以 Host 读取核对结果。单元测试验证普通 Owner 的 DACL_PROTECTED 修改与 SACL 标记变化拒绝行为。


### Owner Take / Delegation v1

`security-descriptor.owner.take` 只接受 objectId 和 expectedRevision，由 Host 的有效认证上下文决定新的 Owner SID。该操作要求目标对象的 WRITE_OWNER，而非 WRITE_DAC。禁止提供任意目标 Owner SID，未认证调用也不得执行。不模拟 owner-enabled group token attributes、SeRestorePrivilege、SeTakeOwnershipPrivilege 或任意所有权转让。参考微软 [MS-ADTS Access Rights](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/990fb975-ab31-4bc1-8b75-5da132cd4584) 与 [OWNER field processing restrictions](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/e42f988c-72a0-4f8d-a705-7235eac175d9)。

Owner 变更仅更新 SecurityDescriptor.ownerSid，保留 Group、DACL、SACL 和控制标志，并复用已有 Security Descriptor mutation 的 Revision、USN 和目录事件事务。Owner 不变时不产生新的 Revision。Advanced Security Settings 提供 Take ownership 确认入口，不提供任意用户 SID 的所有权选择器。

测试验证普通域用户在没有授权时无法取得 Owner、伪造新 Owner 参数被拒绝、仅有 WRITE_OWNER 时不可直接编辑 DACL、成功取得 Owner 后可行使当前 AccessCheck 支持的隐式 Owner 权限；通过限定属性 ACE 委派 Description 写入，同时拒绝修改独立的对照对象。测试使用普通训练组，不修改内置特权账户或系统对象。完整 Windows Owner / Privilege 与审计模型仍待开发。


### Hosted integration boundary / RFC 004 acceptance scope

Hosted Provider Snapshot schema 和 Runtime 均拒绝任何非 null 的 `data.ad`，允许未设置该字段或 null。已有包含 Standalone AD 的快照保留原数据并拒绝加载，不执行自动迁移、静默删除或覆盖。此边界不禁止 Host 合法的 Machine-only Snapshot restore；共享 Directory state 不由 Runtime snapshot 复原。旧 `WS.ad` 与域 GPO 模型不得在 Hosted 下读取本地目录副本。

Standalone Lab Guide 的开始练习、步骤回退、机器内的导入与整个 Lab 重置在 Hosted 下拒绝执行；相关功能应由 Host 提供完整的跨引擎事务。Local Group Policy Editor 与 Standalone 保留；GPMC、域 GPO 编辑器、GroupPolicy cmdlets，以及 Hosted DC 上依赖旧 AD 的 whoami、net user/group/localgroup/accounts、gpupdate/gpresult 和 dcdiag/dcgpofix 明确提示未实现。Hosted /domain 参数和未迁移的 Win32_UserAccount 域或远程查询不回退为本地结果。这里的拒绝不是完整命令迁移，也不表示真实域诊断、域交互登录或域 GPO 功能已实现。

验收要求：完整 Host 单元测试、Runtime transport 与 client 测试、Standalone 浏览器回归、Hosted ADUC / PowerShell / ACL 交互测试，以及对遗留入口无目录写入、无伪成功的测试。后续工作仍包含 DRSUAPI / RPC 线级协议、多 DC 并发收敛与拓扑调度、SYSVOL DFSR / FRS、GPO 深化、完整 Schema / Privilege / Extended Rights、原生 Windows LogonUI / LSASS / LSA 互操作和 Host 实验管理；不得将 RFC 004 的阶段性验收解释为真实 Windows AD 的全部语义完成。


### Directory-backed DNS registration v1

首台根域 DC 的 DNS 注册由 `dc.dns.register` 完成。该操作只接受 DC ID 与 expectedRevision，校验本机 Runtime、NTDS / Netlogon / Kdc / DNS 服务状态、DNS Server role、活动静态 IPv4 及 Host DNS binding，不接收客户端指定的记录或地址。它建立 DomainDnsZones 与 ForestDnsZones Application Naming Context、各自 Replica、MicrosoftDNS 容器和 dnsZone 对象；类型化 DNS 记录保存在对应 Replica 的 dnsZones map（key 为 dnsZone object ID），不复制到 DNS Service Instance 或 Provider Snapshot。此表示不是原生 LDAP dnsNode/dnsRecord 二进制编码，也不等价于已实现 DRS Replication。

域区与 _msdcs 林区由 Host 原子创建；已存在同名 file-backed zone 或不匹配的 NC 则拒绝注册，不自动转换。重复注册相同记录不产生新 Revision；明确重新注册可更新受管理的记录集，当前不自动处理地址或 DC 名称变化。首次 Hosted promotion 的 Install DNS 选项在 DC 激活后执行注册，再通过 Network Engine 设置本机首个合格 DNS NIC 的服务器地址，随后初始化 Administrator；不安装 DNS 时保留原来三分区路径。已有完成的域可通过系统注册入口补齐 DNS（当前无专用 GUI）。DNS 区由 Directory 事务持久化，USN / Directory Revision 与事件同步更新。

参考微软 [MS-ADTS §6.3.2.3 SRV Records](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/c1987d42-1847-4cc9-acf7-aab2136d6952) 与 [DC locator DNS records](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/problems-with-dc-ad-integrated-dns-zones)。本阶段支持活动 DC 注册其受管理的 DNS 记录并通过 Host DNS 查询；这不是原生 LDAP dnsNode / dnsRecord 编码，也不表示 CLDAP ping、LDAP bind、Kerberos KDC 或其他协议因此自动具备。

### Domain Join v0.1 — Machine Account Preparation（历史阶段）

The first implementation slice of section 11 is not a complete join. DNS Locator and CLDAP select a writable DC advertising LDAP, DS and KDC. Preparation repeats discovery and revalidates the Domain GUID, FQDN, NIC address, service readiness, caller Runtime and current revisions. The initial slice supports a Windows member Machine in the first single-domain Lab, using its canonical Machine name and the default Computers container.

- `protocol.domain.join.preflight` / `WS.directory.joinPreflight({domainDnsName, siteName?})`: returns endpoint, Domain GUID and Directory Revision, readyForPreparation=true, readyForJoin=false.
- `protocol.domain.join.prepare` / `WS.directory.prepareJoin({domainDnsName, siteName?, expectedDomainGuid, expectedRevision, username, password})`: Host-only password verification against the selected writable DC's credential verifier. Requires current Domain Admins membership AND effective Create Child permission for computer objects. No LDAP bind, Kerberos login, reusable authentication session or remote logon is created. Rechecks authorization, credential/control versions, network and directory revisions before committing.
- `protocol.domain.join.status` / `WS.directory.joinStatus()`: caller-only membership projection without credential material.
- 在 v0.1 阶段，`protocol.domain.join` 尚未实现；该限制已由下方 v0.3 阶段更新。

The transaction creates a disabled Computer with new RID/SID, primaryGroupID=515, sAMAccountName, dNSHostName and HOST/RestrictedKrbHost SPNs using shared Directory object machinery. Existing identities are rejected rather than reused. A random provisional password verifier is stored in SecretVault with purpose trust-secret and owner Machine binding; only the protected Computer CredentialRef is persisted. Failed transactions clean up the new verifier on a best-effort basis. No plaintext password or reusable shared secret is persisted or returned. This verifier cannot establish a real Netlogon channel.

At v0.1, Machine-side state was the additive typed Host-owned MachineRuntimeState.domainMembership field (kind=account-provisioned), not an opaque Provider Snapshot/system record. The same Lab transaction committed the disabled account and association, and storage validated both sides. Generic identity updates, rename/move/delete and primary-group changes on pending accounts remained blocked. This historical slice did not implement Add-Computer or a Windows domain-join UI.

### Domain Join v0.2 — Paired machine trust credential storage

New account preparation replaces the provisional PBKDF2 verifier with two independent AES-GCM envelopes for the same randomly generated UTF-16LE machine password, stored as an immutable credential pair in the separate Host-owned MachineTrustVault IndexedDB database. Each endpoint has its own nonextractable Web Crypto key, random IV, reference ID, role and authenticated binding to Lab, Domain, DC, Machine and generation. The password has 256 bits of random entropy; no password bytes, NT hash or reusable key is serialized to LabRecord, provider snapshots, events or the Runtime bridge. Both references are written in the same Lab transaction with the disabled Computer and pending membership. Failed Lab commits delete the staged pair on a best-effort basis. The store supports creation, scope-bound read via a Host-private callback, and pair deletion; reads clear the temporary mutable password buffer after the callback. This is local simulator storage, not protection from hostile same-origin code, browser profile compromise or DevTools.

The member reference lives in MachineRuntimeState.domainMembership.machineTrustRef and the DC reference in ComputerObject.machineTrustRef. The schema requires matching pair and generation, distinct reference IDs and endpoint roles. Neither reference is returned by Runtime projections. Old verifier-only preparations remain readable and report credentialState=legacy-verifier, never usable material. There is no automatic conversion: the original password cannot be reconstructed. At v0.2, new preparations reported credentialState=paired while the account remained disabled and secure-channel establishment was not yet implemented. The following v0.3 stage completes the Host-side machine trust and NRPC lifecycle.

### Domain Join v0.3 — Account enablement, NRPC Secure Channel and rotation

The current Host-managed flow extends v0.1/v0.2 without claiming full native Windows AD compatibility.

- `protocol.domain.join.enable` / `WS.directory.enableJoinAccount({domainDnsName, siteName?, expectedDomainGuid, expectedRevision, username, password})`: revalidates the selected writable DC, the prepared Computer identity, credential/control versions and network/directory revisions. It requires Domain Admins membership AND effective `WriteProperty` permission on the Computer's `userAccountControl` attribute. It clears `ACCOUNTDISABLE` while preserving the other UAC bits, advances object USN and attribute replication metadata, and emits `directory.domain-join.account-enabled`.
- `protocol.domain.join` / `WS.directory.joinDomain({...})` orchestrates account enablement when the membership is still `account-provisioned`, then establishes the machine secure channel. If enablement succeeded but channel establishment failed, the account remains `account-enabled`; retry does not repeat the account mutation.
- The Host registers a Netlogon RPC endpoint for the active DC's reachable interfaces. The client performs `NetrServerReqChallenge`, `NetrServerAuthenticate3`, mutual credential verification, authenticated Privacy Bind, and protected `NetrServerGetCapabilities` Query Level 1 and 2. Both return authenticators and negotiated/requested flags must match before the Host commits `phase=joined` and `secureChannelState=established`.
- The standard MS-NRPC NegotiateFlags are used: R (`NETLOGON_NEG_SUPPORTS_PASSWORD_SET2`, `0x00020000`), W (`NETLOGON_NEG_SUPPORTS_AES`, `0x01000000`) and Y (`NETLOGON_NEG_SUPPORTS_SECURE_RPC`, `0x40000000`). PasswordSet2 is protected by the established Secure RPC association; the server validates the request authenticator and account binding, decrypts the fixed `NL_TRUST_PASSWORD` structure, and returns a verified `NETLOGON_AUTHENTICATOR`.
- `NetrServerPasswordSet2` stages a new immutable MachineTrustVault pair generation, then atomically replaces the member and DC references in the Lab transaction, updates the `unicodePwd` replication metadata and USN, and records `directory.domain-join.machine-password-rotated`. After commit, deletion of the old pair is best-effort. Even if storage deletion fails, the old pair is no longer referenced by the Lab, and server-side reference/generation checks reject it; automatic orphan-record reconciliation is not yet implemented. Membership returns to `phase=account-enabled` and `secureChannelState=not-established`; the new secret must successfully authenticate and pass GetCapabilities before Membership returns to `joined`.

- Each authenticated server association is bound to both the member-side and DC-side `MachineTrustReference` IDs, Pair ID and Generation. Re-resolution checks both references, so replacing either endpoint invalidates the old association. The PasswordSet2 grant carries the authenticated generation through the handler; the handler checks it against the current Lab membership before staging and again at the Lab transaction boundary. An in-flight request authenticated with an older generation cannot rotate a newer pair.
- After a successful PasswordSet2 commit, the server permits exactly the final protected response to be encoded, then retires the old RPC security context. It does not keep the previous session key usable after the password change. Failed PasswordSet2 operations do not retire a still-current association.
- Membership phases are `account-provisioned`, `account-enabled` and `joined`; `secureChannelState` is tracked separately as `not-established` or `established`. Runtime receives only the public lifecycle projection, never either MachineTrustReference or password bytes.

The end-to-end Hosted test covers Workgroup → account preparation → authorized enablement → NRPC mutual authentication → Secure RPC/GetCapabilities → joined state → PasswordSet2 rotation → re-authentication with the new generation. The simulator supports one Forest / one Domain and can provision multiple writable DCs in that Domain. The Host-owned `replica.sync` operation manually applies a bounded per-Naming-Context delta between active DCs, including object / attribute metadata, Security Descriptor changes tracked through object metadata, linked-value additions and tombstones, and typed AD-integrated DNS zone snapshots. Linked values retain originating change time, creation time and deletion time; re-creating a tombstoned value reuses its identity, increments its version, preserves its creation time and clears deletion time. It tracks Invocation IDs, originating USNs, destination-local USNs and up-to-dateness vectors, and rejects a destination cursor beyond the source high-watermark. It is not MS-DRSR / DRSUAPI data replication: the current protocol slice adds a Kerberos-Privacy RPC endpoint, DsBind / DsUnbind (rejecting a NULL client DSA GUID) and bounded GetNCChanges request / error codecs. The non-DC client uses NTDSAPI_CLIENT_GUID and a 28-byte DRS_EXTENSIONS_INT, setting GETCHGREPLY_V6 and STRONG_ENCRYPTION in its own bind flags. It sends a V10 request only when the server advertises GETCHGREQ_V10, RESTORE_USN_OPTIMIZATION and GETCHGREPLY_V6; the client-side GETCHGREPLY_V6 flag is separately required to select that response version. The request codec supports a bounded pPartialAttrSet and PrefixTableDest for catalogued string/integer OIDs, rejects pUpToDateVecDest and pPartialAttrSetEx1, and the server rejects a NULL destination DSA GUID and checks the source invocation ID and source high-watermark. It does not require the destination GUID to resolve to a second active DC, because DRSUAPI also serves non-DC clients using NTDSAPI_CLIENT_GUID. The server advertises the bounded V10/V6 capability set. For non-NULL PAS requests it can return existing-object string/integer attribute changes and `group.member` linked-value changes. Each response carries up to the requested REPLENTINFLIST object limit (with a server hard cap of 100) and may carry multiple DsReplicaLinkedAttribute records. Objects sharing the same first local USN are emitted together; if that group exceeds the requested object limit, the server fails closed rather than splitting it and advancing the cursor, with source DSNAME, target DSNAME3 blob, ATTID, active/tombstone flags, originating-add-time and replication metadata. Object attributes and links share USN_VECTOR paging. memberOf is not sent as a separate backlink, and the internal gpo-link model is not exposed as a DRS linked attribute. New/deleted objects are supported only through the bounded creation and classic Tombstone projections described above. Existing-object structural Rename / Move updates are also supported: the object identity record carries the current DSNAME and parent GUID; a Move refreshes the `name` attribute stamp/value so the parent GUID is present, while Rename also carries the changed RDN attribute. Descendant DNs are rebuilt as derived indexes without independent descendant USN updates. Security Descriptor changes outside the implemented attribute path, full attribute sets, secrets, Up-to-date Vectors, PASEx, special extended operations, multi-master link conflict resolution and complete DRS topology remain unsupported. Automatic topology and scheduling are also not implemented. SYSVOL is seeded during additional-DC promotion but does not yet have DFSR / FRS incremental replication. Concurrent duplicate Linked Value additions now converge to one deterministic active link while retaining the losing link ID as a tombstone. Same-link tombstone re-creation now preserves the link identity, increments its version, retains `timeCreated` and clears `timeDeleted`, with a two-DC delete/re-create regression. Concurrent re-adds of the same tombstoned link identity now converge through the deterministic LinkValueStamp comparison. Broader multi-master conflict semantics, including divergent link histories and cross-attribute transaction ordering, remain incomplete. This bounded behavior follows the LinkValueStamp lifecycle in [MS-ADTS §3.1.1.1.9](https://winprotocoldoc.z19.web.core.windows.net/MS-ADTS/%5BMS-ADTS%5D-240129-diff.pdf#page=110). RFC 005 also provides a bounded LDAPv3 Simple Bind / Search subset for a member Machine to query an active DC through Network Engine delivery, with Host session validation and Directory ACL projection, plus a bounded Kerberos AES AS/TGS teaching profile and Kerberos-backed Hosted member interactive sign-in. Runtime projects local AuthenticationId/LUID, UAC token pairs and interactive-logon user-right checks; these are simulator behaviors, not native LSA/LSASS objects or Windows OS logon. It does not implement SASL / GSSAPI, NTLM, LDAP Modify / Extended Operations, SAMR, native Windows OS domain membership, native Windows LogonUI / LSASS / LSA interoperability, or the Windows `Add-Computer` cmdlet / System Properties join UI. The Host-side `joined` state must not be described as complete native Windows AD domain joining.

