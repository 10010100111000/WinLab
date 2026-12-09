# RFC 001 — AD Lab Core Data Model

> 状态：Draft  
> 版本：0.4  
> 审查记录：[RFC 001 Review](./rfc-001-review.md)  
> 关联文档：[架构与产品基线](./README.md)

## 1. 目标与核心决定

本 RFC 定义可承载多台独立 Windows Server / Workstation、多网卡、多网络、Active Directory Forest / Domain / DC 和协议服务的浏览器模拟数据模型。

v0.2 修正了 v0.1 的状态所有权重复、网络关系混淆和 Runtime 边界不清问题。v0.4 进一步明确：共享网络配置属于 Lab Runtime State 的 machineNetworks 映射，不再嵌入 MachineRuntimeState 或 Runtime Provider Snapshot。

核心决定：

1. Lab 是资源、持久化和生命周期边界。
2. Blueprint、Runtime State、Session 和 Topology Layout 分离。
3. Machine-local OS State、Lab Network Runtime State、Directory 和 Protocol Service 各有唯一权威来源；共享网络配置不重复嵌入 Machine-local State。
4. Machine 与 AD Computer Object 是不同实体。
5. NIC、L2 Segment、L3 Subnet、Attachment、Link 分开建模。
6. Forest、Domain、DC、Directory Partition 和 Directory Replica 分开建模。
7. GUI、PowerShell 和协议请求通过统一命令与服务边界改变状态。
8. 所有持久化数据必须版本化、可校验、可迁移。

## 2. 不可破坏的架构不变量

- 每个资源拥有稳定 ID；显示名称和 hostname 不能作为外键。
- Lab 内引用必须能解析到同一 Lab 的资源；全局 Profile Catalog 引用除外。
- Machine 与 AD Computer Object 永远是不同实体。
- 一个 Computer Object 可以预先存在而没有对应 Machine。
- 每种可变数据只有一个权威来源；反向列表和图关系从权威记录派生。
- Machine Runtime 不能直接读取其他 Machine Runtime 的内部状态。
- 跨机器访问必须经过 Network Engine 和目标 Service Instance。
- GUI 和 PowerShell 必须调用同一组应用命令。
- 拓扑节点位置和画布连线外观不能成为网络语义的唯一数据来源。
- Runtime Adapter 只能导出它拥有的 Machine-local State。
- DOM、iframe、Worker、MessagePort、函数和订阅句柄不进入 Lab Package。
- 未实现的 Windows / AD 行为必须返回 NotSupported，不能伪造成功。

## 3. 四种数据边界

### 3.1 Lab Blueprint

描述相对稳定的实验定义：

- Machine Definitions
- Network Interface Definitions
- Network Segments
- Subnets
- Network Device Definitions
- Network Attachments
- Network Links

不保存运行时电源状态、IP 租约、AD 目录副本或 UI 句柄。

### 3.2 Lab Runtime State

描述当前可变模拟状态：

- Machine OS、本地账户、文件系统、注册表、角色和本地服务状态
- 每台 Machine 的 NIC、IP、DNS Client、DHCP 应用配置、路由和 ARP Cache，集中保存在 machineNetworks[MachineId]；这是共享 Network Engine 的唯一权威来源
- Network Device 的端口、VLAN、路由和防火墙状态
- Protocol Service Instances
- Forest、Domain、Directory Partition、DC 和 Directory Replica
- SYSVOL 状态
- 模拟时钟、实验进度和事件序号

### 3.3 Lab Session

当前浏览器运行上下文，不持久化：

- activeMachineId
- Runtime Handles
- iframe / Worker / MessagePort
- UI subscriptions
- 当前浮动面板状态

页面重载后根据 Blueprint 和 Runtime State 重建。

### 3.4 Topology Layout

保存节点坐标、尺寸、分组、Viewport、注释和显示偏好。

React Flow Nodes / Edges 是底层资源关系的可视化投影，不是权威数据库。

## 4. ID 与 Lab Package

### 4.1 ID

~~~typescript
type JsonPrimitive = string | number | boolean | null;
type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };

type Id<T extends string> = string & { readonly __kind: T };

type LabId = Id<"Lab">;
type MachineId = Id<"Machine">;
type NetworkInterfaceId = Id<"NetworkInterface">;
type NetworkSegmentId = Id<"NetworkSegment">;
type SubnetId = Id<"Subnet">;
type NetworkDeviceId = Id<"NetworkDevice">;
type NetworkDevicePortId = Id<"NetworkDevicePort">;
type NetworkAttachmentId = Id<"NetworkAttachment">;
type NetworkLinkId = Id<"NetworkLink">;
type ForestId = Id<"Forest">;
type DomainId = Id<"Domain">;
type DirectoryPartitionId = Id<"DirectoryPartition">;
type DomainControllerId = Id<"DomainController">;
type DirectoryReplicaId = Id<"DirectoryReplica">;
type DirectoryObjectId = Id<"DirectoryObject">;
type SecurityDescriptorId = Id<"SecurityDescriptor">;
type GroupPolicyId = Id<"GroupPolicy">;
type ServiceInstanceId = Id<"ServiceInstance">;
type SecretId = Id<"Secret">;
type SnapshotId = Id<"Snapshot">;
type SimulationEventId = Id<"SimulationEvent">;
type AdSiteId = Id<"AdSite">;
~~~

ID 在运行时使用 UUID / ULID 风格的不透明字符串。品牌类型只提供编译期区分。全局 OS Profile Catalog 的 ID 不属于 Lab 资源 ID。

### 4.2 Package

~~~typescript
interface LabPackage {
  format: "ad-lab";
  schemaVersion: number;
  engineCompatibility: { minimum: string; tested: string };
  metadata: LabMetadata;
  blueprint: LabBlueprint;
  runtimeState: LabRuntimeState;
  layout: TopologyLayout;
}

interface LabMetadata {
  id: LabId;
  name: string;
  description?: string;
  createdAt: number;
  updatedAt: number;
  blueprintRevision: number;
  runtimeRevision: number;
  layoutRevision: number;
  tags: string[];
}

interface LabBlueprint {
  labId: LabId;
  machines: Record<MachineId, MachineDefinition>;
  networkInterfaces: Record<NetworkInterfaceId, NetworkInterfaceDefinition>;
  networkSegments: Record<NetworkSegmentId, NetworkSegmentDefinition>;
  subnets: Record<SubnetId, SubnetDefinition>;
  networkDevices: Record<NetworkDeviceId, NetworkDeviceDefinition>;
  networkAttachments: Record<NetworkAttachmentId, NetworkAttachmentDefinition>;
  networkLinks: Record<NetworkLinkId, NetworkLinkDefinition>;
}
~~~

OS Profile 和 Hardware Profile 是全局只读目录，Lab 只引用 Profile ID 和版本。Profile 必须声明 Runtime Provider、支持的角色、桌面能力和实现状态（implemented / partial / planned / unsupported）。

## 5. Machine 模型

### 5.1 Definition

~~~typescript
type MachineKind = "windows-server" | "windows-workstation" | "linux-host";

interface MachineDefinition {
  id: MachineId;
  labId: LabId;
  displayName: string;
  kind: MachineKind;
  osProfileId: string;
  osProfileVersion: string;
  hardware: { vcpu: number; memoryMB: number; diskMB?: number };
  tags: string[];
}
~~~

Machine 不保存 networkInterfaceIds 反向数组；NIC 通过 machineId 归属，反向列表按需派生。displayName 是画布名称；Windows Hostname 是 Runtime State。CPU / Memory 是模拟配置，不代表浏览器实际分配虚拟硬件。Router、Switch、Firewall 属于 NetworkDevice，不属于 MachineKind。

### 5.2 Runtime State

~~~typescript
type MachinePowerState = "stopped" | "starting" | "running" | "stopping" | "error";
type OsBootState = "off" | "booting" | "ready" | "restarting" | "failed";

interface MachineRuntimeStateBase {
  machineId: MachineId;
  revision: number;
  powerState: MachinePowerState;
  bootState: OsBootState;
}

interface LegacyIsolatedMachineRuntimeState extends MachineRuntimeStateBase {
  ownershipMode: "legacy-isolated";
  providerSnapshotRevision: number;
}

interface CanonicalMachineRuntimeState extends MachineRuntimeStateBase {
  ownershipMode: "canonical";
  system: MachineSystemState;
  localSecurity: LocalSecurityState;
  installedRoles: Record<string, InstalledRoleState>;
  windowsServices: Record<string, WindowsServiceState>;
  filesystem: FileSystemState;
  registry: RegistryState;
  eventLog: EventLogState;
  extensions: Record<string, unknown>;
}

type MachineRuntimeState =
  | LegacyIsolatedMachineRuntimeState
  | CanonicalMachineRuntimeState;

interface RuntimeProviderSnapshot {
  machineId: MachineId;
  providerId: string;
  schemaVersion: number;
  revision: number;
  capturedAt: number;
  data: JsonValue;
}

interface MachineSystemState {
  hostname: string;
  workgroupName?: string;
  domainMembership: DomainMembershipState;
  timeZone?: string;
  clockOffsetMs: number;
}
~~~

PowerState 与 BootState 是不同维度，但必须满足一致性约束。例如 stopped 对应 bootState=off；未 ready 的机器不能接受普通 OS 命令。

MachineRuntimeState 使用 ownershipMode 区分两种状态所有权：

- legacy-isolated：Machine 的旧版 WinLab 状态由 RuntimeProviderSnapshot 序列化保存。MachineRuntimeState 只保存控制面所需的状态和 Snapshot Revision，不再重复保存同一份 OS 字段。Snapshot 中的旧 AD / DNS / LAN 数据仅属于该 Machine 的隔离兼容状态，不能被共享 Engine 当成权威数据。
- canonical：Machine-local OS State 由类型化 MachineRuntimeState 保存；共享网络配置由 LabRuntimeState.machineNetworks 按 MachineId 保存。MachineRuntimeState 不嵌入 network 字段，避免网络状态与共享 Network Engine 产生双重权威。此模式不应再保留包含相同字段的完整 legacy Provider Snapshot。

从 legacy-isolated 转换为 canonical 必须执行显式迁移：提取共享 Network / Directory / Protocol 数据到其权威 Engine，验证引用与状态一致性，再切换 ownershipMode。迁移失败时保留原始 Provider Snapshot。

### 5.3 Domain Membership

~~~typescript
type DomainMembershipState =
  | { kind: "workgroup"; workgroupName: string }
  | { kind: "joining"; targetDomainId: DomainId; selectedDcId?: DomainControllerId; operationId: string }
  | {
      kind: "joined";
      domainId: DomainId;
      computerObjectId: DirectoryObjectId;
      selectedDcId?: DomainControllerId;
      secureChannel: "unknown" | "healthy" | "broken";
      joinedAt: number;
    }
  | { kind: "broken"; domainId: DomainId; computerObjectId: DirectoryObjectId; reason: string };
~~~

Domain Join 必须验证 DNS 定位、网络可达性、凭据、Computer Object 和 Secure Channel。创建 Computer Object 不等于完成 Domain Join。

### 5.4 状态边界

本地用户、组、本地安全策略属于 Machine Runtime。域用户、域组、OU、域 ACL 和 GPO 属于 Directory Engine。模拟密码只能使用模拟凭据。

## 6. 网络模型

### 6.1 NIC Definition

~~~typescript
interface NetworkInterfaceDefinition {
  id: NetworkInterfaceId;
  labId: LabId;
  machineId: MachineId;
  name: string;
  macAddress: string;
  adapterType: "ethernet" | "wireless" | "loopback";
  enabledByDefault: boolean;
}
~~~

NIC Definition 是网卡身份和硬件属性；IP、DNS、DHCP 和 Route 属于 Machine Runtime 的 OS 网络配置。

### 6.2 L2 Segment

~~~typescript
interface NetworkSegmentDefinition {
  id: NetworkSegmentId;
  labId: LabId;
  name: string;
  kind: "ethernet" | "isolated";
  vlanId?: number;
  mtu: number;
  description?: string;
}
~~~

Network Segment 表示二层广播域 / 虚拟 LAN。一个 Segment 可以承载多个 IPv4 / IPv6 Subnet。

### 6.3 L3 Subnet

~~~typescript
interface SubnetDefinition {
  id: SubnetId;
  labId: LabId;
  cidr: string;
  addressFamily: "ipv4" | "ipv6";
  description?: string;
}
~~~

Subnet 是独立的 L3 地址前缀，不直接归属于某一个 Segment。接口地址、Connected Route 和 Gateway 由机器 / 网络设备的接口配置和路由表决定。

### 6.4 Network Attachment

~~~typescript
type AttachableEndpoint =
  | { kind: "machine-nic"; interfaceId: NetworkInterfaceId }
  | { kind: "routed-device-port"; deviceId: NetworkDeviceId; portId: NetworkDevicePortId };

interface NetworkAttachmentDefinition {
  id: NetworkAttachmentId;
  labId: LabId;
  endpoint: AttachableEndpoint;
  segmentId: NetworkSegmentId;
  enabled: boolean;
}
~~~

Attachment 表示 Machine NIC 或 Router / Firewall 的三层端口接入某个 L2 Segment。直接虚拟 LAN 可以让 NIC 直接 Attachment 到 Segment。使用 Switch 时，NIC 通过 NetworkLink 连接 Switch Port；Switch Port 的 VLAN Mode、Access VLAN 和 Allowed VLAN 列表由 Switch Port Runtime State 唯一管理，并映射到对应 Network Segment。

### 6.5 Network Link

~~~typescript
type LinkEndpoint =
  | { kind: "machine-nic"; interfaceId: NetworkInterfaceId }
  | { kind: "device-port"; deviceId: NetworkDeviceId; portId: NetworkDevicePortId };

interface NetworkLinkDefinition {
  id: NetworkLinkId;
  labId: LabId;
  a: LinkEndpoint;
  b: LinkEndpoint;
  enabled: boolean;
  properties?: { latencyMs?: number; bandwidthMbps?: number; packetLossPercent?: number };
}
~~~

NetworkLink 表示两个接口或端口之间的点对点连接，不直接表示广播域。

### 6.6 Network Device

~~~typescript
type NetworkDeviceKind = "router" | "switch" | "firewall";

interface NetworkDeviceDefinition {
  id: NetworkDeviceId;
  labId: LabId;
  displayName: string;
  kind: NetworkDeviceKind;
  ports: Record<NetworkDevicePortId, NetworkDevicePortDefinition>;
  profileId: string;
}

interface NetworkDevicePortDefinition {
  id: NetworkDevicePortId;
  name: string;
  layer: "layer2" | "layer3" | "management";
  macAddress?: string;
}
~~~

Router、Switch 和 Firewall 与 Windows / Linux Machine 分开建模。其运行状态分别保存接口 / 路由 / NAT / ACL、VLAN / MAC Forwarding Table、Firewall Rules 等数据。

### 6.7 Machine Network Runtime

~~~typescript
interface MachineNetworkConfig {
  interfaces: Record<NetworkInterfaceId, NetworkInterfaceRuntimeConfig>;
  routes: StaticRouteEntry[];
  arpCache: ArpCacheEntry[];
}

interface ArpCacheEntry {
  interfaceId: NetworkInterfaceId;
  address: string;
  macAddress: string;
  expiresAtSimulated: number;
}

interface NetworkInterfaceRuntimeConfig {
  interfaceId: NetworkInterfaceId;
  interfaceIndex: number;
  adminState: "up" | "down";
  addresses: IpAddressAssignment[];
  dhcp: {
    enabled: boolean;
    leaseId?: string;
    state: "disabled" | "discovering" | "bound" | "renewing" | "failed";
  };
  dnsServers: string[];
  searchSuffixes: string[];
}

interface IpAddressAssignment {
  address: string;
  prefixLength: number;
  origin: "static" | "dhcp" | "link-local";
  leaseId?: string;
}

type RoutedInterfaceRef =
  | { kind: "machine-nic"; interfaceId: NetworkInterfaceId }
  | { kind: "network-device-port"; deviceId: NetworkDeviceId; portId: NetworkDevicePortId };

interface RouteEntry {
  id: string;
  destination: string;
  nextHop?: string;
  interface: RoutedInterfaceRef;
  metric: number;
  origin: "connected" | "static" | "dhcp" | "system";
}

type StaticRouteEntry = Omit<RouteEntry, "origin"> & { origin: "static" };
~~~

### 6.8 网络状态所有权

- LabRuntimeState.machineNetworks[MachineId] 是 OS 所见 IP、DNS Client、DHCP 应用配置、Route Table 和 ARP Cache 的持久化权威来源。
- DHCP Service 是 DHCP Lease 的权威来源；客户端配置保存 leaseId 和应用后的地址投影。
- Network Engine 根据 Attachment、Segment、接口状态、IP、路由和设备状态计算可达性。
- ARP Cache 按 MachineId 和 NIC 隔离，属于对应的 Machine Network Runtime State；同一个目标地址在不同 NIC 上可以有不同邻居缓存。
- Switch Port VLAN Mode / Allowed VLAN 属于 Switch Port Runtime State。
- Switch MAC Forwarding Table 属于 Switch Runtime。
- Network Engine 不得通过直接读取目标 Machine 内部对象来伪造通信成功。
- IP / MAC 冲突按相关 L2 广播域检测；不同隔离 Segment 可以使用相同地址。

## 7. Forest、Domain 与 Partition

### 7.1 Forest

~~~typescript
interface ForestState {
  id: ForestId;
  dnsRoot: string;
  rootDomainId: DomainId;
  schemaPartitionId: DirectoryPartitionId;
  configurationPartitionId: DirectoryPartitionId;
  functionalLevel?: string;
}
~~~

Forest 不保存 domainIds 反向数组；Domain 通过 forestId 关联。

### 7.2 Domain

~~~typescript
interface DomainState {
  id: DomainId;
  forestId: ForestId;
  dnsName: string;
  netbiosName: string;
  domainSid: string;
  domainGuid: string;
  namingContextPartitionId: DirectoryPartitionId;
  functionalLevel?: string;
}
~~~

Domain 不保存 domainControllerIds 反向数组；DC 通过 domainId 关联。

### 7.3 Directory Partition

~~~typescript
type DirectoryPartitionKind = "domain" | "schema" | "configuration" | "application";

interface DirectoryPartitionState {
  id: DirectoryPartitionId;
  forestId: ForestId;
  kind: DirectoryPartitionKind;
  namingContextDn: string;
  domainId?: DomainId;
}
~~~

Application Partition 可承载 AD-integrated DNS 等应用目录数据。

### 7.4 Domain Controller

~~~typescript
interface DomainControllerState {
  id: DomainControllerId;
  machineId: MachineId;
  domainId: DomainId;
  siteId?: AdSiteId;
  isGlobalCatalog: boolean;
  ntdsServiceState: "running" | "stopped" | "failed";
}
~~~

DC 必须关联存在且兼容的 Windows Server Machine，并满足 AD DS 角色安装和提升条件。DC 不保存 replicaIds 反向数组。siteId 和 isGlobalCatalog 是 DC 配置的类型化字段；若后续以 AD 对象属性作为权威来源，这些字段必须作为投影同步，不能出现双写。

### 7.5 FSMO Roles

~~~typescript
type FsmoRole =
  | "schema-master"
  | "domain-naming-master"
  | "rid-master"
  | "pdc-emulator"
  | "infrastructure-master";

interface FsmoRoleAssignment {
  role: FsmoRole;
  ownerDomainControllerId: DomainControllerId;
  forestId: ForestId;
  domainId?: DomainId;
}
~~~

FsmoRoleAssignment 是对应命名上下文根对象 fSMORoleOwner 属性的类型化投影，不作为第二份独立权威状态。

FSMO 角色由命名上下文根对象的 fSMORoleOwner 属性管理；FsmoRoleAssignment 只是查询投影，不是第二份权威状态，也不使用无约束 string[]。

### 7.6 AD Sites

AD Site / Subnet Mapping 与 L3 Network Subnet 是不同概念。AdSite 表示 AD 站点；AdSiteSubnetMapping 将 Network Subnet 映射到 AD Site；DC.siteId 引用 AdSiteId。AdSiteState 和 AdSiteSubnetMapping 是 Configuration Partition 中相应 AD 对象的类型化投影，不是第二份权威状态。站点复制拓扑在后续 RFC 中定义。

## 8. Directory Replica 与对象

### 8.1 Directory Replica

~~~typescript
type ReplicaMode = "writable" | "read-only" | "partial";

interface DirectoryReplicaState {
  id: DirectoryReplicaId;
  partitionId: DirectoryPartitionId;
  domainControllerId: DomainControllerId;
  mode: ReplicaMode;
  objects: Record<DirectoryObjectId, DirectoryObjectRecord>;
  securityDescriptors: Record<SecurityDescriptorId, SecurityDescriptor>;
  invocationId: string;
  highestCommittedUsn: number;
  upToDatenessVector: Record<string, number>;
  attributeReplicationMetadata: Record<string, AttributeReplicationMetadata>;
}
~~~

每台 DC 对其承载的 Partition 有自己的 Replica。禁止所有 DC 共用同一份可变 Directory Object Map。多 DC 阶段由 Replication Engine 管理复制队列、USN、Invocation ID 和元数据。

### 8.2 Directory Object

AD Schema 具有可扩展属性。核心存储保留 objectClass 和类型化 Attribute Bag；ADUC、ADAC 和 PowerShell 使用视图模型呈现 User、Group、Computer、OU。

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
  partitionId: DirectoryPartitionId;
  objectClasses: string[];
  distinguishedName: string;
  parentId?: DirectoryObjectId;
  attributes: Record<string, DirectoryAttributeValue[]>;
  securityDescriptorId?: SecurityDescriptorId;
  createdAt: number;
  modifiedAt: number;
}
~~~

多值属性必须保留为数组。memberOf、manager、delegation graph 等展示关系从目录属性派生，不能复制成另一份可独立修改的权威状态。

### 8.3 Directory Relationship

- Group membership 从 group member 属性或等价规范化 linked-value state 派生。
- Manager 从 manager 属性派生。
- Delegation 从相关用户 / 计算机属性派生。
- Trust 使用单独 TrustRelationship。
- GPO Link 从目标 Domain / OU / Site 的 gPLink 语义派生。
- BloodHound 风格图边是只读投影，不是目录数据主存储。

### 8.4 Trust

~~~typescript
interface TrustRelationship {
  id: string;
  trustedDomainObjectId: DirectoryObjectId;
  sourceDomainId: DomainId;
  targetDomainId: DomainId;
  direction: "inbound" | "outbound" | "bidirectional";
  trustType: "parent-child" | "tree-root" | "external" | "forest" | "realm";
  transitive: boolean;
  attributes: number;
  state: "active" | "disabled" | "broken";
}
~~~

TrustRelationship 是 trustedDomain 目录对象的类型化只读投影，不是第二份独立权威状态。

具体认证和 SID filtering 行为由后续 RFC 定义。

## 9. Security Descriptor 与 ACL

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

ACE 顺序必须保留。accessMask 使用可解释的位掩码；Object-specific ACE GUID 必须保留；DACL 和 SACL 分开。有效权限是计算结果，不能覆盖原始 ACE。

## 10. Group Policy

GPO 不是单一 AD 对象，必须区分：

1. Group Policy Container（GPC）：存储在 AD Directory Partition。
2. Group Policy Template（GPT）：存储在 SYSVOL 文件内容。
3. GPO Link：保存在 Domain / Site / OU 目标对象的链接属性。
4. Client-side processing：在客户端 Machine Runtime 中产生 Applied Policy State。

~~~typescript
interface GroupPolicyDefinition {
  id: GroupPolicyId;
  gpcObjectId: DirectoryObjectId;
  sysvolRelativePath: string;
  userVersion: number;
  computerVersion: number;
  extensionGuids: string[];
}

interface GroupPolicyLink {
  id: string;
  targetObjectId: DirectoryObjectId;
  groupPolicyId: GroupPolicyId;
  order: number;
  enforced: boolean;
  disabled: boolean;
}
~~~

SYSVOL 文件内容属于 DC 的文件 / SYSVOL Replica State，不与 AD Directory Object 混为一谈。

GroupPolicyDefinition 是 GPC + GPT 的类型化索引 / 投影；GPC 对象属性和 SYSVOL 文件分别是权威来源。GroupPolicyLink 是目标对象 gPLink 属性的类型化投影。

## 11. Protocol Service Instances

### 11.1 Service Instance

协议服务由 Lab Runtime 的 Service Instance Registry 管理，不在 MachineRuntimeState 和 LabRuntimeState 中重复保存两份。

~~~typescript
type ProtocolServiceKind =
  | "dns"
  | "dhcp"
  | "ldap"
  | "kerberos-kdc"
  | "smb"
  | "rpc"
  | "winrm";

interface ServiceBinding {
  interfaceId: NetworkInterfaceId;
  address?: string;
  port: number;
  transport: "tcp" | "udp";
}

interface ServiceInstanceState {
  id: ServiceInstanceId;
  hostMachineId: MachineId;
  serviceType: ProtocolServiceKind;
  status: "stopped" | "starting" | "running" | "failed";
  bindings: ServiceBinding[];
  configuration: ServiceConfiguration;
  runtimeData: ServiceRuntimeData;
  revision: number;
}
~~~

Machine Runtime 的 Windows Service Control Manager 管理本地服务启动类型、依赖和状态。Protocol Service Instance 是实际处理 DNS / LDAP / SMB 等请求的服务端模型。两者通过 Role / Service Adapter 关联，但不能重复保存同一份配置。

### 11.2 DNS Zone Ownership

- File-backed Zone：DNS Service State 拥有 Zone / Record。
- AD-integrated Zone：Zone 对象和记录存储在指定 Directory Application Partition；DNS Service 通过该 Replica 提供查询。
- DNS Client Server List / Search Suffix 属于 Machine Runtime 网卡配置。
- DNS Client Cache 属于客户端 Runtime。
- DNS SRV 记录必须与实际可用的 DC / KDC Service Binding 保持一致。

### 11.3 DHCP Ownership

- Scope、Options、Reservations、Leases 属于 DHCP Service。
- 客户端已应用的地址属于 Machine Runtime，并引用 Lease ID。
- DHCP Service 停止时，已有租约与新 Discover / Request 的行为必须区分。
- Lease 到期由 LabClock 驱动。

## 12. Lab Clock 与事件

~~~typescript
interface LabClockState {
  mode: "realtime" | "manual";
  simulatedNow: number;
  speed: number;
  paused: boolean;
}

interface SimulationEvent {
  id: SimulationEventId;
  labId: LabId;
  machineId?: MachineId;
  commandId?: string;
  correlationId: string;
  sequence: number;
  simulatedAt: number;
  recordedAt: number;
  type: string;
  payload: unknown;
}
~~~

simulatedAt 用于协议和实验逻辑；recordedAt 用于浏览器审计。Machine.clockOffsetMs 影响该机器的协议时间。事件 payload 必须经过 Schema 校验，事件日志不得包含明文密码或 Secret。


interface NetworkSimulationEvent {
  id: SimulationEventId;
  labId: LabId;
  machineId?: MachineId;
  correlationId: string;
  sequence: number;
  simulatedAt: number;
  type: string;
  payload: unknown;
}

## 13. Runtime Adapter 与 WinLab

### 13.1 Runtime Contract

Runtime Adapter 只拥有 Machine-local OS State。

~~~typescript
interface RuntimeMountInput {
  labId: LabId;
  machineId: MachineId;
  runtimeId: string;
  osProfileId: string;
  initialState: MachineLocalState;
}

interface RuntimeAdapter {
  mount(input: RuntimeMountInput): Promise<RuntimeHandle>;
  unmount(handle: RuntimeHandle): Promise<void>;
  exportLocalState(handle: RuntimeHandle): Promise<MachineLocalState>;
  restoreLocalState(handle: RuntimeHandle, state: MachineLocalState): Promise<void>;

  /** Transitional WinLab compatibility snapshot; only used while ownershipMode is legacy-isolated. */
  exportProviderSnapshot(handle: RuntimeHandle): Promise<RuntimeProviderSnapshot>;
  restoreProviderSnapshot(handle: RuntimeHandle, snapshot: RuntimeProviderSnapshot): Promise<void>;

  dispatchOsCommand(handle: RuntimeHandle, command: MachineOsCommand): Promise<CommandResult>;
  subscribe(handle: RuntimeHandle, listener: (event: RuntimeEvent) => void): () => void;
}
~~~

RuntimeHandle、iframe、MessagePort 不序列化。MachineLocalState 不包含 Directory Replica、DNS Zone Authority 或其他机器状态。

RuntimeProviderSnapshot 是过渡期的 Provider-owned 序列化格式，不是第二份可独立编辑的 Machine State。legacy-isolated 模式下它是该 Machine 旧版 WinLab 状态的持久化权威来源；canonical 模式下不应继续保存与 MachineRuntimeState 重复的完整快照。

### 13.2 当前 WinLab 的实际边界

当前 Fork 源码事实：

- window.WS 是全局入口。
- WS.state 是一份 JSON 可序列化的单机状态。
- js/core/state.js 使用固定 localStorage key：ws2025lab.state.v1。
- js/model/network.js 的模块说明限定为单网卡和一个模拟 LAN。
- js/model/ad.js 将 AD 状态放在当前 WinLab 实例的 state.ad 中。
- js/model/dns.js 将 DNS Zones / Records 放在当前机器状态。
- js/model/hyperv.js 包含 Hyper-V 管理模型和简化 Guest 流程，不等于多个完整 WinLab Runtime。

WinLab 适合作为 Windows Server 单机 Runtime 起点，但当前不是多机器架构。

### 13.3 状态迁移边界

- Machine-local：hostname、本地用户和组、filesystem、registry、Windows Service Control Manager、installed roles、本地事件日志。
- Machine Network Configuration：NIC IP、DNS Client、Route 等由 Machine Runtime 保存；Network Engine 读取并计算可达性。
- Directory State：由 Directory Engine 拥有。ADUC 和 PowerShell AD cmdlets 通过 Bridge 访问，不得在每个 iframe 中维护独立域数据库。
- DNS / DHCP：由 Protocol Service / Directory Partition 拥有。管理界面通过 Bridge 操作对应 Service Instance。
- GPO：GPC / Link 由 Directory Engine 管理；GPT / SYSVOL 由 SYSVOL File Service 管理；客户端 Applied Policy 属于 Machine Runtime。

### 13.4 Iframe 过渡方案

第一阶段可使用每台 Machine 一个 iframe，隔离 WinLab 的 JavaScript 全局对象和 DOM，但 iframe 不是安全边界。

同源 iframe 共享 origin 的 localStorage。每台机器必须使用显式命名空间或宿主 Storage Adapter，例如：

~~~text
adlab:<labId>:<machineId>:winlab:v1
~~~

宿主和 Runtime 使用 typed MessageChannel：

- 每条消息包含 protocolVersion、requestId、machineId、type 和经过 Schema 校验的 payload。
- 不允许消息执行任意 JavaScript。
- 只允许明确列出的命令和事件类型。
- 跨机器访问必须经过共享 Network / Directory / Protocol Engine。
- 销毁 Runtime 时清理 MessagePort 和订阅。
- 后续将 WinLab 单例 WS 重构为 Machine Context Factory。

## 14. Command Bus 与事务

~~~typescript
interface CommandEnvelope<TType extends string, TPayload> {
  commandId: string;
  correlationId: string;
  labId: LabId;
  targetMachineId?: MachineId;
  type: TType;
  payload: TPayload;
  issuedAt: number;
  expectedRevision?: {
    scope: "lab" | "blueprint" | "runtime" | "machine";
    resourceId?: string;
    revision: number;
  };
}
~~~

典型命令：

- machine.create / powerOn / setHostname
- network.attach / configureIPv4 / setDnsServers
- role.install
- ad.promoteForest / joinDomain / createUser / addGroupMember
- gpo.link
- service.start / stop

跨引擎操作必须检查前置条件并返回结构化事务结果。例如 Domain Join 涉及 DNS、网络、凭据、Computer Object 和 Secure Channel，不能只修改 Machine.domainMembership 就返回成功。

结构化错误至少包括：

- ValidationError
- ResourceNotFound
- AddressConflict
- NetworkUnreachable
- NameResolutionFailed
- AuthenticationFailed
- AccessDenied
- ServiceUnavailable
- NotSupported
- RuntimeUnavailable
- RevisionConflict

成功命令产生 SimulationEvent，并通过 commandId / correlationId 关联网络和服务事件。

## 15. Lab Runtime State

~~~typescript
interface LabRuntimeState {
  labId: LabId;
  revision: number;
  machines: Record<MachineId, MachineRuntimeState>;
  machineNetworks: Record<MachineId, MachineNetworkConfig>;
  networkRevision: number;
  networkEvents: NetworkSimulationEvent[];
  networkDevices: Record<NetworkDeviceId, NetworkDeviceRuntimeState>;
  services: Record<ServiceInstanceId, ServiceInstanceState>;
  forests: Record<ForestId, ForestState>;
  domains: Record<DomainId, DomainState>;
  directoryPartitions: Record<DirectoryPartitionId, DirectoryPartitionState>;
  domainControllers: Record<DomainControllerId, DomainControllerState>;
  directoryReplicas: Record<DirectoryReplicaId, DirectoryReplicaState>;
  sysvolReplicas: Record<DomainControllerId, SysvolReplicaState>;
  runtimeProviderSnapshots: Record<MachineId, RuntimeProviderSnapshot>;
  clock: LabClockState;
  eventSequence: number;
}
~~~

以上为规范边界示意。Windows 文件系统、注册表、账户、网络设备和服务配置使用各自的类型化子模型，不能把核心状态全部塞入无约束 JSON。

## 16. Topology Layout

~~~typescript
interface TopologyLayout {
  nodes: Record<string, { x: number; y: number; width?: number; height?: number; groupId?: string }>;
  groups: Record<string, { label: string; color?: string }>;
  viewport: { x: number; y: number; zoom: number };
  annotations: TopologyAnnotation[];
}
~~~

Node ID 对应资源 ID。视觉 Edge 必须带语义引用，例如 NetworkLink、NetworkAttachment 或只读 DirectoryGraphProjection。不能把所有关系都保存为无语义 React Flow Edge。

## 17. Snapshot、Persistence 与 Secrets

### 17.1 Snapshot

~~~typescript
interface LabSnapshot {
  id: SnapshotId;
  labId: LabId;
  createdAt: number;
  reason: "manual" | "auto" | "before-reset" | "lab-start";
  blueprintRevision: number;
  runtimeRevision: number;
  blueprint: LabBlueprint;
  runtimeState: LabRuntimeState;
  layout: TopologyLayout;
}
~~~

Snapshot 独立存储，不嵌套其他 Snapshot。

- Save：保存当前 Lab。
- Checkpoint：创建可恢复时间点。
- Reset：恢复模板初始包或指定 Snapshot。
- Duplicate：复制 Blueprint 和 Runtime State，并重新映射所有 Lab 资源 ID 和内部引用。

### 17.2 IndexedDB

建议 Object Stores：

- labMetadata
- labBlueprints
- labRuntimeStates
- labSnapshots
- simulationEvents
- labTemplates
- userPreferences
- secretReferences

迁移流程：读取、校验、逐版本迁移、重新校验、原子提交。迁移失败时保留旧版本。

### 17.3 Secrets

- 凭据通过 SecretRef 引用，不在拓扑或事件中复制明文。
- 默认导出不包含 Secret。
- 完整实验导出必须明确提示并由用户确认。
- 浏览器本地存储不应被宣传为加密保险箱。
- 只能使用模拟凭据，禁止输入真实生产密码。

## 18. 引用与语义校验

### 通用

- 所有 Lab 内引用必须存在并属于同一 Lab。
- 所有资源 ID 唯一。
- Layout 只能引用存在的资源。
- Profile 必须存在于兼容版本的 Profile Catalog。

### Machine / Runtime

- Runtime State 必须有对应 Machine Definition。
- Runtime Provider 必须支持 OS Profile。
- DC 必须是支持 AD DS 的 Server Profile。
- Workstation Profile 未实现前，不得声称可完成 Windows 11 域加入。
- PowerState / BootState 必须满足生命周期约束。

### Network

- NetworkInterface、Segment、Subnet、Device、Attachment 和 Link 的 Record Key 必须与资源 ID 一致。
- NIC.machineId 必须指向存在的 Machine；每个 NIC 必须有且只有一个 Machine Network Runtime 配置。
- machineNetworks 的键必须指向存在的 Machine；其中每个 interfaceId 必须指向归属该 Machine 的 NIC。
- Attachment endpoint、Segment、NetworkLink endpoint 和 Network Device Port 必须引用存在的资源。
- Route egress NIC 必须归属持有该 MachineNetworkConfig 的 Machine；Device Port Route 必须引用存在的设备端口。
- ARP Cache Entry 必须归属持有该 MachineNetworkConfig 的 NIC。
- 同一接口不能在不支持多接入时加入多个互斥 L2 Segment。
- 同一 L2 广播域内检测 IP / MAC 冲突。
- 不同隔离 Segment 可以使用重叠地址。
- Gateway 必须通过接口和路由模型可达。
- DNS Server 可以位于远端网段，但必须有有效路由。
- DHCP Lease 由 DHCP Service 发放和续租。

### Active Directory

- Domain.forestId 必须指向存在的 Forest。
- Forest.rootDomainId 必须指向该 Forest 的 Domain。
- Domain.namingContextPartitionId 必须指向该 Domain 的 Partition。
- DC.machineId 必须指向存在且兼容的 Windows Server Machine。
- DC.domainId 必须指向存在的 Domain。
- Replica.partitionId 和 Replica.domainControllerId 必须存在。
- Machine Domain Membership 的 Domain 和 Computer Object 必须存在。
- Computer Object 可以预先创建而没有 Machine。
- GPO Link 目标必须是可链接的 Domain / Site / OU。
- Trustee SID 必须符合目录 / 本地安全主体范围。

### Services

- ServiceInstance.hostMachineId 必须存在。
- ServiceBinding.interfaceId 必须属于 hostMachineId。
- 端口和传输协议冲突必须检测。
- 服务停止、接口 Down、路由失败、权限不足必须产生不同错误。

## 19. 第一阶段边界与验收

### 必须实现的数据模型

- Blueprint / Runtime State / Session / Layout 分离。
- Machine、NIC、Network Segment、Subnet、Network Attachment、Network Link。
- Network Device 与 Machine 分离。
- 独立 Machine Runtime Context。
- Runtime Adapter。
- 单 Forest、单 Domain、单 DC、Directory Partition 和 Replica。
- Directory Object、Security Descriptor、Group Policy 基础结构。
- Protocol Service Instance Registry。
- LabClock、Snapshot、Schema Migration。
- Command Bus 和结构化错误。

### 暂缓实现

- 多 DC 完整复制与冲突解决。
- 多 Forest / Forest Trust 的完整认证。
- 完整 Kerberos KDC / Ticket 流程。
- LDAP 全部操作和 Schema 管理。
- SMB 全部协议与 NTFS 语义。
- RPC / WinRM 完整远程调用。
- Switch VLAN 完整转发、动态路由、NAT 和 Firewall 状态机。
- Windows 11 Workstation Runtime，除非单独实现并验证对应 Profile。

### Runtime Isolation 验收

首先用两个独立 WinLab Windows Server Runtime 实例验证隔离：

- SERVER01
- SERVER02

两者必须有不同 MachineId、RuntimeId、WS State、持久化命名空间、事件序列和桌面状态。

这不宣称已完成 Windows 11 Workstation 支持。

### 第一组多机 AD 验收

Workstation Runtime Profile 完成后再执行：

- DC01：Windows Server Profile，AD DS + DNS。
- WS01：Windows Workstation Profile。
- FILE01：Windows Server Profile，File Service。
- LAN01：192.168.10.0/24。
- Domain：contoso.local。

验收：

1. 创建三台独立 Machine 和 NIC。
2. 将 NIC 连接到 LAN01。
3. 配置 IP、DNS 和 Gateway。
4. Network Engine 验证连通性。
5. DC01 创建 Forest / Domain 和第一份 Directory Replica。
6. WS01 通过 DNS、网络和认证流程加入域。
7. ADUC 创建域用户。
8. WS01 通过域身份验证。
9. FILE01 通过 SMB Service、域认证和资源授权提供共享访问。
10. 保存、重新打开并验证状态一致。
11. Reset 后恢复初始环境。
12. 停止 DC01 DNS Service 后，依赖该 DNS 的查询必须失败。

## 20. 被引用的基础类型契约

本节补齐核心 RFC 代码片段引用的叶子类型。更完整的 Windows 文件系统、注册表、协议配置和角色行为可在后续模块 Schema 中细化，但其归属边界不得改变。

### 20.1 OS Profile Catalog

~~~typescript
interface OsProfileCatalogEntry {
  id: string;
  version: string;
  machineKind: MachineKind;
  family: "windows" | "linux";
  product: string;
  edition?: string;
  runtimeProvider: "winlab" | "native-simulator";
  implementationStatus: "implemented" | "partial" | "planned" | "unsupported";
  capabilities: string[];
}
~~~

Windows Server 2025 is the currently reused WinLab profile. A Windows 11 profile must remain planned / unsupported until a separate Workstation Runtime is implemented and tested.

### 20.2 Machine-local State

~~~typescript
interface LocalSecurityState {
  users: Record<string, LocalAccountRecord>;
  groups: Record<string, LocalGroupRecord>;
  policies: Record<string, unknown>;
}

interface LocalAccountRecord {
  name: string;
  enabled: boolean;
  lockedOut: boolean;
  secretRef?: SecretRef;
  groupIds: string[];
}

interface LocalGroupRecord {
  name: string;
  members: string[];
}

interface InstalledRoleState {
  roleId: string;
  status: "installing" | "installed" | "failed" | "removed";
  installedAt?: number;
  featureIds: string[];
}

interface WindowsServiceState {
  serviceName: string;
  status: "stopped" | "start-pending" | "running" | "stop-pending" | "failed";
  startType: "automatic" | "manual" | "disabled";
  dependencies: string[];
  exitCode?: number;
}

interface FileSystemState {
  rootId: string;
  entries: Record<string, FileSystemEntry>;
}

interface FileSystemEntry {
  id: string;
  parentId?: string;
  name: string;
  kind: "file" | "directory";
  contentRef?: string;
  size?: number;
  securityDescriptorId?: SecurityDescriptorId;
}

interface RegistryState {
  hives: Record<string, RegistryKeyState>;
}

interface RegistryKeyState {
  path: string;
  values: Record<string, DirectoryAttributeValue[]>;
  subKeys: string[];
}

interface EventLogState {
  channels: Record<string, EventLogChannelState>;
}

interface EventLogChannelState {
  enabled: boolean;
  records: EventLogRecord[];
}

interface EventLogRecord {
  recordId: number;
  provider: string;
  eventId: number;
  level: "information" | "warning" | "error" | "critical";
  simulatedAt: number;
  message: string;
  data?: Record<string, string | number | boolean>;
}
~~~

### 20.3 Network Device Runtime

~~~typescript
interface NetworkDeviceRuntimeState {
  deviceId: NetworkDeviceId;
  powerState: "off" | "booting" | "running" | "failed";
  ports: Record<NetworkDevicePortId, NetworkDevicePortRuntimeState>;
  macForwardingTable: MacForwardingEntry[];
  routes: RouteEntry[];
  firewallRules?: FirewallRule[];
  revision: number;
}

interface NetworkDevicePortRuntimeState {
  adminState: "up" | "down";
  operState: "up" | "down";
  addresses: IpAddressAssignment[];
  vlanMode?: "access" | "trunk";
  accessVlanId?: number;
  allowedVlanIds?: number[];
}

interface MacForwardingEntry {
  macAddress: string;
  portId: NetworkDevicePortId;
  vlanId?: number;
  learnedAtSimulated: number;
}

interface FirewallRule {
  id: string;
  action: "allow" | "deny";
  direction: "inbound" | "outbound" | "forward";
  protocol: "any" | "tcp" | "udp" | "icmp";
  source?: string;
  destination?: string;
  destinationPort?: number;
  enabled: boolean;
}
~~~

### 20.4 Protocol Service Configuration

~~~typescript
type ServiceConfiguration =
  | { kind: "dns"; zones: DnsZoneConfiguration[]; forwarders: string[] }
  | { kind: "dhcp"; scopes: DhcpScopeConfiguration[] }
  | { kind: "ldap"; partitionIds: DirectoryPartitionId[] }
  | { kind: "kerberos-kdc"; domainId: DomainId }
  | { kind: "smb"; shares: SmbShareConfiguration[] }
  | { kind: "rpc" }
  | { kind: "winrm"; authenticationMethods: string[] };

type DnsZoneConfiguration =
  | {
      kind: "file-backed";
      zoneName: string;
      records: DnsRecord[];
    }
  | {
      kind: "ad-integrated";
      zoneName: string;
      partitionId: DirectoryPartitionId;
      zoneObjectId: DirectoryObjectId;
    };

interface DnsRecord {
  name: string;
  type: "A" | "AAAA" | "CNAME" | "PTR" | "MX" | "SRV" | "TXT" | "NS";
  values: string[];
  ttlSeconds: number;
}

interface DhcpScopeConfiguration {
  id: string;
  name: string;
  network: string;
  rangeStart: string;
  rangeEnd: string;
  subnetMask: string;
  options: Record<string, string | number>;
}

interface SmbShareConfiguration {
  name: string;
  path: string;
  shareSecurityDescriptorId?: SecurityDescriptorId;
}

type ServiceRuntimeData =
  | { kind: "dns"; cacheEntries: DnsCacheEntry[] }
  | { kind: "dhcp"; leases: Record<string, DhcpLeaseRecord> }
  | { kind: "ldap"; activeBinds: number }
  | { kind: "kerberos-kdc"; issuedTicketIds: string[] }
  | { kind: "smb"; sessions: SmbSessionRecord[] }
  | { kind: "rpc" | "winrm" };

interface DnsCacheEntry {
  queryName: string;
  queryType: string;
  values: string[];
  expiresAtSimulated: number;
}

interface SmbSessionRecord {
  id: string;
  clientMachineId: MachineId;
  authenticatedPrincipalSid?: string;
  shareName: string;
  connectedAtSimulated: number;
}

interface SecretRef {
  id: SecretId;
  purpose: string;
  format: "simulated";
}

interface DhcpLeaseRecord {
  id: string;
  machineId: MachineId;
  interfaceId: NetworkInterfaceId;
  address: string;
  expiresAtSimulated: number;
  state: "active" | "expired" | "released" | "declined";
}
~~~

DNS 的 AD-integrated Zone 不得同时在 DNS Service 和 Directory Replica 中保存两份独立可写的 Record 集合。DNS Service 通过指定 Partition / Replica 读取并服务这些记录。

### 20.5 Directory Replication Metadata

~~~typescript
interface AttributeReplicationMetadata {
  objectId: DirectoryObjectId;
  attributeName: string;
  version: number;
  originatingChangeTime: number;
  originatingInvocationId: string;
  originatingUsn: number;
  localUsn: number;
}
~~~

### 20.6 AD Sites 与 SYSVOL

~~~typescript
interface AdSiteState {
  id: AdSiteId;
  name: string;
  description?: string;
}

interface AdSiteSubnetMapping {
  id: string;
  networkSubnetId: SubnetId;
  siteId: AdSiteId;
}

interface SysvolReplicaState {
  domainControllerId: DomainControllerId;
  files: Record<string, SysvolFileState>;
  version: number;
}

interface SysvolFileState {
  path: string;
  contentRef?: string;
  contentBase64?: string;
  version: number;
  modifiedAt: number;
}
~~~

SYSVOL 文件内容属于每台 DC 的文件 / SYSVOL Replica State。多 DC SYSVOL 复制语义在后续 RFC 中定义。

~~~typescript
interface DirectoryIndexes {
  groupPolicies: Record<GroupPolicyId, GroupPolicyDefinition>;
  trusts: Record<string, TrustRelationship>;
  sites: Record<AdSiteId, AdSiteState>;
  adSiteSubnetMappings: Record<string, AdSiteSubnetMapping>;
  fsmoAssignments: Record<string, FsmoRoleAssignment>;
}
~~~

DirectoryIndexes 是从 Directory Replica 中权威 AD 对象属性重建的内存索引 / 只读投影，不进入 LabRuntimeState 的持久化权威数据。更新目录对象后必须使相关索引失效并重建。

### 20.7 Runtime Bridge Contracts

~~~typescript
interface MachineLocalState {
  powerState: MachinePowerState;
  bootState: OsBootState;
  system: MachineSystemState;
  localSecurity: LocalSecurityState;
  installedRoles: Record<string, InstalledRoleState>;
  windowsServices: Record<string, WindowsServiceState>;
  filesystem: FileSystemState;
  registry: RegistryState;
  eventLog: EventLogState;
  extensions: Record<string, unknown>;
}

interface RuntimeHandle {
  readonly runtimeId: string;
  readonly machineId: MachineId;
  readonly opaque: true;
}

type MachineOsCommand =
  | { kind: "powershell"; line: string }
  | { kind: "cmd"; line: string }
  | { kind: "ui-action"; applicationId: string; action: string; payload?: unknown };

interface CommandResult {
  ok: boolean;
  output?: unknown;
  error?: {
    code: string;
    message: string;
    details?: unknown;
  };
  eventIds?: SimulationEventId[];
}

interface RuntimeEvent {
  runtimeId: string;
  machineId: MachineId;
  type: string;
  simulatedAt: number;
  payload: unknown;
}

interface TopologyAnnotation {
  id: string;
  text: string;
  x: number;
  y: number;
  color?: string;
}
~~~

RuntimeHandle 是进程内 opaque handle，不进入持久化结构。MachineLocalState 只包含该 Runtime 拥有的本地 OS 状态；共享网络配置通过 Lab Network Engine 读取和修改，不复制到 Runtime Provider Snapshot。

## 21. 后续 RFC

- RFC 002 — WinLab Runtime Isolation：Machine Context、iframe、MessageChannel、状态桥接和多实例生命周期。
- RFC 003 — Network Engine：L2 Segment、NIC Attachment、L3 Route、数据包路径和可达性。
- RFC 004 — Active Directory Model：Directory Schema、Partition、Replica、GPO、ACL、Trust。
- RFC 005 — Protocol Services：DNS、DHCP、LDAP、Kerberos、SMB、RPC。
- RFC 006 — Persistence and Snapshot：IndexedDB、Checkpoint、Restore、Reset 和迁移。

RFC 002 开始前，必须接受本 RFC 的状态所有权和 Runtime 边界。数据模型目标是：**单一权威来源、稳定引用、无重复关系、可校验、可迁移和可扩展。**
