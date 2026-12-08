# RFC 001 — AD Lab Core Data Model

> 状态：Draft  
> 版本：0.1  
> 范围：Lab、Machine、Network、Domain、Runtime 的核心对象、引用关系、状态所有权和持久化边界。  
> 关联文档：[架构与产品基线](./README.md)

## 1. 摘要

本 RFC 定义 AD Lab 的规范数据模型。目标不是尽快把界面画出来，而是建立一个可以承载多台独立 Windows 主机、多网卡、多网络、多个域控制器和协议服务的稳定模型。

最重要的决定：

- Lab 是持久化与生命周期边界。
- Blueprint 描述实验环境的资源定义。
- Runtime State 描述当前实际模拟状态。
- Session 描述正在运行的执行上下文，不序列化。
- Topology Layout 只保存画布布局，不拥有网络语义。
- Machine、Network、Forest、Domain、Domain Controller 和 Directory Replica 是不同实体。
- GUI、PowerShell 和协议服务通过命令与服务接口改变状态，不直接修改彼此内部对象。

## 2. 术语

| 术语 | 定义 |
|---|---|
| Lab | 一个完整的实验环境及其生命周期边界 |
| Blueprint | Lab 的资源规格、网络布线和初始配置定义 |
| Runtime State | 当前机器、网络、目录和服务的可变状态 |
| Session | 当前浏览器中的运行时句柄、订阅和活动机器 |
| Machine | 一台独立的模拟计算机 |
| Network Interface（NIC） | Machine 或 Network Device 上的接口 |
| Network Segment | 二层广播域 / 虚拟 LAN |
| Subnet | 三层 IP 前缀，附着在 L2 Segment 上 |
| Forest | AD 森林逻辑边界 |
| Domain | AD 域逻辑边界和命名上下文 |
| Domain Controller（DC） | 承载一个或多个目录副本的 Machine |
| Directory Replica | 某台 DC 上的目录分区副本 |
| Computer Object | AD 目录中的计算机账户，不等于实际 Machine |
| Runtime Provider | 提供某种机器桌面和 OS 模拟能力的适配器 |

## 3. 不可破坏的架构不变量

1. 每个资源有稳定、不可变的 ID；显示名称不能作为外键。
2. 所有资源引用必须能在同一个 Lab 中解析，跨 Lab 引用必须显式定义。
3. Machine 与 AD Computer Object 永远是不同实体。
4. 一台 Machine 可以没有域成员关系；一个预创建 Computer Object 可以没有对应 Machine。
5. Forest、Domain、Domain Controller 和 Directory Replica 必须分别建模。
6. 一个 Domain 可以有多个 DC；每个 DC 对同一目录分区持有自己的 Replica。
7. NIC、L2 Segment、L3 Subnet、Router 和 Link 不能合并为一个含义不清的 Network 对象。
8. IP、DNS Client、Route、DHCP Lease 等 OS 网络配置属于 Machine Runtime State；物理/逻辑布线属于 Blueprint。
9. DNS Zone 属于 DNS Server Service；AD-integrated 属性表达其目录复制关系，不意味着 DNS 数据直接等于 Domain 对象。
10. 拓扑节点位置、画布缩放和面板状态不能改变机器或网络语义。
11. Machine Runtime 之间不能直接读取对方内部状态；跨机操作必须经过 Network Engine 和目标服务。
12. GUI 与 PowerShell 必须调用同一套应用命令和状态变更逻辑。
13. 任何可保存状态都必须可序列化；DOM、iframe、Worker、MessagePort、函数和订阅句柄不进入 Lab Package。
14. 所有持久化结构必须有版本号和迁移策略。
15. 未实现的 Windows / AD 行为必须显式返回 NotSupported，而不是伪造成功。

## 4. 四种不同的数据边界

### 4.1 Lab Blueprint

Blueprint 描述实验中有哪些资源，以及它们如何连接。

包括：

- Machine Definitions
- Network Interface Definitions
- Network Segments
- Subnets
- Network Devices
- Network Links / Attachments
- 初始机器规格
- 实验场景定义
- 拓扑布局引用

Blueprint 不保存运行时 iframe、PowerShell Session 或 DOM。

### 4.2 Lab Runtime State

Runtime State 描述当前环境实际处于什么状态。

包括：

- 每台机器的电源、启动和 OS 状态
- Hostname、Workgroup / Domain Membership
- 本地账户、文件系统、注册表、服务、角色
- 每张 NIC 当前的 IP、DNS、DHCP 和接口状态
- 路由表、ARP Cache、DHCP Lease
- Forest、Domain、Directory Replica
- DNS / DHCP / SMB 等服务状态
- 实验任务进度和事件序列

### 4.3 Lab Session

Session 是浏览器当前运行实例，不持久化：

- activeMachineId
- Runtime Adapter handles
- iframe references
- MessageChannel ports
- Web Worker handles
- UI subscriptions
- 当前打开的辅助面板

重新加载页面时，Session 根据 Blueprint 和 Runtime State 重建。

### 4.4 Topology Layout

Layout 是资源关系的可视化投影：

- 节点位置、尺寸、分组
- 画布 viewport
- 标签显示偏好
- 辅助注释和装饰形状
- 语义边的视觉样式覆盖

真实网络关系来自 Blueprint 中的 NIC、Link、Attachment 和 Segment，而不是 React Flow 的 edges 数组。

## 5. Lab Package

导出文件必须包含可重建环境所需的数据，但不包含运行时句柄。

~~~typescript
type Id<T extends string> = string & { readonly __kind: T };

type LabId = Id<"Lab">;
type MachineId = Id<"Machine">;
type NetworkInterfaceId = Id<"NetworkInterface">;
type NetworkSegmentId = Id<"NetworkSegment">;
type SubnetId = Id<"Subnet">;
type NetworkDeviceId = Id<"NetworkDevice">;
type NetworkLinkId = Id<"NetworkLink">;
type ForestId = Id<"Forest">;
type DomainId = Id<"Domain">;
type DomainControllerId = Id<"DomainController">;
type DirectoryPartitionId = Id<"DirectoryPartition">;
type DirectoryObjectId = Id<"DirectoryObject">;
type ServiceInstanceId = Id<"ServiceInstance">;

interface LabPackage {
  format: "ad-lab";
  schemaVersion: number;
  engineCompatibility: {
    min: string;
    tested: string;
  };
  metadata: LabMetadata;
  blueprint: LabBlueprint;
  state: LabRuntimeState;
  layout: TopologyLayout;
  snapshots: LabSnapshotMetadata[];
}

interface LabMetadata {
  id: LabId;
  name: string;
  description?: string;
  createdAt: number;
  updatedAt: number;
  revision: number;
  tags: string[];
}

interface LabBlueprint {
  labId: LabId;
  machines: Record<MachineId, MachineDefinition>;
  networkInterfaces: Record<NetworkInterfaceId, NetworkInterfaceDefinition>;
  networkSegments: Record<NetworkSegmentId, NetworkSegmentDefinition>;
  subnets: Record<SubnetId, SubnetDefinition>;
  networkDevices: Record<NetworkDeviceId, NetworkDeviceDefinition>;
  networkLinks: Record<NetworkLinkId, NetworkLinkDefinition>;
  scenario?: ScenarioDefinition;
}
~~~

ID 使用不透明稳定标识。TypeScript 品牌类型只提供编译期区分，序列化后仍为字符串。禁止使用数组下标、hostname 或显示名称作为资源主键。

## 6. Machine 模型

### 6.1 Machine Definition

Machine Definition 描述机器规格，不是当前运行状态。

~~~typescript
type MachineKind =
  | "windows-server"
  | "windows-workstation"
  | "linux-host"
  | "network-appliance";

interface MachineDefinition {
  id: MachineId;
  labId: LabId;
  displayName: string;
  kind: MachineKind;

  osProfile: {
    profileId: string;
    family: "windows" | "linux" | "network-os";
    product: string;
    version: string;
    edition?: string;
    runtimeProvider: "winlab" | "native-simulator";
  };

  hardware: {
    vcpu: number;
    memoryMB: number;
    diskMB?: number;
  };

  networkInterfaceIds: NetworkInterfaceId[];
  tags: string[];
}
~~~

注意：

- displayName 是画布和机器选择器显示名称。
- Windows Hostname 是 OS Runtime State，可在 PowerShell 中修改。
- OS Profile 描述模拟能力，不代表真正启动了对应 Microsoft OS。
- CPU / Memory 是模拟配置，不能暗示浏览器实际分配了对应虚拟硬件。

### 6.2 Machine Runtime State

~~~typescript
type PowerState =
  | "stopped"
  | "starting"
  | "running"
  | "stopping"
  | "error";

interface MachineRuntimeState {
  machineId: MachineId;
  revision: number;
  powerState: PowerState;

  system: {
    hostname: string;
    workgroup?: string;
    domainMembership: DomainMembershipState;
    bootState: "off" | "booting" | "ready" | "restarting" | "failed";
    timeZone?: string;
    clockOffsetMs?: number;
  };

  network: MachineNetworkState;
  localSecurity: LocalSecurityState;
  installedRoles: Record<string, InstalledRoleState>;
  services: Record<ServiceInstanceId, ServiceRuntimeState>;

  filesystem: FileSystemState;
  registry: RegistryState;
  eventLog: EventLogState;
  extensions: Record<string, unknown>;
}
~~~

本地用户、组和本地安全策略属于 Machine Runtime。本地状态与域状态不能混用。

域用户、域组、OU、GPO 和域 ACL 属于 Directory Replica。不能因为 WinLab 当前把 AD 放在 WS.state.ad，就继续把它当成最终的多机数据模型。

## 7. NIC、Network Segment 与 Subnet

### 7.1 Network Interface Definition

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

NIC 的硬件身份和拓扑连接属于 Blueprint；IP、DNS 和接口运行状态属于 Runtime State。

### 7.2 Network Segment

Network Segment 表示二层广播域 / 虚拟 LAN。

~~~typescript
interface NetworkSegmentDefinition {
  id: NetworkSegmentId;
  labId: LabId;
  name: string;
  kind: "ethernet" | "isolated";
  mtu: number;
  description?: string;
}
~~~

### 7.3 Subnet

Subnet 是 L3 地址前缀，不是二层网络本身。

~~~typescript
interface SubnetDefinition {
  id: SubnetId;
  labId: LabId;
  segmentId: NetworkSegmentId;
  cidr: string;
  addressFamily: "ipv4" | "ipv6";
  description?: string;
}
~~~

一个 Segment 可以承载多个 Subnet。Gateway 不属于 Subnet 的固定字段；默认网关应体现为机器或路由器接口上的 Route。

### 7.4 Network Link

~~~typescript
type NetworkEndpoint =
  | { kind: "machine-nic"; interfaceId: NetworkInterfaceId }
  | { kind: "network-device-port"; deviceId: NetworkDeviceId; portId: string }
  | { kind: "network-segment"; segmentId: NetworkSegmentId };

interface NetworkLinkDefinition {
  id: NetworkLinkId;
  labId: LabId;
  a: NetworkEndpoint;
  b: NetworkEndpoint;
  enabled: boolean;
  properties?: {
    latencyMs?: number;
    bandwidthMbps?: number;
    packetLossPercent?: number;
  };
}
~~~

第一阶段可以支持 NIC 直接连接 Network Segment。后续增加 Switch 时，NIC 连接 Switch Port，由 Switch 的 VLAN / Forwarding 逻辑决定二层转发。Router 则通过不同接口连接不同 Segment，并拥有独立路由表。

一个视觉连接边不能直接解释为“两个机器在同一 IP 子网”。真实通信还需要接口状态、IP 前缀、路由和服务监听。

### 7.5 NIC Runtime State

~~~typescript
interface MachineNetworkState {
  interfaces: Record<NetworkInterfaceId, NetworkInterfaceRuntimeState>;
  routes: RouteEntry[];
}

interface NetworkInterfaceRuntimeState {
  interfaceId: NetworkInterfaceId;
  adminState: "up" | "down";
  dhcp: {
    enabled: boolean;
    leaseId?: string;
    state: "disabled" | "discovering" | "bound" | "renewing" | "failed";
  };
  addresses: IpAddressAssignment[];
  dnsServers: string[];
  searchSuffixes: string[];
}

interface IpAddressAssignment {
  address: string;
  prefixLength: number;
  origin: "static" | "dhcp" | "link-local";
  preferred: boolean;
}

interface RouteEntry {
  destination: string;
  nextHop?: string;
  interfaceId: NetworkInterfaceId;
  metric: number;
  origin: "connected" | "static" | "dhcp" | "system";
}
~~~

校验规则：

- 同一二层广播域中不得出现冲突 IP。
- IP 地址必须符合接口所在 Segment 的可达 Subnet，除非明确配置特殊场景。
- Gateway 必须能通过该接口到达。
- DNS Server 可以位于远端网段，但必须存在有效路由。
- DHCP Lease 由 DHCP Service 分配，不能由 UI 随意写入。
- DNS 查询必须经过客户端配置的 DNS Server 和网络可达性检查。

## 8. Network Device 扩展

Machine 是运行 Windows / Linux OS 的计算机；Router、Switch、Firewall 是网络设备。两者不应混成同一个 Machine 类型。

~~~typescript
type NetworkDeviceKind = "router" | "switch" | "firewall";

interface NetworkDeviceDefinition {
  id: NetworkDeviceId;
  labId: LabId;
  displayName: string;
  kind: NetworkDeviceKind;
  ports: NetworkDevicePortDefinition[];
  profileId: string;
}

interface NetworkDevicePortDefinition {
  id: string;
  name: string;
  macAddress?: string;
}
~~~

设备运行状态单独保存，例如：

- Router：接口地址、路由表、NAT 和 ACL。
- Switch：端口状态、VLAN、Access / Trunk、MAC Forwarding Table。
- Firewall：接口、Zone、规则和连接状态。

第一版可以不实现 Switch / Router 的完整转发，但数据模型不能阻止后续添加。

## 9. Forest、Domain 与 Domain Controller

### 9.1 Forest

Forest 是 AD 的最高逻辑边界，拥有一个 Schema 和 Configuration 命名上下文，并包含一个或多个 Domain。

~~~typescript
interface ForestState {
  id: ForestId;
  dnsRoot: string;
  rootDomainId: DomainId;
  domainIds: DomainId[];
  schemaPartitionId: DirectoryPartitionId;
  configurationPartitionId: DirectoryPartitionId;
  trustIds: string[];
  forestFunctionalLevel?: string;
}
~~~

### 9.2 Domain

~~~typescript
interface DomainState {
  id: DomainId;
  forestId: ForestId;
  dnsName: string;
  netbiosName: string;
  domainSid: string;
  domainGuid: string;
  partitionId: DirectoryPartitionId;
  domainControllerIds: DomainControllerId[];
  functionalLevel?: string;
}
~~~

Domain 表示逻辑域和命名上下文，不代表某一台 DC。

### 9.3 Domain Controller

~~~typescript
interface DomainControllerState {
  id: DomainControllerId;
  machineId: MachineId;
  domainId: DomainId;
  siteId?: string;
  isGlobalCatalog: boolean;
  fsmoRoles: string[];
  replicaIds: DirectoryReplicaId[];
  ntdsServiceState: "running" | "stopped" | "failed";
}
~~~

Domain Controller 必须关联一台真实存在于当前 Lab 的 Machine。该 Machine 必须具备支持 AD DS 的 Windows Server Profile，且 AD DS 角色已安装并完成提升。

### 9.4 Machine Domain Membership

~~~typescript
type DomainMembershipState =
  | { kind: "workgroup"; workgroupName: string }
  | {
      kind: "domain";
      domainId: DomainId;
      computerObjectId: DirectoryObjectId;
      secureChannel: "unknown" | "healthy" | "broken";
      joinedAt: number;
    };
~~~

Computer Object 可以预先创建而不对应正在运行的 Machine。实际机器加入域成功后，Machine Runtime State 才建立域成员关系。

不要把创建 Computer Object 和执行 Domain Join 合并成同一个动作。

## 10. Directory Partition 与 Replica

这是多 DC 扩展最重要的边界。

### 10.1 Directory Partition

Partition 是目录数据的逻辑命名上下文，例如：

- Domain Naming Context
- Configuration Naming Context
- Schema Naming Context
- Application Naming Context

### 10.2 Directory Replica

每台 Domain Controller 对其承载的 Partition 持有自己的 Replica。

~~~typescript
interface DirectoryReplicaState {
  id: DirectoryReplicaId;
  partitionId: DirectoryPartitionId;
  domainControllerId: DomainControllerId;

  objects: Record<DirectoryObjectId, DirectoryObject>;
  relationships: Record<DirectoryRelationshipId, DirectoryRelationship>;
  securityDescriptors: Record<SecurityDescriptorId, SecurityDescriptor>;

  invocationId: string;
  highestCommittedUsn: number;
  upToDatenessVector: Record<string, number>;
  attributeReplicationMetadata: Record<string, AttributeReplicationMetadata>;
}
~~~

单 DC 第一阶段只有一个 Replica。多 DC 阶段由 Replication Engine 维护每台 DC 的副本、复制队列和元数据。

禁止使用“所有 DC 共用一个可变对象数组”的方式伪造复制。否则无法学习复制延迟、复制失败、USN、Invocation ID 和冲突处理。

## 11. Directory Object 模型

目录对象使用稳定 Object ID、Object GUID、DN 和类型化属性。

~~~typescript
type DirectoryObject =
  | UserDirectoryObject
  | GroupDirectoryObject
  | ComputerDirectoryObject
  | OrganizationalUnitObject
  | ContainerObject
  | GroupPolicyObject
  | ForeignSecurityPrincipalObject;

interface DirectoryObjectBase {
  id: DirectoryObjectId;
  objectGuid: string;
  objectSid?: string;
  objectClass: string;
  distinguishedName: string;
  parentId?: DirectoryObjectId;
  createdAt: number;
  modifiedAt: number;
  securityDescriptorId?: SecurityDescriptorId;
  extensionAttributes?: Record<string, unknown>;
}
~~~

### User

至少包含：

- sAMAccountName
- userPrincipalName
- displayName
- enabled / lockedOut
- password policy state
- badPwdCount
- manager reference
- department / title 等属性

密码等敏感模拟数据通过 Secret Reference 管理，不放入普通事件日志或拓扑数据。

### Group

至少包含：

- sAMAccountName
- scope：Global / DomainLocal / Universal
- category：Security / Distribution

组成员关系应使用显式 Directory Relationship 或统一链接表作为唯一来源。GUI 显示的 member / memberOf 可以从关系投影，不能在两个对象上各维护一份可独立修改的数组。

### Computer Object

至少包含：

- sAMAccountName（通常以 $ 结尾）
- dNSHostName
- operatingSystem
- operatingSystemVersion
- enabled

Computer Object 是目录对象；实际机器的域成员状态由 Machine Runtime 保存。

### OU / Container / GPO

- OU 和 Container 具有父子层级。
- GPO 是目录对象和策略内容的组合。
- GPO Link 是单独关系，指向 Domain、Site 或 OU。
- GPO Link 的顺序、Enforced 和 Disabled 状态必须独立建模。

## 12. Directory Relationship 与 Security Descriptor

不要把所有关系都塞进对象的任意 JSON 属性。

关系至少需要类型：

- group-membership
- manager
- gpo-link
- trust
- delegation
- foreign-security-principal

~~~typescript
interface DirectoryRelationship {
  id: DirectoryRelationshipId;
  kind: string;
  sourceObjectId: DirectoryObjectId;
  targetObjectId: DirectoryObjectId;
  metadata?: Record<string, unknown>;
}
~~~

ACL 应使用独立 Security Descriptor：

~~~typescript
interface SecurityDescriptor {
  id: SecurityDescriptorId;
  ownerSid?: string;
  groupSid?: string;
  dacl: AccessControlEntry[];
  sacl?: AccessControlEntry[];
}

interface AccessControlEntry {
  type: "allow" | "deny";
  trusteeSid: string;
  rights: string[];
  inherited: boolean;
  inheritanceFlags?: string[];
  propagationFlags?: string[];
}
~~~

后续可以扩展 AD 权限枚举、Generic Rights、Object-Specific ACE 和继承计算，而不必重写 Directory Object。

## 13. Services 与 Protocol Boundary

DNS、DHCP、LDAP、Kerberos、SMB 和 RPC 是服务，不是直接跨机器读写的全局函数。

~~~typescript
interface ServiceInstanceDefinition {
  id: ServiceInstanceId;
  hostMachineId: MachineId;
  serviceType: string;
  bindings: ServiceBinding[];
}

interface ServiceBinding {
  interfaceId: NetworkInterfaceId;
  address?: string;
  port: number;
  transport: "tcp" | "udp";
}
~~~

具体服务状态由服务自己的类型化模型保存：

- DNS：Zones、Records、Forwarders、SRV Records、Dynamic Updates。
- DHCP：Scopes、Options、Reservations、Leases。
- LDAP：目录查询端点、Bind、Search、权限检查。
- Kerberos：KDC、Realm、Tickets、时间偏差和认证结果。
- SMB：Shares、Share ACL、NTFS ACL、Session。

DNS 查询、LDAP 查询和 SMB 访问必须经过：

1. 客户端 Runtime。
2. 客户端协议模块。
3. Network Engine。
4. 目标机器上的 Service Binding。
5. 目标服务的请求处理。
6. 响应通过网络路径返回。

这保证网络中断、错误 DNS、错误路由、服务停止和权限不足都能产生正确的失败原因。

## 14. Runtime Adapter 与 WinLab

### 14.1 Runtime Contract

~~~typescript
interface RuntimeAdapter {
  mount(input: RuntimeMountInput): Promise<RuntimeHandle>;
  unmount(handle: RuntimeHandle): Promise<void>;

  getSnapshot(handle: RuntimeHandle): Promise<MachineRuntimeState>;
  restoreSnapshot(
    handle: RuntimeHandle,
    snapshot: MachineRuntimeState
  ): Promise<void>;

  dispatch(
    handle: RuntimeHandle,
    command: MachineCommand
  ): Promise<CommandResult>;

  subscribe(
    handle: RuntimeHandle,
    listener: (event: RuntimeEvent) => void
  ): () => void;
}
~~~

Runtime Handle 是进程内句柄，不序列化。

### 14.2 WinLab 当前结构与迁移

当前 Fork 的实现事实：

- window.WS 是全局入口。
- WS.state 是单份 JSON 可序列化状态。
- js/core/state.js 使用固定 localStorage key：ws2025lab.state.v1。
- 模型通过 WS.store.init() 注册状态切片。
- js/model/network.js 当前注释限定为一个模拟 LAN 和一个 adapter 的模型。
- js/model/ad.js 当前将 Forest / Domain / Directory Objects 放在当前 Server 的 state.ad。
- Hyper-V Guest 是简化 Guest 流程，不是完整独立 WinLab Runtime。

### 14.3 过渡方案

第一阶段使用每台 Machine 一个独立 iframe：

- 每个 iframe 有独立的 window.WS 和 DOM。
- Runtime URL 显式携带 labId、machineId、runtimeId。
- localStorage key 改为按 Lab / Machine 命名空间，例如 adlab:<labId>:<machineId>:winlab:v1。
- 宿主和 iframe 使用 typed MessageChannel。
- 消息必须有协议版本、请求 ID、消息类型和结构化 payload。
- 不允许通过消息执行任意 JavaScript。
- 宿主只向当前 Runtime 发送它有权限处理的命令。
- 跨机器访问只能通过 Network / Domain / Protocol Engine。

之后再把 WinLab 模型从全局单例重构成可实例化的 Machine Context。迁移过程必须保持现有单机 WinLab 的行为和测试。

## 15. Command Bus 与 Event Model

所有状态变化都应经过应用命令。

~~~typescript
interface CommandEnvelope<TType extends string, TPayload> {
  commandId: string;
  correlationId: string;
  labId: LabId;
  machineId?: MachineId;
  type: TType;
  payload: TPayload;
  issuedAt: number;
  expectedRevision?: number;
}
~~~

典型命令：

- machine.create
- machine.powerOn
- machine.setHostname
- network.attachInterface
- network.configureIPv4
- network.setDnsServers
- role.install
- ad.promoteForest
- ad.joinDomain
- ad.createUser
- ad.addGroupMember
- gpo.link
- service.start
- service.stop

GUI 和 PowerShell 最终调用相同应用命令。PowerShell 负责解析命令和输出 Windows 风格结果，不能拥有另一份独立业务状态。

每条成功命令产生事件：

~~~typescript
interface SimulationEvent {
  eventId: string;
  commandId: string;
  correlationId: string;
  labId: LabId;
  machineId?: MachineId;
  sequence: number;
  occurredAt: number;
  type: string;
  payload: unknown;
}
~~~

事件用于 UI 更新、实验验收、调试和审计。事件日志不应包含明文密码或 Secret。

命令失败应返回结构化错误，例如：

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

## 16. Lab State 与 Snapshot

### 16.1 Lab Runtime State

~~~typescript
interface LabRuntimeState {
  labId: LabId;
  revision: number;

  machines: Record<MachineId, MachineRuntimeState>;
  networkDevices: Record<NetworkDeviceId, NetworkDeviceRuntimeState>;

  forests: Record<ForestId, ForestState>;
  domains: Record<DomainId, DomainState>;
  domainControllers: Record<DomainControllerId, DomainControllerState>;
  directoryReplicas: Record<DirectoryReplicaId, DirectoryReplicaState>;

  services: Record<ServiceInstanceId, ServiceRuntimeState>;
  scenarioProgress?: ScenarioProgress;
  eventSequence: number;
}
~~~

实际实现可按模块拆分存储，但语义上必须保持明确的所有权。

### 16.2 Snapshot

~~~typescript
interface LabSnapshot {
  id: string;
  labId: LabId;
  createdAt: number;
  reason: "manual" | "auto" | "before-reset" | "lab-start";
  blueprintRevision: number;
  stateRevision: number;
  package: LabPackage;
}
~~~

必须区分：

- Save：持久化当前状态。
- Checkpoint：创建可恢复时间点。
- Reset：恢复初始模板或指定 Checkpoint。
- Duplicate：复制 Lab，并重新映射所有资源 ID 和内部引用。

快照不能只保存当前选中的 Machine；必须能恢复整个 Lab 的机器、网络、域、服务和进度状态。

## 17. Topology Layout

~~~typescript
interface TopologyLayout {
  nodes: Record<string, {
    x: number;
    y: number;
    width?: number;
    height?: number;
    groupId?: string;
  }>;

  groups: Record<string, {
    label: string;
    color?: string;
  }>;

  viewport: {
    x: number;
    y: number;
    zoom: number;
  };

  annotations: TopologyAnnotation[];
}
~~~

React Flow 的 Node ID 应对应资源 ID；Edge ID 应对应 Network Link / Attachment ID 或其稳定投影 ID。

禁止把 React Flow 的 nodes / edges JSON 直接当成整个 Lab 的数据库。

## 18. 校验规则

Blueprint 和 Runtime State 必须经过 Zod Schema 与语义校验。

### 引用完整性

- 每个 Machine、NIC、Segment、Subnet、Domain 和 Replica 都属于当前 Lab。
- NIC 的 machineId 必须指向存在的 Machine。
- Link Endpoint 必须指向存在的 NIC、Network Port 或 Segment。
- Subnet 的 segmentId 必须存在。
- Domain 的 forestId 和 partitionId 必须存在。
- DC 的 machineId 和 domainId 必须存在。
- Replica 的 partitionId 和 domainControllerId 必须存在。
- Layout 只能引用仍然存在的资源。

### 网络一致性

- 同一接口不能有多个互相冲突的 L2 Attachment。
- MAC 地址在 Lab 中必须唯一，除非实验明确测试冲突。
- 同一广播域和地址族内不能存在冲突 IP，除非实验明确允许。
- IP 前缀、Gateway 和 Route 必须通过语义校验。
- DNS Server 地址必须可解析为一个目标端点，运行时再判断可达性。

### AD 一致性

- Domain Controller 必须绑定 Machine。
- DC 必须安装 AD DS 并成功提升。
- Machine Domain Membership 引用的 Domain 和 Computer Object 必须存在。
- Computer Object 预创建时可以没有 Machine 绑定。
- GPO Link 目标必须是可链接对象。
- Group Membership 不能引用不存在的目录对象。
- Directory Replica 必须属于一个 DC 和一个 Partition。
- 多 DC 的目录写入必须通过指定 DC 的 Replica，再由 Replication Engine 传播。

### 运行时一致性

- Runtime State 不能包含 Blueprint 中不存在的 Machine。
- 已停止机器不能继续处理 OS 命令。
- 服务必须绑定到有效接口和端口。
- 服务不可达与网络不可达必须区分。
- 运行时错误不得悄悄修改 Blueprint。

## 19. Persistence 与 Schema Migration

第一阶段使用 IndexedDB。

建议对象仓库：

- labMetadata
- labBlueprints
- labRuntimeStates
- labSnapshots
- labEvents
- labTemplates
- userPreferences

每个 Lab Package 有 schemaVersion 和 engineCompatibility。

升级流程：

1. 读取 package。
2. 验证 format 和 schemaVersion。
3. 逐版本执行纯数据迁移。
4. 使用当前 Zod Schema 校验。
5. 执行引用完整性和语义校验。
6. 成功后再写入新版本。
7. 迁移失败时保留原始数据并报告错误。

导入导出支持：

- 默认导出：不包含明文 Secret。
- 可选完整实验导出：显式确认包含模拟凭据。
- 所有 Secret 都有明确的模拟数据标识。
- 不将凭据写入事件日志。
- 导入不可信 Lab Package 时执行大小、引用、深度和对象数量限制。

## 20. 第一阶段实现边界

第一阶段必须把数据模型和契约做对，但不需要一次实现所有协议。

### 必须支持

- Lab Blueprint / Runtime State 分离。
- Machine / NIC / Network Segment / Subnet。
- Network Link / Attachment。
- Machine 独立 Runtime Context。
- Runtime Adapter。
- 单 Forest、单 Domain、单 DC。
- Directory Object 的类型化模型。
- Machine Domain Membership。
- IndexedDB、Snapshot、Schema Migration。
- Topology Layout 独立保存。
- Command Bus 和结构化错误。

### 预留接口，后续实现

- 多 DC Directory Replication。
- Sites / Subnets。
- Forest Trust。
- Kerberos 票据和完整 KDC 流程。
- LDAP Bind / Search。
- SMB Session / Share / NTFS ACL。
- RPC / WinRM。
- Switch VLAN、Router、NAT 和 Firewall。

## 21. 核心验收样例

~~~text
Lab: basic-ad

Network:
  LAN01
    Segment: lan01-segment
    Subnet: 192.168.10.0/24

Machines:
  DC01
    OS: WinLab Server Profile
    NIC: 192.168.10.10/24
    Roles: AD DS, DNS

  WS01
    OS: Windows Workstation Profile
    NIC: 192.168.10.101/24
    Domain: contoso.local

  FILE01
    OS: Windows Server Profile
    NIC: 192.168.10.20/24
    Roles: File Server

Directory:
  Forest: contoso.local
  Domain: contoso.local
  Domain Controller: DC01
  Computer Account: WS01$
~~~

验收必须证明：

1. 三台机器拥有不同 Machine ID 和独立 Runtime State。
2. 三张 NIC 是独立实体。
3. 三张 NIC 连接同一个 L2 Segment。
4. IP 配置存在于各自机器的 Network Runtime State。
5. DC01 提升后创建 Forest / Domain 和第一份 Directory Replica。
6. WS01 Domain Join 后拥有域成员状态和对应 Computer Object。
7. FILE01 的访问通过网络路径、服务端点、域认证和资源授权检查。
8. Save / Reload / Reset 能恢复完整 Lab。
9. 关闭 DC01 DNS 服务后，依赖该 DNS 的查询应失败，而不是返回固定成功结果。

## 22. 未决事项

以下事项在 RFC 002 / 003 / 004 中进一步确定：

- WinLab iframe Runtime 的最终隔离和持久化实现。
- 多机运行时是常驻 iframe 还是按需挂载。
- Network Engine 的事件调度与时间模型。
- DHCP、DNS、Kerberos 的服务调度和缓存一致性。
- Directory Replica 的复制冲突和延迟模型。
- 文件系统、注册表和 Secret 的存储配额。
- IndexedDB 大型快照的压缩和清理策略。

本 RFC 不以“字段越多越好”为目标，而以**边界清晰、引用稳定、状态唯一、可校验、可迁移和可扩展**为目标。
