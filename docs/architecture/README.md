# AD Lab Simulator — 架构与产品基线

> 返回项目文档总入口：[docs/README.md](../README.md)  
> 状态：Draft  
> 版本：0.1  
> 本文是底层引擎架构设计入口。当前规范数据模型以 [RFC 001 v0.4](./rfc-001-core-data-model-v0.4.md) 为准；审查结论见 [RFC 001 Review](./rfc-001-review.md)。Runtime 集成边界见 [RFC 002](./rfc-002-winlab-runtime-isolation.md)，网络规范见 [RFC 003](./rfc-003-network-engine.md)，协议服务规范见 [RFC 005](./rfc-005-protocol-services.md)。

## 1. 产品定位

AD Lab 是一个以 **Windows Server 与 Active Directory 实验** 为中心的浏览器模拟环境。它不是通用在线教育平台，也不是服务器资产管理后台。

用户应能在同一个 Lab 中：

1. 创建 Windows Server、Windows Workstation 等机器。
2. 配置网卡、网络、IP、DNS 和 Gateway。
3. 启动并操作模拟 Windows 桌面。
4. 通过 Server Manager、ADUC、GPMC、DNS Manager、PowerShell 和 CMD 管理系统。
5. 创建 Forest、Domain、Domain Controller，并让其他机器加入域。
6. 观察机器之间的 DNS、认证、目录查询和文件访问行为。
7. 保存、恢复、重置整个实验环境。

**首要目标是可靠的多机器模拟底座。** UI、课程和实验任务围绕这个底座组织，不反过来决定底层数据结构。

## 2. 明确的产品边界

### 当前要做

- Windows Server / Windows Workstation 模拟。
- 多机器和多网卡。
- 可视化拓扑与网络配置。
- Active Directory 基础对象和域管理。
- WinLab 桌面与管理工具复用。
- 可验证的实验步骤。
- 本地保存、导入、导出和重置。

### 当前不做

- 完整 LMS、课程商城、排行榜、社交和 XP 系统。
- 通用 IT 资产管理平台。
- 真实 Windows 虚拟机、Hypervisor 或 RDP 服务。
- 真实 Windows Server / Domain Controller / KDC 作为运行依赖。
- 面向原生 Windows 客户端的域加入、Kerberos 认证或服务互操作。
- 第一版就完整实现所有 Windows 协议和全部 AD 行为。
- 为了展示而伪装成真实 Windows 的功能。

模拟范围必须明确标注。未实现的协议或行为不能通过静态输出冒充真实功能。

协议服务运行在 WinLab 自己的模拟网络和 Machine Runtime 中。目标是在明确声明的教学子集中，尽可能忠实地模拟 AD 对象、协议状态机、权限检查和错误行为；不是实现可供真实 Windows 客户端使用的 Windows Server。正常开发、CI 和发布验收不依赖真实 Windows Server 或外部域控。协议正确性通过 RFC / Microsoft Open Specifications、独立测试向量、独立构造的报文样本、异常与重放测试，以及多机器端到端实验验证。真实 Windows 互操作只能作为自愿的补充研究，不是项目门槛。

## 3. 核心交互方式

### 3.1 Windows Workspace 是主界面

采用全屏 Windows 桌面作为主要工作区域，不采用固定左右分屏。

- 当前机器桌面占据主要空间。
- 顶部提供 Lab 名称、运行状态和机器选择器。
- 机器选择器用于切换 DC01、WS01、FILE01 等机器。
- 任务说明、提示、凭据、事件和属性以可拖动、可收起的浮动面板显示。
- 底部浮动 Dock 提供任务、机器、拓扑、终端和事件入口。
- 面板位置、尺寸和开合状态属于用户界面偏好，不属于网络或机器配置。

### 3.2 Topology Studio 是辅助工作区

拓扑编辑器用于创建和配置 Lab，不要求每个初学者都从空白拓扑开始。

- 左侧设备栏：Windows Server、Windows Workstation、Network、Router、Switch 等。
- 中央画布：拖拽节点、连接网卡、组织网络。
- 右侧 Inspector：配置机器、网卡、网络和设备属性。
- 底部状态区：拓扑校验、IP 冲突、无效连接和事件。
- 课程或预设实验可以直接加载已经准备好的拓扑。

拓扑画布只是底层资源关系的可视化投影。节点坐标和连线外观不能成为机器、网卡或网络关系的唯一数据来源。

### 3.3 Lab Library 保持精简

只需要支持：

- 新建 Lab。
- 从模板创建。
- 打开最近 Lab。
- 复制、重命名和删除。
- 导入、导出。
- 保存、Checkpoint、Reset。

不建设大型 Dashboard 或完整学习平台作为第一阶段目标。

## 4. 统一架构

~~~mermaid
flowchart TB
  UI["React UI<br/>Windows Workspace · Floating Panels · Topology Studio"]
  APP["Application Layer<br/>Lab Controller · Command Bus · Validation"]
  RUNTIME["Machine Runtime<br/>WinLab Adapter · Machine Context"]
  NETWORK["Network Engine<br/>NIC · L2 Segment · Subnet · Routing"]
  AD["Directory Engine<br/>Forest · Domain · DC · Directory Replica"]
  SERVICES["Protocol Services<br/>DNS · DHCP · LDAP · Kerberos · SMB"]
  STORE["Persistence<br/>Lab Blueprint · Runtime State · Snapshots"]

  UI --> APP
  APP --> RUNTIME
  APP --> NETWORK
  APP --> AD
  NETWORK <--> SERVICES
  AD <--> SERVICES
  RUNTIME <--> NETWORK
  RUNTIME <--> AD
  APP <--> STORE
~~~

### 分层职责

| 层 | 职责 | 不应负责 |
|---|---|---|
| React UI | 桌面展示、浮动面板、拓扑编辑、用户交互 | 直接修改其他机器内部状态 |
| Application Layer | 命令编排、权限/前置条件检查、事务、实验验收 | 绘制拓扑或实现协议细节 |
| Machine Runtime | 单台机器的 OS、文件系统、本地账户、服务和桌面状态 | 充当全局 AD 或网络数据库 |
| Network Engine | 二层连接、IP、路由、数据包可达性 | 直接读取远端机器对象来伪造通信 |
| Directory Engine | Forest、Domain、目录对象、DC 副本和复制语义 | 把 Computer Object 当成实际 Machine |
| Protocol Services | DNS、DHCP、LDAP、Kerberos、SMB 等服务端点 | 绕过 Network Engine 直接调用远端状态 |
| Persistence | 版本化保存、恢复、迁移和快照 | 保存不可序列化的 iframe、DOM 或函数句柄 |

## 5. 核心数据模型原则

数据模型优先级高于 UI 组件选择。详细定义见 [RFC 001 — Core Data Model v0.4](./rfc-001-core-data-model-v0.4.md)。

必须遵守：

1. **Blueprint 与 Runtime State 分离**：机器规格、网络布线等定义，与当前 OS、IP、账户、服务和目录状态分开。
2. **Lab Package 与 Lab Session 分离**：可序列化的实验数据与运行时 iframe、Worker、MessagePort 等句柄分开。
3. **Machine 与 Computer Account 分离**：实际模拟主机和 AD 目录中的计算机账户是不同实体。
4. **网络分层**：Network Interface、L2 Segment、L3 Subnet、Router 分开建模。
5. **域与域控制器分离**：Forest、Domain、Domain Controller、Directory Replica 各有明确职责，为多 DC 复制预留模型。
6. **拓扑布局与语义关系分离**：画布移动不能修改网络配置。
7. **服务通信必须经过协议边界**：WS01 查询 DC01 的 DNS，必须经过 Network Engine 和 DNS Service。
8. **所有关系使用稳定 ID 引用**：不使用显示名称作为外键。
9. **所有持久化数据必须版本化**：支持 Zod 校验和显式迁移。
10. **UI 不直接修改引擎内部状态**：GUI 和 PowerShell 必须调用同一组应用命令。

## 6. 技术基线

| 范围 | 选择 |
|---|---|
| 应用 | React + TypeScript |
| 构建 | Vite |
| 拓扑画布 | React Flow（@xyflow/react） |
| UI 状态 | Zustand |
| 数据校验 | Zod |
| 本地持久化 | IndexedDB |
| 运行时隔离 | 初期 iframe + typed MessageChannel |
| 计算隔离 | 必要时使用 Web Worker |
| 测试 | Vitest + Playwright |
| 静态托管 | Cloudflare Pages |

拓扑组件、状态管理和 UI 库都属于可替换的表现层依赖。Simulation Core 不得依赖 React、React Flow 或 DOM。

第一阶段使用 Cloudflare Pages 托管静态应用，实验数据保存在用户浏览器。建议 Host 与 Runtime 使用两个 Pages 项目和不同 Origin，例如 adlab.example.com 与 winlab-runtime.example.com。此阶段不承诺跨设备云同步或多人协作。

## 7. WinLab 复用策略

WinLab 是 Windows Server 单机模拟 Runtime 的起点，不是整个多机系统的数据模型。

当前 Fork 源码的实际情况：

- js/core/state.js 使用一个 JSON 可序列化的 WS.state，并将其持久化到 localStorage。
- 存储 key 当前为固定的 ws2025lab.state.v1。
- 各模型通过 WS.store.init() 注册状态切片，并在修改后通知订阅者。
- js/model/network.js 的注释明确说明当前模型是单网卡、单个模拟 LAN 的范围。
- js/model/ad.js 将 AD 状态放在当前机器的 state.ad 中，提升 Forest 后才创建。
- js/model/hyperv.js 包含 Hyper-V 管理对象和一个简化 Guest 流程，但这不等于已经有多台独立 WinLab Runtime。

因此：

1. 保留现有桌面、管理工具、命令解析和 Standalone 启动能力。
2. 不把 Hyper-V Guest 当成已经完成的多机 Runtime。
3. Hosted 模式必须等待 Host 初始化后再加载 Machine State，不能沿用立即读取固定 localStorage Key 的启动流程。
4. 生产环境优先将 React Host 与 WinLab Runtime 部署到不同 Origin；两者通过受限、版本化的 MessageChannel 通信。
5. Host IndexedDB 是 Lab 持久化权威来源；Runtime Snapshot 是有版本的 Provider State，Runtime 本地存储只能作为命名空间化缓存。
6. 第一阶段完整旧版 WS.state 只能以 legacy-isolated Provider Snapshot 按 Machine 隔离保存，不代表共享网络或 AD。
7. 逐步把 WinLab 单例状态工厂化为 Machine Context，并将 AD、DNS、DHCP、网络等共享状态迁移到对应 Engine。
8. Runtime 不得直接读取其他 iframe 的内部对象或持久化数据。

## 8. 开发阶段

### Phase 0 — 数据模型与契约

- 完成 RFC 001。
- 定义 TypeScript 类型和 Zod Schema。
- 定义对象引用、校验规则和 schema migration。
- 建立序列化、反序列化和引用完整性测试。

### Phase 1 — WinLab Runtime Adapter

- 增加 Hosted Bootstrap，等待 Host 初始化后再调用 WS.store。
- 保留 Standalone 原有启动与存储路径。
- 使用独立 Origin 的 WinLab iframe Runtime。
- 建立 typed MessageChannel 和 Runtime Lifecycle。
- 定义版本化 Runtime Provider Snapshot。
- 由 Host IndexedDB 持久化每台 Machine 的状态。
- 先用两台独立 Windows Server Runtime 验证隔离、保存、恢复和重置。
- 验证 GUI / PowerShell 仍共享同一份单机状态。

### Phase 2 — 多机器与基础网络

- 创建多个独立 Machine Context。
- 创建 NIC、Network Segment、Subnet 和 Attachment。
- 配置静态 IPv4。
- 实现同网段可达性、ARP / ICMP 基础语义和 IP 冲突检测。
- 建立网络事件和故障原因。

### Phase 3 — 单域 AD

- 安装 AD DS 角色。
- 创建 Forest / Domain。
- 注册第一台 Domain Controller。
- 建立目录对象和 DNS 集成。
- 支持用户、组、OU、Computer Object。
- 支持一台 Workstation 加入域。

### Phase 4 — 多机服务交互

- DNS 客户端 / 服务端交互。
- DHCP Scope / Lease。
- LDAP 查询。
- Kerberos 认证基础流程。
- SMB 文件共享和域身份授权。
- 所有请求必须经过网络和服务边界。

### Phase 5 — 多 DC 与进阶 AD

- 每台 DC 独立 Directory Replica。
- Replication Metadata 和复制队列。
- Sites / Subnets。
- FSMO 角色。
- Trust、ACL、Delegation。
- GPO 处理和更深入的攻击模拟。

## 9. 第一阶段验收场景

### Runtime Isolation 基线

首先使用两个独立 WinLab Windows Server Runtime 实例验证多实例隔离：

| Machine | OS Profile | 初始用途 |
|---|---|---|
| SERVER01 | Windows Server 2025（WinLab Runtime Profile） | 独立系统状态 |
| SERVER02 | Windows Server 2025（WinLab Runtime Profile） | 独立系统状态 |

必须验证两个 Runtime 拥有不同的 Machine ID、Runtime ID、WS State、持久化命名空间、事件序列和桌面状态。

### 完整多机 AD 场景（Workstation Runtime 完成后）

| Machine | OS Profile | 初始用途 |
|---|---|---|
| DC01 | Windows Server 2025（WinLab Runtime Profile） | AD DS + DNS |
| WS01 | Windows Workstation Runtime Profile（待实现） | 域成员 |
| FILE01 | Windows Server Runtime Profile | 文件服务 |

网络：LAN01，192.168.10.0/24。

验收流程：

1. 创建三台机器和独立 NIC。
2. 将 NIC 连接到 LAN01。
3. 配置 IP、DNS 和 Gateway。
4. 通过 Network Engine 验证连通性。
5. 在 DC01 创建 Forest / Domain。
6. WS01 通过 DNS、网络和认证流程加入域。
7. 在 ADUC 创建域用户。
8. WS01 通过域身份验证。
9. FILE01 通过 SMB Service、域认证和资源授权提供共享访问。
10. 保存、重新打开并验证状态一致。
11. Reset 后恢复初始环境。

Windows 11 Workstation Profile 尚未实现前，不得把完整多机 AD 场景标记为已验收。任何尚未实现的协议步骤必须明确标记为 NotSupported，不得通过固定成功消息验收。

## 10. 文档与决策顺序

- [RFC 001 — Core Data Model v0.4](./rfc-001-core-data-model-v0.4.md)
- [RFC 001 v0.3 (superseded)](./rfc-001-core-data-model-v0.3.md)
- [RFC 001 v0.2 (superseded)](./rfc-001-core-data-model-v0.2.md)
- [RFC 001 Review — Data Model Audit](./rfc-001-review.md)
- [RFC 002 — WinLab Runtime Isolation](./rfc-002-winlab-runtime-isolation.md)
- [RFC 003 — Network Engine](./rfc-003-network-engine.md)
- [RFC 004 — Active Directory Directory Engine (Draft)](./rfc-004-directory-engine.md)
- [RFC 005 — Protocol Services](./rfc-005-protocol-services.md)
- [RFC 007 — Multi-Domain Forest, Trust and Cross-Domain Authorization](./rfc-007-multi-domain-forest.md)
- [RFC 001 v0.1 (superseded)](./rfc-001-core-data-model.md)：仅保留历史入口，不作为开发依据。
- RFC 002 — WinLab Runtime Isolation：Runtime Context、iframe、MessageChannel 和状态迁移。
- RFC 003 — Network Engine：NIC、Segment、Subnet、Attachment、Link、Routing、ARP、ICMP 和可达性。
- RFC 004 — Active Directory Model：Forest、Domain、DC、Directory Replica、对象和安全描述符。
- RFC 005 — Protocol Services：DNS、DHCP、LDAP、Kerberos、SMB、RPC。
- RFC 006 — Persistence and Snapshot：保存、恢复、Checkpoint、Reset 和迁移。

RFC 001 v0.4 将共享网络配置统一放入 LabRuntimeState.machineNetworks，并明确 Runtime Provider Snapshot 与 canonical Machine-local State 的边界；v0.3 及更早版本仅作为历史记录。RFC 002 必须遵守该单一权威来源规则。在 RFC 001 / 002 / 003 / 004 的数据边界稳定前，不开始大规模 UI 或模拟功能开发。
