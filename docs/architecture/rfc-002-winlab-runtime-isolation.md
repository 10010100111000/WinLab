# RFC 002 — WinLab Runtime Isolation and Host Integration

> 状态：Draft  
> 版本：0.1  
> 关联：[架构与产品基线](./README.md) · [RFC 001 v0.2](./rfc-001-core-data-model-v0.2.md) · [RFC 001 Review](./rfc-001-review.md)

## 1. 目标

本 RFC 定义如何将当前单机 WinLab 模拟器接入 AD Lab，使一个 Lab 可以创建多台独立 Windows Runtime，并由 React 宿主管理机器切换、保存、恢复和生命周期。

本 RFC 首先解决 Runtime 隔离，不宣称一次性完成多机网络或多机 AD。

第一阶段的成功标准：

- 同一个 Lab 中可以创建至少两个独立 WinLab Server Runtime。
- 每个 Runtime 有独立的 WS 全局对象、桌面、系统状态和持久化快照。
- 切换机器不会串用 hostname、账户、文件、注册表或本地服务状态。
- 宿主能够可靠地保存、恢复、重置单机状态。
- 原有 WinLab 独立运行和测试方式继续可用。
- Runtime 与宿主通过版本化消息协议通信，不直接访问宿主内部状态。

## 2. 当前 WinLab 源码事实

本 RFC 根据 Fork 当前 main 分支的源码制定。关键文件：

- [index.html](https://github.com/10010100111000/WinLab/blob/main/index.html)
- [js/main.js](https://github.com/10010100111000/WinLab/blob/main/js/main.js)
- [js/core/state.js](https://github.com/10010100111000/WinLab/blob/main/js/core/state.js)
- [js/core/labs.js](https://github.com/10010100111000/WinLab/blob/main/js/core/labs.js)
- [js/shell/shell.js](https://github.com/10010100111000/WinLab/blob/main/js/shell/shell.js)
- [js/model/system.js](https://github.com/10010100111000/WinLab/blob/main/js/model/system.js)
- [js/model/network.js](https://github.com/10010100111000/WinLab/blob/main/js/model/network.js)
- [js/model/ad.js](https://github.com/10010100111000/WinLab/blob/main/js/model/ad.js)

### 2.1 全局运行模型

- WinLab 使用经典 Script 标签加载，不是可直接实例化的 ES Module Runtime。
- 各模块在加载时捕获当前 frame 的 window.WS。
- js/main.js 在脚本加载后立即调用 WS.store.load()，然后执行启动流程。
- 每个 iframe 有独立的 window、document、window.WS 和 DOM。
- 同源 iframe 仍共享 origin 级 localStorage 和 IndexedDB。

因此，iframe 能隔离 JavaScript 全局对象和桌面 DOM，但不会自动隔离浏览器持久化存储。

### 2.2 当前状态存储

js/core/state.js 当前使用：

| 用途 | 当前存储 |
|---|---|
| 主机状态 | localStorage: ws2025lab.state.v1 |
| Hyper-V 风格 Checkpoints | localStorage: ws2025lab.checkpoints.v1 |
| WinLab 自定义 Lab 定义 | localStorage: ws2025lab.customLabs.v1 |
| Lab 步骤快照 | IndexedDB: database ws2025lab / object store labSnapshots / key current |
| Lab 步骤快照降级存储 | localStorage: ws2025lab.labSnapshots.v1 |

主状态由 WS.store.changed() 批量通知，并在约 250ms 后写入 localStorage。WS.store.save() 会立即写入。

Lab 步骤快照独立于主机 Checkpoints，并且当前 IndexedDB 记录使用固定 key current。多个同源 iframe 若直接复用当前实现，会互相覆盖 Lab 步骤快照。

### 2.3 当前启动流程

js/main.js 当前：

1. 立即执行 WS.store.load()。
2. 检查 quick=1。
3. quick=1 时，在 OOBE 未完成的情况下写入测试用固定管理员密码。
4. quick=1 时调用 WS.sys.onBoot() 和 WS.shell.startSession('Administrator')。
5. 否则调用 WS.shell.boot()。

quick=1 是现有测试 / 快速预览路径，不得直接作为生产 Hosted Runtime 启动路径。

WS.sys.onBoot() 会增加 bootCount、更新启动时间并执行 Boot Hooks。重新挂载和恢复一个原本处于 Running 状态的 Machine，不等于真实模拟重启，不得再次调用 onBoot()。

WS.shell.boot()、WS.shell.restart()、WS.shell.poweredOff() 和 WS.shell.lock() 分别涉及启动、重启、关机、锁屏流程。Runtime Adapter 必须区分这些状态。

### 2.4 当前机器状态不是全部都属于 Machine

当前 WS.state 包含单机模型与未来应共享的服务数据。例如：

- system、fs、security、processes 等主要属于机器本地。
- network.adapters 包含客户端网卡配置，但 network.lan 和 network.peers 是当前单机模型内置的 LAN / 对端模拟。
- ad 保存当前服务器的 Forest / Domain / Directory Objects。
- dns 和 dhcp 保存当前服务器的服务模型。
- gpo 保存当前 Group Policy 模型。
- lab 保存 WinLab 自身的实验进度。
- hyperv 保存当前主机的 Hyper-V 管理模型。

在共享 Network / Directory / Protocol Engine 完成之前，这些旧状态只能按机器隔离保存，不能据此宣称机器之间已经共享网络或 AD 域。

## 3. 核心决策

### D1 — WinLab 保持独立可运行

- 不删除原有 standalone 启动路径。
- 原有 index.html 和 quick=1 测试入口继续可用。
- Hosted Runtime 使用显式 hosted 模式。
- 两种模式不能混用持久化 Key 或启动流程。

### D2 — 一个 Machine 对应一个 Runtime Context

每台 Machine 有独立：

- runtimeId
- machineId
- window.WS
- WS.state
- DOM / Windows Desktop
- Window Manager
- PowerShell Session
- 本地持久化缓存命名空间
- 事件序列与状态 revision

machineId 在同一 Lab 中稳定；runtimeId 每次挂载重新生成。

### D3 — 宿主拥有 Lab，Runtime 只拥有机器本地 OS 模拟

React Host 是 Lab Blueprint、Machine Definition、Lab Runtime State、Network Engine、Directory Engine 和 Lab Snapshot 的协调者。

WinLab Runtime 负责当前 Machine 的 Windows Desktop 与本地 OS 模拟。

Runtime 不得直接修改其他 Machine，不得把自己的 WS.state 当成整个 Lab 的状态。

### D4 — Runtime Adapter 是唯一集成入口

React 页面不直接访问 iframe 内部的 window.WS。

所有操作通过 MachineRuntimeAdapter 和版本化 MessageChannel 协议完成。

### D5 — Runtime Snapshot 与 Canonical Engine State 分开

当前 WinLab 的 WS.state 仍包含 legacy AD、DNS、DHCP 和单机网络状态。

在拆分这些旧模块之前，Runtime Adapter 可以保存一个版本化、不透明的 WinLab Provider Snapshot。Host 不解释其中的 AD / DNS / LAN 字段，也不把它们当成共享引擎的权威状态。

完成状态迁移后，Provider Snapshot 应只包含 Machine-local OS State；共享网络、目录和协议状态由相应 Engine 保存。

### D6 — Machine Switch 不等于 Power Off

切换机器是 UI / Runtime Mount 生命周期操作，不代表用户执行 Windows 关机。

- Switch Out：锁定桌面、Flush、保存、卸载 Runtime。
- Switch In：重新挂载、恢复状态；若机器逻辑电源状态为 Running，则进入锁屏 / 登录流程，不执行 Boot Hooks。
- Power Off：只有用户或 Lab Controller 明确执行关机操作时才改变 Machine Power State。

## 4. 部署与 Origin 边界

生产环境建议将 React Host 与 WinLab Runtime 部署到不同 Origin：

~~~text
https://adlab.example.com
https://winlab-runtime.example.com
~~~

两个站点都可以由 Cloudflare Pages 静态托管，不需要为 iframe 通信增加后端服务。

可以从同一个 GitHub Fork 建立两个 Pages 项目：

- Host 项目构建 React Studio。
- Runtime 项目发布 WinLab 静态资源。

不同 Origin 的目的：

- Runtime 无法直接读取 Host DOM 或 Host IndexedDB。
- Host 不直接访问 Runtime 的 localStorage。
- 双方只通过经过校验的 MessageChannel 协议交换数据。
- Runtime 自身仍可使用它所在 Origin 的浏览器存储作为缓存。

推荐 iframe 属性：

~~~html
<iframe
  sandbox="allow-scripts allow-same-origin allow-forms allow-modals"
  referrerpolicy="no-referrer"
  title="Windows Server Runtime">
</iframe>
~~~

由于 Runtime 与 Host 使用不同 Origin，allow-same-origin 保留 Runtime 自己的存储 Origin，不会使其与 Host 同源。

不要添加 allow-top-navigation、allow-popups 等不必要权限。需要额外权限时必须有明确的功能理由。

如果开发环境或临时部署使用同源 iframe：

- 必须保留严格的 labId / machineId 存储命名空间。
- 不得将同源 iframe 当成安全边界。
- 不得通过 parent.window.WS 共享内部对象。
- 生产部署仍优先采用不同 Origin。

## 5. Runtime 生命周期

### 5.1 两套状态必须分离

Machine Power State 描述模拟机器本身：

- stopped
- starting
- running
- stopping
- error

Runtime Mount State 描述浏览器中的 iframe：

- unmounted
- mounting
- awaiting-init
- restoring
- ready
- flushing
- unmounting
- failed

Unmounted 不等于 Stopped。浏览器可以卸载 Runtime，但保留机器的逻辑运行状态和序列化状态。

### 5.2 生命周期状态机

~~~mermaid
stateDiagram-v2
  [*] --> Unmounted
  Unmounted --> Mounting: select machine
  Mounting --> AwaitingInit: iframe loaded
  AwaitingInit --> Restoring: handshake accepted
  Restoring --> Ready: state restored
  Ready --> Flushing: switch / save / dispose
  Flushing --> Unmounting: persistence acknowledged
  Unmounting --> Unmounted
  AwaitingInit --> Failed: timeout / invalid handshake
  Restoring --> Failed: invalid snapshot
  Flushing --> Failed: persistence failed
  Failed --> Unmounted: cleanup
~~~

Power State 独立于以上状态机。

### 5.3 单个活动 Runtime

第一版采用一个活动 Windows Desktop Runtime：

- Workspace 中只挂载当前选中的 Machine iframe。
- 切换机器时先 Flush 和保存当前 Runtime，再卸载。
- 随后挂载目标 Machine 并恢复它的状态。
- 不为每台 Machine 永久保留一个隐藏 iframe，避免内存占用随机器数量无上限增长。

第一版不保证保留切换前所有应用窗口的 DOM / Window Manager 布局。机器本地系统状态必须保留；打开的 GUI 窗口、临时 PowerShell 会话和未提交的 UI 状态属于 Runtime Session，初期在重新挂载后重新建立。

后续可以评估有限数量的 warm Runtime / LRU 缓存，但不能改变 Machine State 的持久化语义。

## 6. Hosted Bootstrap 与启动流程

### 6.1 启动顺序

Hosted Runtime 必须在 WinLab 加载状态之前完成宿主初始化。

建议新增 Runtime Bootstrap 模块，并在 js/main.js 之前加载。

Hosted 模式：

1. Runtime Bootstrap 识别 hosted=1。
2. 校验 labId、machineId、runtimeId 和协议版本格式。
3. 注册 Host MessageChannel 握手监听器。
4. 等待 Host 发送初始化数据。
5. 校验初始化数据并绑定 MessagePort。
6. 使用 Host 提供的 Machine Provider Snapshot 初始化 WS.store。
7. 根据 Machine Power State 恢复桌面。
8. 向 Host 返回 runtime.initialized。
9. 开始接收 Host 命令和上报状态。

Standalone 模式继续执行现有 WS.store.load() 和现有启动逻辑。

### 6.2 URL 参数

Runtime URL 只允许包含非敏感路由信息：

~~~text
/index.html?hosted=1
  &labId=<opaque-id>
  &machineId=<opaque-id>
  &runtimeId=<opaque-id>
  &protocolVersion=1
~~~

禁止在 URL 中放置：

- 管理员密码
- 用户凭据
- Secret
- Session Token
- 可直接恢复权限的签名数据

ID 必须校验格式，不能将 URL 中任意字符串拼接成 localStorage Key 或文件路径。

### 6.3 Runtime Initialization Payload

~~~typescript
interface RuntimeInitPayload {
  protocolVersion: 1;
  labId: string;
  machineId: string;
  runtimeId: string;

  osProfile: {
    profileId: string;
    version: string;
    provider: "winlab";
  };

  machinePowerState: "stopped" | "running";
  startupMode: "first-boot" | "locked" | "powered-off" | "auto-logon";

  providerSnapshot?: RuntimeProviderSnapshot;
  providerSnapshotRevision: number;

  capabilities: string[];
}
~~~

startupMode：

- first-boot：调用正常 Shell Boot / OOBE 流程。
- locked：机器逻辑状态为 Running，恢复后显示锁屏，不增加 bootCount。
- powered-off：恢复状态后显示关机画面。
- auto-logon：仅供明确授权的预配置教学场景使用；不能使用固定测试密码，也不能从 URL 传入密码。

Hosted Runtime 不得复用 quick=1 的固定管理员密码逻辑。

## 7. Runtime Handshake

### 7.1 Handshake 流程

1. Host 创建 iframe，等待 load。
2. Runtime Bootstrap 向 parent 发送 runtime.hello。
3. Host 校验 event.source 必须等于当前 iframe.contentWindow。
4. Host 校验 event.origin 必须等于配置的 Runtime Origin。
5. Host 创建 MessageChannel。
6. Host 通过 postMessage 向 iframe 传递初始化信息和一个 MessagePort。
7. Runtime 校验 parent source 和允许的 Host Origin。
8. Runtime 绑定 MessagePort，接收 runtime.init。
9. Runtime 完成状态恢复后返回 runtime.initialized。
10. Host 只有收到合法初始化确认后，才将 Runtime 标记为 Ready。

### 7.2 Handshake 校验

- Host 维护明确的 runtimeOrigin allowlist。
- Runtime 维护明确的 hostOrigin allowlist。
- Host 验证 iframe source 和 runtime origin。
- Runtime 验证 parent source 和 host origin。
- MessagePort 绑定后，业务消息只通过该端口传输。
- 每次挂载使用新的 runtimeId 和 MessageChannel。
- 上一次 Runtime 的迟到消息必须被忽略。

## 8. Message Protocol v1

### 8.1 公共 Envelope

~~~typescript
interface RuntimeMessage<TType extends string, TPayload> {
  protocolVersion: 1;
  messageId: string;
  requestId?: string;
  correlationId?: string;

  labId: string;
  machineId: string;
  runtimeId: string;

  sequence: number;
  type: TType;
  payload: TPayload;
}
~~~

要求：

- messageId 全局唯一。
- requestId 用于 Request / Response 匹配。
- correlationId 关联一次跨模块操作。
- sequence 在每个方向单调递增。
- 所有 payload 使用 Zod Schema 校验。
- 不接受未知协议版本。
- 不接受过期 runtimeId 的消息。
- 不允许任意 JavaScript、任意函数名或任意对象路径执行。

### 8.2 Runtime → Host

| Type | 用途 |
|---|---|
| runtime.hello | Runtime 请求初始化 |
| runtime.initialized | 初始化完成 |
| runtime.lifecycle | 启动、锁屏、关机和错误状态变化 |
| runtime.state.snapshot | 上报版本化 Provider Snapshot |
| runtime.state.dirty | 状态发生变化，通知 Host |
| runtime.event | 上报脱敏后的模拟事件 |
| runtime.engine.request | 请求共享 Network / Directory / Protocol Engine |
| runtime.error | 上报结构化 Runtime 错误 |
| runtime.ack | 确认 Host 请求 |

### 8.3 Host → Runtime

| Type | 用途 |
|---|---|
| runtime.init | 初始化 Runtime |
| runtime.control | Boot、Shutdown、Restart、Lock、Flush、Dispose |
| runtime.state.restore | 恢复 Provider Snapshot |
| runtime.state.persisted | Host 已持久化指定 revision |
| runtime.engine.response | 返回共享 Engine 请求结果 |
| runtime.config.update | 更新允许热更新的机器配置 |
| runtime.ack | 确认 Runtime 请求 |

### 8.4 Request / Response

每个请求必须：

- 有 requestId。
- 有明确的操作类型。
- 有 schema-validated payload。
- 返回 success 或结构化 error。
- 支持超时。
- 对重复 requestId 做幂等或拒绝处理。
- 不允许无界消息队列。

错误类型：

- InvalidMessage
- ProtocolVersionMismatch
- RuntimeNotReady
- RuntimeUnavailable
- InvalidState
- SnapshotInvalid
- SnapshotVersionMismatch
- PersistenceFailed
- CommandNotSupported
- EngineUnavailable
- RequestTimeout
- RevisionConflict

### 8.5 Engine Request

Runtime 未来可以请求 Host 提供的共享服务：

~~~typescript
interface EngineRequestPayload {
  engine: "network" | "directory" | "protocol";
  operation: string;
  target?: {
    machineId?: string;
    serviceInstanceId?: string;
    domainId?: string;
  };
  arguments: unknown;
}
~~~

operation 必须在对应 Engine 的 allowlist 中注册并经过 Schema 校验。

禁止：

- 任意读取其他 Machine 的 WS.state。
- 通过字符串路径访问 Host 对象。
- 执行任意 JavaScript。
- 直接修改其他 Machine Runtime。
- 在 Runtime 中伪造 DNS / LDAP / Kerberos / SMB 成功结果。

具体 Network、Directory 和 Protocol Operation 由 RFC 003、RFC 004、RFC 005 定义。

## 9. Runtime Adapter Contract

### 9.1 Host Side

~~~typescript
interface RuntimeMountInput {
  labId: string;
  machineId: string;
  runtimeId: string;
  osProfileId: string;
  machinePowerState: "stopped" | "running";
  startupMode: "first-boot" | "locked" | "powered-off" | "auto-logon";
  providerSnapshot?: RuntimeProviderSnapshot;
  providerSnapshotRevision: number;
}

interface RuntimeHandle {
  readonly labId: string;
  readonly machineId: string;
  readonly runtimeId: string;
  readonly status: RuntimeMountState;
  readonly opaque: true;
}

interface MachineRuntimeAdapter {
  mount(input: RuntimeMountInput): Promise<RuntimeHandle>;

  control(
    handle: RuntimeHandle,
    operation: "boot" | "shutdown" | "restart" | "lock" | "flush"
  ): Promise<RuntimeCommandResult>;

  exportSnapshot(handle: RuntimeHandle): Promise<RuntimeProviderSnapshot>;

  restoreSnapshot(
    handle: RuntimeHandle,
    snapshot: RuntimeProviderSnapshot
  ): Promise<void>;

  unmount(handle: RuntimeHandle): Promise<void>;

  subscribe(
    handle: RuntimeHandle,
    listener: (event: RuntimeHostEvent) => void
  ): () => void;
}
~~~

RuntimeHandle 是 Session 级对象，不得写入 Lab Package。

### 9.2 Runtime Provider Snapshot

当前 WinLab 需要一个兼容性快照，以保存完整旧版 WS.state。

~~~typescript
interface RuntimeProviderSnapshot {
  provider: "winlab";
  schemaVersion: number;
  ownershipMode: "legacy-isolated" | "machine-local";
  machineId: string;
  revision: number;
  capturedAt: number;
  data: JsonValue;
}
~~~

ownershipMode：

- legacy-isolated：完整保存当前 WinLab 旧状态，但 Host 不解释其中的 AD、DNS、DHCP 或旧网络字段。每个 Machine 独立保存，禁止跨机共享。
- machine-local：完成状态迁移后，只保存 Machine-local OS State。共享服务状态由对应 Engine 持有。

Provider Snapshot 是适配器状态，不是整个 Lab 的 Runtime State。

### 9.3 Runtime Side

Hosted WinLab 提供统一入口：

~~~typescript
interface WinLabHostedRuntime {
  readonly labId: string;
  readonly machineId: string;
  readonly runtimeId: string;

  ready(): Promise<void>;
  publishLifecycle(state: RuntimeLifecycleEvent): void;
  publishSnapshot(reason: string): Promise<void>;
  requestEngine<T>(request: EngineRequestPayload): Promise<T>;
  dispose(): Promise<void>;
}
~~~

Runtime Adapter 不应向 React 暴露 WS.state、WS.ad、WS.net 等内部对象。

### 9.4 完整契约基础类型

~~~typescript
type JsonPrimitive = string | number | boolean | null;
type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };

type RuntimeMountState =
  | "unmounted"
  | "mounting"
  | "awaiting-init"
  | "restoring"
  | "ready"
  | "flushing"
  | "unmounting"
  | "failed";

interface RuntimeCommandResult {
  ok: boolean;
  requestId: string;
  revision?: number;
  result?: JsonValue;
  error?: {
    code: string;
    message: string;
    retryable: boolean;
    details?: JsonValue;
  };
}

interface RuntimeLifecycleEvent {
  runtimeStatus: RuntimeMountState;
  machinePowerState: "stopped" | "starting" | "running" | "stopping" | "error";
  bootState?: "off" | "booting" | "ready" | "restarting" | "failed";
  reason?: string;
  stateRevision: number;
}

type RuntimeHostEvent =
  | { kind: "lifecycle"; event: RuntimeLifecycleEvent }
  | { kind: "snapshot"; snapshot: RuntimeProviderSnapshot }
  | { kind: "simulation-event"; event: RuntimeEvent }
  | { kind: "error"; error: RuntimeError };

interface RuntimeError {
  code: string;
  message: string;
  retryable: boolean;
  requestId?: string;
  details?: JsonValue;
}

interface RuntimeEvent {
  machineId: string;
  runtimeId: string;
  type: string;
  simulatedAt: number;
  payload: JsonValue;
}
~~~

以上类型是协议契约。实现时必须使用 Zod Schema 验证运行时数据；TypeScript 类型本身不能验证来自 MessagePort 的不可信 payload。

### 9.5 LabPackage Schema Gate

RFC 001 v0.2 currently defines LabPackage and LabRuntimeState but does not yet include a persisted RuntimeProviderSnapshot registry.

Before implementing Hosted Runtime persistence, RFC 001 must be amended with an explicit schema equivalent to:

~~~typescript
interface LabRuntimeState {
  // Existing canonical engine state...
  runtimeProviderSnapshots: Record<MachineId, RuntimeProviderSnapshot>;
}
~~~

The amendment must define these ownership rules:

- In legacy-isolated mode, RuntimeProviderSnapshot is the only authoritative persisted representation of the legacy WinLab WS.state for that Machine. Host must treat the blob as opaque and must not independently mutate overlapping AD / DNS / LAN fields in canonical shared Engine state.
- In machine-local mode, canonical MachineRuntimeState is authoritative. Provider Snapshot may contain only provider-specific serialization that is not represented in the canonical model; it must not duplicate independently writable copies of the same fields.
- A transition from legacy-isolated to machine-local requires an explicit migration that extracts shared Network / Directory / Protocol data into their owning Engines, validates the result, and only then changes ownershipMode.
- Snapshot revision and Machine Runtime revision must be correlated so an older Provider Snapshot cannot overwrite newer canonical state.
- LabPackage export / import, schema migration, default Secret redaction and Snapshot restore must include this registry.

This is a blocking data-model amendment, not an optional implementation detail. No Hosted Runtime persistence code should be merged until the amended LabPackage schema and ownership rules are approved.

## 10. 状态保存与恢复

### 10.1 权威来源

- Host IndexedDB：Hosted Lab 的权威持久化来源。
- Runtime 本地存储：可选的 Provider Cache / 崩溃恢复副本。
- Runtime DOM / Window Manager：临时 UI Session，不属于机器持久化状态。
- Network / Directory / Protocol Engine：分别拥有自己的状态，不能复制进每台 Runtime Snapshot。

若 Host Snapshot 和 Runtime Cache 不一致，Host revision 较新时以 Host 为准。

### 10.2 State Snapshot

Runtime 在 WS.store.changed() 的状态变更批处理后，生成 Provider Snapshot。

当前 WinLab 的 changed() 使用约 250ms 防抖保存。Hosted 模式可以沿用该节奏，但 Host 必须使用 revision 防止旧 Snapshot 覆盖新状态。

流程：

1. WinLab 状态变化。
2. Runtime 标记 dirty。
3. Runtime 生成 revision N 的 Snapshot。
4. 通过 MessagePort 发送 runtime.state.snapshot。
5. Host 校验 machineId、runtimeId、revision 和 Schema。
6. Host 将 Snapshot 写入 IndexedDB。
7. Host 返回 runtime.state.persisted(revision=N)。
8. Runtime 清除不高于 N 的 dirty 标记。

如果持久化失败，Runtime 必须保持 dirty 状态并向 Workspace 显示未保存，不能假装成功。

### 10.3 Save

Save 必须执行立即 Flush：

1. 停止接收新的非必要状态变更，或将其排队。
2. 生成最新 Snapshot。
3. 等待 Host 持久化确认。
4. 更新 Save Status。
5. 允许继续切换或卸载。

### 10.4 Restore

Restore 必须：

1. 验证 Provider 和 schemaVersion。
2. 验证 Snapshot.machineId 与目标 Machine 一致。
3. 校验完整 JSON 结构。
4. 执行 Provider Snapshot Migration。
5. 初始化 WS.state。
6. 恢复 Machine Power State。
7. 依据 Power State 进入 Lock / Powered Off / First Boot 流程。

恢复一个 Running Machine 时不能调用 WS.sys.onBoot()，否则会错误增加 bootCount 并重复执行 Boot Hooks。

### 10.5 Reset

必须区分：

- Reset Current Machine：恢复当前 Machine 的初始 Provider Snapshot，不修改其他 Machine。
- Reset Entire Lab：由 Lab Controller 协调恢复所有 Machine、Network、Directory、Protocol 和 Scenario State。

Hosted Runtime 不得把 WS.store.reset() 当成整个 Lab 的 Reset。

### 10.6 Checkpoint 与 Lab Step Snapshot

Hosted 模式下：

- WinLab 当前本地 Checkpoint 不能作为 Lab 级 Snapshot。
- WinLab labs.js 的 IndexedDB key current 不能被多个 Machine 共用。
- Lab Guide 的步骤快照应由 Lab Controller 管理。
- Lab Controller 的 Snapshot 必须覆盖整个 Lab 的 Blueprint、所有 Machine Provider Snapshots、Network / Directory / Protocol State 和实验进度。
- 如果保留单机 Runtime 内部 Checkpoint，必须明确标记为 Machine-only，并使用独立命名空间。

## 11. Storage Namespace 与迁移

### 11.1 Standalone

Standalone 模式保留当前 Key，避免破坏原有用户数据：

- ws2025lab.state.v1
- ws2025lab.checkpoints.v1
- ws2025lab.customLabs.v1
- ws2025lab.labSnapshots.v1
- IndexedDB ws2025lab / labSnapshots / current

### 11.2 Hosted Runtime Cache

Hosted Runtime Cache 必须包含 labId 和 machineId：

~~~text
adlab:<labId>:<machineId>:winlab:state:v1
adlab:<labId>:<machineId>:winlab:checkpoints:v1
adlab:<labId>:<machineId>:winlab:recovery:v1
~~~

禁止继续使用固定 current 作为多机快照的唯一标识。

Hosted 模式下，WinLab 内置 Custom Labs 和 Step Snapshots 默认由 Lab Controller 接管；不允许多个 iframe 共同读写 ws2025lab.labSnapshots.v1。

### 11.3 迁移原则

- 不自动覆盖原 Standalone Key。
- 不把旧 Standalone 状态自动复制到多个 Machine。
- 用户选择 Import as Machine 时，复制状态并生成新的 Machine ID / Runtime ID。
- 新 Runtime Cache 必须有 Provider Schema Version。
- 迁移失败时保留原始快照。
- 清理某个 Machine 时只删除其对应命名空间，不删除其他机器数据。
- 删除整个 Lab 时由 Lab Controller 清理所有相关 Runtime Cache 和 Lab Snapshot。

## 12. WinLab Legacy State 的迁移边界

在 Hosted Runtime 的第一阶段，完整旧版 WS.state 以 legacy-isolated Provider Snapshot 保存。此时只能证明机器之间状态隔离，不能证明共享 AD / Network。

后续按以下方向迁移：

| 当前 WinLab State | 目标权威来源 |
|---|---|
| system | Machine Runtime |
| local users / groups / security | Machine Runtime |
| filesystem / registry / processes | Machine Runtime |
| Windows Service Control Manager | Machine Runtime |
| network.adapters 中的 IP / DNS Client | Machine Runtime 的 NIC 配置 |
| network.lan / peers | Network Engine |
| ad | Directory Engine / Directory Replica |
| dns | DNS Service 或 AD-integrated Directory Partition |
| dhcp | DHCP Service |
| gpo | Directory Engine（GPC / Link）+ SYSVOL Service（GPT） |
| 客户端 Applied GPO | Machine Runtime |
| lab / objective progress | Lab Controller |
| hyperv | 后续虚拟化 / Hyper-V Service Model |

迁移不能简单复制对象。必须逐项确定权威来源、命令入口、读取投影和历史快照迁移策略。

## 13. GUI / PowerShell 与 Shared Engine 的边界

WinLab 的 ADUC、GPMC、DNS Manager、DHCP Manager 和 PowerShell 必须逐步接入共享 Engine。

最终规则：

- GUI 与 PowerShell 调用同一套命令。
- Host Engine 是共享 Domain / Network / Protocol State 的权威来源。
- Runtime 通过 Engine Request 请求操作。
- Host 返回结构化结果。
- Runtime 根据结果更新本机视图和事件。
- 不得通过每台机器保存相同 AD 对象副本来假装域共享。
- 不得通过直接读取另一 iframe 的 localStorage 或 WS.state 来模拟跨机通信。

MessageChannel 请求是异步的。现有 WinLab 部分模型方法是同步函数，因此 ADUC、DNS Manager、PowerShell Cmdlets 等调用点需要逐步支持异步命令结果。禁止用同步缓存伪造跨机器实时一致性。

在 Directory / Network Bridge 尚未实现时，UI 必须明确显示当前能力是 isolated legacy simulation，而不是已完成的多机域环境。

## 14. Machine Switch 流程

用户从 DC01 切换到 WS01：

1. Host 请求 DC01 Lock。
2. Runtime 锁定桌面，防止新交互。
3. Runtime Flush 最新 Snapshot。
4. Host 等待 IndexedDB 持久化确认。
5. Runtime 释放 MessagePort 和事件订阅。
6. Host 卸载 DC01 iframe，但不把 Machine Power State 改为 Stopped。
7. Host 从 Lab Store 读取 WS01 Snapshot。
8. Host 创建新的 Runtime iframe 和 runtimeId。
9. 完成 Handshake 和 Restore。
10. 若 WS01 原状态为 Running，进入锁屏流程；若为 Stopped，显示关机画面。
11. Workspace 更新 Machine Selector。

如果 Flush 或持久化失败，默认阻止切换并提示重试。用户明确选择放弃未保存更改时，才允许丢弃 dirty state。

## 15. Runtime Error 与恢复策略

| 场景 | 行为 |
|---|---|
| iframe 加载失败 | Runtime 标记 Failed，保留 Host Snapshot |
| Handshake 超时 | 关闭 MessagePort，清理 iframe，允许重试 |
| 协议版本不兼容 | 拒绝初始化，提示 Runtime 版本不兼容 |
| Snapshot Schema 无效 | 不覆盖现有状态，提示恢复 / 导入旧快照 |
| Host IndexedDB 写入失败 | 保持 dirty，禁止无提示卸载 |
| iframe 意外关闭 | 使用最近一次 Host Snapshot 恢复，并提示可能丢失未确认更改 |
| Runtime 发送旧 revision | 忽略并返回 RevisionConflict |
| Machine 被删除 | 拒绝迟到消息并销毁 Runtime |
| Host 页面刷新 | 从 Lab Store 恢复所有 Blueprint 和 Provider Snapshots |
| Runtime 页面刷新 | 由 Host 检测断连并重新挂载，Host Snapshot 优先 |

不得将 Runtime 崩溃解释成模拟 Windows 正常关机。

## 16. Security 与 Secret Handling

1. Host 和 Runtime 使用不同 Origin。
2. 握手必须验证 source、origin 和 runtimeId。
3. MessagePort 只传输经过 Schema 校验的消息。
4. 不允许任意函数名、任意对象路径和 eval 执行。
5. URL 不包含密码、Token 或 Secret。
6. Secret 通过 SecretRef 和显式授权流程解析。
7. 密码不能进入 runtime.event、console log、error details 或普通导出。
8. 默认 Lab 导出必须对模拟凭据做脱敏。
9. 浏览器本地存储不是安全凭据保险箱。
10. 只使用模拟账户和模拟密码，禁止输入真实生产凭据。
11. Runtime Origin 的 CSP 和 Host 的 frame-src 必须明确配置。
12. 若以后允许第三方 Runtime Provider，必须单独审查其脚本和供应链信任边界。

不同 Origin 和 iframe sandbox 是浏览器隔离措施，不代表模拟 Windows Runtime 拥有真实操作系统安全边界。

## 17. 测试策略

### 17.1 Standalone Regression

现有 WinLab 测试套件必须继续通过：

- model
- ui
- shell
- term
- aduc
- dns
- dhcp
- network
- gpo
- labs
- snapshots
- 其他现有测试

### 17.2 Runtime Isolation

创建两个独立 WinLab Runtime：

- SERVER01
- SERVER02

验证：

1. 两者拥有不同 WS.state。
2. SERVER01 修改 hostname 不影响 SERVER02。
3. SERVER01 创建本地用户不影响 SERVER02。
4. SERVER01 修改文件系统不影响 SERVER02。
5. SERVER01 修改注册表不影响 SERVER02。
6. 两者拥有不同 PowerShell Session。
7. 两者拥有不同 localStorage / IndexedDB 命名空间。
8. 一台 Machine Reset 不影响另一台。
9. 销毁和重新挂载 Runtime 后状态可恢复。

此测试只验证 Runtime Isolation，不代表已完成共享 AD。

### 17.3 Lifecycle

- First Boot 只执行一次对应 Boot Hook。
- Running Machine 卸载 / 重新挂载不增加 bootCount。
- Restart 执行 Shutdown / Boot 流程并增加 bootCount。
- Power Off 与 Runtime Unmount 不混淆。
- Stop / Reset / Restore 的结果符合状态机。

### 17.4 Persistence

- Host Save 等待持久化 Ack。
- 浏览器刷新后恢复所有 Machine。
- 旧 Snapshot 不覆盖新 revision。
- Snapshot Schema 迁移失败时保留原始数据。
- 当前 Machine Reset 不影响其他 Machine。
- Entire Lab Reset 协调所有 Machine 和共享 Engine。

### 17.5 Protocol

- 拒绝错误 Origin。
- 拒绝错误 event.source。
- 拒绝错误 runtimeId。
- 拒绝未知 protocolVersion。
- 拒绝无效 Zod Payload。
- 拒绝重复 requestId 或按定义实现幂等。
- 忽略迟到的旧 Runtime 消息。
- 不记录密码和 Secret。

## 18. 实施阶段

### Phase 0 — Compatibility Inventory

- 盘点所有 WinLab 状态切片和持久化入口。
- 盘点所有依赖 WS.state 的 UI / Model / PowerShell 模块。
- 确认 Hosted / Standalone 启动分支。
- 明确 Machine-local 与共享 Engine 的迁移清单。

### Phase 1 — Hosted Bootstrap

- 增加 hosted runtime bootstrap。
- 保留 Standalone 原启动路径。
- main.js 在 Hosted 模式下等待 Host Init。
- 移除 Hosted 模式对 quick=1 固定密码路径的依赖。
- 定义 Runtime Provider Snapshot。

### Phase 2 — Runtime Bridge

- 建立 Origin Allowlist。
- 建立 Handshake。
- 建立 MessageChannel。
- 建立 Zod Message Schemas。
- 建立 Request / Response、超时和 revision 处理。

### Phase 3 — State Persistence

- Hosted 状态命名空间。
- Provider Snapshot 导出和恢复。
- Host IndexedDB 持久化。
- Save Ack 和 dirty state。
- Machine-only Reset 与 Lab-wide Reset 分离。
- WinLab 内置 Step Snapshot 在 Hosted 模式下转交 Lab Controller。

### Phase 4 — Machine Selector

- 一个活动 Runtime iframe。
- Switch Out / Switch In。
- Lock、Flush、Unmount、Restore。
- Running / Stopped 状态恢复。
- 错误恢复和未保存提示。

### Phase 5 — Shared Engine Bridge

- 先接入 Network Engine 的受限请求。
- 再接入 Directory Engine。
- 再接入 DNS / DHCP / Kerberos / LDAP / SMB 等 Protocol Service。
- 逐步迁移 WinLab GUI 和 PowerShell Cmdlets。
- 每一类功能都需要端到端测试，不允许只做 UI 适配。

## 19. RFC 002 验收门槛

RFC 002 可以标记为实现完成，至少满足：

1. Standalone WinLab 的现有启动和测试没有回归。
2. Hosted Runtime 能等待 Host 初始化后再读取状态。
3. 两个独立 Runtime 能同时启动并保持状态隔离。
4. Runtime 与 Host 通过 MessageChannel 通信。
5. Host 能保存并恢复每台机器的 Provider Snapshot。
6. Machine Switch 不会触发错误的 OS Boot。
7. 当前 Machine Reset 与 Entire Lab Reset 有明确边界。
8. 旧 Runtime 的消息不能修改新 Runtime 的状态。
9. Hosted 模式不会使用 quick=1 的固定测试密码。
10. Shared AD / Network 尚未实现时，UI 不宣称多机域通信已经可用。

## 20. 后续 RFC

- RFC 003 — Network Engine：NIC、L2 Segment、Subnet、Attachment、Link、Routing、Reachability。
- RFC 004 — Active Directory Engine：Forest、Domain、Directory Partition、Replica、ADUC / PowerShell Bridge、GPO、ACL。
- RFC 005 — Protocol Services：DNS、DHCP、LDAP、Kerberos、SMB、RPC。
- RFC 006 — Persistence and Snapshot：Lab Package、IndexedDB、Checkpoint、Restore、Migration、SecretRef。

**最终原则：WinLab Runtime 只负责一台机器；Host 负责整个 Lab；共享服务由独立 Engine 负责。三者不能互相冒充。**
