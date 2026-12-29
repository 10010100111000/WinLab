# 实验引擎：格式、自动配环境与自动验证

> 返回总入口：[docs/README.md](../README.md)  
> 代码位置：`host/src/labs/`、`host/src/engine/provisioning/`、`host/src/engine/validation/`

---

## 1. 声明式实验格式（`LabPackageSpec`）

定义在 [host/src/labs/schema.ts](../../host/src/labs/schema.ts)，使用 Zod 校验，一份 JSON 即可完整描述一个多机实验：

- **`capabilities`**：本实验所需能力模块列表（如 `['ad', 'dns']`），用于插件按需加载。
- **`topology`**：`segments[]`（网段/子网）+ `machines[]`（支持 1～N 台、`windows-server` / `windows-workstation` / `linux-host`、多网卡静态 IP/DNS 或 DHCP）。
- **`credentials`**：供 `Credentials` 弹窗展示与一键复制。
- **`setup`**：
  - `hostActions`：外层引擎开局动作（网络、AD、DNS 等）；
  - `machineActions`：按机器 ID 分发的桌面初始化动作（如 `os.setIdentity` 固化主机名与管理员密码、跳过 OOBE；`os.installFeatures` 预装角色）。
- **`tasks`**：每步包含 `id`、`title`、`targetMachine`、`body`（guided）、`challengeBody`（challenge）、`code`、`hint` 及独立的 **`check: CheckRule`**。

---

## 2. 自动化环境构建与 Baseline 一键重置

实现在 [LabProvisioner.ts](../../host/src/engine/provisioning/LabProvisioner.ts) 与 [js/main.js](../../js/main.js)：

1. **动态构建拓扑（`buildLabRecordFromSpec`）**：不再写死默认双服务器，按 `spec.topology` 动态生成 `schemaVersion: 5` 的 `LabRecord`（机器定义、NIC、子网、Attachment、静态 IP/DNS）。
2. **免 OOBE 固化凭据**：首次挂载无快照的机器时，`App.tsx` 通过 `RuntimeInitPayload.provisionSteps` 下发 `spec.setup.machineActions[machineId]`；桌面在 `attachStore` 前静默设置 `computerName`、`adminPassword` 和 `oobeDone = true`，开机直接进入登录页。
3. **一键重置（`resetLabToSpecBaseline`）**。卸载当前 iframe 后先构建并校验新记录。`LabRepository.resetLab` 在一个 IndexedDB 事务内删除目标实验快照并写入新记录。提交成功后清空任务进度并挂载首台机器。构建失败或事务中止时保留原记录、快照和任务进度，重新挂载原机器。
4. **电源状态**：已经运行 DNS/NTDS 的机器发出 `stopping`、`starting` 过渡事件时，Host 更新 `bootState`，暂时保留 `running` 电源状态。真正关机或运行时错误时，Host 在同一事务内将机器、所托管服务和 NTDS 标记为停止，并为先前运行的实例记录恢复标记。下次开机先接收 Guest 的新服务事实，再恢复符合事实的实例；刷新页面后仍可恢复。原本就停止的服务不会被强行启动。
   状态转换由 `runtime/MachineLifecycle.ts` 负责，页面只在仓储事务中调用它；机器、服务及目录修订号随同一事务提交。

---

## 3. 自动验证引擎（`LabEvaluator` + `runtime.inspect`）

实现在 [LabEvaluator.ts](../../host/src/engine/validation/LabEvaluator.ts)、[protocol.ts](../../host/src/runtime/protocol.ts) 和 [js/core/runtime-bootstrap.js](../../js/core/runtime-bootstrap.js)：

### 设计原则
- **无状态幂等**：支持用户任意顺序跳转任务，点击 `Check` 时实时检查当前系统状态。
- **结构化诊断**：返回 `{ passed, items: [{ label, passed, detail }] }`，失败时在任务面板逐条列出未满足项与实际值。
- **前后台机器透明**：目标机器在前台时走实时 `runtime.inspect` RPC；在后台未挂载时自动回退读取 `LabRepository` 最新快照与 `machineCapabilities`。

### 已支持的校验规则（`CheckRule`）

| 分类 | 规则类型 | 检查来源 |
| :--- | :--- | :--- |
| 逻辑组合 | `none` / `all` / `any` / `not` | 组合引擎 |
| 网络与 DNS | `nicConfig`、`dnsZone`、`dnsRecord` | 外层 `LabRecord`（Network / Protocol Engine） |
| AD 目录 | `adForest`、`adDomainController`、`adObject`、`adReplication` | 外层 `LabRecord`（Directory Engine） |
| 单机桌面状态 | `computerName`、`featureInstalled`、`serviceState`、`windowOpen` | 桌面 `runtime.inspect` RPC / 快照回退 |

---

## 4. 目录引擎与 Runtime 路由分层架构

由 [check-engine-boundaries.mjs](../../host/scripts/check-engine-boundaries.mjs) 强制校验单向依赖与零循环：

- **Directory Engine 分层（`host/src/engine/directory/`）**：
  - **纯函数基础层**：`DirectoryResult`、`DirectoryDomain`、`DirectoryObjects`、`DirectoryQuery`、`DirectoryGroups`、`DirectoryGpo`、`DirectoryReplication`（禁止依赖 `storage/` 与 `DirectoryEngine`）。
  - **核心共享层**：`DirectoryCore`（副本变更、USN、墓碑/回收站、ACL 继承与可见性投影）、`DirectoryDnsRegistrationService`、`DirectoryMachineTrustService`。
  - **领域服务层**：`DirectoryForestService`（建林/DC 提升/DNS/GC/复制）、`DirectoryGpoService`（GPO 读写与策略处理）、`DirectorySecurityService`（ACL/审计/Owner）、`DirectoryObjectCrudService`（对象 CRUD/成员/Schema/搜索）。
  - **路由入口**：`DirectoryEngine.ts` 仅负责 Schema 校验与分发（~120 行）。
- **单机权威状态层（`host/src/engine/machine/MachineStateEngine.ts`）**：
  - 从 `LabRecord` 派生单机 `MachineStateProjection`（主机名、工作组/域身份、`domainRole`、NIC IP/DNS、已装角色、Windows 服务），作为 Host→Guest 的单一事实源。
  - 在 `runtime.init` 中随 `machineState` 下发给 Guest 水合，在 Host 侧发生变更（重命名、改工作组、角色/服务/NIC 变更、DC 提升或加域/退域）时通过 `runtime.machine.sync` 实时推送给已挂载的 Guest。
- **Runtime 消息路由分层（`host/src/runtime/`）**：
  - `WinLabRuntimeAdapter.ts` 负责 iframe 生命周期与 MessageChannel 通信。
  - `runtime/handlers/` 按引擎拆分：`machineHandler.ts`、`authHandler.ts`、`securityHandler.ts`（LSASS）、`protocolHandler.ts`（Network/DNS/LDAP/Kerberos/SMB/HTTP/RPC/DRSUAPI）、`directoryHandler.ts`，通过 `RuntimeHandlerContext.ts` 共享依赖。

