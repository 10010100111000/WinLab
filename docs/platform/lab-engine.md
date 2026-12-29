# 实验引擎、数据边界与预配置契约

> 返回总入口：[docs/README.md](../README.md)  
> 代码位置：`host/src/labs/`、`host/src/engine/world/`、`host/src/engine/machine/`、`host/src/engine/provisioning/`、`host/src/engine/validation/`

---

## 1. 架构范式：单运行时 KVM（`LabWorld → Machine`）

WinLab 废除旧的 `iframe` + `MessageChannel` 双端隔离模型，回归**单一浏览器 JS 运行时**：

- **`LabWorld`**：实验容器与机房底座，管理 `VirtualNetwork`（虚拟交换机/路由/防火墙）、所有 `Machine` 实例、`PluginRegistry`、统一预配置管线与无状态校验器。
- **`Machine`**：每台服务器（DC01 / SRV01 / WIN11）是一个独立的内存对象，持有自己的身份、网络栈、端口监听表、服务管理器、已装角色、本机子系统（SAM / FS / 注册表 / 事件日志 / LSASS）与细粒度 `MachineEventBus`。
- **KVM 表现层**：外层 React 工作台与复用的 Windows 桌面壳子（`js/apps/`、`js/core/wm.js`、`js/shell/`）运行在**同一 JS 内存空间**。切换机器 Tab 即切换 `LabWorld.activeMachine` 指针，零 IPC、零投影同步、零第二份状态。

> **过渡期说明**：`host/src/runtime/` 下的旧 `iframe` 适配层进入冻结态（仅维持历史运行，不再投入新功能），待 Phase 3 KVM 接入跑通后整体下线。

---

## 2. 数据边界规范：IndexedDB vs 内存（RAM） vs 派生视图

**核心铁律**：业务代码（引擎、插件、GUI、PowerShell）永远只读写**内存中的 `LabWorld` / `Machine`**，绝不直接操作 IndexedDB；由统一的 `PersistenceQueue` 监听持久化域变更后异步事务落盘。

| 分层 | 数据内容 | 生命周期 | 写入规则 |
| :--- | :--- | :--- | :--- |
| **持久化事实<br>(IndexedDB)** | • **实验元数据**：Lab 定义、版本、初始基准快照（`initialSnapshot`）、用户快照<br>• **网络静态配置**：网段/子网、NIC、IP/掩码、网关、静态路由、DNS 区域与记录、DHCP 作用域、防火墙规则<br>• **目录与凭据库**：AD 对象/OU/组/ACL/GPO、`SecretVault`、`KerberosKeyVault`、`MachineTrustVault`<br>• **单机静态配置**：主机名、域/工作组身份、已安装角色与插件清单、服务配置（启动类型/自定义服务）、本机 SAM 用户/组、文件系统与 SMB 共享配置、注册表项<br>• **事件日志**：按机器设环形上限（如最近 500 条）持久化 | 刷新页面后保留；支持重置快照与导出 | 先经引擎/插件校验 → 更新内存并广播 `MachineEventBus` → 入队 `PersistenceQueue` 落盘；**校验失败直接抛错，不改内存、不落盘** |
| **易失运行态<br>(仅存 RAM)** | • **认证与会话**：LSASS 登录会话、Kerberos 票据缓存（TGT/TGS）、SMB 打开句柄、NTLM Challenge<br>• **网络运行态**：ARP 缓存、DNS 客户端缓存、端口监听表（由运行中服务动态注册）、抓包/追踪流<br>• **机器与服务运行态**：电源态（`stopped`/`booting`/`running`/`stopping`）、服务实时态（开机时按启动类型自动拉起）、进程列表<br>• **UI 状态**：各机打开的窗口列表（切机恢复用）、窗口坐标、**未提交的表单草稿**、终端输入缓冲 | 刷新页面或机器重启即清空重建 | 纯内存更新；UI 草稿严格隔离在组件/弹窗局部作用域，提交时才调用 `Machine` API |
| **纯派生视图<br>(不存储)** | • BloodHound 攻击路径图谱<br>• GPO 生效结果（RSOP）<br>• 实验 `CheckRule` 校验结果 | 按需实时计算 | 无状态纯函数 |
| **轻量偏好<br>(`localStorage`)** | • 界面语言（`locale`）、主题、外层面板折叠状态 | 跨实验保留 | 与实验数据完全隔离 |

---

## 3. 声明式实验格式与统一预配置管线（`UnifiedProvisioner`）

定义在 [host/src/labs/schema.ts](../../host/src/labs/schema.ts)，使用 Zod 校验。废除旧架构 `hostActions` 与 `machineActions` 分裂执行（甚至需要点开机器 iframe 才补跑初始化）的问题，全部收口为**统一插件化预配置管线**：

### 3.1 `LabPackageSpec` 核心字段
- **`capabilities`**：本实验所需能力/角色插件列表（如 `['ad-ds', 'dns']`），按需懒加载。
- **`topology`**：`segments[]`（网段/子网）+ `machines[]`（1～N 台机器、NIC/IP/静态路由、初始角色、`initialPower`）。
- **`credentials`**：供 `Credentials` 弹窗展示与一键复制。
- **`setup.steps`**：有序的声明式预配置动作列表（向后兼容旧 `hostActions`/`machineActions`/`setup.run(ctx)`，内部统一归一化为动作序列），每步由对应的 `ProvisionActionPlugin` 执行。
- **`tasks`**：每步包含 `id`、`title`、`targetMachine`、`body`、`challengeBody`、`code`、`hint` 及独立的无状态 `check: CheckRule`。

### 3.2 四阶段原子开局与重置流程
1. **Stage 1（拓扑实例化）**：构建网段、子网与所有 `Machine` 实例，绑定基础 NIC、静态 IP、默认/静态路由与初始角色。
2. **Stage 2（插件动作执行）**：按声明顺序在内存中执行全部 `ProvisionActionPlugin`（设置主机名与管理员密码、安装角色、建林/提升 DC、加域、建 OU/用户/组/GPO、写初始文件/注册表等）。**无需打开任何机器界面即可完整预配置。**
3. **Stage 3（校验与基准快照落盘）**：全部步骤完成后执行 schema 校验，原子写入 IndexedDB 并保存为 `initialSnapshot`。任一步失败则丢弃草稿并保留原实验状态。
4. **Stage 4（按需开机）**：对 `initialPower === 'running'` 的机器调用 `machine.boot()`，按服务依赖拉起自动启动的服务并向 `PortBindingTable` 绑定监听端口。

一键重置实验时，直接从 `initialSnapshot` 重建内存态并执行 Stage 4，干净无残留。

---

## 4. 自动验证引擎（`LabEvaluator`）

实现在 [LabEvaluator.ts](../../host/src/engine/validation/LabEvaluator.ts)：

- **无状态幂等**：支持任意顺序跳转任务，点击 `Check` 直接读取 `LabWorld` 与各 `Machine` 的当前内存真相（无需跨 iframe `runtime.inspect` RPC，也不再有快照回退过期问题）。
- **结构化诊断**：返回 `{ passed, items: [{ label, passed, detail }] }`，逐条展示未满足项与实际值。
- **插件化规则**：内置逻辑组合（`none`/`all`/`any`/`not`）与基础网络/目录/单机规则，新增实验专属规则一律通过 `PluginRegistry` 注册 `CheckPlugin`。

---

## 5. 现有工具（GUI / CMD / PowerShell）薄适配契约

复用现有 `js/apps/`、`js/term/` 的 Windows 工具 UI，改造集中在 `js/model/` 适配器层：

1. **接口签名不动，底层换芯**：保留 `WS.sys`、`WS.features`、`WS.svc`、`WS.net`、`WS.domain`、`WS.dns`、`WS.fs`、`WS.reg`、`WS.events` 的对外函数签名，内部改为直接委托给 `LabWorld.getActiveMachine()`。
2. **明确同步与异步边界**：
   - **纯内存状态读写**（服务启停、NIC/IP/路由、主机名、角色、FS/注册表/日志）：**同步更新内存 + 入队异步落盘**，立刻返回结果或直接 `throw Error`。彻底消除“先改本地再异步同步”和吞错。
   - **加密与跨机协议**（Kerberos WebCrypto、域加入、跨机 LDAP/DNS/SMB、SAM 密码哈希）：保持显式 `async/await`。
3. **禁止绕过适配器直写 `WS.state`**：已迁入 `Machine` 权威域的数据从 `WS.state` 移除；过渡期对遗留读取挂只读代理，非法直写直接抛错告警。
4. **事件驱动刷新**：窗口订阅当前 `Machine` 的 `MachineEventBus`（如 `services:changed`、`network:changed`、`directory:changed`、`events:changed`）以及 `world:active-machine-changed` 事件按需刷新，绝不用整包覆写破坏表单草稿。

---

## 6. 引擎模块分层约束

由 [check-engine-boundaries.mjs](../../host/scripts/check-engine-boundaries.mjs) 强制校验单向依赖与零循环：

- `host/src/engine/` 禁止依赖 React、DOM 或任何 UI 代码。
- `engine/directory/` 保持纯函数规则层（`DirectoryDomain`、`DirectoryObjects`、`DirectoryQuery`、`DirectoryGroups`、`DirectoryGpo`、`DirectoryReplication`、`DirectoryResult`）与核心/领域服务层单向解耦。
- `engine/world/` 与 `engine/machine/` 定义微内核与插件生命周期，不硬编码具体协议实现；DNS/AD/Kerberos/SMB/HTTP 均通过插件装配。
