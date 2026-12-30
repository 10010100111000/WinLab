# 总体路线图与实验规划

> 返回总入口：[docs/README.md](../README.md)

---

## 1. 产品范围与已沉淀资产

- **保留范围**：多机实验编排、真实 Windows 网络/AD/协议模拟、复用 Windows 桌面与管理工具、BloodHound 攻击路径可视化。
- **移出范围**：Hyper-V 产品模拟、嵌套虚拟机和虚拟交换机（安装请求明确返回 `NotSupported`）。
- **已沉淀可复用引擎**：[`host/src/engine/`](../../host/src/engine) 下已完成单域 AD、网络路由、DNS/CLDAP/LDAP/Kerberos/SMB/RPC/DRSUAPI/HTTP 纯 TypeScript 引擎与单元测试，以及声明式 `LabPackageSpec`、BloodHound 视图与外层工作台 UI。

---

## 2. 当前主线：单运行时 KVM + 全插件化机器基座重构

**核心决策**：彻底移除 `iframe` + `MessageChannel` 双端隔离（消除双写、异步吞错与投影覆盖），旧 `host/src/runtime/` 直接下线删除，不冻结、不双轨；保留并复用现有 Windows 桌面工具 UI（通过 KVM 模式运行在同一 JS 空间）；暂保留 `host/` 目录路径以降低初期构建改动成本。

### Phase 0 — 文档与架构契约对齐（已完成）
- 更新 `AGENTS.md`、`docs/README.md`、`docs/platform/lab-engine.md`、`docs/platform/plugin-system.md`、`docs/platform/roadmap.md`，并在 `RFC-002` 标注废弃。
- 确立 **IndexedDB（持久化事实）vs 内存（易失运行态）vs 派生视图** 边界与统一 6 类插件模型。

### Phase 1 — 单运行时基座（`LabWorld` + `MachineKernel` + 存储边界）
- 实现 `LabWorld`、`MachineKernel`（`boot()` / `shutdown()`）、`MachineNetworkStack`（NIC/IP/路由/防火墙钩子）、`PortBindingTable`、`ServiceManager`、`RoleManager`、`MachineEventBus`。
- 落地 `WorldStore`（单一内存真相）与 `PersistenceQueue`（IndexedDB 异步事务落盘），将易失运行态从持久化 schema 中剥离。
- 补齐纯单元测试：多机启动、配 IP/路由、服务启停联动端口可达性、关机清运行态、刷新从 IndexedDB 恢复静态配置并自动拉起服务。

### Phase 2 — 全插件化装配 + 统一预配置管线
- 升级 `PluginRegistry.ts` 支持 `NetworkPlugin`、`ServicePlugin`、`RolePlugin`、`ProvisionActionPlugin`、`CheckPlugin`、`ToolPlugin`。
- 将现有 DNS、AD/LDAP、Kerberos KDC、SMB、HTTP 封装为标准插件，替代 `LabEngineBundle.ts` 的硬编码全量装配。
- 实现 `UnifiedProvisioner`（统一 `setup.steps`，向后兼容旧预设），四阶段原子开局生成 `initialSnapshot`。
- 跑通 `first-domain`、`add-second-dc` 两个预设的纯引擎端到端测试。

### Phase 3 — KVM 同内存接入 + 下线旧 `iframe`
- 将现有 Windows 桌面壳子通过容器 CSS 作用域直接挂载到同一页面，实现多机 KVM 切换（每个 Machine 绑定独立桌面实例，KVM 标签只切换显示，窗口和终端随实例保留）。
- 将核心工具适配器（`system`、`features`、`services`、`network`、`domain`、`dns`、终端/PowerShell）改为直连本桌面绑定的 Machine，跨机请求经协议客户端投递。
- 桌面请求只进入当前机器的客户端。跨机协议消息由本机网络栈发出，经 `VirtualNetwork` 投递并通过目标机入站检查和 `PortBindingTable` 监听检查后交给服务。
- `LabEvaluator` 改为直接读取 `LabWorld` 内存真相。
- **正式下线并清理旧 `iframe` 与 `host/src/runtime/` 兼容层。**

### Phase 4 — 剩余工具按需收口
- 本地用户和组统一由 MachineSamEngine 管理。桌面工具显示只读投影，登录通过同一个 SAM 校验账户、凭据和组成员关系。
- 文件系统、注册表、事件、安全、DHCP、IIS、存储、程序、个性化和客户端策略设置由当前机器的插件状态持久化。进程、IIS 工作进程和更新任务的运行态跟随机器，桌面存档只保存 UI 状态。
- Lab 1 的目录、DNS 和 GPO 检查读取当前实验记录，网卡、角色和窗口检查读取机器内存，工作站加域检查要求已建立安全通道。

---

## 3. 基座完成后：AD 基础实验矩阵

基座与 KVM 接入稳定后，基于统一预配置与插件体系补齐 5 个经典 AD 基础实验：

| 序号 | 实验主题 | 核心 AD 知识点 | 机器数 |
| :--- | :--- | :--- | :---: |
| **Lab 1** | 安装 AD DS 与创建新林 | Forest、Root Domain、NetBIOS、AD 集成 DNS 与 SRV 记录 | 1 台（`DC01`） |
| **Lab 2** | OU、用户与安全组（AGDLP 基础） | 组织单位、用户账号、全局组/域本地组、嵌套成员（[AGDLP 实验](../../host/src/labs/presets/agdlp.ts)，含 BloodHound 成员关系和权限检查） | 1 台（`DC01`） |
| **Lab 3** | 成员机加入域与域账号登录 | DNS 指向 DC、Computer Account、加域流程与 Kerberos 登录 | 2 台（`DC01` + `SRV01`） |
| **Lab 4** | 组策略（GPO）入门 | 创建 GPO、链接到 OU（`gPLink`）、安全/密码策略生效验证 | 2 台（`DC01` + `SRV01`） |
| **Lab 5** | 添加第二台域控与 AD 复制 | 额外 DC 提升、AD Sites & Services、双 DC DNS 与目录复制 | 2 台（`DC01` + `DC02`） |

---

## 4. 中远期扩展（全部以插件形式接入）

| 优先级 | 能力方向 | 插件接入方式 |
| :--- | :--- | :--- |
| **P1** | **实验选择器与目录按需加载** | `host/src/labs/` 动态导入实验预设 |
| **P1** | **Workstation 角色配置** | 按 `osProfileId` 与角色清单隐藏服务器管理工具 |
| **P2** | **会话与本地管理员映射** | 直接从 `Machine` 内存 LSASS + SAM 投影至 BloodHound（`HasSession` / `AdminTo`） |
| **P2** | **SID / Token / Privilege 运行时** | `whoami /all`、`sIDHistory` 进 PAC `ExtraSids`、`SeBackup`/`SeDebug` 特权校验 |
| **P3** | **本机 NTFS / 注册表 ACL 插件** | `fs`/`registry` 接入 Token DACL 校验 + `icacls`/`takeown` 与属性页安全插槽 |
| **P3** | **Linux 节点机器类型** | 新增 `linux-host` 节点实现，接入同一 `VirtualNetwork` 与协议插件 |
| **P3** | **多域林与信任（RFC 007）** | 子域、林信任、跨域 AGDLP 与 Kerberos Referral（见 [RFC 007](../architecture/rfc-007-multi-domain-forest.md)） |
