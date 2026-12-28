# WinLab 实验平台整体规划文档（Roadmap）

> 状态：Draft  
> 基准原型：[LabYeMianFuKe.html](file:///home/antigravity/upload/4a662508-4d45-4e8b-9593-d61c9d7c0843/LabYeMianFuKe.html)  
> 详细技术实现见：[lab-platform-design.md](./lab-platform-design.md)

---

## 1. 目标与核心原则

基于你已经定稿的 UI/UX 原型，将 WinLab 外层页面（`host/`）升级为一套**可运行真实多机实验、支持自动预置环境、自动验证步骤、且内置真实 BloodHound 风格 AD 攻击路径分析**的浏览器实验平台。

坚持以下产品原则（直接继承自你的原型与 [架构基线](../architecture/README.md)）：
1. **UI/UX 保持原型克制风格**：无视频课、无冗余课程大纲，所有引导与背景由 `Tasks` 承载。
2. **任务不锁顺序**：支持 `All tasks` 自由跳转，支持 `guided` / `challenge` 双模式随时切换且进度独立。
3. **支持任意数量与类型的机器**：不写死 2 台服务器，支持 1～N 台机器（常见 2～4 台），并逐步支持 `windows-server`、`windows-workstation`、`linux-host`。
4. **所有状态真实驱动**：任务检查、环境重置、BloodHound 拓扑图全部读取真实模拟引擎数据，不用假数据或写死脚本糊弄。

---

## 2. 分阶段实施路线图

```mermaid
flowchart LR
  P1["Phase 1<br/>原型 UI 移植与多机外壳"] --> P2["Phase 2<br/>实验格式与自动配环境"]
  P2 --> P3["Phase 3<br/>自动验证引擎 (Check)"]
  P3 --> P4["Phase 4<br/>非服务器机器类型"]
  P4 --> P5["Phase 5<br/>真实 BloodHound 模拟器"]
```

### Phase 1：UI/UX 原型移植与多机工作区（优先落地）
**目标**：把原型完整移植进 `host/src/`（React + TypeScript），接上真实的 Windows 桌面 `<iframe>`，并适配 1～N 台机器。

- **主要工作**：
  - 将原型拆分为模块化 React 组件（`LabTitleBar`、`VmTabs`、`VmDisplay`、`TaskPanel`、`TaskFooter`、`CredentialsModal`、`ResetModal`、`TopologyModal`）。
  - 改造 `VmTabs` 支持 3～4+ 台机器（横向滚动 + 紧凑自适应 + 机器类型图标 + 实时电源状态点）。
  - 把原型里的 `#vmDisplay` 占位区替换为现有的 `WinLabRuntimeAdapter` 挂载容器。
  - 打通机器下拉菜单：`Restart`、`Stop`、`Take snapshot`、`Ctrl+Alt+Del`、`Fullscreen`。
  - 接入 `localStorage` / `IndexedDB` 持久化任务进度（`guided` 与 `challenge` 独立保存）和拖拽分隔条宽度。
- **验收标准**：
  - 打开 `host/` 看到的视觉与交互与原型一致；
  - 可以在 2～4 台机器之间顺畅切换、开关机、收起/展开右侧栏、拖拽改宽；
  - `Credentials`、`Reset`、`AD Topology` 弹窗交互正常。

---

### Phase 2：实验内容格式与自动配环境（Provisioning）
**目标**：用一份声明式的 `lab.json` 描述一个完整实验，一进实验环境就自动配好，点 `Reset` 秒级还原。

- **主要工作**：
  - 定义 `LabPackageSpec` 类型与 Zod 校验 Schema（包含 `machines`、`network`、`credentials`、`setup`、`tasks`）。
  - 修复 `LabRepository.ts` 写死默认 2 台 `windows-server` 的限制，改为由 `LabProvisioner` 根据 `lab.json` 动态创建任意数量与类型的机器、子网与路由。
  - 实现两阶段自动配置管线：
    - **外层引擎阶段**：调用 `NetworkEngine`、`DirectoryEngine`、`ProtocolEngine` 自动配置 IP、DNS、创建 Forest/Domain/DC、预置 OU/用户/组/GPO/ACL。
    - **桌面初始化阶段**：扩展 `runtime.init` 协议下发 `provisionSteps`，在 Windows 桌面进入前静默完成改名、管理员密码、安装角色/功能、本地文件与默认启动窗口。
  - 实现 **`baseline` 基线快照**：首次初始化完成后自动存一份基线快照，`Reset lab` 直接从基线克隆恢复。
- **验收标准**：
  - 新增一个实验只需写一份 JSON 文件，无需改业务代码；
  - 进入“双域控”或“域控+工作站”实验时，前置机器已处于配置完成状态；
  - 点击 `Reset lab` 在 1 秒内恢复所有机器和任务进度。

---

### Phase 3：自动验证引擎（Check Engine）
**目标**：让 `Check` 按钮真正校验当前实验环境，给出清晰、逐条的通过/失败诊断。

- **主要工作**：
  - 在 `host/src/engine/validation/` 实现统一 `LabEvaluator`（支持 `all` / `any` / `not` 组合与无状态幂等校验）。
  - 扩展 `host/src/runtime/protocol.ts`，新增只读 RPC `runtime.inspect`，让外层页面能查询桌面内部状态（计算机名、已安装 Feature、服务状态、注册表/文件、当前打开的窗口、终端最近命令）。
  - 实现 4 类核心断言器：
    1. 介绍步（直接通过）；
    2. 外层引擎断言（IP/DNS/路由、AD Forest/Domain/DC/OU/User/Group/ACL/复制、DNS Zone/SRV 记录）；
    3. 桌面内部断言（改名、重启生效、安装角色、打开指定管理工具窗口如 `sysdm.cpl`/`aduc`/`dssite.msc`）；
    4. 协议探测断言（从指定机器发起模拟 DNS 解析、连通性探测）。
  - 在 `TaskPanel` 加入失败诊断卡片（逐条显示 ✓ / ✗ 和具体原因）。
- **验收标准**：
  - 任意顺序跳转到某一步点击 `Check`，都能准确判断当前环境是否满足条件；
  - 未完成时明确提示差哪一项，完成后自动打绿勾并推进。

---

### Phase 4：多机器类型支持（Workstation & Linux Host）
**目标**：打破“只有 Windows Server”的限制，支持真实企业/攻防拓扑中常见的客户端与 Linux 节点。

- **主要工作**：
  - **`windows-workstation`（如 Windows 11 域内工作站）**：
    - 复用现有 `winlab` 桌面运行时，通过 `osProfileId` 区分 profile；
    - 在 Workstation 模式下隐藏 Server Manager、ADDS/DNS/DHCP 等服务器专属功能，保留网络设置、加域（`sysdm.cpl`）、资源管理器、Edge、PowerShell/CMD、可选 RSAT。
  - **`linux-host`（如 Kali 攻击机 / Ubuntu 服务器）**：
    - 抽离通用 `MachineRuntimeAdapter` 接口（现有 `WinLabRuntimeAdapter` 作为其 Windows 实现）；
    - 新增轻量级 `LinuxTerminalAdapter`（基于 Web 终端模拟器，支持 `ip`/`ping`/`dig`/`nslookup`/`ldapsearch`/`ssh` 等常用命令，网络请求统一走外层 `NetworkEngine` 与 `ProtocolEngine`）。
- **验收标准**：
  - 同一个实验可同时包含 1 台 DC（Server）+ 1 台成员服务器 + 1 台 Windows 11 工作站 + 1 台 Kali Linux，并能在 `VmTabs` 中无缝切换与互通。

---

### Phase 5：真实 BloodHound 模拟器（AD 攻击路径引擎）
**目标**：把底部的 `AD Topology` 弹窗升级为真正可用的浏览器端 BloodHound 模拟器。

- **主要工作**：
  - 实现 `DirectoryEngine` → **BloodHound/OpenGraph 兼容图数据投影器**（自动提取 Domain、OU、GPO、Computer、User、Group 节点及 `Contains`、`MemberOf`、`AdminTo`、`HasSession`、`GenericAll`、`WriteDacl`、`GetChangesAll (DCSync)`、`Replication` 等真实关系边）。
  - 引入图渲染与图算法库（推荐 **Cytoscape.js**，MIT 协议，纯前端零 Neo4j），实现：
    - 自由缩放、拖拽、自动力导向/层级布局、边类型过滤；
    - 节点点击详情面板（属性、入边/出边、会话、组成员、高价值目标标记）；
    - **真实路径查询**：任意两点最短路径（Shortest Path）、一键预设查询（如“到 Domain Admins 的最短路径”、“所有 Kerberoastable 用户”、“DCSync 权限持有者”）；
    - 支持导出 SharpHound 兼容 JSON（甚至可直接导入真 BloodHound CE / Z-Hound）。
- **验收标准**：
  - 在 Windows 桌面里新建用户、把用户加入某组、授予 ACL 权限或提升新 DC 后，打开 BloodHound 弹窗立即能看到真实节点与攻击路径变化。

---

## 3. 风险与前置确认项

| 风险点 | 说明 | 应对策略 |
| :--- | :--- | :--- |
| **多机同时运行性能** | 4 台机器都挂着 iframe 会占用较高内存 | 仅**当前激活的机器**挂载可见 iframe；切机时自动 flush 快照并卸载旧 iframe；非激活机器的网络/DNS/AD 服务由外层引擎持续响应 |
| **旧代码耦合** | `LabRepository.ts` 和部分 `js/` 代码里有单机/双机假设 | 在 Phase 1–2 保持增量重构，不推翻现有 `NetworkEngine` / `DirectoryEngine` / `ProtocolEngine` |
| **BloodHound 数据完整度** | 当前 `DirectoryEngine` 已有域对象与安全描述符，但“活跃登录会话（HasSession）”和“本地管理员组（AdminTo）”需补充同步 | Phase 5 先接入开源/标准 SharpHound 格式投影已有数据，再随底层补齐逐步点亮新攻击路径 |

---

## 4. 底层模拟引擎现状与缺口规划（Simulation Engine Roadmap）

上面的 Phase 1–5 主要规划的是**外层实验平台**；但要支撑真实的 BloodHound 攻击路径和多类型机器实验，**底层模拟引擎**本身还需要按优先级补齐以下能力：

### 4.1 当前底层已经具备的能力（BloodHound 第一步即可直接用）
- **网络与协议**：L2 Segment、IPv4 子网/NIC/ARP/路由、DNS、LDAP、Kerberos（AS/TGS/PAC）、Netlogon、DRSUAPI 复制、SMB2/HTTP 基础。
- **AD 核心目录**：Forest、Domain、DC、Directory Replica、SYSVOL、OU / User / Group / Computer / GPO 对象、`member` / `memberOf` 链接属性、`gPLink`。
- **真实安全描述符与 ACL**：已有 `SecurityDescriptor` 与 `access-check.ts`，能直接投影 `GenericAll`、`WriteDacl`、`WriteOwner`、`GetChanges` / `GetChangesAll`（DCSync）。

### 4.2 当前底层尚未实现的缺口（后续迭代清单）

| 优先级 | 底层缺口 | 为什么需要 | 落地点 |
| :--- | :--- | :--- | :--- |
| **P0** | **免 OOBE 固化凭据（已完成）** | 避免每台机器开机都要手动注册/设置管理员密码 | `provisionSteps` → `js/main.js` |
| **P1** | **会话与本地特权映射（`HasSession` / `AdminTo` / `CanRDP`）** | BloodHound 横向移动的核心边：记录“谁登录在哪台机器”以及“哪些域用户/组是某台机器的本地管理员” | `LabRuntimeState` + `WinLabRuntimeAdapter` 上报会话与本地组 |
| **P1** | **Kerberos 高危属性与委派** | 支持 Kerberoasting（SPN）、AS-REP Roasting（`DONT_REQ_PREAUTH`）、非约束/约束委派（`TRUSTED_FOR_DELEGATION`、`msDS-AllowedToDelegateTo`） | `DirectoryEngine` + `KerberosKdcEngine` |
| **P2** | **非服务器运行时** | `windows-workstation`（按 `osProfileId` 隐藏服务器工具）与 `linux-host`（轻量 CLI 终端接入 `NetworkEngine`/`ProtocolEngine`） | `js/shell/` + `host/src/runtime/` |
| **P2** | **桌面端 JS 打包合并** | 消除根目录 `index.html` 的 110 个零散 `<script>` 请求，合并为 1～2 个生产 bundle（排除旧独立 `labs/*.js`） | Vite/esbuild 构建脚本 |
| **P3** | **多域与域间信任（`Trusts`）** | 支持子域、林信任与跨域攻击路径（对应 [RFC 007](../architecture/rfc-007-multi-domain-forest.md)） | `DirectoryEngine` + `KerberosKdcEngine` |
| **P3** | **ADCS（证书服务）与 NTLM Relay 攻击面** | 高级攻防场景（ESC1–ESC8、SMB 签名与 WebClient 中继） | 后续独立协议模块 |

### 4.3 BloodHound 接入策略：先对齐开源标准，随底层演进自动变强
1. **数据层**：先在 `host/src/engine/bloodhound/` 写一个轻量投影器，把 `LabRecord` 中**已有的真实数据**导出为标准的 **SharpHound / BloodHound OpenGraph JSON**。
2. **展示层**：优先借鉴/接入纯浏览器开源方案（如 [zrnge/Z-Hound](https://github.com/zrnge/Z-Hound) 或按需懒加载的 Cytoscape.js 视图），无需自建 Neo4j。
3. **演进方式**：底层每补齐一个 P1/P2 缺口（例如 `HasSession`、`AdminTo`、委派），投影器多输出对应边，BloodHound 图谱与最短路径分析就会自动生效。

