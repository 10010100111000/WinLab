# WinLab 实验平台详细架构与实现设计文档

> 状态：Draft  
> 对应规划：[lab-platform-roadmap.md](./lab-platform-roadmap.md)  
> 基准原型：[LabYeMianFuKe.html](file:///home/antigravity/upload/4a662508-4d45-4e8b-9593-d61c9d7c0843/LabYeMianFuKe.html)

---

## 1. 整体架构总览

WinLab 采用**“外层平台 + 机器运行时”**两层结构：
- **外层平台（`host/`，React + TypeScript + Vite）**：承载实验 UI（标题栏、多机切换、任务栏、凭据、重置、BloodHound 弹窗）、实验编排器（Provisioner）、自动验证器（Evaluator），以及权威的**网络引擎、AD 目录引擎、协议引擎**。
- **机器运行时（单机视口）**：挂在 `#vmDisplay` 容器内的单台机器画面。
  - Windows Server / Workstation：复用仓库根目录的 `index.html` + `js/`（iframe + `MessageChannel` 通信）。
  - Linux Host（后续扩展）：轻量级 Web 终端适配器，复用同一套外层网络/协议引擎。

```mermaid
flowchart TB
  subgraph Host["外层平台 (host/src)"]
    UI["Lab UI (原型移植)<br/>TitleBar · VmTabs(1..N) · TaskPanel · BloodHoundModal"]
    PROV["LabProvisioner<br/>开局剧本 + Baseline 快照"]
    EVAL["LabEvaluator<br/>自动验证引擎 (Check)"]
    BH["BloodHound Graph Engine<br/>图投影 + 最短路径 + 预设查询"]
    ENG["核心模拟引擎<br/>NetworkEngine · DirectoryEngine · ProtocolEngine"]
    REPO["LabRepository (IndexedDB)<br/>LabRecord · Snapshots · Progress"]
  end

  subgraph Runtimes["机器运行时 (挂在 VmDisplay)"]
    WIN["Windows Runtime (iframe)<br/>Server 2025 / Win11 Workstation"]
    LIN["Linux Runtime (后续)<br/>Web Terminal + CLI 模拟"]
  end

  UI --> PROV
  UI --> EVAL
  UI --> BH
  PROV --> ENG
  PROV --> REPO
  EVAL --> ENG
  EVAL <-->|runtime.inspect| WIN
  EVAL <-->|runtime.inspect| LIN
  BH --> ENG
  UI <-->|MachineRuntimeAdapter| WIN
  UI <-->|MachineRuntimeAdapter| LIN
  WIN <-->|network/directory/protocol RPC| ENG
  LIN <-->|network/protocol RPC| ENG
```

---

## 2. UI/UX 原型移植与多机（3～4+ 台）适配细节

### 2.1 React 组件拆分（1:1 保留原型视觉与交互）

在 `host/src/components/lab/` 下按原型分区拆分：

| 组件 | 对应原型区块 | 接入真实逻辑 |
| :--- | :--- | :--- |
| `LabShell.tsx` | `body` + `.main` + `.divider` | 管理左右分栏宽度 `--vm-width`、右侧栏折叠状态（保留滚动位置） |
| `LabTitleBar.tsx` | `.titlebar` | 展示实验标题，触发 `CredentialsModal` 与 `ResetModal` |
| `VmTabs.tsx` | `.vm-toolbar` + `.machine-tabs` | 渲染 1～N 台机器标签、机器类型小图标、真实电源状态点、单机下拉菜单（`Restart` / `Stop` / `Take snapshot` / `Clipboard`）、`Ctrl+Alt+Del`、`Fullscreen` |
| `VmViewport.tsx` | `.vm-display` + `.vm-status` | 挂载当前激活机器的 Runtime 容器；底部提供 `AD Topology (BloodHound)` 入口 |
| `TaskPanel.tsx` | `.side` + `.panel-scroll` | 支持 `task` / `all` / `complete` 三种视图；新增 **Check 诊断结果卡片** |
| `TaskFooter.tsx` | `.panel-footer` | 3 行固定结构：`Check`（或 `Continue`）/ `Get a hint` + `Switch to challenge/guided` / `Up next` |
| `CredentialsModal.tsx` | `#credModal` | 读取 `lab.json` 的凭据列表，一键复制到剪贴板（同时支持“发送到当前虚拟机剪贴板”） |
| `ResetModal.tsx` | `#resetModal` | 触发从 `baseline` 快照一键还原所有机器与任务进度 |
| `BloodHoundModal.tsx` | `#topoOverlay` | 全屏 BloodHound 模拟器弹窗（见第 6 节） |

### 2.2 支持 3 台、4 台甚至更多机器的 UI 与运行设计

原型的 `.machine-tab` 写死了 `width: 205px`，超过 2 台在窄屏下会挤压右侧按钮。移植时做如下增强：
1. **UI 适配**：
   - `.machine-tabs` 设为 `flex: 1; min-width: 0; overflow-x: auto; scrollbar-width: none;`；
   - 单标签改为弹性宽度：`min-width: 136px; max-width: 200px; flex: 0 1 185px;`；
   - 当机器数 ≥ 4 且宽度不足时，自动隐藏 `.m-state` 文字（仅保留绿/黄/灰电源圆点 + 机器类型小图标 + 机器名），右侧保留一个“全部机器”快捷下拉按钮，确保 `Ctrl+Alt+Del` 和全屏按钮永不被挤出视口。
2. **多机生命周期与性能策略**：
   - 浏览器中**同一时间只挂载 1 个活跃机器的 iframe**，避免 4 台 Windows 桌面同时渲染导致卡顿。
   - 切换机器时：先对当前机器执行 `flush()` 保存快照（如果是 `running` 状态，在 `LabRecord` 中**保持 `powerState: 'running'`**，不关机），再卸载旧 iframe、挂载新机器的 iframe 并从快照恢复。
   - 处于后台的 `running` 机器（例如 `SADC01`），其网卡、DNS 服务、AD 域控服务依然由外层 `NetworkEngine` / `DirectoryEngine` / `ProtocolEngine` 持续托管——因此你在 `SADC02` 上 `ping SADC01`、`nslookup` 或提升第二台 DC 时，完全不受 `SADC01` 画面未显示的影响。

---

## 3. 非服务器机器类型支持（现状盘点与扩展方案）

### 3.1 当前代码现状
核查现有仓库后，实际情况非常明确：
- **数据模型层已预留**：[host/src/types.ts](file:///home/antigravity/10010100111000/WinLab/host/src/types.ts) 第 43 行和 [host/src/storage/lab-schema.ts](file:///home/antigravity/10010100111000/WinLab/host/src/storage/lab-schema.ts) 第 19 行已经定义了：
  ```ts
  kind: 'windows-server' | 'windows-workstation' | 'linux-host'
  ```
  且 `DomainJoinEngine.ts` 已对 `linux-host` 做了不能走 Windows 域加入的保护。
- **实际运行层尚未实现**：[host/src/storage/LabRepository.ts](file:///home/antigravity/10010100111000/WinLab/host/src/storage/LabRepository.ts) 第 61 行写死了 `kind: 'windows-server'`，且目前只有一套 `windows-server-2025` 桌面运行时。

### 3.2 扩展设计（按成本从低到高）

#### 类型 A：`windows-workstation`（例如 Windows 11 客户端，成本最低）
不需要另写一套操作系统模拟器，直接复用现有 `winlab` 桌面运行时，通过 `osProfileId` 控制差异：
- 在 `RuntimeInitPayload` 中传入 `osProfile: { profileId: 'windows-11-workstation', version: 'winlab-1', provider: 'winlab' }`；
- 桌面运行时读取 `WS.runtime.osProfile.profileId`：
  - 隐藏/禁用服务器专属应用（Server Manager、ADDS/DNS/DHCP/IIS/Hyper-V 管理工具，除非用户主动安装 RSAT）；
  - 默认开机不弹 Server Manager，改为干净的 Windows 11 桌面 + 任务栏（Explorer、Edge、Terminal、Settings）；
  - 完整保留 `sysdm.cpl`（加入域）、`ncpa.cpl`（配 IP/DNS）、PowerShell/CMD、凭据切换与 Kerberos/LDAP 客户端能力。

#### 类型 B：`linux-host`（例如 Kali Linux / Ubuntu 节点）
先在 `host/src/runtime/` 抽离统一接口 `MachineRuntimeAdapter`（`mount` / `unmount` / `flush` / `inspect` / `sendAction`），现有 `WinLabRuntimeAdapter` 实现该接口；再新增 `LinuxTerminalAdapter`：
- 不需要模拟 Linux 图形桌面，直接渲染全黑终端界面（例如 `xterm.js` 或轻量 DOM 终端）；
- 内置常用教学/攻防命令集：`ip a` / `ping` / `dig` / `nslookup` / `curl` / `ssh` / `nmap` / `ldapsearch` / `bloodhound-python` / `impacket-*`（子集）；
- 所有网络包、DNS 解析、LDAP 查询统一通过外层的 `NetworkEngine` 和 `ProtocolEngine` 路由到同一实验中的 Windows 机器。

---

## 4. 课程与实验的数据结构设计（`LabPackageSpec`）

每个实验是一个独立的声明式 JSON 文件（可本地静态导入，也可未来从后端 API 下发），通过 Zod 校验：

```ts
export interface LabPackageSpec {
  schemaVersion: 1;
  id: string;
  title: string;
  summary?: string;
  domain?: string;                    // 主要域名（用于标题/BloodHound 默认焦点）
  difficulty?: 'beginner' | 'intermediate' | 'advanced';
  estimatedMinutes?: number;

  // 1. 机器与网络拓扑
  topology: {
    segments: Array<{ id: string; name: string; cidr: string; gateway?: string }>;
    machines: Array<{
      id: string;                     // 稳定 ID，如 "sadc01"
      displayName: string;            // 界面显示名，如 "SADC01"
      kind: 'windows-server' | 'windows-workstation' | 'linux-host';
      osProfileId: string;            // "windows-server-2025" | "windows-11-workstation" | "kali-linux"
      roleBadge?: string;             // 如 "DC · GC · DNS" / "Workstation" / "Attacker"
      nics: Array<{
        name: string;                 // "Ethernet"
        segmentId: string;
        ip?: string;                  // "192.168.1.10/24"，省略则走 DHCP
        dns?: string[];
      }>;
      initialPower?: 'running' | 'stopped';
    }>;
  };

  // 2. 凭据清单（驱动 Credentials 弹窗）
  credentials: Array<{
    machine: string;
    username: string;
    password: string;
    note?: string;
  }>;

  // 3. 自动配环境剧本（见第 5 节）
  setup: {
    hostActions: HostProvisionAction[];
    machineActions: Record<string, GuestProvisionAction[]>;
  };

  // 4. 任务列表（驱动 TaskPanel，支持 guided / challenge 双模式）
  tasks: Array<{
    id: string;
    title: string;
    targetMachine?: string;           // 提示该步主要在哪台机操作
    body: string;                     // guided 模式正文（支持简单 Markdown）
    challengeBody?: string;           // challenge 模式正文（省略则隐藏 code/细节）
    code?: string;                    // guided 模式显示的命令块
    hint?: string;                    // 点击 Get a hint 展开
    check: CheckRule;                 // 自动验证规则（见第 6 节）
  }>;
}
```

### 持久化分层（IndexedDB）
- **只读定义**：`LabPackageSpec`（按 `id + specHash` 标识）。
- **实验运行态**：`LabRecord`（网络/目录/协议状态）+ 每台机器的 `RuntimeProviderSnapshot`。
- **开局基线**：`baselineSnapshots`（`labId + specHash` 对应的干净初始态，专供 `Reset lab` 1 秒恢复）。
- **学习进度**：`LabProgressRecord`（`guided: { idx, done[] }`、`challenge: { idx, done[] }`、每步检查通过时间）。

---

## 5. 自动配置环境（Declarative Provisioning 管线）

解决的核心问题：**如何让任意复杂度的多机实验一打开就是配好的状态，且以后改实验配置不用重新录制死快照？**

### 三阶段执行流程

```mermaid
sequenceDiagram
  participant UI as LabShell
  participant Prov as LabProvisioner
  participant Eng as Host Engines (Net/AD/DNS)
  participant Repo as LabRepository (IDB)
  participant Guest as Machine Runtime (iframe)

  UI->>Prov: openLab(spec)
  Prov->>Repo: 查找匹配 specHash 的 baseline？
  alt 已有 baseline 缓存
    Repo-->>Prov: 直接克隆 baseline 为当前运行态
  else 首次进入（或 spec 已更新）
    Prov->>Eng: Stage 1: 根据 topology 创建 N 台机器、NIC、子网、路由
    Prov->>Eng: Stage 2a: 顺序执行 setup.hostActions (建林/建域/建DC/DNS/OU/User/ACL)
    Prov->>Repo: 写入 pendingMachineActions[machineId]
    Note over Prov,Guest: Stage 2b: 机器首次启动时，通过 runtime.init 下发 provisionSteps<br/>桌面在渲染前静默执行（改名/设密码/装角色/建文件/开默认窗口）
    Guest-->>Repo: 上报初始 snapshot -> 锁定为该机 baseline
  end
  UI->>UI: 渲染界面，用户开始操作
```

### 支持的开局动作清单（首批）
- **外层引擎动作（`hostActions`）**：
  - `network.configureNic`：设置静态 IP、子网掩码、网关、DNS。
  - `directory.createForest`：在指定机器上初始化新林、根域、第一台 DC 与 AD 集成 DNS 区域。
  - `directory.addDomainController`：预置额外 DC 及复制拓扑（用于“排错/复制”类实验）。
  - `directory.createOU` / `createUser` / `createGroup` / `addMember` / `grantAcl`：预置组织架构、账号和权限（包括故意埋入的错误配置或攻击路径）。
  - `directory.joinDomain`：预置已加域的工作站或成员服务器。
  - `dns.createZone` / `dns.addRecord`：预置自定义 DNS 记录。
- **单机桌面动作（`machineActions`）**：
  - `os.setIdentity`：设置 `computerName`、`adminPassword`、跳过 OOBE。
  - `os.installFeatures`：预装 `AD-Domain-Services`、`RSAT-ADDS-Tools`、`DNS`、`DHCP`、`Web-Server` 等。
  - `os.setService`：设置指定 Windows 服务启动类型与运行状态（适合排错实验）。
  - `os.writeFile`：在指定路径写入脚本、配置文件或桌面说明文档。
  - `ui.openApps`：设置进桌面时默认打开的窗口（如 `['servermanager']`）。

### `Reset lab` 实现细节
点击 `Reset` → `Reset lab` 时：
1. 卸载当前 iframe，取消正在进行的 `Check`。
2. 从 `baseline` 克隆覆盖当前 `LabRecord` 和各机器 `Snapshot`（若某台机从未启动过，则直接清空其运行快照，保留 `pendingMachineActions`）。
3. 清空 `guided` / `challenge` 进度，切回第 1 台机器与第 1 个任务，重新挂载桌面。

---

## 6. 自动验证引擎（Check Engine）

### 6.1 核心原则
1. **无状态幂等**：因为用户可任意跳转任务，任何一步的 `Check` 都必须直接检查当前真实系统状态，不依赖“上一步点过 Check”。
2. **结构化诊断**：每条规则都带 `label`，校验返回树状结果 `CheckResult { passed: boolean, items: Array<{ label, passed, actual?, expected? }> }`，失败时精确提示差在哪里。

### 6.2 协议扩展（[host/src/runtime/protocol.ts](file:///home/antigravity/10010100111000/WinLab/host/src/runtime/protocol.ts)）
新增只读消息 `runtime.inspect`（Host → Guest）和 `runtime.inspect.result`（Guest → Host）：
```ts
// Guest 返回的只读事实快照（不修改任何状态）
export interface GuestInspectionSnapshot {
  machineId: string;
  computerName: string;
  pendingComputerName?: string;
  bootCount: number;                 // 用于验证“已重启使改名生效”
  installedFeatures: string[];       // 如 ['AD-Domain-Services', 'RSAT-ADDS-Tools']
  services: Record<string, { status: string; startType: string }>;
  openWindows: Array<{ appId: string; title: string }>; // 如 sysdm, aduc, dssite, servermanager
  recentCommands: Array<{ shell: 'ps' | 'cmd'; command: string; exitCode: number; outputSample?: string }>;
  filesChecked?: Record<string, boolean>;
}
```
> 若被检查的机器当前不在前台（未挂载 iframe），直接从 `LabRepository` 中该机最新的 `RuntimeProviderSnapshot` 读取对应字段（`system.computerName`、`features`、`services` 等），无需切换画面！

### 6.3 声明式校验规则（`CheckRule`）
```ts
export type CheckRule =
  | { type: 'none' }                                          // 纯介绍步，直接通过
  | { type: 'all'; rules: CheckRule[] }                       // 全部满足
  | { type: 'any'; rules: CheckRule[] }                       // 满足其一
  | { type: 'not'; rule: CheckRule }                          // 取反
  // --- 外层引擎断言 ---
  | { type: 'nicConfig'; machine: string; ip?: string; dnsIncludes?: string[]; label: string }
  | { type: 'adForest'; domainName: string; netbios?: string; label: string }
  | { type: 'adDomainController'; machine: string; domainName: string; isGlobalCatalog?: boolean; label: string }
  | { type: 'adObject'; domainName: string; objectType: 'user' | 'group' | 'ou' | 'computer'; name: string; parentOu?: string; memberOf?: string[]; label: string }
  | { type: 'adReplication'; domainName: string; sourceDc: string; targetDc: string; label: string }
  | { type: 'dnsZone'; machine: string; zoneName: string; adIntegrated?: boolean; label: string }
  | { type: 'dnsRecord'; machine: string; zoneName: string; name: string; recordType: 'A' | 'SRV' | 'CNAME' | 'PTR'; targetIncludes?: string; label: string }
  | { type: 'dnsResolve'; fromMachine: string; queryName: string; serverIp?: string; expectedIp?: string; label: string }
  // --- 桌面内部断言 ---
  | { type: 'computerName'; machine: string; equals: string; requireApplied?: boolean; label: string }
  | { type: 'featureInstalled'; machine: string; featureId: string; label: string }
  | { type: 'serviceState'; machine: string; serviceName: string; status?: 'running' | 'stopped'; label: string }
  | { type: 'windowOpen'; machine: string; appId: string; label: string }
  | { type: 'commandRan'; machine: string; pattern: string; requireSuccess?: boolean; label: string };
```

---

## 7. BloodHound 真实模拟器调研与移植设计

### 7.1 开源项目调研与选型结论

你问“有没有类似开源项目可以直接移植”，调研结果如下：

| 项目 | 架构与协议 | 能否直接移植进纯前端 WinLab？ | 结论与借鉴价值 |
| :--- | :--- | :--- | :--- |
| **[SpecterOps/BloodHound (CE)](https://github.com/SpecterOps/BloodHound)** | React 前端 + Go 后端 + Neo4j + PostgreSQL（Apache 2.0） | **不能整包移植**（核心图查询强依赖 Go API + Neo4j 数据库，浏览器跑不起来） | **直接对齐它的数据规范（OpenGraph / SharpHound JSON Schema）和内置查询清单**（`BloodHoundQueryLibrary`） |
| **[zrnge/Z-Hound](https://github.com/zrnge/Z-Hound)** | **100% 纯浏览器单 HTML**，零后端、零 Neo4j，直接解析 SharpHound ZIP/JSON 并渲染交互式攻击图 | **架构高度契合**（证明纯浏览器做完整 BloodHound 分析完全可行；可参考其图过滤、节点详情、风险评分和路径分析交互） | 非常适合作为产品功能和交互设计的对标参考 |
| **[Cytoscape.js](https://js.cytoscape.org/)**（图引擎） | 纯 JS/TS，MIT 协议，零外部依赖，**内置 BFS / Dijkstra 最短路径算法 + 样式表 + 布局** | **最推荐作为 WinLab 内置 BloodHound 的核心引擎** | 几百个节点丝滑渲染，既有交互画布又自带图论算法，不用自己手写最短路径 |
| **[Sigma.js](https://www.sigmajs.org/) + Graphology** | WebGL 渲染 + Graphology 图算法（MIT） | 可选（适合上千～上万节点超大图） | 教学实验通常在 10～300 节点之间，Cytoscape.js 的节点图标/曲线边/标签控制更细腻、开发效率更高 |

### 7.2 WinLab 内置 BloodHound 模拟器实现细节

不把 BloodHound 做成静态拓扑图，而是做成**3 层真实图分析模块**（放在 `host/src/bloodhound/`）：

#### 1. 图数据投影器（`DirectoryToGraphProjector.ts`）
直接读取 `LabRecord` 中的 `DirectoryEngine` 和机器运行态，实时生成 **BloodHound 兼容图结构**：
- **节点类型（Nodes）**：
  - `Domain`（紫）：域对象、功能级别、SID
  - `OU`（橙黄）：组织单位
  - `GPO`（青）：组策略对象
  - `Computer`（红）：域控（标注 `DC · GC`）、成员服务器、工作站；包含是否在线、IP、操作系统、是否允许非约束委派
  - `User`（蓝）：域用户；包含 `enabled`、`spns`（Kerberoastable）、`dontReqPreAuth`（AS-REP Roastable）、`adminCount`
  - `Group`（绿）：安全组（`Domain Admins`、`Enterprise Admins` 等自动标记 `highValue: true`）
- **关系边类型（Edges，完全沿用 BloodHound 命名）**：
  - **结构边**：`Contains`（Domain/OU → 子对象）、`GpLink`（GPO → OU/Domain）、`Replication`（DC ↔ DC）
  - **身份与执行边**：`MemberOf`（User/Group → Group）、`AdminTo`（Principal → Computer 本地管理员）、`HasSession`（Computer → 当前登录 User）
  - **ACL 权限边**（从 `SecurityDescriptor` 真实解析）：`GenericAll`、`GenericWrite`、`WriteDacl`、`WriteOwner`、`ForceChangePassword`、`AddMember`、`GetChanges` + `GetChangesAll`（合成 `DCSync` 风险标记）

#### 2. 浏览器端图分析引擎（`AttackPathEngine.ts`，基于 Cytoscape.js / 内存邻接表）
零 Neo4j，在浏览器内存中毫秒级完成 BloodHound 核心分析：
- **Pathfinding（最短路径查询）**：选择起点（如某个普通用户或 Marked Owned 节点）→ 终点（如 `Domain Admins`），使用加权 BFS/Dijkstra 计算并高亮所有最短攻击路径（支持按边类型开关过滤，比如只看 ACL 路径或含 Session 路径）。
- **内置快捷查询（Pre-built Queries）**：
  1. *Shortest Paths to Domain Admins*（到域管的最短路径）
  2. *Find all Domain Admins*（展开嵌套成员）
  3. *Find Kerberoastable Users*（带 SPN 的用户）
  4. *Find AS-REP Roastable Users*
  5. *Find Principals with DCSync Rights*
  6. *Find Computers with Unconstrained Delegation*
  7. *Domain Controllers & Replication Topology*（默认视图，与你原型的初始画面一致）
- **Owned / High Value 标记**：右键节点可标记为 `Owned`（已攻陷起点，带骷髅徽章）或 `High Value`（高价值目标，带钻石徽章）。

#### 3. 弹窗交互升级（保持你原型的暗色视觉）
在你现有的 `TopologyModal`（`#topoOverlay`）基础上，保留干净的顶部栏和左下角图例，逐步叠加真实 BloodHound 交互：
- **顶部工具栏**：搜索框（搜任意 User/Group/Computer/Domain）+ 快捷查询下拉菜单 + `Pathfinding (From → To)` 开关 + 边类型过滤芯片（Structure / Membership / Session / ACL）+ 导出 SharpHound JSON 按钮。
- **中央画布**：Cytoscape.js 渲染（滚轮缩放、拖拽画布、拖拽节点、点击节点高亮邻居与路径、双击机器节点可直接切换回该机器桌面）。
- **右侧滑出式 Node Inspector（点击节点时展开）**：显示该节点的真实 AD 属性、高危标签（High Value / Kerberoastable / DCSync）、Inbound/Outbound 关系计数，点开即可把相关节点拉入画布。

---

## 8. 建议的目录结构规划（`host/src/`）

```text
host/src/
  components/
    lab/
      LabShell.tsx
      LabTitleBar.tsx
      VmTabs.tsx
      VmViewport.tsx
      TaskPanel.tsx
      TaskFooter.tsx
      CheckDiagnostics.tsx
      CredentialsModal.tsx
      ResetModal.tsx
    bloodhound/
      BloodHoundModal.tsx
      BloodHoundCanvas.tsx
      NodeInspector.tsx
      QueryBar.tsx
  labs/
    schema.ts                    # LabPackageSpec / CheckRule Zod schema
    catalog.ts                   # 实验注册表
    presets/                     # 实验 JSON 定义（如 add-second-dc.json）
  engine/
    provisioning/
      LabProvisioner.ts          # 拓扑生成 + 开局剧本 + baseline 快照
    validation/
      LabEvaluator.ts            # Check 引擎与 4 类断言器
    bloodhound/
      DirectoryToGraphProjector.ts
      AttackPathEngine.ts
      BuiltInQueries.ts
  runtime/
    MachineRuntimeAdapter.ts     # 统一机器运行时接口
    WinLabRuntimeAdapter.ts      # Windows Server / Workstation 实现
    LinuxTerminalAdapter.ts      # 后续 Linux 节点实现
    protocol.ts                  # 扩展 runtime.inspect / provisionSteps
```
