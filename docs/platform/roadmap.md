# 总体路线图与实验规划

> 返回总入口：[docs/README.md](../README.md)

---

## 1. 当前完成状态

### 产品范围

保留 Host 多机实验编排。Hyper-V 产品模拟、嵌套虚拟机和虚拟交换机开发移出规划。停止加载旧 Lab 15、Hyper-V 模型/PowerShell 命令/管理工具/VM Connection 及其样式；服务器管理器隐藏工具入口，角色向导隐藏 Hyper-V，安装请求明确返回 NotSupported。已有源码和存档保留，允许卸载旧角色。

托管模式停止运行旧单机 DHCP 的启动续租和模拟客户端租约刷新，网络状态以 Host 为准。独立桌面继续使用本地 DHCP 模型。

| 模块 | 状态 | 说明 |
| :--- | :---: | :--- |
| 底层单域 AD、网络、DNS/LDAP/Kerberos/SMB/DRSUAPI | ✅ 已完成 | 见 [docs/architecture/README.md](../architecture/README.md) Phase 0–4 |
| 展示层 Lab UI/UX 移植（支持 1～N 台机器） | ✅ 已完成 | 见 [presentation-ui.md](./presentation-ui.md) |
| 声明式 `LabPackageSpec`、免 OOBE 固化凭据、Baseline 重置 | ✅ 已完成 | 见 [lab-engine.md](./lab-engine.md) |
| 跨层自动验证引擎（`LabEvaluator` + `runtime.inspect`） | ✅ 已完成 | 见 [lab-engine.md](./lab-engine.md) |
| BloodHound 实时投影器 + 最短路径 + 懒加载视图 | ✅ 已完成 | 见 [bloodhound.md](./bloodhound.md) |
| 微内核插件底座（`hostPlugins` + `WS.plugins` + `capabilities`） | ✅ 已完成 | 见 [plugin-system.md](./plugin-system.md) |

---

## P0.1 底层架构审计与重构顺序

### 剩余重构与验收

按业务路径推进：① 对象与组的创建、修改和生命周期；② GPO 与 SYSVOL；③ 目录复制；④ 运行时通信、电源与服务状态编排。每条路径保留明确的鉴权、版本检查和单一事务提交；不以文件数量或行数作为完成标准。完成后执行生产构建、单元测试、架构检查及完整浏览器回归，覆盖旧存档、失败回滚、重启和多机一致性。目前这些阶段仍在进行。

基线为 `330b149`。先保护重置、切换实验和旧存档恢复，再抽取目录规则。保留单体部署、iframe 隔离和现有公开 API。下文的实验扩展排在 P0 之后。

### 当前依赖与执行路径

```text
App.tsx
├─ resetLabToSpecBaseline → LabRepository → IndexedDB (labs-v2, snapshots)
├─ hostPlugins.loadCapabilities → 模块加载缓存
└─ WinLabRuntimeAdapter → MessageChannel → js/main.js
   ├─ WS.plugins.configure → Guest 能力过滤
   └─ 无 providerSnapshot 时 → applyProvisionSteps → WS.state

LabEvaluator → runtime.inspect / 存储快照与能力信息（本机检查）
DirectoryEngine → LabRepository.mutateLab → labs-v2
storage/lab-schema → engine/network/schemas
```

静态扫描覆盖 host/src 下 85 个排除 *.test.ts 的 TS/TSX 文件，按相对路径解析常规 import/export from，跳过显式 type 声明，未检出文件级循环。目录级已有双向依赖，例如引擎使用存储，存储校验又引用网络 schema。未覆盖动态加载、别名和 Guest 全局调用。js 下 94 个 JS 文件按关键路径抽查，尚未做运行时故障注入。

### 状态归属与重复实现

| 状态 | 当前证据 | 目标边界 |
| --- | --- | --- |
| 托管目录 | js/core/state.js 拒绝导入独立 AD，DirectoryEngine 有 21 处 mutateLab 调用 | Host 统一写入。保留独立桌面的本地 AD，未发现需要整体删除的第二份托管目录 |
| 网卡 | js/term/ps-cmdlets-net.js 多处按 isHostedNetwork 分流 | 保留两种数据来源。先对照输出、错误及写入目标，再提取共同格式化逻辑 |
| 本机配置 | js/main.js 直接处理 os.setIdentity、os.installFeatures，恢复快照时跳过 | Guest 负责本机动作，Host 负责调度。每种动作只分配一个执行方，恢复时不重复执行 |
| 校验读数 | LabEvaluator.ts 在实时读取失败后可回退快照 | 快照是历史读数。测试离线和过期场景，区分无法验证与条件不满足 |
| 插件 | PluginRegistry.ts 提供 Check、Provision 注册与查询，未找到生产分派调用 | 模块代码可缓存，启用清单归当前实验。执行前核对当前能力，未知动作明确报错 |

### 按风险分批验收

1. **P0.2 高风险，先补基线。** LabProvisioner.ts 的 resetLabToSpecBaseline 先删除快照，再构造并保存实验。LabRepository.ts 分别对 snapshots 和 labs-v2 开事务。模拟构造失败、保存失败和刷新，记录旧数据是否完整。若复现丢失，独立修复为先构建校验，再由同一事务替换记录并清理快照。成功后只清目标实验，失败后旧记录和快照均可恢复。
2. **P0.3 高风险，约定能力语义。** WinLabRuntimeAdapter.ts 省略空数组，js/main.js 传入 null，js/core/plugins.js 将其解释为全部开放。先盘点旧预设，分别测试独立模式、托管缺省、显式空列表和指定列表。建议显式空列表关闭可选扩展，旧预设保留原行为至迁移完成。
3. **P0.4 低风险起步。** 先为目录名称规范化和子域只读预检固定输入、返回值、错误码及无写入断言。仅抽取纯规则，保留 DirectoryEngine 入口和事务回调。一个用例涉及的修改仍在同一事务提交。暂不拆协议模块或引入通用仓储层。
4. **P0.5 中风险，核对双模式。** 对同一网卡操作分别测试独立与托管模式，验证托管写入失败时本地不产生假成功。旧存档恢复、切机和刷新后检查结果一致。仅在两条路径行为相同时合并实现。
5. **P0.6 高风险，接通扩展。** 先用一个只读 Check 验证声明、加载、分派与停用，再接一个开局动作。按 A → B → A 切换，覆盖迟到的异步加载、重复注册和失败重试。B 不得执行 A 独有的处理器，回到 A 后一次请求只执行一次。
6. **P0.7 持续约束。** CI 运行 `npm run check:boundaries`，阻止引擎导入 React/UI、目录辅助模块反向导入 DirectoryEngine/存储，以及目录模块新增运行时导入循环；类型引用不计入运行时循环。自定义 Check 收到实验与参数的副本，处理器修改不能污染后续校验。Provision 在未发布的草稿上执行，完整记录通过 schema 校验后才原子提交；测试覆盖处理器抛错和无效草稿。处理器仍可能通过闭包或导入自行写库，当前运行时并非安全沙箱。

性能基线由 `host/e2e/performance-baseline.spec.ts` 记录为 Playwright 附件；采样首屏到 Host/Guest 通道就绪的耗时、六次切机耗时、每次 GC 后的 Host JS 堆和 Host 已加载资源传输量。2026-12-29 本地 Chromium + Vite 开发模式一次采样：首次就绪 779ms，切机 2700/2655/169/163/151/158ms，堆 16.8MB → 17.4MB，资源传输 5.44MB。该数值含开发服务器资源，不能当作生产包体；同次生产构建的入口 JS 为 1.21MB（gzip 321KB）。目前只记录数据，不设硬阈值；后续以同配置重复采样再决定预算。

每批按单一职责提交，行为修复与代码搬迁分开。代码改动在 host/ 运行 npm run build 和 npm run test:unit，并回归受影响的 E2E。若公开接口、存档兼容性或事务断言退化，回退该批，暂停后续迁移。

### P0.4 按业务职责归并

`DirectoryEngine` 保留调用上下文校验、存储访问和事务编排，继续导出原有结果类型。现有规则按共同变化的业务职责归并。

- `DirectoryDomain` 负责域名、子域预检和林、域、分区、控制器及副本的拓扑读取。预检不创建子域或信任。
- `DirectoryObjects` 负责属性值构造、结构类识别、RDN 处理、可写属性规范化和对象类校验。唯一性检查只接收当前事务中的副本集合，按分区检查 sAMAccountName，在传入的全部副本中检查 UPN。对象创建在完成权限校验后生成只读创建计划，统一决定父类、RDN、默认账号属性及主组有效性；RID 分配和对象写入仍在原事务中。
- `DirectoryQuery` 负责属性投影、过滤和 DN 搜索范围，单向复用对象规则。
- `DirectoryGpo` 负责 GPO 链接的存在性、上限和排序预检；授权、链接写入、复制元数据和事件仍由目录事务负责。GPO/SYSVOL 其他操作尚待整理。
- `DirectoryGroups` 负责组类型、成员范围/环检测、主组与链接成员的直接和递归投影，以及成员增删的只读规则判断。`DirectoryEngine` 先完成权限校验，再在原事务内调用规则判断；通过后仍由同一事务写入链接、USN 与事件。规则拒绝不增加目录修订号。
- `DirectoryResult` 共享错误与结果契约，避免领域模块反向引用引擎。

新增规则优先放入所属模块。只有当状态归属、事务边界或独立使用场景明确时才新增模块。保留错误优先级，同一操作的写入保持在同一事务内。

### P0.5 网卡配置的状态归属

托管模式下，Settings 网络页、以太网页和高级设置从 Host 读取网卡配置。启停成功后重新查询，失败时显示错误，禁止回写本机网卡。托管 Settings 的 IP 和 DNS 仅供查看。独立模式继续使用本机模型。PowerShell 两种模式共用网卡名称与索引筛选规则。

网络连接、网络和共享中心复用托管网卡面板。服务器管理器的本地服务器、服务器列表及角色向导的地址和静态 IP 提示取自 Host。当前桌面通过共享接口成功更改网卡、地址或 DNS 后，发出 `change:sharedNetwork` 通知已打开的视图重新读取，不将结果写入 Guest 快照。该通知不覆盖其他桌面的外部变更。旧版单机 DHCP 初始化与 Hyper-V 虚拟交换机仍使用本机模型。

## 2. P0 后：先把 AD 基础实验补齐

遵循“先简后繁”的原则，优先基于现有底层引擎补齐 5 个经典的 AD 基础实验，将单域核心概念彻底打通：

| 序号 | 实验主题 | 核心 AD 知识点 | 机器数 |
| :--- | :--- | :--- | :---: |
| **Lab 1** | 安装 AD DS 与创建新林 | Forest、Root Domain、NetBIOS、AD 集成 DNS 与 SRV 记录 | 1 台（`DC01`） |
| **Lab 2** | OU、用户与安全组（AGDLP 基础） | 组织单位、用户账号、全局组/域本地组、嵌套成员（可在 BloodHound 中直观查看结构） | 1 台（`DC01`） |
| **Lab 3** | 成员机加入域与域账号登录 | DNS 指向 DC、Computer Account、加域流程与 Kerberos 登录 | 2 台（`DC01` + `SRV01`） |
| **Lab 4** | 组策略（GPO）入门 | 创建 GPO、链接到 OU（`gPLink`）、安全/密码策略生效验证 | 2 台（`DC01` + `SRV01`） |
| **Lab 5** | 添加第二台域控与 AD 复制 | 额外 DC 提升、AD Sites & Services、双 DC DNS 与目录复制 | 2 台（`DC01` + `DC02`） |

---

## 3. 中期：底层模拟缺口与多类型机器（按插件化逐步补齐）

所有新增底层能力均通过 [微内核插件体系](./plugin-system.md) 接入，避免膨胀核心代码：

| 优先级 | 底层能力 | 说明 | 对应模块 |
| :--- | :--- | :--- | :--- |
| **P1** | **实验切换与目录加载** | 顶部轻量化实验选择器 + 按需加载 `lab.json` | `host/src/labs/` |
| **P1** | **非服务器机器：Workstation** | 复用 Windows 桌面，按 `osProfileId` 隐藏 Server Manager 与服务器工具 | `js/shell/` + `host/src/runtime/` |
| **P2** | **桌面端 JS 打包合并** | 将根目录 `index.html` 的 110 个零散 `<script>` 合并为生产 bundle（排除旧独立 `labs/*.js`），降低线上请求数 | 构建脚本 |
| **P2** | **会话与本地管理员映射** | 上报活跃登录会话（BloodHound `HasSession`）与本地管理员组（`AdminTo` / `CanRDP`） | `LabRuntimeState` + `WinLabRuntimeAdapter` |
| **P2** | **SID / Token / Privilege 运行时** | 真实 `whoami /all`、`sIDHistory` 进 PAC `ExtraSids`、`SeBackup`/`SeTakeOwnership`/`SeDebug` 特权校验 | `DirectoryAuthenticationEngine` + `UserRights` |
| **P3** | **本机 NTFS / 注册表 ACL** | 文件系统与注册表接入 Token DACL 校验、`icacls` / `takeown` 与属性页安全插槽 | `js/model/fs.js` + `WS.plugins` 插槽 |
| **P3** | **Linux 节点运行时** | 抽离 `MachineRuntimeAdapter`，新增轻量 Web 终端模拟器接入 `NetworkEngine` / `ProtocolEngine` | `host/src/runtime/` |
| **P3** | **多域林与信任（RFC 007）** | 子域、林信任、跨域 AGDLP 与 Kerberos Referral | [RFC 007](../architecture/rfc-007-multi-domain-forest.md) |

---

## 4. 远期：红队攻防进阶实验矩阵

等 AD 基础实验和上述 P2 底层能力补齐后，即可纯通过声明式 `lab.json` 批量上线进阶攻防实验：
- **AD 对象 ACL 滥用**：`WriteDacl` / `WriteOwner` / `ForceChangePassword` / `AddMember` / `DCSync` 发现、利用与蓝队修复；
- **SID 与 Privilege 提权**：Deny-Only SID、SID History 注入、`SeTakeOwnershipPrivilege` / `SeBackupPrivilege` 滥用；
- **Kerberos 攻击面与横向移动**：Kerberoasting（SPN）、AS-REP Roasting、委派、`AdminTo` + `HasSession` 多跳路径；
- **本机 NTFS ACL 错误配置**：`icacls` / `takeown` 提权。
