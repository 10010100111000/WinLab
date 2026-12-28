# 总体路线图与实验规划

> 返回总入口：[docs/README.md](../README.md)

---

## 1. 当前完成状态

| 模块 | 状态 | 说明 |
| :--- | :---: | :--- |
| 底层单域 AD、网络、DNS/LDAP/Kerberos/SMB/DRSUAPI | ✅ 已完成 | 见 [docs/architecture/README.md](../architecture/README.md) Phase 0–4 |
| 展示层 Lab UI/UX 移植（支持 1～N 台机器） | ✅ 已完成 | 见 [presentation-ui.md](./presentation-ui.md) |
| 声明式 `LabPackageSpec`、免 OOBE 固化凭据、Baseline 重置 | ✅ 已完成 | 见 [lab-engine.md](./lab-engine.md) |
| 跨层自动验证引擎（`LabEvaluator` + `runtime.inspect`） | ✅ 已完成 | 见 [lab-engine.md](./lab-engine.md) |
| BloodHound 实时投影器 + 最短路径 + 懒加载视图 | ✅ 已完成 | 见 [bloodhound.md](./bloodhound.md) |
| 微内核插件底座（`hostPlugins` + `WS.plugins` + `capabilities`） | ✅ 已完成 | 见 [plugin-system.md](./plugin-system.md) |

---

## 2. 近期优先：先把 AD 基础实验补齐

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
