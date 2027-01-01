# 实验引擎、数据边界与预配置契约

> 返回总入口：[docs/README.md](../README.md)  
> 代码位置：`host/src/labs/`、`host/src/engine/world/`、`host/src/engine/machine/`、`host/src/engine/provisioning/`、`host/src/engine/validation/`

---

## 1. 架构范式：单运行时 KVM（`LabWorld → Machine`）

WinLab 废除旧的 `iframe` + `MessageChannel` 双端隔离模型，回归**单一浏览器 JS 运行时**：

- **`LabWorld`**：实验容器与机房底座，管理 `VirtualNetwork`（虚拟交换机/路由/防火墙）、所有 `Machine` 实例、`PluginRegistry`、统一预配置管线与无状态校验器。
- **`Machine`**：每台服务器（DC01 / SRV01 / WIN11）是一个独立的内存对象，持有自己的身份、网络栈、端口监听表、服务管理器、已装角色、本机子系统（SAM / FS / 注册表 / 事件日志 / LSASS）与细粒度 `MachineEventBus`。
- **KVM 表现层**：外层 React 工作台与复用的 Windows 桌面壳子（`js/apps/`、`js/core/wm.js`、`js/shell/`）运行在**同一 JS 内存空间**。切换机器 Tab 即切换 `LabWorld.activeMachine` 指针，零 IPC、零投影同步、零第二份状态。

> **无过渡期**：`host/src/runtime/` 旧 `iframe` 适配层直接下线删除，不冻结保留，不双轨并行。

---

## 2. 数据边界规范：IndexedDB vs 内存（RAM） vs 派生视图

**核心铁律**：业务代码（引擎、插件、GUI、PowerShell）永远只读写**内存中的 `LabWorld` / `Machine`**，绝不直接操作 IndexedDB；由统一的 `PersistenceQueue` 监听持久化域变更后异步事务落盘。

| 分层 | 数据内容 | 生命周期 | 写入规则 |
| :--- | :--- | :--- | :--- |
| **持久化事实<br>(IndexedDB)** | • **实验元数据**：Lab 定义、版本、当前实验配置<br>• **网络静态配置**：网段/子网、NIC、IP/掩码、网关、静态路由、DNS 区域与记录、DHCP 作用域、防火墙规则<br>• **目录与凭据库**：AD 对象/OU/组/ACL/GPO、`SecretVault`、`KerberosKeyVault`、`MachineTrustVault`<br>• **单机静态配置**：主机名、域/工作组身份、已安装角色与插件清单、服务配置（启动类型/自定义服务）、本机 SAM 用户/组、文件系统与 SMB 共享配置、注册表项<br>• **事件日志**：按机器设环形上限（如最近 500 条）持久化 | 刷新页面后保留 | 先经引擎/插件校验 → 更新内存并广播 `MachineEventBus` → 入队 `PersistenceQueue` 落盘；**校验失败直接抛错，不改内存、不落盘** |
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

### 3.2 开局与重置流程
1. **Stage 1（拓扑实例化）**：构建网段、子网与所有 `Machine` 实例，绑定基础 NIC、静态 IP、默认/静态路由与初始角色。
2. **Stage 2（插件动作执行）**：按声明顺序在内存中执行全部 `ProvisionActionPlugin`（设置主机名与管理员密码、安装角色、建林/提升 DC、加域、建 OU/用户/组/GPO、写初始文件/注册表等）。**无需打开任何机器界面即可完整预配置。**
3. **开机**。按 `initialPower` 启动机器的自动服务并绑定监听端口。开机成功后保存当前配置。切换桌面只改变可见性，关机清空该机的易失态，重启不等待写盘。

刷新页面时读取当前配置。重置时销毁旧实验实例，按当前实验定义重新执行开局流程。每个实验只保留一份当前配置。

---

## 4. 自动验证引擎（`LabEvaluator`）

实现在 [LabEvaluator.ts](../../host/src/engine/validation/LabEvaluator.ts)：

- **无状态幂等**：支持任意顺序跳转任务，点击 `Check` 直接读取 `LabWorld` 与各 `Machine` 的当前内存真相（无需跨 iframe `runtime.inspect` RPC，也不再有快照回退过期问题）。
- **结构化诊断**：返回 `{ passed, items: [{ label, passed, detail }] }`，逐条展示未满足项与实际值。
- **插件化规则**：内置逻辑组合（`none`/`all`/`any`/`not`）与基础网络/目录/单机规则，新增实验专属规则一律通过 `PluginRegistry` 注册 `CheckPlugin`。

---

## 5. 现有工具（GUI / CMD / PowerShell）薄适配契约

复用现有 `js/apps/`、`js/term/` 的 Windows 工具 UI，改造集中在 `js/model/` 适配器层：

1. **接口签名不动，底层换芯**：保留 `WS.sys`、`WS.features`、`WS.svc`、`WS.net`、`WS.domain`、`WS.dns`、`WS.fs`、`WS.reg`、`WS.events` 的对外函数签名，桌面适配器使用创建桌面时绑定的 `MachineKernel` 和该机的 `LabServices.clientFor(machine)`。切换显示的机器不改变已发起操作的目标。
2. **明确同步与异步边界**：
   - **纯内存状态读写**（服务启停、NIC/IP/路由、主机名、角色、FS/注册表/日志）：**同步更新内存 + 入队异步落盘**，立刻返回结果或直接 `throw Error`。彻底消除“先改本地再异步同步”和吞错。
   - **加密与跨机协议**（Kerberos WebCrypto、域加入、跨机 LDAP/DNS/SMB、SAM 密码哈希）：保持显式 `async/await`。
3. **禁止绕过适配器直写 `WS.state`**：已迁入 `Machine` 权威域的数据从 `WS.state` 移除；遗留读取直接报错，非法直写抛错，不设只读代理过渡。
4. **事件驱动刷新**：窗口订阅当前 `Machine` 的 `MachineEventBus`（如 `services:changed`、`network:changed`、`directory:changed`、`events:changed`）以及 `world:active-machine-changed` 事件按需刷新，绝不用整包覆写破坏表单草稿。

---

## 6. 引擎模块分层约束

由 [check-engine-boundaries.mjs](../../host/scripts/check-engine-boundaries.mjs) 强制校验单向依赖与零循环：

- `host/src/engine/` 禁止依赖 React、DOM 或任何 UI 代码。
- `engine/directory/` 保持纯函数规则层（`DirectoryDomain`、`DirectoryObjects`、`DirectoryQuery`、`DirectoryGroups`、`DirectoryGpo`、`DirectoryReplication`、`DirectoryResult`）与核心/领域服务层单向解耦。
- `engine/world/` 与 `engine/machine/` 定义微内核与插件生命周期，不硬编码具体协议实现；DNS/AD/Kerberos/SMB/HTTP 均通过插件装配。

---

## 7. 首台域控提升的数据与 API 契约

本节定义新建林的契约。绑定机器的 [AD 提升插件](../../js/plugins/ad-promotion.js) 复用目录、认证、服务及网络引擎。GUI 和 PowerShell 调用同一个插件实例。

| 提升涉及的数据 | 权威位置与写入责任 | 读取方式 |
| --- | --- | --- |
| 林、域、DC、目录分区、FSMO | 目录引擎维护 `LabRuntimeState` 的 `forests`、`domains`、`domainControllers`、`directoryPartitions`。首次建林分配五个角色 | `WS.directory.forest()`、`domain()`、`controllers()`；检查器读取同一目录记录 |
| 域 Administrator、计算机账号、组与成员关系 | 目录引擎在目标 DC 的 `directoryReplicas` 中创建对象及成员链接。域 Administrator 使用域 SID 加 RID 500；Domain Admins 等组关系保存在目录中 | ADUC、`net group /domain`、DC 上的 `net localgroup` 和 `Get-ADGroupMember` 读取目录；已知组 ID 时用 `WS.directory.members(groupId)` |
| 本机 SAM、域账号密码与 DSRM | `MachineSamEngine` 管本机账号。提升采用授权的本机 Administrator 凭据初始化域账号，由现有密码/Kerberos 引擎写入凭据库；DSRM 使用独立凭据。进入活动 DC 状态后常规本机 SAM 登录失败 | 本机账号工具读 SAM，域账号工具读目录；凭据仅由认证引擎使用，查询 API 不返回密码或密钥 |
| 主机域名、主 DNS 后缀、机器角色 | `MachineKernel.identity.domain` 提供机器的主后缀；目录的 DC 记录提供 DC 角色，域记录提供 NetBIOS 名。机器设置只保存必要的提升关联和阶段 | 系统属性、Server Manager、`ipconfig` 走绑定该机的 `WS.sys.view()` 和网络适配器；工作组 NIC 的搜索后缀不从实验目标域预填 |
| 服务、监听端口、DNS、SYSVOL、NETLOGON | `MachineKernel` 服务管理器持有实际运行状态并管理端口；DNS 引擎写入区域和记录；目录的 `sysvolReplicas` 持有策略内容，机器的 SMB 共享注册记录提供共享 | Server Manager 和 `Get-Service` 读服务管理器；`netstat` 读端口表；DNS、LDAP、SMB 的远程读走协议。共享存在和服务可达分别检查 |
| 桌面登录、访问令牌和票据 | 重启结束旧会话。登录引擎用域账号重新认证，由目录成员关系生成令牌，LSASS 会话和 Kerberos 票据保留在运行时内存 | `whoami` 和 `whoami /groups` 显示当前登录身份与已签发令牌；ADUC 复用已验证的目录会话。组成员实时查询和令牌快照是两种读法 |

### 提升公共接口

建议将该能力注册为 AD 插件，暴露在绑定目标机器的客户端上。GUI 向导和 `Install-ADDSForest` 只做参数、交互和结果呈现。

- `preflight(options) → { errors, warnings }`：只读检查机器角色、网卡、DNS 选择、域名、NetBIOS 和当前登录权限。
- `promoteForest(options, credentialInput) → PromotionStatus`：同一机器只允许一个进行中的提升。阶段和内部目录 ID、revision 由引擎管理。凭据仅随需要的一次请求提供，阶段记录只保存凭据引用。
- `promotionStatus() → PromotionStatus`：给出 `phase`、`domainId`、`dcId`、`restartRequired` 以及失败时的 `{ code, step, retryable }`；读取不触发写入或重启。
- `resumePromotion(operationId, credentialInput?) → PromotionStatus`：从最近已完成的步骤恢复。重试复用已创建的林、域、DC 和账号；初始账号凭据已设置时不覆盖。需要重新授权或提供凭据时返回可识别的错误。

### 完成和验收

内部按目录准备、凭据与服务准备、DNS/共享配置、待重启、启动就绪记录进度。现有底层操作的先后依赖由插件处理。任何必须提前激活的内部组件，都不能让公共提升状态提前报告完成。持久化由 `PersistenceQueue` 完成；跨目录、密钥库和服务的操作使用可恢复步骤，失败后返回具体失败阶段。

提升完成意味着机器和服务已达到目标配置；域登录是否成功单独由认证结果决定。首次打开、刷新和重启均停在登录页。提升和加域后由用户输入密码，预置本地凭据不会转换为域登录凭据。切换查看机器不启动提升、重启或重新登录。

首域回归通过同一实际场景检查提升前、待重启和重启后。用同一个域账号分别核对 ADUC、`net group`、`Get-ADGroupMember` 与 `whoami /groups` 的语义，再在 DNS 注册等步骤注入失败并恢复，检查没有重复林、DC 或成员链接，且既有域凭据未被覆盖。

### 机器启动、运行期与实验资源

- Windows 基础服务由 `windowsServices.ts` 注册。预设通过 `initialServices` 声明额外服务及首次运行状态，`serviceAccounts` 指定服务账户。再次启动时 SCM 按持久化启动类型处理，查询不启动服务。
- 服务对象安全描述符（owner/group/DACL）的唯一权威是 host `ServiceManager` 记录：插件只给初始 DACL，`sc.exe sdset`（WRITE_DAC/WRITE_OWNER）改后随服务配置持久化（偏离默认才落盘，旧存档无此字段即默认，不迁移），重启/刷新不丢。`sdshow`（READ_CONTROL）、命名 `query`/`qc`（SERVICE_QUERY_STATUS/CONFIG）、start/stop/config 全部经 SRM 按服务对象 GENERIC 映射检查，且访问检查先于状态错误（1056/1062/1058/1051/1052）；枚举全部服务是 SCM 级操作不逐个检查。SDDL 用服务对象权限代码（CC/DC/LC/SW/RP/WP/DT/LO/CR/SD/RC/WD/WO，GA/GR/GW/GX 展开），ACE 存 canonical 顺序（显式 deny 在前）；SACL 不建模，`sdset` 带 `S:` 明确报错不假成功。真实 `sc.exe sdshow` 只请求 DACL|SACL、不输出 O:/G: 并带审计 S: 段；本模拟无 SACL，输出含 O:/G: 以便 sdset→sdshow 往返完整描述符。services.msc 属性 Security 页为只读视图（真实 services.msc 无此页），与 `sc.exe`、PowerShell `Get-Service` 的 `SecurityDescriptor` 读同一描述符。
- 关机先拒绝新请求，等待本次启动已接收的请求结束，再清空易失状态。客户端绑定创建时的 `bootId`。LabServices 在清理事件中释放该机器的登录会话和票据，持久化 SAM 保留。
- `machine.clock.advance(ms)` 向前推进本机时间。任务引擎按系统时区计算每日边界，跨越多个边界时每项任务只触发一次。Schedule 停止期间跳过触发，重新启动时从当前时间计算。
- 文件树的初始内容由 `filesystem-fixtures.js` 提供。桌面加载 SAM 后完成依赖 SID 的授权，`lab-fixtures.js` 与 `task-fixtures.js` 分别建立实验安全资源和任务定义。持久化标志与对象同属机器，删除后的资源不会因打开工具而重建。

### 本地 SAM 与账户策略

- 新建 SAM 时生成并持久化本机 SID。读档沿用已有 SID。用户与自定义组共享递增 RID，改名保留 SID，删除后重新创建分配新 RID。
- 本地账户策略（密码/锁定）与用户权利分配的唯一权威是目标机器 SECURITY 容器内的 LSA 策略（`LsaProvider`，`WinLab\LSA\Policy` 的 `AccountPolicy`/`UserRights`/`CachedLogonsCount`）；`MachineSamEngine` 改密校验、登录权利检查与 `LogonTokenFactory` 令牌特权都在登录/改密时读它，已发令牌不随策略变更。guest 只拿冻结只读投影，secpol/gpedit/GPO 应用与 lab fixture 经 host 入口（`WS.context.securityPolicy`）写入；guest `os.security` 只剩 fixture 标志，旧存档中的 `policy`/`userRights` 副本读档时丢弃、不迁移不回退。普通注册表 API 对 SECURITY 值一律遮蔽且拒绝写入。`MachineSamEngine` 以机器时钟判断密码期限和锁定窗口；失败记录与密码历史引用随本机账户持久化，管理工具只能获取投影，不能读取凭据引用或历史引用。
- 用户改密通过 `machine.sam.user.change-password` 校验原密码、改密权、最短期限及历史。强制首次改密不受最短期限限制。管理员重置走 `machine.sam.user.set-password`，仍检查长度和复杂度。重置密码与解除锁定是独立操作。
- 账户数据库的唯一权威是机器注册表 `os.registry` 的 sam Hive 容器（`HKLM\SAM\Domains\Account\Users\<RID hex>` 等键，`SamDatabase`/`SamHive` 负责加载、持久化与迁移）；SAMR 与注册表视图读同一容器，无双写。普通注册表写操作对 SAM/SECURITY 容器一律拒绝，账户只能经 SAMR 修改。`LabRecord.localSam` 只是读时投影（剥离凭据字段），供旧 checker/认证消费方使用，不是权威。
- 新密码以真实 NT 哈希（NTOWFv1，MD4/UTF-16LE，16 字节）存于 SAM 容器内的用户键。旧账户的 SecretVault PBKDF2 验证器不可逆转、不能冒充 NTLM 材料；用户以原密码成功登录或改密时升级为 NT 哈希并退役旧验证器。不伪造 F/V 二进制记录。

### 交互式登录事务

- `local.authenticate` 只验证账户并返回主体。UAC 凭据确认、批处理及 RDP 重连不会因此创建交互式桌面会话。
- 机器侧 `InteractiveLogonPolicy` 按登录目标展开组，再检查拒绝和允许交互式登录的用户权利。显式空允许列表拒绝所有人。成员机的 BUILTIN 来自本机 SAM，域控使用目录别名。仅新建 SAM 初始化 Users 的 INTERACTIVE 和 Authenticated Users 成员，已有成员关系原样保留。
- 域登录只有在授权成功后才提交目录会话及 LSASS 登录会话。拒绝时撤销临时目录会话并清理本次 Kerberos 票据。离线验证读取机器持久化的缓存记录及当前 SAM，桌面不再自行登记 LSASS 会话。
- 桌面 AuthenticationId 的高低位来自 LSASS 返回的登录 LUID。解锁核对原会话与主体后复用该 ID。非交互登录类型仍有各自的生命周期。

### Registry 初始化与持久化行为

- Windows 注册表基线与实验预设在桌面启动、SAM 可用后显式执行 `WS.registry.initialize()`，只对尚未初始化的机器域写入初始值；`getValue`、`keyExists`、`listValues` 等查询绝不补种已删除的键和值。
- 注册表持久化事实仍由唯一的 MachineKernel `os.registry` 扩展域持有。Regedit、CMD 与 PowerShell 共享 `WS.registry`，不创建第二份权威存储。
- HKCR 行为仍是过渡实现；访问检查已由 M6 host SRM 统一（见下），但仍无内核级句柄表，不得据此声称完整兼容 Windows。

### Registry M1：逻辑 Hive、Provider、句柄与唯一数据源

- `host/src/engine/objects/registry/RegistryEngine.ts` 是机器注册表唯一操作入口，所有 GUI、CMD、PowerShell 操作通过 `js/model/registry.js` 无状态薄适配器同步直调。键值数据只存于 `MachineKernel` 的 `os.registry`，结构版本 3，使用 JSON 兼容的逻辑 Hive；HKLM 的 SYSTEM/SOFTWARE/SAM/SECURITY 是四个独立 Hive 容器，HKLM 根只做枚举合并，不能在其下新建顶层键；REGF/`.hv` 编解码不参与运行。
- `RegistryNamespace.ts` 负责根键/用户 Hive/WOW64 路由；`RegistryProvider.ts` 直接操作 `RegistryHive.ts`，不复制状态；`RegistryMigration.ts` 对旧平铺状态与版本 2 单 machine blob 进行一次性就地替换（版本 2 按顶层键拆入四容器，HARDWARE 为易失键不迁移），失败即报错，不设置旧读取回退。
- `RegistryHandleTable.ts` 只保存键对象 ID、提供者与访问掩码。打开句柄以调用者 Token、有效 DACL 和请求的访问掩码授权；后续操作校验已授予权限；句柄关闭和机器关机后失效，删除后重建同名键不复活旧对象引用。SYSTEM 以显式主体参与 DACL 授权，不享有无条件绕过。
- `RegistryAccess.ts` 只把注册表描述符翻译为 ACE 掩码，授权语义由 M6 host SRM 实施；桌面 JS 不构造令牌、不计算 DACL。适配器不提供隐式 SYSTEM：调用方必须显式声明 `{user:true}`（交互令牌）或 `{system:true}`（系统上下文），都不传或都传直接报错；服务、GPO、环境预置等系统模型显式标注 system，最终仍需经过 DACL；用户命令必须提供现有访问令牌，不凭空添加管理员组。
- `RegistryRegFile.ts` 仅负责 .reg 文本的导入导出，`RegistryLabCheck.ts` 从相同 Machine-owned RegistryEngine 读取事实并计算检查结果，不再依赖桌面发布的易失快照。
- sam/security 容器根自预置起为 SYSTEM 独占 DACL（protected）。M2 起 SAM 账户数据直接落入 sam 容器并经 `SamProvider` 受控视图暴露；LSA 密钥待 M3 落入 security 容器，不另建第二份存储。

### M4 访问令牌

- LSASS 继续管理登录会话与凭据。登录通过后，`LogonTokenFactory` 根据已验证的账户、组和当时的有效用户权限策略生成令牌，由 `TokenManager` 保存。SAM、目录成员关系或权限策略的后续修改在下一次登录时生效。
- `TokenManager` 在内存中保存按实验和机器隔离的令牌，每个对象拥有独立的 TokenId 和 ModifiedId。句柄包含授权掩码，复制保留 AuthenticationId，并创建独立的组和权限状态。完整令牌和受限令牌分别保存，通过链接关联。完整性标签独立于普通授权组。
- LSASS 会话和已打开的句柄分别持有令牌引用。注销释放会话引用，关闭句柄释放该句柄的引用。机器重启由 `LabServices` 撤销该机器的所有令牌和句柄。KVM 桌面通过 `DesktopTokenAccess` 读取不可变视图，进程模型绑定这些视图（M6）。

### M5 UAC 与 AppInfo

- UAC 策略的唯一权威是机器注册表 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`（`EnableLUA`、`FilterAdministratorToken`、`ConsentPromptBehaviorAdmin/User`、`PromptOnSecureDesktop`、`LocalAccountTokenFilterPolicy`、`EnableVirtualization`，初始化时种入默认值，组策略写同一键），与 M3 SECURITY 容器内的账户策略/用户权利是两回事，不另建 UAC 设置库。host `UacPolicyAuthority` 读取并区分配置值与本机启动时捕获的有效值：`EnableLUA` 变更需重启（`rebootRequired`），其余值即时生效（`FilterAdministratorToken` 在内置 Administrator 下次登录重建令牌对时生效）。
- 管理员批准模式下交互式登录（控制台/远程）建立关联的完整/过滤令牌对：过滤只把 Administrators 与 S-1-5-114 标为 deny-only（不删 SID、不改完整令牌），Medium 完整性、特权按启用组重算；内置 Administrator 默认豁免，`FilterAdministratorToken=1` 时同样分拆。服务/批处理/网络登录不套交互 UAC；远程 UAC 下本地管理员账户（非内置 Administrator、非域管理员）的网络令牌被过滤且无链接完整令牌，`LocalAccountTokenFilterPolicy=1` 时恢复完整令牌。
- 提升请求由 host `AppInfoService` 协调：唯一请求 ID、绑定机器/登录会话/操作、状态机（pending→approved/cancelled/denied/expired）、一次性消费不可重放、前端伪造批准标志或伪造令牌投影一律拒绝；链接完整令牌永不下发桌面，同意提升只为新进程复制完整令牌，原过滤令牌与桌面不变。标准用户凭据提升经本地 SAM 验证、结果身份是该管理员的新次要登录会话、原令牌不变、不存明文。执行级别 `asInvoker` 不提升、`highestAvailable` 仅管理员分拆时提示、`requireAdministrator` 必提示；`ConsentPromptBehaviorAdmin=0` 静默、标准用户行为 0 自动拒绝。安全桌面只模拟对话框，不宣称隔离；虚拟化只有令牌元数据（Allowed/Enabled），不做重定向。审计由 host 记录且不含凭据、不编造事件 ID。计划任务 RunLevel Highest/Limited 的令牌选择也经 host。

### M6 SRM 与进程令牌绑定

- host `SecurityReferenceMonitor` 是 Lab 摸得到的检查点（文件、注册表键、服务、进程、目录对象）的唯一访问检查入口：规范 DACL 顺序（显式 Deny、显式 Allow、继承 Deny、继承 Allow）逐位收缩 RemainingAccess；deny-only 组只匹配 Deny ACE、disabled 组两者都不匹配；完整性强制在 DACL 与所有者隐含权之前（无标签对象为 Medium/NoWriteUp，低完整性令牌不能写高完整性对象，NR/NX 按标签策略）；所有者隐含 READ_CONTROL/WRITE_DAC；MAXIMUM_ALLOWED 计算授予集。Lab 16 observer demo 用 stored 顺序跑同一引擎，展示原始逐 ACE 走向。目录对象用 `evaluation: 'accumulate'` 的 AD DS 走法：stored 顺序走完全表、所有者隐含位先授予且 Deny 夺不走、部分 Deny 后其余位仍可由后续 Allow 授予、对象类型 GUID ACE 只在 GUID 位于请求的属性路径（类/属性集/属性/扩展权利）上时生效，Generic 映射为目录映射（Read `0x20094`、Write `0x20028`、Execute `0x20004`、All `0xf01ff`）。
- 特权覆盖（备份/恢复意图、SeChangeNotifyPrivilege 穿越、SeDebugPrivilege）是 DACL/MIC 拒绝后的回退：只有实际靠特权授予时才在真实令牌上标记 `SE_PRIVILEGE_USED_FOR_ACCESS`，不需要时不标记；held 但 disabled 的特权不授予。
- 文件检查点（`js/model/fs.js`）只翻译描述符与粗粒度权利为掩码，经 `WS.sec.srmAccessCheck` 用 host 签发的令牌视图检查；伪造投影被 host 拒绝，不回退到身份自称的 SID。注册表与服务检查点在 host 内直接调 SRM，调用方传令牌组属性与完整性。目录对象经薄适配层 `directory/access-check.ts` 进入同一 SRM：适配层只处理目录描述符形状（无 DACL_PRESENT 时 fail-closed 不进 SRM 的 NULL DACL 授予、审计 ACE 剔除、PRINCIPAL SELF 解析为对象 SID、OWNER RIGHTS 按所有者身份翻译并决定隐含掩码、目录对象不做完整性检查），走法本身归 SRM。所有目录检查收口到 `checkDirectoryObjectAccess`（含 GPO 安全过滤、DRSUAPI Get-Changes、AccessCheck 诊断与 AGDLP 校验），继承 ACE 一律计入。目录会话的 deny-only 组来自 DC 侧令牌：Kerberos 绑定取 PAC 授权组属性，密码绑定由 DC 按当前成员关系建令牌故为空；调用方机器的交互 UAC 过滤不传播进网络登录令牌。
- 进程对象在创建时绑定主令牌：指定身份（提升 Full 令牌、runas、计划任务主体）优先，未指定时继承父进程令牌；查询返回绑定的令牌投影，创建身份不变则投影稳定。线程模拟令牌只在现有 Lab 13/24 线程模型里接通（访问检查跑在线程模拟令牌上，进程主令牌不变），进程模型本身没有线程对象，不硬造。
- 不是完整 SRM 内核仿真：无 SACL 生成（审计仍归对象引擎）、无受限令牌二次求值。
