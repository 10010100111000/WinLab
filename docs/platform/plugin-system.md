# 全插件化机器基座与扩展架构

> 返回总入口：[docs/README.md](../README.md)  
> 代码位置：`host/src/engine/plugins/PluginRegistry.ts`、`host/src/engine/world/`、`host/src/engine/machine/`

---

## 1. 为什么必须全插件化

WinLab 的机器能力涵盖网络接口/路由、防火墙、DNS、AD DS、Kerberos KDC、SMB、DHCP、IIS、红队工具与 Linux 节点。如果继续在核心大文件或 `LabEngineBundle.ts` 里硬编码全量实例化：
1. 每台机器无论装没装角色都被迫背负全部引擎逻辑，耦合严重；
2. 新增一个服务、端口协议、预配置动作或校验规则都要改多处核心 `switch`；
3. 首屏包体与初始化成本不断膨胀。

因此采用 **微内核（`LabWorld` + `MachineKernel`）+ 统一 6 类插件体系**，一切机器能力按角色与实验 `capabilities` 声明式挂载、按需懒加载。

---

## 2. `MachineKernel` 微内核职责

每台 `Machine` 对象只包含最薄的内核骨架，不写死任何具体 Windows 角色或协议：

- **电源与生命周期**：`boot()`（激活网络栈 → 按依赖拓扑启动 `auto` 服务插件 → 绑定监听端口）、`shutdown()`（逆序停止服务释放端口 → 清空本机 RAM 运行态）。
- **网络栈挂点（`machine.net`）**：管理 NIC、IP/掩码、静态/默认路由与防火墙过滤钩子，并接入 `VirtualNetwork`。
- **端口监听表（`machine.ports`）**：统一管理 TCP/UDP 端口绑定、冲突检测与入站请求分发（`dispatch(proto, port, packet)`）。
- **服务管理器（`machine.services`）**：管理服务注册、依赖关系、启停与状态迁移。
- **角色管理器（`machine.roles`）**：管理已安装角色清单，负责在安装/卸载时挂载或移除对应插件。
- **事件总线（`machine.events`）**：发布细粒度变更事件供 UI 与持久化队列订阅。

---

## 3. 统一 6 类插件插槽（`PluginRegistry`）

合并原 `hostPlugins` 与 `WS.plugins` 两套割裂体系，由 `PluginRegistry` 统一管理注册、按需加载与 `capabilities` 门控：

| 插件类型 | 核心职责 | 挂载与生效时机 | 典型示例 |
| :--- | :--- | :--- | :--- |
| **1. `NetworkPlugin`** | NIC、IP/掩码、静态/默认路由、DHCP 行为、防火墙入站/出站过滤钩子 | `machine.boot()` 第一阶段生效并注册进 `VirtualNetwork` | `static-nic`、`dhcp-client`、`windows-firewall`、`router` |
| **2. `ServicePlugin`** | 定义服务名、依赖、启动类型、启停钩子，以及**需要监听的 TCP/UDP 端口与协议处理器** | 所属角色安装时注册；`start()` 向 `machine.ports` 绑定端口，`stop()` 自动释放端口 | `dns-server`(53)、`kdc`(88)、`ntds-ldap`(389/636)、`smb-server`(445)、`iis-http`(80/443) |
| **3. `RolePlugin`** | 能力组合包：打包一组 `ServicePlugin` + 持久化存储切片 + 默认预配置 + 校验规则 + 工具入口 | 实验声明 `capabilities` 或在机器上安装角色时动态 `import()` 加载 | `ad-ds`、`dns`、`file-server`、`dhcp`、`iis` |
| **4. `ProvisionActionPlugin`** | 实验开局/重置时的声明式动作处理器 | `UnifiedProvisioner` Stage 2 按声明顺序执行 | `machine.setIdentity`、`machine.installRoles`、`network.addRoute`、`ad.createForest`、`fs.writeFile` |
| **5. `CheckPlugin`** | 无状态实验自动校验规则 | `LabEvaluator` 执行 `Check` 时实时调用，按当前实验 `capabilities` 核对归属 | `ad.userExists`、`dns.recordExists`、`custom` |
| **6. `ToolPlugin`** | PowerShell Cmdlet、原生终端命令、GUI 应用与属性页插槽（Slots） | 按当前 `activeMachine` 已安装角色与实验 `capabilities` 动态暴露 | `Get-ADUser`、`aduc`、`dnsmgmt`、`security-acl-tab` |

---

## 4. 能力门控（`capabilities`）与生命周期约定

| 实验 `capabilities` 配置 | 可选扩展可见范围 |
| :--- | :--- |
| 省略 `capabilities` | `LabPackageSpecSchema` 默认启用基础核心集（如 `['ad-ds', 'dns']`） |
| 显式空数组 `[]` | 仅保留内核基础功能，关闭所有带能力标记的扩展 |
| 非空数组 `[...]` | 仅启用列出的能力（忽略大小写） |

- **懒加载与去重**：`registerCapabilityModule(id, () => import('...'))` + `loadCapabilities(ids)` 内置并发去重与失败可重试。
- **隔离执行权限**：代码模块加载后可缓存在内存，但**每次执行 Check / Provision / Tool 时都必须核对当前实验与当前机器的启用清单**，切换实验（A → B → A）时不得串用旧实验专有处理器。
- **自定义 Provision 原子性**：插件动作只修改尚未发布的草稿状态，全部动作通过 schema 校验后统一原子落盘，失败直接丢弃草稿。

---

## 5. 开发约定

1. **新能力一律走插件注册**：禁止往 `MachineKernel`、`LabEvaluator`、`LabProvisioner`、`ps-runtime.js` 等核心文件堆砌业务 `switch`。
2. **端口由服务托管**：协议引擎不得私自写死全局监听，必须通过所属 `ServicePlugin` 在 `start()` 时绑定 `machine.ports`，`stop()` 时解绑，保证停服后网络端口真实不可达。
3. **逻辑下沉共享**：核心业务写在插件服务中，GUI、PowerShell 与 `ProvisionActionPlugin` 共用同一份实现。
4. **重型视图懒加载**：如图引擎（BloodHound）与重型管理工具必须动态分包加载，控制首屏体积。
