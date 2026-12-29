# 微内核与插件解耦架构

> 返回总入口：[docs/README.md](../README.md)  
> 代码位置：`host/src/engine/plugins/PluginRegistry.ts`、`js/core/plugins.js`

---

## 1. 为什么必须解耦

随着模拟能力不断增加（AD、DNS、GPO、Kerberos、ACL、Privilege、IIS、Hyper-V、红队工具、Linux 节点），如果全部硬编码进核心文件，会导致：
1. 核心代码无限膨胀，修改一处牵连全局；
2. 用户做一个简单实验也要下载大量无关的 JS/CSS。

解决方案采用 **微内核（Core）+ 按需能力插件（Capability Modules）**：
- **Core（常驻）**：窗口管理、基础文件系统/注册表、PowerShell 解析与管道、网络骨架、身份 Token、通用 MMC/属性页/选择器控件、插件注册表。
- **Capability Modules（按需）**：每个实验在 `lab.json` 中通过 `capabilities: ["ad", "dns", ...]` 声明依赖，只加载用到的模块。

---

## 2. 外层平台插件注册表（`hostPlugins`）

自定义 Check 使用 `type: custom`，声明 handler、capability、parameters 和 label。处理器注册时传入所属能力，校验器按当前实验清单和注册归属双重核对。处理器收到实验记录及参数的副本，其修改不会影响后续校验。未启用、未注册或执行异常均返回逐条失败结果，重复注册报错。处理器代码可缓存，执行权限按每次请求决定。

自定义 Host 开局动作使用 `action: custom`，声明 handler、capability 和 parameters。`prepareLabRecordFromSpec` 按声明顺序处理动作，插件只修改尚未发布的草稿。全部动作完成并通过记录校验后，重置入口用原子事务保存实验并清理快照。插件失败时丢弃草稿。处理器不得自行持久化或触发外部副作用。同步 builder 遇到自定义动作明确报错，调用方应使用异步准备入口。

### P0.3 能力与生命周期约定

| 输入 | 可选扩展的可见范围 |
| --- | --- |
| 独立桌面、旧版挂载消息未传 labCapabilities | 保留全开兼容行为 |
| 实验预设省略 capabilities | LabPackageSpecSchema 默认提供 ad、dns |
| 显式空数组 | 保留核心功能，关闭带能力标记的扩展 |
| 非空数组 | 仅启用列出的能力，忽略大小写 |

消息中的 capabilities 表示通信协议能力，labCapabilities 表示实验扩展。后者必须保留空数组。能力过滤只管理扩展入口，业务授权仍由 Host 校验。

Host 缓存加载结果，失败可重试。isCapabilityLoaded 只能说明代码已加载。异步加载返回后检查挂载是否已取消。Guest 每次挂载使用新 iframe，插槽查询按当前清单过滤。已注册命令与应用仍依赖 iframe 销毁释放，暂不支持在原桌面热卸载。

P0.6 接入自定义 Check 和 Provision 分派时，按当前实验核对处理器所属能力，停用后拒绝旧回调。验收需在同一 Host 内切换 A → B → A，确认 B 无法执行 A 专有动作，返回 A 后动作只执行一次。

位于 [PluginRegistry.ts](../../host/src/engine/plugins/PluginRegistry.ts)：
- **`registerCapabilityModule(id, () => import('...'))`** + **`loadCapabilities(ids)`**：动态分包懒加载，内置并发去重。
- **`registerCheckHandler(type, fn)`**：插件可注册专属自动验证规则，无需把 `LabEvaluator.ts` 写成超大 `switch`。
- **`registerProvisionHandler(action, fn)`**：插件可注册专属开局预置动作。

---

## 3. Windows 桌面端插件注册表（`WS.plugins`）

位于 [js/core/plugins.js](../../js/core/plugins.js)，通过 `RuntimeInitPayload.labCapabilities` 接收当前实验开启的能力：

| 机制 | API | 作用 |
| :--- | :--- | :--- |
| 能力门控 | `WS.plugins.hasCapability(cap)` | 未声明的能力模块不注册、不显示（独立模式默认全开） |
| PowerShell 命令注册 | `WS.plugins.registerCmdlet(def)` | 新增命令独立成文件并注册，**0 修改** `ps-runtime.js` |
| 原生终端命令注册 | `WS.plugins.registerNative(name, fn, meta)` | 新增 `icacls` / `takeown` 等原生命令，**0 修改** `natives.js` |
| 图形应用点击懒加载 | `WS.plugins.registerLazyApp(def)` | 核心仅存元数据，用户点击图标/运行命令时才加载 JS 与 CSS |
| 局部界面插槽（Slots） | `WS.plugins.registerSlot` / `resolveSlotTabs` | 已接入 [aduc-properties.js](../../js/apps/aduc-properties.js)（`aduc.object.properties`）与 [explorer.js](../../js/apps/explorer.js)（`fs.item.properties`），样板插件见 [security-acl-tab.js](../../js/plugins/security-acl-tab.js) |

---

## 4. 新增能力的开发约定（绞杀者模式）

1. **老代码稳定不动，新能力一律走插件注册**，禁止往核心文件堆砌业务 `switch`。
2. **逻辑下沉共享**：底层能力写在独立引擎服务里，PowerShell、GUI、Provisioner 三端共用同一份实现。
3. **重型视图必须懒加载**：参考 [BloodHoundModal.tsx](../../host/src/components/bloodhound/BloodHoundModal.tsx) 的 `React.lazy` 独立分包方式，确保首屏体积恒定。
