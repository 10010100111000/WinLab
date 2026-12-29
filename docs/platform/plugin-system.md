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
