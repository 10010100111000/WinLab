# WinLab 微内核与插件化解耦架构设计

> 目标：支持持续扩展大量 Windows/AD/红队底层模拟（PowerShell 命令、图形界面、ACL/Privilege/SID、Kerberos、BloodHound 等），同时保证**核心代码不膨胀、新增功能 0 侵入、用户首屏只下载当前实验真正用到的 JS/CSS**。

---

## 1. 核心原则：微内核 + 能力插件包（Microkernel + Capabilities）

整个系统按“**常驻内核（Core）**”与“**按需能力插件（Capability Modules）**”两层拆分：

| 层级 | 包含内容 | 加载时机 |
| :--- | :--- | :--- |
| **Core（常驻内核）** | 窗口管理、基础文件系统/注册表、PowerShell 语法解析与管道、网络引擎骨架、身份 Token、通用 MMC/属性页/选择器控件、`PluginRegistry` | 打开页面即加载（体积恒定） |
| **Capability Modules（能力插件）** | `ad`、`dns`、`gpo`、`kerberos`、`iis`、`hyperv`、`redteam-acl`、`redteam-kerberos`、`ntfs-acl`、`bloodhound`、`linux-cli` | 仅当当前 `lab.json` 在 `capabilities` 中声明，或用户点击对应功能时动态 `import()` |

实验配置只需声明依赖：
```json
{
  "id": "lab-acl-abuse",
  "capabilities": ["ad", "kerberos", "redteam-acl"],
  "tasks": [...]
}
```
未声明的模块（如 `hyperv`、`iis`、`spaces`）不会下载，也不会在桌面菜单或终端中出现。

---

## 2. 四大解耦注册表

### 2.1 外层平台插件注册表（`host/src/engine/plugins/PluginRegistry.ts`）
- **能力模块懒加载**：`registerCapabilityModule(id, () => import('...'))`，切实验时调用 `loadCapabilities(spec.capabilities)` 自动按需拉取并去重。
- **自定义验证规则扩展**：`registerCheckHandler(type, fn)` —— 新实验类型（如 Kerberoasting、NTFS ACL）只需注册自己的断言函数，无需把 `LabEvaluator.ts` 写成几千行大 `switch`。
- **自定义开局动作扩展**：`registerProvisionHandler(action, fn)` —— 新能力插件自己注册开局预置逻辑（如注入 ACE、创建 SPN、配置 `sIDHistory`）。

### 2.2 PowerShell 命令注册表（`WS.plugins.registerCmdlet`）
- PowerShell 内核只管解析、管道、变量和格式化。
- 新增命令只需新建一个独立文件并调用 `WS.plugins.registerCmdlet({ name, capability, run })`；若当前实验未启用该 `capability`，命令不会注册，终端表现与真实 Windows 未安装模块一致。

### 2.3 图形应用点击懒加载（`WS.plugins.registerLazyApp`）
- 桌面核心只注册极轻量的应用元数据（`id`、`name`、`icon`、`keywords`、`capability`）。
- 用户真正双击图标或运行 `dsa.msc` / `dnsmgmt.msc` 时，才动态加载该应用的 JS 与 CSS 并打开窗口，未点击前首屏 **0 KB**。

### 2.4 局部图形界面插槽（Extension Points / Slots：`WS.plugins.registerSlot`）
解决“同一套 UI 出现在多个窗口”的复用问题（例如 **Windows Security / ACL 选项卡**）：
- 宿主窗口预留插槽：
  - `aduc.object.properties`（ADUC 对象属性弹窗）
  - `fs.item.properties`（资源管理器文件/文件夹属性弹窗）
  - `regedit.key.permissions`（注册表权限弹窗）
- 权限插件只写**一套通用 ACL 编辑器组件**，分别注册到上述插槽中。核心窗口通过 `WS.plugins.getSlotItems(slotId, target)` 动态渲染额外标签页，彼此完全解耦。

---

## 3. 新增能力的标准开发规范（绞杀者模式）

旧代码保持稳定不推倒重来；**从现在起所有新增底层模拟必须遵守**：
1. **逻辑下沉**：核心状态变更写在 `host/src/engine/` 独立服务模块中，PowerShell、GUI、Provisioner 三端共享同一份实现。
2. **插件注册**：通过 `hostPlugins` / `WS.plugins` 注册命令、GUI 应用、属性页插槽、校验器与开局动作，禁止往核心 `switch` 里堆砌业务代码。
3. **独立分包**：重型视图（如 BloodHound、Linux 终端、高级图形编辑器）必须使用动态 `import()` 懒加载。
