# WinLab — AI & 工程开发约定

> 本文档面向 AI 编程助手与开发者：简洁、可执行、无废话。  
> 详细文档总入口：[docs/README.md](./docs/README.md)（按需只读对应模块文档，不要一次通读全部历史 RFC）。

---

## 1. 项目结构速查

| 路径 | 职责 | 技术栈 |
| :--- | :--- | :--- |
| `host/src/App.tsx`, `components/` | 外层实验平台 UI（多机 Tabs、Tasks、BloodHound） | React 19 + TypeScript + Vite |
| `host/src/engine/` | 权威模拟引擎（`network/`, `directory/`, `protocol/`, `provisioning/`, `validation/`, `bloodhound/`, `plugins/`） | 纯 TypeScript + Zod（**禁止依赖 React/DOM**） |
| `host/src/runtime/` | Host ↔ 桌面 iframe 隔离通信（`protocol.ts`, `WinLabRuntimeAdapter.ts`） | MessageChannel |
| `host/src/labs/` | 声明式实验格式（`schema.ts`）与实验预设（`presets/`） | TypeScript + Zod |
| `host/src/storage/` | IndexedDB 持久化（`LabRepository.ts`, `lab-schema.ts`） | IndexedDB |
| `index.html`, `js/`, `css/` | 单机 Windows 桌面运行时（OS、窗口、PowerShell、MMC 工具） | 原生 JS（`window.WS`） |

---

## 2. 核心工程红线（必须遵守）

1. **权威边界**：网络、AD 目录、单机权威状态（`MachineStateEngine`）、DNS/LDAP/Kerberos/SMB 权威状态归 `host/src/engine/`；单机桌面只管本机 UI 与偏好，GUI/CMD/PS 统一通过 `js/model/` 门面调用 Host 引擎（契约速查见 [docs/platform/lab-engine.md](./docs/platform/lab-engine.md#5-hostguest-事实归属与统一接口速查ai--开发者必读)）。
2. **新能力插件化**：新增 PowerShell 命令、GUI 应用/属性页插槽、自定义 `CheckRule`、开局动作，必须通过 `hostPlugins`（`host/src/engine/plugins/PluginRegistry.ts`）或 `WS.plugins`（`js/core/plugins.js`）注册，并按实验 `capabilities` 门控；**禁止继续往核心大文件堆 `switch`**。
3. **逻辑共享不重复**：核心业务能力写在引擎服务里，GUI、PowerShell、Provisioner 共用同一份实现。
4. **控制首屏体积**：重型视图/第三方库（如图引擎、终端库）必须使用 `React.lazy` 或动态 `import()` 懒加载。
5. **真实模拟，拒绝假输出**：未实现的功能明确返回 `NotSupported`，不得用固定字符串或假状态通过实验 `Check`。
6. **实验无状态校验**：任务支持任意顺序跳转，每步 `CheckRule` 必须无状态幂等，失败时返回结构化逐条原因。

---

## 3. 验证与提交规范

每次修改代码后，提交前必须执行：

```bash
# 在 host/ 目录下运行类型检查 + 生产构建 + 单元测试
npm run build && npm run test:unit
```

- **文档同步**：改动模块设计或新增能力时，只更新 [docs/platform/](./docs/platform/) 下对应的单篇文档，**不要新建零散重复的规划文件**。
- **Git 忽略**：`node_modules/` 与 `host/dist/` 不提交；不随意提交未确认的 `package-lock.json` 噪音。
- **提交信息**：使用简明 Conventional Commits（如 `feat(labs): ...`、`fix(directory): ...`、`docs: ...`）。
