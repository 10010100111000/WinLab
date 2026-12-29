# WinLab — AI & 工程开发约定

> 本文档面向 AI 编程助手与开发者：简洁、可执行、无废话。  
> 详细文档总入口：[docs/README.md](./docs/README.md)（按需只读对应模块文档，不要一次通读全部历史 RFC）。

---

## 1. 项目结构速查

| 路径 | 职责 | 技术栈 |
| :--- | :--- | :--- |
| `host/src/App.tsx`, `components/` | 外层实验工作台 UI（多机 KVM Tabs、Tasks、BloodHound） | React 19 + TypeScript + Vite |
| `host/src/engine/` | 核心模拟基座（`world/`、`machine/`、`network/`、`directory/`、`protocol/`、`provisioning/`、`validation/`、`bloodhound/`、`plugins/`） | 纯 TypeScript + Zod（**禁止依赖 React/DOM**） |
| `host/src/labs/` | 声明式实验格式（`schema.ts`）与实验预设（`presets/`） | TypeScript + Zod |
| `host/src/storage/` | IndexedDB 持久化适配器与凭据库（仅存持久化事实，不存易失运行态） | IndexedDB |
| `host/src/runtime/` | **[过渡期冻结]** 旧 `iframe` + `MessageChannel` 兼容层，Phase 3 跑通后下线，**禁止继续投入新功能** | MessageChannel（待移除） |
| `index.html`, `js/`, `css/` | 复用的 Windows 桌面壳子与管理工具（`js/apps/`、`js/term/`、`js/shell/`）；Phase 3 起以 KVM 模式运行在同一 JS 空间，通过薄适配器直连 `activeMachine` | 原生 JS（`window.WS`） |

---

## 2. 核心工程红线（必须遵守）

1. **单一内存真相与 DB/RAM 严格分层**：去掉 `iframe` 隔离后不再存在 Host/Guest 双份状态。每台服务器是一个独立的 `Machine` 对象，全部运行态归 `LabWorld` 内存管理；业务代码只读写内存对象，持久化事实由统一 `PersistenceQueue` 异步落盘至 IndexedDB，易失态（LSASS 会话、Kerberos 票据、端口监听表、未提交表单草稿）只存内存。契约详见 [docs/platform/lab-engine.md](./docs/platform/lab-engine.md)。
2. **拒绝双写与吞错**：`js/model/` 作为现有 GUI/CMD/PS 的薄适配器层，直接调用内存中的 `activeMachine`（纯内存变更同步直调，加密/跨机协议显式 `async`）；**禁止先改本地副本再异步同步、禁止吞错、禁止用整包投影覆写正在编辑的表单草稿**。
3. **全插件化机器能力**：启动服务器、配置 NIC/IP/路由、安装角色、启停服务与绑定端口、自定义预配置动作（`ProvisionActionPlugin`）、`CheckRule` 与工具入口（PowerShell/GUI/插槽），一律通过统一 `PluginRegistry` 注册并按实验 `capabilities` 门控；**禁止在核心大文件堆 `switch` 或硬编码全量引擎实例化**。
4. **逻辑共享不重复**：核心业务能力写在引擎/插件服务里，GUI、PowerShell、统一预配置管线（`UnifiedProvisioner`）共用同一份实现。
5. **控制首屏体积**：重型视图/第三方库（如图引擎、终端库）与非核心角色插件必须使用 `React.lazy` 或动态 `import()` 懒加载。
6. **真实模拟，拒绝假输出**：未实现的功能明确返回 `NotSupported`，不得用固定字符串或假状态通过实验 `Check`。
7. **实验无状态校验与统一预配置**：预配置由 `UnifiedProvisioner` 在开局阶段一次性原子完成（不依赖点开机器页面）；任务支持任意顺序跳转，每步 `CheckRule` 必须无状态幂等，失败时返回结构化逐条原因。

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
