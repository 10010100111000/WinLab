# 展示层 UI/UX 实现说明

> 返回总入口：[docs/README.md](../README.md)  
> 代码位置：`host/src/App.tsx`、`host/src/styles.css`、`host/src/components/lab/`

---

## 1. 界面结构与设计原则

展示层严格保持原型克制的暗色双栏交互风格：
- **无视频课、无侧边课程大纲**：所有实验说明与引导都在右侧 `Tasks` 面板完成。
- **任务不锁顺序**：点 `All tasks` 可自由跳转任意步骤。
- **双模式随时切换**：`guided`（完整正文 + 命令块 + Hint）与 `challenge`（精简目标，隐藏命令块），进度互不覆盖并持久化到 `localStorage`。

```text
TopBarPlaceholder (全局预留栏，保留 .brand-name)
LabTitleBar       (实验标题 + Credentials / Reset)
Main Split:
  ├─ Left:  VmTabs (1..N 台机器 + Ctrl+Alt+Del + 全屏)
  │         VmDisplay (真实 Windows 桌面容器，单运行时同 JS 空间)
  │         VmStatus (当前机器 + 连接状态 + AD Topology 入口)
  ├─ Divider (可拖拽调宽 38%~84%，拖拽时自动屏蔽 iframe 鼠标事件)
  └─ Right: TaskPanel (单步 / All tasks / 完成页 + Check 诊断卡片 + Hint)
            TaskFooter (Check / Get a hint + Switch mode / Up next)
```

---

## 2. 组件拆分

| 组件文件 | 职责 |
| :--- | :--- |
| [LabTitleBar.tsx](../../host/src/components/lab/LabTitleBar.tsx) | 展示当前实验标题，打开 `Credentials` 与 `Reset` 弹窗 |
| [VmTabs.tsx](../../host/src/components/lab/VmTabs.tsx) | 渲染 **1～N 台机器**标签、电源状态圆点、单机下拉菜单（`Take snapshot` / `Lock screen` / `Restart` / `Clipboard` / `Stop`）、`Ctrl+Alt+Del` 与全屏 |
| [TaskPanel.tsx](../../host/src/components/lab/TaskPanel.tsx) | 单步/全部/完成三视图、收起竖条（恢复滚动位置）、失败诊断卡片（`✓ / ✗` 逐条原因）、Hint 与底部三行 `TaskFooter` |
| [CredentialsModal.tsx](../../host/src/components/lab/CredentialsModal.tsx) | 展示实验凭据表，支持一键复制到剪贴板与 Toast 提示 |
| [ResetModal.tsx](../../host/src/components/lab/ResetModal.tsx) | 确认后调用 `resetLabToSpecBaseline` 还原全部机器与任务进度 |

---

## 3. 多机（3～4+ 台）UI 与性能策略

- **标签栏自适应**：`.machine-tabs` 横向可滚动；机器数 ≥ 4 时自动启用 `.compact` 紧凑宽度并隐藏文字状态，保留电源圆点与机器名，确保右侧 `Ctrl+Alt+Del` 与全屏按钮不被挤压。
- **单活跃 iframe 策略**：浏览器同一时间仅挂载**当前选中的 1 台机器的 iframe**；切机时自动 `lock()` / `flush()` 保存快照并卸载旧 iframe。后台 `running` 机器的网络、DNS、AD 域服务仍由外层引擎持续响应。
