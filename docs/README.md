# WinLab 文档总入口

> 本文件是整个 WinLab 项目的**唯一文档入口**；AI 编程助手与工程开发约定见 [AGENTS.md](../AGENTS.md)。  
> 文档按**总体规划 → 展示层与实验平台 → 底层模拟引擎**三层组织，每份文档只负责一个明确主题。

---

## 一、总体规划

| 文档 | 内容说明 |
| :--- | :--- |
| [总体路线图与实验规划](./platform/roadmap.md) | 项目当前进度、**AD 基础实验 → 底层模拟补齐 → 进阶红队实验**的演进路线与底层缺口清单 |

---

## 二、展示层与实验平台实现（`docs/platform/`）

| 文档 | 负责层次 | 内容说明 |
| :--- | :--- | :--- |
| [展示层 UI/UX 实现](./platform/presentation-ui.md) | 展示层（`host/src/components/`） | Lab 主工作区布局、1～N 台机器 Tabs 适配、Tasks 双模式（Guided/Challenge）、凭据/重置弹窗与响应式细节 |
| [实验引擎与 Host↔Guest 接口契约](./platform/lab-engine.md) | 应用层 & 契约（`host/src/labs/`, `engine/machine/`, `provisioning/`, `validation/`） | 声明式 `LabPackageSpec`、自动构建与重置、跨层 `Check` 验证、**Host↔Guest 事实归属与统一接口速查** |
| [微内核与插件解耦架构](./platform/plugin-system.md) | 扩展机制（`PluginRegistry`, `WS.plugins`） | `capabilities` 按需加载、PowerShell 命令注册表、GUI 点击懒加载与属性页插槽（Extension Points） |
| [BloodHound 模拟器实现](./platform/bloodhound.md) | 拓扑与安全分析（`bloodhound/`） | `DirectoryEngine` 实时投影、BFS 最短路径与预设查询、Cytoscape.js 懒加载视图、OpenGraph JSON 导出 |

---

## 三、底层模拟引擎规范（`docs/architecture/`）

底层引擎负责多机隔离、网络包路由、AD 目录状态机与 Windows 协议语义，**不依赖任何前端 UI 框架**：

| 文档 | 负责模块 | 说明 |
| :--- | :--- | :--- |
| [架构与产品基线](./architecture/README.md) | 总基线 | 底层分层边界、WinLab 复用策略与原定 Phase 0–5 基线 |
| [RFC 001 — Core Data Model v0.4](./architecture/rfc-001-core-data-model-v0.4.md) | 数据模型 | `LabRecord`（Blueprint / RuntimeState / Layout）权威数据结构（[审计记录](./architecture/rfc-001-review.md)） |
| [RFC 002 — WinLab Runtime Isolation](./architecture/rfc-002-winlab-runtime-isolation.md) | 运行时隔离 | iframe + `MessageChannel` 协议、多机状态隔离与快照持久化 |
| [RFC 003 — Network Engine](./architecture/rfc-003-network-engine.md) | 网络引擎 | NIC、L2 Segment、Subnet、ARP、IPv4 路由与跨机可达性 |
| [RFC 004 — Directory Engine](./architecture/rfc-004-directory-engine.md) | AD 目录引擎 | Forest / Domain / DC / Replica、对象、组嵌套、GPO 与安全描述符/ACL |
| [RFC 005 — Protocol Services](./architecture/rfc-005-protocol-services.md) | 协议服务 | DNS、DHCP、LDAP、Kerberos、Netlogon、DRSUAPI、SMB、RPC |
| [RFC 007 — Multi-Domain Forest](./architecture/rfc-007-multi-domain-forest.md) | 多域林（草案） | 子域、林信任、跨域 AGDLP 与 Kerberos Referral 扩展设计 |
| [Kerberos Windows KDC Interop](./architecture/kerberos-windows-kdc-interop.md) | 互操作研究 | Kerberos 报文与真实 Windows KDC 的自愿互操作验证说明 |

---

## 四、整体分层速览

```mermaid
flowchart TB
  UI["展示层 (docs/platform/presentation-ui.md)<br/>LabTitleBar · VmTabs(1..N) · TaskPanel · BloodHoundModal"]
  LAB["实验引擎 & 插件底座 (lab-engine.md · plugin-system.md)<br/>LabPackageSpec · Provisioner · Evaluator · PluginRegistry"]
  CORE["底层模拟引擎 (docs/architecture/rfc-001..005)<br/>NetworkEngine · DirectoryEngine · ProtocolServices · RuntimeAdapter"]
  VM["单机桌面运行时 (index.html + js/)<br/>Windows Server / Workstation · WS.plugins"]

  UI --> LAB
  LAB --> CORE
  CORE <--> VM
```
