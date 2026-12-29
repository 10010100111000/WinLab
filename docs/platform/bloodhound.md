# BloodHound 模拟器实现说明

> 返回总入口：[docs/README.md](../README.md)  
> 代码位置：`host/src/engine/bloodhound/`、`host/src/components/bloodhound/BloodHoundModal.tsx`

---

## 1. 技术选型与开源对齐

- **不整包引入 BloodHound CE**：官方 BloodHound CE 强依赖 Go 后端 + Neo4j 数据库，无法在纯浏览器运行；但数据格式直接对齐其 **OpenGraph / SharpHound JSON 规范**。
- **交互与分析对标纯前端方案**：参考 [zrnge/Z-Hound](https://github.com/zrnge/Z-Hound) 的纯浏览器零 Neo4j 思路，选用 **Cytoscape.js（MIT）** 作为交互画布，并通过 `React.lazy` 独立分包（约 `151 kB gzip`，**首屏 0 KB**，点击底部 `AD Topology` 时按需加载）。

---

## 2. 三层模块设计

### 2.1 实时图谱投影器（[DirectoryToGraphProjector.ts](../../host/src/engine/bloodhound/DirectoryToGraphProjector.ts)）
直接读取 `LabRecord` 中的 `DirectoryEngine` 副本、安全描述符与机器列表：
- **节点类型**：`Domain`、`OU`、`GPO`、`Computer`（标注 `DC` / `GC` 与实时电源状态）、`User`、`Group`（自动标记 `Domain Admins` / `Enterprise Admins` 等 `highValue` 节点）。
- **已投影的真实边**：
  - 结构：`Contains`、`GpLink`
  - 成员：`MemberOf`（来自活跃 `linkedValues`）
  - 复制：`Replication`（同域多 DC 自动双向连线）
  - ACL（解析真实 `SecurityDescriptor`）：`GenericAll`、`WriteDacl`、`WriteOwner`、`GenericWrite`、`ForceChangePassword`、`AddMember`、`GetChanges`、`GetChangesAll`（同时具备后两者自动标注 `DCSync` 风险）
- **风险标签**：自动识别 `Kerberoastable`（用户带 SPN）、`AS-REP Roastable`（`DONT_REQ_PREAUTH`）、`Unconstrained Delegation`、`DCSync`。
- **OpenGraph 导出**：`exportToOpenGraphJson(graph)` 一键下载标准 JSON，可导入外部 BloodHound / Z-Hound。
- **未建域状态**：域尚未提升前只投影当前 Lab 的真实机器节点，不生成域/组/用户节点与任何关系边；UI 显示“尚未创建域”空状态。

### 2.2 攻击路径引擎（[AttackPathEngine.ts](../../host/src/engine/bloodhound/AttackPathEngine.ts)）
- **`findShortestPath`**：按允许的边类别执行 BFS 最短路径计算，返回命中节点、边集合与跳数。
- **6 个内置快捷查询**：Full AD Topology、Shortest Paths to High Value Targets、High-Risk ACL Permissions、DCSync Rights Principals、Kerberoastable & AS-REP Roastable、Domain Controllers & Replication。
- **`getNodeRelations`**：计算节点的 Inbound / Outbound 关系列表供右侧检查器使用。

### 2.3 懒加载交互弹窗（[BloodHoundModal.tsx](../../host/src/components/bloodhound/BloodHoundModal.tsx)）
- 顶部搜索框（快速定位节点）、内置查询下拉、Export JSON；
- 悬浮边类别过滤芯片（Structure / Membership / ACL / Replication）、`Fit view`、起点→终点最短路径查找条；
- 右侧滑出式 Node Inspector：展示属性、高危标签、设为路径起点/终点、点击跳转相邻节点，Computer 节点支持一键 **`Open VM`** 切回对应虚拟机。

---

## 3. 后续随底层补齐自动增强的边

当前底层尚未实现的数据（已在 [roadmap.md](./roadmap.md) 排期），未来补齐后投影器直接增量输出，无需重写视图：
- 活跃登录会话 → `HasSession`
- 单机本地管理员 / RDP 组映射 → `AdminTo` / `CanRDP`
- 域间信任（RFC 007）→ `TrustedBy`
