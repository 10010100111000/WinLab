# WinLab 红队攻防与底层机制验收实验规划

> 定位：以 **AD 红队攻防演练** 为核心，通过**“每补齐一块底层模拟能力 → 立刻用 1 个端到端实验 + 自动 Check 验收”**的方式推进。底层验收通过后，即可基于同一引擎批量扩展大量实验。

---

## 1. 诚实评估：这个规划太大了吗？

- **如果一次性铺开全做：确实太大**（跨 AD 协议、Kerberos、Token/Privilege、NTFS ACL、多机横向移动、BloodHound 六大块）。
- **如果按波次拆解：完全可控，且你现有底子已经完成了约 60% 的核心协议**：
  - **已具备**：AD 目录对象、安全描述符与真实 DACL 权限评估（`access-check.ts`，含继承 ACE、Owner Rights、Deny-Only SID）、Kerberos AS/TGS/PAC、GPO `UserRights.ts`、DRSUAPI 复制、BloodHound 投影与最短路径视图。
  - **真正待补的 4 块底层**：
    1. **ACL 攻防与委托闭环**（PowerShell/GUI 修改 ACL、通过 ACL 改密码/加组/DCSync，并在 BloodHound 实时看到路径消失或出现）
    2. **SID、Token 与 Privilege 运行时**（`whoami /all`、`sIDHistory` 进 PAC `ExtraSids`、`SeBackupPrivilege` / `SeTakeOwnershipPrivilege` / `SeDebugPrivilege` 等特权检查）
    3. **Kerberos 攻击面与会话/本地组**（Kerberoasting SPN 票据、AS-REP Roasting、`HasSession` 活跃会话、`AdminTo` 本地管理员组）
    4. **本机 NTFS 文件/注册表 ACL**（`icacls` / `takeown` / 文件夹安全属性与 Token 权限强制校验）

---

## 2. 四波次“底层实现 ↔ 验收实验”对照表

每一波次只聚焦 **1 块底层机制**，并用 **2 个标杆实验**从头到尾验证它是否真正跑通。

### Wave 1：AD 对象 ACL 滥用与 BloodHound 路径验证（最先做，复用现有 `access-check.ts` 最多）
- **底层要补齐/打通的能力**：
  - `DirectoryEngine` 对 `WriteDacl` / `WriteOwner` / `ForceChangePassword` / `AddMember` / `GenericAll` 的完整操作入口（支持 PowerShell / ADUC 触发，不再仅限单元测试）。
  - `LabProvisioner` 支持在 `setup.hostActions` 中声明式预置：建林/建域、建普通低权用户、建组、注入指定 ACE（如给 `Helpdesk` 授予 `Domain Admins` 的 `WriteDacl`）。
  - `BloodHound` 投影器实时反映新加的成员关系与 ACL 变化。
- **验收实验 1：`Lab 01 — ACL Abuse: WriteDacl & AddMember to Domain Admins`**
  - Task 1：打开 BloodHound，运行 *Shortest Paths to High Value Targets*，找到低权账号 `alice` → `Helpdesk` → `WriteDacl` → `IT-Admins` → `GenericAll` → `Domain Admins` 的攻击路径。
  - Task 2：以 `alice` 身份运行 PowerShell，验证当前无权直接把 `alice` 加入 `Domain Admins`（验证拒绝访问真实生效）。
  - Task 3：利用 `WriteDacl` 给自己授予 `AddMember` / `GenericAll` 权限。
  - Task 4：将 `alice` 加入目标高权组，并用 `Check` 验证成员关系与新权限生效。
- **验收实验 2：`Lab 02 — DCSync Rights Discovery & Abuse`**
  - 预置某服务账号拥有域根对象的 `GetChanges` + `GetChangesAll`；
  - 用 BloodHound 的 *DCSync Rights Principals* 定位该账号 → 验证权限检查通过 →（蓝队修复步）移除多余 ACE 后验证 DCSync 风险标记从 BloodHound 消失。

---

### Wave 2：SID、Access Token 与 Windows Privilege（特权）
- **底层要补齐的能力**：
  - **Access Token 模型**：每次登录生成完整 Token：`{ userSid, groupSids[], denyOnlySids[], extraSids(sIDHistory), privileges: Array<{ name, enabled }> }`。
  - **终端命令打通**：实现真实 `whoami /user`、`whoami /groups`、`whoami /priv`、`whoami /all`（从真实 Token 渲染，不写死文本）。
  - **SID History**：在 `DirectoryEngine` 支持 `sIDHistory` 属性，登录签发 PAC 时将 `sIDHistory` 注入 `ExtraSids`，`access-check.ts` 与 `UserRights.ts` 自动认可其中的高权 SID。
  - **特权（Privileges）**：在 `UserRights.ts` 基础上扩展 `SeBackupPrivilege`、`SeRestorePrivilege`、`SeTakeOwnershipPrivilege`、`SeDebugPrivilege`、`SeImpersonatePrivilege`，并让对应操作（读受保护文件、夺取对象所有权、查看高权进程）真正校验 Token 特权。
- **验收实验 3：`Lab 03 — SID, Token & Deny-Only SID Inspection`**
  - 验收 `whoami /all` 正确列出用户 SID、嵌套组 SID、Deny-Only SID 及 `UserRights` 登录权拒绝/允许行为。
- **验收实验 4：`Lab 04 — SID History Privilege Escalation`**
  - 给低权账号注入高权组 SID 到 `sIDHistory` → 重新登录刷新 Kerberos PAC → 验证该低权账号无需加入 `Domain Admins` 即可通过 ACL 检查访问域控敏感资源。
- **验收实验 5：`Lab 05 — SeTakeOwnershipPrivilege & SeBackupPrivilege Abuse`**
  - 通过 GPO 分配 `SeTakeOwnershipPrivilege` / `SeBackupPrivilege` → 刷新策略并重新登录 → 用 `whoami /priv` 确认特权已激活 → 夺取受保护对象/文件所有权并读取目标机密。

---

### Wave 3：Kerberos 攻击面 + 会话（`HasSession`）与本地特权（`AdminTo`）
- **底层要补齐的能力**：
  - **Kerberos 攻击面**：
    - `DirectoryEngine` + `KerberosKdcEngine` 支持带 SPN 账号的 TGS 请求导出模拟票据（Kerberoasting）；
    - 支持 `DONT_REQ_PREAUTH` 账号的无预认证 AS-REP 返回（AS-REP Roasting）；
    - 支持 `TRUSTED_FOR_DELEGATION` / `msDS-AllowedToDelegateTo` 委派属性。
  - **会话与本地管理员映射**：
    - 机器登录时上报活跃会话到 `LabRuntimeState.activeSessions` → 投影为 BloodHound 的 **`HasSession`** 边；
    - 机器本地 `Administrators` / `Remote Desktop Users` 组成员（含域用户/域组 SID）上报到外层 → 投影为 BloodHound 的 **`AdminTo`** / **`CanRDP`** 边。
- **验收实验 6：`Lab 06 — Kerberoasting & AS-REP Roasting`**
  - 用 BloodHound 的 *Kerberoastable & AS-REP Roastable* 找出目标账号 → 在终端请求 TGS/AS-REP → 模拟离线破解获取明文密码 → 使用新凭据登录横向移动。
- **验收实验 7：`Lab 07 — Lateral Movement via AdminTo & HasSession`**
  - 3 台机（DC01 + SRV01 + WS01）：在 BloodHound 发现普通用户对 WS01 有 `AdminTo`，且域管在 WS01 上有 `HasSession` → 验证完整多跳攻击路径。

---

### Wave 4：本机 NTFS 文件系统 / 注册表 ACL + 非服务器机器
- **底层要补齐的能力**：
  - 桌面端文件系统（`js/model/fs.js`）与注册表（`js/model/registry.js`）接入基于 Token SID 的 DACL 权限校验；
  - 实现 `icacls`、`takeown` 命令及资源管理器文件夹“属性 → 安全”选项卡；
  - 支持 `windows-workstation`（隐藏 Server Manager 的客户端）与 `linux-host`（Kali 攻击机终端）。
- **验收实验 8：`Lab 08 — NTFS ACL Misconfiguration & icacls`**
  - 验证普通用户无法读取/修改受保护目录 → 利用错误配置的可写服务目录或 `SeTakeOwnershipPrivilege` + `takeown` / `icacls` 修改 ACL 提权。

---

## 3. 批量扩展实验的策略

只要完成 **Wave 1 → Wave 4** 的底层能力并各自通过标杆实验验收，之后新增第 9 个、第 20 个、第 50 个实验就**不再需要改引擎代码**——只需要写一份 `lab.json`（定义拓扑 + `setup` 开局动作 + `tasks` + `check` 规则）即可上线。
