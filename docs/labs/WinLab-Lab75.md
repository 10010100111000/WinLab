# Lab 75 — Active Directory 对象删除、回收站与对象恢复

## 实验背景

员工 alice 的账户被误删。帮助台提出重新创建同名账户，但文件服务器上的访问控制规则仍然引用原账户的 SID。本实验研究如何恢复原有身份，而不是仅恢复名称。

建议用时：60–90 分钟。前置知识：SID、GUID、安全组、ACL、OU。

## 实验环境

使用独立的 corp.example.com 实验林快照，域控制器 DC01，Windows Server 2019 行为基线。准备 Employees OU、普通用户 alice、全局安全组 GG-Employees 和测试文件夹。另准备一份未启用回收站的独立快照。所有删除操作仅针对实验对象。

以下输出均为预期行为，并非实机采集。WinLab 尚需核对对应模拟能力。

## Task 1 — 记录目录对象的身份

打开“Active Directory 用户和计算机”，在“查看”菜单启用“高级功能”。找到 Employees OU 中的 alice，打开属性编辑器，观察 objectGUID、objectSid 和 distinguishedName。

在域管理 PowerShell 中执行：

```powershell
$before = Get-ADUser alice -Properties memberOf,description
$before | Format-List Name,SamAccountName,SID,ObjectGUID,DistinguishedName,MemberOf,Description
```

- `-Properties`：请求默认属性集合之外的属性。
- `SID`：用于安全主体的身份识别和访问控制。
- `ObjectGUID`：目录对象的稳定标识。
- `DistinguishedName`：表示对象在目录中的位置，可以随移动或重命名变化。
- `MemberOf`：直接组成员关系，不包含主组，也不代表完整的传递组成员关系。

记录 SID、GUID 和直接组成员关系。后续实验必须使用这些数据进行比较。

知识验证：将 alice 移到另一个 OU 是否会改变其 SID？同一域内普通移动不会改变 SID 或 GUID。

## Task 2 — 删除对象后发生了什么？

在未启用回收站的独立快照中，通过“Active Directory 用户和计算机”删除实验用户 alice。确认删除提示。

```powershell
Get-ADUser alice
Get-ADObject -Identity $before.ObjectGUID -IncludeDeletedObjects -Properties isDeleted,lastKnownParent,isRecycled
```

第一条命令预期找不到正常用户。第二条在对象尚未被清理且查询权限满足时，可以找到删除后的对象。

- `-Identity`：使用之前记录的 GUID 定位原对象。
- `-IncludeDeletedObjects`：包含已删除对象的查询结果。
- `isDeleted`：标记对象已删除。
- `lastKnownParent`：记录删除前的父容器（若保留）。

删除后的对象通常被移入 Deleted Objects 容器，名称带有删除标记和 GUID。普通 LDAP 查询不会返回这些对象。未启用回收站时，删除会剥离大量属性及链接值，不能将 tombstone 当作完整的用户备份。

知识验证：普通查询找不到用户，是否说明数据库已经物理清除该对象？不是。

## Task 3 — 同名账户并不是原账户

继续使用 Task 2 的独立快照。管理员通过新建用户向导重新创建 alice，设置符合实验密码策略的密码并启用账户。

```powershell
$after = Get-ADUser alice
$before.SID -eq $after.SID
$before.ObjectGUID -eq $after.ObjectGUID
```

预期两次比较均为 False。重新创建产生新的目录对象和安全主体。原文件夹 ACL 中针对旧 SID 的 ACE 不会自动转移到新账户。

让新 alice 登录实验客户端并尝试访问仅授予旧 alice SID 权限的测试文件夹。确保没有其他组权限或继承规则提供访问。预期访问被拒绝。

知识验证：为什么文件夹 ACL 可能显示无法解析的 SID？因为对应的安全主体已无法正常解析，而 ACE 仍然存在。

完成后恢复快照，不将同名账户带入后续实验。

## Task 4 — 理解并启用 AD 回收站

切换至专用回收站实验林快照。先查询林功能级别及功能状态：

```powershell
Get-ADForest | Select-Object Name,ForestMode
Get-ADOptionalFeature -Filter 'Name -eq "Recycle Bin Feature"' |
    Format-List Name,EnabledScopes,RequiredForestMode
```

打开“Active Directory 管理中心”，选择域节点，在任务窗格找到“启用回收站”。仅在实验林中执行，并阅读确认提示。

AD 回收站要求至少 Windows Server 2008 R2 林功能级别。启用是林范围的操作，不能通过正常管理操作关闭。真实多 DC 环境还需要等待配置复制完成。

启用回收站不会让启用之前已经删除的对象重新获得完整属性。实验应在启用后重新建立删除样本。

知识验证：回收站是否只是某台域控制器上的本地功能？不是，它是林范围的可选功能。

## Task 5 — 观察启用回收站后的删除状态

重新记录当前 alice 的身份和组关系，确认其属于 GG-Employees，然后删除 alice。

```powershell
$before = Get-ADUser alice -Properties memberOf,description
# 在图形界面删除 alice 后执行：
$deleted = Get-ADObject -Identity $before.ObjectGUID -IncludeDeletedObjects `
    -Properties isDeleted,isRecycled,lastKnownParent,msDS-LastKnownRDN
$deleted | Format-List Name,ObjectGUID,DistinguishedName,isDeleted,isRecycled,lastKnownParent,msDS-LastKnownRDN
```

在“Active Directory 管理中心”打开 Deleted Objects（已删除对象）容器，找到该对象。不要仅按名称选择，应核对 GUID。

启用回收站后，处于可恢复删除阶段的对象保留恢复所需的属性和链接值。普通登录与正常目录查询仍不能将其当作活动账户使用。

## Task 6 — 恢复原始用户对象

在“Active Directory 管理中心”的已删除对象容器中选中 alice，选择“还原”。若原父容器不存在，需要先恢复父容器，或者使用“还原到”选择有效容器。

PowerShell 等效操作（与图形操作二选一）：

```powershell
Restore-ADObject -Identity $before.ObjectGUID
```

恢复后查询：

```powershell
$restored = Get-ADUser alice -Properties memberOf,description
$restored.SID -eq $before.SID
$restored.ObjectGUID -eq $before.ObjectGUID
Compare-Object @($before.MemberOf) @($restored.MemberOf)
```

在组仍存在、未发生额外修改的实验条件下，预期 SID 与 GUID 比较均为 True，组关系比较无差异。检查账户状态和描述属性，并重新登录客户端验证测试文件夹访问。

知识验证：为什么恢复后原 ACL 可以继续识别 alice？因为恢复的是原安全主体，而不是分配了新 SID 的同名账户。

## Task 7 — 对象生命周期与恢复期限

查询目录服务配置：

```powershell
$config = (Get-ADRootDSE).configurationNamingContext
Get-ADObject "CN=Directory Service,CN=Windows NT,CN=Services,$config" `
    -Properties tombstoneLifetime,msDS-DeletedObjectLifetime |
    Format-List tombstoneLifetime,msDS-DeletedObjectLifetime
```

- `tombstoneLifetime`：墓碑保留期限相关配置。
- `msDS-DeletedObjectLifetime`：启用回收站后的可恢复删除对象保留期限；未设置时使用有效的 tombstoneLifetime。

不要把 180 天写成所有环境的固定值。属性未设置时还需结合目录服务默认行为解释。

启用回收站后的简化生命周期：活动对象 → 已删除对象（可完整恢复阶段）→ 已回收对象（recycled，不支持回收站完整恢复）→ 垃圾回收后物理清除。

未启用回收站时采用 tombstone 生命周期，墓碑复活不等于完整恢复，通常需要额外重建丢失属性及关系。

使用 WinLab 模拟时钟观察状态转换，不修改真实生产林的保留期限。垃圾回收是周期性过程，不保证到期瞬间物理清除。

## Task 8 — 综合恢复练习

管理员收到误删工单：Employees OU 中的 alice 被删除，原 OU 仍存在。要求学员自行完成以下任务：

1. 判断回收站是否启用。
2. 使用原 GUID 查找删除对象并确认可恢复状态。
3. 恢复原对象，不创建同名替代账户。
4. 比较恢复前后的 SID、GUID 和直接组成员关系。
5. 使用新登录会话验证文件夹权限。
6. 在域控制器安全日志中检查删除与恢复相关记录（审核条件满足时，可观察 5141、5138）。

提交证据：对象身份比较、组成员关系比较、客户端访问结果、相关日志及审核条件说明。

## 教师参考答案

- 删除不等于立即物理清除；普通查询与包含删除对象的查询有不同可见范围。
- 同名重建产生新 SID 和 GUID，旧 ACE 不会自动重新授权。
- 回收站是林范围的不可逆启用功能，不替代系统状态备份。
- 可恢复阶段内恢复原对象能够保留身份及相关属性和链接值；结果仍需核对外部资源和组对象是否发生变化。
- 已回收对象不能使用回收站完成完整恢复。
- 日志是否存在取决于审核策略、SACL 等实际条件，不应伪造事件。

## 环境恢复

通过实验快照重置整个林，而不是尝试关闭已启用的回收站。清理测试文件夹、实验用户及安全组，确保下一节不依赖本节的删除状态。真实环境不得将任意虚拟机快照回滚视为通用 AD 恢复方案。

## WinLab 底层能力与验收标准

以下是实现需求，不是当前功能声明：

1. 对象 SID 与 GUID 独立于名称，重新创建分配新身份。
2. 删除对象退出活动目录索引及正常身份验证流程。
3. 普通查询与包含删除对象的查询共享真实目录状态，并执行权限检查。
4. 未启用回收站的墓碑与启用后的删除对象具有不同属性保留行为。
5. 林范围回收站功能状态持久化，检查功能级别，拒绝正常关闭操作。
6. 启用前删除的对象不得被凭空补全属性。
7. 恢复操作保留原 SID 和 GUID，恢复可保留的属性与链接关系。
8. 恢复时验证父容器存在、名称冲突和调用者权限；失败不得产生部分恢复状态。
9. 模拟时钟驱动 deleted、recycled 和垃圾回收状态转换。
10. 文件 ACL 依据 SID 判定访问，不按用户名重新绑定。
11. 图形界面与 PowerShell 使用同一目录状态，不使用固定输出。
12. 审核事件由实际目录操作和审核条件产生；快照重置可重复执行所有实验。

## 下一节

Lab 76 — Active Directory 复制基础：理解多个域控制器之间的对象变化、复制延迟、USN 和复制元数据。
