# Lab 76 — Active Directory 复制基础

## 实验介绍

一个域可以拥有多台域控制器。每台可写域控制器维护自己的目录数据库，并通过复制交换目录更改。客户端连接不同的域控制器时，可能暂时看到不同的目录状态。

本节不涉及复制权限滥用，而是从正常目录管理出发，理解复制为何存在、如何观察复制状态，以及如何区分本地更新与远程更新。

## 实验环境

采用独立快照，以下名称均为教学环境设计。

| 对象 | 配置 |
|---|---|
| 域 | corp.example.com |
| DC01 | 可写域控制器，持有 PDC Emulator 角色 |
| DC02 | 同域可写域控制器 |
| 站点 | Default-First-Site-Name |
| 管理账户 | 实验域管理员 |
| 测试 OU | ReplicationLab |
| 测试用户 | repl-user（实验开始时不存在） |

两台 DC 初始同步，DNS 与时间服务正常。实验平台应提供暂停、恢复复制及推进模拟时钟的教学控制；这些不是 Windows 原生管理按钮。以下输出均为预期现象，不是实测记录。

## Task 1 — 认识多域控制器环境

打开「Active Directory 用户和计算机」，右键单击域节点，选择「更改域控制器」，观察可用的域控制器列表。分别连接 DC01 和 DC02，查看 ReplicationLab OU。

再使用 PowerShell：

```powershell
Get-ADDomainController -Filter * |
    Select-Object HostName, Site, IsReadOnly, OperationMasterRoles
```

- `-Filter *`：查询全部域控制器。
- `HostName`：域控制器的 DNS 主机名。
- `Site`：域控制器所属站点。
- `IsReadOnly`：是否为只读域控制器。
- `OperationMasterRoles`：该 DC 持有的 FSMO 角色。

预期两台 DC 的 IsReadOnly 均为 False。PDC Emulator 并不意味着只有 DC01 可以修改普通用户对象。

**知识验证：** DC02 没有持有 PDC Emulator 角色，是否仍能创建普通用户？为什么？

## Task 2 — 在不同域控制器上观察同一个对象

通过教学控制暂停两台 DC 之间的目录复制。在「Active Directory 用户和计算机」中连接 DC01，在 ReplicationLab OU 中创建用户 repl-user，保持账户禁用即可。

分别执行：

```powershell
Get-ADUser -Identity repl-user -Server dc01.corp.example.com
Get-ADUser -Identity repl-user -Server dc02.corp.example.com
```

- `-Identity`：指定查询的用户，可使用 SAM 账户名、DN、GUID 或 SID。
- `-Server`：指定本次目录查询所连接的服务器。

预期 DC01 能找到用户，而 DC02 返回对象不存在。此时不是创建失败，而是目录更改尚未到达 DC02。

恢复复制并推进模拟时钟，等待复制完成后再次查询：

```powershell
Get-ADUser repl-user -Server dc01.corp.example.com |
    Select-Object SamAccountName,SID,ObjectGUID
Get-ADUser repl-user -Server dc02.corp.example.com |
    Select-Object SamAccountName,SID,ObjectGUID
```

记录两台服务器返回的 SID 和 ObjectGUID。复制传递的是同一目录对象的状态，而不是在另一台 DC 上重新创建同名账户。

**知识验证：** 为什么不能用用户名相同作为复制成功的唯一依据？

## Task 3 — 理解多主复制

暂停复制。在 DC02 上修改测试用户的描述：

```powershell
Set-ADUser repl-user -Description 'Updated on DC02' -Server dc02.corp.example.com
Get-ADUser repl-user -Properties Description -Server dc02.corp.example.com
Get-ADUser repl-user -Properties Description -Server dc01.corp.example.com
```

- `-Description`：修改 description 属性。
- `-Properties`：请求默认返回集合以外的属性。

观察 DC02 已出现新值，DC01 仍保留旧值。恢复复制后再次查询，两台 DC 应返回相同描述。

AD DS 的普通目录更新采用多主模型；可写 DC 可以接受更新，并将更改传播给其他复制伙伴。部分操作仍受到 FSMO 角色约束，不能据此认为所有操作都可以在任意 DC 上完成。

**知识验证：** 普通用户属性更新是否必须先发送到 PDC Emulator？

## Task 4 — 认识 USN 与 Invocation ID

```powershell
Get-ADRootDSE -Server dc01.corp.example.com |
    Select-Object dnsHostName,highestCommittedUSN,dsServiceName
Get-ADRootDSE -Server dc02.corp.example.com |
    Select-Object dnsHostName,highestCommittedUSN,dsServiceName
```

`highestCommittedUSN` 表示该目录服务器已提交的最高本地更新序列号。USN 是本地序列，不是整个域共享的全局计数器。

```powershell
Get-ADUser repl-user -Server dc01.corp.example.com -Properties uSNChanged |
    Select-Object Name,uSNChanged
Get-ADUser repl-user -Server dc02.corp.example.com -Properties uSNChanged |
    Select-Object Name,uSNChanged
```

记录数值。即使对象内容相同，两个本地 USN 也不要求相同。

执行 `repadmin /showrepl DC01` 和 `repadmin /showrepl DC02`，观察 DSA object GUID 与 DSA invocationID。前者标识目录服务代理对象，后者标识目录数据库的一次复制身份。某些受支持的数据库恢复操作会改变 Invocation ID；普通重启不应被教学模拟为身份重置。

复制伙伴使用复制进度信息和源更新身份避免重复传播。高水位标记与最新向量的详细算法留到后续实验。

**知识验证：** DC01 的 USN 比 DC02 大，是否证明 DC01 的所有属性都更新？

## Task 5 — 查看属性复制元数据

```powershell
$dn = (Get-ADUser repl-user -Server dc01.corp.example.com).DistinguishedName
Get-ADReplicationAttributeMetadata -Object $dn -Server dc01.corp.example.com |
    Where-Object AttributeName -eq 'description' |
    Format-List *
```

- `-Object`：指定目标目录对象。
- `-Server`：指定提供元数据的 DC。
- `Where-Object`：只保留 description 属性的元数据。

重点观察 Version、LastOriginatingChangeTime、LastOriginatingChangeDirectoryServerInvocationId、LastOriginatingChangeUsn 和 LocalChangeUsn。

在 DC02 上再次修改 description，完成复制后分别读取两台 DC 的元数据。属性版本和原始更新身份应收敛，本地更新序列号不要求一致。

元数据记录属性更新的来源与版本，并不是完整的历史日志，也不能直接告诉我们执行修改的用户是谁。调查操作者需要结合 Lab 74 的安全审核日志。

**知识验证：** 复制元数据中的来源 DC 是否等于发起修改的用户？

## Task 6 — 观察复制伙伴与复制状态

打开「Active Directory 站点和服务」，依次展开 Sites、站点、Servers、DC01、NTDS Settings，观察入站复制连接。对 DC02 重复操作。

```cmd
repadmin /showrepl DC01
repadmin /showrepl DC02
repadmin /replsummary
```

- `/showrepl`：显示指定 DC 的入站复制伙伴及最近复制结果，按命名上下文组织。
- `/replsummary`：汇总复制状态，帮助识别失败和较长的复制间隔。

记录伙伴、命名上下文、最后成功时间与最近结果。注意连接对象表示复制拓扑关系，不代表每次复制都已成功。

**知识验证：** 为什么存在连接对象仍不能证明复制正常？

## Task 7 — 观察复制中断与恢复

使用教学控制中断 DC01 与 DC02 之间的复制通信，保持两台 DC 的管理查询可用。修改 DC01 上的 description，并触发一次模拟复制尝试。

分别检查对象属性与 `repadmin /showrepl DC02`。预期 DC02 暂时保留旧值，最近入站复制尝试记录失败；若尚未尝试复制，不应提前出现失败记录。

恢复通信后，在实验域管理员身份下执行：

```cmd
repadmin /replicate DC02 DC01 "DC=corp,DC=example,DC=com"
```

参数依次为目标 DC、源 DC、需要复制的命名上下文。该命令请求 DC02 从 DC01 拉取指定目录分区的更改，不是重建目录数据库。

再次检查属性、元数据及复制状态，确认数据收敛。此实验不修改生产网络或真实域控制器配置。

**知识验证：** 复制失败是否意味着两台 DC 上已有的全部用户都无法登录？说明原因。

## Task 8 — 综合排查

教师预置场景：DC01 上的 repl-user 描述为 Approved，DC02 上仍为 Pending。学员不得先执行强制复制，应先收集证据。

1. 指定两台 DC 查询对象 SID、GUID 和 description。
2. 比较 description 的复制元数据。
3. 检查入站复制伙伴及最后成功时间。
4. 判断是对象身份不同、复制尚未完成，还是复制失败。
5. 在教师允许后恢复实验复制，验证两台 DC 的数据与来源元数据收敛。

提交记录：查询目标、对象身份、属性值、元数据版本、复制状态、判断依据及恢复后的结果。

## 教师参考答案

1. 可写 DC 可以处理普通用户创建，不依赖 PDC Emulator 独占写入。
2. 同名对象可能具有不同 SID 和 GUID；应验证对象身份。
3. 普通属性可在任意适当的可写 DC 上更新。
4. USN 是本地计数器，不可直接跨 DC 比较新旧。
5. 来源 DC 标识原始目录更新的服务器，不是操作者身份。
6. 连接对象仅表示拓扑；应检查实际复制结果。
7. 复制失败主要影响更改传播；已有数据仍可能支持身份验证，但具体结果取决于账户状态、客户端选择的 DC 及相关服务。
8. 综合练习应依据实际预置故障评分，不预设所有属性不一致都由网络中断造成。

## 环境恢复

恢复复制通信和模拟时钟，删除本节测试对象并等待删除状态复制，或直接恢复独立实验快照。不得通过回退单台真实 DC 的数据库来重置实验。

## WinLab 底层验收要求

以下为开发验收规范，非已实现功能声明。

- [ ] 每台 DC 拥有独立的目录副本，查询明确路由到指定服务器。
- [ ] 初始同步时同一对象的 SID、GUID 一致。
- [ ] 两台可写 DC 均可提交普通属性更新。
- [ ] 暂停复制时，源 DC 更新不立即出现在目标 DC。
- [ ] 恢复复制后，目标 DC 保持对象身份并接收更新。
- [ ] 本地 USN 独立递增，复制接收更新也产生本地提交序列。
- [ ] 原始更新 USN 与本地 USN 分开存储。
- [ ] Invocation ID 与 DSA object GUID 分开建模，普通重启保持复制身份。
- [ ] 属性元数据记录版本、来源、时间及本地提交信息。
- [ ] 复制状态按伙伴和命名上下文维护，失败由实际尝试产生。
- [ ] 重复复制已接收的更新不产生重复对象或无意义版本增长。
- [ ] 图形界面、PowerShell 和 repadmin 共享同一复制状态模型。
- [ ] 综合练习依据真实模拟状态评分，而非匹配固定输出。

本节暂不要求完整 DRS RPC 协议、跨站点调度、RODC、SYSVOL DFSR 或全部冲突解决机制。尚未核对 WinLab 当前仓库及 Windows Server 2019 实机结果。
