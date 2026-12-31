# Lab 77 — AD 复制冲突与复制进度追踪

## 实验介绍

两台可写域控制器都可以接受目录修改。复制不是简单地将一台服务器的数据库覆盖到另一台服务器，而是根据目录分区、更新身份和属性元数据传播变化。本节使用普通用户的 description 和 office 属性观察这一过程。

## 实验环境

- 域：corp.example.com；DC01、DC02 均为可写域控制器。
- 使用独立快照，预置普通测试用户 repl-user，初始 description 为 Initial，office 为 Room A。
- 使用实验管理员操作；两台 DC 初始已收敛。
- WinLab 提供复制链路开关、模拟时钟和单步复制功能。这些是教学辅助工具，不是 Windows 原生管理界面。
- 以下输出均为预期现象，不是实机记录。每个冲突实验从独立快照开始。

## Task 1 — 建立复制元数据基线

### 知识讲解

对象 GUID 标识目录对象；属性版本则记录某个属性的原始更新次数。两台 DC 上的同一对象具有相同 GUID，但本地 USN 可以不同。不要跨 DC 直接比较 USN 大小来判断数据新旧。

### 实验操作

打开 PowerShell，分别指定两台域控制器查询测试用户：

```powershell
$u = Get-ADUser repl-user -Server dc01.corp.example.com
$dn = $u.DistinguishedName
Get-ADUser repl-user -Server dc01.corp.example.com -Properties description,office,uSNChanged
Get-ADUser repl-user -Server dc02.corp.example.com -Properties description,office,uSNChanged
Get-ADReplicationAttributeMetadata -Object $dn -Server dc01.corp.example.com |
    Where-Object AttributeName -eq 'description' | Format-List *
```

参数说明：

- `-Server`：指定执行查询的目录服务器。
- `-Properties`：请求默认属性集合之外的属性。
- `-Object`：指定需要检查复制元数据的目录对象。
- `Where-Object`：仅保留指定属性的元数据。

记录 ObjectGUID、description、Version、LastOriginatingChangeTime、LastOriginatingChangeDirectoryServerInvocationId、LastOriginatingChangeUsn 和 LocalChangeUsn。对 DC02 重复元数据查询。

### 知识验证

两台 DC 的 LocalChangeUsn 不同，能否据此认定其中一台复制失败？

## Task 2 — 不同属性的并发修改

### 知识讲解

对于普通非链接属性，AD 主要按属性维护复制元数据。两个管理员修改同一对象的不同属性，并不必然发生冲突。

### 实验操作

在模拟控制面板暂停两台 DC 之间的复制，保持各自的 LDAP 管理连接可用。

```powershell
Set-ADUser repl-user -Server dc01.corp.example.com -Description 'Approved'
Set-ADUser repl-user -Server dc02.corp.example.com -Office 'Room B'
```

使用 Task 1 的查询命令检查两台 DC，记录各自的 description 和 office。恢复链路，执行双向复制：

```cmd
repadmin /replicate dc02.corp.example.com dc01.corp.example.com "DC=corp,DC=example,DC=com"
repadmin /replicate dc01.corp.example.com dc02.corp.example.com "DC=corp,DC=example,DC=com"
```

`/replicate` 后依次为目标 DC、源 DC、命名上下文 DN。复制方向不要写反。

### 结果观察

收敛后两台 DC 都应显示 Approved 和 Room B。检查两个属性的原始更新来源，确认它们可以来自不同 DC。

### 知识验证

为什么不能将整个对象简单地按最后修改时间覆盖？

## Task 3 — 同一属性冲突：版本优先

### 知识讲解

普通单值属性的冲突解决依次比较属性版本、原始更新时间、原始更新 Invocation ID（确定性的 GUID 比较）。只有前一项相同才比较下一项。接收复制的时间不是原始更新时间。

### 实验操作

恢复基线快照，暂停复制。确认两端 description 版本均为 V。

```powershell
Set-ADUser repl-user -Server dc01.corp.example.com -Description 'Review 1'
Set-ADUser repl-user -Server dc01.corp.example.com -Description 'Review 2'
```

通过模拟时钟推进一段时间，再执行：

```powershell
Set-ADUser repl-user -Server dc02.corp.example.com -Description 'Late review'
```

分别检查属性元数据。预期 DC01 为 V+2，DC02 为 V+1。恢复复制并双向同步。

### 结果观察

最终两台 DC 应保留 Review 2，尽管 Late review 的原始更新时间更晚。若版本没有按预期增加，先检查是否真的提交了不同的值。

### 知识验证

最后修改的属性值是否一定获胜？为什么？

## Task 4 — 同版本冲突：原始更新时间

恢复基线快照并暂停复制。先在 DC01 将 description 修改为 First，再推进模拟时钟，在 DC02 修改为 Second。每端仅修改一次，确保版本相同且原始更新时间不同。

```powershell
Set-ADUser repl-user -Server dc01.corp.example.com -Description 'First'
# 在教学面板推进模拟时钟后执行下一条命令
Set-ADUser repl-user -Server dc02.corp.example.com -Description 'Second'
```

记录元数据并恢复双向复制。预期 Second 获胜。检查获胜更新的原始时间和来源是否在接收端保留。

若两个更新时间完全相同，则由原始更新 Invocation ID 的确定性比较解决冲突；不使用服务器名称、网络速度或接收顺序作为决胜条件。

### 知识验证

交换复制请求顺序是否应改变最终结果？

## Task 5 — 高水位标记（High-Watermark）

高水位标记是目标 DC 针对特定源复制身份和目录分区维护的复制进度。它用于避免每次复制都重新扫描源 DC 已处理过的本地更新范围。它不是全域共享计数器，也不表示所有属性的版本。

在 WinLab 复制状态面板中记录 DC02 从 DC01 接收域分区更新的高水位。暂停复制，在 DC01 修改测试用户，然后恢复复制并观察标记推进。再次请求复制，检查没有新变化时是否避免重复提交。

```cmd
repadmin /showrepl dc02.corp.example.com /verbose
```

- `/showrepl`：显示目标 DC 的入站复制伙伴及状态。
- `/verbose`：显示更详细的复制信息。

原生命令的具体字段随版本及输出形式变化；教学面板应直接展示引擎维护的游标，不伪造原生命令字段。

### 知识验证

DC01 的本地 USN 与 DC02 的本地 USN 能否共用一个高水位？

## Task 6 — 最新向量（Up-to-Dateness Vector）

最新向量记录一个目录副本对各原始更新 Invocation ID 已知的复制进度，用于识别已经通过其他路径接收的更新。它与针对直接复制伙伴的高水位标记不同。

```cmd
repadmin /showutdvec dc02.corp.example.com "DC=corp,DC=example,DC=com" /latency
```

- `/showutdvec`：查看指定 DC 和命名上下文的最新向量。
- `/latency`：以便于观察复制延迟的方式显示相关信息。

记录 DC01 原始更新对应的向量项。修改 DC01 上的 description 并复制到 DC02，再次查询。观察原始更新进度推进。

如果 WinLab 支持第三台 DC，可扩展为 DC01 → DC02 → DC03，再从 DC01 向 DC03 复制。观察同一原始更新不会因经过不同伙伴而再次提交。双 DC 环境只能验证基础向量维护，不能完整证明多路径去重。

## Task 7 — 复制不是新的原始修改

在 DC01 修改 description，记录属性版本、原始 Invocation ID、原始 USN。复制到 DC02 后再次记录。

预期原始元数据保持一致，接收端为实际提交的变化分配本地 USN。再次执行相同复制请求，不应因重复接收而增加属性版本或产生新的原始更新。

### 知识验证

如果每次接收复制都增加属性版本，会给冲突解决带来什么问题？

## Task 8 — 综合排查

教师提供独立快照：两台 DC 的 description 不一致，office 也存在尚未传播的更新。学员不预先获知哪一个值获胜。

1. 指定服务器查询对象，确认 GUID 一致。
2. 分别记录两个属性的版本、原始更新时间、原始来源及 USN。
3. 使用 repadmin 检查复制状态。
4. 根据属性元数据预测收敛结果，说明理由。
5. 恢复复制并验证预测，记录实际获胜属性和来源。
6. 再次复制，确认重复请求没有产生新的属性版本。

提交一张前后对照表：DC、属性名、属性值、版本、原始来源、原始 USN、本地 USN。

## 教师参考答案

- Task 1：不能。本地 USN 属于各自数据库的序列空间。
- Task 2：两个属性独立传播，不能用整个对象的时间戳覆盖所有属性。
- Task 3：版本优先，较晚的时间不能覆盖更高版本。
- Task 4：同版本时比较原始更新时间；完全相同时使用确定性 GUID 比较，最终结果不应依赖接收顺序。
- Task 5：不能。高水位属于特定源复制身份、目标及命名上下文的复制关系。
- Task 6：最新向量追踪原始更新来源；高水位追踪直接源的本地复制进度。
- Task 7：复制接收不是原始修改，否则版本可能不断膨胀并破坏收敛。
- Task 8：根据教师快照的实际元数据评分，不硬编码获胜服务器。

## 环境恢复

恢复实验快照及复制链路，确认两台 DC 的对象状态收敛。不要通过再次手工写入相同值来假装恢复元数据。清除实验故障注入状态。

## WinLab 底层验收要求

1. 每台 DC 具有独立目录副本与本地 USN 序列。
2. 对象 GUID 与 SID 在复制过程中保持一致。
3. 普通属性具有独立复制元数据。
4. 原始修改递增对应属性版本，接收复制不递增原始版本。
5. 复制保留原始 Invocation ID、USN 和更新时间。
6. 冲突比较按版本、原始时间、原始 Invocation ID 顺序执行，结果确定。
7. 不同属性的并发更新均能保留。
8. 复制中断期间两端可独立提交目录修改。
9. 高水位按复制关系和命名上下文维护，不跨源混用。
10. 最新向量按原始更新身份和命名上下文维护；不能把任意已见最大 USN 当作无缺口进度。
11. 重复复制不产生新的原始修改或重复提交。
12. PowerShell、repadmin 和教学面板读取同一引擎状态。
13. 测试覆盖版本优先、时间优先、GUID 决胜以及交换接收顺序后的收敛。
14. 若支持三 DC，增加多路径去重测试；未支持则标记待实现。

本节仅覆盖普通非链接属性复制。链接值复制、对象命名冲突、USN 回滚、完整 DRS RPC 协议和跨站点调度不在本节验收范围内。尚未核对当前仓库、CI 或 Windows Server 2019 实机结果。

下一节：Lab 78 — AD 站点、子网与复制拓扑。
