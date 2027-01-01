# Lab 31：Windows 事件查看器

## 实验环境

建议用时：100–130 分钟。SERVER01，Windows Server 2025 Desktop Experience，Windows PowerShell 5.1；LabAdmin 为管理员，Alice 为普通用户。使用隔离教学环境，预置 WinLab 事件源和无敏感信息的历史事件。所有输出均为示例，实际时间、记录编号和账户 SID 以环境为准。先完成 Lab 05、22、23。本课不修改审核策略，不清除日志。

## Task 1：第一次打开事件查看器

Windows 中的服务、应用程序和系统组件会通过事件提供程序记录运行情况。事件不是屏幕操作的完整录像，也不是所有系统行为的无遗漏记录。能否找到某项行为，取决于提供程序、日志通道、审核配置、保留策略和读取权限。

按 Win+R，输入 `eventvwr.msc`。展开「Windows 日志」，依次选择「应用程序」「系统」「安全」。观察中间的事件列表和右侧操作区域。不要选择「清除日志」。

| 日志 | 常见内容 |
|---|---|
| 应用程序 Application | 应用程序及部分组件的运行事件 |
| 系统 System | 服务控制管理器、驱动程序及系统组件事件 |
| 安全 Security | 根据审核策略生成的安全事件 |
| 设置 Setup | 系统安装及相关配置事件 |
| 转发的事件 ForwardedEvents | 通过事件转发收集的事件（需配置） |

再展开「应用程序和服务日志 → Microsoft → Windows」，找到 Windows PowerShell 相关通道。不同组件可以拥有自己的日志，不能只搜索 Security。

在 PowerShell 中执行：

```powershell
Get-WinEvent -ListLog Application,System,Security
```

`-ListLog` 枚举日志配置而不是读取其中的事件。观察 LogName、RecordCount、IsEnabled。记录数量为零不代表通道不存在；通道存在也不代表当前用户可以读取。

**练习：** 找到 System 中一条 Service Control Manager 事件，记录其来源、事件 ID 和时间。暂时不要根据 ID 猜测事件含义。

## Task 2：拆开一条事件

在事件查看器中选中事件，查看「常规」和「详细信息 → XML 视图」。常规页面是依据提供程序消息资源生成的可读描述；XML 是结构化事件数据。两者描述的是同一条记录，不是两份独立证据。

使用命令读取最近一条系统日志：

```powershell
$e = Get-WinEvent -LogName System -MaxEvents 1
$e | Format-List TimeCreated,ProviderName,Id,Version,RecordId,LogName,MachineName,LevelDisplayName,Message
$e.ToXml()
```

参数：

- `-LogName`：指定通道名称。
- `-MaxEvents`：限制返回事件数量，默认通常从新到旧读取。
- `Format-List`：控制显示方式，不改变原始事件对象。

| 字段 | 含义 |
|---|---|
| ProviderName | 产生事件的提供程序 |
| Id | 提供程序定义的事件编号 |
| Version | 事件模板版本 |
| RecordId | 日志中的记录编号，不是全局唯一编号 |
| LogName | 事件所属日志通道 |
| MachineName | 事件记录的计算机 |
| TimeCreated | 事件创建时间 |
| LevelDisplayName | 级别的本地化名称 |
| Message | 根据消息模板渲染的描述 |

XML 中的 System 节点还可能包含 Execution、Correlation、Security 等元素。Execution 的 ProcessID 是事件发布相关的进程标识，不一定是事件正文所描述的目标进程。Security 的 UserID 也不一定等于 EventData 中的 SubjectUserSid。

**练习：** 比较 GUI 和 PowerShell 中同一 RecordId 的记录。指出哪一个字段用于标识提供程序，哪一个字段用于标识日志记录。

## Task 3：亲手生成一条可识别的事件

管理员打开 Windows PowerShell。使用系统自带的 eventcreate 创建一条无害的教学标记：

```powershell
eventcreate /T INFORMATION /ID 100 /L APPLICATION /SO WinLab-L31 /D "WinLab Lab31 marker"
```

参数：

- `/T`：事件类型，此处为信息。
- `/ID`：eventcreate 自定义事件 ID，范围 1–1000。
- `/L`：目标日志，此处为 Application。
- `/SO`：事件来源。
- `/D`：描述文本。

此命令需要相应权限，首次使用来源可能注册经典事件源。它不是向 Security 日志伪造审核事件的工具。实验预置允许使用该来源，恢复时保留生成的记录。

回到「事件查看器 → Windows 日志 → 应用程序」，点击「刷新」。通过「筛选当前日志」选择来源 WinLab-L31、事件 ID 100，找到刚生成的事件。

```powershell
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='WinLab-L31'; Id=100} -MaxEvents 5
```

如果当前环境无法注册事件源，应由教师预置，而不是改用伪造的安全事件。命令失败时先读取错误，再检查权限与来源配置。

**练习：** 生成第二条描述为 `WinLab Lab31 second marker` 的事件。比较两条记录的 Id 和 RecordId：相同事件 ID 可以出现多次，每次是独立记录。

## Task 4：事件 ID 必须结合提供程序理解

事件 ID 不是整个 Windows 的统一编号。两个不同提供程序可以使用同一个编号表达完全不同的行为。教学环境预置 WinLab-L31 与 WinLab-Inventory 两个来源，各有 ID 100 的事件。

```powershell
Get-WinEvent -FilterHashtable @{LogName='Application'; Id=100} -MaxEvents 20 |
    Select-Object TimeCreated,ProviderName,Id,RecordId,Message
```

再加入 `ProviderName='WinLab-L31'` 比较结果。不要假定所有系统上的 ID 100 都是本课标记。

常见事件级别包括 Critical（1）、Error（2）、Warning（3）、Information（4）、Verbose（5），另有 LogAlways（0）。安全审核成功与失败主要通过 Keywords 等信息表达，不等同于 Information 和 Error 的区别。

**练习：** 在 GUI 中筛选错误级别，再筛选 WinLab-L31 来源。解释为什么错误级别不能替代安全审核失败条件。

## Task 5：使用 Get-WinEvent 精确检索

调查时先确定范围，再读取记录。直接读取全部安全日志并逐条格式化会增加不必要的开销。

```powershell
$start = (Get-Date).AddHours(-2)
$end = Get-Date
Get-WinEvent -FilterHashtable @{
    LogName = 'Application'
    ProviderName = 'WinLab-L31'
    Id = 100
    StartTime = $start
    EndTime = $end
} -MaxEvents 20 | Select-Object TimeCreated,RecordId,ProviderName,Message
```

`-FilterHashtable` 将日志、提供程序、ID、时间等条件交给事件查询机制。不同键之间通常是 AND；同一个 Id 键可以传入多个编号。`-MaxEvents` 限制匹配后返回的数量。`-Oldest` 改变读取顺序。

```powershell
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='WinLab-L31'; Id=100} -Oldest -MaxEvents 1
```

与 `Where-Object` 的区别：后者对已经返回的 PowerShell 对象进行过滤，适合进一步处理复杂条件，但不能替代前置范围限制。没有匹配记录时 Get-WinEvent 可能报告 NoMatchingEventsFound；访问被拒绝是另一类错误，不能将两者统一解释为没有事件。

**练习：** 找到最近两小时内的两条标记，按时间正序排列。将时间窗口改到实验开始前，解释查询结果。

## Task 6：使用 wevtutil 调查日志

wevtutil 是 Windows 自带的事件日志命令行工具。它不依赖 PowerShell 的事件对象，适合在 CMD 中使用。

```cmd
wevtutil el
wevtutil gl Application
wevtutil qe Application /q:"*[System[Provider[@Name='WinLab-L31'] and EventID=100]]" /rd:true /c:5 /f:text
```

| 参数或子命令 | 含义 |
|---|---|
| el | 枚举日志名称 |
| gl | 获取日志配置 |
| qe | 查询事件 |
| /q | XPath 查询条件 |
| /rd:true | 从较新记录开始读取 |
| /c:5 | 最多返回五条 |
| /f:text | 文本格式输出 |
| /f:xml | XML 格式输出 |

把 `/f:text` 改为 `/f:xml`，观察 System 和 EventData。文本适合阅读，XML 适合字段提取。不要依赖中文或英文描述中的固定词语来判断所有事件。

**练习：** 使用 wevtutil 和 Get-WinEvent 查询相同来源、ID 和数量，比较记录编号。注意 `/f:text` 输出不含 RecordId，要在 `/f:xml` 输出中看 `<EventRecordID>`，与 Get-WinEvent 的 RecordId 对照。若两次查询之间有新事件，结果可能不同，应固定时间窗口或记录编号。

## Task 7：读取结构化 EventData

安全事件通常具有命名的数据字段。例如已启用成功登录审核的环境可能存在 4624 事件。本课只读取已有记录，详细登录行为留到 Lab 33。

```powershell
$e = Get-WinEvent -FilterHashtable @{LogName='Security'; ProviderName='Microsoft-Windows-Security-Auditing'; Id=4624} -MaxEvents 1
[xml]$xml = $e.ToXml()
$xml.Event.EventData.Data | ForEach-Object {
    [pscustomobject]@{Name=$_.GetAttribute('Name'); Value=$_.InnerText}
}
```

可能看到 TargetUserName、TargetDomainName、TargetLogonId、LogonType、IpAddress 等字段。某些字段可能为空、为 `-` 或不适用于该登录类型。事件版本不同，字段也可能不同。

不要用固定数组下标假设某字段永远处于相同位置。不要把 SubjectUserName 与 TargetUserName 混为一谈。对于 4624，前者与报告或发起登录的安全上下文有关，后者描述新登录的账户。

XPath 示例（PowerShell）：

```powershell
Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4624] and EventData[Data[@Name='LogonType']='2']]" -MaxEvents 10
```

此处查询交互式登录记录，不代表所有本机活动都属于类型 2。若无记录，检查预置事件、时间范围及审核状态，不自行编造输出。

**练习：** 提取一条 4624 的 TargetLogonId，并记录 MachineName 和 TimeCreated。解释为什么不能跨机器仅凭相同 LogonId 关联事件。

## Task 8：时间、保留策略与读取权限

在事件查看器中右键「应用程序 → 属性」，查看日志路径、最大日志大小和达到最大大小时的处理方式。只观察，不修改。

```powershell
Get-WinEvent -ListLog Application,Security | Format-List LogName,LogFilePath,MaximumSizeInBytes,LogMode,RecordCount,IsEnabled
Get-TimeZone
```

事件 XML 的 TimeCreated SystemTime 通常以 UTC 表示；GUI 和 PowerShell 显示可能转换为本地时间。调查报告应保留原始时间及明确的时区。记录编号可帮助理解同一日志内的记录顺序，但不能作为跨通道或跨机器的统一时间轴。

循环覆盖、归档和不覆盖策略影响历史记录是否仍存在。日志没有某条记录，不足以证明行为未发生。

切换到 Alice 的普通用户会话，尝试读取 Application 和 Security。默认普通用户通常不能读取 Security；实际结果由通道访问控制及用户令牌决定。管理员也可能需要提升后的上下文。不要为完成练习而授予 Alice 管理员权限。

**练习：** 分别记录成功读取、无匹配记录和访问拒绝的结果。说明三者的区别。

## Task 9：导出日志与自定义视图

在事件查看器中选择「创建自定义视图」，指定 Application、来源 WinLab-L31、ID 100，命名为 WinLab Lab31。自定义视图保存查询条件，不是复制日志。

管理员在 PowerShell 中执行：

```powershell
New-Item -ItemType Directory -Path C:\WinLab\Evidence -Force
wevtutil epl Application C:\WinLab\Evidence\Lab31.evtx '/q:*[System[Provider[@Name="WinLab-L31"] and EventID=100]]'
Get-WinEvent -Path C:\WinLab\Evidence\Lab31.evtx | Select-Object TimeCreated,ProviderName,Id,RecordId
Get-FileHash C:\WinLab\Evidence\Lab31.evtx -Algorithm SHA256
```

`epl` 导出事件，`-Path` 读取保存的日志，哈希用于记录导出文件当时的内容指纹，不证明来源本身真实或完整。离线日志的消息渲染可能依赖本机是否拥有相应提供程序资源；结构化数据仍应单独检查。

**练习：** 在导出后再生成一条标记，比较实时日志、自定义视图和 EVTX 文件。实时查询可以看到新事件，已导出的文件不会自动更新。

## Task 10：独立调查

教师预置两个来源的同 ID 事件、一个时间窗口外的标记，以及一条包含误导性描述的普通应用事件。要求学员定位指定来源在指定时间段内的记录，不能仅按消息关键词判断来源。

提交一份简短调查记录：计算机、通道、提供程序、事件 ID、版本、RecordId、UTC 时间、相关数据字段、查询命令和结论。明确写出证据不能证明的事项。导出匹配事件并记录 SHA256。

验收：正确排除另一来源和窗口外记录；GUI 与命令行结果一致；导出文件可以独立查询；没有修改审核策略或清除日志。恢复时删除自己创建的自定义视图和教学导出文件（教师要求保留证据时不删除），保留事件记录。

## 开发者附录（不展示给学员）

本课按真实 Windows 行为设计，不要求当前 WinLab 已具备全部功能。建议事件查看器、PowerShell、wevtutil 共用 Machine 内的事件存储与查询引擎。事件对象至少包含 channel、provider、eventId、version、recordId、UTC timestamp、level、keywords、system metadata、命名 EventData、消息模板。RecordId 按通道分配，不以 eventId 作为主键。保留原始 XML 与渲染文本的区别。访问检查使用调用者真实有效令牌。教学事件由 eventcreate 或明确标记的预置历史生成；不得将任意用户写入的事件标为安全审核事件。

建议支持 XPath 子集并明确拒绝不支持的表达式，不静默忽略过滤条件。EVTX 若尚未实现真实格式，使用明确标识的模拟导出格式，不将 JSON 冒充原生 EVTX；此时原生导出兼容性任务应标为待实现。自定义视图保存查询，不保存快照。模拟时间统一由实验世界时钟提供，支持时区显示。历史预置与运行时事件均可追溯来源。

### 验收条件

1. 三种基础日志及组件通道可枚举，禁用通道与空通道可区分。
2. GUI 和命令行读取同一事件时字段一致。
3. 同来源同 ID 的两次生成产生不同 RecordId。
4. 不同来源相同 ID 不被错误合并。
5. eventcreate 参数合法性与权限检查有效。
6. eventcreate 不允许任意写入 Security。
7. 时间、来源、ID 组合过滤正确。
8. MaxEvents 在过滤后应用，Oldest 顺序正确。
9. XPath 支持本课 System 和命名 EventData 条件。
10. 不支持的 XPath 返回明确错误。
11. 无匹配与访问拒绝有不同结果。
12. XML 命名字段与显示文本来源一致。
13. UTC 与本地时间转换正确。
14. 普通用户不能越权读取受限通道。
15. 自定义视图随实时日志更新。
16. 导出快照不随源日志变化。
17. 日志保留策略与最大容量配置可观察。
18. 独立调查通过实际事件字段与查询结果验收，不按固定命令字符串判分。

本教案未经过 Windows 实机或 WinLab E2E 验证；示例输出与预置事件为教学设计，具体版本差异需在实现时复核。未修改仓库。
