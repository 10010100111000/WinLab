# Lab 32：Windows 审核策略

建议用时：120–150 分钟。前置：Lab 14、17、22、31。

## 实验环境

SERVER01：Windows Server 2025（桌面体验），工作组，Windows PowerShell 5.1，NTFS。LabAdmin 为管理员，Alice 为普通用户，WS01 为同网段客户端。所有策略修改仅限可恢复的独立教学机器。预置 C:\WinLab\Audit\report.txt，Alice 有读取权限但无写入权限；另有 scratch.txt 供管理员修改。实验开始前保存机器快照。以下输出均为教学示例，实际时间、记录编号、语言和账户 SID 以环境为准。

## Task 1：为什么发生了操作却没有日志

打开「事件查看器 → Windows 日志 → 安全」。先记录当前时间，然后在普通用户会话中打开 report.txt。返回管理员会话，查找对应的文件访问事件。不要因为没有找到事件就断言文件未被读取。

Windows 的安全审核是对特定安全行为进行记录的机制。审核策略决定哪些类别的成功或失败操作需要记录；部分对象访问还需要对象上的审核规则。它不是访问控制本身：禁止记录失败访问不会使失败访问变成成功。

在管理员 PowerShell 中执行：

```powershell
Get-WinEvent -ListLog Security | Format-List LogName,IsEnabled,RecordCount,MaximumSizeInBytes,LogMode
```

- `-ListLog`：查询日志通道的配置，而非事件记录。
- `IsEnabled`：通道是否启用。
- `RecordCount`：当前保留的记录数量，不是机器历史上发生的全部操作数量。
- `LogMode`：日志保留模式。

思考：通道启用、审核策略启用、事件仍被保留，是三个不同的条件。日志读取权限和检索范围也会影响调查结果。

## Task 2：认识基础审核策略与高级审核策略

按 Win+R，输入 `secpol.msc`，打开「本地安全策略」。展开「本地策略 → 审核策略」，查看基础审核类别。再展开「高级审核策略配置 → 系统审核策略 → 本地组策略对象」（不同版本的树节点文字可能略有差异）。

基础策略以较宽泛的类别配置审核；高级策略将类别拆成更细的子类别。例如登录/注销类别包含登录、注销、特殊登录等子类别；对象访问类别包含文件系统、注册表、文件共享、详细文件共享等。

在「本地策略 → 安全选项」找到“审核：强制审核策略子类别设置（Windows Vista 或更高版本）替代审核策略类别设置”。观察其状态。该设置用于避免基础类别设置覆盖高级子类别设置；实验预置为启用，不混用两套配置。

在提升的终端执行：

```cmd
auditpol /get /category:*
auditpol /list /subcategory:* /v
```

- `/get`：读取审核策略。
- `/category:*`：查询全部类别。
- `/list`：枚举可用类别或子类别。
- `/subcategory:*`：选择所有子类别。
- `/v`：在列表中显示详细信息，包括 GUID。

观察输出中类别标题和子类别行的区别。`auditpol /get` 查询当前系统审核策略，不能用它直接证明某条设置来自哪个 GPO。域环境中的策略来源与刷新留到组策略模块。

独立问题：为什么“对象访问”类别不能直接等同于“所有文件读取都记录”？

## Task 3：成功审核与失败审核

成功和失败是针对被审核的安全操作结果而言，不是事件查看器中的信息、警告、错误级别。一个失败审核事件也可能以信息级别显示。

先保存原始策略：

```cmd
auditpol /backup /file:C:\WinLab\Audit\baseline.csv
```

- `/backup`：备份审核策略。
- `/file`：指定备份文件路径；目录必须存在。

本课使用 GUID 避免中文系统与英文系统的子类别名称差异。登录子类别 GUID 为 `{0CCE9215-69AE-11D9-BED3-505054503030}`，文件系统为 `{0CCE921D-69AE-11D9-BED3-505054503030}`。先通过上一 Task 的列表核对名称与 GUID。

在提升的 CMD 中设置登录审核：

```cmd
auditpol /set /subcategory:{0CCE9215-69AE-11D9-BED3-505054503030} /success:enable /failure:enable
auditpol /get /subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}
```

- `/set`：修改指定策略。
- `/subcategory`：指定子类别名称或 GUID。
- `/success:enable`：启用成功审核。
- `/failure:enable`：启用失败审核。

使用预置的 Alice 账户执行一次正常的 `runas /user:SERVER01\Alice cmd`，在提示中输入教学密码；关闭新窗口。再进行一次故意输错密码的尝试。不要反复尝试，避免触发账户锁定策略。记录两次操作时间。

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625; StartTime=(Get-Date).AddMinutes(-5)} | Select-Object TimeCreated,Id,RecordId
```

预期可找到相关成功和失败记录，但须通过账户、时间、登录类型等字段确认属于本次操作，不能将其他后台登录误认为实验结果。具体登录事件由实际认证路径决定。

## Task 4：控制变量，验证审核策略的作用

保持 Alice 的账户、密码、权限及操作方式不变，只修改登录子类别的成功/失败设置。每轮记录开始时间，使用新登录尝试，不重复使用已有登录上下文。

| 轮次 | 成功审核 | 失败审核 | 正确密码 | 错误密码 |
|---|---|---|---|---|
| A | 开 | 开 | 登录成功，预期有成功记录 | 登录失败，预期有失败记录 |
| B | 开 | 关 | 登录成功，预期有成功记录 | 登录失败，不预期该子类别的失败记录 |
| C | 关 | 开 | 登录成功，不预期该子类别的成功记录 | 登录失败，预期有失败记录 |
| D | 关 | 关 | 登录成功 | 登录失败 |

例如 B 轮：

```cmd
auditpol /set /subcategory:{0CCE9215-69AE-11D9-BED3-505054503030} /success:enable /failure:disable
```

其余轮次按表修改，使用 `/get` 核对后再测试。D 轮只在隔离实验机器中短暂进行，结束立即恢复成功和失败审核。其他子类别或应用日志仍可能产生相关记录，不应期待整个系统完全没有日志。

提交一张观察表，分别填写操作结果、事件是否出现、对应 RecordId。旧记录不会因关闭审核而自动消失。没有匹配事件时注明查询时间范围和筛选条件。

## Task 5：文件系统审核为什么还需要 SACL

回顾 Lab 17：DACL 决定允许或拒绝哪些访问；SACL 中的系统审核 ACE 指定哪些主体、访问权以及成功或失败结果需要审核。

打开 report.txt 的「属性 → 安全 → 高级 → 审核」。以管理员身份查看当前审核条目。若需要提升权限，使用实验管理员，不修改文件 DACL。

添加审核条目：主体 Alice，类型“全部”（成功和失败），仅应用于此文件，在高级权限中选择读取数据和写入数据。确认主体为 SERVER01 上的 Alice，而非客户端同名账户。

```cmd
auditpol /set /subcategory:{0CCE921D-69AE-11D9-BED3-505054503030} /success:enable /failure:enable
```

在 Alice 会话中执行：

```powershell
Get-Content C:\WinLab\Audit\report.txt
Add-Content C:\WinLab\Audit\report.txt -Value 'audit-test' -ErrorAction Stop
```

第一条读取应成功；第二条写入应被 DACL 拒绝。`-ErrorAction Stop` 将相关非终止错误转为终止错误，便于观察失败。审核 ACE 不会赋予写权限。

管理员查询：

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4656,4663;StartTime=(Get-Date).AddMinutes(-5)} | Select-Object TimeCreated,Id,RecordId,KeywordsDisplayNames
```

4656 表示请求对象句柄，可能记录成功或失败；4663 表示使用了被审核的访问权，不能期待每次拒绝写入都生成失败的 4663。读取文件可能涉及多次句柄操作，不能假设一次命令恰好对应一条事件。

## Task 6：四组文件审核对照实验

保持文件 DACL 不变，分别改变文件系统子类别和文件审核 ACE。每次从新的 PowerShell 命令打开文件，避免复用旧句柄。修改 SACL 后核对是否存在其他匹配的继承审核 ACE 或全局对象访问审核规则；实验预置无此类额外规则。

| 文件系统成功审核 | 匹配的成功审核 ACE | 读取结果 | 预期对应文件访问审核 |
|---|---|---|---|
| 开 | 有 | 成功 | 有 |
| 开 | 无 | 成功 | 无 |
| 关 | 有 | 成功 | 无 |
| 关 | 无 | 成功 | 无 |

失败审核可用写入被拒绝的操作重复验证，选择失败审核 ACE 并关注 4656。完成后恢复文件系统成功与失败审核，以及原有教学 SACL。

读取事件的结构化字段：

```powershell
$events = Get-WinEvent -FilterHashtable @{LogName='Security';Id=4656,4663;StartTime=(Get-Date).AddMinutes(-10)}
foreach ($e in $events) {
    [xml]$xml = $e.ToXml()
    $d = @{}
    foreach ($item in $xml.Event.EventData.Data) {
        $d[$item.GetAttribute('Name')] = $item.InnerText
    }
    if ($d.ObjectName -eq 'C:\WinLab\Audit\report.txt') {
        [pscustomobject]@{Time=$e.TimeCreated;Id=$e.Id;Record=$e.RecordId;User=$d.SubjectUserName;Object=$d.ObjectName;Mask=$d.AccessMask;Handle=$d.HandleId;Process=$d.ProcessName;Logon=$d.SubjectLogonId}
    }
}
```

字段说明：ObjectName 是对象名称，AccessMask 是访问权位掩码，HandleId 是相关句柄标识，SubjectLogonId 是主体登录上下文标识，ProcessName 是记录中的进程路径。字段是否存在取决于事件类型及版本。若路径格式不同，先检查 XML 中实际值再调整过滤条件。不要将 AccessMask 当作 DACL 的完整权限列表。

## Task 7：审核策略本身也可以被审核

在高级审核策略中找到「策略更改 → 审核策略更改」，核对其当前设置。该子类别 GUID 为 `{0CCE922F-69AE-11D9-BED3-505054503030}`，先以本机列表确认。

```cmd
auditpol /set /subcategory:{0CCE922F-69AE-11D9-BED3-505054503030} /success:enable
```

记录时间，在隔离机器上将登录失败审核暂时关闭，再立即启用。查询：

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4719;StartTime=(Get-Date).AddMinutes(-5)} | Select-Object TimeCreated,Id,RecordId,Message
```

4719 表示系统审核策略发生变化；它具有特殊记录行为，Windows 文档说明该事件不依赖此子类别的设置。因此不能把 4719 当成普通成功审核开关的对照样本。观察 Subject、SubcategoryGuid、AuditPolicyChanges 等 XML 字段，区分执行修改的身份和被修改的策略。事件只能证明记录中的策略变化，不能单独证明修改者的意图。

## Task 8：审核范围、日志容量与证据边界

在事件查看器中右键「安全 → 属性」，观察最大日志大小与日志满时的处理方式，不修改生产环境策略，也不清空日志。

```cmd
wevtutil gl Security
```

`gl` 为 get-log，查询通道配置。关注 enabled、maxSize、retention、autoBackup。结合 Lab 31 理解覆盖旧事件、保留事件及自动归档的区别。审核范围越大不代表证据越完整：高频事件可能使有限容量更快耗尽。

在实验中对比普通用户和管理员读取安全日志的结果。读取失败应记录为权限限制，而不是零条事件。不要通过授予普通用户 SeSecurityPrivilege 来解决练习中的读取问题。

拓展：文件共享审核与文件系统审核不是同一个子类别。5140、5145 与 4656、4663 的含义不同；进程创建审核与命令行字段记录也由不同配置控制，留待 Lab 34。不要为了获得所有日志而开启所有子类别。

## Task 9：独立调查——缺失的报表访问记录

管理员收到一条报告：Alice 在指定时间读取了 report.txt，但安全日志中没有对应文件读取事件。教学环境随机预置一种原因：文件系统成功审核关闭、SACL 不匹配、查询时间范围错误、当前读取者权限不足。不得预先告知原因。

学员提交：

1. 确认实际操作结果及账户身份。
2. 查询当前有效审核策略，记录子类别 GUID 与成功/失败状态。
3. 检查对象审核条目及继承情况。
4. 检查日志通道、读取权限、时间范围及事件字段。
5. 给出最小修复建议，并在授权下重复一次操作验证。
6. 区分已经观察到的证据与无法追溯的历史行为。

注意：修复审核策略只影响后续符合条件的操作，不会补生成此前缺失的日志。

## Task 10：恢复与结课

管理员执行：

```cmd
auditpol /restore /file:C:\WinLab\Audit\baseline.csv
auditpol /get /category:*
```

`/restore` 从备份恢复审核策略。该操作会影响整套备份覆盖的策略，只允许在本课隔离环境中执行。恢复文件 SACL、测试账户状态及其他教学预置配置，必要时使用实验快照。不要删除安全日志作为清理方式。

结课问题：成功审核与访问授权有什么区别？文件系统审核为何需要对象规则？为什么当前策略不能证明过去的策略状态？为什么日志缺失不能证明操作没有发生？

---

## 开发者附录（不向学员展示）

本课是教学设计，不是已实现功能清单。建议复用统一 Machine、SAM、Token、ACL、事件存储模型。策略以子类别 GUID 为键，成功和失败为独立位；基础类别与高级子类别的覆盖关系应有明确状态，不能让 GUI 与 auditpol 各自保存一套假数据。对象访问事件由实际访问检查和句柄操作驱动，匹配 SACL、访问掩码、主体 SID 与审核结果。全局对象访问审核若未实现，明确标记不支持并在本课关闭。事件应保留产生时的字段快照，不随之后的策略变化重新计算。4719 使用独立的策略变化记录规则。备份恢复须可往返，日志读取拒绝须与空查询结果区分。时间、RecordId、LogonId、句柄 ID 均来自实际模型。不要以静态命令输出或点击按钮直接完成任务。

验收条件：

- GUI 与 auditpol 查询同一份有效策略。
- GUID 与本地化名称映射正确。
- 成功/失败位可以独立设置。
- 四组登录审核对照中认证结果不受审核开关影响。
- 登录成功与失败记录由实际认证路径产生。
- 禁用审核不会删除已有记录。
- SACL 不改变 DACL 授权结果。
- 文件审核四组对照结果符合策略与 ACE 匹配关系。
- 主体 SID、访问权及成功/失败类型均参与审核匹配。
- 不匹配的审核 ACE 不产生对应对象事件。
- 4656 与 4663 区分请求句柄和使用访问权。
- 拒绝写入不伪造成功的 4663。
- 事件字段关联真实对象、进程和登录上下文。
- 4719 不错误依赖普通审核开关。
- 时间过滤与日志读取权限分别生效。
- 日志容量与保留模式作用于实际存储。
- 策略备份恢复后与基线一致。
- 独立任务以实际状态和证据验收，不以命令文本匹配验收。

参考核对入口：Microsoft Learn 的 auditpol、Advanced security audit policy settings、事件 4656、4663、4719 文档。本稿未执行真实 Windows 或 WinLab E2E；所有示例结果均为预期行为，需实现后验证。
