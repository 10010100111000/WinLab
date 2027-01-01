# Lab 34：Windows 进程创建审计

预计用时：120–150 分钟。前置：Lab 05、06、13、19、31–33。

## 实验环境

SERVER01：Windows Server 2025 Desktop Experience，Windows PowerShell 5.1，工作组。LabAdmin 为本地管理员，Alice 为普通用户。管理员负责配置审核，Alice 负责产生普通用户活动。所有文件和命令均为隔离教学环境中的无害示例。以下输出为预期示例，不是实机采集结果。每轮记录开始时间，避免清空安全日志。管理员预先备份审核策略及命令行记录策略的原始状态。

## Task 1：进程退出后还能找到它吗？

在 Alice 的 PowerShell 中运行：

```powershell
$p = Start-Process notepad.exe -PassThru
$p | Select-Object Id, ProcessName, StartTime
```

- `-PassThru`：返回启动的进程对象，而非只启动程序。
- `Id`：进程 ID（PID），不是账户 SID，也不是登录会话 ID。
- `StartTime`：进程开始运行的时间。

打开任务管理器 → 详细信息，找到对应 PID。关闭记事本后，再执行 `Get-Process -Id $p.Id`。通常会提示找不到进程；如果 PID 已被复用，则可能找到另一个进程。任务管理器显示的是当前状态，不是历史记录。

管理员打开事件查看器 → Windows 日志 → 安全 → 筛选当前日志，输入 4688。尝试寻找刚才的程序。若未找到，先不要断言程序没有执行，下一节检查审核配置。

思考：为什么调查过去的活动时，进程列表和事件日志需要同时使用？

## Task 2：启用进程创建与终止审核

打开本地安全策略（`secpol.msc`）→ 高级审核策略配置 → 系统审核策略 → 详细跟踪，找到审核进程创建、审核进程终止（中文名称可能随版本略有差异）。分别启用成功审核。

管理员命令行：

```cmd
auditpol /backup /file:C:\WinLab\audit-before.csv
auditpol /list /subcategory:* /v
auditpol /get /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}'
auditpol /set /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable
auditpol /set /subcategory:'{0CCE922C-69AE-11D9-BED3-505054503030}' /success:enable
```

- `/backup`：备份审核策略；目录必须预先存在。
- `/list`：列出审核子类别；`/v` 显示详细信息，包括 GUID。
- `/get`：查询有效审核配置。
- `/set`：修改指定子类别；`/success:enable` 启用成功审核。
- 两个 GUID 分别表示 Process Creation 和 Process Termination，避免本地化名称差异。

记录当前时间，再启动并关闭记事本。使用管理员 PowerShell：

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688,4689} -MaxEvents 20 |
    Select-Object TimeCreated, Id, RecordId, Message
```

4688 记录进程创建；4689 记录进程退出。两者由不同审核子类别控制。开启审核不会补生成过去的事件。关闭创建审核后重复一次，再恢复开启；比较新事件而不是历史总数。

## Task 3：拆开一条 4688

事件查看器 → 安全 → 选中对应 4688 → 常规，再切换详细信息 → XML 视图。

| XML 字段 | 含义 |
|---|---|
| SubjectUserSid / SubjectUserName | 创建进程的主体 |
| SubjectLogonId | 创建者登录会话标识 |
| NewProcessId | 新进程 PID，通常以十六进制表示 |
| NewProcessName | 新进程映像路径 |
| ProcessId | 创建者进程 PID |
| ParentProcessName | 创建者进程映像路径（适用事件版本） |
| CommandLine | 新进程命令行，依赖额外策略 |
| TargetUserSid / TargetLogonId | 目标主体信息，适用事件版本且可能为空或占位 |
| TokenElevationType | 新进程令牌提升类型 |
| MandatoryLabel | 新进程完整性标签 |

注意：System/Execution 中的 ProcessID 是事件提供程序执行上下文的字段，不是 NewProcessId。事件版本不同，字段可能不同。不要依赖固定 Properties 数组下标跨版本读取。

示例：NewProcessId=0x12c0，ProcessId=0x1040。PowerShell 中 `[Convert]::ToInt64('12c0',16)` 得到 4800。将它与 Task 1 的 PID 比较（实际值由系统分配）。

## Task 4：命令行为什么是空的？

进程创建审核和命令行记录是两个不同的配置。管理员打开本地组策略编辑器（`gpedit.msc`）→ 计算机配置 → 管理模板 → 系统 → 审核进程创建 → 在进程创建事件中包括命令行（Include command line in process creation events）。记录原始设置，先禁用，再启用，每轮执行 `gpupdate /target:computer /force` 并启动新的进程。

Alice 执行同一条无害命令：

```powershell
cmd.exe /d /c "echo WinLab-L34-marker"
```

- `/d`：禁止 CMD 执行 AutoRun 命令。
- `/c`：执行后退出。

比较两轮 4688 的 NewProcessName 和 CommandLine。第一轮命令行预期为空，第二轮预期包含 marker；历史事件不会被改写。可查询对应注册表策略值辅助确认：

```cmd
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled
```

`/v` 指定值名称。值不存在不等于所有来源的策略都已确认，应结合有效策略和新事件判断。

命令行可能包含路径、业务参数或敏感信息。实验只使用 marker，不输入真实密码、令牌或密钥。生产环境启用该策略需要考虑日志访问权限和数据保留。

## Task 5：用命令检索，而不是逐条翻阅

管理员执行：

```cmd
wevtutil qe Security /q:"*[System[(EventID=4688)]]" /rd:true /c:20 /f:text
```

- `qe`：查询事件。
- `Security`：安全日志通道。
- `/q`：XPath 查询条件。
- `/rd:true`：从较新的事件开始读取。
- `/c:20`：最多返回 20 条。
- `/f:text`：文本格式；`/f:xml` 可返回 XML。

PowerShell 也可以查询：

```powershell
$since = (Get-Date).AddMinutes(-10)
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    ProviderName = 'Microsoft-Windows-Security-Auditing'
    Id = 4688
    StartTime = $since
} -MaxEvents 100 | Select-Object TimeCreated, RecordId, Message
```

`StartTime` 限定时间；`-MaxEvents` 限制返回数量，不代表日志中只有这些记录。文本搜索适合快速查看，但本地化消息、字段换行和缺失字段会影响可靠性。下一节改用 XML 命名字段。

## Task 6：提取结构化字段并重建进程关系

```powershell
function Convert-ProcessEvent {
    param($Event)
    $xml = [xml]$Event.ToXml()
    $data = @{}
    foreach ($node in $xml.Event.EventData.Data) {
        $data[$node.GetAttribute('Name')] = $node.InnerText
    }
    [pscustomobject]@{
        Time = $Event.TimeCreated
        Computer = $Event.MachineName
        Record = $Event.RecordId
        Creator = $data['SubjectUserName']
        LogonId = $data['SubjectLogonId']
        NewPID = $data['NewProcessId']
        Image = $data['NewProcessName']
        CreatorPID = $data['ProcessId']
        CreatorImage = $data['ParentProcessName']
        CommandLine = $data['CommandLine']
        Elevation = $data['TokenElevationType']
        Integrity = $data['MandatoryLabel']
    }
}
$rows = Get-WinEvent -FilterHashtable @{
    LogName='Security'; Id=4688; StartTime=$since
} | ForEach-Object { Convert-ProcessEvent $_ }
$rows | Where-Object { $_.CommandLine -like '*WinLab-L34-marker*' } | Format-List
```

`ToXml()` 获取事件 XML；哈希表按字段名称保存数据；`Where-Object` 在已返回的对象中筛选；`Format-List` 仅负责显示。若查询无匹配，检查时间、审核策略及命令行配置。

在 Alice 的 PowerShell 中运行 `cmd.exe /d /c "whoami & hostname"`，观察 PowerShell 创建 CMD、CMD 创建 whoami.exe 和 hostname.exe 的事件。具体进程关系以实际输出为准。

用子进程的 CreatorPID 匹配较早事件的 NewPID，同时核对计算机、时间、映像及进程生命周期。PID 会复用，不能仅按 PID 拼接所有历史记录。父进程字段也不等于完整因果证明，某些创建机制可影响父进程关系。

## Task 7：从 4688 观察 UAC 和完整性级别

LabAdmin 分别打开普通 PowerShell 与右键“以管理员身份运行”的 PowerShell，在两者中执行 `whoami /groups`，观察完整性 SID，并启动带不同 marker 的 CMD。

| TokenElevationType 原始值 | 含义 |
|---|---|
| %%1936 | Type 1，默认类型，不表示一定是管理员 |
| %%1937 | Type 2，完整提升令牌 |
| %%1938 | Type 3，受限令牌 |

| MandatoryLabel | 含义 |
|---|---|
| S-1-16-4096 | Low |
| S-1-16-8192 | Medium |
| S-1-16-12288 | High |
| S-1-16-16384 | System |

比较事件中的提升类型、完整性标签、创建者和目标主体。普通用户与管理员的未提升令牌不应简单等同；Type 1 也可能属于普通用户。高完整性不证明发生了漏洞利用。若使用其他账户凭据提升，还需要核对目标主体及其登录会话。

## Task 8：关联进程退出与登录会话

```powershell
Get-WinEvent -FilterHashtable @{
    LogName='Security'; Id=4688,4689,4624,4634; StartTime=$since
} | Sort-Object TimeCreated, RecordId | Select-Object TimeCreated, Id, RecordId
```

4689 的 EventData 中 ProcessId 表示退出的进程，ProcessName 表示映像，Status 表示退出状态（依事件版本）。与 4688 的 NewProcessId 对照，注意同机、时间顺序和 PID 复用。退出状态为零通常表示程序报告成功退出，但不能证明所有业务操作成功。

关联 4624 的 TargetLogonId 与进程创建主体的 SubjectLogonId；若目标主体不同，还应考虑 TargetLogonId。登录 ID 只在本机相应启动周期内使用。找不到 4689 可能是审核未启用、日志覆盖、系统异常或进程仍运行，不能直接断言进程仍存在。

## Task 9：独立调查——报表生成程序

教师预置三个无害活动：Alice 执行带 Report-A marker 的 CMD；LabAdmin 在提升环境执行带 Report-B marker 的 CMD；第三次活动发生在命令行记录关闭期间。学员不得查看预置脚本，只能使用日志及当前配置调查。

提交一张证据表，包含计算机、时间、RecordId、创建者、登录 ID、进程路径、PID、创建者 PID、命令行、完整性标签、是否找到退出事件。回答：哪次活动属于普通用户？哪次使用提升令牌？第三次能否确认具体参数？当前策略能否证明历史策略？若日志不足，写明无法确定及需要补充的证据。

验收以字段和推理为准，不要求固定 PID、固定 RecordId 或固定时间。不要把 marker 当作唯一身份依据。

## Task 10：恢复与结课

关闭实验程序，管理员执行 `auditpol /restore /file:C:\WinLab\audit-before.csv`，通过组策略编辑器恢复命令行记录策略原始状态（未配置、启用或禁用），执行 `gpupdate /target:computer /force`，重新查询有效配置。备份只覆盖审核策略，不替代组策略恢复。保留实验日志，不清空 Security 通道。共享教学环境应使用独立快照，避免覆盖其他人的策略修改。

本课结论：4688 证明记录到的进程创建行为，不证明命令业务目标成功；命令行需要额外策略；进程关系必须结合生命周期；日志缺失不能直接证明行为未发生。

---

## 开发者附录（不向学员展示）

以真实 Windows 行为作为目标，不要求现有模拟器已支持。统一进程、令牌、登录会话、审核策略和事件存储；GUI、CMD、PowerShell 读取同一状态。创建事件应由真实模拟进程创建路径触发，而非执行查询时生成。终止事件同理。命令行策略在事件生成时采样，不回填历史。支持 XML 命名字段、事件版本、十六进制 PID、64 位 LUID、通道 RecordId、时间范围及读取权限。任务检查器只读取状态和证据，不制造事件。预置环境与操作结果必须明确区分。

验收条件：

1. 开启创建审核后实际启动进程生成 4688。
2. 关闭创建审核后不生成对应新事件，进程仍可启动。
3. 终止审核独立控制 4689。
4. 命令行策略关闭时 CommandLine 为空或按版本缺失。
5. 开启后新事件包含实际命令行。
6. 历史事件不随策略变化改写。
7. NewProcessId 与实际进程一致。
8. 创建者 PID 与实际创建上下文一致。
9. 进程退出后历史事件仍可查询。
10. PID 复用不会覆盖历史事件。
11. Subject 与 Target 不同的场景保持各自身份。
12. 提升类型由令牌状态产生，而非账户名推断。
13. MandatoryLabel 与实际令牌完整性一致。
14. LogonId 与登录事件使用同一标识。
15. GUI 与命令查询返回一致记录。
16. XPath、FilterHashtable 和时间过滤正确组合。
17. 普通用户不能绕过安全日志读取权限。
18. 恢复策略后新事件遵循恢复配置。
19. 独立调查接受动态 PID、时间与 RecordId。
20. 不存在的记录不得由查询器伪造。

验证状态：教学设计稿，未执行 Windows 实机或 WinLab E2E，未修改仓库。事件字段及 GUI 本地化名称需在目标版本验收。
