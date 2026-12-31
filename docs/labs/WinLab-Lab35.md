# Lab 35：PowerShell 日志与脚本执行审计

预计用时：120–150 分钟。前置课程：Lab 05、13、31–34。

## 实验背景

SERVER01 上的报表维护人员经常使用 PowerShell。管理员发现安全日志能够记录 powershell.exe 的启动，却无法仅凭启动参数还原随后输入的命令。你需要调查 PowerShell 自身提供的记录机制，并判断不同证据能够支持什么结论。

实验环境：Windows Server 2025 Desktop Experience，Windows PowerShell 5.1（不是 PowerShell 7），LabAdmin 为管理员，Alice 为普通用户。使用隔离快照；所有命令只处理教学文件。示例输出为预期示意，非实机采集。策略修改由管理员完成，普通用户负责执行教学命令。预置 C:\WinLab\L35 和允许 Alice 写入的 Output 子目录；管理员另有受保护的证据目录。不要输入真实密码、令牌或个人信息。

## Task 1：一个进程可以执行多少条命令？

以 Alice 打开 Windows PowerShell，依次执行：

```powershell
$PID
$PSVersionTable.PSVersion
Get-Date
Get-Location
Get-ChildItem C:\WinLab\L35
$PID
```

`$PID` 是当前 PowerShell 宿主进程的标识；`$PSVersionTable` 保存引擎版本信息。前后 PID 应相同。Get-Date、Get-Location、Get-ChildItem 是 cmdlet，由 PowerShell 引擎调用，通常不需要分别启动外部程序。

再执行 `whoami.exe`，它是外部可执行文件，通常会创建新进程。管理员使用 Lab 34 的 4688 查询方法比较两类操作。先确认进程创建审核已启用，并记录实验开始时间。

思考：如果 PowerShell 启动时没有传入脚本，4688 的 CommandLine 能否包含之后输入的所有命令？不能。它记录创建进程时的命令行，而不是进程内部不断变化的执行内容。

验收：学员能说明为何同一 PID 内的多个 cmdlet 不必各自产生 4688，并区分宿主进程与引擎。

## Task 2：找到 PowerShell 的日志通道

打开「事件查看器 → 应用程序和服务日志 → Microsoft → Windows → PowerShell → Operational（操作）」。另观察「应用程序和服务日志 → Windows PowerShell」经典日志。两者不是同一个通道。

```powershell
Get-WinEvent -ListLog '*PowerShell*' |
    Select-Object LogName, IsEnabled, RecordCount, MaximumSizeInBytes
wevtutil gl Microsoft-Windows-PowerShell/Operational
```

- `-ListLog`：枚举匹配的日志通道及配置，而非查询事件。
- `Select-Object`：选取输出对象的指定属性。
- `gl`：get-log，查询日志通道配置。

IsEnabled 表示通道是否启用，不代表所有 PowerShell 审计功能均已开启。RecordCount 是当前保留的记录数量，不是历史累计执行次数。经典日志中的 400、403 可提供引擎生命周期线索；Operational 中的 4103、4104 用于后续实验。不要假定每个宿主都产生完全相同的生命周期事件。

管理员查询当前策略并记录原始状态：

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' -ErrorAction SilentlyContinue
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -ErrorAction SilentlyContinue
```

键不存在不等于所有相关日志必然不存在。引擎版本、其他策略来源、模块设置及已有记录都会影响观察结果。

验收：指出两个日志通道的区别，记录 Operational 的启用状态和容量。

## Task 3：模块日志记录（4103）

管理员打开「本地组策略编辑器 → 计算机配置 → 管理模板 → Windows 组件 → Windows PowerShell → 启用模块日志记录」，选择已启用，在模块名称列表添加 `Microsoft.PowerShell.Utility`。教学中只记录指定模块，避免不必要的日志量。执行 `gpupdate /target:computer /force`，关闭旧 PowerShell 窗口，重新启动 Alice 的会话。

- `/target:computer`：仅更新计算机策略。
- `/force`：重新应用策略，而不只处理变化的设置。

Alice 执行：

```powershell
Get-Command Get-Date | Select-Object Name, ModuleName
Write-Output 'WinLab-L35-MODULE'
Get-Date -Format 'yyyy-MM-dd'
```

管理员查询：

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-PowerShell/Operational'
    Id = 4103
    StartTime = (Get-Date).AddMinutes(-10)
} -MaxEvents 30 | Format-List TimeCreated, Id, Message
```

- `-FilterHashtable`：由事件日志查询接口按条件筛选。
- `LogName`：指定通道。
- `Id`：指定事件类型。
- `StartTime`：限定起始时间。
- `-MaxEvents`：限制返回数量。
- `Format-List`：以列表形式显示属性，不改变原始事件。

示意片段：

```text
CommandInvocation(Write-Output): "Write-Output"
ParameterBinding(Write-Output): name="InputObject"; value="WinLab-L35-MODULE"
```

实际消息格式可能不同。观察 ContextInfo、Payload 等 XML 字段（以实际版本为准），识别命令调用、参数绑定、Host ID、Runspace ID 等信息。4103 不是每条命令的完整终端录屏，也不保证记录所有模块或所有执行细节。

对照：将模块列表改为仅包含 `Microsoft.PowerShell.Management`，重新应用策略并开启新会话，再执行同一 Write-Output。比较新产生的记录，而不是旧日志总量。其他记录机制可能仍然记录该操作。

验收：能够解释模块筛选如何影响 4103，并从事件中找到教学标记。

## Task 4：脚本块日志记录（4104）

脚本块是 PowerShell 可解析和执行的一段代码。它可能来自交互命令、脚本文件、函数或动态创建的脚本块，并不等同于一个 .ps1 文件。

管理员在相同组策略路径启用「启用 PowerShell 脚本块日志记录」。暂不启用脚本块调用开始/停止记录。刷新计算机策略并重新打开 Alice 的 PowerShell。

```powershell
$marker = 'WinLab-L35-SCRIPT'
& {
    param($Label)
    Write-Output $Label
    Get-Date
} $marker
```

`&` 是调用运算符；花括号构造脚本块；`param` 声明参数。这里没有启动第二个 PowerShell 进程。

管理员查询：

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-PowerShell/Operational'
    Id = 4104
    StartTime = (Get-Date).AddMinutes(-10)
} -MaxEvents 50 | Format-List TimeCreated, Message
```

示意字段：ScriptBlockText、ScriptBlockId、MessageNumber、MessageTotal、Path。交互输入的 Path 可能为空；ScriptBlockText 是引擎记录的脚本内容，不等于每个变量的最终值，也不证明每个分支均已执行。

在新会话中执行：

```powershell
if ($false) { Write-Output 'WinLab-UNREACHED' }
```

观察脚本块文本可能包含未执行的分支，而终端没有对应输出。这说明发现某段代码与证明其中某条语句实际运行是不同的结论。

补充：Windows PowerShell 5.x 在某些情况下即使未全面启用脚本块日志，也可能记录被引擎判定为可疑的脚本块。因此关闭策略不应被解释为绝对没有 4104。本课不进行规避实验。

验收：找到脚本块记录，说明脚本内容、变量值和实际执行结果之间的区别。

## Task 5：读取 XML 并重组分段脚本

长脚本可能被拆分为多条 4104 事件。不能按消息显示顺序简单拼接，也不能将不同脚本块混合。

管理员使用以下只读查询函数：

```powershell
function Convert-WinLabEvent {
    param($Event)
    [xml]$xml = $Event.ToXml()
    $data = @{}
    foreach ($node in $xml.Event.EventData.Data) {
        $data[$node.GetAttribute('Name')] = $node.InnerText
    }
    [pscustomobject]@{
        Computer = $Event.MachineName
        Time = $Event.TimeCreated
        RecordId = $Event.RecordId
        ProcessId = $Event.ProcessId
        ScriptBlockId = $data['ScriptBlockId']
        Number = [int]$data['MessageNumber']
        Total = [int]$data['MessageTotal']
        Text = $data['ScriptBlockText']
        Path = $data['Path']
    }
}
$parts = Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-PowerShell/Operational'
    Id = 4104
    StartTime = (Get-Date).AddMinutes(-15)
} | ForEach-Object { Convert-WinLabEvent $_ }
$parts | Select-Object Computer, ProcessId, ScriptBlockId, Number, Total, RecordId
```

`ToXml()` 返回结构化事件；`GetAttribute('Name')` 读取字段名称；`InnerText` 读取字段值；`[int]` 将分段编号转换为整数，避免按字符串排序导致 10 排在 2 前面。

教师预置一份由无害注释及 Write-Output 组成的长脚本，使用正常脚本执行方式运行。是否实际分段取决于引擎；若未分段，使用明确标记的教学样本完成下面的练习。

示例：同一主机、同一进程实例、同一 ScriptBlockId 的三个分段到达顺序为 3、1、2。按 Number 排序后才能拼接。若只有 1、3，必须报告缺少第 2 段，不得补写内容。

```powershell
$id = Read-Host '输入已观察到的 ScriptBlockId'
$group = @($parts | Where-Object {
    $_.Computer -eq 'SERVER01' -and $_.ScriptBlockId -eq $id
})
$totals = @($group.Total | Sort-Object -Unique)
if ($group.Count -eq 0 -or $totals.Count -ne 1 -or $totals[0] -lt 1) {
    '无法确定分段总数'
} else {
    $n = $totals[0]
    $numbers = @($group.Number | Sort-Object -Unique)
    if ($group.Count -ne $n -or ($numbers -join ',') -ne ((1..$n) -join ',')) {
        '分段缺失、重复或编号异常，不能确认完整内容'
    } else {
        ($group | Sort-Object Number | ForEach-Object { $_.Text }) -join ''
    }
}
```

上述练习假设已经限定单一进程实例与一次记录集合。实际调查还应检查 PID 复用、重复记录、采集来源和时间边界。若同一 ID 存在多个记录集合，不应直接合并。不要将重组结果传给 Invoke-Expression；分析文本不需要执行它。

验收：能正确重组完整样本，拒绝缺段和冲突样本，并说明查询范围可能造成分段缺失。

## Task 6：PowerShell 转录（Transcription）

转录从宿主可见的输入与输出角度记录会话，与引擎事件不是同一层。Alice 执行：

```powershell
$path = 'C:\WinLab\L35\Output\Alice-transcript.txt'
Start-Transcript -Path $path -NoClobber
Write-Output 'WinLab-L35-TRANSCRIPT'
Get-Date
Stop-Transcript
Get-Content $path
```

- `-Path`：指定转录文件位置。
- `-NoClobber`：目标文件已存在时不覆盖；重复实验应换文件名。
- `Stop-Transcript`：结束当前转录。
- `Get-Content`：读取文本内容。

观察文件头部的时间、用户、计算机、宿主应用及进程信息（具体字段依版本而异），以及命令和可见输出。转录不保证捕获所有原生程序输出、所有宿主界面行为或内部变量状态。

管理员再查看组策略中的「启用 PowerShell 转录」，理解自动转录、输出目录和调用标头选项。无需在共享生产目录启用。用户可写的手工转录文件不是防篡改证据；集中收集应设计独立权限、传输和保留策略。

验收：生成转录并指出其中一个在 4688 中通常不可见的输出；说明文件写权限对证据可信度的影响。

## Task 7：命令历史不是安全审计日志

Alice 执行：

```powershell
Get-History | Select-Object Id, CommandLine
Get-Module PSReadLine
Get-PSReadLineOption | Select-Object HistorySavePath, HistorySaveStyle
```

Get-History 查询当前 PowerShell 会话的历史；PSReadLine 是交互式编辑模块，可能维护跨会话的历史文件。后两个命令仅在模块可用时执行。读取自己的历史文件时使用实际返回路径，不猜测固定位置：

```powershell
$p = (Get-PSReadLineOption).HistorySavePath
if (Test-Path $p) { Get-Content $p -Tail 10 }
```

`-Tail 10` 读取末尾十行。历史保存模式、宿主、版本和敏感内容过滤会影响结果。脚本内部命令不一定逐条进入交互历史；历史也不证明命令成功。关闭窗口后，新会话的 Get-History 不会自动恢复旧会话的引擎历史，即使 PSReadLine 文件仍保留部分输入。

对照：在脚本块中调用两个 cmdlet，比较 Get-History、4103、4104 和转录。记录各自可见的信息，不要求它们逐行一致。

验收：说明当前会话历史、持久输入历史与安全审计的三个区别。

## Task 8：AMSI 与日志的边界

AMSI（Antimalware Scan Interface，反恶意软件扫描接口）允许应用将适用内容交给注册的反恶意软件提供程序检查。Windows PowerShell 5.1 集成了 AMSI，但 AMSI 不是 4104 日志服务，也不是一个固定的事件 ID。

在教学环境中使用正常的 Write-Output 代码观察四个不同层次：进程创建、脚本内容、命令调用、宿主输入输出。AMSI 检查属于另一条安全路径；是否检查、检测和记录取决于引擎、提供程序及配置。没有检测事件不能证明未扫描，也不能证明脚本安全。

管理员可只读查看 Microsoft Defender 状态（仅当组件可用）：

```powershell
Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled
```

该命令不能证明某个脚本块已经经过 AMSI 检查。无需禁用防护或执行恶意样本。本实验不要求模拟完整反恶意软件引擎。

验收：分别说明 AMSI、脚本块日志、模块日志的职责，并指出哪些证据无法由 Defender 状态推断。

## Task 9：独立调查一次报表生成活动

教师预置三组无害活动：A 在交互 PowerShell 中执行 Get-Date 和 Write-Output；B 使用 powershell.exe -File 运行教学报表脚本；C 在仅保留部分审核配置的独立快照中执行同一脚本。每组使用唯一标记，记录起止时间，不向学员直接提供答案。

学员先查询 Security 中的 4688，再查询 Operational 中的 4103、4104，并在有授权时查看转录。可使用以下 CMD 查询：

```cmd
wevtutil qe Microsoft-Windows-PowerShell/Operational /q:"*[System[(EventID=4103 or EventID=4104)]]" /rd:true /c:30 /f:xml
```

`qe` 查询事件；`/q` 为 XPath；`/rd:true` 从较新记录开始；`/c:30` 限制数量；`/f:xml` 输出 XML。查询命令本身可能产生新的进程或 PowerShell 事件，应以实验时间和唯一标记排除调查者自己的活动。

关联时，4688 的 NewProcessId 通常为十六进制，而 PowerShell 事件的 System/Execution/ProcessID 通常为十进制。转换示例：`[Convert]::ToInt64('12c0',16)` 得到 4800。结合主机、进程生命周期、时间和可用的 Runspace ID；不能把 ScriptBlockId 当作 Logon ID，也不能把事件发布进程无条件视为任意代码的执行进程。

提交证据表：主机、时间、通道、RecordId、事件 ID、进程标识、脚本块标识、观察事实、推断及限制。分别回答：启动了什么程序？看到哪些脚本内容？哪些命令有调用证据？是否有可见输出？是否能证明报表生成成功？若需要确认文件结果，应另查文件及相关审核记录。

验收：至少为两组活动建立证据链；第三组若证据不足，明确写出缺失来源和无法确认的事实，不猜测内容。

## Task 10：恢复与结课

结束手工转录，关闭实验会话。管理员按 Task 2 记录恢复原有模块日志、脚本块日志、转录和进程审核策略；若原状态为未配置，恢复未配置而非一律禁用。刷新策略并在新会话验证。保留实验日志和证据文件，不清空 Security 或 Operational 通道。使用快照恢复时先按授权导出需要保留的证据。

总结：4688 观察进程启动，4103 观察适用模块的调用细节，4104 观察脚本块内容，转录观察宿主可见交互，历史记录辅助调查输入。任何单一来源都不是完整的执行证明。下一模块进入 Active Directory，将身份、认证和审核知识扩展到多台域成员及域控制器。

---

## 开发者附录（不向学员展示）

实现目标是可观察的教学行为，而不是伪造固定日志。复用统一进程、令牌、登录会话、策略及事件存储模型。PowerShell 5.1 和 PowerShell 7 的通道及策略不可混用。本课不要求实现完整 PowerShell 解析器、真实 AMSI 或原生 EVTX；未支持的能力明确标记，教学样本与运行时事件分离。

建议数据模型：HostProcessInstance、Runspace、Pipeline、ScriptBlock、ModuleInvocation、TranscriptSession、HistoryEntry、AuditPolicy。事件保留真实字段名称、Provider、Channel、Version、RecordId、时间、进程标识及来源。脚本块分段规则可采用明确标注的模拟阈值，不宣称等同 Windows 内部阈值。所有 GUI、命令及验收读取同一状态。

### 正反向验收条件

1. 同一宿主执行多个内置 cmdlet 时 PID 不变，不为每条命令生成 4688。
2. 外部程序创建独立进程，进程审核启用时生成相应 4688。
3. Operational 与经典日志分别枚举，通道启用状态可观察。
4. 模块日志策略只影响适用模块的记录，不影响命令授权。
5. 匹配模块调用产生包含教学参数的 4103。
6. 不匹配模块不因该策略产生对应 4103。
7. 启用脚本块日志后新脚本块产生 4104，保留原始文本。
8. 未执行分支可出现在脚本块文本，但不产生虚构的执行结果。
9. 脚本块 ID 与进程 ID、登录 ID 分别建模。
10. 分段记录编号及总数一致，乱序样本可重组。
11. 缺段、重复冲突或跨进程实例的样本不能标记为完整。
12. Start-Transcript 与 Stop-Transcript 控制记录边界。
13. NoClobber 在已有文件时拒绝覆盖。
14. 转录文件遵守文件系统权限，不赋予普通用户读取受保护证据的能力。
15. 当前会话历史与持久输入历史分离。
16. 未安装 PSReadLine 时返回明确不可用状态。
17. Get-WinEvent 与 wevtutil 查询同一事件存储，XML 字段一致。
18. 策略修改不补生成历史事件，旧记录仍可查询。
19. 调查任务基于实际证据字段验收，不以打开某个窗口作为完成条件。
20. 恢复策略后新会话遵守原配置，不删除历史日志。

本教案为设计稿，尚未进行 Windows 实机验证或 WinLab E2E 测试；组策略中文名称可能随语言包和版本略有差异。没有修改仓库代码。
