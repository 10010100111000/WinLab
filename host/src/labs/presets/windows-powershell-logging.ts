import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB35_DOC_SECTIONS, LAB35_CHEATSHEET_SECTIONS } from '../generated/lab35Doc';

/**
 * Lab 35：PowerShell 日志与脚本执行审计 (docs/labs/WinLab-Lab35.md).
 * Single SERVER01, Windows PowerShell 5.1; LabAdmin configures
 * policy, Alice runs teaching commands. 4103 is gated by the module
 * list, 4104 by script-block logging (benign markers only; the 5.x
 * suspicious-block exception is taught, not simulated as a bypass),
 * transcription/history are host/session records. Adaptations: the
 * long script is the preset C:\WinLab\L35\long-report.ps1 split at a
 * labelled simulated threshold; Task 9 A/B/C activities are
 * teacher-preset by the guest fixture; conclusions/evidence go to
 * C:\WinLab\L35\evidence.txt (T5/T8/T9 lines). Checks read
 * machine.powershellLoggingLab over the lab.psLogging snapshot and
 * cross-validate events against invocations, script blocks and the
 * policy timeline.
 */
const machineId = 'server-01';
function psLoggingLab(mode: string, label: string): CheckRule {
  return { type: 'custom', capability: 'local-sam',
    handler: 'machine.powershellLoggingLab',
    parameters: { machineId, mode }, label };
}
const task = (id: string, title: string, body: string, code: string,
  mode: string, label: string, cheatsheetTitle?: string) => ({
  id, title, targetMachine: machineId,
  docHtml: LAB35_DOC_SECTIONS[title],
  cheatsheetHtml: LAB35_CHEATSHEET_SECTIONS[cheatsheetTitle || title]
    || LAB35_CHEATSHEET_SECTIONS['__lab__'],
  body, code, check: psLoggingLab(mode, label)
});

export const WINDOWS_POWERSHELL_LOGGING_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-powershell-logging',
  title: 'Lab 35：PowerShell 日志与脚本执行审计',
  summary: '4688 只记录 powershell.exe 启动，宿主内命令靠 PowerShell 自身记录：4103 按模块列表记录调用与参数绑定，4104 记录脚本块原文（可分段），转录记录宿主可见输入输出，历史只是输入辅助。任何单一来源都不是完整执行证明。',
  difficulty: 'advanced',
  estimatedMinutes: 135,
  capabilities: ['local-sam', 'filesystem'],
  topology: {
    segments: [{ id: 'seg-lan-01', name: 'Teaching LAN', cidr: '192.168.50.0/24', gateway: '192.168.50.1' }],
    machines: [{
      id: machineId, displayName: 'SERVER01', kind: 'windows-server',
      osProfileId: 'windows-server-2025', osProfileVersion: 'winlab-1',
      roleBadge: 'Server',
      nics: [{ name: 'Ethernet', segmentId: 'seg-lan-01', ip: '192.168.50.10', prefixLength: 24, dns: [] }],
      initialPower: 'running'
    }]
  },
  credentials: [
    { machine: 'SERVER01', username: 'LabAdmin', password: 'Password123!', administrator: true, note: '本地管理员，负责配置日志策略' },
    { machine: 'SERVER01', username: 'alice', password: 'WinLab2026!', note: '普通用户，负责执行教学命令' }
  ],
  setup: { steps: [{ action: 'machine.setIdentity', machineId,
    parameters: { computerName: 'SERVER01', adminPassword: 'Password123!', skipOobe: true } }] },
  tasks: [
    task('one-process-many-commands', 'Task 1：一个进程可以执行多少条命令？',
      'Alice 打开 Windows PowerShell，依次执行 $PID、$PSVersionTable.PSVersion、Get-Date、Get-Location、Get-ChildItem C:\\WinLab\\L35、$PID：前后 PID 相同，cmdlet 由引擎在宿主进程内调用，不各自产生 4688。再执行 whoami.exe，它是外部程序、创建新进程。4688 的 CommandLine 记录创建时参数，不包含之后输入的命令。',
      "$PID\n$PSVersionTable.PSVersion\nGet-Date\nGet-Location\nGet-ChildItem C:\\WinLab\\L35\n$PID\nwhoami.exe",
      'one-process-many-commands', '同一宿主 PID 多个 cmdlet，外部程序独立进程'),
    task('channels', 'Task 2：找到 PowerShell 的日志通道',
      '事件查看器中区分「Microsoft-Windows-PowerShell/Operational」与经典「Windows PowerShell」两个通道。Get-WinEvent -ListLog 枚举通道配置，wevtutil gl 查 Operational。IsEnabled 不代表所有审计功能已开启，RecordCount 是当前保留数。管理员 reg query 记录 ModuleLogging 与 ScriptBlockLogging 策略键原始状态（键不存在不等于日志必然不存在）。',
      "Get-WinEvent -ListLog '*PowerShell*' | Select-Object LogName, IsEnabled, RecordCount, MaximumSizeInBytes\nwevtutil gl Microsoft-Windows-PowerShell/Operational\nreg query \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging\"\nreg query \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging\"",
      'channels', 'Operational 与经典通道分离，策略原始状态已记录'),
    task('module-logging-4103', 'Task 3：模块日志记录（4103）',
      '管理员 gpedit.msc → 计算机配置 → 管理模板 → Windows 组件 → Windows PowerShell → 启用模块日志记录，模块列表添加 Microsoft.PowerShell.Utility，gpupdate /target:computer /force 后 Alice 开新会话：Get-Command Get-Date、Write-Output WinLab-L35-MODULE、Get-Date。管理员查询 Operational 4103，找 CommandInvocation/ParameterBinding 与标记。对照：模块列表改为仅 Microsoft.PowerShell.Management，gpupdate、新会话后 Write-Output WinLab-L35-MODULE2，比较新记录——Utility 命令不应再产生 4103。4103 不是终端录屏。',
      "# Alice 新会话:\nGet-Command Get-Date | Select-Object Name, ModuleName\nWrite-Output 'WinLab-L35-MODULE'\nGet-Date -Format 'yyyy-MM-dd'\n# 管理员:\nGet-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4103; StartTime=(Get-Date).AddMinutes(-10)} -MaxEvents 30 | Format-List TimeCreated, Id, Message\n# 对照轮 Alice:\nWrite-Output 'WinLab-L35-MODULE2'",
      'module-logging-4103', '4103 由模块列表门控，对照轮无新记录'),
    task('scriptblock-4104', 'Task 4：脚本块日志记录（4104）',
      '管理员启用「启用 PowerShell 脚本块日志记录」（暂不启用调用开始/停止），gpupdate 后 Alice 开新会话执行带 param 的脚本块（marker WinLab-L35-SCRIPT），再执行 if ($false) { Write-Output WinLab-UNREACHED }。查询 Operational 4104：ScriptBlockText 是引擎记录的脚本内容，交互输入 Path 为空；未执行分支可出现在文本中而终端无输出——发现代码不等于证明语句运行。5.x 对可疑脚本块即使未全面启用也可能记录，关闭策略不等于绝对没有 4104。',
      "& { param($Label) Write-Output $Label; Get-Date } 'WinLab-L35-SCRIPT'\nif ($false) { Write-Output 'WinLab-UNREACHED' }\n# 管理员:\nGet-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104; StartTime=(Get-Date).AddMinutes(-10)} -MaxEvents 50 | Format-List TimeCreated, Message",
      'scriptblock-4104', '4104 记录脚本原文，未执行分支与执行证据分离'),
    task('xml-reassembly', 'Task 5：读取 XML 并重组分段脚本',
      '运行预置长脚本 C:\\WinLab\\L35\\long-report.ps1（无害注释 + Write-Output，含 WinLab-L35-LONG；分段阈值是明确标注的模拟参数）。用教案的 Convert-WinLabEvent 读 ToXml() 命名字段，按同一主机/进程/ScriptBlockId 分组、MessageNumber 数值排序重组；缺段、重复或总数冲突时报告不完整，不得补写。把该 ScriptBlockId 与分段总数写入 C:\\WinLab\\L35\\evidence.txt 的 T5 行。不要把重组结果传给 Invoke-Expression。',
      "powershell.exe -File C:\\WinLab\\L35\\long-report.ps1\nGet-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104; StartTime=(Get-Date).AddMinutes(-15)} | ForEach-Object { Convert-WinLabEvent $_ } | Select-Object Computer, ProcessId, ScriptBlockId, Number, Total, RecordId",
      'xml-reassembly', '分段 4104 按编号完整重组，缺段拒绝'),
    task('transcription', 'Task 6：PowerShell 转录（Transcription）',
      'Alice Start-Transcript -Path C:\\WinLab\\L35\\Output\\Alice-transcript.txt -NoClobber，Write-Output WinLab-L35-TRANSCRIPT、Get-Date，Stop-Transcript 后 Get-Content 查看头部（时间/用户/计算机/宿主/进程）与可见输出。再对同一文件 Start-Transcript -NoClobber 应被拒绝。转录是宿主可见输入输出，与引擎事件不同层；用户可写的手工转录不是防篡改证据。管理员另查看组策略「启用 PowerShell 转录」的自动转录/输出目录/调用标头选项。',
      "$path = 'C:\\WinLab\\L35\\Output\\Alice-transcript.txt'\nStart-Transcript -Path $path -NoClobber\nWrite-Output 'WinLab-L35-TRANSCRIPT'\nGet-Date\nStop-Transcript\nGet-Content $path\nStart-Transcript -Path $path -NoClobber  # 预期失败",
      'transcription', '转录边界、NoClobber 与宿主层证据'),
    task('history', 'Task 7：命令历史不是安全审计日志',
      'Alice 在原会话 Get-History，Get-Module PSReadLine、Get-PSReadLineOption 看 HistorySavePath/HistorySaveStyle（模块不可用时明确记录）。关闭窗口开新会话再 Get-History：旧会话引擎历史不自动恢复，PSReadLine 文件可能仍保留输入。脚本内部命令不一定逐条进入交互历史，历史也不证明命令成功。',
      "Get-History | Select-Object Id, CommandLine\nGet-Module PSReadLine\nGet-PSReadLineOption | Select-Object HistorySavePath, HistorySaveStyle\n# 新会话中再次:\nGet-History",
      'history', '会话历史、持久输入历史与安全审计分离'),
    task('amsi-boundary', 'Task 8：AMSI 与日志的边界',
      'AMSI 是反恶意软件扫描接口，不是 4104 日志服务，也没有固定事件 ID。管理员只读 Get-MpComputerStatus（组件不可用则记录不可用），它不能证明某脚本块经过 AMSI 检查。把结论写入 C:\\WinLab\\L35\\evidence.txt 的 T8 行：AMSI 不是日志、Defender 状态不能证明已扫描。无需禁用防护或执行恶意样本。',
      "Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled",
      'amsi-boundary', 'AMSI/4104/4103 职责边界与不可推断项'),
    task('investigate-report', 'Task 9：独立调查一次报表生成活动',
      '教师已预置三组活动：A 交互 PowerShell 执行 Get-Date 与 Write-Output（标记 WinLab-L35-A）；B powershell.exe -File C:\\WinLab\\L35\\report.ps1；C 在仅保留部分审核配置时执行 report-c.ps1。先查 Security 4688，再查 Operational 4103/4104（wevtutil qe 亦可），有授权时看转录。4688 NewProcessId 是十六进制、PowerShell 事件 ProcessID 是十进制，结合主机/生命周期/时间关联。证据表写入 C:\\WinLab\\L35\\evidence.txt 的 T9 行：A 标记、B 的 report.ps1、C 的 report-c.ps1，并写明 C 无法确认的内容与缺失来源，不猜测。',
      "wevtutil qe Microsoft-Windows-PowerShell/Operational /q:\"*[System[(EventID=4103 or EventID=4104)]]\" /rd:true /c:30 /f:xml\nGet-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=(Get-Date).AddMinutes(-60)} -MaxEvents 50",
      'investigate-report', 'A/B 证据链完整，C 证据不足如实报告', '__lab__'),
    task('restore', 'Task 10：恢复与结课',
      '结束手工转录、关闭实验会话。管理员按 Task 2 记录恢复模块日志、脚本块日志、转录与进程审核策略原始状态（未配置恢复未配置，不是一律禁用），gpupdate /target:computer /force。Alice 开新会话 Write-Output WinLab-L35-RESTORED 验证恢复后不再产生对应 4104。保留实验日志与证据文件，不清空 Security 或 Operational。',
      "gpupdate /target:computer /force\n# Alice 新会话:\nWrite-Output 'WinLab-L35-RESTORED'",
      'restore', '策略恢复原状，新会话遵守恢复配置，日志保留')
  ]
});
