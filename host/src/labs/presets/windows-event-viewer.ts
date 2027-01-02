import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB31_CHEATSHEET_SECTIONS, LAB31_DOC_SECTIONS } from '../generated/lab31Doc';

/**
 * Lab 31：Windows 事件查看器 (docs/labs/WinLab-Lab31.md). Single
 * SERVER01; LabAdmin desktop, Alice via runas. Pre-seeded Application
 * history: WinLab-Inventory Id 100 (twice, one message misleadingly
 * mentions the Lab 31 marker), an Error Id 101, a Service Control
 * Manager 7036 in System, and a WinLab-L31 marker 3 hours old
 * (outside the Task 5/10 window). Logon auditing starts on so a real
 * 4624 exists for Task 7. Event Viewer, Get-WinEvent, wevtutil and
 * eventcreate share the one WS.evt store; checks read machine
 * lab.eventViewer (operation evidence + event records), never the
 * seeded history as student work. Adaptations: the .evtx export is
 * the simulator format (ElfFile), not native EVTX binary.
 */
const machineId = 'server-01';

function eventLab(mode: string, label: string): CheckRule {
  return { type: 'custom', capability: 'local-sam', handler: 'machine.eventViewerLab',
    parameters: { machineId, mode }, label };
}
const task = (id: string, title: string, body: string, code: string,
  mode: string, label: string) => ({
  id, title, targetMachine: machineId,
  docHtml: LAB31_DOC_SECTIONS[title],
  cheatsheetHtml: mode === 'investigate'
    ? LAB31_CHEATSHEET_SECTIONS['__lab__']
    : LAB31_CHEATSHEET_SECTIONS[title] ?? LAB31_CHEATSHEET_SECTIONS['__lab__'],
  body, code, check: eventLab(mode, label)
});

export const WINDOWS_EVENT_VIEWER_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-event-viewer',
  title: 'Lab 31：Windows 事件查看器',
  summary: '事件由提供程序写入通道：同一 ID 在不同提供程序下含义不同，RecordId 只在通道内标识记录。用事件查看器、Get-WinEvent、wevtutil 读同一事件存储，eventcreate 生成教学标记，区分无匹配与访问拒绝，自定义视图保存查询、导出是快照。',
  difficulty: 'intermediate',
  estimatedMinutes: 115,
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
    { machine: 'SERVER01', username: 'LabAdmin', password: 'Password123!', administrator: true, note: 'SERVER01 教学管理员（桌面账户）' },
    { machine: 'SERVER01', username: 'alice', password: 'WinLab2026!', note: '普通用户，Task 8 对照 Security 读取权限' }
  ],
  setup: {
    steps: [{ action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'SERVER01', adminPassword: 'Password123!', skipOobe: true } }]
  },
  tasks: [
    task('open-logs', 'Task 1：第一次打开事件查看器',
      '运行 eventvwr.msc，展开「Windows 日志」依次看应用程序/系统/安全，再展开「应用程序和服务日志 → Microsoft → Windows」找 PowerShell 通道。PowerShell 执行 Get-WinEvent -ListLog Application,System,Security 看 LogName/RecordCount/IsEnabled；在 System 中找到一条 Service Control Manager 事件（预置 7036）。不要清除日志。',
      'eventvwr.msc\nGet-WinEvent -ListLog Application,System,Security\nGet-WinEvent -FilterHashtable @{LogName=\'System\'; ProviderName=\'Service Control Manager\'} -MaxEvents 5',
      'open-logs', '三类日志可枚举，SCM 事件可定位'),
    task('dissect', 'Task 2：拆开一条事件',
      '事件查看器选中一条 System 事件，看「常规」与「详细信息 → XML 视图」。PowerShell 读最近一条 System 事件并 Format-List 字段、调用 ToXml()：ProviderName 标识提供程序，RecordId 标识通道内记录，两者不可互换。',
      '$e = Get-WinEvent -LogName System -MaxEvents 1\n$e | Format-List TimeCreated,ProviderName,Id,Version,RecordId,LogName,MachineName,LevelDisplayName,Message\n$e.ToXml()',
      'dissect', 'GUI 与 PowerShell 同一记录字段一致'),
    task('marker', 'Task 3：亲手生成一条可识别的事件',
      '提升 PowerShell 用 eventcreate 生成两条 WinLab-L31 / ID 100 标记（marker 与 second marker），回到事件查看器应用程序日志刷新并按来源+ID 筛选，再用 Get-WinEvent -FilterHashtable 查回。两条记录 Id 相同、RecordId 不同。eventcreate 不能写 Security。',
      'eventcreate /T INFORMATION /ID 100 /L APPLICATION /SO WinLab-L31 /D "WinLab Lab31 marker"\neventcreate /T INFORMATION /ID 100 /L APPLICATION /SO WinLab-L31 /D "WinLab Lab31 second marker"\nGet-WinEvent -FilterHashtable @{LogName=\'Application\'; ProviderName=\'WinLab-L31\'; Id=100} -MaxEvents 5',
      'marker', '同来源同 ID 两次生成、RecordId 不同'),
    task('provider-id', 'Task 4：事件 ID 必须结合提供程序理解',
      '只按 Id=100 查 Application：结果同时包含 WinLab-L31 与预置 WinLab-Inventory 两个来源；再加 ProviderName=\'WinLab-L31\' 收窄。GUI 中筛选错误级别（预置 Inventory 101）再筛选 WinLab-L31 来源。错误级别不等于安全审核失败。',
      'Get-WinEvent -FilterHashtable @{LogName=\'Application\'; Id=100} -MaxEvents 20 | Select-Object TimeCreated,ProviderName,Id,RecordId,Message\nGet-WinEvent -FilterHashtable @{LogName=\'Application\'; ProviderName=\'WinLab-L31\'; Id=100} -MaxEvents 20',
      'provider-id', '不同来源相同 ID 不被合并'),
    task('precise-query', 'Task 5：使用 Get-WinEvent 精确检索',
      '用 FilterHashtable 组合 LogName/ProviderName/Id/StartTime/EndTime 查最近两小时两条标记，再 -Oldest -MaxEvents 1 取最早一条。把窗口改到实验开始前（StartTime/EndTime 都在 4 小时前）应无匹配并报 NoMatchingEventsFound——与访问拒绝是两类结果。预置 3 小时前的历史标记不在两小时窗口内。',
      '$start = (Get-Date).AddHours(-2)\n$end = Get-Date\nGet-WinEvent -FilterHashtable @{LogName=\'Application\'; ProviderName=\'WinLab-L31\'; Id=100; StartTime=$start; EndTime=$end} -MaxEvents 20 | Select-Object TimeCreated,RecordId,ProviderName,Message\nGet-WinEvent -FilterHashtable @{LogName=\'Application\'; ProviderName=\'WinLab-L31\'; Id=100} -Oldest -MaxEvents 1',
      'precise-query', '时间/来源/ID 组合过滤与 Oldest 顺序'),
    task('wevtutil', 'Task 6：使用 wevtutil 调查日志',
      'CMD 中 wevtutil el 枚举通道、gl Application 看配置、qe 用 XPath 查 WinLab-L31/100（/rd:true /c:5），/f:text 与 /f:xml 各一次：text 输出不含 RecordId，xml 中的 EventRecordID 应与 Get-WinEvent 的 RecordId 一致。XPath 的 and/or 条件均可组合；不支持的表达式会明确报错，不会静默忽略。',
      'wevtutil el\nwevtutil gl Application\nwevtutil qe Application /q:"*[System[Provider[@Name=\'WinLab-L31\'] and EventID=100]]" /rd:true /c:5 /f:text\nwevtutil qe Application /q:"*[System[Provider[@Name=\'WinLab-L31\'] and EventID=100]]" /rd:true /c:5 /f:xml',
      'wevtutil', 'wevtutil 与 Get-WinEvent 同一记录'),
    task('eventdata', 'Task 7：读取结构化 EventData',
      '提升 PowerShell 读一条 Security 4624，ToXml 后按 Name 提取 EventData 字段（TargetUserName/TargetLogonId/LogonType 等），不要用数组下标猜字段。再用 -FilterXPath 按 EventData LogonType=2 查询。Subject 与 Target 不是同一主体。',
      '$e = Get-WinEvent -FilterHashtable @{LogName=\'Security\'; ProviderName=\'Microsoft-Windows-Security-Auditing\'; Id=4624} -MaxEvents 1\n[xml]$xml = $e.ToXml()\n$xml.Event.EventData.Data | ForEach-Object { [pscustomobject]@{Name=$_.GetAttribute(\'Name\'); Value=$_.InnerText} }\nGet-WinEvent -LogName Security -FilterXPath "*[System[EventID=4624] and EventData[Data[@Name=\'LogonType\']=\'2\']]" -MaxEvents 10',
      'eventdata', '命名字段与 XPath EventData 条件'),
    task('retention-access', 'Task 8：时间、保留策略与读取权限',
      '事件查看器右键「应用程序 → 属性」只观察路径/最大大小/满时处理，不修改。PowerShell 查 ListLog 的 LogFilePath/MaximumSizeInBytes/LogMode 并 Get-TimeZone。然后 runas 以 alice 打开 PowerShell：读 Application 成功，读 Security 应被拒绝（Get-WinEvent 与 wevtutil qe Security 各试一次）；无匹配、访问拒绝、成功读取是三种不同结果。不要给 Alice 管理员权限。',
      'Get-WinEvent -ListLog Application,Security | Format-List LogName,LogFilePath,MaximumSizeInBytes,LogMode,RecordCount,IsEnabled\nGet-TimeZone\nrunas /user:SERVER01\\alice powershell\n# alice 窗口:\nGet-WinEvent -LogName Application -MaxEvents 1\nGet-WinEvent -LogName Security -MaxEvents 1\nwevtutil qe Security /c:1 /f:text',
      'retention-access', '保留策略可观察，普通用户读 Security 被拒'),
    task('export-view', 'Task 9：导出日志与自定义视图',
      '事件查看器「创建自定义视图」：Application、来源 WinLab-L31、ID 100，命名 WinLab Lab31（保存的是查询不是副本）。提升 PowerShell 建 C:\\WinLab\\Evidence，wevtutil epl 导出匹配事件到 Lab31.evtx，Get-WinEvent -Path 独立读回，Get-FileHash 记录 SHA256。导出后再生成一条标记：实时日志/自定义视图能看到，导出文件不变。',
      'New-Item -ItemType Directory -Path C:\\WinLab\\Evidence -Force\nwevtutil epl Application C:\\WinLab\\Evidence\\Lab31.evtx \'/q:*[System[Provider[@Name="WinLab-L31"] and EventID=100]]\'\nGet-WinEvent -Path C:\\WinLab\\Evidence\\Lab31.evtx | Select-Object TimeCreated,ProviderName,Id,RecordId\nGet-FileHash C:\\WinLab\\Evidence\\Lab31.evtx -Algorithm SHA256',
      'export-view', '自定义视图随实时日志更新，导出是快照'),
    task('investigate', 'Task 10：独立调查',
      '定位 WinLab-L31 来源、ID 100、最近两小时内的全部记录：排除 WinLab-Inventory 的同 ID 事件（包括消息里提到 marker 的误导记录）和 3 小时前的历史标记。把结论写入 C:\\WinLab\\Evidence\\lab31-investigation.txt，至少包含每条入选记录的 RecordId、UTC 时间、查询命令，并写明证据不能证明的事项。导出匹配事件并记录 SHA256（Task 9 已导出则核对导出后新标记不在文件内）。不修改审核策略、不清除日志。',
      'Get-WinEvent -FilterHashtable @{LogName=\'Application\'; ProviderName=\'WinLab-L31\'; Id=100; StartTime=(Get-Date).AddHours(-2)} -MaxEvents 20 | Select-Object TimeCreated,ProviderName,Id,RecordId,Message\nGet-FileHash C:\\WinLab\\Evidence\\Lab31.evtx -Algorithm SHA256',
      'investigate', '排除异来源与窗口外记录，结论绑定 RecordId')
  ]
});
