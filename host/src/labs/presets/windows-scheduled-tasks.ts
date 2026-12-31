import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB09_DOC_SECTIONS } from '../generated/lab09Doc';

/**
 * Lab 09：Windows 计划任务 (docs/labs/WinLab-Lab09.md, adapted to the
 * single WS01 workstation: labadmin is the admin principal, bob the
 * standard user). One task-definition state behind taskschd.msc,
 * schtasks, ScheduledTasks cmdlets and Schedule.Service COM; task
 * DACL separate from file ACL; instances run real processes with the
 * principal token. Checks read machine.scheduledTaskLab.
 */
const machineId = 'ws-01';

function taskLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: 'machine.scheduledTaskLab',
    parameters: { machineId, mode },
    label
  };
}

export const WINDOWS_SCHEDULED_TASKS_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-scheduled-tasks',
  title: 'Lab 09：Windows 计划任务',
  summary: '计划任务是保存的定义：主体（账户/登录类型/运行级别）、触发器、操作、设置和任务对象 DACL。Schedule 服务负责调度；手动运行只是提交请求，结果看 LastTaskResult、历史事件和实际文件。禁用触发器不等于禁用任务；Highest 不让普通用户变管理员；任务 DACL 与文件 ACL 是两个独立检查。教案中的「练习/思考」为自查、不计分，验收以各 task 的真实落点为准。',
  difficulty: 'beginner',
  estimatedMinutes: 105,
  capabilities: ['local-sam', 'filesystem'],
  topology: {
    segments: [{ id: 'seg-lan-01', name: 'Default LAN', cidr: '192.168.10.0/24', gateway: '192.168.10.1' }],
    machines: [{
      id: machineId, displayName: 'WS01', kind: 'windows-workstation',
      osProfileId: 'windows-11-workstation', osProfileVersion: 'winlab-1', roleBadge: 'Workstation',
      nics: [{ name: 'Ethernet', segmentId: 'seg-lan-01', ip: '192.168.10.10', prefixLength: 24, dns: [] }],
      initialPower: 'running'
    }]
  },
  credentials: [
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: '预置本地管理员（DailyReport/PracticeReport 主体）' },
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: '预置普通本地用户' },
    { machine: 'WS01', username: 'bob', password: 'WinLab2026!', note: '预置标准用户（Task 7 权限验证）' }
  ],
  setup: {
    steps: [{
      action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true }
    }]
  },
  tasks: [
    {
      id: 'observe', title: 'Task 1：找到计划任务', targetMachine: machineId,
      docHtml: LAB09_DOC_SECTIONS['Task 1：找到计划任务'],
      body: 'Win+R 输入 taskschd.msc 打开任务计划程序，左侧选择 WinLab 文件夹，中间列表看 DailyReport 与 MaintenanceReport 的状态、触发器、下次/上次运行时间和结果；下方页签看常规/触发器/操作/条件/设置/历史记录。任务名不是程序名，真正执行的程序在“操作”里。再用 schtasks 查询并确认 Schedule 服务在运行：服务运行不表示每个任务都在运行。',
      code: 'schtasks /query /tn "\\WinLab\\DailyReport" /fo LIST /v\nsc.exe query Schedule',
      check: taskLab('observe', '两个预置任务存在且 Ready，Schedule 服务 Running')
    },
    {
      id: 'definition', title: 'Task 2：阅读任务定义', targetMachine: machineId,
      docHtml: LAB09_DOC_SECTIONS['Task 2：阅读任务定义'],
      body: '不运行任务，先读定义：Principal 的 UserId/LogonType/RunLevel，Actions 的 Execute/Arguments/WorkingDirectory，Triggers 的每天 09:00。>> 是 CMD 的追加重定向，不是任务计划程序解释的。再看 XML 的 Principals/Triggers/Actions/Settings；RegistrationInfo 的 Author 不是运行身份。把预测（由谁运行、写哪个文件、何时触发）写入 C:\\Users\\labadmin\\lab09-answers.txt 的 T2 行。',
      code: "$t = Get-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'DailyReport'\n$t | Select-Object TaskName, TaskPath, State\n$t.Principal | Format-List UserId, LogonType, RunLevel\n$t.Actions | Format-List Execute, Arguments, WorkingDirectory\n$t.Triggers | Format-List *\nschtasks /query /tn \"\\WinLab\\DailyReport\" /xml\necho T2 <主体> <输出文件> <触发时间> >> C:\\Users\\labadmin\\lab09-answers.txt",
      check: taskLab('definition', 'DailyReport 主体 labadmin/Interactive/Limited，操作与触发器与定义一致')
    },
    {
      id: 'run-daily', title: 'Task 3：手动运行与执行结果', targetMachine: machineId,
      docHtml: LAB09_DOC_SECTIONS['Task 3：手动运行与执行结果'],
      body: '确认 labadmin 已登录。在任务计划程序右键 DailyReport→运行，再用 schtasks /run 运行第二次。运行请求成功只表示已提交；查 Get-ScheduledTaskInfo 的 LastTaskResult 应为 0，report.log 应追加两行而不是覆盖。结果代码和文件内容是两种证据。',
      code: 'schtasks /run /tn "\\WinLab\\DailyReport"\nGet-ScheduledTaskInfo -TaskPath \'\\WinLab\\\' -TaskName \'DailyReport\' | Format-List LastRunTime, LastTaskResult, NextRunTime, NumberOfMissedRuns\nGet-Content C:\\WinLab-Tasks\\Daily\\report.log',
      check: taskLab('run-daily', 'DailyReport 成功运行至少两次，report.log 追加，LastTaskResult=0')
    },
    {
      id: 'practice', title: 'Task 4：创建自己的任务，区分触发器与操作', targetMachine: machineId,
      docHtml: LAB09_DOC_SECTIONS['Task 4：创建自己的任务，区分触发器与操作'],
      body: '在 WinLab 文件夹右侧“创建任务”建 PracticeReport：主体 labadmin、只在用户登录时运行、不勾最高权限；每天触发器；操作 cmd.exe 参数 /d /c "echo practice >> C:\\WinLab-Tasks\\Daily\\practice.log"，起始于 C:\\WinLab-Tasks\\Daily。保存后手动运行看 practice.log。然后禁用触发器（任务保持启用）验证按需运行仍可，恢复触发器；再禁用整个任务验证运行被拒绝，最后重新启用。PowerShell 等价创建方式见教案，已用界面创建不要重复注册。',
      code: "Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'\nGet-Content C:\\WinLab-Tasks\\Daily\\practice.log\n# GUI 属性中取消勾选 Trigger enabled 保存后，按需运行仍应成功:\nStart-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'\n# GUI 恢复勾选触发器保存后，再禁用整个任务验证拒绝:\nDisable-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'\nStart-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'\nEnable-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'",
      check: taskLab('practice', 'PracticeReport 已创建并运行，触发器禁用/恢复、任务禁用拒绝运行/重新启用均有记录')
    },
    {
      id: 'identity', title: 'Task 5：运行主体、登录类型与运行级别', targetMachine: machineId,
      docHtml: LAB09_DOC_SECTIONS['Task 5：运行主体、登录类型与运行级别'],
      body: '先查询两个预置任务的 Principal 对照。把 PracticeReport 操作参数临时改为 /d /c "whoami /all > C:\\WinLab-Tasks\\Daily\\identity-limited.txt"，Limited 运行看 identity-limited.txt；再改参数输出到 identity.txt 并勾“使用最高权限运行”（RunLevel Highest）保存运行再看 identity.txt：用户 SID 相同，Administrators 组属性与完整性级别不同。Highest 不让普通用户变管理员。最后恢复原始操作和 Limited。',
      code: "Get-ScheduledTask -TaskPath '\\WinLab\\' | ForEach-Object { [pscustomobject]@{ Task = $_.TaskName; User = $_.Principal.UserId; LogonType = $_.Principal.LogonType; RunLevel = $_.Principal.RunLevel } }\nGet-Content C:\\WinLab-Tasks\\Daily\\identity-limited.txt\nGet-Content C:\\WinLab-Tasks\\Daily\\identity.txt",
      check: taskLab('identity', 'Limited/Highest 同 SID、Medium deny-only 与 High 启用对照，Maintenance 主体为 SYSTEM，Practice 已恢复 Limited')
    },
    {
      id: 'instance', title: 'Task 6：任务状态、实例和进程', targetMachine: machineId,
      docHtml: LAB09_DOC_SECTIONS['Task 6：任务状态、实例和进程'],
      body: '把 PracticeReport 操作临时改为 powershell.exe 参数 -NoProfile -NonInteractive -Command "Start-Sleep -Seconds 30"，属性表单里“If the task is already running”选 Do not start a new instance（IgnoreNew）。运行后立即查 State=Running 和 Win32_Process 中带 Start-Sleep 的命令行；再请求运行一次，应仍只有一个实例。用 Stop-ScheduledTask 结束实例，定义仍在。最后恢复原始操作。',
      code: "Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'\nGet-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport' | Select-Object TaskName, State\nGet-CimInstance Win32_Process -Filter \"Name = 'powershell.exe'\" | Select-Object ProcessId, ParentProcessId, SessionId, CommandLine\nStop-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'",
      check: taskLab('instance', 'sleep 实例真实进程、IgnoreNew 不产生第二个、结束实例不删定义')
    },
    {
      id: 'permissions', title: 'Task 7：任务权限与文件权限', targetMachine: machineId,
      docHtml: LAB09_DOC_SECTIONS['Task 7：任务权限与文件权限'],
      body: '切换到 bob（runas /user:WS01\\bob cmd）：查询 MaintenanceReport 成功，运行应被拒绝；icacls 看 Maintenance 目录 bob 只有读取，尝试创建 bob-test.txt 应失败。任务 DACL、运行主体令牌、文件 ACL 是三个独立问题。切回 labadmin 用 Schedule.Service COM 只读 GetSecurityDescriptor(4) 看任务 DACL 的 SDDL。',
      code: '# bob 窗口:\nschtasks /query /tn "\\WinLab\\MaintenanceReport" /fo LIST /v\nschtasks /run /tn "\\WinLab\\MaintenanceReport"\nicacls C:\\WinLab-Tasks\\Maintenance\necho test > C:\\WinLab-Tasks\\Maintenance\\bob-test.txt\n# labadmin PowerShell:\n$s = New-Object -ComObject \'Schedule.Service\'\n$s.Connect()\n$r = $s.GetFolder(\'\\WinLab\').GetTask(\'MaintenanceReport\')\n$r.GetSecurityDescriptor(4)',
      check: taskLab('permissions', 'bob 可查不可运行 MaintenanceReport，Maintenance 目录只读且 bob-test 未创建')
    },
    {
      id: 'history', title: 'Task 8：任务历史与故障调查', targetMachine: machineId,
      docHtml: LAB09_DOC_SECTIONS['Task 8：任务历史与故障调查'],
      body: '查 TaskScheduler Operational 日志的 100/102/200/201 事件，用任务路径和实例标识关联同一次执行。把 PracticeReport 程序路径临时改为不存在的 C:\\WinLab-Tasks\\Daily\\missing.exe，运行后看 LastTaskResult（文件不存在为 0x80070002）和历史记录，没有新的业务输出。恢复正确路径再运行成功。区分没启动、启动失败、返回非零、返回零但输出不对。',
      code: "Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-TaskScheduler/Operational'; Id = 100,102,200,201; StartTime = (Get-Date).AddMinutes(-30) } | Select-Object TimeCreated, Id, Message\nGet-ScheduledTaskInfo -TaskPath '\\WinLab\\' -TaskName 'PracticeReport' | Format-List LastRunTime, LastTaskResult, NextRunTime",
      check: taskLab('history', '历史事件齐全，missing.exe 失败 0x80070002，恢复后成功')
    },
    {
      id: 'review', title: 'Task 9：独立调查', targetMachine: machineId,
      docHtml: LAB09_DOC_SECTIONS['Task 9：独立调查'],
      body: '独立调查预置 \\WinLab\\InventoryCheck：先静态读定义（触发时间、主体、登录方式、运行级别、执行文件/参数/工作目录、状态和最近结果、普通用户权限），确认操作只涉及教学目录，把触发时间/主体/登录方式/输出文件写入 C:\\Users\\labadmin\\lab09-answers.txt 的 T9 行，再在提升的 PowerShell 中以管理员运行（SYSTEM 任务过滤令牌无权启动）并检查实际输出。最后删除自己创建的 PracticeReport 并确认查询失败；删除定义不会删除它生成的日志，不要删预置任务。',
      code: "Get-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'InventoryCheck' | Format-List *\necho T9 <触发时间> <主体> <登录方式> <输出文件> >> C:\\Users\\labadmin\\lab09-answers.txt\nStart-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'InventoryCheck'\nUnregister-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport' -Confirm",
      check: taskLab('review', 'InventoryCheck 调查并运行成功，PracticeReport 已删除且日志保留，预置任务完好')
    }
  ]
});
