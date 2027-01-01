import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, fileOps, fsFileText, fsState, queryAudit, ranQuery
} from './labAudit';

export const SCHEDULED_TASK_LAB_CHECK = 'machine.scheduledTaskLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'observe', 'definition', 'run-daily', 'practice', 'identity',
    'instance', 'permissions', 'history', 'review'
  ])
});

interface Instance {
  id: string; started: string; ended: string | null; result: number | null;
  pid: number | null; state: string; action: string; arguments: string;
  principalSid: string | null; runLevel: string; integrityLevel: string | null;
  denyOnlySids: string[];
}
interface TaskView {
  name: string; path: string; state: string; author: string;
  principal: { userId: string; sid: string | null; logonType: string; runLevel: string };
  triggers: Array<{ type: string; at: string; enabled: boolean }>;
  actions: Array<{ execute: string; arguments: string; workingDirectory: string }>;
  settings: { enabled: boolean; allowDemandStart: boolean; multipleInstances: string };
  security: { owner: string; aces: Array<{ sid: string; type: string; rights: string[] }> };
  runtime: { instances: Instance[] };
  nextRunTime: string | null; lastRunTime: string | null; lastTaskResult: number;
}
interface AuditEntry {
  action: string; task: string | null; ok: boolean; code: string | null;
  detail: string | null; principalSid: string | null; principalName: string | null;
}
interface TasksSnapshot {
  tasks?: TaskView[];
  deletedTasks?: TaskView[];
  audit?: AuditEntry[];
  labadminSid?: string | null; aliceSid?: string | null; bobSid?: string | null;
  scheduleService?: string | null;
  historyEnabled?: boolean;
  events?: Array<{ id: number; time: string; message: string }>;
  files?: {
    dailyLog: string[]; practiceLog: string[]; identity: string;
    identityLimited?: string;
    maintenanceLog: string[]; inventoryLog: string[]; bobTest: boolean;
  };
  dirAcl?: Record<string, { owner: string; aces: Array<{ sid: string; type: string; rights: string }> } | null>;
}

const ADMINS = 'S-1-5-32-544';
const USERS = 'S-1-5-32-545';

/**
 * Lab 09 (scheduled tasks) checkpoints. Reads the real task definitions,
 * instances, access audit, output files and TaskScheduler events
 * published by js/model/scheduled-tasks.js as lab.tasks.
 */
export const checkScheduledTaskLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<TasksSnapshot>('lab.tasks');
  if (!machine || !snap) {
    item('WS01 计划任务状态可用', false,
      '先登录 WS01 并打开任务计划程序或终端。');
    return done();
  }
  const tasks = snap.tasks ?? [];
  const audit = snap.audit ?? [];
  const queries = queryAudit(world, machineId);
  const find = (name: string) => tasks.find(t => t.name === name && t.path === '\\WinLab\\');
  const daily = find('DailyReport');
  const maintenance = find('MaintenanceReport');
  // After Task 9 unregisters PracticeReport its definition/instances
  // remain as history, so Tasks 4-6/8 stay verifiable (idempotent).
  const practice = find('PracticeReport')
    ?? (snap.deletedTasks ?? []).find(t => t.name === 'PracticeReport' && t.path === '\\WinLab\\');
  const inventory = find('InventoryCheck');
  const originalAction = (t?: TaskView) =>
    !!t && /cmd\.exe$/i.test(t.actions[0]?.execute || '')
    && (t.actions[0]?.arguments || '').includes('practice.log')
    && t.actions[0]?.workingDirectory === 'C:\\WinLab-Tasks\\Daily';
  const bobSid = (snap.bobSid || '').toUpperCase();
  const labadminSid = (snap.labadminSid || '').toUpperCase();
  const audits = (action: string, name: string, ok: boolean, sid?: string) =>
    audit.map((a, i) => ({ a, i })).filter(({ a }) =>
      a.action === action && (a.task || '').endsWith('\\' + name) && a.ok === ok
      && (!sid || (a.principalSid || '').toUpperCase() === sid))
      .map(({ i }) => i);
  const okInstances = (t?: TaskView) =>
    (t?.runtime.instances ?? []).filter(i => i.state === 'Completed' && i.result === 0);

  switch (mode) {
    case 'observe': {
      item('确实查询了任务与 Schedule 服务（schtasks/Get-ScheduledTask + sc）',
        (ranQuery(queries, 'schtasks-query', 'DailyReport').length >= 1
          || ranQuery(queries, 'get-scheduledtask', 'DailyReport').length >= 1)
        && ranQuery(queries, 'sc-query', 'Schedule').length >= 1,
        'schtasks /query /tn "\\WinLab\\DailyReport" /fo LIST /v; sc.exe query Schedule');
      item('DailyReport 与 MaintenanceReport 存在于 \\WinLab\\', !!daily && !!maintenance);
      item('Schedule 服务正在运行', snap.scheduleService === 'Running');
      item('两个预置任务均为就绪且有下次运行时间',
        daily?.state === 'Ready' && maintenance?.state === 'Ready'
        && !!daily?.nextRunTime && !!maintenance?.nextRunTime);
      return done();
    }
    case 'definition': {
      item('未运行即读取定义（Get-ScheduledTask / schtasks /xml）',
        ranQuery(queries, 'get-scheduledtask', 'DailyReport').length >= 1
        || queries.some(a => a.action === 'schtasks-query'
          && (a.detail || '').includes('DailyReport') && (a.detail || '').includes('xml')),
        "Get-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'DailyReport'");
      const answers = fsFileText(fsState(world, machineId),
        'C:\\Users\\labadmin\\lab09-answers.txt');
      item('已记录预测：谁运行它、写什么文件、何时触发',
        containsAll(answerLine(answers, 'T2'),
          ['labadmin', 'report.log', daily?.triggers[0]?.at || '09:00']),
        '向 C:\\Users\\labadmin\\lab09-answers.txt 写 T2 行：主体、输出文件、触发时间。');
      item('DailyReport 主体为 labadmin、Interactive、Limited',
        daily?.principal.userId === 'WS01\\labadmin'
        && daily?.principal.logonType === 'Interactive'
        && daily?.principal.runLevel === 'Limited');
      item('DailyReport 操作为 cmd.exe 向 Daily 报告日志追加',
        daily?.actions[0]?.execute === 'C:\\Windows\\System32\\cmd.exe'
        && daily.actions[0].arguments.includes('C:\\WinLab-Tasks\\Daily\\report.log')
        && daily.actions[0].workingDirectory === 'C:\\WinLab-Tasks\\Daily');
      item('DailyReport 触发器为每天 09:00 且已启用',
        daily?.triggers[0]?.type === 'Daily' && daily.triggers[0].at === '09:00'
        && daily.triggers[0].enabled);
      return done();
    }
    case 'run-daily': {
      item('DailyReport 至少成功完成两次', okInstances(daily).length >= 2,
        '从任务计划程序运行一次，再用 schtasks /run 运行一次。');
      item('一次运行来自 GUI、一次来自 schtasks（来源已区分）',
        audit.some(a => a.action === 'run' && (a.task || '').endsWith('\\DailyReport')
          && a.ok && a.detail === 'gui')
        && audit.some(a => a.action === 'run' && (a.task || '').endsWith('\\DailyReport')
          && a.ok && a.detail === 'schtasks'),
        '在任务计划程序右键运行一次；schtasks /run 一次。');
      item('report.log 每次运行增加一行（追加，不是覆盖）',
        (snap.files?.dailyLog.length ?? 0) >= 2);
      item('LastTaskResult 为 0', daily?.lastTaskResult === 0);
      return done();
    }
    case 'practice': {
      item('PracticeReport 已（或在 Task 9 清理前曾）注册于 \\WinLab\\', !!practice);
      const definitions = audit
        .filter(a => (a.action === 'register' || a.action === 'update')
          && (a.task || '').endsWith('\\PracticeReport') && a.ok && a.detail)
        .map(a => { try { return JSON.parse(a.detail || '{}'); } catch { return {}; } });
      item('注册定义与课程一致（labadmin/Interactive/Limited、每天触发器、cmd 操作、工作目录）',
        definitions.some(d =>
          /labadmin$/i.test(d.principal?.userId || '')
          && d.principal?.logonType === 'Interactive'
          && d.principal?.runLevel === 'Limited'
          && (d.triggers || []).some((tr: { type?: string }) => tr.type === 'Daily')
          && /cmd\.exe$/i.test(d.actions?.[0]?.execute || '')
          && (d.actions?.[0]?.arguments || '').includes('practice.log')
          && d.actions?.[0]?.workingDirectory === 'C:\\WinLab-Tasks\\Daily'),
        '按说明准确创建 PracticeReport（主体、每天触发器、cmd.exe 操作、起始于）。');
      item('practice.log 由任务实例写入（不是手动 echo）',
        okInstances(practice).some(i => i.arguments.includes('practice.log'))
        && (snap.files?.practiceLog.length ?? 0) >= 1);
      const triggerOff = audit.some(a => a.action === 'update'
        && (a.task || '').endsWith('\\PracticeReport')
        && (a.detail || '').includes('"triggerEnabled":[false]'));
      const triggerOn = audit.some(a => a.action === 'update'
        && (a.task || '').endsWith('\\PracticeReport')
        && (a.detail || '').includes('"triggerEnabled":[true]'));
      item('触发器已禁用后重新启用（任务本身保持启用）',
        triggerOff && triggerOn && practice?.settings.enabled === true);
      const offAt = audit.findIndex(a => a.action === 'update'
        && (a.task || '').endsWith('\\PracticeReport')
        && (a.detail || '').includes('"triggerEnabled":[false]'));
      const onAt = audit.findIndex((a, i) => i > offAt && a.action === 'update'
        && (a.task || '').endsWith('\\PracticeReport')
        && (a.detail || '').includes('"triggerEnabled":[true]'));
      item('触发器禁用期间按需运行仍有效',
        offAt >= 0 && onAt > offAt && audit.slice(offAt + 1, onAt).some(a =>
          a.action === 'run' && (a.task || '').endsWith('\\PracticeReport') && a.ok && !a.code),
        '只禁用触发器，按需运行，然后重新启用触发器。');
      const disabledRun = audit.some(a => a.action === 'run'
        && (a.task || '').endsWith('\\PracticeReport') && !a.ok && a.code === 'Disabled');
      item('运行已禁用任务被拒绝，然后已重新启用',
        disabledRun && audits('disable', 'PracticeReport', true).length >= 1
        && audits('enable', 'PracticeReport', true).length >= 1);
      return done();
    }
    case 'identity': {
      const instances = practice?.runtime.instances ?? [];
      const limited = instances.find(i => i.runLevel === 'Limited'
        && i.arguments.includes('identity-limited.txt'));
      const highest = instances.find(i => i.runLevel === 'Highest'
        && i.arguments.includes('identity.txt'));
      item('Limited 运行：相同 labadmin SID、Medium 完整性、Administrators 仅拒绝',
        !!limited && (limited.principalSid || '').toUpperCase() === labadminSid
        && limited.integrityLevel === 'Medium'
        && limited.denyOnlySids.some(s => s.toUpperCase() === ADMINS));
      item('Highest 运行：相同 SID、High 完整性、Administrators 已启用',
        !!highest && (highest.principalSid || '').toUpperCase() === labadminSid
        && highest.integrityLevel === 'High'
        && !highest.denyOnlySids.some(s => s.toUpperCase() === ADMINS));
      item('identity-limited.txt 含 Limited（Medium）whoami 输出',
        (snap.files?.identityLimited || '').includes('S-1-16-8192')
        && (snap.files?.identityLimited || '').toUpperCase().includes(labadminSid),
        'Limited 运行先写 identity-limited.txt。');
      item('identity.txt 含提升（High）whoami 输出',
        (snap.files?.identity || '').includes('S-1-16-12288'));
      item('MaintenanceReport 主体为 SYSTEM（ServiceAccount），不是调用者',
        maintenance?.principal.sid === 'S-1-5-18'
        && maintenance?.principal.logonType === 'ServiceAccount');
      item('PracticeReport 已恢复 Limited 与其原操作',
        practice?.principal.runLevel === 'Limited' && originalAction(practice),
        '恢复原 cmd.exe practice.log 操作与 Limited。');
      return done();
    }
    case 'instance': {
      const instances = practice?.runtime.instances ?? [];
      const sleep = instances.filter(i => i.action.toLowerCase().endsWith('powershell.exe')
        && i.arguments.includes('Start-Sleep'));
      item('PowerShell sleep 实例作为真实进程运行', sleep.length >= 1
        && sleep.every(i => i.pid != null));
      item('第二次按需启动被忽略（IgnoreNew），无并行实例',
        audit.some(a => a.action === 'run' && (a.task || '').endsWith('\\PracticeReport')
          && a.code === 'IgnoreNew'));
      item('实例已结束且定义仍存在，回到就绪',
        sleep.some(i => i.state === 'Terminated') && !!practice
        && (practice.state === 'Ready' || !find('PracticeReport')));
      item('多实例策略为 IgnoreNew 且原操作已恢复',
        practice?.settings.multipleInstances === 'IgnoreNew' && originalAction(practice),
        '设置：如果任务已在运行 -> 不启动新实例；恢复原操作。');
      return done();
    }
    case 'permissions': {
      item('bob 确实成功查询了 MaintenanceReport（允许读取）',
        !!maintenance && maintenance.security.aces.some(a =>
          a.sid.toUpperCase() === USERS && a.rights.includes('Read') && !a.rights.includes('Run'))
        && queries.some(a => a.action === 'schtasks-query' && a.ok
          && (a.detail || '').includes('MaintenanceReport')
          && (a.principalSid || '').toUpperCase() === bobSid),
        '以 bob 身份：schtasks /query /tn "\\WinLab\\MaintenanceReport" /fo LIST /v');
      item('已通过 Schedule.Service COM GetSecurityDescriptor 读回任务 DACL',
        ranQuery(queries, 'task-getsecuritydescriptor', 'MaintenanceReport').length >= 1,
        '$r.GetSecurityDescriptor(4)');
      item('bob 运行 MaintenanceReport 被任务 DACL 拒绝',
        audits('run', 'MaintenanceReport', false, bobSid).length >= 1);
      const maintAcl = snap.dirAcl?.maintenance;
      item('bob 已用 icacls 查看目录 ACL',
        queries.some(a => a.action === 'icacls'
          && (a.detail || '').toLowerCase().includes('winlab-tasks\\maintenance')
          && (a.principalSid || '').toUpperCase() === bobSid),
        '以 bob 身份：icacls C:\\WinLab-Tasks\\Maintenance');
      item('bob 尝试创建 bob-test.txt 并被文件 ACL 拒绝',
        fileOps(world, machineId).some(a =>
          (a.action === 'write' || a.action === 'append') && !a.ok
          && (a.detail || '').toLowerCase().includes('bob-test.txt')
          && (a.principalSid || '').toUpperCase() === bobSid),
        '以 bob 身份：echo test > C:\\WinLab-Tasks\\Maintenance\\bob-test.txt（预期拒绝访问）。');
      item('Maintenance 目录：Users 只读，bob-test.txt 未创建',
        !!maintAcl && maintAcl.aces.some(a => a.sid.toUpperCase() === USERS && a.rights === 'RX')
        && !maintAcl.aces.some(a => a.sid.toUpperCase() === bobSid && a.rights !== 'RX')
        && snap.files?.bobTest === false);
      return done();
    }
    case 'history': {
      const events = (snap.events ?? [])
        .filter(e => e.message.includes('\\WinLab\\PracticeReport'));
      const ids = new Set(events.map(e => e.id));
      item('操作日志已启用；PracticeReport 事件 100/200/201/102 存在',
        snap.historyEnabled === true && [100, 200, 201, 102].every(id => ids.has(id)));
      item('确实查询了 TaskScheduler 操作历史',
        queries.some(a => a.action === 'get-winevent'
          && (a.detail || '').includes('TaskScheduler')),
        "Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-TaskScheduler/Operational'; Id = 100,102,200,201 }");
      const instances = practice?.runtime.instances ?? [];
      const failed = instances.findIndex(i => i.action.includes('missing.exe')
        && i.result === 0x80070002);
      item('缺失程序以 0x80070002 失败（本任务事件 203）',
        failed >= 0 && events.some(e => e.id === 203));
      item('失败后原操作已恢复并再次成功',
        failed >= 0 && originalAction(practice)
        && instances.slice(failed + 1).some(i =>
          i.result === 0 && i.arguments.includes('practice.log')));
      return done();
    }
    case 'review': {
      const answers = fsFileText(fsState(world, machineId),
        'C:\\Users\\labadmin\\lab09-answers.txt');
      item('调查记录：触发器、SYSTEM 主体、登录类型、输出',
        containsAll(answerLine(answers, 'T9'),
          ['07:15', 'SYSTEM', 'ServiceAccount', 'inventory.log']),
        '运行它之前向 C:\\Users\\labadmin\\lab09-answers.txt 写 T9 行。');
      item('运行 InventoryCheck 前已读取其定义',
        ranQuery(queries, 'get-scheduledtask', 'InventoryCheck').length >= 1
        || ranQuery(queries, 'schtasks-query', 'InventoryCheck').length >= 1);
      item('InventoryCheck 为每天 07:15 的 SYSTEM 任务',
        inventory?.principal.sid === 'S-1-5-18'
        && inventory?.triggers[0]?.at === '07:15');
      item('InventoryCheck 成功运行并写入 inventory.log',
        okInstances(inventory).length >= 1 && (snap.files?.inventoryLog.length ?? 0) >= 1);
      item('PracticeReport 已注销；其日志文件仍在',
        !find('PracticeReport') && audits('delete', 'PracticeReport', true).length >= 1
        && (snap.files?.practiceLog.length ?? 0) >= 1);
      item('预置任务完好', !!daily && !!maintenance && !!inventory);
      return done();
    }
  }
};
