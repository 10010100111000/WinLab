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
    item('WS01 scheduled task state is available', false,
      'Log on to WS01 and open Task Scheduler or a terminal first.');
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
      item('Tasks and Schedule service actually queried (schtasks/Get-ScheduledTask + sc)',
        (ranQuery(queries, 'schtasks-query', 'DailyReport').length >= 1
          || ranQuery(queries, 'get-scheduledtask', 'DailyReport').length >= 1)
        && ranQuery(queries, 'sc-query', 'Schedule').length >= 1,
        'schtasks /query /tn "\\WinLab\\DailyReport" /fo LIST /v; sc.exe query Schedule');
      item('DailyReport and MaintenanceReport exist in \\WinLab\\', !!daily && !!maintenance);
      item('Schedule service is Running', snap.scheduleService === 'Running');
      item('Both preset tasks are Ready with a next run time',
        daily?.state === 'Ready' && maintenance?.state === 'Ready'
        && !!daily?.nextRunTime && !!maintenance?.nextRunTime);
      return done();
    }
    case 'definition': {
      item('Definition read without running (Get-ScheduledTask / schtasks /xml)',
        ranQuery(queries, 'get-scheduledtask', 'DailyReport').length >= 1
        || queries.some(a => a.action === 'schtasks-query'
          && (a.detail || '').includes('DailyReport') && (a.detail || '').includes('xml')),
        "Get-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'DailyReport'");
      const answers = fsFileText(fsState(world, machineId),
        'C:\\Users\\labadmin\\lab09-answers.txt');
      item('Prediction recorded: who runs it, what file it writes, when it triggers',
        containsAll(answerLine(answers, 'T2'),
          ['labadmin', 'report.log', daily?.triggers[0]?.at || '09:00']),
        'Write a T2 line to C:\\Users\\labadmin\\lab09-answers.txt: principal, output file, trigger time.');
      item('DailyReport principal is labadmin, Interactive, Limited',
        daily?.principal.userId === 'WS01\\labadmin'
        && daily?.principal.logonType === 'Interactive'
        && daily?.principal.runLevel === 'Limited');
      item('DailyReport action is cmd.exe appending to the Daily report log',
        daily?.actions[0]?.execute === 'C:\\Windows\\System32\\cmd.exe'
        && daily.actions[0].arguments.includes('C:\\WinLab-Tasks\\Daily\\report.log')
        && daily.actions[0].workingDirectory === 'C:\\WinLab-Tasks\\Daily');
      item('DailyReport trigger is daily 09:00 and enabled',
        daily?.triggers[0]?.type === 'Daily' && daily.triggers[0].at === '09:00'
        && daily.triggers[0].enabled);
      return done();
    }
    case 'run-daily': {
      item('DailyReport completed successfully at least twice', okInstances(daily).length >= 2,
        'Run it once from Task Scheduler and once with schtasks /run.');
      item('One run came from the GUI and one from schtasks (sources distinguished)',
        audit.some(a => a.action === 'run' && (a.task || '').endsWith('\\DailyReport')
          && a.ok && a.detail === 'gui')
        && audit.some(a => a.action === 'run' && (a.task || '').endsWith('\\DailyReport')
          && a.ok && a.detail === 'schtasks'),
        'Right-click Run in Task Scheduler once; schtasks /run once.');
      item('report.log gained a line per run (append, not overwrite)',
        (snap.files?.dailyLog.length ?? 0) >= 2);
      item('LastTaskResult is 0', daily?.lastTaskResult === 0);
      return done();
    }
    case 'practice': {
      item('PracticeReport is (or was, before Task 9 cleanup) registered in \\WinLab\\', !!practice);
      const definitions = audit
        .filter(a => (a.action === 'register' || a.action === 'update')
          && (a.task || '').endsWith('\\PracticeReport') && a.ok && a.detail)
        .map(a => { try { return JSON.parse(a.detail || '{}'); } catch { return {}; } });
      item('Registered definition matches the lesson (labadmin/Interactive/Limited, daily trigger, cmd action, working directory)',
        definitions.some(d =>
          /labadmin$/i.test(d.principal?.userId || '')
          && d.principal?.logonType === 'Interactive'
          && d.principal?.runLevel === 'Limited'
          && (d.triggers || []).some((tr: { type?: string }) => tr.type === 'Daily')
          && /cmd\.exe$/i.test(d.actions?.[0]?.execute || '')
          && (d.actions?.[0]?.arguments || '').includes('practice.log')
          && d.actions?.[0]?.workingDirectory === 'C:\\WinLab-Tasks\\Daily'),
        'Create PracticeReport exactly as described (principal, daily trigger, cmd.exe action, Start in).');
      item('practice.log was written by a task instance (not a manual echo)',
        okInstances(practice).some(i => i.arguments.includes('practice.log'))
        && (snap.files?.practiceLog.length ?? 0) >= 1);
      const triggerOff = audit.some(a => a.action === 'update'
        && (a.task || '').endsWith('\\PracticeReport')
        && (a.detail || '').includes('"triggerEnabled":[false]'));
      const triggerOn = audit.some(a => a.action === 'update'
        && (a.task || '').endsWith('\\PracticeReport')
        && (a.detail || '').includes('"triggerEnabled":[true]'));
      item('Trigger was disabled and re-enabled (task itself stayed enabled)',
        triggerOff && triggerOn && practice?.settings.enabled === true);
      const offAt = audit.findIndex(a => a.action === 'update'
        && (a.task || '').endsWith('\\PracticeReport')
        && (a.detail || '').includes('"triggerEnabled":[false]'));
      const onAt = audit.findIndex((a, i) => i > offAt && a.action === 'update'
        && (a.task || '').endsWith('\\PracticeReport')
        && (a.detail || '').includes('"triggerEnabled":[true]'));
      item('Demand run still worked while the trigger was disabled',
        offAt >= 0 && onAt > offAt && audit.slice(offAt + 1, onAt).some(a =>
          a.action === 'run' && (a.task || '').endsWith('\\PracticeReport') && a.ok && !a.code),
        'Disable only the trigger, run on demand, then re-enable the trigger.');
      const disabledRun = audit.some(a => a.action === 'run'
        && (a.task || '').endsWith('\\PracticeReport') && !a.ok && a.code === 'Disabled');
      item('Running the disabled task was refused, then it was re-enabled',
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
      item('Limited run: same labadmin SID, Medium integrity, Administrators deny-only',
        !!limited && (limited.principalSid || '').toUpperCase() === labadminSid
        && limited.integrityLevel === 'Medium'
        && limited.denyOnlySids.some(s => s.toUpperCase() === ADMINS));
      item('Highest run: same SID, High integrity, Administrators enabled',
        !!highest && (highest.principalSid || '').toUpperCase() === labadminSid
        && highest.integrityLevel === 'High'
        && !highest.denyOnlySids.some(s => s.toUpperCase() === ADMINS));
      item('identity-limited.txt holds the Limited (Medium) whoami output',
        (snap.files?.identityLimited || '').includes('S-1-16-8192')
        && (snap.files?.identityLimited || '').toUpperCase().includes(labadminSid),
        'Limited run writes identity-limited.txt first.');
      item('identity.txt holds the elevated (High) whoami output',
        (snap.files?.identity || '').includes('S-1-16-12288'));
      item('MaintenanceReport principal is SYSTEM (ServiceAccount), not the caller',
        maintenance?.principal.sid === 'S-1-5-18'
        && maintenance?.principal.logonType === 'ServiceAccount');
      item('PracticeReport restored to Limited and its original action',
        practice?.principal.runLevel === 'Limited' && originalAction(practice),
        'Restore the original cmd.exe practice.log action and Limited.');
      return done();
    }
    case 'instance': {
      const instances = practice?.runtime.instances ?? [];
      const sleep = instances.filter(i => i.action.toLowerCase().endsWith('powershell.exe')
        && i.arguments.includes('Start-Sleep'));
      item('A PowerShell sleep instance ran as a real process', sleep.length >= 1
        && sleep.every(i => i.pid != null));
      item('Second demand start was ignored (IgnoreNew), no parallel instance',
        audit.some(a => a.action === 'run' && (a.task || '').endsWith('\\PracticeReport')
          && a.code === 'IgnoreNew'));
      item('Instance was ended and the definition still exists, back to Ready',
        sleep.some(i => i.state === 'Terminated') && !!practice
        && (practice.state === 'Ready' || !find('PracticeReport')));
      item('Multiple-instances policy is IgnoreNew and original action restored',
        practice?.settings.multipleInstances === 'IgnoreNew' && originalAction(practice),
        'Settings: If the task is already running -> Do not start a new instance; restore the original action.');
      return done();
    }
    case 'permissions': {
      item('Bob actually queried MaintenanceReport successfully (Read allowed)',
        !!maintenance && maintenance.security.aces.some(a =>
          a.sid.toUpperCase() === USERS && a.rights.includes('Read') && !a.rights.includes('Run'))
        && queries.some(a => a.action === 'schtasks-query' && a.ok
          && (a.detail || '').includes('MaintenanceReport')
          && (a.principalSid || '').toUpperCase() === bobSid),
        'As bob: schtasks /query /tn "\\WinLab\\MaintenanceReport" /fo LIST /v');
      item('Task DACL read back through Schedule.Service COM GetSecurityDescriptor',
        ranQuery(queries, 'task-getsecuritydescriptor', 'MaintenanceReport').length >= 1,
        '$r.GetSecurityDescriptor(4)');
      item('Bob running MaintenanceReport was denied by the task DACL',
        audits('run', 'MaintenanceReport', false, bobSid).length >= 1);
      const maintAcl = snap.dirAcl?.maintenance;
      item('Bob inspected the directory ACL with icacls',
        queries.some(a => a.action === 'icacls'
          && (a.detail || '').toLowerCase().includes('winlab-tasks\\maintenance')
          && (a.principalSid || '').toUpperCase() === bobSid),
        'As bob: icacls C:\\WinLab-Tasks\\Maintenance');
      item('Bob tried to create bob-test.txt and was denied by the file ACL',
        fileOps(world, machineId).some(a =>
          (a.action === 'write' || a.action === 'append') && !a.ok
          && (a.detail || '').toLowerCase().includes('bob-test.txt')
          && (a.principalSid || '').toUpperCase() === bobSid),
        'As bob: echo test > C:\\WinLab-Tasks\\Maintenance\\bob-test.txt (expect Access is denied).');
      item('Maintenance directory: Users read-only, bob-test.txt was not created',
        !!maintAcl && maintAcl.aces.some(a => a.sid.toUpperCase() === USERS && a.rights === 'RX')
        && !maintAcl.aces.some(a => a.sid.toUpperCase() === bobSid && a.rights !== 'RX')
        && snap.files?.bobTest === false);
      return done();
    }
    case 'history': {
      const events = (snap.events ?? [])
        .filter(e => e.message.includes('\\WinLab\\PracticeReport'));
      const ids = new Set(events.map(e => e.id));
      item('Operational log enabled; PracticeReport events 100/200/201/102 present',
        snap.historyEnabled === true && [100, 200, 201, 102].every(id => ids.has(id)));
      item('TaskScheduler Operational history actually queried',
        queries.some(a => a.action === 'get-winevent'
          && (a.detail || '').includes('TaskScheduler')),
        "Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-TaskScheduler/Operational'; Id = 100,102,200,201 }");
      const instances = practice?.runtime.instances ?? [];
      const failed = instances.findIndex(i => i.action.includes('missing.exe')
        && i.result === 0x80070002);
      item('Missing program failed with 0x80070002 (203 for this task)',
        failed >= 0 && events.some(e => e.id === 203));
      item('Original action restored and succeeded again after the failure',
        failed >= 0 && originalAction(practice)
        && instances.slice(failed + 1).some(i =>
          i.result === 0 && i.arguments.includes('practice.log')));
      return done();
    }
    case 'review': {
      const answers = fsFileText(fsState(world, machineId),
        'C:\\Users\\labadmin\\lab09-answers.txt');
      item('Investigation record: trigger, SYSTEM principal, logon type, output',
        containsAll(answerLine(answers, 'T9'),
          ['07:15', 'SYSTEM', 'ServiceAccount', 'inventory.log']),
        'Write a T9 line to C:\\Users\\labadmin\\lab09-answers.txt before running it.');
      item('InventoryCheck definition read before running it',
        ranQuery(queries, 'get-scheduledtask', 'InventoryCheck').length >= 1
        || ranQuery(queries, 'schtasks-query', 'InventoryCheck').length >= 1);
      item('InventoryCheck is a daily 07:15 SYSTEM task',
        inventory?.principal.sid === 'S-1-5-18'
        && inventory?.triggers[0]?.at === '07:15');
      item('InventoryCheck ran successfully and wrote inventory.log',
        okInstances(inventory).length >= 1 && (snap.files?.inventoryLog.length ?? 0) >= 1);
      item('PracticeReport was unregistered; its log file remains',
        !find('PracticeReport') && audits('delete', 'PracticeReport', true).length >= 1
        && (snap.files?.practiceLog.length ?? 0) >= 1);
      item('Preset tasks are intact', !!daily && !!maintenance && !!inventory);
      return done();
    }
  }
};
