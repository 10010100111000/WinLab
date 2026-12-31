import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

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
  audit?: AuditEntry[];
  labadminSid?: string | null; aliceSid?: string | null; bobSid?: string | null;
  scheduleService?: string | null;
  historyEnabled?: boolean;
  events?: Array<{ id: number; time: string; message: string }>;
  files?: {
    dailyLog: string[]; practiceLog: string[]; identity: string;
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
  const find = (name: string) => tasks.find(t => t.name === name && t.path === '\\WinLab\\');
  const daily = find('DailyReport');
  const maintenance = find('MaintenanceReport');
  const practice = find('PracticeReport');
  const inventory = find('InventoryCheck');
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
      item('DailyReport and MaintenanceReport exist in \\WinLab\\', !!daily && !!maintenance);
      item('Schedule service is Running', snap.scheduleService === 'Running');
      item('Both preset tasks are Ready with a next run time',
        daily?.state === 'Ready' && maintenance?.state === 'Ready'
        && !!daily?.nextRunTime && !!maintenance?.nextRunTime);
      return done();
    }
    case 'definition': {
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
      item('report.log gained a line per run (append, not overwrite)',
        (snap.files?.dailyLog.length ?? 0) >= 2);
      item('LastTaskResult is 0', daily?.lastTaskResult === 0);
      return done();
    }
    case 'practice': {
      item('PracticeReport is registered in \\WinLab\\', !!practice);
      item('practice.log was written by a manual run', (snap.files?.practiceLog.length ?? 0) >= 1);
      const triggerOff = audit.some(a => a.action === 'update'
        && (a.task || '').endsWith('\\PracticeReport')
        && (a.detail || '').includes('"triggerEnabled":[false]'));
      const triggerOn = audit.some(a => a.action === 'update'
        && (a.task || '').endsWith('\\PracticeReport')
        && (a.detail || '').includes('"triggerEnabled":[true]'));
      item('Trigger was disabled and re-enabled (task itself stayed enabled)',
        triggerOff && triggerOn && practice?.settings.enabled === true);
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
        && i.arguments.includes('identity.txt'));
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
      item('identity.txt holds the elevated whoami output',
        (snap.files?.identity || '').includes('S-1-16-12288'));
      item('MaintenanceReport principal is SYSTEM (ServiceAccount), not the caller',
        maintenance?.principal.sid === 'S-1-5-18'
        && maintenance?.principal.logonType === 'ServiceAccount');
      item('PracticeReport restored to Limited after the experiment',
        practice?.principal.runLevel === 'Limited');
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
        sleep.some(i => i.state === 'Terminated') && !!practice && practice.state === 'Ready');
      return done();
    }
    case 'permissions': {
      item('Bob could query MaintenanceReport',
        !!maintenance && maintenance.security.aces.some(a =>
          a.sid.toUpperCase() === USERS && a.rights.includes('Read') && !a.rights.includes('Run')));
      item('Bob running MaintenanceReport was denied by the task DACL',
        audits('run', 'MaintenanceReport', false, bobSid).length >= 1);
      const maintAcl = snap.dirAcl?.maintenance;
      item('Maintenance directory: Users read-only, bob-test.txt was not created',
        !!maintAcl && maintAcl.aces.some(a => a.sid.toUpperCase() === USERS && a.rights === 'RX')
        && !maintAcl.aces.some(a => a.sid.toUpperCase() === bobSid && a.rights !== 'RX')
        && snap.files?.bobTest === false);
      return done();
    }
    case 'history': {
      const events = snap.events ?? [];
      const ids = new Set(events.map(e => e.id));
      item('Operational log is enabled with 100/200/201/102 run events',
        snap.historyEnabled === true && [100, 200, 201, 102].every(id => ids.has(id)));
      const instances = practice?.runtime.instances ?? [];
      const failed = instances.findIndex(i => i.action.includes('missing.exe')
        && i.result === 0x80070002);
      item('Missing program failed with 0x80070002 and produced no success',
        failed >= 0 && events.some(e => e.id === 203));
      item('After restoring the program the task succeeded again',
        failed >= 0 && instances.slice(failed + 1).some(i => i.result === 0));
      return done();
    }
    case 'review': {
      item('InventoryCheck is a daily 07:15 SYSTEM task',
        inventory?.principal.sid === 'S-1-5-18'
        && inventory?.triggers[0]?.at === '07:15');
      item('InventoryCheck ran successfully and wrote inventory.log',
        okInstances(inventory).length >= 1 && (snap.files?.inventoryLog.length ?? 0) >= 1);
      item('PracticeReport was unregistered; its log file remains',
        !practice && audits('delete', 'PracticeReport', true).length >= 1
        && (snap.files?.practiceLog.length ?? 0) >= 1);
      item('Preset tasks are intact', !!daily && !!maintenance && !!inventory);
      return done();
    }
  }
};
