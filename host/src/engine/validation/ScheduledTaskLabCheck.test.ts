import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_SCHEDULED_TASKS_LAB } from '../../labs/presets/windows-scheduled-tasks';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

const MACHINE_SID = 'S-1-5-21-111-222-333';
const LABADMIN = `${MACHINE_SID}-1002`;
const BOB = `${MACHINE_SID}-1004`;
const ADMINS = 'S-1-5-32-544';
const USERS = 'S-1-5-32-545';

function task(name: string, extra: Record<string, unknown> = {}) {
  return {
    name, path: '\\WinLab\\', state: 'Ready', author: 'WS01\\labadmin',
    principal: { userId: 'WS01\\labadmin', sid: LABADMIN, logonType: 'Interactive', runLevel: 'Limited' },
    triggers: [{ type: 'Daily', at: '09:00', enabled: true }],
    actions: [{ execute: 'C:\\Windows\\System32\\cmd.exe',
      arguments: '/d /c "echo %DATE% %TIME% >> C:\\WinLab-Tasks\\Daily\\report.log"',
      workingDirectory: 'C:\\WinLab-Tasks\\Daily' }],
    settings: { enabled: true, allowDemandStart: true, multipleInstances: 'IgnoreNew' },
    security: { owner: ADMINS, aces: [
      { sid: ADMINS, type: 'allow', rights: ['Read', 'Run', 'Write', 'Delete'] },
      { sid: USERS, type: 'allow', rights: ['Read'] }
    ] },
    runtime: { instances: [] },
    nextRunTime: '2027-01-01T09:00:00.000Z', lastRunTime: null, lastTaskResult: 267011,
    ...extra
  };
}
const instance = (extra: Record<string, unknown> = {}) => ({
  id: '{1}', started: '2026-12-31T01:00:00.000Z', ended: '2026-12-31T01:00:01.000Z',
  result: 0, pid: 2000, state: 'Completed', action: 'C:\\Windows\\System32\\cmd.exe',
  arguments: '', principalSid: LABADMIN, runLevel: 'Limited',
  integrityLevel: 'Medium', denyOnlySids: [ADMINS], ...extra
});

const query = (action: string, detail: string, sid = LABADMIN) => ({
  action, detail, ok: true, principalName: 'labadmin', principalSid: sid, elevated: false
});
function setup(snapshot: Record<string, unknown>, queries: unknown[] = [],
  answers: string | null = null, ops: unknown[] = []) {
  const lab = buildLabRecordFromSpec(WINDOWS_SCHEDULED_TASKS_LAB);
  const world = new LabWorld({ id: 'scheduled-task-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.tasks', snapshot);
  machine.setVolatile('lab.query', { audit: queries });
  machine.setVolatile('lab.fileOps', { audit: ops });
  if (answers != null) {
    machine.setExtensionState('os.fs', { drives: { C: { type: 'dir', name: '', children: {
      users: { type: 'dir', name: 'Users', children: {
        labadmin: { type: 'dir', name: 'labadmin', children: {
          'lab09-answers.txt': { type: 'file', name: 'lab09-answers.txt', content: answers }
        } }
      } }
    } } } });
  }
  return { lab, world };
}

async function checkMode(mode: string, snapshot: Record<string, unknown>,
  queries: unknown[] = [], answers: string | null = null, ops: unknown[] = []) {
  const { lab, world } = setup(snapshot, queries, answers, ops);
  const t = WINDOWS_SCHEDULED_TASKS_LAB.tasks.find(x =>
    x.check.type === 'custom' && (x.check.parameters as { mode?: string }).mode === mode);
  if (!t) throw new Error('no task for mode ' + mode);
  return evaluateCheckRule(t.check, { lab, world, capabilities: ['local-sam'] });
}

const base = {
  labadminSid: LABADMIN, bobSid: BOB, scheduleService: 'Running', historyEnabled: true,
  audit: [], events: [],
  files: { dailyLog: [], practiceLog: [], identity: '', maintenanceLog: [], inventoryLog: [], bobTest: false },
  dirAcl: {}
};

describe('Lab 09 scheduled task checks', () => {
  it('observe/definition need query evidence and a recorded prediction', async () => {
    const snap = { ...base, tasks: [
      task('DailyReport'),
      task('MaintenanceReport', { principal: { userId: 'NT AUTHORITY\\SYSTEM', sid: 'S-1-5-18', logonType: 'ServiceAccount', runLevel: 'Highest' } })
    ] };
    // Preset state alone no longer passes.
    expect((await checkMode('observe', snap)).passed).toBe(false);
    expect((await checkMode('definition', snap)).passed).toBe(false);
    const queries = [
      query('schtasks-query', '\\WinLab\\DailyReport'),
      query('sc-query', 'Schedule'),
      query('get-scheduledtask', '\\WinLab\\DailyReport')
    ];
    expect((await checkMode('observe', snap, queries)).passed).toBe(true);
    expect((await checkMode('definition', snap, queries,
      'T2 labadmin report.log 09:00')).passed).toBe(true);
  });

  it('run-daily needs two successful instances and two log lines', async () => {
    const daily = task('DailyReport', {
      lastRunTime: '2026-12-31T01:00:00.000Z', lastTaskResult: 0,
      runtime: { instances: [instance(), instance({ id: '{2}' })] }
    });
    const runAudit = (detail: string) => ({
      action: 'run', task: '\\WinLab\\DailyReport', ok: true, code: null,
      detail, principalSid: LABADMIN, principalName: 'labadmin'
    });
    const snap = { ...base, tasks: [daily],
      audit: [runAudit('gui'), runAudit('schtasks')],
      files: { ...base.files, dailyLog: ['a', 'b'] } };
    expect((await checkMode('run-daily', snap)).passed).toBe(true);
    // Two runs from one source only do not satisfy GUI + schtasks.
    expect((await checkMode('run-daily',
      { ...snap, audit: [runAudit('schtasks'), runAudit('schtasks')] })).passed).toBe(false);
    const one = { ...snap, files: { ...base.files, dailyLog: ['a'] } };
    expect((await checkMode('run-daily', one)).passed).toBe(false);
  });

  it('permissions needs a bob denied run audit', async () => {
    const maintenance = task('MaintenanceReport', {
      principal: { userId: 'NT AUTHORITY\\SYSTEM', sid: 'S-1-5-18', logonType: 'ServiceAccount', runLevel: 'Highest' }
    });
    const snap = { ...base, tasks: [maintenance],
      audit: [{ action: 'run', task: '\\WinLab\\MaintenanceReport', ok: false, code: 'AccessDenied', detail: null, principalSid: BOB, principalName: 'bob' }],
      dirAcl: { maintenance: { owner: ADMINS, aces: [{ sid: USERS, type: 'allow', rights: 'RX' }] } } };
    const queries = [
      query('schtasks-query', '\\WinLab\\MaintenanceReport', BOB),
      query('icacls', 'C:\\WinLab-Tasks\\Maintenance', BOB),
      query('task-getsecuritydescriptor', '\\WinLab\\MaintenanceReport')
    ];
    const ops = [{ action: 'write', detail: 'C:\\WinLab-Tasks\\Maintenance\\bob-test.txt',
      ok: false, principalName: 'bob', principalSid: BOB }];
    expect((await checkMode('permissions', snap, queries, null, ops)).passed).toBe(true);
    expect((await checkMode('permissions', snap)).passed).toBe(false);
    expect((await checkMode('permissions', { ...snap, audit: [] }, queries, null, ops)).passed).toBe(false);
  });

  it('practice verifies the registered definition and trigger-off demand run', async () => {
    const definition = JSON.stringify({
      triggerEnabled: [true], enabled: true, runLevel: 'Limited',
      principal: { userId: 'WS01\\labadmin', sid: LABADMIN, logonType: 'Interactive', runLevel: 'Limited' },
      triggers: [{ type: 'Daily', at: '09:00', enabled: true }],
      actions: [{ execute: 'C:\\Windows\\System32\\cmd.exe',
        arguments: '/d /c "echo practice >> C:\\WinLab-Tasks\\Daily\\practice.log"',
        workingDirectory: 'C:\\WinLab-Tasks\\Daily' }],
      multipleInstances: 'IgnoreNew'
    });
    const upd = (enabled: boolean) => ({
      action: 'update', task: '\\WinLab\\PracticeReport', ok: true, code: null,
      detail: JSON.stringify({ triggerEnabled: [enabled] }),
      principalSid: LABADMIN, principalName: 'labadmin'
    });
    const practice = task('PracticeReport', {
      actions: [{ execute: 'C:\\Windows\\System32\\cmd.exe',
        arguments: '/d /c "echo practice >> C:\\WinLab-Tasks\\Daily\\practice.log"',
        workingDirectory: 'C:\\WinLab-Tasks\\Daily' }],
      runtime: { instances: [instance({
        arguments: '/d /c "echo practice >> C:\\WinLab-Tasks\\Daily\\practice.log"' })] }
    });
    const snap = { ...base, tasks: [practice],
      files: { ...base.files, practiceLog: ['practice'] },
      audit: [
        { action: 'register', task: '\\WinLab\\PracticeReport', ok: true, code: null,
          detail: definition, principalSid: LABADMIN, principalName: 'labadmin' },
        upd(false),
        { action: 'run', task: '\\WinLab\\PracticeReport', ok: true, code: null,
          detail: 'powershell', principalSid: LABADMIN, principalName: 'labadmin' },
        upd(true),
        { action: 'disable', task: '\\WinLab\\PracticeReport', ok: true, code: null,
          detail: null, principalSid: LABADMIN, principalName: 'labadmin' },
        { action: 'run', task: '\\WinLab\\PracticeReport', ok: false, code: 'Disabled',
          detail: null, principalSid: LABADMIN, principalName: 'labadmin' },
        { action: 'enable', task: '\\WinLab\\PracticeReport', ok: true, code: null,
          detail: null, principalSid: LABADMIN, principalName: 'labadmin' }
      ] };
    expect((await checkMode('practice', snap)).passed).toBe(true);
    // After Task 9 deletes it, the archived definition still verifies.
    const deleted = { ...snap, tasks: [], deletedTasks: [practice] };
    expect((await checkMode('practice', deleted)).passed).toBe(true);
    // A wrong definition (Highest / wrong directory) fails.
    const wrong = { ...snap, audit: snap.audit.map((a, i) => i === 0
      ? { ...a, detail: definition.replaceAll('Limited', 'Highest') } : a) };
    expect((await checkMode('practice', wrong)).passed).toBe(false);
  });

  it('identity matches the Limited identity-limited.txt run', async () => {
    const practice = task('PracticeReport', {
      actions: [{ execute: 'C:\\Windows\\System32\\cmd.exe',
        arguments: '/d /c "echo practice >> C:\\WinLab-Tasks\\Daily\\practice.log"',
        workingDirectory: 'C:\\WinLab-Tasks\\Daily' }],
      runtime: { instances: [
        instance({ arguments: '/d /c "whoami /all > C:\\WinLab-Tasks\\Daily\\identity-limited.txt"' }),
        instance({ id: '{2}', runLevel: 'Highest', integrityLevel: 'High',
          denyOnlySids: [],
          arguments: '/d /c "whoami /all > C:\\WinLab-Tasks\\Daily\\identity.txt"' })
      ] }
    });
    const maintenance = task('MaintenanceReport', {
      principal: { userId: 'NT AUTHORITY\\SYSTEM', sid: 'S-1-5-18', logonType: 'ServiceAccount', runLevel: 'Highest' }
    });
    const snap = { ...base, tasks: [practice, maintenance],
      files: { ...base.files,
        identityLimited: `${LABADMIN} S-1-16-8192`,
        identity: 'S-1-16-12288' } };
    expect((await checkMode('identity', snap)).passed).toBe(true);
  });

  it('fails cleanly before the desktop publishes tasks', async () => {
    const { lab, world } = setup({});
    const result = await evaluateCheckRule(WINDOWS_SCHEDULED_TASKS_LAB.tasks[0].check,
      { lab, world, capabilities: ['local-sam'] });
    expect(result.passed).toBe(false);
  });
});
