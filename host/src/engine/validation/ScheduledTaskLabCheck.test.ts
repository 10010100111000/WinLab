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

function setup(snapshot: Record<string, unknown>) {
  const lab = buildLabRecordFromSpec(WINDOWS_SCHEDULED_TASKS_LAB);
  const world = new LabWorld({ id: 'scheduled-task-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.tasks', snapshot);
  return { lab, world };
}

async function checkMode(mode: string, snapshot: Record<string, unknown>) {
  const { lab, world } = setup(snapshot);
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
  it('passes observe and definition for the preset tasks', async () => {
    const snap = { ...base, tasks: [
      task('DailyReport'),
      task('MaintenanceReport', { principal: { userId: 'NT AUTHORITY\\SYSTEM', sid: 'S-1-5-18', logonType: 'ServiceAccount', runLevel: 'Highest' } })
    ] };
    expect((await checkMode('observe', snap)).passed).toBe(true);
    expect((await checkMode('definition', snap)).passed).toBe(true);
  });

  it('run-daily needs two successful instances and two log lines', async () => {
    const daily = task('DailyReport', {
      lastRunTime: '2026-12-31T01:00:00.000Z', lastTaskResult: 0,
      runtime: { instances: [instance(), instance({ id: '{2}' })] }
    });
    const snap = { ...base, tasks: [daily],
      files: { ...base.files, dailyLog: ['a', 'b'] } };
    expect((await checkMode('run-daily', snap)).passed).toBe(true);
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
    expect((await checkMode('permissions', snap)).passed).toBe(true);
    expect((await checkMode('permissions', { ...snap, audit: [] })).passed).toBe(false);
  });

  it('fails cleanly before the desktop publishes tasks', async () => {
    const { lab, world } = setup({});
    const result = await evaluateCheckRule(WINDOWS_SCHEDULED_TASKS_LAB.tasks[0].check,
      { lab, world, capabilities: ['local-sam'] });
    expect(result.passed).toBe(false);
  });
});
