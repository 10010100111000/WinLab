import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_PROCESSES_LAB } from '../../labs/presets/windows-processes';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

const MACHINE_SID = 'S-1-5-21-111-222-333';
const LABADMIN = `${MACHINE_SID}-1002`;
const ALICE = `${MACHINE_SID}-1003`;
const BOB = `${MACHINE_SID}-1004`;
const ADMINS = 'S-1-5-32-544';

function proc(pid: number, title: string, sid: string, user: string, extra: Record<string, unknown> = {}) {
  return {
    pid, ppid: 1000, image: 'cmd.exe', path: 'C:\\Windows\\System32\\cmd.exe',
    cmdLine: `cmd.exe /d /k title ${title}`, title, user, session: 1,
    started: '2026-12-31T01:00:00.000Z', fixture: false,
    token: { principalSid: sid, principalName: user, tokenSids: [sid, 'S-1-5-32-545'],
      denyOnlySids: sid === LABADMIN ? [ADMINS] : [], integrityLevel: 'Medium', isElevated: false },
    ...extra
  };
}

function setup(snapshot: Record<string, unknown>) {
  const lab = buildLabRecordFromSpec(WINDOWS_PROCESSES_LAB);
  lab.runtimeState.machines['ws-01'].localSam = {
    machineSid: MACHINE_SID, nextRid: 1005,
    users: {
      labadmin: { id: 'u-1002', name: 'labadmin', sid: LABADMIN, enabled: true, passwordNeverExpires: true },
      alice: { id: 'u-1003', name: 'alice', sid: ALICE, enabled: true, passwordNeverExpires: true },
      bob: { id: 'u-1004', name: 'bob', sid: BOB, enabled: true, passwordNeverExpires: true }
    },
    groups: {}
  };
  const world = new LabWorld({ id: 'process-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.processes', snapshot);
  return { lab, world };
}

async function checkMode(mode: string, snapshot: Record<string, unknown>) {
  const { lab, world } = setup(snapshot);
  const task = WINDOWS_PROCESSES_LAB.tasks.find(t =>
    t.check.type === 'custom' && (t.check.parameters as { mode?: string }).mode === mode);
  if (!task) throw new Error('no task for mode ' + mode);
  return evaluateCheckRule(task.check, { lab, world, capabilities: ['local-sam'] });
}

const liveBase = [
  proc(2000, 'WinLab-B', LABADMIN, 'labadmin'),
  proc(2004, 'WinLab-Bob', BOB, 'bob'),
  proc(2008, 'Administrator: Command Prompt', LABADMIN, 'labadmin', {
    cmdLine: 'cmd.exe', title: null,
    token: { principalSid: LABADMIN, principalName: 'labadmin', tokenSids: [LABADMIN, ADMINS],
      denyOnlySids: [], integrityLevel: 'High', isElevated: true }
  }),
  proc(3000, 'WinLab-Review-1', ALICE, 'alice', { fixture: true }),
  proc(3004, 'WinLab-Review-2', ALICE, 'alice', { fixture: true }),
  proc(3008, 'WinLab-Review-3', BOB, 'bob', { fixture: true })
];

describe('Lab 05 process checks', () => {
  it('passes two instances with A exited and B alive', async () => {
    const result = await checkMode('two-cmd-instances', {
      processes: liveBase,
      history: [proc(1996, 'WinLab-A', LABADMIN, 'labadmin')],
      audit: []
    });
    expect(result.passed).toBe(true);
  });

  it('fails when WinLab-B is gone', async () => {
    const result = await checkMode('two-cmd-instances', {
      processes: liveBase.filter(p => p.pid !== 2000), history: [], audit: []
    });
    expect(result.passed).toBe(false);
  });

  it('passes parent-child from exited history', async () => {
    const result = await checkMode('parent-child', {
      processes: liveBase,
      history: [{ pid: 2012, ppid: 2000, image: 'powershell.exe',
        path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
        cmdLine: 'powershell.exe -NoProfile -NoExit', user: 'labadmin', session: 1,
        started: '2026-12-31T01:01:00.000Z', fixture: false,
        token: { principalSid: LABADMIN, principalName: 'labadmin', integrityLevel: 'Medium', isElevated: false } }],
      audit: []
    });
    expect(result.passed).toBe(true);
  });

  it('passes bob token and integrity levels', async () => {
    expect((await checkMode('bob-token', { processes: liveBase, history: [], audit: [] })).passed).toBe(true);
    expect((await checkMode('integrity-levels', { processes: liveBase, history: [], audit: [] })).passed).toBe(true);
  });

  it('fixture bob process does not satisfy the runas bob task', async () => {
    const result = await checkMode('bob-token', {
      processes: liveBase.filter(p => p.pid !== 2004), history: [], audit: []
    });
    expect(result.passed).toBe(false);
  });

  it('passes handle sharing and terminate-denied from audit', async () => {
    const audit = [
      { type: 'file-handle-open', path: 'C:\\Users\\labadmin\\AppData\\Local\\Temp\\winlab-handle.txt', share: 'None' },
      { type: 'file-handle-close', path: 'C:\\Users\\labadmin\\AppData\\Local\\Temp\\winlab-handle.txt', share: 'None' },
      { type: 'terminate-access', pid: 2004, allowed: false, fixture: false, callerUser: 'alice', targetUser: 'bob' }
    ];
    expect((await checkMode('handle-sharing', { processes: liveBase, history: [], audit })).passed).toBe(true);
    expect((await checkMode('terminate-denied', { processes: liveBase, history: [], audit })).passed).toBe(true);
  });

  it('passes review investigation only with all three fixture processes', async () => {
    expect((await checkMode('review-investigation', { processes: liveBase, history: [], audit: [] })).passed).toBe(true);
    const missing = liveBase.filter(p => p.pid !== 3008);
    expect((await checkMode('review-investigation', { processes: missing, history: [], audit: [] })).passed).toBe(false);
  });

  it('fails cleanly before the desktop publishes processes', async () => {
    const { lab, world } = setup({});
    const task = WINDOWS_PROCESSES_LAB.tasks[0];
    const result = await evaluateCheckRule(task.check, { lab, world, capabilities: ['local-sam'] });
    expect(result.passed).toBe(false);
  });
});
