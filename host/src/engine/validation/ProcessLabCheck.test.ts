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

interface Extras {
  answers?: string | null;
  investigation?: string | null;
  ops?: Array<Record<string, unknown>>;
}

function setup(snapshot: Record<string, unknown>, extras: Extras = {}) {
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
  const labadminChildren: Record<string, unknown> = {};
  if (extras.answers != null) {
    labadminChildren['lab05-answers.txt'] = { type: 'file', name: 'lab05-answers.txt', content: extras.answers };
  }
  if (extras.investigation != null) {
    labadminChildren['lab05-investigation.txt'] =
      { type: 'file', name: 'lab05-investigation.txt', content: extras.investigation };
  }
  machine.setExtensionState('os.fs', {
    drives: { C: { type: 'dir', name: '', children: {
      users: { type: 'dir', name: 'Users', children: {
        labadmin: { type: 'dir', name: 'labadmin', children: labadminChildren }
      } }
    } } }
  });
  machine.setVolatile('lab.fileOps', { audit: extras.ops ?? [] });
  return { lab, world };
}

async function checkMode(mode: string, snapshot: Record<string, unknown>, extras: Extras = {}) {
  const { lab, world } = setup(snapshot, extras);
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

  it('fails while WinLab-A is still running or was only retitled', async () => {
    const stillLive = await checkMode('two-cmd-instances', {
      processes: [...liveBase, proc(1996, 'WinLab-A', LABADMIN, 'labadmin')],
      history: [proc(1996, 'WinLab-A', LABADMIN, 'labadmin')],
      audit: []
    });
    expect(stillLive.passed).toBe(false);
    // Typing `title WinLab-A` in an ordinary CMD only sets the window
    // title; the command line does not carry it.
    const retitled = await checkMode('two-cmd-instances', {
      processes: liveBase,
      history: [proc(1996, 'WinLab-A', LABADMIN, 'labadmin', { cmdLine: 'cmd.exe' })],
      audit: []
    });
    expect(retitled.passed).toBe(false);
  });

  it('enumeration and signature tasks need recorded answers', async () => {
    const snapshot = { processes: liveBase, history: [], audit: [] };
    expect((await checkMode('enumerate-cmd', snapshot)).passed).toBe(false);
    expect((await checkMode('cmdline-path', snapshot)).passed).toBe(false);
    const answers = 'T2 pid=2000 session=1\r\n'
      + 'T3 C:\\Windows\\System32\\cmd.exe /k title WinLab-B signature Valid\r\n';
    expect((await checkMode('enumerate-cmd', snapshot, { answers })).passed).toBe(true);
    expect((await checkMode('cmdline-path', snapshot, { answers })).passed).toBe(true);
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
    const childLive = await checkMode('parent-child', {
      processes: [...liveBase, { pid: 2012, ppid: 2000, image: 'powershell.exe',
        path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
        cmdLine: 'powershell.exe -NoProfile -NoExit', user: 'labadmin', session: 1,
        started: '2026-12-31T01:01:00.000Z', fixture: false,
        token: { principalSid: LABADMIN, principalName: 'labadmin', denyOnlySids: [ADMINS],
          integrityLevel: 'Medium', isElevated: false } }],
      history: [{ pid: 2012, ppid: 2000, image: 'powershell.exe',
        cmdLine: 'powershell.exe -NoProfile -NoExit', user: 'labadmin', session: 1,
        started: '2026-12-31T01:01:00.000Z', fixture: false }],
      audit: []
    });
    expect(childLive.passed).toBe(false);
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
    // Open/close audit alone does not prove the sharing violation.
    expect((await checkMode('handle-sharing', { processes: liveBase, history: [], audit })).passed).toBe(false);
    const handlePath = 'C:\\Users\\labadmin\\AppData\\Local\\Temp\\winlab-handle.txt';
    const ops = [
      { action: 'read', detail: handlePath, ok: false, sharing: true },
      { action: 'read', detail: handlePath, ok: true },
      { action: 'delete', detail: handlePath, ok: true }
    ];
    expect((await checkMode('handle-sharing', { processes: liveBase, history: [], audit }, { ops })).passed).toBe(true);
    expect((await checkMode('terminate-denied', { processes: liveBase, history: [], audit })).passed).toBe(true);
    // A denial for some other caller does not satisfy alice's task.
    const wrongCaller = audit.map(a => a.type === 'terminate-access'
      ? { ...a, callerUser: 'labadmin' } : a);
    expect((await checkMode('terminate-denied',
      { processes: liveBase, history: [], audit: wrongCaller })).passed).toBe(false);
  });

  it('passes review investigation only with an evidence table covering all fixtures', async () => {
    const snapshot = { processes: liveBase, history: [], audit: [] };
    // Pre-started fixture state alone must not pass at lab start.
    expect((await checkMode('review-investigation', snapshot)).passed).toBe(false);
    const investigation = [
      '3000 cmd.exe title WinLab-Review-1 alice session 1',
      '3004 cmd.exe title WinLab-Review-2 alice session 1',
      '3008 cmd.exe title WinLab-Review-3 bob session 1'
    ].join('\r\n');
    expect((await checkMode('review-investigation', snapshot, { investigation })).passed).toBe(true);
    const missing = liveBase.filter(p => p.pid !== 3008);
    expect((await checkMode('review-investigation',
      { processes: missing, history: [], audit: [] }, { investigation })).passed).toBe(false);
  });

  it('fails cleanly before the desktop publishes processes', async () => {
    const { lab, world } = setup({});
    const task = WINDOWS_PROCESSES_LAB.tasks[0];
    const result = await evaluateCheckRule(task.check, { lab, world, capabilities: ['local-sam'] });
    expect(result.passed).toBe(false);
  });
});
