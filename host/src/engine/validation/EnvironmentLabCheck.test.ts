import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_ENVIRONMENT_LAB } from '../../labs/presets/windows-environment';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

const ALICE = 'S-1-5-21-111-222-333-1003';
const audit = (action: string, name: string, value: string | null, extra: Record<string, unknown> = {}) => ({
  action, scope: 'Process', name, value, ok: true, source: 'cmd',
  principalSid: ALICE, principalName: 'alice', pid: 100, parentPid: null, detail: null, ...extra
});
const base = {
  aliceSid: ALICE, bobSid: 'S-1-5-21-111-222-333-1004', labadminSid: 'S-1-5-21-111-222-333-1002',
  audit: [] as unknown[],
  aliceUser: { WINLAB_AUDIT_TAG: { type: 'REG_SZ', data: 'Audit-2026' } },
  bobUser: {},
  machine: {
    Path: { type: 'REG_EXPAND_SZ', data: '%SystemRoot%\\system32;%SystemRoot%' },
    PATHEXT: { type: 'REG_SZ', data: '.COM;.EXE;.BAT;.CMD' }
  },
  aliceBuilt: {
    COMPUTERNAME: 'WS01', USERNAME: 'alice', USERPROFILE: 'C:\\Users\\alice',
    SystemRoot: 'C:\\Windows', TEMP: 'C:\\Users\\alice\\AppData\\Local\\Temp',
    Path: 'C:\\Windows\\system32;C:\\Windows;C:\\WinLab-Env\\AuditA;C:\\WinLab-Env\\AuditB',
    PATHEXT: '.COM;.EXE;.BAT;.CMD'
  },
  reportDirectory: { type: 'REG_EXPAND_SZ', data: '%USERPROFILE%\\Reports' },
  files: { toolsA: 'echo Report source: ToolsA', toolsB: 'echo Report source: ToolsB',
    auditA: 'echo Check source: AuditA', auditB: 'echo Check source: AuditB',
    reportFiles: true, work: true },
  acl: {
    toolsA: { owner: 'S-1-5-32-544', aces: [{ sid: 'S-1-5-32-545', type: 'allow', rights: 'M' }] },
    system32: { owner: 'S-1-5-80-956008885', aces: [{ sid: 'S-1-5-32-545', type: 'allow', rights: 'RX' }] }
  }
};

const query = (action: string, detail: string) => ({
  action, detail, ok: true, principalName: 'alice', principalSid: ALICE, elevated: false
});
async function checkMode(mode: string, snapshot: Record<string, unknown>,
  queries: unknown[] = []) {
  const lab = buildLabRecordFromSpec(WINDOWS_ENVIRONMENT_LAB);
  const world = new LabWorld({ id: 'environment-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  machine.setVolatile('lab.environment', snapshot);
  machine.setVolatile('lab.query', { audit: queries });
  const t = WINDOWS_ENVIRONMENT_LAB.tasks.find(x =>
    x.check.type === 'custom' && (x.check.parameters as { mode?: string }).mode === mode);
  if (!t) throw new Error('no task for mode ' + mode);
  return evaluateCheckRule(t.check, { lab, world, capabilities: ['local-sam'] });
}

describe('Lab 10 environment checks', () => {
  it('observe needs the TrainingName process-only change', async () => {
    expect((await checkMode('observe', base)).passed).toBe(false);
    const snap = { ...base, audit: [audit('set-process', 'USERNAME', 'TrainingName')] };
    expect((await checkMode('observe', snap)).passed).toBe(false);
    expect((await checkMode('observe', snap, [query('whoami', '')])).passed).toBe(true);
  });

  it('inherit verifies parent/child pids, not just values appearing', async () => {
    const seq = (childPid: number) => ({ ...base, audit: [
      audit('set-process', 'WINLAB_SCOPE', 'Parent', { pid: 100 }),
      audit('child-process', 'cmd.exe', JSON.stringify({ WINLAB_SCOPE: 'Parent' }),
        { pid: 200, parentPid: 100 }),
      audit('set-process', 'WINLAB_SCOPE', 'Child', { pid: childPid }),
      audit('set-process', 'WINLAB_SCOPE', 'Second', { pid: 100 }),
      audit('child-process', 'cmd.exe', JSON.stringify({ WINLAB_SCOPE: 'Second' }),
        { pid: 300, parentPid: 100 })
    ] });
    expect((await checkMode('inherit', seq(200))).passed).toBe(true);
    // Bypass: Child set in the parent process itself must fail.
    expect((await checkMode('inherit', seq(100))).passed).toBe(false);
    expect((await checkMode('inherit', base)).passed).toBe(false);
  });

  it('persistent and review cleanup are registry-state checks', async () => {
    const persisted = { ...base,
      aliceUser: { ...base.aliceUser,
        WINLAB_PROFILE: { type: 'REG_SZ', data: 'AliceProfile' },
        WINLAB_PERSIST: { type: 'REG_SZ', data: 'SavedValue' } },
      audit: [
        audit('set-persistent', 'WINLAB_PROFILE', 'AliceProfile', { scope: 'User', source: 'gui' }),
        audit('set-persistent', 'WINLAB_PERSIST', 'SavedValue', { scope: 'User', source: 'setx' })
      ] };
    expect((await checkMode('persistent', persisted)).passed).toBe(true);
    const wrongSource = { ...persisted, audit: [
      audit('set-persistent', 'WINLAB_PROFILE', 'AliceProfile', { scope: 'User', source: 'setx' }),
      audit('set-persistent', 'WINLAB_PERSIST', 'SavedValue', { scope: 'User', source: 'setx' })
    ] };
    expect((await checkMode('persistent', wrongSource)).passed).toBe(false);
    // After Task 9 cleanup removes both, Task 4 still passes on audit.
    expect((await checkMode('persistent',
      { ...persisted, aliceUser: { ...base.aliceUser } })).passed).toBe(true);
    expect((await checkMode('review', persisted)).passed).toBe(false);
    const reviewed = { ...base, audit: [
      audit('where', 'winlab-check.cmd', 'C:\\WinLab-Env\\AuditA\\winlab-check.cmd;C:\\WinLab-Env\\AuditB\\winlab-check.cmd'),
      audit('where', 'winlab-check.cmd', 'C:\\WinLab-Env\\AuditB\\winlab-check.cmd;C:\\WinLab-Env\\AuditA\\winlab-check.cmd'),
      audit('run-batch', 'C:\\WinLab-Env\\AuditA\\winlab-check.cmd', 'winlab-check.cmd'),
      audit('run-batch', 'C:\\WinLab-Env\\AuditB\\winlab-check.cmd', 'winlab-check.cmd'),
      audit('run-batch', 'C:\\WinLab-Env\\AuditA\\winlab-check.cmd', 'C:\\WinLab-Env\\AuditA\\winlab-check.cmd'),
      audit('run-batch', 'C:\\WinLab-Env\\AuditB\\winlab-check.cmd', 'C:\\WinLab-Env\\AuditB\\winlab-check.cmd'),
      audit('child-process', 'cmd.exe', JSON.stringify({ WINLAB_AUDIT_TAG: 'Audit-2026' }),
        { pid: 200, parentPid: 100 })
    ] };
    const reviewQueries = [
      query('whoami', '/user'),
      query('reg-query', 'HKCU\\Environment|WINLAB_AUDIT_TAG|/reg:64'),
      query('icacls', 'C:\\WinLab-Env\\AuditA'),
      query('icacls', 'C:\\WinLab-Env\\AuditB')
    ];
    expect((await checkMode('review', reviewed, reviewQueries)).passed).toBe(true);
    // Absolute-path runs alone (no bare-name order evidence) fail.
    const absoluteOnly = { ...reviewed, audit: reviewed.audit.filter(a =>
      (a as { action?: string }).action !== 'run-batch'
      || ((a as { value?: string }).value || '').includes('\\')) };
    expect((await checkMode('review', absoluteOnly, reviewQueries)).passed).toBe(false);
  });

  it('search-order needs both where orders and both runs', async () => {
    const snap = { ...base, audit: [
      audit('where', 'winlab-report.cmd', 'C:\\WinLab-Env\\ToolsA\\winlab-report.cmd;C:\\WinLab-Env\\ToolsB\\winlab-report.cmd'),
      audit('where', 'winlab-report.cmd', 'C:\\WinLab-Env\\ToolsB\\winlab-report.cmd;C:\\WinLab-Env\\ToolsA\\winlab-report.cmd'),
      audit('run-batch', 'C:\\WinLab-Env\\ToolsA\\winlab-report.cmd', 'winlab-report.cmd'),
      audit('run-batch', 'C:\\WinLab-Env\\ToolsB\\winlab-report.cmd', 'winlab-report.cmd'),
      audit('run-batch', 'C:\\WinLab-Env\\ToolsA\\winlab-report.cmd', 'C:\\WinLab-Env\\ToolsA\\winlab-report.cmd')
    ] };
    expect((await checkMode('search-order', snap)).passed).toBe(true);
    expect((await checkMode('search-order', base)).passed).toBe(false);
  });

  it('expand and audit-acl need real query evidence, not preset state', async () => {
    expect((await checkMode('expand', base)).passed).toBe(false);
    expect((await checkMode('audit-acl', base)).passed).toBe(false);
    const snap = { ...base, audit: [audit('set-process', 'WINLAB_ROOT', 'C:\\WinLab-Env')] };
    const queries = [
      query('expand-env', '%WINLAB_ROOT%\\ToolsA=>C:\\WinLab-Env\\ToolsA'),
      query('join-path', 'C:\\WinLab-Env\\Report Files'),
      query('test-path', 'C:\\WinLab-Env\\Report Files'),
      query('reg-query', 'HKCU\\Software\\WinLab\\Env|ReportDirectory|/reg:64'),
      query('icacls', 'C:\\WinLab-Env\\ToolsA'),
      query('icacls', 'C:\\Windows\\System32'),
      query('sc-qc', 'Winmgmt')
    ];
    expect((await checkMode('expand', snap, queries)).passed).toBe(true);
    expect((await checkMode('audit-acl', snap, queries)).passed).toBe(true);
  });
});
