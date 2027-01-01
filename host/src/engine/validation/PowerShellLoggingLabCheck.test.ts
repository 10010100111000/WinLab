import { describe, expect, it } from 'vitest';
import { WINDOWS_POWERSHELL_LOGGING_LAB } from '../../labs/presets/windows-powershell-logging';
import { LabWorld } from '../world/LabWorld';
import { checkPowerShellLoggingLab } from './PowerShellLoggingLabCheck';
import {
  buildModuleLoggingEvent, buildScriptBlockEvents,
  buildScriptBlockInvocationEvent, psPolicyAt,
  reassembleScriptBlock,
  type CmdletInvocationFact, type PsEventFact, type PsLoggingPolicy,
  type PsLoggingSnapshot, type ScriptBlockFact
} from './ps-logging-model';

const T = (hhmm: string) => `2027-01-02T${hhmm}:00.000Z`;
const policy = (moduleNames: string[] | null,
  scriptBlock: boolean | null): PsLoggingPolicy => ({
  moduleLogging: moduleNames === null ? null
    : { enabled: true, moduleNames },
  scriptBlockLogging: scriptBlock === null ? null
    : { enabled: scriptBlock, invocationLogging: false },
  transcription: null
});
const LONG_ID = '11111111-2222-3333-4444-555555555555';
const longText = '# WinLab long report\n'
  + '# teaching comment line\n'.repeat(60)
  + "Write-Output 'WinLab-L35-LONG'\n";

function base(): PsLoggingSnapshot {
  const timeline = [
    { at: T('00:00'), seq: 1, actor: 'system' as const, policy: policy(null, null) },
    { at: T('00:01'), seq: 2, actor: 'fixture' as const,
      policy: policy(['Microsoft.PowerShell.Utility'], true) },
    { at: T('00:03'), seq: 3, actor: 'fixture' as const,
      policy: policy(null, false) },
    { at: T('00:04'), seq: 4, actor: 'fixture' as const, policy: policy(null, null) },
    { at: T('01:00'), seq: 5, actor: 'student' as const,
      policy: policy(['Microsoft.PowerShell.Utility'], null) },
    { at: T('01:10'), seq: 6, actor: 'student' as const,
      policy: policy(['Microsoft.PowerShell.Management'], null) },
    { at: T('01:20'), seq: 7, actor: 'student' as const,
      policy: policy(['Microsoft.PowerShell.Management'], true) },
    { at: T('02:00'), seq: 8, actor: 'student' as const, policy: policy(null, null) }
  ];
  let invId = 0;
  const inv = (at: string, command: string, module: string,
    processId: number, parameters: Record<string, string> = {},
    fixture = false): CmdletInvocationFact => ({
    id: ++invId, at, command, module, principalName: 'alice',
    processId, parameters, fixture
  });
  const invocations = [
    inv(T('00:20'), 'Get-Date', 'Microsoft.PowerShell.Utility', 4000),
    inv(T('00:20'), 'Get-Location', 'Microsoft.PowerShell.Management', 4000),
    inv(T('00:20'), 'Get-ChildItem', 'Microsoft.PowerShell.Management', 4000,
      { Path: 'C:\\WinLab\\L35' }),
    inv(T('00:02'), 'Write-Output', 'Microsoft.PowerShell.Utility', 4100,
      { InputObject: 'WinLab-L35-A' }, true),
    inv(T('01:05'), 'Write-Output', 'Microsoft.PowerShell.Utility', 4000,
      { InputObject: 'WinLab-L35-MODULE' }),
    inv(T('01:15'), 'Write-Output', 'Microsoft.PowerShell.Utility', 4000,
      { InputObject: 'WinLab-L35-MODULE2' }),
    inv(T('02:05'), 'Write-Output', 'Microsoft.PowerShell.Utility', 4400,
      { InputObject: 'WinLab-L35-RESTORED' })
  ];
  const blocks: ScriptBlockFact[] = [
    { scriptBlockId: 'aaaaaaaa-0000-0000-0000-000000000001', at: T('01:25'),
      processId: 4000, principalName: 'alice', path: '',
      text: "& { param($Label) Write-Output $Label; Get-Date } 'WinLab-L35-SCRIPT'" },
    { scriptBlockId: 'aaaaaaaa-0000-0000-0000-000000000002', at: T('01:26'),
      processId: 4000, principalName: 'alice', path: '',
      text: "if ($false) { Write-Output 'WinLab-UNREACHED' }" },
    { scriptBlockId: LONG_ID, at: T('01:30'), processId: 4200,
      principalName: 'alice', path: 'C:\\WinLab\\L35\\long-report.ps1',
      text: longText },
    { scriptBlockId: 'aaaaaaaa-0000-0000-0000-000000000003', at: T('00:02'),
      processId: 4200, principalName: 'alice',
      path: 'C:\\WinLab\\L35\\report.ps1',
      text: "Write-Output 'WinLab-L35-B'", fixture: true }
  ];
  let record = 200;
  const events: PsEventFact[] = [];
  for (const i of invocations) {
    const ev = buildModuleLoggingEvent({
      policy: psPolicyAt(timeline, i.at)!, record: record++, time: i.at,
      invocation: i, hostId: 'host-1', runspaceId: 'runspace-1',
      user: 'SERVER01\\alice'
    });
    if (ev) events.push(ev);
  }
  for (const b of blocks) {
    const evs = buildScriptBlockEvents({
      policy: psPolicyAt(timeline, b.at)!, firstRecord: record,
      time: b.at, block: b
    });
    record += evs.length;
    events.push(...evs);
  }
  const longParts = events.filter(e => e.data.ScriptBlockId === LONG_ID).length;
  const created = (pid: number, cmdLine: string, at: string): PsEventFact => ({
    record: record++, id: 4688, time: at, log: 'Security',
    source: 'Microsoft-Windows-Security-Auditing', processId: 4,
    data: { NewProcessId: '0x' + pid.toString(16),
      NewProcessName: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      CommandLine: cmdLine, SubjectUserName: 'alice' }
  });
  events.push(
    created(4000, 'powershell.exe', T('00:19')),
    created(4200, 'powershell.exe -File C:\\WinLab\\L35\\report.ps1', T('00:02')),
    created(4300, 'powershell.exe -File C:\\WinLab\\L35\\report-c.ps1', T('00:03'))
  );
  let id = 0;
  const act = (action: string, detail: string, extra = {}) => ({
    id: ++id, action, detail, ok: true, principalName: 'alice', ...extra
  });
  return {
    audit: [
      act('get-winevent', '*PowerShell*', { listLog: true }),
      act('wevtutil-gl', 'Microsoft-Windows-PowerShell/Operational'),
      act('reg-query', 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging'),
      act('reg-query', 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging'),
      act('gpupdate', '/target:computer /force'),
      act('get-command', 'Get-Date'),
      act('get-winevent', '4103', { eventIds: [4103],
        logs: ['Microsoft-Windows-PowerShell/Operational'] }),
      act('get-winevent', '4104', { eventIds: [4104],
        logs: ['Microsoft-Windows-PowerShell/Operational'] }),
      act('inspect-event-xml', '4104 record 210'),
      act('start-transcript', 'C:\\WinLab\\L35\\Output\\Alice-transcript.txt'),
      act('stop-transcript', ''),
      { ...act('start-transcript',
        'C:\\WinLab\\L35\\Output\\Alice-transcript.txt'), ok: false },
      act('get-history', '', { processId: 4400 }),
      act('get-psreadlineoption', ''),
      act('get-mpcomputerstatus', ''),
      act('wevtutil-qe',
        'Microsoft-Windows-PowerShell/Operational 4103 4104')
    ],
    policy: { ...policy(null, null), original: policy(null, null) },
    policyTimeline: timeline,
    channels: [
      { logName: 'Microsoft-Windows-PowerShell/Operational',
        isEnabled: true, recordCount: events.length,
        maximumSizeInBytes: 15360 * 1024, isClassic: false },
      { logName: 'Windows PowerShell', isEnabled: true, recordCount: 4,
        maximumSizeInBytes: 15360 * 1024, isClassic: true }
    ],
    events, invocations, scriptBlocks: blocks,
    transcripts: [{
      path: 'C:\\WinLab\\L35\\Output\\Alice-transcript.txt',
      principalName: 'alice', processId: 4000,
      started: T('01:35'), stopped: T('01:36'),
      content: 'Windows PowerShell transcript start\nUsername: SERVER01\\alice\n'
        + 'Machine: SERVER01 (Microsoft Windows NT 10.0)\nProcess ID: 4000\n'
        + "PS> Write-Output 'WinLab-L35-TRANSCRIPT'\nWinLab-L35-TRANSCRIPT\n"
    }],
    activeTranscript: false,
    processes: [{ pid: 4000, ppid: 3000, image: 'powershell.exe',
      user: 'alice', started: T('00:19') }],
    history: [{ pid: 4500, ppid: 4000, image: 'whoami.exe', user: 'alice',
      started: T('00:21'), exited: T('00:21') }],
    sessionHistory: [
      { processId: 4000, principalName: 'alice',
        entries: ["Write-Output 'WinLab-L35-MODULE'"] },
      { processId: 4400, principalName: 'alice', entries: ['Get-History'] }
    ],
    psReadLine: { available: true,
      historySavePath: 'C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt',
      entries: ["Write-Output 'WinLab-L35-MODULE'"] },
    files: {
      'C:\\WinLab\\L35\\evidence.txt':
        `T5 ${LONG_ID} ${longParts}\n`
        + 'T8 AMSI 不是日志服务，Defender 状态不能证明已扫描\n'
        + 'T9 WinLab-L35-A report.ps1 report-c.ps1 内容无法确认\n'
    }
  };
}

async function run(mode: string, snap: PsLoggingSnapshot | null) {
  const world = new LabWorld({ id: 'ps-logging-check' });
  const machine = world.createMachine({ id: 'server-01',
    kind: 'windows-server', osProfileId: 'windows-server-2025',
    computerName: 'SERVER01' });
  if (snap) machine.setVolatile('lab.psLogging', snap);
  return checkPowerShellLoggingLab({ machineId: 'server-01', mode },
    { lab: {} as never, world });
}
const modes = WINDOWS_POWERSHELL_LOGGING_LAB.tasks.map(t =>
  (t.check as unknown as { parameters: { mode: string } }).parameters.mode);

describe('Lab 35 PowerShell logging checker', () => {
  it('has 10 tasks', () => { expect(modes).toHaveLength(10); });
  it('full real evidence passes every mode', async () => {
    for (const mode of modes) {
      const r = await run(mode, base());
      expect(r.passed, mode + ': ' + JSON.stringify(r.items)).toBe(true);
    }
  });
  it('no snapshot passes nothing', async () => {
    for (const mode of modes)
      expect((await run(mode, null)).passed).toBe(false);
  });
  it('4103 builder is gated by the module list', () => {
    const inv: CmdletInvocationFact = { id: 1, at: T('03:00'),
      command: 'Write-Output', module: 'Microsoft.PowerShell.Utility',
      principalName: 'alice', processId: 4000,
      parameters: { InputObject: 'marker' } };
    const facts = { record: 1, time: T('03:00'), invocation: inv,
      hostId: 'h', runspaceId: 'r', user: 'SERVER01\\alice' };
    expect(buildModuleLoggingEvent({ ...facts,
      policy: policy(['Microsoft.PowerShell.Management'], null) })).toBeNull();
    expect(buildModuleLoggingEvent({ ...facts, policy: policy(null, null) }))
      .toBeNull();
    expect(buildModuleLoggingEvent({ ...facts,
      policy: policy(['Microsoft.PowerShell.Utility'], null) })
      ?.data.Payload).toContain('marker');
  });
  it('4104 builder is gated by script-block policy, chunking reassembles', () => {
    const block: ScriptBlockFact = { scriptBlockId: LONG_ID, at: T('03:00'),
      processId: 4000, principalName: 'alice', path: '', text: longText };
    expect(buildScriptBlockEvents({ policy: policy(null, false),
      firstRecord: 1, time: T('03:00'), block })).toEqual([]);
    expect(buildScriptBlockEvents({ policy: policy(null, null),
      firstRecord: 1, time: T('03:00'), block })).toEqual([]);
    const parts = buildScriptBlockEvents({ policy: policy(null, true),
      firstRecord: 1, time: T('03:00'), block });
    expect(parts.length).toBeGreaterThan(1);
    const shuffled = [...parts].reverse();
    expect(reassembleScriptBlock(shuffled))
      .toMatchObject({ complete: true, text: longText });
    expect(reassembleScriptBlock(parts.slice(1)).complete).toBe(false);
    expect(reassembleScriptBlock([...parts, parts[0]]).complete).toBe(false);
  });
  it('4105/4106 builders require script-block + invocation logging', () => {
    const facts = { record: 7, time: T('03:00'), scriptBlockId: LONG_ID,
      runspaceId: 'runspace-1', processId: 4000 };
    const withInvocation = (enabled: boolean, invocation: boolean)
      : PsLoggingPolicy => ({
        moduleLogging: null, transcription: null,
        scriptBlockLogging: { enabled, invocationLogging: invocation }
      });
    // Invocation option alone, script-block logging alone, and an
    // unconfigured policy all produce nothing.
    for (const p of [withInvocation(false, true), withInvocation(true, false),
      withInvocation(false, false), policy(null, null)])
      for (const phase of ['start', 'complete'] as const)
        expect(buildScriptBlockInvocationEvent({ ...facts, policy: p, phase }))
          .toBeNull();
    const start = buildScriptBlockInvocationEvent({
      ...facts, policy: withInvocation(true, true), phase: 'start' });
    const complete = buildScriptBlockInvocationEvent({
      ...facts, record: 9, policy: withInvocation(true, true),
      phase: 'complete' });
    expect(start).toMatchObject({ id: 4105, level: 'Verbose',
      task: 'Starting Command',
      log: 'Microsoft-Windows-PowerShell/Operational',
      source: 'Microsoft-Windows-PowerShell', processId: 4000,
      data: { ScriptBlockId: LONG_ID, RunspaceId: 'runspace-1' } });
    expect(complete).toMatchObject({ id: 4106, level: 'Verbose',
      task: 'Stopping Command',
      data: { ScriptBlockId: LONG_ID, RunspaceId: 'runspace-1' } });
    // No script text in the markers: that is the 4104's job.
    expect(Object.keys(start!.data).sort())
      .toEqual(['RunspaceId', 'ScriptBlockId']);
  });
  it('fabricated 4103 for a non-listed module fails module-logging', async () => {
    const snap = base();
    snap.events!.push({
      record: 999, id: 4103, time: T('01:15'),
      log: 'Microsoft-Windows-PowerShell/Operational',
      source: 'Microsoft-Windows-PowerShell', processId: 4000,
      data: { ContextInfo: '', Payload:
        'CommandInvocation(Write-Output): "Write-Output"\n'
        + 'ParameterBinding(Write-Output): name="InputObject"; '
        + 'value="WinLab-L35-MODULE2"' }
    });
    expect((await run('module-logging-4103', snap)).passed).toBe(false);
  });
  it('fabricated benign 4104 while policy off fails scriptblock', async () => {
    const snap = base();
    snap.events!.push({
      record: 998, id: 4104, time: T('00:20'),
      log: 'Microsoft-Windows-PowerShell/Operational',
      source: 'Microsoft-Windows-PowerShell', processId: 4000,
      data: { MessageNumber: '1', MessageTotal: '1',
        ScriptBlockText: "Write-Output 'WinLab-L35-SCRIPT'",
        ScriptBlockId: 'bbbbbbbb-0000-0000-0000-000000000001', Path: '' }
    });
    expect((await run('scriptblock-4104', snap)).passed).toBe(false);
  });
});
