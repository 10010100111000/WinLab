import { describe, expect, it } from 'vitest';
import { WINDOWS_PROCESS_AUDIT_LAB } from '../../labs/presets/windows-process-audit';
import { LabWorld } from '../world/LabWorld';
import { checkProcessAuditLab } from './ProcessAuditLabCheck';
import {
  buildProcessCreationEvent, buildProcessTerminationEvent, formatLogonId,
  type ProcessAuditPolicy, type ProcessAuditSnapshot, type ProcessFact,
  type SecurityEventFact
} from './process-audit-model';

const T = (hhmm: string) => `2027-01-02T${hhmm}:00.000Z`;
const aliceAuth = { lowPart: 1001, highPart: 0 };
const adminAuth = { lowPart: 1002, highPart: 0 };
const token = (name: string, sid: string, elevationType: string,
  integrityLevel: string, integritySid: string,
  authenticationId: { lowPart: number; highPart: number }) => ({
  principalName: name, principalSid: sid, elevationType, integrityLevel,
  integritySid, isElevated: elevationType === 'Full', authenticationId
});
const aliceToken = token('alice', 'S-1-5-21-1-2-3-1001', 'Default',
  'Medium', 'S-1-16-8192', aliceAuth);
const limitedToken = token('labadmin', 'S-1-5-21-1-2-3-500', 'Limited',
  'Medium', 'S-1-16-8192', adminAuth);
const fullToken = token('labadmin', 'S-1-5-21-1-2-3-500', 'Full',
  'High', 'S-1-16-12288', adminAuth);

function proc(pid: number, ppid: number, image: string, started: string,
  tok: typeof aliceToken, cmdLine: string, extra: Partial<ProcessFact> = {}
): ProcessFact {
  return { pid, ppid, image, path: `C:\\Windows\\System32\\${image}`,
    cmdLine, user: tok.principalName, started, token: tok, ...extra };
}

function base(): ProcessAuditSnapshot {
  const timeline = [
    { at: T('00:00'), seq: 1, actor: 'system' as const,
      processCreation: 0, processTermination: 0, includeCmdLine: null },
    { at: T('00:01'), seq: 2, actor: 'fixture' as const,
      processCreation: 1, processTermination: 1, includeCmdLine: true },
    { at: T('00:03'), seq: 3, actor: 'fixture' as const,
      processCreation: 1, processTermination: 1, includeCmdLine: false },
    { at: T('00:04'), seq: 4, actor: 'fixture' as const,
      processCreation: 0, processTermination: 0, includeCmdLine: null },
    { at: T('01:00'), seq: 5, actor: 'student' as const,
      processCreation: 1, processTermination: 1, includeCmdLine: null },
    { at: T('01:10'), seq: 6, actor: 'student' as const,
      processCreation: 0, processTermination: 1, includeCmdLine: null },
    { at: T('01:20'), seq: 7, actor: 'student' as const,
      processCreation: 1, processTermination: 1, includeCmdLine: null },
    { at: T('01:30'), seq: 8, actor: 'student' as const,
      processCreation: 1, processTermination: 1, includeCmdLine: false },
    { at: T('01:40'), seq: 9, actor: 'student' as const,
      processCreation: 1, processTermination: 1, includeCmdLine: true },
    { at: T('02:00'), seq: 10, actor: 'student' as const,
      processCreation: 0, processTermination: 0, includeCmdLine: null }
  ];
  const policyAt = (time: string): ProcessAuditPolicy =>
    [...timeline].reverse().find(t => t.at <= time)!;
  const psAlice = proc(4000, 3000, 'powershell.exe', T('00:20'), aliceToken,
    'powershell.exe');
  const psLimited = proc(5000, 3000, 'powershell.exe', T('01:52'),
    limitedToken, 'powershell.exe');
  const psFull = proc(5200, 3000, 'powershell.exe', T('01:54'), fullToken,
    'powershell.exe');
  const history: ProcessFact[] = [
    proc(4100, 4000, 'notepad.exe', T('00:30'), aliceToken, 'notepad.exe',
      { exited: T('00:31') }),
    proc(4200, 4000, 'notepad.exe', T('01:05'), aliceToken, 'notepad.exe',
      { exited: T('01:06') }),
    proc(4300, 4000, 'notepad.exe', T('01:15'), aliceToken, 'notepad.exe',
      { exited: T('01:16') }),
    proc(4400, 4000, 'notepad.exe', T('01:25'), aliceToken, 'notepad.exe',
      { exited: T('01:26') }),
    proc(4500, 4000, 'cmd.exe', T('01:35'), aliceToken,
      'cmd.exe /d /c "echo WinLab-L34-marker"', { exited: T('01:35') }),
    proc(4600, 4000, 'cmd.exe', T('01:45'), aliceToken,
      'cmd.exe /d /c "echo WinLab-L34-marker"', { exited: T('01:45') }),
    proc(4700, 4000, 'cmd.exe', T('01:50'), aliceToken,
      'cmd.exe /d /c "whoami & hostname"', { exited: T('01:50') }),
    proc(4800, 4700, 'whoami.exe', T('01:50'), aliceToken, 'whoami',
      { exited: T('01:50') }),
    proc(4900, 4700, 'hostname.exe', T('01:50'), aliceToken, 'hostname',
      { exited: T('01:50') }),
    proc(5100, 5000, 'cmd.exe', T('01:53'), limitedToken,
      'cmd.exe /d /c "echo WinLab-L34-limited"', { exited: T('01:53') }),
    proc(5300, 5200, 'cmd.exe', T('01:55'), fullToken,
      'cmd.exe /d /c "echo WinLab-L34-elevated"', { exited: T('01:55') }),
    proc(6100, 4000, 'cmd.exe', T('00:02'), aliceToken,
      'cmd.exe /d /c "echo Report-A"', { exited: T('00:02'), fixture: true }),
    proc(6200, 5200, 'cmd.exe', T('00:02'), fullToken,
      'cmd.exe /d /c "echo Report-B"', { exited: T('00:02'), fixture: true }),
    proc(6300, 4000, 'cmd.exe', T('00:03'), aliceToken,
      'cmd.exe /d /c "echo Report-C"', { exited: T('00:03'), fixture: true })
  ];
  const subjectOf = (p: ProcessFact) => ({
    sid: p.token!.principalSid!, name: p.token!.principalName!,
    domain: 'SERVER01',
    logonId: p.token!.authenticationId as { lowPart: number; highPart: number }
  });
  const creatorOf = (p: ProcessFact) => ({
    pid: p.ppid!,
    imagePath: p.ppid === 4700 ? 'C:\\Windows\\System32\\cmd.exe'
      : 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
  });
  let record = 100;
  const events: SecurityEventFact[] = [];
  for (const p of history) {
    if (p.pid === 4100 || p.pid === 4300) continue; // audit off: no 4688
    const ev = buildProcessCreationEvent({
      policy: policyAt(p.started!), record: record++, time: p.started!,
      computer: 'SERVER01', subject: subjectOf(p), creator: creatorOf(p),
      process: p, commandLine: p.cmdLine!
    });
    if (ev) events.push(ev);
  }
  const term = buildProcessTerminationEvent({
    policy: policyAt(T('01:06')), record: record++, time: T('01:06'),
    subject: subjectOf(history[1]), process: history[1], exitCode: 0
  });
  if (term) events.push(term);
  events.push({
    record: record++, id: 4624, time: T('00:19'), log: 'Security',
    source: 'Microsoft-Windows-Security-Auditing',
    data: { TargetUserName: 'alice', TargetLogonId: formatLogonId(aliceAuth),
      LogonType: '2' }
  }, {
    record: record++, id: 4634, time: T('01:59'), log: 'Security',
      source: 'Microsoft-Windows-Security-Auditing',
      data: { TargetUserName: 'alice', TargetLogonId: formatLogonId(aliceAuth) }
  });
  let id = 0;
  const act = (action: string, detail: string, extra = {}) => ({
    id: ++id, action, detail, ok: true, principalName: 'labadmin', ...extra
  });
  return {
    audit: [
      act('start-process', 'notepad.exe', { principalName: 'alice', pid: 4100 }),
      act('get-winevent', '4688', { eventIds: [4688] }),
      act('auditpol-backup', 'C:\\WinLab\\audit-before.csv'),
      act('auditpol-list', '/subcategory:* /v'),
      act('auditpol-get', '{0CCE922B-69AE-11D9-BED3-505054503030}'),
      act('auditpol-set', '{0CCE922B-69AE-11D9-BED3-505054503030} /success:enable'),
      act('auditpol-set', '{0CCE922C-69AE-11D9-BED3-505054503030} /success:enable'),
      act('get-winevent', '4688,4689', { eventIds: [4688, 4689] }),
      act('inspect-event-xml', '4688 record 105'),
      act('gpupdate', '/target:computer /force'),
      act('reg-query', 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit|ProcessCreationIncludeCmdLine_Enabled'),
      act('wevtutil-qe', 'Security 4688'),
      act('get-winevent', '4688', { eventIds: [4688],
        provider: 'Microsoft-Windows-Security-Auditing', startTime: true }),
      act('whoami', '/groups', { elevated: false }),
      act('whoami', '/groups', { elevated: true }),
      act('get-winevent', '4688,4689,4624,4634',
        { eventIds: [4688, 4689, 4624, 4634] }),
      act('auditpol-restore', 'C:\\WinLab\\audit-before.csv'),
      act('auditpol-get', '{0CCE922B-69AE-11D9-BED3-505054503030}')
    ],
    policy: { processCreation: 0, processTermination: 0,
      includeCmdLine: null,
      original: { processCreation: 0, processTermination: 0,
        includeCmdLine: null } },
    policyTimeline: timeline,
    events,
    processes: [psAlice, psLimited, psFull],
    history,
    files: {
      'C:\\WinLab\\audit-before.csv': 'Machine Name,Policy Target,...',
      'C:\\WinLab\\L34\\evidence.txt':
        'Report-A alice Medium Report-B labadmin High Report-C 参数无法确认'
    },
    securityLogCleared: false
  };
}

async function run(mode: string, snap: ProcessAuditSnapshot | null) {
  const world = new LabWorld({ id: 'process-audit-check' });
  const machine = world.createMachine({ id: 'server-01',
    kind: 'windows-server', osProfileId: 'windows-server-2025',
    computerName: 'SERVER01' });
  if (snap) machine.setVolatile('lab.processAudit', snap);
  return checkProcessAuditLab({ machineId: 'server-01', mode },
    { lab: {} as never, world });
}
const modes = WINDOWS_PROCESS_AUDIT_LAB.tasks.map(t =>
  (t.check as unknown as { parameters: { mode: string } }).parameters.mode);

describe('Lab 34 process audit checker', () => {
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
  it('4688 builder is gated by creation audit and cmdline policy', () => {
    const p = proc(7000, 4000, 'cmd.exe', T('03:00'), aliceToken,
      'cmd.exe /d /c "echo secret-marker"');
    const facts = { record: 1, time: T('03:00'), computer: 'SERVER01',
      subject: { sid: 'S-1-5-21-1-2-3-1001', name: 'alice',
        domain: 'SERVER01', logonId: aliceAuth },
      creator: { pid: 4000, imagePath: 'C:\\Windows\\System32\\powershell.exe' },
      process: p, commandLine: p.cmdLine! };
    expect(buildProcessCreationEvent({ ...facts,
      policy: { processCreation: 0, processTermination: 1,
        includeCmdLine: true } })).toBeNull();
    const off = buildProcessCreationEvent({ ...facts,
      policy: { processCreation: 1, processTermination: 1,
        includeCmdLine: false } });
    expect(off?.data.CommandLine).toBe('');
    const on = buildProcessCreationEvent({ ...facts,
      policy: { processCreation: 1, processTermination: 1,
        includeCmdLine: true } });
    expect(on?.data.CommandLine).toContain('secret-marker');
    expect(buildProcessTerminationEvent({
      policy: { processCreation: 1, processTermination: 0,
        includeCmdLine: true },
      record: 2, time: T('03:01'), subject: facts.subject,
      process: p, exitCode: 0 })).toBeNull();
  });
  it('fabricated CommandLine while policy off fails cmdline-policy', async () => {
    const snap = base();
    const ev = snap.events!.find(e => e.id === 4688
      && e.data.NewProcessId === '0x1194')!; // pid 4500, policy-off round
    ev.data.CommandLine = 'cmd.exe /d /c "echo WinLab-L34-marker"';
    expect((await run('cmdline-policy', snap)).passed).toBe(false);
  });
  it('events without matching processes do not pass dissect', async () => {
    const snap = base();
    snap.history = [];
    snap.processes = [];
    expect((await run('dissect-4688', snap)).passed).toBe(false);
  });
});
