import { describe, expect, it } from 'vitest';
import { LabWorld } from '../world/LabWorld';
import { WINDOWS_AUDIT_POLICY_LAB } from '../../labs/presets/windows-audit-policy';
import { checkAuditPolicyLab } from './AuditPolicyLabCheck';

let seq = 0;
const entry = (action: string, ok = true, extra: Record<string, unknown> = {}): Record<string, unknown> & { id: number; action: string; ok: boolean } => ({
  id: ++seq, action, detail: null, ok, principalName: 'labadmin', isElevated: true, ...extra
});
const alice = { principalName: 'alice', isElevated: false };
const ev = (record: number, id: number, level: string,
  data: Record<string, string>) => ({
  log: 'Security', record, id, source: 'Microsoft-Windows-Security-Auditing',
  level, time: '2027-01-02T00:00:00.000Z', message: 'm', task: 'Logon',
  user: 'N/A', computer: 'SERVER01', data
});
const attempt = (eventId: number, outcome: string, logonMode: number,
  record: number | null) => entry('audit-attempt', record != null, {
  eventId, outcome, record, targetUserName: 'alice',
  policy: { logon: logonMode, fileSystem: 0 } });
const baseModes = { Logon: 3, Logoff: 0, 'Special Logon': 0, 'File System': 0,
  Registry: 0, 'Audit Policy Change': 0 };

const base = () => {
  seq = 0;
  return {
    audit: [
      entry('file-read', true, { ...alice, path: 'C:\\WinLab\\Audit\\report.txt', policy: 0, events: [] }),
      entry('get-winevent', true, { listLog: true, logs: ['Security'], count: 1 }),
      entry('get-winevent', false, { logs: ['Security'], ids: [4656, 4663], count: 0, denied: [] }),
      entry('secpol-open'),
      entry('auditpol-get', true, { subcategories: Object.keys(baseModes).concat(['SAM', 'File Share', 'Registry']) }),
      entry('auditpol-list', true, { verbose: true }),
      entry('auditpol-backup', true, { file: 'C:\\WinLab\\Audit\\baseline.csv', modes: { ...baseModes } }),
      entry('auditpol-set', true, { subcategory: 'Logon', modeBefore: 3, modeAfter: 3 }),
      entry('runas', true, { targetUserName: 'alice' }),
      attempt(4624, 'success', 3, 201),
      entry('runas', false, { targetUserName: 'alice' }),
      attempt(4625, 'failure', 3, 202),
      entry('get-winevent', true, { logs: ['Security'], ids: [4624, 4625], count: 2, records: [202, 201] }),
      // B/C/D rounds
      entry('auditpol-set', true, { subcategory: 'Logon', modeBefore: 3, modeAfter: 1 }),
      attempt(4624, 'success', 1, 203), attempt(4625, 'failure', 1, null),
      entry('auditpol-set', true, { subcategory: 'Logon', modeBefore: 1, modeAfter: 2 }),
      attempt(4624, 'success', 2, null), attempt(4625, 'failure', 2, 204),
      entry('auditpol-set', true, { subcategory: 'Logon', modeBefore: 2, modeAfter: 0 }),
      attempt(4624, 'success', 0, null), attempt(4625, 'failure', 0, null),
      entry('auditpol-set', true, { subcategory: 'Logon', modeBefore: 0, modeAfter: 3 }),
      // File SACL
      entry('security-edit', true, { path: 'C:\\WinLab\\Audit\\report.txt' }),
      entry('auditpol-set', true, { subcategory: 'File System', modeBefore: 0, modeAfter: 3 }),
      entry('file-read', true, { ...alice, path: 'C:\\WinLab\\Audit\\report.txt', policy: 3, events: [301, 302] }),
      entry('file-write', false, { ...alice, path: 'C:\\WinLab\\Audit\\report.txt', policy: 3, events: [303] }),
      // Four groups
      entry('file-read', true, { ...alice, path: 'C:\\WinLab\\Audit\\investigation.txt', policy: 3, events: [] }),
      entry('auditpol-set', true, { subcategory: 'File System', modeBefore: 3, modeAfter: 0 }),
      entry('file-read', true, { ...alice, path: 'C:\\WinLab\\Audit\\report.txt', policy: 0, events: [] }),
      entry('file-read', true, { ...alice, path: 'C:\\WinLab\\Audit\\investigation.txt', policy: 0, events: [] }),
      entry('auditpol-set', true, { subcategory: 'File System', modeBefore: 0, modeAfter: 3 }),
      entry('get-winevent', true, { logs: ['Security'], ids: [4656, 4663], count: 3, records: [303, 302, 301] }),
      // Policy change
      entry('auditpol-set', true, { subcategory: 'Audit Policy Change', modeBefore: 0, modeAfter: 1 }),
      entry('auditpol-set', true, { subcategory: 'Logon', modeBefore: 3, modeAfter: 1 }),
      entry('auditpol-set', true, { subcategory: 'Logon', modeBefore: 1, modeAfter: 3 }),
      entry('get-winevent', true, { logs: ['Security'], ids: [4719], count: 2, records: [402, 401] }),
      // Scope/capacity
      entry('wevtutil-gl', true, { log: 'Security' }),
      entry('get-winevent', false, { ...alice, logs: ['Security'], count: 0, denied: ['Security'] }),
      entry('get-winevent', true, { logs: ['Security'], count: 1, records: [402] }),
      // Investigate: fix investigation.txt then re-read
      entry('auditpol-get', true, { subcategories: ['File System'], modes: { 'File System': 3 } }),
      entry('security-edit', true, { path: 'C:\\WinLab\\Audit\\investigation.txt' }),
      entry('file-read', true, { ...alice, path: 'C:\\WinLab\\Audit\\investigation.txt', policy: 3, events: [501, 502] }),
      // Restore (final state below matches baseline)
      entry('auditpol-restore', true, { file: 'C:\\WinLab\\Audit\\baseline.csv', changed: ['File System'] })
    ],
    events: { Security: [
      ev(201, 4624, 'Audit Success', { TargetUserName: 'alice', LogonType: '2' }),
      ev(301, 4656, 'Audit Success', { SubjectUserName: 'alice', ObjectName: 'C:\\WinLab\\Audit\\report.txt', AccessMask: '0x1' }),
      ev(302, 4663, 'Audit Success', { SubjectUserName: 'alice', ObjectName: 'C:\\WinLab\\Audit\\report.txt', AccessMask: '0x1' }),
      ev(303, 4656, 'Audit Failure', { SubjectUserName: 'alice', ObjectName: 'C:\\WinLab\\Audit\\report.txt', AccessMask: '0x6' }),
      ev(401, 4719, 'Audit Success', { SubcategoryGuid: '{0CCE9215-69AE-11D9-BED3-505054503030}', AuditPolicyChanges: 'Failure removed' }),
      ev(402, 4719, 'Audit Success', { SubcategoryGuid: '{0CCE9215-69AE-11D9-BED3-505054503030}', AuditPolicyChanges: 'Failure added' }),
      ev(502, 4663, 'Audit Success', { SubjectUserName: 'alice', ObjectName: 'C:\\WinLab\\Audit\\investigation.txt', AccessMask: '0x1' })
    ] },
    // Final state after restore: baseline modes, audit ACEs removed.
    // (file-sacl/four-groups/investigate items that read the final
    // descriptor are exercised via the variant below.)
    policies: Object.entries(baseModes).map(([name, mode]) => ({
      guid: name === 'Logon' ? '0CCE9215-69AE-11D9-BED3-505054503030' : 'x', name, mode })),
    users: [{ name: 'alice', sid: 'S-1-5-21-1-2-3-1001' },
      { name: 'labadmin', sid: 'S-1-5-21-1-2-3-1000' }],
    files: {
      report: { aces: [{ sid: 'S-1-5-21-1-2-3-1001', type: 'allow', rights: 'RD,RC' }],
        sacl: [] as Array<{ sid: string; type: string; rights: string }> },
      investigation: { aces: [{ sid: 'S-1-5-21-1-2-3-1001', type: 'allow', rights: 'RD,RC' }],
        sacl: [] as Array<{ sid: string; type: string; rights: string }> },
      scratch: { aces: [], sacl: [] as Array<{ sid: string; type: string; rights: string }> }
    }
  };
};
/** State mid-lab (before restore): File System on, ACEs present. */
const midLab = () => {
  const snap = base();
  snap.policies = snap.policies.map(p => p.name === 'File System' ? { ...p, mode: 3 } : p);
  const ace = { sid: 'S-1-5-21-1-2-3-1001', type: 'both', rights: 'RD,WD' };
  snap.files.report.sacl = [ace];
  snap.files.investigation.sacl = [ace];
  return snap;
};

async function run(mode: string, snap: unknown) {
  const world = new LabWorld({ id: 'audit-policy-check' });
  const machine = world.createMachine({ id: 'server-01', kind: 'windows-server',
    osProfileId: 'windows-server-2025', computerName: 'SERVER01' });
  if (snap) machine.setVolatile('lab.auditPolicy', snap);
  const file = (name: string, content: string) => ({ type: 'file', name, content });
  machine.setExtensionState('os.fs', { drives: { C: { type: 'dir', name: '', children: {
    winlab: { type: 'dir', name: 'WinLab', children: {
      audit: { type: 'dir', name: 'Audit', children: {
        'lab32-observations.txt': file('lab32-observations.txt',
          'A both recorded; B failure missing; C success missing; D neither recorded.'),
        'lab32-investigation.txt': file('lab32-investigation.txt',
          'Cause: no audit ACE on investigation.txt. Added ACE, re-read produced 4663.'),
        'lab32-answers.txt': file('lab32-answers.txt',
          'Auditing records, DACL authorizes. File auditing needs policy plus SACL. '
          + 'Current policy cannot prove past state. Missing log does not prove no access.')
      } }
    } }
  } } } });
  return checkAuditPolicyLab({ machineId: 'server-01', mode },
    { world } as Parameters<typeof checkAuditPolicyLab>[1]);
}
const modes = WINDOWS_AUDIT_POLICY_LAB.tasks.map(t =>
  (t.check as unknown as { parameters: { mode: string } }).parameters.mode);

describe('Lab 32 audit policy checker', () => {
  it('has 10 tasks with doc and cheatsheet sections', () => {
    expect(modes).toHaveLength(10);
    for (const t of WINDOWS_AUDIT_POLICY_LAB.tasks) {
      expect(t.docHtml, t.title).toBeTruthy();
      expect(t.cheatsheetHtml, t.title).toBeTruthy();
    }
  });
  it('full operation evidence passes every mode', async () => {
    for (const mode of modes) {
      const snap = ['file-sacl', 'four-groups', 'investigate', 'policy-change']
        .includes(mode) ? midLab() : base();
      const r = await run(mode, snap);
      expect(r.passed, mode + ': ' + JSON.stringify(r.items)).toBe(true);
    }
  });
  it('no snapshot passes nothing', async () => {
    for (const mode of modes) expect((await run(mode, null)).passed).toBe(false);
  });
  it('attempts without policy stamps do not prove the control rounds', async () => {
    const snap = base();
    snap.audit = snap.audit.filter(a => a.action !== 'audit-attempt');
    expect((await run('control-variable', snap)).passed).toBe(false);
    expect((await run('success-failure', snap)).passed).toBe(false);
  });
  it('a denied write with a 4663 does not pass file-sacl', async () => {
    const snap = midLab();
    const write = snap.audit.find(a => a.action === 'file-write')!;
    write.events = [303, 302];
    expect((await run('file-sacl', snap)).passed).toBe(false);
  });
});
