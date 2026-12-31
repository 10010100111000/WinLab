import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

export const SACL_LAB_CHECK = 'machine.saclLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'allow-vs-record', 'audit-ace', 'policy', 'read-events', 'subject-bits',
    'who-can-read', 'sddl', 'permission-change', 'investigate', 'restore'
  ])
});

interface AuditEntry {
  action: string; detail: string | null; ok: boolean;
  principalName: string | null; principalSid: string | null;
  isElevated: boolean; policy: number | null; right?: string;
  events?: number[]; oldSddl?: string; newSddl?: string;
}
interface Ace { sid: string; type: string; rights: string; inherited?: boolean }
interface Sec { owner?: string; protected?: boolean; aces?: Ace[]; sacl?: Ace[] }
interface SecEvent {
  id: number; record: number; level: string; message: string;
  data: Record<string, string> | null;
}
interface Snapshot {
  audit?: AuditEntry[];
  users?: Array<{ name: string; sid: string }>;
  events?: SecEvent[];
  policy?: number | null;
  report?: Sec | null; quiet?: Sec | null; practice?: Sec | null;
}

const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();
const codes = (rights: string) => rights.split(',').map(c => c.trim());

/**
 * Lab 17 (SACL) checkpoints. Reads the operation audit (real
 * reads/writes/Get-Acl/auditpol/inspector actions with the File
 * System policy in force and the event ids each operation produced),
 * the fixture descriptors and the Security 4656/4663/4670 records
 * themselves, published as lab.sacl. Never command text.
 */
export const checkSaclLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<Snapshot>('lab.sacl');
  if (!machine || !snap || !snap.audit) {
    item('WS01 SACL state is available', false,
      'Log on to WS01 and read C:\\WinLab-Audit\\report.txt first.');
    return done();
  }
  const audit = snap.audit;
  const events = snap.events ?? [];
  const user = (name: string) => (snap.users ?? []).find(u => u.name.toLowerCase() === name);
  const alice = user('alice'), bob = user('bob'), labadmin = user('labadmin');
  const ops = (action: string, name: string | null, file: string, ok: boolean) =>
    audit.filter(a => a.action === action
      && (name == null || (a.principalName || '').toLowerCase() === name)
      && (a.detail || '').toLowerCase().includes(file.toLowerCase()) && a.ok === ok);
  const did = (action: string, name: string | null, file: string, ok: boolean) =>
    ops(action, name, file, ok).length > 0;
  const saclAce = (sec: Sec | null | undefined, sid?: string, type?: string, need?: string[]) =>
    (sec?.sacl ?? []).some(a => same(a.sid, sid)
      && (type == null || a.type === type)
      && (need == null || need.every(c => codes(a.rights).includes(c) || a.rights === 'F')));
  const eventFor = (id: number, name: string, file: string, level?: string) =>
    events.some(e => e.id === id
      && (e.data?.SubjectUserName || '').toLowerCase() === name
      && (e.data?.ObjectName || '').toLowerCase().includes(file.toLowerCase())
      && (level == null || e.level === level));

  if (mode === 'allow-vs-record') {
    item('alice read report.txt, append denied (DACL decides)',
      did('read', 'alice', 'report.txt', true) && did('write', 'alice', 'report.txt', false),
      'As alice: Get-Content report.txt, then Add-Content and observe the denial.');
    item('no audit events while File System policy was off',
      ops('read', 'alice', 'report.txt', true).some(a => a.policy === 0 && !(a.events ?? []).length)
      && ops('write', 'alice', 'report.txt', false).some(a => a.policy === 0 && !(a.events ?? []).length),
      'The initial policy is No Auditing; do Task 1 before enabling it.');
    item('report DACL: alice read-only, bob read+write',
      (snap.report?.aces ?? []).some(a => same(a.sid, alice?.sid) && codes(a.rights).includes('RD')
        && !codes(a.rights).includes('WD'))
      && (snap.report?.aces ?? []).some(a => same(a.sid, bob?.sid) && codes(a.rights).includes('WD')),
      'The fixture DACL is not in its expected state.');
  } else if (mode === 'audit-ace') {
    item('report SACL: alice All (success+failure) RD,WD,AD',
      saclAce(snap.report, alice?.sid, 'both', ['RD', 'WD', 'AD']),
      'Auditing tab: Add Alice, Type All, advanced Read/Write/Append data.');
    item('elevated Get-Acl -Audit read the audit rules',
      audit.some(a => a.action === 'get-acl-audit' && a.ok && a.isElevated),
      'Run Get-Acl -Audit from an elevated PowerShell.');
    item('alice read still ok / append still denied, still no events (policy off)',
      ops('read', 'alice', 'report.txt', true).some(a => a.policy === 0 && !(a.events ?? []).length)
      && ops('write', 'alice', 'report.txt', false).some(a => a.policy === 0 && !(a.events ?? []).length),
      'Repeat Task 1 as alice after adding the ACE, before enabling policy.');
  } else if (mode === 'policy') {
    item('auditpol set the File System subcategory (elevated)',
      audit.some(a => a.action === 'auditpol-set' && a.ok),
      'auditpol /set /subcategory:{0CCE921D-...} /success:enable /failure:enable (elevated).');
    item('alice successful read produced 4663, failed append produced failure 4656',
      ops('read', 'alice', 'report.txt', true).some(a => a.policy === 3 && (a.events ?? []).includes(4663))
      && ops('write', 'alice', 'report.txt', false).some(a => a.policy === 3 && (a.events ?? []).includes(4656)
        && !(a.events ?? []).includes(4663)),
      'With policy on, read report.txt and try Add-Content as alice.');
    item('quiet.txt read produced no object audit event (no ACE)',
      ops('read', 'alice', 'quiet.txt', true).some(a => a.policy === 3 && !(a.events ?? []).length),
      'Read quiet.txt as alice with policy on.');
  } else if (mode === 'read-events') {
    item('Security log holds alice 4663 for report.txt with AccessMask 0x1',
      events.some(e => e.id === 4663 && (e.data?.SubjectUserName || '').toLowerCase() === 'alice'
        && (e.data?.ObjectName || '').toLowerCase().includes('report.txt')
        && e.data?.AccessMask === '0x1'),
      'Generate the read event, then query Get-WinEvent Id 4656,4663.');
    item('failed append is a failure 4656, never a failure 4663',
      eventFor(4656, 'alice', 'report.txt', 'Audit Failure')
      && !events.some(e => e.id === 4663 && e.level === 'Audit Failure'),
      'Check the failure request event fields.');
    item('Audit Observer opened over the same events',
      audit.some(a => a.action === 'inspector' && a.ok),
      'Run sacl-inspector and compare RecordIds.');
  } else if (mode === 'subject-bits') {
    const bobWrites = ops('write', 'bob', 'report.txt', true);
    item('bob append before his ACE: no event; after write-only ACE: 4663',
      bobWrites.some(a => a.policy === 3 && !(a.events ?? []).length)
      && bobWrites.some(a => (a.events ?? []).includes(4663)),
      'Append as bob, add bob success write/append ACE, append again.');
    item('bob pure read does not match the write audit ACE',
      ops('read', 'bob', 'report.txt', true).some(a => a.policy === 3 && !(a.events ?? []).length),
      'Read report.txt as bob after adding his write ACE.');
    item('report SACL: bob success WD,AD; alice failure-only',
      saclAce(snap.report, bob?.sid, 'success', ['WD', 'AD'])
      && saclAce(snap.report, alice?.sid, 'failure')
      && !saclAce(snap.report, alice?.sid, 'both')
      && !saclAce(snap.report, alice?.sid, 'success'),
      'Change alice auditing type to Failure only.');
    item('alice success read now silent, failed append still failure 4656',
      ops('read', 'alice', 'report.txt', true).some(a => a.policy === 3 && !(a.events ?? []).length)
      && ops('write', 'alice', 'report.txt', false).some(a => (a.events ?? []).includes(4656)),
      'Repeat alice read + append after switching her ACE to Failure.');
  } else if (mode === 'who-can-read') {
    item('alice Get-Acl (DACL) succeeded, Get-Acl -Audit denied',
      did('get-acl', 'alice', 'report.txt', true)
      && did('get-acl-audit', 'alice', 'report.txt', false),
      'As alice run Get-Acl with and without -Audit.');
    item('elevated labadmin Get-Acl -Audit succeeded (SeSecurityPrivilege held)',
      audit.some(a => a.action === 'get-acl-audit' && a.ok && a.isElevated
        && (a.principalName || '').toLowerCase() === 'labadmin'),
      'Run Get-Acl -Audit from elevated labadmin PowerShell.');
  } else if (mode === 'sddl') {
    item('report SACL carries alice and bob AU entries',
      saclAce(snap.report, alice?.sid) && saclAce(snap.report, bob?.sid),
      'Read $raw.SystemAcl from the SDDL form.');
    item('elevated audit query read the descriptor',
      audit.some(a => a.action === 'get-acl-audit' && a.ok && a.isElevated),
      'Get-Acl -Audit then GetSecurityDescriptorSddlForm(All).');
  } else if (mode === 'permission-change') {
    item('labadmin success WRITE_DAC audit ACE present',
      saclAce(snap.report, labadmin?.sid, 'success', ['WDAC']),
      'Auditing tab: Add labadmin, Success, Change permissions.');
    item('4670 recorded with differing OldSd/NewSd for report.txt',
      events.some(e => e.id === 4670
        && (e.data?.ObjectName || '').toLowerCase().includes('report.txt')
        && !!e.data?.OldSd && !!e.data?.NewSd && e.data.OldSd !== e.data.NewSd),
      'Grant Alice Read attributes in Advanced Security, then query 4670.');
    item('alice DACL now includes Read attributes',
      (snap.report?.aces ?? []).some(a => same(a.sid, alice?.sid)
        && (codes(a.rights).includes('RA') || a.rights === 'R' || a.rights === 'F')),
      'The DACL change itself must be real.');
  } else if (mode === 'investigate') {
    item('practice evidence: alice 4663 read, alice failure 4656 append, bob 4663 append',
      eventFor(4663, 'alice', 'practice.txt', 'Audit Success')
      && eventFor(4656, 'alice', 'practice.txt', 'Audit Failure')
      && eventFor(4663, 'bob', 'practice.txt', 'Audit Success'),
      'As alice read + failed append practice.txt; as bob append it (policy on).');
    item('quiet.txt read left no object audit event',
      ops('read', null, 'quiet.txt', true).some(a => a.policy === 3 && !(a.events ?? []).length)
      && !events.some(e => (e.data?.ObjectName || '').toLowerCase().includes('quiet.txt')),
      'Read quiet.txt as the distractor; it has no audit ACE.');
    item('practice preset SACL intact',
      saclAce(snap.practice, alice?.sid, 'success', ['RD'])
      && saclAce(snap.practice, alice?.sid, 'failure', ['WD', 'AD'])
      && saclAce(snap.practice, bob?.sid, 'success', ['WD', 'AD']),
      'Do not edit the practice.txt audit rules.');
  } else if (mode === 'restore') {
    item('File System subcategory back to No Auditing',
      snap.policy === 0
      && audit.some(a => a.action === 'auditpol-set' && a.ok),
      'auditpol /set ... /success:disable /failure:disable, then /get.');
    const lastSet = audit.map((a, i) => [a, i] as const)
      .filter(([a]) => a.action === 'auditpol-set' && a.ok).pop()?.[1] ?? -1;
    const after = (action: string, name: string, ok: boolean) =>
      audit.some((a, i) => i > lastSet && a.action === action
        && (a.principalName || '').toLowerCase() === name
        && (a.detail || '').toLowerCase().includes('report.txt') && a.ok === ok);
    item('DACL results unchanged after restore (alice read-only, bob read+write)',
      after('read', 'alice', true) && after('write', 'alice', false)
      && after('read', 'bob', true) && after('write', 'bob', true),
      'Re-test both users on report.txt after disabling policy.');
    item('history events retained (log not cleared)',
      events.length > 0,
      'Do not clear the Security log.');
  }
  return done();
};
