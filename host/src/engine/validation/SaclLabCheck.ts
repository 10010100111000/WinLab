import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, fsFileText, fsState
} from './labAudit';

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
  isElevated: boolean; policy?: number; events?: number[];
  privileges?: Array<{ name: string; enabled: boolean }>;
  oldSddl?: string; newSddl?: string;
}
interface Ace { sid: string; type: string; rights: string; inherited?: boolean }
interface Sec { protected?: boolean; aces?: Ace[]; sacl?: Ace[] }
interface Evt {
  id: number; message: string; record?: number;
  data?: Record<string, string> | null;
}
interface Snapshot {
  audit?: AuditEntry[];
  users?: Array<{ name: string; sid: string }>;
  report?: Sec | null; quiet?: Sec | null; practice?: Sec | null;
  policy?: number;
  events?: Evt[];
}

const ANSWERS = 'C:\\Users\\labadmin\\lab17-answers.txt';
const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();
const holdsPriv = (a: AuditEntry, name: string) =>
  (a.privileges ?? []).some(p => p.name === name);
const rightsSet = (rights: string) => new Set(rights.split(','));
const maskBits = (value?: string) => {
  const n = parseInt((value ?? '0').replace(/^0x/i, ''), 16);
  return Number.isFinite(n) ? n : 0;
};

/**
 * Lab 17 (SACL) checkpoints. Historical task states are judged from
 * the security-edit audit (old/new SDDL) and the policy stamped on
 * each operation, so later legitimate changes (Task 5 narrows alice
 * to failure-only, Task 10 removes the audit ACEs) do not break
 * earlier tasks. SACL access is judged by the token actually
 * holding SeSecurityPrivilege. The investigation task binds to its
 * own record citing the real event RecordIds, and restore removes
 * the audit ACEs and the added Read-attributes grant, not only the
 * policy.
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
      'Log on to WS01 and read C:\\WinLab-SACL\\report.txt first.');
    return done();
  }
  const audit = snap.audit;
  const events = snap.events ?? [];
  const answers = fsFileText(fsState(world, machineId), ANSWERS);
  const user = (name: string) => (snap.users ?? []).find(u => u.name.toLowerCase() === name);
  const alice = user('alice'), bob = user('bob'), labadmin = user('labadmin');
  const op = (name: string, action: string, file: string, ok: boolean,
    policy?: number) => audit.findIndex(a =>
      (a.principalName || '').toLowerCase() === name && a.action === action
      && (a.detail || '').toLowerCase().includes(file) && a.ok === ok
      && (policy == null || a.policy === policy));
  const did = (...args: Parameters<typeof op>) => op(...args) >= 0;
  const evtFor = (id: number, name: string, file: string) => events.find(e =>
    e.id === id && (e.data?.SubjectUserName ?? '').toLowerCase() === name
    && (e.data?.ObjectName ?? '').toLowerCase().includes(file));
  // An audit ACE for `sid` of type AU with flags containing `flags`
  // and a rights token containing `rightsToken` appeared in a
  // security edit on `file`.
  const saclEdit = (file: string, sid: string | undefined, flags: string,
    rightsToken: string) => audit.findIndex(a => a.action === 'security-edit' && a.ok
      && (a.detail || '').toLowerCase().includes(file) && !!sid
      && new RegExp(`\\(AU;${flags};${rightsToken};;;${sid}\\)`).test(a.newSddl ?? ''));
  const saclAce = (sec: Sec | null | undefined, sid?: string, type?: string) =>
    (sec?.sacl ?? []).find(a => same(a.sid, sid) && (type == null || a.type === type));

  if (mode === 'allow-vs-record') {
    item('alice read report.txt while File System policy was No Auditing',
      did('alice', 'read', 'report.txt', true, 0),
      'Read report.txt as alice before enabling the policy.');
    item('alice append denied by the DACL (not by auditing)',
      did('alice', 'write', 'report.txt', false, 0),
      'Try Add-Content report.txt as alice.');
    item('report.txt DACL: alice read-only, bob read+write',
      (snap.report?.aces ?? []).some(a => same(a.sid, alice?.sid)
        && a.type === 'allow' && rightsSet(a.rights).has('RD'))
      && (snap.report?.aces ?? []).some(a => same(a.sid, bob?.sid)
        && a.type === 'allow' && rightsSet(a.rights).has('WD')),
      'The fixture DACL is not in its expected state.');
  } else if (mode === 'audit-ace') {
    const created = saclEdit('report.txt', alice?.sid, 'SAFA', '(?:RDWDAD|0x7)');
    item('alice audit ACE (Success+Failure, RD|WD|AD = 0x7) was created on report.txt (security-edit SDDL)',
      created >= 0,
      'Add the alice audit entry in Advanced Security > Auditing.');
    item('SACL read back by a token holding SeSecurityPrivilege',
      audit.some(a => a.action === 'get-acl-audit' && a.ok
        && holdsPriv(a, 'SeSecurityPrivilege')
        && (a.detail || '').toLowerCase().includes('report.txt')),
      'Run Get-Acl -Audit in an elevated window.');
    item('alice repeated read (ok) and append (denied) after the ACE, policy still off',
      created >= 0
      && audit.some((a, i) => i > created && a.action === 'read'
        && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('report.txt')
        && a.ok && a.policy === 0)
      && audit.some((a, i) => i > created && a.action === 'write'
        && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('report.txt')
        && !a.ok && a.policy === 0),
      'Repeat the read/append as alice before enabling the policy.');
  } else if (mode === 'policy') {
    item('File System policy set to Success+Failure by a token holding SeSecurityPrivilege',
      audit.some(a => a.action === 'auditpol-set' && a.ok
        && holdsPriv(a, 'SeSecurityPrivilege')
        && (a.detail || '').toLowerCase().includes('file system')),
      'Run auditpol /set /subcategory:"File System" /success:enable /failure:enable elevated.');
    item('auditpol /get read the policy back',
      audit.some(a => a.action === 'auditpol-get' && a.ok
        && (a.detail || '').toLowerCase().includes('file system')),
      'Run auditpol /get /subcategory:"File System".');
    item('alice read with policy on produced 4663; failed append produced 4656 and no success event',
      did('alice', 'read', 'report.txt', true, 3)
      && !!evtFor(4663, 'alice', 'report.txt')
      && did('alice', 'write', 'report.txt', false, 3)
      && !!evtFor(4656, 'alice', 'report.txt'));
    item('quiet.txt read with policy on but no SACL ACE produced no event',
      did('alice', 'read', 'quiet.txt', true, 3)
      && !events.some(e => (e.data?.ObjectName ?? '').toLowerCase().includes('quiet.txt')));
  } else if (mode === 'read-events') {
    const success = evtFor(4663, 'alice', 'report.txt');
    item('Get-WinEvent queried both 4656 and 4663',
      audit.some(a => a.action === 'get-winevent' && a.ok
        && (a.detail || '').includes('4656') && (a.detail || '').includes('4663')),
      'Query Security 4656,4663 with Get-WinEvent.');
    item('alice 4663 on report.txt has FILE_READ_DATA (0x1) in AccessMask',
      !!success && (maskBits(success.data?.AccessMask) & 0x1) === 0x1);
    item('failed append appears as 4656, not as a success 4663',
      !!evtFor(4656, 'alice', 'report.txt')
      && !events.some(e => e.id === 4663
        && (e.data?.SubjectUserName ?? '').toLowerCase() === 'alice'
        && (e.data?.ObjectName ?? '').toLowerCase().includes('report.txt')
        && (maskBits(e.data?.AccessMask) & 0x2) === 0x2));
    item('SACL Inspector opened to compare ACE, policy and events',
      audit.some(a => a.action === 'inspector' && a.ok),
      'Run sacl-inspector.');
  } else if (mode === 'subject-bits') {
    const bobAce = saclEdit('report.txt', bob?.sid, 'SA', '(?:WDAD|0x6)');
    const aliceNarrowed = saclEdit('report.txt', alice?.sid, 'FA', '(?:RDWDAD|0x7)');
    item('bob append before his audit ACE produced no event (policy on)',
      bobAce > 0 && audit.some((a, i) => i < bobAce && a.action === 'write'
        && (a.principalName || '').toLowerCase() === 'bob'
        && (a.detail || '').toLowerCase().includes('report.txt')
        && a.ok && a.policy === 3 && (a.events ?? []).length === 0),
      'Append as bob once before adding his audit entry.');
    item('bob audit ACE (Success, WD|AD = 0x6) added; bob read after it silent, append recorded',
      bobAce >= 0
      && audit.some((a, i) => i > bobAce && a.action === 'read'
        && (a.principalName || '').toLowerCase() === 'bob'
        && (a.detail || '').toLowerCase().includes('report.txt')
        && a.ok && (a.events ?? []).length === 0)
      && audit.some((a, i) => i > bobAce && a.action === 'write'
        && (a.principalName || '').toLowerCase() === 'bob'
        && (a.detail || '').toLowerCase().includes('report.txt')
        && a.ok && (a.events ?? []).includes(4663)));
    item('alice audit ACE narrowed to Failure-only; her read silent, failed append recorded as 4656',
      aliceNarrowed >= 0
      && audit.some((a, i) => i > aliceNarrowed && a.action === 'read'
        && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('report.txt')
        && a.ok && (a.events ?? []).length === 0)
      && audit.some((a, i) => i > aliceNarrowed && a.action === 'write'
        && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('report.txt')
        && !a.ok && (a.events ?? []).includes(4656)));
    item('final SACL (before restore): bob success WD,AD; alice failure-only',
      (() => {
        const bobAceNow = saclAce(snap.report, bob?.sid, 'success');
        const aliceAceNow = saclAce(snap.report, alice?.sid, 'failure');
        const restored = (snap.report?.sacl ?? []).length === 0;
        return restored || (!!bobAceNow && rightsSet(bobAceNow.rights).has('WD')
          && !!aliceAceNow && !saclAce(snap.report, alice?.sid, 'success'));
      })());
  } else if (mode === 'who-can-read') {
    item('alice read the DACL but Get-Acl -Audit was denied (token lacks SeSecurityPrivilege)',
      did('alice', 'get-acl', 'report.txt', true)
      && audit.some(a => a.action === 'get-acl-audit' && !a.ok
        && (a.principalName || '').toLowerCase() === 'alice'
        && !holdsPriv(a, 'SeSecurityPrivilege')),
      'As alice: Get-Acl report.txt (ok), Get-Acl -Audit (denied).');
    item('elevated labadmin read the SACL (token holds SeSecurityPrivilege)',
      audit.some(a => a.action === 'get-acl-audit' && a.ok
        && (a.principalName || '').toLowerCase() === 'labadmin'
        && holdsPriv(a, 'SeSecurityPrivilege')),
      'Run Get-Acl -Audit in an elevated window.');
    item('whoami /priv compared for alice and elevated labadmin',
      audit.some(a => a.action === 'whoami'
        && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('/priv'))
      && audit.some(a => a.action === 'whoami'
        && (a.principalName || '').toLowerCase() === 'labadmin'
        && (a.detail || '').toLowerCase().includes('/priv') && a.isElevated),
      'Run whoami /priv in both windows.');
  } else if (mode === 'sddl') {
    item('report.txt SDDL parsed, containing the AU audit entries (SA/FA)',
      audit.some(a => a.action === 'sddl-parse' && a.ok
        && (a.detail || '').includes('AU;')),
      'Parse (Get-Acl -Audit report.txt).Sddl with RawSecurityDescriptor.');
    item('SACL read by a token holding SeSecurityPrivilege',
      audit.some(a => a.action === 'get-acl-audit' && a.ok
        && holdsPriv(a, 'SeSecurityPrivilege')),
      'Run Get-Acl -Audit in an elevated window.');
    const line = answerLine(answers, 'T7');
    item('T7 record maps SA/FA to the subjects (bob success, alice failure)',
      containsAll(line, ['bob', 'alice', 'sa', 'fa']),
      `Write the T7 line in ${ANSWERS}: bob SA, alice FA with their masks.`);
  } else if (mode === 'permission-change') {
    item('labadmin audit ACE for WRITE_DAC (Success, 0x40000) created on report.txt',
      saclEdit('report.txt', labadmin?.sid, 'SA', '(?:WDAC|0x40000)') >= 0,
      'Add a labadmin audit entry: Success, Change permissions.');
    const change = events.find(e => e.id === 4670
      && (e.data?.ObjectName ?? '').toLowerCase().includes('report.txt'));
    item('4670 recorded for the DACL change (subject labadmin, AccessMask 0x40000, Old/New SDDL differ)',
      !!change
      && (change.data?.SubjectUserName ?? '').toLowerCase() === 'labadmin'
      && maskBits(change.data?.AccessMask) === 0x40000
      && !!change.data?.OldSd && !!change.data?.NewSd
      && change.data.OldSd !== change.data.NewSd);
    item('4670 queried with Get-WinEvent; alice DACL gained Read attributes (RA)',
      audit.some(a => a.action === 'get-winevent' && a.ok
        && (a.detail || '').includes('4670'))
      && ((snap.report?.aces ?? []).some(a => same(a.sid, alice?.sid)
          && a.type === 'allow' && rightsSet(a.rights).has('RA'))
        || audit.some(a => a.action === 'security-edit'
          && new RegExp(`\\(A;;[^)]*RA[^)]*;;;${alice?.sid}\\)`).test(a.newSddl ?? ''))),
      'Grant alice Read attributes and query 4670.');
  } else if (mode === 'investigate') {
    const aliceRead = evtFor(4663, 'alice', 'practice.txt');
    const aliceFail = evtFor(4656, 'alice', 'practice.txt');
    const bobWrite = evtFor(4663, 'bob', 'practice.txt');
    item('practice.txt operations produced alice 4663 (read), alice 4656 (failed append), bob 4663 (append)',
      !!aliceRead && !!aliceFail && !!bobWrite,
      'Perform the three operations on practice.txt with the policy on.');
    item('quiet.txt read produced no event and no quiet.txt events exist',
      did('alice', 'read', 'quiet.txt', true, 3)
      && !events.some(e => (e.data?.ObjectName ?? '').toLowerCase().includes('quiet.txt')));
    item('events queried with Get-WinEvent',
      audit.some(a => a.action === 'get-winevent' && a.ok),
      'Query the Security log before writing the investigation record.');
    const line = answerLine(answers, 'T9');
    const recordIds = [aliceRead, aliceFail, bobWrite]
      .map(e => e?.record).filter((r): r is number => r != null);
    item('T9 investigation record cites the three event RecordIds and the quiet.txt absence',
      recordIds.length === 3
      && recordIds.every(r => (line ?? '').includes(String(r)))
      && containsAll(line, ['quiet']),
      `Write the T9 line in ${ANSWERS} with the RecordIds of the three practice.txt events.`);
  } else if (mode === 'restore') {
    item('File System policy back to No Auditing (auditpol set + get)',
      snap.policy === 0
      && audit.some(a => a.action === 'auditpol-set' && a.ok
        && (a.detail || '').toLowerCase().includes('file system'))
      && audit.some(a => a.action === 'auditpol-get' && a.ok),
      'Disable File System success/failure and verify with auditpol /get.');
    item('report.txt audit ACEs removed (SACL empty)',
      (snap.report?.sacl ?? []).length === 0,
      'Remove the alice/bob/labadmin audit entries in Advanced Security > Auditing.');
    item('alice DACL back to read-only (RA grant removed, RD kept)',
      (snap.report?.aces ?? []).some(a => same(a.sid, alice?.sid)
        && a.type === 'allow' && rightsSet(a.rights).has('RD')
        && !rightsSet(a.rights).has('RA')),
      'Remove the Read attributes grant added in Task 8.');
    item('access retested after restore: alice read ok, bob append ok',
      audit.some((a, i) => a.action === 'read'
        && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('report.txt')
        && a.ok && a.policy === 0 && i > audit.map((x, xi) => x.action === 'auditpol-set' ? xi : -1).reduce((m, v) => Math.max(m, v), -1))
      && audit.some(a => a.action === 'write'
        && (a.principalName || '').toLowerCase() === 'bob'
        && (a.detail || '').toLowerCase().includes('report.txt')
        && a.ok && a.policy === 0),
      'Retest reads/writes after disabling the policy.');
    item('historical events retained (practice.txt events still in the log)',
      !!evtFor(4663, 'alice', 'practice.txt')
      && !!evtFor(4656, 'alice', 'practice.txt')
      && !!evtFor(4663, 'bob', 'practice.txt'));
  }
  return done();
};
