import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, findFrom, fsFileText, fsState
} from './labAudit';

export const SECURITY_DESCRIPTOR_LAB_CHECK = 'machine.securityDescriptorLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'identity', 'gui-sd', 'owner', 'mask', 'three-states',
    'sacl', 'sddl', 'control', 'binary', 'review'
  ])
});

interface AuditEntry {
  action: string; detail: string | null; ok: boolean;
  principalName: string | null; principalSid: string | null;
  tokenSids: string[]; isElevated: boolean;
  privileges?: Array<{ name: string; enabled: boolean }>;
  oldSddl?: string; newSddl?: string;
}
interface Ace { sid: string; type: string; rights: string; inherited?: boolean }
interface Sec { owner?: string; group?: string; protected?: boolean; aces?: Ace[]; sacl?: Ace[] }
interface Snapshot {
  audit?: AuditEntry[];
  users?: Array<{ name: string; sid: string }>;
  groups?: Array<{ name: string; sid: string; memberSids: string[] }>;
  report?: Sec | null; private?: Sec | null; auditFile?: Sec | null;
  ownerTest?: Sec | null; inheritTest?: Sec | null;
  events?: Array<{ id: number; message: string }>;
  demos?: {
    virtual?: { subject: string | null; objects: Array<{ name: string; daclPresent: boolean;
      daclPointer: string; aceCount: number | null; readAllowed: boolean }> };
    sddl?: { owner: string; group: string; controlFlags: number; aceCount: number; invalidRejected: boolean };
    binary?: { length: number; revision: number; controlFlags: number;
      offsets: { owner: number; group: number; sacl: number; dacl: number };
      owner: string; group: string; daclAceCount: number };
  };
}

const ADMIN = 'S-1-5-32-544';
const SYSTEM = 'S-1-5-18';
const USERS = 'S-1-5-32-545';
const ANSWERS = 'C:\\Users\\labadmin\\lab15-answers.txt';
const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();
const holdsPriv = (a: AuditEntry, name: string) =>
  (a.privileges ?? []).some(p => p.name === name);

/**
 * Lab 15 (security descriptor) checkpoints. Evidence is the real
 * operation audit (reads/writes/Get-Acl/Get-WinEvent/inspector demos
 * with captured token privileges), the fixture descriptors, 4663
 * events and the answer file. SACL access is judged by the token
 * actually holding SeSecurityPrivilege, never by elevation alone.
 * The fixture preset enables File System success auditing (disclosed
 * in the task text) so the 4663 in Task 6 can be produced. The
 * review task binds to its own investigation record plus the
 * registry/service descriptor queries it names.
 */
export const checkSecurityDescriptorLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<Snapshot>('lab.sd');
  if (!machine || !snap || !snap.audit) {
    item('WS01 security-descriptor state is available', false,
      'Log on to WS01 and read C:\\WinLab-SD\\report.txt first.');
    return done();
  }
  const audit = snap.audit;
  const answers = fsFileText(fsState(world, machineId), ANSWERS);
  const user = (name: string) => (snap.users ?? []).find(u => u.name.toLowerCase() === name);
  const alice = user('alice'), bob = user('bob'), labadmin = user('labadmin');
  const readers = (snap.groups ?? []).find(g => g.name.toLowerCase() === 'winlabreaders');
  const did = (action: string, name: string, file: string, ok: boolean) => audit.some(a =>
    a.action === action && (a.principalName || '').toLowerCase() === name
    && (a.detail || '').toLowerCase().includes(file.toLowerCase()) && a.ok === ok);
  const ace = (sec: Sec | null | undefined, sid?: string, rights?: string) =>
    (sec?.aces ?? []).some(a => a.type === 'allow' && same(a.sid, sid)
      && (rights == null || a.rights === rights));
  const answer = (prefix: string, needles: string[], label: string) => {
    item(label, containsAll(answerLine(answers, prefix), needles),
      `Write the ${prefix} line in ${ANSWERS} citing: ${needles.join(', ')}.`);
  };

  if (mode === 'identity') {
    item('alice queried her token (whoami) and read report.txt successfully',
      did('read', 'alice', 'report.txt', true));
    item('bob was denied reading report.txt',
      did('read', 'bob', 'report.txt', false),
      'Run Get-Content C:\\WinLab-SD\\report.txt as bob and observe the denial.');
    item('report.txt DACL grants WinLabReaders R, no Users grant; alice in the group, bob not',
      ace(snap.report, readers?.sid, 'R') && !ace(snap.report, USERS)
      && !!readers && !!alice && !!bob
      && readers.memberSids.some(s => same(s, alice.sid))
      && !readers.memberSids.some(s => same(s, bob.sid)),
      'The fixture DACL/group is not in its expected state.');
  } else if (mode === 'gui-sd') {
    item('report.txt owner is labadmin, primary group is Administrators',
      same(snap.report?.owner, labadmin?.sid) && same(snap.report?.group, ADMIN),
      'The fixture owner/group is not labadmin/Administrators.');
    item('report.txt DACL: SYSTEM + Administrators F, WinLabReaders R',
      ace(snap.report, SYSTEM, 'F') && ace(snap.report, ADMIN, 'F')
      && ace(snap.report, readers?.sid, 'R'),
      'The fixture DACL is not in its expected state.');
    item('Get-Acl read the descriptor as labadmin',
      did('get-acl', 'labadmin', 'report.txt', true),
      'Run Get-Acl -LiteralPath C:\\WinLab-SD\\report.txt.');
    item('SD Inspector opened from the labadmin window',
      audit.some(a => a.action === 'inspector' && a.ok
        && (a.principalName || '').toLowerCase() === 'labadmin'),
      'Run sd-inspector and compare the same descriptor.');
  } else if (mode === 'owner') {
    item('owner-test.txt owner is alice with no alice data grant in the DACL',
      same(snap.ownerTest?.owner, alice?.sid) && !ace(snap.ownerTest, alice?.sid),
      'The fixture owner/DACL is not in its expected state.');
    item('alice could not read the file data',
      did('read', 'alice', 'owner-test.txt', false),
      'Run Get-Content C:\\WinLab-SD\\owner-test.txt as alice.');
    item('alice could read the descriptor (owner implicit READ_CONTROL)',
      did('get-acl', 'alice', 'owner-test.txt', true),
      'Run Get-Acl C:\\WinLab-SD\\owner-test.txt as alice.');
    answer('T3', ['read_control', 'write_dac'],
      'T3 answer names the owner implicit READ_CONTROL/WRITE_DAC');
  } else if (mode === 'mask') {
    item('alice read report.txt (FILE_READ_DATA granted)',
      did('read', 'alice', 'report.txt', true), 'Read report.txt as alice.');
    item('alice append was denied (no write bit in the granted mask)',
      did('write', 'alice', 'report.txt', false),
      'Try Add-Content C:\\WinLab-SD\\report.txt as alice.');
    item('descriptor inspected with Get-Acl/icacls; WinLabReaders ACE is R only',
      audit.some(a => a.action === 'get-acl' && a.ok
        && (a.detail || '').toLowerCase().includes('report.txt'))
      && ace(snap.report, readers?.sid, 'R'),
      'Run icacls / Get-Acl on report.txt and read the ACE mask.');
    answer('T4', ['0x1', '0x2'],
      'T4 answer records FILE_READ_DATA 0x1 vs FILE_WRITE_DATA/append 0x2');
  } else if (mode === 'three-states') {
    const v = snap.demos?.virtual;
    const byName = (n: string) => v?.objects.find(o => o.name === n);
    item('three-states demo ran in the inspector (audit)',
      audit.some(a => a.action === 'virtual-demo' && a.ok),
      'Open sd-inspector and run DACL three states.');
    item('absent DACL: not present, SRM DACL check passed for bob',
      byName('absent-dacl')?.daclPresent === false && byName('absent-dacl')?.readAllowed === true);
    item('NULL DACL: present flag, null pointer, SRM DACL check passed',
      byName('null-dacl')?.daclPresent === true && byName('null-dacl')?.daclPointer === 'null'
      && byName('null-dacl')?.readAllowed === true);
    item('empty DACL: present with 0 ACEs, SRM DACL check failed; subject was bob (non-owner)',
      byName('empty-dacl')?.aceCount === 0 && byName('empty-dacl')?.readAllowed === false
      && same(v?.subject, bob?.sid));
    answer('T5', ['null', 'empty'],
      'T5 answer distinguishes NULL DACL (grant) from empty DACL (deny)');
  } else if (mode === 'sacl') {
    item('audit.txt SACL has a success read ACE for WinLabReaders; report.txt has none',
      (snap.auditFile?.sacl ?? []).some(a => a.type === 'success'
        && same(a.sid, readers?.sid) && (a.rights === 'R' || a.rights.split(',').includes('RD')))
      && (snap.report?.sacl ?? []).length === 0,
      'The fixture SACL is not in its expected state.');
    item('alice read audit.txt successfully; bob still cannot read it (SACL grants nothing)',
      did('read', 'alice', 'audit.txt', true)
      && did('read', 'bob', 'audit.txt', false),
      'Read audit.txt as alice (ok) and as bob (denied).');
    item('4663 event recorded for audit.txt (preset success policy + SACL ACE + access)',
      (snap.events ?? []).some(e => e.id === 4663 && /audit\.txt/i.test(e.message)),
      'No matching 4663 yet: policy, SACL and access must all match.');
    item('SACL query by a token without SeSecurityPrivilege was denied',
      audit.some(a => a.action === 'get-acl-audit' && !a.ok
        && !holdsPriv(a, 'SeSecurityPrivilege')),
      'Run Get-Acl -Audit as alice or filtered labadmin first.');
    item('SACL query by a token holding SeSecurityPrivilege succeeded',
      audit.some(a => a.action === 'get-acl-audit' && a.ok
        && holdsPriv(a, 'SeSecurityPrivilege')),
      'Run Get-Acl -Audit in an elevated window (token holds SeSecurityPrivilege).');
    item('4663 queried with Get-WinEvent',
      audit.some(a => a.action === 'get-winevent' && a.ok
        && (a.detail || '').includes('4663')),
      'Run Get-WinEvent -FilterHashtable @{LogName=\'Security\';Id=4663}.');
  } else if (mode === 'sddl') {
    item('example SDDL parsed (O:BA G:SY, 2 ACEs)',
      audit.some(a => a.action === 'sddl-parse' && a.ok
        && (a.detail || '').includes('O:BAG:SYD:P')),
      'Parse the lesson SDDL with RawSecurityDescriptor.');
    item('inspector SDDL demo: owner/group/ACE count/control flags parsed, invalid input rejected',
      snap.demos?.sddl?.invalidRejected === true
      && same(snap.demos?.sddl?.owner, ADMIN) && same(snap.demos?.sddl?.group, SYSTEM)
      && snap.demos?.sddl?.aceCount === 2
      && ((snap.demos?.sddl?.controlFlags ?? 0) & 0x1000) !== 0,
      'Run SDDL + binary demo in sd-inspector.');
    item('actual file SDDL read via Get-Acl',
      audit.some(a => a.action === 'get-acl' && a.ok
        && (a.detail || '').toLowerCase().includes('report.txt')),
      'Run (Get-Acl C:\\WinLab-SD\\report.txt).Sddl.');
    answer('T7', ['s-1-5-32-544', 's-1-5-18'],
      'T7 answer expands BA/SY to their SIDs');
  } else if (mode === 'control') {
    const edited = findFrom(audit, 0, a => a.action === 'security-edit'
      && (a.detail || '').toLowerCase().includes('inherit-test.txt') && a.ok);
    item('inheritance disabled on inherit-test.txt (security-edit audit, D:P)',
      edited >= 0 && /D:P/.test(audit[edited].newSddl ?? ''),
      'Run icacls C:\\WinLab-SD\\inherit-test.txt /inheritance:d elevated.');
    item('inherit-test.txt DACL is protected, former inherited ACEs explicit, readers R preserved',
      snap.inheritTest?.protected === true
      && (snap.inheritTest?.aces ?? []).length > 0
      && (snap.inheritTest?.aces ?? []).every(a => !a.inherited)
      && ace(snap.inheritTest, readers?.sid, 'R'),
      'Convert (not remove) the inherited ACEs.');
    item('alice read inherit-test.txt after the conversion (not before it)',
      edited >= 0 && audit.some((a, i) => i > edited
        && a.action === 'read' && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('inherit-test.txt') && a.ok),
      'Read inherit-test.txt as alice after disabling inheritance.');
  } else if (mode === 'binary') {
    const b = snap.demos?.binary;
    item('self-relative binary produced (revision 1, SE_SELF_RELATIVE)',
      !!b && b.revision === 1 && (b.controlFlags & 0x8000) !== 0 && b.length > 20,
      'Run SDDL + binary demo in sd-inspector.');
    item('owner/group/DACL offsets inside the buffer; SACL offset zero (no SACL in the example)',
      !!b && b.offsets.dacl >= 20 && b.offsets.dacl < b.length
      && b.offsets.owner >= 20 && b.offsets.owner < b.length
      && b.offsets.group >= 20 && b.offsets.group < b.length
      && b.offsets.sacl === 0,
      'Run SDDL + binary demo in sd-inspector.');
    item('round-trip preserved owner/group/ACE count',
      same(b?.owner, ADMIN) && same(b?.group, SYSTEM) && b?.daclAceCount === 2);
    item('GetBinaryForm executed from PowerShell',
      audit.some(a => a.action === 'binary-form' && a.ok),
      'Run the RawSecurityDescriptor GetBinaryForm commands.');
  } else if (mode === 'review') {
    item('alice: report readable, private denied, owner-test data denied',
      did('read', 'alice', 'report.txt', true)
      && did('read', 'alice', 'private.txt', false)
      && did('read', 'alice', 'owner-test.txt', false),
      'Investigate all three objects as alice.');
    item('registry descriptor read (Get-Acl HKLM) and service descriptor read (sc.exe sdshow)',
      audit.some(a => a.action === 'get-acl-registry' && a.ok)
      && audit.some(a => a.action === 'sdshow' && a.ok),
      'Run Get-Acl HKLM:\\SOFTWARE and sc.exe sdshow WinLabDemo.');
    item('audit evidence exists (4663 for audit.txt)',
      (snap.events ?? []).some(e => e.id === 4663 && /audit\.txt/i.test(e.message)),
      'The audit investigation is incomplete.');
    const line = answerLine(answers, 'T10');
    item('T10 investigation record cites report/private/owner-test and the registry/service objects',
      containsAll(line, ['report', 'private', 'owner-test', 'hklm', 'winlabdemo']),
      `Write the T10 line in ${ANSWERS} covering all five objects; mark unfetched fields as not fetched.`);
  }
  return done();
};
