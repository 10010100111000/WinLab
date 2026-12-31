import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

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
const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();

/**
 * Lab 15 (security descriptor) checkpoints. Reads the operation audit
 * (real reads/writes/Get-Acl with captured token facts), the fixture
 * descriptors themselves, 4663 events and inspector demo results
 * published by js/model/fs.js as lab.sd. Never command text.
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
  const user = (name: string) => (snap.users ?? []).find(u => u.name.toLowerCase() === name);
  const alice = user('alice'), bob = user('bob'), labadmin = user('labadmin');
  const readers = (snap.groups ?? []).find(g => g.name.toLowerCase() === 'winlabreaders');
  const did = (action: string, name: string, file: string, ok: boolean) => audit.some(a =>
    a.action === action && (a.principalName || '').toLowerCase() === name
    && (a.detail || '').toLowerCase().includes(file.toLowerCase()) && a.ok === ok);
  const ace = (sec: Sec | null | undefined, sid?: string, rights?: string) =>
    (sec?.aces ?? []).some(a => a.type === 'allow' && same(a.sid, sid)
      && (rights == null || a.rights === rights));

  if (mode === 'identity') {
    item('WinLabReaders contains alice, not bob',
      !!readers && !!alice && !!bob
      && readers.memberSids.some(s => same(s, alice.sid))
      && !readers.memberSids.some(s => same(s, bob.sid)),
      'Check the preset group membership.');
    item('report.txt DACL grants WinLabReaders R, no Users grant',
      ace(snap.report, readers?.sid, 'R') && !ace(snap.report, USERS),
      'The fixture DACL is not in its expected state.');
    item('alice read report.txt successfully', did('read', 'alice', 'report.txt', true),
      'Run Get-Content C:\\WinLab-SD\\report.txt as alice.');
    item('bob was denied reading report.txt', did('read', 'bob', 'report.txt', false),
      'Run Get-Content C:\\WinLab-SD\\report.txt as bob and observe the denial.');
  } else if (mode === 'gui-sd') {
    item('report.txt owner is labadmin', same(snap.report?.owner, labadmin?.sid),
      'The fixture owner is not labadmin.');
    item('report.txt DACL: SYSTEM + Administrators F, WinLabReaders R',
      ace(snap.report, SYSTEM, 'F') && ace(snap.report, ADMIN, 'F')
      && ace(snap.report, readers?.sid, 'R'),
      'The fixture DACL is not in its expected state.');
    item('Get-Acl read the descriptor', audit.some(a => a.action === 'get-acl' && a.ok
      && (a.detail || '').toLowerCase().includes('report.txt')),
      'Run Get-Acl -LiteralPath C:\\WinLab-SD\\report.txt.');
    item('SD Inspector opened', audit.some(a => a.action === 'inspector' && a.ok),
      'Run sd-inspector and compare the same descriptor.');
  } else if (mode === 'owner') {
    item('owner-test.txt owner is alice', same(snap.ownerTest?.owner, alice?.sid),
      'The fixture owner is not alice.');
    item('no alice data grant in the DACL', !ace(snap.ownerTest, alice?.sid),
      'The DACL unexpectedly grants alice access.');
    item('alice could not read the file data', did('read', 'alice', 'owner-test.txt', false),
      'Run Get-Content C:\\WinLab-SD\\owner-test.txt as alice.');
    item('alice could read the descriptor (owner READ_CONTROL)',
      did('get-acl', 'alice', 'owner-test.txt', true),
      'Run Get-Acl C:\\WinLab-SD\\owner-test.txt as alice.');
  } else if (mode === 'mask') {
    item('alice read report.txt (FILE_READ_DATA granted)',
      did('read', 'alice', 'report.txt', true), 'Read report.txt as alice.');
    item('alice append was denied (no write bit in the mask)',
      did('write', 'alice', 'report.txt', false),
      'Try Add-Content C:\\WinLab-SD\\report.txt as alice.');
    item('WinLabReaders ACE is R only, not Modify/FullControl',
      ace(snap.report, readers?.sid, 'R'), 'The fixture ACE changed.');
  } else if (mode === 'three-states') {
    const v = snap.demos?.virtual;
    const byName = (n: string) => v?.objects.find(o => o.name === n);
    item('absent DACL: not present, DACL check passed',
      byName('absent-dacl')?.daclPresent === false && byName('absent-dacl')?.readAllowed === true,
      'Open sd-inspector and run DACL three states.');
    item('NULL DACL: present flag, null pointer, DACL check passed',
      byName('null-dacl')?.daclPresent === true && byName('null-dacl')?.daclPointer === 'null'
      && byName('null-dacl')?.readAllowed === true,
      'Open sd-inspector and run DACL three states.');
    item('empty DACL: present with 0 ACEs, DACL check failed',
      byName('empty-dacl')?.aceCount === 0 && byName('empty-dacl')?.readAllowed === false,
      'Open sd-inspector and run DACL three states.');
    item('subject was bob (non-owner)', same(v?.subject, bob?.sid),
      'The demo subject is not bob.');
  } else if (mode === 'sacl') {
    item('audit.txt SACL has a success-read ACE for WinLabReaders',
      (snap.auditFile?.sacl ?? []).some(a => a.type === 'success' && same(a.sid, readers?.sid)),
      'The fixture SACL is not in its expected state.');
    item('report.txt has no SACL ACEs', (snap.report?.sacl ?? []).length === 0,
      'report.txt unexpectedly carries audit ACEs.');
    item('alice read audit.txt successfully', did('read', 'alice', 'audit.txt', true),
      'Read audit.txt as alice.');
    item('4663 event recorded for audit.txt',
      (snap.events ?? []).some(e => e.id === 4663 && /audit\.txt/i.test(e.message)),
      'No matching 4663 yet: policy, SACL and access must all match.');
    item('SACL query without SeSecurityPrivilege was denied',
      audit.some(a => a.action === 'get-acl-audit' && !a.ok && !a.isElevated),
      'Run Get-Acl -Audit in a non-elevated window first.');
    item('elevated SACL query succeeded',
      audit.some(a => a.action === 'get-acl-audit' && a.ok && a.isElevated),
      'Run Get-Acl -Audit in an elevated window.');
  } else if (mode === 'sddl') {
    item('example SDDL parsed (O:BA G:SY, 2 ACEs)',
      audit.some(a => a.action === 'sddl-parse' && a.ok
        && (a.detail || '').includes('O:BAG:SYD:P')),
      'Parse the lesson SDDL with RawSecurityDescriptor.');
    item('inspector SDDL demo: invalid input rejected',
      snap.demos?.sddl?.invalidRejected === true
      && same(snap.demos?.sddl?.owner, ADMIN) && same(snap.demos?.sddl?.group, SYSTEM),
      'Run SDDL + binary demo in sd-inspector.');
    item('actual file SDDL read via Get-Acl',
      audit.some(a => a.action === 'get-acl' && a.ok
        && (a.detail || '').toLowerCase().includes('report.txt')),
      'Run (Get-Acl C:\\WinLab-SD\\report.txt).Sddl.');
  } else if (mode === 'control') {
    item('inherit-test.txt DACL is now protected', snap.inheritTest?.protected === true,
      'Disable inheritance (convert to explicit) on inherit-test.txt.');
    item('former inherited ACEs are explicit now',
      (snap.inheritTest?.aces ?? []).length > 0
      && (snap.inheritTest?.aces ?? []).every(a => !a.inherited),
      'Inherited ACEs remain on inherit-test.txt.');
    item('equivalent grant preserved (WinLabReaders R)',
      ace(snap.inheritTest, readers?.sid, 'R'), 'The readers grant was lost.');
    item('alice still reads inherit-test.txt',
      did('read', 'alice', 'inherit-test.txt', true),
      'Read inherit-test.txt as alice after the change.');
  } else if (mode === 'binary') {
    const b = snap.demos?.binary;
    item('self-relative binary produced (revision 1, SE_SELF_RELATIVE)',
      !!b && b.revision === 1 && (b.controlFlags & 0x8000) !== 0 && b.length > 20,
      'Run SDDL + binary demo in sd-inspector.');
    item('offsets inside the buffer, DACL offset valid',
      !!b && b.offsets.dacl >= 20 && b.offsets.dacl < b.length
      && b.offsets.owner >= 20 && b.offsets.owner < b.length,
      'Run SDDL + binary demo in sd-inspector.');
    item('round-trip preserved owner/group/ACE count',
      same(b?.owner, ADMIN) && same(b?.group, SYSTEM) && b?.daclAceCount === 2,
      'Run SDDL + binary demo in sd-inspector.');
    item('GetBinaryForm executed from PowerShell',
      audit.some(a => a.action === 'binary-form' && a.ok),
      'Run the RawSecurityDescriptor GetBinaryForm commands.');
  } else if (mode === 'review') {
    item('alice: report readable, private denied, owner-test data denied',
      did('read', 'alice', 'report.txt', true)
      && did('read', 'alice', 'private.txt', false)
      && did('read', 'alice', 'owner-test.txt', false),
      'Investigate all three objects as alice.');
    item('private.txt grants no ordinary user',
      !ace(snap.private, alice?.sid) && !ace(snap.private, bob?.sid) && !ace(snap.private, USERS),
      'The private fixture DACL changed.');
    item('audit evidence exists (4663 for audit.txt)',
      (snap.events ?? []).some(e => e.id === 4663 && /audit\.txt/i.test(e.message)),
      'The audit investigation is incomplete.');
    item('SD Inspector used for the survey',
      audit.some(a => a.action === 'inspector' && a.ok), 'Open sd-inspector.');
  }
  return done();
};
