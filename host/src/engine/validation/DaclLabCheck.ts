import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, fsFileText, fsState
} from './labAudit';

export const DACL_LAB_CHECK = 'machine.daclLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'identity', 'mask', 'generic', 'manual', 'order',
    'group-attr', 'edit', 'maximum-handle', 'types', 'review'
  ])
});

interface AuditEntry {
  action: string; detail: string | null; ok: boolean;
  principalName: string | null; principalSid: string | null;
  tokenSids: string[]; denyOnlySids: string[]; isElevated: boolean;
  oldSddl?: string; newSddl?: string;
}
interface Ace { sid: string; type: string; rights: string; inherited?: boolean }
interface Sec { owner?: string; protected?: boolean; aces?: Ace[] }
interface Check { granted: boolean; grantedMask: number; remaining: number }
interface Snapshot {
  audit?: AuditEntry[];
  users?: Array<{ name: string; sid: string }>;
  groups?: Array<{ name: string; sid: string; memberSids: string[] }>;
  report?: Sec | null; narrow?: Sec | null; edit?: Sec | null;
  handle?: Sec | null; review?: Sec | null;
  demos?: {
    mask?: { combined: number; readOnly: Check; readWrite: Check };
    generic?: { mapping: Record<string, { read: number; write: number; execute: number; all: number }>;
      narrowReadData: Check; narrowGenericRead: Check; reportGenericRead: Check };
    manual?: { twoAllows: Check; denySecond: Check; wrongBit: Check; readOnly: Check };
    order?: { orderA: { r1: Check; r2: Check; r3: Check };
      orderB: { r1: Check; r2: Check; r3: Check }; reportCanonical: boolean };
    'group-attr'?: Record<string, { allowOnly: Check; denyThenAllow: Check }>;
    maximum?: { explicit: Check; maximum: Check };
    types?: { mapping: Record<string, { all: number }>;
      semantics: { file: string; registry: string; service: string } };
    review?: { alice: { read: Check; write: Check; readWrite: Check };
      bob: { read: Check; write: Check; readWrite: Check } };
  };
}

const ADMIN = 'S-1-5-32-544';
const SYSTEM = 'S-1-5-18';
const ANSWERS = 'C:\\Users\\labadmin\\lab16-answers.txt';
const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();

/**
 * Lab 16 (DACL) checkpoints. The observer demos run the host SRM
 * sequential access check over the fixture ACE lists; they are
 * evidence only together with the demo-run audit and the learner's
 * answer line recording the predicted/observed masks and outcomes
 * (checked against the documented Windows values, not merely the
 * demo's own booleans). Real reads/writes/icacls edits/handle reads
 * carry the experiential tasks, with revocation timing taken from
 * the security-edit audit (old/new SDDL), so a handle read must
 * provably happen after the grant was removed.
 */
export const checkDaclLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<Snapshot>('lab.dacl');
  if (!machine || !snap || !snap.audit) {
    item('WS01 DACL state is available', false,
      'Log on to WS01 and read C:\\WinLab-DACL\\report.txt first.');
    return done();
  }
  const audit = snap.audit;
  const answers = fsFileText(fsState(world, machineId), ANSWERS);
  const user = (name: string) => (snap.users ?? []).find(u => u.name.toLowerCase() === name);
  const alice = user('alice'), bob = user('bob');
  const readers = (snap.groups ?? []).find(g => g.name.toLowerCase() === 'winlabreaders');
  const idx = (action: string, name: string | null, file: string, ok: boolean) =>
    audit.findIndex(a => a.action === action
      && (name == null || (a.principalName || '').toLowerCase() === name)
      && (a.detail || '').toLowerCase().includes(file.toLowerCase()) && a.ok === ok);
  const did = (action: string, name: string | null, file: string, ok: boolean) =>
    idx(action, name, file, ok) >= 0;
  const demoRan = (kind: string) =>
    audit.some(a => a.action === 'demo-' + kind && a.ok);
  const ace = (sec: Sec | null | undefined, sid?: string, type = 'allow', rights?: string) =>
    (sec?.aces ?? []).some(a => a.type === type && same(a.sid, sid)
      && (rights == null || a.rights === rights));
  const answer = (prefix: string, needles: string[], label: string) => {
    item(label, containsAll(answerLine(answers, prefix), needles),
      `Write the ${prefix} line in ${ANSWERS} citing: ${needles.join(', ')}.`);
  };
  // Index of the security edit on `file` whose new SDDL no longer
  // contains an allow ACE for `sid` while the old one did.
  const revokedAt = (file: string, sid?: string) => !sid ? -1 : audit.findIndex(a =>
    a.action === 'security-edit' && a.ok
    && (a.detail || '').toLowerCase().includes(file)
    && new RegExp(`\\(A;[^)]*;;;${sid}\\)`).test(a.oldSddl ?? '')
    && !new RegExp(`\\(A;[^)]*;;;${sid}\\)`).test(a.newSddl ?? ''));

  if (mode === 'identity') {
    item('alice read report.txt (group SID matched the allow ACE), bob denied',
      did('read', 'alice', 'report.txt', true) && did('read', 'bob', 'report.txt', false),
      'Read report.txt as alice (ok) and as bob (denied).');
    item('report.txt grants WinLabReaders R, SYSTEM/Administrators F; alice in group, bob not',
      ace(snap.report, readers?.sid, 'allow', 'R')
      && ace(snap.report, SYSTEM, 'allow', 'F') && ace(snap.report, ADMIN, 'allow', 'F')
      && !!readers && !!alice && !!bob
      && readers.memberSids.some(s => same(s, alice.sid))
      && !readers.memberSids.some(s => same(s, bob.sid)),
      'The fixture DACL/group is not in its expected state.');
    item('descriptor inspected (Get-Acl/icacls on report.txt)',
      did('get-acl', null, 'report.txt', true),
      'Run Get-Acl -LiteralPath C:\\WinLab-DACL\\report.txt.');
  } else if (mode === 'mask') {
    const d = snap.demos?.mask;
    item('Access mask demo ran (audit); read-data | write-data combines to 0x3',
      demoRan('mask') && d?.combined === 0x3,
      'Open dacl-inspector and run Access mask.');
    item('narrow.txt: alice request 0x1 granted, 0x3 denied with remaining 0x2 (no partial success)',
      d?.readOnly.granted === true && d?.readWrite.granted === false
      && d?.readWrite.remaining === 0x2);
    item('Get-Acl read the report descriptor (task code includes it)',
      did('get-acl', null, 'report.txt', true),
      'Run Get-Acl -LiteralPath C:\\WinLab-DACL\\report.txt.');
    answer('T2', ['0x3', '0x2'],
      'T2 answer records the combined mask 0x3 and remaining 0x2');
  } else if (mode === 'generic') {
    const d = snap.demos?.generic;
    item('Generic mapping demo ran (audit); file GENERIC_READ/WRITE/EXECUTE/ALL map to the documented FILE_GENERIC_* values',
      demoRan('generic')
      && d?.mapping.file.read === 0x120089 && d?.mapping.file.write === 0x120116
      && d?.mapping.file.execute === 0x1200a0 && d?.mapping.file.all === 0x1f01ff,
      'Open dacl-inspector and run Generic mapping.');
    item('narrow.txt: 0x1 granted but GENERIC_READ denied; report.txt GENERIC_READ granted',
      d?.narrowReadData.granted === true && d?.narrowGenericRead.granted === false
      && d?.reportGenericRead.granted === true);
    item('registry/service generic mappings have their documented values (not just "different")',
      !!d && d.mapping.registry.all === 0xf003f && d.mapping.service.all === 0xf01ff
      && d.mapping.registry.read !== d.mapping.file.read);
    answer('T3', ['0x00120089'],
      'T3 answer records FILE_GENERIC_READ = 0x00120089');
  } else if (mode === 'manual') {
    const d = snap.demos?.manual;
    item('Manual derivation demo ran (audit) after the paper derivation',
      demoRan('manual'), 'Open dacl-inspector and run Manual derivation.');
    item('two matching allow ACEs satisfy 0x3; deny on the unsatisfied write bit fails it',
      d?.twoAllows.granted === true && d?.twoAllows.remaining === 0
      && d?.denySecond.granted === false);
    item('allow of an unrequested bit leaves remaining 0x2; requesting only 0x1 succeeds despite the write deny',
      d?.wrongBit.granted === false && d?.wrongBit.remaining === 0x2
      && d?.readOnly.granted === true);
    answer('T4', ['granted', 'denied'],
      'T4 answer records the four predicted outcomes (granted/denied pattern)');
  } else if (mode === 'order') {
    const d = snap.demos?.order;
    item('ACE order demo ran (audit): order-a (deny first) 0x1 granted, 0x2/0x3 denied',
      demoRan('order')
      && d?.orderA.r1.granted === true && d?.orderA.r2.granted === false
      && d?.orderA.r3.granted === false,
      'Open dacl-inspector and run ACE order.');
    item('order-b (allow first): 0x1, 0x2 and 0x3 all granted (deny never reached)',
      d?.orderB.r1.granted === true && d?.orderB.r2.granted === true
      && d?.orderB.r3.granted === true);
    item('report.txt DACL is canonical and icacls /verify passed (ok, not merely ran)',
      d?.reportCanonical === true
      && audit.some(a => a.action === 'icacls-verify' && a.ok),
      'Run icacls C:\\WinLab-DACL /verify /T.');
  } else if (mode === 'group-attr') {
    const d = snap.demos?.['group-attr'];
    item('Group attributes demo ran (audit): enabled allow granted, deny-then-allow denied',
      demoRan('group-attr')
      && d?.enabled.allowOnly.granted === true && d?.enabled.denyThenAllow.granted === false,
      'Open dacl-inspector (ordinary labadmin window) and run Group attributes.');
    item('disabled group: allow-only denied, deny-then-allow granted',
      d?.disabled.allowOnly.granted === false && d?.disabled.denyThenAllow.granted === true);
    item('deny-only group: allow-only denied, deny-then-allow denied',
      d?.denyOnly.allowOnly.granted === false && d?.denyOnly.denyThenAllow.granted === false);
    item('filtered labadmin token carries Administrators deny-only (inspector opened from that window)',
      audit.some(a => a.action === 'inspector'
        && (a.principalName || '').toLowerCase() === 'labadmin'
        && !a.isElevated && a.denyOnlySids.some(s => same(s, ADMIN))),
      'Open dacl-inspector from the ordinary (non-elevated) labadmin window.');
  } else if (mode === 'edit') {
    const denied1 = idx('read', 'bob', 'edit.txt', false);
    const granted = audit.findIndex((a, i) => i > denied1 && a.action === 'read'
      && (a.principalName || '').toLowerCase() === 'bob'
      && (a.detail || '').toLowerCase().includes('edit.txt') && a.ok);
    const denied2 = audit.findIndex((a, i) => i > granted && granted >= 0 && a.action === 'read'
      && (a.principalName || '').toLowerCase() === 'bob'
      && (a.detail || '').toLowerCase().includes('edit.txt') && !a.ok);
    item('bob denied, then granted, then denied again on edit.txt (in that order)',
      denied1 >= 0 && granted > denied1 && denied2 > granted,
      'Grant WS01\\Bob (R) on edit.txt, read as bob, remove it, read again.');
    item('edit.txt final DACL: WinLabReaders R, no bob ACE; alice read through the group grant',
      ace(snap.edit, readers?.sid, 'allow', 'R') && !ace(snap.edit, bob?.sid)
      && did('read', 'alice', 'edit.txt', true),
      'The final edit.txt DACL is not in its expected state.');
  } else if (mode === 'maximum-handle') {
    const d = snap.demos?.maximum;
    item('MAXIMUM_ALLOWED demo ran (audit): explicit 0x3 denied, maximum granted mask is exactly read-data 0x1',
      demoRan('maximum')
      && d?.explicit.granted === false && d?.maximum.granted === true
      && d.maximum.grantedMask === 0x1,
      'Open dacl-inspector and run MAXIMUM_ALLOWED.');
    const opened = idx('handle-open', 'alice', 'handle.txt', true);
    const revoked = revokedAt('handle.txt', alice?.sid);
    const handleReadAfter = audit.findIndex((a, i) => i > revoked && revoked >= 0
      && a.action === 'handle-read'
      && (a.detail || '').toLowerCase().includes('handle.txt') && a.ok);
    item('alice opened handle.txt, her grant was then removed (security-edit SDDL diff)',
      opened >= 0 && revoked > opened && !ace(snap.handle, alice?.sid),
      'Open handle.txt as alice, then remove her ACE while the handle stays open.');
    item('old handle still read after the revocation (handle-read after the edit, not before)',
      handleReadAfter > revoked,
      'ReadByte through the retained handle after removing the grant.');
    item('new open of handle.txt denied for alice after removal; disposed handle read refused',
      audit.some((a, i) => i > revoked && a.action === 'read'
        && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('handle.txt') && !a.ok)
      && audit.some(a => a.action === 'handle-close'
        && (a.detail || '').toLowerCase().includes('handle.txt')),
      'Try Get-Content handle.txt as alice after removal, then Dispose the handle.');
  } else if (mode === 'types') {
    const d = snap.demos?.types;
    item('Object types demo ran (audit): mask 0x2 is FILE_WRITE_DATA / KEY_SET_VALUE / SERVICE_CHANGE_CONFIG',
      demoRan('types')
      && d?.semantics.file === 'FILE_WRITE_DATA'
      && d?.semantics.registry === 'KEY_SET_VALUE'
      && d?.semantics.service === 'SERVICE_CHANGE_CONFIG',
      'Open dacl-inspector and run Object types.');
    item('GENERIC_ALL mappings: file 0x1f01ff, registry 0xf003f, service 0xf01ff',
      !!d && d.mapping.file.all === 0x1f01ff && d.mapping.registry.all === 0xf003f
      && d.mapping.service.all === 0xf01ff);
    item('registry descriptor read (HKLM\\SOFTWARE\\WinLab\\DaclDemo) and service descriptor read (sdshow)',
      audit.some(a => a.action === 'get-acl-registry'
        && (a.detail || '').toLowerCase().includes('dacldemo') && a.ok)
      && audit.some(a => a.action === 'sdshow' && a.ok),
      'Run Get-Acl on the registry key and sc.exe sdshow WinLabDemo.');
  } else if (mode === 'review') {
    const d = snap.demos?.review;
    item('Review demo ran (audit): alice read granted, write/read+write denied; bob read granted, write denied',
      demoRan('review')
      && d?.alice.read.granted === true && d?.alice.write.granted === false
      && d?.alice.readWrite.granted === false
      && d?.bob.read.granted === true && d?.bob.write.granted === false
      && d?.bob.readWrite.granted === false,
      'Open dacl-inspector and run Review.');
    item('real reads: alice and bob read review.txt, bob write denied',
      did('read', 'alice', 'review.txt', true) && did('read', 'bob', 'review.txt', true)
      && did('write', 'bob', 'review.txt', false),
      'Read review.txt as both users; try Add-Content as bob.');
    const revoked = revokedAt('review.txt', bob?.sid);
    item('bob read grant revoked (security-edit), deny WD and readers grant remain',
      revoked >= 0 && !ace(snap.review, bob?.sid, 'allow')
      && ace(snap.review, bob?.sid, 'deny', 'WD')
      && ace(snap.review, readers?.sid, 'allow', 'R'),
      'Remove bob allow ACE from review.txt (icacls /remove:g).');
    item('after revocation bob new open denied, alice still reads',
      revoked >= 0
      && audit.some((a, i) => i > revoked && a.action === 'read'
        && (a.principalName || '').toLowerCase() === 'bob'
        && (a.detail || '').toLowerCase().includes('review.txt') && !a.ok)
      && audit.some((a, i) => i > revoked && a.action === 'read'
        && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('review.txt') && a.ok),
      'After removing bob grant, read review.txt as bob (denied) and alice (ok).');
  }
  return done();
};
