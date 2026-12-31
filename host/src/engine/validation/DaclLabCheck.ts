import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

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
const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();

/**
 * Lab 16 (DACL) checkpoints. Reads the operation audit (real
 * reads/writes/icacls edits/handle reads with captured token facts),
 * the fixture DACLs themselves and observer demo traces computed by
 * the sequential access-check engine in js/model/fs.js, published as
 * lab.dacl. Never command text.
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
  const user = (name: string) => (snap.users ?? []).find(u => u.name.toLowerCase() === name);
  const alice = user('alice'), bob = user('bob');
  const readers = (snap.groups ?? []).find(g => g.name.toLowerCase() === 'winlabreaders');
  const idx = (action: string, name: string | null, file: string, ok: boolean) =>
    audit.findIndex(a => a.action === action
      && (name == null || (a.principalName || '').toLowerCase() === name)
      && (a.detail || '').toLowerCase().includes(file.toLowerCase()) && a.ok === ok);
  const did = (action: string, name: string | null, file: string, ok: boolean) =>
    idx(action, name, file, ok) >= 0;
  const ace = (sec: Sec | null | undefined, sid?: string, type = 'allow', rights?: string) =>
    (sec?.aces ?? []).some(a => a.type === type && same(a.sid, sid)
      && (rights == null || a.rights === rights));

  if (mode === 'identity') {
    item('WinLabReaders contains alice, not bob',
      !!readers && !!alice && !!bob
      && readers.memberSids.some(s => same(s, alice.sid))
      && !readers.memberSids.some(s => same(s, bob.sid)),
      'Check the preset group membership.');
    item('report.txt grants WinLabReaders R, SYSTEM/Administrators F',
      ace(snap.report, readers?.sid, 'allow', 'R')
      && ace(snap.report, SYSTEM, 'allow', 'F') && ace(snap.report, ADMIN, 'allow', 'F'),
      'The fixture DACL is not in its expected state.');
    item('alice read report.txt (group SID matched the allow ACE)',
      did('read', 'alice', 'report.txt', true),
      'Run type C:\\WinLab-DACL\\report.txt as alice.');
    item('bob was denied reading report.txt',
      did('read', 'bob', 'report.txt', false),
      'Run type C:\\WinLab-DACL\\report.txt as bob and observe the denial.');
  } else if (mode === 'mask') {
    const d = snap.demos?.mask;
    item('read-data | write-data combines to 0x3', d?.combined === 0x3,
      'Open dacl-inspector and run Access mask.');
    item('narrow.txt: alice request 0x1 granted, 0x3 denied (no partial success)',
      d?.readOnly.granted === true && d?.readWrite.granted === false
      && d?.readWrite.remaining === 0x2,
      'Open dacl-inspector and run Access mask.');
    item('Get-Acl read the report descriptor', did('get-acl', null, 'report.txt', true),
      'Run Get-Acl -LiteralPath C:\\WinLab-DACL\\report.txt.');
  } else if (mode === 'generic') {
    const d = snap.demos?.generic;
    item('file GENERIC_READ maps to 0x00120089, write/execute/all per FILE_GENERIC_*',
      d?.mapping.file.read === 0x120089 && d?.mapping.file.write === 0x120116
      && d?.mapping.file.execute === 0x1200a0 && d?.mapping.file.all === 0x1f01ff,
      'Open dacl-inspector and run Generic mapping.');
    item('narrow.txt: 0x1 granted but GENERIC_READ denied (missing read bits)',
      d?.narrowReadData.granted === true && d?.narrowGenericRead.granted === false,
      'Open dacl-inspector and run Generic mapping.');
    item('report.txt: GENERIC_READ granted via WinLabReaders R',
      d?.reportGenericRead.granted === true,
      'Open dacl-inspector and run Generic mapping.');
    item('registry/service generic mappings differ from file',
      !!d && d.mapping.registry.read !== d.mapping.file.read
      && d.mapping.service.read !== d.mapping.file.read,
      'Open dacl-inspector and run Generic mapping.');
  } else if (mode === 'manual') {
    const d = snap.demos?.manual;
    item('two matching allow ACEs satisfy 0x3 bit by bit',
      d?.twoAllows.granted === true && d?.twoAllows.remaining === 0,
      'Open dacl-inspector and run Manual derivation.');
    item('deny on the still-unsatisfied write bit fails 0x3',
      d?.denySecond.granted === false, 'Open dacl-inspector and run Manual derivation.');
    item('allow of an unrequested bit leaves 0x3 unsatisfied',
      d?.wrongBit.granted === false && d?.wrongBit.remaining === 0x2,
      'Open dacl-inspector and run Manual derivation.');
    item('requesting only 0x1 succeeds despite the write deny',
      d?.readOnly.granted === true, 'Open dacl-inspector and run Manual derivation.');
  } else if (mode === 'order') {
    const d = snap.demos?.order;
    item('order-a (deny first): 0x1 granted, 0x2 and 0x3 denied',
      d?.orderA.r1.granted === true && d?.orderA.r2.granted === false
      && d?.orderA.r3.granted === false,
      'Open dacl-inspector and run ACE order.');
    item('order-b (allow first): 0x1, 0x2 and 0x3 all granted (deny never reached)',
      d?.orderB.r1.granted === true && d?.orderB.r2.granted === true
      && d?.orderB.r3.granted === true,
      'Open dacl-inspector and run ACE order.');
    item('report.txt DACL is canonical', d?.reportCanonical === true,
      'Open dacl-inspector and run ACE order.');
    item('icacls /verify ran on the fixture tree',
      audit.some(a => a.action === 'icacls-verify'),
      'Run icacls C:\\WinLab-DACL /verify /T.');
  } else if (mode === 'group-attr') {
    const d = snap.demos?.['group-attr'];
    item('enabled group: allow-only granted, deny-then-allow denied',
      d?.enabled.allowOnly.granted === true && d?.enabled.denyThenAllow.granted === false,
      'Open dacl-inspector and run Group attributes.');
    item('disabled group: allow-only denied, deny-then-allow granted',
      d?.disabled.allowOnly.granted === false && d?.disabled.denyThenAllow.granted === true,
      'Open dacl-inspector and run Group attributes.');
    item('deny-only group: allow-only denied, deny-then-allow denied',
      d?.denyOnly.allowOnly.granted === false && d?.denyOnly.denyThenAllow.granted === false,
      'Open dacl-inspector and run Group attributes.');
    item('filtered labadmin token carries Administrators deny-only',
      audit.some(a => (a.principalName || '').toLowerCase() === 'labadmin'
        && !a.isElevated && a.denyOnlySids.some(s => same(s, ADMIN))),
      'Open dacl-inspector from the ordinary labadmin window.');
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
    item('edit.txt final DACL: WinLabReaders R, no bob ACE',
      ace(snap.edit, readers?.sid, 'allow', 'R') && !ace(snap.edit, bob?.sid),
      'The final edit.txt DACL is not in its expected state.');
    item('alice read edit.txt through the group grant',
      did('read', 'alice', 'edit.txt', true), 'Read edit.txt as alice.');
  } else if (mode === 'maximum-handle') {
    const d = snap.demos?.maximum;
    item('explicit 0x3 on narrow.txt denied, MAXIMUM_ALLOWED returns read-data only',
      d?.explicit.granted === false && d?.maximum.granted === true
      && (d.maximum.grantedMask & 0x1) !== 0 && (d.maximum.grantedMask & 0x2) === 0,
      'Open dacl-inspector and run MAXIMUM_ALLOWED.');
    const opened = idx('handle-open', 'alice', 'handle.txt', true);
    const handleRead = audit.findIndex((a, i) => i > opened && opened >= 0
      && a.action === 'handle-read' && (a.detail || '').toLowerCase().includes('handle.txt') && a.ok);
    item('alice opened handle.txt and read through the handle',
      opened >= 0 && handleRead > opened,
      'Open handle.txt with [System.IO.File]::Open as alice and ReadByte.');
    item('alice grant removed from handle.txt DACL', !ace(snap.handle, alice?.sid),
      'Remove alice from handle.txt while her handle stays open.');
    item('new open of handle.txt denied for alice after removal',
      audit.some((a, i) => i > opened && a.action === 'read'
        && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('handle.txt') && !a.ok),
      'Try Get-Content handle.txt as alice after the removal.');
  } else if (mode === 'types') {
    const d = snap.demos?.types;
    item('mask 0x2 semantics differ per object type',
      d?.semantics.file === 'FILE_WRITE_DATA'
      && d?.semantics.registry === 'KEY_SET_VALUE'
      && d?.semantics.service === 'SERVICE_CHANGE_CONFIG',
      'Open dacl-inspector and run Object types.');
    item('GENERIC_ALL mappings: file/registry/service all differ',
      !!d && d.mapping.file.all === 0x1f01ff && d.mapping.registry.all === 0xf003f
      && d.mapping.service.all === 0xf01ff,
      'Open dacl-inspector and run Object types.');
    item('registry descriptor read (HKLM\\SOFTWARE\\WinLab\\DaclDemo)',
      audit.some(a => a.action === 'get-acl-registry'
        && (a.detail || '').toLowerCase().includes('dacldemo') && a.ok),
      'Run Get-Acl -LiteralPath HKLM:\\SOFTWARE\\WinLab\\DaclDemo.');
    item('service descriptor read (sc.exe sdshow WinLabDemo)',
      audit.some(a => a.action === 'sdshow' && a.ok),
      'Run sc.exe sdshow WinLabDemo.');
  } else if (mode === 'review') {
    const d = snap.demos?.review;
    item('observer: alice read granted, write and read+write denied',
      d?.alice.read.granted === true && d?.alice.write.granted === false
      && d?.alice.readWrite.granted === false,
      'Open dacl-inspector and run Review.');
    item('observer: bob read granted (write deny does not cover read), write denied',
      d?.bob.read.granted === true && d?.bob.write.granted === false
      && d?.bob.readWrite.granted === false,
      'Open dacl-inspector and run Review.');
    item('real reads: alice and bob read review.txt, bob write denied',
      did('read', 'alice', 'review.txt', true) && did('read', 'bob', 'review.txt', true)
      && did('write', 'bob', 'review.txt', false),
      'Read review.txt as both users; try Add-Content as bob.');
    item('bob read grant revoked, deny and readers grant remain',
      !ace(snap.review, bob?.sid, 'allow')
      && ace(snap.review, bob?.sid, 'deny', 'WD')
      && ace(snap.review, readers?.sid, 'allow', 'R'),
      'Remove bob allow ACE from review.txt (icacls /remove:g).');
    const revoked = audit.findIndex(a => a.action === 'icacls-edit'
      && (a.detail || '').toLowerCase().includes('review.txt'));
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
