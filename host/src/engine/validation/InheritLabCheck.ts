import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

export const INHERIT_LAB_CHECK = 'machine.inheritLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'source', 'flags', 'explicit-inherited', 'convert-remove', 'propagation',
    'creator-owner', 'copy-move', 'dacl-sacl', 'investigate', 'restore'
  ])
});

interface AuditEntry {
  action: string; detail: string | null; ok: boolean;
  principalName: string | null; principalSid: string | null;
  isElevated: boolean; policy: number | null; right?: string;
  events?: number[]; sameVolume?: boolean;
}
interface Ace {
  sid: string; type: string; rights: string;
  oi?: boolean; ci?: boolean; io?: boolean; np?: boolean; inherited?: boolean;
}
interface Sec {
  owner?: string; protected?: boolean; aces?: Ace[];
  saclProtected?: boolean; sacl?: Ace[];
}
interface Snapshot {
  audit?: AuditEntry[];
  users?: Array<{ name: string; sid: string }>;
  groups?: Array<{ name: string; sid: string; memberSids: string[] }>;
  tree?: Record<string, Sec | null>;
  events?: Array<{ id: number; level: string; data: Record<string, string> | null }>;
  demos?: { order?: { read?: { granted: boolean }; readWrite?: { granted: boolean; remaining: number }; denyFirst?: { granted: boolean } } };
  policy?: number | null;
}

const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();
const READ = ['R', 'RX', 'M', 'F'];
const WRITE = ['W', 'M', 'F'];

/**
 * Lab 18 (inheritance) checkpoints. Reads the real descriptor tree
 * of C:\WinLab-Inherit / D:\Destination after engine propagation,
 * the operation audit (real reads/writes/Get-Acl/copy/move/auditpol)
 * and Security events, published as lab.inherit. Never command text.
 */
export const checkInheritLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<Snapshot>('lab.inherit');
  if (!machine || !snap || !snap.audit || !snap.tree) {
    item('WS01 inheritance state is available', false,
      'Log on to WS01 and read C:\\WinLab-Inherit\\Department\\Reports\\january.txt first.');
    return done();
  }
  const audit = snap.audit;
  const tree = snap.tree;
  const user = (name: string) => (snap.users ?? []).find(u => u.name.toLowerCase() === name);
  const group = (name: string) => (snap.groups ?? []).find(g => g.name.toLowerCase() === name);
  const alice = user('alice'), bob = user('bob');
  const readers = group('winlabreaders'), editors = group('winlabeditors');
  const sec = (path: string) => tree[path.toLowerCase()] ?? null;
  const base = 'c:\\winlab-inherit';
  const ace = (path: string, sid: string | undefined, pred?: (a: Ace) => boolean) =>
    (sec(path)?.aces ?? []).some(a => same(a.sid, sid) && a.type === 'allow'
      && (pred ? pred(a) : true));
  const effectiveRead = (path: string, sid: string | undefined) =>
    ace(path, sid, a => !a.io && READ.includes(a.rights));
  const did = (action: string, name: string | null, frag: string, ok: boolean) =>
    audit.some(a => a.action === action
      && (name == null || (a.principalName || '').toLowerCase() === name)
      && (a.detail || '').toLowerCase().includes(frag.toLowerCase()) && a.ok === ok);

  if (mode === 'source') {
    item('Department: explicit WinLabReaders RX (OI)(CI)',
      ace(`${base}\\department`, readers?.sid,
        a => !a.inherited && !!a.oi && !!a.ci && a.rights === 'RX'),
      'The rule is defined explicitly on Department.');
    item('Reports and january.txt carry it as inherited (I)',
      ace(`${base}\\department\\reports`, readers?.sid, a => !!a.inherited && !a.io)
      && ace(`${base}\\department\\reports\\january.txt`, readers?.sid,
        a => !!a.inherited && !a.io && !a.oi && !a.ci),
      'Inherited copies are marked I; the file copy has no propagation flags.');
    item('alice (WinLabReaders) read january.txt; descriptor inspected',
      did('read', 'alice', 'january.txt', true)
      && audit.some(a => (a.action === 'get-acl' || a.action === 'inspector') && a.ok),
      'Read january.txt as alice and inspect Get-Acl / Advanced Security.');
  } else if (mode === 'flags') {
    // Expected effective-read matrix from the lesson table.
    const matrix: Record<string, boolean[]> = {
      both: [true, true, true, true, true],
      folderonly: [false, false, true, false, true],
      fileonly: [false, true, false, true, false],
      childrenonly: [false, true, true, true, true],
      onelevel: [true, true, true, false, false]
    };
    const spots = ['', '\\direct.txt', '\\sub', '\\sub\\deep.txt', '\\sub\\deep'];
    for (const [name, expected] of Object.entries(matrix)) {
      const got = spots.map(spot => effectiveRead(`${base}\\flags\\${name}${spot}`, readers?.sid));
      item(`Flags\\${name} effective readers ACE matrix ${expected.map(v => v ? 'Y' : 'N').join('')}`,
        got.every((v, i) => v === expected[i]),
        `Grant the case rule with icacls; got ${got.map(v => v ? 'Y' : 'N').join('')}.`);
    }
    item('FileOnly Sub carries an inherit-only carrier, not a grant',
      ace(`${base}\\flags\\fileonly\\sub`, readers?.sid, a => !!a.io && !!a.oi && !!a.inherited),
      'OI travels through the directory as (IO) so deep files can inherit.');
  } else if (mode === 'explicit-inherited') {
    item('Reports: explicit WinLabEditors M, this folder only',
      ace(`${base}\\department\\reports`, editors?.sid,
        a => !a.inherited && !a.oi && !a.ci && a.rights === 'M'),
      'icacls Reports /grant WS01\\WinLabEditors:(M) (elevated).');
    item('january.txt did not inherit the editors rule; bob read denied',
      !ace(`${base}\\department\\reports\\january.txt`, editors?.sid)
      && did('read', 'bob', 'january.txt', false),
      'No OI/CI means no propagation; test the read as bob.');
    const demo = snap.demos?.order;
    item('observer: explicit allow satisfies READ before inherited deny; READ|WRITE denied',
      !!demo?.read?.granted && demo?.readWrite?.granted === false
      && (demo?.readWrite?.remaining ?? 0) !== 0 && demo?.denyFirst?.granted === false,
      'Open inherit-inspector and run the order experiment.');
  } else if (mode === 'convert-remove') {
    const conv = sec(`${base}\\department\\privateconvert`);
    const rem = sec(`${base}\\department\\privateremove`);
    item('both Private copies are DACL-protected (D:P)',
      conv?.protected === true && rem?.protected === true,
      'icacls /inheritancelevel:d on PrivateConvert, :r on PrivateRemove.');
    item('convert kept readers RX as explicit; remove dropped it',
      ace(`${base}\\department\\privateconvert`, readers?.sid, a => !a.inherited)
      && !ace(`${base}\\department\\privateremove`, readers?.sid),
      'Convert copies inherited ACEs to explicit; remove deletes them.');
    item('alice reads convert test.txt, denied on remove test.txt',
      did('read', 'alice', 'privateconvert\\test.txt', true)
      && did('read', 'alice', 'privateremove\\test.txt', false),
      'Test both files as alice after disabling inheritance.');
  } else if (mode === 'propagation') {
    item('Department gained explicit WinLabEditors RX (OI)(CI)',
      ace(`${base}\\department`, editors?.sid,
        a => !a.inherited && !!a.oi && !!a.ci && a.rights === 'RX'),
      'icacls Department /grant WS01\\WinLabEditors:(OI)(CI)(RX) (elevated).');
    item('Reports inherited it; protected Private copies did not',
      ace(`${base}\\department\\reports`, editors?.sid, a => !!a.inherited)
      && !ace(`${base}\\department\\privateconvert`, editors?.sid)
      && !ace(`${base}\\department\\privateremove`, editors?.sid),
      'Protection is an inheritance boundary for that object.');
    item('new.txt in Reports inherits editors; new.txt in PrivateConvert does not',
      ace(`${base}\\department\\reports\\new.txt`, editors?.sid, a => !!a.inherited)
      && !!sec(`${base}\\department\\privateconvert\\new.txt`)
      && !ace(`${base}\\department\\privateconvert\\new.txt`, editors?.sid),
      'Create new.txt in both folders and compare ACLs.');
  } else if (mode === 'creator-owner') {
    const aliceFile = sec(`${base}\\dropbox\\alice.txt`);
    const bobFile = sec(`${base}\\dropbox\\bob.txt`);
    item('alice.txt owner alice with substituted CREATOR OWNER Modify ACE',
      same(aliceFile?.owner, alice?.sid)
      && ace(`${base}\\dropbox\\alice.txt`, alice?.sid, a => a.rights === 'M' && !!a.inherited)
      && !ace(`${base}\\dropbox\\alice.txt`, 'S-1-3-0'),
      'Create alice.txt as alice; the placeholder resolves to the owner.');
    item('bob.txt owner bob with substituted Modify ACE, no placeholder left',
      same(bobFile?.owner, bob?.sid)
      && ace(`${base}\\dropbox\\bob.txt`, bob?.sid, a => a.rights === 'M' && !!a.inherited)
      && !ace(`${base}\\dropbox\\bob.txt`, 'S-1-3-0'),
      'Create bob.txt as bob.');
    item('own file readable, other file denied (both directions)',
      did('read', 'alice', 'dropbox\\alice.txt', true)
      && did('read', 'alice', 'dropbox\\bob.txt', false)
      && did('read', 'bob', 'dropbox\\bob.txt', true)
      && did('read', 'bob', 'dropbox\\alice.txt', false),
      'Cross-read both files.');
  } else if (mode === 'copy-move') {
    item('copy: Destination\\sample-copy.txt inherited editors, no readers rule',
      ace(`${base}\\destination\\sample-copy.txt`, editors?.sid, a => !!a.inherited)
      && !ace(`${base}\\destination\\sample-copy.txt`, readers?.sid)
      && did('copy', null, 'sample-copy.txt', true),
      'Copy-Item Source\\sample-copy.txt to Destination (new object).');
    item('same-volume move: sample-move.txt kept its readers rule',
      ace(`${base}\\destination\\sample-move.txt`, readers?.sid, a => !a.inherited)
      && audit.some(a => a.action === 'move' && a.sameVolume === true
        && (a.detail || '').toLowerCase().includes('sample-move.txt')),
      'Move-Item within C: keeps the original descriptor.');
    item('cross-volume move: D:\\Destination\\sample-cross.txt inherited editors',
      ace('d:\\destination\\sample-cross.txt', editors?.sid, a => !!a.inherited)
      && !ace('d:\\destination\\sample-cross.txt', readers?.sid)
      && audit.some(a => a.action === 'move' && a.sameVolume === false
        && (a.detail || '').toLowerCase().includes('sample-cross.txt')),
      'Move-Item to D: is copy+delete; the new object inherits there.');
    item('actual reads follow the resulting DACLs (alice copy denied, move ok; bob copy ok)',
      did('read', 'alice', 'destination\\sample-copy.txt', false)
      && did('read', 'alice', 'destination\\sample-move.txt', true)
      && did('read', 'bob', 'destination\\sample-copy.txt', true),
      'Test the three results as alice and bob.');
  } else if (mode === 'dacl-sacl') {
    const child = sec(`${base}\\auditdemo\\child.txt`);
    item('child.txt inherited the success-read audit ACE and readers DACL',
      (child?.sacl ?? []).some(a => same(a.sid, readers?.sid) && a.type === 'success' && !!a.inherited)
      && ace(`${base}\\auditdemo\\child.txt`, readers?.sid, a => !!a.inherited),
      'Create child.txt in AuditDemo and Get-Acl -Audit (elevated).');
    const daclChild = sec(`${base}\\auditparent\\daclchild`);
    const saclChild = sec(`${base}\\auditparent\\saclchild`);
    item('DaclChild: DACL protected only; SaclChild: SACL protected only',
      daclChild?.protected === true && daclChild?.saclProtected !== true
      && saclChild?.saclProtected === true && saclChild?.protected !== true,
      'Disable DACL inheritance on DaclChild, auditing inheritance on SaclChild (keep existing).');
    item('new parent editors rules propagated independently',
      !ace(`${base}\\auditparent\\daclchild`, editors?.sid)
      && (daclChild?.sacl ?? []).some(a => same(a.sid, editors?.sid) && !!a.inherited)
      && ace(`${base}\\auditparent\\saclchild`, editors?.sid, a => !!a.inherited)
      && !(saclChild?.sacl ?? []).some(a => same(a.sid, editors?.sid)),
      'Add editors DACL + audit ACEs on AuditParent after protecting the children.');
    item('alice read of child.txt produced a 4663 (policy + SACL + access)',
      (snap.events ?? []).some(e => e.id === 4663
        && (e.data?.SubjectUserName || '').toLowerCase() === 'alice'
        && (e.data?.ObjectName || '').toLowerCase().includes('auditdemo\\child.txt')),
      'Read child.txt as alice with File System success auditing on.');
  } else if (mode === 'investigate') {
    const cs = `${base}\\casestudy`;
    item('Current inherits readers; Drop protected but kept readers explicit',
      ace(`${cs}\\current\\report.txt`, readers?.sid, a => !!a.inherited)
      && sec(`${cs}\\drop`)?.protected === true
      && ace(`${cs}\\drop`, readers?.sid, a => !a.inherited),
      'Compare protection state and ACE origin on all four.');
    item('Legacy protected with editors rule; Restricted protected, no readers/editors',
      sec(`${cs}\\legacy`)?.protected === true
      && ace(`${cs}\\legacy`, editors?.sid, a => !a.inherited)
      && sec(`${cs}\\restricted`)?.protected === true
      && !ace(`${cs}\\restricted`, readers?.sid) && !ace(`${cs}\\restricted`, editors?.sid),
      'Legacy kept a foreign rule; Restricted removed the inherited grant.');
    item('alice actual reads: Current and Drop ok, Legacy and Restricted denied',
      did('read', 'alice', 'casestudy\\current\\report.txt', true)
      && did('read', 'alice', 'casestudy\\drop\\report.txt', true)
      && did('read', 'alice', 'casestudy\\legacy\\report.txt', false)
      && did('read', 'alice', 'casestudy\\restricted\\report.txt', false),
      'Test all four report.txt files as alice; inspect ACLs as admin.');
  } else if (mode === 'restore') {
    item('File System audit subcategory restored to No Auditing',
      snap.policy === 0 && audit.some(a => a.action === 'auditpol-set' && a.ok),
      'auditpol /set ... /success:disable /failure:disable (elevated).');
    const lastSet = audit.map((a, i) => [a, i] as const)
      .filter(([a]) => a.action === 'auditpol-set' && a.ok).pop()?.[1] ?? -1;
    item('january.txt still readable by alice after restore',
      audit.some((a, i) => i > lastSet && a.action === 'read'
        && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('january.txt') && a.ok),
      'Re-read january.txt as alice; do not clear the Security log.');
    item('group membership intact (alice in readers, bob in editors)',
      (readers?.memberSids ?? []).some(s => same(s, alice?.sid))
      && (editors?.memberSids ?? []).some(s => same(s, bob?.sid)),
      'The preset groups were not dismantled.');
  }
  return done();
};
