import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

export const MIC_LAB_CHECK = 'machine.micLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'identity', 'processes', 'label-location', 'no-write-up',
    'no-read-execute', 'set-label', 'mic-vs-dacl', 'uac-uipi',
    'investigate', 'restore'
  ])
});

interface AuditEntry {
  action: string; detail: string | null; ok: boolean;
  principalName: string | null; principalSid: string | null;
  denyOnlySids?: string[]; integrityLevel: string | null;
  integrityRid?: number | null; isElevated: boolean;
  probe?: string; integrity?: string | null; integrityPolicy?: number | null;
  right?: string;
  processes?: Array<{ pid: number; image: string; user: string; sessionId: number }>;
}
interface Ace { sid: string; type: string; rights: string; io?: boolean }
interface Sec {
  owner?: string; protected?: boolean; aces?: Ace[];
  sacl?: Ace[]; integrity?: string; integrityPolicy?: number;
}
interface Snapshot {
  audit?: AuditEntry[];
  users?: Array<{ name: string; sid: string }>;
  groups?: Array<{ name: string; sid: string; memberSids: string[] }>;
  tree?: Record<string, Sec | null>;
  contents?: Record<string, string | null>;
  demos?: {
    execute?: { nwMedium: boolean; nxMedium: boolean; nxLow: boolean; nxHigh: boolean };
    tokens?: Array<{ name: string; sid: string; integrityLevel: string; integrityRid: number }>;
    uipi?: { lowToHighMessageBlocked: boolean; highToLowMessageBlocked: boolean };
  };
}

const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();
const ADMIN = 'S-1-5-32-544';

/**
 * Lab 19 (MIC) checkpoints. Reads the real descriptors/contents of
 * C:\WinLab-MIC, the operation audit (whoami token facts, real
 * reads/appends, icacls label edits, MIC Probe batches) and probe
 * demos, published as lab.mic. Never command text.
 */
export const checkMicLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<Snapshot>('lab.mic');
  if (!machine || !snap || !snap.audit || !snap.tree) {
    item('WS01 MIC state is available', false,
      'Log on to WS01 and run whoami /groups first.');
    return done();
  }
  const audit = snap.audit;
  const tree = snap.tree;
  const contents = snap.contents ?? {};
  const user = (name: string) => (snap.users ?? []).find(u => u.name.toLowerCase() === name);
  const alice = user('alice'), bob = user('bob'), labadmin = user('labadmin');
  const sec = (file: string) => tree[('c:\\winlab-mic\\' + file).toLowerCase()] ?? null;
  const content = (file: string) => contents[('c:\\winlab-mic\\' + file).toLowerCase()] ?? '';
  const aliceRights = (file: string) =>
    (sec(file)?.aces ?? []).find(a => same(a.sid, alice?.sid) && a.type === 'allow')?.rights;
  const labelOf = (file: string) => sec(file)?.integrity ?? null;
  const policyOf = (file: string) => sec(file)?.integrityPolicy ?? 1;
  const did = (action: string, name: string | null, frag: string, ok: boolean,
    extra?: (a: AuditEntry) => boolean) =>
    audit.some(a => a.action === action
      && (name == null || (a.principalName || '').toLowerCase() === name)
      && (a.detail || '').toLowerCase().includes(frag.toLowerCase()) && a.ok === ok
      && (!extra || extra(a)));
  const whoami = (level: string, elevated: boolean, frag = '') =>
    did('whoami', 'labadmin', frag, true,
      a => a.integrityLevel === level && a.isElevated === elevated
        && same(a.principalSid, labadmin?.sid));
  const probe = (action: string, file: string, ok: boolean, probeName = 'alice-Low') =>
    did(action, null, file, ok, a => a.probe === probeName);

  if (mode === 'identity') {
    item('labadmin filtered token is Medium with Administrators deny-only (whoami /user + /groups)',
      whoami('Medium', false, '/user') && whoami('Medium', false, '/groups')
      && audit.some(a => a.action === 'whoami' && a.integrityLevel === 'Medium'
        && (a.detail || '').includes('/groups')
        && (a.denyOnlySids ?? []).some(s => same(s, ADMIN))),
      'Run whoami /user and whoami /groups in the normal labadmin window.');
    item('labadmin elevated token is High with the same user SID (whoami /user + /groups)',
      whoami('High', true, '/user') && whoami('High', true, '/groups'),
      'Elevate with Start-Process powershell -Verb RunAs and run whoami /user + /groups again.');
  } else if (mode === 'processes') {
    const tokens = snap.demos?.tokens ?? [];
    item('alice Low teaching token recorded (RID 4096, alice SID)',
      tokens.some(t => same(t.sid, alice?.sid) && t.integrityLevel === 'Low' && t.integrityRid === 4096),
      'Open mic-probe and click Show tokens / UIPI.');
    item('alice Medium and desktop tokens recorded for contrast',
      tokens.some(t => same(t.sid, alice?.sid) && t.integrityLevel === 'Medium' && t.integrityRid === 8192)
      && tokens.length >= 3,
      'Open mic-probe and click Show tokens / UIPI.');
    item('labadmin Medium and High whoami /groups facts recorded',
      whoami('Medium', false, '/groups') && whoami('High', true, '/groups'),
      'Run whoami /groups in both labadmin windows.');
    item('Get-Process observed a real PowerShell process (PID/SessionId)',
      audit.some(a => a.action === 'get-process' && a.ok
        && (a.processes ?? []).some(pr => /powershell/i.test(pr.image) && pr.pid > 0)),
      'Run Get-Process -Id $PID in a PowerShell window.');
  } else if (mode === 'label-location') {
    item('five teaching labels: Low/Medium/High/High+NR/unlabeled',
      labelOf('low.txt') === 'Low' && labelOf('medium.txt') === 'Medium'
      && labelOf('high.txt') === 'High' && policyOf('high.txt') === 1
      && labelOf('private.txt') === 'High' && policyOf('private.txt') === 3
      && labelOf('unlabeled.txt') === null,
      'The fixture labels are not in their initial state; reset the lab if they were changed.');
    item('same DACL (alice Modify) on the five files',
      ['low.txt', 'medium.txt', 'high.txt', 'private.txt', 'unlabeled.txt']
        .every(f => aliceRights(f) === 'M'),
      'alice should hold Modify on all five teaching files.');
    item('all five descriptors inspected (icacls / Get-Acl per file)',
      ['low.txt', 'medium.txt', 'high.txt', 'private.txt', 'unlabeled.txt']
        .every(f => did('get-acl', null, f, true)),
      'Run icacls on each of low/medium/high/private/unlabeled.txt.');
  } else if (mode === 'no-write-up') {
    item('alice (Medium) reads high.txt but append is denied by NW',
      did('read', 'alice', 'high.txt', true, a => a.integrityLevel === 'Medium')
      && did('write', 'alice', 'high.txt', false, a => a.integrityLevel === 'Medium'),
      'In alice PowerShell: Get-Content high.txt, then Add-Content high.txt.');
    item('elevated labadmin (High) appends high.txt',
      did('write', 'labadmin', 'high.txt', true, a => a.integrityLevel === 'High'),
      'Append high.txt from the elevated window.');
    item('alice Low probe reads Low/Medium/High/unlabeled (NW does not block read)',
      ['low.txt', 'medium.txt', 'high.txt', 'unlabeled.txt']
        .every(f => probe('probe-read', f, true)),
      'Open mic-probe and click Run alice Low probe.');
    item('alice Low probe read of private.txt denied by NR',
      probe('probe-read', 'private.txt', false),
      'Open mic-probe and click Run alice Low probe.');
    item('alice Low probe appends only low.txt; Medium/High/unlabeled denied',
      probe('probe-write', 'low.txt', true)
      && probe('probe-write', 'medium.txt', false)
      && probe('probe-write', 'high.txt', false)
      && probe('probe-write', 'unlabeled.txt', false),
      'Open mic-probe and click Run alice Low probe.');
  } else if (mode === 'no-read-execute') {
    item('alice (Medium) read of private.txt (High NW+NR) is denied',
      did('read', 'alice', 'private.txt', false, a => a.integrityLevel === 'Medium'),
      'In alice PowerShell: Get-Content private.txt.');
    item('elevated labadmin (High) reads private.txt',
      did('read', 'labadmin', 'private.txt', true, a => a.integrityLevel === 'High'),
      'Read private.txt from the elevated window.');
    const ex = snap.demos?.execute;
    item('execute demo: NW allows Medium, NW+NX denies Medium/Low, allows High',
      !!ex && ex.nwMedium && !ex.nxMedium && !ex.nxLow && ex.nxHigh,
      'Open mic-probe and click Run execute demo.');
  } else if (mode === 'set-label') {
    item('alice (Modify, no WRITE_OWNER) relabel attempt on medium.txt was denied',
      did('security-edit', 'alice', 'medium.txt', false,
        a => a.right === 'WRITE_OWNER' && same(a.principalSid, alice?.sid)),
      'In alice PowerShell: icacls medium.txt /setintegritylevel L (must be denied).');
    const edits = audit.filter(a => a.action === 'security-edit' && a.ok
      && (a.detail || '').toLowerCase().includes('medium.txt'));
    const toLow = edits.findIndex(a => a.integrity === 'Low');
    const toMedium = edits.findIndex((a, i) => i > toLow && a.integrity === 'Medium');
    item('elevated labadmin changed medium.txt label to Low, then restored Medium',
      toLow >= 0 && toMedium > toLow && labelOf('medium.txt') === 'Medium'
      && edits[toLow].principalName?.toLowerCase() === 'labadmin'
      && edits[toLow].isElevated && edits[toLow].integrityLevel === 'High'
      && edits[toMedium].principalName?.toLowerCase() === 'labadmin'
      && edits[toMedium].isElevated,
      'Elevated: icacls medium.txt /setintegritylevel L, later /setintegritylevel M.');
    item('alice Low probe append to medium.txt succeeded while Low, denied after restore',
      (() => {
        const writes = audit.map((a, i) => ({ a, i })).filter(({ a }) =>
          a.action === 'probe-write' && a.probe === 'alice-Low'
          && (a.detail || '').toLowerCase().includes('medium.txt'));
        const lowEditAt = audit.findIndex(a => a.action === 'security-edit'
          && (a.detail || '').toLowerCase().includes('medium.txt') && a.integrity === 'Low');
        const medEditAt = audit.findIndex((a, i) => i > lowEditAt
          && a.action === 'security-edit'
          && (a.detail || '').toLowerCase().includes('medium.txt') && a.integrity === 'Medium');
        return writes.some(({ a, i }) => a.ok && i > lowEditAt && (medEditAt < 0 || i < medEditAt))
          && writes.some(({ a, i }) => !a.ok && medEditAt >= 0 && i > medEditAt);
      })(),
      'Run the alice Low probe after each label change.');
    item('DACL unchanged by label edits (alice still Modify on medium.txt)',
      aliceRights('medium.txt') === 'M',
      'icacls medium.txt should still show alice (M).');
  } else if (mode === 'mic-vs-dacl') {
    item('alice append denied-low.txt denied (MIC passes, DACL Read only)',
      did('write', 'alice', 'denied-low.txt', false)
      && labelOf('denied-low.txt') === 'Low' && aliceRights('denied-low.txt') === 'R',
      'In alice PowerShell: Add-Content denied-low.txt.');
    item('alice append low.txt succeeds (MIC and DACL both allow)',
      did('write', 'alice', 'low.txt', true),
      'In alice PowerShell: Add-Content low.txt.');
    item('bob High teaching token still denied by DACL on low.txt',
      probe('probe-read', 'low.txt', false, 'bob-High')
      && probe('probe-write', 'low.txt', false, 'bob-High')
      && !(sec('low.txt')?.aces ?? []).some(a => same(a.sid, bob?.sid)),
      'Open mic-probe and click Run bob High probe.');
  } else if (mode === 'uac-uipi') {
    item('whoami /all recorded for filtered and elevated labadmin',
      did('whoami', 'labadmin', '/all', true, a => a.integrityLevel === 'Medium')
      && did('whoami', 'labadmin', '/all', true, a => a.integrityLevel === 'High'),
      'Run whoami /all in both labadmin windows.');
    item('filtered token keeps Administrators deny-only (UAC is more than the label)',
      audit.some(a => a.action === 'whoami' && a.integrityLevel === 'Medium'
        && (a.denyOnlySids ?? []).some(s => same(s, ADMIN)))
      && audit.some(a => a.action === 'whoami' && a.integrityLevel === 'High'
        && !(a.denyOnlySids ?? []).some(s => same(s, ADMIN))),
      'Compare whoami /groups in both windows.');
    item('token-inspector viewed (TokenIntegrityLevel / TokenMandatoryPolicy)',
      did('token-inspector', null, 'open', true),
      'Open token-inspector.');
    item('UIPI boundary recorded (Low->High blocked, High->Low not)',
      snap.demos?.uipi?.lowToHighMessageBlocked === true
      && snap.demos?.uipi?.highToLowMessageBlocked === false,
      'Open mic-probe and click Show tokens / UIPI.');
  } else if (mode === 'investigate') {
    item('report-a: alice reads, append denied (High label, Modify DACL)',
      did('read', 'alice', 'report-a.txt', true)
      && did('write', 'alice', 'report-a.txt', false)
      && labelOf('report-a.txt') === 'High' && aliceRights('report-a.txt') === 'M',
      'alice: Get-Content and Add-Content report-a.txt.');
    item('report-b: alice reads, append denied (Low label, Read-only DACL)',
      did('read', 'alice', 'report-b.txt', true)
      && did('write', 'alice', 'report-b.txt', false)
      && labelOf('report-b.txt') === 'Low' && aliceRights('report-b.txt') === 'R',
      'alice: Get-Content and Add-Content report-b.txt.');
    item('report-c: alice reads and appends (Medium label, Modify DACL)',
      did('read', 'alice', 'report-c.txt', true)
      && did('write', 'alice', 'report-c.txt', true)
      && content('report-c.txt').includes('Report C'),
      'alice: Get-Content and Add-Content report-c.txt.');
    item('report-a/b/c descriptors inspected (icacls / Get-Acl per file)',
      ['report-a.txt', 'report-b.txt', 'report-c.txt']
        .every(f => did('get-acl', null, f, true)),
      'Run icacls on report-a.txt, report-b.txt and report-c.txt.');
    item('elevated labadmin appends report-a.txt (contrast, permissions untouched)',
      did('write', 'labadmin', 'report-a.txt', true, a => a.integrityLevel === 'High'),
      'Append report-a.txt from the elevated window; do not edit its ACL.');
  } else if (mode === 'restore') {
    item('medium.txt restored to Medium NW with alice Modify',
      labelOf('medium.txt') === 'Medium' && policyOf('medium.txt') === 1
      && aliceRights('medium.txt') === 'M'
      && content('medium.txt').includes('Medium report'),
      'icacls medium.txt should show Medium (NW) and alice (M).');
    item('teaching labels intact (Low/High/High+NR/unlabeled)',
      labelOf('low.txt') === 'Low' && labelOf('high.txt') === 'High'
      && labelOf('private.txt') === 'High' && policyOf('private.txt') === 3
      && labelOf('unlabeled.txt') === null,
      'Do not relabel the other teaching files.');
    item('all five DACLs intact (alice Modify) and re-inspected',
      ['low.txt', 'medium.txt', 'high.txt', 'private.txt', 'unlabeled.txt']
        .every(f => aliceRights(f) === 'M' && did('get-acl', null, f, true)),
      'Run icacls on each of the five teaching files; alice must keep Modify.');
    item('alice still reads medium.txt',
      did('read', 'alice', 'medium.txt', true),
      'In alice PowerShell: Get-Content medium.txt.');
  }
  return done();
};
