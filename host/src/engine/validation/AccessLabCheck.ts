import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

export const ACCESS_LAB_CHECK = 'machine.accessLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'department-permissions', 'modify-not-full', 'inheritance-archive',
    'deny-write', 'owner-administrators', 'review-investigation'
  ])
});

interface FsAce { sid: string; type: string; rights: string; oi?: boolean; ci?: boolean; inherited?: boolean }
interface FsNode {
  type: string; name: string;
  children?: Record<string, FsNode>;
  content?: string;
  security?: { owner?: string; protected?: boolean; aces?: FsAce[] };
}

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
const ADMINS_SID = 'S-1-5-32-544';
const SYSTEM_SID = 'S-1-5-18';
const USERS_SID = 'S-1-5-32-545';
const RESEARCH = 'C:\\WinLab\\Research';
const REVIEW = 'C:\\WinLab\\Review';

/**
 * Lab 04 (Windows file access permissions) checkpoints. Reads the real
 * local SAM (users, ResearchReaders/ResearchEditors membership) and the
 * real NTFS DACLs stored on the C:\WinLab\Research / Review nodes
 * (os.fs plugin state, seeded by js/model/fs.js) — never command
 * history or output text. The same DACL drives actual I/O in the
 * guest, so a passing check means Alice/Bob/Charlie really get the
 * access the lesson describes.
 */
export const checkAccessLab: CustomCheckHandler = async (input, { lab, world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const sam = lab.runtimeState.machines[machineId]?.localSam;
  if (!sam) {
    item('Local SAM available', false, `Machine "${machineId}" has no local SAM state.`);
    return done();
  }
  const user = (name: string) => Object.values(sam.users).find(u => same(u.name, name));
  const group = (name: string) => Object.values(sam.groups).find(g => same(g.name, name));

  const fs = world?.getMachine(machineId)?.getExtensionState<{ drives?: Record<string, FsNode> }>('os.fs');
  const root = fs?.drives?.C;
  if (!root) {
    item('WS01 file system is initialized', false,
      `Open the WS01 desktop first; ${RESEARCH} is seeded when the machine file system is first created.`);
    return done();
  }
  const child = (node: FsNode | undefined, name: string) => node?.children?.[name.toLowerCase()];
  const at = (...segments: string[]) =>
    segments.reduce<FsNode | undefined>((node, segment) => child(node, segment), root);
  const research = at('WinLab', 'Research');
  const note = child(research, 'note.txt');
  const acesOf = (node: FsNode | undefined): FsAce[] => node?.security?.aces ?? [];
  const allow = (node: FsNode | undefined, sid: string | undefined, rights?: string) =>
    !!sid && acesOf(node).some(ace => ace.type === 'allow' && same(ace.sid, sid)
      && (!rights || ace.rights === rights));
  const fixtureMissing = () => {
    item(`${RESEARCH} exists with a DACL`, false,
      `Open the WS01 desktop so ${RESEARCH} is seeded, or reset the lab to restore the fixture.`);
    return done();
  };

  switch (mode) {
    case 'department-permissions': {
      if (!research?.security || !note?.security) return fixtureMissing();
      const readers = group('ResearchReaders');
      const editors = group('ResearchEditors');
      item('ResearchReaders group exists with bob as a member',
        !!readers && !!user('bob') && readers.members.includes(user('bob')!.sid),
        'The preset ResearchReaders group should contain bob; check local group membership.');
      item('ResearchEditors group exists with alice as a member',
        !!editors && !!user('alice') && editors.members.includes(user('alice')!.sid),
        'The preset ResearchEditors group should contain alice; check local group membership.');
      item(`${RESEARCH} grants ResearchReaders Read & execute (OI)(CI)`,
        !!readers && acesOf(research).some(ace => ace.type === 'allow' && same(ace.sid, readers.sid)
          && ace.rights === 'RX' && ace.oi && ace.ci),
        'Grant ResearchReaders:(OI)(CI)RX on C:\\WinLab\\Research (icacls or Security tab Edit).');
      item(`${RESEARCH} grants ResearchEditors Modify (OI)(CI)`,
        !!editors && acesOf(research).some(ace => ace.type === 'allow' && same(ace.sid, editors.sid)
          && ace.rights === 'M' && ace.oi && ace.ci),
        'Grant ResearchEditors:(OI)(CI)M on C:\\WinLab\\Research.');
      item('the original Users Read & execute ACE is removed from Research',
        !allow(research, USERS_SID),
        'Remove the Users ACE (icacls /remove:g *S-1-5-32-545) so charlie no longer reads through Users.');
      item('SYSTEM and Administrators keep Full control on Research',
        allow(research, SYSTEM_SID, 'F') && allow(research, ADMINS_SID, 'F'),
        'Keep SYSTEM and Administrators Full control on C:\\WinLab\\Research.');
      item('note.txt inherited the department permissions (readers RX, editors M, no Users)',
        !!readers && !!editors && allow(note, readers.sid, 'RX') && allow(note, editors.sid, 'M')
          && !allow(note, USERS_SID),
        'note.txt should inherit the new Research DACL; do not set a separate DACL on the file.');
      return done();
    }
    case 'modify-not-full': {
      if (!research?.security || !note?.security) return fixtureMissing();
      const editors = group('ResearchEditors');
      const alice = user('alice');
      item('note.txt owner is Administrators',
        !!note.security.owner && same(note.security.owner, ADMINS_SID),
        'note.txt must stay owned by Administrators for this task; do not take ownership.');
      item('ResearchEditors has Modify, not Full control, on note.txt',
        !!editors && allow(note, editors.sid, 'M') && !allow(note, editors.sid, 'F')
          && !allow(note, alice?.sid, 'F'),
        'Alice (via ResearchEditors) should hold Modify only: she can edit content but cannot change the DACL.');
      item('alice-test.txt was created and deleted again in Research',
        !child(research, 'alice-test.txt'),
        'As alice, create, edit and delete C:\\WinLab\\Research\\alice-test.txt, then check.');
      return done();
    }
    case 'inheritance-archive': {
      if (!research?.security || !note?.security) return fixtureMissing();
      const archive = child(research, 'Archive');
      const old = child(archive, 'old.txt');
      const charlie = user('charlie');
      const readers = group('ResearchReaders');
      const editors = group('ResearchEditors');
      item('Research\\Archive\\old.txt exists', !!old && old.type === 'file',
        'As labadmin, create C:\\WinLab\\Research\\Archive and old.txt inside it (Task 5).');
      item('Archive inheritance is disabled (protected DACL)',
        !!archive?.security?.protected,
        'Disable inheritance on Archive (Advanced Security Settings, or icacls /inheritance:d).');
      item('Archive kept its permissions as explicit ACEs after converting inheritance',
        !!readers && !!editors
          && acesOf(archive).some(ace => ace.type === 'allow' && same(ace.sid, readers.sid) && !ace.inherited)
          && acesOf(archive).some(ace => ace.type === 'allow' && same(ace.sid, editors.sid) && !ace.inherited),
        'Choose "Convert inherited permissions into explicit permissions", not Remove, so Archive keeps readers/editors access.');
      item('charlie was granted Read & execute on Research and inherited it on note.txt',
        !!charlie && allow(research, charlie.sid, 'RX') && allow(note, charlie.sid),
        'Temporarily grant charlie:(OI)(CI)RX on Research, then check before removing it.');
      item('the charlie grant did not propagate into the protected Archive branch',
        !!charlie && !allow(archive, charlie.sid) && !allow(old, charlie.sid),
        'Archive\\old.txt must not gain charlie access through the protected Archive folder.');
      return done();
    }
    case 'deny-write': {
      if (!note?.security) return fixtureMissing();
      const bob = user('bob');
      const editors = group('ResearchEditors');
      item('bob is temporarily a member of ResearchEditors',
        !!bob && !!editors && editors.members.includes(bob.sid),
        'Add bob to ResearchEditors and sign bob in again so the new token carries the group SID; check before cleanup.');
      item('note.txt has an explicit Deny Write ACE for bob',
        !!bob && acesOf(note).some(ace => ace.type === 'deny' && same(ace.sid, bob.sid)
          && (ace.rights === 'W' || ace.rights.split(',').includes('WD')) && !ace.inherited),
        'Add an explicit deny of Write for bob on note.txt (icacls /deny bob:W or Security tab Edit).');
      item('bob still has a Read path to note.txt (deny Write does not deny Read)',
        !!bob && (allow(note, bob.sid) || allow(note, group('ResearchReaders')?.sid, 'RX')),
        'Keep the ResearchReaders Read & execute ACE; only Write is denied.');
      return done();
    }
    case 'owner-administrators': {
      if (!note?.security) return fixtureMissing();
      item('note.txt owner is Administrators (alice can modify content without owning it)',
        !!note.security.owner && same(note.security.owner, ADMINS_SID),
        'Check the owner in Advanced Security Settings or (Get-Acl).Owner; do not change it.');
      return done();
    }
    case 'review-investigation': {
      const review = at('WinLab', 'Review');
      const bob = user('bob');
      const charlie = user('charlie');
      if (!review?.security) {
        item(`${REVIEW} exists with a DACL`, false,
          `Open the WS01 desktop so ${REVIEW} is seeded, or reset the lab to restore the fixture.`);
        return done();
      }
      const pub = child(review, 'public.txt');
      const draft = child(review, 'draft.txt');
      const archive = child(review, 'archive');
      const old = child(archive, 'old.txt');
      item('bob can list Review but the Review ACE does not inherit to files',
        !!bob && acesOf(review).some(ace => ace.type === 'allow' && same(ace.sid, bob.sid) && !ace.oi && !ace.ci),
        'The seeded Review DACL grants bob this-folder-only access; reset the lab if it was changed.');
      item('public.txt grants bob Read and its content is intact',
        !!bob && allow(pub, bob.sid, 'R') && (pub?.content ?? '').includes('public review content'),
        'public.txt is read-only for bob; do not modify or delete it.');
      item('draft.txt grants bob Modify and contains the appended review-test line',
        !!bob && allow(draft, bob.sid, 'M') && (draft?.content ?? '').includes('review-test'),
        'As bob, append review-test to C:\\WinLab\\Review\\draft.txt (the only permitted write).');
      item('archive is protected and grants neither bob nor charlie',
        !!archive?.security?.protected && !allow(archive, bob?.sid) && !allow(old, bob?.sid)
          && !allow(old, charlie?.sid),
        'archive\\old.txt is administrators/SYSTEM only; do not grant bob or charlie access to it.');
      item('the temporary charlie grant on Research was removed after Task 5',
        !allow(research, charlie?.sid),
        'Remove the temporary charlie ACE from C:\\WinLab\\Research (icacls /remove:g charlie).');
      item('bob was removed from ResearchEditors and the Deny ACE cleaned up after Task 6',
        !!bob && !group('ResearchEditors')?.members.includes(bob.sid)
          && !acesOf(note).some(ace => ace.type === 'deny' && same(ace.sid, bob.sid)),
        'After Task 6, remove bob from ResearchEditors and delete his Deny ACE on note.txt.');
      return done();
    }
  }
};
