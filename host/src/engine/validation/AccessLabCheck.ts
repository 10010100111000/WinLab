import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, fileOps, findFrom, fsFileText, fsState, sameText,
  type FsNode
} from './labAudit';

export const ACCESS_LAB_CHECK = 'machine.accessLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'bob-read-write', 'descriptor-gui', 'department-permissions',
    'modify-not-full', 'inheritance-archive', 'deny-write',
    'owner-administrators', 'effective-access', 'review-investigation'
  ])
});

const ADMINS_SID = 'S-1-5-32-544';
const SYSTEM_SID = 'S-1-5-18';
const USERS_SID = 'S-1-5-32-545';
const RESEARCH = 'C:\\WinLab\\Research';
const NOTE = `${RESEARCH}\\note.txt`;
const REVIEW = 'C:\\WinLab\\Review';
const ANSWERS = 'C:\\Users\\labadmin\\lab04-answers.txt';
const BOB_RECORD = 'C:\\Users\\bob\\lab04-investigation.txt';

/**
 * Lab 04 (file access permissions) checkpoints. DACL state is read
 * from the real SAM + os.fs descriptors; the experiential parts
 * (bob reads but cannot write, alice creates/deletes but cannot
 * change the DACL, charlie reaches note.txt but not Archive, bob's
 * Deny Write in action, the review investigation) are proven by the
 * file-operation audit (lab.fileOps) with the acting principal, so a
 * passing check means those accesses really happened under those
 * tokens. The investigation record is a submission file checked
 * against the live fixture DACLs.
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
  const user = (name: string) => Object.values(sam.users).find(u => sameText(u.name, name));
  const group = (name: string) => Object.values(sam.groups).find(g => sameText(g.name, name));
  const fs = fsState(world, machineId);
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
  const acesOf = (node: FsNode | undefined) => node?.security?.aces ?? [];
  const allow = (node: FsNode | undefined, sid: string | undefined, rights?: string) =>
    !!sid && acesOf(node).some(ace => ace.type === 'allow' && sameText(ace.sid, sid)
      && (!rights || ace.rights === rights));
  const ops = fileOps(world, machineId);
  const did = (action: string[], path: string, principal: string, ok: boolean, from = 0) =>
    findFrom(ops, from, entry => action.includes(entry.action) && entry.ok === ok
      && sameText(entry.detail, path) && sameText(entry.principalName, principal));
  const fixtureMissing = () => {
    item(`${RESEARCH} exists with a DACL`, false,
      `Open the WS01 desktop so ${RESEARCH} is seeded, or reset the lab to restore the fixture.`);
    return done();
  };

  switch (mode) {
    case 'bob-read-write': {
      if (!note?.security) return fixtureMissing();
      item('bob actually read note.txt successfully',
        did(['read'], NOTE, 'bob', true) >= 0,
        'Sign in as bob and read C:\\WinLab\\Research\\note.txt (Get-Content).');
      item('bob actually tried to write note.txt and was denied',
        did(['write', 'append'], NOTE, 'bob', false) >= 0,
        'As bob, Add-Content to note.txt must fail with Access is denied.');
      item('note.txt content is unchanged by the denied write',
        (note.content ?? '').includes('Research draft') && !(note.content ?? '').includes('Bob edit'),
        'The denied append must not change the file.');
      return done();
    }
    case 'descriptor-gui': {
      if (!note?.security) return fixtureMissing();
      item('The security descriptor of note.txt was inspected (Get-Acl / Security tab)',
        did(['get-acl'], NOTE, 'labadmin', true) >= 0,
        'As labadmin run Get-Acl on note.txt and open Properties > Security > Advanced.');
      item('note.txt grants BUILTIN\\Users Read & execute through an inherited ACE',
        acesOf(note).some(ace => ace.type === 'allow' && sameText(ace.sid, USERS_SID)
          && ace.rights === 'RX' && !!ace.inherited),
        'This inherited Users ACE is why bob can read without being named.');
      item('note.txt owner is Administrators',
        sameText(note.security.owner, ADMINS_SID),
        'Check the owner in Advanced Security Settings or (Get-Acl).Owner.');
      return done();
    }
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
        !!readers && acesOf(research).some(ace => ace.type === 'allow' && sameText(ace.sid, readers.sid)
          && ace.rights === 'RX' && ace.oi && ace.ci),
        'Grant ResearchReaders:(OI)(CI)RX on C:\\WinLab\\Research (icacls or Security tab Edit).');
      item(`${RESEARCH} grants ResearchEditors Modify (OI)(CI)`,
        !!editors && acesOf(research).some(ace => ace.type === 'allow' && sameText(ace.sid, editors.sid)
          && ace.rights === 'M' && ace.oi && ace.ci),
        'Grant ResearchEditors:(OI)(CI)M on C:\\WinLab\\Research.');
      item('the original Users Read & execute ACE is removed from Research',
        !allow(research, USERS_SID),
        'Remove the Users ACE (icacls /remove:g *S-1-5-32-545) so charlie no longer reads through Users.');
      item('SYSTEM and Administrators keep Full control on Research',
        allow(research, SYSTEM_SID, 'F') && allow(research, ADMINS_SID, 'F'),
        'Keep SYSTEM and Administrators Full control on C:\\WinLab\\Research.');
      item('note.txt inherited the department permissions (inherited readers RX, editors M, no Users)',
        !!readers && !!editors
          && acesOf(note).some(ace => ace.type === 'allow' && sameText(ace.sid, readers.sid)
            && ace.rights === 'RX' && !!ace.inherited)
          && acesOf(note).some(ace => ace.type === 'allow' && sameText(ace.sid, editors.sid)
            && ace.rights === 'M' && !!ace.inherited)
          && !allow(note, USERS_SID),
        'note.txt must inherit the new Research DACL (ACE marked inherited); '
        + 'setting the same rights explicitly on the file does not pass.');
      return done();
    }
    case 'modify-not-full': {
      if (!research?.security || !note?.security) return fixtureMissing();
      const editors = group('ResearchEditors');
      const alice = user('alice');
      item('note.txt owner is Administrators',
        sameText(note.security.owner, ADMINS_SID),
        'note.txt must stay owned by Administrators for this task; do not take ownership.');
      item('ResearchEditors has Modify, not Full control, on note.txt',
        !!editors && allow(note, editors.sid, 'M') && !allow(note, editors.sid, 'F')
          && !allow(note, alice?.sid, 'F'),
        'Alice (via ResearchEditors) should hold Modify only.');
      const testFile = `${RESEARCH}\\alice-test.txt`;
      const created = did(['write', 'append'], testFile, 'alice', true);
      item('alice actually created alice-test.txt in Research', created >= 0,
        'Sign in as alice and create C:\\WinLab\\Research\\alice-test.txt.');
      item('alice actually deleted alice-test.txt again',
        created >= 0 && did(['delete'], testFile, 'alice', true, created + 1) >= 0
          && !child(research, 'alice-test.txt'),
        'As alice, edit then delete alice-test.txt; check after deletion.');
      item('alice tried to change the note.txt DACL and was denied (Modify is not Full control)',
        did(['security-edit'], NOTE, 'alice', false) >= 0,
        'As alice, try icacls C:\\WinLab\\Research\\note.txt /grant alice:F — '
        + 'it must fail because Modify does not include WRITE_DAC.');
      return done();
    }
    case 'inheritance-archive': {
      if (!research?.security || !note?.security) return fixtureMissing();
      const archive = child(research, 'Archive');
      const old = child(archive, 'old.txt');
      const charlie = user('charlie');
      const readers = group('ResearchReaders');
      const editors = group('ResearchEditors');
      item('Research\\Archive\\old.txt exists with its content',
        !!old && old.type === 'file' && (old.content ?? '').includes('old research'),
        "As labadmin, create Archive and old.txt containing 'old research' (Task 5).");
      item('Archive inheritance is disabled (protected DACL)',
        !!archive?.security?.protected,
        'Disable inheritance on Archive (Advanced Security Settings, or icacls /inheritance:d).');
      item('Archive kept readers RX / editors M as explicit ACEs after converting inheritance',
        !!readers && !!editors
          && acesOf(archive).some(ace => ace.type === 'allow' && sameText(ace.sid, readers.sid)
            && ace.rights === 'RX' && !ace.inherited)
          && acesOf(archive).some(ace => ace.type === 'allow' && sameText(ace.sid, editors.sid)
            && ace.rights === 'M' && !ace.inherited),
        'Choose "Convert inherited permissions into explicit permissions", not Remove.');
      item('charlie was granted Read & execute on Research and inherited it on note.txt',
        !!charlie && allow(research, charlie.sid, 'RX')
          && acesOf(note).some(ace => ace.type === 'allow' && sameText(ace.sid, charlie.sid)
            && !!ace.inherited),
        'Temporarily grant charlie:(OI)(CI)RX on Research, then check before removing it.');
      item('the charlie grant did not propagate into the protected Archive branch',
        !!charlie && !allow(archive, charlie.sid) && !allow(old, charlie.sid),
        'Archive\\old.txt must not gain charlie access through the protected Archive folder.');
      const grantedAt = findFrom(ops, 0, entry => entry.action === 'security-edit' && entry.ok
        && sameText(entry.detail, RESEARCH)
        && (entry.newSddl ?? '').toLowerCase().includes((charlie?.sid ?? 'charlie').toLowerCase()));
      item('charlie actually read note.txt but was denied Archive\\old.txt',
        grantedAt >= 0
          && did(['read'], NOTE, 'charlie', true, grantedAt + 1) >= 0
          && did(['read'], `${RESEARCH}\\Archive\\old.txt`, 'charlie', false, grantedAt + 1) >= 0,
        'After the temporary grant, sign in as charlie: note.txt reads, '
        + 'Archive\\old.txt is denied. Check before removing the grant.');
      return done();
    }
    case 'deny-write': {
      if (!note?.security) return fixtureMissing();
      const bob = user('bob');
      const editors = group('ResearchEditors');
      item('bob is temporarily a member of ResearchEditors',
        !!bob && !!editors && editors.members.includes(bob.sid),
        'Add bob to ResearchEditors and sign bob in again so the new token carries '
        + 'the group SID; check before cleanup.');
      item('note.txt has an explicit Deny Write ACE for bob',
        !!bob && acesOf(note).some(ace => ace.type === 'deny' && sameText(ace.sid, bob.sid)
          && (ace.rights === 'W' || ace.rights.split(',').includes('WD')) && !ace.inherited),
        'Add an explicit deny of Write for bob on note.txt (icacls /deny bob:W or Security tab Edit).');
      item('bob still has a Read path to note.txt (deny Write does not deny Read)',
        !!bob && (allow(note, bob.sid) || allow(note, group('ResearchReaders')?.sid, 'RX')),
        'Keep the ResearchReaders Read & execute ACE; only Write is denied.');
      const denyAt = findFrom(ops, 0, entry => entry.action === 'security-edit' && entry.ok
        && sameText(entry.detail, NOTE)
        && (entry.newSddl ?? '').toLowerCase().includes((bob?.sid ?? 'bob').toLowerCase()));
      item('After the Deny ACE, bob read note.txt but appending was denied',
        denyAt >= 0
          && did(['read'], NOTE, 'bob', true, denyAt + 1) >= 0
          && did(['write', 'append'], NOTE, 'bob', false, denyAt + 1) >= 0,
        'Sign bob in again (new token with ResearchEditors), read note.txt, '
        + 'then Add-Content must fail. Check before cleanup.');
      return done();
    }
    case 'owner-administrators': {
      if (!note?.security) return fixtureMissing();
      const bob = user('bob'), charlie = user('charlie');
      item('Task 6 cleanup done: bob out of ResearchEditors, Deny ACE removed',
        !!bob && !group('ResearchEditors')?.members.includes(bob.sid)
          && !acesOf(note).some(ace => ace.type === 'deny' && sameText(ace.sid, bob.sid)),
        'Remove bob from ResearchEditors and delete his Deny ACE '
        + '(icacls C:\\WinLab\\Research\\note.txt /remove:d bob).');
      item('Task 5 temporary charlie grant removed from Research',
        !allow(research, charlie?.sid),
        'Remove the temporary charlie ACE (icacls C:\\WinLab\\Research /remove:g charlie).');
      item('note.txt owner is Administrators (alice can modify content without owning it)',
        sameText(note.security.owner, ADMINS_SID),
        'Check the owner in Advanced Security Settings or (Get-Acl).Owner; do not change it.');
      item('Owner was actually queried after cleanup',
        did(['get-acl'], NOTE, 'labadmin', true) >= 0,
        'Run (Get-Acl -LiteralPath C:\\WinLab\\Research\\note.txt).Owner as labadmin.');
      return done();
    }
    case 'effective-access': {
      const line = answerLine(fsFileText(fs, ANSWERS), 'T8');
      item('Answers record the effective-access evidence chain for bob and alice',
        containsAll(line, ['bob', 'alice', ADMINS_SID])
          && /(read|读取)/i.test(line ?? '') && /(write|modify|写入|修改)/i.test(line ?? ''),
        `Write e.g. "T8 owner ${ADMINS_SID} bob read yes write no, alice modify yes" into ${ANSWERS} `
        + 'after comparing Effective Access for bob and alice.');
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
        !!bob && acesOf(review).some(ace => ace.type === 'allow' && sameText(ace.sid, bob.sid) && !ace.oi && !ace.ci),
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
      item('bob actually read public.txt, appended draft.txt, and was denied archive\\old.txt',
        did(['read'], `${REVIEW}\\public.txt`, 'bob', true) >= 0
          && did(['write', 'append'], `${REVIEW}\\draft.txt`, 'bob', true) >= 0
          && did(['read'], `${REVIEW}\\archive\\old.txt`, 'bob', false) >= 0,
        'Investigate as bob: read public.txt, append review-test to draft.txt, '
        + 'and attempt archive\\old.txt (denied). Appending as labadmin does not pass.');
      const record = fsFileText(fs, BOB_RECORD);
      item(`Investigation record exists at ${BOB_RECORD}`,
        record != null && record.trim().length > 0,
        `Write the record to ${BOB_RECORD} (bob cannot create files inside Review itself).`);
      item('Record covers public.txt, draft.txt and archive\\old.txt with ACE evidence',
        containsAll(record, ['public.txt', 'draft.txt', 'old.txt'])
          && /(explicit|显式|inherited|继承)/i.test(record ?? '')
          && containsAll(record, [bob?.sid ?? 'bob']),
        'For each file record read result, write judgement, the ACE (rights, '
        + 'explicit or inherited) and bob\'s SID.');
      item('the temporary charlie grant on Research was removed after Task 5',
        !allow(research, charlie?.sid),
        'Remove the temporary charlie ACE from C:\\WinLab\\Research (icacls /remove:g charlie).');
      item('bob was removed from ResearchEditors and the Deny ACE cleaned up after Task 6',
        !!bob && !group('ResearchEditors')?.members.includes(bob.sid)
          && !acesOf(note).some(ace => ace.type === 'deny' && sameText(ace.sid, bob.sid)),
        'After Task 6, remove bob from ResearchEditors and delete his Deny ACE on note.txt.');
      return done();
    }
  }
};
