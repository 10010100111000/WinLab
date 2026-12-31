import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, fileOps, findFrom, fsFileText, fsNodeAt,
  fsState, samAudit, sameText
} from './labAudit';

export const SID_LAB_CHECK = 'machine.sidLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'identity-sid', 'sid-structure', 'compare-accounts', 'builtin-identities',
    'renamed-anna', 'acl-anna', 'acl-alice', 'recreated-alice',
    'users-group-grant', 'local-vs-domain', 'investigation'
  ])
});

const ADMINS_SID = 'S-1-5-32-544';
const USERS_SID = 'S-1-5-32-545';
const SYSTEM_SID = 'S-1-5-18';
const EVERYONE_SID = 'S-1-1-0';
const ANSWERS = 'C:\\Users\\labadmin\\lab02-answers.txt';
const INVESTIGATION = 'C:\\Users\\labadmin\\investigation.txt';
const NOTE = 'C:\\WinLab-SID\\note.txt';

/**
 * Lab 02 (SID) checkpoints. Observation tasks submit concrete SID
 * values in lab02-answers.txt, compared against the live SAM.
 * Sequence tasks bind identity through the SAM operation audit
 * (lab.sam): rename must be a recorded rename of the same SID
 * (delete+create a fresh anna fails), and delete+recreate must show
 * the deleted SID matching the stale ACE and the created SID
 * matching the new account. File reads are proven by the
 * file-operation audit (lab.fileOps) with the reader's principal
 * SID, so "actually read it as anna/alice" is checked, not assumed.
 */
export const checkSidLab: CustomCheckHandler = async (input, { lab, world }) => {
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
  const folder = fsNodeAt(fs, 'C:\\WinLab-SID');
  const aces = folder?.security?.aces ?? [];
  const allowAce = (sid: string | undefined, rights?: string) => !!sid && aces.some(ace =>
    ace.type === 'allow' && sameText(ace.sid, sid) && (!rights || ace.rights === rights));
  const answers = fsFileText(fs, ANSWERS);
  const answerItem = (prefix: string, label: string, needles: string[], hint: string) => {
    const line = answerLine(answers, prefix);
    item(label, containsAll(line, needles),
      line == null
        ? `Write the ${prefix} result line into ${ANSWERS} (${hint}).`
        : `The ${prefix} line in ${ANSWERS} must record: ${hint}.`);
  };
  const audit = samAudit(world, machineId);
  const ops = fileOps(world, machineId);
  const readNote = (principal: string, ok: boolean, sid?: string) => ops.some(entry =>
    entry.action === 'read' && entry.ok === ok
    && sameText(entry.detail, NOTE)
    && sameText(entry.principalName, principal)
    && (!sid || sameText(entry.principalSid, sid)));
  const domainSid = sam.machineSid;

  switch (mode) {
    case 'identity-sid': {
      const admin = user('labadmin');
      answerItem('T1', 'Answers record the labadmin account name and SID',
        ['labadmin', admin?.sid ?? 'S-1-5-21-'],
        `whoami /user output, e.g. "T1 WS01\\labadmin ${admin?.sid ?? '<SID>'}"`);
      return done();
    }
    case 'sid-structure': {
      const admin = user('labadmin');
      const rid = admin?.sid.split('-').pop() ?? '';
      answerItem('T2', 'Answers split the SID into account-domain SID and RID',
        [domainSid, rid],
        `e.g. "T2 Revision 1 Authority 5 AccountDomainSid ${domainSid} RID ${rid}"`);
      return done();
    }
    case 'compare-accounts': {
      const alice = user('alice'), bob = user('bob');
      answerItem('T3', 'Answers record alice and bob SIDs and their shared account-domain SID',
        [alice?.sid ?? 'alice-sid', bob?.sid ?? 'bob-sid', domainSid],
        'Get-LocalUser SIDs for alice and bob plus the AccountDomainSid');
      return done();
    }
    case 'builtin-identities': {
      const builtinAdmin = Object.values(sam.users)
        .find(u => u.sid.toLowerCase() === `${domainSid}-500`.toLowerCase());
      item('Built-in Administrator is RID 500 in the account domain', !!builtinAdmin);
      answerItem('T4', 'Answers record the RID 500 account SID and Administrators S-1-5-32-544',
        [`${domainSid}-500`, ADMINS_SID],
        `e.g. "T4 Administrator ${domainSid}-500 Administrators ${ADMINS_SID}"`);
      return done();
    }
    case 'renamed-anna': {
      const anna = user('anna');
      item('anna exists and is enabled', !!anna && anna.enabled,
        'Rename alice to anna (lusrmgr or Rename-LocalUser); the renamed account stays enabled.');
      item('alice no longer exists under the old name', !user('alice'),
        'alice still exists; rename the account instead of creating a new one.');
      if (anna) {
        item('The rename is recorded for the same SID (not delete + recreate)',
          audit.some(entry => entry.ok && entry.action === 'sam-user.rename'
            && sameText(entry.detail, 'alice -> anna')
            && sameText(entry.targetSid, anna.sid)),
          'Rename the existing alice account so its SID is kept; deleting alice and '
          + 'creating a new anna gives a new SID and does not pass.');
      }
      return done();
    }
    case 'acl-anna': {
      const anna = user('anna');
      item('anna exists', !!anna, 'Rename alice to anna first (Task 5).');
      item('C:\\WinLab-SID exists with inheritance disabled (protected DACL)',
        !!folder?.security?.protected,
        'Create C:\\WinLab-SID and close inheritance: icacls C:\\WinLab-SID /inheritance:r');
      item('DACL grants anna exactly Read & execute (RX) by SID',
        allowAce(anna?.sid, 'RX'),
        `Grant anna's SID RX: icacls C:\\WinLab-SID /grant:r "*<anna SID>:(OI)(CI)RX" `
        + '(Full control or Write does not match the task).');
      item('Administrators and SYSTEM keep Full control',
        allowAce(ADMINS_SID, 'F') && allowAce(SYSTEM_SID, 'F'),
        'Grant *S-1-5-32-544:(OI)(CI)F and *S-1-5-18:(OI)(CI)F.');
      item('DACL does not grant Users or Everyone',
        !allowAce(USERS_SID) && !allowAce(EVERYONE_SID),
        'Remove inherited Users/Everyone access so only the granted SIDs can read.');
      const note = fsNodeAt(fs, NOTE);
      item('note.txt exists with the SID lab content',
        !!note && (note.content ?? '').includes('SID lab'),
        "Create C:\\WinLab-SID\\note.txt containing 'SID lab'.");
      return done();
    }
    case 'acl-alice': {
      const alice = user('alice');
      item('anna renamed back to alice (alice exists, anna gone)',
        !!alice && !user('anna'),
        'Rename anna back to alice (Rename-LocalUser).');
      if (alice) {
        item('Rename back is recorded for the same SID',
          audit.some(entry => entry.ok && entry.action === 'sam-user.rename'
            && sameText(entry.detail, 'anna -> alice')
            && sameText(entry.targetSid, alice.sid)),
          'Rename the same account back; do not delete and recreate it.');
        item('DACL ACE still grants alice exactly RX after renaming back',
          allowAce(alice.sid, 'RX'),
          'The ACE must still match alice\'s unchanged SID.');
        item('note.txt was actually read as anna and again as alice',
          readNote('anna', true, alice.sid) && readNote('alice', true, alice.sid),
          'As anna (runas) read C:\\WinLab-SID\\note.txt before renaming back, '
          + 'then read it again as alice; both reads must succeed.');
      }
      return done();
    }
    case 'recreated-alice': {
      const alice = user('alice');
      item('alice exists and is enabled', !!alice && alice.enabled,
        'Delete alice and create a new alice (Remove-LocalUser / New-LocalUser), enabled.');
      if (!alice) return done();
      const deletedAt = findFrom(audit, 0, entry => entry.ok
        && entry.action === 'sam-user.delete' && sameText(entry.detail, 'alice')
        && !!entry.targetSid && !sameText(entry.targetSid, alice.sid));
      const oldSid = deletedAt >= 0 ? audit[deletedAt].targetSid! : null;
      const createdAt = deletedAt >= 0 ? findFrom(audit, deletedAt + 1, entry => entry.ok
        && entry.action === 'sam-user.create' && sameText(entry.detail, 'alice')
        && sameText(entry.targetSid, alice.sid)) : -1;
      item('alice was deleted and recreated as a new account (new SID)',
        deletedAt >= 0 && createdAt > deletedAt,
        'Delete the old alice and create a new alice; manufacturing a stale ACE '
        + 'from some other temporary account does not pass.');
      item('DACL keeps the deleted account\'s SID as a stale RX ACE',
        !!oldSid && allowAce(oldSid, 'RX'),
        'The original ACE must remain pointing at the old SID.');
      item('New alice SID has no direct ACE on the folder', !allowAce(alice.sid),
        'Do not grant the new alice directly; the point is the old ACE no longer matches.');
      const users = group('Users'), admins = group('Administrators');
      item('New alice is in Users and not in Administrators',
        !!users?.members.some(sid => sameText(sid, alice.sid))
          && !admins?.members.some(sid => sameText(sid, alice.sid)),
        'The recreated ordinary account belongs to Users only.');
      item('Reading note.txt as the new alice was actually denied',
        readNote('alice', false, alice.sid),
        'As the new alice (runas) try to read C:\\WinLab-SID\\note.txt; it must be denied.');
      return done();
    }
    case 'users-group-grant': {
      const alice = user('alice');
      item('DACL grants BUILTIN\\Users exactly RX',
        allowAce(USERS_SID, 'RX'),
        "Grant the group SID: icacls C:\\WinLab-SID /grant '*S-1-5-32-545:(OI)(CI)RX' "
        + '(Full control does not match the task).');
      item('note.txt was read successfully as alice through the group SID',
        !!alice && readNote('alice', true, alice.sid),
        'After granting Users, read C:\\WinLab-SID\\note.txt again as the new alice.');
      return done();
    }
    case 'local-vs-domain': {
      const line = answerLine(answers, 'T10');
      item('Answers judge WS01\\alice, CLIENT01\\alice and CORP\\alice as different principals',
        containsAll(line, ['ws01\\alice', 'corp\\alice'])
          && /(不同|不是同一|not the same|different)/i.test(line ?? ''),
        `Write e.g. "T10 WS01\\alice CLIENT01\\alice CORP\\alice 不是同一主体，RID 相同也不等价" into ${ANSWERS}.`);
      return done();
    }
    case 'investigation': {
      const alice = user('alice');
      const stale = aces.find(ace => ace.type === 'allow'
        && /^S-1-5-21-/i.test(ace.sid)
        && !Object.values(sam.users).some(u => sameText(u.sid, ace.sid)));
      const record = fsFileText(fs, INVESTIGATION);
      item(`Investigation record exists at ${INVESTIGATION}`, record != null && record.trim().length > 0,
        `Write the investigation record to ${INVESTIGATION}.`);
      item('Record cites the old (stale ACE) SID and the new alice SID',
        containsAll(record, [stale?.sid ?? 'old-sid', alice?.sid ?? 'new-sid']),
        'Include both SIDs from icacls / Get-LocalUser so the mismatch is evidenced.');
      item('Record cites the Users group SID and recommends a dedicated business group',
        containsAll(record, [USERS_SID])
          && /(业务组|指定组|专用组|business group|dedicated group)/i.test(record ?? ''),
        'Explain the Task 9 group-SID access and recommend granting a dedicated '
        + 'business group instead of all ordinary users.');
      item('Users group RX grant is still in place', allowAce(USERS_SID, 'RX'),
        'Keep the Task 9 Users RX grant.');
      return done();
    }
  }
};
