import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, findFrom, fsFileText, fsState, samAudit
} from './labAudit';

export const TOKEN_LAB_CHECK = 'machine.tokenLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'identity', 'structure', 'group-token', 'deny-only', 'privileges',
    'primary', 'impersonation', 'sessions', 'default-dacl', 'review'
  ])
});

interface AuditEntry {
  action: string; detail: string | null; ok: boolean;
  principalName: string | null; principalSid: string | null;
  tokenSids: string[]; denyOnlySids: string[];
  integrityLevel: string | null; isElevated: boolean;
  elevationType: string | null; tokenId: string | null;
  ownerSid: string | null; primaryGroupSid: string | null;
  defaultDacl: Array<{ sid: string; rights: string }>;
  logonSid: string | null; sessionId?: number | null;
  authenticationId: { lowPart: number; highPart: number } | null;
  privileges: Array<{ name: string; enabled: boolean }>;
}
interface Snapshot {
  audit?: AuditEntry[];
  groups?: Array<{ name: string; sid: string; members: string[] }>;
  users?: Array<{ name: string; sid: string }>;
  report?: { owner?: string; aces?: Array<{ sid: string; type: string; rights: string }> } | null;
  clientReport?: { owner?: string; aces?: Array<{ sid: string; type: string; rights: string }> } | null;
  impersonation?: {
    processUser: string; threadARead: boolean; threadBRead: boolean;
    afterRevertRead: boolean; identificationRefused: boolean;
  } | null;
  demoFilePresent?: boolean;
}

const ADMIN = 'S-1-5-32-544';
const SYSTEM = 'S-1-5-18';
const USERS = 'S-1-5-32-545';
const ANSWERS = 'C:\\Users\\labadmin\\lab13-answers.txt';
const authKey = (a: AuditEntry) => a.authenticationId
  ? `${a.authenticationId.highPart >>> 0}-${a.authenticationId.lowPart >>> 0}` : null;

/**
 * Lab 13 (access token) checkpoints. Evidence is the captured-token
 * audit (whoami / WindowsIdentity / Inspector / real report reads,
 * each with the caller's AuthenticationId), the SAM operation audit
 * (group create/add/remove timing), the report/client-report DACLs
 * and the learner's answer file. Sequence tasks order real reads
 * around the SAM change and prove a fresh logon by a changed
 * AuthenticationId, never by record order alone. The review task
 * binds to its own investigation record citing live SIDs, so
 * evidence from earlier tasks cannot auto-pass it.
 */
export const checkTokenLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<Snapshot>('lab.token');
  if (!machine || !snap || !snap.audit) {
    item('WS01 token state is available', false,
      'Log on to WS01 and run whoami /all first.');
    return done();
  }
  const audit = snap.audit;
  const sam = samAudit(world, machineId);
  const answers = fsFileText(fsState(world, machineId), ANSWERS);
  const user = (name: string) => (snap.users ?? []).find(u => u.name.toLowerCase() === name);
  const alice = user('alice'), bob = user('bob'), labadmin = user('labadmin');
  const readers = (snap.groups ?? []).find(g => g.name.toLowerCase() === 'winlabreaders');
  const who = (name: string, detail?: string) => audit.filter(a =>
    a.action === 'whoami' && (a.principalName || '').toLowerCase() === name
    && (detail == null || (a.detail || '').toLowerCase().includes(detail)));
  const idxOf = (pred: (a: AuditEntry) => boolean, from = 0) =>
    findFrom(audit, from, pred);
  const isRead = (name: string, file: string, ok: boolean) => (a: AuditEntry) =>
    a.action === 'read' && (a.principalName || '').toLowerCase() === name
    && (a.detail || '').toLowerCase().includes(file) && a.ok === ok;
  const hasSid = (a: AuditEntry, sid?: string) =>
    !!sid && a.tokenSids.some(x => x.toLowerCase() === sid.toLowerCase());
  const answer = (prefix: string, needles: string[], label: string) => {
    item(label, containsAll(answerLine(answers, prefix), needles),
      `Write the ${prefix} line in ${ANSWERS} citing: ${needles.join(', ')}.`);
  };

  switch (mode) {
    case 'identity': {
      const bare = who('alice').filter(a => (a.detail || '').trim() === '(none)');
      item('alice ran whoami, /user, /groups and /priv',
        bare.length >= 1 && who('alice', '/user').length >= 1
        && who('alice', '/groups').length >= 1 && who('alice', '/priv').length >= 1);
      item('bare whoami repeated after the queries with the same alice SID (USERNAME string cannot change it)',
        !!alice && bare.length >= 2
        && bare.every(a => a.principalSid === alice.sid)
        && audit.indexOf(bare[bare.length - 1]) > audit.indexOf(who('alice', '/priv')[0])
        && who('alice').some(a => a.integrityLevel === 'Medium'));
      answer('T1', [alice?.sid ?? 'alice-sid', 'medium'],
        'T1 answer cites alice SID and Medium integrity from the token');
      return done();
    }
    case 'structure': {
      item('alice whoami /all and WindowsIdentity.GetCurrent() read the same token',
        who('alice', '/all').length >= 1
        && audit.some(a => a.action === 'windows-identity'
          && a.principalSid === alice?.sid));
      item('Token Inspector opened from the alice window; token carries TokenId/Owner/PrimaryGroup/DefaultDacl',
        audit.some(a => a.action === 'token-inspector'
          && (a.principalName || '').toLowerCase() === 'alice' && !!a.tokenId
          && !!a.ownerSid && !!a.primaryGroupSid && a.defaultDacl.length >= 2));
      return done();
    }
    case 'group-token': {
      // SAM timing: group created, alice added, later removed.
      // net localgroup resolves the group to its SID before the SAM
      // call, so groupName/detail carry the SID, not the name.
      const samIdx = (action: string) => sam.findIndex(e => e.action === action
        && [((e as { groupName?: string }).groupName || ''), e.detail || '']
          .some(v => v.toLowerCase().includes('winlabreaders')
            || (!!readers && v === readers.sid)));
      const addedAt = samIdx('sam-group.add-member');
      const removedAt = samIdx('sam-group.remove-member');
      item('WinLabReaders created in SAM, alice added then removed (SAM audit)',
        !!readers && addedAt >= 0 && removedAt > addedAt
        && !(readers.members || []).some(m =>
          m.toLowerCase() === 'alice' || m === alice?.sid));
      // Real reads ordered around the membership change, with the
      // logon-session identity proving old vs fresh tokens.
      const oldDenied = idxOf(isRead('alice', 'report.txt', false));
      const newRead = oldDenied >= 0
        ? idxOf(a => isRead('alice', 'report.txt', true)(a)
            && hasSid(a, readers?.sid)
            && authKey(a) !== authKey(audit[oldDenied]), oldDenied + 1)
        : -1;
      const retained = newRead >= 0
        ? idxOf(a => isRead('alice', 'report.txt', true)(a)
            && authKey(a) === authKey(audit[newRead]), newRead + 1)
        : -1;
      const freshDenied = retained >= 0
        ? idxOf(a => isRead('alice', 'report.txt', false)(a)
            && !hasSid(a, readers?.sid)
            && authKey(a) !== authKey(audit[newRead])
            && authKey(a) !== authKey(audit[oldDenied]), retained + 1)
        : -1;
      item('old alice token (no WinLabReaders SID) was denied report.txt',
        oldDenied >= 0 && !hasSid(audit[oldDenied], readers?.sid));
      item('fresh alice logon (new AuthenticationId, group SID in token) read report.txt; bob was denied',
        newRead > oldDenied && idxOf(isRead('bob', 'report.txt', false)) >= 0);
      item('after removal the retained logon still read, a fresh logon (another AuthenticationId, no group SID) was denied',
        retained > newRead && freshDenied > retained);
      item('whoami /groups shows the same old/new/removed token sequence',
        who('alice', '/groups').some(a => !hasSid(a, readers?.sid))
        && who('alice', '/groups').some(a => hasSid(a, readers?.sid)));
      item('report.txt DACL grants WinLabReaders RX (exact) and never Users',
        !!readers && (snap.report?.aces ?? []).some(a =>
          a.sid === readers.sid && a.type === 'allow' && a.rights === 'RX')
        && !(snap.report?.aces ?? []).some(a => a.sid === USERS));
      return done();
    }
    case 'deny-only': {
      const filtered = who('labadmin', '/groups').find(a =>
        a.denyOnlySids.some(x => x.toUpperCase() === ADMIN)
        && a.integrityLevel === 'Medium' && !a.isElevated);
      const elevated = who('labadmin', '/groups').find(a =>
        hasSid(a, ADMIN) && !a.denyOnlySids.some(x => x.toUpperCase() === ADMIN)
        && a.integrityLevel === 'High' && a.isElevated);
      item('filtered labadmin token: Administrators deny-only, Medium; its report read was denied',
        !!filtered && audit.some(a => isRead('labadmin', 'report.txt', false)(a)
          && !a.isElevated
          && a.denyOnlySids.some(x => x.toUpperCase() === ADMIN)));
      item('elevated labadmin token: same user SID, Administrators enabled, High; its report read succeeded',
        !!elevated && !!labadmin && filtered?.principalSid === labadmin.sid
        && elevated.principalSid === labadmin.sid
        && audit.some(a => isRead('labadmin', 'report.txt', true)(a) && a.isElevated));
      item('both windows queried /user and /priv',
        who('labadmin', '/user').some(a => !a.isElevated)
        && who('labadmin', '/user').some(a => a.isElevated)
        && who('labadmin', '/priv').some(a => !a.isElevated)
        && who('labadmin', '/priv').some(a => a.isElevated));
      return done();
    }
    case 'privileges': {
      const adj = audit.filter(a => a.action === 'adjust-privilege');
      item('present privilege disabled then re-enabled on own token',
        adj.some(a => a.ok && (a.detail || '').includes('SeChangeNotifyPrivilege=disable'))
        && adj.some(a => a.ok && (a.detail || '').includes('SeChangeNotifyPrivilege=enable')));
      item('absent privilege cannot be added (ERROR_NOT_ALL_ASSIGNED 1300)',
        adj.some(a => !a.ok && (a.detail || '').includes('SeDebugPrivilege')
          && (a.detail || '').includes('1300')));
      item('elevated token holds SeDebugPrivilege present but Disabled; filtered token does not hold it',
        who('labadmin', '/priv').some(a => a.isElevated
          && a.privileges.some(p => p.name === 'SeDebugPrivilege' && !p.enabled))
        && who('labadmin', '/priv').some(a => !a.isElevated
          && !a.privileges.some(p => p.name === 'SeDebugPrivilege')));
      item('SeChangeNotifyPrivilege is Enabled by default in the alice token',
        who('alice', '/priv').some(a => a.privileges.some(p =>
          p.name === 'SeChangeNotifyPrivilege' && p.enabled)));
      return done();
    }
    case 'primary': {
      const started = idxOf(a => a.action === 'start-process'
        && (a.principalName || '').toLowerCase() === 'alice');
      item('alice started a child process (Start-Process) from her window',
        started >= 0);
      item('child window whoami /all carries the same AuthenticationId as the parent alice logon',
        started >= 0 && audit.some((a, i) => i > started
          && a.action === 'whoami' && (a.detail || '').includes('/all')
          && (a.principalName || '').toLowerCase() === 'alice'
          && authKey(a) === authKey(audit[started])));
      item('runas bob is a different logon: bob SID and different AuthenticationId',
        !!bob && who('bob', '/user').some(a => a.principalSid === bob.sid
          && !!a.authenticationId
          && who('alice').every(x => authKey(x) !== authKey(a))));
      return done();
    }
    case 'impersonation': {
      const d = snap.impersonation;
      item('impersonation demo ran (audit): thread A (bob) read, thread B (alice) denied',
        audit.some(a => a.action === 'impersonation-demo')
        && !!d && d.processUser === 'alice' && d.threadARead && !d.threadBRead);
      item('Identification level refused; after revert alice denied again',
        !!d && d.identificationRefused && !d.afterRevertRead);
      item('client-report.txt DACL allows bob only (no alice, no Users; SYSTEM/Administrators retained)',
        !!bob && (snap.clientReport?.aces ?? []).some(a => a.sid === bob.sid && a.type === 'allow')
        && !(snap.clientReport?.aces ?? []).some(a => a.sid === alice?.sid || a.sid === USERS)
        && (snap.clientReport?.aces ?? []).some(a => a.sid === SYSTEM)
        && (snap.clientReport?.aces ?? []).some(a => a.sid === ADMIN));
      answer('T7', ['bob', 'identification'],
        'T7 answer records which thread read and that Identification was refused');
      return done();
    }
    case 'sessions': {
      const logonIds = audit.filter(a => a.action === 'whoami'
        && (a.detail || '').includes('/logonid') && a.logonSid);
      const aliceSessions = new Set(logonIds
        .filter(a => (a.principalName || '').toLowerCase() === 'alice')
        .map(a => a.logonSid));
      item('alice queried /logonid in two different logon sessions, bob in another',
        aliceSessions.size >= 2
        && logonIds.some(a => (a.principalName || '').toLowerCase() === 'bob'));
      item('query session was run',
        audit.some(a => a.action === 'query-session' && a.ok));
      item('logon SID form S-1-5-5-X-Y matches the AuthenticationId LUID of the same query',
        logonIds.some(a => a.authenticationId
          && a.logonSid === `S-1-5-5-${a.authenticationId.highPart >>> 0}-${a.authenticationId.lowPart >>> 0}`));
      answer('T8', ['sessionid', 'authenticationid'],
        'T8 answer distinguishes SessionId from AuthenticationId');
      return done();
    }
    case 'default-dacl': {
      item('Token DefaultDacl inspected (SYSTEM/user Full; Administrators only when elevated)',
        audit.some(a => a.action === 'token-inspector'
          && a.defaultDacl.some(x => x.sid === SYSTEM && x.rights === 'F')
          && !!a.principalSid
          && a.defaultDacl.some(x => x.sid === a.principalSid && x.rights === 'F')
          && (a.isElevated
            ? a.defaultDacl.some(x => x.sid === ADMIN)
            : !a.defaultDacl.some(x => x.sid === ADMIN))));
      const created = idxOf(a => a.action === 'create'
        && (a.detail || '').toLowerCase().includes('winlab-token-demo.txt'));
      const aclRead = created >= 0 ? idxOf(a => a.action === 'get-acl'
        && (a.detail || '').toLowerCase().includes('winlab-token-demo.txt') && a.ok,
        created + 1) : -1;
      const deleted = aclRead >= 0 ? idxOf(a => a.action === 'delete'
        && (a.detail || '').toLowerCase().includes('winlab-token-demo.txt'),
        aclRead + 1) : -1;
      item('demo file created, its DACL read with Get-Acl, then deleted (in that order)',
        created >= 0 && aclRead > created && deleted > aclRead
        && snap.demoFilePresent === false);
      return done();
    }
    case 'review': {
      // Bound to this task's own investigation record: it must cite
      // the live SIDs and the three contexts' distinguishing facts.
      const line = answerLine(answers, 'T10');
      item('T10 investigation record cites alice and labadmin SIDs',
        containsAll(line, [alice?.sid ?? 'alice-sid', labadmin?.sid ?? 'labadmin-sid']),
        `Write the T10 line in ${ANSWERS} with both user SIDs from whoami /user.`);
      item('T10 record distinguishes deny-only/Medium from enabled/High and the report read results',
        containsAll(line, ['deny', 'medium', 'high']),
        'Record Administrators deny-only + Medium (filtered, read denied) vs enabled + High (elevated, read ok).');
      item('three contexts were actually queried (/groups in each, /logonid present)',
        who('alice', '/groups').length >= 1
        && who('labadmin', '/groups').some(a => !a.isElevated
          && a.denyOnlySids.some(x => x.toUpperCase() === ADMIN))
        && who('labadmin', '/groups').some(a => a.isElevated
          && a.integrityLevel === 'High')
        && who('alice', '/logonid').length >= 1
        && who('labadmin', '/logonid').length >= 1);
      return done();
    }
  }
};
