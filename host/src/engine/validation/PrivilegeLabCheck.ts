import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, findFrom, fsFileText, fsState, samAudit
} from './labAudit';

export const PRIVILEGE_LAB_CHECK = 'machine.privilegeLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'distinction', 'rights-source', 'policy-token', 'luid-state', 'adjust',
    'traverse', 'backup', 'sensitive', 'review', 'restore'
  ])
});

interface AuditEntry {
  action: string; detail: string | null; ok: boolean;
  principalName: string | null; principalSid: string | null;
  tokenSids: string[]; denyOnlySids: string[];
  integrityLevel: string | null; isElevated: boolean;
  authenticationId: { lowPart: number; highPart: number } | null;
  privileges: Array<{ name: string; enabled: boolean; luid: number; attributes: number }>;
}
interface Snapshot {
  audit?: AuditEntry[];
  groups?: Array<{ name: string; sid: string; members: string[]; memberSids: string[] }>;
  users?: Array<{ name: string; sid: string }>;
  userRights?: Record<string, string[]>;
  readme?: { aces?: Array<{ sid: string; type: string; rights: string }> } | null;
  traverse?: { aces?: Array<{ sid: string; type: string; rights: string }> } | null;
  note?: { aces?: Array<{ sid: string; type: string; rights: string }> } | null;
  backupDemo?: { aces?: Array<{ sid: string; type: string; rights: string }> } | null;
  rightsInfPresent?: boolean;
  rightsInfHasTimeZone?: boolean;
  demos?: {
    adjust?: { held: string; absent: string; mixedPartial: boolean;
      handleDenied: boolean; removedIrreversible: boolean };
    traverse?: { listEnabled: boolean; readEnabled: boolean;
      readDisabled: boolean; readRestored: boolean };
    backup?: { held: boolean; normalDisabled: boolean; backupDisabled: boolean;
      normalEnabled: boolean; backupEnabled: boolean;
      restoreNormal: boolean; restoreIntent: boolean };
    services?: { contexts: Array<{ name: string; privileges: string[] }> };
  };
}

const ADMIN = 'S-1-5-32-544';
const USERS = 'S-1-5-32-545';
const LOCAL_SERVICE = 'S-1-5-19';
const BACKUP_OPS = 'S-1-5-32-551';
const ANSWERS = 'C:\\Users\\labadmin\\lab14-answers.txt';
const authKey = (a: AuditEntry) => a.authenticationId
  ? `${a.authenticationId.highPart >>> 0}-${a.authenticationId.lowPart >>> 0}` : null;

/**
 * Lab 14 (privileges) checkpoints. Evidence is the captured-token
 * audit (whoami, real file reads/listings, secedit, Select-String,
 * user-rights policy changes), the effective User Rights Assignment,
 * SAM membership/audit, fixture DACLs, inspector demo results (real
 * engine operations on isolated test tokens) and the answer file.
 * Policy timing is ordered around the recorded policy change and a
 * fresh logon is proven by a changed AuthenticationId. The snapshot
 * deliberately assigns SeTimeZonePrivilege to Administrators + Local
 * Service only (real Windows also includes Users); the preset text
 * discloses this and restore targets the snapshot state.
 */
export const checkPrivilegeLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<Snapshot>('lab.privileges');
  if (!machine || !snap || !snap.audit) {
    item('WS01 privilege state is available', false,
      'Log on to WS01 and run whoami /priv first.');
    return done();
  }
  const audit = snap.audit;
  const sam = samAudit(world, machineId);
  const answers = fsFileText(fsState(world, machineId), ANSWERS);
  const user = (name: string) => (snap.users ?? []).find(u => u.name.toLowerCase() === name);
  const alice = user('alice'), bob = user('bob'), labadmin = user('labadmin');
  const operators = (snap.groups ?? []).find(g => g.name.toLowerCase() === 'winlaboperators');
  const who = (name: string, detail?: string) => audit.filter(a =>
    a.action === 'whoami' && (a.principalName || '').toLowerCase() === name
    && (detail == null || (a.detail || '').toLowerCase().includes(detail)));
  const hasPriv = (a: AuditEntry, name: string) =>
    a.privileges.some(p => p.name === name);
  const privEnabled = (a: AuditEntry, name: string) =>
    a.privileges.some(p => p.name === name && p.enabled);
  const did = (action: string, name: string, file: string, ok: boolean) =>
    audit.some(a => a.action === action
      && (a.principalName || '').toLowerCase() === name
      && (a.detail || '').toLowerCase().includes(file) && a.ok === ok);
  const rights = snap.userRights ?? {};
  const tzAssigned = (rights.SeTimeZonePrivilege ?? [])
    .map(s => s.toLowerCase());
  const operatorsAssigned = !!operators
    && tzAssigned.includes(operators.sid.toLowerCase());
  const answer = (prefix: string, needles: string[], label: string) => {
    item(label, containsAll(answerLine(answers, prefix), needles),
      `Write the ${prefix} line in ${ANSWERS} citing: ${needles.join(', ')}.`);
  };

  switch (mode) {
    case 'distinction': {
      item('alice token queried: whoami /user and /priv',
        who('alice', '/user').length >= 1 && who('alice', '/priv').length >= 1);
      item('alice holds SeChangeNotifyPrivilege Enabled, no SeBackupPrivilege',
        who('alice', '/priv').some(a =>
          privEnabled(a, 'SeChangeNotifyPrivilege') && !hasPriv(a, 'SeBackupPrivilege')));
      item('alice actually read readme.txt and inspected its DACL (icacls/Get-Acl)',
        did('read', 'alice', 'readme.txt', true)
        && audit.some(a => (a.action === 'get-acl')
          && (a.detail || '').toLowerCase().includes('readme.txt') && a.ok));
      item('readme.txt DACL grants Users RX (the read is DACL-authorized, not privilege-authorized)',
        (snap.readme?.aces ?? []).some(a =>
          a.sid === USERS && a.type === 'allow' && a.rights === 'RX'));
      return done();
    }
    case 'rights-source': {
      item('secedit exported USER_RIGHTS from an elevated token',
        audit.some(a => a.action === 'secedit-export' && a.ok && a.isElevated));
      item('rights.inf was exported with the SeTimeZonePrivilege line and searched with Select-String',
        audit.some(a => a.action === 'secedit-export' && a.ok)
        && audit.some(a => a.action === 'select-string' && a.ok
          && (a.detail || '').toLowerCase().includes('rights.inf')));
      item('SeTimeZonePrivilege assigned to Administrators in effective policy (snapshot: no Users, disclosed in the task text)',
        tzAssigned.includes(ADMIN.toLowerCase()));
      answer('T2', ['senetworklogonright'],
        'T2 answer names a logon right that never appears in whoami /priv');
      return done();
    }
    case 'policy-token': {
      const alicePriv = who('alice', '/priv');
      const changeIdx = (withOperators: boolean) => audit.findIndex(a =>
        a.action === 'user-rights-change'
        && (a.detail || '').toLowerCase().includes('setimezoneprivilege')
        && ((a.detail || '').toLowerCase().includes(operators?.sid.toLowerCase() ?? '\0')
          || (a.detail || '').toLowerCase().includes('winlaboperators')) === withOperators);
      const grantedAt = changeIdx(true);
      const revokedAt = grantedAt >= 0
        ? findFrom(audit, grantedAt + 1, a => a.action === 'user-rights-change'
            && (a.detail || '').toLowerCase().includes('setimezoneprivilege')
            && !(a.detail || '').toLowerCase().includes(operators?.sid.toLowerCase() ?? '\0')
            && !(a.detail || '').toLowerCase().includes('winlaboperators'))
        : -1;
      const privIdx = (from: number, held: boolean) => findFrom(audit, from, a =>
        a.action === 'whoami' && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('/priv')
        && hasPriv(a, 'SeTimeZonePrivilege') === held);
      const before = privIdx(0, false);
      const oldAfterGrant = grantedAt >= 0 ? privIdx(grantedAt + 1, false) : -1;
      const newLogon = oldAfterGrant >= 0 ? privIdx(oldAfterGrant + 1, true) : -1;
      const retained = revokedAt >= 0 ? privIdx(revokedAt + 1, true) : -1;
      const freshAfterRevoke = retained >= 0 ? privIdx(retained + 1, false) : -1;
      item('WinLabOperators exists with alice as member',
        !!operators && (operators.memberSids ?? []).some(s => s === alice?.sid));
      item('policy granted SeTimeZonePrivilege to WinLabOperators, then revoked it (policy-change audit)',
        grantedAt >= 0 && revokedAt > grantedAt);
      item('old alice token lacked the privilege before and after the grant (same AuthenticationId)',
        before >= 0 && before < grantedAt && oldAfterGrant > grantedAt
        && authKey(audit[oldAfterGrant]) === authKey(audit[before]));
      item('fresh alice logon (new AuthenticationId) held the privilege',
        newLogon > oldAfterGrant
        && authKey(audit[newLogon]) !== authKey(audit[before]));
      item('after revocation the retained logon still held it; a fresh logon did not',
        retained > revokedAt && authKey(audit[retained]) === authKey(audit[newLogon])
        && freshAfterRevoke > retained
        && authKey(audit[freshAfterRevoke]) !== authKey(audit[newLogon]));
      item('effective policy no longer assigns SeTimeZonePrivilege to WinLabOperators',
        !operatorsAssigned && tzAssigned.includes(ADMIN.toLowerCase()));
      void alicePriv;
      return done();
    }
    case 'luid-state': {
      item('Privilege Inspector opened from a labadmin window',
        audit.some(a => a.action === 'privilege-inspector'
          && (a.principalName || '').toLowerCase() === 'labadmin'));
      const filtered = who('labadmin', '/priv').find(a => !a.isElevated
        && a.integrityLevel === 'Medium'
        && a.denyOnlySids.some(x => x.toUpperCase() === ADMIN)
        && !hasPriv(a, 'SeDebugPrivilege'));
      const elevated = who('labadmin', '/priv').find(a => a.isElevated
        && a.principalSid === labadmin?.sid
        && a.privileges.some(p => p.name === 'SeDebugPrivilege'
          && !p.enabled && p.luid === 20));
      item('filtered labadmin token: Medium, Administrators deny-only, no SeDebugPrivilege, fewer privileges than elevated',
        !!filtered && !!elevated
        && filtered.privileges.length < elevated.privileges.length);
      item('elevated labadmin token: same SID, SeDebugPrivilege present Disabled, LUID 20',
        !!elevated);
      item('SeChangeNotifyPrivilege LUID 23 with ENABLED_BY_DEFAULT|ENABLED in a labadmin token',
        who('labadmin', '/priv').some(a => a.privileges.some(p =>
          p.name === 'SeChangeNotifyPrivilege' && p.luid === 23
          && (p.attributes & 0x3) === 0x3)));
      return done();
    }
    case 'adjust': {
      const d = snap.demos?.adjust;
      item('adjust demo ran from a labadmin window (audit) on a token copy',
        audit.some(a => a.action === 'adjust-demo'
          && (a.principalName || '').toLowerCase() === 'labadmin') && !!d);
      item('held privilege toggled; absent privilege not added (named in the demo result)',
        !!d && !!d.held && !!d.absent && d.held !== d.absent);
      item('mixed request partially succeeded (ERROR_NOT_ALL_ASSIGNED 1300)',
        !!d && d.mixedPartial);
      item('handle without TOKEN_ADJUST_PRIVILEGES refused; removal irreversible',
        !!d && d.handleDenied && d.removedIrreversible);
      answer('T5', ['1300'],
        'T5 answer records ERROR_NOT_ALL_ASSIGNED (1300) for the absent privilege');
      return done();
    }
    case 'traverse': {
      const d = snap.demos?.traverse;
      item('alice listing Traverse was denied, known-path note.txt read succeeded (real operations)',
        did('list', 'alice', 'winlab-privileges\\traverse', false)
        && did('read', 'alice', 'note.txt', true));
      item('traverse demo ran: known path denied with privilege disabled, readable again after re-enable',
        audit.some(a => a.action === 'traverse-demo')
        && !!d && d.readEnabled && !d.listEnabled
        && !d.readDisabled && d.readRestored);
      item('Traverse DACL grants Users nothing; note.txt grants Users R',
        !(snap.traverse?.aces ?? []).some(a => a.sid === USERS)
        && (snap.note?.aces ?? []).some(a =>
          a.sid === USERS && a.type === 'allow' && a.rights === 'R'));
      return done();
    }
    case 'backup': {
      const d = snap.demos?.backup;
      // Historical: Task 10 removes bob again, so membership is
      // judged from the SAM audit + bob token, not final state.
      item('bob was added to Backup Operators (SAM audit)',
        sam.some(e => e.action === 'sam-group.add-member'
          && [((e as { groupName?: string }).groupName || ''), e.detail || '']
            .some(v => v.toLowerCase().includes('backup operators')
              || v === BACKUP_OPS)));
      item('bob token holds SeBackupPrivilege and SeRestorePrivilege, both Disabled by default',
        who('bob', '/priv').some(a => a.privileges.some(p =>
            p.name === 'SeBackupPrivilege' && !p.enabled && p.luid === 17)
          && a.privileges.some(p =>
            p.name === 'SeRestorePrivilege' && !p.enabled)));
      item('bob ordinary read of BackupDemo.txt was denied (real operation)',
        did('read', 'bob', 'backupdemo.txt', false));
      item('backup demo: ordinary read denied disabled and enabled; backup-intent only when enabled',
        audit.some(a => a.action === 'backup-demo')
        && !!d && d.held && !d.normalDisabled && !d.backupDisabled
        && !d.normalEnabled && d.backupEnabled);
      item('restore-intent write allowed, ordinary write denied',
        !!d && !d.restoreNormal && d.restoreIntent);
      item('BackupDemo.txt DACL never grants Users/bob directly',
        !(snap.backupDemo?.aces ?? []).some(a =>
          a.sid === USERS || a.sid === bob?.sid));
      return done();
    }
    case 'sensitive': {
      const contexts = snap.demos?.services?.contexts ?? [];
      item('service contexts compared in the inspector (audit): Local Service and Network Service',
        audit.some(a => a.action === 'service-contexts') && contexts.length >= 2);
      item('service contexts hold SeImpersonatePrivilege, not SeDebugPrivilege',
        contexts.length >= 2 && contexts.every(c =>
          c.privileges.includes('SeImpersonatePrivilege')
          && !c.privileges.includes('SeDebugPrivilege')));
      item('elevated labadmin holds the sensitive set (Debug/LoadDriver/TakeOwnership)',
        who('labadmin', '/priv').some(a => a.isElevated
          && hasPriv(a, 'SeDebugPrivilege')
          && hasPriv(a, 'SeLoadDriverPrivilege')
          && hasPriv(a, 'SeTakeOwnershipPrivilege')));
      answer('T8', ['seimpersonateprivilege'],
        'T8 answer names a sensitive privilege and what else must be verified');
      return done();
    }
    case 'review': {
      const line = answerLine(answers, 'T9');
      item('T9 investigation record cites alice and labadmin SIDs',
        containsAll(line, [alice?.sid ?? 'alice-sid', labadmin?.sid ?? 'labadmin-sid']),
        `Write the T9 line in ${ANSWERS} with both user SIDs.`);
      item('T9 record distinguishes Medium/deny-only from High and SeDebugPrivilege only when elevated',
        containsAll(line, ['medium', 'high', 'sedebugprivilege']),
        'Record integrity and SeDebugPrivilege presence per context.');
      item('three contexts were actually queried (/user, /groups, /priv)',
        who('alice', '/priv').length >= 1
        && who('labadmin', '/priv').some(a => !a.isElevated && !hasPriv(a, 'SeDebugPrivilege'))
        && who('labadmin', '/priv').some(a => a.isElevated && hasPriv(a, 'SeDebugPrivilege'))
        && who('alice', '/groups').length >= 1
        && who('labadmin', '/groups').length >= 1);
      return done();
    }
    case 'restore': {
      const backupOps = (snap.groups ?? []).find(g => g.sid === BACKUP_OPS);
      item('bob removed from Backup Operators (SAM audit and current membership)',
        sam.some(e => e.action === 'sam-group.remove-member'
          && [((e as { groupName?: string }).groupName || ''), e.detail || '']
            .some(v => v.toLowerCase().includes('backup operators')
              || v === BACKUP_OPS))
        && !!backupOps && !(backupOps.memberSids ?? []).some(s => s === bob?.sid));
      item('SeTimeZonePrivilege back to the snapshot assignment (Administrators + Local Service, no WinLabOperators, no Users)',
        !operatorsAssigned
        && tzAssigned.includes(ADMIN.toLowerCase())
        && tzAssigned.includes(LOCAL_SERVICE.toLowerCase())
        && !tzAssigned.includes(USERS.toLowerCase()));
      item('rights.inf deleted after export (delete audit, file absent)',
        snap.rightsInfPresent === false
        && audit.some(a => a.action === 'delete'
          && (a.detail || '').toLowerCase().includes('rights.inf')));
      const lastAlice = who('alice', '/priv').slice(-1)[0];
      const heldAlice = who('alice', '/priv')
        .filter(a => hasPriv(a, 'SeTimeZonePrivilege')).slice(-1)[0];
      item('fresh alice logon after the experiment no longer holds SeTimeZonePrivilege',
        !!lastAlice && !hasPriv(lastAlice, 'SeTimeZonePrivilege')
        && (!heldAlice || authKey(lastAlice) !== authKey(heldAlice)));
      return done();
    }
  }
};
