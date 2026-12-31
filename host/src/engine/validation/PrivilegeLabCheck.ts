import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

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
const BACKUP_OPS = 'S-1-5-32-551';

/**
 * Lab 14 (privileges) checkpoints. Reads the privilege-query audit
 * (captured logon-token facts at query time), the effective User
 * Rights Assignment, SAM membership, fixture DACLs and inspector demo
 * results published by js/model/security.js as lab.privileges.
 * Policy-vs-token timing comes from audit order, not command text.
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
  const rights = snap.userRights ?? {};
  const tzAssigned = (rights.SeTimeZonePrivilege ?? [])
    .map(s => s.toLowerCase());
  const operatorsAssigned = !!operators
    && tzAssigned.includes(operators.sid.toLowerCase());

  switch (mode) {
    case 'distinction': {
      item('alice token queried: whoami /user and /priv',
        who('alice', '/user').length >= 1 && who('alice', '/priv').length >= 1);
      item('alice holds SeChangeNotifyPrivilege Enabled, no SeBackupPrivilege',
        who('alice', '/priv').some(a =>
          privEnabled(a, 'SeChangeNotifyPrivilege') && !hasPriv(a, 'SeBackupPrivilege')));
      item('readme.txt DACL grants Users RX (read needs no backup privilege)',
        (snap.readme?.aces ?? []).some(a =>
          a.sid === USERS && a.type === 'allow' && /RX|R/.test(a.rights)));
      return done();
    }
    case 'rights-source': {
      item('secedit exported USER_RIGHTS from an elevated token',
        audit.some(a => a.action === 'secedit-export' && a.ok && a.isElevated));
      item('rights.inf contains the SeTimeZonePrivilege assignment line',
        snap.rightsInfPresent === true && snap.rightsInfHasTimeZone === true);
      item('Logon right SeNetworkLogonRight assigned in policy, never in a token',
        (rights.SeNetworkLogonRight ?? []).length >= 1
        && audit.every(a => !hasPriv(a, 'SeNetworkLogonRight')));
      item('SeTimeZonePrivilege assigned to Administrators in effective policy',
        tzAssigned.includes(ADMIN.toLowerCase()));
      return done();
    }
    case 'policy-token': {
      const alicePriv = who('alice', '/priv');
      const firstWithout = alicePriv.find(a => !hasPriv(a, 'SeTimeZonePrivilege'));
      const firstWith = alicePriv.find(a => hasPriv(a, 'SeTimeZonePrivilege'));
      item('WinLabOperators exists with alice as member',
        !!operators && (operators.memberSids ?? []).some(s => s === alice?.sid));
      item('Old alice token lacked SeTimeZonePrivilege, new logon token held it',
        !!firstWithout && !!firstWith
        && audit.indexOf(firstWithout) < audit.indexOf(firstWith));
      item('After revocation a fresh alice logon token no longer holds it',
        !!firstWith && alicePriv.some(a =>
          audit.indexOf(a) > audit.indexOf(firstWith)
          && !hasPriv(a, 'SeTimeZonePrivilege')));
      item('Effective policy no longer assigns SeTimeZonePrivilege to WinLabOperators',
        !operatorsAssigned && tzAssigned.includes(ADMIN.toLowerCase()));
      return done();
    }
    case 'luid-state': {
      item('Privilege Inspector opened on the desktop token',
        audit.some(a => a.action === 'privilege-inspector'));
      item('Filtered labadmin token: fewer privileges, Medium, Administrators deny-only',
        who('labadmin', '/priv').some(a => !a.isElevated
          && a.integrityLevel === 'Medium'
          && a.denyOnlySids.some(x => x.toUpperCase() === ADMIN)
          && !hasPriv(a, 'SeDebugPrivilege')));
      item('Elevated labadmin token: same SID, SeDebugPrivilege present Disabled, LUID 20',
        who('labadmin', '/priv').some(a => a.isElevated
          && a.principalSid === labadmin?.sid
          && a.privileges.some(p => p.name === 'SeDebugPrivilege'
            && !p.enabled && p.luid === 20)));
      item('SeChangeNotifyPrivilege LUID 23 with ENABLED_BY_DEFAULT|ENABLED attributes',
        audit.some(a => a.privileges.some(p =>
          p.name === 'SeChangeNotifyPrivilege' && p.luid === 23
          && (p.attributes & 0x3) === 0x3)));
      return done();
    }
    case 'adjust': {
      const d = snap.demos?.adjust;
      item('Adjust demo ran: held privilege toggled, absent privilege not added',
        !!d && !!d.held && !!d.absent);
      item('Mixed request partially succeeded (ERROR_NOT_ALL_ASSIGNED)',
        !!d && d.mixedPartial);
      item('Handle without TOKEN_ADJUST_PRIVILEGES refused; removal irreversible',
        !!d && d.handleDenied && d.removedIrreversible);
      return done();
    }
    case 'traverse': {
      const d = snap.demos?.traverse;
      item('Known path readable with SeChangeNotifyPrivilege enabled',
        !!d && d.readEnabled);
      item('Listing Traverse denied even with the privilege enabled',
        !!d && !d.listEnabled);
      item('Known path denied with privilege disabled, readable again after re-enable',
        !!d && !d.readDisabled && d.readRestored);
      item('Traverse DACL grants Users nothing; note.txt grants Users R',
        !(snap.traverse?.aces ?? []).some(a => a.sid === USERS)
        && (snap.note?.aces ?? []).some(a =>
          a.sid === USERS && a.type === 'allow' && /R/.test(a.rights)));
      return done();
    }
    case 'backup': {
      const d = snap.demos?.backup;
      const backupOps = (snap.groups ?? []).find(g => g.sid === BACKUP_OPS);
      item('bob is a Backup Operators member in SAM',
        !!backupOps && (backupOps.memberSids ?? []).some(s => s === bob?.sid));
      item('bob token holds SeBackupPrivilege (present, Disabled by default)',
        who('bob', '/priv').some(a => a.privileges.some(p =>
          p.name === 'SeBackupPrivilege' && !p.enabled && p.luid === 17)));
      item('Ordinary read denied disabled and enabled; backup-intent only when enabled',
        !!d && d.held && !d.normalDisabled && !d.backupDisabled
        && !d.normalEnabled && d.backupEnabled);
      item('Restore-intent write allowed, ordinary write denied',
        !!d && !d.restoreNormal && d.restoreIntent);
      item('BackupDemo.txt DACL never grants Users/bob directly',
        !(snap.backupDemo?.aces ?? []).some(a =>
          a.sid === USERS || a.sid === bob?.sid));
      return done();
    }
    case 'sensitive': {
      const contexts = snap.demos?.services?.contexts ?? [];
      item('Two service contexts compared (Local Service / Network Service)',
        contexts.length >= 2);
      item('Service contexts hold SeImpersonatePrivilege, not SeDebugPrivilege',
        contexts.every(c => c.privileges.includes('SeImpersonatePrivilege')
          && !c.privileges.includes('SeDebugPrivilege')));
      item('Elevated labadmin holds the sensitive set (Debug/LoadDriver/TakeOwnership)',
        who('labadmin', '/priv').some(a => a.isElevated
          && hasPriv(a, 'SeDebugPrivilege')
          && hasPriv(a, 'SeLoadDriverPrivilege')
          && hasPriv(a, 'SeTakeOwnershipPrivilege')));
      return done();
    }
    case 'review': {
      item('Three contexts investigated: alice, filtered labadmin, elevated labadmin',
        who('alice', '/priv').length >= 1
        && who('labadmin', '/priv').some(a => !a.isElevated)
        && who('labadmin', '/priv').some(a => a.isElevated));
      item('Same account, different privilege sets (SeDebugPrivilege only elevated)',
        who('labadmin', '/priv').some(a => !a.isElevated && !hasPriv(a, 'SeDebugPrivilege'))
        && who('labadmin', '/priv').some(a => a.isElevated && hasPriv(a, 'SeDebugPrivilege')));
      item('Service context summary recorded for the investigation',
        (snap.demos?.services?.contexts ?? []).length >= 2);
      return done();
    }
    case 'restore': {
      item('SeTimeZonePrivilege assignment restored (Administrators/Local Service only)',
        !operatorsAssigned
        && tzAssigned.includes(ADMIN.toLowerCase())
        && !tzAssigned.includes(USERS.toLowerCase()));
      item('rights.inf deleted after the lab',
        snap.rightsInfPresent === false);
      item('Fresh alice token no longer holds SeTimeZonePrivilege',
        who('alice', '/priv').length >= 1
        && !hasPriv(who('alice', '/priv')[who('alice', '/priv').length - 1],
          'SeTimeZonePrivilege'));
      return done();
    }
  }
};
