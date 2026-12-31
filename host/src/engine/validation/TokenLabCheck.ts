import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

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
  logonSid: string | null;
  authenticationId: { lowPart: number; highPart: number } | null;
  privileges: Array<{ name: string; enabled: boolean }>;
}
interface Snapshot {
  audit?: AuditEntry[];
  groups?: Array<{ name: string; sid: string; members: string[] }>;
  users?: Array<{ name: string; sid: string }>;
  report?: { owner?: string; aces?: Array<{ sid: string; type: string; rights: string }> } | null;
  clientReport?: { aces?: Array<{ sid: string; type: string; rights: string }> } | null;
  impersonation?: {
    processUser: string; threadARead: boolean; threadBRead: boolean;
    afterRevertRead: boolean; identificationRefused: boolean;
  } | null;
  demoFilePresent?: boolean;
}

const ADMIN = 'S-1-5-32-544';

/**
 * Lab 13 (access token) checkpoints. Reads the token-query audit
 * (captured logon-token facts at query time), SAM group membership,
 * the report DACL and the impersonation demo result published by
 * js/model/security.js as lab.token. Old-token vs new-logon group
 * differences come from audit entries, not command text.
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
  const user = (name: string) => (snap.users ?? []).find(u => u.name.toLowerCase() === name);
  const alice = user('alice'), bob = user('bob'), labadmin = user('labadmin');
  const readers = (snap.groups ?? []).find(g => g.name.toLowerCase() === 'winlabreaders');
  const who = (name: string, detail?: string) => audit.filter(a =>
    a.action === 'whoami' && (a.principalName || '').toLowerCase() === name
    && (detail == null || (a.detail || '').toLowerCase().includes(detail)));
  const hasSid = (a: AuditEntry, sid?: string) =>
    !!sid && a.tokenSids.some(x => x.toLowerCase() === sid.toLowerCase());

  switch (mode) {
    case 'identity': {
      item('alice token queried: whoami /user, /groups and /priv',
        who('alice', '/user').length >= 1 && who('alice', '/groups').length >= 1
        && who('alice', '/priv').length >= 1);
      item('Token user SID is alice SAM SID; USERNAME string cannot change it',
        !!alice && who('alice').every(a => a.principalSid === alice.sid)
        && who('alice').some(a => a.integrityLevel === 'Medium'));
      return done();
    }
    case 'structure': {
      item('whoami /all and WindowsIdentity.GetCurrent() read the same token',
        who('alice', '/all').length >= 1
        && audit.some(a => a.action === 'windows-identity'
          && a.principalSid === alice?.sid));
      item('Token Inspector opened; token carries TokenId/Owner/PrimaryGroup/DefaultDacl',
        audit.some(a => a.action === 'token-inspector' && !!a.tokenId
          && !!a.ownerSid && !!a.primaryGroupSid && a.defaultDacl.length >= 2));
      return done();
    }
    case 'group-token': {
      const aliceWho = who('alice', '/groups');
      const before = aliceWho.find(a => !hasSid(a, readers?.sid));
      const after = aliceWho.find(a => hasSid(a, readers?.sid));
      item('WinLabReaders exists in SAM with alice added then removed (final: not a member)',
        !!readers && !(readers.members || []).some(m =>
          m.toLowerCase() === 'alice' || m === alice?.sid));
      item('Old alice token lacked the group, new logon token contained it',
        !!before && !!after && audit.indexOf(before) < audit.indexOf(after));
      item('After removal a fresh alice logon token no longer contains the group',
        !!after && aliceWho.some(a => audit.indexOf(a) > audit.indexOf(after)
          && !hasSid(a, readers?.sid)));
      item('report.txt DACL grants WinLabReaders RX and never Users',
        !!readers && (snap.report?.aces ?? []).some(a =>
          a.sid === readers.sid && a.type === 'allow' && /RX|R/.test(a.rights))
        && !(snap.report?.aces ?? []).some(a => a.sid === 'S-1-5-32-545'));
      return done();
    }
    case 'deny-only': {
      const filtered = who('labadmin', '/groups').find(a =>
        a.denyOnlySids.some(x => x.toUpperCase() === ADMIN)
        && a.integrityLevel === 'Medium' && !a.isElevated);
      const elevated = who('labadmin', '/groups').find(a =>
        hasSid(a, ADMIN) && !a.denyOnlySids.some(x => x.toUpperCase() === ADMIN)
        && a.integrityLevel === 'High' && a.isElevated);
      item('Filtered labadmin token: Administrators deny-only, Medium',
        !!filtered);
      item('Elevated labadmin token: same user SID, Administrators enabled, High',
        !!elevated && !!labadmin && filtered?.principalSid === labadmin.sid
        && elevated.principalSid === labadmin.sid);
      return done();
    }
    case 'privileges': {
      const adj = audit.filter(a => a.action === 'adjust-privilege');
      item('Present privilege disabled then re-enabled on own token',
        adj.some(a => a.ok && (a.detail || '').includes('SeChangeNotifyPrivilege=disable'))
        && adj.some(a => a.ok && (a.detail || '').includes('SeChangeNotifyPrivilege=enable')));
      item('Absent privilege cannot be added (PrivilegeNotHeld)',
        adj.some(a => !a.ok && (a.detail || '').includes('SeDebugPrivilege')
          && (a.detail || '').includes('PrivilegeNotHeld')));
      item('Elevated token holds SeDebugPrivilege present-but-Disabled by default',
        who('labadmin', '/priv').some(a => a.isElevated
          && a.privileges.some(p => p.name === 'SeDebugPrivilege')));
      return done();
    }
    case 'primary': {
      item('alice child process context queried (whoami /all as alice)',
        who('alice', '/all').length >= 1);
      item('runas bob is a different logon: bob SID and different AuthenticationId',
        !!bob && who('bob', '/user').some(a => a.principalSid === bob.sid
          && !!a.authenticationId
          && who('alice').every(x => !x.authenticationId
            || x.authenticationId.lowPart !== a.authenticationId!.lowPart
            || x.authenticationId.highPart !== a.authenticationId!.highPart)));
      return done();
    }
    case 'impersonation': {
      const d = snap.impersonation;
      item('Impersonation demo ran: thread A (bob) read, thread B (alice) denied',
        !!d && d.processUser === 'alice' && d.threadARead && !d.threadBRead);
      item('Identification level refused; after revert alice denied again',
        !!d && d.identificationRefused && !d.afterRevertRead);
      item('client-report.txt DACL allows bob, not alice/Users',
        !!bob && (snap.clientReport?.aces ?? []).some(a => a.sid === bob.sid && a.type === 'allow')
        && !(snap.clientReport?.aces ?? []).some(a => a.sid === alice?.sid));
      return done();
    }
    case 'sessions': {
      item('whoami /logonid queried in at least two logon sessions',
        new Set(audit.filter(a => a.action === 'whoami'
          && (a.detail || '').includes('/logonid') && a.logonSid)
          .map(a => a.logonSid)).size >= 2);
      item('Logon SID form S-1-5-5-X-Y matches AuthenticationId LUID',
        audit.some(a => a.logonSid && a.authenticationId
          && a.logonSid === `S-1-5-5-${a.authenticationId.highPart >>> 0}-${a.authenticationId.lowPart >>> 0}`));
      return done();
    }
    case 'default-dacl': {
      // Filtered (Limited) tokens carry SYSTEM + the user in their
      // default DACL; Administrators appears only on the full token.
      item('Token DefaultDacl inspected (SYSTEM/user Full; Administrators only when elevated)',
        audit.some(a => a.action === 'token-inspector'
          && a.defaultDacl.some(x => x.sid === 'S-1-5-18' && x.rights === 'F')
          && !!a.principalSid
          && a.defaultDacl.some(x => x.sid === a.principalSid && x.rights === 'F')
          && (a.isElevated
            ? a.defaultDacl.some(x => x.sid === ADMIN)
            : !a.defaultDacl.some(x => x.sid === ADMIN))));
      item('Demo file created then removed; report DACL stays separate state',
        snap.demoFilePresent === false && !!snap.report?.aces?.length);
      return done();
    }
    case 'review': {
      const contexts = [
        who('alice', '/groups').length >= 1,
        who('labadmin', '/groups').some(a => !a.isElevated
          && a.denyOnlySids.some(x => x.toUpperCase() === ADMIN)),
        who('labadmin', '/groups').some(a => a.isElevated
          && a.integrityLevel === 'High')
      ];
      item('Three contexts investigated: alice, filtered labadmin, elevated labadmin',
        contexts.every(Boolean));
      item('Same account, two tokens: labadmin SIDs equal, integrity differs',
        !!labadmin && who('labadmin').every(a => a.principalSid === labadmin.sid)
        && new Set(who('labadmin').map(a => a.integrityLevel)).size >= 2);
      return done();
    }
  }
};
