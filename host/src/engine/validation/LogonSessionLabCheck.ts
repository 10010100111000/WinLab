import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

export const LOGON_SESSION_LAB_CHECK = 'machine.logonSessionLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'multiple-logons', 'token-statistics', 'logon-sid-scope', 'enumerate',
    'terminal-vs-logon', 'lifecycle', 'events', 'netonly-cache',
    'investigate', 'restore'
  ])
});

interface AuthId { lowPart: number; highPart: number }
interface AuditEntry {
  action: string; detail: string | null; ok: boolean;
  principalName?: string | null; principalSid?: string | null;
  authenticationId?: AuthId | null; logonSid?: string | null;
  targetName?: string | null; logonType?: number; outboundUserName?: string | null;
  eventIds?: number[]; logonId?: string | number | null;
  processes?: Array<{ pid: number; image: string; user: string; sessionId: number }>;
}
interface Context {
  id: string; state: string; userName: string; userSid: string;
  logonType: number; logonTypeName: string; targetLogonId: string;
  authenticationId: AuthId; logonSid: string | null; sessionId: number;
  outboundUserName?: string | null; processRefs?: number[];
  userInitiatedLogoff?: boolean;
}
interface Proc {
  pid: number; ppid: number; image: string; title: string | null;
  user: string; session: number;
  token: {
    principalName: string; principalSid: string; tokenId: string | null;
    tokenIdLuid: AuthId | null; modifiedId: AuthId | null;
    authenticationId: AuthId | null; logonSid: string | null;
    tokenType: string; groupCount: number; privilegeCount: number;
    tokenSids: string[]; sessionId: number;
  } | null;
}
interface Snapshot {
  audit?: AuditEntry[];
  contexts?: Context[];
  processes?: Proc[];
  events?: Array<{ record: number; id: number; data: Record<string, string> }>;
  originalAliceAuth?: AuthId | null;
  users?: Array<{ name: string; sid: string; enabled: boolean }>;
  auditPolicy?: { logon: number; logoff: number } | null;
  userScope?: { aces: Array<{ sid: string; type: string; rights: string }> } | null;
  logonScope?: { aces: Array<{ sid: string; type: string; rights: string }> } | null;
  sessionDirPresent?: boolean;
}

const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();
const authKey = (id?: AuthId | null) => id ? `${id.highPart >>> 0}:${id.lowPart >>> 0}` : '';
const logonSidOf = (id?: AuthId | null) =>
  id ? `S-1-5-5-${id.highPart >>> 0}-${id.lowPart >>> 0}` : '';

/**
 * Lab 23 (logon session) checkpoints. Reads lab.logonSession: the
 * real logon-session registry (desktop + runas/netonly contexts),
 * live process primary tokens (TokenId/AuthenticationId/ModifiedId),
 * the UserScope/LogonScope DACLs, structured 4624/4634/4647 events
 * and the audit policy. No credential material is recorded.
 */
export const checkLogonSessionLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<Snapshot>('lab.logonSession');
  if (!snap) {
    item('Logon-session state published', false,
      'Open the lab desktop and run whoami / session-inspector first.');
    return done();
  }
  const audit = snap.audit || [];
  const contexts = snap.contexts || [];
  const procs = snap.processes || [];
  const events = snap.events || [];
  const alice = (snap.users || []).find(u => same(u.name, 'alice'));
  const bob = (snap.users || []).find(u => same(u.name, 'bob'));
  const aliceCtx = contexts.filter(c => same(c.userName, 'alice') && c.logonType === 2);
  const original = aliceCtx.find(c => authKey(c.authenticationId) === authKey(snap.originalAliceAuth))
    || aliceCtx[0];
  const independentCandidates = aliceCtx.filter(c => original
    && authKey(c.authenticationId) !== authKey(original.authenticationId));
  const independent = independentCandidates.find(c => c.state !== 'Ended')
    || independentCandidates[independentCandidates.length - 1];
  const aliceProcs = procs.filter(p => p.token && alice && same(p.token.principalSid, alice.sid));
  const originalProcs = aliceProcs.filter(p => original
    && authKey(p.token!.authenticationId) === authKey(original.authenticationId));
  const did = (action: string, ok = true, pred?: (a: AuditEntry) => boolean) =>
    audit.some(a => a.action === action && a.ok === ok && (!pred || pred(a)));

  if (mode === 'multiple-logons') {
    item('Two alice Interactive logon sessions exist (original + independent runas)',
      !!original && !!independent && same(original.userSid, independent.userSid),
      'runas alice, start child windows, then runas alice again.');
    item('Ordinary child processes share the original AuthenticationId',
      originalProcs.length >= 3,
      'From SessionAlice: start cmd.exe twice (SessionChildA/B).');
    item('whoami /user and /logonid observed in both alice contexts',
      ['/user', '/logonid'].every(arg =>
        did('whoami', true, a => a.detail === arg && same(a.principalName, 'alice')
          && authKey(a.authenticationId) === authKey(original?.authenticationId))
        && did('whoami', true, a => a.detail === arg && same(a.principalName, 'alice')
          && authKey(a.authenticationId) === authKey(independent?.authenticationId))),
      'Run whoami /user and whoami /logonid in SessionAlice and SessionAliceIndependent.');
    item('Same user SID, different logon SIDs',
      !!original && !!independent && original.logonSid === logonSidOf(original.authenticationId)
      && independent.logonSid === logonSidOf(independent.authenticationId)
      && original.logonSid !== independent.logonSid);
  }

  if (mode === 'token-statistics') {
    item('Session Inspector opened', did('session-inspector'));
    item('Token Inspector opened (desktop token statistics)', did('token-inspector'));
    item('Alice tokens carry TokenId/ModifiedId/GroupCount/PrivilegeCount',
      aliceProcs.length >= 2 && aliceProcs.every(p => !!p.token!.tokenIdLuid
        && !!p.token!.modifiedId && p.token!.groupCount > 0 && p.token!.privilegeCount > 0));
    item('Independent logon has a different TokenId and AuthenticationId',
      !!original && !!independent
      && originalProcs.some(p => aliceProcs.some(q =>
        authKey(q.token!.authenticationId) === authKey(independent.authenticationId)
        && authKey(q.token!.tokenIdLuid) !== authKey(p.token!.tokenIdLuid))));
  }

  if (mode === 'logon-sid-scope') {
    const originalSid = logonSidOf(original?.authenticationId);
    item('UserScope DACL grants the alice user SID',
      !!alice && !!snap.userScope?.aces.some(a => same(a.sid, alice.sid) && a.type === 'allow'));
    item('LogonScope DACL grants only the original logon SID (not alice)',
      !!snap.logonScope?.aces.some(a => same(a.sid, originalSid) && a.type === 'allow')
      && !!alice && !snap.logonScope.aces.some(a => same(a.sid, alice.sid)));
    item('Original logon read both scope files',
      did('read', true, a => /UserScope\.txt$/i.test(a.detail || '')
        && authKey(a.authenticationId) === authKey(original?.authenticationId))
      && did('read', true, a => /LogonScope\.txt$/i.test(a.detail || '')
        && authKey(a.authenticationId) === authKey(original?.authenticationId)),
      'In SessionAlice: type both files under C:\\WinLab-Session.');
    item('Independent logon read UserScope but was denied LogonScope',
      did('read', true, a => /UserScope\.txt$/i.test(a.detail || '')
        && authKey(a.authenticationId) === authKey(independent?.authenticationId))
      && did('read', false, a => /LogonScope\.txt$/i.test(a.detail || '')
        && authKey(a.authenticationId) === authKey(independent?.authenticationId)),
      'In SessionAliceIndependent: type both files; LogonScope must be denied.');
    item('whoami /groups observed in the original logon (real whoami filters the logon SID group)',
      did('whoami', true, a => a.detail === '/groups' && same(a.principalName, 'alice')
        && authKey(a.authenticationId) === authKey(original?.authenticationId)),
      'In SessionAlice: whoami /groups. If the original windows were all closed, log on as alice again (scope rebinds) and redo Tasks 1/3.');
  }

  if (mode === 'enumerate') {
    item('Win32_LogonSession enumerated via CIM',
      did('get-ciminstance', true, a => /Win32_LogonSession/i.test(a.detail || '')));
    item('Win32_LoggedOnUser association queried for an alice LogonId',
      did('get-cimassociatedinstance', true, a => /Win32_LoggedOnUser/i.test(a.detail || '')
        && [original, independent].some(c => c
          && String(a.logonId) === String(c.authenticationId.lowPart >>> 0))));
    item('Both alice sessions are current (not Ended) logon sessions',
      !!original && !!independent && original.state !== 'Ended' && independent.state !== 'Ended');
  }

  if (mode === 'terminal-vs-logon') {
    item('query user and query session observed',
      did('query-user') && did('query-session'));
    item('Get-Process SessionId observed on an alice process',
      did('get-process', true, a => (a.processes ?? [])
        .some(pr => /alice/i.test(pr.user || ''))),
      'In an alice PowerShell window: Get-Process -Id $PID.');
    item('Same terminal SessionId, different AuthenticationIds',
      !!original && !!independent && original.sessionId === independent.sessionId
      && authKey(original.authenticationId) !== authKey(independent.authenticationId));
  }

  if (mode === 'lifecycle') {
    item('Original alice session still Active through child process references',
      !!original && original.state === 'Active' && originalProcs.length >= 2
      && !originalProcs.some(p => /SessionAlice$/i.test(p.title || '')),
      'Close SessionAlice, keep SessionChildA/B, refresh session-inspector.');
    item('Independent alice session Ended after last reference released',
      !!independent && independent.state === 'Ended',
      'Close SessionAliceIndependent, then refresh session-inspector.');
    item('4634 written for the independent session (no 4647: not user logoff)',
      !!independent && events.some(e => e.id === 4634
        && same(e.data.TargetLogonId, independent.targetLogonId)
        && e.data.LogonType === '2')
      && !events.some(e => e.id === 4647
        && same(e.data.TargetLogonId, independent.targetLogonId)));
  }

  if (mode === 'events') {
    const bobCtx = contexts.find(c => same(c.userName, 'bob'));
    item('bob whoami /user and /logonid observed in his logon',
      (() => {
        const bobCtx0 = contexts.find(c => same(c.userName, 'bob'));
        return !!bobCtx0 && ['/user', '/logonid'].every(arg =>
          did('whoami', true, a => a.detail === arg && same(a.principalName, 'bob')
            && authKey(a.authenticationId) === authKey(bobCtx0.authenticationId)));
      })(),
      'In SessionBob: whoami /user and whoami /logonid before logoff.');
    item('Bob logon session ended by user-initiated logoff',
      !!bobCtx && bobCtx.state === 'Ended' && !!bobCtx.userInitiatedLogoff,
      'runas bob, whoami /user, whoami /logonid, then logoff.');
    item('4647 has TargetLogonId and no LogonType; 4634 carries LogonType',
      !!bobCtx && events.some(e => e.id === 4647
        && same(e.data.TargetLogonId, bobCtx.targetLogonId) && !e.data.LogonType)
      && events.some(e => e.id === 4634
        && same(e.data.TargetLogonId, bobCtx.targetLogonId) && e.data.LogonType === '2'));
    item('4624 events correlate by TargetLogonId for alice and bob',
      !!original && !!bobCtx
      && events.some(e => e.id === 4624 && same(e.data.TargetLogonId, original.targetLogonId))
      && events.some(e => e.id === 4624 && same(e.data.TargetLogonId, bobCtx.targetLogonId)));
    item('Security events queried with Get-WinEvent (4624/4634/4647)',
      did('get-winevent', true, a => (a.eventIds || []).includes(4624)
        && (a.eventIds || []).includes(4634) && (a.eventIds || []).includes(4647)));
  }

  if (mode === 'netonly-cache') {
    const netonly = contexts.find(c => c.logonType === 9);
    item('NewCredentials context: local identity is labadmin, outbound is alice',
      !!netonly && same(netonly.userName, 'labadmin')
      && same(netonly.outboundUserName, 'alice')
      && authKey(netonly.authenticationId) !== authKey(original?.authenticationId));
    item('whoami /user and /logonid in netonly window still show the caller',
      !!netonly && ['/user', '/logonid'].every(arg =>
        did('whoami', true, a => a.detail === arg && same(a.principalName, 'labadmin')
          && authKey(a.authenticationId) === authKey(netonly.authenticationId))),
      'In the netonly window: whoami /user and whoami /logonid.');
    item('klist observed (workgroup: no Kerberos tickets is normal)',
      did('klist'));
  }

  if (mode === 'investigate') {
    const bobCtx = contexts.find(c => same(c.userName, 'bob'));
    item('Two live alice processes share the original logon session',
      originalProcs.length >= 2 && !!original && original.state === 'Active');
    item('Independent alice and bob sessions are Ended with 4634 evidence',
      !!independent && independent.state === 'Ended'
      && !!bobCtx && bobCtx.state === 'Ended'
      && events.some(e => e.id === 4634 && same(e.data.TargetLogonId, independent.targetLogonId))
      && events.some(e => e.id === 4634 && same(e.data.TargetLogonId, bobCtx.targetLogonId)));
    item('Session Inspector used for the investigation', did('session-inspector'));
    item('netonly context still present and CIM enumeration queried',
      contexts.some(c => c.logonType === 9 && c.state !== 'Ended')
      && did('get-ciminstance', true, a => /Win32_LogonSession/i.test(a.detail || '')),
      'Keep the netonly window open; Get-CimInstance Win32_LogonSession.');
    item('Decimal CIM LogonId converts to the hex TargetLogonId',
      !!original && BigInt(original.targetLogonId)
        === ((BigInt(original.authenticationId.highPart >>> 0) << 32n)
          | BigInt(original.authenticationId.lowPart >>> 0)));
  }

  if (mode === 'restore') {
    const live = contexts.filter(c => c.id !== 'desktop' && c.state !== 'Ended');
    item('Secondary logon windows closed (no live runas/netonly contexts)',
      live.length === 0, 'Close alice child windows and the netonly window.');
    item('Teaching objects removed', snap.sessionDirPresent === false,
      'Remove C:\\WinLab-Session.');
    item('Logoff audit restored to No Auditing, history kept',
      snap.auditPolicy?.logoff === 0 && events.some(e => e.id === 4634),
      'Elevated: auditpol /set /subcategory:Logoff /success:disable');
    item('alice and bob accounts still enabled',
      !!alice?.enabled && !!bob?.enabled);
  }

  return done();
};
