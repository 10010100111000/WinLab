import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

export const IMPERSONATION_LAB_CHECK = 'machine.impersonationLab';
const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum(['service-vs-client', 'process-thread', 'lifecycle', 'levels',
    'privileges', 'duplicate', 'events', 'investigate', 'restore'])
});

interface Audit { action: string; detail: string | null; ok: boolean;
  principalName?: string | null; principalSid?: string | null; [k: string]: unknown }
interface Req { id: number; client: string; mode: string; level?: string;
  authenticated: boolean; ok: boolean; effectiveName?: string | null;
  effectiveSid?: string | null; processName?: string; processSid?: string;
  thread?: string; reverted?: boolean; handleClosed?: boolean;
  authenticationId?: { lowPart: number; highPart: number } | null;
  eventRecords?: number[];
  stages?: Array<{ stage: string; processSid: string; effectiveSid: string | null }>;
  code?: string }
interface Snapshot {
  audit?: Audit[]; requests?: Req[];
  users?: Array<{ name: string; sid: string; enabled: boolean }>;
  report?: { owner?: string; aces?: Array<{ sid: string; type: string; rights: string }>;
    sacl?: Array<{ sid: string; type: string; rights: string }> } | null;
  service?: { name: string; status: string; startName: string; processId: number;
    processUser: string; primaryToken: any } | null;
  threads?: Array<{ id: string; tid: number; token: any; effectiveName: string }>;
  levels?: Array<{ level: string; identifyOk: boolean; identifyName?: string | null;
    localReadOk: boolean; remoteOk: boolean; remoteCode?: string; code?: string;
    requestId?: number }>;
  duplicate?: any; privileges?: any; investigate?: any;
  events?: Array<{ record: number; id: number; data: Record<string, string> }>;
  auditPolicy?: number | null; openHandles?: number; requestsClosed?: boolean;
  reportPresent?: boolean;
}
const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();

/** Lab 24 checkpoints: real report DACL/SACL, service primary token,
 * per-thread impersonation tokens, request traces and 4656/4663. */
export const checkImpersonationLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(e => e.passed), items });
  const snap = world?.getMachine(machineId)?.getVolatile<Snapshot>('lab.impersonation');
  if (!snap) {
    item('Impersonation state published', false,
      'Open the lab desktop and run impersonation-inspector first.');
    return done();
  }
  const audit = snap.audit || [], reqs = snap.requests || [], events = snap.events || [];
  const user = (n: string) => (snap.users || []).find(u => same(u.name, n));
  const alice = user('alice'), bob = user('bob'), doc = user('DocService');
  const did = (action: string, ok = true, pred?: (a: Audit) => boolean) =>
    audit.some(a => a.action === action && a.ok === ok && (!pred || pred(a)));
  const req = (client: string, m: string, ok: boolean) =>
    reqs.some(r => same(r.client, client) && r.mode === m && r.ok === ok && r.authenticated);
  const reportEvents = events.filter(e =>
    /WinLab-Impersonation\\report\.txt$/i.test(e.data.ObjectName || ''));

  if (mode === 'service-vs-client') {
    item('report descriptor inspected (icacls / Get-Acl)',
      did('get-acl', true, a => /WinLab-Impersonation\\report\.txt$/i.test(a.detail || '')),
      "icacls 'C:\\WinLab-Impersonation\\report.txt' or Get-Acl on it.");
    item('whoami /user observed as alice and as bob',
      did('whoami', true, a => a.detail === '/user' && same(a.principalName, 'alice'))
      && did('whoami', true, a => a.detail === '/user' && same(a.principalName, 'bob')),
      'whoami /user in the alice and bob windows.');
    item('guard: report DACL allows alice and DocService, not bob',
      !!alice && !!doc && !!bob
      && !!snap.report?.aces?.some(a => same(a.sid, alice.sid) && a.type === 'allow')
      && !!snap.report?.aces?.some(a => same(a.sid, doc.sid) && a.type === 'allow')
      && !snap.report?.aces?.some(a => same(a.sid, bob.sid) && a.type === 'allow'));
    item('Direct reads: alice allowed, bob denied (real DACL)',
      did('direct-read', true, a => same(a.principalName, 'alice'))
      && did('direct-read', false, a => same(a.principalName, 'bob')),
      'In alice/bob windows: whoami /user; Get-Content the report.');
    item('Service-identity requests succeed for both clients as DocService',
      req('alice', 'service', true) && req('bob', 'service', true)
      && reqs.filter(r => r.mode === 'service').every(r => same(r.effectiveSid, doc?.sid)));
    item('Client-identity requests: alice succeeds, bob denied',
      req('alice', 'client', true) && req('bob', 'client', false)
      && reqs.some(r => same(r.client, 'alice') && r.mode === 'client' && same(r.effectiveSid, alice?.sid))
      && reqs.some(r => same(r.client, 'bob') && r.mode === 'client' && same(r.effectiveSid, bob?.sid)));
  }
  if (mode === 'process-thread') {
    item('Win32_Service queried for WinLabDocService specifically',
      did('get-ciminstance', true, a => /Win32_Service/i.test(a.detail || '')
        && /WinLabDocService/i.test(a.detail || '')));
    item('Service running as DocService with a process id',
      !!snap.service && snap.service.status === 'Running'
      && /DocService/i.test(snap.service.startName) && snap.service.processId > 0
      && same(snap.service.processUser, 'DocService'));
    item('Process primary token is DocService Primary, unchanged by requests',
      !!doc && same(snap.service?.primaryToken?.principalSid, doc.sid)
      && snap.service?.primaryToken?.tokenType === 'Primary'
      && reqs.every(r => !r.processSid || same(r.processSid, doc.sid)));
    item('Two worker threads exist; idle thread has no thread token',
      (snap.threads || []).length >= 2
      && (snap.threads || []).some(t => t.id === 'B' && !t.token
        && same(t.effectiveName, 'DocService')));
    item('A client request recorded thread impersonation token (alice)',
      reqs.some(r => r.mode === 'client' && same(r.client, 'alice')
        && (r.stages || []).some(s => s.stage === 'impersonating'
          && same(s.effectiveSid, alice?.sid) && same(s.processSid, doc?.sid))));
  }
  if (mode === 'lifecycle') {
    // Fresh evidence: the unauthenticated attempt opens this task;
    // alice/bob client requests from Task 1 (before it) do not count.
    const cursor = reqs.find(r => !r.authenticated && r.code === 'UnauthenticatedClient')?.id ?? -1;
    const aliceReq = reqs.find(r => r.id > cursor
      && same(r.client, 'alice') && r.mode === 'client' && r.ok && r.authenticated);
    const bobReq = reqs.find(r => r.id > cursor
      && same(r.client, 'bob') && r.mode === 'client' && !r.ok && r.authenticated
      && r.code !== 'ResidualImpersonationBlocked');
    item('Alice request (new, after unauthenticated attempt) stages: waiting DocService -> impersonating alice -> reverted DocService',
      !!aliceReq && !!doc && !!alice
      && (aliceReq.stages || []).some(s => s.stage === 'waiting' && same(s.effectiveSid, doc.sid))
      && (aliceReq.stages || []).some(s => s.stage === 'impersonating' && same(s.effectiveSid, alice.sid))
      && (aliceReq.stages || []).some(s => s.stage === 'reverted' && same(s.effectiveSid, doc.sid))
      && aliceReq.reverted === true && aliceReq.handleClosed === true);
    item('Bob failed request still reverted and closed its handle state',
      !!bobReq && bobReq.reverted === true && bobReq.handleClosed === true);
    item('Unauthenticated username alone obtains no token',
      reqs.some(r => !r.authenticated && !r.ok && r.code === 'UnauthenticatedClient'));
    item('No thread retains an impersonation token now',
      (snap.threads || []).every(t => !t.token));
  }
  if (mode === 'levels') {
    const lv = (n: string) => (snap.levels || []).find(l => l.level === n);
    item('Anonymous cannot identify the client',
      !!lv('Anonymous') && !lv('Anonymous')!.identifyOk && !lv('Anonymous')!.localReadOk);
    item('Identification identifies alice but cannot impersonate/read',
      !!lv('Identification') && lv('Identification')!.identifyOk
      && same(lv('Identification')!.identifyName, 'alice')
      && !lv('Identification')!.localReadOk
      && lv('Identification')!.code === 'BadImpersonationLevel');
    item('Impersonation reads locally as alice',
      !!lv('Impersonation') && lv('Impersonation')!.localReadOk);
    item('Delegation does not by itself grant remote access',
      !!lv('Delegation') && lv('Delegation')!.localReadOk && !lv('Delegation')!.remoteOk);
    item('Level cannot be raised through the observer (real duplicate attempt denied)',
      did('level-raise', false)
      && (snap.levels || []).every(l => typeof l.requestId === 'number'));
  }
  if (mode === 'privileges') {
    item('whoami /priv observed in own terminal',
      did('whoami', true, a => a.detail === '/priv'));
    item('secpol.msc user rights assignment viewed',
      did('secpol', true),
      'Open secpol.msc and view the impersonation privileges.');
    item('privileges observer run against the DocService token',
      did('privileges', true, a => same(a.detail, 'DocService')));
    item('DocService token holds SeImpersonatePrivilege enabled (SERVICE SID)',
      snap.privileges?.service?.SeImpersonatePrivilege === 'Enabled');
    item('DocService token lacks SeAssignPrimaryTokenPrivilege (not interchangeable)',
      snap.privileges?.service?.SeAssignPrimaryTokenPrivilege === 'Absent');
    item('Policy assignment lists SeImpersonate for SERVICE (S-1-5-6), not ordinary users',
      (snap.privileges?.assignment?.SeImpersonatePrivilege || [])
        .some((s: string) => same(s, 'S-1-5-6'))
      && !(snap.privileges?.assignment?.SeImpersonatePrivilege || [])
        .some((s: string) => same(s, 'S-1-5-32-545')));
    item('SeAssignPrimaryToken assignment does not include SERVICE',
      Array.isArray(snap.privileges?.assignment?.SeAssignPrimaryTokenPrivilege)
      && !(snap.privileges.assignment.SeAssignPrimaryTokenPrivilege as string[])
        .some((s: string) => same(s, 'S-1-5-6')));
  }
  if (mode === 'duplicate') {
    const d = snap.duplicate || {};
    item('duplicate observer run (audit evidence, not preset state)',
      did('duplicate', true, a => same(a.detail, 'alice')));
    item('Query-only handle cannot duplicate (TOKEN_DUPLICATE required)',
      d.queryOnlyDuplicateOk === false);
    item('Legal copy keeps SID + AuthenticationId, new TokenId',
      !!alice && same(d.source?.principalSid, alice.sid)
      && same(d.copy?.principalSid, alice.sid)
      && JSON.stringify(d.source?.authenticationId) === JSON.stringify(d.copy?.authenticationId)
      && d.source?.tokenIdLuid && d.copy?.tokenIdLuid
      && JSON.stringify(d.source.tokenIdLuid) !== JSON.stringify(d.copy.tokenIdLuid));
    item('Copy type follows request; level cannot exceed source',
      d.copy?.tokenType === 'Impersonation' && d.raiseLevelOk === false);
    item('Ordinary child process (real spawn) uses process primary token, not thread token',
      typeof d.childPid === 'number' && d.childPid > 0
      && same(d.childProcessUser, 'DocService')
      && !!doc && same(d.childPrincipalSid, doc.sid)
      && d.childTokenType === 'Primary');
  }
  if (mode === 'events') {
    item('File System audit success+failure enabled with report SACL',
      snap.auditPolicy === 3 && (snap.report?.sacl || []).length >= 2);
    // Fresh requests for this task: client requests recorded after
    // the duplicate-token observer (Task 6) — Task 1/3 events alone
    // do not satisfy the re-run this task asks for. Each request
    // carries the Security records it produced.
    const dupAt = audit.map((a, i) => ({ a, i }))
      .filter(({ a }) => a.action === 'duplicate').pop()?.i ?? -1;
    const freshIds = new Set(audit.filter((a, i) => i > dupAt && a.action === 'request')
      .map(a => a.requestId as number));
    const freshAlice = reqs.find(r => freshIds.has(r.id)
      && same(r.client, 'alice') && r.mode === 'client' && r.ok);
    const freshBob = reqs.find(r => freshIds.has(r.id)
      && same(r.client, 'bob') && r.mode === 'client' && !r.ok
      && r.code !== 'ResidualImpersonationBlocked');
    const logonIdOf = (r?: Req) => r?.authenticationId
      ? '0x' + (r.authenticationId.lowPart >>> 0).toString(16) : '';
    item('Alice client re-run produced 4663 as alice from the service process',
      !!freshAlice && reportEvents.some(e => e.id === 4663
        && (freshAlice.eventRecords || []).includes(e.record)
        && same(e.data.SubjectUserName, 'alice')
        && /WinLabDocService\.exe$/i.test(e.data.ProcessName || '')
        && same(e.data.SubjectLogonId, logonIdOf(freshAlice))),
      'Re-run the alice client request, then query 4656/4663.');
    item('Bob client re-run produced failure 4656, no failure 4663 for bob',
      !!freshBob && reportEvents.some(e => e.id === 4656
        && (freshBob.eventRecords || []).includes(e.record)
        && same(e.data.SubjectUserName, 'bob')
        && same(e.data.SubjectLogonId, logonIdOf(freshBob)))
      && !reportEvents.some(e => e.id === 4663 && same(e.data.SubjectUserName, 'bob')),
      'Re-run the bob client request, then query 4656/4663.');
    item('Security events queried with Get-WinEvent 4656/4663',
      did('get-winevent', true, a => Array.isArray(a.eventIds)
        && (a.eventIds as number[]).includes(4656)
        && (a.eventIds as number[]).includes(4663)));
  }
  if (mode === 'investigate') {
    const inv = snap.investigate || {};
    const byId = (id?: number) => reqs.find(r => r.id === id);
    const aReq = byId(inv.a?.requestId), bReq = byId(inv.b?.requestId);
    const cReq = byId(inv.c?.requestId);
    item('Trace A alice success + revert, B bob denial + revert (real requests)',
      !!aReq && aReq.ok && aReq.reverted === true && aReq.handleClosed === true
      && same(aReq.effectiveSid, alice?.sid)
      && !!bReq && !bReq.ok && bReq.reverted === true && bReq.handleClosed === true
      && same(bReq.effectiveSid, bob?.sid));
    item('Trace C residual alice token blocked before bob read, then cleaned',
      !!cReq && cReq.code === 'ResidualImpersonationBlocked'
      && same(cReq.client, 'bob') && same(cReq.effectiveSid, alice?.sid)
      && cReq.reverted === true && cReq.handleClosed === true
      && (cReq.eventRecords || []).length === 0
      && inv.c?.blocked === true && inv.c?.readAttempted === false
      && inv.c?.cleaned === true
      && (snap.threads || []).every(t => !t.token));
    item('Handle opened while impersonating alice still readable after revert, then closed',
      inv.handleAfterRevertRead === true && inv.handleClosed === true);
  }
  if (mode === 'restore') {
    item('Requests closed (close action run), no residual thread tokens or open handles',
      did('close-requests', true)
      && snap.requestsClosed === true && snap.openHandles === 0
      && (snap.threads || []).every(t => !t.token));
    item('Report present with DACL intact (bob still not granted)',
      snap.reportPresent === true && !!bob
      && !snap.report?.aces?.some(a => same(a.sid, bob.sid) && a.type === 'allow'));
    item('Service still running as DocService; accounts enabled',
      snap.service?.status === 'Running'
      && [alice, bob, doc].every(u => !!u?.enabled));
  }
  return done();
};
