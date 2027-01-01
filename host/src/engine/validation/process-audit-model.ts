/**
 * Lab 34 process-creation audit model (docs/labs/WinLab-Lab34.md).
 *
 * Pure, policy-gated event construction plus the volatile snapshot
 * contract the guest publishes as `lab.processAudit`. The guest JS
 * process/event model is the runtime authority: it must call the
 * equivalent of these builders from the real spawn/exit paths (never
 * from a query), sampling the effective policy at event time. This
 * module is the host-side statement of that contract so the checker
 * can cross-validate events against processes, tokens, logon events
 * and the policy timeline instead of trusting event text alone.
 *
 * Gating rules (real Windows behaviour, not lab inventions):
 * - 4688 is written only when the Detailed Tracking > Process
 *   Creation subcategory has the success bit at creation time.
 * - 4689 is governed independently by Process Termination.
 * - CommandLine is populated only when the "Include command line in
 *   process creation events" policy is enabled at creation time;
 *   otherwise the field is empty. History is never rewritten.
 * - TokenElevationType / MandatoryLabel come from the new process's
 *   primary token, never from the account name.
 */

export const PROCESS_CREATION_GUID = '0CCE922B-69AE-11D9-BED3-505054503030';
export const PROCESS_TERMINATION_GUID = '0CCE922C-69AE-11D9-BED3-505054503030';
export const PROCESS_AUDIT_SNAPSHOT_KEY = 'lab.processAudit';

/** Audit subcategory mode bits, as in WS.evt: 1 success, 2 failure. */
export type AuditMode = number;

export interface ProcessAuditPolicy {
  processCreation: AuditMode;
  processTermination: AuditMode;
  /** ProcessCreationIncludeCmdLine_Enabled: true/false, null = 未配置. */
  includeCmdLine: boolean | null;
}

export interface ProcessAuditPolicyEntry extends ProcessAuditPolicy {
  at: string;
  seq: number;
  /** 'fixture' = teacher preset activity, 'student' = learner change. */
  actor: 'fixture' | 'student' | 'system';
}

export interface AuditActionFact {
  id: number;
  action: string;
  detail: string | null;
  ok: boolean;
  principalName?: string | null;
  elevated?: boolean;
  at?: string;
  [key: string]: unknown;
}

export interface ProcessTokenFact {
  principalSid?: string | null;
  principalName?: string | null;
  integrityLevel?: string | null;
  integritySid?: string | null;
  isElevated?: boolean;
  /** 'Default' | 'Full' | 'Limited' (guest short form). */
  elevationType?: string | null;
  authenticationId?: { lowPart: number; highPart: number } | string | null;
}

export interface ProcessFact {
  pid: number;
  ppid: number | null;
  image: string;
  path?: string | null;
  cmdLine?: string | null;
  user?: string | null;
  started?: string | null;
  exited?: string | null;
  exitCode?: number | null;
  fixture?: boolean;
  token?: ProcessTokenFact | null;
}

export interface SecurityEventFact {
  record: number;
  id: number;
  time: string;
  log: string;
  source: string;
  /** EventData named fields exactly as ToXml()/Event Viewer XML show. */
  data: Record<string, string>;
}

export interface ProcessAuditSnapshot {
  audit?: AuditActionFact[];
  policy?: ProcessAuditPolicy & { original?: ProcessAuditPolicy | null };
  policyTimeline?: ProcessAuditPolicyEntry[];
  /** Security 4688/4689/4624/4634 records copied from the real log. */
  events?: SecurityEventFact[];
  processes?: ProcessFact[];
  history?: ProcessFact[];
  /** Selected files by Windows path (backup CSV, evidence table). */
  files?: Record<string, string | null>;
  securityLogCleared?: boolean;
}

export const hexPid = (pid: number): string => '0x' + (pid >>> 0).toString(16);
export function parseHexPid(value: string | undefined | null): number | null {
  if (!value) return null;
  const n = Number.parseInt(String(value).replace(/^0x/i, ''), 16);
  return Number.isSafeInteger(n) ? n : null;
}

/** 4688 TokenElevationType raw values (%%1936/1937/1938). */
export function elevationCode(elevationType: string | null | undefined): string {
  const t = String(elevationType || '').replace(/^TokenElevationType/i, '');
  if (/^full$/i.test(t)) return '%%1937';
  if (/^limited$/i.test(t)) return '%%1938';
  return '%%1936';
}

const INTEGRITY_SIDS: Record<string, string> = {
  low: 'S-1-16-4096', medium: 'S-1-16-8192',
  high: 'S-1-16-12288', system: 'S-1-16-16384'
};
export function mandatoryLabel(token: ProcessTokenFact | null | undefined): string {
  if (token?.integritySid) return token.integritySid;
  return INTEGRITY_SIDS[String(token?.integrityLevel || 'medium').toLowerCase()]
    || INTEGRITY_SIDS.medium;
}

export function formatLogonId(
  id: { lowPart: number; highPart: number } | string | null | undefined
): string {
  if (typeof id === 'string') return id;
  if (!id || !Number.isSafeInteger(id.lowPart)) return '0x0';
  return '0x' + ((BigInt(id.highPart >>> 0) << 32n)
    | BigInt(id.lowPart >>> 0)).toString(16);
}

export interface ProcessCreationFacts {
  policy: ProcessAuditPolicy;
  record: number;
  time: string;
  computer: string;
  subject: { sid: string; name: string; domain: string;
    logonId: { lowPart: number; highPart: number } | string };
  creator: { pid: number; imagePath: string };
  process: ProcessFact;
  /** The real command line the process was created with. */
  commandLine: string;
}

/** Build a 4688, or null when creation auditing is off. Never backfills. */
export function buildProcessCreationEvent(
  f: ProcessCreationFacts
): SecurityEventFact | null {
  if ((f.policy.processCreation & 1) === 0) return null;
  const token = f.process.token || {};
  return {
    record: f.record, id: 4688, time: f.time, log: 'Security',
    source: 'Microsoft-Windows-Security-Auditing',
    data: {
      SubjectUserSid: f.subject.sid,
      SubjectUserName: f.subject.name,
      SubjectDomainName: f.subject.domain,
      SubjectLogonId: formatLogonId(f.subject.logonId),
      NewProcessId: hexPid(f.process.pid),
      NewProcessName: f.process.path || f.process.image,
      TokenElevationType: elevationCode(token.elevationType),
      ProcessId: hexPid(f.creator.pid),
      CommandLine: f.policy.includeCmdLine === true ? f.commandLine : '',
      TargetUserSid: token.principalSid || f.subject.sid,
      TargetUserName: token.principalName || f.subject.name,
      TargetDomainName: f.subject.domain,
      TargetLogonId: formatLogonId(token.authenticationId ?? f.subject.logonId),
      ParentProcessName: f.creator.imagePath,
      MandatoryLabel: mandatoryLabel(token)
    }
  };
}

export interface ProcessTerminationFacts {
  policy: ProcessAuditPolicy;
  record: number;
  time: string;
  subject: { sid: string; name: string; domain: string;
    logonId: { lowPart: number; highPart: number } | string };
  process: ProcessFact;
  exitCode: number;
}

/** Build a 4689, or null when termination auditing is off. */
export function buildProcessTerminationEvent(
  f: ProcessTerminationFacts
): SecurityEventFact | null {
  if ((f.policy.processTermination & 1) === 0) return null;
  return {
    record: f.record, id: 4689, time: f.time, log: 'Security',
    source: 'Microsoft-Windows-Security-Auditing',
    data: {
      SubjectUserSid: f.subject.sid,
      SubjectUserName: f.subject.name,
      SubjectDomainName: f.subject.domain,
      SubjectLogonId: formatLogonId(f.subject.logonId),
      Status: '0x' + (f.exitCode >>> 0).toString(16),
      ProcessId: hexPid(f.process.pid),
      ProcessName: f.process.path || f.process.image
    }
  };
}

/** Effective policy at a moment, from the sampled timeline. */
export function processAuditPolicyAt(
  timeline: ProcessAuditPolicyEntry[] | undefined, time: string
): ProcessAuditPolicy | null {
  let current: ProcessAuditPolicyEntry | null = null;
  for (const entry of [...(timeline || [])].sort((a, b) => a.seq - b.seq)) {
    if (entry.at <= time) current = entry;
  }
  return current;
}

const baseName = (p: string | undefined | null): string =>
  String(p || '').split('\\').pop()!.toLowerCase();
const sameName = (a?: string | null, b?: string | null): boolean =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();

/**
 * A 4688 is only evidence if it agrees with the real process record:
 * NewProcessId is that process, ProcessId is its creator, the subject
 * is the token principal, and elevation/integrity match the token.
 */
export function creationEventMatchesProcess(
  event: SecurityEventFact, all: ProcessFact[]
): ProcessFact | null {
  if (event.id !== 4688) return null;
  const pid = parseHexPid(event.data.NewProcessId);
  const creatorPid = parseHexPid(event.data.ProcessId);
  const proc = all.find(p => p.pid === pid
    && baseName(p.path || p.image) === baseName(event.data.NewProcessName));
  if (!proc) return null;
  if (creatorPid != null && proc.ppid != null && creatorPid !== proc.ppid)
    return null;
  const principal = proc.token?.principalName || proc.user;
  if (principal && !sameName(principal.split('\\').pop(),
    event.data.SubjectUserName)
    && !sameName(principal.split('\\').pop(), event.data.TargetUserName))
    return null;
  if (proc.token) {
    if (event.data.TokenElevationType
      && event.data.TokenElevationType !== elevationCode(proc.token.elevationType))
      return null;
    if (event.data.MandatoryLabel
      && event.data.MandatoryLabel !== mandatoryLabel(proc.token))
      return null;
  }
  return proc;
}

/** CommandLine may be non-empty only if the policy was on at that time. */
export function commandLineGateConsistent(
  event: SecurityEventFact, timeline: ProcessAuditPolicyEntry[] | undefined
): boolean {
  if (event.id !== 4688 || !event.data.CommandLine) return true;
  const policy = processAuditPolicyAt(timeline, event.time);
  return policy?.includeCmdLine === true;
}

/** Creation auditing must have been on when a 4688 was written. */
export function creationAuditGateConsistent(
  event: SecurityEventFact, timeline: ProcessAuditPolicyEntry[] | undefined
): boolean {
  if (event.id !== 4688) return true;
  const policy = processAuditPolicyAt(timeline, event.time);
  return !!policy && (policy.processCreation & 1) !== 0;
}
