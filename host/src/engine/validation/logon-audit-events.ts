import type { LabWorld } from '../world/LabWorld';

/**
 * Lab 33 (windows-logon-audit) evidence readers.
 *
 * The checker reads the machine's real event store directly: the guest
 * model layer persists `os.events` ({ nextRecord, auditPolicy,
 * auditSubcategories, logs }) as a machine extension, and the host SMB
 * engine writes its 4624/4625 into the same store. No lab-gated
 * snapshot is involved, so every event the checker sees was produced
 * by a real logon / logoff / credential-validation transition and
 * passed the audit subcategory gating in js/model/events.js (or the
 * host equivalent in WorkgroupSmbEngine.writeLogonEvent).
 *
 * Structured fields come from the entry's `data` (EventData). The one
 * producer that does not yet attach `data` is the host SMB engine's
 * type-3 4624/4625; for those entries the same fields are recovered
 * from the formatted message the engine itself wrote. That fallback
 * reads real recorded values only — it never invents a field — and
 * should be deleted once writeLogonEvent attaches EventData.
 */

/** Advanced audit policy subcategories that govern Lab 33 events.
 *  GUIDs are the real Windows subcategory GUIDs (auditpol /list
 *  /subcategory:* /v); mode bits: 1 = success, 2 = failure. */
export const LOGON_AUDIT_SUBCATEGORIES = {
  /** 4624 / 4625 / 4648 */
  logon: '0CCE9215-69AE-11D9-BED3-505054503030',
  /** 4634 / 4647 */
  logoff: '0CCE9216-69AE-11D9-BED3-505054503030',
  /** 4672 */
  specialLogon: '0CCE921B-69AE-11D9-BED3-505054503030',
  /** 4778 / 4779 (also 4800 / 4801 workstation lock/unlock) */
  otherLogonLogoff: '0CCE921C-69AE-11D9-BED3-505054503030',
  /** 4776 */
  credentialValidation: '0CCE923F-69AE-11D9-BED3-505054503030'
} as const;
export type LogonAuditSubcategory = keyof typeof LOGON_AUDIT_SUBCATEGORIES;

export interface SecurityEventEntry {
  record: number;
  id: number;
  level?: string;
  source?: string;
  time?: string;
  message?: string;
  task?: string;
  computer?: string;
  data?: Record<string, string> | null;
}

export interface OsEventsState {
  nextRecord?: number;
  auditPolicy?: Record<string, number>;
  auditSubcategories?: Record<string, number>;
  logs?: Record<string, SecurityEventEntry[]>;
}

/** A Security event with its EventData fields resolved. */
export interface LogonEvent {
  record: number;
  id: number;
  time: string | null;
  computer: string | null;
  source: string | null;
  level: string | null;
  /** EventData named fields (data, or message-recovered for host SMB). */
  fields: Record<string, string>;
  /** True when fields came from structured EventData, not the message. */
  structured: boolean;
}

export function osEvents(world: LabWorld | undefined, machineId: string): OsEventsState | undefined {
  return world?.getMachine(machineId)?.getExtensionState<OsEventsState>('os.events');
}

/**
 * Effective audit mode for a subcategory, mirroring
 * js/model/events.js auditSubcategoryMode: an explicitly configured
 * subcategory wins, then the legacy category, else 0 (No Auditing).
 * Returns null when the machine has no event store yet.
 */
export function auditSubcategoryMode(
  state: OsEventsState | undefined,
  subcategory: LogonAuditSubcategory
): number | null {
  if (!state) return null;
  const guid = LOGON_AUDIT_SUBCATEGORIES[subcategory];
  const configured = state.auditSubcategories || {};
  if (Object.prototype.hasOwnProperty.call(configured, guid)) {
    return Number(configured[guid]) & 3;
  }
  const legacyKey = subcategory === 'credentialValidation'
    ? 'AuditAccountLogon'
    : 'AuditLogonEvents';
  const legacy = (state.auditPolicy || {})[legacyKey];
  return legacy == null ? 0 : Number(legacy) & 3;
}

const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();
export { same as sameLogonName };

/** Normalise a Logon ID for comparison: lowercase, no leading zeros. */
export function normalizeLogonId(value?: string | null): string | null {
  if (!value) return null;
  const m = /^0x([0-9a-f]+)$/i.exec(String(value).trim());
  if (!m) return null;
  const hex = m[1].toLowerCase().replace(/^0+(?=\w)/, '');
  return '0x' + hex;
}

export const isRealLogonId = (value?: string | null): boolean => {
  const id = normalizeLogonId(value);
  return !!id && id !== '0x0' && id !== '0x3e7';
};

/**
 * Recover EventData fields from a formatted 4624/4625 message written
 * by the host SMB engine (the only producer without structured data).
 * Section-aware: Subject vs New Logon / Account For Which Logon
 * Failed are kept apart, exactly as the message separates them.
 */
function fieldsFromMessage(entry: SecurityEventEntry): Record<string, string> {
  const text = entry.message || '';
  const fields: Record<string, string> = {};
  const section = (title: string): string => {
    const start = text.indexOf(title + ':');
    if (start < 0) return '';
    const rest = text.slice(start + title.length + 1);
    const next = rest.search(/\n[A-Z][^\n]*:\n/);
    return next < 0 ? rest : rest.slice(0, next);
  };
  const grab = (block: string, label: string): string | undefined => {
    const m = new RegExp(label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      + ':\\s*\\t*\\s*(.+)').exec(block);
    return m ? m[1].trim() : undefined;
  };
  const subject = section('Subject');
  const target = section(entry.id === 4624 ? 'New Logon' : 'Account For Which Logon Failed');
  const network = section('Network Information');
  const auth = section('Detailed Authentication Information');
  const failure = section('Failure Information');
  const put = (name: string, value?: string) => {
    if (value != null && value !== '') fields[name] = value;
  };
  put('SubjectUserSid', grab(subject, 'Security ID'));
  put('SubjectUserName', grab(subject, 'Account Name'));
  put('SubjectDomainName', grab(subject, 'Account Domain'));
  put('SubjectLogonId', grab(subject, 'Logon ID'));
  put('TargetUserSid', grab(target, 'Security ID'));
  put('TargetUserName', grab(target, 'Account Name'));
  put('TargetDomainName', grab(target, 'Account Domain'));
  put('TargetLogonId', grab(target, 'Logon ID'));
  const type = /Logon Type:\s*\t*\s*(\d+)/.exec(text);
  put('LogonType', type ? type[1] : undefined);
  put('WorkstationName', grab(network, 'Workstation Name'));
  put('IpAddress', grab(network, 'Source Network Address'));
  put('IpPort', grab(network, 'Source Port'));
  put('LogonProcessName', grab(auth, 'Logon Process'));
  put('AuthenticationPackageName', grab(auth, 'Authentication Package'));
  put('LmPackageName', grab(auth, 'Package Name (NTLM only)'));
  put('FailureReason', grab(failure, 'Failure Reason'));
  put('Status', grab(failure, 'Status'));
  put('SubStatus', grab(failure, 'Sub Status'));
  return fields;
}

export function securityEvents(
  world: LabWorld | undefined,
  machineId: string
): LogonEvent[] {
  const entries = osEvents(world, machineId)?.logs?.Security ?? [];
  return entries.map(entry => {
    const structured = !!entry.data && Object.keys(entry.data).length > 0;
    return {
      record: entry.record,
      id: entry.id,
      time: entry.time ?? null,
      computer: entry.computer ?? null,
      source: entry.source ?? null,
      level: entry.level ?? null,
      fields: structured ? { ...(entry.data as Record<string, string>) }
        : fieldsFromMessage(entry),
      structured
    };
  });
}

export const eventsOf = (events: LogonEvent[], ...ids: number[]): LogonEvent[] =>
  events.filter(e => ids.includes(e.id));

/** 4624/4625 whose Target (not Subject) is `user`, optionally one type. */
export function targetLogons(
  events: LogonEvent[],
  id: 4624 | 4625,
  user: string,
  logonType?: number
): LogonEvent[] {
  return events.filter(e => e.id === id
    && same(e.fields.TargetUserName, user)
    && (logonType == null || e.fields.LogonType === String(logonType)));
}

/**
 * Events belonging to one logon session on one machine: the 4624
 * that created it (TargetLogonId), 4672 / 4648-style references
 * (SubjectLogonId), and its logoff/disconnect records
 * (TargetLogonId). Correlation is by the recorded Logon ID only;
 * callers must not mix machines or boot cycles.
 */
export function sessionEvents(events: LogonEvent[], logonId: string): LogonEvent[] {
  const wanted = normalizeLogonId(logonId);
  if (!wanted) return [];
  return events.filter(e =>
    normalizeLogonId(e.fields.TargetLogonId) === wanted
    || normalizeLogonId(e.fields.SubjectLogonId) === wanted);
}
