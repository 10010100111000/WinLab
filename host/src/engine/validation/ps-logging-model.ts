/**
 * Lab 35 PowerShell logging model (docs/labs/WinLab-Lab35.md).
 *
 * Pure, policy-gated event construction plus the volatile snapshot
 * contract the guest publishes as `lab.psLogging`. The guest
 * PowerShell runtime is the authority: module/script-block events are
 * emitted by the engine path that actually invokes a cmdlet or parses
 * a script block, sampling the effective policy at that moment; the
 * checker cross-validates events against recorded invocations,
 * script blocks, transcripts, history and the policy timeline.
 *
 * Gating rules (Windows PowerShell 5.1 behaviour):
 * - 4103 (module logging) only for cmdlets whose module is listed in
 *   the ModuleLogging policy ('*' = all modules). It records command
 *   invocation / parameter binding, not a terminal recording.
 * - 4104 (script block logging) only when ScriptBlockLogging is
 *   enabled — with the documented exception that 5.x may still log
 *   script blocks it deems suspicious, so "policy off" must never be
 *   taught as "absolutely no 4104". Benign teaching markers are not
 *   suspicious and produce nothing while the policy is off.
 * - 4105/4106 (script block invocation start/complete) only when
 *   ScriptBlockLogging is enabled AND its invocation-logging option
 *   (EnableScriptBlockInvocationLogging, the "Log script block
 *   invocation start / stop events" checkbox under the enabled
 *   policy) is on. They are Verbose, tasks Starting/Stopping
 *   Command, and carry only ScriptBlockId + RunspaceId — the block
 *   text itself is the 4104 with the same ScriptBlockId. A 4105 is
 *   written when invocation begins and its 4106 when it completes,
 *   including when the block throws.
 * - Long script blocks split into MessageNumber/MessageTotal parts
 *   sharing one ScriptBlockId. The split threshold here is a labelled
 *   simulation parameter, not a claim about Windows internals.
 * - Transcription and history are host/session records, not engine
 *   audit events; they are modelled separately below.
 */

export const PS_OPERATIONAL_LOG = 'Microsoft-Windows-PowerShell/Operational';
export const PS_CLASSIC_LOG = 'Windows PowerShell';
export const PS_LOGGING_SNAPSHOT_KEY = 'lab.psLogging';
/** Simulated 4104 split threshold (chars); labelled as such in the lab. */
export const SCRIPT_BLOCK_CHUNK_CHARS = 500;

export interface ModuleLoggingPolicy {
  enabled: boolean;
  moduleNames: string[];
}
export interface ScriptBlockLoggingPolicy {
  enabled: boolean;
  invocationLogging: boolean;
}
export interface TranscriptionPolicy {
  enabled: boolean;
  outputDirectory: string;
  invocationHeader: boolean;
}
export interface PsLoggingPolicy {
  /** null = policy key 未配置 (not the same as explicitly disabled). */
  moduleLogging: ModuleLoggingPolicy | null;
  scriptBlockLogging: ScriptBlockLoggingPolicy | null;
  transcription: TranscriptionPolicy | null;
}
export interface PsLoggingPolicyEntry {
  at: string;
  seq: number;
  actor: 'fixture' | 'student' | 'system';
  policy: PsLoggingPolicy;
}

export interface PsAuditActionFact {
  id: number;
  action: string;
  detail: string | null;
  ok: boolean;
  principalName?: string | null;
  processId?: number | null;
  at?: string;
  [key: string]: unknown;
}

export interface PsEventFact {
  record: number;
  id: number;
  time: string;
  log: string;
  source: string;
  level?: string;
  task?: string;
  /** System/Execution ProcessID (decimal), the publishing host process. */
  processId: number | null;
  data: Record<string, string>;
}

export interface CmdletInvocationFact {
  id: number;
  at: string;
  command: string;
  module: string;
  principalName: string;
  processId: number;
  parameters: Record<string, string>;
  fixture?: boolean;
}

export interface ScriptBlockFact {
  scriptBlockId: string;
  at: string;
  processId: number;
  principalName: string;
  text: string;
  path: string;
  fixture?: boolean;
}

export interface TranscriptFact {
  path: string;
  principalName: string;
  processId: number;
  started: string;
  stopped: string | null;
  content: string;
}

export interface PsChannelFact {
  logName: string;
  isEnabled: boolean;
  recordCount: number;
  maximumSizeInBytes: number;
  isClassic: boolean;
}

export interface PsProcessFact {
  pid: number;
  ppid: number | null;
  image: string;
  path?: string | null;
  cmdLine?: string | null;
  user?: string | null;
  started?: string | null;
  exited?: string | null;
  fixture?: boolean;
}

export interface PsLoggingSnapshot {
  audit?: PsAuditActionFact[];
  policy?: PsLoggingPolicy & { original?: PsLoggingPolicy | null };
  policyTimeline?: PsLoggingPolicyEntry[];
  channels?: PsChannelFact[];
  /** Operational 4103/4104/4105/4106, classic 400/403, Security 4688. */
  events?: PsEventFact[];
  invocations?: CmdletInvocationFact[];
  scriptBlocks?: ScriptBlockFact[];
  transcripts?: TranscriptFact[];
  activeTranscript?: boolean;
  processes?: PsProcessFact[];
  history?: PsProcessFact[];
  sessionHistory?: Array<{ processId: number; principalName: string;
    entries: string[] }>;
  psReadLine?: { available: boolean; historySavePath: string | null;
    entries: string[] };
  files?: Record<string, string | null>;
}

export function psPolicyAt(
  timeline: PsLoggingPolicyEntry[] | undefined, time: string
): PsLoggingPolicy | null {
  let current: PsLoggingPolicyEntry | null = null;
  for (const entry of [...(timeline || [])].sort((a, b) => a.seq - b.seq)) {
    if (entry.at <= time) current = entry;
  }
  return current ? current.policy : null;
}

export function moduleLoggingApplies(
  policy: PsLoggingPolicy | null, module: string
): boolean {
  const m = policy?.moduleLogging;
  if (!m?.enabled) return false;
  return m.moduleNames.some(n => n === '*'
    || n.toLowerCase() === module.toLowerCase());
}

export interface ModuleInvocationFacts {
  policy: PsLoggingPolicy;
  record: number;
  time: string;
  invocation: CmdletInvocationFact;
  hostId: string;
  runspaceId: string;
  user: string;
}

/** Build a 4103, or null when the cmdlet's module is not logged. */
export function buildModuleLoggingEvent(
  f: ModuleInvocationFacts
): PsEventFact | null {
  if (!moduleLoggingApplies(f.policy, f.invocation.module)) return null;
  const inv = f.invocation;
  const payload = [
    `CommandInvocation(${inv.command}): "${inv.command}"`,
    ...Object.entries(inv.parameters).map(([name, value]) =>
      `ParameterBinding(${inv.command}): name="${name}"; value="${value}"`)
  ].join('\n');
  return {
    record: f.record, id: 4103, time: f.time, log: PS_OPERATIONAL_LOG,
    source: 'Microsoft-Windows-PowerShell',
    processId: inv.processId,
    data: {
      ContextInfo: [
        `Severity = Informational`,
        `Host Name = ConsoleHost`,
        `Host ID = ${f.hostId}`,
        `Runspace ID = ${f.runspaceId}`,
        `User = ${f.user}`,
        `Process ID = ${inv.processId}`
      ].join('\n'),
      Payload: payload
    }
  };
}

export interface ScriptBlockFacts {
  policy: PsLoggingPolicy;
  firstRecord: number;
  time: string;
  block: ScriptBlockFact;
  /** 5.x may log suspicious blocks even with the policy off. */
  suspicious?: boolean;
  chunkChars?: number;
}

/** Build the 4104 part(s) for one script block; [] when not logged. */
export function buildScriptBlockEvents(f: ScriptBlockFacts): PsEventFact[] {
  const enabled = f.policy.scriptBlockLogging?.enabled === true;
  if (!enabled && !f.suspicious) return [];
  const size = Math.max(1, f.chunkChars || SCRIPT_BLOCK_CHUNK_CHARS);
  const text = f.block.text;
  const parts: string[] = [];
  for (let i = 0; i < text.length; i += size) parts.push(text.slice(i, i + size));
  if (!parts.length) parts.push('');
  return parts.map((part, i) => ({
    record: f.firstRecord + i, id: 4104, time: f.time,
    log: PS_OPERATIONAL_LOG, source: 'Microsoft-Windows-PowerShell',
    processId: f.block.processId,
    data: {
      MessageNumber: String(i + 1),
      MessageTotal: String(parts.length),
      ScriptBlockText: part,
      ScriptBlockId: f.block.scriptBlockId,
      Path: f.block.path
    }
  }));
}

export function scriptBlockInvocationLoggingApplies(
  policy: PsLoggingPolicy | null
): boolean {
  const sb = policy?.scriptBlockLogging;
  return !!sb?.enabled && sb.invocationLogging === true;
}

export interface ScriptBlockInvocationFacts {
  policy: PsLoggingPolicy;
  record: number;
  time: string;
  scriptBlockId: string;
  runspaceId: string;
  processId: number;
  /** 'start' = 4105, 'complete' = 4106. */
  phase: 'start' | 'complete';
}

/**
 * Build one 4105/4106 invocation marker, or null when invocation
 * logging is not in force. EventData is exactly ScriptBlockId +
 * RunspaceId, as in the real template; the message is the real
 * "Started/Completed invocation of ScriptBlock ID: …" text.
 */
export function buildScriptBlockInvocationEvent(
  f: ScriptBlockInvocationFacts
): PsEventFact | null {
  if (!scriptBlockInvocationLoggingApplies(f.policy)) return null;
  const start = f.phase === 'start';
  return {
    record: f.record, id: start ? 4105 : 4106, time: f.time,
    log: PS_OPERATIONAL_LOG, source: 'Microsoft-Windows-PowerShell',
    level: 'Verbose',
    task: start ? 'Starting Command' : 'Stopping Command',
    processId: f.processId,
    data: { ScriptBlockId: f.scriptBlockId, RunspaceId: f.runspaceId }
  };
}

export interface ReassemblyResult {
  complete: boolean;
  text: string | null;
  reason: string;
}

/**
 * Reassemble one ScriptBlockId group. Missing, duplicated or
 * conflicting parts are reported, never silently merged or padded.
 */
export function reassembleScriptBlock(parts: PsEventFact[]): ReassemblyResult {
  if (!parts.length)
    return { complete: false, text: null, reason: 'no parts' };
  const ids = new Set(parts.map(p => p.data.ScriptBlockId));
  if (ids.size !== 1)
    return { complete: false, text: null, reason: 'mixed ScriptBlockId' };
  const totals = new Set(parts.map(p => Number(p.data.MessageTotal)));
  if (totals.size !== 1)
    return { complete: false, text: null, reason: 'conflicting MessageTotal' };
  const total = [...totals][0];
  if (!Number.isInteger(total) || total < 1)
    return { complete: false, text: null, reason: 'invalid MessageTotal' };
  const numbers = parts.map(p => Number(p.data.MessageNumber));
  if (new Set(numbers).size !== numbers.length)
    return { complete: false, text: null, reason: 'duplicate MessageNumber' };
  const expected = Array.from({ length: total }, (_, i) => i + 1);
  if (parts.length !== total
    || [...numbers].sort((a, b) => a - b).join(',') !== expected.join(','))
    return { complete: false, text: null, reason: 'missing MessageNumber' };
  const text = [...parts]
    .sort((a, b) => Number(a.data.MessageNumber) - Number(b.data.MessageNumber))
    .map(p => p.data.ScriptBlockText || '').join('');
  return { complete: true, text, reason: 'ok' };
}
