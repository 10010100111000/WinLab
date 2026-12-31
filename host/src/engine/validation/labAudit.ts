import type { LabWorld } from '../world/LabWorld';

/**
 * Shared evidence readers for the Lab 01-06 checkers.
 *
 * Two kinds of evidence, both produced by real guest operations:
 * - operation audit published by the guest model layer into volatile
 *   machine state (`lab.sam` from js/model/sam.js, `lab.fileOps` from
 *   js/model/fs.js): who did what to which object, with the caller's
 *   token facts captured at the time. This is what proves process
 *   facts a final snapshot cannot (disable-then-enable, a denied
 *   write, a stream created then removed).
 * - submission files the learner writes (answers / investigation
 *   records), read back from the real os.fs tree and compared against
 *   live SAM / DACL / process state, never against fixed strings
 *   alone.
 *
 * Checks stay stateless and idempotent: they only read current state
 * plus the append-only audit, so re-checking a task is safe and tasks
 * can be visited in any order (sequence tasks still require their
 * own recorded sequence, which is the point of the task).
 */

export interface SamAuditEntry {
  action: string; detail: string | null; ok: boolean; at?: string;
  principalName?: string | null; principalSid?: string | null;
  isElevated?: boolean; targetSid?: string | null;
  targetEnabled?: boolean | null; code?: string | null;
}

export interface FileOpEntry {
  action: string; detail: string | null; ok: boolean; at?: string;
  principalName?: string | null; principalSid?: string | null;
  denyOnlySids?: string[]; integrityLevel?: string | null;
  isElevated?: boolean; right?: string; sharing?: boolean;
  create?: boolean; append?: boolean; stream?: string | null;
  raw?: string; cwd?: string | null; hidden?: boolean;
  names?: string[]; streams?: string[]; attrs?: string;
  from?: string; to?: string; target?: string;
  oldSddl?: string; newSddl?: string;
}

export interface FsAce {
  sid: string; type: string; rights: string;
  oi?: boolean; ci?: boolean; io?: boolean; inherited?: boolean;
}
export interface FsNode {
  type: string; name: string;
  children?: Record<string, FsNode>;
  content?: string; attrs?: string; fileId?: string; junction?: string;
  streams?: Record<string, { name: string; content: string }>;
  security?: { owner?: string; protected?: boolean; integrity?: string; aces?: FsAce[] };
}
export interface FsState {
  drives?: Record<string, FsNode>;
  files?: Record<string, FsNode>;
}

export const sameText = (a?: string | null, b?: string | null): boolean =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();

export function samAudit(world: LabWorld | undefined, machineId: string): SamAuditEntry[] {
  return world?.getMachine(machineId)
    ?.getVolatile<{ audit?: SamAuditEntry[] }>('lab.sam')?.audit ?? [];
}

export interface QueryAuditEntry {
  action: string; detail: string | null; ok: boolean; at?: string;
  principalName?: string | null; principalSid?: string | null; elevated?: boolean;
}

/** Tool-query audit published by js/model/system.js recordQuery as
 *  lab.query: which read-only tools actually ran, as whom, on what.
 *  Observation tasks bind to this instead of preset state alone. */
export function queryAudit(world: LabWorld | undefined, machineId: string): QueryAuditEntry[] {
  return world?.getMachine(machineId)
    ?.getVolatile<{ audit?: QueryAuditEntry[] }>('lab.query')?.audit ?? [];
}

/** Query entries for `action` whose detail contains every part. */
export function ranQuery(audit: QueryAuditEntry[], action: string,
  ...detailParts: string[]): QueryAuditEntry[] {
  return audit.filter(a => a.action === action
    && detailParts.every(part =>
      (a.detail || '').toLowerCase().includes(part.toLowerCase())));
}

export function fileOps(world: LabWorld | undefined, machineId: string): FileOpEntry[] {
  return world?.getMachine(machineId)
    ?.getVolatile<{ audit?: FileOpEntry[] }>('lab.fileOps')?.audit ?? [];
}

/** Index of the first audit entry at/after `from` matching `pred`, or -1. */
export function findFrom<T>(entries: T[], from: number, pred: (entry: T) => boolean): number {
  for (let i = Math.max(0, from); i < entries.length; i++) {
    if (pred(entries[i])) return i;
  }
  return -1;
}

export function fsState(world: LabWorld | undefined, machineId: string): FsState | undefined {
  return world?.getMachine(machineId)?.getExtensionState<FsState>('os.fs');
}

/** Node at a C:\ path (segments split on \), following hard-link records. */
export function fsNodeAt(fs: FsState | undefined, path: string): FsNode | undefined {
  const parts = path.replace(/^[a-z]:\\/i, '').split('\\').filter(Boolean);
  let node: FsNode | undefined = fs?.drives?.C;
  for (const part of parts) {
    node = node?.children?.[part.toLowerCase()];
    if (!node) return undefined;
  }
  return node?.fileId ? (fs?.files?.[node.fileId] ?? node) : node;
}

/** Default-stream text of a file in the os.fs tree, or null when absent. */
export function fsFileText(fs: FsState | undefined, path: string): string | null {
  const node = fsNodeAt(fs, path);
  return node && node.type === 'file' ? (node.content ?? '') : null;
}

/** True when `text` contains every needle (case-insensitive). */
export function containsAll(text: string | null, needles: string[]): boolean {
  if (text == null) return false;
  const hay = text.toLowerCase();
  return needles.every(needle => hay.includes(needle.toLowerCase()));
}

/** The line of `text` starting with `prefix` (e.g. "T3"), or null. */
export function answerLine(text: string | null, prefix: string): string | null {
  if (text == null) return null;
  const wanted = prefix.toLowerCase();
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim().toLowerCase();
    if (trimmed === wanted || trimmed.startsWith(wanted + ' ')
      || trimmed.startsWith(wanted + ':') || trimmed.startsWith(wanted + '=')) {
      return line;
    }
  }
  return null;
}
