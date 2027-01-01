/** Shared snapshot shape published by js/model/remote.js as the
 * machine volatile 'lab.remote' (Lab 29 RDP / Lab 30 WinRM). */
export interface RemoteAudit {
  id: number; action: string; detail: string | null; ok: boolean;
  machine?: string; principalName?: string | null; principalSid?: string | null;
  [k: string]: unknown;
}
export interface RemoteSnapshot {
  audit?: RemoteAudit[];
  executions?: Array<Record<string, unknown>>;
  config?: {
    rdp?: { enabled?: boolean; nla?: boolean; redirectionAllowed?: boolean };
    winrm?: {
      listeners?: Array<{ transport: string; port: number; hostname?: string;
        thumbprint?: string; enabled?: boolean }>;
      endpoints?: Array<{ name: string; allowGroups?: string[];
        allowUsers?: string[]; runAsUser?: string }>;
      auth?: Record<string, boolean>;
      trustedHosts?: string;
    };
  };
  users?: Array<{ name: string; sid: string; enabled: boolean }>;
  groups?: Array<{ name: string; sid: string; memberSids: string[]; members: string[] }>;
  services?: Record<string, { name: string; status: string; startType: string;
    logon: string; processId: number } | null>;
  ports?: Array<{ protocol: string; port: number; serviceName: string }>;
  firewall?: Array<{ name: string; group: string; localPort: string;
    enabled: boolean; action: string }>;
  rights?: Record<string, string[]>;
  system?: { computerName: string; rdpEnabled: boolean; rdpNla: boolean };
  rdpSessions?: Array<Record<string, any>>;
  winrmSessions?: Array<Record<string, any>>;
  events?: Array<{ log: string; record: number; id: number;
    data: Record<string, string> | null }>;
}

export const sameName = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();

export class RemoteEvidence {
  readonly audit: RemoteAudit[];
  constructor(readonly snap: RemoteSnapshot | undefined) {
    this.audit = snap?.audit || [];
  }
  did(action: string, ok = true, pred?: (a: RemoteAudit) => boolean): boolean {
    return this.audit.some(a => a.action === action && a.ok === ok && (!pred || pred(a)));
  }
  /** Index of the first matching audit entry, -1 when absent. */
  at(action: string, ok = true, pred?: (a: RemoteAudit) => boolean): number {
    return this.audit.findIndex(a => a.action === action && a.ok === ok && (!pred || pred(a)));
  }
  user(name: string) {
    return (this.snap?.users || []).find(u => sameName(u.name, name));
  }
  group(sid: string) {
    return (this.snap?.groups || []).find(g => g.sid === sid);
  }
  events(id: number, pred?: (e: NonNullable<RemoteSnapshot['events']>[number]) => boolean) {
    return (this.snap?.events || []).filter(e => e.id === id && (!pred || pred(e)));
  }
}

export type CheckItems = Array<{ label: string; passed: boolean; detail?: string }>;
export function itemCollector() {
  const items: CheckItems = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(e => e.passed), items });
  return { items, item, done };
}
