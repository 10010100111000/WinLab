import {
  GroupAttributes, TokenAccess,
  type AccessToken, type TokenHandle, type TokenScope
} from './TokenManager';
import type { LsassSessionEngine } from './LsassSessionEngine';
import type { MachineKernel } from '../machine/MachineKernel';
import { UacPolicyAuthority, type UacPolicySnapshot } from './UacPolicy';

/**
 * M5 AppInfo: the host-side coordinator for UAC elevation requests.
 * TokenManager stays the only token authority; UacPolicyAuthority only
 * reads policy; this service decides whether an elevation is required,
 * which prompt applies, and issues the elevated process token after a
 * one-time, bound request completes. The desktop only draws the dialog.
 * The secure desktop is simulated (a dialog), never claimed isolated.
 */

export type RequestedExecutionLevel = 'asInvoker' | 'highestAvailable' | 'requireAdministrator';
export type ElevationPrompt = 'none' | 'consent' | 'credentials';
export type ElevationRequestState =
  | 'pending' | 'approved' | 'cancelled' | 'denied' | 'expired';

export interface VerifiedAdminPrincipal {
  sid: string;
  name: string;
  domain: string;
  tokenSids: string[];
  isAdmin: boolean;
}

export interface AppInfoDependencies {
  lsass: LsassSessionEngine;
  policyAuthority: UacPolicyAuthority;
  machine: (machineId: string) => MachineKernel | undefined;
  /** M2 SAM / M3 authentication. Returns null on bad credentials.
   *  The password is used for verification only and never stored. */
  verifyCredentials: (labId: string, machineId: string, username: string, password: string)
    => Promise<VerifiedAdminPrincipal | null>;
  now?: () => number;
}

export interface ElevationAuditEntry {
  type: 'elevation';
  requestId: string;
  labId: string;
  machineId: string;
  sessionId: number;
  user: string;
  userSid: string;
  targetUserSid: string | null;
  appName: string;
  executionLevel: RequestedExecutionLevel;
  prompt: ElevationPrompt;
  behavior: number;
  result: string;
  secureDesktop: 'simulated' | 'not-used';
  at: number;
}

interface ElevationRequest {
  id: string;
  scope: TokenScope;
  callerTokenId: string;
  authenticationId: string;
  sessionId: number;
  user: string;
  userSid: string;
  appName: string;
  executionLevel: RequestedExecutionLevel;
  prompt: Exclude<ElevationPrompt, 'none'>;
  behavior: number;
  /** Admin credential prompt: the credentials must be the caller's own. */
  sameUserOnly: boolean;
  secureDesktop: 'simulated' | 'not-used';
  state: ElevationRequestState;
  attempts: number;
  createdAt: number;
  expiresAt: number;
}

export type BeginElevationResult =
  | { ok: true; status: 'already-elevated' | 'not-required' | 'approved'; requestId: string;
      prompt: 'none'; handle: TokenHandle; principal: null }
  | { ok: true; status: 'prompt-required'; requestId: string;
      prompt: Exclude<ElevationPrompt, 'none'>; behavior: number;
      secureDesktop: 'simulated' | 'not-used'; appName: string }
  | { ok: false; status: 'denied'; requestId: string | null; code: string; message: string };

export type CompleteElevationResult =
  | { ok: true; status: 'approved'; requestId: string; handle: TokenHandle;
      principal: VerifiedAdminPrincipal | null }
  | { ok: true; status: 'cancelled'; requestId: string }
  | { ok: false; status: 'denied' | 'pending'; requestId: string | null;
      code: string; message: string };

const ADMINS = 'S-1-5-32-544';
const REQUEST_TTL_MS = 120_000;
const MAX_CREDENTIAL_ATTEMPTS = 5;
const FORGED_FIELDS = ['approved', 'approve', 'consentGranted', 'consent', 'elevated',
  'isElevated', 'isAdministrator', 'token', 'tokenId', 'linkedToken', 'result'];
const primary = { tokenType: 'TokenPrimary', impersonationLevel: null } as const;
const desktopAccess = TokenAccess.TOKEN_QUERY | TokenAccess.TOKEN_ADJUST_PRIVILEGES
  | TokenAccess.TOKEN_DUPLICATE;

function hasForgedField(input: Record<string, unknown>): boolean {
  return FORGED_FIELDS.some(field => field in input);
}

export class AppInfoService {
  private readonly requests = new Map<string, ElevationRequest>();
  private readonly auditLog: ElevationAuditEntry[] = [];
  private readonly now: () => number;

  constructor(private readonly deps: AppInfoDependencies) {
    this.now = deps.now ?? (() => Date.now());
  }

  policySnapshot(machineId: string): UacPolicySnapshot | null {
    const machine = this.deps.machine(machineId);
    return machine ? this.deps.policyAuthority.snapshot(machine) : null;
  }

  audit(scope: TokenScope): ElevationAuditEntry[] {
    return this.auditLog.filter(entry => entry.labId === scope.labId && entry.machineId === scope.machineId)
      .map(entry => ({ ...entry }));
  }

  clearMachine(labId: string, machineId: string): void {
    for (const [id, request] of this.requests) {
      if (request.scope.labId === labId && request.scope.machineId === machineId)
        this.requests.delete(id);
    }
    for (let i = this.auditLog.length - 1; i >= 0; i--) {
      if (this.auditLog[i].labId === labId && this.auditLog[i].machineId === machineId) this.auditLog.splice(i, 1);
    }
  }

  private record(entry: Omit<ElevationAuditEntry, 'type' | 'at'>): void {
    this.auditLog.push({ type: 'elevation', at: this.now(), ...entry });
    if (this.auditLog.length > 500) this.auditLog.splice(0, this.auditLog.length - 500);
  }

  private caller(scope: TokenScope, handle: TokenHandle): AccessToken | null {
    try { return this.deps.lsass.tokens.query(scope, handle); }
    catch { return null; }
  }

  /** Duplicate the linked full token for a new elevated process. The
   *  caller's limited token and the linked token are left unchanged. */
  private issueFull(scope: TokenScope, callerTokenId: string): TokenHandle | null {
    const { tokens } = this.deps.lsass;
    let caller: TokenHandle | null = null;
    let linked: TokenHandle | null = null;
    try {
      caller = tokens.openTrusted(scope, callerTokenId, desktopAccess);
      linked = tokens.openLinked(scope, caller, desktopAccess);
      if (!linked) return null;
      const full = tokens.query(scope, linked);
      if (full.elevationType !== 'TokenElevationTypeFull' || !full.isElevated) return null;
      return tokens.duplicate(scope, linked, primary, desktopAccess);
    } catch { return null; }
    finally {
      if (linked) try { tokens.close(scope, linked); } catch { /* already gone */ }
      if (caller) try { tokens.close(scope, caller); } catch { /* already gone */ }
    }
  }

  private issueDuplicate(scope: TokenScope, handle: TokenHandle): TokenHandle {
    return this.deps.lsass.tokens.duplicate(scope, handle, primary, desktopAccess);
  }

  begin(scope: TokenScope, callerHandle: TokenHandle, rawInput: unknown): BeginElevationResult {
    const input = (rawInput && typeof rawInput === 'object' ? rawInput : {}) as Record<string, unknown>;
    const appName = typeof input.appName === 'string' ? input.appName.trim().slice(0, 128) : '';
    const executionLevel = input.executionLevel === undefined ? 'requireAdministrator'
      : input.executionLevel;
    const token = this.caller(scope, callerHandle);
    const session = token
      ? this.deps.lsass.getSession(scope.labId, scope.machineId, token.authenticationId) : null;
    const base = {
      labId: scope.labId,
      machineId: scope.machineId,
      sessionId: token?.sessionId ?? 0,
      user: session?.username ?? token?.userSid ?? '',
      userSid: token?.userSid ?? '',
      targetUserSid: null,
      appName,
      executionLevel: (executionLevel === 'asInvoker' || executionLevel === 'highestAvailable'
        ? executionLevel : 'requireAdministrator') as RequestedExecutionLevel
    };
    const deny = (code: string, message: string, behavior = -1, prompt: ElevationPrompt = 'none',
      result = 'denied'): BeginElevationResult => {
      const requestId = crypto.randomUUID();
      this.record({ ...base, requestId, prompt, behavior, result, secureDesktop: 'not-used' });
      return { ok: false, status: 'denied', requestId, code, message };
    };
    if (hasForgedField(input))
      return deny('ForgedApproval', 'Elevation approval cannot be asserted by the caller.',
        -1, 'none', 'forged-rejected');
    if (!appName || !['asInvoker', 'highestAvailable', 'requireAdministrator'].includes(executionLevel as string))
      return deny('InvalidParameter', 'appName and a valid execution level are required.');
    if (!token)
      return deny('InvalidToken', 'A primary process token is required for elevation.');
    if (!session)
      return deny('InvalidSession', 'The logon session for this token no longer exists.');
    // Service, batch and network logons never receive an interactive
    // UAC prompt; their tokens are used as issued.
    if (!['Interactive', 'CachedInteractive', 'RemoteInteractive', 'CachedRemoteInteractive']
      .includes(session.logonType))
      return deny('ElevationNotAvailable', 'UAC elevation is only available in an interactive logon session.');
    if (token.tokenType !== 'TokenPrimary')
      return deny('InvalidToken', 'A primary process token is required for elevation.');

    const snapshot = this.policySnapshot(scope.machineId);
    if (!snapshot) return deny('InvalidMachine', 'The machine is unavailable.');
    const policy = snapshot.effective;
    const isAdmin = token.groups.some(group => group.sid === ADMINS);
    const limited = token.elevationType === 'TokenElevationTypeLimited' && !!token.linkedTokenId;

    const issue = (status: 'already-elevated' | 'not-required' | 'approved',
      handle: TokenHandle, result: string, behavior: number): BeginElevationResult => {
      const requestId = crypto.randomUUID();
      this.record({ ...base, requestId, prompt: 'none', behavior, result, secureDesktop: 'not-used' });
      return { ok: true, status, requestId, prompt: 'none', handle, principal: null };
    };

    if (executionLevel === 'asInvoker')
      return issue('not-required', this.issueDuplicate(scope, callerHandle), 'not-required', -1);
    if (token.isElevated && isAdmin)
      return issue('already-elevated', this.issueDuplicate(scope, callerHandle), 'already-elevated', -1);
    if (executionLevel === 'highestAvailable' && !limited)
      return issue('not-required', this.issueDuplicate(scope, callerHandle), 'not-required', -1);

    let prompt: Exclude<ElevationPrompt, 'none'>;
    let behavior: number;
    let sameUserOnly = false;
    if (limited) {
      behavior = policy.ConsentPromptBehaviorAdmin;
      if (behavior === 0) {
        const handle = this.issueFull(scope, token.tokenId);
        if (!handle) return deny('ElevationFailed', 'The linked full token is unavailable.', behavior);
        return issue('approved', handle, 'silent', behavior);
      }
      prompt = behavior === 1 || behavior === 3 ? 'credentials' : 'consent';
      sameUserOnly = prompt === 'credentials';
    } else {
      // Standard user (or an admin without a split token under a
      // requireAdministrator request): over-the-shoulder credentials.
      behavior = policy.ConsentPromptBehaviorUser;
      if (behavior === 0)
        return deny('ElevationDenied', 'The requested operation requires elevation.',
          behavior, 'none', 'auto-denied');
      prompt = 'credentials';
    }

    const secureDesktop = policy.PromptOnSecureDesktop !== 0 ? 'simulated' as const : 'not-used' as const;
    const request: ElevationRequest = {
      id: crypto.randomUUID(), scope: { ...scope }, callerTokenId: token.tokenId,
      authenticationId: token.authenticationId, sessionId: token.sessionId,
      user: session.username, userSid: token.userSid, appName,
      executionLevel: base.executionLevel, prompt, behavior, sameUserOnly,
      secureDesktop, state: 'pending', attempts: 0,
      createdAt: this.now(), expiresAt: this.now() + REQUEST_TTL_MS
    };
    this.requests.set(request.id, request);
    return { ok: true, status: 'prompt-required', requestId: request.id, prompt,
      behavior, secureDesktop, appName };
  }

  async complete(scope: TokenScope, requestId: unknown, rawInput: unknown): Promise<CompleteElevationResult> {
    const input = (rawInput && typeof rawInput === 'object' ? rawInput : {}) as Record<string, unknown>;
    const id = typeof requestId === 'string' ? requestId : '';
    const request = this.requests.get(id);
    const reject = (code: string, message: string, result = 'denied',
      status: 'denied' | 'pending' = 'denied'): CompleteElevationResult => {
      if (request) this.record({
        requestId: request.id, labId: request.scope.labId, machineId: request.scope.machineId,
        sessionId: request.sessionId, user: request.user, userSid: request.userSid,
        targetUserSid: null, appName: request.appName, executionLevel: request.executionLevel,
        prompt: request.prompt, behavior: request.behavior, result,
        secureDesktop: request.secureDesktop
      });
      return { ok: false, status, requestId: id || null, code, message };
    };
    if (hasForgedField(input))
      return reject('ForgedApproval', 'Elevation approval cannot be asserted by the caller.', 'forged-rejected');
    if (!request || request.scope.labId !== scope.labId || request.scope.machineId !== scope.machineId)
      return { ok: false, status: 'denied', requestId: id || null,
        code: 'UnknownRequest', message: 'The elevation request does not exist on this machine.' };
    if (request.state !== 'pending')
      return reject('RequestReplay', 'The elevation request has already been completed.', 'replay-rejected');
    if (this.now() > request.expiresAt) {
      request.state = 'expired';
      return reject('RequestExpired', 'The elevation request has expired.', 'expired');
    }
    const decision = input.decision;
    if (decision !== 'approve' && decision !== 'cancel')
      return reject('InvalidParameter', 'decision must be approve or cancel.', 'denied', 'pending');
    if (decision === 'cancel') {
      request.state = 'cancelled';
      this.record({
        requestId: request.id, labId: request.scope.labId, machineId: request.scope.machineId,
        sessionId: request.sessionId, user: request.user, userSid: request.userSid,
        targetUserSid: null, appName: request.appName, executionLevel: request.executionLevel,
        prompt: request.prompt, behavior: request.behavior, result: 'cancelled',
        secureDesktop: request.secureDesktop
      });
      return { ok: true, status: 'cancelled', requestId: request.id };
    }

    // The caller session must still be the one the request was bound to.
    const session = this.deps.lsass.getSession(scope.labId, scope.machineId, request.authenticationId);
    if (!session || session.principalSid.toUpperCase() !== request.userSid.toUpperCase()) {
      request.state = 'denied';
      return reject('InvalidSession', 'The logon session for this request no longer exists.');
    }

    if (request.prompt === 'consent') {
      const handle = this.issueFull(scope, request.callerTokenId);
      if (!handle) {
        request.state = 'denied';
        return reject('ElevationFailed', 'The linked full token is unavailable.');
      }
      request.state = 'approved';
      this.record({
        requestId: request.id, labId: request.scope.labId, machineId: request.scope.machineId,
        sessionId: request.sessionId, user: request.user, userSid: request.userSid,
        targetUserSid: request.userSid, appName: request.appName,
        executionLevel: request.executionLevel, prompt: request.prompt,
        behavior: request.behavior, result: 'approved-consent',
        secureDesktop: request.secureDesktop
      });
      return { ok: true, status: 'approved', requestId: request.id, handle, principal: null };
    }

    const username = typeof input.username === 'string' ? input.username.trim() : '';
    const password = typeof input.password === 'string' ? input.password : '';
    if (!username || !password)
      return reject('InvalidCredentials', 'The user name or password is incorrect.',
        'credential-failed', 'pending');
    const principal = await this.deps.verifyCredentials(
      scope.labId, scope.machineId, username.split('\\').pop()!, password);
    const acceptable = principal && principal.isAdmin
      && principal.tokenSids.some(sid => sid.toUpperCase() === ADMINS)
      && (!request.sameUserOnly || principal.sid.toUpperCase() === request.userSid.toUpperCase());
    if (!acceptable) {
      request.attempts++;
      if (request.attempts >= MAX_CREDENTIAL_ATTEMPTS) {
        request.state = 'denied';
        return reject('InvalidCredentials', 'The user name or password is incorrect.', 'credential-failed');
      }
      return reject('InvalidCredentials', 'The user name or password is incorrect.',
        'credential-failed', 'pending');
    }

    let handle: TokenHandle | null;
    if (request.sameUserOnly) {
      handle = this.issueFull(scope, request.callerTokenId);
    } else {
      // Credential elevation runs as the administrator who authenticated,
      // in a new secondary logon session; the caller's token is untouched.
      const elevated = this.deps.lsass.registerLogonSession({
        labId: scope.labId, machineId: scope.machineId,
        username: principal.name, domain: principal.domain,
        principalSid: principal.sid, tokenSids: principal.tokenSids,
        logonType: 'Interactive', authPackage: 'NTLM', logonServer: principal.domain,
        desktop: false, replaceExisting: false, sessionId: request.sessionId
      });
      handle = this.issueFull(scope, elevated.tokenId);
      if (!handle) {
        const { tokens } = this.deps.lsass;
        const own = tokens.openTrusted(scope, elevated.tokenId, desktopAccess);
        try {
          const token = tokens.query(scope, own);
          handle = token.isElevated && token.groups.some(group =>
            group.sid === ADMINS && (group.attributes & GroupAttributes.SE_GROUP_USE_FOR_DENY_ONLY) === 0)
            ? tokens.duplicate(scope, own, primary, desktopAccess) : null;
        } finally { tokens.close(scope, own); }
      }
      if (!handle) this.deps.lsass.logoffSession(scope.labId, scope.machineId, elevated.logonId);
    }
    if (!handle) {
      request.state = 'denied';
      return reject('ElevationFailed', 'The administrator token is unavailable.');
    }
    request.state = 'approved';
    this.record({
      requestId: request.id, labId: request.scope.labId, machineId: request.scope.machineId,
      sessionId: request.sessionId, user: request.user, userSid: request.userSid,
      targetUserSid: principal.sid, appName: request.appName,
      executionLevel: request.executionLevel, prompt: request.prompt,
      behavior: request.behavior, result: 'approved-credentials',
      secureDesktop: request.secureDesktop
    });
    return { ok: true, status: 'approved', requestId: request.id, handle,
      principal: request.sameUserOnly ? null : principal };
  }

  /**
   * Scheduled-task run level selection is a host decision too: Highest
   * uses the linked full token without a prompt (the task was registered
   * by an administrator), Limited uses the filtered token. A standard
   * user gains nothing either way.
   */
  tokenForRunLevel(scope: TokenScope, callerHandle: TokenHandle, runLevel: unknown): TokenHandle | null {
    const token = this.caller(scope, callerHandle);
    if (!token || (runLevel !== 'Highest' && runLevel !== 'Limited')) return null;
    const wantFull = runLevel === 'Highest';
    const isFull = token.elevationType === 'TokenElevationTypeFull';
    const isLimited = token.elevationType === 'TokenElevationTypeLimited';
    if ((wantFull && isLimited) || (!wantFull && isFull)) {
      const { tokens } = this.deps.lsass;
      const linked = tokens.openLinked(scope, callerHandle, desktopAccess);
      if (!linked) return null;
      try { return tokens.duplicate(scope, linked, primary, desktopAccess); }
      finally { tokens.close(scope, linked); }
    }
    return this.issueDuplicate(scope, callerHandle);
  }
}
