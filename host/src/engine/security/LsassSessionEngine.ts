import { PrivilegeAttributes, TokenAccess, TokenManager, type TokenHandle, type IntegrityLevel, type TokenGroup } from './TokenManager';
import { logonLuid, makeLogonToken, type ReadLogonTokenPolicy } from './LogonTokenFactory';
import { InteractiveLogonPolicy } from './InteractiveLogonPolicy';
import {
  bytesToHex,
  computeNtHash,
  type KerberosKeyScope,
  type KerberosKeyVault
} from '../../storage/KerberosKeyVault';

export type LsassLogonType =
  | 'Interactive'
  | 'Network'
  | 'Batch'
  | 'Service'
  | 'Unlock'
  | 'CachedInteractive'
  | 'RemoteInteractive'
  | 'NetworkCleartext'
  | 'NewCredentials';

const isDesktop = (type: LsassLogonType) => type === 'Interactive' || type === 'CachedInteractive';

export type LsassAuthPackage = 'Kerberos' | 'NTLM' | 'Negotiate' | 'SYSTEM';

export interface LsassLogonSession {
  logonId: string;
  sessionId: number;
  labId: string;
  machineId: string;
  username: string;
  domain: string;
  principalSid: string;
  /** Host-verified enabled group SIDs for reusing the logon identity in LSA. */
  tokenSids?: string[];
  logonType: LsassLogonType;
  authPackage: LsassAuthPackage;
  logonServer: string;
  logonTime: number;
  state: 'Active' | 'Disconnected';
  isAdmin: boolean;
  tokenId: string;
  desktop: boolean;
  keyVaultScope?: KerberosKeyScope;
  keyReferenceId?: string;
}

export interface LsassMachineProtection {
  runAsPpl: boolean;
  credentialGuard: boolean;
}

export interface LsassCredentialEntry {
  logonId: string;
  username: string;
  domain: string;
  principalSid: string;
  logonType: LsassLogonType;
  authPackage: LsassAuthPackage;
  logonServer: string;
  ntHash?: string;
  aes128?: string;
  aes256?: string;
  protectedByCredentialGuard?: boolean;
}

export type LsassAccessErrorCode =
  | 'SESSION_NOT_FOUND'
  | 'PRIVILEGE_NOT_HELD'
  | 'PRIVILEGE_NOT_ENABLED'
  | 'LSASS_PPL_PROTECTED';

export interface LsassCredentialReadResult {
  ok: boolean;
  errorCode?: LsassAccessErrorCode;
  message?: string;
  entries?: LsassCredentialEntry[];
}

export interface RegisterLogonSessionInput {
  labId: string;
  machineId: string;
  machineName?: string;
  username: string;
  domain: string;
  principalSid: string;
  /** Host-verified enabled group SIDs for reusing the logon identity in LSA. */
  tokenSids?: string[];
  verifiedGroups?: readonly TokenGroup[];
  primaryGroupSid?: string;
  logonType: LsassLogonType;
  authPackage: LsassAuthPackage;
  logonServer: string;
  desktop?: boolean;
  fixtureIntegrity?: IntegrityLevel;
  sessionId?: number;
  keyVaultScope?: KerberosKeyScope;
  keyReferenceId?: string;
  /** Optional raw password for local SAM sessions; immediately hashed to NT hash and never stored in plaintext. */
  localPassword?: string;
  replaceExisting?: boolean;
}

function machineKey(labId: string, machineId: string): string {
  return `${labId}::${machineId}`;
}

/**
 * Host-authoritative in-memory LSASS logon session table.
 *
 * Tracks active Windows logon sessions (LUIDs, privileges, auth packages,
 * and sealed KeyVault references) per machine without leaking raw secrets
 * into persisted LabRecord snapshots.
 */
export class LsassSessionEngine {
  private readonly sessionsByMachine = new Map<string, LsassLogonSession[]>();
  private readonly localNtHashes = new Map<string, string>();
  private readonly protectionByMachine = new Map<string, LsassMachineProtection>();
  readonly tokens = new TokenManager();
  private readonly tokenTickets = new Map<string, { labId: string; machineId: string; tokenId: string }>();
  private luidCounter = 0x14a00;
  private nextRemoteSessionId = 2;

  constructor(private readonly now: () => number = () => Date.now(),
    readonly interactivePolicy = new InteractiveLogonPolicy(),
    private readonly tokenPolicy: ReadLogonTokenPolicy = () => ({})) {}

  private nextLogonId(): string {
    this.luidCounter += 0x107;
    return `0x${this.luidCounter.toString(16)}`;
  }

  ensureBootSessions(labId: string, machineId: string, machineName: string): LsassLogonSession {
    const key = machineKey(labId, machineId);
    const list = this.sessionsByMachine.get(key) || [];
    const existing = list.find(item => item.logonId === '0x3e7');
    if (existing) return structuredClone(existing);

    const scope = { labId, machineId };
    const tokenId = this.tokens.create(scope, makeLogonToken({ logonId: '0x3e7',
      principalSid: 'S-1-5-18', sessionId: 0, logonType: 'Service', local: false }, this.tokenPolicy(scope)).current);
    const systemSession: LsassLogonSession = {
      logonId: '0x3e7',
      sessionId: 0,
      labId,
      machineId,
      username: `${machineName.toUpperCase()}$`,
      domain: 'NT AUTHORITY',
      principalSid: 'S-1-5-18',
      logonType: 'Service',
      authPackage: 'SYSTEM',
      logonServer: machineName.toUpperCase(),
      logonTime: this.now(),
      state: 'Active',
      isAdmin: true,
      tokenId, desktop: false
    };
    list.unshift(systemSession);
    this.sessionsByMachine.set(key, list);
    return structuredClone(systemSession);
  }

  registerLogonSession(input: RegisterLogonSessionInput): LsassLogonSession {
    const machineLabel = (input.machineName || input.machineId).toUpperCase();
    this.ensureBootSessions(input.labId, input.machineId, machineLabel);

    const key = machineKey(input.labId, input.machineId);
    const list = this.sessionsByMachine.get(key) || [];
    const desktop = input.desktop ?? isDesktop(input.logonType);
    const replaceExisting = input.replaceExisting ?? desktop;
    const logonId = this.nextLogonId();
    const sessionId = input.sessionId ?? (input.logonType === 'RemoteInteractive'
      ? this.nextRemoteSessionId++ : desktop ? 1 : 0);
    const pair = makeLogonToken({ ...input, logonId, sessionId, local: input.authPackage === 'NTLM' },
      this.tokenPolicy(input));
    const scope = { labId: input.labId, machineId: input.machineId };
    const tokenId = this.tokens.create(scope, pair.current, pair.linked);

    if (replaceExisting) {
      const prevIndex = list.findIndex(item =>
        item.logonId !== '0x3e7'
        && item.desktop && desktop
        && item.principalSid.toUpperCase() === input.principalSid.toUpperCase()
      );
      if (prevIndex >= 0) {
        const prev = list[prevIndex];
        this.localNtHashes.delete(`${key}::${prev.logonId}`);
        this.releaseToken(prev);
        list.splice(prevIndex, 1);
      }
    }

    const isAdmin = input.tokenSids?.includes('S-1-5-32-544') ?? false;
    const session: LsassLogonSession = {
      logonId,
      sessionId,
      labId: input.labId,
      machineId: input.machineId,
      username: input.username,
      domain: input.domain,
      principalSid: input.principalSid,
      ...(input.tokenSids ? {tokenSids:[...input.tokenSids]} : {}),
      logonType: input.logonType,
      authPackage: input.authPackage,
      logonServer: input.logonServer,
      logonTime: this.now(),
      state: 'Active',
      isAdmin,
      tokenId, desktop,
      ...(input.keyVaultScope ? { keyVaultScope: { ...input.keyVaultScope } } : {}),
      ...(input.keyReferenceId ? { keyReferenceId: input.keyReferenceId } : {})
    };

    if (typeof input.localPassword === 'string' && input.localPassword.length > 0) {
      const ntBytes = computeNtHash(input.localPassword);
      try {
        this.localNtHashes.set(`${key}::${logonId}`, bytesToHex(ntBytes));
      } finally {
        ntBytes.fill(0);
      }
    }

    if (desktop) for (const previous of list) if (previous.desktop) previous.state = 'Disconnected';
    list.push(session);
    this.sessionsByMachine.set(key, list);
    return structuredClone(session);
  }

  logoffSession(labId: string, machineId: string, logonId: string): boolean {
    if (logonId.toLowerCase() === '0x3e7') return false;
    const key = machineKey(labId, machineId);
    const list = this.sessionsByMachine.get(key);
    if (!list) return false;
    const index = list.findIndex(item => item.logonId.toLowerCase() === logonId.toLowerCase());
    if (index < 0) return false;
    this.localNtHashes.delete(`${key}::${list[index].logonId}`);
    this.releaseToken(list[index]);
    list.splice(index, 1);
    return true;
  }

  listSessions(labId: string, machineId?: string): LsassLogonSession[] {
    if (machineId) {
      return (this.sessionsByMachine.get(machineKey(labId, machineId)) || []).map(item => structuredClone(item));
    }
    const prefix = `${labId}::`;
    const all: LsassLogonSession[] = [];
    for (const [key, sessions] of this.sessionsByMachine.entries()) {
      if (key.startsWith(prefix)) {
        for (const session of sessions) all.push(structuredClone(session));
      }
    }
    return all;
  }

  getSession(labId: string, machineId: string, logonId: string): LsassLogonSession | null {
    const list = this.sessionsByMachine.get(machineKey(labId, machineId)) || [];
    const found = list.find(item => item.logonId.toLowerCase() === logonId.toLowerCase());
    return found ? structuredClone(found) : null;
  }

  getCurrentInteractiveSession(labId: string, machineId: string): LsassLogonSession | null {
    const list = this.sessionsByMachine.get(machineKey(labId, machineId)) || [];
    for (let index = list.length - 1; index >= 0; index--) {
      if (list[index].desktop && list[index].state === 'Active') {
        return structuredClone(list[index]);
      }
    }
    return null;
  }

  enablePrivilege(
    labId: string,
    machineId: string,
    logonId: string,
    privilegeName: string
  ): { ok: boolean; errorCode?: LsassAccessErrorCode; message?: string } {
    const list = this.sessionsByMachine.get(machineKey(labId, machineId)) || [];
    const session = list.find(item => item.logonId.toLowerCase() === logonId.toLowerCase());
    if (!session) {
      return { ok: false, errorCode: 'SESSION_NOT_FOUND', message: `Logon session ${logonId} was not found.` };
    }
    const scope = { labId, machineId };
    const handle = this.tokens.openTrusted(scope, session.tokenId, TokenAccess.TOKEN_ADJUST_PRIVILEGES);
    try {
      const result = this.tokens.adjustPrivileges(scope, handle,
        [{ name: privilegeName, attributes: PrivilegeAttributes.SE_PRIVILEGE_ENABLED }], false);
      return result.lastError === 0 ? { ok: true } : {
        ok: false, errorCode: 'PRIVILEGE_NOT_HELD', message: 'The token does not hold the requested privilege.'
      };
    } finally { this.tokens.close(scope, handle); }
  }

  /** Existing runas /netonly workflow, with an independent logon LUID and
   * the source token's local security state. Outbound credentials stay with the caller. */
  newCredentialsSession(labId: string, machineId: string, source: TokenHandle): LsassLogonSession | null {
    const scope = { labId, machineId };
    const token = this.tokens.query(scope, source);
    const session = this.getSession(labId, machineId, token.authenticationId);
    if (!session || token.tokenType !== 'TokenPrimary' || session.principalSid !== token.userSid
      || session.authPackage === 'SYSTEM') return null;
    const logonId = this.nextLogonId();
    const { lowPart, highPart } = logonLuid(logonId);
    const groups = token.groups.map(group => group.sid.startsWith('S-1-5-5-')
      ? { ...group, sid: 'S-1-5-5-' + (highPart >>> 0) + '-' + lowPart } : group);
    const tokenId = this.tokens.create(scope, { ...token, authenticationId: logonId, groups,
      elevationType: 'TokenElevationTypeDefault' });
    const next: LsassLogonSession = {
      ...scope, logonId, tokenId, desktop: false, logonType: 'NewCredentials', authPackage: 'Negotiate',
      logonServer: session.logonServer, sessionId: session.sessionId, username: session.username,
      domain: session.domain, principalSid: session.principalSid, logonTime: this.now(), state: 'Active',
      isAdmin: session.isAdmin
    };
    this.sessionsByMachine.get(machineKey(labId, machineId))!.push(next);
    return structuredClone(next);
  }

  /** One-use credential proof for a secondary logon. Excluded from session enumeration. */
  issueTokenTicket(session: LsassLogonSession): string {
    const current = this.getSession(session.labId, session.machineId, session.logonId);
    if (!current || current.tokenId !== session.tokenId) throw new Error('Logon session has expired.');
    const ticket = crypto.randomUUID();
    this.tokenTickets.set(ticket, { labId: current.labId, machineId: current.machineId, tokenId: current.tokenId });
    return ticket;
  }

  redeemTokenTicket(labId: string, machineId: string, ticket: string, access: number): TokenHandle | null {
    const grant = this.tokenTickets.get(ticket);
    if (!grant || grant.labId !== labId || grant.machineId !== machineId) return null;
    this.tokenTickets.delete(ticket);
    return this.tokens.openTrusted(grant, grant.tokenId, access);
  }

  private releaseToken(session: LsassLogonSession): void {
    this.tokens.releaseOwner(session, session.tokenId);
    for (const [ticket, grant] of this.tokenTickets) {
      if (grant.tokenId === session.tokenId) this.tokenTickets.delete(ticket);
    }
  }

  setMachineProtection(labId: string, machineId: string, protection: Partial<LsassMachineProtection>): LsassMachineProtection {
    const key = machineKey(labId, machineId);
    const current = this.protectionByMachine.get(key) || { runAsPpl: false, credentialGuard: false };
    const next: LsassMachineProtection = {
      runAsPpl: protection.runAsPpl ?? current.runAsPpl,
      credentialGuard: protection.credentialGuard ?? current.credentialGuard
    };
    this.protectionByMachine.set(key, next);
    return { ...next };
  }

  getMachineProtection(labId: string, machineId: string): LsassMachineProtection {
    return { ...(this.protectionByMachine.get(machineKey(labId, machineId)) || { runAsPpl: false, credentialGuard: false }) };
  }

  /**
   * Authoritative LSASS credential read (used by sekurlsa / diagnostics).
   * Requires caller session to hold & enable SeDebugPrivilege (or be SYSTEM),
   * and respects RunAsPPL and Credential Guard settings.
   */
  async readSessionCredentials(
    labId: string,
    machineId: string,
    callerLogonId: string,
    keyVault: KerberosKeyVault
  ): Promise<LsassCredentialReadResult> {
    const key = machineKey(labId, machineId);
    const list = this.sessionsByMachine.get(key) || [];
    const caller = list.find(item => item.logonId.toLowerCase() === callerLogonId.toLowerCase());
    if (!caller) {
      return { ok: false, errorCode: 'SESSION_NOT_FOUND', message: 'Caller logon session not found.' };
    }

    if (caller.logonId !== '0x3e7') {
      const scope = { labId, machineId };
      const query = this.tokens.openTrusted(scope, caller.tokenId, TokenAccess.TOKEN_QUERY);
      const debugPriv = this.tokens.query(scope, query).privileges.find(item => item.name === 'SeDebugPrivilege');
      this.tokens.close(scope, query);
      if (!debugPriv) {
        return {
          ok: false,
          errorCode: 'PRIVILEGE_NOT_HELD',
          message: 'ERROR kuhl_m_sekurlsa_acquireLSA ; Handle on memory (0x00000005 - Access Denied, SeDebugPrivilege not held)'
        };
      }
      if (!(debugPriv.attributes & PrivilegeAttributes.SE_PRIVILEGE_ENABLED)) {
        return {
          ok: false,
          errorCode: 'PRIVILEGE_NOT_ENABLED',
          message: 'ERROR kuhl_m_sekurlsa_acquireLSA ; SeDebugPrivilege is disabled. Run privilege::debug first.'
        };
      }
    }

    const protection = this.getMachineProtection(labId, machineId);
    if (protection.runAsPpl) {
      return {
        ok: false,
        errorCode: 'LSASS_PPL_PROTECTED',
        message: 'ERROR kuhl_m_sekurlsa_acquireLSA ; LSASS is running as Protected Process Light (RunAsPPL=1).'
      };
    }

    const entries: LsassCredentialEntry[] = [];
    for (const session of list) {
      const entry: LsassCredentialEntry = {
        logonId: session.logonId,
        username: session.username,
        domain: session.domain,
        principalSid: session.principalSid,
        logonType: session.logonType,
        authPackage: session.authPackage,
        logonServer: session.logonServer
      };

      if (protection.credentialGuard) {
        entry.protectedByCredentialGuard = true;
      } else if (session.keyVaultScope) {
        const ref = session.keyReferenceId
          ? await keyVault.referenceById(session.keyVaultScope, session.keyReferenceId)
          : await keyVault.currentReference(session.keyVaultScope);
        if (ref) {
          await keyVault.withKeySet(session.keyVaultScope, ref, keys => {
            entry.aes128 = bytesToHex(keys.aes128);
            entry.aes256 = bytesToHex(keys.aes256);
            if (keys.ntHash) entry.ntHash = bytesToHex(keys.ntHash);
          });
        }
      } else {
        const localNt = this.localNtHashes.get(`${key}::${session.logonId}`);
        if (localNt) entry.ntHash = localNt;
      }

      entries.push(entry);
    }

    return { ok: true, entries };
  }

  clearMachine(labId: string, machineId: string): void {
    this.tokens.invalidate(labId, machineId);
    for (const [ticket, grant] of this.tokenTickets)
      if (grant.labId === labId && grant.machineId === machineId) this.tokenTickets.delete(ticket);
    const key = machineKey(labId, machineId);
    this.sessionsByMachine.delete(key);
    this.protectionByMachine.delete(key);
    const prefix = `${key}::`;
    for (const hashKey of [...this.localNtHashes.keys()]) {
      if (hashKey.startsWith(prefix)) this.localNtHashes.delete(hashKey);
    }
  }

  clearLab(labId: string): void {
    this.tokens.invalidate(labId);
    for (const [ticket, grant] of this.tokenTickets)
      if (grant.labId === labId) this.tokenTickets.delete(ticket);
    const prefix = `${labId}::`;
    for (const key of [...this.sessionsByMachine.keys()]) {
      if (key.startsWith(prefix)) this.sessionsByMachine.delete(key);
    }
    for (const key of [...this.protectionByMachine.keys()]) {
      if (key.startsWith(prefix)) this.protectionByMachine.delete(key);
    }
    for (const key of [...this.localNtHashes.keys()]) {
      if (key.startsWith(prefix)) this.localNtHashes.delete(key);
    }
  }
}
