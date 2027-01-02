import { ensureRegistryState } from '../objects/registry/RegistryEngine';
import { loadSamFromHive } from '../sam/SamHive';
import { interactiveGroups } from './InteractiveLogonPolicy';
import { effectiveUserRights } from './TokenPolicy';
import { LsaProvider } from '../lsa/LsaProvider';
import { logonLuid } from './LogonTokenFactory';
import { GroupAttributes, PrivilegeAttributes, TokenAccess, isEnabledGroup,
  type AccessToken, type TokenHandle, type TokenKind, type TokenPrivilege, type IntegrityLevel } from './TokenManager';
import type { LsassSessionEngine } from './LsassSessionEngine';
import type { MachineKernel } from '../machine/MachineKernel';
import { AppInfoService } from './AppInfoService';
import { UacPolicyAuthority } from './UacPolicy';
import { GENERIC_MAPPINGS, mapGenericMask, srmAccessCheck, subjectFromSids, subjectFromToken,
  type SrmDescriptor, type SrmOptions } from './SecurityReferenceMonitor';

const query = TokenAccess.TOKEN_QUERY;
const desktopAccess = query | TokenAccess.TOKEN_ADJUST_PRIVILEGES | TokenAccess.TOKEN_DUPLICATE;

const serviceAccounts: Record<string, string> = {
  SYSTEM: 'S-1-5-18', 'LOCAL SERVICE': 'S-1-5-19', 'NETWORK SERVICE': 'S-1-5-20'
};

const fixtureAccounts: Readonly<Record<string, readonly string[]>> = {
  'windows-processes': ['alice', 'bob'],
  'windows-token': ['alice', 'bob'],
  'windows-privileges': ['alice', 'bob'],
  'windows-mic': ['alice', 'bob'],
  'windows-impersonation': ['alice', 'bob', 'docservice'],
  // Lab 34/35 fixtures produce real Report-A/B/C and A/B/C activity as
  // alice (standard token) and LabAdmin (filtered, or the linked full
  // token for the 'Elevated' variant).
  'windows-process-audit': ['alice', 'labadmin'],
  'windows-powershell-logging': ['alice', 'labadmin']
};

function freeze<T>(value: T): T {
  if (value && typeof value === 'object') {
    Object.values(value).forEach(freeze);
    Object.freeze(value);
  }
  return value;
}

function project(token: AccessToken, principalName?: string) {
  const denyOnlySids = token.groups.filter(group => group.attributes & GroupAttributes.SE_GROUP_USE_FOR_DENY_ONLY)
    .map(group => group.sid);
  const tokenSids = [token.userSid, ...token.groups.filter(isEnabledGroup).map(group => group.sid), ...denyOnlySids];
  return freeze({
    ...token, principalSid: token.userSid, principalName: principalName ?? token.userSid, tokenSids, denyOnlySids, mandatoryPolicy: 1,
    logonSid: token.groups.find(group => group.sid.startsWith('S-1-5-5-'))?.sid ?? null,
    tokenType: token.tokenType === 'TokenPrimary' ? 'Primary' : 'Impersonation',
    impersonationLevel: token.impersonationLevel?.slice('Security'.length) ?? null,
    elevationType: token.elevationType.slice('TokenElevationType'.length),
    authenticationId: logonLuid(token.authenticationId),
    privileges: token.privileges.map(privilege => ({
      ...privilege, enabled: !!(privilege.attributes & PrivilegeAttributes.SE_PRIVILEGE_ENABLED),
      enabledByDefault: !!(privilege.attributes & PrivilegeAttributes.SE_PRIVILEGE_ENABLED_BY_DEFAULT),
      usedForAccess: !!(privilege.attributes & PrivilegeAttributes.SE_PRIVILEGE_USED_FOR_ACCESS)
    }))
  });
}
type Projection = ReturnType<typeof project>;

/**
 * Machine-bound adapter. It exposes immutable views and accepts only views
 * it issued as operation capabilities. Token IDs are informational.
 */
export function desktopTokenAccess(lsass: LsassSessionEngine, labId: string, machine: MachineKernel,
  appInfo: AppInfoService = new AppInfoService({
    lsass, policyAuthority: new UacPolicyAuthority(),
    machine: id => id === machine.id ? machine : undefined,
    verifyCredentials: async () => null
  })) {
  const scope = { labId, machineId: machine.id };
  const { tokens } = lsass;
  const handles = new Map<object, TokenHandle>();
  const systemViews = new Map<string, Projection>();
  const names = new Map<string, string>();
  const bootId = machine.bootId;
  let closed = false;
  const live = () => !closed && machine.bootId === bootId;

  function view(handle: TokenHandle): Projection {
    const token = tokens.query(scope, handle);
    const principalName = names.get(token.authenticationId)
      ?? lsass.getSession(labId, machine.id, token.authenticationId)?.username;
    let cached = project(token, principalName);
    const projection = {} as Projection;
    const read = () => {
      const version = tokens.revision(scope, handle);
      if (version !== cached.modifiedId.lowPart) cached = project(tokens.query(scope, handle), principalName);
      return cached;
    };
    for (const key of Object.keys(cached) as Array<keyof Projection>) {
      Object.defineProperty(projection, key, { enumerable: true, get: () => read()[key] });
    }
    handles.set(projection, handle);
    return Object.freeze(projection);
  }

  function close(projection: object) {
    const handle = handles.get(projection);
    if (!handle) return;
    handles.delete(projection);
    try { tokens.close(scope, handle); }
    catch (error) {
      if ((error as { code?: string }).code !== 'InvalidHandle') throw error;
    }
  }

  function pair(handle: TokenHandle) {
    const currentToken = view(handle);
    // The linked full token is never handed to the desktop: only
    // AppInfo may issue it, after a completed elevation request.
    const hasLinkedToken = currentToken.linkedTokenId !== null;
    // Privilege names assigned to the logon session through the linked
    // token (informational only; the token itself stays host-side).
    // Event 4672 lists these sensitive privileges at logon time.
    let linkedPrivilegeNames: readonly string[] = [];
    if (hasLinkedToken) {
      try {
        const linked = tokens.openTrusted(scope, currentToken.linkedTokenId!, query);
        linkedPrivilegeNames = tokens.query(scope, linked).privileges.map(p => p.name);
        tokens.close(scope, linked);
      } catch { linkedPrivilegeNames = []; }
    }
    return Object.freeze({
      currentToken, linkedToken: null, hasLinkedToken, linkedPrivilegeNames,
      elevationType: currentToken.elevationType,
      adminApprovalMode: hasLinkedToken,
      isAdministrator: currentToken.tokenSids.includes('S-1-5-32-544'),
      isBuiltInAdministrator: currentToken.userSid.endsWith('-500')
    });
  }

  const rights = () => new LsaProvider(machine).userRights();
  function privilegeStateOf(projection: object | undefined, name: string) {
    const handle = projection ? handles.get(projection) : undefined;
    if (!handle || !live()) return { held: false, enabled: false, usedForAccess: false };
    const privilege = tokens.query(scope, handle).privileges.find(item =>
      item.name.toLowerCase() === name.toLowerCase());
    return {
      held: !!privilege,
      enabled: !!(privilege && (privilege.attributes & PrivilegeAttributes.SE_PRIVILEGE_ENABLED)),
      usedForAccess: !!(privilege
        && (privilege.attributes & PrivilegeAttributes.SE_PRIVILEGE_USED_FOR_ACCESS))
    };
  }
  function privilegedOperation<T>(projection: object, call: (handle: TokenHandle) => T) {
    try {
      const handle = handles.get(projection);
      if (!handle || !live()) return { ok: false as const, code: 'InvalidToken', errorCode: 6, error: 'Invalid token reference.' };
      return call(handle);
    } catch (cause) {
      const { code, message } = cause as Error & { code?: string };
      return { ok: false as const, code: code ?? 'InvalidParameter',
        errorCode: code === 'AccessDenied' ? 5 : code === 'InvalidHandle' ? 6 : 87, error: message };
    }
  }

  return {
    interactive(logonId: string) {
      if (!live()) return null;
      const current = lsass.getCurrentInteractiveSession(labId, machine.id);
      return current?.logonId === logonId
        ? pair(tokens.openTrusted(scope, current.tokenId, desktopAccess)) : null;
    },
    secondary(ticket: string) {
      if (!live()) return null;
      const handle = lsass.redeemTokenTicket(labId, machine.id, ticket, desktopAccess);
      return handle ? pair(handle) : null;
    },
    wellKnown(name: string, sessionId = 0) {
      if (!live()) return null;
      name = name.toUpperCase();
      const sid = serviceAccounts[name]
        ?? (/^(?:DWM|UMFD)-\d+$/.test(name) ? 'S-1-5-' + (name.startsWith('DWM') ? '90' : '96') + '-0-' + sessionId : null);
      if (!sid || !Number.isSafeInteger(sessionId) || sessionId < 0) return null;
      const key = name + '/' + sessionId;
      const cached = systemViews.get(key);
      if (cached) return cached;
      const system = lsass.ensureBootSessions(labId, machine.id, machine.identity.computerName);
      const session = name === 'SYSTEM' ? system : lsass.registerLogonSession({
        ...scope, username: name, domain: 'NT AUTHORITY', principalSid: sid,
        logonType: 'Service', authPackage: 'SYSTEM', logonServer: machine.identity.computerName, sessionId
      });
      names.set(session.logonId, name);
      const projection = view(tokens.openTrusted(scope, session.tokenId, query));
      systemViews.set(key, projection);
      return projection;
    },
    fixture(name: string, variant?: string) {
      if (!live() || !fixtureAccounts[labId]?.includes(name)) return null;
      const sam = loadSamFromHive(ensureRegistryState(machine).sam);
      const user = sam && Object.values(sam.users).find(candidate => candidate.name.toLowerCase() === name);
      if (!sam || !user?.enabled) return null;
      let fixtureIntegrity: IntegrityLevel | undefined;
      if (labId === 'windows-mic') {
        if (name === 'alice' && variant === 'Low') fixtureIntegrity = 'Low';
        // Execute demo contrasts alice Medium/Low/High on one DACL.
        if ((name === 'alice' || name === 'bob') && variant === 'High') fixtureIntegrity = 'High';
      }
      const logonType = labId !== 'windows-impersonation' ? 'Interactive' : name === 'docservice' ? 'Service' : 'Network';
      const interactive = logonType === 'Interactive';
      const session = lsass.registerLogonSession({ ...scope, username: user.name, domain: machine.identity.computerName,
        principalSid: user.sid, tokenSids: interactiveGroups(user.sid, [], Object.values(sam.groups), interactive),
        logonType, authPackage: 'NTLM', logonServer: machine.identity.computerName, desktop: false,
        sessionId: interactive ? 1 : 0, fixtureIntegrity });
      let uac = pair(tokens.openTrusted(scope, session.tokenId, desktopAccess));
      if (variant === 'Elevated' && uac.hasLinkedToken) {
        // Fixture-only issuance of the linked full token (Lab 34/35
        // Report-B / elevated activity). Interactive elevation still
        // goes through AppInfo; this path exists only for the named
        // fixture accounts above.
        const linkedId = uac.currentToken.linkedTokenId!;
        uac = pair(tokens.openTrusted(scope, linkedId, desktopAccess));
      }
      lsass.logoffSession(labId, machine.id, session.logonId);
      return { loggedIn: true, user: user.name, principalName: user.name, principalSid: user.sid,
        accountAuthority: 'local', authPackage: 'NTLM', logonTypeName: logonType,
        authenticationId: uac.currentToken.authenticationId, tokenSids: uac.currentToken.tokenSids, uac };
    },
    getIssued(projection: object | undefined): Projection | null {
      if (!projection || !live()) return null;
      const handle = handles.get(projection);
      if (!handle) return null;
      tokens.revision(scope, handle);
      return projection as Projection;
    },
    endSecondary(projection: object) {
      return privilegedOperation(projection, handle => {
        const token = tokens.query(scope, handle);
        const session = lsass.getSession(labId, machine.id, token.authenticationId);
        if (session && !session.desktop && session.authPackage !== 'SYSTEM')
          lsass.logoffSession(labId, machine.id, token.authenticationId);
        return { ok: true as const };
      });
    },
    defaultUserRights: () => effectiveUserRights({}),
    effectiveUserRights: () => effectiveUserRights(rights()),
    authorizeLogonType: (projection: object, type: string) => privilegedOperation(projection, handle => {
      const token = tokens.query(scope, handle);
      const enabledSids = token.groups.filter(isEnabledGroup).map(group => group.sid);
      const denyOnly = token.groups.filter(group => group.attributes & GroupAttributes.SE_GROUP_USE_FOR_DENY_ONLY);
      return lsass.interactivePolicy.evaluateSecondary(machine.id, [token.userSid, ...enabledSids], type,
        denyOnly.map(group => group.sid));
    }),
    adjustPrivileges: (projection: object, requests: Array<Pick<TokenPrivilege, 'name' | 'attributes'>>) =>
      privilegedOperation(projection, handle => tokens.adjustPrivileges(scope, handle, requests)),
    duplicate: (projection: object, kind: TokenKind, queryOnly = false) =>
      privilegedOperation(projection, handle => ({ ok: true as const,
        token: view(tokens.duplicate(scope, handle, kind, queryOnly ? query : desktopAccess)) })),
    newCredentials: (projection: object) => privilegedOperation(projection, handle => {
      const session = lsass.newCredentialsSession(labId, machine.id, handle);
      return session
        ? { ok: true as const, uac: pair(tokens.openTrusted(scope, session.tokenId, desktopAccess)) }
        : { ok: false as const, code: 'InvalidToken' };
    }),
    /** Host UAC policy snapshot: configured registry values, the
     *  boot-effective values, and whether EnableLUA needs a restart. */
    uacPolicy() {
      const snapshot = appInfo.policySnapshot(machine.id);
      if (!snapshot) return null;
      return Object.freeze({ ...snapshot.configured,
        configured: snapshot.configured, effective: snapshot.effective,
        rebootRequired: snapshot.rebootRequired,
        secureDesktopSimulated: snapshot.secureDesktopSimulated });
    },
    elevationAudit: () => appInfo.audit(scope),
    /** Begin an AppInfo elevation request for an issued token view.
     *  A forged projection (or an asserted approval flag) is rejected. */
    beginElevation(projection: object, input: unknown) {
      const handle = handles.get(projection);
      if (!handle || !live())
        return { ok: false as const, status: 'denied' as const, requestId: null,
          code: 'InvalidToken', message: 'Invalid token reference.' };
      const result = appInfo.begin(scope, handle, input);
      if (!result.ok || result.status === 'prompt-required') return result;
      return { ok: true as const, status: result.status, requestId: result.requestId,
        prompt: result.prompt, uac: pair(result.handle), principal: null };
    },
    async completeElevation(requestId: unknown, input: unknown) {
      if (!live())
        return { ok: false as const, status: 'denied' as const, requestId: null,
          code: 'InvalidToken', message: 'The desktop session is no longer active.' };
      const result = await appInfo.complete(scope, requestId, input);
      if (!result.ok || result.status === 'cancelled') return result;
      if (result.principal) names.set(
        tokens.query(scope, result.handle).authenticationId, result.principal.name);
      return { ok: true as const, status: result.status, requestId: result.requestId,
        uac: pair(result.handle), principal: result.principal };
    },
    tokenForRunLevel(projection: object, runLevel: unknown) {
      const handle = handles.get(projection);
      if (!handle || !live()) return null;
      const issued = appInfo.tokenForRunLevel(scope, handle, runLevel);
      return issued ? pair(issued) : null;
    },
    /** Host SRM access check against an issued token view. A forged
     *  projection is denied, never evaluated. Privileges the check
     *  actually used are marked SE_PRIVILEGE_USED_FOR_ACCESS on the
     *  real token object. */
    accessCheck(projection: object | undefined, descriptor: SrmDescriptor,
      requestedMask: number, options: SrmOptions = {}) {
      const handle = projection ? handles.get(projection) : undefined;
      if (!handle || !live())
        return { granted: false, grantedMask: 0, remainingMask: requestedMask >>> 0,
          remaining: requestedMask >>> 0, decidedAt: -1, mandatoryDenied: false,
          privilegesUsed: [] as string[], reason: 'denied' as const, trace: [],
          code: 'InvalidToken' };
      const token = tokens.query(scope, handle);
      const decision = srmAccessCheck(subjectFromToken(token), descriptor, requestedMask, options);
      if (decision.privilegesUsed.length)
        tokens.markPrivilegesUsed(scope, handle, decision.privilegesUsed);
      return decision;
    },
    /** SRM check for a hypothetical subject (effective-access
     *  calculation, Lab 16 observer demos). No token exists, so no
     *  privilege-use marking happens here. */
    accessCheckSubject(subject: Parameters<typeof subjectFromSids>[0],
      descriptor: SrmDescriptor, requestedMask: number, options: SrmOptions = {}) {
      return srmAccessCheck(subjectFromSids(subject), descriptor, requestedMask, options);
    },
    genericMappings: () => GENERIC_MAPPINGS,
    mapGenericMask: (mask: number, objectType: keyof typeof GENERIC_MAPPINGS) =>
      mapGenericMask(mask, objectType),
    privilegeState: (projection: object | undefined, name: string) =>
      privilegeStateOf(projection, name),
    /** Record actual use of an enabled privilege (relabel, security
     *  audit access, process dump). With `enable`, a held-but-disabled
     *  privilege is enabled first, as AdjustTokenPrivileges allows
     *  for the caller's own token; an absent privilege never grants. */
    usePrivilege(projection: object | undefined, name: string,
      options: { enable?: boolean } = {}) {
      const handle = projection ? handles.get(projection) : undefined;
      if (!handle || !live()) return false;
      const state = privilegeStateOf(projection, name);
      if (!state.held) return false;
      if (!state.enabled) {
        if (!options.enable) return false;
        const adjusted = tokens.adjustPrivileges(scope, handle,
          [{ name, attributes: PrivilegeAttributes.SE_PRIVILEGE_ENABLED }]);
        if (adjusted.lastError) return false;
      }
      tokens.markPrivilegesUsed(scope, handle, [name]);
      return true;
    },
    close,
    dispose() {
      for (const projection of handles.keys()) close(projection);
      closed = true;
    }
  };
}
