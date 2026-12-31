export const GroupAttributes = {
  SE_GROUP_MANDATORY: 0x1,
  SE_GROUP_ENABLED_BY_DEFAULT: 0x2,
  SE_GROUP_ENABLED: 0x4,
  SE_GROUP_OWNER: 0x8,
  SE_GROUP_USE_FOR_DENY_ONLY: 0x10,
  SE_GROUP_INTEGRITY: 0x20,
  SE_GROUP_INTEGRITY_ENABLED: 0x40,
  SE_GROUP_LOGON_ID: 0xc0000000,
  SE_GROUP_RESOURCE: 0x20000000
} as const;

export const PrivilegeAttributes = {
  SE_PRIVILEGE_ENABLED_BY_DEFAULT: 0x1,
  SE_PRIVILEGE_ENABLED: 0x2,
  SE_PRIVILEGE_REMOVED: 0x4,
  SE_PRIVILEGE_USED_FOR_ACCESS: 0x80000000
} as const;

export const TokenAccess = {
  TOKEN_ASSIGN_PRIMARY: 0x1,
  TOKEN_DUPLICATE: 0x2,
  TOKEN_IMPERSONATE: 0x4,
  TOKEN_QUERY: 0x8,
  TOKEN_ADJUST_PRIVILEGES: 0x20,
  TOKEN_ADJUST_GROUPS: 0x40,
  TOKEN_ADJUST_DEFAULT: 0x80
} as const;

const allAccess = Object.values(TokenAccess).reduce((mask, right) => mask | right, 0);

export const IntegrityRid = { Untrusted: 0, Low: 4096, Medium: 8192, High: 12288, System: 16384 } as const;
export type IntegrityLevel = keyof typeof IntegrityRid;
export type ElevationType = 'TokenElevationTypeDefault' | 'TokenElevationTypeFull' | 'TokenElevationTypeLimited';
export const impersonationLevels = [
  'SecurityAnonymous', 'SecurityIdentification', 'SecurityImpersonation', 'SecurityDelegation'
] as const;
export type ImpersonationLevel = typeof impersonationLevels[number];
export type TokenKind =
  | { tokenType: 'TokenPrimary'; impersonationLevel: null }
  | { tokenType: 'TokenImpersonation'; impersonationLevel: ImpersonationLevel };
export type Luid = { lowPart: number; highPart: number };
export type TokenScope = { labId: string; machineId: string };
export type TokenGroup = { sid: string; attributes: number };
export type TokenPrivilege = { name: string; description: string; luid: Luid; attributes: number };
export type TokenDaclEntry = { sid: string; type: 'allow' | 'deny'; rights: string };
type TokenSeedBody = {
  authenticationId: string;
  userSid: string;
  groups: TokenGroup[];
  privileges: TokenPrivilege[];
  ownerSid: string;
  primaryGroupSid: string;
  defaultDacl: TokenDaclEntry[];
  integrityLevel: IntegrityLevel;
  elevationType: ElevationType;
  isElevated: boolean;
  restrictedSids: TokenGroup[];
  sessionId: number;
  /** UAC file/registry virtualization metadata only (TokenVirtualization
   *  Allowed/Enabled); no redirection is simulated. */
  virtualizationAllowed?: boolean;
  virtualizationEnabled?: boolean;
};
export type TokenSeed = TokenKind & TokenSeedBody;
export type AccessToken = TokenKind & Omit<TokenSeedBody, 'virtualizationAllowed' | 'virtualizationEnabled'> & {
  virtualizationAllowed: boolean;
  virtualizationEnabled: boolean;
  tokenId: string;
  tokenIdLuid: Luid;
  modifiedId: Luid;
  integritySid: string;
  integrityRid: number;
  integrityLabel: TokenGroup;
  linkedTokenId: string | null;
};

declare const handleBrand: unique symbol;
export type TokenHandle = { readonly [handleBrand]: true };
type LinkFamily = { roots: [Entry, Entry]; copies: Set<Entry> };
type Entry = { token: AccessToken; scope: TokenScope; owner: boolean; handles: number; family?: LinkFamily };
type HandleEntry = { object: Entry; access: number };
const groups = GroupAttributes;
const privileges = PrivilegeAttributes;
const integrityAttributes = groups.SE_GROUP_INTEGRITY | groups.SE_GROUP_INTEGRITY_ENABLED;

function tokenError(code: string, message: string): never {
  throw Object.assign(new Error(message), { code });
}

function matchesScope(left: TokenScope, right: TokenScope): boolean {
  return left.labId === right.labId && left.machineId === right.machineId;
}

function validateKind(kind: TokenKind): void {
  if (kind.tokenType === 'TokenPrimary' && kind.impersonationLevel === null) return;
  if (kind.tokenType === 'TokenImpersonation' && impersonationLevels.includes(kind.impersonationLevel)) return;
  tokenError('InvalidParameter', 'Invalid token type and impersonation level.');
}

export function isEnabledGroup(group: TokenGroup): boolean {
  return !!(group.attributes & groups.SE_GROUP_ENABLED)
    && !(group.attributes & (groups.SE_GROUP_USE_FOR_DENY_ONLY | groups.SE_GROUP_INTEGRITY));
}

function normalizeGroups(entries: readonly TokenGroup[], logonSid?: string): TokenGroup[] {
  const seen = new Set<string>();
  return entries.map(({ sid, attributes }) => {
    sid = sid.toUpperCase();
    const logonAttribute = (attributes >>> 30) === 3;
    if (seen.has(sid) || !/^S-1-(?:\d+-)*\d+$/.test(sid) || sid.startsWith('S-1-16-')
      || (sid.startsWith('S-1-5-5-') || logonAttribute) && (sid !== logonSid || !logonAttribute)
      || !!(attributes & (groups.SE_GROUP_INTEGRITY | groups.SE_GROUP_INTEGRITY_ENABLED))
      || !!(attributes & groups.SE_GROUP_USE_FOR_DENY_ONLY)
        && !!(attributes & (groups.SE_GROUP_ENABLED | groups.SE_GROUP_ENABLED_BY_DEFAULT | groups.SE_GROUP_OWNER))
      || !!(attributes & groups.SE_GROUP_MANDATORY) && !(attributes & groups.SE_GROUP_ENABLED)) {
      tokenError('InvalidParameter', 'Invalid SID and group attributes.');
    }
    seen.add(sid);
    return { sid, attributes: attributes >>> 0 };
  });
}

/**
 * Volatile host token objects. Session owners and handles hold independent references.
 * Opening a handle is a trusted host operation. Desktop code receives only capabilities
 * the host issues and cannot promote a query capability to an adjustment capability.
 */
export class TokenManager {
  private readonly objects = new Map<string, Entry>();
  private readonly handles = new Map<TokenHandle, HandleEntry>();
  private sequence = 0xb000;

  private nextLuid(): Luid {
    return { lowPart: ++this.sequence, highPart: 0 };
  }

  private makeToken(seed: TokenSeed): AccessToken {
    validateKind(seed);
    const integrityRid = IntegrityRid[seed.integrityLevel];
    if (typeof integrityRid !== 'number') tokenError('InvalidParameter', 'Unknown integrity level.');
    if (!/^0x[0-9a-f]{1,16}$/i.test(seed.authenticationId))
      tokenError('InvalidParameter', 'Invalid authentication LUID.');
    const authenticationId = BigInt(seed.authenticationId);
    const logonSid = 'S-1-5-5-' + Number(authenticationId >> 32n) + '-' + Number(BigInt.asUintN(32, authenticationId));
    const tokenIdLuid = this.nextLuid();
    const {
      tokenType, impersonationLevel, userSid, ownerSid, primaryGroupSid, integrityLevel,
      elevationType, isElevated, sessionId
    } = seed;
    return {
      tokenType, impersonationLevel, userSid, ownerSid, primaryGroupSid, integrityLevel,
      elevationType, isElevated, sessionId, authenticationId: seed.authenticationId,
      groups: normalizeGroups(seed.groups, logonSid),
      restrictedSids: normalizeGroups(seed.restrictedSids),
      privileges: seed.privileges.map(({ name, description, luid, attributes }) => ({
        name, description, luid: { lowPart: luid.lowPart, highPart: luid.highPart }, attributes
      })),
      defaultDacl: seed.defaultDacl.map(({ sid, type, rights }) => ({ sid, type, rights })),
      virtualizationAllowed: seed.virtualizationAllowed === true,
      virtualizationEnabled: seed.virtualizationAllowed === true && seed.virtualizationEnabled === true,
      tokenId: 'token-' + tokenIdLuid.lowPart.toString(16),
      tokenIdLuid, modifiedId: this.nextLuid(),
      integrityRid, integritySid: 'S-1-16-' + integrityRid,
      integrityLabel: { sid: 'S-1-16-' + integrityRid, attributes: integrityAttributes }, linkedTokenId: null
    } as AccessToken;
  }

  create(scope: TokenScope, seed: TokenSeed, linked?: TokenSeed): string {
    const token = this.makeToken(seed);
    const object: Entry = { token, scope: { ...scope }, owner: true, handles: 0 };
    if (linked) {
      if (seed.elevationType !== 'TokenElevationTypeLimited' || linked.elevationType !== 'TokenElevationTypeFull'
        || seed.authenticationId !== linked.authenticationId || seed.userSid !== linked.userSid
        || seed.sessionId !== linked.sessionId || seed.tokenType !== 'TokenPrimary' || linked.tokenType !== 'TokenPrimary') {
        tokenError('InvalidParameter', 'Invalid linked token pair.');
      }
      const partner = this.makeToken(linked);
      token.linkedTokenId = partner.tokenId;
      partner.linkedTokenId = token.tokenId;
      const peer: Entry = { token: partner, scope: { ...scope }, owner: false, handles: 0 };
      object.family = peer.family = { roots: [object, peer], copies: new Set() };
      this.objects.set(partner.tokenId, peer);
    }
    this.objects.set(token.tokenId, object);
    return token.tokenId;
  }

  openTrusted(scope: TokenScope, tokenId: string, access: number): TokenHandle {
    const entry = this.objects.get(tokenId);
    if (!entry || !matchesScope(scope, entry.scope)) tokenError('InvalidHandle', 'Token is unavailable on this machine.');
    return this.issue(entry, access);
  }

  private issue(object: Entry, access: number): TokenHandle {
    if (!Number.isInteger(access) || access < 0 || (access & allAccess) !== access)
      tokenError('InvalidParameter', 'Invalid token access mask.');
    const handle = Object.freeze({}) as TokenHandle;
    this.handles.set(handle, { object, access });
    object.handles++;
    return handle;
  }

  private require(scope: TokenScope, handle: TokenHandle, access: number): HandleEntry {
    const found = this.handles.get(handle);
    if (!found || !matchesScope(scope, found.object.scope)) tokenError('InvalidHandle', 'Invalid token handle.');
    if ((found.access & access) !== access) tokenError('AccessDenied', 'Insufficient token handle access.');
    return found;
  }

  query(scope: TokenScope, handle: TokenHandle): AccessToken {
    return structuredClone(this.require(scope, handle, TokenAccess.TOKEN_QUERY).object.token);
  }

  revision(scope: TokenScope, handle: TokenHandle): number {
    return this.require(scope, handle, TokenAccess.TOKEN_QUERY).object.token.modifiedId.lowPart;
  }

  openLinked(scope: TokenScope, handle: TokenHandle, access: number): TokenHandle | null {
    const source = this.require(scope, handle, TokenAccess.TOKEN_QUERY);
    if ((access & source.access) !== access) tokenError('AccessDenied', 'Insufficient linked token access.');
    const id = source.object.token.linkedTokenId;
    return id ? this.openTrusted(scope, id, access) : null;
  }

  duplicate(scope: TokenScope, handle: TokenHandle, kind: TokenKind, access: number): TokenHandle {
    const source = this.require(scope, handle, TokenAccess.TOKEN_DUPLICATE);
    if ((access & source.access) !== access) tokenError('AccessDenied', 'Insufficient duplicate token access.');
    validateKind(kind);
    const original = source.object.token;
    if (original.tokenType === 'TokenImpersonation' &&
      (kind.tokenType === 'TokenPrimary'
        ? impersonationLevels.indexOf(original.impersonationLevel) < 2
        : impersonationLevels.indexOf(kind.impersonationLevel) > impersonationLevels.indexOf(original.impersonationLevel))) {
      tokenError('BadImpersonationLevel', 'Duplication cannot raise the impersonation level.');
    }
    const token = this.makeToken({ ...original, tokenType: kind.tokenType, impersonationLevel: kind.impersonationLevel } as TokenSeed);
    token.linkedTokenId = original.linkedTokenId;
    const object: Entry = { token, scope: { ...scope }, owner: false, handles: 0, family: source.object.family };
    const duplicate = this.issue(object, access);
    object.family?.copies.add(object);
    this.objects.set(token.tokenId, object);
    return duplicate;
  }

  adjustPrivileges(scope: TokenScope, handle: TokenHandle,
    requests: readonly Pick<TokenPrivilege, 'name' | 'attributes'>[], returnPrevious = true) {
    const access = TokenAccess.TOKEN_ADJUST_PRIVILEGES | (returnPrevious ? TokenAccess.TOKEN_QUERY : 0);
    const { token } = this.require(scope, handle, access).object;
    const requestMask = privileges.SE_PRIVILEGE_ENABLED | privileges.SE_PRIVILEGE_REMOVED;
    if (requests.some(({ name, attributes }) => typeof name !== 'string' || !Number.isInteger(attributes) || (attributes & requestMask) !== attributes))
      tokenError('InvalidParameter', 'Invalid privilege adjustment attributes.');

    const previousState: TokenPrivilege[] = [];
    let changed = false;
    let notAllAssigned = false;
    for (const request of requests) {
      const index = token.privileges.findIndex(item => item.name.toLowerCase() === request.name.toLowerCase());
      if (index < 0) { notAllAssigned = true; continue; }
      const privilege = token.privileges[index];
      if (request.attributes & privileges.SE_PRIVILEGE_REMOVED) {
        token.privileges.splice(index, 1);
        changed = true;
        continue;
      }
      const next = ((privilege.attributes & ~privileges.SE_PRIVILEGE_ENABLED)
        | (request.attributes & privileges.SE_PRIVILEGE_ENABLED)) >>> 0;
      if (next === privilege.attributes) continue;
      if (returnPrevious) previousState.push(structuredClone(privilege));
      privilege.attributes = next;
      changed = true;
    }
    if (changed) token.modifiedId = this.nextLuid();
    return { ok: true as const, lastError: notAllAssigned ? 1300 : 0,
      code: notAllAssigned ? 'ERROR_NOT_ALL_ASSIGNED' : 'ERROR_SUCCESS', previousState };
  }

  /** SRM privilege-use record: set SE_PRIVILEGE_USED_FOR_ACCESS on
   *  privileges an access check actually used to grant access.
   *  Only enabled privileges can be marked; unknown names are ignored
   *  (the SRM only reports privileges it verified as enabled). */
  markPrivilegesUsed(scope: TokenScope, handle: TokenHandle, names: readonly string[]): string[] {
    const { token } = this.require(scope, handle, TokenAccess.TOKEN_QUERY).object;
    const marked: string[] = [];
    for (const name of names) {
      const privilege = token.privileges.find(item =>
        item.name.toLowerCase() === name.toLowerCase()
        && (item.attributes & privileges.SE_PRIVILEGE_ENABLED));
      if (!privilege) continue;
      if (!(privilege.attributes & privileges.SE_PRIVILEGE_USED_FOR_ACCESS)) {
        privilege.attributes = (privilege.attributes
          | privileges.SE_PRIVILEGE_USED_FOR_ACCESS) >>> 0;
        token.modifiedId = this.nextLuid();
      }
      marked.push(privilege.name);
    }
    return marked;
  }

  adjustGroups(scope: TokenScope, handle: TokenHandle, changes: readonly { sid: string; enabled: boolean }[]): void {
    const { token } = this.require(scope, handle, TokenAccess.TOKEN_ADJUST_GROUPS).object;
    const adjustments = changes.map(({ sid, enabled }) => {
      const group = token.groups.find(item => item.sid === sid.toUpperCase());
      if (!group) tokenError('InvalidParameter', 'Group is not held by the token.');
      if ((!enabled && (group.attributes & groups.SE_GROUP_MANDATORY))
        || (enabled && (group.attributes & groups.SE_GROUP_USE_FOR_DENY_ONLY))) {
        tokenError('InvalidParameter', 'Group attributes do not permit this adjustment.');
      }
      return { group, enabled };
    });
    let changed = false;
    for (const { group, enabled } of adjustments) {
      const attrs = enabled ? group.attributes | groups.SE_GROUP_ENABLED : group.attributes & ~groups.SE_GROUP_ENABLED;
      changed ||= group.attributes !== (attrs >>> 0);
      group.attributes = attrs >>> 0;
    }
    if (changed) token.modifiedId = this.nextLuid();
  }

  lowerIntegrity(scope: TokenScope, handle: TokenHandle, level: IntegrityLevel): void {
    const { token } = this.require(scope, handle, TokenAccess.TOKEN_ADJUST_DEFAULT).object;
    const rid = IntegrityRid[level];
    if (typeof rid !== 'number' || rid > token.integrityRid) tokenError('AccessDenied', 'Token integrity cannot be raised.');
    if (rid === token.integrityRid) return;
    token.integrityLevel = level;
    token.integrityRid = rid;
    token.integritySid = 'S-1-16-' + rid;
    token.integrityLabel = { sid: token.integritySid, attributes: integrityAttributes };
    token.modifiedId = this.nextLuid();
  }

  close(scope: TokenScope, handle: TokenHandle): void {
    const { object } = this.require(scope, handle, 0);
    this.handles.delete(handle);
    object.handles--;
    this.collect(object);
  }

  releaseOwner(scope: TokenScope, tokenId: string): void {
    const object = this.objects.get(tokenId);
    if (!object || !matchesScope(scope, object.scope)) return;
    object.owner = false;
    this.collect(object);
  }

  private collect(object: Entry): void {
    if (object.owner || object.handles) return;
    const family = object.family;
    if (!family || family.copies.delete(object)) this.objects.delete(object.token.tokenId);
    if (family && !family.copies.size && family.roots.every(entry => !entry.owner && !entry.handles)) {
      for (const entry of family.roots) this.objects.delete(entry.token.tokenId);
    }
  }

  invalidate(labId: string, machineId?: string): void {
    for (const [id, object] of this.objects) {
      if (object.scope.labId === labId && (machineId === undefined || object.scope.machineId === machineId))
        this.objects.delete(id);
    }
    for (const [handle, { object }] of this.handles) {
      if (!this.objects.has(object.token.tokenId)) this.handles.delete(handle);
    }
  }
}
