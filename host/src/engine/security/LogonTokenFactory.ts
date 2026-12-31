import { GroupAttributes as Group, isEnabledGroup, type IntegrityLevel, type TokenGroup,
  type TokenScope, type TokenSeed, type TokenKind } from './TokenManager';
import { tokenPrivileges, type UserRights } from './TokenPolicy';

const administrators = 'S-1-5-32-544';
const users = 'S-1-5-32-545';
const system = 'S-1-5-18';
const enabled = Group.SE_GROUP_ENABLED | Group.SE_GROUP_ENABLED_BY_DEFAULT;

export const logonGroups: Readonly<Record<string, string>> = {
  Interactive: 'S-1-5-4', CachedInteractive: 'S-1-5-4', Unlock: 'S-1-5-4',
  CachedUnlock: 'S-1-5-4', NewCredentials: 'S-1-5-4',
  Network: 'S-1-5-2', NetworkCleartext: 'S-1-5-2',
  Batch: 'S-1-5-3', Service: 'S-1-5-6',
  RemoteInteractive: 'S-1-5-14', CachedRemoteInteractive: 'S-1-5-14'
};

export type LogonTokenPolicy = {
  rights?: UserRights;
  enableLUA?: boolean;
  filterAdministratorToken?: boolean;
  /** Remote UAC: 1 lets local admin accounts keep a full token over the network. */
  localAccountTokenFilterPolicy?: boolean;
  enableVirtualization?: boolean;
};
export type ReadLogonTokenPolicy = (scope: TokenScope) => LogonTokenPolicy;

export function logonLuid(logonId: string) {
  const luid = BigInt(logonId);
  return { lowPart: Number(BigInt.asUintN(32, luid)), highPart: Number(BigInt.asIntN(32, luid >> 32n)) };
}

export function makeLogonToken(input: {
  logonId: string;
  principalSid: string;
  tokenSids?: readonly string[];
  verifiedGroups?: readonly TokenGroup[];
  primaryGroupSid?: string;
  logonType: string;
  local: boolean;
  sessionId: number;
  fixtureIntegrity?: IntegrityLevel;
}, policy: LogonTokenPolicy) {
  const userSid = input.principalSid.toUpperCase();
  // Interactive desktop logons (console or remote) are the only ones
  // Admin Approval Mode splits. Service/Batch/Network logons never get
  // an interactive UAC prompt; network logons have their own remote-UAC
  // filtering below. Unlock/NewCredentials reuse or clone an existing
  // token and are not split here.
  const consoleLogon = ['Interactive', 'CachedInteractive'].includes(input.logonType);
  const interactiveSession = consoleLogon
    || ['RemoteInteractive', 'CachedRemoteInteractive'].includes(input.logonType);
  const networkLogon = ['Network', 'NetworkCleartext'].includes(input.logonType);
  const { highPart, lowPart } = logonLuid(input.logonId);
  const logonSid = 'S-1-5-5-' + (highPart >>> 0) + '-' + lowPart;
  const supplied = (input.tokenSids ?? []).map(sid => sid.toUpperCase());
  const provided = new Map(input.verifiedGroups?.map(group => [group.sid.toUpperCase(), group.attributes]));
  const isAdmin = userSid === system || (provided.has(administrators)
    ? isEnabledGroup({ sid: administrators, attributes: provided.get(administrators)! })
    : supplied.includes(administrators));
  const sids = new Set([
    'S-1-1-0', ...(input.local && isAdmin ? ['S-1-5-114'] : []),
    ...supplied, ...provided.keys(), logonGroups[input.logonType], ...(consoleLogon ? ['S-1-2-1'] : []),
    'S-1-5-11', 'S-1-5-15', ...(input.local ? ['S-1-5-113'] : []),
    'S-1-2-0', ...(input.local ? ['S-1-5-64-10'] : []),
    ...(userSid === system ? [administrators] : [])
  ]);
  sids.delete(userSid);
  const groups: TokenGroup[] = [...sids].filter(sid => sid && !/^S-1-(?:16-|5-5-)/.test(sid))
    .map(sid => {
      const ordinary = enabled | Group.SE_GROUP_MANDATORY | (sid === administrators ? Group.SE_GROUP_OWNER : 0);
      const attrs = provided.get(sid);
      if (attrs === undefined) return { sid, attributes: ordinary };
      const resource = attrs & Group.SE_GROUP_RESOURCE;
      if (attrs & Group.SE_GROUP_USE_FOR_DENY_ONLY)
        return { sid, attributes: resource | Group.SE_GROUP_USE_FOR_DENY_ONLY };
      const mask = enabled | Group.SE_GROUP_OWNER
        | (attrs & Group.SE_GROUP_ENABLED ? Group.SE_GROUP_MANDATORY : 0);
      return { sid, attributes: (attrs & mask) | resource };
    });
  groups.push({ sid: logonSid, attributes: (enabled | Group.SE_GROUP_MANDATORY | Group.SE_GROUP_LOGON_ID) >>> 0 });

  const builtInAdministrator = /-500$/.test(userSid);
  const split = interactiveSession && isAdmin && userSid !== system && policy.enableLUA !== false
    && (!builtInAdministrator || policy.filterAdministratorToken === true);
  // Remote UAC restrictions: a local admin account (not the built-in
  // Administrator, not a domain admin) authenticating over the network
  // receives a filtered token with no linked full token, unless
  // LocalAccountTokenFilterPolicy=1.
  const remoteFiltered = networkLogon && isAdmin && userSid !== system && input.local
    && !builtInAdministrator && policy.enableLUA !== false
    && policy.localAccountTokenFilterPolicy !== true;
  const integrityLevel: IntegrityLevel = input.fixtureIntegrity ?? (['S-1-5-18', 'S-1-5-19', 'S-1-5-20'].includes(userSid)
    ? 'System' : isAdmin && !remoteFiltered ? 'High' : 'Medium');
  const kind: TokenKind = networkLogon
    ? { tokenType: 'TokenImpersonation', impersonationLevel: 'SecurityImpersonation' }
    : { tokenType: 'TokenPrimary', impersonationLevel: null };
  // Virtualization is token metadata only: allowed/enabled for a
  // Medium interactive token (standard user or filtered admin).
  const virtualization = policy.enableVirtualization !== false && interactiveSession
    && userSid !== system && integrityLevel === 'Medium';
  const domainUsers = userSid.slice(0, userSid.lastIndexOf('-')) + '-513';
  const primaryGroupSid = input.primaryGroupSid && sids.has(input.primaryGroupSid)
    ? input.primaryGroupSid : !input.local && sids.has(domainUsers) ? domainUsers : users;
  const common: TokenSeed = {
    ...kind,
    authenticationId: input.logonId, userSid, groups,
    privileges: tokenPrivileges(userSid, groups.filter(isEnabledGroup).map(group => group.sid), policy.rights ?? {}),
    ownerSid: isAdmin ? administrators : userSid, primaryGroupSid,
    defaultDacl: [...new Set([system, userSid, ...(isAdmin ? [administrators] : [])])]
      .map(sid => ({ sid, type: 'allow', rights: 'F' })),
    integrityLevel, elevationType: split ? 'TokenElevationTypeFull' : 'TokenElevationTypeDefault',
    isElevated: isAdmin && !remoteFiltered, restrictedSids: [], sessionId: input.sessionId,
    virtualizationAllowed: virtualization, virtualizationEnabled: virtualization
  };
  // Filtering marks the admin SIDs deny-only; it never deletes them and
  // never mutates the full token, which stays intact as the linked
  // partner (interactive) or is simply not issued (remote).
  const filteredGroups = groups.map(group => [administrators, 'S-1-5-114'].includes(group.sid)
    ? { sid: group.sid, attributes: Group.SE_GROUP_USE_FOR_DENY_ONLY } : group);
  const filteredSeed = (withVirtualization: boolean): TokenSeed => ({
    ...common, groups: filteredGroups,
    privileges: tokenPrivileges(userSid, filteredGroups.filter(isEnabledGroup).map(group => group.sid), policy.rights ?? {}),
    ownerSid: userSid,
    defaultDacl: common.defaultDacl.filter(ace => ace.sid !== administrators),
    integrityLevel: 'Medium', elevationType: 'TokenElevationTypeLimited', isElevated: false,
    virtualizationAllowed: withVirtualization, virtualizationEnabled: withVirtualization
  });
  if (remoteFiltered) return { current: filteredSeed(false) };
  if (!split) return { current: common };
  const filteredVirtualization = policy.enableVirtualization !== false;
  return { current: filteredSeed(filteredVirtualization), linked: common };
}
