/* Account policy, logon tokens and Windows Firewall for one machine. */
(function () {
  'use strict';
  const WS = window.WS;
  const U = WS.util;

  WS.store.init('security', s => {
    s.security = s.security || { policy: { minLength: 0, complexity: true, maxAgeDays: 42, minAgeDays: 0, history: 0, lockoutThreshold: 0, lockoutMinutes: 10, cachedLogonsCount: 10 } };
    s.security.policy = s.security.policy || { minLength: 0, complexity: true, maxAgeDays: 42, minAgeDays: 0, history: 0, lockoutThreshold: 0, lockoutMinutes: 10, cachedLogonsCount: 10 };
    if (!Number.isSafeInteger(s.security.policy.cachedLogonsCount)) s.security.policy.cachedLogonsCount = 10;
    if (!Array.isArray(s.domainLogonCache)) s.domainLogonCache = [];
    // Lab 14 snapshot adjustment (lesson Task 3): the real default for
    // SeTimeZonePrivilege includes Users; the teaching snapshot removes
    // Users so alice starts without it and the assignment change is
    // observable. Administrators / Local Service keep the right.
    if (WS.context && WS.context.labId === 'windows-privileges'
      && !(s.security.userRights && s.security.userRights.SeTimeZonePrivilege)) {
      s.security.userRights = { ...(s.security.userRights || {}),
        SeTimeZonePrivilege: ['*S-1-5-32-544', '*S-1-5-19'] };
    }
  });

  const ieq = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();

  function policy() {
    return WS.store.machineDomain('security').policy;
  }
  function checkPassword(pw, ctx = {}) {
    const p = policy();
    return U.checkPassword(pw, { minLength: p.minLength, complexity: p.complexity, sam: ctx.sam, displayName: ctx.displayName, message: ctx.message });
  }

  // A DC's BUILTIN alias memberships are not the member machine's local
  // alias memberships, even when their well-known SID strings are identical.
  // Keep the Host Directory token intact; derive the member-local token
  // from the domain principal/groups and this machine's configured memberships.
  function memberDomainTokenSids(tokenSids = []) {
    return [...new Set(tokenSids.filter(sid => typeof sid === 'string' && sid
      && !/^S-1-5-32-\d+$/i.test(sid)))];
  }

  function memberLogonTokenSids(tokenSids = []) {
    const domainSids = memberDomainTokenSids(tokenSids);
    return [...new Set([...domainSids, ...WS.sam.groupsForToken(domainSids).map(group => group.sid)])];
  }

  const BUILTIN_ADMINISTRATORS_SID = 'S-1-5-32-544';
  const PRIVILEGE_DESCRIPTIONS = Object.freeze({
    SeAssignPrimaryTokenPrivilege: 'Replace a process level token',
    SeAuditPrivilege: 'Generate security audits',
    SeBackupPrivilege: 'Back up files and directories',
    SeChangeNotifyPrivilege: 'Bypass traverse checking',
    SeCreateGlobalPrivilege: 'Create global objects',
    SeCreatePagefilePrivilege: 'Create a pagefile',
    SeCreatePermanentPrivilege: 'Create permanent shared objects',
    SeCreateSymbolicLinkPrivilege: 'Create symbolic links',
    SeCreateTokenPrivilege: 'Create a token object',
    SeDebugPrivilege: 'Debug programs',
    SeDelegateSessionUserImpersonatePrivilege: 'Obtain an impersonation token for another user in the same session',
    SeEnableDelegationPrivilege: 'Enable computer and user accounts to be trusted for delegation',
    SeImpersonatePrivilege: 'Impersonate a client after authentication',
    SeIncreaseBasePriorityPrivilege: 'Increase scheduling priority',
    SeIncreaseQuotaPrivilege: 'Adjust memory quotas for a process',
    SeIncreaseWorkingSetPrivilege: 'Increase a process working set',
    SeLoadDriverPrivilege: 'Load and unload device drivers',
    SeLockMemoryPrivilege: 'Lock pages in memory',
    SeMachineAccountPrivilege: 'Add workstations to domain',
    SeManageVolumePrivilege: 'Perform volume maintenance tasks',
    SeProfileSingleProcessPrivilege: 'Profile single process',
    SeRelabelPrivilege: 'Modify an object label',
    SeRemoteShutdownPrivilege: 'Force shutdown from a remote system',
    SeRestorePrivilege: 'Restore files and directories',
    SeSecurityPrivilege: 'Manage auditing and security log',
    SeShutdownPrivilege: 'Shut down the system',
    SeSyncAgentPrivilege: 'Synchronize directory service data',
    SeSystemEnvironmentPrivilege: 'Modify firmware environment values',
    SeSystemProfilePrivilege: 'Profile system performance',
    SeSystemtimePrivilege: 'Change the system time',
    SeTakeOwnershipPrivilege: 'Take ownership of files or other objects',
    SeTcbPrivilege: 'Act as part of the operating system',
    SeTimeZonePrivilege: 'Change the time zone',
    SeTrustedCredManAccessPrivilege: 'Access Credential Manager as a trusted caller',
    SeUndockPrivilege: 'Remove computer from docking station'
  });
  const DEFAULT_PRIVILEGE_ASSIGNMENTS = Object.freeze({
    SeAssignPrimaryTokenPrivilege: ['S-1-5-19', 'S-1-5-20'],
    SeAuditPrivilege: ['S-1-5-19', 'S-1-5-20'],
    SeBackupPrivilege: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-32-551', 'S-1-5-32-549'],
    SeChangeNotifyPrivilege: ['S-1-1-0', 'S-1-5-19', 'S-1-5-20', BUILTIN_ADMINISTRATORS_SID, 'S-1-5-11', 'S-1-5-32-554'],
    SeCreateGlobalPrivilege: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-6', 'S-1-5-19', 'S-1-5-20'],
    SeCreatePagefilePrivilege: [BUILTIN_ADMINISTRATORS_SID],
    SeDebugPrivilege: [BUILTIN_ADMINISTRATORS_SID],
    SeEnableDelegationPrivilege: [BUILTIN_ADMINISTRATORS_SID],
    SeImpersonatePrivilege: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-6', 'S-1-5-19', 'S-1-5-20'],
    SeIncreaseBasePriorityPrivilege: [BUILTIN_ADMINISTRATORS_SID],
    SeIncreaseQuotaPrivilege: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-19', 'S-1-5-20'],
    SeIncreaseWorkingSetPrivilege: ['S-1-5-32-545'],
    SeLoadDriverPrivilege: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-32-550'],
    SeMachineAccountPrivilege: ['S-1-5-11'],
    SeProfileSingleProcessPrivilege: [BUILTIN_ADMINISTRATORS_SID],
    SeRemoteShutdownPrivilege: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-32-549'],
    SeRestorePrivilege: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-32-551', 'S-1-5-32-549'],
    SeSecurityPrivilege: [BUILTIN_ADMINISTRATORS_SID],
    SeShutdownPrivilege: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-32-551', 'S-1-5-32-549', 'S-1-5-32-550'],
    SeSystemEnvironmentPrivilege: [BUILTIN_ADMINISTRATORS_SID],
    SeSystemProfilePrivilege: [BUILTIN_ADMINISTRATORS_SID],
    SeSystemtimePrivilege: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-19', 'S-1-5-32-549'],
    SeTakeOwnershipPrivilege: [BUILTIN_ADMINISTRATORS_SID],
    // Real client default: Administrators, Local Service, Users.
    SeTimeZonePrivilege: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-19', 'S-1-5-32-545'],
    SeUndockPrivilege: [BUILTIN_ADMINISTRATORS_SID]
  });
  // Logon rights live in the same User Rights Assignment policy but are
  // checked by the logon process; they never enter TokenPrivileges.
  const DEFAULT_LOGON_RIGHT_ASSIGNMENTS = Object.freeze({
    SeNetworkLogonRight: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-32-551', 'S-1-5-32-545', 'S-1-1-0'],
    SeInteractiveLogonRight: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-32-551', 'S-1-5-32-545'],
    SeRemoteInteractiveLogonRight: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-32-555'],
    SeBatchLogonRight: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-32-551'],
    SeServiceLogonRight: ['S-1-5-80-0'],
    SeDenyNetworkLogonRight: [],
    SeDenyInteractiveLogonRight: [],
    SeDenyRemoteInteractiveLogonRight: [],
    SeDenyBatchLogonRight: [],
    SeDenyServiceLogonRight: []
  });
  // Well-known privilege LUID low parts ([MS-LSAD] privilege table;
  // LookupPrivilegeValue resolves name -> LUID on the local system).
  const PRIVILEGE_LUIDS = Object.freeze({
    SeCreateTokenPrivilege: 2, SeAssignPrimaryTokenPrivilege: 3,
    SeLockMemoryPrivilege: 4, SeIncreaseQuotaPrivilege: 5,
    SeMachineAccountPrivilege: 6, SeTcbPrivilege: 7,
    SeSecurityPrivilege: 8, SeTakeOwnershipPrivilege: 9,
    SeLoadDriverPrivilege: 10, SeSystemProfilePrivilege: 11,
    SeSystemtimePrivilege: 12, SeProfileSingleProcessPrivilege: 13,
    SeIncreaseBasePriorityPrivilege: 14, SeCreatePagefilePrivilege: 15,
    SeCreatePermanentPrivilege: 16, SeBackupPrivilege: 17,
    SeRestorePrivilege: 18, SeShutdownPrivilege: 19,
    SeDebugPrivilege: 20, SeAuditPrivilege: 21,
    SeSystemEnvironmentPrivilege: 22, SeChangeNotifyPrivilege: 23,
    SeRemoteShutdownPrivilege: 24, SeUndockPrivilege: 25,
    SeSyncAgentPrivilege: 26, SeEnableDelegationPrivilege: 27,
    SeManageVolumePrivilege: 28, SeImpersonatePrivilege: 29,
    SeCreateGlobalPrivilege: 30, SeTrustedCredManAccessPrivilege: 31,
    SeRelabelPrivilege: 32, SeIncreaseWorkingSetPrivilege: 33,
    SeTimeZonePrivilege: 34, SeCreateSymbolicLinkPrivilege: 35,
    SeDelegateSessionUserImpersonatePrivilege: 36
  });
  const SE_PRIVILEGE_ENABLED_BY_DEFAULT = 0x1;
  const SE_PRIVILEGE_ENABLED = 0x2;
  const SE_PRIVILEGE_REMOVED = 0x4;
  function privilegeAttributes(privilege) {
    return (privilege.enabledByDefault ? SE_PRIVILEGE_ENABLED_BY_DEFAULT : 0)
      | (privilege.enabled ? SE_PRIVILEGE_ENABLED : 0);
  }
  const DEFAULT_ENABLED_PRIVILEGES = new Set([
    'SeChangeNotifyPrivilege', 'SeCreateGlobalPrivilege', 'SeImpersonatePrivilege'
  ]);
  const WELL_KNOWN_PRIVILEGE_SIDS = Object.freeze({
    everyone: 'S-1-1-0',
    'nt authority\\authenticated users': 'S-1-5-11',
    'nt authority\\service': 'S-1-5-6',
    'nt authority\\local service': 'S-1-5-19',
    'nt authority\\network service': 'S-1-5-20',
    'nt authority\\system': 'S-1-5-18',
    'builtin\\administrators': 'S-1-5-32-544',
    'builtin\\users': 'S-1-5-32-545',
    'builtin\\print operators': 'S-1-5-32-550',
    'builtin\\backup operators': 'S-1-5-32-551',
    'builtin\\server operators': 'S-1-5-32-549',
    'builtin\\pre-windows 2000 compatible access': 'S-1-5-32-554'
  });
  function normalizePrivilegeSid(value) {
    const raw = String(value || '').replace(/^\*/, '').trim();
    if (/^S-1-(?:\d+-)*\d+$/i.test(raw)) return raw.toUpperCase();
    return WELL_KNOWN_PRIVILEGE_SIDS[raw.toLowerCase()] || '';
  }
  /**
   * Resolve LSA-assigned privileges from the captured logon token and the
   * computer's effective User Rights Assignment policy. A deny-only group
   * cannot grant a privilege in a UAC-filtered token.
   */
  function resolveTokenPrivileges(tokenSids = [], denyOnlySids = []) {
    const token = new Set((Array.isArray(tokenSids) ? tokenSids : [])
      .map(normalizePrivilegeSid).filter(Boolean));
    for (const sid of Array.isArray(denyOnlySids) ? denyOnlySids : []) {
      const normalized = normalizePrivilegeSid(sid);
      if (normalized) token.delete(normalized);
    }
    const policy = WS.store.machineDomain('security').userRights || {};
    const policyNames = Object.keys(policy).filter(name => /^Se[A-Za-z0-9]+Privilege$/i.test(name));
    const names = [...new Set([...Object.keys(DEFAULT_PRIVILEGE_ASSIGNMENTS), ...policyNames])];
    return names.sort((a, b) => a.localeCompare(b)).flatMap(name => {
      const policyKey = policyNames.find(key => key.toLowerCase() === name.toLowerCase());
      const assigned = policyKey === undefined ? (DEFAULT_PRIVILEGE_ASSIGNMENTS[name] || [])
        : Array.isArray(policy[policyKey]) ? policy[policyKey] : [];
      const assignedSids = assigned.map(normalizePrivilegeSid).filter(Boolean);
      if (!assignedSids.some(sid => token.has(sid))) return [];
      const enabledByDefault = DEFAULT_ENABLED_PRIVILEGES.has(name);
      const privilege = {
        name,
        description: PRIVILEGE_DESCRIPTIONS[name] || name,
        luid: { lowPart: PRIVILEGE_LUIDS[name] || 0, highPart: 0 },
        enabled: enabledByDefault,
        enabledByDefault
      };
      privilege.attributes = privilegeAttributes(privilege);
      return [privilege];
    });
  }

  // SECURITY_LOGON_TYPE values from the Windows LSA contract. Account
  // authority (local SAM vs Domain) is represented separately by accountAuthority.
  const LOGON_TYPES = Object.freeze({
    Interactive: 2,
    Network: 3,
    Batch: 4,
    Service: 5,
    Proxy: 6,
    Unlock: 7,
    NetworkCleartext: 8,
    NewCredentials: 9,
    RemoteInteractive: 10,
    CachedInteractive: 11,
    CachedRemoteInteractive: 12,
    CachedUnlock: 13
  });
  const LOGON_TYPE_POLICIES = Object.freeze({
    Interactive: { allow: 'SeInteractiveLogonRight', deny: 'SeDenyInteractiveLogonRight',
      defaultAllowedGroups: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-32-551', 'S-1-5-32-545'] },
    CachedInteractive: { allow: 'SeInteractiveLogonRight', deny: 'SeDenyInteractiveLogonRight',
      defaultAllowedGroups: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-32-551', 'S-1-5-32-545'] },
    Unlock: { allow: 'SeInteractiveLogonRight', deny: 'SeDenyInteractiveLogonRight',
      defaultAllowedGroups: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-32-551', 'S-1-5-32-545'] },
    CachedUnlock: { allow: 'SeInteractiveLogonRight', deny: 'SeDenyInteractiveLogonRight',
      defaultAllowedGroups: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-32-551', 'S-1-5-32-545'] },
    Network: { allow: 'SeNetworkLogonRight', deny: 'SeDenyNetworkLogonRight',
      defaultAllowedGroups: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-32-551', 'S-1-5-32-545', 'S-1-1-0'] },
    NetworkCleartext: { allow: 'SeNetworkLogonRight', deny: 'SeDenyNetworkLogonRight',
      defaultAllowedGroups: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-32-551', 'S-1-5-32-545', 'S-1-1-0'] },
    Batch: { allow: 'SeBatchLogonRight', deny: 'SeDenyBatchLogonRight',
      defaultAllowedGroups: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-32-551'] },
    Service: { allow: 'SeServiceLogonRight', deny: 'SeDenyServiceLogonRight',
      defaultAllowedGroups: ['S-1-5-18', 'S-1-5-19', 'S-1-5-20', 'S-1-5-80-0'] },
    RemoteInteractive: {
      allow: 'SeRemoteInteractiveLogonRight',
      deny: 'SeDenyRemoteInteractiveLogonRight',
      defaultAllowedGroups: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-32-555']
    },
    CachedRemoteInteractive: {
      allow: 'SeRemoteInteractiveLogonRight',
      deny: 'SeDenyRemoteInteractiveLogonRight',
      defaultAllowedGroups: [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-32-555']
    }
  });
  const LOGON_GROUP_SIDS = Object.freeze({
    Interactive: ['S-1-5-4'],
    CachedInteractive: ['S-1-5-4'],
    Network: ['S-1-5-2'],
    Batch: ['S-1-5-3'],
    Service: ['S-1-5-6'],
    Unlock: ['S-1-5-4'],
    NetworkCleartext: ['S-1-5-2'],
    NewCredentials: ['S-1-5-4'],
    RemoteInteractive: ['S-1-5-14'],
    CachedRemoteInteractive: ['S-1-5-14'],
    CachedUnlock: ['S-1-5-4']
  });
  function logonTypeName(value) {
    if (Number.isSafeInteger(value)) {
      return Object.keys(LOGON_TYPES).find(name => LOGON_TYPES[name] === value) || null;
    }
    const normalized = String(value || '').replace(/[-_\s]/g, '').toLowerCase();
    return Object.keys(LOGON_TYPES).find(name => name.toLowerCase() === normalized) || null;
  }
  const UAC_REG_KEY = 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System';
  const UAC_DEFAULTS = { EnableLUA: 1, ConsentPromptBehaviorAdmin: 5,
    ConsentPromptBehaviorUser: 3, PromptOnSecureDesktop: 1, FilterAdministratorToken: 0 };
  /** Real UAC policy from the registry (Group Policy writes here too).
   *  Defaults per Microsoft: EnableLUA=1, ConsentPromptBehaviorAdmin=5
   *  (consent for non-Windows binaries), ConsentPromptBehaviorUser=3
   *  (prompt for credentials), PromptOnSecureDesktop=1,
   *  FilterAdministratorToken=0 (built-in Administrator exempt). */
  function uacPolicy() {
    const out = { ...UAC_DEFAULTS };
    try {
      for (const key of Object.keys(UAC_DEFAULTS)) {
        const v = WS.registry && WS.registry.getValue(UAC_REG_KEY, key);
        if (v && typeof v.data === 'number') out[key] = v.data;
        else if (WS.registry) WS.registry.setValue(UAC_REG_KEY, key, 'REG_DWORD', UAC_DEFAULTS[key]);
      }
    } catch (e) { /* registry not ready: defaults */ }
    return out;
  }
  const elevationAudit = [];
  let tokenSeq = 0;
  const tokenAudit = [];
  let impersonationDemo = null;
  function effectiveUacBoolean(key, fallback) {
    const reg = uacPolicy()[key];
    if (typeof reg === 'number') return reg !== 0;
    const value = WS.gpo && typeof WS.gpo.effective === 'function'
      ? WS.gpo.effective('computer', key) : undefined;
    if (typeof value === 'boolean') return value;
    if (typeof value === 'number' && Number.isFinite(value)) return value !== 0;
    if (typeof value === 'string') {
      if (/^(1|true|enabled)$/i.test(value.trim())) return true;
      if (/^(0|false|disabled)$/i.test(value.trim())) return false;
    }
    if (value && typeof value === 'object' && (value.state === 'Enabled' || value.state === 'Disabled')) {
      return value.state === 'Enabled';
    }
    return fallback;
  }

  /**
   * Build the interactive logon token pair used by the desktop session.
   * The Host-authenticated token remains intact in identity.tokenSids; the
   * filtered token is a separate local projection used for UAC diagnostics.
   */
  function createUacTokenPair(identity = {}) {
    const principalSid = typeof identity.principalSid === 'string' ? identity.principalSid : '';
    const supplied = Array.isArray(identity.tokenSids) ? identity.tokenSids : [];
    const isLocalAccount = identity.accountAuthority === 'local';
    const suppliedAdmin = supplied.some(sid => typeof sid === 'string'
      && sid.toUpperCase() === BUILTIN_ADMINISTRATORS_SID);
    // Logon SIDs LSA adds to an interactive token, in the order whoami
    // /groups lists them on Windows 11: Everyone, the local-admin marker,
    // account groups, then INTERACTIVE / CONSOLE LOGON / Authenticated
    // Users / This Organization / Local account / LOCAL / NTLM
    // Authentication. Local-account SIDs (113/114) only appear for a local
    // SAM logon; 114 additionally requires Administrators membership and is
    // deny-only in the filtered token, like Administrators itself.
    const ordered = [
      'S-1-1-0',
      ...(isLocalAccount && suppliedAdmin ? ['S-1-5-114'] : []),
      ...supplied,
      principalSid,
      'S-1-5-4', 'S-1-2-1', 'S-1-5-11', 'S-1-5-15',
      ...(isLocalAccount ? ['S-1-5-113'] : []),
      'S-1-2-0',
      ...(isLocalAccount ? ['S-1-5-64-10'] : [])
    ];
    const seen = new Set();
    const tokenSids = [];
    for (const sid of ordered) {
      if (typeof sid !== 'string' || !sid) continue;
      const key = sid.toLowerCase();
      if (!seen.has(key)) { seen.add(key); tokenSids.push(sid); }
    }
    const isAdministrator = tokenSids.some(sid => sid.toUpperCase() === BUILTIN_ADMINISTRATORS_SID);
    const isBuiltInAdministrator = /-500$/i.test(principalSid);
    const suppliedAuthenticationId = identity.authenticationId;
    const authenticationId = suppliedAuthenticationId
      && Number.isSafeInteger(suppliedAuthenticationId.lowPart) && suppliedAuthenticationId.lowPart >= 0
      && Number.isSafeInteger(suppliedAuthenticationId.highPart)
      ? { lowPart: suppliedAuthenticationId.lowPart >>> 0, highPart: suppliedAuthenticationId.highPart | 0 }
      : null;
    const tokenAuthentication = authenticationId ? { authenticationId } : {};
    const enableLUA = effectiveUacBoolean('EnableLUA', true);
    const filterAdministratorToken = effectiveUacBoolean('FilterAdministratorToken', false);
    const adminApprovalMode = isAdministrator && enableLUA
      && (!isBuiltInAdministrator || filterAdministratorToken);
    const logonSid = authenticationId
      ? 'S-1-5-5-' + (authenticationId.highPart >>> 0) + '-' + (authenticationId.lowPart >>> 0) : null;
    const tokenFields = elevated => ({
      tokenId: 'token-' + (++tokenSeq),
      tokenIdLuid: { lowPart: 0xB000 + tokenSeq, highPart: 0 },
      modifiedId: { lowPart: 0xC000 + tokenSeq, highPart: 0 },
      ownerSid: elevated && isAdministrator ? BUILTIN_ADMINISTRATORS_SID : principalSid,
      primaryGroupSid: 'S-1-5-32-545',
      defaultDacl: [
        { sid: 'S-1-5-18', type: 'allow', rights: 'F' },
        { sid: BUILTIN_ADMINISTRATORS_SID, type: 'allow', rights: 'F' },
        ...(principalSid ? [{ sid: principalSid, type: 'allow', rights: 'F' }] : [])
      ],
      logonSid, sessionId: 1, impersonationLevel: null,
      // TOKEN_MANDATORY_POLICY_NO_WRITE_UP (0x1): distinct from the
      // object label policy mask (NW/NR/NX).
      mandatoryPolicy: 1
    });
    const fullToken = {
      ...tokenFields(true),
      tokenType: adminApprovalMode ? 'Full' : 'Default',
      elevationType: adminApprovalMode ? 'Full' : 'Default',
      tokenSids: logonSid ? [...tokenSids, logonSid] : tokenSids.slice(),
      ...tokenAuthentication,
      denyOnlySids: [],
      integrityLevel: isAdministrator ? 'High' : 'Medium',
      isElevated: isAdministrator,
      privileges: resolveTokenPrivileges(tokenSids)
    };
    const currentToken = adminApprovalMode ? {
      ...tokenFields(false),
      tokenType: 'Limited',
      elevationType: 'Limited',
      tokenSids: logonSid ? [...tokenSids, logonSid] : tokenSids.slice(),
      ...tokenAuthentication,
      denyOnlySids: tokenSids.filter(sid => [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-114'].includes(sid.toUpperCase())),
      integrityLevel: 'Medium',
      isElevated: false,
      privileges: resolveTokenPrivileges(tokenSids, [BUILTIN_ADMINISTRATORS_SID, 'S-1-5-114'])
    } : fullToken;
    return {
      enabled: enableLUA,
      isAdministrator,
      isBuiltInAdministrator,
      adminApprovalMode,
      elevationType: currentToken.elevationType,
      policy: { enableLUA, filterAdministratorToken },
      currentToken,
      linkedToken: adminApprovalMode ? fullToken : null
    };
  }

  /**
   * AdjustTokenPrivileges can enable a privilege already present in a token;
   * it cannot add a privilege that LSA did not assign at logon.
   * The caller receives a decision and the token keeps its enabled state.
   */
  function adjustTokenPrivilege(token, privilegeName, enable = true) {
    if (!token || !Array.isArray(token.privileges) || typeof privilegeName !== 'string') {
      return { ok: false, code: 'InvalidToken', error: 'A captured access token is required.' };
    }
    const privilege = token.privileges.find(item => item.name.toLowerCase() === privilegeName.toLowerCase());
    if (!privilege) return {
      ok: false, code: 'PrivilegeNotHeld',
      error: 'The token does not hold the requested privilege.'
    };
    privilege.enabled = !!enable;
    privilege.attributes = privilegeAttributes(privilege);
    if (token.modifiedId) token.modifiedId = { ...token.modifiedId, lowPart: token.modifiedId.lowPart + 1 };
    return { ok: true, name: privilege.name, enabled: privilege.enabled };
  }

  /**
   * AdjustTokenPrivileges semantics (Microsoft Learn): the handle needs
   * TOKEN_ADJUST_PRIVILEGES; only privileges already in the token can be
   * enabled/disabled/removed — requesting an absent privilege does not
   * fail the call, it succeeds with GetLastError() ==
   * ERROR_NOT_ALL_ASSIGNED (1300) and the other requests still apply
   * (partial success). Removal is irreversible and the removed name is
   * not returned in PreviousState.
   * requests: [{ name, attributes }] with SE_PRIVILEGE_* bits.
   */
  function adjustTokenPrivileges(token, requests, opts = {}) {
    if (!token || !Array.isArray(token.privileges)) {
      return { ok: false, code: 'InvalidToken', errorCode: 6, error: 'A captured access token is required.' };
    }
    const handleAccess = opts.handleAccess || ['TOKEN_QUERY', 'TOKEN_ADJUST_PRIVILEGES'];
    if (!handleAccess.includes('TOKEN_ADJUST_PRIVILEGES')) {
      return { ok: false, code: 'AccessDenied', errorCode: 5,
        error: 'The token handle does not have TOKEN_ADJUST_PRIVILEGES access.' };
    }
    const previousState = [];
    let notAllAssigned = false;
    for (const request of Array.isArray(requests) ? requests : []) {
      const privilege = token.privileges.find(item =>
        item.name.toLowerCase() === String(request.name || '').toLowerCase());
      if (!privilege) { notAllAssigned = true; continue; }
      const attributes = Number(request.attributes) || 0;
      if (attributes & SE_PRIVILEGE_REMOVED) {
        token.privileges = token.privileges.filter(item => item !== privilege);
        continue; // removed privileges are absent from PreviousState
      }
      previousState.push({ name: privilege.name,
        luid: { ...(privilege.luid || { lowPart: PRIVILEGE_LUIDS[privilege.name] || 0, highPart: 0 }) },
        attributes: privilegeAttributes(privilege), enabled: !!privilege.enabled });
      privilege.enabled = !!(attributes & SE_PRIVILEGE_ENABLED);
      privilege.attributes = privilegeAttributes(privilege);
    }
    return { ok: true, lastError: notAllAssigned ? 1300 : 0,
      code: notAllAssigned ? 'ERROR_NOT_ALL_ASSIGNED' : 'ERROR_SUCCESS',
      previousState };
  }

  /**
   * Effective User Rights Assignment: policy overrides replace the
   * default list for that right; unspecified rights keep defaults.
   * Values are SID strings ('*S-1-...' in policy storage). This is the
   * single source secpol.msc edits (via GPO apply) and secedit exports.
   */
  function effectiveUserRights() {
    const policy = WS.store.machineDomain('security').userRights || {};
    const out = {};
    const defaults = { ...DEFAULT_PRIVILEGE_ASSIGNMENTS, ...DEFAULT_LOGON_RIGHT_ASSIGNMENTS };
    for (const [name, sids] of Object.entries(defaults)) out[name] = sids.slice();
    for (const [name, value] of Object.entries(policy)) {
      if (!Array.isArray(value)) continue;
      out[name] = value.map(v => normalizePrivilegeSid(v) || String(v).replace(/^\*/, ''));
    }
    return out;
  }

  /**
   * CreateProcessAsUser-style boundary for two already authenticated service
   * logon sessions. Ordinary same-token process creation is separate.
   * This checks privilege possession, enabling the assigned privileges
   * explicitly; neither token identity nor rights are invented here.
   */
  function authorizeServicePrimaryToken(caller, target) {
    const valid = token => token && token.logonTypeName === 'Service'
      && typeof token.principalSid === 'string' && token.principalSid
      && token.authenticationId && Number.isSafeInteger(token.authenticationId.lowPart)
      && Array.isArray(token.privileges);
    if (!valid(caller) || !valid(target)) {
      return { ok: false, code: 'InvalidServiceToken', error: 'Two issued service logon tokens are required.' };
    }
    const required = ['SeAssignPrimaryTokenPrivilege', 'SeIncreaseQuotaPrivilege'];
    if (!required.every(name => caller.privileges.some(item => item.name === name))) {
      return { ok: false, code: 'PrivilegeNotHeld', error: 'The service token lacks a required process creation privilege.' };
    }
    for (const name of required) {
      const change = adjustTokenPrivilege(caller, name, true);
      if (!change.ok) return change;
    }
    return { ok: true, privilegesUsed: required.slice() };
  }

  const IMPERSONATION_LEVELS = Object.freeze({
    Anonymous: 0, Identification: 1, Impersonation: 2, Delegation: 3
  });
  /**
   * An authenticated local service client can present its already-issued
   * primary token. The server never accepts an arbitrary SID as identity.
   * The resulting impersonation token cannot be used as a primary token.
   */
  function createServiceImpersonationToken(server, client, level = 'Impersonation') {
    if (!Object.prototype.hasOwnProperty.call(IMPERSONATION_LEVELS, level)) {
      return { ok: false, code: 'InvalidImpersonationLevel' };
    }
    const valid = token => token && token.logonTypeName === 'Service'
      && token.authenticationId && Number.isSafeInteger(token.authenticationId.lowPart)
      && typeof token.principalSid === 'string' && Array.isArray(token.tokenSids)
      && Array.isArray(token.privileges);
    if (!valid(server) || !valid(client)) return { ok: false, code: 'InvalidServiceToken' };
    if (level === 'Anonymous') return { ok: false, code: 'AnonymousIdentityUnavailable' };
    if (level === 'Delegation') return { ok: false, code: 'DelegationNotSupported' };
    if (level === 'Impersonation' && server.principalSid !== client.principalSid) {
      const privilege = server.privileges.find(p => p.name === 'SeImpersonatePrivilege');
      if (!privilege || !privilege.enabled) return { ok: false, code: 'PrivilegeNotEnabled' };
    }
    return { ok: true, token: {
      tokenType: 'Impersonation', impersonationLevel: level,
      principalSid: client.principalSid,
      tokenSids: client.tokenSids.slice(),
      authenticationId: { ...client.authenticationId },
      privileges: client.privileges.map(p => ({ ...p }))
    } };
  }
  function authorizeImpersonatedLocalAccess(token, allowedSids) {
    if (!token || token.tokenType !== 'Impersonation') return { ok: false, code: 'InvalidImpersonationToken' };
    if ((IMPERSONATION_LEVELS[token.impersonationLevel] || 0) < IMPERSONATION_LEVELS.Impersonation) {
      return { ok: false, code: 'BadImpersonationLevel' };
    }
    const allowed = Array.isArray(allowedSids) ? allowedSids : [];
    const present = new Set(token.tokenSids.map(normalizePrivilegeSid));
    return allowed.some(sid => present.has(normalizePrivilegeSid(sid)))
      ? { ok: true } : { ok: false, code: 'AccessDenied' };
  }

  // Each request receives an opaque context handle. The token and active state
  // stay in a private WeakMap so callback code cannot replace the identity,
  // reactivate a revoked request, or mutate the token used by access checks.
  const serviceThreadContexts = new Map();
  const serviceThreadContextRecords = new WeakMap();
  function beginServiceThreadImpersonation(serviceName, token) {
    if (!serviceName || !token || token.tokenType !== 'Impersonation'
        || !Object.prototype.hasOwnProperty.call(IMPERSONATION_LEVELS, token.impersonationLevel)
        || typeof token.principalSid !== 'string' || !token.principalSid
        || !Array.isArray(token.tokenSids) || !Array.isArray(token.privileges)) {
      return { ok: false, code: 'InvalidImpersonationToken' };
    }
    let contexts = serviceThreadContexts.get(serviceName);
    if (!contexts) {
      contexts = new Set();
      serviceThreadContexts.set(serviceName, contexts);
    }
    const tokenSnapshot = Object.freeze({
      tokenType: 'Impersonation',
      impersonationLevel: token.impersonationLevel,
      principalSid: token.principalSid,
      tokenSids: Object.freeze(token.tokenSids.slice()),
      authenticationId: token.authenticationId ? Object.freeze({ ...token.authenticationId }) : undefined,
      privileges: Object.freeze(token.privileges.map(privilege => Object.freeze({ ...privilege })))
    });
    const context = Object.freeze({ serviceName });
    serviceThreadContextRecords.set(context, {
      serviceName, token: tokenSnapshot, active: true
    });
    contexts.add(context);
    return { ok: true, context };
  }
  function endServiceThreadImpersonation(context) {
    const record = context && serviceThreadContextRecords.get(context);
    if (!record || !record.active) {
      return { ok: false, code: 'InvalidImpersonationContext' };
    }
    const contexts = serviceThreadContexts.get(record.serviceName);
    if (!contexts || !contexts.has(context)) {
      record.active = false;
      return { ok: false, code: 'InvalidImpersonationContext' };
    }
    contexts.delete(context);
    if (contexts.size === 0) serviceThreadContexts.delete(record.serviceName);
    record.active = false;
    return { ok: true };
  }
  function currentServiceThreadToken(serviceName, context) {
    const record = context && serviceThreadContextRecords.get(context);
    const contexts = serviceThreadContexts.get(serviceName);
    return record && record.active && record.serviceName === serviceName
      && contexts && contexts.has(context) ? record.token : null;
  }
  function clearServiceThreadImpersonation(serviceName) {
    const contexts = serviceThreadContexts.get(serviceName);
    if (!contexts) return;
    for (const context of contexts) {
      const record = serviceThreadContextRecords.get(context);
      if (record) record.active = false;
    }
    serviceThreadContexts.delete(serviceName);
  }
  async function withServiceThreadImpersonation(serviceName, token, action) {
    const entered = beginServiceThreadImpersonation(serviceName, token);
    if (!entered.ok) return entered;
    try {
      return { ok: true, result: await action(entered.context) };
    } finally {
      endServiceThreadImpersonation(entered.context);
    }
  }

  // A Windows access token carries an AuthenticationId (LUID) that points
  // to the logon session created by LSA. It is local to this Runtime boot,
  // monotonically allocated within the boot, and never persisted as a credential.
  let logonIdHighPart = null;
  let nextLogonIdLowPart = 1;
  function createLogonSessionId() {
    if (logonIdHighPart === null || nextLogonIdLowPart > 0xffffffff) {
      const seed = new Uint32Array(1);
      if (window.crypto && window.crypto.getRandomValues) window.crypto.getRandomValues(seed);
      else seed[0] = Math.floor(Math.random() * 0x100000000);
      logonIdHighPart = seed[0] | 0;
      nextLogonIdLowPart = 1;
    }
    const id = { lowPart: nextLogonIdLowPart >>> 0, highPart: logonIdHighPart };
    nextLogonIdLowPart += 1;
    return id;
  }

  const CACHE_ITERATIONS = 120000;
  const CACHE_MAX = 50;
  const cacheState = () => WS.store.machineDomain('domainLogonCache');
  const bytesToBase64 = bytes => {
    let binary = '';
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary);
  };
  const base64ToBytes = value => Uint8Array.from(atob(value), ch => ch.charCodeAt(0));
  async function deriveCachedVerifier(password, salt, iterations) {
    if (!window.crypto || !window.crypto.subtle) throw new Error('Secure credential caching is unavailable in this browser.');
    const key = await window.crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
    return new Uint8Array(await window.crypto.subtle.deriveBits({
      name: 'PBKDF2', hash: 'SHA-256', salt, iterations
    }, key, 256));
  }
  function cachedLogonLimit() {
    // Computer-side Group Policy overrides the local security policy value.
    // The effective security-template setting is normalized to a number.
    const managed = WS.gpo && WS.gpo.effective
      ? WS.gpo.effective('computer', 'CachedLogonsCount') : undefined;
    const configured = Number(managed !== undefined ? managed : policy().cachedLogonsCount ?? 10);
    return Number.isFinite(configured) ? Math.max(0, Math.min(CACHE_MAX, Math.trunc(configured))) : 10;
  }
  function enforceCachedLogonLimit(limit = cachedLogonLimit()) {
    const records = cacheState();
    if (records.length > limit) {
      WS.store.setMachineDomain('domainLogonCache', records.slice(0, limit));
      WS.store.changed('security');
    }
    return cacheState();
  }
  async function cacheDomainLogon(identity, password) {
    const count = cachedLogonLimit();
    enforceCachedLogonLimit(count);
    if (!count || !identity || identity.accountAuthority !== 'domain' || !identity.domain || !identity.principalSid || !password) {
      return { ok: true, cached: false };
    }
    const salt = window.crypto.getRandomValues(new Uint8Array(16));
    const verifier = await deriveCachedVerifier(password, salt, CACHE_ITERATIONS);
    const domainDnsName = String(identity.domain).toLowerCase();
    const principalName = String(identity.principalName || '').toLowerCase();
    const loginNames = [...new Set([identity.loginName, identity.principalName].filter(Boolean).map(value => String(value).toLowerCase()))];
    const record = {
      domainDnsName, principalName, loginNames, principalSid: identity.principalSid,
      tokenSids: memberDomainTokenSids(Array.isArray(identity.tokenSids) ? identity.tokenSids : [identity.principalSid]).slice(0, 256),
      salt: bytesToBase64(salt), verifier: bytesToBase64(verifier),
      iterations: CACHE_ITERATIONS, cachedAt: Date.now(), lastUsed: Date.now()
    };
    const records = cacheState().filter(item => !(item.domainDnsName === domainDnsName
      && (item.principalName === principalName || Array.isArray(item.loginNames) && item.loginNames.some(name => loginNames.includes(name)))));
    records.unshift(record);
    WS.store.setMachineDomain('domainLogonCache', records.slice(0, count));
    WS.store.changed('security');
    return { ok: true, cached: true };
  }
  async function verifyCachedDomainLogon(username, password, domainDnsName) {
    if (!username || !password || !domainDnsName) return null;
    const domain = String(domainDnsName).toLowerCase();
    const name = String(username).toLowerCase();
    const aliases = new Set([name]);
    const at = name.lastIndexOf('@');
    if (at > 0 && name.slice(at + 1) === domain) aliases.add(name.slice(0, at));
    const records = enforceCachedLogonLimit(cachedLogonLimit());
    const index = records.findIndex(item => item.domainDnsName === domain
      && (item.principalName === name || item.principalName && aliases.has(item.principalName)
        || Array.isArray(item.loginNames) && item.loginNames.some(alias => aliases.has(alias))));
    const limit = cachedLogonLimit();
    // CachedLogonsCount applies to existing entries too. Reducing the policy
    // must not leave older cached identities usable beyond the configured limit.
    if (!limit || index < 0 || index >= limit) return null;
    const record = records[index];
    if (record.iterations !== CACHE_ITERATIONS) return null;
    try {
      const actual = await deriveCachedVerifier(password, base64ToBytes(record.salt), record.iterations);
      const expected = base64ToBytes(record.verifier);
      if (actual.length !== expected.length) return null;
      let difference = 0;
      for (let i = 0; i < actual.length; i++) difference |= actual[i] ^ expected[i];
      if (difference !== 0) return null;
      record.lastUsed = Date.now();
      WS.store.changed('security');
      return {
        principalSid: record.principalSid, principalName: record.principalName,
        domain: record.domainDnsName, tokenSids: memberDomainTokenSids(record.tokenSids),
        authenticationType: 'cached-interactive', accountAuthority: 'domain',
        logonType: LOGON_TYPES.CachedInteractive, logonTypeName: 'CachedInteractive',
        isCachedLogon: true
      };
    } catch { return null; }
  }

  /**
   * UAC elevation for one process/action. An administrator in Admin
   * Approval Mode consents and gets an identity carrying the linked
   * (full) token; the desktop session itself stays filtered. A
   * standard user must supply an administrator's credentials, verified
   * through the real logon engine, and the elevated identity is that
   * administrator. Returns null when elevation is refused/cancelled.
   */
  /** The consent / credential prompt as Windows draws it on the secure
   *  desktop: acrylic-dimmed screen, shield-badged app, publisher and
   *  origin lines, Yes/No bar. credentials=true adds the admin user name
   *  and password fields; verify(user, pass) -> error string or null. */
  function uacPrompt(appName, credentials, verify) {
    const h = WS.util.h, I = WS.icons || {};
    const appIcons = { 'File Explorer': I.explorer, 'Windows PowerShell': I.powershell,
      'PowerShell': I.powershell, 'Registry Editor': I.gear };
    const shield = '<svg viewBox="0 0 24 24"><path d="M12 1.8l8.2 2.9v6.1c0 5.2-3.5 9.4-8.2 11.4C7.3 20.2 3.8 16 3.8 10.8V4.7z" fill="#1f6fc4" stroke="#0d3f86" stroke-width="1"/><path d="M12 1.8l8.2 2.9v6.1c0 5.2-3.5 9.4-8.2 11.4z" fill="#f9c74f" opacity=".92"/><path d="M8.2 12.2l2.6 2.6 4.8-5.4" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
    const frame = WS.ui.modal({ title: 'User Account Control', width: 452,
      className: 'uac-dlg', closeValue: false });
    const userIn = h('input.inp', { placeholder: 'User name', spellcheck: false, autocomplete: 'off' });
    // A real password box, as the secure desktop draws it (h() would
    // turn it into masked text; build the element directly).
    const passIn = document.createElement('input');
    passIn.className = 'inp'; passIn.type = 'password';
    passIn.placeholder = WS.i18n ? WS.i18n.t('Password') : 'Password';
    passIn.autocomplete = 'off'; passIn.spellcheck = false;
    const error = h('div.uac-error');
    frame.body.appendChild(h('div',
      h('div.uac-q', 'Do you want to allow this app to make changes to your device?'),
      h('div.uac-app',
        h('span.ic', { html: appIcons[appName] || I.gear || '' },
          h('span.shield', { html: shield })),
        h('div.uac-name', appName || 'Windows')),
      h('div.uac-meta',
        h('div', h('b', 'Verified publisher: '), 'Microsoft Windows'),
        h('div', h('b', 'File origin: '), 'Hard drive on this computer')),
      credentials ? h('div',
        h('div.uac-cred-note', 'To continue, enter an admin user name and password.'),
        h('div.uac-field', userIn),
        h('div.uac-field', passIn),
        error) : null));
    const yes = h('button.btn.primary', 'Yes');
    const no = h('button.btn', 'No');
    frame.footer.append(yes, no);
    const syncYes = () => { yes.disabled = credentials && !(userIn.value.trim() && passIn.value); };
    if (credentials) {
      userIn.addEventListener('input', syncYes);
      passIn.addEventListener('input', syncYes);
      syncYes();
    }
    let busy = false;
    const submit = async () => {
      if (busy || yes.disabled) return;
      if (!credentials) { frame.close(true); return; }
      busy = true; yes.disabled = true; error.textContent = '';
      const problem = await verify(userIn.value.trim(), passIn.value);
      busy = false;
      if (!problem) { frame.close(true); return; }
      error.textContent = problem;
      passIn.value = '';
      syncYes();
      passIn.focus();
    };
    yes.addEventListener('click', submit);
    no.addEventListener('click', () => frame.close(false));
    frame.onEscape = () => frame.close(false);
    frame.onEnter = submit;
    setTimeout(() => (credentials ? userIn : yes).focus(), 30);
    return frame.promise;
  }

  async function requestElevation(appName) {
    const session = WS.session;
    if (!session || !session.principalSid) return null;
    const current = session.uac && session.uac.currentToken;
    if (current && current.isElevated) return session;
    const policy = uacPolicy();
    const linked = session.uac && session.uac.linkedToken;
    if (linked) {
      // ConsentPromptBehaviorAdmin: 0 elevate silently, 1/3 credentials,
      // 2/4/5 consent (5 = non-Windows binaries; our apps prompt).
      const behavior = policy.ConsentPromptBehaviorAdmin;
      if (behavior === 1 || behavior === 3) {
        let verified = false;
        const ok = await uacPrompt(appName, true, async (username, password) => {
          try {
            const r = await WS.runtime.requestEngine({ engine: 'auth', operation: 'interactive.logon',
              arguments: { username: '.\\' + username.split('\\').pop(), password } });
            verified = !!(r && r.ok && r.result.principal.sid === session.principalSid);
          } catch (e) { verified = false; }
          return verified ? null : 'The user name or password is incorrect.';
        });
        elevationAudit.push({ type: 'elevation', user: session.user, behavior, result: ok && verified ? 'approved-credentials' : 'cancelled' });
        if (!ok || !verified) return null;
      } else if (behavior !== 0) {
        if (!await uacPrompt(appName, false)) {
          elevationAudit.push({ type: 'elevation', user: session.user, behavior, result: 'cancelled' });
          return null;
        }
        elevationAudit.push({ type: 'elevation', user: session.user, behavior, result: 'approved-consent' });
      } else {
        elevationAudit.push({ type: 'elevation', user: session.user, behavior, result: 'silent' });
      }
      return { ...session, uac: { ...session.uac, currentToken: linked, elevationType: 'Full' } };
    }
    // ConsentPromptBehaviorUser: 0 automatically deny, 1/3 credentials.
    if (policy.ConsentPromptBehaviorUser === 0) {
      elevationAudit.push({ type: 'elevation', user: session.user, behavior: 0, result: 'auto-denied' });
      await WS.ui.msgbox({ title: 'User Account Control', icon: 'error',
        message: 'The requested operation requires elevation.' });
      return null;
    }
    let response = null;
    const ok = await uacPrompt(appName, true, async (username, password) => {
      try {
        response = await WS.runtime.requestEngine({
          engine: 'auth', operation: 'interactive.logon',
          arguments: { username: '.\\' + username.split('\\').pop(), password }
        });
      } catch (e) { response = { ok: false }; }
      return response.ok ? null : 'The user name or password is incorrect.';
    });
    elevationAudit.push({ type: 'elevation', user: session.user, behavior: policy.ConsentPromptBehaviorUser,
      result: ok && response && response.ok ? 'approved-credentials' : 'cancelled' });
    if (!ok || !response || !response.ok) return null;
    const { principal } = response.result;
    const identity = {
      loggedIn: true, principalSid: principal.sid,
      principalName: principal.username || principal.name,
      tokenSids: principal.tokenSids, accountAuthority: 'local',
      user: principal.username || principal.name, domain: null
    };
    identity.uac = createUacTokenPair(identity);
    if (!identity.uac.isAdministrator) {
      await WS.ui.msgbox({ title: 'User Account Control', icon: 'error',
        message: 'The requested operation requires elevation.' });
      return null;
    }
    if (identity.uac.linkedToken)
      identity.uac = { ...identity.uac, currentToken: identity.uac.linkedToken, elevationType: 'Full' };
    return identity;
  }

  /** Lab 13: record a real token query (whoami / WindowsIdentity /
   *  Token Inspector) with the caller's captured token facts, and
   *  publish the checker snapshot. Group membership is read from SAM
   *  at publish time; token SIDs in audit entries are the captured
   *  logon token, so old-token vs new-logon differences are visible. */
  function tokenFacts(identity) {
    const cur = identity && identity.uac && identity.uac.currentToken;
    return {
      principalName: (identity && (identity.principalName || identity.user)) || null,
      principalSid: (identity && identity.principalSid) || null,
      tokenSids: cur ? cur.tokenSids.slice() : ((identity && identity.tokenSids) || []).slice(),
      denyOnlySids: cur ? (cur.denyOnlySids || []).slice() : [],
      integrityLevel: cur ? cur.integrityLevel : null,
      integritySid: cur ? 'S-1-16-' + ({ Low: 4096, Medium: 8192, High: 12288, System: 16384 }[cur.integrityLevel] || 8192) : null,
      mandatoryPolicy: cur && cur.mandatoryPolicy != null ? cur.mandatoryPolicy : null,
      isElevated: !!(cur && cur.isElevated),
      elevationType: cur ? cur.elevationType : null,
      tokenId: cur ? cur.tokenId || null : null,
      tokenIdLuid: cur ? cur.tokenIdLuid || null : null,
      modifiedId: cur ? cur.modifiedId || null : null,
      tokenType: cur ? (cur.tokenType === 'Impersonation' ? 'Impersonation' : 'Primary') : null,
      impersonationLevel: cur ? cur.impersonationLevel || null : null,
      groupCount: cur ? cur.tokenSids.length : 0,
      privilegeCount: cur ? (cur.privileges || []).length : 0,
      sessionId: cur && cur.sessionId != null ? cur.sessionId : 1,
      ownerSid: cur ? cur.ownerSid || null : null,
      primaryGroupSid: cur ? cur.primaryGroupSid || null : null,
      defaultDacl: cur ? (cur.defaultDacl || []) : [],
      logonSid: cur ? cur.logonSid || null : null,
      authenticationId: (identity && identity.authenticationId) || (cur && cur.authenticationId) || null,
      privileges: cur ? (cur.privileges || []).map(x => ({ name: x.name, enabled: !!x.enabled,
        luid: x.luid ? x.luid.lowPart : (PRIVILEGE_LUIDS[x.name] || 0),
        attributes: privilegeAttributes(x) })) : []
    };
  }
  function publishTokenLab() {
    try {
      if (!WS.context || WS.context.labId !== 'windows-token') return;
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine(); if (!m) return;
      const groups = WS.sam && WS.sam.groups ? WS.sam.groups().map(g => ({
        name: g.name, sid: g.sid,
        members: (g.members || []).map(x => typeof x === 'string' ? x : x.name || x.sid)
      })) : [];
      const users = WS.sam && WS.sam.users ? WS.sam.users().map(u => ({ name: u.name, sid: u.sid })) : [];
      let report = null, clientReport = null;
      try { report = WS.fs.getSecurity('C:\\WinLab-Token\\report.txt'); } catch (e) { report = { error: String(e && e.message || e) }; }
      try { clientReport = WS.fs.getSecurity('C:\\WinLab-Token\\client-report.txt'); } catch (e) { clientReport = { error: String(e && e.message || e) }; }
      let demoFile = null;
      try { demoFile = WS.fs.readFile('C:\\Users\\alice\\AppData\\Local\\Temp\\WinLab-token-demo.txt'); } catch (e) {}
      m.setVolatile('lab.token', {
        audit: tokenAudit.slice(-200), groups, users, report, clientReport,
        impersonation: impersonationDemo, demoFilePresent: demoFile != null
      });
    } catch (e) { /* checker snapshot best-effort */ }
  }
  function recordTokenQuery(action, detail, identity, ok = true) {
    tokenAudit.push({ action, detail: detail || null, ok: !!ok,
      at: new Date().toISOString(), ...tokenFacts(identity || WS.session) });
    if (tokenAudit.length > 400) tokenAudit.splice(0, tokenAudit.length - 400);
    publishTokenLab();
  }
  /** Controlled impersonation demo (Lab 13 Task 7): process primary
   *  token stays alice; thread A impersonates the pre-authorized bob
   *  client at Impersonation level and reads the bob-only report via
   *  the real DACL check; Identification level is refused; thread B
   *  (alice) is refused; after revert thread A is alice again. */
  async function runImpersonationDemo() {
    const alice = WS.sam.users().find(u => u.name.toLowerCase() === 'alice');
    const bob = WS.sam.users().find(u => u.name.toLowerCase() === 'bob');
    if (!alice || !bob) return { ok: false, error: 'alice/bob not found' };
    const mkIdentity = u => {
      const id = { loggedIn: true, user: u.name, principalName: u.name, principalSid: u.sid,
        accountAuthority: 'local',
        tokenSids: ['S-1-1-0', 'S-1-5-32-545', u.sid, 'S-1-5-4', 'S-1-2-1', 'S-1-5-11', 'S-1-5-113', 'S-1-2-0'] };
      id.uac = createUacTokenPair(id);
      return id;
    };
    const aliceId = mkIdentity(alice), bobId = mkIdentity(bob);
    const path = 'C:\\WinLab-Token\\client-report.txt';
    const tryRead = async id => {
      try { return { ok: true, content: await WS.fs.withIdentity(id, () => WS.fs.readFile(path)) }; }
      catch (e) { return { ok: false, error: String(e && e.message || e) }; }
    };
    const identification = authorizeImpersonatedLocalAccess(
      { tokenType: 'Impersonation', impersonationLevel: 'Identification', tokenSids: bobId.uac.currentToken.tokenSids },
      [bob.sid]);
    const threadA = await tryRead(bobId);       // impersonating bob
    const threadB = await tryRead(aliceId);     // primary token alice
    const afterRevert = await tryRead(aliceId); // reverted
    impersonationDemo = {
      processUser: 'alice', threadAUser: 'bob', threadBUser: 'alice',
      impersonationLevel: 'Impersonation',
      identificationRefused: !identification.ok && identification.code === 'BadImpersonationLevel',
      threadARead: threadA.ok, threadBRead: threadB.ok, afterRevertRead: afterRevert.ok,
      aliceSid: alice.sid, bobSid: bob.sid, at: new Date().toISOString()
    };
    recordTokenQuery('impersonation-demo', path, aliceId, threadA.ok && !threadB.ok);
    return { ok: true, ...impersonationDemo };
  }
  /** Privilege adjust demo on the caller's own token (Lab 13 Task 5):
   *  enable/disable a present privilege; absent privilege fails with
   *  PrivilegeNotHeld (AdjustTokenPrivileges cannot add privileges). */
  function adjustOwnPrivilege(identity, name, enable) {
    const cur = identity && identity.uac && identity.uac.currentToken;
    const r = adjustTokenPrivilege(cur, name, enable);
    recordTokenQuery('adjust-privilege', name + '=' + (enable ? 'enable' : 'disable') + ':' + (r.ok ? 'ok' : r.code), identity, r.ok);
    return r;
  }

  /* ---------------- Lab 14 (windows-privileges) ---------------- */
  const privilegeAudit = [];
  let privilegeDemos = {};
  function publishPrivilegeLab() {
    try {
      if (!WS.context || WS.context.labId !== 'windows-privileges') return;
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine(); if (!m) return;
      const groups = WS.sam && WS.sam.groups ? WS.sam.groups().map(g => ({
        name: g.name, sid: g.sid,
        members: (g.members || []).map(x => typeof x === 'string' ? x : x.name || x.sid),
        memberSids: g.memberSids || []
      })) : [];
      const users = WS.sam && WS.sam.users ? WS.sam.users().map(u => ({ name: u.name, sid: u.sid })) : [];
      const secOf = path => {
        try { return WS.fs.getSecurity(path); } catch (e) { return { error: String(e && e.message || e) }; }
      };
      let rightsInf = null;
      try { rightsInf = WS.fs.readFile('C:\\WinLab-Privileges\\rights.inf'); } catch (e) {}
      m.setVolatile('lab.privileges', {
        audit: privilegeAudit.slice(-300), groups, users,
        userRights: effectiveUserRights(),
        readme: secOf('C:\\WinLab-Privileges\\readme.txt'),
        traverse: secOf('C:\\WinLab-Privileges\\Traverse'),
        note: secOf('C:\\WinLab-Privileges\\Traverse\\Known\\note.txt'),
        backupDemo: secOf('C:\\WinLab-Privileges\\BackupDemo.txt'),
        rightsInfPresent: rightsInf != null,
        rightsInfHasTimeZone: !!rightsInf && /^SeTimeZonePrivilege\s*=/m.test(rightsInf),
        demos: privilegeDemos
      });
    } catch (e) { /* checker snapshot best-effort */ }
  }
  function recordPrivilegeQuery(action, detail, identity, ok = true, extra = {}) {
    privilegeAudit.push({ action, detail: detail || null, ok: !!ok,
      at: new Date().toISOString(), ...tokenFacts(identity || WS.session), ...extra });
    if (privilegeAudit.length > 500) privilegeAudit.splice(0, privilegeAudit.length - 500);
    publishPrivilegeLab();
  }
  /** Build a logon identity from current SAM membership (the same group
   *  resolution a fresh logon performs), for the inspector's isolated
   *  test tokens. Never invents membership: groups come from SAM. */
  function samLogonIdentity(username) {
    const user = WS.sam && WS.sam.users().find(u => u.name.toLowerCase() === username);
    if (!user) return null;
    const groupSids = WS.sam.groups()
      .filter(g => (g.memberSids || []).some(sid => sid.toLowerCase() === user.sid.toLowerCase()))
      .map(g => g.sid);
    const id = { loggedIn: true, user: user.name, principalName: user.name,
      principalSid: user.sid, accountAuthority: 'local',
      tokenSids: ['S-1-1-0', ...groupSids, user.sid, 'S-1-5-4', 'S-1-2-1', 'S-1-5-11', 'S-1-5-113', 'S-1-2-0'] };
    id.uac = createUacTokenPair(id);
    return id;
  }
  const privState = (identity, name) => {
    const p = identity.uac.currentToken.privileges.find(x => x.name === name);
    return p ? (p.enabled ? 'Enabled' : 'Disabled') : 'Absent';
  };
  /** Task 5 demo on a copy of the caller's token: enable/disable a held
   *  privilege, request an absent one (1300), a mixed request (partial
   *  success), a handle without TOKEN_ADJUST_PRIVILEGES, and removal on
   *  the copy (irreversible). The real token is untouched. */
  function runAdjustDemo(identity) {
    const cur = identity && identity.uac && identity.uac.currentToken;
    if (!cur) return { ok: false, error: 'no token' };
    const copy = { privileges: cur.privileges.map(p => ({ ...p, luid: { ...p.luid } })) };
    const held = copy.privileges.find(p => p.name === 'SeTimeZonePrivilege')
      || copy.privileges.find(p => p.name === 'SeChangeNotifyPrivilege');
    const absentName = copy.privileges.some(p => p.name === 'SeDebugPrivilege')
      ? 'SeTcbPrivilege' : 'SeDebugPrivilege';
    const lines = [];
    let r = adjustTokenPrivileges(copy, [{ name: held.name, attributes: SE_PRIVILEGE_ENABLED }]);
    lines.push(held.name + ' enable: ok, lastError=' + r.lastError + ', now Enabled');
    r = adjustTokenPrivileges(copy, [{ name: held.name, attributes: 0 }]);
    lines.push(held.name + ' disable: ok, lastError=' + r.lastError + ', now Disabled');
    r = adjustTokenPrivileges(copy, [{ name: absentName, attributes: SE_PRIVILEGE_ENABLED }]);
    lines.push(absentName + ' enable: returned ok but lastError=' + r.lastError
      + ' ERROR_NOT_ALL_ASSIGNED (not held; cannot be added)');
    r = adjustTokenPrivileges(copy, [
      { name: held.name, attributes: SE_PRIVILEGE_ENABLED },
      { name: absentName, attributes: SE_PRIVILEGE_ENABLED }]);
    lines.push('mixed request: lastError=' + r.lastError + ', ' + held.name
      + ' adjusted (partial success), ' + absentName + ' still absent');
    r = adjustTokenPrivileges(copy, [{ name: held.name, attributes: 0 }],
      { handleAccess: ['TOKEN_QUERY'] });
    lines.push('handle without TOKEN_ADJUST_PRIVILEGES: ' + r.code + ' (' + r.errorCode + ')');
    r = adjustTokenPrivileges(copy, [{ name: held.name, attributes: SE_PRIVILEGE_REMOVED }]);
    const afterRemove = adjustTokenPrivileges(copy, [{ name: held.name, attributes: SE_PRIVILEGE_ENABLED }]);
    lines.push(held.name + ' removed from copy; re-enable lastError=' + afterRemove.lastError
      + ' (removal is irreversible)');
    privilegeDemos = { ...privilegeDemos, adjust: {
      held: held.name, absent: absentName, mixedPartial: true,
      handleDenied: true, removedIrreversible: afterRemove.lastError === 1300,
      at: new Date().toISOString() } };
    recordPrivilegeQuery('adjust-demo', held.name + '/' + absentName, identity, true);
    return { ok: true, lines };
  }
  /** Task 6 demo: alice's isolated test token reads the known path with
   *  SeChangeNotifyPrivilege enabled (traverse bypass), then disabled
   *  (traverse check applies), then re-enabled. Listing Traverse is
   *  denied either way: the privilege grants no list/read right. */
  async function runTraverseDemo() {
    const alice = samLogonIdentity('alice');
    if (!alice) return { ok: false, error: 'alice not found' };
    const note = 'C:\\WinLab-Privileges\\Traverse\\Known\\note.txt';
    const dir = 'C:\\WinLab-Privileges\\Traverse';
    const tryOp = async fn => {
      try { await WS.fs.withIdentity(alice, fn); return true; }
      catch (e) { return false; }
    };
    const listEnabled = await tryOp(() => WS.fs.list(dir));
    const readEnabled = await tryOp(() => WS.fs.readFile(note));
    adjustTokenPrivilege(alice.uac.currentToken, 'SeChangeNotifyPrivilege', false);
    const readDisabled = await tryOp(() => WS.fs.readFile(note));
    adjustTokenPrivilege(alice.uac.currentToken, 'SeChangeNotifyPrivilege', true);
    const readRestored = await tryOp(() => WS.fs.readFile(note));
    privilegeDemos = { ...privilegeDemos, traverse: {
      listEnabled, readEnabled, readDisabled, readRestored,
      at: new Date().toISOString() } };
    recordPrivilegeQuery('traverse-demo', note, alice,
      readEnabled && !readDisabled && readRestored && !listEnabled);
    return { ok: true, listEnabled, readEnabled, readDisabled, readRestored };
  }
  /** Task 7 demo: bob's isolated test token (real SAM membership; the
   *  learner adds bob to Backup Operators first). Ordinary read is
   *  denied by the DACL whether SeBackupPrivilege is enabled or not;
   *  backup-intent open (FILE_FLAG_BACKUP_SEMANTICS) succeeds only with
   *  the privilege enabled. Restore-intent write mirrors it. */
  async function runBackupDemo() {
    const bob = samLogonIdentity('bob');
    if (!bob) return { ok: false, error: 'bob not found' };
    const path = 'C:\\WinLab-Privileges\\BackupDemo.txt';
    const restorePath = 'C:\\WinLab-Privileges\\RestoreDemo.txt';
    const held = privState(bob, 'SeBackupPrivilege') !== 'Absent';
    const tryOp = async fn => {
      try { await WS.fs.withIdentity(bob, fn); return true; }
      catch (e) { return false; }
    };
    const result = { held, at: new Date().toISOString() };
    result.normalDisabled = await tryOp(() => WS.fs.readFile(path));
    result.backupDisabled = await tryOp(() => WS.fs.readFile(path, undefined, { backupSemantics: true }));
    if (held) {
      adjustTokenPrivilege(bob.uac.currentToken, 'SeBackupPrivilege', true);
      adjustTokenPrivilege(bob.uac.currentToken, 'SeRestorePrivilege', true);
    }
    result.normalEnabled = await tryOp(() => WS.fs.readFile(path));
    result.backupEnabled = await tryOp(() => WS.fs.readFile(path, undefined, { backupSemantics: true }));
    result.restoreNormal = await tryOp(() =>
      WS.fs.writeFile(restorePath, 'restore demo\r\n', undefined, {}));
    result.restoreIntent = await tryOp(() =>
      WS.fs.writeFile(restorePath, 'restore demo\r\n', undefined, { backupSemantics: true }));
    privilegeDemos = { ...privilegeDemos, backup: result };
    recordPrivilegeQuery('backup-demo', path, bob,
      held && !result.normalEnabled && result.backupEnabled && !result.backupDisabled);
    return { ok: true, ...result };
  }
  /** Task 8: two preset service contexts' privilege sets, resolved from
   *  the same assignment policy (Local Service / Network Service). */
  function servicePrivilegeContexts() {
    const mk = (name, sid) => ({
      name, sid,
      privileges: resolveTokenPrivileges([sid, 'S-1-5-6', 'S-1-1-0', 'S-1-5-11'])
        .map(p => ({ name: p.name, enabled: p.enabled }))
    });
    const contexts = [mk('NT AUTHORITY\\LOCAL SERVICE', 'S-1-5-19'),
      mk('NT AUTHORITY\\NETWORK SERVICE', 'S-1-5-20')];
    privilegeDemos = { ...privilegeDemos, services: {
      contexts: contexts.map(c => ({ name: c.name,
        privileges: c.privileges.map(p => p.name) })),
      at: new Date().toISOString() } };
    recordPrivilegeQuery('service-contexts', contexts.map(c => c.name).join(','), WS.session, true);
    return contexts;
  }


  /* ---------------- Lab 21 (windows-lsa) ----------------
   * LSA is the logical local-security authority; lsass.exe is the
   * user-mode process hosting it. This model keeps configured
   * packages, simulated runtime registrations, logon sessions/tokens
   * and Security events distinct. Credentials are passed only to the
   * auth engine and never recorded. */
  const lsaAudit = [];
  const isLsaLab = () => !!(WS.context && WS.context.labId === 'windows-lsa');
  const LSA_RUNTIME_PACKAGES = Object.freeze([
    { name: 'MSV1_0', kind: 'Authentication Package / SSP', source: 'simulated runtime registration' },
    { name: 'Kerberos', kind: 'Authentication Package / SSP', source: 'simulated runtime registration' },
    { name: 'Negotiate', kind: 'SSP (negotiates Kerberos or NTLM)', source: 'simulated runtime registration' },
    { name: 'Schannel', kind: 'SSP (TLS)', source: 'simulated runtime registration' },
    { name: 'WDigest', kind: 'Authentication Package / SSP', source: 'simulated runtime registration' },
    { name: 'TSPkg', kind: 'Authentication Package / SSP', source: 'simulated runtime registration' }
  ]);
  function lsaRegistryConfig() {
    const key = 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa';
    const get = name => {
      try { const v = WS.registry && WS.registry.getValue(key, name); return v ? v.data : null; }
      catch (e) { return null; }
    };
    return {
      authenticationPackages: get('Authentication Packages'),
      securityPackages: get('Security Packages'),
      notificationPackages: get('Notification Packages'),
      runAsPpl: get('RunAsPPL')
    };
  }
  function lsaState() {
    if (isLsaLab() && WS.evt && WS.evt.auditSubcategoryMode
      && WS.evt.auditSubcategoryMode('Logon') === 0
      && !lsaAudit.some(a => a.action === 'audit-policy-seeded')) {
      WS.evt.setAuditSubcategory('Logon', 3);
      lsaAudit.push({ action: 'audit-policy-seeded', detail: 'Logon', ok: true,
        at: new Date().toISOString() });
    }
    const procs = WS.proc && WS.proc.list ? WS.proc.list() : [];
    const lsass = procs.find(x => x.key === 'lsass' || /^lsass\.exe$/i.test(x.image || '')) || null;
    const events = WS.evt && WS.evt.list ? WS.evt.list('Security')
      .filter(e => e.id === 4624 || e.id === 4625)
      .map(e => ({ record: e.record, id: e.id, time: e.time, level: e.level, data: e.data || {} })) : [];
    let rightsInf = null;
    try { rightsInf = WS.fs.readFile('C:\\WinLab-LSA\\rights.inf'); } catch (e) {}
    const seclogon = WS.svc && WS.svc.list ? WS.svc.list().find(x => /^seclogon$/i.test(x.name)) : null;
    return {
      audit: lsaAudit.slice(-400),
      lsass: lsass ? { pid: lsass.pid, image: lsass.image, user: lsass.user,
        sessionId: lsass.session, path: lsass.path || null, protected: !!lsass.protected } : null,
      desktop: tokenFacts(WS.session),
      users: WS.sam && WS.sam.users ? WS.sam.users().map(u => ({
        name: u.name, sid: u.sid, enabled: !!u.enabled })) : [],
      userRights: effectiveUserRights(),
      registryConfig: lsaRegistryConfig(),
      runtimePackages: LSA_RUNTIME_PACKAGES.map(x => ({ ...x })),
      events,
      rightsInfPresent: rightsInf != null,
      rightsInf: rightsInf || null,
      seclogon: seclogon ? { name: seclogon.name, status: seclogon.status,
        startType: seclogon.startType } : null,
      protection: {
        runAsPplConfigured: lsaRegistryConfig().runAsPpl,
        lsaProtectionRunning: 'NotImplemented',
        credentialGuardConfigured: [0],
        credentialGuardRunning: [0],
        virtualizationBasedSecurityStatus: 0,
        note: 'WinLab does not implement PPL/Credential Guard enforcement; configured values are not proof of running protection.'
      }
    };
  }
  function publishLsaLab() {
    try {
      if (!isLsaLab()) return;
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine(); if (!m) return;
      m.setVolatile('lab.lsa', lsaState());
    } catch (e) { /* checker snapshot best-effort */ }
  }
  if (WS.store && WS.store.on) WS.store.on('change:fs', publishLsaLab);
  function recordLsa(action, detail, ok, identity, extra = {}) {
    if (!isLsaLab()) return;
    lsaAudit.push({ action, detail: detail || null, ok: !!ok,
      at: new Date().toISOString(), ...tokenFacts(identity || WS.session), ...extra });
    if (lsaAudit.length > 600) lsaAudit.splice(0, lsaAudit.length - 600);
    publishLsaLab();
  }
  const lsaLogonIdText = id => id && Number.isSafeInteger(id.lowPart)
    ? '0x' + ((BigInt(id.highPart >>> 0) << 32n) | BigInt(id.lowPart >>> 0)).toString(16) : '0x0';
  function recordLsaLogonEvent(opts) {
    const success = !!opts.success;
    const caller = tokenFacts(opts.caller || WS.session);
    const data = {
      SubjectUserSid: caller.principalSid || 'S-1-5-18',
      SubjectUserName: caller.principalName || 'SYSTEM',
      SubjectDomainName: WS.sys.name,
      SubjectLogonId: lsaLogonIdText(caller.authenticationId),
      TargetUserSid: success ? (opts.targetSid || 'S-1-0-0') : 'S-1-0-0',
      TargetUserName: opts.targetName || '-',
      TargetDomainName: WS.sys.name,
      TargetLogonId: success ? lsaLogonIdText(opts.authenticationId) : '0x0',
      LogonType: '2',
      LogonProcessName: opts.logonProcess || 'User32',
      AuthenticationPackageName: opts.packageName || 'Negotiate',
      WorkstationName: WS.sys.name,
      LmPackageName: '-',
      KeyLength: '0',
      Status: opts.status || (success ? '0x0' : '0xC000006D'),
      SubStatus: opts.subStatus || '0x0'
    };
    const fields = [
      ['Subject', [['Security ID', data.SubjectUserSid], ['Account Name', data.SubjectUserName],
        ['Account Domain', data.SubjectDomainName], ['Logon ID', data.SubjectLogonId]]],
      ['Logon Information', [['Logon Type', '2 (Interactive)']]],
      [success ? 'New Logon' : 'Account For Which Logon Failed', [
        ['Security ID', data.TargetUserSid], ['Account Name', data.TargetUserName],
        ['Account Domain', data.TargetDomainName], ['Logon ID', data.TargetLogonId]]],
      ['Detailed Authentication Information', [
        ['Logon Process', data.LogonProcessName],
        ['Authentication Package', data.AuthenticationPackageName],
        ['Package Name (NTLM only)', data.LmPackageName], ['Key Length', data.KeyLength]]]
    ];
    if (!success) fields.push(['Failure Information', [
      ['Failure Reason', opts.failureReason || 'Unknown user name or bad password.'],
      ['Status', data.Status], ['Sub Status', data.SubStatus]]]);
    const ev = WS.evt && WS.evt.audit ? WS.evt.audit(success ? 4624 : 4625, 'Logon',
      success ? 'An account was successfully logged on.' : 'An account failed to log on.',
      fields, success ? 'success' : 'failure', data) : null;
    recordLsa(success ? 'event-4624' : 'event-4625', opts.targetName, !!ev,
      opts.caller, { eventRecord: ev ? ev.record : null, eventData: data,
        targetName: opts.targetName, targetSid: success ? opts.targetSid : null,
        authenticationId: success ? opts.authenticationId : null });
    return ev;
  }
  async function lsaLogon(opts = {}) {
    const username = String(opts.username || '').trim();
    const caller = opts.caller || WS.session;
    if (Array.isArray(opts.localGroups) && opts.localGroups.length && !opts.trusted) {
      recordLsa('lsa-logon', username, false, caller,
        { code: 'UntrustedLocalGroups', targetName: username, tokenIssued: false });
      return { ok: false, code: 'UntrustedLocalGroups',
        error: 'An untrusted LSA connection cannot supply LocalGroups.' };
    }
    let response;
    try {
      response = await WS.runtime.requestEngine({ engine: 'auth',
        operation: 'interactive.logon',
        arguments: { username: '.\\' + username, password: opts.password || '' } });
    } catch (e) { response = { ok: false, error: { code: e.code, message: e.message } }; }
    if (!response.ok) {
      const code = response.error && response.error.code || 'INVALID_CREDENTIALS';
      const subStatus = code === 'ACCOUNT_DISABLED' ? '0xC0000072'
        : code === 'ACCOUNT_LOCKED' ? '0xC0000234' : '0xC000006A';
      recordLsaLogonEvent({ success: false, targetName: username, caller,
        packageName: opts.packageName || 'MSV1_0', logonProcess: opts.logonProcess || 'WinLab LSA Inspector',
        status: '0xC000006D', subStatus,
        failureReason: code === 'ACCOUNT_DISABLED' ? 'Account disabled.' : 'Unknown user name or bad password.' });
      recordLsa('lsa-logon', username, false, caller,
        { code, targetName: username, tokenIssued: false });
      return { ok: false, code, error: response.error && response.error.message || 'Logon failed.' };
    }
    const principal = response.result.principal;
    const identity = { loggedIn: true, principalSid: principal.sid,
      principalName: principal.username || principal.name,
      tokenSids: principal.tokenSids, accountAuthority: 'local',
      user: principal.username || principal.name, domain: null };
    const authz = WS.sec.authorizeLogonType(identity, 'Interactive');
    if (!authz.ok) {
      recordLsaLogonEvent({ success: false, targetName: identity.principalName, caller,
        packageName: opts.packageName || 'MSV1_0', logonProcess: opts.logonProcess || 'WinLab LSA Inspector',
        status: '0xC000015B', subStatus: '0x0',
        failureReason: 'The requested logon type is not granted.' });
      recordLsa('lsa-logon', username, false, caller,
        { code: authz.code, targetName: identity.principalName,
          targetSid: identity.principalSid, tokenIssued: false });
      return { ok: false, code: authz.code, error: 'The requested logon type is not granted.' };
    }
    identity.authenticationId = createLogonSessionId();
    identity.uac = createUacTokenPair(identity);
    recordLsaLogonEvent({ success: true, targetName: identity.principalName,
      targetSid: identity.principalSid, authenticationId: identity.authenticationId,
      caller, packageName: opts.packageName || 'MSV1_0',
      logonProcess: opts.logonProcess || 'WinLab LSA Inspector' });
    recordLsa('lsa-logon', username, true, identity,
      { targetName: identity.principalName, targetSid: identity.principalSid,
        tokenIssued: true, callerName: tokenFacts(caller).principalName,
        callerAuthenticationId: tokenFacts(caller).authenticationId });
    return { ok: true, identity, facts: tokenFacts(identity) };
  }
  function lsaLaunch(identity, program) {
    const appId = /powershell/i.test(program || '') ? 'powershell'
      : /cmd/i.test(program || '') ? 'cmd' : null;
    if (!identity || !appId || !(WS.apps && WS.apps.get(appId))) {
      recordLsa('process-launch', program || null, false, identity || WS.session,
        { code: 'ProgramNotFound', authenticationSucceeded: !!identity });
      return { ok: false, code: 'ProgramNotFound',
        error: 'The system cannot find the file specified.' };
    }
    WS.apps.launch(appId, { identity, profile: appId === 'powershell' ? 'ps' : 'cmd',
      cmdLine: program });
    recordLsa('process-launch', program, true, identity,
      { authenticationSucceeded: true });
    return { ok: true };
  }


  /* ---------------- Lab 22 (windows-logon-types) ----------------
   * One logon-session state machine for every type this lesson can
   * really create on WS01: Interactive(2), Network(3, loopback SMB),
   * Batch(4, Password scheduled task), Service(5, dedicated-account
   * service), NewCredentials(9, runas /netonly) and
   * RemoteInteractive(10, loopback RDP session). Types 0/7/8/11/12/13
   * are concept rows in the inspector; no events are fabricated for
   * them (7 is only written when a disconnected RDP session really
   * reconnects). Every attempt goes SAM auth -> logon-right check ->
   * token/session -> structured 4624/4625. Passwords are never put in
   * audit, contexts or the checker snapshot; stored task/service
   * credentials live only in this in-memory vault behind a reference. */
  const logonTypeAudit = [];
  const logonContexts = [];
  const smbConnections = [];
  const rdpSessions = [];
  const credentialVault = new Map();
  const smbServerIdentities = new Map(); // connection id -> server-side identity (never published)
  let logonSeq = 0, smbSeq = 0, rdpSeq = 1;
  const isLogonTypesLab = () => !!(WS.context && WS.context.labId === 'windows-logon-types');
  const LOGON_TYPE_ROWS = Object.freeze([
    [0, 'System', 'System boot / SYSTEM context', false, 'No user credential; not a user logon.'],
    [2, 'Interactive', 'Console logon, ordinary runas', true, 'Local SAM/domain credential verified locally.'],
    [3, 'Network', 'SMB share, remote management', false, 'Network authentication; no interactive desktop.'],
    [4, 'Batch', 'Scheduled task with stored password', false, 'Stored credential used by Task Scheduler.'],
    [5, 'Service', 'SCM starts a service as its account', false, 'Service logon account credential held by LSA/SCM.'],
    [7, 'Unlock', 'Workstation unlock / session reconnect', true, 'Reuses the existing logon session.'],
    [8, 'NetworkCleartext', 'IIS Basic / CredSSP cleartext package', false, 'Package received unhashed credential; transport may still be TLS.'],
    [9, 'NewCredentials', 'runas /netonly', true, 'Local token cloned; outbound credential differs, unverified at creation.'],
    [10, 'RemoteInteractive', 'Remote Desktop / Terminal Services', true, 'Remote interactive desktop session.'],
    [11, 'CachedInteractive', 'Domain logon with cached verifier', true, 'Domain member only; not workgroup SAM logon.'],
    [12, 'CachedRemoteInteractive', 'Cached remote interactive', true, 'Concept only in this lab.'],
    [13, 'CachedUnlock', 'Cached unlock', true, 'Concept only in this lab.']
  ]);
  function recordLogonType(action, detail, ok, identity, extra = {}) {
    if (!isLogonTypesLab()) return;
    logonTypeAudit.push({ action, detail: detail || null, ok: !!ok,
      at: new Date().toISOString(), ...tokenFacts(identity || WS.session), ...extra });
    if (logonTypeAudit.length > 800) logonTypeAudit.splice(0, logonTypeAudit.length - 800);
    publishLogonTypesLab();
  }
  function ensureLogonTypesLab() {
    if (!isLogonTypesLab()) return false;
    try {
      if (WS.evt && WS.evt.auditSubcategoryMode && WS.evt.auditSubcategoryMode('Logon') === 0)
        WS.evt.setAuditSubcategory('Logon', 3);
      const users = WS.sam && WS.sam.users ? WS.sam.users() : [];
      const byName = n => users.find(u => u.name.toLowerCase() === n);
      const batch = byName('batchstudent'), svc = byName('svcreport'), alice = byName('alice');
      if (!batch || !svc || !alice) return false;
      const sec = WS.store.machineDomain('security');
      if (!sec.logonTypesSeeded) {
        sec.userRights = { ...(sec.userRights || {}) };
        const seedRight = (name, sid) => {
          const cur = Array.isArray(sec.userRights[name]) ? sec.userRights[name].slice()
            : (DEFAULT_LOGON_RIGHT_ASSIGNMENTS[name] || []).slice();
          if (!cur.some(x => String(x).replace(/^\*/, '').toLowerCase() === sid.toLowerCase()))
            cur.push('*' + sid);
          sec.userRights[name] = cur;
        };
        seedRight('SeBatchLogonRight', batch.sid);
        seedRight('SeServiceLogonRight', svc.sid);
        sec.logonTypesSeeded = true;
        WS.store.changed('security');
      }
      if (!credentialVault.has('task:BatchReport'))
        credentialVault.set('task:BatchReport', { username: 'batchstudent', password: 'WinLab2026!' });
      if (!credentialVault.has('service:WinLabReport'))
        credentialVault.set('service:WinLabReport', { username: 'svcreport', password: 'WinLab2026!' });
      // Fixture share + report. Share ACL and NTFS DACL both grant
      // alice Read; Administrators keep Full for management.
      const system = { loggedIn: true, user: 'SYSTEM', principalName: 'SYSTEM',
        principalSid: 'S-1-5-18', accountAuthority: 'wellknown',
        tokenSids: ['S-1-5-18', 'S-1-1-0', 'S-1-5-11', 'S-1-5-6'],
        uac: { currentToken: { tokenSids: ['S-1-5-18', 'S-1-1-0', 'S-1-5-11', 'S-1-5-6'],
          denyOnlySids: [], integrityLevel: 'System', isElevated: true } } };
      const ace = (sid, rights) => ({ sid, type: 'allow', rights, oi: true, ci: true, inherited: false });
      WS.fs.withIdentity(system, () => {
        WS.fs.mkdir('C:\\WinLab-Logon', null, { existOk: true });
        WS.fs.mkdir('C:\\WinLab-Logon\\Reports', null, { existOk: true });
        if (!WS.fs.exists('C:\\WinLab-Logon\\Reports\\report.txt'))
          WS.fs.writeFile('C:\\WinLab-Logon\\Reports\\report.txt',
            'WinLab Lab 22 report\r\nRead through the Reports share to observe a Network (type 3) logon.\r\n');
        if (!WS.fs.exists('C:\\WinLab-Logon\\batch.log'))
          WS.fs.writeFile('C:\\WinLab-Logon\\batch.log', '');
        const aces = [ace(BUILTIN_ADMINISTRATORS_SID, 'F'), ace('S-1-5-18', 'F'), ace(alice.sid, 'R')];
        WS.fs.setSecurity('C:\\WinLab-Logon\\Reports', null,
          { owner: BUILTIN_ADMINISTRATORS_SID, protected: true, aces });
        WS.fs.setSecurity('C:\\WinLab-Logon\\Reports\\report.txt', null,
          { owner: BUILTIN_ADMINISTRATORS_SID, protected: true, aces });
        const batchAces = [ace(BUILTIN_ADMINISTRATORS_SID, 'F'), ace('S-1-5-18', 'F'),
          ace(batch.sid, 'M'), ace(svc.sid, 'RX'), ace('S-1-5-32-545', 'R')];
        WS.fs.setSecurity('C:\\WinLab-Logon', null,
          { owner: BUILTIN_ADMINISTRATORS_SID, protected: true, aces: batchAces });
        WS.fs.setSecurity('C:\\WinLab-Logon\\batch.log', null,
          { owner: BUILTIN_ADMINISTRATORS_SID, protected: true, aces: batchAces });
      });
      if (WS.smb && !WS.smb.get('Reports')) {
        WS.smb.newShare({ name: 'Reports', path: 'C:\\WinLab-Logon\\Reports',
          description: 'WinLab Lab 22 read-only reports',
          access: [{ account: 'WS01\\alice', right: 'Read', type: 'Allow' },
            { account: 'BUILTIN\\Administrators', right: 'Full', type: 'Allow' }] });
      }
      return true;
    } catch (e) { return false; }
  }
  function logonEventData(opts) {
    const caller = tokenFacts(opts.caller || WS.session);
    const typeName = opts.typeName;
    return {
      SubjectUserSid: caller.principalSid || 'S-1-5-18',
      SubjectUserName: caller.principalName || 'SYSTEM',
      SubjectDomainName: WS.sys.name,
      SubjectLogonId: lsaLogonIdText(caller.authenticationId),
      TargetUserSid: opts.success ? (opts.targetSid || 'S-1-0-0') : 'S-1-0-0',
      TargetUserName: opts.targetName || '-',
      TargetDomainName: WS.sys.name,
      TargetLogonId: opts.success ? lsaLogonIdText(opts.authenticationId) : '0x0',
      LogonType: String(LOGON_TYPES[typeName]),
      LogonProcessName: opts.logonProcess || typeName,
      AuthenticationPackageName: opts.packageName || 'Negotiate',
      WorkstationName: opts.workstation || WS.sys.name,
      LogonGuid: '{00000000-0000-0000-0000-000000000000}',
      TransmittedServices: '-',
      LmPackageName: '-',
      KeyLength: '0',
      ProcessId: '0x0',
      ProcessName: opts.processName || '-',
      IpAddress: opts.ipAddress || '-',
      IpPort: opts.ipPort || '-',
      ImpersonationLevel: opts.impersonationLevel || '%%1833',
      RestrictedAdminMode: '-',
      TargetOutboundUserName: opts.outboundUserName || '-',
      TargetOutboundDomainName: opts.outboundUserName ? WS.sys.name : '-',
      VirtualAccount: '%%1843',
      TargetLinkedLogonId: '0x0',
      ElevatedToken: opts.elevated ? '%%1842' : '%%1843',
      Status: opts.status || (opts.success ? '0x0' : '0xC000006D'),
      SubStatus: opts.subStatus || '0x0',
      FailureReason: opts.success ? '-' : (opts.failureReason || 'Unknown user name or bad password.')
    };
  }
  function writeLogonEvent(opts) {
    const data = logonEventData(opts);
    const fields = [
      ['Subject', [['Security ID', data.SubjectUserSid], ['Account Name', data.SubjectUserName],
        ['Account Domain', data.SubjectDomainName], ['Logon ID', data.SubjectLogonId]]],
      ['Logon Information', [['Logon Type', data.LogonType + ' (' + opts.typeName + ')'],
        ['Restricted Admin Mode', '-'], ['Virtual Account', 'No'], ['Elevated Token', opts.elevated ? 'Yes' : 'No']]],
      [opts.success ? 'New Logon' : 'Account For Which Logon Failed', [
        ['Security ID', data.TargetUserSid], ['Account Name', data.TargetUserName],
        ['Account Domain', data.TargetDomainName], ['Logon ID', data.TargetLogonId],
        ['Linked Logon ID', '0x0'], ['Network Account Name', data.TargetOutboundUserName],
        ['Network Account Domain', data.TargetOutboundDomainName]]],
      ['Process Information', [['Process ID', data.ProcessId], ['Process Name', data.ProcessName]]],
      ['Network Information', [['Workstation Name', data.WorkstationName],
        ['Source Network Address', data.IpAddress], ['Source Port', data.IpPort]]],
      ['Detailed Authentication Information', [
        ['Logon Process', data.LogonProcessName],
        ['Authentication Package', data.AuthenticationPackageName],
        ['Transited Services', '-'], ['Package Name (NTLM only)', '-'], ['Key Length', '0']]]
    ];
    if (!opts.success) fields.push(['Failure Information', [
      ['Failure Reason', data.FailureReason], ['Status', data.Status], ['Sub Status', data.SubStatus]]]);
    return WS.evt && WS.evt.audit ? WS.evt.audit(opts.success ? 4624 : 4625, 'Logon',
      opts.success ? 'An account was successfully logged on.' : 'An account failed to log on.',
      fields, opts.success ? 'success' : 'failure', data) : null;
  }
  function adjustTokenForLogonType(identity, typeName, sessionId) {
    const interactiveLike = ['Interactive', 'Unlock', 'NewCredentials',
      'CachedInteractive', 'CachedUnlock'].includes(typeName);
    for (const token of [identity.uac && identity.uac.currentToken,
      identity.uac && identity.uac.linkedToken]) {
      if (!token) continue;
      token.tokenSids = token.tokenSids.filter(sid =>
        interactiveLike || !['S-1-5-4', 'S-1-2-1'].includes(sid));
      for (const sid of (LOGON_GROUP_SIDS[typeName] || []))
        if (!token.tokenSids.includes(sid)) token.tokenSids.push(sid);
      token.sessionId = sessionId;
      token.privileges = resolveTokenPrivileges(token.tokenSids, token.denyOnlySids);
    }
    identity.tokenSids = identity.uac.currentToken.tokenSids.slice();
  }
  async function logonTypeLogon(opts = {}) {
    ensureLogonTypesLab();
    const typeName = logonTypeName(opts.typeName || opts.logonType || 'Interactive');
    const username = String(opts.username || '').replace(/^.*\\/, '').trim();
    const caller = opts.caller || WS.session;
    if (!typeName || !username)
      return { ok: false, code: 'InvalidLogonType', error: 'A user name and logon type are required.' };
    let response;
    try {
      response = await WS.runtime.requestEngine({ engine: 'auth',
        operation: 'interactive.logon',
        arguments: { username: '.\\' + username, password: opts.password || '' } });
    } catch (e) { response = { ok: false, error: { code: e.code, message: e.message } }; }
    if (!response.ok) {
      const code = response.error && response.error.code || 'INVALID_CREDENTIALS';
      const subStatus = code === 'ACCOUNT_DISABLED' ? '0xC0000072'
        : code === 'ACCOUNT_LOCKED' ? '0xC0000234' : '0xC000006A';
      const ev = writeLogonEvent({ success: false, typeName, targetName: username, caller,
        packageName: opts.packageName, logonProcess: opts.logonProcess,
        processName: opts.processName, ipAddress: opts.ipAddress, workstation: opts.workstation,
        status: '0xC000006D', subStatus,
        failureReason: code === 'ACCOUNT_DISABLED' ? 'Account disabled.' : 'Unknown user name or bad password.' });
      recordLogonType('logon', typeName, false, caller,
        { code, targetName: username, logonType: LOGON_TYPES[typeName], logonTypeName: typeName,
          tokenIssued: false, eventRecord: ev ? ev.record : null, related: opts.related || null });
      return { ok: false, code, error: response.error && response.error.message || 'Logon failed.' };
    }
    const principal = response.result.principal;
    const identity = { loggedIn: true, principalSid: principal.sid,
      principalName: principal.username || principal.name,
      tokenSids: principal.tokenSids, accountAuthority: 'local',
      user: principal.username || principal.name, domain: null,
      logonType: LOGON_TYPES[typeName], logonTypeName: typeName,
      sessionId: opts.sessionId != null ? opts.sessionId : (typeName === 'RemoteInteractive' ? null : 1) };
    const authz = WS.sec.authorizeLogonType(identity, typeName);
    if (!authz.ok) {
      const ev = writeLogonEvent({ success: false, typeName, targetName: identity.principalName,
        caller, packageName: opts.packageName, logonProcess: opts.logonProcess,
        processName: opts.processName, ipAddress: opts.ipAddress, workstation: opts.workstation,
        status: '0xC000015B', subStatus: '0x0',
        failureReason: 'The requested logon type is not granted.' });
      recordLogonType('logon', typeName, false, caller,
        { code: authz.code, userRight: authz.userRight, targetName: identity.principalName,
          targetSid: identity.principalSid, logonType: LOGON_TYPES[typeName], logonTypeName: typeName,
          tokenIssued: false, eventRecord: ev ? ev.record : null, related: opts.related || null });
      return { ok: false, code: authz.code, userRight: authz.userRight,
        error: 'The requested logon type is not granted.' };
    }
    identity.tokenSids = authz.tokenSids;
    identity.authenticationId = createLogonSessionId();
    if (identity.sessionId == null) identity.sessionId = ++rdpSeq;
    identity.uac = createUacTokenPair(identity);
    adjustTokenForLogonType(identity, typeName, identity.sessionId);
    const facts = tokenFacts(identity);
    const context = { id: 'logon-' + (++logonSeq), state: 'Active',
      machine: WS.sys.name, userName: identity.principalName, userSid: identity.principalSid,
      logonType: LOGON_TYPES[typeName], logonTypeName: typeName,
      authenticationId: identity.authenticationId, logonSid: facts.logonSid,
      targetLogonId: lsaLogonIdText(identity.authenticationId),
      authenticationPackage: opts.packageName || 'Negotiate',
      logonProcess: opts.logonProcess || typeName, source: opts.source || typeName,
      desktop: !!opts.desktop, sessionId: identity.sessionId,
      tokenType: 'Primary', impersonationLevel: null,
      tokenSids: facts.tokenSids, denyOnlySids: facts.denyOnlySids,
      integrityLevel: facts.integrityLevel, isElevated: facts.isElevated,
      outboundUserName: opts.outboundUserName || null,
      related: opts.related || null, labId: WS.context && WS.context.labId || null,
      started: new Date().toISOString(), ended: null };
    const ev = writeLogonEvent({ success: true, typeName, targetName: identity.principalName,
      targetSid: identity.principalSid, authenticationId: identity.authenticationId, caller,
      packageName: opts.packageName, logonProcess: opts.logonProcess,
      processName: opts.processName, ipAddress: opts.ipAddress, workstation: opts.workstation,
      outboundUserName: opts.outboundUserName, elevated: facts.isElevated });
    context.eventRecord = ev ? ev.record : null;
    logonContexts.push(context);
    if (isLogonSessionLab()) {
      if (identity.principalName.toLowerCase() === 'alice' && typeName === 'Interactive')
        bindOriginalAliceLogon(identity);
      recordLogonSession('logon', typeName, true, identity,
        { targetName: identity.principalName, targetSid: identity.principalSid,
          logonType: LOGON_TYPES[typeName], logonTypeName: typeName, tokenIssued: true,
          contextId: context.id, sessionId: identity.sessionId, eventRecord: context.eventRecord,
          callerName: tokenFacts(caller).principalName,
          callerAuthenticationId: tokenFacts(caller).authenticationId });
    }
    recordLogonType('logon', typeName, true, identity,
      { targetName: identity.principalName, targetSid: identity.principalSid,
        logonType: LOGON_TYPES[typeName], logonTypeName: typeName, tokenIssued: true,
        contextId: context.id, sessionId: identity.sessionId,
        eventRecord: context.eventRecord, related: opts.related || null,
        callerName: tokenFacts(caller).principalName,
        callerAuthenticationId: tokenFacts(caller).authenticationId });
    return { ok: true, identity, context, facts };
  }
  function endLogonContext(context, state = 'Ended') {
    if (!context || context.state === 'Ended') return;
    context.state = state;
    context.ended = new Date().toISOString();
    publishLogonTypesLab();
  }
  function shareAllows(share, identity) {
    const facts = tokenFacts(identity);
    const sids = new Set(facts.tokenSids.map(s => s.toLowerCase()));
    const denyOnly = new Set(facts.denyOnlySids.map(s => s.toLowerCase()));
    const names = new Set([identity.principalName, WS.sys.name + '\\' + identity.principalName,
      'Everyone', 'Authenticated Users'].map(s => String(s).toLowerCase()));
    for (const g of (WS.sam && WS.sam.groups ? WS.sam.groups() : []))
      if (sids.has(g.sid.toLowerCase()) && !denyOnly.has(g.sid.toLowerCase())) {
        names.add(g.name.toLowerCase()); names.add(('BUILTIN\\' + g.name).toLowerCase());
      }
    let allowed = false;
    for (const entry of (share.access || [])) {
      const account = String(entry.account || '');
      const hit = names.has(account.toLowerCase())
        || sids.has(account.replace(/^\*/, '').toLowerCase());
      if (!hit) continue;
      if (/deny/i.test(entry.type)) return false;
      if (/read|change|full/i.test(entry.right)) allowed = true;
    }
    return allowed;
  }
  async function connectSmbShare(opts = {}) {
    ensureLogonTypesLab();
    const caller = opts.caller || WS.session;
    const shareName = opts.share || 'Reports';
    const username = String(opts.username || '').replace(/^.*\\/, '');
    const existing = smbConnections.find(c => c.state === 'Connected'
      && c.shareName.toLowerCase() === shareName.toLowerCase()
      && c.userName.toLowerCase() === username.toLowerCase()
      && c.callerAuthenticationId
      && caller.authenticationId
      && c.callerAuthenticationId.lowPart === caller.authenticationId.lowPart);
    if (existing) {
      recordLogonType('smb-connect', shareName, true, caller,
        { targetName: username, logonType: 3, logonTypeName: 'Network',
          smbSessionId: existing.sessionId, contextId: existing.contextId, reused: true });
      return { ok: true, connection: existing, reused: true,
        identity: smbServerIdentities.get(existing.id) || null };
    }
    const share = WS.smb && WS.smb.get(shareName);
    if (!share) return { ok: false, code: 'NetName', error: 'The network name cannot be found.' };
    const logon = await logonTypeLogon({ username, password: opts.password,
      typeName: 'Network', caller, packageName: 'NTLM', logonProcess: 'NtLmSsp',
      processName: 'C:\\Windows\\System32\\svchost.exe', ipAddress: '127.0.0.1',
      workstation: WS.sys.name, sessionId: 0, desktop: false,
      source: 'SMB loopback \\\\' + WS.sys.name + '\\' + share.name,
      related: { share: share.name } });
    if (!logon.ok) {
      recordLogonType('smb-connect', shareName, false, caller,
        { code: logon.code, targetName: username, logonType: 3, logonTypeName: 'Network' });
      return logon;
    }
    if (!shareAllows(share, logon.identity)) {
      endLogonContext(logon.context);
      recordLogonType('smb-connect', shareName, false, logon.identity,
        { code: 'AccessDenied', targetName: username, logonType: 3, logonTypeName: 'Network' });
      return { ok: false, code: 'AccessDenied', error: 'Access is denied.' };
    }
    let report = null;
    try {
      report = await WS.fs.withIdentity(logon.identity,
        () => WS.fs.readFile(share.path.replace(/\\$/, '') + '\\report.txt'));
    } catch (e) {
      endLogonContext(logon.context);
      recordLogonType('smb-connect', shareName, false, logon.identity,
        { code: 'AccessDenied', targetName: username, logonType: 3, logonTypeName: 'Network' });
      return { ok: false, code: 'AccessDenied', error: 'Access is denied.' };
    }
    const connection = { id: 'smb-' + (++smbSeq), state: 'Connected',
      serverName: WS.sys.name, shareName: share.name,
      userName: WS.sys.name + '\\' + logon.identity.principalName,
      dialect: '3.1.1', sessionId: '0x' + (0x1000 + smbSeq).toString(16),
      clientComputerName: WS.sys.name, clientUserName: logon.identity.principalName,
      numOpens: 1, contextId: logon.context.id,
      targetLogonId: logon.context.targetLogonId,
      authenticationId: logon.identity.authenticationId,
      callerAuthenticationId: caller.authenticationId || null,
      reportRead: typeof report === 'string' && report.length > 0,
      connected: new Date().toISOString() };
    smbConnections.push(connection);
    smbServerIdentities.set(connection.id, logon.identity);
    logon.context.related = { ...(logon.context.related || {}), smbSessionId: connection.sessionId };
    recordLogonType('smb-connect', shareName, true, logon.identity,
      { targetName: logon.identity.principalName, logonType: 3, logonTypeName: 'Network',
        smbSessionId: connection.sessionId, contextId: logon.context.id,
        reportRead: connection.reportRead });
    return { ok: true, connection, identity: logon.identity, context: logon.context };
  }
  function closeSmbShare(opts = {}) {
    const shareName = String(opts.share || 'Reports').toLowerCase();
    let closed = 0;
    for (const c of smbConnections) {
      if (c.state !== 'Connected' || c.shareName.toLowerCase() !== shareName) continue;
      c.state = 'Closed'; c.numOpens = 0; closed++;
      smbServerIdentities.delete(c.id);
      endLogonContext(logonContexts.find(x => x.id === c.contextId));
    }
    recordLogonType('smb-close', opts.share || 'Reports', closed > 0, opts.caller || WS.session,
      { closed });
    return { ok: closed > 0, closed };
  }
  async function accessSmbFromIdentity(identity, unc) {
    const parts = WS.netuse && WS.netuse.uncParts ? WS.netuse.uncParts(unc) : null;
    if (!parts || !WS.netuse.isLocalServer(parts.server))
      return { ok: false, code: 'NetPath', error: 'The network path was not found.' };
    const outbound = identity && identity.outboundCredential;
    if (outbound) {
      const r = await connectSmbShare({ caller: identity, share: parts.share,
        username: outbound.username, password: outbound.password });
      if (!r.ok) return r;
      recordLogonType('netonly-share-access', parts.share, true, identity,
        { targetName: outbound.username, logonType: 3, logonTypeName: 'Network',
          smbSessionId: r.connection.sessionId });
      return r;
    }
    const existing = smbConnections.find(c => c.state === 'Connected'
      && c.shareName.toLowerCase() === parts.share.toLowerCase());
    return existing ? { ok: true, connection: existing, reused: true,
        identity: smbServerIdentities.get(existing.id) || null }
      : { ok: false, code: 'NotConnected', error: 'The network connection could not be found.' };
  }
  async function connectRdp(opts = {}) {
    ensureLogonTypesLab();
    const caller = opts.caller || WS.session;
    const username = String(opts.username || '').replace(/^.*\\/, '');
    const disconnected = rdpSessions.find(s => s.state === 'Disconnected'
      && s.userName.toLowerCase() === username.toLowerCase());
    if (disconnected) {
      // Reconnect authenticates again but reuses the logon session;
      // the event is Unlock (7) against the same TargetLogonId.
      let response;
      try {
        response = await WS.runtime.requestEngine({ engine: 'auth',
          operation: 'interactive.logon',
          arguments: { username: '.\\' + username, password: opts.password || '' } });
      } catch (e) { response = { ok: false, error: { code: e.code, message: e.message } }; }
      if (!response.ok) {
        writeLogonEvent({ success: false, typeName: 'Unlock', targetName: username, caller,
          packageName: 'Negotiate', logonProcess: 'User32',
          processName: 'C:\\Windows\\System32\\winlogon.exe', ipAddress: '127.0.0.1',
          status: '0xC000006D', subStatus: '0xC000006A' });
        recordLogonType('rdp-reconnect', username, false, caller,
          { code: 'INVALID_CREDENTIALS', targetName: username, logonType: 7, logonTypeName: 'Unlock' });
        return { ok: false, code: 'INVALID_CREDENTIALS', error: 'The user name or password is incorrect.' };
      }
      disconnected.state = 'Active';
      const ctx = logonContexts.find(x => x.id === disconnected.contextId);
      if (ctx) ctx.state = 'Active';
      const ev = writeLogonEvent({ success: true, typeName: 'Unlock',
        targetName: disconnected.userName, targetSid: disconnected.userSid,
        authenticationId: disconnected.authenticationId, caller,
        packageName: 'Negotiate', logonProcess: 'User32',
        processName: 'C:\\Windows\\System32\\winlogon.exe', ipAddress: '127.0.0.1' });
      recordLogonType('rdp-reconnect', username, true, caller,
        { targetName: disconnected.userName, logonType: 7, logonTypeName: 'Unlock',
          sessionId: disconnected.sessionId, contextId: disconnected.contextId,
          eventRecord: ev ? ev.record : null });
      return { ok: true, session: disconnected, reconnected: true };
    }
    const logon = await logonTypeLogon({ username, password: opts.password,
      typeName: 'RemoteInteractive', caller, packageName: 'Negotiate',
      logonProcess: 'User32', processName: 'C:\\Windows\\System32\\winlogon.exe',
      ipAddress: '127.0.0.1', workstation: WS.sys.name, desktop: true,
      source: 'Remote Desktop loopback to ' + WS.sys.name,
      related: { computer: opts.computer || WS.sys.name } });
    if (!logon.ok) {
      recordLogonType('rdp-connect', username, false, caller,
        { code: logon.code, targetName: username, logonType: 10, logonTypeName: 'RemoteInteractive' });
      return logon;
    }
    const session = { id: 'rdp-' + logon.context.sessionId, state: 'Active',
      userName: logon.identity.principalName, userSid: logon.identity.principalSid,
      sessionName: 'rdp-tcp#' + logon.context.sessionId, sessionId: logon.context.sessionId,
      contextId: logon.context.id, authenticationId: logon.identity.authenticationId,
      targetLogonId: logon.context.targetLogonId,
      logonTime: new Date().toISOString() };
    rdpSessions.push(session);
    recordLogonType('rdp-connect', username, true, logon.identity,
      { targetName: session.userName, logonType: 10, logonTypeName: 'RemoteInteractive',
        sessionId: session.sessionId, contextId: session.contextId });
    return { ok: true, session, identity: logon.identity, context: logon.context };
  }
  function disconnectRdp(opts = {}) {
    const s = rdpSessions.find(x => x.state === 'Active'
      && (!opts.username || x.userName.toLowerCase() === String(opts.username).toLowerCase()));
    if (!s) return { ok: false, code: 'NotFound' };
    s.state = 'Disconnected';
    const ctx = logonContexts.find(x => x.id === s.contextId);
    if (ctx) ctx.state = 'Disconnected';
    recordLogonType('rdp-disconnect', s.userName, true, opts.caller || WS.session,
      { targetName: s.userName, sessionId: s.sessionId, contextId: s.contextId });
    return { ok: true, session: s };
  }
  function logoffRdp(opts = {}) {
    const s = rdpSessions.find(x => x.state !== 'LoggedOff'
      && (!opts.username || x.userName.toLowerCase() === String(opts.username).toLowerCase()));
    if (!s) return { ok: false, code: 'NotFound' };
    s.state = 'LoggedOff';
    endLogonContext(logonContexts.find(x => x.id === s.contextId));
    recordLogonType('rdp-logoff', s.userName, true, opts.caller || WS.session,
      { targetName: s.userName, sessionId: s.sessionId, contextId: s.contextId });
    return { ok: true, session: s };
  }
  function newCredentialsLogon(opts = {}) {
    ensureLogonTypesLab();
    const caller = opts.caller || WS.session;
    const outboundUser = String(opts.username || '').replace(/^.*\\/, '');
    // Clone the caller's local token; the outbound credential is NOT
    // verified here and never enters audit/snapshot.
    const identity = JSON.parse(JSON.stringify(caller));
    identity.authenticationId = createLogonSessionId();
    identity.logonType = 9; identity.logonTypeName = 'NewCredentials';
    identity.outboundCredential = { username: outboundUser, password: opts.password || '' };
    identity.outboundUserName = outboundUser;
    if (identity.uac) {
      identity.uac = createUacTokenPair({ ...identity, tokenSids: caller.tokenSids });
      adjustTokenForLogonType(identity, 'NewCredentials', identity.sessionId || 1);
    }
    const facts = tokenFacts(identity);
    const context = { id: 'logon-' + (++logonSeq), state: 'Active', machine: WS.sys.name,
      userName: identity.principalName, userSid: identity.principalSid,
      logonType: 9, logonTypeName: 'NewCredentials',
      authenticationId: identity.authenticationId, logonSid: facts.logonSid,
      targetLogonId: lsaLogonIdText(identity.authenticationId),
      authenticationPackage: 'Negotiate', logonProcess: 'seclogon',
      source: 'runas /netonly', desktop: true, sessionId: identity.sessionId || 1,
      tokenType: 'Primary', impersonationLevel: null, tokenSids: facts.tokenSids,
      denyOnlySids: facts.denyOnlySids, integrityLevel: facts.integrityLevel,
      isElevated: facts.isElevated, outboundUserName: outboundUser,
      related: { outboundUserName: outboundUser }, labId: WS.context && WS.context.labId || null,
      started: new Date().toISOString(), ended: null };
    const ev = writeLogonEvent({ success: true, typeName: 'NewCredentials',
      targetName: identity.principalName, targetSid: identity.principalSid,
      authenticationId: identity.authenticationId, caller,
      packageName: 'Negotiate', logonProcess: 'seclogon',
      processName: 'C:\\Windows\\System32\\svchost.exe',
      outboundUserName: outboundUser, elevated: facts.isElevated });
    context.eventRecord = ev ? ev.record : null;
    logonContexts.push(context);
    if (isLogonSessionLab()) recordLogonSession('netonly', outboundUser, true, identity,
      { targetName: identity.principalName, outboundUserName: outboundUser,
        logonType: 9, logonTypeName: 'NewCredentials', contextId: context.id,
        eventRecord: context.eventRecord });
    recordLogonType('netonly', outboundUser, true, identity,
      { targetName: identity.principalName, outboundUserName: outboundUser,
        logonType: 9, logonTypeName: 'NewCredentials', contextId: context.id,
        eventRecord: context.eventRecord });
    return { ok: true, identity, context, facts };
  }
  async function batchLogon(task) {
    ensureLogonTypesLab();
    const ref = task && task.principal && task.principal.credentialRef;
    const cred = ref ? credentialVault.get(ref) : null;
    if (!cred) return { ok: false, code: 'CredentialNotFound',
      error: 'The stored task credential is unavailable.' };
    const logon = await logonTypeLogon({ username: cred.username, password: cred.password,
      typeName: 'Batch', caller: WS.session, packageName: 'MSV1_0',
      logonProcess: 'Advapi', processName: 'C:\\Windows\\System32\\svchost.exe',
      sessionId: 0, desktop: false, source: 'Scheduled task ' + (task.path || '') + task.name,
      related: { task: (task.path || '') + task.name } });
    recordLogonType('batch-logon', task.name, logon.ok,
      logon.ok ? logon.identity : WS.session,
      { code: logon.ok ? null : logon.code, targetName: cred.username,
        logonType: 4, logonTypeName: 'Batch',
        contextId: logon.ok ? logon.context.id : null });
    return logon;
  }
  async function serviceLogonStart(service) {
    ensureLogonTypesLab();
    const cred = credentialVault.get('service:' + service.name);
    if (!cred) return { ok: true, skipped: true };
    const logon = await logonTypeLogon({ username: cred.username, password: cred.password,
      typeName: 'Service', caller: WS.session, packageName: 'MSV1_0',
      logonProcess: 'Advapi', processName: 'C:\\Windows\\System32\\services.exe',
      sessionId: 0, desktop: false, source: 'Service ' + service.name,
      related: { service: service.name } });
    recordLogonType('service-logon', service.name, logon.ok,
      logon.ok ? logon.identity : WS.session,
      { code: logon.ok ? null : logon.code, targetName: cred.username,
        logonType: 5, logonTypeName: 'Service',
        contextId: logon.ok ? logon.context.id : null });
    if (!logon.ok) return { ok: false, code: 1069,
      error: 'The service did not start due to a logon failure.' };
    service._logonContextId = logon.context.id;
    return { ok: true, context: logon.context, identity: logon.identity };
  }
  function serviceLogonStop(service) {
    const ctx = logonContexts.find(x => x.state === 'Active'
      && x.related && x.related.service === service.name);
    if (ctx) endLogonContext(ctx);
    recordLogonType('service-stop', service.name, true, WS.session,
      { contextId: ctx ? ctx.id : null });
    return { ok: true };
  }
  function logonTypesState() {
    ensureLogonTypesLab();
    const events = WS.evt && WS.evt.list ? WS.evt.list('Security')
      .filter(e => e.id === 4624 || e.id === 4625)
      .map(e => ({ record: e.record, id: e.id, time: e.time, level: e.level, data: e.data || {} })) : [];
    let rightsInf = null, batchLog = null, report = null;
    // Evidence files may carry admin-only DACLs (secedit ran elevated);
    // the checker snapshot reads them as SYSTEM, like the fixture seed.
    const system = { loggedIn: true, user: 'SYSTEM', principalName: 'SYSTEM',
      principalSid: 'S-1-5-18', accountAuthority: 'wellknown',
      tokenSids: ['S-1-5-18', 'S-1-1-0', 'S-1-5-11', 'S-1-5-6'],
      uac: { currentToken: { tokenSids: ['S-1-5-18', 'S-1-1-0', 'S-1-5-11', 'S-1-5-6'],
        denyOnlySids: [], integrityLevel: 'System', isElevated: true } } };
    const readEvidence = path => {
      let value = null;
      try { WS.fs.withIdentity(system, () => { value = WS.fs.readFile(path); }); }
      catch (e) { value = null; }
      return value;
    };
    rightsInf = readEvidence('C:\\WinLab\\rights.inf');
    batchLog = readEvidence('C:\\WinLab-Logon\\batch.log');
    report = readEvidence('C:\\WinLab-Logon\\Reports\\report.txt');
    let task = null, service = null;
    try {
      const t = WS.tasks && WS.tasks.get ? WS.tasks.get('\\WinLab\\', 'BatchReport') : null;
      if (t) task = { name: t.name, path: t.path, principal: t.principal,
        state: t.state, lastTaskResult: t.runtime && t.runtime.lastTaskResult,
        instances: (t.runtime && t.runtime.instances || []).map(i => ({
          state: i.state, result: i.result, principalName: i.principalName })) };
    } catch (e) {}
    try {
      const s = WS.svc && WS.svc.get ? WS.svc.get('WinLabReport') : null;
      if (s) service = { name: s.name, status: s.status, startType: s.startType, logon: s.logon };
    } catch (e) {}
    const share = WS.smb && WS.smb.get ? WS.smb.get('Reports') : null;
    return {
      audit: logonTypeAudit.slice(-800),
      rows: LOGON_TYPE_ROWS.map(r => ({ type: r[0], name: r[1], source: r[2],
        desktop: r[3], credentialBoundary: r[4],
        observed: logonContexts.some(c => c.logonType === r[0]) })),
      contexts: logonContexts.map(c => ({ ...c })),
      smbConnections: smbConnections.map(c => ({ ...c })),
      rdpSessions: rdpSessions.map(s => ({ ...s })),
      desktop: { ...tokenFacts(WS.session),
        logonType: WS.session && WS.session.logonType || 2,
        logonTypeName: WS.session && WS.session.logonTypeName || 'Interactive' },
      users: WS.sam && WS.sam.users ? WS.sam.users().map(u => ({
        name: u.name, sid: u.sid, enabled: !!u.enabled })) : [],
      groups: WS.sam && WS.sam.groups ? WS.sam.groups().map(g => ({
        name: g.name, sid: g.sid, memberSids: g.memberSids || [] })) : [],
      userRights: effectiveUserRights(),
      events, rightsInf, rightsInfPresent: rightsInf != null,
      batchLog, reportPresent: report != null,
      share: share ? { name: share.name, path: share.path, access: share.access } : null,
      task, service
    };
  }
  function publishLogonTypesLab() {
    try {
      if (!isLogonTypesLab()) return;
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine(); if (!m) return;
      m.setVolatile('lab.logonTypes', logonTypesState());
    } catch (e) { /* checker snapshot best-effort */ }
  }
  if (WS.store && WS.store.on) WS.store.on('change:fs', publishLogonTypesLab);

  /* ---------------- Lab 23 (windows-logon-session) ----------------
   * Logon-session registry on top of the Lab 22 contexts: the desktop
   * logon plus every runas / netonly context this lab creates. A
   * context stays Active while a live process token references its
   * AuthenticationId; releasing the last reference ends it and writes
   * 4634 (4647 only for a user-initiated logoff, which has no
   * LogonType field). LogonScope.txt is bound to the first alice
   * Interactive logon SID, so a second alice logon is denied by the
   * real DACL while UserScope.txt (alice user SID) opens for both. */
  const logonSessionAudit = [];
  let originalAliceAuth = null;
  let logonSessionSeeded = false;
  const isLogonSessionLab = () => !!(WS.context && WS.context.labId === 'windows-logon-session');
  const authKey = id => id ? (id.highPart >>> 0) + ':' + (id.lowPart >>> 0) : '';
  function ensureLogonSessionLab() {
    if (!isLogonSessionLab()) return false;
    try {
      if (WS.evt && WS.evt.auditSubcategoryMode) {
        if (WS.evt.auditSubcategoryMode('Logon') === 0) WS.evt.setAuditSubcategory('Logon', 3);
        if (WS.evt.auditSubcategoryMode('Logoff') === 0 && !logonSessionAudit.some(a => a.action === 'auditpol-set'))
          WS.evt.setAuditSubcategory('Logoff', 1);
      }
      const alice = WS.sam && WS.sam.users ? WS.sam.users().find(u => u.name.toLowerCase() === 'alice') : null;
      if (!alice) return false;
      const system = { loggedIn: true, user: 'SYSTEM', principalName: 'SYSTEM',
        principalSid: 'S-1-5-18', accountAuthority: 'wellknown',
        tokenSids: ['S-1-5-18', 'S-1-1-0', 'S-1-5-11', 'S-1-5-6'],
        uac: { currentToken: { tokenSids: ['S-1-5-18', 'S-1-1-0', 'S-1-5-11', 'S-1-5-6'],
          denyOnlySids: [], integrityLevel: 'System', isElevated: true } } };
      const ace = (sid, rights) => ({ sid, type: 'allow', rights, oi: false, ci: false, inherited: false });
      const mgmt = [ace(BUILTIN_ADMINISTRATORS_SID, 'F'), ace('S-1-5-18', 'F')];
      // Seed once: after Task 10 removes the directory, ensure must
      // not recreate it (the checker reads its absence as restored).
      if (logonSessionSeeded && !WS.fs.exists('C:\\WinLab-Session')) return true;
      WS.fs.withIdentitySync(system, () => {
        WS.fs.mkdir('C:\\WinLab-Session', null, { existOk: true });
        if (!WS.fs.exists('C:\\WinLab-Session\\UserScope.txt'))
          WS.fs.writeFile('C:\\WinLab-Session\\UserScope.txt',
            'UserScope: granted to the alice user SID; every alice logon can read this.\r\n');
        if (!WS.fs.exists('C:\\WinLab-Session\\LogonScope.txt'))
          WS.fs.writeFile('C:\\WinLab-Session\\LogonScope.txt',
            'LogonScope: granted only to the original alice logon SID.\r\n');
        WS.fs.setSecurity('C:\\WinLab-Session', null, { owner: BUILTIN_ADMINISTRATORS_SID,
          protected: true, aces: [...mgmt, { sid: 'S-1-5-32-545', type: 'allow', rights: 'RX', oi: true, ci: true, inherited: false }] });
        WS.fs.setSecurity('C:\\WinLab-Session\\UserScope.txt', null,
          { owner: BUILTIN_ADMINISTRATORS_SID, protected: true, aces: [...mgmt, ace(alice.sid, 'R')] });
        const logonSid = originalAliceAuth
          ? 'S-1-5-5-' + (originalAliceAuth.highPart >>> 0) + '-' + (originalAliceAuth.lowPart >>> 0) : null;
        WS.fs.setSecurity('C:\\WinLab-Session\\LogonScope.txt', null,
          { owner: BUILTIN_ADMINISTRATORS_SID, protected: true,
            aces: logonSid ? [...mgmt, ace(logonSid, 'R')] : mgmt });
      });
      logonSessionSeeded = true;
      return true;
    } catch (e) { return false; }
  }
  function bindOriginalAliceLogon(identity) {
    if (originalAliceAuth || !identity.authenticationId) return;
    originalAliceAuth = { ...identity.authenticationId };
    ensureLogonSessionLab();
  }
  function writeLogoffEvents(context, userInitiated) {
    if (!WS.evt || !WS.evt.audit) return [];
    const out = [];
    const base = { TargetUserSid: context.userSid, TargetUserName: context.userName,
      TargetDomainName: WS.sys.name, TargetLogonId: context.targetLogonId };
    if (userInitiated) {
      const ev = WS.evt.audit(4647, 'Logoff', 'User initiated logoff.',
        [['Account', [['Security ID', base.TargetUserSid], ['Account Name', base.TargetUserName],
          ['Account Domain', base.TargetDomainName], ['Logon ID', base.TargetLogonId]]]],
        'success', { ...base });
      if (ev) out.push(ev.record);
    }
    const data = { ...base, LogonType: String(context.logonType) };
    const ev = WS.evt.audit(4634, 'Logoff', 'An account was logged off.',
      [['Account', [['Security ID', base.TargetUserSid], ['Account Name', base.TargetUserName],
        ['Account Domain', base.TargetDomainName], ['Logon ID', base.TargetLogonId]]],
       ['Logon Information', [['Logon Type', context.logonType + ' (' + context.logonTypeName + ')']]]],
      'success', data);
    if (ev) out.push(ev.record);
    return out;
  }
  function endLogonSessionContext(context, userInitiated) {
    if (!context || context.state === 'Ended') return [];
    context.state = 'Ended';
    context.ended = new Date().toISOString();
    context.userInitiatedLogoff = !!userInitiated;
    const records = writeLogoffEvents(context, userInitiated);
    context.logoffEventRecords = records;
    return records;
  }
  function logoffCurrentSession(identity) {
    const auth = identity && identity.authenticationId;
    const context = logonContexts.find(c => c.labId === 'windows-logon-session'
      && c.state !== 'Ended' && authKey(c.authenticationId) === authKey(auth));
    if (!context) return { ok: false, code: 'NoLogonContext' };
    const records = endLogonSessionContext(context, true);
    recordLogonSession('logoff', context.userName, true, identity,
      { targetName: context.userName, contextId: context.id, eventRecords: records });
    return { ok: true, context, eventRecords: records };
  }
  function refreshLogonSessionLifecycle(processes) {
    for (const c of logonContexts) {
      if (c.labId !== 'windows-logon-session' || c.state === 'Ended') continue;
      const refs = processes.filter(p => p.token
        && authKey(p.token.authenticationId) === authKey(c.authenticationId));
      c.processRefs = refs.map(p => p.pid);
      if (refs.length) c.seenProcessRefs = true;
      else if (c.seenProcessRefs) endLogonSessionContext(c, false);
    }
  }
  function logonSessionState() {
    ensureLogonSessionLab();
    const processes = (WS.proc && WS.proc.list ? WS.proc.list() : []).map(p => ({
      pid: p.pid, ppid: p.ppid, image: p.image, title: p.title || null,
      cmdLine: p.cmdLine || null, user: p.user, session: p.session,
      started: p.started ? new Date(p.started).toISOString() : null,
      token: p.token ? { principalName: p.token.principalName, principalSid: p.token.principalSid,
        tokenId: p.token.tokenId, tokenIdLuid: p.token.tokenIdLuid || null,
        modifiedId: p.token.modifiedId || null,
        authenticationId: p.token.authenticationId, logonSid: p.token.logonSid,
        tokenType: p.token.tokenType === 'Impersonation' ? 'Impersonation' : 'Primary',
        impersonationLevel: p.token.impersonationLevel || null,
        groupCount: (p.token.tokenSids || []).length,
        privilegeCount: (p.token.privileges || []).length,
        tokenSids: p.token.tokenSids, denyOnlySids: p.token.denyOnlySids,
        integrityLevel: p.token.integrityLevel, isElevated: p.token.isElevated,
        logonType: p.token.logonType, logonTypeName: p.token.logonTypeName,
        sessionId: p.token.sessionId } : null
    }));
    refreshLogonSessionLifecycle(processes);
    const desktopFacts = tokenFacts(WS.session);
    const desktop = { id: 'desktop', state: 'Active', machine: WS.sys.name,
      userName: desktopFacts.principalName, userSid: desktopFacts.principalSid,
      logonType: 2, logonTypeName: 'Interactive',
      authenticationId: desktopFacts.authenticationId, logonSid: desktopFacts.logonSid,
      targetLogonId: lsaLogonIdText(desktopFacts.authenticationId),
      authenticationPackage: 'Negotiate', source: 'console desktop', desktop: true,
      sessionId: 1, tokenType: 'Primary', started: null, ended: null,
      processRefs: processes.filter(p => p.token
        && authKey(p.token.authenticationId) === authKey(desktopFacts.authenticationId)).map(p => p.pid) };
    const contexts = [desktop,
      ...logonContexts.filter(c => c.labId === 'windows-logon-session').map(c => ({ ...c }))];
    const events = WS.evt && WS.evt.list ? WS.evt.list('Security')
      .filter(e => [4624, 4625, 4634, 4647].includes(e.id))
      .map(e => ({ record: e.record, id: e.id, time: e.time, level: e.level, data: e.data || {} })) : [];
    const system = { loggedIn: true, user: 'SYSTEM', principalName: 'SYSTEM',
      principalSid: 'S-1-5-18', accountAuthority: 'wellknown',
      tokenSids: ['S-1-5-18', 'S-1-1-0', 'S-1-5-11', 'S-1-5-6'],
      uac: { currentToken: { tokenSids: ['S-1-5-18', 'S-1-1-0', 'S-1-5-11', 'S-1-5-6'],
        denyOnlySids: [], integrityLevel: 'System', isElevated: true } } };
    const secOf = path => {
      try {
        return WS.fs.withIdentitySync
          ? WS.fs.withIdentitySync(system, () => WS.fs.getSecurity(path))
          : WS.fs.getSecurity(path);
      } catch (e) { return null; }
    };
    return {
      audit: logonSessionAudit.slice(-800), contexts, processes, events,
      desktop: desktopFacts, originalAliceAuth,
      users: WS.sam && WS.sam.users ? WS.sam.users().map(u => ({
        name: u.name, sid: u.sid, enabled: !!u.enabled })) : [],
      auditPolicy: WS.evt && WS.evt.auditSubcategoryMode ? {
        logon: WS.evt.auditSubcategoryMode('Logon'),
        logoff: WS.evt.auditSubcategoryMode('Logoff') } : null,
      userScope: secOf('C:\\WinLab-Session\\UserScope.txt'),
      logonScope: secOf('C:\\WinLab-Session\\LogonScope.txt'),
      sessionDirPresent: !!(WS.fs && WS.fs.exists && WS.fs.exists('C:\\WinLab-Session'))
    };
  }
  function publishLogonSessionLab() {
    try {
      if (!isLogonSessionLab()) return;
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine(); if (!m) return;
      m.setVolatile('lab.logonSession', logonSessionState());
    } catch (e) { /* checker snapshot best-effort */ }
  }
  if (WS.store && WS.store.on) WS.store.on('change:fs', publishLogonSessionLab);
  function recordLogonSession(action, detail, ok, identity, extra = {}) {
    if (!isLogonSessionLab()) return;
    logonSessionAudit.push({ action, detail: detail || null, ok: !!ok,
      at: new Date().toISOString(), ...tokenFacts(identity || WS.session), ...extra });
    if (logonSessionAudit.length > 800) logonSessionAudit.splice(0, logonSessionAudit.length - 800);
    publishLogonSessionLab();
  }
  /** Win32_LogonSession rows: current (not ended) logon sessions. */
  function cimLogonSessions() {
    const st = logonSessionState();
    return st.contexts.filter(c => c.state !== 'Ended').map(c => ({
      LogonId: c.authenticationId
        ? ((BigInt(c.authenticationId.highPart >>> 0) << 32n)
          | BigInt(c.authenticationId.lowPart >>> 0)).toString() : '0',
      LogonType: c.logonType, StartTime: c.started ? new Date(c.started) : null,
      AuthenticationPackage: c.authenticationPackage || 'Negotiate',
      Name: c.userName, UserName: c.userName, UserSid: c.userSid,
      LogonSid: c.logonSid, TargetLogonId: c.targetLogonId, SessionId: c.sessionId,
      State: c.state, Caption: c.userName, Description: c.logonTypeName + ' logon session'
    }));
  }


  /* ---------------- Lab 24 (windows-impersonation) ----------------
   * WinLabDocService process primary token (DocService, Service logon)
   * plus two worker threads with nullable impersonation tokens.
   * Requests only read the fixed report through the real DACL/SACL
   * engine; a username without an authenticated client context never
   * yields a token. Identification cannot impersonate; Delegation
   * does not configure remote delegation. */
  const impersonationAudit = [];
  const impersonationRequests = [];
  const impersonationThreads = [
    { id: 'A', tid: 2401, token: null },
    { id: 'B', tid: 2402, token: null }
  ];
  let impersonationSeeded = false;
  let impersonationLevels = [];
  let impersonationDuplicate = null;
  let impersonationPrivileges = null;
  let impersonationInvestigate = null;
  let impersonationClosed = false;
  let impersonationSeq = 0;
  const impersonationIdentities = {};
  const isImpersonationLab = () => !!(WS.context && WS.context.labId === 'windows-impersonation');
  const IMP_REPORT = 'C:\\WinLab-Impersonation\\report.txt';
  const IMP_EXE = 'C:\\WinLab-Impersonation\\WinLabDocService.exe';
  function impersonationIdentity(name) {
    const key = String(name).toLowerCase();
    if (impersonationIdentities[key]) return impersonationIdentities[key];
    const id = samLogonIdentity(key === 'docservice' ? 'docservice' : key);
    if (!id) return null;
    id.authenticationId = createLogonSessionId();
    id.auditProcessName = IMP_EXE;
    if (key === 'docservice') {
      id.logonType = 5; id.logonTypeName = 'Service';
      id.tokenSids = [...new Set([...id.tokenSids, 'S-1-5-6'])];
    } else { id.logonType = 3; id.logonTypeName = 'Network'; }
    id.uac = createUacTokenPair(id);
    impersonationIdentities[key] = id;
    return id;
  }
  function ensureImpersonationLab() {
    if (!isImpersonationLab() || impersonationSeeded) return impersonationSeeded;
    try {
      const alice = WS.sam.users().find(u => u.name.toLowerCase() === 'alice');
      const bob = WS.sam.users().find(u => u.name.toLowerCase() === 'bob');
      const doc = WS.sam.users().find(u => u.name.toLowerCase() === 'docservice');
      const admin = WS.sam.users().find(u => u.name.toLowerCase() === 'labadmin');
      if (!alice || !bob || !doc || !admin) return false;
      const system = { loggedIn: true, user: 'SYSTEM', principalName: 'SYSTEM',
        principalSid: 'S-1-5-18', accountAuthority: 'wellknown',
        tokenSids: ['S-1-5-18', 'S-1-1-0', 'S-1-5-11', 'S-1-5-6'],
        uac: { currentToken: { tokenSids: ['S-1-5-18', 'S-1-1-0', 'S-1-5-11', 'S-1-5-6'],
          denyOnlySids: [], integrityLevel: 'System', isElevated: true, privileges: [] } } };
      const ace = (sid, rights, oi, ci) => ({ sid, type: 'allow', rights,
        oi: !!oi, ci: !!ci, inherited: false });
      const mgmt = [ace(BUILTIN_ADMINISTRATORS_SID, 'F'), ace('S-1-5-18', 'F')];
      WS.fs.withIdentitySync(system, () => {
        WS.fs.mkdir('C:\\WinLab-Impersonation', null, { existOk: true });
        if (!WS.fs.exists(IMP_REPORT))
          WS.fs.writeFile(IMP_REPORT, 'WinLab impersonation report: alice and DocService may read; bob may not.\r\n');
        if (!WS.fs.exists(IMP_EXE))
          WS.fs.writeFile(IMP_EXE, 'WinLab teaching document service.\r\n');
        WS.fs.setSecurity('C:\\WinLab-Impersonation', null, { owner: admin.sid, protected: true,
          aces: [...mgmt, ace('S-1-5-32-545', 'RX', true, true)] });
        WS.fs.setSecurity(IMP_REPORT, null, { owner: admin.sid, protected: true,
          aces: [...mgmt, ace(alice.sid, 'R'), ace(doc.sid, 'R')],
          saclProtected: true,
          sacl: [
            { sid: alice.sid, type: 'success', rights: 'RD', oi: false, ci: false, inherited: false },
            { sid: bob.sid, type: 'failure', rights: 'RD', oi: false, ci: false, inherited: false },
            { sid: doc.sid, type: 'success', rights: 'RD', oi: false, ci: false, inherited: false }
          ] });
        WS.fs.setSecurity(IMP_EXE, null, { owner: admin.sid, protected: true,
          aces: [...mgmt, ace('S-1-5-32-545', 'RX')] });
      });
      if (WS.evt && WS.evt.setAuditSubcategory) WS.evt.setAuditSubcategory('File System', 3);
      impersonationSeeded = true;
      return true;
    } catch (e) { return false; }
  }
  function impersonationTokenFor(client, level) {
    const id = impersonationIdentity(client);
    if (!id) return null;
    const cur = id.uac.currentToken;
    return { principalName: id.principalName, principalSid: id.principalSid,
      tokenSids: cur.tokenSids.slice(), denyOnlySids: (cur.denyOnlySids || []).slice(),
      privileges: (cur.privileges || []).map(p => ({ ...p })),
      authenticationId: { ...id.authenticationId },
      tokenIdLuid: { lowPart: 0xB000 + (++tokenSeq), highPart: 0 },
      tokenType: 'Impersonation', impersonationLevel: level,
      integrityLevel: cur.integrityLevel, logonSid: cur.logonSid };
  }
  async function runImpersonationRequest(opts = {}) {
    ensureImpersonationLab();
    impersonationClosed = false;
    const client = String(opts.client || 'alice').toLowerCase();
    const mode = opts.mode === 'service' ? 'service' : 'client';
    const level = opts.level || 'Impersonation';
    const authenticated = opts.authenticated !== false;
    const doc = impersonationIdentity('docservice');
    const thread = impersonationThreads.find(t => t.id === (opts.thread || 'A'))
      || impersonationThreads[0];
    const req = { id: ++impersonationSeq, client, mode, level, authenticated,
      ok: false, effectiveName: null, effectiveSid: null,
      processName: 'DocService', processSid: doc && doc.principalSid,
      thread: thread.id, reverted: false, handleClosed: false, code: null,
      stages: [{ stage: 'waiting', processSid: doc && doc.principalSid,
        effectiveSid: doc && doc.principalSid }] };
    impersonationRequests.push(req);
    if (!authenticated) {
      req.code = 'UnauthenticatedClient'; req.reverted = true; req.handleClosed = true;
      req.stages.push({ stage: 'reverted', processSid: req.processSid, effectiveSid: req.processSid });
      recordImpersonation('request', client + ':' + mode, false, WS.session, { requestId: req.id, code: req.code });
      return { ok: false, lines: [`Request #${req.id} client=${client} DENIED code=UnauthenticatedClient (username alone is not authentication)`] };
    }
    if (mode === 'client' && IMPERSONATION_LEVELS[level] < IMPERSONATION_LEVELS.Impersonation) {
      req.code = 'BadImpersonationLevel'; req.reverted = true; req.handleClosed = true;
      req.effectiveName = client;
      const cid = impersonationIdentity(client);
      req.effectiveSid = cid && cid.principalSid;
      req.stages.push({ stage: 'reverted', processSid: req.processSid, effectiveSid: req.processSid });
      recordImpersonation('request', client + ':' + mode + ':' + level, false, WS.session,
        { requestId: req.id, code: req.code });
      return { ok: false, lines: [`Request #${req.id} client=${client} level=${level} DENIED code=BadImpersonationLevel`] };
    }
    const effective = mode === 'service' ? doc : impersonationIdentity(client);
    req.effectiveName = effective.principalName;
    req.effectiveSid = effective.principalSid;
    let handle = null;
    try {
      if (mode === 'client') {
        thread.token = impersonationTokenFor(client, level);
        req.stages.push({ stage: 'impersonating', processSid: req.processSid,
          effectiveSid: effective.principalSid });
      }
      handle = await WS.fs.withIdentity(effective, () =>
        WS.fs.openHandle(IMP_REPORT, null, { access: 'read', share: 'Read' }));
      const byte = await WS.fs.withIdentity(effective, () => WS.fs.readHandleByte(handle, 0));
      req.ok = byte >= 0;
    } catch (e) {
      req.ok = false; req.code = (e && e.code) || 'AccessDenied';
    } finally {
      if (handle) { WS.fs.closeHandle(handle); }
      req.handleClosed = true;
      if (mode === 'client') thread.token = null;
      req.reverted = true;
      req.stages.push({ stage: 'reverted', processSid: req.processSid, effectiveSid: req.processSid });
    }
    recordImpersonation('request', client + ':' + mode, req.ok, effective,
      { requestId: req.id, effectiveName: req.effectiveName });
    publishImpersonationLab();
    return { ok: req.ok, lines: [
      `Request #${req.id} client=${client} mode=${mode} effective=${req.effectiveName} SID=${req.effectiveSid} result=${req.ok ? 'ALLOWED' : 'DENIED'} process=DocService reverted=true handleClosed=true`] };
  }
  async function runImpersonationLevels() {
    ensureImpersonationLab();
    impersonationLevels = [];
    for (const level of ['Anonymous', 'Identification', 'Impersonation', 'Delegation']) {
      if (level === 'Anonymous') {
        impersonationLevels.push({ level, identifyOk: false, identifyName: null,
          localReadOk: false, remoteOk: false, code: 'AnonymousIdentityUnavailable' });
        continue;
      }
      const r = await runImpersonationRequest({ client: 'alice', mode: 'client', level });
      impersonationLevels.push({ level, identifyOk: true, identifyName: 'alice',
        localReadOk: r.ok, remoteOk: false,
        remoteCode: level === 'Delegation' ? 'DelegationNotConfigured' : 'LocalOnly',
        code: r.ok ? null : 'BadImpersonationLevel' });
    }
    recordImpersonation('level-raise', 'Identification->Impersonation', false, WS.session,
      { code: 'BadImpersonationLevel' });
    publishImpersonationLab();
    return { ok: true, lines: impersonationLevels.map(l =>
      `${l.level}: identify=${l.identifyOk ? l.identifyName : 'no'} localRead=${l.localReadOk} remote=${l.remoteOk}${l.code ? ' code=' + l.code : ''}`) };
  }
  function runImpersonationPrivileges() {
    ensureImpersonationLab();
    const doc = impersonationIdentity('docservice');
    const state = name => {
      const p = doc.uac.currentToken.privileges.find(x => x.name === name);
      return p ? (p.enabled ? 'Enabled' : 'Disabled') : 'Absent';
    };
    impersonationPrivileges = {
      service: { SeImpersonatePrivilege: state('SeImpersonatePrivilege'),
        SeAssignPrimaryTokenPrivilege: state('SeAssignPrimaryTokenPrivilege'),
        SeIncreaseQuotaPrivilege: state('SeIncreaseQuotaPrivilege') },
      assignment: effectiveUserRights()
    };
    recordImpersonation('privileges', 'DocService', true, doc);
    publishImpersonationLab();
    return { ok: true, lines: [
      'DocService SeImpersonatePrivilege=' + impersonationPrivileges.service.SeImpersonatePrivilege,
      'DocService SeAssignPrimaryTokenPrivilege=' + impersonationPrivileges.service.SeAssignPrimaryTokenPrivilege,
      'DocService SeIncreaseQuotaPrivilege=' + impersonationPrivileges.service.SeIncreaseQuotaPrivilege,
      'SeImpersonatePrivilege assignment=' + (impersonationPrivileges.assignment.SeImpersonatePrivilege || []).join(',')] };
  }
  function runImpersonationDuplicate() {
    ensureImpersonationLab();
    const source = impersonationTokenFor('alice', 'Impersonation');
    const copy = { ...source, tokenSids: source.tokenSids.slice(),
      tokenIdLuid: { lowPart: 0xB000 + (++tokenSeq), highPart: 0 } };
    impersonationDuplicate = { source, copy, queryOnlyDuplicateOk: false,
      raiseLevelOk: false, childProcessUser: 'DocService' };
    recordImpersonation('duplicate', 'alice', true, impersonationIdentity('alice'));
    publishImpersonationLab();
    return { ok: true, lines: [
      `Source SID=${source.principalSid} AuthenticationId=${source.authenticationId.lowPart} TokenId=${source.tokenIdLuid.lowPart} Type=Impersonation Level=Impersonation`,
      `Copy   SID=${copy.principalSid} AuthenticationId=${copy.authenticationId.lowPart} TokenId=${copy.tokenIdLuid.lowPart} Type=Impersonation Level=Impersonation`,
      'TOKEN_QUERY-only handle duplicate: DENIED (TOKEN_DUPLICATE required)',
      'Raise Identification copy to Impersonation: DENIED',
      'Ordinary CreateProcess from impersonating thread: child primary token=DocService'] };
  }
  async function runImpersonationInvestigate() {
    ensureImpersonationLab();
    const a = await runImpersonationRequest({ client: 'alice', mode: 'client' });
    const b = await runImpersonationRequest({ client: 'bob', mode: 'client' });
    const thread = impersonationThreads[0];
    thread.token = impersonationTokenFor('alice', 'Impersonation');
    const blocked = thread.token.principalName.toLowerCase() !== 'bob';
    thread.token = null;
    const alice = impersonationIdentity('alice');
    thread.token = impersonationTokenFor('alice', 'Impersonation');
    let handle = null, after = false, closed = false;
    try {
      handle = await WS.fs.withIdentity(alice, () =>
        WS.fs.openHandle(IMP_REPORT, null, { access: 'read', share: 'Read' }));
      thread.token = null; // RevertToSelf does not close the handle
      after = WS.fs.readHandleByte(handle, 0) >= 0;
    } catch (e) { after = false; }
    finally {
      thread.token = null;
      if (handle) closed = WS.fs.closeHandle(handle);
    }
    impersonationInvestigate = {
      a: { ok: a.ok, reverted: true }, b: { ok: b.ok, reverted: true },
      c: { blocked, readAttempted: false, cleaned: thread.token === null },
      handleAfterRevertRead: after, handleClosed: closed
    };
    recordImpersonation('investigate', 'A/B/C', blocked && after, WS.session);
    publishImpersonationLab();
    return { ok: blocked && after, lines: [
      'A alice impersonated read=ALLOWED reverted=true',
      'B bob impersonated read=DENIED reverted=true',
      'C bob request found residual alice thread token: BLOCKED before read, cleaned=true',
      'Handle opened as alice, after RevertToSelf read=' + after + ', then closed=' + closed] };
  }
  function closeImpersonationRequests() {
    for (const t of impersonationThreads) t.token = null;
    impersonationClosed = true;
    recordImpersonation('close-requests', 'all', true, WS.session);
    publishImpersonationLab();
    return { ok: true, lines: ['Requests closed; thread tokens=(none); open handles=0'] };
  }
  function impersonationState() {
    ensureImpersonationLab();
    const doc = impersonationIdentity('docservice');
    const svc = WS.svc && WS.svc.get ? WS.svc.get('WinLabDocService') : null;
    const pid = svc && WS.proc && WS.proc.pidOfService ? WS.proc.pidOfService('WinLabDocService') : 0;
    const admin = WS.sam.users().find(u => u.name.toLowerCase() === 'labadmin');
    const auditReader = { loggedIn: true, user: 'labadmin', principalName: 'labadmin',
      principalSid: admin && admin.sid, accountAuthority: 'local',
      tokenSids: [BUILTIN_ADMINISTRATORS_SID, admin && admin.sid].filter(Boolean),
      uac: { currentToken: { tokenSids: [BUILTIN_ADMINISTRATORS_SID],
        denyOnlySids: [], integrityLevel: 'High', isElevated: true,
        privileges: [{ name: 'SeSecurityPrivilege', enabled: true }] } } };
    let report = null;
    try {
      report = WS.fs.withIdentitySync(auditReader,
        () => WS.fs.getSecurity(IMP_REPORT, null, { audit: true }));
    } catch (e) { report = null; }
    const events = WS.evt && WS.evt.list ? WS.evt.list('Security')
      .filter(e => [4656, 4663].includes(e.id))
      .map(e => ({ record: e.record, id: e.id, time: e.time, level: e.level, data: e.data || {} })) : [];
    return {
      audit: impersonationAudit.slice(-400),
      requests: impersonationRequests.slice(-100),
      users: WS.sam.users().map(u => ({ name: u.name, sid: u.sid, enabled: !!u.enabled })),
      report, reportPresent: !!(WS.fs && WS.fs.exists && WS.fs.exists(IMP_REPORT)),
      service: svc ? { name: svc.name, status: svc.status, startName: svc.logon,
        processId: pid, processUser: 'DocService',
        primaryToken: doc ? { principalName: doc.principalName, principalSid: doc.principalSid,
          tokenType: 'Primary', authenticationId: doc.authenticationId,
          tokenIdLuid: doc.uac.currentToken.tokenIdLuid,
          tokenSids: doc.uac.currentToken.tokenSids,
          privileges: doc.uac.currentToken.privileges.map(p => ({ name: p.name, enabled: !!p.enabled })) } : null } : null,
      threads: impersonationThreads.map(t => ({ id: t.id, tid: t.tid, token: t.token,
        effectiveName: t.token ? t.token.principalName : 'DocService' })),
      levels: impersonationLevels, duplicate: impersonationDuplicate,
      privileges: impersonationPrivileges, investigate: impersonationInvestigate,
      events, auditPolicy: WS.evt && WS.evt.auditSubcategoryMode
        ? WS.evt.auditSubcategoryMode('File System') : null,
      openHandles: 0, requestsClosed: impersonationClosed
    };
  }
  function publishImpersonationLab() {
    try {
      if (!isImpersonationLab()) return;
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine(); if (!m) return;
      m.setVolatile('lab.impersonation', impersonationState());
    } catch (e) { /* checker snapshot best-effort */ }
  }
  if (WS.store && WS.store.on) WS.store.on('change:fs', publishImpersonationLab);
  function recordImpersonation(action, detail, ok, identity, extra = {}) {
    if (!isImpersonationLab()) return;
    impersonationAudit.push({ action, detail: detail || null, ok: !!ok,
      at: new Date().toISOString(), ...tokenFacts(identity || WS.session), ...extra });
    if (impersonationAudit.length > 600) impersonationAudit.splice(0, impersonationAudit.length - 600);
    publishImpersonationLab();
  }

  WS.sec = {
    LOGON_TYPES, policy, checkPassword, cacheDomainLogon, verifyCachedDomainLogon, memberLogonTokenSids,
    createLogonSessionId, createUacTokenPair, requestElevation, uacPolicy, elevationAudit, tokenPrivileges: resolveTokenPrivileges,
    adjustTokenPrivilege, adjustTokenPrivileges, effectiveUserRights,
    recordPrivilegeQuery, publishPrivilegeLab, runAdjustDemo, runTraverseDemo,
    runBackupDemo, servicePrivilegeContexts, samLogonIdentity,
    PRIVILEGE_LUIDS, PRIVILEGE_DESCRIPTIONS,
    authorizeServicePrimaryToken, recordLsa, publishLsaLab, lsaState, lsaLogon, lsaLaunch, recordLsaLogonEvent, recordTokenQuery, publishTokenLab, runImpersonationDemo, adjustOwnPrivilege, tokenFacts,
    recordLogonType, ensureLogonTypesLab, logonTypesState, publishLogonTypesLab, logonTypeLogon,
    connectSmbShare, closeSmbShare, accessSmbFromIdentity, connectRdp, disconnectRdp, logoffRdp,
    recordLogonSession, ensureLogonSessionLab, logonSessionState, publishLogonSessionLab,
    recordImpersonation, ensureImpersonationLab, impersonationState, publishImpersonationLab,
    runImpersonationRequest, runImpersonationLevels, runImpersonationPrivileges,
    runImpersonationDuplicate, runImpersonationInvestigate, closeImpersonationRequests,
    logoffCurrentSession, cimLogonSessions,
    newCredentialsLogon, batchLogon, serviceLogonStart, serviceLogonStop, endLogonContext,
    smbConnections: () => smbConnections.filter(c => c.state === 'Connected').map(c => ({ ...c })),
    rdpSessions: () => rdpSessions.filter(s => s.state !== 'LoggedOff').map(s => ({ ...s })),
    createServiceImpersonationToken, authorizeImpersonatedLocalAccess,
    beginServiceThreadImpersonation, endServiceThreadImpersonation,
    currentServiceThreadToken, clearServiceThreadImpersonation, withServiceThreadImpersonation,
    userRightAllows(allowRight, denyRight, principalGroups = [], defaultAllowedGroups = null) {
      const rights = WS.store.machineDomain('security').userRights || {};
      const normalize = value => String(value || '').replace(/^[*]/, '').toLowerCase();
      const token = new Set(principalGroups.map(normalize));
      const denied = rights[denyRight];
      if (Array.isArray(denied) && denied.some(value => token.has(normalize(value)))) return false;
      const allowed = Array.isArray(rights[allowRight]) ? rights[allowRight] : defaultAllowedGroups;
      if (Array.isArray(allowed) && !allowed.some(value => token.has(normalize(value)))) return false;
      return true;
    },
    /**
     * Apply the user-right boundary for an already authenticated principal.
     * This does not authenticate credentials or create a logon session.
     */
    authorizeLogonType(identity, requestedType) {
      const typeName = logonTypeName(requestedType);
      const logonType = typeName ? LOGON_TYPES[typeName] : null;
      if (!identity || typeof identity.principalSid !== 'string' || !identity.principalSid || !logonType) {
        return { ok: false, code: 'InvalidLogonIdentity', reason: 'An authenticated principal and supported Windows logon type are required.' };
      }
      const supplied = Array.isArray(identity.tokenSids) ? identity.tokenSids : [identity.principalSid];
      const accountSids = identity.accountAuthority === 'domain' && !WS.sys.isDC()
        ? memberLogonTokenSids(supplied)
        : [...new Set([identity.principalSid, ...supplied].filter(Boolean))];
      // LSA adds well-known logon groups to the token according to the
      // authentication package / logon type. They are not account authority.
      const tokenSids = [...new Set([
        ...accountSids, 'S-1-1-0', 'S-1-5-11', ...(LOGON_GROUP_SIDS[typeName] || [])
      ])];
      const policy = LOGON_TYPE_POLICIES[typeName];
      if (!policy) {
        return { ok: true, code: 'NoUserRightCheck', reason: 'not-applicable',
          logonType, logonTypeName: typeName, principalSid: identity.principalSid, tokenSids };
      }
      const allowed = WS.sec.userRightAllows(
        policy.allow, policy.deny, tokenSids, policy.defaultAllowedGroups || null
      );
      if (!allowed) {
        const rights = WS.store.machineDomain('security').userRights || {};
        const denied = Array.isArray(rights[policy.deny])
          && rights[policy.deny].some(value => tokenSids.some(sid => String(sid).replace(/^[*]/, '').toLowerCase() === String(value).replace(/^[*]/, '').toLowerCase()));
        return {
          ok: false, code: denied ? 'LogonTypeDenied' : 'LogonTypeNotAllowed',
          reason: denied ? 'denied' : 'not-allowed',
          logonType, logonTypeName: typeName, principalSid: identity.principalSid,
          tokenSids, userRight: denied ? policy.deny : policy.allow
        };
      }
      return {
        ok: true, code: 'Allowed', reason: 'allowed',
        logonType, logonTypeName: typeName, principalSid: identity.principalSid,
        tokenSids, userRight: policy.allow
      };
    },
    setPolicy(props) {
      const p = WS.store.machineDomain('security').policy;
      for (const k of Object.keys(p)) if (k in props) p[k] = typeof p[k] === 'boolean' ? !!props[k] : Math.max(0, +props[k] || 0);
      WS.store.changed('security');
      return { ok: true };
    }
  };

  /* ---------------------------------------------------------------- firewall */
  // [Name, DisplayName, Group, Direction, Protocol, LocalPort, Enabled, Profile]
  const BASE_RULES = [
    ['CoreNet-DHCP-In', 'Core Networking - Dynamic Host Configuration Protocol (DHCP-In)', 'Core Networking', 'Inbound', 'UDP', '68', true],
    ['CoreNet-DHCP-Out', 'Core Networking - Dynamic Host Configuration Protocol (DHCP-Out)', 'Core Networking', 'Outbound', 'UDP', '67', true],
    ['CoreNet-DNS-Out-UDP', 'Core Networking - DNS (UDP-Out)', 'Core Networking', 'Outbound', 'UDP', 'Any', true],
    ['CoreNet-ICMP4-DUFRAG-In', 'Core Networking - Destination Unreachable Fragmentation Needed (ICMPv4-In)', 'Core Networking', 'Inbound', 'ICMPv4', 'Any', true],
    ['CoreNet-IPv6-In', 'Core Networking - IPv6 (IPv6-In)', 'Core Networking', 'Inbound', 'IPv6', 'Any', true],
    ['CoreNet-Diag-ICMP4-EchoRequest-In', 'Core Networking Diagnostics - ICMP Echo Request (ICMPv4-In)', 'Core Networking Diagnostics', 'Inbound', 'ICMPv4', 'Any', false],
    ['CoreNet-Diag-ICMP4-EchoRequest-Out', 'Core Networking Diagnostics - ICMP Echo Request (ICMPv4-Out)', 'Core Networking Diagnostics', 'Outbound', 'ICMPv4', 'Any', false],
    ['FPS-ICMP4-ERQ-In', 'File and Printer Sharing (Echo Request - ICMPv4-In)', 'File and Printer Sharing', 'Inbound', 'ICMPv4', 'Any', false],
    ['FPS-ICMP6-ERQ-In', 'File and Printer Sharing (Echo Request - ICMPv6-In)', 'File and Printer Sharing', 'Inbound', 'ICMPv6', 'Any', false],
    ['FPS-SMB-In-TCP', 'File and Printer Sharing (SMB-In)', 'File and Printer Sharing', 'Inbound', 'TCP', '445', false],
    ['FPS-NB_Session-In-TCP', 'File and Printer Sharing (NB-Session-In)', 'File and Printer Sharing', 'Inbound', 'TCP', '139', false],
    ['FPS-NB_Name-In-UDP', 'File and Printer Sharing (NB-Name-In)', 'File and Printer Sharing', 'Inbound', 'UDP', '137', false],
    ['FPS-NB_Datagram-In-UDP', 'File and Printer Sharing (NB-Datagram-In)', 'File and Printer Sharing', 'Inbound', 'UDP', '138', false],
    ['FPS-SpoolSvc-In-TCP', 'File and Printer Sharing (Spooler Service - RPC)', 'File and Printer Sharing', 'Inbound', 'TCP', 'RPC', false],
    ['RemoteDesktop-UserMode-In-TCP', 'Remote Desktop - User Mode (TCP-In)', 'Remote Desktop', 'Inbound', 'TCP', '3389', false],
    ['RemoteDesktop-UserMode-In-UDP', 'Remote Desktop - User Mode (UDP-In)', 'Remote Desktop', 'Inbound', 'UDP', '3389', false],
    ['RemoteDesktop-Shadow-In-TCP', 'Remote Desktop - Shadow (TCP-In)', 'Remote Desktop', 'Inbound', 'TCP', 'Any', false],
    ['WINRM-HTTP-In-TCP', 'Windows Remote Management (HTTP-In)', 'Windows Remote Management', 'Inbound', 'TCP', '5985', true, 'Domain, Private'],
    ['WINRM-HTTP-In-TCP-PUBLIC', 'Windows Remote Management (HTTP-In)', 'Windows Remote Management', 'Inbound', 'TCP', '5985', true, 'Public'],
    ['WMI-WINMGMT-In-TCP', 'Windows Management Instrumentation (WMI-In)', 'Windows Management Instrumentation (WMI)', 'Inbound', 'TCP', 'Any', false],
    ['WMI-RPCSS-In-TCP', 'Windows Management Instrumentation (DCOM-In)', 'Windows Management Instrumentation (WMI)', 'Inbound', 'TCP', '135', false],
    ['RemoteEventLogSvc-In-TCP', 'Remote Event Log Management (RPC)', 'Remote Event Log Management', 'Inbound', 'TCP', 'RPC', false],
    ['RemoteSvcAdmin-In-TCP', 'Remote Service Management (RPC)', 'Remote Service Management', 'Inbound', 'TCP', 'RPC', false],
    ['RemoteTask-In-TCP', 'Remote Scheduled Tasks Management (RPC)', 'Remote Scheduled Tasks Management', 'Inbound', 'TCP', 'RPC', false],
    ['RVM-VDS-In-TCP', 'Remote Volume Management - Virtual Disk Service (RPC)', 'Remote Volume Management', 'Inbound', 'TCP', 'RPC', false],
    ['RemoteFwAdmin-In-TCP', 'Windows Defender Firewall Remote Management (RPC)', 'Windows Defender Firewall Remote Management', 'Inbound', 'TCP', 'RPC', false],
    ['MsMpEng-In', 'Microsoft Defender Antivirus (MsMpEng)', 'Microsoft Defender Antivirus', 'Inbound', 'Any', 'Any', true]
  ];
  /** Rule groups that a role adds (enabled) when it is installed. */
  const FEATURE_RULES = {
    'Web-Server': [
      ['IIS-WebServerRole-HTTP-In-TCP', 'World Wide Web Services (HTTP Traffic-In)', 'World Wide Web Services (HTTP)', 'Inbound', 'TCP', '80', true],
      ['IIS-WebServerRole-HTTPS-In-TCP', 'World Wide Web Services (HTTPS Traffic-In)', 'Secure World Wide Web Services (HTTPS)', 'Inbound', 'TCP', '443', true]
    ],
    DNS: [
      ['DNSSrv-TCP-In', 'DNS (TCP, Incoming)', 'DNS Service', 'Inbound', 'TCP', '53', true],
      ['DNSSrv-UDP-In', 'DNS (UDP, Incoming)', 'DNS Service', 'Inbound', 'UDP', '53', true],
      ['DNSSrv-RPC-TCP-In', 'RPC (TCP, Incoming)', 'DNS Service', 'Inbound', 'TCP', 'RPC', true]
    ],
    DHCP: [
      ['DHCPServer-v4-UDP-In', 'DHCP Server v4 (UDP-In)', 'DHCP Server', 'Inbound', 'UDP', '67', true],
      ['DHCPServer-v6-UDP-In', 'DHCP Server v6 (UDP-In)', 'DHCP Server', 'Inbound', 'UDP', '547', true],
      ['DHCPServer-RPC-In', 'DHCP Server (RPC-In)', 'DHCP Server Management', 'Inbound', 'TCP', 'RPC', true]
    ],
    'Hyper-V': [['VIRT-HVRHTTPL-In-TCP-NoScope', 'Hyper-V Replica HTTP Listener (TCP-In)', 'Hyper-V Replica HTTP', 'Inbound', 'TCP', '80', false]],
    'FS-FileServer': []
  };
  /** Added by the AD DS promotion plugin. */
  const ADDS_RULES = [
    ['ADDS-LDAP-TCP-In', 'Active Directory Domain Controller - LDAP (TCP-In)', 'Active Directory Domain Services', 'Inbound', 'TCP', '389', true],
    ['ADDS-LDAP-UDP-In', 'Active Directory Domain Controller - LDAP (UDP-In)', 'Active Directory Domain Services', 'Inbound', 'UDP', '389', true],
    ['ADDS-LDAPS-TCP-In', 'Active Directory Domain Controller - Secure LDAP (TCP-In)', 'Active Directory Domain Services', 'Inbound', 'TCP', '636', true],
    ['ADDS-LDAPGC-TCP-In', 'Active Directory Domain Controller - LDAP for Global Catalog (TCP-In)', 'Active Directory Domain Services', 'Inbound', 'TCP', '3268', true],
    ['ADDS-SAMLSA-NP-TCP-In', 'Active Directory Domain Controller - SAM/LSA (NP-TCP-In)', 'Active Directory Domain Services', 'Inbound', 'TCP', '445', true],
    ['ADDS-RPC-TCP-In', 'Active Directory Domain Controller (RPC)', 'Active Directory Domain Services', 'Inbound', 'TCP', 'RPC', true],
    ['ADDS-ICMP4-In', 'Active Directory Domain Controller - Echo Request (ICMPv4-In)', 'Active Directory Domain Services', 'Inbound', 'ICMPv4', 'Any', true],
    ['ADWS-TCP-In', 'Active Directory Web Services (TCP-In)', 'Active Directory Web Services', 'Inbound', 'TCP', '9389', true],
    ['KDC-TCP-In', 'Kerberos Key Distribution Center (TCP-In)', 'Kerberos Key Distribution Center', 'Inbound', 'TCP', '88', true],
    ['KDC-UDP-In', 'Kerberos Key Distribution Center (UDP-In)', 'Kerberos Key Distribution Center', 'Inbound', 'UDP', '88', true]
  ];
  /** ICMP type:code of the predefined ICMP rules (8 = Echo Request, i.e. ping; 3:4 = Fragmentation Needed). */
  const ICMP_TYPES = { 'CoreNet-ICMP4-DUFRAG-In': '3:4', 'CoreNet-Diag-ICMP4-EchoRequest-In': '8:*', 'CoreNet-Diag-ICMP4-EchoRequest-Out': '8:*', 'FPS-ICMP4-ERQ-In': '8:*', 'FPS-ICMP6-ERQ-In': '128:*', 'ADDS-ICMP4-In': '8:*' };
  /** [program, service] of predefined rules. A program rule without a port only matches traffic for that program (see allows). */
  const SVCHOST = '%SystemRoot%\\system32\\svchost.exe';
  const PROGRAMS = {
    'MsMpEng-In': ['%ProgramData%\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\MsMpEng.exe'],
    'RemoteDesktop-UserMode-In-TCP': [SVCHOST, 'TermService'], 'RemoteDesktop-UserMode-In-UDP': [SVCHOST, 'TermService'], 'RemoteDesktop-Shadow-In-TCP': ['%SystemRoot%\\system32\\RdpSa.exe'],
    'FPS-SMB-In-TCP': ['System'], 'FPS-NB_Session-In-TCP': ['System'], 'WMI-WINMGMT-In-TCP': [SVCHOST, 'winmgmt'],
    'DNSSrv-TCP-In': ['%systemroot%\\System32\\dns.exe'], 'DNSSrv-UDP-In': ['%systemroot%\\System32\\dns.exe']
  };
  const mkRule = ([name, displayName, group, direction, protocol, localPort, enabled, profile]) =>
    ({ name, displayName, group, direction, protocol, localPort, remotePort: 'Any', remoteAddress: profile === 'Public' && /WINRM/.test(name) ? 'LocalSubnet' : 'Any', localAddress: 'Any',
      program: PROGRAMS[name] ? PROGRAMS[name][0] : 'Any', service: PROGRAMS[name] && PROGRAMS[name][1] ? PROGRAMS[name][1] : 'Any', action: 'Allow', enabled: !!enabled, profile: profile || 'Any',
      builtin: true, description: '', edgeTraversal: 'Block', ...(ICMP_TYPES[name] ? { icmpType: ICMP_TYPES[name] } : {}) });

  const LOG_FILE = '%systemroot%\\system32\\LogFiles\\Firewall\\pfirewall.log';
  const defaultProfile = () => ({ enabled: true, inbound: 'Block', outbound: 'Allow', blockAll: false, notify: false, logDropped: false, logAllowed: false, logFile: LOG_FILE, logMaxKB: 4096 });
  WS.store.init('firewall', s => {
    s.firewall = { networkCategory: 'Public', profiles: { Domain: defaultProfile(), Private: defaultProfile(), Public: defaultProfile() }, rules: BASE_RULES.map(mkRule) };
  });

  const FW = () => WS.store.machineDomain('firewall');
  const PROFILES = ['Domain', 'Private', 'Public'];
  /** A profile with the newer settings filled in (older saved states lack them). */
  function profile(name) {
    const n = PROFILES.find(p => ieq(p, name));
    const p = n && FW().profiles[n];
    if (!p) return null;
    for (const [k, v] of Object.entries(defaultProfile())) if (!(k in p)) p[k] = v;
    return p;
  }
  /** Fields newer than some saved rules. */
  const ruleDefaults = r => ({ localAddress: 'Any', remotePort: 'Any', remoteAddress: 'Any', program: 'Any', service: 'Any', edgeTraversal: 'Block', description: '', group: '', ...r });
  const ADDR_WORDS = ['LocalSubnet', 'DNS', 'DHCP', 'WINS', 'DefaultGateway', 'Internet', 'Intranet', 'IntranetRemoteAccess', 'PlayToDevice'];
  const isIp4 = x => /^\d{1,3}(\.\d{1,3}){3}$/.test(x) && x.split('.').every(n => +n <= 255);
  /** One scope entry: Any, a keyword, an IPv4 address, subnet (a.b.c.d/nn or /mask) or range (a-b). */
  function validAddr(x) {
    x = String(x).trim();
    if (ieq(x, 'Any') || ADDR_WORDS.some(w => ieq(w, x))) return true;
    if (isIp4(x)) return true;
    const sub = x.match(/^([\d.]+)\/([\d.]+)$/);
    if (sub) return isIp4(sub[1]) && (/^\d+$/.test(sub[2]) ? +sub[2] <= 32 : isIp4(sub[2]));
    const rng = x.match(/^([\d.]+)-([\d.]+)$/);
    if (rng) return isIp4(rng[1]) && isIp4(rng[2]) && U.ipToInt(rng[1]) <= U.ipToInt(rng[2]);
    return /^[0-9a-f:]+(\/\d+)?$/i.test(x) && x.includes(':');
  }
  const normAddr = v => { const list = [].concat(v == null || v === '' ? 'Any' : v).flatMap(x => String(x).split(',')).map(x => x.trim()).filter(Boolean); return list.some(x => ieq(x, 'Any')) || !list.length ? 'Any' : list.map(x => ADDR_WORDS.find(w => ieq(w, x)) || x).join(','); };
  /** 'Any', 'Domain, Private', ['Public']... -> the canonical "Domain, Private" string ('Any' when all three). */
  function normProfile(v) {
    if (v == null || ieq(v, 'Any') || ieq(v, 'All')) return 'Any';
    const set = new Set([].concat(v).flatMap(x => String(x).split(/[,\s]+/)).filter(Boolean).map(x => PROFILES.find(p => ieq(p, x.trim())) || '?'));
    if (set.has('?')) return null;
    if (!set.size) return null;
    return set.size === 3 ? 'Any' : PROFILES.filter(p => set.has(p)).join(', ');
  }
  /** Does a rule's scope (a remoteAddress / localAddress list) include ip? */
  function inScope(scope, ip) {
    if (!scope || ieq(scope, 'Any') || !ip) return true;
    const me = WS.net.adapter();
    return String(scope).split(',').some(x => {
      x = x.trim();
      if (ieq(x, 'LocalSubnet')) return !!me.ip && U.inSubnet(ip, me.ip, me.prefix);
      if (ieq(x, 'DefaultGateway')) return ip === me.gateway;
      if (ieq(x, 'DNS')) return (me.dnsServers || []).includes(ip);
      if (ieq(x, 'Intranet') || ieq(x, 'DHCP') || ieq(x, 'WINS')) return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);
      if (ieq(x, 'Internet')) return !/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(ip);
      const sub = x.match(/^([\d.]+)\/([\d.]+)$/);
      if (sub) return U.inSubnet(ip, sub[1], /^\d+$/.test(sub[2]) ? +sub[2] : U.maskToPrefix(sub[2]));
      const rng = x.match(/^([\d.]+)-([\d.]+)$/);
      if (rng) return U.ipToInt(ip) >= U.ipToInt(rng[1]) && U.ipToInt(ip) <= U.ipToInt(rng[2]);
      return x === ip;
    });
  }
  const portMatch = (spec, port) => spec == null || spec === 'Any' || port == null || String(spec).split(',').some(x => { const [a, b] = x.trim().split('-').map(Number); return port >= a && port <= (b || a); });
  function findRules(nameOrDisplay) {
    const re = /[*?]/.test(nameOrDisplay) ? U.wildcardToRegex(nameOrDisplay) : null;
    return FW().rules.filter(r => re ? (re.test(r.name) || re.test(r.displayName)) : (ieq(r.name, nameOrDisplay) || ieq(r.displayName, nameOrDisplay)));
  }
  function addRules(defs) {
    for (const d of defs) if (!FW().rules.some(r => r.name === d[0])) FW().rules.push(mkRule(d));
    WS.store.changed('firewall');
  }
  const VALID_PROTO = ['TCP', 'UDP', 'ICMPv4', 'ICMPv6', 'Any'];
  /** Port lists: Any, numbers and ranges; local ports of predefined rules can also be RPC keywords. */
  const validPorts = (p, remote) => p === 'Any' || (!remote && ['RPC', 'RPC-EPMap', 'IPHTTPS', 'Teredo', 'PlayToDiscovery'].includes(p)) || String(p).split(',').every(x => /^\d+(-\d+)?$/.test(x.trim()) && x.split('-').every(n => +n >= 0 && +n <= 65535));

  WS.fw = {
    profiles: () => FW().profiles,
    /** The profile in use: Domain on a DC, otherwise the network category (Public until changed). */
    activeProfile: () => WS.sys.isDC() ? 'Domain' : FW().networkCategory,
    setNetworkCategory(cat) {
      if (!['Public', 'Private'].includes(cat)) return { ok: false, error: `Unable to set NetworkCategory to '${cat}'.` };
      if (WS.sys.isDC()) return { ok: false, error: 'Unable to set NetworkCategory to \'' + cat + '\'. This could be due to one of the following reasons: 1) The network is a domain-authenticated network.' };
      FW().networkCategory = cat; WS.store.changed('firewall'); return { ok: true };
    },
    /** setProfile(name, { enabled, inbound: 'Block'|'Allow', blockAll, outbound, notify, logDropped, logAllowed, logFile, logMaxKB }) */
    setProfile(name, props) {
      const p = profile(name);
      if (!p) return { ok: false, error: `The profile '${name}' was not found.` };
      if ('logMaxKB' in props && !(Number.isInteger(+props.logMaxKB) && +props.logMaxKB >= 1 && +props.logMaxKB <= 32767)) return { ok: false, error: 'The log file size limit must be between 1 and 32767 KB.' };
      if ('logFile' in props && !String(props.logFile || '').trim()) return { ok: false, error: 'Specify a name for the log file.' };
      for (const k of ['enabled', 'notify', 'logDropped', 'logAllowed', 'blockAll']) if (k in props) p[k] = !!props[k];
      if (props.inbound) p.inbound = props.inbound === 'Allow' ? 'Allow' : 'Block';
      if (props.outbound) p.outbound = props.outbound === 'Block' ? 'Block' : 'Allow';
      if ('logFile' in props) p.logFile = String(props.logFile).trim();
      if ('logMaxKB' in props) p.logMaxKB = +props.logMaxKB;
      WS.store.changed('firewall');
      return { ok: true };
    },
    profile,
    /** setRule(name, { displayName, description, enabled, action, profile, protocol, localPort, remotePort, localAddress, remoteAddress, program, service, edgeTraversal })
     *  (Set-NetFirewallRule and the rule Properties sheet). Everything is validated before anything changes. */
    setRule(name, props) {
      const r = FW().rules.find(x => x.name === name) || findRules(name)[0];
      if (!r) return { ok: false, code: 'NotFound', error: `No MSFT_NetFirewallRule objects found with property 'Name' equal to '${name}'. Verify the value of the property and retry.` };
      const next = { ...ruleDefaults(r), ...r };
      if ('displayName' in props) { const d = String(props.displayName || '').trim(); if (!d) return { ok: false, error: 'The rule must have a name.' }; next.displayName = d; }
      if ('description' in props) next.description = String(props.description || '');
      if ('enabled' in props) next.enabled = !!props.enabled;
      if ('action' in props) next.action = props.action === 'Block' ? 'Block' : 'Allow';
      if ('profile' in props) { const p = normProfile(props.profile); if (!p) return { ok: false, error: 'Select at least one profile.' }; next.profile = p; }
      if ('protocol' in props) { const p = VALID_PROTO.find(x => ieq(x, props.protocol)); if (!p) return { ok: false, error: `The protocol '${props.protocol}' is not valid.` }; next.protocol = p; }
      for (const k of ['localPort', 'remotePort']) if (k in props) next[k] = props[k] == null || props[k] === '' ? 'Any' : [].concat(props[k]).join(',').replace(/\s+/g, '');
      if (!['TCP', 'UDP'].includes(next.protocol)) { next.localPort = 'Any'; next.remotePort = 'Any'; }
      if (!validPorts(next.localPort) || !validPorts(next.remotePort, true)) return { ok: false, error: 'The port is not valid. Specify a port number or range between 0 and 65535.' };
      for (const k of ['localAddress', 'remoteAddress']) if (k in props) {
        const v = normAddr(props[k]);
        if (v !== 'Any' && !v.split(',').every(validAddr)) return { ok: false, error: `The IP address ${v.split(',').find(x => !validAddr(x))} is not valid.` };
        next[k] = v;
      }
      if ('program' in props) next.program = String(props.program || '').trim() || 'Any';
      if ('service' in props) next.service = String(props.service || '').trim() || 'Any';
      if ('edgeTraversal' in props) { const e = ['Block', 'Allow', 'DeferToUser', 'DeferToApp'].find(x => ieq(x, props.edgeTraversal)); if (!e) return { ok: false, error: 'The edge traversal setting is not valid.' }; next.edgeTraversal = e; }
      Object.assign(r, next);
      WS.store.changed('firewall');
      return { ok: true, rule: r };
    },
    rules: (filter = {}) => FW().rules.filter(r => (!filter.direction || r.direction === filter.direction) && (!filter.group || ieq(r.group, filter.group)) && (filter.enabled == null || r.enabled === filter.enabled)),
    find: findRules,
    setEnabled(nameOrDisplay, enabled) {
      const rs = findRules(nameOrDisplay);
      if (!rs.length) return { ok: false, code: 'NotFound', error: `No MSFT_NetFirewallRule objects found with property 'DisplayName' equal to '${nameOrDisplay}'.` };
      rs.forEach(r => { r.enabled = !!enabled; });
      WS.store.changed('firewall');
      return { ok: true, count: rs.length };
    },
    setGroupEnabled(group, enabled) {
      const rs = FW().rules.filter(r => ieq(r.group, group));
      if (!rs.length) return { ok: false, code: 'NotFound', error: `No MSFT_NetFirewallRule objects found with property 'DisplayGroup' equal to '${group}'.` };
      rs.forEach(r => { r.enabled = !!enabled; });
      WS.store.changed('firewall');
      return { ok: true, count: rs.length };
    },
    /** New-NetFirewallRule: { displayName, direction, action, protocol, localPort, remoteAddress, program, profile, enabled, description, group } */
    newRule(def) {
      const displayName = String(def.displayName || '').trim();
      if (!displayName) return { ok: false, error: 'The rule must have a name.' };
      const protocol = VALID_PROTO.find(p => ieq(p, def.protocol || 'Any'));
      if (!protocol) return { ok: false, error: `The protocol '${def.protocol}' is not valid.` };
      const localPort = def.localPort == null || def.localPort === '' ? 'Any' : [].concat(def.localPort).join(',').replace(/\s+/g, '');
      const remotePort = def.remotePort == null || def.remotePort === '' ? 'Any' : [].concat(def.remotePort).join(',').replace(/\s+/g, '');
      if ((localPort !== 'Any' || remotePort !== 'Any') && !['TCP', 'UDP'].includes(protocol)) return { ok: false, error: 'The port number is only valid for the TCP and UDP protocols.' };
      if (!validPorts(localPort) || !validPorts(remotePort, true)) return { ok: false, error: 'The port is not valid. Specify a port number or range between 0 and 65535.' };
      const profile = normProfile(def.profile);
      if (!profile) return { ok: false, error: 'Select at least one profile.' };
      const addr = {};
      for (const k of ['localAddress', 'remoteAddress']) {
        addr[k] = normAddr(def[k]);
        if (addr[k] !== 'Any' && !addr[k].split(',').every(validAddr)) return { ok: false, error: `The IP address ${addr[k].split(',').find(x => !validAddr(x))} is not valid.` };
      }
      if (def.name && FW().rules.some(x => ieq(x.name, def.name))) return { ok: false, code: 'Exists', error: `Cannot create a file when that file already exists.` };
      const r = { name: def.name || '{' + U.guid() + '}', displayName, group: def.group || '', direction: def.direction === 'Outbound' ? 'Outbound' : 'Inbound', protocol, localPort,
        remotePort, localAddress: addr.localAddress, remoteAddress: addr.remoteAddress, program: def.program || 'Any', service: def.service || 'Any', action: def.action === 'Block' ? 'Block' : 'Allow',
        enabled: def.enabled !== false, profile, builtin: false, description: def.description || '', edgeTraversal: 'Block' };
      FW().rules.push(r);
      WS.store.changed('firewall');
      return { ok: true, rule: r };
    },
    removeRule(nameOrDisplay) {
      const rs = findRules(nameOrDisplay);
      if (!rs.length) return { ok: false, code: 'NotFound', error: `No MSFT_NetFirewallRule objects found with property 'DisplayName' equal to '${nameOrDisplay}'.` };
      FW().rules = FW().rules.filter(r => !rs.includes(r));
      WS.store.changed('firewall');
      return { ok: true, count: rs.length };
    },
    /** Would a connection be allowed right now? allows('Inbound', 'TCP', 445, { from: '192.168.1.50', program }) - the active profile's
     *  rules decide: a matching Block rule wins, then a matching Allow rule, then the profile default ("Block all connections"
     *  ignores the Allow rules). Program-specific rules only match when o.program is given. */
    allows(direction, protocol, port, o = {}) {
      const prof = WS.fw.activeProfile();
      const p = profile(prof);
      if (!p.enabled) return true;
      const inbound = direction !== 'Outbound';
      const remote = o.from || o.to || null;
      const applies = r => r.enabled && r.direction === (inbound ? 'Inbound' : 'Outbound') && (r.profile === 'Any' || r.profile.split(/,\s*/).includes(prof)) &&
        (r.protocol === 'Any' || ieq(r.protocol, protocol)) && portMatch(inbound ? r.localPort : r.remotePort || 'Any', port) &&
        inScope(r.remoteAddress, remote) &&
        // a program rule matches that program's traffic; one that also names a port (svchost-hosted RDP) matches the port
        (!r.program || r.program === 'Any' || (o.program ? ieq(r.program, o.program) : (inbound ? r.localPort : r.remotePort || 'Any') !== 'Any')) &&
        (r.icmpType == null || o.icmpType == null || String(r.icmpType).split(':')[0] === String(o.icmpType));
      const hits = FW().rules.filter(applies);
      if (hits.some(r => r.action === 'Block')) return false;
      if (inbound && p.blockAll) return false;
      return hits.length > 0 || (inbound ? p.inbound === 'Allow' : p.outbound !== 'Block');
    },
    allowsInbound: (protocol, port, o) => WS.fw.allows('Inbound', protocol, port, o),
    /** Restore Default Policy / netsh advfirewall reset: the install-time rules (plus those of installed roles and AD DS) and profiles. */
    restoreDefaults() {
      const rules = BASE_RULES.map(mkRule);
      for (const [id, defs] of Object.entries(FEATURE_RULES)) if (WS.features.isInstalled(id)) rules.push(...defs.map(mkRule));
      if (WS.sys.isDC()) rules.push(...ADDS_RULES.map(mkRule));
      FW().rules = rules;
      FW().profiles = { Domain: defaultProfile(), Private: defaultProfile(), Public: defaultProfile() };
      if (WS.features.isInstalled('FS-FileServer')) WS.fw.setGroupEnabled('File and Printer Sharing', true);
      if (WS.sys.view().rdpEnabled) WS.fw.setGroupEnabled('Remote Desktop', true);
      WS.store.changed('firewall');
      return { ok: true };
    },
    /** Export Policy... / netsh advfirewall export: the profiles and rules as text (a .wfw file in the lab). */
    exportPolicy: () => JSON.stringify({ format: 'ws2025lab-wfw', version: 1, profiles: FW().profiles, rules: FW().rules }, null, 1),
    importPolicy(text) {
      let o;
      try { o = JSON.parse(text); } catch (e) { o = null; }
      if (!o || o.format !== 'ws2025lab-wfw' || !o.profiles || !Array.isArray(o.rules)) return { ok: false, error: 'The policy file is not valid. Specify a file exported by Windows Defender Firewall with Advanced Security.' };
      FW().profiles = Object.fromEntries(PROFILES.map(n => [n, { ...defaultProfile(), ...(o.profiles[n] || {}) }]));
      FW().rules = o.rules.map(r => ({ ...r }));
      WS.store.changed('firewall');
      return { ok: true };
    },
    normProfile, validAddr, inScope, ruleDefaults, LOG_FILE,
    addRules,
    ADDS_RULES
  };

  WS.features.on('install', id => { if (FEATURE_RULES[id]) addRules(FEATURE_RULES[id]); });
  WS.features.on('uninstall', id => {
    if (!FEATURE_RULES[id]) return;
    const names = new Set(FEATURE_RULES[id].map(r => r[0]));
    FW().rules = FW().rules.filter(r => !names.has(r.name));
    WS.store.changed('firewall');
  });
})();
