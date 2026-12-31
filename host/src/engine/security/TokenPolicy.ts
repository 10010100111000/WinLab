import { PrivilegeAttributes, type TokenPrivilege } from './TokenManager';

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

export type UserRights = Record<string, string[]>;

export function normalizePolicySid(value: string): string {
  const raw = value.replace(/^\*/, '').trim();
  if (/^S-1-(?:\d+-)*\d+$/i.test(raw)) return raw.toUpperCase();
  return (WELL_KNOWN_PRIVILEGE_SIDS as Record<string, string>)[raw.toLowerCase()] || '';
}

export function effectiveUserRights(policy: UserRights): UserRights {
  const rights: UserRights = structuredClone({
    ...DEFAULT_PRIVILEGE_ASSIGNMENTS, ...DEFAULT_LOGON_RIGHT_ASSIGNMENTS
  });
  for (const [name, entries] of Object.entries(policy)) {
    if (!Array.isArray(entries)) continue;
    const key = Object.keys(rights).find(key => key.toLowerCase() === name.toLowerCase()) ?? name;
    rights[key] = entries.map(normalizePolicySid).filter(Boolean);
  }
  return rights;
}

const SYSTEM_PRIVILEGES = new Set([
  'SeAssignPrimaryTokenPrivilege', 'SeTcbPrivilege', 'SeSecurityPrivilege',
  'SeTakeOwnershipPrivilege', 'SeLoadDriverPrivilege', 'SeBackupPrivilege',
  'SeRestorePrivilege', 'SeDebugPrivilege', 'SeImpersonatePrivilege', 'SeChangeNotifyPrivilege'
]);

export function tokenPrivileges(userSid: string, enabledGroupSids: readonly string[], policy: UserRights): TokenPrivilege[] {
  const sids = new Set([userSid, ...enabledGroupSids]);
  const rights = effectiveUserRights(policy);
  return Object.entries(PRIVILEGE_LUIDS).sort(([left], [right]) => left.localeCompare(right))
    .flatMap(([name, lowPart]) => {
      const systemDefault = userSid === 'S-1-5-18' && SYSTEM_PRIVILEGES.has(name);
      const overridden = Object.keys(policy).some(key => key.toLowerCase() === name.toLowerCase());
      if (!(systemDefault && !overridden) && !rights[name]?.some(sid => sids.has(sid))) return [];
      const enabled = DEFAULT_ENABLED_PRIVILEGES.has(name) || systemDefault;
      return [{ name, description: PRIVILEGE_DESCRIPTIONS[name as keyof typeof PRIVILEGE_DESCRIPTIONS] ?? name,
        luid: { lowPart, highPart: 0 }, attributes: enabled
          ? PrivilegeAttributes.SE_PRIVILEGE_ENABLED_BY_DEFAULT | PrivilegeAttributes.SE_PRIVILEGE_ENABLED : 0 }];
    });
}
