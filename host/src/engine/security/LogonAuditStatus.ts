/**
 * Shared 4625/4672 audit semantics (host side; js/model/security.js
 * carries the same table for guest-produced events).
 *
 * 4672 (Audit Special Logon, success only) is written for a new logon
 * session whose token holds at least one sensitive privilege. The
 * list below is the set the desktop producer already uses
 * (js/model/security.js SENSITIVE_PRIVILEGES), kept identical so a
 * network logon and an interactive logon of the same account list the
 * same PrivilegeList. It is the token's actual privilege set that
 * decides — never group membership alone: a local (non-built-in)
 * administrator authenticating over the network receives a Remote-UAC
 * filtered token with the Administrators SID deny-only, so none of
 * the administrator privileges are in that token and no 4672 is due.
 *
 * 4625 Status/SubStatus are NTSTATUS values. Status is normally the
 * generic STATUS_LOGON_FAILURE (0xC000006D) and SubStatus carries
 * the specific reason; logon-right and no-logon-server failures put
 * the reason in Status with SubStatus 0x0, as on Windows.
 */
export const SENSITIVE_PRIVILEGES: readonly string[] = [
  'SeSecurityPrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege',
  'SeTakeOwnershipPrivilege', 'SeDebugPrivilege',
  'SeSystemEnvironmentPrivilege', 'SeLoadDriverPrivilege',
  'SeImpersonatePrivilege', 'SeDelegateSessionUserImpersonatePrivilege',
  'SeEnableDelegationPrivilege', 'SeAuditPrivilege',
  'SeAssignPrimaryTokenPrivilege', 'SeCreateTokenPrivilege',
  'SeTcbPrivilege', 'SeRelabelPrivilege', 'SeSyncAgentPrivilege',
  'SeSystemProfilePrivilege', 'SeSystemtimePrivilege',
  'SeTrustedCredManAccessPrivilege'
];

/** Sensitive privileges actually present in a token, in list order. */
export function sensitivePrivilegesOf(
  privilegeNames: Iterable<string>
): string[] {
  const held = new Set([...privilegeNames].map(n => n.toLowerCase()));
  return SENSITIVE_PRIVILEGES.filter(name => held.has(name.toLowerCase()));
}

export interface LogonFailureStatus {
  status: string;
  subStatus: string;
  failureReason: string;
}

/**
 * Map an authentication failure code to the 4625 Status/SubStatus/
 * FailureReason triple. `accountExists` distinguishes the two
 * INVALID_CREDENTIALS substatuses (0xC0000064 unknown user vs
 * 0xC000006A wrong password); pass undefined only when the producer
 * genuinely cannot know, in which case no specific substatus is
 * invented (0x0, reason carried by the generic text). Codes with no
 * modelled account state (e.g. an account-expired state does not
 * exist in the local SAM) are mapped only if a producer can emit
 * them; nothing here fabricates a state.
 */
export function logonFailureStatus(
  code: string,
  accountExists?: boolean
): LogonFailureStatus {
  switch (code) {
    case 'ACCOUNT_DISABLED':
      return { status: '0xC000006D', subStatus: '0xC0000072',
        failureReason: 'Account disabled.' };
    case 'ACCOUNT_LOCKED':
      return { status: '0xC000006D', subStatus: '0xC0000234',
        failureReason: 'Account locked out.' };
    case 'PASSWORD_EXPIRED':
      return { status: '0xC000006D', subStatus: '0xC0000071',
        failureReason: 'Password expired.' };
    case 'PASSWORD_MUST_CHANGE':
      return { status: '0xC000006D', subStatus: '0xC0000224',
        failureReason: 'Password must be changed.' };
    case 'ACCOUNT_EXPIRED':
      return { status: '0xC000006D', subStatus: '0xC0000193',
        failureReason: 'Account expired.' };
    case 'INVALID_CREDENTIALS':
      if (accountExists === false)
        return { status: '0xC000006D', subStatus: '0xC0000064',
          failureReason: 'Unknown user name or bad password.' };
      if (accountExists === true)
        return { status: '0xC000006D', subStatus: '0xC000006A',
          failureReason: 'Unknown user name or bad password.' };
      return { status: '0xC000006D', subStatus: '0x0',
        failureReason: 'Unknown user name or bad password.' };
    case 'LOGON_TYPE_NOT_GRANTED':
    case 'LogonTypeDenied':
    case 'LogonTypeNotAllowed':
      return { status: '0xC000015B', subStatus: '0x0',
        failureReason: 'The requested logon type is not granted.' };
    case 'NO_LOGON_SERVERS':
    case 'DOMAIN_CONTROLLER_UNAVAILABLE':
      return { status: '0xC000005E', subStatus: '0x0',
        failureReason: 'There are currently no logon servers available to service the logon request.' };
    default:
      return { status: '0xC000006D', subStatus: '0x0',
        failureReason: 'Unknown user name or bad password.' };
  }
}
