import type { AccessControlEntry, DirectoryObjectRecord, SecurityDescriptor } from '../../types';
import { mapGenericMask, srmAccessCheck, subjectFromSids,
  type SrmAce } from '../security/SecurityReferenceMonitor';

export const DirectoryAccessMask = {
  CreateChild: 0x00000001,
  DeleteChild: 0x00000002,
  ListChildren: 0x00000004,
  Self: 0x00000008,
  ReadProperty: 0x00000010,
  WriteProperty: 0x00000020,
  DeleteTree: 0x00000040,
  ListObject: 0x00000080,
  ControlAccess: 0x00000100,
  Delete: 0x00010000,
  ReadControl: 0x00020000,
  WriteDacl: 0x00040000,
  WriteOwner: 0x00080000,
  Synchronize: 0x00100000,
  GenericAll: 0x10000000,
  GenericExecute: 0x20000000,
  GenericWrite: 0x40000000,
  GenericRead: 0x80000000
} as const;

// Microsoft AD schema rights used by credential management.
export const DirectoryPasswordRight = {
  Change: 'ab721a53-1e2f-11d0-9819-00aa0040529b',
  Reset: '00299570-246d-11d0-a768-00aa006e0529'
} as const;

const OWNER_RIGHTS_SID = 'S-1-3-4';
const PRINCIPAL_SELF_SID = 'S-1-5-10';

export interface AccessCheckInput {
  descriptor: SecurityDescriptor;
  object: DirectoryObjectRecord;
  principalSid: string;
  tokenSids: string[];
  /** Token groups marked SE_GROUP_USE_FOR_DENY_ONLY: match deny ACEs, never allow ACEs. */
  denyOnlySids?: string[];
  requestedAccessMask: number;
  objectTypeGuid?: string;
  objectTypePath?: string[];
  inheritedAces?: AccessControlEntry[];
}

export interface AccessCheckResult {
  granted: boolean;
  requestedAccessMask: number;
  remainingAccessMask: number;
  grantedAccessMask: number;
  matchedAceIndexes: number[];
  deniedByAceIndex?: number;
  reason: 'granted' | 'denied' | 'owner-rights' | 'null-dacl-unsupported';
}

/** Directory generic-access mapping, owned by the SRM
 *  (GENERIC_MAPPINGS.directory). */
export function mapGenericRights(mask: number): number {
  return mapGenericMask(mask, 'directory');
}

function normalizeSid(value: string): string {
  return value.trim().toUpperCase();
}

/**
 * Directory-object access check, evaluated by the host SRM
 * (`evaluation: 'accumulate'`, stored order). This adapter owns only
 * the directory descriptor shape:
 *
 * - A descriptor without DACL_PRESENT fails closed. WinLab v1 cannot
 *   represent a valid NULL DACL separately from an invalid
 *   descriptor, so it never reaches the SRM's NULL-DACL grant.
 * - Audit ACEs are not DACL entries and are dropped (their indexes
 *   are mapped back for `matchedAceIndexes`); inherit-only ACEs are
 *   passed through and skipped by the SRM walk.
 * - ACE generic bits are pre-mapped with the directory mapping and
 *   object-type GUIDs are carried into the SRM, which applies a
 *   GUID-scoped ACE only when the GUID is on the requested
 *   class/property-set/attribute path.
 * - PRINCIPAL SELF resolves to the object's own SID. OWNER RIGHTS
 *   resolves to the principal when the principal owns the object
 *   (through the user SID or an enabled token group) and matches
 *   nobody otherwise; its presence replaces the implicit owner
 *   READ_CONTROL/WRITE_DAC grants, leaving WRITE_OWNER implicit.
 * - Mandatory integrity does not apply to directory objects.
 */
export function evaluateDirectoryAccess(input: AccessCheckInput): AccessCheckResult {
  const requested = mapGenericRights(input.requestedAccessMask);

  if (!input.descriptor.controlFlags.includes('DACL_PRESENT')) {
    return {
      granted: false,
      requestedAccessMask: requested,
      remainingAccessMask: requested,
      grantedAccessMask: 0,
      matchedAceIndexes: [],
      reason: 'null-dacl-unsupported'
    };
  }

  const principalSid = normalizeSid(input.principalSid);
  const denyOnly = new Set((input.denyOnlySids || []).map(normalizeSid));
  // The principal itself is always an enabled token SID; a SID cannot
  // simultaneously be enabled and deny-only in one token group list.
  denyOnly.delete(principalSid);
  const enabled = new Set(input.tokenSids.map(normalizeSid));
  for (const sid of denyOnly) enabled.delete(sid);
  enabled.add(principalSid);
  const ownerSid = input.descriptor.ownerSid ? normalizeSid(input.descriptor.ownerSid) : undefined;
  const isOwner = !!ownerSid && enabled.has(ownerSid);

  const aces = [...input.descriptor.dacl, ...(input.inheritedAces || [])];
  // OWNER RIGHTS replaces the implicit READ_CONTROL and WRITE_DAC grants.
  // WRITE_OWNER remains an implicit owner right under the AD DS access check.
  const ownerRightsAcePresent = aces.some(ace =>
    ace.aceType !== 'audit'
    && normalizeSid(ace.trusteeSid) === OWNER_RIGHTS_SID
    && !ace.propagationFlags.includes('inherit-only')
  );
  const ownerImplicitMask = ownerRightsAcePresent
    ? DirectoryAccessMask.WriteOwner
    : DirectoryAccessMask.ReadControl | DirectoryAccessMask.WriteDacl
      | DirectoryAccessMask.WriteOwner;

  const srmAces: SrmAce[] = [];
  const originalIndexes: number[] = [];
  for (let index = 0; index < aces.length; index += 1) {
    const ace = aces[index];
    if (ace.aceType === 'audit') continue;
    const trusteeSid = normalizeSid(ace.trusteeSid);
    let sid: string;
    if (trusteeSid === OWNER_RIGHTS_SID) {
      // Matches the owner only; for anyone else the ACE never applies.
      if (!isOwner) continue;
      sid = principalSid;
    } else if (trusteeSid === PRINCIPAL_SELF_SID) {
      if (!input.object.objectSid) continue;
      sid = normalizeSid(input.object.objectSid);
    } else {
      sid = trusteeSid;
    }
    srmAces.push({
      sid,
      type: ace.aceType,
      mask: mapGenericMask(ace.accessMask, 'directory'),
      inheritOnly: ace.propagationFlags.includes('inherit-only'),
      inherited: ace.inherited,
      ...(ace.objectTypeGuid ? { objectTypeGuid: ace.objectTypeGuid } : {})
    });
    originalIndexes.push(index);
  }

  const subject = subjectFromSids({
    userSid: principalSid,
    enabledSids: [...enabled].filter(sid => sid !== principalSid),
    denyOnlySids: [...denyOnly]
  });
  const decision = srmAccessCheck(subject, {
    ownerSid: ownerSid ?? null,
    dacl: srmAces
  }, input.requestedAccessMask, {
    order: 'stored',
    evaluation: 'accumulate',
    genericObjectType: 'directory',
    objectTypeGuids: [...(input.objectTypePath || []),
      ...(input.objectTypeGuid ? [input.objectTypeGuid] : [])],
    // The owner may be the user SID or an enabled token group; both
    // SRM owner paths carry the same directory implicit mask. A
    // deny-only owner group is not enabled, so it grants nothing.
    ownerImplicitMask,
    ownerGroupImplicitMask: ownerImplicitMask,
    skipMandatoryCheck: true
  });

  const matchedAceIndexes = decision.trace
    .filter(entry => entry.matched)
    .map(entry => originalIndexes[entry.index]);
  const ownerGrantedEntireRequest = isOwner && requested !== 0
    && (requested & ownerImplicitMask) === requested;
  return {
    granted: decision.granted,
    requestedAccessMask: requested,
    remainingAccessMask: decision.remainingMask,
    grantedAccessMask: decision.grantedMask,
    matchedAceIndexes,
    ...(decision.deniedByAceIndex !== undefined
      ? { deniedByAceIndex: originalIndexes[decision.deniedByAceIndex] } : {}),
    reason: decision.granted
      ? (ownerGrantedEntireRequest ? 'owner-rights' : 'granted') : 'denied'
  };
}
