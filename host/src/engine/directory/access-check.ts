import type { AccessControlEntry, DirectoryObjectRecord, SecurityDescriptor } from '../../types';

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

const GENERIC_BITS = 0xf0000000;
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

export function mapGenericRights(mask: number): number {
  const generic = mask >>> 0;
  let mapped = generic & ~GENERIC_BITS;
  if (generic & DirectoryAccessMask.GenericRead) {
    mapped |= DirectoryAccessMask.ReadControl | DirectoryAccessMask.ListChildren
      | DirectoryAccessMask.ReadProperty | DirectoryAccessMask.ListObject;
  }
  if (generic & DirectoryAccessMask.GenericWrite) {
    mapped |= DirectoryAccessMask.ReadControl | DirectoryAccessMask.Self | DirectoryAccessMask.WriteProperty;
  }
  if (generic & DirectoryAccessMask.GenericExecute) {
    mapped |= DirectoryAccessMask.ReadControl | DirectoryAccessMask.ListChildren;
  }
  if (generic & DirectoryAccessMask.GenericAll) {
    mapped |= 0x000f01ff;
  }
  return mapped >>> 0;
}

function normalizeSid(value: string): string {
  return value.trim().toUpperCase();
}

function normalizeGuid(value: string): string {
  return value.trim().replace(/^\{|\}$/g, '').toLowerCase();
}

function aceMatches(
  ace: AccessControlEntry,
  token: Set<string>,
  denyOnly: Set<string>,
  object: DirectoryObjectRecord,
  isOwner: boolean,
  objectTypeGuids: Set<string>
): boolean {
  const trusteeSid = normalizeSid(ace.trusteeSid);
  const denyAce = ace.aceType === 'deny';
  const trusteeMatches = trusteeSid === OWNER_RIGHTS_SID
    ? isOwner
    : trusteeSid === PRINCIPAL_SELF_SID
      ? !!object.objectSid && (token.has(normalizeSid(object.objectSid))
        || (denyAce && denyOnly.has(normalizeSid(object.objectSid))))
      : token.has(trusteeSid) || (denyAce && denyOnly.has(trusteeSid));
  if (!trusteeMatches) return false;
  if (!ace.objectTypeGuid) return true;
  return objectTypeGuids.has(normalizeGuid(ace.objectTypeGuid));
}

/**
 * Implements the ordered grant/deny accumulation used by the AD DS AccessCheck
 * rules. A deny only records bits not already granted; a later allow cannot
 * grant bits already denied. Property checks supply the class/property-set/
 * attribute GUID path so object-specific ACEs apply at the correct tree node.
 */
export function evaluateDirectoryAccess(input: AccessCheckInput): AccessCheckResult {
  const requested = mapGenericRights(input.requestedAccessMask);
  const matchedAceIndexes: number[] = [];

  // WinLab v1 requires a present DACL and cannot represent a valid NULL
  // DACL separately from an invalid descriptor. Keep that boundary fail-closed.
  if (!input.descriptor.controlFlags.includes('DACL_PRESENT')) {
    return {
      granted: false,
      requestedAccessMask: requested,
      remainingAccessMask: requested,
      grantedAccessMask: 0,
      matchedAceIndexes,
      reason: 'null-dacl-unsupported'
    };
  }

  const token = new Set(input.tokenSids.map(normalizeSid));
  const denyOnly = new Set((input.denyOnlySids || []).map(normalizeSid));
  // A SID cannot simultaneously be enabled and deny-only in one token group list.
  for (const sid of denyOnly) token.delete(sid);
  token.add(normalizeSid(input.principalSid));
  const ownerSid = input.descriptor.ownerSid ? normalizeSid(input.descriptor.ownerSid) : undefined;
  const isOwner = !!ownerSid && token.has(ownerSid);
  const objectTypeGuids = new Set(
    [...(input.objectTypePath || []), ...(input.objectTypeGuid ? [input.objectTypeGuid] : [])]
      .map(normalizeGuid)
  );
  const aces = [...input.descriptor.dacl, ...(input.inheritedAces || [])];

  // OWNER RIGHTS replaces the implicit READ_CONTROL and WRITE_DAC grants.
  // WRITE_OWNER remains an implicit owner right under the AD DS access check.
  const ownerRightsAcePresent = aces.some(ace =>
    ace.aceType !== 'audit'
    && normalizeSid(ace.trusteeSid) === OWNER_RIGHTS_SID
    && !ace.propagationFlags.includes('inherit-only')
  );
  let ownerImplicitMask = 0;
  if (isOwner) {
    ownerImplicitMask = DirectoryAccessMask.WriteOwner;
    if (!ownerRightsAcePresent) {
      ownerImplicitMask |= DirectoryAccessMask.ReadControl | DirectoryAccessMask.WriteDacl;
    }
  }

  let granted = requested & ownerImplicitMask;
  let denied = 0;
  let deniedByAceIndex: number | undefined;

  for (let index = 0; index < aces.length; index += 1) {
    const ace = aces[index];
    if (ace.aceType === 'audit' || ace.propagationFlags.includes('inherit-only')) continue;
    if (!aceMatches(ace, token, denyOnly, input.object, isOwner, objectTypeGuids)) continue;

    const aceMask = mapGenericRights(ace.accessMask);
    const relevant = requested & aceMask;
    if (!relevant) continue;

    if (ace.aceType === 'deny') {
      const newlyDenied = relevant & ~granted & ~denied;
      if (newlyDenied) {
        denied |= newlyDenied;
        matchedAceIndexes.push(index);
        if (deniedByAceIndex === undefined) deniedByAceIndex = index;
      }
      continue;
    }

    const newlyGranted = relevant & ~denied & ~granted;
    if (newlyGranted) {
      granted |= newlyGranted;
      matchedAceIndexes.push(index);
    }
  }

  const grantedAccessMask = (requested & granted) >>> 0;
  const remainingAccessMask = (requested & ~granted) >>> 0;
  const isGranted = remainingAccessMask === 0;
  const ownerGrantedEntireRequest = isOwner && requested !== 0 && (requested & ownerImplicitMask) === requested;

  return {
    granted: isGranted,
    requestedAccessMask: requested,
    remainingAccessMask,
    grantedAccessMask,
    matchedAceIndexes,
    ...(deniedByAceIndex !== undefined ? { deniedByAceIndex } : {}),
    reason: isGranted ? (ownerGrantedEntireRequest ? 'owner-rights' : 'granted') : 'denied'
  };
}
