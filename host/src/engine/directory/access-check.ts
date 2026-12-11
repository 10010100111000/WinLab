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

export interface AccessCheckInput {
  descriptor: SecurityDescriptor;
  object: DirectoryObjectRecord;
  principalSid: string;
  tokenSids: string[];
  requestedAccessMask: number;
  objectTypeGuid?: string;
  inheritedAces?: AccessControlEntry[];
}

export interface AccessCheckResult {
  granted: boolean;
  requestedAccessMask: number;
  remainingAccessMask: number;
  grantedAccessMask: number;
  matchedAceIndexes: number[];
  deniedByAceIndex?: number;
  reason: 'granted' | 'denied' | 'null-dacl-unsupported' | 'owner-rights';
}

const GENERIC_BITS = 0xf0000000;
const GENERIC_ALL = 0x000f01ff;
const GENERIC_READ = 0x00020094;
const GENERIC_WRITE = 0x00020028;
const GENERIC_EXECUTE = 0x00020004;

function mapGenericRights(mask: number): number {
  let mapped = mask & ~GENERIC_BITS;
  if (mask & DirectoryAccessMask.GenericAll) mapped |= GENERIC_ALL;
  if (mask & DirectoryAccessMask.GenericRead) mapped |= GENERIC_READ;
  if (mask & DirectoryAccessMask.GenericWrite) mapped |= GENERIC_WRITE;
  if (mask & DirectoryAccessMask.GenericExecute) mapped |= GENERIC_EXECUTE;
  return mapped >>> 0;
}

function aceMatches(ace: AccessControlEntry, token: Set<string>, objectTypeGuid?: string): boolean {
  if (!token.has(ace.trusteeSid)) return false;
  if (ace.objectTypeGuid && (!objectTypeGuid || ace.objectTypeGuid.toLowerCase() !== objectTypeGuid.toLowerCase())) return false;
  return true;
}

export function evaluateDirectoryAccess(input: AccessCheckInput): AccessCheckResult {
  const requested = mapGenericRights(input.requestedAccessMask >>> 0);
  const descriptor = input.descriptor;
  if (!descriptor.controlFlags.includes('DACL_PRESENT')) {
    return {
      granted: false, requestedAccessMask: requested, remainingAccessMask: requested,
      grantedAccessMask: 0, matchedAceIndexes: [], reason: 'null-dacl-unsupported'
    };
  }

  const token = new Set(input.tokenSids);
  token.add(input.principalSid);
  let remaining = requested;
  const matched: number[] = [];
  const aces = [...descriptor.dacl, ...(input.inheritedAces || [])];

  // The owner receives the standard implicit READ_CONTROL and WRITE_DAC rights.
  if (descriptor.ownerSid && descriptor.ownerSid === input.principalSid) {
    const ownerRights = DirectoryAccessMask.ReadControl | DirectoryAccessMask.WriteDacl;
    const granted = remaining & ownerRights;
    remaining &= ~granted;
    if (remaining === 0) {
      return {
        granted: true, requestedAccessMask: requested, remainingAccessMask: 0,
        grantedAccessMask: requested, matchedAceIndexes: [], reason: 'owner-rights'
      };
    }
  }

  for (let index = 0; index < aces.length && remaining !== 0; index += 1) {
    const ace = aces[index];
    if (ace.aceType === 'audit' || ace.propagationFlags.includes('inherit-only')) continue;
    if (!aceMatches(ace, token, input.objectTypeGuid)) continue;
    const mask = mapGenericRights(ace.accessMask >>> 0);
    const intersection = remaining & mask;
    if (intersection === 0) continue;
    matched.push(index);
    if (ace.aceType === 'deny') {
      return {
        granted: false,
        requestedAccessMask: requested,
        remainingAccessMask: remaining,
        grantedAccessMask: requested & ~remaining,
        matchedAceIndexes: matched,
        deniedByAceIndex: index,
        reason: 'denied'
      };
    }
    remaining &= ~intersection;
  }

  return {
    granted: remaining === 0,
    requestedAccessMask: requested,
    remainingAccessMask: remaining >>> 0,
    grantedAccessMask: (requested & ~remaining) >>> 0,
    matchedAceIndexes: matched,
    reason: remaining === 0 ? 'granted' : 'denied'
  };
}
