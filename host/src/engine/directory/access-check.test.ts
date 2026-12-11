import { describe, expect, it } from 'vitest';
import type { AccessControlEntry, DirectoryObjectRecord, SecurityDescriptor } from '../../types';
import { DirectoryAccessMask, evaluateDirectoryAccess } from './access-check';

function ace(aceType: AccessControlEntry['aceType'], trusteeSid: string, accessMask: number, extra: Partial<AccessControlEntry> = {}): AccessControlEntry {
  return {
    aceType, trusteeSid, accessMask,
    inheritanceFlags: [], propagationFlags: [], inherited: false,
    ...extra
  };
}
function descriptor(dacl: AccessControlEntry[], ownerSid?: string): SecurityDescriptor {
  return { id: 'sd-1', revision: 1, ownerSid, controlFlags: ['DACL_PRESENT'], dacl, sacl: [] };
}
const object: DirectoryObjectRecord = {
  id: 'obj-1', objectGuid: '11111111-1111-4111-8111-111111111111',
  partitionId: 'partition-1', objectClasses: ['top', 'user'], rdnAttribute: 'CN', rdnValue: 'alice',
  namingContextRoot: false, distinguishedName: 'CN=alice,DC=example,DC=test', attributes: {},
  securityDescriptorId: 'sd-1', lifecycle: 'live', createdAt: 0, modifiedAt: 0, usnCreated: 1, usnChanged: 1
};

describe('Directory AccessCheck', () => {
  const principalSid = 'S-1-5-21-1-2-3-1100';
  const groupSid = 'S-1-5-21-1-2-3-513';
  const tokenSids = [principalSid, groupSid, 'S-1-5-11'];

  it('evaluates ordered allow and deny ACEs against the remaining access mask', () => {
    const denied = evaluateDirectoryAccess({
      descriptor: descriptor([
        ace('deny', groupSid, DirectoryAccessMask.WriteProperty),
        ace('allow', 'S-1-5-11', DirectoryAccessMask.WriteProperty)
      ]),
      object, principalSid, tokenSids, requestedAccessMask: DirectoryAccessMask.WriteProperty
    });
    expect(denied.granted).toBe(false);
    expect(denied.deniedByAceIndex).toBe(0);

    const allowedByEarlierAce = evaluateDirectoryAccess({
      descriptor: descriptor([
        ace('allow', 'S-1-5-11', DirectoryAccessMask.WriteProperty),
        ace('deny', groupSid, DirectoryAccessMask.WriteProperty)
      ]),
      object, principalSid, tokenSids, requestedAccessMask: DirectoryAccessMask.WriteProperty
    });
    expect(allowedByEarlierAce.granted).toBe(true);
  });

  it('requires every requested bit to be granted and ignores unrelated ACEs', () => {
    const result = evaluateDirectoryAccess({
      descriptor: descriptor([ace('allow', groupSid, DirectoryAccessMask.ReadProperty)]),
      object, principalSid, tokenSids,
      requestedAccessMask: DirectoryAccessMask.ReadProperty | DirectoryAccessMask.WriteProperty
    });
    expect(result.granted).toBe(false);
    expect(result.remainingAccessMask).toBe(DirectoryAccessMask.WriteProperty);
  });

  it('maps GenericAll and supports Object Type GUID matching', () => {
    const objectTypeGuid = '22222222-2222-4222-8222-222222222222';
    const noMatch = evaluateDirectoryAccess({
      descriptor: descriptor([ace('allow', groupSid, DirectoryAccessMask.GenericAll, { objectTypeGuid })]),
      object, principalSid, tokenSids, requestedAccessMask: DirectoryAccessMask.WriteProperty
    });
    expect(noMatch.granted).toBe(false);

    const match = evaluateDirectoryAccess({
      descriptor: descriptor([ace('allow', groupSid, DirectoryAccessMask.GenericAll, { objectTypeGuid })]),
      object, principalSid, tokenSids,
      requestedAccessMask: DirectoryAccessMask.WriteProperty, objectTypeGuid
    });
    expect(match.granted).toBe(true);
  });

  it('applies owner implicit READ_CONTROL and WRITE_DAC but not unrelated rights', () => {
    const ownerRead = evaluateDirectoryAccess({
      descriptor: descriptor([], principalSid), object, principalSid, tokenSids,
      requestedAccessMask: DirectoryAccessMask.ReadControl | DirectoryAccessMask.WriteDacl
    });
    expect(ownerRead.granted).toBe(true);
    const ownerWrite = evaluateDirectoryAccess({
      descriptor: descriptor([], principalSid), object, principalSid, tokenSids,
      requestedAccessMask: DirectoryAccessMask.WriteProperty
    });
    expect(ownerWrite.granted).toBe(false);
  });

  it('does not treat an absent DACL as an unrestricted null DACL', () => {
    const result = evaluateDirectoryAccess({
      descriptor: { ...descriptor([]), controlFlags: [] },
      object, principalSid, tokenSids, requestedAccessMask: DirectoryAccessMask.ReadProperty
    });
    expect(result.granted).toBe(false);
    expect(result.reason).toBe('null-dacl-unsupported');
  });

  it('does not let SACL audit ACEs grant access', () => {
    const result = evaluateDirectoryAccess({
      descriptor: descriptor([ace('audit', groupSid, DirectoryAccessMask.GenericAll)]),
      object, principalSid, tokenSids, requestedAccessMask: DirectoryAccessMask.ReadProperty
    });
    expect(result.granted).toBe(false);
  });
});
