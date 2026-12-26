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
    expect(denied.remainingAccessMask).toBe(DirectoryAccessMask.WriteProperty);

    const allowedByEarlierAce = evaluateDirectoryAccess({
      descriptor: descriptor([
        ace('allow', 'S-1-5-11', DirectoryAccessMask.WriteProperty),
        ace('deny', groupSid, DirectoryAccessMask.WriteProperty)
      ]),
      object, principalSid, tokenSids, requestedAccessMask: DirectoryAccessMask.WriteProperty
    });
    expect(allowedByEarlierAce.granted).toBe(true);
  });

  it('uses deny-only groups for deny ACEs but never for allow ACEs', () => {
    const denied = evaluateDirectoryAccess({
      descriptor: descriptor([
        ace('deny', groupSid, DirectoryAccessMask.WriteProperty),
        ace('allow', 'S-1-5-11', DirectoryAccessMask.WriteProperty)
      ]),
      object, principalSid, tokenSids,
      denyOnlySids: [groupSid],
      requestedAccessMask: DirectoryAccessMask.WriteProperty
    });
    expect(denied.granted).toBe(false);
    expect(denied.deniedByAceIndex).toBe(0);
    expect(denied.matchedAceIndexes).toEqual([0]);

    const notGranted = evaluateDirectoryAccess({
      descriptor: descriptor([
        ace('allow', groupSid, DirectoryAccessMask.WriteProperty)
      ]),
      object, principalSid, tokenSids,
      denyOnlySids: [groupSid],
      requestedAccessMask: DirectoryAccessMask.WriteProperty
    });
    expect(notGranted.granted).toBe(false);
    expect(notGranted.matchedAceIndexes).toEqual([]);

    const enabledGroupStillGrants = evaluateDirectoryAccess({
      descriptor: descriptor([
        ace('allow', groupSid, DirectoryAccessMask.WriteProperty)
      ]),
      object, principalSid, tokenSids,
      requestedAccessMask: DirectoryAccessMask.WriteProperty
    });
    expect(enabledGroupStillGrants.granted).toBe(true);
  });

  it('does not treat a deny-only owner group as an enabled object owner', () => {
    const result = evaluateDirectoryAccess({
      descriptor: descriptor([], groupSid),
      object, principalSid, tokenSids,
      denyOnlySids: [groupSid],
      requestedAccessMask: DirectoryAccessMask.WriteDacl
    });
    expect(result.granted).toBe(false);
    expect(result.reason).toBe('denied');
  });

  it('continues after a partial deny and reports the remaining access mask', () => {
    const result = evaluateDirectoryAccess({
      descriptor: descriptor([
        ace('deny', groupSid, DirectoryAccessMask.WriteProperty),
        ace('allow', 'S-1-5-11', DirectoryAccessMask.ReadProperty)
      ]),
      object, principalSid, tokenSids,
      requestedAccessMask: DirectoryAccessMask.ReadProperty | DirectoryAccessMask.WriteProperty
    });
    expect(result.granted).toBe(false);
    expect(result.grantedAccessMask).toBe(DirectoryAccessMask.ReadProperty);
    expect(result.remainingAccessMask).toBe(DirectoryAccessMask.WriteProperty);
    expect(result.deniedByAceIndex).toBe(0);
    expect(result.matchedAceIndexes).toEqual([0, 1]);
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

  it('maps GenericAll and matches object-type GUIDs on the requested property path', () => {
    const classGuid = 'bf967aba-0de6-11d0-a285-00aa003049e2';
    const propertySetGuid = '59ba2f42-79a2-11d0-9020-00c04fc2d3cf';
    const attributeGuid = 'bf967953-0de6-11d0-a285-00aa003049e2';
    const unrelatedAttributeGuid = 'bf967950-0de6-11d0-a285-00aa003049e2';
    const propertySetGrant = evaluateDirectoryAccess({
      descriptor: descriptor([ace('allow', groupSid, DirectoryAccessMask.GenericAll, { objectTypeGuid: propertySetGuid })]),
      object, principalSid, tokenSids,
      requestedAccessMask: DirectoryAccessMask.WriteProperty,
      objectTypePath: [classGuid, propertySetGuid, attributeGuid]
    });
    expect(propertySetGrant.granted).toBe(true);

    const attributeMismatch = evaluateDirectoryAccess({
      descriptor: descriptor([ace('allow', groupSid, DirectoryAccessMask.GenericAll, { objectTypeGuid: attributeGuid })]),
      object, principalSid, tokenSids,
      requestedAccessMask: DirectoryAccessMask.WriteProperty,
      objectTypePath: [classGuid, propertySetGuid, unrelatedAttributeGuid]
    });
    expect(attributeMismatch.granted).toBe(false);
  });

  it('requires the exact gPLink attribute GUID for delegated GPO link writes', () => {
    const gPLinkGuid = 'f30e3bbe-9ff0-11d1-b603-0000f80367c1';
    const otherAttributeGuid = 'f30e3bbf-9ff0-11d1-b603-0000f80367c1';
    const scopedGrant = evaluateDirectoryAccess({
      descriptor: descriptor([ace('allow', groupSid, DirectoryAccessMask.WriteProperty, {
        objectTypeGuid: gPLinkGuid
      })]),
      object, principalSid, tokenSids,
      requestedAccessMask: DirectoryAccessMask.WriteProperty,
      objectTypePath: [gPLinkGuid]
    });
    expect(scopedGrant.granted).toBe(true);

    const unrelatedGrant = evaluateDirectoryAccess({
      descriptor: descriptor([ace('allow', groupSid, DirectoryAccessMask.WriteProperty, {
        objectTypeGuid: otherAttributeGuid
      })]),
      object, principalSid, tokenSids,
      requestedAccessMask: DirectoryAccessMask.WriteProperty,
      objectTypePath: [gPLinkGuid]
    });
    expect(unrelatedGrant.granted).toBe(false);

    const broadGrant = evaluateDirectoryAccess({
      descriptor: descriptor([ace('allow', groupSid, DirectoryAccessMask.WriteProperty)]),
      object, principalSid, tokenSids,
      requestedAccessMask: DirectoryAccessMask.WriteProperty,
      objectTypePath: [gPLinkGuid]
    });
    expect(broadGrant.granted).toBe(true);
  });

  it('applies owner implicit READ_CONTROL, WRITE_DAC and WRITE_OWNER but not unrelated rights', () => {
    const ownerRead = evaluateDirectoryAccess({
      descriptor: descriptor([], principalSid), object, principalSid, tokenSids,
      requestedAccessMask: DirectoryAccessMask.ReadControl | DirectoryAccessMask.WriteDacl | DirectoryAccessMask.WriteOwner
    });
    expect(ownerRead.granted).toBe(true);
    expect(ownerRead.reason).toBe('owner-rights');

    const ownerWrite = evaluateDirectoryAccess({
      descriptor: descriptor([], principalSid), object, principalSid, tokenSids,
      requestedAccessMask: DirectoryAccessMask.WriteProperty
    });
    expect(ownerWrite.granted).toBe(false);
  });

  it('recognizes an owner SID that is a group in the access token', () => {
    const result = evaluateDirectoryAccess({
      descriptor: descriptor([], groupSid), object, principalSid, tokenSids,
      requestedAccessMask: DirectoryAccessMask.WriteDacl
    });
    expect(result.granted).toBe(true);
    expect(result.reason).toBe('owner-rights');
  });

  it('lets an OWNER RIGHTS ACE replace the implicit READ_CONTROL and WRITE_DAC grants', () => {
    const result = evaluateDirectoryAccess({
      descriptor: descriptor([
        ace('deny', 'S-1-3-4', DirectoryAccessMask.WriteDacl)
      ], principalSid),
      object, principalSid, tokenSids,
      requestedAccessMask: DirectoryAccessMask.ReadControl | DirectoryAccessMask.WriteDacl | DirectoryAccessMask.WriteOwner
    });
    expect(result.granted).toBe(false);
    expect(result.grantedAccessMask).toBe(DirectoryAccessMask.WriteOwner);
    expect(result.remainingAccessMask).toBe(DirectoryAccessMask.ReadControl | DirectoryAccessMask.WriteDacl);
    expect(result.deniedByAceIndex).toBe(0);
  });

  it('resolves PRINCIPAL SELF to the object SID', () => {
    const selfObject = { ...object, objectSid: principalSid };
    const result = evaluateDirectoryAccess({
      descriptor: descriptor([
        ace('allow', 'S-1-5-10', DirectoryAccessMask.WriteProperty)
      ]),
      object: selfObject, principalSid, tokenSids,
      requestedAccessMask: DirectoryAccessMask.WriteProperty
    });
    expect(result.granted).toBe(true);
  });

  it('fails closed on an unsupported absent DACL and denies a non-owner on an empty DACL', () => {
    const nullDacl = evaluateDirectoryAccess({
      descriptor: { ...descriptor([]), controlFlags: [] },
      object, principalSid, tokenSids, requestedAccessMask: DirectoryAccessMask.ReadProperty
    });
    expect(nullDacl.granted).toBe(false);
    expect(nullDacl.remainingAccessMask).toBe(DirectoryAccessMask.ReadProperty);
    expect(nullDacl.reason).toBe('null-dacl-unsupported');

    const emptyDacl = evaluateDirectoryAccess({
      descriptor: descriptor([]),
      object, principalSid, tokenSids, requestedAccessMask: DirectoryAccessMask.ReadProperty
    });
    expect(emptyDacl.granted).toBe(false);
    expect(emptyDacl.remainingAccessMask).toBe(DirectoryAccessMask.ReadProperty);
  });

  it('does not let SACL audit ACEs grant access', () => {
    const result = evaluateDirectoryAccess({
      descriptor: descriptor([ace('audit', groupSid, DirectoryAccessMask.GenericAll)]),
      object, principalSid, tokenSids, requestedAccessMask: DirectoryAccessMask.ReadProperty
    });
    expect(result.granted).toBe(false);
  });
});
