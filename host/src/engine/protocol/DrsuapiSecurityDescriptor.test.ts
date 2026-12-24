import { describe, expect, it } from 'vitest';
import type { SecurityDescriptor } from '../../types';
import { encodeDrsuapiSecurityDescriptor } from './DrsuapiSecurityDescriptor';

function descriptor(overrides: Partial<SecurityDescriptor> = {}): SecurityDescriptor {
  return {
    id: 'security-descriptor-1',
    revision: 1,
    controlFlags: ['DACL_PRESENT'],
    dacl: [],
    sacl: [],
    ...overrides
  };
}

describe('MS-DTYP self-relative Security Descriptor encoding', () => {
  it('encodes owner, group, SACL, DACL and protected control flags', () => {
    const bytes = encodeDrsuapiSecurityDescriptor(descriptor({
      ownerSid: 'S-1-5-18',
      groupSid: 'S-1-5-32-544',
      controlFlags: ['DACL_PRESENT', 'SACL_PRESENT', 'DACL_PROTECTED', 'SACL_PROTECTED'],
      dacl: [{
        aceType: 'allow',
        trusteeSid: 'S-1-5-18',
        accessMask: 0x001f01ff,
        inheritanceFlags: ['object-inherit', 'container-inherit'],
        propagationFlags: [],
        inherited: false
      }],
      sacl: [{
        aceType: 'audit',
        trusteeSid: 'S-1-5-18',
        accessMask: 0x00000100,
        auditFlags: ['success', 'failure'],
        inheritanceFlags: [],
        propagationFlags: [],
        inherited: false
      }]
    }));
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    expect(bytes[0]).toBe(1);
    expect(view.getUint16(2, true)).toBe(0xb014);
    expect(view.getUint32(4, true)).toBe(20);
    expect(view.getUint32(8, true)).toBe(32);
    expect(view.getUint32(12, true)).toBe(48);
    expect(view.getUint32(16, true)).toBe(76);
    expect([...bytes.slice(20, 32)]).toEqual([1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
    expect([...bytes.slice(32, 48)]).toEqual([1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0]);

    const saclOffset = view.getUint32(12, true);
    expect(bytes[saclOffset]).toBe(2);
    expect(view.getUint16(saclOffset + 2, true)).toBe(28);
    expect(view.getUint16(saclOffset + 4, true)).toBe(1);
    expect(bytes[saclOffset + 8]).toBe(2);
    expect(bytes[saclOffset + 9]).toBe(0xc0);
    expect(view.getUint16(saclOffset + 10, true)).toBe(20);
    expect(view.getUint32(saclOffset + 12, true)).toBe(0x00000100);

    const daclOffset = view.getUint32(16, true);
    expect(bytes[daclOffset]).toBe(2);
    expect(view.getUint16(daclOffset + 2, true)).toBe(28);
    expect(bytes[daclOffset + 8]).toBe(0);
    expect(bytes[daclOffset + 9]).toBe(0x03);
    expect(view.getUint16(daclOffset + 10, true)).toBe(20);
    expect(view.getUint32(daclOffset + 12, true)).toBe(0x001f01ff);
  });

  it('encodes Object ACE GUIDs in Windows GUID byte order', () => {
    const bytes = encodeDrsuapiSecurityDescriptor(descriptor({
      dacl: [{
        aceType: 'allow',
        trusteeSid: 'S-1-5-18',
        accessMask: 0x20,
        objectTypeGuid: '11223344-5566-7788-99aa-bbccddeeff00',
        inheritedObjectTypeGuid: '00112233-4455-6677-8899-aabbccddeeff',
        inheritanceFlags: ['object-inherit'],
        propagationFlags: ['inherit-only'],
        inherited: true
      }]
    }));
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const daclOffset = view.getUint32(16, true);
    const aceOffset = daclOffset + 8;
    expect(bytes[daclOffset]).toBe(4);
    expect(view.getUint16(daclOffset + 2, true)).toBe(64);
    expect(bytes[aceOffset]).toBe(5);
    expect(bytes[aceOffset + 1]).toBe(0x19);
    expect(view.getUint16(aceOffset + 2, true)).toBe(56);
    expect(view.getUint32(aceOffset + 8, true)).toBe(3);
    expect([...bytes.slice(aceOffset + 12, aceOffset + 28)]).toEqual([
      0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77,
      0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00
    ]);
  });

  it('preserves an empty DACL as a present zero-entry ACL', () => {
    const bytes = encodeDrsuapiSecurityDescriptor(descriptor());
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    expect(bytes.length).toBe(28);
    expect(view.getUint16(2, true)).toBe(0x8004);
    expect(view.getUint32(16, true)).toBe(20);
    expect(bytes[20]).toBe(2);
    expect(view.getUint16(22, true)).toBe(8);
    expect(view.getUint16(24, true)).toBe(0);
  });

  it('rejects null DACLs, unknown flags, invalid SIDs and SACL entries without SACL_PRESENT', () => {
    const auditAce = {
      aceType: 'audit' as const,
      trusteeSid: 'S-1-5-18',
      accessMask: 1,
      auditFlags: ['success' as const],
      inheritanceFlags: [],
      propagationFlags: [],
      inherited: false
    };
    expect(() => encodeDrsuapiSecurityDescriptor(descriptor({ controlFlags: [] }))).toThrow();
    expect(() => encodeDrsuapiSecurityDescriptor(descriptor({
      controlFlags: ['DACL_PRESENT', 'UNKNOWN_FLAG']
    }))).toThrow();
    expect(() => encodeDrsuapiSecurityDescriptor(descriptor({
      dacl: [{ aceType: 'allow', trusteeSid: 'not-a-sid', accessMask: 1, inheritanceFlags: [], propagationFlags: [], inherited: false }]
    }))).toThrow();
    expect(() => encodeDrsuapiSecurityDescriptor(descriptor({ sacl: [auditAce] }))).toThrow();
  });
});
