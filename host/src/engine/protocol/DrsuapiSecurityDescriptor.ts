import type { AccessControlEntry, SecurityDescriptor } from '../../types';

type AclSection = 'dacl' | 'sacl';

const CONTROL_BITS: Record<string, number> = {
  DACL_PRESENT: 0x0004,
  SACL_PRESENT: 0x0010,
  DACL_PROTECTED: 0x1000,
  SACL_PROTECTED: 0x2000
};

function uint16(value: number): number[] {
  return [value & 0xff, (value >>> 8) & 0xff];
}

function uint32(value: number): number[] {
  const normalized = value >>> 0;
  return [
    normalized & 0xff,
    (normalized >>> 8) & 0xff,
    (normalized >>> 16) & 0xff,
    (normalized >>> 24) & 0xff
  ];
}

function parseDecimal(value: string, maximum: bigint, label: string): bigint {
  if (!/^[0-9]+$/.test(value)) throw new Error('Invalid ' + label + '.');
  const parsed = BigInt(value);
  if (parsed > maximum) throw new Error(label + ' is outside the supported range.');
  return parsed;
}

export function encodeDrsuapiSid(value: string): Uint8Array {
  const parts = value.trim().split('-');
  if (parts.length < 3 || parts[0].toUpperCase() !== 'S') {
    throw new Error('Invalid SID in DRSUAPI Security Descriptor.');
  }
  const revision = parseDecimal(parts[1], 0xffn, 'SID revision');
  const authority = parseDecimal(parts[2], 0xffffffffffffn, 'SID identifier authority');
  const subAuthorities = parts.slice(3).map(part =>
    parseDecimal(part, 0xffffffffn, 'SID sub-authority')
  );
  if (revision !== 1n || subAuthorities.length > 15) {
    throw new Error('Unsupported SID revision or sub-authority count.');
  }

  const result = new Uint8Array(8 + subAuthorities.length * 4);
  result[0] = Number(revision);
  result[1] = subAuthorities.length;
  for (let index = 0; index < 6; index += 1) {
    result[2 + index] = Number((authority >> BigInt((5 - index) * 8)) & 0xffn);
  }
  subAuthorities.forEach((subAuthority, index) => {
    const offset = 8 + index * 4;
    const value = Number(subAuthority);
    result[offset] = value & 0xff;
    result[offset + 1] = (value >>> 8) & 0xff;
    result[offset + 2] = (value >>> 16) & 0xff;
    result[offset + 3] = (value >>> 24) & 0xff;
  });
  return result;
}

function encodeGuid(value: string): Uint8Array {
  const normalized = value.trim().replace(/^\{|\}$/g, '').toLowerCase();
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(normalized)) {
    throw new Error('Invalid GUID in DRSUAPI Security Descriptor ACE.');
  }
  const [first, second, third, fourth, fifth] = normalized.split('-');
  const a = Number.parseInt(first, 16);
  const b = Number.parseInt(second, 16);
  const c = Number.parseInt(third, 16);
  return Uint8Array.from([
    a & 0xff, (a >>> 8) & 0xff, (a >>> 16) & 0xff, (a >>> 24) & 0xff,
    b & 0xff, (b >>> 8) & 0xff,
    c & 0xff, (c >>> 8) & 0xff,
    ...[...(fourth + fifth).match(/../g)!].map(part => Number.parseInt(part, 16))
  ]);
}

function encodeAce(ace: AccessControlEntry, section: AclSection): { bytes: Uint8Array; objectAce: boolean } {
  if (section === 'dacl' && ace.aceType === 'audit') {
    throw new Error('Audit ACEs cannot be encoded in a DACL.');
  }
  if (section === 'sacl' && ace.aceType !== 'audit') {
    throw new Error('Only Audit ACEs can be encoded in a SACL.');
  }
  if (!Number.isInteger(ace.accessMask) || ace.accessMask < 0 || ace.accessMask > 0xffffffff) {
    throw new Error('Invalid access mask in DRSUAPI Security Descriptor ACE.');
  }

  const inheritanceBits: Record<string, number> = {
    'object-inherit': 0x01,
    'container-inherit': 0x02
  };
  const propagationBits: Record<string, number> = {
    'no-propagate': 0x04,
    'inherit-only': 0x08
  };
  const inheritanceFlags = new Set(ace.inheritanceFlags);
  const propagationFlags = new Set(ace.propagationFlags);
  if (inheritanceFlags.size !== ace.inheritanceFlags.length
    || propagationFlags.size !== ace.propagationFlags.length) {
    throw new Error('Duplicate inheritance flag in DRSUAPI Security Descriptor ACE.');
  }

  let aceFlags = ace.inherited ? 0x10 : 0;
  for (const flag of ace.inheritanceFlags) {
    const bit = inheritanceBits[flag];
    if (bit === undefined) throw new Error('Unsupported ACE inheritance flag: ' + flag);
    aceFlags |= bit;
  }
  for (const flag of ace.propagationFlags) {
    const bit = propagationBits[flag];
    if (bit === undefined) throw new Error('Unsupported ACE propagation flag: ' + flag);
    aceFlags |= bit;
  }
  if (ace.propagationFlags.length && ace.inheritanceFlags.length === 0) {
    throw new Error('ACE propagation flags require an inheritance target.');
  }

  const auditFlags = ace.auditFlags || [];
  if (ace.aceType === 'audit') {
    if (!auditFlags.length || new Set(auditFlags).size !== auditFlags.length) {
      throw new Error('A SACL Audit ACE must specify Success and/or Failure auditing.');
    }
    for (const flag of auditFlags) {
      if (flag === 'success') aceFlags |= 0x40;
      else if (flag === 'failure') aceFlags |= 0x80;
      else throw new Error('Unsupported Audit ACE flag.');
    }
  } else if (auditFlags.length) {
    throw new Error('Audit flags are valid only on Audit ACEs.');
  }

  const objectAce = !!ace.objectTypeGuid || !!ace.inheritedObjectTypeGuid;
  const body: number[] = uint32(ace.accessMask);
  if (objectAce) {
    const objectFlags = (ace.objectTypeGuid ? 0x01 : 0)
      | (ace.inheritedObjectTypeGuid ? 0x02 : 0);
    body.push(...uint32(objectFlags));
    if (ace.objectTypeGuid) body.push(...encodeGuid(ace.objectTypeGuid));
    if (ace.inheritedObjectTypeGuid) body.push(...encodeGuid(ace.inheritedObjectTypeGuid));
  }
  body.push(...encodeDrsuapiSid(ace.trusteeSid));

  const aceType = objectAce
    ? (ace.aceType === 'allow' ? 0x05 : ace.aceType === 'deny' ? 0x06 : 0x07)
    : (ace.aceType === 'allow' ? 0x00 : ace.aceType === 'deny' ? 0x01 : 0x02);
  const size = 4 + body.length;
  if (size > 0xffff) throw new Error('DRSUAPI Security Descriptor ACE is too large.');
  return {
    bytes: Uint8Array.from([aceType, aceFlags, ...uint16(size), ...body]),
    objectAce
  };
}

function encodeAcl(aces: readonly AccessControlEntry[], section: AclSection): Uint8Array {
  if (aces.length > 0xffff) throw new Error('DRSUAPI Security Descriptor ACL has too many ACEs.');
  const encoded = aces.map(ace => encodeAce(ace, section));
  const size = 8 + encoded.reduce((total, item) => total + item.bytes.length, 0);
  if (size > 0xffff) throw new Error('DRSUAPI Security Descriptor ACL is too large.');
  const result = new Uint8Array(size);
  const view = new DataView(result.buffer);
  result[0] = encoded.some(item => item.objectAce) ? 4 : 2;
  view.setUint16(2, size, true);
  view.setUint16(4, encoded.length, true);
  let offset = 8;
  for (const item of encoded) {
    result.set(item.bytes, offset);
    offset += item.bytes.length;
  }
  return result;
}

/**
 * Encodes the supported Directory Security Descriptor subset as a Windows
 * self-relative SECURITY_DESCRIPTOR, suitable for the nTSecurityDescriptor
 * attribute value carried by MS-DRSR.
 */
export function encodeDrsuapiSecurityDescriptor(descriptor: SecurityDescriptor): Uint8Array {
  const flags = new Set(descriptor.controlFlags);
  if (flags.size !== descriptor.controlFlags.length) {
    throw new Error('Duplicate Security Descriptor control flag.');
  }
  for (const flag of flags) {
    if (CONTROL_BITS[flag] === undefined) {
      throw new Error('Unsupported Security Descriptor control flag: ' + flag);
    }
  }
  if (!flags.has('DACL_PRESENT')) {
    throw new Error('A null DACL is not supported by the WinLab Directory Engine.');
  }
  if (flags.has('SACL_PROTECTED') && !flags.has('SACL_PRESENT')) {
    throw new Error('SACL_PROTECTED requires SACL_PRESENT.');
  }
  if (!flags.has('SACL_PRESENT') && descriptor.sacl.length) {
    throw new Error('A Security Descriptor with SACL entries must set SACL_PRESENT.');
  }

  const owner = descriptor.ownerSid === undefined ? undefined : encodeDrsuapiSid(descriptor.ownerSid);
  const group = descriptor.groupSid === undefined ? undefined : encodeDrsuapiSid(descriptor.groupSid);
  const sacl = flags.has('SACL_PRESENT') ? encodeAcl(descriptor.sacl, 'sacl') : undefined;
  const dacl = encodeAcl(descriptor.dacl, 'dacl');

  const chunks: Uint8Array[] = [];
  let offset = 20;
  const append = (value: Uint8Array | undefined): number => {
    if (!value) return 0;
    const start = offset;
    chunks.push(value);
    offset += value.length;
    return start;
  };
  const ownerOffset = append(owner);
  const groupOffset = append(group);
  const saclOffset = append(sacl);
  const daclOffset = append(dacl);
  if (offset > 132096) throw new Error('DRSUAPI nTSecurityDescriptor exceeds the AD Schema range.');

  let control = 0x8000; // SE_SELF_RELATIVE
  for (const flag of flags) control |= CONTROL_BITS[flag];

  const result = new Uint8Array(offset);
  const view = new DataView(result.buffer);
  result[0] = 1; // SECURITY_DESCRIPTOR_REVISION
  result[1] = 0;
  view.setUint16(2, control, true);
  view.setUint32(4, ownerOffset, true);
  view.setUint32(8, groupOffset, true);
  view.setUint32(12, saclOffset, true);
  view.setUint32(16, daclOffset, true);
  let cursor = 20;
  for (const chunk of chunks) {
    result.set(chunk, cursor);
    cursor += chunk.length;
  }
  return result;
}
