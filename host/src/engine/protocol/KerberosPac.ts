import { kerberosAesChecksum } from './KerberosAesCrypto';
import { decodeAuthorizationData, encodeAuthorizationData, type KerberosAuthorizationDataElement } from './KerberosWire';
const MAX_PAC_BUFFERS = 64;
const MAX_PAC_BUFFER_SIZE = 1_048_576;
const MAX_PAC_SIZE = 4_194_304;
const MAX_GROUPS = 4096;
const MAX_EXTRA_SIDS = 256;
const MAX_UNICODE_BYTES = 0xfffe;
const PAC_USER_FLAG_EXTRA_SIDS = 0x00000020;
const PAC_USER_FLAG_RESOURCE_GROUPS = 0x00000200;
const NDR_POINTER_BASE = 0x00020000;

export const PAC_BUFFER_TYPE = {
  LOGON_INFO: 1,
  SERVER_CHECKSUM: 6,
  KDC_CHECKSUM: 7,
  CLIENT_INFO: 10,
  TICKET_CHECKSUM: 16,
  ATTRIBUTES_INFO: 17,
  REQUESTOR_SID: 18,
  EXTENDED_KDC_CHECKSUM: 19
} as const;

export interface PacBuffer {
  type: number;
  data: Uint8Array;
}

export interface PacGroupMembership {
  relativeId: number;
  attributes: number;
}

export interface PacSidAndAttributes {
  sid: string;
  attributes: number;
}

export interface PacLogonInfo {
  logonTime: bigint;
  logoffTime: bigint;
  kickOffTime: bigint;
  passwordLastSet: bigint;
  passwordCanChange: bigint;
  passwordMustChange: bigint;
  effectiveName: string;
  fullName: string;
  logonScript: string;
  profilePath: string;
  homeDirectory: string;
  homeDirectoryDrive: string;
  logonCount: number;
  badPasswordCount: number;
  userId: number;
  primaryGroupId: number;
  groupIds: PacGroupMembership[];
  userFlags: number;
  userSessionKey: Uint8Array;
  logonServer: string;
  logonDomainName: string;
  logonDomainId: string;
  reserved1?: [number, number];
  userAccountControl: number;
  subAuthStatus: number;
  lastSuccessfulILogon: bigint;
  lastFailedILogon: bigint;
  failedILogonCount: number;
  reserved3?: number;
  extraSids?: PacSidAndAttributes[];
  resourceGroupDomainSid?: string;
  resourceGroupIds?: PacGroupMembership[];
}

export interface PacInfoBuffer {
  type: number;
  size: number;
  offset: bigint;
}

function requirePac(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function uint32(value: number, field: string): number {
  requirePac(Number.isInteger(value) && value >= 0 && value <= 0xffffffff,
    field + ' must be an unsigned 32-bit integer.');
  return value;
}

function uint16(value: number, field: string): number {
  requirePac(Number.isInteger(value) && value >= 0 && value <= 0xffff,
    field + ' must be an unsigned 16-bit integer.');
  return value;
}

function align(value: number, boundary: number): number {
  return (value + boundary - 1) & ~(boundary - 1);
}

export function fileTimeFromDate(value: Date): bigint {
  requirePac(value instanceof Date && Number.isFinite(value.getTime()), 'PAC FILETIME requires a valid Date.');
  return (BigInt(value.getTime()) + 11_644_473_600_000n) * 10_000n;
}

export function encodeWindowsSid(value: string): Uint8Array {
  requirePac(typeof value === 'string' && value.length <= 184 && /^S-1-(?:\d+-)*\d+$/i.test(value),
    'PAC SID text is invalid.');
  const parts = value.split('-');
  const revision = Number(parts[1]);
  const authority = BigInt(parts[2]);
  const subAuthorities = parts.slice(3).map(Number);
  requirePac(revision === 1 && authority >= 0n && authority <= 0xffffffffffffn
    && subAuthorities.length <= 15
    && subAuthorities.every(item => Number.isSafeInteger(item) && item >= 0 && item <= 0xffffffff),
    'PAC SID components exceed the supported Windows SID bounds.');
  const bytes = new Uint8Array(8 + subAuthorities.length * 4);
  bytes[0] = revision;
  bytes[1] = subAuthorities.length;
  for (let index = 0; index < 6; index += 1) {
    bytes[7 - index] = Number((authority >> BigInt(index * 8)) & 0xffn);
  }
  const view = new DataView(bytes.buffer);
  subAuthorities.forEach((item, index) => view.setUint32(8 + index * 4, item, true));
  return bytes;
}

export function decodeWindowsSid(value: Uint8Array): string {
  requirePac(value instanceof Uint8Array && value.length >= 8 && value.length <= 68,
    'PAC SID byte sequence is outside the supported size.');
  const revision = value[0];
  const count = value[1];
  requirePac(revision === 1 && count <= 15 && value.length === 8 + count * 4,
    'PAC SID header or subauthority count is invalid.');
  let authority = 0n;
  for (let index = 2; index < 8; index += 1) authority = (authority << 8n) | BigInt(value[index]);
  const view = new DataView(value.buffer, value.byteOffset, value.byteLength);
  const subAuthorities: number[] = [];
  for (let index = 0; index < count; index += 1) {
    subAuthorities.push(view.getUint32(8 + index * 4, true));
  }
  return ['S', revision, authority.toString(), ...subAuthorities].join('-');
}

class Ndr32Writer {
  private readonly bytes: number[] = [];
  // Each referent owns a nested queue. NDR marshals nested pointer referents
  // before moving to the next sibling field (depth-first referent order).
  private readonly deferredScopes: Array<Array<() => void>> = [[]];
  private nextPointer = NDR_POINTER_BASE + 4;
  private deferredIndex = 0;

  get length(): number {
    return this.bytes.length;
  }

  u8(value: number): void {
    requirePac(Number.isInteger(value) && value >= 0 && value <= 0xff, 'NDR byte is invalid.');
    this.bytes.push(value);
  }

  u16(value: number): void {
    uint16(value, 'NDR USHORT');
    this.bytes.push(value & 0xff, (value >>> 8) & 0xff);
  }

  u32(value: number): void {
    uint32(value, 'NDR ULONG');
    this.bytes.push(value & 0xff, (value >>> 8) & 0xff, (value >>> 16) & 0xff, (value >>> 24) & 0xff);
  }

  u64(value: bigint): void {
    requirePac(typeof value === 'bigint' && value >= 0n && value <= 0xffffffffffffffffn,
      'NDR hyper integer is invalid.');
    for (let index = 0; index < 8; index += 1) {
      this.bytes.push(Number((value >> BigInt(index * 8)) & 0xffn));
    }
  }

  raw(value: Uint8Array): void {
    requirePac(value instanceof Uint8Array, 'NDR byte sequence is invalid.');
    for (const byte of value) this.bytes.push(byte);
  }

  align(boundary: number): void {
    const target = align(this.bytes.length, boundary);
    while (this.bytes.length < target) this.bytes.push(0);
  }

  uniquePointer(writeReferent?: () => void): number {
    if (!writeReferent) {
      this.u32(0);
      return 0;
    }
    const reference = this.nextPointer;
    this.nextPointer += 4;
    this.u32(reference);
    this.deferredScopes[this.deferredScopes.length - 1].push(() => {
      this.align(4);
      writeReferent();
    });
    return reference;
  }

  flushDeferred(): void {
    const processReferent = (referent: () => void): void => {
      const nested: Array<() => void> = [];
      this.deferredScopes.push(nested);
      try {
        referent();
      } finally {
        this.deferredScopes.pop();
      }
      for (const child of nested) processReferent(child);
      requirePac(this.bytes.length <= MAX_PAC_SIZE, 'NDR PAC logon information exceeds the supported size.');
    };
    const root = this.deferredScopes[0];
    while (this.deferredIndex < root.length) {
      processReferent(root[this.deferredIndex++]);
    }
  }

  patchU32(offset: number, value: number): void {
    uint32(value, 'NDR patch value');
    requirePac(offset >= 0 && offset + 4 <= this.bytes.length, 'NDR patch offset is invalid.');
    this.bytes[offset] = value & 0xff;
    this.bytes[offset + 1] = (value >>> 8) & 0xff;
    this.bytes[offset + 2] = (value >>> 16) & 0xff;
    this.bytes[offset + 3] = (value >>> 24) & 0xff;
  }

  finish(): Uint8Array {
    this.flushDeferred();
    return Uint8Array.from(this.bytes);
  }
}

function encodeUtf16(value: string): Uint8Array {
  requirePac(typeof value === 'string' && !value.includes('\0') && value.length <= 32767,
    'PAC Unicode string is invalid or too long.');
  const bytes = new Uint8Array(value.length * 2);
  const view = new DataView(bytes.buffer);
  for (let index = 0; index < value.length; index += 1) view.setUint16(index * 2, value.charCodeAt(index), true);
  return bytes;
}

function writeUnicodeString(writer: Ndr32Writer, value: string): void {
  const bytes = encodeUtf16(value);
  requirePac(bytes.length <= MAX_UNICODE_BYTES, 'PAC RPC_UNICODE_STRING exceeds the USHORT byte length.');
  writer.u16(bytes.length);
  writer.u16(bytes.length);
  // Windows PACs may use a non-null referent for an empty RPC_UNICODE_STRING.
  // Preserve that valid NDR representation with a zero-length conformant array.
  writer.uniquePointer(() => {
    const count = bytes.length / 2;
    writer.u32(count);
    writer.u32(0);
    writer.u32(count);
    writer.raw(bytes);
  });
}

function writeGroupArray(writer: Ndr32Writer, values: PacGroupMembership[]): void {
  requirePac(values.length <= MAX_GROUPS, 'PAC GroupIds exceeds the supported count.');
  writer.u32(values.length);
  writer.uniquePointer(values.length ? () => {
    writer.u32(values.length);
    for (const group of values) {
      writer.u32(uint32(group.relativeId, 'PAC group RID'));
      writer.u32(uint32(group.attributes, 'PAC group attributes'));
    }
  } : undefined);
}

function writeSid(writer: Ndr32Writer, sid: string): void {
  const encoded = encodeWindowsSid(sid);
  // RPC_SID contains a conformant SubAuthority array; NDR32 serializes its
  // maximum element count before the fixed SID header.
  writer.u32(encoded[1]);
  writer.raw(encoded);
}

function writeExtraSidArray(writer: Ndr32Writer, values: PacSidAndAttributes[]): void {
  requirePac(values.length <= MAX_EXTRA_SIDS, 'PAC ExtraSids exceeds the supported count.');
  writer.u32(values.length);
  writer.uniquePointer(values.length ? () => {
    writer.u32(values.length);
    for (const entry of values) {
      writer.uniquePointer(() => writeSid(writer, entry.sid));
      writer.u32(uint32(entry.attributes, 'PAC extra SID attributes'));
    }
  } : undefined);
}

export function encodePacLogonInfo(value: PacLogonInfo): Uint8Array {
  requirePac(value && value.userSessionKey instanceof Uint8Array && value.userSessionKey.length === 16,
    'PAC UserSessionKey must contain exactly 16 octets.');
  const extraSids = value.extraSids || [];
  const resourceGroupIds = value.resourceGroupIds || [];
  const reserved1Values = value.reserved1 || [0, 0];
  const hasExtraSidFlag = (value.userFlags & PAC_USER_FLAG_EXTRA_SIDS) !== 0;
  const hasResourceGroupFlag = (value.userFlags & PAC_USER_FLAG_RESOURCE_GROUPS) !== 0;
  requirePac(value.groupIds.length <= MAX_GROUPS
    && extraSids.length <= MAX_EXTRA_SIDS
    && resourceGroupIds.length <= MAX_GROUPS,
    'PAC membership arrays exceed their supported bounds.');
  requirePac((value.userFlags & ~(PAC_USER_FLAG_EXTRA_SIDS | PAC_USER_FLAG_RESOURCE_GROUPS)) === 0,
    'PAC UserFlags contains flags that are not valid for Kerberos authentication.');
  requirePac(hasExtraSidFlag === (extraSids.length > 0),
    'PAC UserFlags D bit must match the ExtraSids array.');
  const hasResourceGroups = !!value.resourceGroupDomainSid || resourceGroupIds.length > 0;
  requirePac(hasResourceGroupFlag === hasResourceGroups
    && (resourceGroupIds.length === 0 || !!value.resourceGroupDomainSid),
    'PAC UserFlags H bit must match the resource-group fields.');
  requirePac(value.userSessionKey.every(byte => byte === 0),
    'PAC UserSessionKey must be zero for Kerberos authentication.');
  requirePac(reserved1Values.length === 2 && reserved1Values.every(item => item === 0)
    && (value.reserved3 ?? 0) === 0 && value.subAuthStatus === 0,
    'PAC reserved and subauthentication fields must be zero for this Kerberos profile.');
  const writer = new Ndr32Writer();

  // Type Serialization 1 common and private headers.
  writer.u8(1);
  writer.u8(0x10);
  writer.u16(8);
  writer.u32(0xcccccccc);
  const objectLengthOffset = writer.length;
  writer.u32(0);
  // MS-RPCE Type Serialization 1 private-header filler is zero.
  writer.u32(0);

  // Top-level unique pointer to KERB_VALIDATION_INFO. Its referent is inline.
  writer.u32(NDR_POINTER_BASE);

  writer.u64(value.logonTime);
  writer.u64(value.logoffTime);
  writer.u64(value.kickOffTime);
  writer.u64(value.passwordLastSet);
  writer.u64(value.passwordCanChange);
  writer.u64(value.passwordMustChange);
  writeUnicodeString(writer, value.effectiveName);
  writeUnicodeString(writer, value.fullName);
  writeUnicodeString(writer, value.logonScript);
  writeUnicodeString(writer, value.profilePath);
  writeUnicodeString(writer, value.homeDirectory);
  writeUnicodeString(writer, value.homeDirectoryDrive);
  writer.u16(uint16(value.logonCount, 'PAC LogonCount'));
  writer.u16(uint16(value.badPasswordCount, 'PAC BadPasswordCount'));
  writer.u32(uint32(value.userId, 'PAC UserId'));
  writer.u32(uint32(value.primaryGroupId, 'PAC PrimaryGroupId'));
  writeGroupArray(writer, value.groupIds);
  writer.u32(uint32(value.userFlags, 'PAC UserFlags'));
  writer.raw(value.userSessionKey);
  writeUnicodeString(writer, value.logonServer);
  writeUnicodeString(writer, value.logonDomainName);
  writer.uniquePointer(() => writeSid(writer, value.logonDomainId));
  const reserved1 = value.reserved1 || [0, 0];
  writer.u32(uint32(reserved1[0], 'PAC Reserved1[0]'));
  writer.u32(uint32(reserved1[1], 'PAC Reserved1[1]'));
  writer.u32(uint32(value.userAccountControl, 'PAC UserAccountControl'));
  writer.u32(uint32(value.subAuthStatus, 'PAC SubAuthStatus'));
  writer.u64(value.lastSuccessfulILogon);
  writer.u64(value.lastFailedILogon);
  writer.u32(uint32(value.failedILogonCount, 'PAC FailedILogonCount'));
  // MS-PAC KERB_VALIDATION_INFO contains one Reserved3 ULONG, not an array.
  writer.u32(uint32(value.reserved3 ?? 0, 'PAC Reserved3'));
  writeExtraSidArray(writer, extraSids);
  writer.uniquePointer(value.resourceGroupDomainSid
    ? () => writeSid(writer, value.resourceGroupDomainSid!)
    : undefined);
  writeGroupArray(writer, resourceGroupIds);
  writer.flushDeferred();
  writer.patchU32(objectLengthOffset, writer.length - 16);
  return writer.finish();
}


export interface DecodedPacLogonInfo {
  logonTime: Date;
  logoffTime: bigint;
  kickOffTime: bigint;
  passwordLastSet: bigint;
  passwordCanChange: bigint;
  passwordMustChange: bigint;
  accountName: string;
  fullName: string;
  logonScript: string;
  profilePath: string;
  homeDirectory: string;
  homeDirectoryDrive: string;
  logonCount: number;
  badPasswordCount: number;
  userId: number;
  primaryGroupId: number;
  groupIds: PacGroupMembership[];
  userFlags: number;
  logonServer: string;
  domainNetbiosName: string;
  domainSid: string;
  reserved1: [number, number];
  userAccountControl: number;
  subAuthStatus: number;
  lastSuccessfulILogon: bigint;
  lastFailedILogon: bigint;
  failedILogonCount: number;
  reserved3: number;
  extraSids: PacSidAndAttributes[];
  resourceGroupDomainSid?: string;
  resourceGroupIds: PacGroupMembership[];
}

function readNdrU16(view: DataView, offset: number): number {
  requirePac(offset >= 0 && offset + 2 <= view.byteLength, 'PAC NDR USHORT is truncated.');
  return view.getUint16(offset, true);
}

function readNdrU32(view: DataView, offset: number): number {
  requirePac(offset >= 0 && offset + 4 <= view.byteLength, 'PAC NDR ULONG is truncated.');
  return view.getUint32(offset, true);
}

function readNdrU64(view: DataView, offset: number): bigint {
  requirePac(offset >= 0 && offset + 8 <= view.byteLength, 'PAC NDR hyper integer is truncated.');
  return view.getBigUint64(offset, true);
}

function pacDateFromFileTime(value: bigint): Date {
  const milliseconds = Number(value / 10000n - 11_644_473_600_000n);
  requirePac(Number.isSafeInteger(milliseconds), 'PAC logon FILETIME is outside the supported Date range.');
  const result = new Date(milliseconds);
  requirePac(Number.isFinite(result.getTime()), 'PAC logon FILETIME is invalid.');
  return result;
}

interface NdrUnicodeHeader {
  length: number;
  maximumLength: number;
  referent: number;
}

/** Decode the bounded NDR32 / Type Serialization 1 KERB_VALIDATION_INFO profile emitted by this KDC. */
export function decodePacLogonInfo(value: Uint8Array): DecodedPacLogonInfo {
  requirePac(value instanceof Uint8Array && value.length >= 16 + 4 + 216
    && value.length <= MAX_PAC_BUFFER_SIZE, 'PAC_LOGON_INFO NDR buffer is truncated or too large.');
  const view = new DataView(value.buffer, value.byteOffset, value.byteLength);
  requirePac(value[0] === 1 && value[1] === 0x10
    && readNdrU16(view, 2) === 8
    && readNdrU32(view, 4) === 0xcccccccc
    && readNdrU32(view, 12) === 0,
    'PAC_LOGON_INFO Type Serialization 1 header is invalid.');
  const objectLength = readNdrU32(view, 8);
  requirePac(objectLength === value.length - 16,
    'PAC_LOGON_INFO Type Serialization object length does not match the buffer.');
  const topLevelReferent = readNdrU32(view, 16);
  requirePac(topLevelReferent !== 0 && (topLevelReferent & 3) === 0,
    'PAC_LOGON_INFO KERB_VALIDATION_INFO pointer is invalid.');

  const structure = 20;
  const structureEnd = structure + 216;
  requirePac(structureEnd <= value.length, 'PAC_LOGON_INFO KERB_VALIDATION_INFO is truncated.');
  const cursor = { value: structureEnd };
  const pointerIds = new Set<number>([topLevelReferent]);
  const deferredScopes: Array<Array<() => void>> = [[]];
  let deferredCount = 0;
  const enqueuePointer = (referent: number, decode: () => void): void => {
    requirePac(referent !== 0 && (referent & 3) === 0 && !pointerIds.has(referent),
      'PAC_LOGON_INFO contains a null, unaligned or duplicate NDR referent.');
    pointerIds.add(referent);
    deferredScopes[deferredScopes.length - 1].push(decode);
    deferredCount += 1;
    requirePac(deferredCount <= MAX_GROUPS + MAX_EXTRA_SIDS + 32,
      'PAC_LOGON_INFO contains too many deferred NDR referents.');
  };

  const strings = new Array<string>(8).fill('');
  const readUnicodeHeader = (offset: number, index: number): void => {
    const header: NdrUnicodeHeader = {
      length: readNdrU16(view, offset),
      maximumLength: readNdrU16(view, offset + 2),
      referent: readNdrU32(view, offset + 4)
    };
    if (header.referent === 0) {
      requirePac(header.length === 0 && header.maximumLength === 0,
        'PAC_LOGON_INFO null RPC_UNICODE_STRING has nonzero lengths.');
      strings[index] = '';
      return;
    }
    requirePac(header.length % 2 === 0
      && header.maximumLength >= header.length && header.maximumLength % 2 === 0
      && header.maximumLength <= MAX_UNICODE_BYTES,
      'PAC_LOGON_INFO RPC_UNICODE_STRING lengths are invalid.');
    enqueuePointer(header.referent, () => {
      cursor.value = align(cursor.value, 4);
      const maximumCount = readNdrU32(view, cursor.value);
      const arrayOffset = readNdrU32(view, cursor.value + 4);
      const actualCount = readNdrU32(view, cursor.value + 8);
      cursor.value += 12;
      requirePac(arrayOffset === 0 && maximumCount * 2 === header.maximumLength
        && actualCount * 2 === header.length && actualCount <= 32767,
        'PAC_LOGON_INFO conformant Unicode array does not match RPC_UNICODE_STRING lengths.');
      requirePac(cursor.value + actualCount * 2 <= value.length,
        'PAC_LOGON_INFO Unicode string data is truncated.');
      try {
        strings[index] = new TextDecoder('utf-16le', { fatal: true }).decode(
          value.subarray(cursor.value, cursor.value + actualCount * 2)
        );
      } catch {
        throw new Error('PAC_LOGON_INFO Unicode string contains invalid UTF-16LE.');
      }
      cursor.value = align(cursor.value + actualCount * 2, 4);
    });
  };

  const readSidAtCursor = (): string => {
    cursor.value = align(cursor.value, 4);
    const maximumSubAuthorities = readNdrU32(view, cursor.value);
    cursor.value += 4;
    requirePac(maximumSubAuthorities <= 15 && cursor.value + 8 <= value.length,
      'PAC_LOGON_INFO SID conformant array count is invalid.');
    const count = value[cursor.value + 1];
    requirePac(count === maximumSubAuthorities && count <= 15,
      'PAC_LOGON_INFO SID conformant array count does not match its SID header.');
    const length = 8 + count * 4;
    requirePac(cursor.value + length <= value.length, 'PAC_LOGON_INFO SID sub-authorities are truncated.');
    const sidBytes = value.slice(cursor.value, cursor.value + length);
    requirePac(sidBytes[0] === 1 && sidBytes.length === 8 + sidBytes[1] * 4,
      'PAC_LOGON_INFO SID header is invalid at NDR offset 0x' + cursor.value.toString(16)
        + ' (revision=' + sidBytes[0] + ', subAuthorities=' + sidBytes[1] + ').');
    const sid = decodeWindowsSid(sidBytes);
    cursor.value = align(cursor.value + length, 4);
    return sid;
  };

  const readGroupArray = (
    referent: number,
    count: number,
    assign: (groups: PacGroupMembership[]) => void
  ): void => {
    if (referent === 0) {
      requirePac(count === 0, 'PAC_LOGON_INFO group count has a null pointer.');
      assign([]);
      return;
    }
    requirePac(count > 0 && count <= MAX_GROUPS,
      'PAC_LOGON_INFO group array count is outside the supported range.');
    enqueuePointer(referent, () => {
      cursor.value = align(cursor.value, 4);
      const maximumCount = readNdrU32(view, cursor.value);
      cursor.value += 4;
      requirePac(maximumCount === count, 'PAC_LOGON_INFO group array count does not match GroupCount.');
      requirePac(cursor.value + count * 8 <= value.length, 'PAC_LOGON_INFO group array is truncated.');
      const groups: PacGroupMembership[] = [];
      for (let index = 0; index < count; index += 1) {
        groups.push({
          relativeId: readNdrU32(view, cursor.value),
          attributes: readNdrU32(view, cursor.value + 4)
        });
        cursor.value += 8;
      }
      assign(groups);
    });
  };

  const logonTime = readNdrU64(view, structure);
  const logoffTime = readNdrU64(view, structure + 8);
  const kickOffTime = readNdrU64(view, structure + 16);
  const passwordLastSet = readNdrU64(view, structure + 24);
  const passwordCanChange = readNdrU64(view, structure + 32);
  const passwordMustChange = readNdrU64(view, structure + 40);
  for (let index = 0; index < 6; index += 1) {
    readUnicodeHeader(structure + 48 + index * 8, index);
  }

  const logonCount = readNdrU16(view, structure + 96);
  const badPasswordCount = readNdrU16(view, structure + 98);
  const userId = readNdrU32(view, structure + 100);
  const primaryGroupId = readNdrU32(view, structure + 104);
  const groupCount = readNdrU32(view, structure + 108);
  const groupReferent = readNdrU32(view, structure + 112);
  let groupIds: PacGroupMembership[] = [];
  readGroupArray(groupReferent, groupCount, groups => { groupIds = groups; });
  const userFlags = readNdrU32(view, structure + 116);
  const userSessionKeyOffset = structure + 120;
  for (let index = 0; index < 16; index += 1) {
    requirePac(value[userSessionKeyOffset + index] === 0,
      'PAC UserSessionKey must be zero for Kerberos authentication.');
  }
  const logonServerOffset = structure + 136;
  const domainNameOffset = structure + 144;
  readUnicodeHeader(logonServerOffset, 6);
  readUnicodeHeader(domainNameOffset, 7);
  const domainSidReferent = readNdrU32(view, structure + 152);
  const reserved1: [number, number] = [
    readNdrU32(view, structure + 156),
    readNdrU32(view, structure + 160)
  ];
  const userAccountControl = readNdrU32(view, structure + 164);
  const subAuthStatus = readNdrU32(view, structure + 168);
  const lastSuccessfulILogon = readNdrU64(view, structure + 172);
  const lastFailedILogon = readNdrU64(view, structure + 180);
  const failedILogonCount = readNdrU32(view, structure + 188);
  const reserved3 = readNdrU32(view, structure + 192);
  const sidCount = readNdrU32(view, structure + 196);
  const extraSidsReferent = readNdrU32(view, structure + 200);
  const resourceDomainSidReferent = readNdrU32(view, structure + 204);
  const resourceGroupCount = readNdrU32(view, structure + 208);
  const resourceGroupReferent = readNdrU32(view, structure + 212);
  const hasExtraSidFlag = (userFlags & PAC_USER_FLAG_EXTRA_SIDS) !== 0;
  const hasResourceGroupFlag = (userFlags & PAC_USER_FLAG_RESOURCE_GROUPS) !== 0;
  const hasResourceGroups = resourceDomainSidReferent !== 0
    || resourceGroupCount > 0 || resourceGroupReferent !== 0;
  // MS-PAC requires unknown UserFlags bits and Reserved1 / Reserved3 to be
  // zero when sent, but explicitly says receivers MUST ignore them. Only D/H
  // carry KILE referent-presence semantics here.
  requirePac(hasExtraSidFlag === (sidCount > 0) && hasExtraSidFlag === (extraSidsReferent !== 0),
    'PAC UserFlags D bit does not match SidCount / ExtraSids.');
  requirePac(hasResourceGroupFlag === hasResourceGroups,
    'PAC UserFlags H bit does not match the resource-group fields.');
  requirePac(subAuthStatus === 0,
    'PAC SubAuthStatus must be zero for this Kerberos profile.');

  let domainSid = '';
  if (domainSidReferent !== 0) {
    enqueuePointer(domainSidReferent, () => { domainSid = readSidAtCursor(); });
  }
  let extraSids: PacSidAndAttributes[] = [];
  if (extraSidsReferent === 0) {
    requirePac(sidCount === 0, 'PAC_LOGON_INFO ExtraSids count has a null pointer.');
  } else {
    requirePac(sidCount > 0 && sidCount <= MAX_EXTRA_SIDS,
      'PAC_LOGON_INFO ExtraSids count is outside the supported range.');
    enqueuePointer(extraSidsReferent, () => {
      cursor.value = align(cursor.value, 4);
      const maximumCount = readNdrU32(view, cursor.value);
      cursor.value += 4;
      requirePac(maximumCount === sidCount, 'PAC_LOGON_INFO ExtraSids array count does not match SidCount.');
      requirePac(cursor.value + sidCount * 8 <= value.length, 'PAC_LOGON_INFO ExtraSids array is truncated.');
      extraSids = [];
      for (let index = 0; index < sidCount; index += 1) {
        const sidReferent = readNdrU32(view, cursor.value);
        const attributes = readNdrU32(view, cursor.value + 4);
        cursor.value += 8;
        const entry: PacSidAndAttributes = { sid: '', attributes };
        extraSids.push(entry);
        enqueuePointer(sidReferent, () => { entry.sid = readSidAtCursor(); });
      }
    });
  }

  let resourceGroupDomainSid: string | undefined;
  if (resourceDomainSidReferent !== 0) {
    enqueuePointer(resourceDomainSidReferent, () => { resourceGroupDomainSid = readSidAtCursor(); });
  }
  let resourceGroupIds: PacGroupMembership[] = [];
  readGroupArray(resourceGroupReferent, resourceGroupCount, groups => { resourceGroupIds = groups; });

  const processDeferred = (queue: Array<() => void>): void => {
    for (const decode of queue) {
      const nested: Array<() => void> = [];
      deferredScopes.push(nested);
      try {
        decode();
      } finally {
        deferredScopes.pop();
      }
      requirePac(cursor.value <= value.length, 'PAC_LOGON_INFO deferred NDR data exceeds the buffer.');
      processDeferred(nested);
    }
  };
  processDeferred(deferredScopes[0]);
  requirePac(cursor.value === value.length,
    'PAC_LOGON_INFO contains truncated or unexpected trailing NDR data.');

  return {
    logonTime: pacDateFromFileTime(logonTime),
    logoffTime,
    kickOffTime,
    passwordLastSet,
    passwordCanChange,
    passwordMustChange,
    accountName: strings[0],
    fullName: strings[1],
    logonScript: strings[2],
    profilePath: strings[3],
    homeDirectory: strings[4],
    homeDirectoryDrive: strings[5],
    logonCount,
    badPasswordCount,
    userId,
    primaryGroupId,
    groupIds,
    userFlags,
    logonServer: strings[6],
    domainNetbiosName: strings[7],
    domainSid,
    reserved1,
    userAccountControl,
    subAuthStatus,
    lastSuccessfulILogon,
    lastFailedILogon,
    failedILogonCount,
    reserved3,
    extraSids,
    ...(resourceGroupDomainSid ? { resourceGroupDomainSid } : {}),
    resourceGroupIds
  };
}

export function decodePacClientInfo(value: Uint8Array): { clientId: bigint; accountName: string } {
  requirePac(value instanceof Uint8Array && value.length >= 10, 'PAC_CLIENT_INFO is truncated.');
  const view = new DataView(value.buffer, value.byteOffset, value.byteLength);
  const nameLength = view.getUint16(8, true);
  requirePac(nameLength > 0 && nameLength % 2 === 0 && value.length === 10 + nameLength,
    'PAC_CLIENT_INFO NameLength is invalid.');
  let accountName: string;
  try {
    accountName = new TextDecoder('utf-16le', { fatal: true }).decode(value.subarray(10));
  } catch {
    throw new Error('PAC_CLIENT_INFO Name is not valid UTF-16LE.');
  }
  requirePac(accountName.length > 0 && accountName.length <= 256,
    'PAC_CLIENT_INFO account name is outside the supported length.');
  return { clientId: view.getBigUint64(0, true), accountName };
}

export function encodePacClientInfo(clientId: bigint, accountName: string): Uint8Array {
  requirePac(typeof clientId === 'bigint' && clientId >= 0n && clientId <= 0xffffffffffffffffn,
    'PAC_CLIENT_INFO ClientId is invalid.');
  const name = encodeUtf16(accountName);
  requirePac(name.length > 0 && name.length <= MAX_UNICODE_BYTES,
    'PAC_CLIENT_INFO account name length is invalid.');
  const result = new Uint8Array(10 + name.length);
  const view = new DataView(result.buffer);
  view.setBigUint64(0, clientId, true);
  view.setUint16(8, name.length, true);
  result.set(name, 10);
  return result;
}

export function encodePacRequestorSid(sid: string): Uint8Array {
  return encodeWindowsSid(sid);
}

export function decodePacRequestorSid(value: Uint8Array): string {
  return decodeWindowsSid(value);
}

export function encodePacSignatureData(signatureType: number, signature: Uint8Array): Uint8Array {
  requirePac(signature instanceof Uint8Array && signature.length === 12,
    'AES PAC signatures must contain 12 octets.');
  requirePac(signatureType === 15 || signatureType === 16,
    'PAC signature type must be AES128 HMAC-SHA1-96 (15) or AES256 HMAC-SHA1-96 (16).');
  const result = new Uint8Array(4 + signature.length);
  new DataView(result.buffer).setInt32(0, signatureType, true);
  result.set(signature, 4);
  return result;
}

export function decodePacSignatureData(value: Uint8Array): { signatureType: number; signature: Uint8Array } {
  requirePac(value instanceof Uint8Array && value.length === 16, 'PAC signature buffer length is invalid.');
  const signatureType = new DataView(value.buffer, value.byteOffset, value.byteLength).getInt32(0, true);
  requirePac(signatureType === 15 || signatureType === 16, 'PAC signature type is unsupported.');
  return { signatureType, signature: value.slice(4) };
}

function pacBufferRange(pac: Uint8Array, bufferType: number): { offset: number; size: number } | null {
  const view = new DataView(pac.buffer, pac.byteOffset, pac.byteLength);
  const count = view.getUint32(0, true);
  for (let index = 0; index < count; index += 1) {
    const entryOffset = 8 + index * 16;
    if (view.getUint32(entryOffset, true) !== bufferType) continue;
    const size = view.getUint32(entryOffset + 4, true);
    const offset = Number(view.getBigUint64(entryOffset + 8, true));
    return { offset, size };
  }
  return null;
}

function pacSignature(pac: Uint8Array, bufferType: number): { signatureType: number; signature: Uint8Array; offset: number } {
  const range = pacBufferRange(pac, bufferType);
  requirePac(!!range && range.size === 16, 'PAC signature buffer is missing or malformed.');
  const view = new DataView(pac.buffer, pac.byteOffset + range!.offset, range!.size);
  const signatureType = view.getInt32(0, true);
  requirePac(signatureType === 15 || signatureType === 16, 'PAC signature buffer uses an unsupported checksum type.');
  return { signatureType, signature: pac.slice(range!.offset + 4, range!.offset + 16), offset: range!.offset };
}

function patchPacSignature(pac: Uint8Array, bufferType: number, signatureType: number, signature: Uint8Array): void {
  const range = pacBufferRange(pac, bufferType);
  requirePac(!!range && range.size === 16, 'PAC signature buffer is missing or malformed.');
  pac.set(encodePacSignatureData(signatureType, signature), range!.offset);
}

function zeroPacSignature(pac: Uint8Array, bufferType: number): void {
  const range = pacBufferRange(pac, bufferType);
  requirePac(!!range && range.size === 16, 'PAC signature buffer is missing or malformed.');
  pac.fill(0, range!.offset + 4, range!.offset + 16);
}

function zeroAllPacSignatures(pac: Uint8Array): void {
  // The Ticket Checksum is calculated first and is covered by the PAC
  // signatures. Only the three PAC-signature fields are zeroed here.
  for (const type of [
    PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM,
    PAC_BUFFER_TYPE.SERVER_CHECKSUM,
    PAC_BUFFER_TYPE.KDC_CHECKSUM
  ]) zeroPacSignature(pac, type);
}

function checksumTypeForKey(key: Uint8Array): number {
  requirePac(key instanceof Uint8Array && (key.length === 16 || key.length === 32),
    'PAC signing keys must be AES128 or AES256.');
  return key.length === 16 ? 15 : 16;
}

function constantTimeEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) difference |= left[index] ^ right[index];
  return difference === 0;
}

export async function signPac(
  baseBuffers: PacBuffer[],
  keys: { serviceKey: Uint8Array; krbtgtKey: Uint8Array },
  ticketChecksumInput: Uint8Array
): Promise<Uint8Array> {
  requirePac(ticketChecksumInput instanceof Uint8Array && ticketChecksumInput.length > 0
    && ticketChecksumInput.length <= MAX_PAC_SIZE, 'PAC ticket-checksum input is invalid.');
  const signatureTypes = new Set<number>([
    PAC_BUFFER_TYPE.SERVER_CHECKSUM,
    PAC_BUFFER_TYPE.KDC_CHECKSUM,
    PAC_BUFFER_TYPE.TICKET_CHECKSUM,
    PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM
  ]);
  requirePac(!baseBuffers.some(buffer => signatureTypes.has(buffer.type)),
    'PAC base buffers must not contain pre-existing signature buffers.');
  const serviceSignatureType = checksumTypeForKey(keys.serviceKey);
  const kdcSignatureType = checksumTypeForKey(keys.krbtgtKey);
  const pac = encodePac([
    ...baseBuffers,
    { type: PAC_BUFFER_TYPE.SERVER_CHECKSUM, data: encodePacSignatureData(serviceSignatureType, new Uint8Array(12)) },
    { type: PAC_BUFFER_TYPE.KDC_CHECKSUM, data: encodePacSignatureData(kdcSignatureType, new Uint8Array(12)) },
    { type: PAC_BUFFER_TYPE.TICKET_CHECKSUM, data: encodePacSignatureData(kdcSignatureType, new Uint8Array(12)) },
    { type: PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM, data: encodePacSignatureData(kdcSignatureType, new Uint8Array(12)) }
  ]);
  let ticketChecksum: Uint8Array | null = null;
  let extendedChecksum: Uint8Array | null = null;
  let serverChecksum: Uint8Array | null = null;
  let kdcChecksum: Uint8Array | null = null;
  let extendedInput: Uint8Array | null = null;
  let serverInput: Uint8Array | null = null;
  try {
    ticketChecksum = await kerberosAesChecksum(keys.krbtgtKey, 17, ticketChecksumInput);
    patchPacSignature(pac, PAC_BUFFER_TYPE.TICKET_CHECKSUM, kdcSignatureType, ticketChecksum);

    extendedInput = pac.slice();
    zeroAllPacSignatures(extendedInput);
    extendedChecksum = await kerberosAesChecksum(keys.krbtgtKey, 17, extendedInput);
    patchPacSignature(pac, PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM, kdcSignatureType, extendedChecksum);

    serverInput = pac.slice();
    zeroPacSignature(serverInput, PAC_BUFFER_TYPE.SERVER_CHECKSUM);
    zeroPacSignature(serverInput, PAC_BUFFER_TYPE.KDC_CHECKSUM);
    serverChecksum = await kerberosAesChecksum(keys.serviceKey, 17, serverInput);
    patchPacSignature(pac, PAC_BUFFER_TYPE.SERVER_CHECKSUM, serviceSignatureType, serverChecksum);

    kdcChecksum = await kerberosAesChecksum(keys.krbtgtKey, 17, serverChecksum);
    patchPacSignature(pac, PAC_BUFFER_TYPE.KDC_CHECKSUM, kdcSignatureType, kdcChecksum);
    return pac;
  } catch (cause) {
    pac.fill(0);
    throw cause;
  } finally {
    ticketChecksum?.fill(0);
    extendedChecksum?.fill(0);
    serverChecksum?.fill(0);
    kdcChecksum?.fill(0);
    extendedInput?.fill(0);
    serverInput?.fill(0);
  }
}

export async function verifyPacSignatures(
  pac: Uint8Array,
  keys: { serviceKey: Uint8Array; krbtgtKey: Uint8Array },
  ticketChecksumInput: Uint8Array
): Promise<boolean> {
  let server: ReturnType<typeof pacSignature> | null = null;
  let kdc: ReturnType<typeof pacSignature> | null = null;
  let ticket: ReturnType<typeof pacSignature> | null = null;
  let extended: ReturnType<typeof pacSignature> | null = null;
  let expectedTicket: Uint8Array | null = null;
  let expectedExtended: Uint8Array | null = null;
  let expectedServer: Uint8Array | null = null;
  let expectedKdc: Uint8Array | null = null;
  let extendedInput: Uint8Array | null = null;
  let serverInput: Uint8Array | null = null;
  try {
    const buffers = decodePac(pac);
    for (const type of [
      PAC_BUFFER_TYPE.SERVER_CHECKSUM,
      PAC_BUFFER_TYPE.KDC_CHECKSUM,
      PAC_BUFFER_TYPE.TICKET_CHECKSUM,
      PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM
    ]) {
      if (!buffers.some(buffer => buffer.type === type && buffer.data.length === 16)) return false;
    }
    const serviceType = checksumTypeForKey(keys.serviceKey);
    const kdcType = checksumTypeForKey(keys.krbtgtKey);
    server = pacSignature(pac, PAC_BUFFER_TYPE.SERVER_CHECKSUM);
    kdc = pacSignature(pac, PAC_BUFFER_TYPE.KDC_CHECKSUM);
    ticket = pacSignature(pac, PAC_BUFFER_TYPE.TICKET_CHECKSUM);
    extended = pacSignature(pac, PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM);
    if (server.signatureType !== serviceType || kdc.signatureType !== kdcType
      || ticket.signatureType !== kdcType || extended.signatureType !== kdcType) return false;

    expectedTicket = await kerberosAesChecksum(keys.krbtgtKey, 17, ticketChecksumInput);
    if (!constantTimeEqual(ticket.signature, expectedTicket)) return false;

    extendedInput = pac.slice();
    zeroAllPacSignatures(extendedInput);
    expectedExtended = await kerberosAesChecksum(keys.krbtgtKey, 17, extendedInput);
    if (!constantTimeEqual(extended.signature, expectedExtended)) return false;

    serverInput = pac.slice();
    zeroPacSignature(serverInput, PAC_BUFFER_TYPE.SERVER_CHECKSUM);
    zeroPacSignature(serverInput, PAC_BUFFER_TYPE.KDC_CHECKSUM);
    expectedServer = await kerberosAesChecksum(keys.serviceKey, 17, serverInput);
    if (!constantTimeEqual(server.signature, expectedServer)) return false;

    expectedKdc = await kerberosAesChecksum(keys.krbtgtKey, 17, server.signature);
    return constantTimeEqual(kdc.signature, expectedKdc);
  } catch {
    return false;
  } finally {
    server?.signature.fill(0);
    kdc?.signature.fill(0);
    ticket?.signature.fill(0);
    extended?.signature.fill(0);
    expectedTicket?.fill(0);
    expectedExtended?.fill(0);
    expectedServer?.fill(0);
    expectedKdc?.fill(0);
    extendedInput?.fill(0);
    serverInput?.fill(0);
  }
}

// Verify the service-key PAC checksum when the krbtgt key is not available.
// This is useful for inspecting a Windows-issued service ticket, but it does
// not establish the KDC checksum or the PAC Ticket / Extended KDC checksums.
export async function verifyPacServerSignature(
  pac: Uint8Array,
  serviceKey: Uint8Array
): Promise<boolean> {
  let server: ReturnType<typeof pacSignature> | null = null;
  let kdc: ReturnType<typeof pacSignature> | null = null;
  let expectedServer: Uint8Array | null = null;
  let serverInput: Uint8Array | null = null;
  try {
    decodePac(pac);
    server = pacSignature(pac, PAC_BUFFER_TYPE.SERVER_CHECKSUM);
    kdc = pacSignature(pac, PAC_BUFFER_TYPE.KDC_CHECKSUM);
    if (server.signatureType !== checksumTypeForKey(serviceKey)
      || (kdc.signatureType !== 15 && kdc.signatureType !== 16)) return false;

    serverInput = pac.slice();
    zeroPacSignature(serverInput, PAC_BUFFER_TYPE.SERVER_CHECKSUM);
    zeroPacSignature(serverInput, PAC_BUFFER_TYPE.KDC_CHECKSUM);
    expectedServer = await kerberosAesChecksum(serviceKey, 17, serverInput);
    return constantTimeEqual(server.signature, expectedServer);
  } catch {
    return false;
  } finally {
    server?.signature.fill(0);
    kdc?.signature.fill(0);
    expectedServer?.fill(0);
    serverInput?.fill(0);
  }
}

export function encodePac(buffers: PacBuffer[]): Uint8Array {
  requirePac(Array.isArray(buffers) && buffers.length > 0 && buffers.length <= MAX_PAC_BUFFERS,
    'PAC must contain between 1 and 64 buffers.');
  const seen = new Set<number>();
  const sorted = buffers.map(buffer => {
    requirePac(buffer && Number.isInteger(buffer.type) && buffer.type >= 0 && buffer.type <= 0xffffffff,
      'PAC buffer type is invalid.');
    requirePac(buffer.data instanceof Uint8Array && buffer.data.length <= MAX_PAC_BUFFER_SIZE,
      'PAC buffer data is invalid or exceeds the supported size.');
    requirePac(!seen.has(buffer.type), 'PAC contains a duplicate buffer type.');
    seen.add(buffer.type);
    return { type: buffer.type, data: buffer.data };
  }).sort((left, right) => left.type - right.type);

  const tableEnd = 8 + sorted.length * 16;
  let cursor = align(tableEnd, 8);
  const entries: PacInfoBuffer[] = [];
  for (const buffer of sorted) {
    cursor = align(cursor, 8);
    entries.push({ type: buffer.type, size: buffer.data.length, offset: BigInt(cursor) });
    cursor += buffer.data.length;
    requirePac(cursor <= MAX_PAC_SIZE, 'PAC exceeds the supported total size.');
  }
  const result = new Uint8Array(cursor);
  const view = new DataView(result.buffer);
  view.setUint32(0, sorted.length, true);
  view.setUint32(4, 0, true);
  for (let index = 0; index < entries.length; index += 1) {
    const tableOffset = 8 + index * 16;
    const entry = entries[index];
    view.setUint32(tableOffset, entry.type, true);
    view.setUint32(tableOffset + 4, entry.size, true);
    view.setBigUint64(tableOffset + 8, entry.offset, true);
    result.set(sorted[index].data, Number(entry.offset));
  }
  return result;
}

export function decodePac(value: Uint8Array): PacBuffer[] {
  requirePac(value instanceof Uint8Array && value.length >= 24 && value.length <= MAX_PAC_SIZE,
    'PAC input size is invalid.');
  const view = new DataView(value.buffer, value.byteOffset, value.byteLength);
  const count = view.getUint32(0, true);
  const version = view.getUint32(4, true);
  requirePac(count > 0 && count <= MAX_PAC_BUFFERS && version === 0,
    'PAC header count or version is invalid.');
  const tableEnd = 8 + count * 16;
  requirePac(tableEnd <= value.length, 'PAC_INFO_BUFFER table is truncated.');
  const seen = new Set<number>();
  const ranges: Array<{ start: number; end: number }> = [];
  const buffers: PacBuffer[] = [];
  for (let index = 0; index < count; index += 1) {
    const offset = 8 + index * 16;
    const type = view.getUint32(offset, true);
    const size = view.getUint32(offset + 4, true);
    const rawOffset = view.getBigUint64(offset + 8, true);
    requirePac(!seen.has(type), 'PAC contains a duplicate buffer type.');
    seen.add(type);
    requirePac(rawOffset <= BigInt(Number.MAX_SAFE_INTEGER), 'PAC buffer offset exceeds the safe integer range.');
    const start = Number(rawOffset);
    const end = start + size;
    requirePac(start >= align(tableEnd, 8) && start % 8 === 0
      && end >= start && end <= value.length && size <= MAX_PAC_BUFFER_SIZE,
      'PAC buffer offset, alignment or size is invalid.');
    ranges.push({ start, end });
    buffers.push({ type, data: value.slice(start, end) });
  }
  ranges.sort((left, right) => left.start - right.start);
  for (let index = 1; index < ranges.length; index += 1) {
    requirePac(ranges[index - 1].end <= ranges[index].start, 'PAC buffers overlap.');
  }
  return buffers;
}

export function encodePacAuthorizationData(pac: Uint8Array): KerberosAuthorizationDataElement[] {
  requirePac(pac instanceof Uint8Array && pac.length > 0 && pac.length <= MAX_PAC_SIZE,
    'AD-WIN2K-PAC data is empty or exceeds the supported size.');
  const inner = encodeAuthorizationData([{ type: 128, data: pac }]);
  return [{ type: 1, data: inner }];
}

export function decodePacAuthorizationData(values: KerberosAuthorizationDataElement[]): Uint8Array | null {
  requirePac(Array.isArray(values) && values.length <= 64,
    'Kerberos AuthorizationData exceeds the supported element count.');
  for (const value of values) {
    if (value.type !== 1) continue;
    const inner = decodeAuthorizationData(value.data);
    const pac = inner.find(entry => entry.type === 128);
    if (pac) {
      requirePac(pac.data.length > 0 && pac.data.length <= MAX_PAC_SIZE,
        'AD-WIN2K-PAC data is empty or exceeds the supported size.');
      return pac.data;
    }
  }
  return null;
}



/** Sign the two PAC checksums carried by a TGT, which is encrypted by krbtgt. */
export async function buildPacForTicket(
  logonInfo: PacLogonInfo,
  clientId: bigint,
  accountName: string,
  requestorSid: string,
  keys: { serviceKey: Uint8Array; krbtgtKey: Uint8Array },
  ticketChecksumInput: Uint8Array
): Promise<Uint8Array> {
  return signPac([
    { type: PAC_BUFFER_TYPE.LOGON_INFO, data: encodePacLogonInfo(logonInfo) },
    { type: PAC_BUFFER_TYPE.CLIENT_INFO, data: encodePacClientInfo(clientId, accountName) },
    { type: PAC_BUFFER_TYPE.REQUESTOR_SID, data: encodePacRequestorSid(requestorSid) }
  ], keys, ticketChecksumInput);
}

export async function verifyPacForTicket(
  pac: Uint8Array,
  expectedRequestorSid: string,
  keys: { serviceKey: Uint8Array; krbtgtKey: Uint8Array },
  ticketChecksumInput: Uint8Array
): Promise<boolean> {
  try {
    const buffers = decodePac(pac);
    const requestor = buffers.find(buffer => buffer.type === PAC_BUFFER_TYPE.REQUESTOR_SID);
    const clientInfo = buffers.find(buffer => buffer.type === PAC_BUFFER_TYPE.CLIENT_INFO);
    const logonInfoBuffer = buffers.find(buffer => buffer.type === PAC_BUFFER_TYPE.LOGON_INFO);
    if (!clientInfo || !logonInfoBuffer || !expectedRequestorSid) return false;
    const expectedSid = expectedRequestorSid.toUpperCase();
    const logonInfo = decodePacLogonInfo(logonInfoBuffer.data);
    const logonSid = (logonInfo.domainSid + '-' + logonInfo.userId).toUpperCase();
    if (logonSid !== expectedSid) return false;
    // PAC_REQUESTOR_SID is expected in a TGT, but MS-KILE recommends that it
    // appear only in TGTs. Service-ticket PACs may omit it.
    if (requestor && decodePacRequestorSid(requestor.data).toUpperCase() !== expectedSid) return false;
    const client = decodePacClientInfo(clientInfo.data);
    if (!client.accountName) return false;
    return await verifyPacSignatures(pac, keys, ticketChecksumInput);
  } catch {
    return false;
  }
}

export async function signPacTgt(
  baseBuffers: PacBuffer[],
  krbtgtKey: Uint8Array
): Promise<Uint8Array> {
  const signatureTypes = new Set<number>([
    PAC_BUFFER_TYPE.SERVER_CHECKSUM,
    PAC_BUFFER_TYPE.KDC_CHECKSUM,
    PAC_BUFFER_TYPE.TICKET_CHECKSUM,
    PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM
  ]);
  requirePac(!baseBuffers.some(buffer => signatureTypes.has(buffer.type)),
    'PAC TGT base buffers must not contain pre-existing signature buffers.');
  const signatureType = checksumTypeForKey(krbtgtKey);
  const pac = encodePac([
    ...baseBuffers,
    { type: PAC_BUFFER_TYPE.SERVER_CHECKSUM, data: encodePacSignatureData(signatureType, new Uint8Array(12)) },
    { type: PAC_BUFFER_TYPE.KDC_CHECKSUM, data: encodePacSignatureData(signatureType, new Uint8Array(12)) }
  ]);
  let serverChecksum: Uint8Array | null = null;
  let kdcChecksum: Uint8Array | null = null;
  const input = pac.slice();
  try {
    zeroPacSignature(input, PAC_BUFFER_TYPE.SERVER_CHECKSUM);
    zeroPacSignature(input, PAC_BUFFER_TYPE.KDC_CHECKSUM);
    serverChecksum = await kerberosAesChecksum(krbtgtKey, 17, input);
    patchPacSignature(pac, PAC_BUFFER_TYPE.SERVER_CHECKSUM, signatureType, serverChecksum);
    kdcChecksum = await kerberosAesChecksum(krbtgtKey, 17, serverChecksum);
    patchPacSignature(pac, PAC_BUFFER_TYPE.KDC_CHECKSUM, signatureType, kdcChecksum);
    return pac;
  } catch (cause) {
    pac.fill(0);
    throw cause;
  } finally {
    input.fill(0);
    serverChecksum?.fill(0);
    kdcChecksum?.fill(0);
  }
}

/** Verify a TGT PAC's krbtgt server and KDC checksums before trusting its SID. */
export async function verifyPacTgtSignatures(pac: Uint8Array, krbtgtKey: Uint8Array): Promise<boolean> {
  try {
    const buffers = decodePac(pac);
    if (buffers.some(buffer => buffer.type === PAC_BUFFER_TYPE.TICKET_CHECKSUM
      || buffer.type === PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM)) return false;
    const expectedType = checksumTypeForKey(krbtgtKey);
    const server = pacSignature(pac, PAC_BUFFER_TYPE.SERVER_CHECKSUM);
    const kdc = pacSignature(pac, PAC_BUFFER_TYPE.KDC_CHECKSUM);
    if (server.signatureType !== expectedType || kdc.signatureType !== expectedType) return false;
    const serverInput = pac.slice();
    let expectedServer: Uint8Array | null = null;
    let expectedKdc: Uint8Array | null = null;
    try {
      zeroPacSignature(serverInput, PAC_BUFFER_TYPE.SERVER_CHECKSUM);
      zeroPacSignature(serverInput, PAC_BUFFER_TYPE.KDC_CHECKSUM);
      expectedServer = await kerberosAesChecksum(krbtgtKey, 17, serverInput);
      if (!constantTimeEqual(server.signature, expectedServer)) return false;
      expectedKdc = await kerberosAesChecksum(krbtgtKey, 17, server.signature);
      return constantTimeEqual(kdc.signature, expectedKdc);
    } finally {
      serverInput.fill(0);
      server.signature.fill(0);
      kdc.signature.fill(0);
      expectedServer?.fill(0);
      expectedKdc?.fill(0);
    }
  } catch {
    return false;
  }
}
