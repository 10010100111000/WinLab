import { kerberosAesChecksum, kerberosAesVerifyChecksum } from './KerberosAesCrypto';
import { decodeAuthorizationData, encodeAuthorizationData, encodeEncTicketPart, type KerberosAuthorizationDataElement, type KerberosEncTicketPart } from './KerberosWire';
const MAX_PAC_BUFFERS = 64;
const MAX_PAC_BUFFER_SIZE = 1_048_576;
const MAX_PAC_SIZE = 4_194_304;
const MAX_GROUPS = 4096;
const MAX_EXTRA_SIDS = 256;
const MAX_UNICODE_BYTES = 0xfffe;
const NDR_POINTER_BASE = 0x00020000;

export const PAC_BUFFER_TYPE = {
  LOGON_INFO: 1,
  SERVER_CHECKSUM: 6,
  KDC_CHECKSUM: 7,
  CLIENT_INFO: 10,
  TICKET_CHECKSUM: 16,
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
  reserved3?: number[];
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
  private readonly deferred: Array<() => void> = [];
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
    this.deferred.push(() => {
      this.align(4);
      writeReferent();
    });
    return reference;
  }

  flushDeferred(): void {
    while (this.deferredIndex < this.deferred.length) {
      this.deferred[this.deferredIndex++]();
      requirePac(this.bytes.length <= MAX_PAC_SIZE, 'NDR PAC logon information exceeds the supported size.');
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
  writer.uniquePointer(bytes.length ? () => {
    const count = bytes.length / 2;
    writer.u32(count);
    writer.u32(0);
    writer.u32(count);
    writer.raw(bytes);
  } : undefined);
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
  writer.raw(encodeWindowsSid(sid));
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
  requirePac(value.groupIds.length <= MAX_GROUPS
    && (value.extraSids || []).length <= MAX_EXTRA_SIDS
    && (value.resourceGroupIds || []).length <= MAX_GROUPS,
    'PAC membership arrays exceed their supported bounds.');
  const writer = new Ndr32Writer();

  // Type Serialization 1 common and private headers.
  writer.u8(1);
  writer.u8(0x10);
  writer.u16(8);
  writer.u32(0xcccccccc);
  const objectLengthOffset = writer.length;
  writer.u32(0);
  writer.u32(0xcccccccc);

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
  const reserved3 = value.reserved3 || new Array(7).fill(0);
  requirePac(reserved3.length === 7, 'PAC Reserved3 must contain seven ULONG values.');
  for (let index = 0; index < 7; index += 1) {
    writer.u32(uint32(reserved3[index], 'PAC Reserved3'));
  }
  writeExtraSidArray(writer, value.extraSids || []);
  writer.uniquePointer(value.resourceGroupDomainSid
    ? () => writeSid(writer, value.resourceGroupDomainSid!)
    : undefined);
  writeGroupArray(writer, value.resourceGroupIds || []);
  writer.flushDeferred();
  writer.patchU32(objectLengthOffset, writer.length - 16);
  return writer.finish();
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
  for (const type of [
    PAC_BUFFER_TYPE.SERVER_CHECKSUM,
    PAC_BUFFER_TYPE.KDC_CHECKSUM,
    PAC_BUFFER_TYPE.TICKET_CHECKSUM,
    PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM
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
  const signatureTypes = [
    PAC_BUFFER_TYPE.SERVER_CHECKSUM,
    PAC_BUFFER_TYPE.KDC_CHECKSUM,
    PAC_BUFFER_TYPE.TICKET_CHECKSUM,
    PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM
  ];
  requirePac(!baseBuffers.some(buffer => signatureTypes.includes(buffer.type)),
    'PAC base buffers must not contain pre-existing signature buffers.');
  const serviceSignatureType = checksumTypeForKey(keys.serviceKey);
  const kdcSignatureType = checksumTypeForKey(keys.krbtgtKey);
  let pac = encodePac([
    ...baseBuffers,
    { type: PAC_BUFFER_TYPE.SERVER_CHECKSUM, data: encodePacSignatureData(serviceSignatureType, new Uint8Array(12)) },
    { type: PAC_BUFFER_TYPE.KDC_CHECKSUM, data: encodePacSignatureData(kdcSignatureType, new Uint8Array(12)) },
    { type: PAC_BUFFER_TYPE.TICKET_CHECKSUM, data: encodePacSignatureData(kdcSignatureType, new Uint8Array(12)) },
    { type: PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM, data: encodePacSignatureData(kdcSignatureType, new Uint8Array(12)) }
  ]);

  const ticketChecksum = await kerberosAesChecksum(keys.krbtgtKey, 17, ticketChecksumInput);
  patchPacSignature(pac, PAC_BUFFER_TYPE.TICKET_CHECKSUM, kdcSignatureType, ticketChecksum);

  const extendedInput = pac.slice();
  zeroAllPacSignatures(extendedInput);
  const extendedChecksum = await kerberosAesChecksum(keys.krbtgtKey, 17, extendedInput);
  patchPacSignature(pac, PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM, kdcSignatureType, extendedChecksum);

  const serverInput = pac.slice();
  zeroPacSignature(serverInput, PAC_BUFFER_TYPE.SERVER_CHECKSUM);
  zeroPacSignature(serverInput, PAC_BUFFER_TYPE.KDC_CHECKSUM);
  const serverChecksum = await kerberosAesChecksum(keys.serviceKey, 17, serverInput);
  patchPacSignature(pac, PAC_BUFFER_TYPE.SERVER_CHECKSUM, serviceSignatureType, serverChecksum);

  const kdcChecksum = await kerberosAesChecksum(keys.krbtgtKey, 17, serverChecksum);
  patchPacSignature(pac, PAC_BUFFER_TYPE.KDC_CHECKSUM, kdcSignatureType, kdcChecksum);
  return pac;
}

export async function verifyPacSignatures(
  pac: Uint8Array,
  keys: { serviceKey: Uint8Array; krbtgtKey: Uint8Array },
  ticketChecksumInput: Uint8Array
): Promise<boolean> {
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
    const server = pacSignature(pac, PAC_BUFFER_TYPE.SERVER_CHECKSUM);
    const kdc = pacSignature(pac, PAC_BUFFER_TYPE.KDC_CHECKSUM);
    const ticket = pacSignature(pac, PAC_BUFFER_TYPE.TICKET_CHECKSUM);
    const extended = pacSignature(pac, PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM);
    if (server.signatureType !== serviceType || kdc.signatureType !== kdcType
      || ticket.signatureType !== kdcType || extended.signatureType !== kdcType) return false;

    const expectedTicket = await kerberosAesChecksum(keys.krbtgtKey, 17, ticketChecksumInput);
    if (!constantTimeEqual(ticket.signature, expectedTicket)) return false;

    const extendedInput = pac.slice();
    zeroAllPacSignatures(extendedInput);
    const expectedExtended = await kerberosAesChecksum(keys.krbtgtKey, 17, extendedInput);
    if (!constantTimeEqual(extended.signature, expectedExtended)) return false;

    const serverInput = pac.slice();
    zeroPacSignature(serverInput, PAC_BUFFER_TYPE.SERVER_CHECKSUM);
    zeroPacSignature(serverInput, PAC_BUFFER_TYPE.KDC_CHECKSUM);
    const expectedServer = await kerberosAesChecksum(keys.serviceKey, 17, serverInput);
    if (!constantTimeEqual(server.signature, expectedServer)) return false;

    const expectedKdc = await kerberosAesChecksum(keys.krbtgtKey, 17, server.signature);
    return constantTimeEqual(kdc.signature, expectedKdc);
  } catch {
    return false;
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


const PAC_CHECKSUM_KEY_USAGE = 17;

function requirePacSignatureKey(signatureType: number, key: Uint8Array): void {
  requirePac((signatureType === 15 && key instanceof Uint8Array && key.length === 16)
    || (signatureType === 16 && key instanceof Uint8Array && key.length === 32),
    'PAC signature type does not match the AES key length.');
}

function pacBufferLocation(pac: Uint8Array, type: number): { offset: number; size: number } {
  // decodePac performs the shared count, range, alignment and overlap checks.
  decodePac(pac);
  const view = new DataView(pac.buffer, pac.byteOffset, pac.byteLength);
  const count = view.getUint32(0, true);
  for (let index = 0; index < count; index += 1) {
    const entryOffset = 8 + index * 16;
    if (view.getUint32(entryOffset, true) !== type) continue;
    const size = view.getUint32(entryOffset + 4, true);
    const rawOffset = view.getBigUint64(entryOffset + 8, true);
    requirePac(rawOffset <= BigInt(Number.MAX_SAFE_INTEGER), 'PAC buffer offset exceeds the safe integer range.');
    return { offset: Number(rawOffset), size };
  }
  throw new Error('Required PAC buffer ' + type + ' is missing.');
}

function readPacSignature(pac: Uint8Array, type: number): { offset: number; signatureType: number; signature: Uint8Array } {
  const location = pacBufferLocation(pac, type);
  requirePac(location.size === 16, 'PAC signature buffer ' + type + ' must contain exactly 16 bytes.');
  const data = pac.subarray(location.offset, location.offset + location.size);
  const decoded = decodePacSignatureData(data);
  return { offset: location.offset, signatureType: decoded.signatureType, signature: decoded.signature };
}

function zeroPacSignature(pac: Uint8Array, type: number): void {
  const location = pacBufferLocation(pac, type);
  requirePac(location.size === 16, 'PAC signature buffer ' + type + ' must contain exactly 16 bytes.');
  pac.fill(0, location.offset + 4, location.offset + location.size);
}

function writePacSignature(pac: Uint8Array, type: number, signature: Uint8Array): void {
  requirePac(signature instanceof Uint8Array && signature.length === 12,
    'PAC AES signature must contain exactly 12 bytes.');
  const location = pacBufferLocation(pac, type);
  requirePac(location.size === 16, 'PAC signature buffer ' + type + ' must contain exactly 16 bytes.');
  pac.set(signature, location.offset + 4);
}

function pacTicketChecksumInput(ticketPart: KerberosEncTicketPart): Uint8Array {
  requirePac(!!ticketPart && ticketPart.authorizationData !== undefined,
    'PAC ticket checksum requires AuthorizationData containing a PAC.');
  // MS-PAC 2.8.2: replace the PAC ad-data with a single zero byte before
  // DER-encoding EncTicketPart. Keep the AD-IF-RELEVANT / AD-WIN2K-PAC
  // wrappers and all other ticket fields unchanged.
  const placeholder = encodePacAuthorizationData(Uint8Array.of(0));
  return encodeEncTicketPart({ ...ticketPart, authorizationData: placeholder });
}

/**
 * Signs PAC buffers 19 (Extended KDC), 6 (Server) and 7 (KDC) in the
 * MS-PAC-required order. Buffer 16 (Ticket Checksum) is calculated separately
 * from the final EncTicketPart before the PAC signatures are populated.
 */
export async function signPacSignatures(
  value: Uint8Array,
  options: {
    serverKey: Uint8Array;
    kdcKey: Uint8Array;
    signatureType: number;
    requireExtendedKdcSignature?: boolean;
    cryptoProvider?: Crypto;
  }
): Promise<Uint8Array> {
  requirePac(options && options.serverKey instanceof Uint8Array && options.kdcKey instanceof Uint8Array,
    'PAC signing keys are invalid.');
  requirePacSignatureKey(options.signatureType, options.serverKey);
  requirePacSignatureKey(options.signatureType, options.kdcKey);
  const signed = value.slice();
  const server = readPacSignature(signed, PAC_BUFFER_TYPE.SERVER_CHECKSUM);
  const kdc = readPacSignature(signed, PAC_BUFFER_TYPE.KDC_CHECKSUM);
  const extendedLocation = (() => {
    try { return pacBufferLocation(signed, PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM); }
    catch { return null; }
  })();
  if (options.requireExtendedKdcSignature && !extendedLocation) {
    throw new Error('Required PAC Extended KDC Signature buffer is missing.');
  }
  const extended = extendedLocation
    ? readPacSignature(signed, PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM)
    : null;
  requirePac(server.signatureType === options.signatureType && kdc.signatureType === options.signatureType
    && (!extended || extended.signatureType === options.signatureType),
    'PAC signature placeholders do not match the selected checksum type.');

  let extendedChecksum: Uint8Array | null = null;
  let serverChecksum: Uint8Array | null = null;
  let kdcChecksum: Uint8Array | null = null;
  try {
    if (extended) {
      const input = signed.slice();
      try {
        zeroPacSignature(input, PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM);
        zeroPacSignature(input, PAC_BUFFER_TYPE.SERVER_CHECKSUM);
        zeroPacSignature(input, PAC_BUFFER_TYPE.KDC_CHECKSUM);
        extendedChecksum = await kerberosAesChecksum(
          options.kdcKey, PAC_CHECKSUM_KEY_USAGE, input, options.cryptoProvider
        );
        writePacSignature(signed, PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM, extendedChecksum);
      } finally {
        input.fill(0);
      }
    }

    const serverInput = signed.slice();
    try {
      // The Extended KDC Signature is already populated and is covered by the
      // Server Signature. Only the Server and KDC signature fields are zeroed.
      zeroPacSignature(serverInput, PAC_BUFFER_TYPE.SERVER_CHECKSUM);
      zeroPacSignature(serverInput, PAC_BUFFER_TYPE.KDC_CHECKSUM);
      serverChecksum = await kerberosAesChecksum(
        options.serverKey, PAC_CHECKSUM_KEY_USAGE, serverInput, options.cryptoProvider
      );
      writePacSignature(signed, PAC_BUFFER_TYPE.SERVER_CHECKSUM, serverChecksum);
    } finally {
      serverInput.fill(0);
    }

    kdcChecksum = await kerberosAesChecksum(
      options.kdcKey, PAC_CHECKSUM_KEY_USAGE, serverChecksum, options.cryptoProvider
    );
    writePacSignature(signed, PAC_BUFFER_TYPE.KDC_CHECKSUM, kdcChecksum);
    return signed;
  } finally {
    extendedChecksum?.fill(0);
    serverChecksum?.fill(0);
    kdcChecksum?.fill(0);
  }
}

/**
 * Verifies Extended KDC, Server and KDC signatures in the reverse trust chain.
 * The caller must separately validate the ticket checksum when buffer 16 is
 * present, because it covers the EncTicketPart rather than the PAC alone.
 */
export async function verifyPacSignatures(
  value: Uint8Array,
  options: {
    serverKey: Uint8Array;
    kdcKey: Uint8Array;
    requireExtendedKdcSignature?: boolean;
    cryptoProvider?: Crypto;
  }
): Promise<boolean> {
  try {
    const server = readPacSignature(value, PAC_BUFFER_TYPE.SERVER_CHECKSUM);
    const kdc = readPacSignature(value, PAC_BUFFER_TYPE.KDC_CHECKSUM);
    const extendedLocation = (() => {
      try { return pacBufferLocation(value, PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM); }
      catch { return null; }
    })();
    if (options.requireExtendedKdcSignature && !extendedLocation) return false;
    const extended = extendedLocation
      ? readPacSignature(value, PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM)
      : null;
    if (server.signatureType !== kdc.signatureType
      || (extended && extended.signatureType !== kdc.signatureType)) return false;
    requirePacSignatureKey(server.signatureType, options.serverKey);
    requirePacSignatureKey(kdc.signatureType, options.kdcKey);

    if (extended) {
      const input = value.slice();
      let valid: boolean;
      try {
        zeroPacSignature(input, PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM);
        zeroPacSignature(input, PAC_BUFFER_TYPE.SERVER_CHECKSUM);
        zeroPacSignature(input, PAC_BUFFER_TYPE.KDC_CHECKSUM);
        valid = await kerberosAesVerifyChecksum(
          options.kdcKey, PAC_CHECKSUM_KEY_USAGE, input, extended.signature, options.cryptoProvider
        );
      } finally {
        input.fill(0);
      }
      if (!valid) return false;
    }

    const serverInput = value.slice();
    let serverValid: boolean;
    try {
      zeroPacSignature(serverInput, PAC_BUFFER_TYPE.SERVER_CHECKSUM);
      zeroPacSignature(serverInput, PAC_BUFFER_TYPE.KDC_CHECKSUM);
      serverValid = await kerberosAesVerifyChecksum(
        options.serverKey, PAC_CHECKSUM_KEY_USAGE, serverInput, server.signature, options.cryptoProvider
      );
    } finally {
      serverInput.fill(0);
    }
    if (!serverValid) return false;
    return await kerberosAesVerifyChecksum(
      options.kdcKey, PAC_CHECKSUM_KEY_USAGE, server.signature, kdc.signature, options.cryptoProvider
    );
  } catch {
    return false;
  }
}

/** Returns a complete PAC_SIGNATURE_DATA buffer for PAC_INFO_BUFFER type 16. */
export async function encodePacTicketChecksum(
  ticketPart: KerberosEncTicketPart,
  krbtgtKey: Uint8Array,
  signatureType: number,
  cryptoProvider: Crypto = globalThis.crypto
): Promise<Uint8Array> {
  requirePacSignatureKey(signatureType, krbtgtKey);
  const input = pacTicketChecksumInput(ticketPart);
  let checksum: Uint8Array | null = null;
  try {
    checksum = await kerberosAesChecksum(
      krbtgtKey, PAC_CHECKSUM_KEY_USAGE, input, cryptoProvider
    );
    return encodePacSignatureData(signatureType, checksum);
  } finally {
    input.fill(0);
    checksum?.fill(0);
  }
}

export async function verifyPacTicketChecksum(
  ticketPart: KerberosEncTicketPart,
  signatureData: Uint8Array,
  krbtgtKey: Uint8Array,
  cryptoProvider: Crypto = globalThis.crypto
): Promise<boolean> {
  try {
    const decoded = decodePacSignatureData(signatureData);
    requirePacSignatureKey(decoded.signatureType, krbtgtKey);
    const input = pacTicketChecksumInput(ticketPart);
    try {
      return await kerberosAesVerifyChecksum(
        krbtgtKey, PAC_CHECKSUM_KEY_USAGE, input, decoded.signature, cryptoProvider
      );
    } finally {
      input.fill(0);
      decoded.signature.fill(0);
    }
  } catch {
    return false;
  }
}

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
    if (!requestor || decodeWindowsSid(requestor.data).toUpperCase() !== expectedRequestorSid.toUpperCase()) {
      return false;
    }
    if (!buffers.some(buffer => buffer.type === PAC_BUFFER_TYPE.LOGON_INFO)
      || !buffers.some(buffer => buffer.type === PAC_BUFFER_TYPE.CLIENT_INFO)) return false;
    return verifyPacSignatures(pac, keys, ticketChecksumInput);
  } catch {
    return false;
  }
}
