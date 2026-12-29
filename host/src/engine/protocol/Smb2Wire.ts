import { KerberosDerError } from './KerberosDer';

export const SMB2_COMMAND = {
  NEGOTIATE: 0x0000,
  SESSION_SETUP: 0x0001,
  TREE_CONNECT: 0x0003
} as const;

export const SMB2_STATUS = {
  SUCCESS: 0x00000000,
  MORE_PROCESSING_REQUIRED: 0xc0000016,
  INVALID_PARAMETER: 0xc000000d,
  ACCESS_DENIED: 0xc0000022,
  LOGON_FAILURE: 0xc000006d,
  NOT_SUPPORTED: 0xc00000bb,
  INSUFFICIENT_RESOURCES: 0xc000009a
} as const;

export const SMB2_DIALECT = {
  SMB_2_0_2: 0x0202,
  SMB_2_1: 0x0210
} as const;

const HEADER_LENGTH = 64;
const MAX_SMB_PDU = 4280;
const MAX_DIALECTS = 32;
const MAX_SECURITY_BUFFER = 4096;
const PROTOCOL_ID = Uint8Array.of(0xfe, 0x53, 0x4d, 0x42);

export interface Smb2Header {
  command: number;
  status: number;
  flags: number;
  messageId: bigint;
  processId: number;
  treeId: number;
  sessionId: bigint;
  nextCommand: number;
}

export interface Smb2NegotiateRequest {
  header: Smb2Header;
  dialects: number[];
  securityMode: number;
  capabilities: number;
  clientGuid: Uint8Array;
}

export interface Smb2NegotiateResponse {
  header: Smb2Header;
  dialect: number;
  securityMode: number;
  serverGuid: Uint8Array;
  capabilities: number;
  maxTransactSize: number;
  maxReadSize: number;
  maxWriteSize: number;
}

export interface Smb2SessionSetupRequest {
  header: Smb2Header;
  flags: number;
  securityMode: number;
  capabilities: number;
  securityBuffer: Uint8Array;
  previousSessionId: bigint;
}

export interface Smb2SessionSetupResponse {
  header: Smb2Header;
  sessionFlags: number;
  securityBuffer: Uint8Array;
}

function requireSmb(condition: unknown, message: string): asserts condition {
  if (!condition) throw new KerberosDerError(message);
}

function readU16(data: Uint8Array, offset: number): number {
  return new DataView(data.buffer, data.byteOffset, data.byteLength).getUint16(offset, true);
}

function readU32(data: Uint8Array, offset: number): number {
  return new DataView(data.buffer, data.byteOffset, data.byteLength).getUint32(offset, true);
}

function readU64(data: Uint8Array, offset: number): bigint {
  return new DataView(data.buffer, data.byteOffset, data.byteLength).getBigUint64(offset, true);
}

function writeU16(data: Uint8Array, offset: number, value: number): void {
  new DataView(data.buffer, data.byteOffset, data.byteLength).setUint16(offset, value, true);
}

function writeU32(data: Uint8Array, offset: number, value: number): void {
  new DataView(data.buffer, data.byteOffset, data.byteLength).setUint32(offset, value, true);
}

function writeU64(data: Uint8Array, offset: number, value: bigint): void {
  new DataView(data.buffer, data.byteOffset, data.byteLength).setBigUint64(offset, value, true);
}

function validU64(value: bigint): boolean {
  return typeof value === 'bigint' && value >= 0n && value <= 0xffffffffffffffffn;
}

function encodeHeader(
  request: Smb2Header,
  status: number,
  sessionId: bigint,
  serverToClient = true
): Uint8Array {
  requireSmb(Number.isInteger(request.command) && request.command >= 0 && request.command <= 0xffff,
    'SMB2 command is invalid.');
  requireSmb(validU64(request.messageId) && validU64(sessionId), 'SMB2 message or session identifier is invalid.');
  const header = new Uint8Array(HEADER_LENGTH);
  header.set(PROTOCOL_ID, 0);
  writeU16(header, 4, HEADER_LENGTH);
  writeU16(header, 6, 0);
  writeU32(header, 8, status >>> 0);
  writeU16(header, 12, request.command);
  writeU16(header, 14, 1);
  writeU32(header, 16, serverToClient ? 0x00000001 : 0);
  writeU32(header, 20, 0);
  writeU64(header, 24, request.messageId);
  writeU32(header, 32, request.processId >>> 0);
  writeU32(header, 36, 0);
  writeU64(header, 40, sessionId);
  return header;
}

export function decodeSmb2Header(data: Uint8Array, expectedDirection: 'client' | 'server' | 'any' = 'any'): Smb2Header {
  requireSmb(data instanceof Uint8Array && data.length >= HEADER_LENGTH && data.length <= MAX_SMB_PDU,
    'SMB2 PDU is outside the supported size.');
  requireSmb(PROTOCOL_ID.every((value, index) => data[index] === value),
    'SMB2 protocol identifier is invalid.');
  requireSmb(readU16(data, 4) === HEADER_LENGTH, 'SMB2 header StructureSize must be 64.');
  const nextCommand = readU32(data, 20);
  requireSmb(nextCommand === 0, 'SMB2 compound commands are not supported.');
  const flags = readU32(data, 16);
  if (expectedDirection === 'client') {
    requireSmb(flags === 0, 'The SMB2 request uses unsupported flags, including signing, DFS or replay flags.');
    requireSmb(readU32(data, 8) === 0, 'An SMB2 client request must have a zero Status field.');
  } else if (expectedDirection === 'server') {
    requireSmb(flags === 0x00000001, 'The SMB2 server response contains unsupported header flags.');
  }
  return {
    command: readU16(data, 12),
    status: readU32(data, 8),
    flags,
    messageId: readU64(data, 24),
    processId: readU32(data, 32),
    treeId: readU32(data, 36),
    sessionId: readU64(data, 40),
    nextCommand
  };
}

export function encodeSmb2NegotiateRequest(options: {
  messageId: bigint;
  clientGuid: Uint8Array;
  dialects?: number[];
  securityMode?: number;
}): Uint8Array {
  const dialects = options.dialects || [SMB2_DIALECT.SMB_2_1, SMB2_DIALECT.SMB_2_0_2];
  requireSmb(validU64(options.messageId), 'SMB2 MessageId is invalid.');
  requireSmb(options.clientGuid instanceof Uint8Array && options.clientGuid.length === 16,
    'SMB2 ClientGuid must contain 16 bytes.');
  requireSmb(dialects.length >= 1 && dialects.length <= MAX_DIALECTS
    && dialects.every(value => Number.isInteger(value) && value >= 0 && value <= 0xffff),
    'SMB2 dialect list is invalid.');
  const securityMode = options.securityMode ?? 0x01;
  requireSmb(Number.isInteger(securityMode) && securityMode >= 0 && securityMode <= 0x03,
    'SMB2 negotiate security mode is invalid.');

  const header = encodeHeader({
    command: SMB2_COMMAND.NEGOTIATE, status: 0, flags: 0, messageId: options.messageId,
    processId: 0xfeff, treeId: 0, sessionId: 0n, nextCommand: 0
  }, 0, 0n, false);
  const body = new Uint8Array(36 + dialects.length * 2);
  writeU16(body, 0, 36);
  writeU16(body, 2, dialects.length);
  writeU16(body, 4, securityMode);
  writeU32(body, 8, 0);
  body.set(options.clientGuid, 12);
  writeU32(body, 28, 0);
  writeU16(body, 32, 0);
  writeU16(body, 34, 0);
  dialects.forEach((dialect, index) => writeU16(body, 36 + index * 2, dialect));
  const result = new Uint8Array(header.length + body.length);
  result.set(header);
  result.set(body, header.length);
  return result;
}

export function decodeSmb2NegotiateRequest(data: Uint8Array): Smb2NegotiateRequest {
  const header = decodeSmb2Header(data);
  requireSmb(header.command === SMB2_COMMAND.NEGOTIATE, 'SMB2 command is not NEGOTIATE.');
  requireSmb(data.length >= HEADER_LENGTH + 36, 'SMB2 NEGOTIATE request is truncated.');
  const body = data.subarray(HEADER_LENGTH);
  requireSmb(readU16(body, 0) === 36, 'SMB2 NEGOTIATE request StructureSize must be 36.');
  const count = readU16(body, 2);
  requireSmb(count >= 1 && count <= MAX_DIALECTS, 'SMB2 NEGOTIATE dialect count is invalid.');
  const expectedLength = 36 + count * 2;
  requireSmb(body.length === expectedLength, 'SMB2 NEGOTIATE dialect array length is invalid.');
  const securityMode = readU16(body, 4);
  requireSmb((securityMode & ~0x03) === 0, 'SMB2 NEGOTIATE security mode contains reserved bits.');
  const contextOffset = readU32(body, 28);
  const contextCount = readU16(body, 32);
  requireSmb(contextOffset === 0 && contextCount === 0 && readU16(body, 34) === 0,
    'SMB 3.x negotiate contexts are outside the SMB 2.1 profile.');
  const dialects = Array.from({ length: count }, (_, index) => readU16(body, 36 + index * 2));
  return {
    header,
    dialects,
    securityMode,
    capabilities: readU32(body, 8),
    clientGuid: body.slice(12, 28)
  };
}

function fileTime(now: number): bigint {
  return BigInt(Math.trunc(now)) * 10000n + 116444736000000000n;
}

export function encodeSmb2NegotiateResponse(
  requestHeader: Smb2Header,
  dialect: number,
  serverGuid: Uint8Array,
  now = Date.now(),
  serverStartTime = now
): Uint8Array {
  requireSmb(dialect === SMB2_DIALECT.SMB_2_0_2 || dialect === SMB2_DIALECT.SMB_2_1,
    'The selected SMB2 dialect is not supported.');
  requireSmb(serverGuid instanceof Uint8Array && serverGuid.length === 16,
    'SMB2 ServerGuid must contain 16 bytes.');
  const header = encodeHeader(requestHeader, SMB2_STATUS.SUCCESS, 0n);
  const body = new Uint8Array(65);
  writeU16(body, 0, 65);
  writeU16(body, 2, 0);
  writeU16(body, 4, dialect);
  writeU16(body, 6, 0);
  body.set(serverGuid, 8);
  writeU32(body, 24, 0);
  writeU32(body, 28, MAX_SMB_PDU);
  writeU32(body, 32, MAX_SMB_PDU);
  writeU32(body, 36, MAX_SMB_PDU);
  writeU64(body, 40, fileTime(now));
  writeU64(body, 48, fileTime(serverStartTime));
  writeU16(body, 56, 0);
  writeU16(body, 58, 0);
  writeU32(body, 60, 0);
  const result = new Uint8Array(header.length + body.length);
  result.set(header);
  result.set(body, header.length);
  return result;
}

export function decodeSmb2NegotiateResponse(data: Uint8Array): Smb2NegotiateResponse {
  requireSmb(data instanceof Uint8Array && data.length === HEADER_LENGTH + 65,
    'SMB2 NEGOTIATE response length is invalid.');
  const header = decodeSmb2Header(data, 'server');
  requireSmb(header.command === SMB2_COMMAND.NEGOTIATE && header.status === SMB2_STATUS.SUCCESS,
    'SMB2 NEGOTIATE response status or command is invalid.');
  const body = data.subarray(HEADER_LENGTH);
  requireSmb(readU16(body, 0) === 65, 'SMB2 NEGOTIATE response StructureSize must be 65.');
  const securityBufferOffset = readU16(body, 56);
  const securityBufferLength = readU16(body, 58);
  const contextOffset = readU32(body, 60);
  requireSmb(securityBufferOffset === 0 && securityBufferLength === 0 && contextOffset === 0,
    'SMB2 NEGOTIATE security buffers and contexts are not supported.');
  return {
    header,
    securityMode: readU16(body, 2),
    dialect: readU16(body, 4),
    serverGuid: body.slice(8, 24),
    capabilities: readU32(body, 24),
    maxTransactSize: readU32(body, 28),
    maxReadSize: readU32(body, 32),
    maxWriteSize: readU32(body, 36)
  };
}

export function encodeSmb2SessionSetupRequest(options: {
  messageId: bigint;
  securityBuffer: Uint8Array;
  securityMode?: number;
}): Uint8Array {
  requireSmb(validU64(options.messageId), 'SMB2 MessageId is invalid.');
  requireSmb(options.securityBuffer instanceof Uint8Array
    && options.securityBuffer.length >= 1 && options.securityBuffer.length <= MAX_SECURITY_BUFFER,
    'SMB2 SESSION_SETUP security buffer is outside the supported size.');
  const securityMode = options.securityMode ?? 0x01;
  requireSmb(Number.isInteger(securityMode) && securityMode >= 0 && securityMode <= 0x03,
    'SMB2 SESSION_SETUP security mode is invalid.');
  const header = encodeHeader({
    command: SMB2_COMMAND.SESSION_SETUP, status: 0, flags: 0, messageId: options.messageId,
    processId: 0xfeff, treeId: 0, sessionId: 0n, nextCommand: 0
  }, 0, 0n, false);
  const body = new Uint8Array(24 + options.securityBuffer.length);
  writeU16(body, 0, 25);
  body[2] = 0;
  body[3] = securityMode;
  writeU32(body, 4, 0);
  writeU32(body, 8, 0);
  writeU16(body, 12, HEADER_LENGTH + 24);
  writeU16(body, 14, options.securityBuffer.length);
  writeU64(body, 16, 0n);
  body.set(options.securityBuffer, 24);
  const result = new Uint8Array(header.length + body.length);
  result.set(header);
  result.set(body, header.length);
  return result;
}

export function decodeSmb2SessionSetupRequest(data: Uint8Array): Smb2SessionSetupRequest {
  const header = decodeSmb2Header(data, 'client');
  requireSmb(header.command === SMB2_COMMAND.SESSION_SETUP, 'SMB2 command is not SESSION_SETUP.');
  requireSmb(data.length >= HEADER_LENGTH + 24, 'SMB2 SESSION_SETUP request is truncated.');
  const body = data.subarray(HEADER_LENGTH);
  requireSmb(readU16(body, 0) === 25, 'SMB2 SESSION_SETUP request StructureSize must be 25.');
  const flags = body[2];
  const securityMode = body[3];
  requireSmb(flags === 0, 'SMB2 session binding is not supported.');
  requireSmb((securityMode & ~0x03) === 0, 'SMB2 SESSION_SETUP security mode contains reserved bits.');
  requireSmb(readU32(body, 8) === 0, 'SMB2 SESSION_SETUP channel binding is not supported.');
  const offset = readU16(body, 12);
  const length = readU16(body, 14);
  const previousSessionId = readU64(body, 16);
  requireSmb(previousSessionId === 0n && header.sessionId === 0n,
    'SMB2 reauthentication and session binding are not supported.');
  requireSmb(offset === HEADER_LENGTH + 24 && length >= 1 && length <= MAX_SECURITY_BUFFER
    && offset + length === data.length,
    'SMB2 SESSION_SETUP security buffer offset or length is invalid.');
  return {
    header, flags, securityMode, capabilities: readU32(body, 4),
    securityBuffer: data.slice(offset, offset + length), previousSessionId
  };
}

export function encodeSmb2SessionSetupResponse(
  requestHeader: Smb2Header,
  status: number,
  sessionId: bigint,
  securityBuffer: Uint8Array = new Uint8Array()
): Uint8Array {
  requireSmb(validU64(sessionId), 'SMB2 SessionId is invalid.');
  requireSmb(securityBuffer instanceof Uint8Array && securityBuffer.length <= MAX_SECURITY_BUFFER,
    'SMB2 SESSION_SETUP response security buffer is outside the supported size.');
  const header = encodeHeader(requestHeader, status, sessionId);
  const body = new Uint8Array(8 + securityBuffer.length);
  writeU16(body, 0, 9);
  writeU16(body, 2, 0);
  writeU16(body, 4, securityBuffer.length ? HEADER_LENGTH + 8 : 0);
  writeU16(body, 6, securityBuffer.length);
  body.set(securityBuffer, 8);
  const result = new Uint8Array(header.length + body.length);
  result.set(header);
  result.set(body, header.length);
  return result;
}

export function decodeSmb2SessionSetupResponse(data: Uint8Array): Smb2SessionSetupResponse {
  requireSmb(data instanceof Uint8Array && data.length >= HEADER_LENGTH + 8,
    'SMB2 SESSION_SETUP response is truncated.');
  const header = decodeSmb2Header(data);
  requireSmb(header.command === SMB2_COMMAND.SESSION_SETUP,
    'SMB2 response command is not SESSION_SETUP.');
  const body = data.subarray(HEADER_LENGTH);
  requireSmb(readU16(body, 0) === 9, 'SMB2 SESSION_SETUP response StructureSize must be 9.');
  const offset = readU16(body, 4);
  const length = readU16(body, 6);
  requireSmb(length <= MAX_SECURITY_BUFFER
    && (length === 0 ? offset === 0 && body.length === 8
      : offset === HEADER_LENGTH + 8 && offset + length === data.length),
    'SMB2 SESSION_SETUP response security buffer offset or length is invalid.');
  return {
    header,
    sessionFlags: readU16(body, 2),
    securityBuffer: length ? data.slice(offset) : new Uint8Array()
  };
}

export function encodeSmb2ErrorResponse(requestHeader: Smb2Header, status: number): Uint8Array {
  const header = encodeHeader(requestHeader, status, 0n);
  const body = new Uint8Array(8);
  writeU16(body, 0, 9);
  body[2] = 0;
  body[3] = 0;
  writeU32(body, 4, 0);
  const result = new Uint8Array(header.length + body.length);
  result.set(header);
  result.set(body, header.length);
  return result;
}

export function encodeTreeConnectRequest(sessionId: bigint, unc: string): Uint8Array {
  requireSmb(unc.length <= 512, 'UNC path too long.');
  const data = new Uint8Array(72 + unc.length * 2);
  data.set(encodeHeader({ command: SMB2_COMMAND.TREE_CONNECT, messageId: 3n, processId: 0xfeff,
    sessionId, treeId: 0, nextCommand: 0, flags: 0, status: 0 }, 0, sessionId, false));
  writeU16(data, 64, 9);
  writeU16(data, 68, 72);
  writeU16(data, 70, unc.length * 2);
  for (let i = 0; i < unc.length; i++) writeU16(data, 72 + 2 * i, unc.charCodeAt(i));
  return data;
}

export function decodeTreeConnectPath(data: Uint8Array) {
  requireSmb(data.length >= 72 && readU16(data, 64) === 9 && readU16(data, 66) === 0, 'Invalid TREE_CONNECT.');
  const offset = readU16(data, 68), length = readU16(data, 70);
  requireSmb(offset >= 72 && length % 2 === 0 && offset + length <= data.length, 'Invalid UNC buffer.');
  const unc = new TextDecoder('utf-16le', { fatal: true }).decode(data.subarray(offset, offset + length));
  const parts = /^\\\\([^\\/\0]+)\\([^\\/\0]+)$/.exec(unc);
  requireSmb(!!parts, 'Invalid UNC path.');
  return { host: parts![1], share: parts![2] };
}

export function encodeTreeConnectResponse(header: Smb2Header, treeId: number) {
  const data = new Uint8Array(80);
  data.set(encodeHeader(header, 0, header.sessionId));
  writeU32(data, 36, treeId);
  writeU16(data, 64, 16);
  data[66] = 1; // SMB2_SHARE_TYPE_DISK
  writeU32(data, 76, 0x120089); // FILE_GENERIC_READ
  return data;
}
