// Bounded MS-DRSR DRSUAPI NDR32 wire structures.
// This first slice implements DsBind / DsUnbind only. The RPC association
// itself supplies Kerberos GSS Privacy; these codecs never accept raw TCP data.
import { NdrReader, NdrWriter } from './RpcWire';

export const DRSUAPI_INTERFACE = {
  uuid: 'e3514235-4b06-11d1-ab04-00c04fc2dcd2',
  major: 4,
  minor: 0
} as const;

export const DRSUAPI_OPNUM = {
  DS_BIND: 0,
  DS_UNBIND: 1,
  DS_GET_NC_CHANGES: 3
} as const;

// MS-DRSR NTDSAPI_CLIENT_GUID used by non-DC DRSUAPI callers.
export const DRSUAPI_NTDSAPI_CLIENT_GUID = 'e24d201a-4fd6-11d1-a3da-0000f875ae0d';
// Legacy name retained for existing protocol fixtures.
export const DRSUAPI_DS_BIND_GUID = DRSUAPI_NTDSAPI_CLIENT_GUID;
export const DRSUAPI_DS_BIND_GUID_W2K = '6abec3d1-3054-41c8-a362-5a0c5b7d5d71';
export const DRSUAPI_DS_BIND_GUID_W2K3 = '6afab99c-6e26-464a-975f-f58f105218bc';
export const DRSUAPI_BIND_HANDLE_TYPE = 0;

// MS-DRSR 5.39 DRS_EXTENSIONS_INT dwFlags.
export const DRSUAPI_SUPPORTED_EXTENSION_BASE = 0x00000001;
export const DRSUAPI_SUPPORTED_EXTENSION_RESTORE_USN_OPTIMIZATION = 0x00000040;
export const DRSUAPI_SUPPORTED_EXTENSION_INSTANCE_TYPE_NOT_REQ_ON_MOD = 0x00001000;
export const DRSUAPI_SUPPORTED_EXTENSION_POST_BETA3 = 0x00080000;
export const DRSUAPI_SUPPORTED_EXTENSION_GETCHGREPLY_V5 = 0x02000000;
export const DRSUAPI_SUPPORTED_EXTENSION_GETCHGREPLY_V6 = 0x04000000;
export const DRSUAPI_SUPPORTED_EXTENSION_STRONG_ENCRYPTION = 0x00008000;
export const DRSUAPI_SUPPORTED_EXTENSION_GETCHGREQ_V10 = 0x20000000;

// Compatibility/reserved bits which the specification says SHOULD/MUST be set
// and ignored. They do not claim support for an operational DRS method.
export const DRSUAPI_BASE_COMPATIBILITY_EXTENSIONS =
  DRSUAPI_SUPPORTED_EXTENSION_BASE
  | DRSUAPI_SUPPORTED_EXTENSION_RESTORE_USN_OPTIMIZATION
  | DRSUAPI_SUPPORTED_EXTENSION_INSTANCE_TYPE_NOT_REQ_ON_MOD
  | DRSUAPI_SUPPORTED_EXTENSION_POST_BETA3
  | DRSUAPI_SUPPORTED_EXTENSION_GETCHGREPLY_V5;

// A non-DC client advertises the reply version it can receive and strong
// encryption support. GETCHGREPLY_V6 is a client-context flag: it asks the
// server to select a V6 response when the server supports that response level.
export const DRSUAPI_CLIENT_GET_NC_CHANGES_EXTENSIONS =
  DRSUAPI_SUPPORTED_EXTENSION_GETCHGREPLY_V6
  | DRSUAPI_SUPPORTED_EXTENSION_STRONG_ENCRYPTION;

// Server-side capabilities for a V10 request and V6 response.
export const DRSUAPI_SERVER_GET_NC_CHANGES_EXTENSIONS =
  DRSUAPI_BASE_COMPATIBILITY_EXTENSIONS
  | DRSUAPI_SUPPORTED_EXTENSION_GETCHGREPLY_V6
  | DRSUAPI_SUPPORTED_EXTENSION_GETCHGREQ_V10;

// MS-DRSR 4.1.3.2 lists GETCHGREQ_V10 + RESTORE_USN_OPTIMIZATION as the
// server-side prerequisite for a V10 request. GETCHGREPLY_V6 is a separate
// server response capability; the client must also set that bit in its bind flags.
export const DRSUAPI_REQUIRED_GET_NC_CHANGES_EXTENSIONS =
  DRSUAPI_SUPPORTED_EXTENSION_RESTORE_USN_OPTIMIZATION
  | DRSUAPI_SUPPORTED_EXTENSION_GETCHGREPLY_V6
  | DRSUAPI_SUPPORTED_EXTENSION_GETCHGREQ_V10;

export const DRSUAPI_WERROR = {
  OK: 0,
  INVALID_HANDLE: 6,
  ACCESS_DENIED: 5,
  INVALID_PARAMETER: 87,
  DS_UNAVAILABLE: 8207,
  DS_DRA_INVALID_PARAMETER: 0x20f5,
  DS_DRA_BAD_NC: 0x20f8,
  DS_DRA_ACCESS_DENIED: 0x2105,
  DS_DRA_NOT_SUPPORTED: 0x2106
} as const;

const GUID_POINTER = 0x00020000;
const INFO_POINTER = 0x00020004;
const SUPPORTED_INFO_LENGTHS = [24, 28, 32, 48, 52] as const;
type BindInfoLength = typeof SUPPORTED_INFO_LENGTHS[number];

export interface DrsuapiBindInfo {
  length: BindInfoLength;
  supportedExtensions: number;
  siteGuid: string;
  pid: number;
  replEpoch?: number;
  supportedExtensionsExt?: number;
  configDnGuid?: string;
  supportedCapabilitiesExt?: number;
}

export interface DrsuapiPolicyHandle {
  type: number;
  uuid: string;
}

export interface DrsuapiDsBindRequest {
  bindGuid: string | null;
  bindInfo: DrsuapiBindInfo | null;
}

export interface DrsuapiDsBindResponse {
  bindInfo: DrsuapiBindInfo | null;
  bindHandle: DrsuapiPolicyHandle;
  status: number;
}

export interface DrsuapiDsUnbindResponse {
  bindHandle: DrsuapiPolicyHandle;
  status: number;
}

function check(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function validUint32(value: number): boolean {
  return Number.isInteger(value) && value >= 0 && value <= 0xffffffff;
}

function writeGuid(writer: NdrWriter, value: string): void {
  check(typeof value === 'string'
    && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value),
  'Invalid DRSUAPI GUID.');
  const [a, b, c, d, e] = value.split('-');
  writer.u32(Number.parseInt(a, 16));
  writer.u16(Number.parseInt(b, 16));
  writer.u16(Number.parseInt(c, 16));
  writer.bytes(Uint8Array.from((d + e).match(/../g)!.map(part => Number.parseInt(part, 16))));
}

function readGuid(reader: NdrReader): string {
  const a = reader.u32().toString(16).padStart(8, '0');
  const b = reader.u16().toString(16).padStart(4, '0');
  const c = reader.u16().toString(16).padStart(4, '0');
  const tail = [...reader.bytes(8)].map(value => value.toString(16).padStart(2, '0')).join('');
  return [a, b, c, tail.slice(0, 4), tail.slice(4)].join('-');
}

function validateBindInfo(value: DrsuapiBindInfo): void {
  check(SUPPORTED_INFO_LENGTHS.includes(value.length),
    'Unsupported DRSUAPI DsBindInfoCtr length.');
  check(validUint32(value.supportedExtensions) && validUint32(value.pid),
    'Invalid DRSUAPI bind extension fields.');
  writeGuid(new NdrWriter(), value.siteGuid);
  if (value.length >= 28) check(value.replEpoch !== undefined && validUint32(value.replEpoch), 'Invalid DRS replication epoch.');
  if (value.length >= 32) check(value.supportedExtensionsExt !== undefined && validUint32(value.supportedExtensionsExt), 'Invalid DRS extension capabilities.');
  if (value.length >= 48) writeGuid(new NdrWriter(), value.configDnGuid || '');
  if (value.length >= 52) check(value.supportedCapabilitiesExt !== undefined && validUint32(value.supportedCapabilitiesExt), 'Invalid DRS supported capabilities.');
}

function writeBindInfoCtr(writer: NdrWriter, value: DrsuapiBindInfo): void {
  validateBindInfo(value);
  // MS-DRSR DRS_EXTENSIONS_INT over NDR32: cb, subcontext_size, then
  // the versioned extension payload. Both size fields are the union length.
  writer.u32(value.length);
  writer.u32(value.length);
  writer.u32(value.supportedExtensions);
  writeGuid(writer, value.siteGuid);
  writer.u32(value.pid);
  if (value.length >= 28) writer.u32(value.replEpoch!);
  if (value.length >= 32) writer.u32(value.supportedExtensionsExt!);
  if (value.length >= 48) writeGuid(writer, value.configDnGuid!);
  if (value.length >= 52) writer.u32(value.supportedCapabilitiesExt!);
}

function readBindInfoCtr(reader: NdrReader): DrsuapiBindInfo {
  const length = reader.u32();
  const subcontextSize = reader.u32();
  check(SUPPORTED_INFO_LENGTHS.includes(length as BindInfoLength) && subcontextSize === length,
    'Invalid DRSUAPI bind extension subcontext size.');
  const startRemaining = reader.remaining;
  const supportedExtensions = reader.u32();
  const siteGuid = readGuid(reader);
  const pid = reader.u32();
  const result: DrsuapiBindInfo = {
    length: length as BindInfoLength,
    supportedExtensions,
    siteGuid,
    pid
  };
  if (length >= 28) result.replEpoch = reader.u32();
  if (length >= 32) result.supportedExtensionsExt = reader.u32();
  if (length >= 48) result.configDnGuid = readGuid(reader);
  if (length >= 52) result.supportedCapabilitiesExt = reader.u32();
  check(startRemaining - reader.remaining === length,
    'DRSUAPI bind extension payload does not match its declared length.');
  return result;
}

function writePolicyHandle(writer: NdrWriter, value: DrsuapiPolicyHandle): void {
  check(validUint32(value.type), 'Invalid DRSUAPI policy handle type.');
  writer.u32(value.type);
  writeGuid(writer, value.uuid);
}

function readPolicyHandle(reader: NdrReader): DrsuapiPolicyHandle {
  return { type: reader.u32(), uuid: readGuid(reader) };
}

export function encodeDsBindRequest(value: DrsuapiDsBindRequest): Uint8Array {
  const writer = new NdrWriter();
  writer.u32(value.bindGuid ? GUID_POINTER : 0);
  if (value.bindGuid) writeGuid(writer, value.bindGuid);
  writer.u32(value.bindInfo ? INFO_POINTER : 0);
  if (value.bindInfo) writeBindInfoCtr(writer, value.bindInfo);
  return writer.finish();
}

export function decodeDsBindRequest(data: Uint8Array): DrsuapiDsBindRequest {
  const reader = new NdrReader(data);
  const bindGuidPointer = reader.u32();
  const bindGuid = bindGuidPointer === 0 ? null : readGuid(reader);
  const bindInfoPointer = reader.u32();
  const bindInfo = bindInfoPointer === 0 ? null : readBindInfoCtr(reader);
  reader.finish();
  return { bindGuid, bindInfo };
}

export function encodeDsBindResponse(value: DrsuapiDsBindResponse): Uint8Array {
  const writer = new NdrWriter();
  writer.u32(value.bindInfo ? INFO_POINTER : 0);
  if (value.bindInfo) writeBindInfoCtr(writer, value.bindInfo);
  writePolicyHandle(writer, value.bindHandle);
  writer.u32(value.status);
  return writer.finish();
}

export function decodeDsBindResponse(data: Uint8Array): DrsuapiDsBindResponse {
  const reader = new NdrReader(data);
  const bindInfoPointer = reader.u32();
  const bindInfo = bindInfoPointer === 0 ? null : readBindInfoCtr(reader);
  const bindHandle = readPolicyHandle(reader);
  const status = reader.u32();
  reader.finish();
  return { bindInfo, bindHandle, status };
}

export function encodeDsUnbindRequest(handle: DrsuapiPolicyHandle): Uint8Array {
  const writer = new NdrWriter();
  writePolicyHandle(writer, handle);
  return writer.finish();
}

export function decodeDsUnbindRequest(data: Uint8Array): DrsuapiPolicyHandle {
  const reader = new NdrReader(data);
  const handle = readPolicyHandle(reader);
  reader.finish();
  return handle;
}

export function encodeDsUnbindResponse(
  handle: DrsuapiPolicyHandle,
  status: number
): Uint8Array {
  const writer = new NdrWriter();
  writePolicyHandle(writer, handle);
  writer.u32(status);
  return writer.finish();
}

export function decodeDsUnbindResponse(data: Uint8Array): DrsuapiDsUnbindResponse {
  const reader = new NdrReader(data);
  const bindHandle = readPolicyHandle(reader);
  const status = reader.u32();
  reader.finish();
  return { bindHandle, status };
}
