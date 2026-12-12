// MS-NRPC 2.1, 3.5.4.4.1 and 3.5.4.4.2. Bounded NDR32 subset.
// Top-level unique PrimaryName pointer (null or immediate string referent),
// reference strings and credential structs, 16-bit NDR enum, ULONG/NTSTATUS.
// RPC bind/association headers are handled separately by RpcWire.
import { NdrReader, NdrWriter, type RpcSyntax } from './RpcWire';
import type { Authenticate3Request, Authenticate3Response } from './NetlogonNegotiation';
export const NETLOGON_INTERFACE: RpcSyntax = { uuid: '12345678-1234-abcd-ef00-01234567cffb', major: 1, minor: 0 };
export const NETLOGON_OPNUM = { REQ_CHALLENGE: 4, GET_CAPABILITIES: 21, AUTHENTICATE3: 26 } as const;
export const NTSTATUS = {
  STATUS_SUCCESS: 0,
  STATUS_INVALID_PARAMETER: 0xc000000d,
  STATUS_ACCESS_DENIED: 0xc0000022,
  STATUS_NO_TRUST_SAM_ACCOUNT: 0xc000018b,
  STATUS_DOWNGRADE_DETECTED: 0xc0000388,
  STATUS_INVALID_LEVEL: 0xc0000148,
  STATUS_NOT_IMPLEMENTED: 0xc0000002
} as const;
export type NetlogonStatus = keyof typeof NTSTATUS;
type PrimaryName = string | null;
export interface ReqChallengeRequest { primaryName: PrimaryName; computerName: string; clientChallenge: Uint8Array }
export interface ReqChallengeResponse { serverChallenge: Uint8Array; status: number }
export interface Authenticate3WireRequest extends Authenticate3Request { primaryName: PrimaryName }
export interface Authenticate3WireResponse extends Authenticate3Response { status: number }
function check(value: unknown, message: string): asserts value { if (!value) throw new Error(message); }
function writePrimary(w: NdrWriter, value: PrimaryName): void {
  w.u32(value === null ? 0 : 0x00020000);
  if (value !== null) w.wstring(value);
}
function readPrimary(r: NdrReader): PrimaryName { return r.u32() === 0 ? null : r.wstring(); }
function credential(w: NdrWriter, value: Uint8Array): void {
  check(value instanceof Uint8Array && value.length === 8, 'Expected eight-byte Netlogon credential.');
  w.bytes(value);
}
function name(w: NdrWriter, value: string): void {
  check(value.length > 0 && value.length <= 256, 'Invalid Netlogon name.'); w.wstring(value);
}
function readName(r: NdrReader): string {
  const value = r.wstring(); check(value.length > 0, 'Empty Netlogon name.'); return value;
}
export function encodeReqChallenge(p: ReqChallengeRequest): Uint8Array {
  const w = new NdrWriter(); writePrimary(w, p.primaryName); name(w, p.computerName); credential(w, p.clientChallenge); return w.finish();
}
export function decodeReqChallenge(bytes: Uint8Array): ReqChallengeRequest {
  const r = new NdrReader(bytes);
  const p = { primaryName: readPrimary(r), computerName: readName(r), clientChallenge: r.bytes(8) }; r.finish(); return p;
}
export function encodeReqChallengeResponse(p: ReqChallengeResponse): Uint8Array {
  const w = new NdrWriter(); credential(w, p.serverChallenge); w.u32(p.status); return w.finish();
}
export function decodeReqChallengeResponse(bytes: Uint8Array): ReqChallengeResponse {
  const r = new NdrReader(bytes); const p = { serverChallenge: r.bytes(8), status: r.u32() }; r.finish(); return p;
}
export function encodeAuthenticate3(p: Authenticate3WireRequest): Uint8Array {
  const w = new NdrWriter(); writePrimary(w, p.primaryName); name(w, p.accountName); w.u16(p.secureChannelType);
  name(w, p.computerName); credential(w, p.clientCredential); w.u32(p.negotiateFlags); return w.finish();
}
export function decodeAuthenticate3(bytes: Uint8Array): Authenticate3WireRequest {
  const r = new NdrReader(bytes);
  const p = { primaryName: readPrimary(r), accountName: readName(r), secureChannelType: r.u16(),
    computerName: readName(r), clientCredential: r.bytes(8), negotiateFlags: r.u32() };
  r.finish(); return p;
}
export function encodeAuthenticate3Response(p: Authenticate3WireResponse): Uint8Array {
  const w = new NdrWriter(); credential(w, p.serverCredential); w.u32(p.negotiateFlags); w.u32(p.accountRid); w.u32(p.status); return w.finish();
}
export function decodeAuthenticate3Response(bytes: Uint8Array): Authenticate3WireResponse {
  const r = new NdrReader(bytes); const p = { serverCredential: r.bytes(8), negotiateFlags: r.u32(),
    accountRid: r.u32(), status: r.u32() }; r.finish(); return p;
}
