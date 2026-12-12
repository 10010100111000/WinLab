// MS-NRPC 2.1, 3.5.4.4.1 and 3.5.4.4.2. Bounded NDR32 subset.
// Top-level unique PrimaryName pointer (null or immediate string referent),
// reference strings and credential structs, 16-bit NDR enum, ULONG/NTSTATUS.
// RPC bind/association headers are handled separately by RpcWire.
import { NdrReader, NdrWriter, type RpcSyntax } from './RpcWire';
import type { Authenticate3Request, Authenticate3Response } from './NetlogonNegotiation';
import type { NetlogonAuthenticator } from './NetlogonAuthenticator';
export const NETLOGON_INTERFACE: RpcSyntax = { uuid: '12345678-1234-abcd-ef00-01234567cffb', major: 1, minor: 0 };
export const NETLOGON_OPNUM = { REQ_CHALLENGE: 4, GET_CAPABILITIES: 21, AUTHENTICATE3: 26, PASSWORD_SET2: 30 } as const;
export const NTSTATUS = {
  STATUS_SUCCESS: 0,
  STATUS_INVALID_PARAMETER: 0xc000000d,
  STATUS_ACCESS_DENIED: 0xc0000022,
  STATUS_NO_TRUST_SAM_ACCOUNT: 0xc000018b,
  STATUS_DOWNGRADE_DETECTED: 0xc0000388,
  STATUS_INVALID_LEVEL: 0xc0000148,
  STATUS_NOT_IMPLEMENTED: 0xc0000002,
  STATUS_WRONG_PASSWORD: 0xc000006a
} as const;
export type NetlogonStatus = keyof typeof NTSTATUS;
type PrimaryName = string | null;
export interface ReqChallengeRequest { primaryName: PrimaryName; computerName: string; clientChallenge: Uint8Array }
export interface ReqChallengeResponse { serverChallenge: Uint8Array; status: number }
export interface Authenticate3WireRequest extends Authenticate3Request { primaryName: PrimaryName }
export interface Authenticate3WireResponse extends Authenticate3Response { status: number }
export interface PasswordSet2Request {
  primaryName: PrimaryName; accountName: string; secureChannelType: number; computerName: string;
  authenticator: NetlogonAuthenticator; returnAuthenticator: NetlogonAuthenticator; clearNewPassword: Uint8Array;
}
export interface PasswordSet2Response { returnAuthenticator: NetlogonAuthenticator; status: number }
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
  const w = new NdrWriter(); writePrimary(w, p.primaryName); name(w, p.accountName); w.u32(p.secureChannelType);
  name(w, p.computerName); credential(w, p.clientCredential); w.u32(p.negotiateFlags); return w.finish();
}
export function decodeAuthenticate3(bytes: Uint8Array): Authenticate3WireRequest {
  const r = new NdrReader(bytes);
  const p = { primaryName: readPrimary(r), accountName: readName(r), secureChannelType: r.u32(),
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
function writeAuthenticator(w:NdrWriter,value:NetlogonAuthenticator):void{
  credential(w,value.credential);w.u32(value.timestamp);
}
function readAuthenticator(r:NdrReader):NetlogonAuthenticator{
  return {credential:r.bytes(8),timestamp:r.u32()};
}
export function encodePasswordSet2Request(p:PasswordSet2Request):Uint8Array{
  check(p.accountName.length>0&&p.accountName.length<=256&&!p.accountName.includes('\0'),'Invalid AccountName.');
  check(p.computerName.length>0&&p.computerName.length<=256&&!p.computerName.includes('\0'),'Invalid ComputerName.');
  check(Number.isInteger(p.secureChannelType)&&p.secureChannelType>=0&&p.secureChannelType<=0xffffffff,'Invalid SecureChannelType.');
  check(p.clearNewPassword.length===516,'NL_TRUST_PASSWORD must contain 512 buffer bytes and a 4-byte length.');
  const w=new NdrWriter();writePrimary(w,p.primaryName);name(w,p.accountName);w.u32(p.secureChannelType);
  name(w,p.computerName);writeAuthenticator(w,p.authenticator);writeAuthenticator(w,p.returnAuthenticator);
  w.bytes(p.clearNewPassword);return w.finish();
}
export function decodePasswordSet2Request(bytes:Uint8Array):PasswordSet2Request{
  const r=new NdrReader(bytes),primaryName=readPrimary(r),accountName=readName(r),secureChannelType=r.u32(),
    computerName=readName(r),authenticator=readAuthenticator(r),returnAuthenticator=readAuthenticator(r),
    clearNewPassword=r.bytes(516);
  r.finish();return {primaryName,accountName,secureChannelType,computerName,authenticator,returnAuthenticator,clearNewPassword};
}
export function encodePasswordSet2Response(p:PasswordSet2Response):Uint8Array{
  check(Number.isInteger(p.status)&&p.status>=0&&p.status<=0xffffffff,'Invalid PasswordSet2 status.');
  const w=new NdrWriter();writeAuthenticator(w,p.returnAuthenticator);w.u32(p.status);return w.finish();
}
export function decodePasswordSet2Response(bytes:Uint8Array):PasswordSet2Response{
  const r=new NdrReader(bytes),returnAuthenticator=readAuthenticator(r),status=r.u32();r.finish();
  return {returnAuthenticator,status};
}
export function createClearNewPassword(password:Uint8Array,provider:Crypto=globalThis.crypto):Uint8Array{
  check(password instanceof Uint8Array&&password.length>0&&password.length<=512&&password.length%2===0,
    'Computer password must be a non-empty UTF-16LE byte sequence no longer than 256 characters.');
  const value=new Uint8Array(516),buffer=value.subarray(0,512);
  provider.getRandomValues(buffer.subarray(0,512-password.length));
  buffer.set(password,512-password.length);new DataView(value.buffer).setUint32(512,password.length,true);
  return value;
}
export function extractClearNewPassword(value:Uint8Array):Uint8Array{
  check(value.length===516,'Invalid NL_TRUST_PASSWORD size.');
  const length=new DataView(value.buffer,value.byteOffset,value.byteLength).getUint32(512,true);
  check(length>0&&length<=512&&length%2===0,'Invalid NL_TRUST_PASSWORD length.');
  return value.slice(512-length,512);
}
