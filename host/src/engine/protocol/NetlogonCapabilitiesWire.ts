import { NdrReader,NdrWriter } from './RpcWire';
import { decodeAuthenticator,encodeAuthenticator,type NetlogonAuthenticator } from './NetlogonAuthenticator';
function check(ok:unknown,message:string):asserts ok{if(!ok)throw new Error(message);}
export interface GetCapabilitiesRequest {
  computerName:string;
  authenticator:NetlogonAuthenticator;
  returnAuthenticator:NetlogonAuthenticator;
  queryLevel:number;
}
export interface GetCapabilitiesResponse {
  returnAuthenticator:NetlogonAuthenticator;
  capabilities:number;
  status:number;
}
// The ServerName parameter is a generic RPC binding handle and is not
// marshalled in the NDR stub. ComputerName is a unique string pointer;
// Authenticator and ReturnAuthenticator are reference structures.
// Capabilities is the QueryLevel-switched ULONG union.
export function encodeGetCapabilitiesRequest(p:GetCapabilitiesRequest):Uint8Array{
  check(p.computerName.length>0&&p.computerName.length<=256&&!p.computerName.includes('\0'),'Invalid ComputerName.');
  check(Number.isInteger(p.queryLevel)&&p.queryLevel>=0&&p.queryLevel<=0xffffffff,'Invalid QueryLevel.');
  const w=new NdrWriter();w.u32(0x00020000);w.bytes(encodeAuthenticator(p.authenticator));
  w.bytes(encodeAuthenticator(p.returnAuthenticator));w.u32(p.queryLevel);w.wstring(p.computerName);return w.finish();
}
export function decodeGetCapabilitiesRequest(bytes:Uint8Array):GetCapabilitiesRequest{
  const r=new NdrReader(bytes),pointer=r.u32();check(pointer!==0,'ComputerName pointer must be non-null.');
  const authenticator=decodeAuthenticator(r.bytes(12)),returnAuthenticator=decodeAuthenticator(r.bytes(12));
  const queryLevel=r.u32(),computerName=r.wstring();r.finish();
  check(computerName.length>0,'ComputerName must not be empty.');
  return {computerName,authenticator,returnAuthenticator,queryLevel};
}
export function encodeGetCapabilitiesResponse(p:GetCapabilitiesResponse):Uint8Array{
  check(Number.isInteger(p.capabilities)&&p.capabilities>=0&&p.capabilities<=0xffffffff&&
    Number.isInteger(p.status)&&p.status>=0&&p.status<=0xffffffff,'Invalid GetCapabilities response.');
  const w=new NdrWriter();w.bytes(encodeAuthenticator(p.returnAuthenticator));w.u32(p.capabilities);w.u32(p.status);return w.finish();
}
export function decodeGetCapabilitiesResponse(bytes:Uint8Array):GetCapabilitiesResponse{
  const r=new NdrReader(bytes),returnAuthenticator=decodeAuthenticator(r.bytes(12));
  const capabilities=r.u32(),status=r.u32();r.finish();return {returnAuthenticator,capabilities,status};
}
