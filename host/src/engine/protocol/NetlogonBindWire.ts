import { decodeRpc, encodeRpc, RPC_MAX_FRAGMENT, type RpcPdu } from './RpcWire';
import { RPC_C_AUTHN_NETLOGON, RPC_AUTH_LEVEL } from './RpcProtectedWire';

// MS-NRPC 2.2.1.3.1 / 3.3.4.1: deliberately narrow OEM ASCII NetBIOS
// domain + computer profile. No DNS compression or alternate name flags.
function check(ok:unknown,message:string):asserts ok{if(!ok)throw new Error(message);}
const validName=(s:string)=>/^[A-Za-z0-9][A-Za-z0-9-]{0,14}$/.test(s);
const view=(b:Uint8Array)=>new DataView(b.buffer,b.byteOffset,b.byteLength);
export interface NetlogonBindNames { domainName:string; computerName:string }
export function encodeNlAuthRequest(names:NetlogonBindNames):Uint8Array{
  check(validName(names.domainName)&&validName(names.computerName),'Unsupported NetBIOS name.');
  const text=new TextEncoder().encode(names.domainName+'\0'+names.computerName+'\0');
  const out=new Uint8Array(8+text.length);view(out).setUint32(4,3,true);out.set(text,8);return out;
}
export function decodeNlAuthRequest(token:Uint8Array):NetlogonBindNames{
  check(token.length>=12&&token.length<=40&&view(token).getUint32(0,true)===0&&view(token).getUint32(4,true)===3,'Unsupported NL_AUTH_MESSAGE request.');
  check(token.slice(8).every(b=>b<=127),'Unsupported OEM encoding.');
  const parts=String.fromCharCode(...token.slice(8)).split('\0');
  check(parts.length===3&&parts[2]===''&&validName(parts[0])&&validName(parts[1]),'Malformed NL_AUTH_MESSAGE names.');
  return {domainName:parts[0],computerName:parts[1]};
}
export function encodeNlAuthResponse():Uint8Array{return Uint8Array.of(1,0,0,0,0,0,0,0,0,0,0,0);}
export function verifyNlAuthResponse(token:Uint8Array):void{
  check(token.length===12&&view(token).getUint32(0,true)===1&&view(token).getUint32(4,true)===0&&token[8]===0,'Invalid NL_AUTH_MESSAGE response.');
}
export type BindPdu=Extract<RpcPdu,{type:'bind'|'bind_ack'}>;
export interface SecureBind {pdu:BindPdu;authContextId:number;token:Uint8Array}
export function encodeSecureBind(pdu:BindPdu,authContextId:number,token:Uint8Array):Uint8Array{
  check(Number.isInteger(authContextId)&&authContextId>=0&&authContextId<=0xffffffff&&token.length>0&&token.length<=40,'Invalid secure bind context.');
  const plain=encodeRpc(pdu),pad=(16-(plain.length%16))%16,offset=plain.length+pad;
  const out=new Uint8Array(offset+8+token.length);
  check(out.length<=RPC_MAX_FRAGMENT,'Secure bind exceeds fragment limit.');
  out.set(plain);const v=view(out);v.setUint16(8,out.length,true);v.setUint16(10,token.length,true);
  out.set([RPC_C_AUTHN_NETLOGON,RPC_AUTH_LEVEL.privacy,pad,0],offset);v.setUint32(offset+4,authContextId,true);
  out.set(token,offset+8);return out;
}
export function decodeSecureBind(packet:Uint8Array):SecureBind{
  check(packet.length>=40&&packet.length<=RPC_MAX_FRAGMENT,'Invalid secure bind length.');
  const v=view(packet),authLength=v.getUint16(10,true),offset=packet.length-authLength-8;
  check(packet[2]===11||packet[2]===12,'Expected Bind or Bind Ack.');
  check(v.getUint16(8,true)===packet.length&&authLength>0&&authLength<=40&&offset>=16&&offset%16===0,'Invalid bind authentication trailer.');
  const pad=packet[offset+2];
  check(packet[offset]===RPC_C_AUTHN_NETLOGON&&packet[offset+1]===RPC_AUTH_LEVEL.privacy&&pad<=15&&offset-pad>=16,'Expected Netlogon RPC Privacy.');
  const plain=packet.slice(0,offset-pad);const h=view(plain);h.setUint16(8,plain.length,true);h.setUint16(10,0,true);
  const pdu=decodeRpc(plain);check(pdu.type==='bind'||pdu.type==='bind_ack','Invalid authenticated bind PDU.');
  return {pdu,authContextId:v.getUint32(offset+4,true),token:packet.slice(offset+8)};
}
