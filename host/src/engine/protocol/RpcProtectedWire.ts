import { decodeRpc, encodeRpc, RPC_MAX_FRAGMENT, type RpcPdu } from './RpcWire';
import { NetlogonSspContext, netlogonSignatureLength } from './NetlogonSsp';

// MS-RPCE sec_trailer and the AES Netlogon signature token. No SSP Bind
// handshake yet. Only single-fragment Request/Response are supported.
// This is the non-header-signing profile: protect the stub + auth padding;
// the unprotected routing header is separately checked against expected
// association/call metadata. Do not claim cryptographic header integrity.
export const RPC_C_AUTHN_NETLOGON=0x44;
export const RPC_AUTH_LEVEL={integrity:5,privacy:6} as const;
export type ProtectedRpcPdu=Extract<RpcPdu,{type:'request'|'response'}>;
export type ExpectedRpcPdu={type:'request';callId:number;contextId:number;opnum?:number}|{type:'response';callId:number;contextId:number};
const HEADER_LENGTH=24;
const view=(bytes:Uint8Array)=>new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);
function check(ok:unknown,message:string):asserts ok{if(!ok)throw new Error(message);}
export async function encodeProtectedRpc(pdu:ProtectedRpcPdu,context:NetlogonSspContext,associationId:string):Promise<Uint8Array>{
  try{
    context.assertBinding(associationId);
    check((context.role==='client'&&pdu.type==='request')||(context.role==='server'&&pdu.type==='response'),'Invalid protected RPC direction.');
    const plain=encodeRpc(pdu);
    const pad=(16-(plain.length%16))%16;
    const trailerOffset=plain.length+pad,tokenLength=netlogonSignatureLength(context.protection);
    const length=trailerOffset+8+tokenLength;
    check(length<=RPC_MAX_FRAGMENT,'Protected RPC fragment exceeds limit.');
    const padded=new Uint8Array(pdu.stub.length+pad);padded.set(pdu.stub);
    let protectedMessage;
    try{protectedMessage=await context.protect(associationId,padded);}finally{padded.fill(0);}
    const out=new Uint8Array(length);out.set(plain.slice(0,HEADER_LENGTH));
    const h=view(out);h.setUint16(8,length,true);h.setUint16(10,tokenLength,true);
    out.set(protectedMessage.data,HEADER_LENGTH);
    out.set([RPC_C_AUTHN_NETLOGON,RPC_AUTH_LEVEL[context.protection],pad,0],trailerOffset);
    h.setUint32(trailerOffset+4,context.contextId,true);
    out.set(protectedMessage.token,trailerOffset+8);
    return out;
  }catch(e){context.dispose();throw e;}
}
export async function decodeProtectedRpc(payload:Uint8Array,context:NetlogonSspContext,associationId:string,
  expected:ExpectedRpcPdu):Promise<ProtectedRpcPdu>{
  try{
    context.assertBinding(associationId);
    const packet=payload.slice(),h=view(packet);
    check(packet.length>=HEADER_LENGTH+8+48&&packet.length<=RPC_MAX_FRAGMENT,'Invalid protected RPC length.');
    check(packet[0]===5&&packet[1]===0&&packet[3]===3&&h.getUint32(4,true)===0x10,'Unsupported RPC header.');
    check((context.role==='server'&&expected.type==='request')||(context.role==='client'&&expected.type==='response'),'Invalid protected RPC direction.');
    check(packet[2]===(expected.type==='request'?0:2)&&h.getUint32(12,true)===expected.callId&&h.getUint16(20,true)===expected.contextId,'RPC call metadata mismatch.');
    if(expected.type==='request'&&expected.opnum!==undefined)check(h.getUint16(22,true)===expected.opnum,'RPC operation mismatch.');
    const length=h.getUint16(8,true),authLength=h.getUint16(10,true),offset=length-authLength-8;
    check(length===packet.length&&authLength===netlogonSignatureLength(context.protection)&&offset>=HEADER_LENGTH&&offset%16===0,'Invalid RPC authentication trailer offset.');
    const pad=packet[offset+2];
    check(packet[offset]===RPC_C_AUTHN_NETLOGON&&packet[offset+1]===RPC_AUTH_LEVEL[context.protection]&&
      pad<=15&&offset-HEADER_LENGTH>=pad&&h.getUint32(offset+4,true)===context.contextId,'RPC authentication context mismatch.');
    const stubLength=offset-HEADER_LENGTH-pad;
    check(h.getUint32(16,true)===stubLength,'Invalid RPC allocation hint.');
    const decoded=await context.unprotect(associationId,packet.slice(HEADER_LENGTH,offset),packet.slice(offset+8));
    try{
      check(decoded.length===stubLength+pad,'Invalid RPC plaintext length.');
      const plain=new Uint8Array(HEADER_LENGTH+stubLength);plain.set(packet.slice(0,HEADER_LENGTH));plain.set(decoded.slice(0,stubLength),HEADER_LENGTH);
      const ph=view(plain);ph.setUint16(8,plain.length,true);ph.setUint16(10,0,true);
      const p=decodeRpc(plain);check(p.type==='request'||p.type==='response','Unexpected protected PDU.');
      return p;
    }finally{decoded.fill(0);}
  }catch(e){context.dispose();throw e;}
}
