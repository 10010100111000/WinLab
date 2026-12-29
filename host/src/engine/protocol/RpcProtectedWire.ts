import { decodeRpc, encodeRpc, RPC_MAX_FRAGMENT, type RpcPdu } from './RpcWire';
import type { RpcSecurityContext } from './RpcSecurityContext';

// MS-RPCE single-fragment Request/Response protection with negotiated
// PFC_SUPPORT_HEADER_SIGN. The selected provider signs the complete 24-byte
// PDU header, protected stub and sec_trailer; Privacy seals the stub and padding.
export const RPC_C_AUTHN_NETLOGON=0x44;
export const RPC_AUTH_LEVEL={integrity:5,privacy:6} as const;
export type ProtectedRpcPdu=Extract<RpcPdu,{type:'request'|'response'}>;
export type ExpectedRpcPdu={type:'request';callId:number;contextId:number;opnum?:number}|{type:'response';callId:number;contextId:number};
const HEADER_LENGTH=24;
const view=(bytes:Uint8Array)=>new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);
function check(ok:unknown,message:string):asserts ok{if(!ok)throw new Error(message);}
export async function encodeProtectedRpc(pdu:ProtectedRpcPdu,context:RpcSecurityContext,associationId:string):Promise<Uint8Array>{
  try{
    context.assertBinding(associationId);
    check((context.role==='client'&&pdu.type==='request')||(context.role==='server'&&pdu.type==='response'),'Invalid protected RPC direction.');
    check(Number.isInteger(context.authenticationService)&&context.authenticationService>=0&&context.authenticationService<=255,
      'Invalid RPC authentication service.');
    const plain=encodeRpc(pdu);
    const pad=context.getRpcPaddingLength(plain.length);
    check(Number.isInteger(pad)&&pad>=0&&pad<=15,'RPC security provider returned invalid authentication padding.');
    const trailerOffset=plain.length+pad;
    const padded=new Uint8Array(pdu.stub.length+pad);
    padded.set(pdu.stub);
    const tokenLength=context.getTokenLength(padded.length);
    check(Number.isInteger(tokenLength)&&tokenLength>0&&tokenLength<=RPC_MAX_FRAGMENT,
      'Invalid RPC authentication token length.');
    const length=trailerOffset+8+tokenLength;
    check(length<=RPC_MAX_FRAGMENT,'Protected RPC fragment exceeds limit.');
    const out=new Uint8Array(length);
    out.set(plain.subarray(0,HEADER_LENGTH));
    const h=view(out);
    h.setUint16(8,length,true);
    h.setUint16(10,tokenLength,true);
    const secTrailer=new Uint8Array(8);
    secTrailer.set([context.authenticationService,RPC_AUTH_LEVEL[context.protection],pad,0]);
    view(secTrailer).setUint32(4,context.contextId,true);
    out.set(secTrailer,trailerOffset);
    const pduHeader=out.slice(0,HEADER_LENGTH);
    let protectedMessage: {data:Uint8Array;token:Uint8Array}|undefined;
    try{
      protectedMessage=await context.protect(associationId,padded,{pduHeader,secTrailer});
      check(protectedMessage.data.length===padded.length&&protectedMessage.token.length===tokenLength,
        'RPC security provider returned an unexpected protected message length.');
      out.set(protectedMessage.data,HEADER_LENGTH);
      out.set(protectedMessage.token,trailerOffset+8);
      return out;
    }finally{
      padded.fill(0);
      plain.fill(0);
      pduHeader.fill(0);
      secTrailer.fill(0);
      protectedMessage?.data.fill(0);
      protectedMessage?.token.fill(0);
    }
  }catch(e){context.dispose();throw e;}
}
export async function decodeProtectedRpc(payload:Uint8Array,context:RpcSecurityContext,associationId:string,
  expected:ExpectedRpcPdu):Promise<ProtectedRpcPdu>{
  try{
    context.assertBinding(associationId);
    const packet=payload.slice(),h=view(packet);
    check(packet.length>=HEADER_LENGTH+8+1&&packet.length<=RPC_MAX_FRAGMENT,'Invalid protected RPC length.');
    check(packet[0]===5&&packet[1]===0&&packet[3]===3&&h.getUint32(4,true)===0x10,'Unsupported RPC header.');
    check((context.role==='server'&&expected.type==='request')||(context.role==='client'&&expected.type==='response'),'Invalid protected RPC direction.');
    check(packet[2]===(expected.type==='request'?0:2)&&h.getUint32(12,true)===expected.callId&&h.getUint16(20,true)===expected.contextId,'RPC call metadata mismatch.');
    if(expected.type==='request'&&expected.opnum!==undefined)check(h.getUint16(22,true)===expected.opnum,'RPC operation mismatch.');
    const length=h.getUint16(8,true),authLength=h.getUint16(10,true),offset=length-authLength-8;
    const alignment=context.getRpcTrailerAlignment();
    check(Number.isInteger(alignment)&&alignment>=4&&alignment<=16&&offset%alignment===0
      &&length===packet.length&&authLength>0&&authLength<=RPC_MAX_FRAGMENT&&offset>=HEADER_LENGTH,
      'Invalid RPC authentication trailer offset.');
    const pad=packet[offset+2];
    check(packet[offset]===context.authenticationService&&packet[offset+1]===RPC_AUTH_LEVEL[context.protection]&&
      pad<=15&&offset-HEADER_LENGTH>=pad&&h.getUint32(offset+4,true)===context.contextId,'RPC authentication context mismatch.');
    const stubLength=offset-HEADER_LENGTH-pad;
    check(authLength===context.getTokenLength(stubLength+pad),'RPC authentication token length mismatch.');
    check(h.getUint32(16,true)===stubLength,'Invalid RPC allocation hint.');
    const pduHeader=packet.slice(0,HEADER_LENGTH),secTrailer=packet.slice(offset,offset+8);
    let decoded:Uint8Array;
    try{
      decoded=await context.unprotect(associationId,packet.slice(HEADER_LENGTH,offset),packet.slice(offset+8),{pduHeader,secTrailer});
    }finally{
      pduHeader.fill(0);
      secTrailer.fill(0);
    }
    try{
      check(decoded.length===stubLength+pad,'Invalid RPC plaintext length.');
      const plain=new Uint8Array(HEADER_LENGTH+stubLength);
      plain.set(packet.subarray(0,HEADER_LENGTH));
      plain.set(decoded.subarray(0,stubLength),HEADER_LENGTH);
      const ph=view(plain);
      ph.setUint16(8,plain.length,true);
      ph.setUint16(10,0,true);
      const p=decodeRpc(plain);
      check(p.type==='request'||p.type==='response','Unexpected protected PDU.');
      return p;
    }finally{decoded.fill(0);}
  }catch(e){context.dispose();throw e;}
}
