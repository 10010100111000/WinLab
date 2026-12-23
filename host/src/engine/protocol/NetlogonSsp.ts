import type { NetlogonSessionMaterial } from './NetlogonNegotiation';
import { RPC_MAX_FRAGMENT } from './RpcWire';
import { RPC_SECURITY_AUTHN_NETLOGON, type RpcSecurityContext, type RpcSecurityHeader,
  type RpcSecurityProtection, type RpcSecurityRole } from './RpcSecurityContext';

// MS-NRPC 2.2.1.3.3 and 3.3.4.2. AES-only message protection.
// This context consumes already-negotiated material, not passwords or a
// client-supplied session key. It is not an SSP bind/token exchange.
export type NetlogonProtection = RpcSecurityProtection;
export type NetlogonRole = RpcSecurityRole;
export type ProtectedMessage = import('./RpcSecurityContext').RpcProtectedMessage;
export type NetlogonRpcHeaderProtection = RpcSecurityHeader;
const MAX_SEQUENCE = (1n << 63n) - 1n;
const buffer = (v: Uint8Array): ArrayBuffer => Uint8Array.from(v).buffer;
function check(ok: unknown, message: string): asserts ok { if (!ok) throw new Error(message); }
function join(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n,p)=>n+p.length,0));
  let offset=0; for(const part of parts){out.set(part,offset);offset+=part.length;} return out;
}
function equal(a:Uint8Array,b:Uint8Array):boolean{
  if(a.length!==b.length)return false;
  let diff=0;for(let i=0;i<a.length;i++)diff|=a[i]^b[i];return diff===0;
}
function seqBytes(sequence: bigint, role: NetlogonRole): Uint8Array {
  check(sequence>=0n&&sequence<=MAX_SEQUENCE,'Netlogon sequence exhausted.');
  const out=new Uint8Array(8),view=new DataView(out.buffer);
  view.setUint32(0,Number(sequence&0xffffffffn),false);
  view.setUint32(4,Number(sequence>>32n),false);
  if(role==='client')out[4]|=0x80;
  return out;
}
function signatureHeader(mode:NetlogonProtection):Uint8Array {
  return mode==='privacy'?Uint8Array.of(0x13,0,0x1a,0,255,255,0,0):Uint8Array.of(0x13,0,255,255,255,255,0,0);
}
export function netlogonSignatureLength(mode:NetlogonProtection):number { return mode==='privacy'?56:48; }

// WebCrypto does not expose CFB8. Use only the first block of AES-CBC with
// zero IV as the AES block encryption primitive. For decryption the input
// ciphertext, not output plaintext, is shifted into the feedback register.
async function cfb8(keyBytes:Uint8Array,iv:Uint8Array,data:Uint8Array,decrypt:boolean,provider:Crypto):Promise<Uint8Array>{
  check(keyBytes.length===16&&iv.length===16&&data.length<=RPC_MAX_FRAGMENT+8,'Invalid CFB8 input.');
  const key=await provider.subtle.importKey('raw',buffer(keyBytes),'AES-CBC',false,['encrypt']);
  const register=iv.slice(),zero=new Uint8Array(16),out=new Uint8Array(data.length);
  try{
    for(let i=0;i<data.length;i++){
      const block=new Uint8Array(await provider.subtle.encrypt({name:'AES-CBC',iv:buffer(zero)},key,buffer(register)));
      out[i]=data[i]^block[0];block.fill(0);
      register.copyWithin(0,1);register[15]=decrypt?data[i]:out[i];
    }
    return out;
  }catch(e){out.fill(0);throw e;}
  finally{register.fill(0);}
}
export async function encryptNetlogonPassword(sessionKey:Uint8Array,plaintext:Uint8Array,provider:Crypto=globalThis.crypto):Promise<Uint8Array>{
  check(sessionKey.length===16&&plaintext.length<=RPC_MAX_FRAGMENT+8,'Invalid Netlogon password encryption input.');
  const key=sessionKey.slice(),iv=new Uint8Array(16);
  try{return await cfb8(key,iv,plaintext,false,provider);}finally{key.fill(0);iv.fill(0);}
}
export async function decryptNetlogonPassword(sessionKey:Uint8Array,ciphertext:Uint8Array,provider:Crypto=globalThis.crypto):Promise<Uint8Array>{
  check(sessionKey.length===16&&ciphertext.length<=RPC_MAX_FRAGMENT+8,'Invalid Netlogon password decryption input.');
  const key=sessionKey.slice(),iv=new Uint8Array(16);
  try{return await cfb8(key,iv,ciphertext,true,provider);}finally{key.fill(0);iv.fill(0);}
}
async function checksum(key:Uint8Array,header:Uint8Array,conf:Uint8Array,data:Uint8Array,provider:Crypto,
  rpcProtection?:NetlogonRpcHeaderProtection):Promise<Uint8Array>{
  if(rpcProtection)check(rpcProtection.pduHeader.length===24&&rpcProtection.secTrailer.length===8,'Invalid RPC header-signing input.');
  const input=rpcProtection
    ?join(header,conf,rpcProtection.pduHeader,data,rpcProtection.secTrailer)
    :join(header,conf,data);
  let digest:Uint8Array|undefined;
  try{
    const hmac=await provider.subtle.importKey('raw',buffer(key),{name:'HMAC',hash:'SHA-256'},false,['sign']);
    digest=new Uint8Array(await provider.subtle.sign('HMAC',hmac,buffer(input)));
    return digest.slice(0,8);
  }finally{input.fill(0);digest?.fill(0);}
}

// Independent endpoint state; one sequence space per context covers both
// directions, with the initiator bit distinguishing client from server.
// Contexts are bound to a trusted internal RPC association and auth ID.
// No concurrent sends/receives. Any failure disposes the context; there
// is no fallback to unsigned packets, retry or rollback of a used nonce.
export class NetlogonSspContext implements RpcSecurityContext {
  #key:Uint8Array;
  #sequence=0n;
  #busy=false;
  #disposed=false;
  #associationId:string;
  #contextId:number;
  #role:NetlogonRole;
  #mode:NetlogonProtection;
  #provider:Crypto;
  private constructor(key:Uint8Array,associationId:string,contextId:number,role:NetlogonRole,
    mode:NetlogonProtection,provider:Crypto){
    check(key.length===16&&associationId.length>0&&Number.isInteger(contextId)&&contextId>=0&&contextId<=0xffffffff,'Invalid security context binding.');
    check(role==='client'||role==='server','Invalid security role.');
    check(mode==='integrity'||mode==='privacy','Invalid protection level.');
    this.#key=key.slice();this.#associationId=associationId;this.#contextId=contextId;this.#role=role;this.#mode=mode;this.#provider=provider;
  }
  static async fromNegotiatedMaterial(material:NetlogonSessionMaterial,associationId:string,contextId:number,
    role:NetlogonRole,mode:NetlogonProtection,provider:Crypto=globalThis.crypto):Promise<NetlogonSspContext>{
    return material.withMaterial(key=>new NetlogonSspContext(key,associationId,contextId,role,mode,provider));
  }
  get contextId():number{return this.#contextId;}
  get protection():NetlogonProtection{return this.#mode;}
  get authenticationService():number{return RPC_SECURITY_AUTHN_NETLOGON;}
  getTokenLength(protectedMessageLength:number):number{
    check(Number.isInteger(protectedMessageLength)&&protectedMessageLength>=0&&protectedMessageLength<=RPC_MAX_FRAGMENT,
      'Invalid protected message length.');
    return netlogonSignatureLength(this.#mode);
  }
  getRpcPaddingLength(pduLength:number):number{
    check(Number.isInteger(pduLength)&&pduLength>=0&&pduLength<=RPC_MAX_FRAGMENT,
      'Invalid RPC PDU length.');
    return (16-(pduLength%16))%16;
  }
  getRpcTrailerAlignment():number{return 16;}
  get role():NetlogonRole{return this.#role;}
  get disposed():boolean{return this.#disposed;}
  dispose():void{this.#disposed=true;this.#key.fill(0);}
  assertBinding(associationId:string):void {
    if(this.#disposed||associationId!==this.#associationId){this.dispose();throw new Error('Netlogon context is closed or belongs to another association.');}
  }
  private begin(associationId:string,send:boolean,size:number):void{
    this.assertBinding(associationId);
    // Restrict this CO RPC subset to serialized request/response exchanges.
    const clientTurn=(this.#sequence&1n)===0n;
    const expectedSend=clientTurn===(this.#role==='client');
    if(this.#busy||send!==expectedSend||size>RPC_MAX_FRAGMENT||this.#sequence>MAX_SEQUENCE){
      this.dispose();throw new Error('Invalid or out-of-order Netlogon context operation.');
    }
    this.#busy=true;
  }
  async protect(associationId:string,message:Uint8Array,rpcProtection?:NetlogonRpcHeaderProtection):Promise<ProtectedMessage>{
    this.begin(associationId,true,message.length);
    const plain=message.slice(),key=this.#key.slice();
    const protectedHeader=rpcProtection?.pduHeader.slice(),protectedTrailer=rpcProtection?.secTrailer.slice();
    const protection=protectedHeader&&protectedTrailer?{pduHeader:protectedHeader,secTrailer:protectedTrailer}:undefined;
    const header=signatureHeader(this.#mode),seq=seqBytes(this.#sequence,this.#role);
    const privacy=this.#mode==='privacy';
    const conf=privacy?this.#provider.getRandomValues(new Uint8Array(8)):new Uint8Array();
    let sealed:Uint8Array|undefined,sealKey:Uint8Array|undefined,combined:Uint8Array|undefined;
    try{
      if(rpcProtection)check(protectedHeader?.length===24&&protectedTrailer?.length===8,'Invalid RPC header-signing input.');
      const mac=await checksum(key,header,conf,plain,this.#provider,protection);
      const encryptedSeq=await cfb8(key,join(mac,mac),seq,false,this.#provider);
      if(privacy){
        sealKey=key.map(b=>b^0xf0);combined=join(conf,plain);
        sealed=await cfb8(sealKey,join(seq,seq),combined,false,this.#provider);
      }
      const token=join(header,encryptedSeq,mac,sealed?sealed.slice(0,8):new Uint8Array(),new Uint8Array(24));
      check(!this.#disposed,'Context closed during message protection.');
      this.#sequence+=1n;
      return {data:sealed?sealed.slice(8):plain.slice(),token};
    }catch(e){this.dispose();throw e;}
    finally{plain.fill(0);key.fill(0);conf.fill(0);seq.fill(0);sealKey?.fill(0);combined?.fill(0);sealed?.fill(0);
      protectedHeader?.fill(0);protectedTrailer?.fill(0);this.#busy=false;}
  }
  async unprotect(associationId:string,message:Uint8Array,signature:Uint8Array,
    rpcProtection?:NetlogonRpcHeaderProtection):Promise<Uint8Array>{
    this.begin(associationId,false,message.length);
    const data=message.slice(),token=signature.slice(),key=this.#key.slice();
    const protectedHeader=rpcProtection?.pduHeader.slice(),protectedTrailer=rpcProtection?.secTrailer.slice();
    const protection=protectedHeader&&protectedTrailer?{pduHeader:protectedHeader,secTrailer:protectedTrailer}:undefined;
    let plain:Uint8Array|undefined,conf:Uint8Array|undefined,combined:Uint8Array|undefined,sealKey:Uint8Array|undefined,seq:Uint8Array|undefined;
    try{
      const mode=this.#mode,privacy=mode==='privacy',header=signatureHeader(mode);
      if(rpcProtection)check(protectedHeader?.length===24&&protectedTrailer?.length===8,'Invalid RPC header-signing input.');
      check(token.length===netlogonSignatureLength(mode)&&equal(token.slice(0,6),header.slice(0,6)),'Invalid Netlogon signature header.');
      // Flags and reserved bytes are ignored on receipt per MS-NRPC.
      const mac=token.slice(16,24);
      seq=await cfb8(key,join(mac,mac),token.slice(8,16),true,this.#provider);
      check(equal(seq,seqBytes(this.#sequence,this.#role==='client'?'server':'client')),'Netlogon sequence mismatch.');
      if(privacy){
        sealKey=key.map(b=>b^0xf0);combined=await cfb8(sealKey,join(seq,seq),join(token.slice(24,32),data),true,this.#provider);
        conf=combined.slice(0,8);plain=combined.slice(8);
      }else{conf=new Uint8Array();plain=data.slice();}
      const expected=await checksum(key,token.slice(0,8),conf,plain,this.#provider,protection);
      check(equal(expected,mac),'Netlogon checksum mismatch.');
      check(!this.#disposed,'Context closed during message verification.');
      this.#sequence+=1n;
      // No plaintext is returned until the sequence and checksum both match.
      return plain.slice();
    }catch(e){this.dispose();throw e;}
    finally{data.fill(0);token.fill(0);key.fill(0);plain?.fill(0);conf?.fill(0);combined?.fill(0);sealKey?.fill(0);seq?.fill(0);
      protectedHeader?.fill(0);protectedTrailer?.fill(0);this.#busy=false;}
  }
}
