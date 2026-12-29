import { computeAesCredential, equalCredential } from './NetlogonCrypto';
import type { NetlogonSessionMaterial } from './NetlogonNegotiation';
import { NdrReader, NdrWriter } from './RpcWire';

// MS-NRPC 2.2.1.1.6 and 3.1.4.5. Independent from the SSP packet sequence.
// This state must be used only inside a verified, privacy-protected RPC
// operation. A bad or ambiguous exchange invalidates it, never rolls back.
export interface NetlogonAuthenticator {credential:Uint8Array;timestamp:number}
function check(ok:unknown,message:string):asserts ok{if(!ok)throw new Error(message);}
const uint32=(v:number)=>Number.isInteger(v)&&v>=0&&v<=0xffffffff;
export function encodeAuthenticator(value:NetlogonAuthenticator):Uint8Array{
  check(value.credential.length===8&&uint32(value.timestamp),'Invalid NETLOGON_AUTHENTICATOR.');
  const w=new NdrWriter();w.bytes(value.credential);w.u32(value.timestamp);return w.finish();
}
export function decodeAuthenticator(value:Uint8Array):NetlogonAuthenticator{
  const r=new NdrReader(value),credential=r.bytes(8),timestamp=r.u32();r.finish();return {credential,timestamp};
}
function add(seed:Uint8Array,value:number):Uint8Array{
  const result=seed.slice(),v=new DataView(result.buffer,result.byteOffset,result.byteLength);
  // Only the low little-endian DWORD changes; discard carry.
  v.setUint32(0,(v.getUint32(0,true)+value)>>>0,true);return result;
}
export class NetlogonAuthenticatorChain{
  #key:Uint8Array;#seed:Uint8Array;#closed=false;#busy=false;#pending=false;
  #associationId:string;#role:'client'|'server';#now:()=>number;
  private constructor(key:Uint8Array,seed:Uint8Array,associationId:string,role:'client'|'server',now:()=>number){
    check(key.length===16&&seed.length===8&&associationId.length>0,'Invalid authenticator chain.');
    this.#key=key.slice();this.#seed=seed.slice();this.#associationId=associationId;this.#role=role;this.#now=now;
  }
  static async fromNegotiatedMaterial(material:NetlogonSessionMaterial,associationId:string,role:'client'|'server',now:()=>number=()=>Date.now()){
    return material.withMaterial((key,seed)=>new NetlogonAuthenticatorChain(key,seed,associationId,role,now));
  }
  get closed(){return this.#closed;}
  dispose(){this.#closed=true;this.#key.fill(0);this.#seed.fill(0);this.#pending=false;}
  private begin(id:string,role:'client'|'server',pending:boolean){
    if(this.#closed||this.#busy||id!==this.#associationId||role!==this.#role||pending!==this.#pending){
      this.dispose();throw new Error('Invalid authenticator chain state.');
    }
    this.#busy=true;
  }
  private commit(seed:Uint8Array){check(!this.#closed,'Authenticator chain closed during computation.');this.#seed.set(seed);}
  async createRequest(id:string):Promise<NetlogonAuthenticator>{
    this.begin(id,'client',false);
    let seed:Uint8Array|undefined;
    try{
      const timestamp=Math.floor(this.#now()/1000);check(uint32(timestamp),'Invalid simulation timestamp.');
      seed=add(this.#seed,timestamp);
      const credential=await computeAesCredential(this.#key,seed);
      this.commit(seed);this.#pending=true;return {credential,timestamp};
    }catch(e){this.dispose();throw e;}finally{seed?.fill(0);this.#busy=false;}
  }
  async acceptRequest(id:string,request:NetlogonAuthenticator):Promise<NetlogonAuthenticator>{
    this.begin(id,'server',false);
    let next:Uint8Array|undefined,returned:Uint8Array|undefined,expected:Uint8Array|undefined;
    const credential=request.credential.slice(),timestamp=request.timestamp;
    try{
      // Local simulator policy: reject clocks more than five minutes apart.
      // This is additional to credential validation, not a protocol claim.
      const current=Math.floor(this.#now()/1000);
      check(uint32(timestamp)&&uint32(current)&&Math.abs(current-timestamp)<=300,'Stale authenticator timestamp.');
      next=add(this.#seed,timestamp);expected=await computeAesCredential(this.#key,next);
      check(equalCredential(expected,credential),'Client authenticator mismatch.');
      returned=add(next,1);const response=await computeAesCredential(this.#key,returned);
      this.commit(returned);return {credential:response,timestamp:0};
    }catch(e){this.dispose();throw e;}
    finally{next?.fill(0);returned?.fill(0);expected?.fill(0);credential.fill(0);this.#busy=false;}
  }
  async verifyResponse(id:string,response:NetlogonAuthenticator):Promise<void>{
    this.begin(id,'client',true);
    const received=response.credential.slice();
    let next:Uint8Array|undefined,expected:Uint8Array|undefined;
    try{
      next=add(this.#seed,1);expected=await computeAesCredential(this.#key,next);
      check(equalCredential(expected,received),'Server authenticator mismatch.');
      this.commit(next);this.#pending=false;
    }catch(e){this.dispose();throw e;}
    finally{received.fill(0);next?.fill(0);expected?.fill(0);this.#busy=false;}
  }
}
