import type { RpcCallContext } from './RpcEngine';
import { NetlogonSessionMaterial } from './NetlogonNegotiation';
import { NetlogonSspContext } from './NetlogonSsp';
import { decodeNlAuthRequest, type NetlogonBindNames } from './NetlogonBindWire';

// One-use server-side handoff of previously negotiated session material.
// The trusted service owner must supply a current authorization check bound
// to the account, credential generation, both Runtimes and service lifecycle.
// A name-only NL_AUTH_MESSAGE is never evidence of possession of the key.
export interface NetlogonGrantBinding extends NetlogonBindNames {
  labId:string;memberMachineId:string;dcMachineId:string;dcAddress:string;port:number;
}
interface Entry { binding:NetlogonGrantBinding;material:NetlogonSessionMaterial;expiresAt:number;valid:()=>boolean|Promise<boolean> }
const TTL=30_000,MAX=128;
const key=(b:NetlogonGrantBinding)=>JSON.stringify([b.labId,b.memberMachineId,b.dcMachineId,b.dcAddress,b.port,b.domainName.toLowerCase(),b.computerName.toLowerCase()]);
export class NetlogonSecurityContexts {
  #pending=new Map<string,Entry>();
  #active=new Map<string,{security:NetlogonSspContext;valid:Entry['valid'];expiresAt:number}>();
  constructor(private readonly now:()=>number=()=>Date.now()){}
  private purge(){
    const now=this.now();
    for(const [id,e] of this.#pending)if(e.expiresAt<=now){this.#pending.delete(id);e.material.dispose();}
    for(const [id,e] of this.#active)if(e.expiresAt<=now||e.security.disposed){this.#active.delete(id);e.security.dispose();}
  }
  // Ownership of material transfers on successful staging. No persistent keys.
  stage(binding:NetlogonGrantBinding,material:NetlogonSessionMaterial,valid:Entry['valid']):boolean{
    this.purge();const id=key(binding);
    if(this.#pending.has(id)||this.#pending.size+this.#active.size>=MAX){material.dispose();return false;}
    this.#pending.set(id,{binding:{...binding},material,valid,expiresAt:this.now()+TTL});return true;
  }
  async accept(ctx:RpcCallContext,authContextId:number,token:Uint8Array):Promise<NetlogonSspContext|null>{
    this.purge();
    const names=decodeNlAuthRequest(token);
    const id=key({...names,labId:ctx.labId,memberMachineId:ctx.path.sourceMachineId,dcMachineId:ctx.path.destinationMachineId,
      dcAddress:ctx.path.destinationAddress,port:ctx.path.destinationPort});
    const entry=this.#pending.get(id);
    if(!entry||this.#active.has(ctx.associationId))return null;
    // Consume before async validation. The same key cannot start a second
    // association at sequence zero, even on a failed/abandoned bind.
    this.#pending.delete(id);
    let security:NetlogonSspContext|undefined;
    try{
      if(!await entry.valid()||entry.expiresAt<=this.now()||this.#active.size>=MAX)return null;
      security=await NetlogonSspContext.fromNegotiatedMaterial(entry.material,ctx.associationId,authContextId,'server','privacy');
      if(entry.expiresAt<=this.now()||!await entry.valid()){security.dispose();return null;}
      this.#active.set(ctx.associationId,{security,valid:entry.valid,expiresAt:this.now()+TTL});
      return security;
    }catch(e){security?.dispose();throw e;}
    finally{entry.material.dispose();}
  }
  async validate(ctx:RpcCallContext):Promise<boolean>{
    this.purge();const entry=this.#active.get(ctx.associationId);
    if(!entry)return false;
    try{if(await entry.valid()&&this.#active.get(ctx.associationId)===entry&&!entry.security.disposed&&entry.expiresAt>this.now())return true;}catch{/* fail closed */}
    this.close(ctx.associationId);return false;
  }
  close(associationId:string):void{
    const entry=this.#active.get(associationId);this.#active.delete(associationId);entry?.security.dispose();
  }
  dispose():void{
    for(const entry of this.#pending.values())entry.material.dispose();
    for(const entry of this.#active.values())entry.security.dispose();
    this.#pending.clear();this.#active.clear();
  }
}
