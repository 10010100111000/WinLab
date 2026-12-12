import type { RpcCallContext } from './RpcEngine';
import { NetlogonSessionMaterial } from './NetlogonNegotiation';
import { NetlogonSspContext, decryptNetlogonPassword } from './NetlogonSsp';
import { NETLOGON_NEG_SUPPORTS_PASSWORD_SET2, WORKSTATION_SECURE_CHANNEL } from './NetlogonNegotiation';
import { NTSTATUS, NETLOGON_OPNUM, type PasswordSet2Request } from './NetlogonWire';
import { NetlogonAuthenticatorChain, type NetlogonAuthenticator } from './NetlogonAuthenticator';
import { decodeNlAuthRequest, type NetlogonBindNames } from './NetlogonBindWire';

// One-use Host-only handoff from successful Authenticate3 to the subsequent
// authenticated RPC Bind. NL_AUTH_MESSAGE names select a staged grant; they
// do not prove possession of the session key.
export interface NetlogonGrantBinding extends NetlogonBindNames {
  labId:string;memberMachineId:string;dcMachineId:string;dcAddress:string;port:number;
  memberTrustReferenceId:string;dcTrustReferenceId:string;machineTrustPairId:string;machineTrustGeneration:number;
}
type NetlogonGrantKey = NetlogonBindNames & {
  labId:string;memberMachineId:string;dcMachineId:string;dcAddress:string;port:number;
};
interface Entry {
  binding:NetlogonGrantBinding;
  material:NetlogonSessionMaterial;
  requestedFlags:number;
  negotiatedFlags:number;
  expiresAt:number;
  valid:()=>boolean|Promise<boolean>;
}
interface Active {
  binding:NetlogonGrantBinding;
  security:NetlogonSspContext;
  authenticator:NetlogonAuthenticatorChain;
  sessionMaterial:NetlogonSessionMaterial;
  requestedFlags:number;
  negotiatedFlags:number;
  expiresAt:number;
  valid:Entry['valid'];
  retireAfterResponse:boolean;
}
const TTL=30_000,MAX=128;
const key=(b:NetlogonGrantKey)=>JSON.stringify([
  b.labId,b.memberMachineId,b.dcMachineId,b.dcAddress,b.port,
  b.netbiosDomainName.toLowerCase(),b.netbiosComputerName.toLowerCase(),
  b.dnsDomainName.toLowerCase(),b.dnsHostName?.toLowerCase()??null
]);
const STATUS_ACCESS_DENIED=0xc0000022;
const STATUS_INVALID_LEVEL=0xc0000148;
type Result<T>={ok:true;result:T}|{ok:false;status:number};
export class NetlogonSecurityContexts {
  #pending=new Map<string,Entry>();
  #active=new Map<string,Active>();
  constructor(private readonly now:()=>number=()=>Date.now()){}
  private purge(){
    const now=this.now();
    for(const [id,e] of this.#pending)if(e.expiresAt<=now){this.#pending.delete(id);e.material.dispose();}
    for(const [id,e] of this.#active)if(e.expiresAt<=now||e.security.disposed||e.authenticator.closed){
      this.#active.delete(id);e.security.dispose();e.authenticator.dispose();e.sessionMaterial.dispose();
    }
  }
  // Ownership of material transfers to this table, even when staging fails.
  stage(binding:NetlogonGrantBinding,material:NetlogonSessionMaterial,valid:Entry['valid'],
    requestedFlags:number,negotiatedFlags:number):boolean{
    this.purge();const id=key(binding);
    if(!Number.isInteger(requestedFlags)||!Number.isInteger(negotiatedFlags)||
      (negotiatedFlags&0x01000000)===0||(negotiatedFlags&0x40000000)===0||(negotiatedFlags&~requestedFlags)!==0||
      this.#pending.has(id)||[...this.#active.values()].some(e=>key(e.binding)===id)||
      this.#pending.size+this.#active.size>=MAX){material.dispose();return false;}
    this.#pending.set(id,{binding:{...binding},material,valid,requestedFlags,negotiatedFlags,expiresAt:this.now()+TTL});
    return true;
  }
  async accept(ctx:RpcCallContext,authContextId:number,token:Uint8Array):Promise<NetlogonSspContext|null>{
    this.purge();
    let names:NetlogonBindNames;
    try{names=decodeNlAuthRequest(token);}catch{return null;}
    const id=key({...names,labId:ctx.labId,memberMachineId:ctx.path.sourceMachineId,
      dcMachineId:ctx.path.destinationMachineId,dcAddress:ctx.path.destinationAddress,port:ctx.path.destinationPort});
    const entry=this.#pending.get(id);
    if(!entry||this.#active.has(ctx.associationId))return null;
    // Consume before asynchronous validation; failed binds cannot retry the
    // same session key at sequence zero.
    this.#pending.delete(id);
    let security:NetlogonSspContext|undefined,authenticator:NetlogonAuthenticatorChain|undefined,
      sessionMaterial:NetlogonSessionMaterial|undefined;
    try{
      if(!await entry.valid()||entry.expiresAt<=this.now()||this.#active.size>=MAX)return null;
      security=await NetlogonSspContext.fromNegotiatedMaterial(entry.material,ctx.associationId,authContextId,'server','privacy');
      authenticator=await NetlogonAuthenticatorChain.fromNegotiatedMaterial(entry.material,ctx.associationId,'server',this.now);
      sessionMaterial=await entry.material.withMaterial((key,seed)=>new NetlogonSessionMaterial(key,seed));
      if(entry.expiresAt<=this.now()||!await entry.valid()){
        security.dispose();authenticator.dispose();sessionMaterial.dispose();return null;
      }
      this.#active.set(ctx.associationId,{binding:entry.binding,security,authenticator,sessionMaterial,
        requestedFlags:entry.requestedFlags,negotiatedFlags:entry.negotiatedFlags,
        valid:entry.valid,expiresAt:this.now()+TTL,retireAfterResponse:false});
      return security;
    }catch{security?.dispose();authenticator?.dispose();sessionMaterial?.dispose();return null;}
    finally{entry.material.dispose();}
  }
  async validate(ctx:RpcCallContext):Promise<boolean>{
    this.purge();const entry=this.#active.get(ctx.associationId);
    if(!entry)return false;
    try{
      if(await entry.valid()&&this.#active.get(ctx.associationId)===entry&&
        !entry.security.disposed&&!entry.authenticator.closed&&entry.expiresAt>this.now())return true;
    }catch{/* fail closed */}
    this.close(ctx.associationId);return false;
  }
  async validateAfterHandler(ctx:RpcCallContext,opnum:number):Promise<boolean>{
    const entry=this.#active.get(ctx.associationId);
    if(entry?.retireAfterResponse&&opnum===NETLOGON_OPNUM.PASSWORD_SET2&&
      !entry.security.disposed&&!entry.authenticator.closed&&entry.expiresAt>this.now())return true;
    return this.validate(ctx);
  }
  afterResponse(ctx:RpcCallContext,opnum:number):void{
    const entry=this.#active.get(ctx.associationId);
    if(entry?.retireAfterResponse&&opnum===NETLOGON_OPNUM.PASSWORD_SET2)this.close(ctx.associationId);
  }
  async getCapabilities(ctx:RpcCallContext,computerName:string,queryLevel:number,
    authenticator:NetlogonAuthenticator):Promise<Result<{returnAuthenticator:NetlogonAuthenticator;capabilities:number}>>{
    // MS-NRPC validates QueryLevel before looking up and advancing the channel authenticator.
    if(queryLevel!==1&&queryLevel!==2)return {ok:false,status:STATUS_INVALID_LEVEL};
    if(!await this.validate(ctx))return {ok:false,status:STATUS_ACCESS_DENIED};
    const entry=this.#active.get(ctx.associationId);
    if(!entry||computerName.toLowerCase()!==entry.binding.netbiosComputerName.toLowerCase()){
      this.close(ctx.associationId);return {ok:false,status:STATUS_ACCESS_DENIED};
    }
    try{
      const returned=await entry.authenticator.acceptRequest(ctx.associationId,authenticator);
      if(!await this.validate(ctx))return {ok:false,status:STATUS_ACCESS_DENIED};
      return {ok:true,result:{returnAuthenticator:returned,
        capabilities:queryLevel===1?entry.negotiatedFlags:entry.requestedFlags}};
    }catch{
      this.close(ctx.associationId);return {ok:false,status:STATUS_ACCESS_DENIED};
    }
  }
  async setMachinePassword(ctx:RpcCallContext,request:PasswordSet2Request,validatePrimary:()=>boolean,
    apply:(password:Uint8Array,binding:NetlogonGrantBinding)=>Promise<number>):Promise<Result<{returnAuthenticator:NetlogonAuthenticator;status:number}>>{
    const denied=(status:number=NTSTATUS.STATUS_ACCESS_DENIED):Result<{returnAuthenticator:NetlogonAuthenticator;status:number}> =>
      ({ok:false,status});
    if(!await this.validate(ctx))return denied();
    const entry=this.#active.get(ctx.associationId);
    if(!entry)return denied();
    if((entry.negotiatedFlags&NETLOGON_NEG_SUPPORTS_PASSWORD_SET2)===0)
      return {ok:true,result:{returnAuthenticator:{credential:new Uint8Array(8),timestamp:0},status:NTSTATUS.STATUS_NOT_IMPLEMENTED}};
    if(request.computerName.toLowerCase()!==entry.binding.netbiosComputerName.toLowerCase()){
      this.close(ctx.associationId);return denied();
    }
    let returned:NetlogonAuthenticator;
    try{returned=await entry.authenticator.acceptRequest(ctx.associationId,request.authenticator);}
    catch{this.close(ctx.associationId);return denied();}
    if(!await this.validate(ctx))return denied();
    if(!validatePrimary())return {ok:true,result:{returnAuthenticator:returned,status:NTSTATUS.STATUS_INVALID_COMPUTER_NAME}};
    if(request.accountName.toLowerCase()!==(entry.binding.netbiosComputerName+'$').toLowerCase())
      return {ok:true,result:{returnAuthenticator:returned,status:NTSTATUS.STATUS_ACCESS_DENIED}};
    if(request.secureChannelType!==WORKSTATION_SECURE_CHANNEL)
      return {ok:true,result:{returnAuthenticator:returned,status:NTSTATUS.STATUS_INVALID_PARAMETER}};
    let clear:Uint8Array|undefined,password:Uint8Array|undefined;
    try{
      clear=await entry.sessionMaterial.withMaterial(key=>decryptNetlogonPassword(key,request.clearNewPassword));
      if(clear.length!==516)return {ok:true,result:{returnAuthenticator:returned,status:NTSTATUS.STATUS_INVALID_PARAMETER}};
      const length=new DataView(clear.buffer,clear.byteOffset,clear.byteLength).getUint32(512,true);
      if(length===0||length>512||length%2!==0)
        return {ok:true,result:{returnAuthenticator:returned,status:NTSTATUS.STATUS_INVALID_PARAMETER}};
      password=clear.slice(512-length,512);
      let status:number;
      try{status=await apply(password,entry.binding);}
      catch{status=NTSTATUS.STATUS_ACCESS_DENIED;}
      if(!Number.isInteger(status)||status<0||status>0xffffffff)status=NTSTATUS.STATUS_ACCESS_DENIED;
      if(this.#active.get(ctx.associationId)!==entry||entry.expiresAt<=this.now()||
        entry.security.disposed||entry.authenticator.closed)return denied();
      // PasswordSet2 retires the old credential generation. The transport may
      // emit one final protected response, then closes this association.
      if(status===NTSTATUS.STATUS_SUCCESS)entry.retireAfterResponse=true;
      return {ok:true,result:{returnAuthenticator:returned,status}};
    }catch{
      this.close(ctx.associationId);return denied();
    }finally{clear?.fill(0);password?.fill(0);}
  }
  close(associationId:string):void{
    const entry=this.#active.get(associationId);this.#active.delete(associationId);
    entry?.security.dispose();entry?.authenticator.dispose();entry?.sessionMaterial.dispose();
  }
  dispose():void{
    for(const entry of this.#pending.values())entry.material.dispose();
    for(const entry of this.#active.values()){entry.security.dispose();entry.authenticator.dispose();entry.sessionMaterial.dispose();}
    this.#pending.clear();this.#active.clear();
  }
}
