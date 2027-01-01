import type { HostUdpDeliveryPath, NetworkEngine } from '../network/NetworkEngine';
import { decodeRpc, encodeRpc, NDR32, NULL_SYNTAX, RPC_MAX_FRAGMENT, sameSyntax,
  type RpcPdu, type RpcSyntax } from './RpcWire';
import { NetlogonSspContext } from './NetlogonSsp';
import type { RpcSecurityContext } from './RpcSecurityContext';
import type { NetlogonSessionMaterial } from './NetlogonNegotiation';
import { decodeSecureBind, encodeSecureBind, encodeNlAuthRequest, hasRpcAuthTrailer,
  verifyNlAuthResponse, type NetlogonBindNames } from './NetlogonBindWire';
import { decodeProtectedRpc, encodeProtectedRpc, RPC_AUTH_LEVEL, RPC_C_AUTHN_NETLOGON } from './RpcProtectedWire';
import { RPC_SECURITY_AUTHN_GSS_KERBEROS } from './RpcSecurityContext';
import { createKerberosGssRpcClientContext } from './KerberosGssRpcContext';
import { decodeRpcAuthBind, encodeRpcAuthBind, getRpcAuthService } from './RpcAuthBindWire';

// Host-only connection-oriented association layer. No generic Runtime
// socket/RPC capability. A trusted service installs explicit interfaces
// and an availability predicate; an IP/port alone cannot create a service.
export interface RpcAuthenticatedIdentity {
  readonly clientName: string;
  readonly clientSid: string;
  readonly realm: string;
  readonly groupSids: readonly string[];
  readonly extraSids: readonly string[];
  /** PAC group SIDs with their SE_GROUP_* attributes, when the
   *  authentication package carries them. Access checks that need
   *  deny-only semantics read the attributes from here instead of
   *  treating every group SID as enabled. */
  readonly authorizationGroups?: readonly { sid: string; attributes: number }[];
}
export type RpcCallContext = Readonly<{
  labId: string;
  path: HostUdpDeliveryPath;
  correlationId: string;
  associationId: string;
  authenticatedIdentity?: RpcAuthenticatedIdentity;
}>;
export type RpcOperation = (stub: Uint8Array, context: RpcCallContext) => Uint8Array | Promise<Uint8Array>;
export interface RpcInterface { syntax: RpcSyntax; operations: ReadonlyMap<number, RpcOperation> }
// Protected associations pin a fixed allow-list of protected operations. An endpoint may separately
// expose a small unprotected bootstrap allow-list for session-key negotiation.
// No unprotected header can select an operation outside either fixed list.
export interface RpcSecurityAcceptResult {
  context: RpcSecurityContext;
  responseToken: Uint8Array;
  identity?: RpcAuthenticatedIdentity;
  expiresAt?: number;
}
export interface RpcEndpointSecurity {
  supportsHeaderSigning:boolean;
  authenticationServices:readonly number[];
  protectedOpnums:readonly number[];
  unprotectedOpnums:readonly number[];
  accept:(ctx:RpcCallContext,authContextId:number,token:Uint8Array,authenticationService:number)=>Promise<RpcSecurityAcceptResult|null>;
  validate:(ctx:RpcCallContext)=>boolean|Promise<boolean>;
  validateAfterHandler?:(ctx:RpcCallContext,opnum:number)=>boolean|Promise<boolean>;
  afterResponse?:(ctx:RpcCallContext,opnum:number)=>void;
  close:(associationId:string)=>void;
}
export interface RpcEndpoint {
  labId: string; machineId: string; address: string; port: number;
  interfaces: readonly RpcInterface[];
  available: (context: RpcCallContext) => boolean | Promise<boolean>;
  onClose?: (associationId: string) => void;
  security?: RpcEndpointSecurity;
}
const key = (labId:string,machineId:string,address:string,port:number) => JSON.stringify([labId,machineId,address,port]);
export class RpcEndpointRegistry {
  private readonly endpoints = new Map<string,RpcEndpoint>();
  register(endpoint:RpcEndpoint):()=>void {
    if (!endpoint.labId || !endpoint.machineId || !endpoint.address || !Number.isInteger(endpoint.port) ||
      endpoint.port<1 || endpoint.port>65535 || !endpoint.interfaces.length || endpoint.interfaces.length>8 ||
      this.endpoints.size>=256) throw new Error('Invalid or excessive RPC endpoint registration.');
    const id=key(endpoint.labId,endpoint.machineId,endpoint.address,endpoint.port);
    if(this.endpoints.has(id))throw new Error('Duplicate RPC endpoint.');
    const interfaces=endpoint.interfaces.map(i=>({syntax:{...i.syntax},operations:new Map(i.operations)}));
    if(interfaces.some((i,n)=>interfaces.slice(0,n).some(j=>sameSyntax(i.syntax,j.syntax))))throw new Error('Duplicate RPC interface.');
    if(endpoint.security){
      if(endpoint.security.supportsHeaderSigning!==true)throw new Error('Protected RPC endpoints must support header signing.');
      const allowed=[...endpoint.security.protectedOpnums,...endpoint.security.unprotectedOpnums];
      if(!endpoint.security.protectedOpnums.length||!endpoint.security.authenticationServices.length
        ||new Set(endpoint.security.authenticationServices).size!==endpoint.security.authenticationServices.length
        ||endpoint.security.authenticationServices.some(service=>!Number.isInteger(service)||service<0||service>255)
        ||interfaces.length!==1||new Set(allowed).size!==allowed.length
        ||allowed.some(op=>!Number.isInteger(op)||op<0||op>65535||!interfaces[0].operations.has(op)))
        throw new Error('Protected endpoint requires pinned protected and bootstrap operations.');
    }
    const registered={...endpoint,interfaces,security:endpoint.security?{...endpoint.security}:undefined};
    this.endpoints.set(id,registered);
    return ()=>{if(this.endpoints.get(id)===registered)this.endpoints.delete(id);};
  }
  resolve(labId:string,path:HostUdpDeliveryPath):RpcEndpoint|undefined {
    return this.endpoints.get(key(labId,path.destinationMachineId,path.destinationAddress,path.destinationPort));
  }
}
type Failure = {ok:false;error:{code:string;message:string;status?:number}};
type Result<T> = {ok:true;result:T}|Failure;
const fail=(code:string,message:string,status?:number):Failure=>({ok:false,error:{code,message,...(status===undefined?{}:{status})}});
export const RPC_FAULT = { OP_RANGE:0x1c010002, UNKNOWN_INTERFACE:0x1c010003, PROTOCOL:0x1c01000b, UNSPECIFIED:0x1c000001 } as const;
type Network=Pick<NetworkEngine,'deliverTcpPdu'>;
interface Route {labId:string;callerMachineId:string;sourcePort:number;address:string;port:number}
function samePath(a:HostUdpDeliveryPath,b:HostUdpDeliveryPath):boolean {
  return a.sourceMachineId===b.sourceMachineId&&a.sourceInterfaceId===b.sourceInterfaceId&&a.sourceAddress===b.sourceAddress&&
    a.sourcePort===b.sourcePort&&a.destinationMachineId===b.destinationMachineId&&a.destinationInterfaceId===b.destinationInterfaceId&&
    a.destinationAddress===b.destinationAddress&&a.destinationPort===b.destinationPort&&a.segmentId===b.segmentId;
}
function reversed(a:HostUdpDeliveryPath,b:HostUdpDeliveryPath):boolean {
  return a.sourceMachineId===b.destinationMachineId&&a.sourceInterfaceId===b.destinationInterfaceId&&a.sourceAddress===b.destinationAddress&&
    a.sourcePort===b.destinationPort&&a.destinationMachineId===b.sourceMachineId&&a.destinationInterfaceId===b.sourceInterfaceId&&
    a.destinationAddress===b.sourceAddress&&a.destinationPort===b.sourcePort&&a.segmentId===b.segmentId;
}
class ServerAssociation {
  private readonly contexts=new Map<number,RpcInterface>();
  private lastCallId=-1;
  private limit=RPC_MAX_FRAGMENT;
  private bound=false;
  private closed=false;
  private security?:RpcSecurityContext;
  private authenticatedIdentity?:RpcAuthenticatedIdentity;
  private securityExpiresAt?:number;
  private protectedContextId?:number;
  private headerSigning=false;
  constructor(private readonly endpoint:RpcEndpoint) {}
  close(){this.closed=true;this.security?.dispose();this.security=undefined;this.authenticatedIdentity=undefined;this.securityExpiresAt=undefined;}
  private async receiveProtected(payload:Uint8Array,ctx:RpcCallContext):Promise<Uint8Array>{
    const profile=this.endpoint.security;
    if(!profile||!profile.supportsHeaderSigning||!this.headerSigning||!this.security||this.protectedContextId===undefined||this.closed||payload.length>this.limit||
      this.lastCallId>=0xffffffff||!await profile.validate(ctx))throw new Error('Protected RPC context unavailable.');
    if(this.securityExpiresAt!==undefined&&this.securityExpiresAt<=Date.now()){
      this.close();profile.close(ctx.associationId);throw new Error('Kerberos RPC ticket has expired.');
    }
    const callId=this.lastCallId+1,contextId=this.protectedContextId;
    const request=await decodeProtectedRpc(payload,this.security,ctx.associationId,{type:'request',callId,contextId});
    if(request.type!=='request'||!profile.protectedOpnums.includes(request.opnum)||this.closed||!await profile.validate(ctx))
      throw new Error('Protected RPC operation is not allowed or the channel was invalidated.');
    const handler=this.contexts.get(contextId)?.operations.get(request.opnum);
    if(!handler)throw new Error('Protected operation unavailable.');
    this.lastCallId=callId;
    // Never send an unsigned Fault on a protected association.
    const operationContext:RpcCallContext=this.authenticatedIdentity
      ? {...ctx,authenticatedIdentity:this.authenticatedIdentity}:ctx;
    const stub=await handler(request.stub,operationContext);
    const responseValid=profile.validateAfterHandler
      ? await profile.validateAfterHandler(ctx,request.opnum) : await profile.validate(ctx);
    if(!(stub instanceof Uint8Array)||this.closed||!responseValid
      ||(this.securityExpiresAt!==undefined&&this.securityExpiresAt<=Date.now())){
      this.close();profile.close(ctx.associationId);throw new Error('Protected RPC result invalidated or ticket expired.');
    }
    const reply=await encodeProtectedRpc({type:'response',callId,contextId,stub},this.security,ctx.associationId);
    if(reply.length>this.limit)throw new Error('Protected response exceeds negotiated limit.');
    profile.afterResponse?.(ctx,request.opnum);
    return reply;
  }
  async receive(payload:Uint8Array,ctx:RpcCallContext):Promise<Uint8Array> {
    if(this.closed)throw new Error('RPC association closed.');
    const profile=this.endpoint.security;
    if(this.bound&&this.security)return this.receiveProtected(payload,ctx);
    const authService = profile && hasRpcAuthTrailer(payload) ? getRpcAuthService(payload) : undefined;
    const secure = authService === RPC_C_AUTHN_NETLOGON ? decodeSecureBind(payload) : undefined;
    const genericAuth = authService !== undefined && authService !== RPC_C_AUTHN_NETLOGON
      ? decodeRpcAuthBind(payload, 4) : undefined;
    const bindPdu = secure?.pdu ?? genericAuth?.pdu;
    const p=bindPdu ?? decodeRpc(payload);
    if(p.callId<=this.lastCallId)throw new Error('Reused or out-of-order RPC call ID.');
    this.lastCallId=p.callId;
    if(!this.bound){
      if(p.type!=='bind'||p.associationGroup!==0)throw new Error('First RPC PDU must bind a new association.');
      if(profile&&(p.contexts.length!==1||p.callId!==1))throw new Error('Invalid Netlogon presentation context.');
      if(profile&&!secure&&!genericAuth&&profile.unprotectedOpnums.length===0)throw new Error('This endpoint requires an authenticated Bind.');
      this.bound=true;
      this.limit=Math.min(p.maxXmit,p.maxRecv,RPC_MAX_FRAGMENT);
      const results=p.contexts.map(c=>{
        const iface=this.endpoint.interfaces.find(i=>sameSyntax(i.syntax,c.abstract));
        const transfer=c.transfers.find(s=>sameSyntax(s,NDR32));
        if(!iface||!transfer)return {result:2 as const,reason:!iface?1:2,transfer:NULL_SYNTAX};
        this.contexts.set(c.id,iface);return {result:0 as const,reason:0,transfer:NDR32};
      });
      const associationGroup=(crypto.getRandomValues(new Uint32Array(1))[0]||1);
      const headerSigningNegotiated=!!profile?.supportsHeaderSigning&&p.supportsHeaderSigning===true;
      if(profile&&(secure||genericAuth)&&!headerSigningNegotiated)throw new Error('RPC header signing was not negotiated.');
      const ack={type:'bind_ack' as const,callId:p.callId,maxXmit:this.limit,maxRecv:this.limit,associationGroup,
        secondaryAddress:String(this.endpoint.port),results,...(headerSigningNegotiated?{supportsHeaderSigning:true}:{})};
      if(profile&&(secure||genericAuth)){
        if(results.length!==1||results[0].result!==0)throw new Error('Protected presentation context rejected.');
        const authenticationService=secure?RPC_C_AUTHN_NETLOGON:genericAuth!.authenticationService;
        const authenticationLevel=secure?RPC_AUTH_LEVEL.privacy:genericAuth!.authenticationLevel;
        const authContextId=secure?secure.authContextId:genericAuth!.authContextId;
        const token=secure?secure.token:genericAuth!.token;
        if(!profile.authenticationServices.includes(authenticationService)||authenticationLevel!==RPC_AUTH_LEVEL.privacy){
          profile.close(ctx.associationId);throw new Error('RPC authentication service or level is not allowed.');
        }
        const accepted=await profile.accept(ctx,authContextId,token,authenticationService);
        const security=accepted?.context;
        if(!accepted||!security||this.closed||security.role!=='server'||security.protection!=='privacy'
          ||security.contextId!==authContextId||security.authenticationService!==authenticationService
          ||(accepted.expiresAt!==undefined&&(!Number.isFinite(accepted.expiresAt)||accepted.expiresAt<=Date.now()))){
          security?.dispose();profile.close(ctx.associationId);throw new Error('RPC security bind rejected.');
        }
        if(accepted.identity&&(!accepted.identity.clientName||!accepted.identity.clientSid
          ||!/^S-1-(?:[0-9]+-)*[0-9]+$/i.test(accepted.identity.clientSid)||!accepted.identity.realm)){
          security.dispose();profile.close(ctx.associationId);throw new Error('RPC authenticated identity is invalid.');
        }
        this.security=security;
        this.authenticatedIdentity=accepted.identity?Object.freeze({
          ...accepted.identity,
          groupSids:Object.freeze([...accepted.identity.groupSids]),
          extraSids:Object.freeze([...accepted.identity.extraSids]),
          ...(accepted.identity.authorizationGroups?{authorizationGroups:Object.freeze(
            accepted.identity.authorizationGroups.map(group=>Object.freeze({...group})))}:{})
        }):undefined;
        this.securityExpiresAt=accepted.expiresAt;
        this.protectedContextId=p.contexts[0].id;this.headerSigning=true;
        if(authenticationService===RPC_C_AUTHN_NETLOGON){
          return encodeSecureBind(ack,authContextId,accepted.responseToken);
        }
        return encodeRpcAuthBind(ack,authenticationService,authenticationLevel,authContextId,accepted.responseToken,4);
      }
      return encodeRpc(ack);
    }
    if(p.type!=='request'||payload.length>this.limit)throw new Error('Unsupported RPC association operation.');
    if(profile&&!profile.unprotectedOpnums.includes(p.opnum)){
      return encodeRpc({type:'fault',callId:p.callId,contextId:p.contextId,status:RPC_FAULT.OP_RANGE});
    }
    const fault=(status:number)=>encodeRpc({type:'fault',callId:p.callId,contextId:p.contextId,status});
    const iface=this.contexts.get(p.contextId);
    if(!iface)return fault(RPC_FAULT.UNKNOWN_INTERFACE);
    const op=iface.operations.get(p.opnum);
    if(!op)return fault(RPC_FAULT.OP_RANGE);
    try {
      const stub=await op(p.stub,ctx);
      if(!(stub instanceof Uint8Array)||stub.length+24>this.limit)return fault(RPC_FAULT.UNSPECIFIED);
      return encodeRpc({type:'response',callId:p.callId,contextId:p.contextId,stub});
    }catch{return fault(RPC_FAULT.UNSPECIFIED);}
  }
}

// Private in-process simulated transport link. Request and response both
// traverse the Network Engine, and endpoint lookup occurs AFTER delivery.
// The handler receives a copy of the encoded PDU, not a client object.
// Delivery failure after dispatch is ambiguous; never automatically retry.
class AssociationLink {
  private path?:HostUdpDeliveryPath;
  private endpoint?:RpcEndpoint;
  private server?:ServerAssociation;
  private closed=false;
  readonly associationId=crypto.randomUUID();
  constructor(private readonly network:Network,private readonly registry:RpcEndpointRegistry,private readonly route:Route){}
  close(){
    if(this.closed)return;
    this.closed=true;
    const endpoint=this.endpoint;
    this.server?.close();this.server=undefined;this.endpoint=undefined;this.path=undefined;
    try{endpoint?.security?.close(this.associationId);}catch{/* fail closed */}
    try{endpoint?.onClose?.(this.associationId);}catch{/* cleanup must not reopen a link */}
  }
  async exchange(payload:Uint8Array,correlationId:string):Promise<Result<Uint8Array>>{
    if(this.closed)return fail('RPC_ASSOCIATION_CLOSED','RPC association is closed.');
    const bad=(code:string,message:string)=>{this.close();return fail(code,message);};
    const r=this.route;
    try{
      const f=await this.network.deliverTcpPdu(r.labId,{sourceMachineId:r.callerMachineId,sourcePort:r.sourcePort,
        destinationAddress:r.address,destinationPort:r.port,payload,correlationId});
      if(!f.ok)return bad('RPC_TRANSPORT_FAILURE',f.error.message);
      const path=f.result;
      if(path.sourceMachineId!==r.callerMachineId||path.sourcePort!==r.sourcePort||path.destinationAddress!==r.address||
        path.destinationPort!==r.port||path.payloadLength!==payload.length||(this.path&&!samePath(this.path,path)))return bad('RPC_ENDPOINT_CHANGED','RPC transport endpoint changed.');
      const endpoint=this.registry.resolve(r.labId,path);
      const ctx={labId:r.labId,path,correlationId,associationId:this.associationId};
      if(!endpoint||(this.endpoint&&endpoint!==this.endpoint)||!await endpoint.available(ctx))return bad('RPC_ENDPOINT_UNAVAILABLE','No active registered RPC endpoint.');
      if(this.closed)return bad('RPC_ASSOCIATION_CLOSED','RPC association is closed.');
      if(!this.server){this.path={...path};this.endpoint=endpoint;this.server=new ServerAssociation(endpoint);}
      const response=await this.server.receive(payload.slice(),ctx);
      if(this.closed){endpoint.security?.close(this.associationId);endpoint.onClose?.(this.associationId);return bad('RPC_ASSOCIATION_CLOSED','RPC association is closed.');}
      if(this.registry.resolve(r.labId,path)!==endpoint||!await endpoint.available(ctx))return bad('RPC_ENDPOINT_UNAVAILABLE','RPC endpoint became unavailable after dispatch.');
      const rev=await this.network.deliverTcpPdu(r.labId,{sourceMachineId:path.destinationMachineId,sourcePort:path.destinationPort,
        destinationAddress:path.sourceAddress,destinationPort:path.sourcePort,payload:response,correlationId}, true);
      if(!rev.ok)return bad('RPC_TRANSPORT_FAILURE',rev.error.message);
      if(this.closed)return bad('RPC_ASSOCIATION_CLOSED','RPC association is closed.');
      if(!reversed(path,rev.result)||rev.result.payloadLength!==response.length)return bad('RPC_ENDPOINT_CHANGED','RPC response endpoint mismatch.');
      return {ok:true,result:response.slice()};
    }catch{return bad('RPC_PROTOCOL_ERROR','RPC exchange could not be completed.');}
  }
}
export class RpcClientAssociation {
  private callId=1;
  private busy=false;
  private closed=false;
  readonly associationId:string;
  private readonly protectedOpnums?:ReadonlySet<number>;
  constructor(private readonly link:AssociationLink,private readonly contextId:number,private readonly limit:number,
    private readonly security?:RpcSecurityContext,protectedOpnums?:readonly number[]){
    this.associationId=link.associationId;
    this.protectedOpnums=protectedOpnums?new Set(protectedOpnums):undefined;
  }
  close(){this.closed=true;this.security?.dispose();this.link.close();}
  async call(opnum:number,stub:Uint8Array,correlationId:string=crypto.randomUUID()):Promise<Result<Uint8Array>>{
    if(this.closed)return fail('RPC_ASSOCIATION_CLOSED','RPC association is closed.');
    if(this.busy)return fail('RPC_CALL_IN_PROGRESS','Concurrent RPC calls are not supported.');
    if(!Number.isInteger(opnum)||opnum<0||opnum>65535||!(stub instanceof Uint8Array)||stub.length+24>this.limit)return fail('RPC_INVALID_REQUEST','Invalid or oversized RPC call.');
    if(this.callId>=0xffffffff){this.close();return fail('RPC_ASSOCIATION_CLOSED','RPC call ID space exhausted.');}
    if(this.security&&!this.protectedOpnums?.has(opnum))return fail('RPC_INVALID_REQUEST','Operation is not allowed by the protected association profile.');
    this.busy=true;const callId=++this.callId;
    try{
      const request={type:'request' as const,callId,contextId:this.contextId,opnum,stub};
      const wire=this.security?await encodeProtectedRpc(request,this.security,this.link.associationId):encodeRpc(request);
      if(wire.length>this.limit){this.close();return fail('RPC_INVALID_REQUEST','Protected request exceeds negotiated fragment limit.');}
      const result=await this.link.exchange(wire,correlationId);
      if(!result.ok){this.close();return result;}
      const p=this.security?await decodeProtectedRpc(result.result,this.security,this.link.associationId,{type:'response',callId,contextId:this.contextId}):decodeRpc(result.result);
      if(this.closed||p.callId!==callId||(p.type!=='response'&&p.type!=='fault')||p.contextId!==this.contextId||result.result.length>this.limit){
        this.close();return fail('RPC_RESPONSE_MISMATCH','RPC response does not match the call.');
      }
      return p.type==='fault'?fail('RPC_FAULT','Server returned an RPC fault.',p.status):{ok:true,result:p.stub};
    }catch{this.close();return fail('RPC_PROTOCOL_ERROR','Invalid RPC response.');}
    finally{this.busy=false;}
  }
}
export class RpcEngine {
  constructor(private readonly network:Network,private readonly registry:RpcEndpointRegistry){}
  // Only trusted Host callers supply previously verified material. Consume it
  // immediately, even if Bind fails. Bind Ack alone does not prove key
  // possession; first successfully verified protected response does.
  async connectProtected(labId:string,callerMachineId:string,address:string,port:number,syntax:RpcSyntax,
    names:NetlogonBindNames,material:NetlogonSessionMaterial,opnums:number|readonly number[],
    correlationId:string=crypto.randomUUID()):Promise<Result<RpcClientAssociation>>{
    const sourcePort=49152+crypto.getRandomValues(new Uint16Array(1))[0]%16384;
    const link=new AssociationLink(this.network,this.registry,{labId,callerMachineId,address,port,sourcePort});
    const authContextId=crypto.getRandomValues(new Uint32Array(1))[0]||1;
    let security:NetlogonSspContext|undefined;
    try{
      const created=NetlogonSspContext.fromNegotiatedMaterial(material,link.associationId,authContextId,'client','privacy');
      material.dispose();
      security=await created;
      const protectedOpnums=typeof opnums==='number'?[opnums]:[...opnums];
      if(!protectedOpnums.length||new Set(protectedOpnums).size!==protectedOpnums.length||
        protectedOpnums.some(opnum=>!Number.isInteger(opnum)||opnum<0||opnum>65535))throw new Error('Invalid protected opnum set.');
      const bind={type:'bind' as const,callId:1,maxXmit:RPC_MAX_FRAGMENT,maxRecv:RPC_MAX_FRAGMENT,
        associationGroup:0,supportsHeaderSigning:true,contexts:[{id:0,abstract:syntax,transfers:[NDR32]}]};
      const result=await link.exchange(encodeSecureBind(bind,authContextId,encodeNlAuthRequest(names)),correlationId);
      if(!result.ok){security.dispose();link.close();return result;}
      const decoded=decodeSecureBind(result.result),p=decoded.pdu;
      if(decoded.authContextId!==authContextId||p.type!=='bind_ack'||p.callId!==1||!p.associationGroup||
        p.secondaryAddress!==String(port)||p.supportsHeaderSigning!==true||p.results.length!==1||p.results[0].result!==0||p.results[0].reason!==0||
        !sameSyntax(p.results[0].transfer,NDR32))throw new Error('Protected presentation context rejected.');
      verifyNlAuthResponse(decoded.token);
      return {ok:true,result:new RpcClientAssociation(link,0,Math.min(p.maxXmit,p.maxRecv,RPC_MAX_FRAGMENT),security,protectedOpnums)};
    }catch{security?.dispose();link.close();return fail('RPC_SECURITY_BIND_FAILED','Could not establish Netlogon RPC Privacy context.');}
    finally{material.dispose();}
  }
  /**
   * Establish a Kerberos GSS Privacy association. ticketSessionKey is consumed
   * and zeroed after AP-REP verification; the resulting context retains only
   * the negotiated acceptor subkey.
   */
  async connectKerberosProtected(
    labId:string,
    callerMachineId:string,
    address:string,
    port:number,
    syntax:RpcSyntax,
    apReqToken:Uint8Array,
    ticketSessionKey:Uint8Array,
    authenticator:{ctime:Date;cusec:number;sequenceNumber:number},
    opnums:number|readonly number[],
    correlationId:string=crypto.randomUUID()
  ):Promise<Result<RpcClientAssociation>>{
    const sourcePort=49152+crypto.getRandomValues(new Uint16Array(1))[0]%16384;
    const link=new AssociationLink(this.network,this.registry,{labId,callerMachineId,address,port,sourcePort});
    const authContextId=crypto.getRandomValues(new Uint32Array(1))[0]||1;
    let security:RpcSecurityContext|undefined;
    let established=false;
    try{
      const protectedOpnums=typeof opnums==='number'?[opnums]:[...opnums];
      if(!protectedOpnums.length||new Set(protectedOpnums).size!==protectedOpnums.length
        ||protectedOpnums.some(opnum=>!Number.isInteger(opnum)||opnum<0||opnum>65535))
        throw new Error('Invalid protected opnum set.');
      const bind={type:'bind' as const,callId:1,maxXmit:RPC_MAX_FRAGMENT,maxRecv:RPC_MAX_FRAGMENT,
        associationGroup:0,supportsHeaderSigning:true,contexts:[{id:0,abstract:syntax,transfers:[NDR32]}]};
      const result=await link.exchange(encodeRpcAuthBind(bind,RPC_SECURITY_AUTHN_GSS_KERBEROS,
        RPC_AUTH_LEVEL.privacy,authContextId,apReqToken,4),correlationId);
      if(!result.ok){link.close();ticketSessionKey.fill(0);return result;}
      const decoded=decodeRpcAuthBind(result.result,4),p=decoded.pdu;
      if(decoded.authenticationService!==RPC_SECURITY_AUTHN_GSS_KERBEROS
        ||decoded.authenticationLevel!==RPC_AUTH_LEVEL.privacy||decoded.authContextId!==authContextId
        ||p.type!=='bind_ack'||p.callId!==1||!p.associationGroup||p.secondaryAddress!==String(port)
        ||p.supportsHeaderSigning!==true||p.results.length!==1||p.results[0].result!==0
        ||p.results[0].reason!==0||!sameSyntax(p.results[0].transfer,NDR32))
        throw new Error('Kerberos GSS RPC presentation context rejected.');
      security=await createKerberosGssRpcClientContext(ticketSessionKey,authenticator,
        decoded.token,link.associationId,authContextId);
      if(security.authenticationService!==RPC_SECURITY_AUTHN_GSS_KERBEROS
        ||security.role!=='client'||security.protection!=='privacy')
        throw new Error('Kerberos GSS RPC client context is invalid.');
      established=true;
      return {ok:true,result:new RpcClientAssociation(link,0,
        Math.min(p.maxXmit,p.maxRecv,RPC_MAX_FRAGMENT),security,protectedOpnums)};
    }catch{
      security?.dispose();
      link.close();
      return fail('RPC_SECURITY_BIND_FAILED','Could not establish Kerberos GSS RPC Privacy context.');
    }finally{
      ticketSessionKey.fill(0);
      if(!established)security?.dispose();
    }
  }
  async connect(labId:string,callerMachineId:string,address:string,port:number,syntax:RpcSyntax,
    correlationId:string=crypto.randomUUID()):Promise<Result<RpcClientAssociation>>{
    const sourcePort=49152+crypto.getRandomValues(new Uint16Array(1))[0]%16384;
    const link=new AssociationLink(this.network,this.registry,{labId,callerMachineId,address,port,sourcePort});
    try{
      const result=await link.exchange(encodeRpc({type:'bind',callId:1,maxXmit:RPC_MAX_FRAGMENT,maxRecv:RPC_MAX_FRAGMENT,
        associationGroup:0,contexts:[{id:0,abstract:syntax,transfers:[NDR32]}]}),correlationId);
      if(!result.ok)return result;
      const p=decodeRpc(result.result);
      if(p.type!=='bind_ack'||p.callId!==1||!p.associationGroup||p.secondaryAddress!==String(port)||p.results.length!==1||
        p.results[0].result!==0||p.results[0].reason!==0||!sameSyntax(p.results[0].transfer,NDR32)){
        link.close();return fail('RPC_BIND_REJECTED','RPC presentation context negotiation failed.');
      }
      return {ok:true,result:new RpcClientAssociation(link,0,Math.min(p.maxXmit,p.maxRecv, RPC_MAX_FRAGMENT))};
    }catch{link.close();return fail('RPC_PROTOCOL_ERROR','Invalid RPC bind exchange.');}
  }
}
