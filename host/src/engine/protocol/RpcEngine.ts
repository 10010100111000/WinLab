import type { HostUdpDeliveryPath, NetworkEngine } from '../network/NetworkEngine';
import { decodeRpc, encodeRpc, NDR32, NULL_SYNTAX, RPC_MAX_FRAGMENT, sameSyntax,
  type RpcPdu, type RpcSyntax } from './RpcWire';

// Host-only connection-oriented association layer. No generic Runtime
// socket/RPC capability. A trusted service installs explicit interfaces
// and an availability predicate; an IP/port alone cannot create a service.
export type RpcCallContext = Readonly<{ labId: string; path: HostUdpDeliveryPath; correlationId: string; associationId: string }>;
export type RpcOperation = (stub: Uint8Array, context: RpcCallContext) => Uint8Array | Promise<Uint8Array>;
export interface RpcInterface { syntax: RpcSyntax; operations: ReadonlyMap<number, RpcOperation> }
export interface RpcEndpoint {
  labId: string; machineId: string; address: string; port: number;
  interfaces: readonly RpcInterface[];
  available: (context: RpcCallContext) => boolean | Promise<boolean>;
  onClose?: (associationId: string) => void;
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
    const registered={...endpoint,interfaces};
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
  constructor(private readonly endpoint:RpcEndpoint) {}
  async receive(payload:Uint8Array,ctx:RpcCallContext):Promise<Uint8Array> {
    const p=decodeRpc(payload);
    if(p.callId<=this.lastCallId)throw new Error('Reused or out-of-order RPC call ID.');
    this.lastCallId=p.callId;
    if(!this.bound){
      if(p.type!=='bind'||p.associationGroup!==0)throw new Error('First RPC PDU must bind a new association.');
      this.bound=true;
      this.limit=Math.min(p.maxXmit,p.maxRecv,RPC_MAX_FRAGMENT);
      const results=p.contexts.map(c=>{
        const iface=this.endpoint.interfaces.find(i=>sameSyntax(i.syntax,c.abstract));
        const transfer=c.transfers.find(s=>sameSyntax(s,NDR32));
        if(!iface||!transfer)return {result:2 as const,reason:!iface?1:2,transfer:NULL_SYNTAX};
        this.contexts.set(c.id,iface);return {result:0 as const,reason:0,transfer:NDR32};
      });
      const associationGroup=(crypto.getRandomValues(new Uint32Array(1))[0]||1);
      return encodeRpc({type:'bind_ack',callId:p.callId,maxXmit:this.limit,maxRecv:this.limit,associationGroup,secondaryAddress:String(this.endpoint.port),results});
    }
    if(p.type!=='request'||payload.length>this.limit)throw new Error('Unsupported RPC association operation.');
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
  private readonly associationId=crypto.randomUUID();
  constructor(private readonly network:Network,private readonly registry:RpcEndpointRegistry,private readonly route:Route){}
  close(){
    if(this.closed)return;
    this.closed=true;
    const endpoint=this.endpoint;
    this.server=undefined;this.endpoint=undefined;this.path=undefined;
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
      if(this.closed){endpoint.onClose?.(this.associationId);return bad('RPC_ASSOCIATION_CLOSED','RPC association is closed.');}
      if(this.registry.resolve(r.labId,path)!==endpoint||!await endpoint.available(ctx))return bad('RPC_ENDPOINT_UNAVAILABLE','RPC endpoint became unavailable after dispatch.');
      const rev=await this.network.deliverTcpPdu(r.labId,{sourceMachineId:path.destinationMachineId,sourcePort:path.destinationPort,
        destinationAddress:path.sourceAddress,destinationPort:path.sourcePort,payload:response,correlationId});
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
  constructor(private readonly link:AssociationLink,private readonly contextId:number,private readonly limit:number){}
  close(){this.closed=true;this.link.close();}
  async call(opnum:number,stub:Uint8Array,correlationId:string=crypto.randomUUID()):Promise<Result<Uint8Array>>{
    if(this.closed)return fail('RPC_ASSOCIATION_CLOSED','RPC association is closed.');
    if(this.busy)return fail('RPC_CALL_IN_PROGRESS','Concurrent RPC calls are not supported.');
    if(!Number.isInteger(opnum)||opnum<0||opnum>65535||!(stub instanceof Uint8Array)||stub.length+24>this.limit)return fail('RPC_INVALID_REQUEST','Invalid or oversized RPC call.');
    if(this.callId>=0xffffffff){this.close();return fail('RPC_ASSOCIATION_CLOSED','RPC call ID space exhausted.');}
    this.busy=true;const callId=++this.callId;
    try{
      const result=await this.link.exchange(encodeRpc({type:'request',callId,contextId:this.contextId,opnum,stub}),correlationId);
      if(!result.ok){this.close();return result;}
      const p=decodeRpc(result.result);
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
