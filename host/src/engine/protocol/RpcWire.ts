// Connection-oriented DCE/RPC v5, C706 section 12.6 and MS-RPCE.
// Bounded little-endian NDR32, single-fragment unauthenticated PDUs only.
// Unsupported flags, auth trailers, fragmentation and NDR64 fail closed.
export const RPC_MAX_FRAGMENT = 4280;
export const RPC_MIN_FRAGMENT = 1024;
export const RPC_MAX_CONTEXTS = 8;
export interface RpcSyntax { uuid: string; major: number; minor: number }
export const NDR32: RpcSyntax = { uuid: '8a885d04-1ceb-11c9-9fe8-08002b104860', major: 2, minor: 0 };
export const sameSyntax = (a: RpcSyntax, b: RpcSyntax) =>
  a.uuid.toLowerCase() === b.uuid.toLowerCase() && a.major === b.major && a.minor === b.minor;
function assert(ok: unknown, message: string): asserts ok { if (!ok) throw new Error(message); }
function uint(value: number, max: number): void { assert(Number.isInteger(value) && value >= 0 && value <= max, 'RPC integer out of range.'); }
export class NdrWriter {
  private readonly data: number[] = [];
  get offset(): number { return this.data.length; }
  align(n: 2 | 4 | 8): void { while (this.offset % n) this.u8(0); }
  u8(v: number): void { uint(v, 255); assert(this.offset < RPC_MAX_FRAGMENT, 'RPC buffer limit.'); this.data.push(v); }
  u16(v: number): void { uint(v, 0xffff); this.align(2); this.u8(v & 255); this.u8(v >>> 8); }
  u32(v: number): void { uint(v, 0xffffffff); this.align(4); for (let i = 0; i < 4; i++) this.u8((v >>> (8 * i)) & 255); }
  u64(v: bigint): void {
    assert(typeof v === 'bigint' && v >= 0n && v <= 0xffffffffffffffffn, 'Invalid NDR hyper.');
    this.align(8);
    for (let i = 0; i < 8; i++) this.u8(Number((v >> BigInt(i * 8)) & 0xffn));
  }
  bytes(v: Uint8Array): void { assert(v.length <= RPC_MAX_FRAGMENT - this.offset, 'RPC buffer limit.'); for (const b of v) this.u8(b); }
  syntax(s: RpcSyntax): void {
    assert(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s.uuid), 'Invalid RPC UUID.');
    const [a,b,c,d,e] = s.uuid.split('-');
    this.u32(parseInt(a,16)); this.u16(parseInt(b,16)); this.u16(parseInt(c,16));
    this.bytes(Uint8Array.from((d+e).match(/../g)!.map(x => parseInt(x,16))));
    this.u16(s.major); this.u16(s.minor);
  }
  // Top-level conformant varying UTF-16LE string, offset zero, including NUL.
  // No deferred pointer graphs, unions or full NDR IDL compiler.
  wstring(v: string): void {
    assert(v.length <= 256 && !v.includes('\0'), 'Invalid bounded NDR string.');
    this.u32(v.length+1); this.u32(0); this.u32(v.length+1);
    for (let i=0; i<v.length; i++) this.u16(v.charCodeAt(i));
    this.u16(0);
  }
  finish(): Uint8Array { return Uint8Array.from(this.data); }
}
export class NdrReader {
  private cursor = 0;
  private readonly view: DataView;
  constructor(private readonly data: Uint8Array) {
    assert(data.length <= RPC_MAX_FRAGMENT, 'RPC buffer limit.');
    this.view = new DataView(data.buffer,data.byteOffset,data.byteLength);
  }
  get remaining(): number { return this.data.length - this.cursor; }
  align(n: 2|4|8): void { this.bytes((n - this.cursor % n) % n); }
  bytes(n: number): Uint8Array {
    assert(Number.isInteger(n) && n >= 0 && n <= this.remaining, 'Truncated RPC data.');
    const start = this.cursor; this.cursor += n; return this.data.slice(start,this.cursor);
  }
  u8(): number { assert(this.remaining >= 1,'Truncated RPC byte.'); return this.view.getUint8(this.cursor++); }
  u16(): number { this.align(2); assert(this.remaining>=2,'Truncated RPC uint16.'); const v=this.view.getUint16(this.cursor,true); this.cursor+=2; return v; }
  u32(): number { this.align(4); assert(this.remaining>=4,'Truncated RPC uint32.'); const v=this.view.getUint32(this.cursor,true); this.cursor+=4; return v; }
  u64(): bigint { this.align(8); assert(this.remaining>=8,'Truncated RPC hyper.'); const v=this.view.getBigUint64(this.cursor,true); this.cursor+=8; return v; }
  syntax(): RpcSyntax {
    const a=this.u32().toString(16).padStart(8,'0'), b=this.u16().toString(16).padStart(4,'0'), c=this.u16().toString(16).padStart(4,'0');
    const tail=[...this.bytes(8)].map(v=>v.toString(16).padStart(2,'0')).join('');
    return { uuid:[a,b,c,tail.slice(0,4),tail.slice(4)].join('-'),major:this.u16(),minor:this.u16() };
  }
  wstring(): string {
    const max=this.u32(), offset=this.u32(), actual=this.u32();
    assert(offset===0 && actual>=1 && actual<=max && max<=257,'Invalid NDR string bounds.');
    let value='';
    for(let i=0;i<actual-1;i++){const c=this.u16();assert(c!==0,'Embedded NUL in NDR string.');value+=String.fromCharCode(c);}
    assert(this.u16()===0,'Missing NDR string terminator.');return value;
  }
  finish(): void { assert(this.remaining===0,'Unexpected trailing RPC data.'); }
}
export interface RpcContext { id: number; abstract: RpcSyntax; transfers: RpcSyntax[] }
export interface RpcContextResult { result: 0|2; reason: number; transfer: RpcSyntax }
interface Common { callId: number }
interface FragmentLimits { maxXmit: number; maxRecv: number; associationGroup: number }
export type RpcPdu =
  | (Common & FragmentLimits & { type:'bind'; contexts:RpcContext[]; supportsHeaderSigning?:boolean })
  | (Common & FragmentLimits & { type:'bind_ack'; secondaryAddress:string; results:RpcContextResult[]; supportsHeaderSigning?:boolean })
  | (Common & { type:'bind_nak'; reason:number })
  | (Common & { type:'request'; contextId:number; opnum:number; stub:Uint8Array })
  | (Common & { type:'response'; contextId:number; stub:Uint8Array })
  | (Common & { type:'fault'; contextId:number; status:number });
const tags = { request:0, response:2, fault:3, bind:11, bind_ack:12, bind_nak:13 } as const;
export const RPC_PFC_SUPPORT_HEADER_SIGN=0x04;
export const NULL_SYNTAX:RpcSyntax={uuid:'00000000-0000-0000-0000-000000000000',major:0,minor:0};
function limits(w:NdrWriter,p:FragmentLimits) {
  assert(p.maxXmit>=RPC_MIN_FRAGMENT && p.maxXmit<=RPC_MAX_FRAGMENT && p.maxRecv>=RPC_MIN_FRAGMENT && p.maxRecv<=RPC_MAX_FRAGMENT,'Unsupported RPC fragment limits.');
  w.u16(p.maxXmit);w.u16(p.maxRecv);w.u32(p.associationGroup);
}
function readLimits(r:NdrReader):FragmentLimits {
  const p={maxXmit:r.u16(),maxRecv:r.u16(),associationGroup:r.u32()};
  assert(p.maxXmit>=RPC_MIN_FRAGMENT && p.maxXmit<=RPC_MAX_FRAGMENT && p.maxRecv>=RPC_MIN_FRAGMENT && p.maxRecv<=RPC_MAX_FRAGMENT,'Unsupported RPC fragment limits.');
  return p;
}
function count(w:NdrWriter,n:number){assert(n>0&&n<=RPC_MAX_CONTEXTS,'Invalid RPC context count.');w.u8(n);w.u8(0);w.u16(0);}
function readCount(r:NdrReader){const n=r.u8();assert(n>0&&n<=RPC_MAX_CONTEXTS&&r.u8()===0&&r.u16()===0,'Invalid RPC context list.');return n;}
export function encodeRpc(p:RpcPdu):Uint8Array {
  const w=new NdrWriter();
  switch(p.type){
    case 'bind':
      limits(w,p);count(w,p.contexts.length);
      assert(new Set(p.contexts.map(c=>c.id)).size===p.contexts.length,'Duplicate RPC context ID.');
      for(const c of p.contexts){w.u16(c.id);assert(c.transfers.length>0&&c.transfers.length<=RPC_MAX_CONTEXTS,'Invalid transfer count.');
        w.u8(c.transfers.length);w.u8(0);w.syntax(c.abstract);for(const s of c.transfers)w.syntax(s);}
      break;
    case 'bind_ack':{
      limits(w,p);assert(/^[0-9]{1,5}$/.test(p.secondaryAddress),'Invalid TCP secondary address.');
      const address=new TextEncoder().encode(p.secondaryAddress+'\0');
      w.u16(address.length);w.bytes(address);w.align(4);count(w,p.results.length);
      for(const result of p.results){assert(result.result===0||result.result===2,'Unsupported RPC context result.');
        w.u16(result.result);w.u16(result.reason);w.syntax(result.transfer);}
      break;
    }
    case 'bind_nak':w.u16(p.reason);break;
    case 'request':w.u32(p.stub.length);w.u16(p.contextId);w.u16(p.opnum);w.bytes(p.stub);break;
    case 'response':w.u32(p.stub.length);w.u16(p.contextId);w.u8(0);w.u8(0);w.bytes(p.stub);break;
    case 'fault':w.u32(0);w.u16(p.contextId);w.u8(0);w.u8(0);w.u32(p.status);w.u32(0);break;
  }
  const body=w.finish();assert(body.length+16<=RPC_MAX_FRAGMENT,'RPC fragment too large.');
  const headerFlags=(p.type==='bind'||p.type==='bind_ack')&&p.supportsHeaderSigning?3|RPC_PFC_SUPPORT_HEADER_SIGN:3;
  const header=new NdrWriter();header.bytes(Uint8Array.of(5,0,tags[p.type],headerFlags,0x10,0,0,0));
  header.u16(body.length+16);header.u16(0);header.u32(p.callId);header.bytes(body);return header.finish();
}
export function decodeRpc(data:Uint8Array):RpcPdu {
  const h=new NdrReader(data);assert(h.u8()===5&&h.u8()===0,'Unsupported RPC version.');
  const tag=h.u8(),flags=h.u8();
  assert((flags&3)===3&&((tag===11||tag===12)?(flags&~7)===0:flags===3)&&h.u32()===0x10,
    'Unsupported RPC flags or data representation.');
  const supportsHeaderSigning=(tag===11||tag===12)&&(flags&RPC_PFC_SUPPORT_HEADER_SIGN)!==0;
  assert(h.u16()===data.length&&h.u16()===0,'Invalid fragment length or unsupported RPC authentication trailer.');
  const callId=h.u32(),r=new NdrReader(h.bytes(h.remaining));let result:RpcPdu;
  switch(tag){
    case 11:{
      const l=readLimits(r),n=readCount(r),contexts:RpcContext[]=[];
      for(let i=0;i<n;i++){
        const id=r.u16(),num=r.u8();assert(num>0&&num<=RPC_MAX_CONTEXTS&&r.u8()===0&&!contexts.some(c=>c.id===id),'Invalid RPC presentation context.');
        const abstract=r.syntax(),transfers:RpcSyntax[]=[];for(let j=0;j<num;j++)transfers.push(r.syntax());
        contexts.push({id,abstract,transfers});
      }
      result={type:'bind',callId,...l,contexts,...(supportsHeaderSigning?{supportsHeaderSigning:true}:{})};break;
    }
    case 12:{
      const l=readLimits(r),length=r.u16();assert(length>=2&&length<=6,'Invalid secondary address length.');
      const raw=r.bytes(length);assert(raw[length-1]===0&&raw.slice(0,-1).every(b=>b>=48&&b<=57),'Invalid secondary address.');
      const secondaryAddress=String.fromCharCode(...raw.slice(0,-1));r.align(4);
      const n=readCount(r),results:RpcContextResult[]=[];
      for(let i=0;i<n;i++){const code=r.u16(),reason=r.u16(),transfer=r.syntax();assert(code===0||code===2,'Unsupported RPC context result.');
        results.push({result:code,reason,transfer});}
      result={type:'bind_ack',callId,...l,secondaryAddress,results,...(supportsHeaderSigning?{supportsHeaderSigning:true}:{})};break;
    }
    case 13:result={type:'bind_nak',callId,reason:r.u16()};break;
    case 0:{const n=r.u32(),contextId=r.u16(),opnum=r.u16();assert(n===r.remaining,'Invalid RPC allocation hint.');result={type:'request',callId,contextId,opnum,stub:r.bytes(n)};break;}
    case 2:{const n=r.u32(),contextId=r.u16();assert(r.u8()===0&&r.u8()===0&&n===r.remaining,'Invalid response header.');result={type:'response',callId,contextId,stub:r.bytes(n)};break;}
    case 3:{assert(r.u32()===0,'Unsupported fault body.');const contextId=r.u16();assert(r.u8()===0&&r.u8()===0,'Invalid fault header.');
      const status=r.u32();assert(r.u32()===0,'Invalid fault reserved field.');result={type:'fault',callId,contextId,status};break;}
    default:throw new Error('Unsupported RPC PDU type.');
  }
  r.finish();return result;
}
