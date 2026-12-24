import { describe, expect, it } from 'vitest';
import { decodeRpc, encodeRpc, NDR32, NdrReader, NdrWriter, RPC_MAX_FRAGMENT, type RpcPdu, type RpcSyntax } from './RpcWire';
const hex=(v:Uint8Array)=>[...v].map(b=>b.toString(16).padStart(2,'0')).join('');
const fromHex=(s:string)=>Uint8Array.from(s.match(/../g)!.map(b=>parseInt(b,16)));
const nrpc:RpcSyntax={uuid:'12345678-1234-abcd-ef00-01234567cffb',major:1,minor:0};
describe('DCE/RPC bounded CO PDU codec',()=>{
  it('encodes bind header and mixed-endian interface UUID against a fixed wire vector',()=>{
    const p:RpcPdu={type:'bind',callId:1,maxXmit:4280,maxRecv:4280,associationGroup:0,contexts:[{id:0,abstract:nrpc,transfers:[NDR32]}]};
    const expected='05000b03100000004800000001000000'+'b810b8100000000001000000'+'00000100'+'785634123412cdabef0001234567cffb01000000'+'045d888aeb1cc9119fe808002b10486002000000';
    expect(hex(encodeRpc(p))).toBe(expected);expect(decodeRpc(fromHex(expected))).toEqual(p);
  });
  it('negotiates header signing only on Bind and Bind Ack',()=>{
    const bind:RpcPdu={type:'bind',callId:1,maxXmit:4280,maxRecv:4280,associationGroup:0,
      supportsHeaderSigning:true,contexts:[{id:0,abstract:nrpc,transfers:[NDR32]}]};
    const encodedBind=encodeRpc(bind);
    expect(encodedBind[3]).toBe(7);
    expect(decodeRpc(encodedBind)).toEqual(bind);
    const ack:RpcPdu={type:'bind_ack',callId:1,maxXmit:4280,maxRecv:4280,associationGroup:1,
      secondaryAddress:'49152',supportsHeaderSigning:true,results:[{result:0,reason:0,transfer:NDR32}]};
    const encodedAck=encodeRpc(ack);
    expect(encodedAck[3]).toBe(7);
    expect(decodeRpc(encodedAck)).toEqual(ack);
    const request=encodeRpc({type:'request',callId:2,contextId:0,opnum:4,stub:new Uint8Array()});
    expect(request[3]).toBe(3);
    const pendingCancel=request.slice();pendingCancel[3]=7;
    expect(()=>decodeRpc(pendingCancel)).toThrow();
  });
  it('roundtrips ack, nak, request, response and fault',()=>{
    const cases:RpcPdu[]=[
      {type:'bind_ack',callId:1,maxXmit:4280,maxRecv:4280,associationGroup:1,secondaryAddress:'49152',results:[{result:0,reason:0,transfer:NDR32}]},
      {type:'bind_nak',callId:1,reason:2},
      {type:'request',callId:2,contextId:0,opnum:4,stub:Uint8Array.of(1,2,3)},
      {type:'response',callId:2,contextId:0,stub:Uint8Array.of(4,5,6)},
      {type:'fault',callId:2,contextId:0,status:0x1c010002}
    ];for(const p of cases)expect(decodeRpc(encodeRpc(p))).toEqual(p);
  });
  it('encodes aligned NDR hyper values as unsigned little-endian 64-bit scalars',()=>{
    const w=new NdrWriter();w.u32(0x12345678);w.u64(0x0102030405060708n);
    expect(hex(w.finish())).toBe('78563412000000000807060504030201');
    const r=new NdrReader(w.finish());
    expect(r.u32()).toBe(0x12345678);
    expect(r.u64()).toBe(0x0102030405060708n);
    r.finish();
    expect(()=>new NdrWriter().u64(-1n)).toThrow();
  });
  it('rejects invalid lengths, partial fragments, auth trailers and unsupported data representation',()=>{
    const p=encodeRpc({type:'request',callId:2,contextId:0,opnum:4,stub:Uint8Array.of(1)});
    for(const [i,v] of [[3,1],[4,0],[8,1],[10,1],[16,2]]){const bad=p.slice();bad[i]=v;expect(()=>decodeRpc(bad)).toThrow();}
    expect(()=>decodeRpc(p.slice(0,-1))).toThrow();
    expect(()=>encodeRpc({type:'request',callId:2,contextId:0,opnum:4,stub:new Uint8Array(RPC_MAX_FRAGMENT)})).toThrow();
  });
  it('encodes aligned NDR scalar fields and bounded UTF-16 strings',()=>{
    const w=new NdrWriter();w.u8(0x12);w.u32(0x12345678);w.u16(2);w.wstring('DC');
    expect(hex(w.finish())).toBe('120000007856341202000000030000000000000003000000440043000000');
    const r=new NdrReader(w.finish());expect(r.u8()).toBe(0x12);expect(r.u32()).toBe(0x12345678);expect(r.u16()).toBe(2);expect(r.wstring()).toBe('DC');r.finish();
    const bad=fromHex('ffffffff00000000010000000000');expect(()=>new NdrReader(bad).wstring()).toThrow();
  });
});
