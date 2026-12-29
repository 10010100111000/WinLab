import { describe,expect,it } from 'vitest';
import { NetlogonSessionMaterial } from './NetlogonNegotiation';
import { NetlogonSspContext,type NetlogonProtection } from './NetlogonSsp';
import type { RpcSecurityContext } from './RpcSecurityContext';
import { decodeProtectedRpc,encodeProtectedRpc } from './RpcProtectedWire';
import { decodeRpc } from './RpcWire';

const bytes=(hex:string)=>Uint8Array.from(hex.match(/../g)!.map(s=>parseInt(s,16)));
const hex=(v:Uint8Array)=>[...v].map(b=>b.toString(16).padStart(2,'0')).join('');
const association='fixture-association';
const key=bytes('00112233445566778899aabbccddeeff');
const message=bytes('0102030405060708090a');
async function pair(mode:NetlogonProtection,provider:Crypto=globalThis.crypto){
  const a=new NetlogonSessionMaterial(key,new Uint8Array(8)),b=new NetlogonSessionMaterial(key,new Uint8Array(8));
  try{
    return {client:await NetlogonSspContext.fromNegotiatedMaterial(a,association,7,'client',mode,provider),
      server:await NetlogonSspContext.fromNegotiatedMaterial(b,association,7,'server',mode,provider)};
  }finally{a.dispose();b.dispose();}
}
const deterministic={subtle:crypto.subtle,getRandomValues:(value:Uint8Array)=>{value.set(bytes('1122334455667788'));return value;}} as unknown as Crypto;
describe('Netlogon AES message protection',()=>{
  it('matches independent Node/OpenSSL HMAC and AES-CFB8 integrity vector',async()=>{
    const {client,server}=await pair('integrity');
    const p=await client.protect(association,message);
    expect(hex(p.token)).toBe('1300ffffffff0000212004711b2ebe16a0c46058197d2543000000000000000000000000000000000000000000000000');
    expect(p.data).toEqual(message);expect(await server.unprotect(association,p.data,p.token)).toEqual(message);
    expect(JSON.stringify(client)).toBe('{}');
  });
  it('matches independent AES-CFB8 privacy vector in the server direction',async()=>{
    const {client,server}=await pair('privacy',deterministic);
    const first=await client.protect(association,message);await server.unprotect(association,first.data,first.token);
    const p=await server.protect(association,message);
    expect(hex(p.token)).toBe('13001a00ffff000046edb8a0911cfbfbd455f3d66622bd10274a075aa1f393cf000000000000000000000000000000000000000000000000');
    expect(hex(p.data)).toBe('f3b0f223c35aae5553d2');
    expect(await client.unprotect(association,p.data,p.token)).toEqual(message);
  });
  it('implements the provider-neutral RPC security context contract',async()=>{
    const {client,server}=await pair('privacy');
    const clientContext:RpcSecurityContext=client;
    const serverContext:RpcSecurityContext=server;
    expect(clientContext).toMatchObject({contextId:7,role:'client',protection:'privacy',authenticationService:0x44,disposed:false});
    expect(serverContext).toMatchObject({contextId:7,role:'server',protection:'privacy',authenticationService:0x44,disposed:false});
    const protectedMessage=await clientContext.protect(association,message);
    expect(await serverContext.unprotect(association,protectedMessage.data,protectedMessage.token)).toEqual(message);
  });
  for(const mode of ['integrity','privacy'] as const){
    it('protects RPC request and response stubs at '+mode+' level',async()=>{
      const {client,server}=await pair(mode);
      const request={type:'request' as const,callId:2,contextId:0,opnum:29,stub:message};
      const packet=await encodeProtectedRpc(request,client,association);
      const view=new DataView(packet.buffer);
      const authLength=view.getUint16(10,true),offset=packet.length-authLength-8;
      expect(offset%16).toBe(0);expect(packet[offset]).toBe(0x44);expect(view.getUint32(offset+4,true)).toBe(7);
      expect(packet[offset+2]).toBe(14);
      if(mode==='privacy')expect(packet.slice(24,34)).not.toEqual(message);
      expect(()=>decodeRpc(packet)).toThrow(); // plain decoder fails closed
      expect(await decodeProtectedRpc(packet,server,association,{type:'request',callId:2,contextId:0,opnum:29})).toEqual(request);
      const response={type:'response' as const,callId:2,contextId:0,stub:bytes('deadbeef')};
      const reply=await encodeProtectedRpc(response,server,association);
      expect(await decodeProtectedRpc(reply,client,association,{type:'response',callId:2,contextId:0})).toEqual(response);
    });
    it('rejects changed message, signature or authentication context and closes '+mode+' state',async()=>{
      for(const field of ['data','sequence','checksum','context','level','call','padding','header-signature','trailer-signature'] as const){
        const {client,server}=await pair(mode);
        const p=await encodeProtectedRpc({type:'request',callId:2,contextId:0,opnum:29,stub:message},client,association);
        const v=new DataView(p.buffer),offset=p.length-v.getUint16(10,true)-8;
        const index={data:24,sequence:offset+16,checksum:offset+24,context:offset+4,level:offset+1,call:12,padding:offset+2,
          'header-signature':12,'trailer-signature':offset+3}[field];
        p[index]^=1;
        const expectedCallId=field==='header-signature'?3:2;
        await expect(decodeProtectedRpc(p,server,association,{type:'request',callId:expectedCallId,contextId:0,opnum:29})).rejects.toThrow();
        expect(server.disposed).toBe(true);
        await expect(server.unprotect(association,message,new Uint8Array(56))).rejects.toThrow();
      }
    });
  }
  it('rejects a replay after a completed exchange, a different association and out-of-turn messages',async()=>{
    const {client,server}=await pair('privacy');
    const first=await client.protect(association,message);await server.unprotect(association,first.data,first.token);
    const reply=await server.protect(association,message);await client.unprotect(association,reply.data,reply.token);
    await expect(server.unprotect(association,first.data,first.token)).rejects.toThrow('sequence');
    expect(server.disposed).toBe(true);
    const next=await pair('integrity');
    await expect(next.client.protect('wrong-association',message)).rejects.toThrow();
    await expect(next.server.protect(association,message)).rejects.toThrow();
    expect(next.client.disposed&&next.server.disposed).toBe(true);
  });
});
