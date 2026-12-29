import {describe,expect,it} from 'vitest';
import {NetlogonSessionMaterial} from './NetlogonNegotiation';
import {NetlogonAuthenticatorChain,encodeAuthenticator,decodeAuthenticator} from './NetlogonAuthenticator';
import {computeAesCredential} from './NetlogonCrypto';
const bytes=(hex:string)=>Uint8Array.from(hex.match(/../g)!.map(b=>parseInt(b,16)));
const key=bytes('00112233445566778899aabbccddeeff');
async function pair(seed=bytes('feffffff11223344'),now=()=>2000){
  const m=new NetlogonSessionMaterial(key,seed),n=new NetlogonSessionMaterial(key,seed);
  try{return {client:await NetlogonAuthenticatorChain.fromNegotiatedMaterial(m,'rpc','client',now),
    server:await NetlogonAuthenticatorChain.fromNegotiatedMaterial(n,'rpc','server',now)};}
  finally{m.dispose();n.dispose();}
}
describe('NETLOGON_AUTHENTICATOR chain',()=>{
  it('advances only low DWORD, ignores carry and validates consecutive exchanges',async()=>{
    const {client,server}=await pair();
    const a=await client.createRequest('rpc');
    expect(a).toEqual({credential:await computeAesCredential(key,bytes('0000000011223344')),timestamp:2});
    expect(decodeAuthenticator(encodeAuthenticator(a))).toEqual(a);
    const b=await server.acceptRequest('rpc',a);
    expect(b.credential).toEqual(await computeAesCredential(key,bytes('0100000011223344')));
    await client.verifyResponse('rpc',b);
    const c=await client.createRequest('rpc');
    expect(c.credential).toEqual(await computeAesCredential(key,bytes('0300000011223344')));
    const d=await server.acceptRequest('rpc',c);
    await client.verifyResponse('rpc',d);
    expect(JSON.stringify(client)).toBe('{}');
    await expect(server.acceptRequest('rpc',a)).rejects.toThrow();
    expect(server.closed).toBe(true);
  });
  it('rejects a bad client credential, a stale timestamp, wrong binding and bad response',async()=>{
    const p=await pair();const a=await p.client.createRequest('rpc');a.credential[0]^=1;
    await expect(p.server.acceptRequest('rpc',a)).rejects.toThrow();expect(p.server.closed).toBe(true);
    const q=await pair();const b=await q.client.createRequest('rpc');
    await expect(q.server.acceptRequest('rpc',{...b,timestamp:10000})).rejects.toThrow('Stale');
    const z=await pair();await expect(z.client.createRequest('different')).rejects.toThrow();expect(z.client.closed).toBe(true);
    const x=await pair();const request=await x.client.createRequest('rpc'),reply=await x.server.acceptRequest('rpc',request);
    reply.credential[0]^=1;await expect(x.client.verifyResponse('rpc',reply)).rejects.toThrow();
    expect(x.client.closed).toBe(true);
  });
  it('rejects a second outstanding request and malformed authenticator wire sizes',async()=>{
    const {client}=await pair();await client.createRequest('rpc');
    await expect(client.createRequest('rpc')).rejects.toThrow();
    expect(()=>decodeAuthenticator(new Uint8Array(11))).toThrow();
    expect(()=>decodeAuthenticator(new Uint8Array(13))).toThrow();
    expect(()=>encodeAuthenticator({credential:new Uint8Array(8),timestamp:-1})).toThrow();
  });
});
