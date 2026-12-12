import {describe,expect,it} from 'vitest';
import {decodeNlAuthRequest,encodeNlAuthRequest,encodeNlAuthResponse,verifyNlAuthResponse,encodeSecureBind,decodeSecureBind} from './NetlogonBindWire';
import {decodeRpc,NDR32,type RpcPdu} from './RpcWire';
const hex=(b:Uint8Array)=>[...b].map(v=>v.toString(16).padStart(2,'0')).join('');
const pdu:Extract<RpcPdu,{type:'bind'}>={type:'bind',callId:1,maxXmit:4280,maxRecv:4280,associationGroup:0,contexts:[{id:0,abstract:{uuid:'12345678-1234-abcd-ef00-01234567cffb',major:1,minor:0},transfers:[NDR32]}]};
describe('Netlogon SSP bind tokens',()=>{
  it('matches the MS-NRPC A+B+C+E published name-buffer example',()=>{
    const names={netbiosDomainName:'NTDEV',netbiosComputerName:'NASKO',dnsDomainName:'ntdev.corp.microsoft.com'};
    const expected='00000000170000004e54444556004e41534b4f00056e7464657604636f7270096d6963726f736f667403636f6d00054e41534b4f00';
    const token=encodeNlAuthRequest(names);
    expect(hex(token)).toBe(expected);
    expect(decodeNlAuthRequest(token)).toEqual(names);
    expect(hex(encodeNlAuthResponse())).toBe('010000000000000000000000');
    verifyNlAuthResponse(encodeNlAuthResponse());
  });
  it('supports DNS host-name flag D and backward DNS compression references',()=>{
    const names={netbiosDomainName:'CORP',netbiosComputerName:'PC01',dnsDomainName:'corp.example.test',dnsHostName:'pc01.corp.example.test'};
    const token=encodeNlAuthRequest(names);
    expect(viewFlags(token)).toBe(0x1f);
    expect(decodeNlAuthRequest(token)).toEqual(names);
    const domainStart=18,domainLength=19,hostLength=24;
    const prefix=token.slice(0,domainStart+domainLength);
    const compressedHost=Uint8Array.of(4,0x70,0x63,0x30,0x31,0xc0,domainStart+5);
    const suffix=token.slice(domainStart+domainLength+hostLength);
    const compressed=new Uint8Array(prefix.length+compressedHost.length+suffix.length);
    compressed.set(prefix);compressed.set(compressedHost,prefix.length);compressed.set(suffix,prefix.length+compressedHost.length);
    expect(decodeNlAuthRequest(compressed)).toEqual(names);
  });
  it('roundtrips authenticated Bind and rejects integrity downgrade and bad trailer bounds',()=>{
    const token=encodeNlAuthRequest({netbiosDomainName:'CORP',netbiosComputerName:'PC01',dnsDomainName:'corp.example.test'});
    const wire=encodeSecureBind(pdu,7,token);
    expect(decodeSecureBind(wire)).toEqual({pdu,authContextId:7,token});
    expect(()=>decodeRpc(wire)).toThrow();
    const offset=wire.length-token.length-8;expect(offset%16).toBe(0);
    for(const index of [8,10,offset,offset+1,offset+2]){
      const changed=wire.slice();changed[index]^=1;expect(()=>decodeSecureBind(changed)).toThrow();
    }
    const integrity=wire.slice();integrity[offset+1]=5;expect(()=>decodeSecureBind(integrity)).toThrow();
    const ack={type:'bind_ack' as const,callId:1,maxXmit:4280,maxRecv:4280,associationGroup:5,secondaryAddress:'49160',
      results:[{result:0 as const,reason:0,transfer:NDR32}]};
    expect(decodeSecureBind(encodeSecureBind(ack,7,encodeNlAuthResponse()))).toEqual({pdu:ack,authContextId:7,token:encodeNlAuthResponse()});
  });
  it('rejects malformed flags, missing names, invalid compression pointers and response tokens',()=>{
    const good=encodeNlAuthRequest({netbiosDomainName:'CORP',netbiosComputerName:'PC01',dnsDomainName:'corp.example.test'});
    const badFlags=good.slice();new DataView(badFlags.buffer).setUint32(4,0,true);
    expect(()=>decodeNlAuthRequest(badFlags)).toThrow();
    const endOfDomain=8+5+5+19;
    const badPointer=new Uint8Array(endOfDomain+2+6);
    badPointer.set(good.slice(0,endOfDomain));badPointer.set([0xc0,1],endOfDomain);badPointer.set(good.slice(endOfDomain+19),endOfDomain+2);
    expect(()=>decodeNlAuthRequest(badPointer)).toThrow();
    expect(()=>encodeNlAuthRequest({netbiosDomainName:'CORP',netbiosComputerName:'PC01',dnsDomainName:'.'})).toThrow();
    expect(()=>encodeNlAuthRequest({netbiosDomainName:'CORP',netbiosComputerName:'PC01',dnsDomainName:'corp.example.test',dnsHostName:'other.example.net'})).toThrow();
    const badResponse=encodeNlAuthResponse();badResponse[11]=1;expect(()=>verifyNlAuthResponse(badResponse)).toThrow();
  });
});
function viewFlags(token:Uint8Array){return new DataView(token.buffer,token.byteOffset,token.byteLength).getUint32(4,true);}
