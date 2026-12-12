import {describe,expect,it} from 'vitest';
import {decodeNlAuthRequest,encodeNlAuthRequest,encodeNlAuthResponse,verifyNlAuthResponse,encodeSecureBind,decodeSecureBind} from './NetlogonBindWire';
import {decodeRpc,NDR32,type RpcPdu} from './RpcWire';
const hex=(b:Uint8Array)=>[...b].map(v=>v.toString(16).padStart(2,'0')).join('');
const pdu:Extract<RpcPdu,{type:'bind'}>={type:'bind',callId:1,maxXmit:4280,maxRecv:4280,associationGroup:0,contexts:[{id:0,abstract:{uuid:'12345678-1234-abcd-ef00-01234567cffb',major:1,minor:0},transfers:[NDR32]}]};
describe('Netlogon SSP bind tokens',()=>{
  it('encodes NetBIOS name fields and a padded response',()=>{
    const names={domainName:'CORP',computerName:'PC01'};
    const token=encodeNlAuthRequest(names);
    expect(hex(token)).toBe('0000000003000000434f5250005043303100');
    expect(decodeNlAuthRequest(token)).toEqual(names);
    expect(hex(encodeNlAuthResponse())).toBe('010000000000000000000000');
    verifyNlAuthResponse(encodeNlAuthResponse());
    for(const data of [token.slice(0,-1),Uint8Array.of(...token,0),Uint8Array.of(0,0,0,0,7,...token.slice(5))])expect(()=>decodeNlAuthRequest(data)).toThrow();
    expect(()=>encodeNlAuthRequest({domainName:'bad.example',computerName:'PC01'})).toThrow();
    expect(()=>verifyNlAuthResponse(token)).toThrow();
  });
  it('roundtrips authenticated Bind and rejects integrity downgrade and bad trailer bounds',()=>{
    const token=encodeNlAuthRequest({domainName:'CORP',computerName:'PC01'});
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
});
