import { describe, expect, it } from 'vitest';
import { decodeAuthenticate3, decodeAuthenticate3Response, decodeReqChallenge, decodeReqChallengeResponse,
  encodeAuthenticate3, encodeAuthenticate3Response, encodeReqChallenge, encodeReqChallengeResponse,
  encodePasswordSet2Request, decodePasswordSet2Request, encodePasswordSet2Response, decodePasswordSet2Response,
  createClearNewPassword, extractClearNewPassword, NTSTATUS } from './NetlogonWire';
const hex = (v: Uint8Array) => [...v].map(b => b.toString(16).padStart(2,'0')).join('');
const bytes = (v: string) => Uint8Array.from(v.match(/../g)!.map(b => parseInt(b,16)));
describe('Netlogon bounded NDR32 stubs', () => {
  it('encodes the challenge call with a null unique pointer and immediate reference string', () => {
    const p = { primaryName: null, computerName: 'PC', clientChallenge: bytes('0102030405060708') };
    const expected = '000000000300000000000000030000005000430000000102030405060708';
    expect(hex(encodeReqChallenge(p))).toBe(expected);
    expect(decodeReqChallenge(bytes(expected))).toEqual(p);
    const named = { ...p, primaryName: '\\\\DC' };
    expect(decodeReqChallenge(encodeReqChallenge(named))).toEqual(named);
  });
  it('encodes Authenticate3 with a 32-bit NDR enum and trailing flags', () => {
    const p = { primaryName:null, accountName:'PC$',secureChannelType:2,computerName:'PC',
      clientCredential:bytes('0102030405060708'),negotiateFlags:0x01000000 };
    const expected = '00000000'+'0400000000000000040000005000430024000000'+'02000000'+
      '030000000000000003000000500043000000'+'0102030405060708'+'0000'+'00000001';
    expect(hex(encodeAuthenticate3(p))).toBe(expected);
    expect(decodeAuthenticate3(bytes(expected))).toEqual(p);
  });
  it('encodes response status in the stub, not an RPC fault', () => {
    const denied={serverChallenge:new Uint8Array(8),status:NTSTATUS.STATUS_NO_TRUST_SAM_ACCOUNT};
    expect(hex(encodeReqChallengeResponse(denied))).toBe('00000000000000008b0100c0');
    expect(decodeReqChallengeResponse(encodeReqChallengeResponse(denied))).toEqual(denied);
    const auth={serverCredential:bytes('1122334455667788'),negotiateFlags:0x01000000,accountRid:1100,status:0};
    expect(hex(encodeAuthenticate3Response(auth))).toBe('1122334455667788000000014c04000000000000');
    expect(decodeAuthenticate3Response(encodeAuthenticate3Response(auth))).toEqual(auth);
  });
  it('roundtrips NetrServerPasswordSet2 and the fixed NL_TRUST_PASSWORD structure',()=>{
    const password=Uint8Array.from({length:128},(_,i)=>i%2===0?0x61:0);
    const clear=createClearNewPassword(password);
    expect(clear).toHaveLength(516);
    expect(new DataView(clear.buffer).getUint32(512,true)).toBe(128);
    expect(extractClearNewPassword(clear)).toEqual(password);
    const request={primaryName:'\\\\DC01',accountName:'PC01
    const wire=encodeReqChallenge({primaryName:null,computerName:'PC',clientChallenge:new Uint8Array(8)});
    expect(()=>decodeReqChallenge(wire.slice(0,-1))).toThrow();
    expect(()=>decodeReqChallenge(Uint8Array.of(...wire,0))).toThrow();
    const bad=wire.slice();bad.set(bytes('ffffffff'),4);
    expect(()=>decodeReqChallenge(bad)).toThrow();
    expect(()=>encodeReqChallenge({primaryName:null,computerName:'P\0C',clientChallenge:new Uint8Array(8)})).toThrow();
    expect(()=>encodeReqChallenge({primaryName:null,computerName:'PC',clientChallenge:new Uint8Array(7)})).toThrow();
  });
});
,secureChannelType:2,computerName:'PC01',
      authenticator:{credential:bytes('0102030405060708'),timestamp:1234},
      returnAuthenticator:{credential:bytes('1122334455667788'),timestamp:0},clearNewPassword:clear};
    expect(decodePasswordSet2Request(encodePasswordSet2Request(request))).toEqual(request);
    const response={returnAuthenticator:{credential:bytes('aabbccddeeff0011'),timestamp:0},status:NTSTATUS.STATUS_WRONG_PASSWORD};
    expect(decodePasswordSet2Response(encodePasswordSet2Response(response))).toEqual(response);
    expect(()=>encodePasswordSet2Request({...request,clearNewPassword:clear.slice(0,515)})).toThrow();
    expect(()=>extractClearNewPassword(new Uint8Array(516))).toThrow();
    clear.fill(0);password.fill(0);
  });
  it('rejects truncated, oversized, embedded NUL and trailing data', () => {
    const wire=encodeReqChallenge({primaryName:null,computerName:'PC',clientChallenge:new Uint8Array(8)});
    expect(()=>decodeReqChallenge(wire.slice(0,-1))).toThrow();
    expect(()=>decodeReqChallenge(Uint8Array.of(...wire,0))).toThrow();
    const bad=wire.slice();bad.set(bytes('ffffffff'),4);
    expect(()=>decodeReqChallenge(bad)).toThrow();
    expect(()=>encodeReqChallenge({primaryName:null,computerName:'P\0C',clientChallenge:new Uint8Array(8)})).toThrow();
    expect(()=>encodeReqChallenge({primaryName:null,computerName:'PC',clientChallenge:new Uint8Array(7)})).toThrow();
  });
});
