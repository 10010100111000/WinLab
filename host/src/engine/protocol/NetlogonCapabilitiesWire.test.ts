import {describe,expect,it} from 'vitest';
import {decodeGetCapabilitiesRequest,decodeGetCapabilitiesResponse,encodeGetCapabilitiesRequest,encodeGetCapabilitiesResponse} from './NetlogonCapabilitiesWire';
const hex=(v:Uint8Array)=>[...v].map(b=>b.toString(16).padStart(2,'0')).join('');
const auth={credential:Uint8Array.of(1,2,3,4,5,6,7,8),timestamp:0x11223344};
describe('NetrLogonGetCapabilities NDR32 stub subset',()=>{
  it('encodes the generic-handle-free request with unique ComputerName and both authenticators',()=>{
    const p={computerName:'PC',authenticator:auth,returnAuthenticator:{credential:new Uint8Array(8),timestamp:0},queryLevel:1};
    const expected='00000200010203040506070844332211'+'000000000000000000000000'+'01000000'+'030000000000000003000000500043000000';
    expect(hex(encodeGetCapabilitiesRequest(p))).toBe(expected);
    expect(decodeGetCapabilitiesRequest(encodeGetCapabilitiesRequest(p))).toEqual(p);
  });
  it('encodes response authenticator, switched ULONG capabilities and NTSTATUS',()=>{
    const p={returnAuthenticator:auth,capabilities:0x41000000,status:0};
    expect(hex(encodeGetCapabilitiesResponse(p))).toBe('0102030405060708443322110000004100000000');
    expect(decodeGetCapabilitiesResponse(encodeGetCapabilitiesResponse(p))).toEqual(p);
  });
  it('rejects null computer pointer, truncated fields and trailing bytes',()=>{
    const p=encodeGetCapabilitiesRequest({computerName:'PC',authenticator:auth,returnAuthenticator:auth,queryLevel:2});
    const nullPointer=p.slice();nullPointer.fill(0,0,4);expect(()=>decodeGetCapabilitiesRequest(nullPointer)).toThrow();
    expect(()=>decodeGetCapabilitiesRequest(p.slice(0,-1))).toThrow();
    expect(()=>decodeGetCapabilitiesRequest(Uint8Array.of(...p,0))).toThrow();
    expect(()=>encodeGetCapabilitiesRequest({computerName:'',authenticator:auth,returnAuthenticator:auth,queryLevel:1})).toThrow();
  });
});
