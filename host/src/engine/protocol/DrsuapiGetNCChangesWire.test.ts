import { describe, expect, it } from 'vitest';
import {
  decodeDsGetNCChangesRequest10,
  decodeDsGetNCChangesResponse6,
  DRSUAPI_GET_CHANGES_RIGHT_GUID,
  encodeDsGetNCChangesRequest10,
  encodeDsGetNCChangesResponse6,
  type DrsuapiGetNCChangesRequest10
} from './DrsuapiGetNCChangesWire';

const handle={type:0,uuid:'12345678-1234-4abc-8def-0123456789ab'};
const request:DrsuapiGetNCChangesRequest10={
  destinationDsaGuid:'6afab99c-6e26-464a-975f-f58f105218bc',
  sourceDsaInvocationId:'00000000-0000-0000-0000-000000000000',
  namingContext:{
    guid:'44444444-2222-3333-4444-555555555555',
    sid:'S-1-5-21-100-200-300',
    dn:'DC=corp,DC=example,DC=test'
  },
  highWatermark:{
    usnHighObjUpdate:0x0102030405060708n,
    usnReserved:0n,
    usnHighPropUpdate:0x0102030405060708n
  },
  replicaFlags:0,
  maxObjectCount:100,
  maxNdrSize:1024*1024,
  extendedOp:0,
  fsmoInfo:0n,
  moreFlags:0
};

describe('MS-DRSR DsGetNCChanges level-10 NDR32 wire',()=>{
  it('round-trips the request, 64-bit high-watermark and domain NC identifier',()=>{
    const decoded=decodeDsGetNCChangesRequest10(encodeDsGetNCChangesRequest10(handle,request));
    expect(decoded).toEqual({bindHandle:handle,request});
    expect(DRSUAPI_GET_CHANGES_RIGHT_GUID).toBe('1131f6aa-9c07-11d1-f79f-00c04fc2dcd2');
  });


  it('places the DSNAME conformant-array maximum count before its structure fields',()=>{
    const encoded=encodeDsGetNCChangesRequest10(handle,request);
    const view=new DataView(encoded.buffer,encoded.byteOffset,encoded.byteLength);
    const dsnameOffset=56; // policy handle + request level + two GUIDs
    expect(view.getUint32(dsnameOffset,true)).toBe(request.namingContext.dn.length+1);
    expect(view.getUint32(dsnameOffset+8,true)).toBe(28); // dom_sid28 size
  });


  it('round-trips a bounded partial attribute set through the destination prefix table',()=>{
    const partialAttributeSet=[
      '1.2.840.113556.1.4.221',
      '1.2.840.113556.1.4.8',
      '2.5.4.13'
    ];
    const encoded=encodeDsGetNCChangesRequest10(handle,{...request,partialAttributeSet});
    const decoded=decodeDsGetNCChangesRequest10(encoded);
    expect(decoded.request.partialAttributeSet).toEqual(partialAttributeSet);
    expect(decoded.request.partialAttributeSetEx).toBeUndefined();
  });

  it('rejects empty or invalid partial attribute sets before encoding',()=>{
    expect(()=>encodeDsGetNCChangesRequest10(handle,{...request,partialAttributeSet:[]})).toThrow();
    expect(()=>encodeDsGetNCChangesRequest10(handle,{...request,partialAttributeSet:['not-an-oid']})).toThrow();
    expect(()=>encodeDsGetNCChangesRequest10(handle,{...request,partialAttributeSetEx:['1.2.840.113556.1.4.221']})).toThrow();
    expect(()=>encodeDsGetNCChangesRequest10(handle,{...request,partialAttributeSet:['1.2.840.113556.1.4.221','1.2.840.113556.1.4.221']})).toThrow();
  });

  it('encodes a valid empty level-6 error response with both DRS and RPC status',()=>{
    const response=decodeDsGetNCChangesResponse6(encodeDsGetNCChangesResponse6({
      sourceDsaGuid:'33333333-2222-3333-4444-555555555555',
      sourceDsaInvocationId:'55555555-2222-3333-4444-555555555555',
      usnvecFrom:request.highWatermark,
      usnvecTo:request.highWatermark,
      extendedRet:0x0f,
      status:0x2105
    }));
    expect(response).toMatchObject({
      level:6,
      sourceDsaGuid:'33333333-2222-3333-4444-555555555555',
      extendedRet:0x0f,
      objectCount:0,
      moreData:false,
      drsError:0x2105,
      status:0x2105
    });
    expect(response.ndrSize).toBe(195);
    expect(response.usnvecFrom).toEqual(request.highWatermark);
    expect(response.usnvecTo).toEqual(request.highWatermark);
  });

  it('rejects non-empty optional request vectors until their NDR referents are implemented',()=>{
    const encoded=encodeDsGetNCChangesRequest10(handle,request);
    const bad=encoded.slice();
    bad[encoded.length-52]=1; // non-NULL uptodateness_vector pointer
    expect(()=>decodeDsGetNCChangesRequest10(bad)).toThrow();
  });
});
