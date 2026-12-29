import { describe, expect, it } from 'vitest';
import {
  decodeDsGetNCChangesRequest10,
  decodeDsGetNCChangesResponse6,
  DRSUAPI_GET_CHANGES_RIGHT_GUID,
  encodeDsGetNCChangesRequest10,
  encodeDsGetNCChangesResponse6,
  encodeDrsuapiDsName,
  decodeDrsuapiDsName,
  encodeDsReplicaObjectIdentifier3,
  decodeDsReplicaObjectIdentifier3,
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


  it('round-trips the hand-marshaled DSNAME used by Object(DS-DN) ATTRVAL',()=>{
    const value={
      guid:'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
      sid:'S-1-5-21-100-200-300',
      dn:'OU=People,DC=corp,DC=example,DC=test'
    };
    const encoded=encodeDrsuapiDsName(value);
    const view=new DataView(encoded.buffer,encoded.byteOffset,encoded.byteLength);
    expect(view.getUint32(0,true)).toBe(encoded.length);
    expect(view.getUint32(4,true)).toBe(28);
    expect(view.getUint32(52,true)).toBe(value.dn.length);
    expect(decodeDrsuapiDsName(encoded)).toEqual(value);
    const withoutSid={...value,sid:''};
    expect(decodeDrsuapiDsName(encodeDrsuapiDsName(withoutSid))).toEqual(withoutSid);
  });

  it('places the DSNAME conformant-array maximum count before its structure fields',()=>{
    const encoded=encodeDsGetNCChangesRequest10(handle,request);
    const view=new DataView(encoded.buffer,encoded.byteOffset,encoded.byteLength);
    const dsnameOffset=56; // policy handle + request level + two GUIDs
    expect(view.getUint32(dsnameOffset,true)).toBe(request.namingContext.dn.length+1);
    expect(view.getUint32(dsnameOffset+4,true)).toBe(112); // structLen excludes the leading conformant count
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


  it('round-trips one bounded REPLENTINFLIST object with attributes and replication metadata',()=>{
    const attributeValue=Uint8Array.from([0x61,0,0x6c,0,0x69,0,0x63,0,0x65,0]);
    const object={
      identifier:{
        guid:'88888888-2222-3333-4444-555555555555',
        sid:'S-1-5-21-100-200-300-1101',
        dn:'CN=alice,DC=corp,DC=example,DC=test'
      },
      parentGuid:'99999999-2222-3333-4444-555555555555',
      flags:1,
      isNamingContextPrefix:false,
      attributes:[{
        oid:'1.2.840.113556.1.4.221',
        values:[attributeValue],
        metadata:{
          version:1,
          timeChanged:11644473601n,
          originatingInvocationId:'55555555-2222-3333-4444-555555555555',
          originatingUsn:7n
        }
      },{
        oid:'2.5.4.0',
        values:[],
        oidValues:['2.5.6.0','2.5.6.6','2.5.6.7','1.2.840.113556.1.5.9'],
        metadata:{
          version:1,
          timeChanged:11644473601n,
          originatingInvocationId:'55555555-2222-3333-4444-555555555555',
          originatingUsn:7n
        }
      }]
    };
    const encoded=encodeDsGetNCChangesResponse6({
      sourceDsaGuid:'33333333-2222-3333-4444-555555555555',
      sourceDsaInvocationId:'55555555-2222-3333-4444-555555555555',
      usnvecFrom:request.highWatermark,
      usnvecTo:{usnHighObjUpdate:7n,usnReserved:0n,usnHighPropUpdate:7n},
      extendedRet:0,
      status:0,
      namingContext:request.namingContext,
      objects:[object],
      moreData:true
    });
    const response=decodeDsGetNCChangesResponse6(encoded);
    expect(response.objectCount).toBe(1);
    expect(response.moreData).toBe(true);
    expect(response.namingContext).toEqual(request.namingContext);
    expect(response.objects).toEqual([object]);
    expect(response.objects[0].attributes[1].oidValues).toEqual([
      '2.5.6.0','2.5.6.6','2.5.6.7','1.2.840.113556.1.5.9'
    ]);
    expect(response.ndrSize).toBeGreaterThan(195);
  });



  it('matches the MS-DRSR DSNAME3 NDR32 golden vector independently of the local decoder',()=>{
    const identifier={
      guid:'12345678-9abc-def0-1234-56789abcdef0',
      sid:'S-1-5-21-100-200-300-1101',
      dn:'CN=A,DC=x'
    };
    const expected=Uint8Array.from([
      0x4c,0x00,0x00,0x00,0x1c,0x00,0x00,0x00,
      0x78,0x56,0x34,0x12,0xbc,0x9a,0xf0,0xde,
      0x12,0x34,0x56,0x78,0x9a,0xbc,0xde,0xf0,
      0x01,0x05,0x00,0x00,0x00,0x00,0x00,0x05,
      0x15,0x00,0x00,0x00,0x64,0x00,0x00,0x00,
      0xc8,0x00,0x00,0x00,0x2c,0x01,0x00,0x00,
      0x4d,0x04,0x00,0x00,0x09,0x00,0x00,0x00,
      0x43,0x00,0x4e,0x00,0x3d,0x00,0x41,0x00,
      0x2c,0x00,0x44,0x00,0x43,0x00,0x3d,0x00,
      0x78,0x00,0x00,0x00
    ]);
    expect(encodeDsReplicaObjectIdentifier3(identifier)).toEqual(expected);
    expect(decodeDsReplicaObjectIdentifier3(expected)).toEqual(identifier);
    const invalid=expected.slice();
    invalid[0]=0x48;
    expect(()=>decodeDsReplicaObjectIdentifier3(invalid)).toThrow();
  });

  it('round-trips active and deleted member links with DSNAME3 values and metadata',()=>{
    const source={
      guid:'aaaaaaaa-2222-3333-4444-555555555555',
      sid:'S-1-5-21-100-200-300-513',
      dn:'CN=Engineering,DC=corp,DC=example,DC=test'
    };
    const target={
      guid:'bbbbbbbb-2222-3333-4444-555555555555',
      sid:'S-1-5-21-100-200-300-1101',
      dn:'CN=alice,DC=corp,DC=example,DC=test'
    };
    const deletedTarget={
      guid:'cccccccc-2222-3333-4444-555555555555',
      sid:'S-1-5-21-100-200-300-1102',
      dn:'CN=bob,DC=corp,DC=example,DC=test'
    };
    const linkedAttributes=[
      {
        identifier:source,
        oid:'2.5.4.31',
        value:encodeDsReplicaObjectIdentifier3(target),
        flags:1,
        originatingAddTime:11644473603n,
        metadata:{
          version:1,
          timeChanged:11644473604n,
          originatingInvocationId:'55555555-2222-3333-4444-555555555555',
          originatingUsn:4n
        }
      },
      {
        identifier:source,
        oid:'2.5.4.31',
        value:encodeDsReplicaObjectIdentifier3(deletedTarget),
        flags:0,
        originatingAddTime:11644473602n,
        metadata:{
          version:2,
          timeChanged:11644473605n,
          originatingInvocationId:'55555555-2222-3333-4444-555555555555',
          originatingUsn:5n
        }
      }
    ];
    expect(decodeDsReplicaObjectIdentifier3(linkedAttributes[0].value)).toEqual(target);
    const encoded=encodeDsGetNCChangesResponse6({
      sourceDsaGuid:'33333333-2222-3333-4444-555555555555',
      sourceDsaInvocationId:'55555555-2222-3333-4444-555555555555',
      usnvecFrom:{usnHighObjUpdate:1n,usnReserved:0n,usnHighPropUpdate:3n},
      usnvecTo:{usnHighObjUpdate:7n,usnReserved:0n,usnHighPropUpdate:7n},
      extendedRet:0,
      status:0,
      namingContext:request.namingContext,
      linkedAttributes,
      moreData:false
    });
    const response=decodeDsGetNCChangesResponse6(encoded);
    expect(response.objectCount).toBe(0);
    expect(response.ncLinkedAttributesCount).toBe(0);
    expect(response.linkedAttributeCount).toBe(2);
    expect(response.linkedAttributes).toEqual(linkedAttributes);
    expect(decodeDsReplicaObjectIdentifier3(response.linkedAttributes[1].value)).toEqual(deletedTarget);
    expect(response.ndrSize).toBeGreaterThan(195);
  });


  it('matches an independent NDR32 golden vector for one DsReplicaLinkedAttribute',()=>{
    const source={
      guid:'bbbbbbbb-2222-3333-4444-555555555555',
      sid:'S-1-5-21-100-200-300-513',
      dn:'CN=G,DC=x'
    };
    const target={
      guid:'cccccccc-2222-3333-4444-555555555555',
      sid:'S-1-5-21-100-200-300-1101',
      dn:'CN=A,DC=x'
    };
    const encoded=encodeDsGetNCChangesResponse6({
      sourceDsaGuid:'33333333-2222-3333-4444-555555555555',
      sourceDsaInvocationId:'55555555-2222-3333-4444-555555555555',
      usnvecFrom:{usnHighObjUpdate:1n,usnReserved:0n,usnHighPropUpdate:3n},
      usnvecTo:{usnHighObjUpdate:7n,usnReserved:0n,usnHighPropUpdate:7n},
      extendedRet:0,
      status:0,
      namingContext:{
        guid:'aaaaaaaa-2222-3333-4444-555555555555',
        sid:'',
        dn:'DC=x'
      },
      linkedAttributes:[{
        identifier:source,
        oid:'2.5.4.31',
        value:Uint8Array.from([
          0x4c,0x00,0x00,0x00,0x1c,0x00,0x00,0x00,
          0xcc,0xcc,0xcc,0xcc,0x22,0x22,0x33,0x33,
          0x44,0x44,0x55,0x55,0x55,0x55,0x55,0x55,
          0x01,0x05,0x00,0x00,0x00,0x00,0x00,0x05,
          0x15,0x00,0x00,0x00,0x64,0x00,0x00,0x00,
          0xc8,0x00,0x00,0x00,0x2c,0x01,0x00,0x00,
          0x4d,0x04,0x00,0x00,0x09,0x00,0x00,0x00,
          0x43,0x00,0x4e,0x00,0x3d,0x00,0x41,0x00,
          0x2c,0x00,0x44,0x00,0x43,0x00,0x3d,0x00,
          0x78,0x00,0x00,0x00
        ]),
        flags:1,
        originatingAddTime:11644473603n,
        metadata:{
          version:1,
          timeChanged:11644473604n,
          originatingInvocationId:'55555555-2222-3333-4444-555555555555',
          originatingUsn:4n
        }
      }],
      moreData:false
    });
    const expectedHex=[
      '060000000000000033333333222233334444555555555555555555552222333344445555555555550000020000000000',
      '010000000000000000000000000000000300000000000000070000000000000000000000000000000700000000000000',
      '00000000010000000400020000000000000000000f020000000000000000000000000000000000000100000008000200',
      '00000000050000004400000000000000aaaaaaaa22223333444455555555555500000000000000000000000000000000',
      '00000000000000000000000004000000440043003d007800000000000100000000000000020000000c00020001000000',
      '100002001f0000004c000000140002000100000000000000039110b6020000000100000000000000049110b602000000',
      '55555555222233334444555555555555040000000000000002000000550400000a0000004c0000001c000000bbbbbbbb',
      '22223333444455555555555501050000000000051500000064000000c80000002c010000010200000900000043004e00',
      '3d0047002c00440043003d00780000004c0000004c0000001c000000cccccccc22223333444455555555555501050000',
      '000000051500000064000000c80000002c0100004d0400000900000043004e003d0041002c00440043003d0078000000',
      '00000000'
    ].join('');
    const expected=Uint8Array.from(expectedHex.match(/../g)!.map(byte=>Number.parseInt(byte,16)));
    expect(encoded).toEqual(expected);
    const response=decodeDsGetNCChangesResponse6(expected);
    expect(response.objectCount).toBe(0);
    expect(response.ncLinkedAttributesCount).toBe(0);
    expect(response.linkedAttributeCount).toBe(1);
    expect(response.linkedAttributes[0]).toMatchObject({
      identifier:source,
      oid:'2.5.4.31',
      flags:1,
      originatingAddTime:11644473603n,
      metadata:{
        version:1,
        timeChanged:11644473604n,
        originatingInvocationId:'55555555-2222-3333-4444-555555555555',
        originatingUsn:4n
      }
    });
    expect(decodeDsReplicaObjectIdentifier3(response.linkedAttributes[0].value)).toEqual(target);
  });

  it('encodes a no-SID object DSNAME with a zero SID slot',()=>{
    const object={
      identifier:{
        guid:'88888888-2222-3333-4444-555555555555',
        sid:'',
        dn:'OU=People,DC=corp,DC=example,DC=test'
      },
      flags:1,
      isNamingContextPrefix:false,
      attributes:[]
    };
    const encoded=encodeDsGetNCChangesResponse6({
      sourceDsaGuid:'33333333-2222-3333-4444-555555555555',
      sourceDsaInvocationId:'55555555-2222-3333-4444-555555555555',
      usnvecFrom:request.highWatermark,
      usnvecTo:request.highWatermark,
      extendedRet:0,
      status:0,
      namingContext:request.namingContext,
      objects:[object]
    });
    const response=decodeDsGetNCChangesResponse6(encoded);
    expect(response.objects[0].identifier.sid).toBe('');
  });

  it('rejects non-empty optional request vectors until their NDR referents are implemented',()=>{
    const encoded=encodeDsGetNCChangesRequest10(handle,request);
    const bad=encoded.slice();
    bad[encoded.length-52]=1; // non-NULL uptodateness_vector pointer
    expect(()=>decodeDsGetNCChangesRequest10(bad)).toThrow();
  });
});
