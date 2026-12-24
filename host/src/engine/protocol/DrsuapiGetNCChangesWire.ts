import { NdrReader, NdrWriter } from './RpcWire';
import type { DrsuapiPolicyHandle } from './DrsuapiWire';

export const DRSUAPI_GET_CHANGES_RIGHT_GUID = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2';
export const DRSUAPI_GET_CHANGES_ALL_RIGHT_GUID = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2';
export const DRSUAPI_GET_CHANGES_REQUEST_LEVEL = 10;
export const DRSUAPI_GET_CHANGES_REPLY_LEVEL = 6;

export interface DrsuapiReplicaObjectIdentifier {
  guid: string;
  sid: string;
  dn: string;
}

export interface DrsuapiHighWatermark {
  usnHighObjUpdate: bigint;
  usnReserved: bigint;
  usnHighPropUpdate: bigint;
}

export interface DrsuapiGetNCChangesRequest10 {
  destinationDsaGuid: string;
  sourceDsaInvocationId: string;
  namingContext: DrsuapiReplicaObjectIdentifier;
  highWatermark: DrsuapiHighWatermark;
  replicaFlags: number;
  maxObjectCount: number;
  maxNdrSize: number;
  extendedOp: number;
  fsmoInfo: bigint;
  moreFlags: number;
}

export interface DrsuapiGetNCChangesResponse6 {
  level: 6;
  sourceDsaGuid: string;
  sourceDsaInvocationId: string;
  usnvecFrom: DrsuapiHighWatermark;
  usnvecTo: DrsuapiHighWatermark;
  extendedRet: number;
  objectCount: number;
  ndrSize: number;
  moreData: boolean;
  ncObjectCount: number;
  ncValueCount: number;
  valueCount: number;
  drsError: number;
  status: number;
}

function check(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function validUint32(value: number): boolean {
  return Number.isInteger(value) && value >= 0 && value <= 0xffffffff;
}

function writeGuid(writer: NdrWriter, value: string): void {
  check(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value),
    'Invalid DRSUAPI GUID.');
  const [a,b,c,d,e] = value.split('-');
  writer.u32(Number.parseInt(a,16));
  writer.u16(Number.parseInt(b,16));
  writer.u16(Number.parseInt(c,16));
  writer.bytes(Uint8Array.from((d+e).match(/../g)!.map(part=>Number.parseInt(part,16))));
}

function readGuid(reader: NdrReader): string {
  const a=reader.u32().toString(16).padStart(8,'0');
  const b=reader.u16().toString(16).padStart(4,'0');
  const c=reader.u16().toString(16).padStart(4,'0');
  const tail=[...reader.bytes(8)].map(value=>value.toString(16).padStart(2,'0')).join('');
  return [a,b,c,tail.slice(0,4),tail.slice(4)].join('-');
}

function writeSid28(writer: NdrWriter, value: string): void {
  const parts=value.split('-');
  check(parts.length>=4 && parts.length<=8 && parts[0].toUpperCase()==='S',
    'Invalid DRSUAPI object SID.');
  const revision=Number(parts[1]);
  const authority=BigInt(parts[2]);
  const subAuthorities=parts.slice(3).map(part=>Number(part));
  check(Number.isInteger(revision) && revision>=0 && revision<=255
    && authority>=0n && authority<=0xffffffffffffn
    && subAuthorities.length<=5
    && subAuthorities.every(part=>Number.isInteger(part)&&part>=0&&part<=0xffffffff),
  'Invalid DRSUAPI object SID.');
  writer.u8(revision);
  writer.u8(subAuthorities.length);
  for(let shift=40;shift>=0;shift-=8) writer.u8(Number((authority>>BigInt(shift))&0xffn));
  for(let i=0;i<5;i++) writer.u32(subAuthorities[i]??0);
}

function readSid28(reader: NdrReader): string {
  const revision=reader.u8();
  const count=reader.u8();
  check(count<=5,'Invalid DRSUAPI SID sub-authority count.');
  const authorityBytes=reader.bytes(6);
  let authority=0n;
  for(const byte of authorityBytes) authority=(authority<<8n)|BigInt(byte);
  const subAuthorities=Array.from({length:5},()=>reader.u32());
  return ['S',String(revision),authority.toString(),...subAuthorities.slice(0,count).map(String)].join('-');
}

function writeObjectIdentifier(writer: NdrWriter, value: DrsuapiReplicaObjectIdentifier): void {
  check(typeof value.dn==='string' && value.dn.length<=32768 && !value.dn.includes('\0'),
    'Invalid DRSUAPI naming context DN.');
  const inner=new NdrWriter();
  // DSNAME ends in a conformant UTF-16 array. NDR32 moves its maximum
  // element count to the beginning of the containing structure.
  inner.u32(value.dn.length+1);
  inner.u32(0); // structLen, patched below
  inner.u32(28);
  writeGuid(inner,value.guid);
  writeSid28(inner,value.sid);
  inner.u32(value.dn.length);
  for(let i=0;i<value.dn.length;i++) inner.u16(value.dn.charCodeAt(i));
  inner.u16(0);
  inner.align(4);
  const bytes=inner.finish();
  new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength).setUint32(4,bytes.length-4,true);
  writer.bytes(bytes);
}

function readObjectIdentifier(reader: NdrReader): DrsuapiReplicaObjectIdentifier {
  const start=reader.remaining;
  const dnArrayCount=reader.u32();
  const ndrSize=reader.u32();
  const sidSize=reader.u32();
  check(sidSize===28,'Unsupported DRSUAPI SID structure size.');
  const guid=readGuid(reader);
  const sid=readSid28(reader);
  const dnLength=reader.u32();
  check(dnLength<=32768,'DRSUAPI naming context DN exceeds the limit.');
  check(dnArrayCount===dnLength+1,'DRSUAPI naming context DN array count mismatch.');
  let dn='';
  for(let i=0;i<dnLength;i++) {
    const code=reader.u16();
    check(code!==0,'Embedded NUL in DRSUAPI naming context DN.');
    dn+=String.fromCharCode(code);
  }
  check(reader.u16()===0,'Missing DRSUAPI naming context DN terminator.');
  reader.align(4);
  check(start-reader.remaining-4===ndrSize,'DRSUAPI object identifier size mismatch.');
  return {guid,sid,dn};
}

function writeHighWatermark(writer:NdrWriter,value:DrsuapiHighWatermark):void {
  writer.u64(value.usnHighObjUpdate);
  writer.u64(value.usnReserved);
  writer.u64(value.usnHighPropUpdate);
}

function readHighWatermark(reader:NdrReader):DrsuapiHighWatermark {
  return {
    usnHighObjUpdate:reader.u64(),
    usnReserved:reader.u64(),
    usnHighPropUpdate:reader.u64()
  };
}

/** NDR32 DsGetNCChanges request level 10 with empty optional vectors and prefix map. */
export function encodeDsGetNCChangesRequest10(
  bindHandle:DrsuapiPolicyHandle,
  value:DrsuapiGetNCChangesRequest10
):Uint8Array {
  check(validUint32(bindHandle.type),'Invalid DRSUAPI bind handle type.');
  check(validUint32(value.replicaFlags)&&validUint32(value.maxObjectCount)
    &&validUint32(value.maxNdrSize)&&validUint32(value.extendedOp)&&validUint32(value.moreFlags),
  'Invalid DRSUAPI GetNCChanges scalar field.');
  const writer=new NdrWriter();
  writer.u32(bindHandle.type);
  writeGuid(writer,bindHandle.uuid);
  writer.u32(DRSUAPI_GET_CHANGES_REQUEST_LEVEL);
  writer.align(8);
  writeGuid(writer,value.destinationDsaGuid);
  writeGuid(writer,value.sourceDsaInvocationId);
  // The naming_context parameter is a [ref] pointer and is encoded inline.
  writeObjectIdentifier(writer,value.namingContext);
  writeHighWatermark(writer,value.highWatermark);
  writer.u32(0); // uptodateness_vector: NULL unique pointer
  writer.u32(value.replicaFlags);
  writer.u32(value.maxObjectCount);
  writer.u32(value.maxNdrSize);
  writer.u32(value.extendedOp);
  writer.u64(value.fsmoInfo);
  writer.u32(0); // partial_attribute_set
  writer.u32(0); // partial_attribute_set_ex
  writer.u32(0); // mapping_ctr.num_mappings
  writer.u32(0); // mapping_ctr.mappings
  writer.u32(value.moreFlags);
  return writer.finish();
}

export interface DecodedDsGetNCChangesRequest10 {
  bindHandle:DrsuapiPolicyHandle;
  request:DrsuapiGetNCChangesRequest10;
}

export function decodeDsGetNCChangesRequest10(data:Uint8Array):DecodedDsGetNCChangesRequest10 {
  const reader=new NdrReader(data);
  const bindHandle={type:reader.u32(),uuid:readGuid(reader)};
  check(reader.u32()===DRSUAPI_GET_CHANGES_REQUEST_LEVEL,'Unsupported DRSUAPI GetNCChanges request level.');
  reader.align(8);
  const destinationDsaGuid=readGuid(reader);
  const sourceDsaInvocationId=readGuid(reader);
  const namingContext=readObjectIdentifier(reader);
  const highWatermark=readHighWatermark(reader);
  const uptodatenessPointer=reader.u32();
  const replicaFlags=reader.u32();
  const maxObjectCount=reader.u32();
  const maxNdrSize=reader.u32();
  const extendedOp=reader.u32();
  const fsmoInfo=reader.u64();
  const partialAttributeSetPointer=reader.u32();
  const partialAttributeSetExPointer=reader.u32();
  const mappingCount=reader.u32();
  const mappingPointer=reader.u32();
  const moreFlags=reader.u32();
  check(uptodatenessPointer===0 && partialAttributeSetPointer===0
    && partialAttributeSetExPointer===0 && mappingCount===0 && mappingPointer===0,
  'DRSUAPI GetNCChanges optional vectors and prefix mappings are not supported yet.');
  reader.finish();
  return {
    bindHandle,
    request:{
      destinationDsaGuid,sourceDsaInvocationId,namingContext,highWatermark,
      replicaFlags,maxObjectCount,maxNdrSize,extendedOp,fsmoInfo,moreFlags
    }
  };
}

/** Valid empty level-6 error response. No object or linked-value pointers are emitted. */
export function encodeDsGetNCChangesResponse6(value:{
  sourceDsaGuid:string;
  sourceDsaInvocationId:string;
  usnvecFrom:DrsuapiHighWatermark;
  usnvecTo:DrsuapiHighWatermark;
  extendedRet:number;
  status:number;
}):Uint8Array {
  const writer=new NdrWriter();
  writer.u32(DRSUAPI_GET_CHANGES_REPLY_LEVEL);
  writer.align(8);
  const ctrStart=writer.offset;
  writeGuid(writer,value.sourceDsaGuid);
  writeGuid(writer,value.sourceDsaInvocationId);
  writer.u32(0); // pNC
  writeHighWatermark(writer,value.usnvecFrom);
  writeHighWatermark(writer,value.usnvecTo);
  writer.u32(0); // uptodateness_vector
  writer.u32(0); // mapping_ctr.num_mappings
  writer.u32(0); // mapping_ctr.mappings
  writer.u32(value.extendedRet);
  writer.u32(0); // cNumObjects
  const ndrSizeOffset=writer.offset;
  writer.u32(0); // cNumBytes / NDR size field, patched after the fixed response
  writer.u32(0); // pObjects
  writer.u32(0); // more_data
  writer.u32(0); // cNumNcSizeObjects
  writer.u32(0); // cNumNcSizeValues
  writer.u32(0); // cNumValues
  writer.u32(0); // rgValues
  writer.u32(value.status); // dwDRSError
  const ctrEnd=writer.offset;
  const prefix=writer.finish();
  // Samba's DRSUAPI IDL models this wire slot as
  // ndr_size(DsGetNCChangesCtr6) + 55, including the empty response case.
  new DataView(prefix.buffer,prefix.byteOffset,prefix.byteLength)
    .setUint32(ndrSizeOffset,ctrEnd-ctrStart+55,true);
  const result=new Uint8Array(prefix.length+4);
  result.set(prefix);
  new DataView(result.buffer).setUint32(prefix.length,value.status,true);
  return result;
}

export function decodeDsGetNCChangesResponse6(data:Uint8Array):DrsuapiGetNCChangesResponse6 {
  const reader=new NdrReader(data);
  const level=reader.u32();
  check(level===DRSUAPI_GET_CHANGES_REPLY_LEVEL,'Unsupported DRSUAPI GetNCChanges response level.');
  reader.align(8);
  const sourceDsaGuid=readGuid(reader);
  const sourceDsaInvocationId=readGuid(reader);
  const namingContextPointer=reader.u32();
  check(namingContextPointer===0,'DRSUAPI error response unexpectedly returned a naming context pointer.');
  const usnvecFrom=readHighWatermark(reader);
  const usnvecTo=readHighWatermark(reader);
  const uptodatenessPointer=reader.u32();
  const mappingCount=reader.u32();
  const mappingPointer=reader.u32();
  const extendedRet=reader.u32();
  const objectCount=reader.u32();
  const ndrSize=reader.u32();
  const firstObjectPointer=reader.u32();
  const moreData=reader.u32()!==0;
  const ncObjectCount=reader.u32();
  const ncValueCount=reader.u32();
  const valueCount=reader.u32();
  const linkedAttributesPointer=reader.u32();
  const drsError=reader.u32();
  const status=reader.u32();
  check(uptodatenessPointer===0 && mappingCount===0 && mappingPointer===0
    && firstObjectPointer===0 && linkedAttributesPointer===0,
  'DRSUAPI response contains unsupported optional pointers.');
  reader.finish();
  return {
    level:6,sourceDsaGuid,sourceDsaInvocationId,usnvecFrom,usnvecTo,
    extendedRet,objectCount,ndrSize,moreData,ncObjectCount,ncValueCount,
    valueCount,drsError,status
  };
}
