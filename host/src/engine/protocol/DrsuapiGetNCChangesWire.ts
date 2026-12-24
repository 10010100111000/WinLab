import { NdrReader, NdrWriter } from './RpcWire';
import { DRSUAPI_WERROR, type DrsuapiPolicyHandle } from './DrsuapiWire';

export const DRSUAPI_GET_CHANGES_RIGHT_GUID = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2';
export const DRSUAPI_GET_CHANGES_ALL_RIGHT_GUID = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2';
export const DRSUAPI_GET_CHANGES_REQUEST_LEVEL = 10;
export const DRSUAPI_GET_CHANGES_REPLY_LEVEL = 6;
export const DRSUAPI_DS_REPLICA_OBJECT_FROM_MASTER = 0x00000001;

export interface DrsuapiReplicaObjectIdentifier {
  guid: string;
  /** Empty for directory objects which do not have an objectSid. */
  sid: string;
  dn: string;
}

export interface DrsuapiPropertyMetaDataExt {
  version: number;
  /** DSTIME: seconds since 1601-01-01 UTC. */
  timeChanged: bigint;
  originatingInvocationId: string;
  originatingUsn: bigint;
}

export interface DrsuapiReplicaAttribute {
  oid: string;
  values: Uint8Array[];
  /** String(Object-Identifier) values, mapped through the response PrefixTable as ATTRTYP. */
  oidValues?: string[];
  metadata: DrsuapiPropertyMetaDataExt;
}

export interface DrsuapiReplicaObject {
  identifier: DrsuapiReplicaObjectIdentifier;
  /** DRSUAPI_DS_REPLICA_OBJECT_* flags; this slice emits FROM_MASTER only. */
  flags: number;
  isNamingContextPrefix: boolean;
  parentGuid?: string;
  attributes: DrsuapiReplicaAttribute[];
}

export interface DrsuapiLinkedAttribute {
  /** Source object that owns the linked attribute (for member, the group). */
  identifier: DrsuapiReplicaObjectIdentifier;
  oid: string;
  /** NDR32 DsReplicaObjectIdentifier3 blob for the target object. */
  value: Uint8Array;
  /** DRSUAPI_DS_LINKED_ATTRIBUTE_FLAG_ACTIVE; zero represents a tombstone. */
  flags: number;
  originatingAddTime: bigint;
  metadata: DrsuapiPropertyMetaDataExt;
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
  /** OIDs requested through pPartialAttrSet. Omit to request all attributes. */
  partialAttributeSet?: string[];
  /** OIDs requested through pPartialAttrSetEx1. The current Host rejects this form. */
  partialAttributeSetEx?: string[];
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
  ncLinkedAttributesCount: number;
  linkedAttributeCount: number;
  drsError: number;
  status: number;
  namingContext?: DrsuapiReplicaObjectIdentifier;
  objects: DrsuapiReplicaObject[];
  linkedAttributes: DrsuapiLinkedAttribute[];
}

function check(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function validUint32(value: number): boolean {
  return Number.isInteger(value) && value >= 0 && value <= 0xffffffff;
}

interface DrsuapiPrefixEntry {
  index: number;
  prefix: Uint8Array;
}

interface DrsuapiOidTable {
  entries: DrsuapiPrefixEntry[];
  attributeTypes: number[];
}

function encodeOidSubIdentifier(value: number): number[] {
  check(Number.isSafeInteger(value) && value >= 0 && value <= 0x7fffffff,
    'DRSUAPI OID arc is outside the supported range.');
  const bytes = [value & 0x7f];
  let remaining = Math.floor(value / 128);
  while (remaining > 0) {
    bytes.unshift((remaining & 0x7f) | 0x80);
    remaining = Math.floor(remaining / 128);
  }
  return bytes;
}

function oidToBer(value: string): number[] {
  const arcs = value.split('.').map(part => Number(part));
  check(arcs.length >= 3 && arcs.every(part => Number.isSafeInteger(part) && part >= 0),
    'Invalid DRSUAPI attribute OID.');
  check(arcs[0] <= 2 && (arcs[0] === 2 || arcs[1] <= 39),
    'Invalid first two DRSUAPI OID arcs.');
  const bytes = encodeOidSubIdentifier(arcs[0] * 40 + arcs[1]);
  for (const arc of arcs.slice(2)) bytes.push(...encodeOidSubIdentifier(arc));
  return bytes;
}

function berToOid(bytes: readonly number[]): string {
  check(bytes.length >= 2, 'Invalid DRSUAPI BER OID prefix.');
  const arcs: number[] = [];
  let current = 0;
  for (const byte of bytes) {
    current = current * 128 + (byte & 0x7f);
    check(Number.isSafeInteger(current) && current <= 0x7fffffff,
      'DRSUAPI BER OID arc is outside the supported range.');
    if ((byte & 0x80) === 0) {
      arcs.push(current);
      current = 0;
    }
  }
  check(current === 0 && arcs.length >= 2, 'Truncated DRSUAPI BER OID.');
  const first = arcs.shift()!;
  const firstArc = Math.min(2, Math.floor(first / 40));
  const secondArc = first - firstArc * 40;
  return [firstArc, secondArc, ...arcs].join('.');
}

function buildOidTable(oids: readonly string[]): DrsuapiOidTable {
  check(new Set(oids).size === oids.length, 'Duplicate OID in DRSUAPI partial attribute set.');
  const entries: DrsuapiPrefixEntry[] = [];
  const prefixIndexes = new Map<string, number>();
  const attributeTypes = oids.map(oid => {
    const binary = oidToBer(oid);
    const lastArc = Number(oid.slice(oid.lastIndexOf('.') + 1));
    check(lastArc <= 0x7fffffff, 'DRSUAPI OID final arc is too large.');
    const suffixLength = lastArc < 128 ? 1 : 2;
    check(binary.length > suffixLength, 'DRSUAPI OID has no encodable prefix.');
    const prefix = binary.slice(0, binary.length - suffixLength);
    const prefixKey = prefix.map(byte => byte.toString(16).padStart(2, '0')).join('');
    let index = prefixIndexes.get(prefixKey);
    if (index === undefined) {
      index = entries.length;
      check(index <= 0xffff, 'DRSUAPI prefix table is too large.');
      prefixIndexes.set(prefixKey, index);
      entries.push({ index, prefix: Uint8Array.from(prefix) });
    }
    const lowerWord = (lastArc % 16384) + (lastArc >= 16384 ? 0x8000 : 0);
    return (index * 0x10000) + lowerWord;
  });
  return { entries, attributeTypes };
}

function oidFromAttributeType(attributeType: number, entries: readonly DrsuapiPrefixEntry[]): string {
  check(validUint32(attributeType), 'Invalid DRSUAPI ATTRTYP.');
  const index = attributeType >>> 16;
  const lowerWord = attributeType & 0xffff;
  const entry = entries.find(item => item.index === index);
  check(!!entry, 'DRSUAPI ATTRTYP references an unknown prefix index.');
  let suffix: number[];
  if (lowerWord < 128) {
    suffix = [lowerWord];
  } else {
    const last = lowerWord >= 0x8000 ? lowerWord - 0x8000 : lowerWord;
    suffix = [Math.floor(last / 128) % 128 + 0x80, last % 128];
  }
  return berToOid([...entry.prefix, ...suffix]);
}

function writeUniquePointer(
  writer: NdrWriter,
  deferred: Array<() => void>,
  nextReferent: { value: number },
  writeReferent?: () => void
): void {
  if (!writeReferent) {
    writer.u32(0);
    return;
  }
  writer.u32(nextReferent.value);
  nextReferent.value += 4;
  deferred.push(writeReferent);
}

function flushDeferred(deferred: Array<() => void>): void {
  for (let index = 0; index < deferred.length; index++) deferred[index]();
}

function writePartialAttributeSetReferent(
  writer: NdrWriter,
  attributeTypes: readonly number[]
): void {
  // The conformant array maximum count precedes the containing structure.
  writer.u32(attributeTypes.length);
  writer.u32(1); // dwVersion
  writer.u32(0); // dwReserved1
  writer.u32(attributeTypes.length);
  for (const attributeType of attributeTypes) writer.u32(attributeType);
}

function writePrefixTableReferent(
  writer: NdrWriter,
  deferred: Array<() => void>,
  nextReferent: { value: number },
  entries: readonly DrsuapiPrefixEntry[]
): void {
  writeUniquePointer(writer, deferred, nextReferent, entries.length ? () => {
    writer.u32(entries.length); // conformant array maximum count
    for (const entry of entries) {
      writer.u32(entry.index);
      writer.u32(entry.prefix.length);
      writeUniquePointer(writer, deferred, nextReferent, () => {
        writer.u32(entry.prefix.length);
        writer.bytes(entry.prefix);
      });
    }
  } : undefined);
}

function readPartialAttributeSetReferent(reader: NdrReader): number[] {
  const maximumCount = reader.u32();
  const version = reader.u32();
  const reserved = reader.u32();
  const count = reader.u32();
  check(version === 1 && reserved === 0 && count >= 1 && count <= 65536
    && maximumCount === count, 'Invalid DRSUAPI partial attribute set.');
  return Array.from({ length: count }, () => reader.u32());
}



function writeAttributeValueArrayReferent(
  writer:NdrWriter,
  deferred:Array<() => void>,
  nextReferent:{value:number},
  values:readonly Uint8Array[]
):void {
  check(values.length<=1_000_000,'DRSUAPI attribute has too many values.');
  writer.u32(values.length); // conformant array maximum count
  for(const value of values) {
    check(value.length<=26_214_400,'DRSUAPI attribute value exceeds the protocol limit.');
    writer.u32(value.length);
    writeUniquePointer(writer,deferred,nextReferent,value.length
      ? ()=>{writer.u32(value.length);writer.bytes(value);}
      : undefined);
  }
}

function writeAttributeArrayReferent(
  writer:NdrWriter,
  deferred:Array<() => void>,
  nextReferent:{value:number},
  attributes:readonly DrsuapiReplicaAttribute[],
  attributeTypes:ReadonlyMap<string,number>
):void {
  check(attributes.length<=1_048_576,'DRSUAPI object has too many attributes.');
  writer.u32(attributes.length);
  for(const attribute of attributes) {
    const attributeType=attributeTypes.get(attribute.oid);
    check(attributeType!==undefined,'DRSUAPI response attribute is missing from its prefix table.');
    check(validUint32(attribute.metadata.version) && attribute.metadata.version>0,
      'Invalid DRSUAPI property metadata version.');
    check(!attribute.oidValues || attribute.oid==='2.5.4.0',
      'DRSUAPI String(Object-Identifier) values are supported only for objectClass.');
    check(!attribute.oidValues || attribute.values.length===0,
      'DRSUAPI OID values cannot be mixed with pre-encoded attribute values.');
    const values=attribute.oidValues
      ? attribute.oidValues.map(oid=>{
        const valueType=attributeTypes.get(oid);
        check(valueType!==undefined,'DRSUAPI object-class value is missing from its prefix table.');
        const bytes=new Uint8Array(4);
        new DataView(bytes.buffer).setUint32(0,valueType,true);
        return bytes;
      })
      : attribute.values;
    writer.u32(attributeType);
    writer.u32(values.length);
    writeUniquePointer(writer,deferred,nextReferent,values.length
      ? ()=>writeAttributeValueArrayReferent(writer,deferred,nextReferent,values)
      : undefined);
  }
}

function writePropertyMetaDataVectorReferent(
  writer:NdrWriter,
  attributes:readonly DrsuapiReplicaAttribute[]
):void {
  writer.u32(attributes.length); // conformant array maximum count
  writer.u32(attributes.length); // cNumProps
  for(const attribute of attributes) {
    writer.u32(attribute.metadata.version);
    writer.u64(attribute.metadata.timeChanged);
    writeGuid(writer,attribute.metadata.originatingInvocationId);
    writer.u64(attribute.metadata.originatingUsn);
  }
}

function writeReplicaObjectReferent(
  writer:NdrWriter,
  deferred:Array<() => void>,
  nextReferent:{value:number},
  objects:readonly DrsuapiReplicaObject[],
  index:number,
  attributeTypes:ReadonlyMap<string,number>
):void {
  const object=objects[index];
  // REPLENTINFLIST is a linked list. Queue the next node before this node's
  // nested pointers, matching NDR deferred-pointer order.
  writeUniquePointer(writer,deferred,nextReferent,index+1<objects.length
    ? ()=>writeReplicaObjectReferent(writer,deferred,nextReferent,objects,index+1,attributeTypes)
    : undefined);
  writeUniquePointer(writer,deferred,nextReferent,()=>writeObjectIdentifier(writer,object.identifier));
  check(object.flags === DRSUAPI_DS_REPLICA_OBJECT_FROM_MASTER,
    'Unsupported DRSUAPI replica object flags.');
  writer.u32(object.flags); // ENTINF.ulFlags
  writer.u32(object.attributes.length);
  writeUniquePointer(writer,deferred,nextReferent,object.attributes.length
    ? ()=>writeAttributeArrayReferent(writer,deferred,nextReferent,object.attributes,attributeTypes)
    : undefined);
  writer.u32(object.isNamingContextPrefix?1:0);
  writeUniquePointer(writer,deferred,nextReferent,object.parentGuid
    ? ()=>writeGuid(writer,object.parentGuid!)
    : undefined);
  writeUniquePointer(writer,deferred,nextReferent,object.attributes.length
    ? ()=>writePropertyMetaDataVectorReferent(writer,object.attributes)
    : undefined);
}

interface DecodedAttributeHeader {
  oid:string;
  valueCount:number;
  values:Uint8Array[];
  metadata:DrsuapiPropertyMetaDataExt;
}

function readPropertyMetaDataVectorReferent(
  reader:NdrReader,
  expectedCount:number
):DrsuapiPropertyMetaDataExt[] {
  const maximumCount=reader.u32();
  const count=reader.u32();
  check(maximumCount===expectedCount && count===expectedCount,
    'DRSUAPI property metadata count does not match the attribute count.');
  const metadata:DrsuapiPropertyMetaDataExt[]=[];
  for(let i=0;i<count;i++) {
    metadata.push({
      version:reader.u32(),
      timeChanged:reader.u64(),
      originatingInvocationId:readGuid(reader),
      originatingUsn:reader.u64()
    });
  }
  return metadata;
}

function readAttributeValueArrayReferent(
  reader:NdrReader,
  expectedCount:number,
  deferred:Array<() => void>
):Uint8Array[] {
  const maximumCount=reader.u32();
  check(maximumCount===expectedCount && maximumCount<=1_000_000,
    'DRSUAPI attribute value count mismatch.');
  const values:Array<Uint8Array>=[];
  const lengths:number[]=[];
  const pointers:number[]=[];
  for(let i=0;i<maximumCount;i++) {
    const length=reader.u32();
    const pointer=reader.u32();
    check(length<=26_214_400 && ((length===0)===(pointer===0)),
      'Invalid DRSUAPI attribute value pointer or length.');
    values.push(new Uint8Array(0));
    lengths.push(length);
    pointers.push(pointer);
  }
  for(let i=0;i<maximumCount;i++) {
    if(pointers[i]===0) continue;
    deferred.push(()=>{
      const byteCount=reader.u32();
      check(byteCount===lengths[i],'DRSUAPI attribute value conformant count mismatch.');
      values[i]=reader.bytes(byteCount);
    });
  }
  return values;
}

function readAttributeArrayReferent(
  reader:NdrReader,
  expectedCount:number,
  prefixEntries:readonly DrsuapiPrefixEntry[],
  deferred:Array<() => void>
):DecodedAttributeHeader[] {
  const maximumCount=reader.u32();
  check(maximumCount===expectedCount && maximumCount<=1_048_576,
    'DRSUAPI attribute count mismatch.');
  const attributes:DecodedAttributeHeader[]=[];
  for(let i=0;i<maximumCount;i++) {
    const attributeType=reader.u32();
    const valueCount=reader.u32();
    const pointer=reader.u32();
    check(valueCount<=1_000_000 && ((valueCount===0)===(pointer===0)),
      'Invalid DRSUAPI attribute value-block pointer.');
    const attribute:DecodedAttributeHeader={
      oid:oidFromAttributeType(attributeType,prefixEntries),
      valueCount,
      values:[],
      metadata:{version:0,timeChanged:0n,originatingInvocationId:'00000000-0000-0000-0000-000000000000',originatingUsn:0n}
    };
    attributes.push(attribute);
    if(pointer!==0) deferred.push(()=>{
      attribute.values=readAttributeValueArrayReferent(reader,valueCount,deferred);
    });
  }
  return attributes;
}

interface DecodedReplicaObjectInternal {
  identifier?:DrsuapiReplicaObjectIdentifier;
  flags:number;
  isNamingContextPrefix:boolean;
  parentGuid?:string;
  attributes:DecodedAttributeHeader[];
}

function readReplicaObjectReferent(
  reader:NdrReader,
  prefixEntries:readonly DrsuapiPrefixEntry[],
  deferred:Array<() => void>,
  objects:DecodedReplicaObjectInternal[],
  expectedCount:number
):void {
  const nextPointer=reader.u32();
  const namePointer=reader.u32();
  const objectFlags=reader.u32();
  const attributeCount=reader.u32();
  const attributePointer=reader.u32();
  const isNamingContextPrefix=reader.u32();
  const parentGuidPointer=reader.u32();
  const metadataPointer=reader.u32();
  check(namePointer!==0 && objectFlags===DRSUAPI_DS_REPLICA_OBJECT_FROM_MASTER
    && (isNamingContextPrefix===0 || isNamingContextPrefix===1),
    'Invalid DRSUAPI REPLENTINFLIST fixed fields.');
  check(attributeCount<=1_048_576
    && ((attributeCount===0)===(attributePointer===0))
    && ((attributeCount===0)===(metadataPointer===0)),
  'Invalid DRSUAPI attribute or metadata pointer.');
  const result:DecodedReplicaObjectInternal={
    flags:objectFlags,
    isNamingContextPrefix:isNamingContextPrefix===1,
    attributes:[]
  };
  objects.push(result);
  if(nextPointer!==0) {
    check(objects.length<expectedCount,'DRSUAPI object list contains more nodes than cNumObjects.');
    deferred.push(()=>readReplicaObjectReferent(reader,prefixEntries,deferred,objects,expectedCount));
  }
  deferred.push(()=>{result.identifier=readObjectIdentifier(reader);});
  if(attributePointer!==0) deferred.push(()=>{
    result.attributes=readAttributeArrayReferent(reader,attributeCount,prefixEntries,deferred);
  });
  if(parentGuidPointer!==0) deferred.push(()=>{result.parentGuid=readGuid(reader);});
  if(metadataPointer!==0) deferred.push(()=>{
    const metadata=readPropertyMetaDataVectorReferent(reader,attributeCount);
    check(result.attributes.length===attributeCount,
      'DRSUAPI property metadata arrived before its attribute array.');
    for(let index=0;index<attributeCount;index++) result.attributes[index].metadata=metadata[index];
  });
}


function writeLinkedAttributesReferent(
  writer:NdrWriter,
  deferred:Array<() => void>,
  nextReferent:{value:number},
  linkedAttributes:readonly DrsuapiLinkedAttribute[],
  attributeTypes:ReadonlyMap<string,number>
):void {
  check(linkedAttributes.length<=1_048_576,'DRSUAPI response has too many linked attributes.');
  writer.u32(linkedAttributes.length); // conformant array maximum count
  for(const linked of linkedAttributes) {
    writeUniquePointer(writer,deferred,nextReferent,
      ()=>writeObjectIdentifier(writer,linked.identifier));
    const attributeType=attributeTypes.get(linked.oid);
    check(attributeType!==undefined,'DRSUAPI linked attribute is missing from the prefix table.');
    check(linked.value.length>0 && linked.value.length<=26_214_400,
      'Invalid DRSUAPI linked-attribute value size.');
    check(linked.flags===0 || linked.flags===1,'Invalid DRSUAPI linked-attribute flags.');
    check(validUint32(linked.metadata.version) && linked.metadata.version>0,
      'Invalid DRSUAPI linked-attribute metadata version.');
    writer.u32(attributeType);
    writer.u32(linked.value.length); // DsAttributeValue.__ndr_size
    writeUniquePointer(writer,deferred,nextReferent,()=>{
      writer.u32(linked.value.length); // DATA_BLOB conformant count
      writer.bytes(linked.value);
    });
    writer.u32(linked.flags);
    writer.u64(linked.originatingAddTime);
    writer.u32(linked.metadata.version);
    writer.u64(linked.metadata.timeChanged);
    writeGuid(writer,linked.metadata.originatingInvocationId);
    writer.u64(linked.metadata.originatingUsn);
  }
}

interface DecodedLinkedAttributeInternal {
  identifier?:DrsuapiReplicaObjectIdentifier;
  attributeType:number;
  oid:string;
  value:Uint8Array;
  valueLength:number;
  valuePointer:number;
  flags:number;
  originatingAddTime:bigint;
  metadata:DrsuapiPropertyMetaDataExt;
}

function readLinkedAttributesReferent(
  reader:NdrReader,
  expectedCount:number,
  prefixEntries:readonly DrsuapiPrefixEntry[],
  deferred:Array<() => void>
):DecodedLinkedAttributeInternal[] {
  const maximumCount=reader.u32();
  check(maximumCount===expectedCount && maximumCount<=1_048_576,
    'DRSUAPI linked-attribute count mismatch.');
  const result:DecodedLinkedAttributeInternal[]=[];
  for(let index=0;index<maximumCount;index++) {
    const identifierPointer=reader.u32();
    const attributeType=reader.u32();
    const valueLength=reader.u32();
    const valuePointer=reader.u32();
    const flags=reader.u32();
    const originatingAddTime=reader.u64();
    const metadata:DrsuapiPropertyMetaDataExt={
      version:reader.u32(),
      timeChanged:reader.u64(),
      originatingInvocationId:readGuid(reader),
      originatingUsn:reader.u64()
    };
    check(identifierPointer!==0 && valuePointer!==0
      && valueLength>0 && valueLength<=26_214_400
      && (flags===0 || flags===1)
      && metadata.version>0,
    'Invalid DRSUAPI linked-attribute fixed fields.');
    const linked:DecodedLinkedAttributeInternal={
      attributeType,
      oid:'',
      value:new Uint8Array(0),
      valueLength,
      valuePointer,
      flags,
      originatingAddTime,
      metadata
    };
    result.push(linked);
    deferred.push(()=>{linked.identifier=readObjectIdentifier(reader);});
    deferred.push(()=>{
      const byteCount=reader.u32();
      check(byteCount===linked.valueLength,
        'DRSUAPI linked-attribute DATA_BLOB size mismatch.');
      linked.value=reader.bytes(byteCount);
    });
    // Prefix-table byte referents are queued before object/link nested
    // pointers; resolve ATTIDs only after those bytes have been populated.
    deferred.push(()=>{linked.oid=oidFromAttributeType(linked.attributeType,prefixEntries);});
  }
  return result;
}

function readPrefixTableReferentDeferred(
  reader:NdrReader,
  expectedCount:number,
  deferred:Array<() => void>
):DrsuapiPrefixEntry[] {
  if(expectedCount===0) return [];
  const maximumCount=reader.u32();
  check(maximumCount===expectedCount && maximumCount<=65536,
    'Invalid DRSUAPI schema prefix table count.');
  const entries:Array<{index:number;length:number;pointer:number;prefix:Uint8Array}>=[];
  for(let i=0;i<maximumCount;i++) {
    const index=reader.u32();
    const length=reader.u32();
    const pointer=reader.u32();
    check(length>=1 && length<=10000 && pointer!==0,
      'Invalid DRSUAPI schema prefix table entry.');
    entries.push({index,length,pointer,prefix:new Uint8Array(0)});
  }
  const indexes=new Set<number>();
  for(const entry of entries) {
    check(!indexes.has(entry.index),'Duplicate DRSUAPI prefix index.');
    indexes.add(entry.index);
  }
  const result:DrsuapiPrefixEntry[]=entries.map(({index})=>({index,prefix:new Uint8Array(0)}));
  for(let index=0;index<entries.length;index++) deferred.push(()=>{
    const byteCount=reader.u32();
    check(byteCount===entries[index].length,'DRSUAPI prefix byte count mismatch.');
    result[index].prefix=reader.bytes(byteCount);
  });
  const prefixes=new Set<string>();
  // Prefix bytes are deferred; uniqueness is checked after their referents are read.
  deferred.push(()=>{
    for(const entry of result) {
      const key=[...entry.prefix].map(byte=>byte.toString(16).padStart(2,'0')).join('');
      check(!prefixes.has(key),'Duplicate DRSUAPI prefix value.');
      prefixes.add(key);
    }
  });
  return result;
}

function readPrefixTableReferent(reader: NdrReader, expectedCount: number): DrsuapiPrefixEntry[] {
  if (expectedCount === 0) return [];
  const deferred:Array<() => void>=[];
  const entries=readPrefixTableReferentDeferred(reader,expectedCount,deferred);
  flushDeferred(deferred);
  return entries;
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
  inner.u32(value.sid ? 28 : 0);
  writeGuid(inner,value.guid);
  if (value.sid) writeSid28(inner,value.sid);
  else inner.bytes(new Uint8Array(28));
  inner.u32(value.dn.length);
  for(let i=0;i<value.dn.length;i++) inner.u16(value.dn.charCodeAt(i));
  inner.u16(0);
  inner.align(4);
  const bytes=inner.finish();
  new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength).setUint32(4,bytes.length-4,true);
  // A pointer referent may follow an odd-length byte-array referent (for
  // example, a short schema OID prefix). Align the DSNAME structure itself.
  writer.align(4);
  writer.bytes(bytes);
}


/** Encodes the DSNAME3 value carried inside a linked-attribute DATA_BLOB. */
export function encodeDsReplicaObjectIdentifier3(value:DrsuapiReplicaObjectIdentifier):Uint8Array {
  check(typeof value.dn==='string' && value.dn.length<=32768 && !value.dn.includes('\0'),
    'Invalid DRSUAPI linked-value target DN.');
  const inner=new NdrWriter();
  inner.u32(0); // __ndr_size, patched after serialization
  inner.u32(28); // __ndr_size_sid: dom_sid28 is a fixed 28-byte structure
  writeGuid(inner,value.guid);
  if(value.sid) writeSid28(inner,value.sid);
  else inner.bytes(new Uint8Array(28));
  inner.u32(value.dn.length);
  for(let index=0;index<value.dn.length;index++) inner.u16(value.dn.charCodeAt(index));
  inner.u16(0);
  inner.align(4);
  const bytes=inner.finish();
  // ndr_size_struct() includes the __ndr_size field itself (the sizing pass
  // suppresses recursive size calculation but still writes that 4-byte slot).
  new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength).setUint32(0,bytes.length,true);
  return bytes;
}

export function decodeDsReplicaObjectIdentifier3(data:Uint8Array):DrsuapiReplicaObjectIdentifier {
  const reader=new NdrReader(data);
  const ndrSize=reader.u32();
  const sidSize=reader.u32();
  check(sidSize===28,'Unsupported DRSUAPI DSNAME3 SID size.');
  const guid=readGuid(reader);
  const sidBytes=reader.bytes(28);
  const sid=sidBytes.every(byte=>byte===0)?'':readSid28(new NdrReader(sidBytes));
  const dnLength=reader.u32();
  check(dnLength<=32768,'DRSUAPI linked-value target DN exceeds the limit.');
  let dn='';
  for(let index=0;index<dnLength;index++) {
    const code=reader.u16();
    check(code!==0,'Embedded NUL in DRSUAPI linked-value target DN.');
    dn+=String.fromCharCode(code);
  }
  check(reader.u16()===0,'Missing DRSUAPI DSNAME3 DN terminator.');
  reader.align(4);
  check(data.length===ndrSize,'DRSUAPI DSNAME3 size mismatch.');
  reader.finish();
  return {guid,sid,dn};
}

function readObjectIdentifier(reader: NdrReader): DrsuapiReplicaObjectIdentifier {
  reader.align(4);
  const start=reader.remaining;
  const dnArrayCount=reader.u32();
  const ndrSize=reader.u32();
  const sidSize=reader.u32();
  check(sidSize===0 || sidSize===28,'Unsupported DRSUAPI SID structure size.');
  const guid=readGuid(reader);
  const sidBytes=reader.bytes(28);
  let sid='';
  if (sidSize===28) {
    const sidReader=new NdrReader(sidBytes);
    sid=readSid28(sidReader);
    sidReader.finish();
  } else {
    check(sidBytes.every(byte=>byte===0),'A DSNAME with no SID must contain a zero SID slot.');
  }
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

/** Encodes an Object(DS-DN) ATTRVAL payload as the hand-marshaled DSNAME structure. */
export function encodeDrsuapiDsName(value:DrsuapiReplicaObjectIdentifier):Uint8Array {
  check(typeof value.dn==='string' && value.dn.length<=32768 && !value.dn.includes('\0'),
    'Invalid DRSUAPI Object(DS-DN) value.');
  const inner=new NdrWriter();
  inner.u32(0); // structLen, patched to the complete DSNAME byte length
  inner.u32(value.sid ? 28 : 0);
  writeGuid(inner,value.guid);
  if(value.sid) writeSid28(inner,value.sid);
  else inner.bytes(new Uint8Array(28));
  inner.u32(value.dn.length);
  for(let index=0;index<value.dn.length;index++) inner.u16(value.dn.charCodeAt(index));
  inner.u16(0);
  const bytes=inner.finish();
  new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength).setUint32(0,bytes.length,true);
  return bytes;
}

/** Decodes the hand-marshaled DSNAME payload used by Object(DS-DN) ATTRVAL values. */
export function decodeDrsuapiDsName(data:Uint8Array):DrsuapiReplicaObjectIdentifier {
  const reader=new NdrReader(data);
  const structLen=reader.u32();
  const sidLen=reader.u32();
  check(sidLen===0 || sidLen===28,'Unsupported DRSUAPI Object(DS-DN) SID length.');
  const guid=readGuid(reader);
  const sidBytes=reader.bytes(28);
  let sid='';
  if(sidLen===28) {
    const sidReader=new NdrReader(sidBytes);
    sid=readSid28(sidReader);
    sidReader.finish();
  } else {
    check(sidBytes.every(byte=>byte===0),'A DSNAME without SID must contain a zero SID slot.');
  }
  const nameLen=reader.u32();
  check(nameLen<=32768,'DRSUAPI Object(DS-DN) DN exceeds the limit.');
  let dn='';
  for(let index=0;index<nameLen;index++) {
    const code=reader.u16();
    check(code!==0,'Embedded NUL in DRSUAPI Object(DS-DN) DN.');
    dn+=String.fromCharCode(code);
  }
  check(reader.u16()===0,'Missing DRSUAPI Object(DS-DN) DN terminator.');
  check(structLen===data.length,'DRSUAPI Object(DS-DN) DSNAME size mismatch.');
  reader.finish();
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

/** NDR32 DsGetNCChanges request level 10 with bounded partial attribute set support. */
export function encodeDsGetNCChangesRequest10(
  bindHandle:DrsuapiPolicyHandle,
  value:DrsuapiGetNCChangesRequest10
):Uint8Array {
  check(validUint32(bindHandle.type),'Invalid DRSUAPI bind handle type.');
  check(validUint32(value.replicaFlags)&&validUint32(value.maxObjectCount)
    &&validUint32(value.maxNdrSize)&&validUint32(value.extendedOp)&&validUint32(value.moreFlags),
  'Invalid DRSUAPI GetNCChanges scalar field.');
  check(!value.partialAttributeSetEx,
    'DRSUAPI partial attribute set Ex1 is not supported by this client.');
  const oidTable = value.partialAttributeSet ? buildOidTable(value.partialAttributeSet) : null;
  if (value.partialAttributeSet) {
    check(value.partialAttributeSet.length > 0 && value.partialAttributeSet.length <= 65536,
      'DRSUAPI partial attribute set must contain between 1 and 65536 OIDs.');
  }
  const writer=new NdrWriter();
  const deferred:Array<() => void>=[];
  const nextReferent={value:0x00020000};
  writer.u32(bindHandle.type);
  writeGuid(writer,bindHandle.uuid);
  writer.u32(DRSUAPI_GET_CHANGES_REQUEST_LEVEL);
  writer.align(8);
  writeGuid(writer,value.destinationDsaGuid);
  writeGuid(writer,value.sourceDsaInvocationId);
  // The naming_context parameter is a [ref] pointer and is encoded inline.
  writeObjectIdentifier(writer,value.namingContext);
  writeHighWatermark(writer,value.highWatermark);
  writer.u32(0); // pUpToDateVecDest: NULL unique pointer
  writer.u32(value.replicaFlags);
  writer.u32(value.maxObjectCount);
  writer.u32(value.maxNdrSize);
  writer.u32(value.extendedOp);
  writer.u64(value.fsmoInfo);
  writeUniquePointer(writer,deferred,nextReferent,oidTable
    ? () => writePartialAttributeSetReferent(writer,oidTable.attributeTypes)
    : undefined);
  writer.u32(0); // pPartialAttrSetEx1: unsupported, NULL
  writer.u32(oidTable?.entries.length || 0); // PrefixTableDest.PrefixCount
  writePrefixTableReferent(writer,deferred,nextReferent,oidTable?.entries || []);
  writer.u32(value.moreFlags);
  flushDeferred(deferred);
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
  const prefixCount=reader.u32();
  const prefixPointer=reader.u32();
  const moreFlags=reader.u32();
  check(uptodatenessPointer===0 && partialAttributeSetExPointer===0,
    'DRSUAPI GetNCChanges uptodateness and partial-attribute-set Ex1 vectors are not supported yet.');
  check((partialAttributeSetPointer===0) === (prefixCount===0 && prefixPointer===0),
    'DRSUAPI partial attribute set and destination prefix table are inconsistent.');

  let attributeTypes:number[]|null=null;
  if (partialAttributeSetPointer!==0) attributeTypes=readPartialAttributeSetReferent(reader);
  const prefixEntries=readPrefixTableReferent(reader,prefixCount);
  check((prefixPointer===0) === (prefixCount===0),
    'DRSUAPI schema prefix table pointer does not match its count.');
  const partialAttributeSet=attributeTypes?.map(value=>oidFromAttributeType(value,prefixEntries));
  reader.finish();
  return {
    bindHandle,
    request:{
      destinationDsaGuid,sourceDsaInvocationId,namingContext,highWatermark,
      replicaFlags,maxObjectCount,maxNdrSize,extendedOp,fsmoInfo,moreFlags,
      ...(partialAttributeSet ? {partialAttributeSet} : {})
    }
  };
}

/** Encodes an empty error response or a bounded REPLENTINFLIST success response. */
export function encodeDsGetNCChangesResponse6(value:{
  sourceDsaGuid:string;
  sourceDsaInvocationId:string;
  usnvecFrom:DrsuapiHighWatermark;
  usnvecTo:DrsuapiHighWatermark;
  extendedRet:number;
  status:number;
  namingContext?:DrsuapiReplicaObjectIdentifier;
  objects?:DrsuapiReplicaObject[];
  linkedAttributes?:DrsuapiLinkedAttribute[];
  ncLinkedAttributesCount?:number;
  moreData?:boolean;
}):Uint8Array {
  const objects=value.objects||[];
  const linkedAttributes=value.linkedAttributes||[];
  check(objects.length<=1_048_576,'DRSUAPI response has too many replicated objects.');
  check(linkedAttributes.length<=1_048_576
    && (value.ncLinkedAttributesCount===undefined
      || value.ncLinkedAttributesCount>=linkedAttributes.length),
  'Invalid DRSUAPI linked-attribute response counts.');
  check(value.status===DRSUAPI_WERROR.OK
    ? !!value.namingContext
    : objects.length===0 && linkedAttributes.length===0 && !value.namingContext,
  'DRSUAPI response status, naming context and object data are inconsistent.');
  const oids=[...new Set([
    ...objects.flatMap(object=>object.attributes.flatMap(attribute=>[
      attribute.oid,...(attribute.oidValues || [])
    ])),
    ...linkedAttributes.map(attribute=>attribute.oid)
  ])];
  const oidTable=buildOidTable(oids);
  const attributeTypes=new Map(oids.map((oid,index)=>[oid,oidTable.attributeTypes[index]]));
  const writer=new NdrWriter();
  const deferred:Array<() => void>=[];
  const nextReferent={value:0x00020000};
  writer.u32(DRSUAPI_GET_CHANGES_REPLY_LEVEL);
  writer.align(8);
  const ctrStart=writer.offset;
  writeGuid(writer,value.sourceDsaGuid);
  writeGuid(writer,value.sourceDsaInvocationId);
  writeUniquePointer(writer,deferred,nextReferent,value.namingContext
    ? ()=>writeObjectIdentifier(writer,value.namingContext!)
    : undefined);
  writeHighWatermark(writer,value.usnvecFrom);
  writeHighWatermark(writer,value.usnvecTo);
  writer.u32(0); // pUpToDateVecSrc: NULL
  writer.u32(oidTable.entries.length); // PrefixTableSrc.PrefixCount
  writePrefixTableReferent(writer,deferred,nextReferent,oidTable.entries);
  writer.u32(value.extendedRet);
  writer.u32(objects.length); // cNumObjects
  const ndrSizeOffset=writer.offset;
  writer.u32(0); // cNumBytes / NDR size field, patched below
  writeUniquePointer(writer,deferred,nextReferent,objects.length
    ? ()=>writeReplicaObjectReferent(writer,deferred,nextReferent,objects,0,attributeTypes)
    : undefined);
  writer.u32(value.moreData?1:0); // fMoreData
  writer.u32(0); // cNumNcSizeObjects
  writer.u32(value.ncLinkedAttributesCount ?? 0); // cNumNcSizeValues (only populated for DRS_GET_NC_SIZE)
  writer.u32(linkedAttributes.length); // linked_attributes_count
  writeUniquePointer(writer,deferred,nextReferent,linkedAttributes.length
    ? ()=>writeLinkedAttributesReferent(writer,deferred,nextReferent,linkedAttributes,attributeTypes)
    : undefined);
  writer.u32(value.status); // dwDRSError
  flushDeferred(deferred);
  // The RPC procedure return WERROR follows the deferred referents of the
  // output structure and is naturally 4-byte aligned by NDR.
  writer.align(4);
  const ctrEnd=writer.offset;
  writer.u32(value.status);
  const result=writer.finish();
  // Samba's DRSUAPI IDL models this wire slot as
  // ndr_size(DsGetNCChangesCtr6) + 55, including the empty response case.
  new DataView(result.buffer,result.byteOffset,result.byteLength)
    .setUint32(ndrSizeOffset,ctrEnd-ctrStart+55,true);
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
  const usnvecFrom=readHighWatermark(reader);
  const usnvecTo=readHighWatermark(reader);
  const uptodatenessPointer=reader.u32();
  const prefixCount=reader.u32();
  const prefixPointer=reader.u32();
  const extendedRet=reader.u32();
  const objectCount=reader.u32();
  const ndrSize=reader.u32();
  const firstObjectPointer=reader.u32();
  const moreData=reader.u32()!==0;
  const ncObjectCount=reader.u32();
  const ncLinkedAttributesCount=reader.u32();
  const linkedAttributeCount=reader.u32();
  const linkedAttributesPointer=reader.u32();
  const drsError=reader.u32();
  check(uptodatenessPointer===0
    && ((linkedAttributeCount===0)===(linkedAttributesPointer===0)),
  'DRSUAPI response contains unsupported uptodateness or inconsistent linked-value pointers.');
  check((firstObjectPointer===0)===(objectCount===0),
    'DRSUAPI response object pointer does not match cNumObjects.');
  check((prefixPointer===0)===(prefixCount===0),
    'DRSUAPI response prefix table pointer does not match PrefixCount.');
  check(objectCount<=1_048_576,'DRSUAPI response has too many replicated objects.');

  const deferred:Array<() => void>=[];
  let namingContext:DrsuapiReplicaObjectIdentifier|undefined;
  let prefixEntries:DrsuapiPrefixEntry[]=[];
  const rawObjects:DecodedReplicaObjectInternal[]=[];
  let rawLinkedAttributes:DecodedLinkedAttributeInternal[]=[];
  if(namingContextPointer!==0) deferred.push(()=>{namingContext=readObjectIdentifier(reader);});
  if(prefixPointer!==0) deferred.push(()=>{
    prefixEntries=readPrefixTableReferentDeferred(reader,prefixCount,deferred);
  });
  if(firstObjectPointer!==0) deferred.push(()=>{
    readReplicaObjectReferent(reader,prefixEntries,deferred,rawObjects,objectCount);
  });
  if(linkedAttributesPointer!==0) deferred.push(()=>{
    rawLinkedAttributes=readLinkedAttributesReferent(reader,linkedAttributeCount,prefixEntries,deferred);
  });
  flushDeferred(deferred);
  // The RPC operation's return WERROR follows all deferred NDR pointer
  // referents. It is not adjacent to dwDRSError when the response has data.
  const status=reader.u32();
  reader.finish();
  check((namingContextPointer===0) === (objectCount===0 && status!==DRSUAPI_WERROR.OK),
    'DRSUAPI response naming-context pointer is inconsistent with its status/object count.');
  check(status===DRSUAPI_WERROR.OK || (objectCount===0 && linkedAttributeCount===0),
    'A DRSUAPI error response must not contain replicated objects or linked values.');
  check(drsError===status,
    'The DRSUAPI outer status and dwDRSError fields must agree.');
  check(rawObjects.length===objectCount,'DRSUAPI object count does not match the object list.');
  check(rawLinkedAttributes.length===linkedAttributeCount,
    'DRSUAPI linked-attribute count does not match the linked-value list.');
  if(rawObjects.length || rawLinkedAttributes.length) {
    check(!!namingContext,'A successful DRSUAPI data response must include its naming context.');
  }
  const objects:DrsuapiReplicaObject[]=rawObjects.map(object=>{
    check(!!object.identifier,'DRSUAPI replicated object is missing its DSNAME.');
    return {
      identifier:object.identifier,
      flags:object.flags,
      isNamingContextPrefix:object.isNamingContextPrefix,
      ...(object.parentGuid?{parentGuid:object.parentGuid}:{}),
      attributes:object.attributes.map(attribute=>({
        oid:attribute.oid,
        values:attribute.oid === '2.5.4.0' ? [] : attribute.values,
        ...(attribute.oid === '2.5.4.0' ? {
          oidValues:attribute.values.map(value=>{
            check(value.length===4,'DRSUAPI String(Object-Identifier) value must be an ATTRTYP.');
            const view=new DataView(value.buffer,value.byteOffset,value.byteLength);
            return oidFromAttributeType(view.getUint32(0,true),prefixEntries);
          })
        } : {}),
        metadata:attribute.metadata
      }))
    };
  });
  const linkedAttributes:DrsuapiLinkedAttribute[]=rawLinkedAttributes.map(linked=>{
    check(!!linked.identifier,'DRSUAPI linked attribute is missing its source identifier.');
    return {
      identifier:linked.identifier,
      oid:linked.oid,
      value:linked.value,
      flags:linked.flags,
      originatingAddTime:linked.originatingAddTime,
      metadata:linked.metadata
    };
  });
  return {
    level:6,sourceDsaGuid,sourceDsaInvocationId,usnvecFrom,usnvecTo,
    extendedRet,objectCount,ndrSize,moreData,ncObjectCount,ncLinkedAttributesCount,
    linkedAttributeCount,drsError,status,
    ...(namingContext?{namingContext}:{}),
    objects,linkedAttributes
  };
}
