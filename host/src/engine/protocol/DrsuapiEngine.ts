import type { LabRepository } from '../../storage/LabRepository';
import type {
  DirectoryAttributeValue,
  DirectoryLinkedValue,
  DirectoryObjectRecord,
  DirectoryReplicaState,
  LabRecord
} from '../../types';
import { DirectoryAccessMask } from '../directory/access-check';
import { checkDirectoryObjectAccess } from '../directory/DirectoryCore';
import { denyOnlySidsFromGroups } from '../security/SecurityReferenceMonitor';
import {
  DIRECTORY_ATTRIBUTE_CATALOG,
  DIRECTORY_CLASS_CATALOG,
  DIRECTORY_LINKED_ATTRIBUTE_SCHEMA
} from '../directory/schema-catalog';
import type { KerberosApEngine } from './KerberosApEngine';
import { createKerberosRpcEndpoint } from './KerberosRpcEngine';
import type { RpcCallContext, RpcEndpoint, RpcInterface, RpcOperation } from './RpcEngine';
import {
  decodeDsGetNCChangesRequest10,
  DRSUAPI_GET_CHANGES_RIGHT_GUID,
  DRSUAPI_GET_CHANGES_ALL_RIGHT_GUID,
  DRSUAPI_DS_REPLICA_OBJECT_FROM_MASTER,
  type DrsuapiHighWatermark,
  type DrsuapiLinkedAttribute,
  type DrsuapiReplicaAttribute,
  type DrsuapiReplicaObject,
  encodeDsReplicaObjectIdentifier3,
  encodeDrsuapiDsName,
  encodeDsGetNCChangesResponse6
} from './DrsuapiGetNCChangesWire';
import { encodeDrsuapiSecurityDescriptor, encodeDrsuapiSid } from './DrsuapiSecurityDescriptor';
import {
  decodeDsBindRequest,
  decodeDsUnbindRequest,
  DRSUAPI_BIND_HANDLE_TYPE,
  DRSUAPI_INTERFACE,
  DRSUAPI_OPNUM,
  DRSUAPI_WERROR,
  DRSUAPI_SERVER_GET_NC_CHANGES_EXTENSIONS,
  DRSUAPI_SUPPORTED_EXTENSION_GETCHGREPLY_V6,
  DRSUAPI_SUPPORTED_EXTENSION_STRONG_ENCRYPTION,
  encodeDsBindResponse,
  encodeDsUnbindResponse,
  type DrsuapiBindInfo,
  type DrsuapiPolicyHandle
} from './DrsuapiWire';

export const DRSUAPI_RPC_PORT = 49161;

const ZERO_GUID = '00000000-0000-0000-0000-000000000000';

type Repository = Pick<LabRepository, 'getLab'>;

interface DrsuapiDcContext {
  dcId: string;
  domainId: string;
  domainDnsName: string;
  invocationId: string;
  ntdsSettingsGuid: string;
  siteGuid: string;
  configDnGuid: string;
  replEpoch: number;
  hostname: string;
}

interface DrsuapiBindState {
  associationId: string;
  domainControllerId: string;
  domainId: string;
  invocationId: string;
  clientBindGuid: string;
  requestedExtensions: number;
  clientSid: string;
  clientGroupSids: readonly string[];
  clientExtraSids: readonly string[];
  /** PAC groups marked SE_GROUP_USE_FOR_DENY_ONLY at bind time. */
  clientDenyOnlySids: readonly string[];
  createdAt: number;
}

export interface DrsuapiEndpointOptions {
  endpoint: Omit<RpcEndpoint, 'interfaces' | 'onClose' | 'security'>;
  repository: Repository;
  apEngine: KerberosApEngine;
  /** Normally LDAP/<dc-fqdn>, matching the DC computer account SPN. */
  servicePrincipalName: string;
  now?: () => number;
}


interface DrsuapiAttributeDefinition {
  oid: string;
  name: string;
  syntax: 'string' | 'integer' | 'boolean' | 'dn' | 'sid' | 'object-class' | 'security-descriptor';
  omSyntax: number;
}

const DRSUAPI_ATTRIBUTE_DEFINITIONS: DrsuapiAttributeDefinition[] = [
  ...Object.values(DIRECTORY_ATTRIBUTE_CATALOG)
    .filter(definition => definition.ldapDisplayName.toLowerCase() !== 'gplink'
      && ((definition.attributeSyntax === 'string' && definition.adSchema.omSyntax === 64)
        || (definition.attributeSyntax === 'integer'
          && (definition.adSchema.omSyntax === 2 || definition.adSchema.omSyntax === 65))
        || (definition.attributeSyntax === 'boolean' && definition.adSchema.omSyntax === 1)
        || (definition.attributeSyntax === 'dn' && definition.adSchema.omSyntax === 127)))
    .map(definition => ({
      oid: definition.adSchema.attributeId,
      name: definition.ldapDisplayName,
      syntax: definition.attributeSyntax,
      omSyntax: definition.adSchema.omSyntax
    })),
  { oid: '2.5.4.0', name: 'objectClass', syntax: 'object-class', omSyntax: 6 },
  { oid: '1.2.840.113556.1.2.1', name: 'instanceType', syntax: 'integer', omSyntax: 2 },
  { oid: '1.2.840.113556.1.4.1', name: 'name', syntax: 'string', omSyntax: 64 },
  { oid: '2.5.4.3', name: 'cn', syntax: 'string', omSyntax: 64 },
  { oid: '2.5.4.11', name: 'ou', syntax: 'string', omSyntax: 64 },
  { oid: '1.2.840.113556.1.4.146', name: 'objectSid', syntax: 'sid', omSyntax: 4 },
  { oid: '1.2.840.113556.1.2.281', name: 'nTSecurityDescriptor', syntax: 'security-descriptor', omSyntax: 66 }
];

const DRSUAPI_ATTRIBUTE_BY_OID = new Map(
  DRSUAPI_ATTRIBUTE_DEFINITIONS.map(definition => [definition.oid, definition])
);

const DRSUAPI_OBJECT_CLASS_OIDS = new Map<string,string>([
  ['top','2.5.6.0'],
  ['person','2.5.6.6'],
  ['organizationalperson','2.5.6.7'],
  ...Object.values(DIRECTORY_CLASS_CATALOG).map(definition => [
    definition.ldapDisplayName.toLowerCase(),definition.adSchema.governsId
  ] as [string,string])
]);

const DRSUAPI_NEW_OBJECT_REQUIRED_OIDS = [
  '2.5.4.0',
  '1.2.840.113556.1.2.1',
  '1.2.840.113556.1.4.1',
  '1.2.840.113556.1.2.281'
];

const DRSUAPI_TOMBSTONE_REQUIRED_OIDS = [
  ...DRSUAPI_NEW_OBJECT_REQUIRED_OIDS,
  '1.2.840.113556.1.2.48',
  '1.2.840.113556.1.4.781'
];

function findDirectoryAttributeValues(
  object: DirectoryObjectRecord,
  name: string
): DirectoryAttributeValue[] | undefined {
  const key = Object.keys(object.attributes || {}).find(
    candidate => candidate.toLowerCase() === name.toLowerCase()
  );
  return key ? object.attributes[key] : undefined;
}

function findDirectoryAttributeMetadata(
  replica: DirectoryReplicaState,
  object: DirectoryObjectRecord,
  name: string
) {
  const key = object.id + ':' + name.toLowerCase();
  return replica.attributeReplicationMetadata[key]
    || Object.values(replica.attributeReplicationMetadata).find(metadata =>
      metadata.objectId === object.id
      && metadata.attributeName.toLowerCase() === name.toLowerCase());
}

function encodeDrsuapiAttributeValue(
  value: DirectoryAttributeValue,
  definition: DrsuapiAttributeDefinition
): Uint8Array {
  if (definition.syntax === 'string' && value.type === 'string') {
    if (value.value.includes('\0')) throw new Error('Embedded NUL in a DRSUAPI Unicode attribute.');
    // Samba's Unicode syntax conversion emits a terminated UTF-16LE value.
    const bytes = new Uint8Array((value.value.length + 1) * 2);
    for (let index = 0; index < value.value.length; index++) {
      const code = value.value.charCodeAt(index);
      bytes[index * 2] = code & 0xff;
      bytes[index * 2 + 1] = code >>> 8;
    }
    return bytes;
  }

  if (definition.syntax === 'sid' && value.type === 'sid') {
    return encodeDrsuapiSid(value.value);
  }

  if (definition.syntax === 'boolean' && definition.omSyntax === 1 && value.type === 'boolean') {
    const bytes = new Uint8Array(4);
    new DataView(bytes.buffer).setInt32(0, value.value ? 1 : 0, true);
    return bytes;
  }

  if (definition.syntax === 'integer' && value.type === 'integer'
    && Number.isSafeInteger(value.value)) {
    const bytes = new Uint8Array(definition.omSyntax === 65 ? 8 : 4);
    const view = new DataView(bytes.buffer);
    if (definition.omSyntax === 65) {
      view.setBigInt64(0, BigInt(value.value), true);
    } else if (definition.omSyntax === 2
      && value.value >= -0x80000000 && value.value <= 0x7fffffff) {
      view.setInt32(0, value.value, true);
    } else {
      throw new Error('DRSUAPI integer value does not match its Schema omSyntax.');
    }
    return bytes;
  }

  if (definition.syntax === 'integer' && definition.omSyntax === 2 && value.type === 'boolean') {
    const bytes = new Uint8Array(4);
    new DataView(bytes.buffer).setInt32(0, value.value ? 1 : 0, true);
    return bytes;
  }

  throw new Error('Unsupported DRSUAPI value type for ' + definition.name + '.');
}

function toDrsuapiNttime(unixMilliseconds:number):bigint {
  if(!Number.isFinite(unixMilliseconds) || unixMilliseconds<0) {
    throw new Error('Invalid Directory replication timestamp.');
  }
  return BigInt(Math.floor(unixMilliseconds/1000))+11644473600n;
}

function toDrsuapiPropertyMetadata(metadata: {
  version: number;
  originatingChangeTime: number;
  originatingInvocationId: string;
  originatingUsn: number;
}): DrsuapiReplicaAttribute['metadata'] {
  if (!Number.isSafeInteger(metadata.version) || metadata.version < 1
    || !Number.isFinite(metadata.originatingChangeTime) || metadata.originatingChangeTime < 0
    || !Number.isSafeInteger(metadata.originatingUsn) || metadata.originatingUsn < 0
    || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(metadata.originatingInvocationId)
    || metadata.originatingInvocationId.toLowerCase() === '00000000-0000-0000-0000-000000000000') {
    throw new Error('Invalid Directory attribute replication metadata.');
  }
  return {
    version: metadata.version,
    // WinLab stores Unix milliseconds; DRSUAPI DSTIME is seconds since 1601.
    timeChanged: BigInt(Math.floor(metadata.originatingChangeTime / 1000)) + 11644473600n,
    originatingInvocationId: metadata.originatingInvocationId,
    originatingUsn: BigInt(metadata.originatingUsn)
  };
}

interface DrsuapiPendingAttribute {
  localUsn: bigint;
  attribute: DrsuapiReplicaAttribute;
}

interface DrsuapiPendingLinkedAttribute {
  localUsn:bigint;
  targetGuid:string;
  attribute:DrsuapiLinkedAttribute;
}

function guidNdrBytes(value:string):number[] {
  if(!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)) {
    throw new Error('Invalid GUID in DRSUAPI linked attribute.');
  }
  const [a,b,c,d,e]=value.split('-');
  const first=Number.parseInt(a,16);
  const second=Number.parseInt(b,16);
  const third=Number.parseInt(c,16);
  return [
    first&0xff,(first>>>8)&0xff,(first>>>16)&0xff,(first>>>24)&0xff,
    second&0xff,(second>>>8)&0xff,
    third&0xff,(third>>>8)&0xff,
    ...[...(d+e).match(/../g)!].map(part=>Number.parseInt(part,16))
  ];
}

function compareGuidNdr(left:string,right:string):number {
  const leftBytes=guidNdrBytes(left);
  const rightBytes=guidNdrBytes(right);
  for(let index=0;index<16;index++) {
    if(leftBytes[index]!==rightBytes[index]) return leftBytes[index]-rightBytes[index];
  }
  return 0;
}

/** MS-DRSR CompareLinks ordering. Only the member ATTID is currently supported. */
function compareDrsuapiLinkedAttributes(
  left:DrsuapiPendingLinkedAttribute,
  right:DrsuapiPendingLinkedAttribute
):number {
  const sourceOrder=compareGuidNdr(left.attribute.identifier.guid,right.attribute.identifier.guid);
  if(sourceOrder!==0) return sourceOrder;
  if(left.attribute.oid!==right.attribute.oid) {
    return left.attribute.oid<right.attribute.oid?-1:1;
  }
  const leftActive=(left.attribute.flags&1)!==0;
  const rightActive=(right.attribute.flags&1)!==0;
  if(leftActive!==rightActive) return leftActive?1:-1;
  return compareGuidNdr(left.targetGuid,right.targetGuid);
}

interface DrsuapiPendingObject {
  sourceObject:DirectoryObjectRecord;
  object?:DrsuapiReplicaObject;
  attributes:DrsuapiPendingAttribute[];
  linkedAttributes:DrsuapiPendingLinkedAttribute[];
  firstUsn:bigint;
  isObjectStateChange:boolean;
  includeAllAttributes:boolean;
}

function buildDrsuapiPendingObject(
  replica:DirectoryReplicaState,
  partitionRootId:string,
  object:DirectoryObjectRecord,
  definitions:readonly DrsuapiAttributeDefinition[],
  highWatermark:DrsuapiHighWatermark,
  includeAllAttributes:boolean,
  includeIdentityOnly:boolean
):DrsuapiPendingObject|null {
  const pending:DrsuapiPendingAttribute[]=[];
  for(const definition of definitions) {
    const metadata=findDirectoryAttributeMetadata(replica,object,definition.name);
    if(definition.syntax==='object-class') {
      if(!metadata) {
        if(object.objectClasses.length) throw new Error('Directory objectClass has no replication metadata.');
        continue;
      }
      if(!Number.isSafeInteger(metadata.localUsn)||metadata.localUsn<0||metadata.localUsn>replica.highestCommittedUsn) {
        throw new Error('Invalid local USN for Directory objectClass.');
      }
      const localUsn=BigInt(metadata.localUsn);
      if(localUsn<=highWatermark.usnHighPropUpdate&&!includeAllAttributes) continue;
      const oidValues=object.objectClasses.map(name=>{
        const oid=DRSUAPI_OBJECT_CLASS_OIDS.get(name.toLowerCase());
        if(!oid) throw new Error('Unsupported Directory object class for DRSUAPI: '+name);
        return oid;
      });
      if(!oidValues.length) throw new Error('A replicated Directory object has no objectClass values.');
      pending.push({localUsn,attribute:{oid:definition.oid,values:[],oidValues,metadata:toDrsuapiPropertyMetadata(metadata)}});
      continue;
    }
    if(definition.name==='instanceType') {
      if(!metadata) throw new Error('Directory instanceType has no replication metadata.');
      if(!Number.isSafeInteger(metadata.localUsn)||metadata.localUsn<0||metadata.localUsn>replica.highestCommittedUsn) throw new Error('Invalid local USN for Directory instanceType.');
      const localUsn=BigInt(metadata.localUsn);
      if(localUsn<=highWatermark.usnHighPropUpdate&&!includeAllAttributes) continue;
      pending.push({localUsn,attribute:{oid:definition.oid,
        values:[encodeDrsuapiAttributeValue({type:'integer',value:object.namingContextRoot?5:4},definition)],
        metadata:toDrsuapiPropertyMetadata(metadata)}});
      continue;
    }
    if(definition.syntax==='sid') {
      if(!object.objectSid) {
        if(metadata) throw new Error('Directory objectSid metadata exists without an objectSid.');
        continue;
      }
      if(!metadata) throw new Error('Directory objectSid has no replication metadata.');
      if(!Number.isSafeInteger(metadata.localUsn)||metadata.localUsn<0||metadata.localUsn>replica.highestCommittedUsn) throw new Error('Invalid local USN for Directory objectSid.');
      const localUsn=BigInt(metadata.localUsn);
      if(localUsn<=highWatermark.usnHighPropUpdate&&!includeAllAttributes) continue;
      pending.push({localUsn,attribute:{oid:definition.oid,values:[encodeDrsuapiSid(object.objectSid)],metadata:toDrsuapiPropertyMetadata(metadata)}});
      continue;
    }
    if(definition.syntax==='security-descriptor') {
      const descriptor=object.securityDescriptorId?replica.securityDescriptors[object.securityDescriptorId]:undefined;
      if(!metadata) {
        if(object.securityDescriptorId||descriptor) throw new Error('Directory Security Descriptor has no replication metadata.');
        continue;
      }
      if(!descriptor) throw new Error('Directory Security Descriptor replication metadata has no descriptor.');
      if(!Number.isSafeInteger(metadata.localUsn)||metadata.localUsn<0||metadata.localUsn>replica.highestCommittedUsn) throw new Error('Invalid local USN for Directory Security Descriptor.');
      const localUsn=BigInt(metadata.localUsn);
      if(localUsn<=highWatermark.usnHighPropUpdate&&!includeAllAttributes) continue;
      pending.push({localUsn,attribute:{oid:definition.oid,values:[encodeDrsuapiSecurityDescriptor(descriptor)],metadata:toDrsuapiPropertyMetadata(metadata)}});
      continue;
    }
    const values=findDirectoryAttributeValues(object,definition.name);
    if(!metadata) {
      if(values!==undefined) throw new Error('Directory attribute has no replication metadata: '+definition.name);
      continue;
    }
    if(!Number.isSafeInteger(metadata.localUsn)||metadata.localUsn<0||metadata.localUsn>replica.highestCommittedUsn) throw new Error('Invalid local USN for Directory attribute: '+definition.name);
    const localUsn=BigInt(metadata.localUsn);
    if(localUsn<=highWatermark.usnHighPropUpdate&&!includeAllAttributes) continue;
    pending.push({localUsn,attribute:{oid:definition.oid,values:(values||[]).map(value=>{
      if(definition.syntax==='dn' && value.type==='dn') {
        const target=object.lastKnownParentId
          ? replica.objects[object.lastKnownParentId]
          : Object.values(replica.objects).find(candidate=>
            candidate.distinguishedName.toLowerCase()===value.value.toLowerCase());
        if(!target) throw new Error('DRSUAPI Object(DS-DN) value has no Directory object identity.');
        return encodeDrsuapiDsName({
          guid:target.objectGuid,
          sid:target.objectSid||'',
          dn:object.lastKnownParentDn||value.value
        });
      }
      return encodeDrsuapiAttributeValue(value,definition);
    }),metadata:toDrsuapiPropertyMetadata(metadata)}});
  }
  if(!pending.length&&!includeIdentityOnly) return null;
  pending.sort((a,b)=>a.localUsn<b.localUsn?-1:a.localUsn>b.localUsn?1:a.attribute.oid.localeCompare(b.attribute.oid));
  const parent=object.parentId?replica.objects[object.parentId]:undefined;
  if(object.parentId&&(!parent||parent.lifecycle!=='live')) throw new Error('A replicated Directory object has no live parent.');
  return {
    sourceObject:object,
    object:{
      identifier:{guid:object.objectGuid,sid:object.objectSid||'',dn:object.distinguishedName},
      flags:DRSUAPI_DS_REPLICA_OBJECT_FROM_MASTER,
      isNamingContextPrefix:object.namingContextRoot||object.id===partitionRootId,
      ...(parent?{parentGuid:parent.objectGuid}:{}),
      attributes:pending.map(item=>item.attribute)
    },
    attributes:pending,linkedAttributes:[],
    firstUsn:pending[0]?.localUsn??BigInt(object.usnChanged),
    isObjectStateChange:includeIdentityOnly,includeAllAttributes
  };
}

function buildDrsuapiPendingLinkedAttribute(
  replica:DirectoryReplicaState,
  link:DirectoryLinkedValue,
  active:boolean
):DrsuapiPendingLinkedAttribute {
  if(!Number.isSafeInteger(link.localUsn) || link.localUsn<0
    || link.localUsn>replica.highestCommittedUsn) {
    throw new Error('Invalid local USN for Directory linked attribute.');
  }
  const source=replica.objects[link.sourceObjectId];
  const target=replica.objects[link.targetObjectId];
  if(!source || source.lifecycle!=='live' || !source.objectClasses.includes('group')
    || !target || target.lifecycle!=='live'
    || !target.objectClasses.some(name=>['user','group','computer'].includes(name))) {
    throw new Error('DRSUAPI member link references an unsupported source or target object.');
  }
  const changeTime=link.originatingChangeTime;
  // A tombstone must retain the original add time; its originating change
  // time is the deletion time and is not a valid substitute.
  const addTime=link.timeCreated ?? (active?changeTime:undefined);
  if(changeTime===undefined || addTime===undefined
    || !Number.isFinite(changeTime) || !Number.isFinite(addTime)
    || !Number.isSafeInteger(link.localUsn)) {
    throw new Error('DRSUAPI member link is missing replication timestamps.');
  }
  const metadata=toDrsuapiPropertyMetadata({
    version:link.version,
    originatingChangeTime:changeTime,
    originatingInvocationId:link.originatingInvocationId,
    originatingUsn:link.originatingUsn
  });
  return {
    localUsn:BigInt(link.localUsn),
    targetGuid:target.objectGuid,
    attribute:{
      identifier:{
        guid:source.objectGuid,
        sid:source.objectSid||'',
        dn:source.distinguishedName
      },
      oid:DIRECTORY_LINKED_ATTRIBUTE_SCHEMA.member.attributeId,
      value:encodeDsReplicaObjectIdentifier3({
        guid:target.objectGuid,
        sid:target.objectSid||'',
        dn:target.distinguishedName
      }),
      flags:active?1:0,
      originatingAddTime:toDrsuapiNttime(addTime),
      metadata
    }
  };
}

function integerAttribute(object: DirectoryObjectRecord, name: string): number | null {
  const key = Object.keys(object.attributes || {}).find(value => value.toLowerCase() === name.toLowerCase());
  if (!key) return null;
  const value = object.attributes[key].find(item => item.type === 'integer');
  if (!value) return null;
  const number = Number(value.value);
  return Number.isSafeInteger(number) && number >= 0 && number <= 0xffffffff ? number : null;
}

async function getDcContext(
  repository: Repository,
  labId: string,
  machineId: string
): Promise<DrsuapiDcContext | null> {
  let lab: LabRecord;
  try { lab = await repository.getLab(labId); }
  catch { return null; }

  const machine = lab.runtimeState.machines[machineId];
  if (!machine || machine.powerState !== 'running' || machine.bootState !== 'ready') return null;

  const controllers = Object.values(lab.runtimeState.domainControllers).filter(dc =>
    dc.machineId === machineId && dc.promotionState === 'active' && dc.ntdsServiceState === 'running');
  if (controllers.length !== 1) return null;
  const dc = controllers[0];
  const domain = lab.runtimeState.domains[dc.domainId];
  if (!domain) return null;
  const forest = lab.runtimeState.forests[domain.forestId];
  if (!forest) return null;
  const configurationPartition = lab.runtimeState.directoryPartitions[forest.configurationPartitionId];
  if (!configurationPartition) return null;

  const replicas = Object.values(lab.runtimeState.directoryReplicas).filter(replica =>
    replica.domainControllerId === dc.id
    && replica.partitionId === configurationPartition.id
    && replica.mode === 'writable');
  if (replicas.length !== 1) return null;
  const replica = replicas[0];
  const server = replica.objects[dc.serverObjectId];
  const settings = replica.objects[dc.ntdsSettingsObjectId];
  const site = dc.siteId ? replica.objects[dc.siteId] : undefined;
  const configRoot = replica.objects[configurationPartition.rootObjectId];
  if (!server || !settings || !site || !configRoot
    || [server, settings, site, configRoot].some(object => object.lifecycle !== 'live')) return null;

  const hostname = machine.domainMembership?.computerName || server.rdnValue;
  if (!hostname || !replica.invocationId) return null;
  return {
    dcId: dc.id,
    domainId: domain.id,
    domainDnsName: domain.dnsName,
    invocationId: replica.invocationId,
    ntdsSettingsGuid: settings.objectGuid,
    siteGuid: site.objectGuid,
    configDnGuid: configRoot.objectGuid,
    replEpoch: integerAttribute(settings, 'ms-DS-ReplicationEpoch') ?? 0,
    hostname: hostname.toLowerCase()
  };
}

function negotiatedInfoLength(request: DrsuapiBindInfo | null): 28 | 48 | 52 {
  if (request && request.length >= 52) return 52;
  if (request && request.length >= 48) return 48;
  return 28;
}

function createLocalBindInfo(dc: DrsuapiDcContext, request: DrsuapiBindInfo | null): DrsuapiBindInfo {
  const length = negotiatedInfoLength(request);
  return {
    length,
    // Advertise the implemented V10 request / V6 reply subset. Unsupported
    // vectors, flags, full attribute sets and linked values are rejected per call.
    supportedExtensions: DRSUAPI_SERVER_GET_NC_CHANGES_EXTENSIONS,
    siteGuid: dc.siteGuid,
    pid: 0,
    replEpoch: dc.replEpoch,
    ...(length >= 48 ? {
      supportedExtensionsExt: 0,
      configDnGuid: dc.configDnGuid
    } : {}),
    ...(length >= 52 ? { supportedCapabilitiesExt: 0 } : {})
  };
}

function key(associationId: string, handle: DrsuapiPolicyHandle): string {
  return associationId + ':' + handle.type + ':' + handle.uuid.toLowerCase();
}

function zeroHandle(): DrsuapiPolicyHandle {
  return { type: DRSUAPI_BIND_HANDLE_TYPE, uuid: ZERO_GUID };
}

/**
 * Installs the first bounded DRSUAPI slice on a Kerberos-authenticated,
 * Privacy-protected RPC endpoint. DsBind handles are scoped to one RPC
 * association and are invalidated on Unbind or association close.
 */
export function createDrsuapiEndpoint(options: DrsuapiEndpointOptions): RpcEndpoint {
  if (!options.servicePrincipalName || !options.endpoint.labId || !options.endpoint.machineId) {
    throw new Error('DRSUAPI requires a Lab, Domain Controller Machine and LDAP service SPN.');
  }
  const now = options.now ?? (() => Date.now());
  const handles = new Map<string, DrsuapiBindState>();

  const bind: RpcOperation =
    async (stub, context: RpcCallContext) => {
      let request;
      try { request = decodeDsBindRequest(stub); }
      catch {
        return encodeDsBindResponse({
          bindInfo: null,
          bindHandle: zeroHandle(),
          status: DRSUAPI_WERROR.INVALID_PARAMETER
        });
      }
      if (!request.bindGuid || request.bindGuid.toLowerCase() === ZERO_GUID) {
        return encodeDsBindResponse({
          bindInfo: null,
          bindHandle: zeroHandle(),
          status: DRSUAPI_WERROR.DS_DRA_INVALID_PARAMETER
        });
      }
      const identity = context.authenticatedIdentity;
      if (!identity) {
        return encodeDsBindResponse({bindInfo:null,bindHandle:zeroHandle(),status:DRSUAPI_WERROR.ACCESS_DENIED});
      }
      const dc = await getDcContext(options.repository, context.labId, options.endpoint.machineId);
      if (!dc) {
        return encodeDsBindResponse({
          bindInfo: null,
          bindHandle: zeroHandle(),
          status: DRSUAPI_WERROR.DS_UNAVAILABLE
        });
      }
      const bindHandle: DrsuapiPolicyHandle = {
        type: DRSUAPI_BIND_HANDLE_TYPE,
        uuid: crypto.randomUUID()
      };
      const state: DrsuapiBindState = {
        associationId: context.associationId,
        domainControllerId: dc.dcId,
        domainId: dc.domainId,
        invocationId: dc.invocationId,
        clientBindGuid: request.bindGuid,
        requestedExtensions: request.bindInfo?.supportedExtensions ?? 0,
        clientSid: identity.clientSid,
        clientGroupSids: [...identity.groupSids],
        clientExtraSids: [...identity.extraSids],
        clientDenyOnlySids: denyOnlySidsFromGroups(identity.authorizationGroups),
        createdAt: now()
      };
      handles.set(key(context.associationId, bindHandle), state);
      return encodeDsBindResponse({
        bindInfo: createLocalBindInfo(dc, request.bindInfo),
        bindHandle,
        status: DRSUAPI_WERROR.OK
      });
    };

  const unbind: RpcOperation =
    async (stub, context: RpcCallContext) => {
      let handle: DrsuapiPolicyHandle;
      try { handle = decodeDsUnbindRequest(stub); }
      catch {
        return encodeDsUnbindResponse(zeroHandle(), DRSUAPI_WERROR.INVALID_PARAMETER);
      }
      const handleKey = key(context.associationId, handle);
      const state = handles.get(handleKey);
      if (handle.type !== DRSUAPI_BIND_HANDLE_TYPE || !state || state.associationId !== context.associationId) {
        return encodeDsUnbindResponse(zeroHandle(), DRSUAPI_WERROR.INVALID_HANDLE);
      }
      handles.delete(handleKey);
      return encodeDsUnbindResponse(zeroHandle(), DRSUAPI_WERROR.OK);
    };

  const getNcChanges: RpcOperation = async (stub, context) => {
    let decoded;
    try { decoded = decodeDsGetNCChangesRequest10(stub); }
    catch {
      return encodeDsGetNCChangesResponse6({
        sourceDsaGuid: ZERO_GUID,
        sourceDsaInvocationId: ZERO_GUID,
        usnvecFrom: {usnHighObjUpdate:0n,usnReserved:0n,usnHighPropUpdate:0n},
        usnvecTo: {usnHighObjUpdate:0n,usnReserved:0n,usnHighPropUpdate:0n},
        extendedRet: 0,
        status: DRSUAPI_WERROR.DS_DRA_INVALID_PARAMETER
      });
    }

    const request = decoded.request;
    const bindState = handles.get(key(context.associationId, decoded.bindHandle));
    const usnvecFrom = request.highWatermark;
    const response = (
      status:number,
      sourceDsaGuid=ZERO_GUID,
      sourceInvocationId=ZERO_GUID,
      extendedRet=0,
      success?:{
        usnvecTo:DrsuapiHighWatermark;
        namingContext:{guid:string;sid:string;dn:string};
        objects:DrsuapiReplicaObject[];
        linkedAttributes:DrsuapiLinkedAttribute[];
        moreData:boolean;
      }
    ) => encodeDsGetNCChangesResponse6({
      sourceDsaGuid,
      sourceDsaInvocationId: sourceInvocationId,
      usnvecFrom,
      usnvecTo: success?.usnvecTo ?? usnvecFrom,
      extendedRet,
      status,
      ...(success ? {
        namingContext:success.namingContext,
        objects:success.objects,
        linkedAttributes:success.linkedAttributes,
        moreData:success.moreData
      } : {})
    });

    if (!bindState || decoded.bindHandle.type !== DRSUAPI_BIND_HANDLE_TYPE
      || bindState.associationId !== context.associationId) {
      return response(DRSUAPI_WERROR.INVALID_HANDLE);
    }
    const identity = context.authenticatedIdentity;
    if (!identity || identity.clientSid.toUpperCase() !== bindState.clientSid.toUpperCase()) {
      return response(DRSUAPI_WERROR.DS_DRA_ACCESS_DENIED);
    }
    const requiredClientExtensions = DRSUAPI_SUPPORTED_EXTENSION_GETCHGREPLY_V6
      | DRSUAPI_SUPPORTED_EXTENSION_STRONG_ENCRYPTION;
    if ((bindState.requestedExtensions & requiredClientExtensions) !== requiredClientExtensions) {
      return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED);
    }
    // Only the zero-flag, ordinary replication request is implemented. In
    // particular, do not accept secret-processing or extended-operation flags
    // that would change the access-control decision.
    if (request.replicaFlags !== 0 || request.extendedOp !== 0
      || request.fsmoInfo !== 0n || request.moreFlags !== 0
      || request.highWatermark.usnReserved !== 0n
      || request.maxObjectCount < 1 || request.maxObjectCount > 10000
      || request.maxNdrSize > 16 * 1024 * 1024) {
      return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED);
    }

    const dc = await getDcContext(options.repository, context.labId, options.endpoint.machineId);
    if (!dc || dc.dcId !== bindState.domainControllerId || dc.invocationId !== bindState.invocationId) {
      return response(DRSUAPI_WERROR.DS_UNAVAILABLE);
    }

    let lab: LabRecord;
    try { lab = await options.repository.getLab(context.labId); }
    catch { return response(DRSUAPI_WERROR.DS_UNAVAILABLE, dc.ntdsSettingsGuid, dc.invocationId); }
    const domain = lab.runtimeState.domains[bindState.domainId];
    const partition = domain
      ? lab.runtimeState.directoryPartitions[domain.namingContextPartitionId]
      : undefined;
    if (!domain || !partition || partition.kind !== 'domain') {
      return response(DRSUAPI_WERROR.DS_DRA_BAD_NC, dc.ntdsSettingsGuid, dc.invocationId);
    }
    const replicas = Object.values(lab.runtimeState.directoryReplicas).filter(replica =>
      replica.domainControllerId === dc.dcId
      && replica.partitionId === partition.id
      && replica.mode === 'writable');
    if (replicas.length !== 1) {
      return response(DRSUAPI_WERROR.DS_UNAVAILABLE, dc.ntdsSettingsGuid, dc.invocationId);
    }
    const replica = replicas[0];
    if (request.sourceDsaInvocationId.toLowerCase() !== dc.invocationId.toLowerCase()
      || request.highWatermark.usnHighObjUpdate > BigInt(replica.highestCommittedUsn)
      || request.highWatermark.usnHighPropUpdate > BigInt(replica.highestCommittedUsn)) {
      return response(DRSUAPI_WERROR.DS_DRA_INVALID_PARAMETER, dc.ntdsSettingsGuid, dc.invocationId);
    }

    // DRSUAPI also serves non-DC replication clients (for example, DCSync
    // clients using NTDSAPI_CLIENT_GUID). The destination GUID is a caller-
    // supplied replication identity, not proof that a second active DC exists.
    if (request.destinationDsaGuid.toLowerCase() === ZERO_GUID) {
      return response(DRSUAPI_WERROR.DS_DRA_INVALID_PARAMETER, dc.ntdsSettingsGuid, dc.invocationId);
    }

    const root = replica.objects[partition.rootObjectId];
    if (!root || root.lifecycle !== 'live'
      || root.objectGuid.toLowerCase() !== request.namingContext.guid.toLowerCase()
      || (root.objectSid || '').toUpperCase() !== request.namingContext.sid.toUpperCase()
      || root.distinguishedName.toLowerCase() !== request.namingContext.dn.toLowerCase()) {
      return response(DRSUAPI_WERROR.DS_DRA_BAD_NC, dc.ntdsSettingsGuid, dc.invocationId);
    }

    // Get-Changes rights are checked through the unified directory
    // access entry: inherited ACEs and PAC deny-only groups apply
    // exactly as for any other directory check.
    const clientContext = {
      principalSid: bindState.clientSid,
      tokenSids: [...bindState.clientGroupSids, ...bindState.clientExtraSids],
      denyOnlySids: [...bindState.clientDenyOnlySids]
    };
    const access = checkDirectoryObjectAccess(replica, root, clientContext,
      DirectoryAccessMask.ControlAccess, DRSUAPI_GET_CHANGES_RIGHT_GUID);
    if (!access.granted) {
      return response(DRSUAPI_WERROR.DS_DRA_ACCESS_DENIED, dc.ntdsSettingsGuid, dc.invocationId);
    }

    // A NULL partial-attribute-set pointer means "all attributes", including
    // secrets, and therefore requires Get-Changes-All. A bounded PAS is allowed
    // only for OIDs in the implemented, non-secret Schema catalogue.
    if (!request.partialAttributeSet) {
      const accessAll = checkDirectoryObjectAccess(replica, root, clientContext,
        DirectoryAccessMask.ControlAccess, DRSUAPI_GET_CHANGES_ALL_RIGHT_GUID);
      if (!accessAll.granted) {
        return response(DRSUAPI_WERROR.DS_DRA_ACCESS_DENIED, dc.ntdsSettingsGuid, dc.invocationId);
      }
    } else {
      const supportedOids=new Set([
        ...DRSUAPI_ATTRIBUTE_BY_OID.keys(),
        DIRECTORY_LINKED_ATTRIBUTE_SCHEMA.member.attributeId
      ]);
      if (!request.partialAttributeSet.every(oid => supportedOids.has(oid))) {
        return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED, dc.ntdsSettingsGuid, dc.invocationId);
      }
    }

    // Full attribute replication includes secrets and Security Descriptors.
    // A non-NULL PAS may replicate existing-object attributes and member links.
    if (!request.partialAttributeSet) {
      return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED, dc.ntdsSettingsGuid, dc.invocationId);
    }

    try {
      const definitions = request.partialAttributeSet
        .filter(oid=>DRSUAPI_ATTRIBUTE_BY_OID.has(oid))
        .map(oid=>DRSUAPI_ATTRIBUTE_BY_OID.get(oid)!);
      const includeMemberLinks=request.partialAttributeSet.includes(
        DIRECTORY_LINKED_ATTRIBUTE_SCHEMA.member.attributeId
      );
      const highObj = request.highWatermark.usnHighObjUpdate;
      const highProp = request.highWatermark.usnHighPropUpdate;
      const newObjectIds=new Set(Object.values(replica.objects)
        .filter(object=>(object.lifecycle==='live' && BigInt(object.usnCreated)>highObj)
          || (object.lifecycle==='deleted'
            && BigInt(replica.objectReplicationMetadata[object.id]?.localUsn ?? 0)>highObj))
        .map(object=>object.id));

      const activeLinkIds=new Set(Object.keys(replica.linkedValues));
      if(Object.keys(replica.deletedLinkedValues).some(id=>activeLinkIds.has(id))) {
        return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED,dc.ntdsSettingsGuid,dc.invocationId);
      }

      const linkedBySource=new Map<string,DrsuapiPendingLinkedAttribute[]>();
      if(includeMemberLinks) {
        const linkedChanges=[
          ...Object.values(replica.linkedValues).map(link=>({link,active:true})),
          ...Object.values(replica.deletedLinkedValues).map(link=>({link,active:false}))
        ];
        for(const {link,active} of linkedChanges) {
          if(link.partitionId!==partition.id) {
            return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED,dc.ntdsSettingsGuid,dc.invocationId);
          }
          if(link.kind!=='member') continue; // gPLink is not a DRS linked attribute.
          if(!Number.isSafeInteger(link.localUsn) || link.localUsn<0
            || link.localUsn>replica.highestCommittedUsn) {
            return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED,dc.ntdsSettingsGuid,dc.invocationId);
          }
          if(BigInt(link.localUsn)<=highProp) {
            if(newObjectIds.has(link.sourceObjectId) || newObjectIds.has(link.targetObjectId)) {
              // The property watermark may have advanced before the receiver
              // learned about this object. Do not silently lose its membership.
              return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED,dc.ntdsSettingsGuid,dc.invocationId);
            }
            continue;
          }
          const linkUsn=BigInt(link.localUsn);
          const sourceObject=replica.objects[link.sourceObjectId];
          const targetObject=replica.objects[link.targetObjectId];
          const sourceNameUsn=sourceObject
            ?BigInt(findDirectoryAttributeMetadata(replica,sourceObject,'name')?.localUsn??0):0n;
          const targetNameUsn=targetObject
            ?BigInt(findDirectoryAttributeMetadata(replica,targetObject,'name')?.localUsn??0):0n;
          const sourceParentUsn=sourceObject
            ?BigInt(findDirectoryAttributeMetadata(replica,sourceObject,'parentId')?.localUsn??0):0n;
          const targetParentUsn=targetObject
            ?BigInt(findDirectoryAttributeMetadata(replica,targetObject,'parentId')?.localUsn??0):0n;
          if((sourceNameUsn>highProp&&sourceNameUsn>linkUsn)
            ||(targetNameUsn>highProp&&targetNameUsn>linkUsn)
            ||(sourceParentUsn>highProp&&sourceParentUsn>linkUsn)
            ||(targetParentUsn>highProp&&targetParentUsn>linkUsn)) {
            return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED,dc.ntdsSettingsGuid,dc.invocationId);
          }
          const pending=buildDrsuapiPendingLinkedAttribute(replica,link,active);
          const list=linkedBySource.get(link.sourceObjectId)||[];
          list.push(pending);
          linkedBySource.set(link.sourceObjectId,list);
        }
      }

      const candidates:DrsuapiPendingObject[] = [];
      for (const object of Object.values(replica.objects)) {
        const objectMetadata = replica.objectReplicationMetadata[object.id];
        if (!objectMetadata || !Number.isSafeInteger(objectMetadata.localUsn)
          || objectMetadata.localUsn < 0 || objectMetadata.localUsn>replica.highestCommittedUsn) {
          return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED, dc.ntdsSettingsGuid, dc.invocationId);
        }
        const objectLocalUsn = BigInt(objectMetadata.localUsn);

        const isTombstone=object.lifecycle==='deleted';
        if(isTombstone && objectLocalUsn<=highObj) {
          if(BigInt(object.usnChanged)>highObj) {
            return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED,dc.ntdsSettingsGuid,dc.invocationId);
          }
          continue;
        }
        if(isTombstone && objectLocalUsn!==BigInt(object.usnChanged)) {
          return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED,dc.ntdsSettingsGuid,dc.invocationId);
        }
        const createdUsn=BigInt(object.usnCreated);
        const isNewObject=!isTombstone && createdUsn>highObj;
        const isObjectStateChange=isNewObject || isTombstone || objectLocalUsn>highObj;
        if(isObjectStateChange && objectLocalUsn!==BigInt(object.usnChanged)) {
          return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED,dc.ntdsSettingsGuid,dc.invocationId);
        }
        const rdnOid=object.rdnAttribute.toLowerCase()==='ou'?'2.5.4.11'
          :object.rdnAttribute.toLowerCase()==='cn'?'2.5.4.3':null;
        const hasSystemFlags=(findDirectoryAttributeValues(object,'systemFlags')?.length || 0)>0;
        if(isNewObject) {
          if(objectLocalUsn!==createdUsn) return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED,dc.ntdsSettingsGuid,dc.invocationId);
          if(!rdnOid||!DRSUAPI_NEW_OBJECT_REQUIRED_OIDS.every(oid=>request.partialAttributeSet!.includes(oid))
            ||!request.partialAttributeSet!.includes(rdnOid)
            ||(hasSystemFlags && !request.partialAttributeSet!.includes('1.2.840.113556.1.4.375'))
            ||(object.isDeletedObjectsContainer
              && (!request.partialAttributeSet!.includes('1.2.840.113556.1.2.48')
                || !request.partialAttributeSet!.includes('1.2.840.113556.1.4.375')))) {
            return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED,dc.ntdsSettingsGuid,dc.invocationId);
          }
        } else if(isTombstone) {
          if(!rdnOid||!DRSUAPI_TOMBSTONE_REQUIRED_OIDS.every(oid=>request.partialAttributeSet!.includes(oid))
            ||!request.partialAttributeSet!.includes(rdnOid)
            ||(object.objectSid && !request.partialAttributeSet!.includes('1.2.840.113556.1.4.146'))
            ||(hasSystemFlags && !request.partialAttributeSet!.includes('1.2.840.113556.1.4.375'))) {
            return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED,dc.ntdsSettingsGuid,dc.invocationId);
          }
        }
        if(!isNewObject&&!isTombstone&&isObjectStateChange) {
          const nameDefinition=[...DRSUAPI_ATTRIBUTE_BY_OID.values()].find(item=>item.name.toLowerCase()==='name');
          const rdnDefinition=[...DRSUAPI_ATTRIBUTE_BY_OID.values()].find(item=>item.name.toLowerCase()===object.rdnAttribute.toLowerCase());
          const nameMetadata=findDirectoryAttributeMetadata(replica,object,'name');
          const rdnMetadata=findDirectoryAttributeMetadata(replica,object,object.rdnAttribute);
          const nameChanged=!!nameMetadata&&BigInt(nameMetadata.localUsn)>highProp;
          const rdnChanged=!!rdnMetadata&&BigInt(rdnMetadata.localUsn)>highProp;
          if(rdnChanged&&!nameChanged) {
            return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED,dc.ntdsSettingsGuid,dc.invocationId);
          }
          if(nameChanged) {
            if(!nameDefinition||!request.partialAttributeSet!.includes(nameDefinition.oid)
              ||!nameMetadata||BigInt(nameMetadata.localUsn)!==objectLocalUsn) {
              return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED,dc.ntdsSettingsGuid,dc.invocationId);
            }
            if(rdnChanged&&(!rdnDefinition||!request.partialAttributeSet!.includes(rdnDefinition.oid)
              ||!rdnMetadata||BigInt(rdnMetadata.localUsn)!==objectLocalUsn)) {
              return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED,dc.ntdsSettingsGuid,dc.invocationId);
            }
          }
        }
        const includeAllAttributes=isNewObject||isTombstone;
        const attributeCandidate=buildDrsuapiPendingObject(
          replica,partition.rootObjectId,object,definitions,request.highWatermark,
          includeAllAttributes,isObjectStateChange
        );
        if(isObjectStateChange&&!attributeCandidate) return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED,dc.ntdsSettingsGuid,dc.invocationId);
        const linkedAttributes=linkedBySource.get(object.id)||[];
        if(isTombstone && linkedAttributes.length) {
          return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED,dc.ntdsSettingsGuid,dc.invocationId);
        }
        if(attributeCandidate||linkedAttributes.length) {
          const attributes=attributeCandidate?.attributes||[];
          const firstUsn=isObjectStateChange?objectLocalUsn:[...attributes.map(item=>item.localUsn),...linkedAttributes.map(item=>item.localUsn)]
            .reduce((current,item)=>item<current?item:current,BigInt(Number.MAX_SAFE_INTEGER));
          candidates.push({sourceObject:object,...(attributeCandidate?{object:attributeCandidate.object}:{}),
            attributes,linkedAttributes,firstUsn,isObjectStateChange,includeAllAttributes});
        }
      }

      candidates.sort((left,right) => left.firstUsn < right.firstUsn ? -1
        : left.firstUsn > right.firstUsn ? 1
        : left.sourceObject.distinguishedName.localeCompare(right.sourceObject.distinguishedName));

      const selected = candidates[0];
      let selectedObjects:DrsuapiReplicaObject[]=[];
      let selectedAttributes:DrsuapiPendingAttribute[] = [];
      let selectedLinkedAttributes:DrsuapiPendingLinkedAttribute[]=[];
      let moreData = false;
      let nextHighWatermark:DrsuapiHighWatermark = {
        usnHighObjUpdate: BigInt(replica.highestCommittedUsn),
        usnReserved: 0n,
        usnHighPropUpdate: BigInt(replica.highestCommittedUsn)
      };

      if (selected) {
        // A page may contain several linked-value changes from different
        // source objects when their first local USN is identical. Advancing
        // the cursor past that USN while sending only one source would lose
        // the other links on the next request.
        const nextFirstUsn=candidates.find(item=>item.firstUsn>selected.firstUsn)?.firstUsn ?? null;
        const boundary=nextFirstUsn===null
          ? BigInt(replica.highestCommittedUsn)
          : nextFirstUsn-1n;
        const pageCandidates=candidates.filter(item=>item.firstUsn<=boundary);
        const isAttributeInPage=(item:DrsuapiPendingObject,attribute:DrsuapiPendingAttribute):boolean=>
          attribute.localUsn<=boundary||(item.includeAllAttributes&&attribute.localUsn<=highProp);
        selectedAttributes=pageCandidates.flatMap(item=>item.attributes.filter(attribute=>isAttributeInPage(item,attribute)));
        selectedLinkedAttributes=pageCandidates.flatMap(item=>item.linkedAttributes.filter(link=>link.localUsn<=boundary));
        const objectCandidates=pageCandidates.filter(item=>item.isObjectStateChange
          ||item.attributes.some(attribute=>isAttributeInPage(item,attribute)));
        const maxObjects=request.maxObjectCount===0?100:Math.min(request.maxObjectCount,100);
        if(objectCandidates.length>maxObjects) {
          // Objects with the same first USN must be emitted together; splitting
          // that group would advance the high-watermark past unsent objects.
          return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED,dc.ntdsSettingsGuid,dc.invocationId);
        }
        selectedLinkedAttributes.sort(compareDrsuapiLinkedAttributes);
        const pageEventCount=selectedAttributes.length+selectedLinkedAttributes.length
          +objectCandidates.filter(item=>item.isObjectStateChange).length;
        if(pageEventCount===0) {
          return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED,dc.ntdsSettingsGuid,dc.invocationId);
        }

        const pendingCount=candidates.reduce((total,item)=>
          total+item.attributes.length+item.linkedAttributes.length+(item.isObjectStateChange?1:0),0);
        moreData=pendingCount>pageEventCount;
        const pageHighProp=[
          ...selectedAttributes.map(item=>item.localUsn),
          ...selectedLinkedAttributes.map(item=>item.localUsn)
        ].reduce((current,item)=>item>current?item:current,highProp);
        const pageHighObj=pageCandidates.filter(item=>item.isObjectStateChange)
          .reduce((current,item)=>item.firstUsn>current?item.firstUsn:current,highObj);
        nextHighWatermark=moreData?{
          usnHighObjUpdate:pageHighObj,
          usnReserved:0n,
          usnHighPropUpdate:pageHighProp
        }:{
          usnHighObjUpdate:BigInt(replica.highestCommittedUsn),
          usnReserved:0n,
          usnHighPropUpdate:BigInt(replica.highestCommittedUsn)
        };
        selectedObjects=objectCandidates.map(objectCandidate=>{
          if(!objectCandidate.object) {
            throw new Error('A DRSUAPI object update has no object identifier.');
          }
          return {
            ...objectCandidate.object,
            attributes:objectCandidate.attributes
              .filter(attribute=>isAttributeInPage(objectCandidate,attribute))
              .map(attribute=>attribute.attribute)
          };
        });
      }

      const encoded = response(
        DRSUAPI_WERROR.OK,
        dc.ntdsSettingsGuid,
        dc.invocationId,
        0,
        {
          usnvecTo:nextHighWatermark,
          namingContext:{
            guid:root.objectGuid,
            sid:root.objectSid || '',
            dn:root.distinguishedName
          },
          objects:selectedObjects,
          linkedAttributes:selectedLinkedAttributes.map(item=>item.attribute),
          moreData
        }
      );
      const maxBytes = request.maxNdrSize === 0 ? 16 * 1024 * 1024 : request.maxNdrSize;
      if (encoded.length - 4 > maxBytes) {
        return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED, dc.ntdsSettingsGuid, dc.invocationId);
      }
      return encoded;
    } catch {
      return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED, dc.ntdsSettingsGuid, dc.invocationId);
    }
  };

  const drsuapiInterface: RpcInterface = {
    syntax: DRSUAPI_INTERFACE,
    operations: new Map([
      [DRSUAPI_OPNUM.DS_BIND, bind],
      [DRSUAPI_OPNUM.DS_UNBIND, unbind],
      [DRSUAPI_OPNUM.DS_GET_NC_CHANGES, getNcChanges]
    ])
  };

  const baseEndpoint = {
    ...options.endpoint,
    available: async (context: RpcCallContext) =>
      await options.endpoint.available(context)
      && !!await getDcContext(options.repository, context.labId, options.endpoint.machineId)
  };
  const secureEndpoint = createKerberosRpcEndpoint(
    baseEndpoint,
    [drsuapiInterface],
    options.apEngine,
    options.servicePrincipalName,
    [DRSUAPI_OPNUM.DS_BIND, DRSUAPI_OPNUM.DS_UNBIND, DRSUAPI_OPNUM.DS_GET_NC_CHANGES]
  );

  return {
    ...secureEndpoint,
    onClose: associationId => {
      for (const [handleKey, state] of handles) {
        if (state.associationId === associationId) handles.delete(handleKey);
      }
      secureEndpoint.onClose?.(associationId);
    }
  };
}
