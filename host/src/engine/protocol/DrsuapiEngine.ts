import type { LabRepository } from '../../storage/LabRepository';
import type {
  DirectoryAttributeValue,
  DirectoryObjectRecord,
  DirectoryReplicaState,
  LabRecord
} from '../../types';
import { DirectoryAccessMask, evaluateDirectoryAccess } from '../directory/access-check';
import { DIRECTORY_ATTRIBUTE_CATALOG } from '../directory/schema-catalog';
import type { KerberosApEngine } from './KerberosApEngine';
import { createKerberosRpcEndpoint } from './KerberosRpcEngine';
import type { RpcCallContext, RpcEndpoint, RpcInterface, RpcOperation } from './RpcEngine';
import {
  decodeDsGetNCChangesRequest10,
  DRSUAPI_GET_CHANGES_RIGHT_GUID,
  DRSUAPI_GET_CHANGES_ALL_RIGHT_GUID,
  DRSUAPI_DS_REPLICA_OBJECT_FROM_MASTER,
  type DrsuapiHighWatermark,
  type DrsuapiReplicaAttribute,
  type DrsuapiReplicaObject,
  encodeDsGetNCChangesResponse6
} from './DrsuapiGetNCChangesWire';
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
  syntax: 'string' | 'integer';
  omSyntax: number;
}

const DRSUAPI_ATTRIBUTE_DEFINITIONS: DrsuapiAttributeDefinition[] =
  Object.values(DIRECTORY_ATTRIBUTE_CATALOG)
    .filter(definition => definition.ldapDisplayName.toLowerCase() !== 'gplink'
      && ((definition.attributeSyntax === 'string' && definition.adSchema.omSyntax === 64)
        || (definition.attributeSyntax === 'integer'
          && (definition.adSchema.omSyntax === 2 || definition.adSchema.omSyntax === 65))))
    .map(definition => ({
      oid: definition.adSchema.attributeId,
      name: definition.ldapDisplayName,
      syntax: definition.attributeSyntax,
      omSyntax: definition.adSchema.omSyntax
    }));

const DRSUAPI_ATTRIBUTE_BY_OID = new Map(
  DRSUAPI_ATTRIBUTE_DEFINITIONS.map(definition => [definition.oid, definition])
);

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

interface DrsuapiPendingObject {
  object: DrsuapiReplicaObject;
  attributes: DrsuapiPendingAttribute[];
  firstUsn: bigint;
}

function buildDrsuapiPendingObject(
  replica: DirectoryReplicaState,
  partitionRootId: string,
  object: DirectoryObjectRecord,
  definitions: readonly DrsuapiAttributeDefinition[],
  highWatermark: DrsuapiHighWatermark
): DrsuapiPendingObject | null {
  const pending: DrsuapiPendingAttribute[] = [];

  for (const definition of definitions) {
    const values = findDirectoryAttributeValues(object, definition.name);
    const metadata = findDirectoryAttributeMetadata(replica, object, definition.name);
    if (!metadata) {
      if (values !== undefined) {
        throw new Error('Directory attribute has no replication metadata: ' + definition.name);
      }
      continue;
    }

    if (!Number.isSafeInteger(metadata.localUsn) || metadata.localUsn < 0) {
      throw new Error('Invalid local USN for Directory attribute: ' + definition.name);
    }
    const localUsn = BigInt(metadata.localUsn);
    if (localUsn <= highWatermark.usnHighPropUpdate) continue;

    pending.push({
      localUsn,
      attribute: {
        oid: definition.oid,
        values: (values || []).map(value => encodeDrsuapiAttributeValue(value, definition)),
        metadata: toDrsuapiPropertyMetadata(metadata)
      }
    });
  }

  if (pending.length === 0) return null;
  pending.sort((left, right) => left.localUsn < right.localUsn ? -1
    : left.localUsn > right.localUsn ? 1 : left.attribute.oid.localeCompare(right.attribute.oid));

  const parent = object.parentId ? replica.objects[object.parentId] : undefined;
  if (object.parentId && (!parent || parent.lifecycle !== 'live')) {
    throw new Error('A replicated Directory object has no live parent.');
  }

  return {
    object: {
      identifier: {
        guid: object.objectGuid,
        sid: object.objectSid || '',
        dn: object.distinguishedName
      },
      flags: DRSUAPI_DS_REPLICA_OBJECT_FROM_MASTER,
      isNamingContextPrefix: object.namingContextRoot || object.id === partitionRootId,
      ...(parent ? { parentGuid: parent.objectGuid } : {}),
      attributes: pending.map(item => item.attribute)
    },
    attributes: pending,
    firstUsn: pending[0].localUsn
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

    const descriptor = root.securityDescriptorId
      ? replica.securityDescriptors[root.securityDescriptorId]
      : undefined;
    const access = descriptor ? evaluateDirectoryAccess({
      descriptor,
      object: root,
      principalSid: bindState.clientSid,
      tokenSids: [...bindState.clientGroupSids, ...bindState.clientExtraSids],
      requestedAccessMask: DirectoryAccessMask.ControlAccess,
      objectTypeGuid: DRSUAPI_GET_CHANGES_RIGHT_GUID
    }) : null;
    if (!access?.granted) {
      return response(DRSUAPI_WERROR.DS_DRA_ACCESS_DENIED, dc.ntdsSettingsGuid, dc.invocationId);
    }

    // A NULL partial-attribute-set pointer means "all attributes", including
    // secrets, and therefore requires Get-Changes-All. A bounded PAS is allowed
    // only for OIDs in the implemented, non-secret Schema catalogue.
    if (!request.partialAttributeSet) {
      const accessAll = descriptor ? evaluateDirectoryAccess({
        descriptor,
        object: root,
        principalSid: bindState.clientSid,
        tokenSids: [...bindState.clientGroupSids, ...bindState.clientExtraSids],
        requestedAccessMask: DirectoryAccessMask.ControlAccess,
        objectTypeGuid: DRSUAPI_GET_CHANGES_ALL_RIGHT_GUID
      }) : null;
      if (!accessAll?.granted) {
        return response(DRSUAPI_WERROR.DS_DRA_ACCESS_DENIED, dc.ntdsSettingsGuid, dc.invocationId);
      }
    } else {
      if (!request.partialAttributeSet.every(oid => DRSUAPI_ATTRIBUTE_BY_OID.has(oid))) {
        return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED, dc.ntdsSettingsGuid, dc.invocationId);
      }
    }

    // Full attribute replication includes secrets, Security Descriptors and
    // linked values which this bounded response path does not serialize.
    // A non-NULL PAS may replicate only existing objects' changed attributes.
    if (!request.partialAttributeSet) {
      return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED, dc.ntdsSettingsGuid, dc.invocationId);
    }

    try {
      const definitions = request.partialAttributeSet.map(oid => DRSUAPI_ATTRIBUTE_BY_OID.get(oid)!);
      const highObj = request.highWatermark.usnHighObjUpdate;
      const highProp = request.highWatermark.usnHighPropUpdate;

      const linkedChanges = [
        ...Object.values(replica.linkedValues),
        ...Object.values(replica.deletedLinkedValues)
      ];
      if (linkedChanges.some(link => BigInt(link.localUsn) > highProp)) {
        return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED, dc.ntdsSettingsGuid, dc.invocationId);
      }

      const candidates:DrsuapiPendingObject[] = [];
      for (const object of Object.values(replica.objects)) {
        const objectMetadata = replica.objectReplicationMetadata[object.id];
        if (!objectMetadata || !Number.isSafeInteger(objectMetadata.localUsn)
          || objectMetadata.localUsn < 0) {
          return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED, dc.ntdsSettingsGuid, dc.invocationId);
        }
        const objectLocalUsn = BigInt(objectMetadata.localUsn);

        if (object.lifecycle === 'deleted') {
          if (objectLocalUsn > highObj || BigInt(object.usnChanged) > highObj) {
            return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED, dc.ntdsSettingsGuid, dc.invocationId);
          }
          continue;
        }

        // This slice does not create new objects or replicate structural / SD
        // changes. Such changes must never be skipped by advancing a cursor.
        if (BigInt(object.usnCreated) > highObj || objectLocalUsn > highObj) {
          return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED, dc.ntdsSettingsGuid, dc.invocationId);
        }

        const candidate = buildDrsuapiPendingObject(
          replica,
          partition.rootObjectId,
          object,
          definitions,
          request.highWatermark
        );
        if (candidate) candidates.push(candidate);
      }

      candidates.sort((left,right) => left.firstUsn < right.firstUsn ? -1
        : left.firstUsn > right.firstUsn ? 1
        : left.object.identifier.dn.localeCompare(right.object.identifier.dn));

      const selected = candidates[0];
      let selectedAttributes:DrsuapiPendingAttribute[] = [];
      let moreData = false;
      let nextHighWatermark:DrsuapiHighWatermark = {
        usnHighObjUpdate: BigInt(replica.highestCommittedUsn),
        usnReserved: 0n,
        usnHighPropUpdate: BigInt(replica.highestCommittedUsn)
      };

      if (selected) {
        const otherFirstUsn = candidates.slice(1)
          .reduce<bigint | null>((current,item) =>
            current === null || item.firstUsn < current ? item.firstUsn : current, null);
        if (otherFirstUsn !== null && otherFirstUsn === selected.firstUsn) {
          return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED, dc.ntdsSettingsGuid, dc.invocationId);
        }
        const boundary = otherFirstUsn === null
          ? BigInt(replica.highestCommittedUsn)
          : otherFirstUsn - 1n;
        selectedAttributes = selected.attributes.filter(item => item.localUsn <= boundary);
        if (selectedAttributes.length === 0) {
          return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED, dc.ntdsSettingsGuid, dc.invocationId);
        }

        const pendingCount = candidates.reduce((total,item) => total + item.attributes.length, 0);
        moreData = pendingCount > selectedAttributes.length;
        const pageHighProp = selectedAttributes.reduce((current,item) =>
          item.localUsn > current ? item.localUsn : current, highProp);
        nextHighWatermark = moreData ? {
          usnHighObjUpdate: highObj,
          usnReserved: 0n,
          usnHighPropUpdate: pageHighProp
        } : {
          usnHighObjUpdate: BigInt(replica.highestCommittedUsn),
          usnReserved: 0n,
          usnHighPropUpdate: BigInt(replica.highestCommittedUsn)
        };
        selected.object.attributes = selectedAttributes.map(item => item.attribute);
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
          objects:selected ? [selected.object] : [],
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
