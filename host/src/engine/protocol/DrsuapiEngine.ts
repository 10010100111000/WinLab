import type { LabRepository } from '../../storage/LabRepository';
import type { DirectoryObjectRecord, LabRecord } from '../../types';
import { DirectoryAccessMask, evaluateDirectoryAccess } from '../directory/access-check';
import { DIRECTORY_ATTRIBUTE_CATALOG } from '../directory/schema-catalog';
import type { KerberosApEngine } from './KerberosApEngine';
import { createKerberosRpcEndpoint } from './KerberosRpcEngine';
import type { RpcCallContext, RpcEndpoint, RpcInterface, RpcOperation } from './RpcEngine';
import {
  decodeDsGetNCChangesRequest10,
  DRSUAPI_GET_CHANGES_RIGHT_GUID,
  DRSUAPI_GET_CHANGES_ALL_RIGHT_GUID,
  encodeDsGetNCChangesResponse6
} from './DrsuapiGetNCChangesWire';
import {
  decodeDsBindRequest,
  decodeDsUnbindRequest,
  DRSUAPI_BIND_HANDLE_TYPE,
  DRSUAPI_INTERFACE,
  DRSUAPI_OPNUM,
  DRSUAPI_WERROR,
  DRSUAPI_BASE_COMPATIBILITY_EXTENSIONS,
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
    // Advertise only compatibility/reserved bits. GetNCChanges V10/V6
    // remains unavailable until the response data path is implemented.
    supportedExtensions: DRSUAPI_BASE_COMPATIBILITY_EXTENSIONS,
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
    const response = (status:number, sourceDsaGuid=ZERO_GUID, sourceInvocationId=ZERO_GUID, extendedRet=0) =>
      encodeDsGetNCChangesResponse6({
        sourceDsaGuid,
        sourceDsaInvocationId: sourceInvocationId,
        usnvecFrom,
        usnvecTo: usnvecFrom,
        extendedRet,
        status
      });

    if (!bindState || decoded.bindHandle.type !== DRSUAPI_BIND_HANDLE_TYPE
      || bindState.associationId !== context.associationId) {
      return response(DRSUAPI_WERROR.INVALID_HANDLE);
    }
    const identity = context.authenticatedIdentity;
    if (!identity || identity.clientSid.toUpperCase() !== bindState.clientSid.toUpperCase()) {
      return response(DRSUAPI_WERROR.DS_DRA_ACCESS_DENIED);
    }
    // Only the zero-flag, ordinary replication request is implemented. In
    // particular, do not accept secret-processing or extended-operation flags
    // that would change the access-control decision.
    if (request.replicaFlags !== 0 || request.extendedOp !== 0
      || request.fsmoInfo !== 0n || request.moreFlags !== 0
      || request.highWatermark.usnReserved !== 0n
      || request.maxObjectCount < 1 || request.maxObjectCount > 10000
      || request.maxNdrSize < 1 || request.maxNdrSize > 16 * 1024 * 1024) {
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

    const forest = lab.runtimeState.forests[domain.forestId];
    const configurationPartition = forest
      ? lab.runtimeState.directoryPartitions[forest.configurationPartitionId]
      : undefined;
    const configurationReplica = configurationPartition
      ? Object.values(lab.runtimeState.directoryReplicas).find(candidate =>
        candidate.domainControllerId === dc.dcId
        && candidate.partitionId === configurationPartition.id
        && candidate.mode === 'writable')
      : undefined;
    const destinationDc = Object.values(lab.runtimeState.domainControllers).find(candidate => {
      if (candidate.id === dc.dcId || candidate.domainId !== dc.domainId
        || candidate.promotionState !== 'active' || candidate.ntdsServiceState !== 'running') return false;
      const machine = lab.runtimeState.machines[candidate.machineId];
      const settings = configurationReplica?.objects[candidate.ntdsSettingsObjectId];
      return !!machine && machine.powerState === 'running' && machine.bootState === 'ready'
        && !!settings && settings.lifecycle === 'live'
        && settings.objectGuid.toLowerCase() === request.destinationDsaGuid.toLowerCase();
    });
    if (!destinationDc) {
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
      const supportedAttributeOids = new Set(Object.values(DIRECTORY_ATTRIBUTE_CATALOG)
        .filter(definition => definition.attributeSyntax === 'string' || definition.attributeSyntax === 'integer')
        .map(definition => definition.adSchema.attributeId));
      if (!request.partialAttributeSet.every(oid => supportedAttributeOids.has(oid))) {
        return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED, dc.ntdsSettingsGuid, dc.invocationId);
      }
    }

    // The protocol request and extended-right gate are now implemented.
    // Object-list, attribute metadata and linked-value NDR serialization are
    // deliberately not advertised until their replication path is complete.
    return response(DRSUAPI_WERROR.DS_DRA_NOT_SUPPORTED, dc.ntdsSettingsGuid, dc.invocationId);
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
