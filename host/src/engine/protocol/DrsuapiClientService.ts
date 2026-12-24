import type { KerberosTicketCacheService } from './KerberosTicketCacheService';
import { DRSUAPI_RPC_PORT } from './DrsuapiEngine';
import {
  decodeDsGetNCChangesResponse6,
  encodeDsGetNCChangesRequest10,
  type DrsuapiGetNCChangesRequest10,
  type DrsuapiGetNCChangesResponse6
} from './DrsuapiGetNCChangesWire';
import type { RpcEngine, RpcClientAssociation } from './RpcEngine';
import {
  decodeDsBindResponse,
  decodeDsUnbindResponse,
  DRSUAPI_BIND_HANDLE_TYPE,
  DRSUAPI_DS_BIND_GUID_W2K3,
  DRSUAPI_INTERFACE,
  DRSUAPI_OPNUM,
  DRSUAPI_WERROR,
  DRSUAPI_SUPPORTED_EXTENSION_BASE,
  DRSUAPI_SUPPORTED_EXTENSION_GETCHGREPLY_V6,
  DRSUAPI_SUPPORTED_EXTENSION_GETCHGREQ_V10,
  DRSUAPI_REQUIRED_GET_NC_CHANGES_EXTENSIONS,
  encodeDsBindRequest,
  encodeDsUnbindRequest,
  type DrsuapiBindInfo,
  type DrsuapiPolicyHandle
} from './DrsuapiWire';

export interface DrsuapiClientBindOptions {
  serverAddress: string;
  servicePrincipalName: string;
}

export interface DrsuapiClientBindResult {
  connectionId: string;
  bindInfo: DrsuapiBindInfo;
  serverAddress: string;
  servicePrincipalName: string;
}

export interface DrsuapiClientUnbindResult {
  status: number;
}

export type DrsuapiClientResult<T> =
  | { ok: true; result: T }
  | { ok: false; error: { code: string; message: string } };

interface DrsuapiClientSession {
  labId: string;
  machineId: string;
  runtimeId: string;
  association: RpcClientAssociation;
  bindHandle: DrsuapiPolicyHandle;
  serverSupportedExtensions: number;
}

const ZERO_GUID = '00000000-0000-0000-0000-000000000000';

function fail<T>(code: string, message: string): DrsuapiClientResult<T> {
  return { ok: false, error: { code, message } };
}

function clientBindInfo(): DrsuapiBindInfo {
  return {
    length: 52,
    supportedExtensions: DRSUAPI_SUPPORTED_EXTENSION_BASE
      | DRSUAPI_SUPPORTED_EXTENSION_GETCHGREPLY_V6
      | DRSUAPI_SUPPORTED_EXTENSION_GETCHGREQ_V10,
    siteGuid: ZERO_GUID,
    pid: 0,
    replEpoch: 0,
    supportedExtensionsExt: 0,
    configDnGuid: ZERO_GUID,
    supportedCapabilitiesExt: 0
  };
}

/** Host-side DRSUAPI client. RPC associations and bind handles never cross into Runtime. */
export class DrsuapiClientService {
  private readonly sessions = new Map<string, DrsuapiClientSession>();

  constructor(
    private readonly rpcEngine: RpcEngine,
    private readonly ticketCache: KerberosTicketCacheService
  ) {}

  async bind(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    options: DrsuapiClientBindOptions,
    correlationId: string = crypto.randomUUID()
  ): Promise<DrsuapiClientResult<DrsuapiClientBindResult>> {
    if (!labId || !callerMachineId || !runtimeId || !options.serverAddress
      || !/^ldap\//i.test(options.servicePrincipalName)) {
      return fail('DRSUAPI_INVALID_ARGUMENT', 'A target address and LDAP service SPN are required.');
    }
    const serviceTicket = await this.ticketCache.getServiceTicket(
      labId, callerMachineId, runtimeId,
      { servicePrincipalName: options.servicePrincipalName }
    );
    if (!serviceTicket.ok) return fail(serviceTicket.error.code, serviceTicket.error.message);
    const apRequest = await this.ticketCache.createRpcApRequest(
      labId, callerMachineId, runtimeId,
      { servicePrincipalName: options.servicePrincipalName }
    );
    if (!apRequest.ok) return fail(apRequest.error.code, apRequest.error.message);

    let association: RpcClientAssociation | undefined;
    let accepted = false;
    try {
      const connected = await this.rpcEngine.connectKerberosProtected(
        labId,
        callerMachineId,
        options.serverAddress,
        DRSUAPI_RPC_PORT,
        DRSUAPI_INTERFACE,
        apRequest.result.apReqToken,
        apRequest.result.ticketSessionKey,
        apRequest.result.authenticator,
        [DRSUAPI_OPNUM.DS_BIND, DRSUAPI_OPNUM.DS_UNBIND, DRSUAPI_OPNUM.DS_GET_NC_CHANGES],
        correlationId
      );
      if (!connected.ok) return fail(connected.error.code, connected.error.message);
      association = connected.result;
      const request = encodeDsBindRequest({
        bindGuid: DRSUAPI_DS_BIND_GUID_W2K3,
        bindInfo: clientBindInfo()
      });
      const call = await association.call(DRSUAPI_OPNUM.DS_BIND, request, correlationId + '-dsbind');
      if (!call.ok) return fail(call.error.code, call.error.message);
      const response = decodeDsBindResponse(call.result);
      if (response.status !== DRSUAPI_WERROR.OK || !response.bindInfo
        || response.bindHandle.type !== DRSUAPI_BIND_HANDLE_TYPE
        || response.bindHandle.uuid === ZERO_GUID) {
        return fail('DRSUAPI_BIND_REJECTED', 'The Domain Controller rejected the DRSUAPI bind.');
      }
      const connectionId = crypto.randomUUID();
      this.sessions.set(connectionId, {
        labId,
        machineId: callerMachineId,
        runtimeId,
        association,
        bindHandle: response.bindHandle,
        serverSupportedExtensions: response.bindInfo.supportedExtensions
      });
      accepted = true;
      return {
        ok: true,
        result: {
          connectionId,
          bindInfo: response.bindInfo,
          serverAddress: options.serverAddress,
          servicePrincipalName: options.servicePrincipalName
        }
      };
    } catch (cause) {
      return fail('DRSUAPI_BIND_FAILED',
        cause instanceof Error ? cause.message : 'Could not establish a DRSUAPI bind.');
    } finally {
      apRequest.result.apReqToken.fill(0);
      apRequest.result.ticketSessionKey.fill(0);
      if (!accepted) association?.close();
    }
  }

  async getNCChanges(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    connectionId: string,
    request: DrsuapiGetNCChangesRequest10,
    correlationId: string = crypto.randomUUID()
  ): Promise<DrsuapiClientResult<DrsuapiGetNCChangesResponse6>> {
    const session = this.sessions.get(connectionId);
    if (!session || session.labId !== labId || session.machineId !== callerMachineId
      || session.runtimeId !== runtimeId) {
      return fail('DRSUAPI_CONNECTION_NOT_FOUND', 'The DRSUAPI association does not belong to this Runtime.');
    }
    if ((session.serverSupportedExtensions & DRSUAPI_REQUIRED_GET_NC_CHANGES_EXTENSIONS)
      !== DRSUAPI_REQUIRED_GET_NC_CHANGES_EXTENSIONS) {
      return fail('DRSUAPI_VERSION_NOT_SUPPORTED',
        'The Domain Controller did not advertise both GetNCChanges V10 request and V6 reply support.');
    }
    try {
      const call = await session.association.call(
        DRSUAPI_OPNUM.DS_GET_NC_CHANGES,
        encodeDsGetNCChangesRequest10(session.bindHandle, request),
        correlationId + '-getncchanges'
      );
      if (!call.ok) return fail(call.error.code, call.error.message);
      return { ok: true, result: decodeDsGetNCChangesResponse6(call.result) };
    } catch (cause) {
      return fail('DRSUAPI_GET_NC_CHANGES_FAILED',
        cause instanceof Error ? cause.message : 'Could not complete the DRSUAPI GetNCChanges request.');
    }
  }

  async unbind(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    connectionId: string,
    correlationId: string = crypto.randomUUID()
  ): Promise<DrsuapiClientResult<DrsuapiClientUnbindResult>> {
    const session = this.sessions.get(connectionId);
    if (!session || session.labId !== labId || session.machineId !== callerMachineId
      || session.runtimeId !== runtimeId) {
      return fail('DRSUAPI_CONNECTION_NOT_FOUND', 'The DRSUAPI association does not belong to this Runtime.');
    }
    try {
      const call = await session.association.call(
        DRSUAPI_OPNUM.DS_UNBIND,
        encodeDsUnbindRequest(session.bindHandle),
        correlationId + '-dsunbind'
      );
      if (!call.ok) return fail(call.error.code, call.error.message);
      const response = decodeDsUnbindResponse(call.result);
      if (response.status !== DRSUAPI_WERROR.OK) {
        return fail('DRSUAPI_UNBIND_REJECTED', 'The Domain Controller rejected the DRSUAPI unbind.');
      }
      return { ok: true, result: { status: response.status } };
    } catch (cause) {
      return fail('DRSUAPI_UNBIND_FAILED',
        cause instanceof Error ? cause.message : 'Could not unbind the DRSUAPI association.');
    } finally {
      session.association.close();
      this.sessions.delete(connectionId);
    }
  }

  dispose(labId: string, callerMachineId: string, runtimeId: string): void {
    for (const [connectionId, session] of this.sessions) {
      if (session.labId === labId && session.machineId === callerMachineId && session.runtimeId === runtimeId) {
        session.association.close();
        this.sessions.delete(connectionId);
      }
    }
  }

  get activeSessionCount(): number {
    return this.sessions.size;
  }
}
