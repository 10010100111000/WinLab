import type { LsassSessionEngine } from '../security/LsassSessionEngine';
import { decodeTreeConnectPath, encodeTreeConnectRequest, encodeTreeConnectResponse } from './Smb2Wire';
import { registeredShares, smbServiceRunning } from './SmbShareRegistry';
import type {
  LabRecord,
  ProtocolServiceEvent,
  SmbServiceInstanceState
} from '../../types';
import type { LabRepository } from '../../storage/LabRepository';
import { NetworkEngine, type HostUdpDeliveryPath } from '../network/NetworkEngine';
import { KerberosApEngine, type KerberosApAuthentication } from './KerberosApEngine';
import type { KerberosTicketCacheService } from './KerberosTicketCacheService';
import type { DirectoryEngine } from '../directory/DirectoryEngine';
import { evaluateUserRight, parseUserRightSidList } from '../directory/UserRights';
import { decodeSpnegoInitialToken, encodeSpnegoAcceptCompleted } from './KerberosGssWire';
import { decodeApReq } from './KerberosTgsWire';
import {
  SMB2_COMMAND,
  SMB2_DIALECT,
  SMB2_STATUS,
  decodeSmb2Header,
  decodeSmb2NegotiateRequest,
  decodeSmb2NegotiateResponse,
  decodeSmb2SessionSetupRequest,
  decodeSmb2SessionSetupResponse,
  encodeSmb2ErrorResponse,
  encodeSmb2NegotiateRequest,
  encodeSmb2NegotiateResponse,
  encodeSmb2SessionSetupRequest,
  encodeSmb2SessionSetupResponse
} from './Smb2Wire';
import {
  SmbExchangeRequestSchema,
  SmbServiceSyncRequestSchema,
  SmbSessionSetupRequestSchema
} from './schemas';

export interface SmbServiceError {
  code: string;
  message: string;
  details?: Record<string, unknown>;
}

export type SmbServiceResult<T> =
  | { ok: true; result: T }
  | { ok: false; error: SmbServiceError };

export interface SmbServiceSyncResult {
  installed: boolean;
  serviceInstanceId: string | null;
  status: 'running' | 'stopped';
  bindings: SmbServiceInstanceState['bindings'];
  servicePrincipalNames: string[];
  supportedDialects: number[];
  revision: number | null;
}

export interface SmbExchangeResult {
  serverAddress: string;
  serverMachineId: string;
  serviceInstanceId: string;
  command: number;
  status: number;
  responsePayload: Uint8Array;
  responsePayloadLength: number;
  authenticated: boolean;
  dialect?: number;
  sessionId?: string;
}

export interface SmbSessionSetupResult {
  sourcePort: number;
  serverAddress: string;
  serverMachineId: string;
  serviceInstanceId: string;
  dialect: number;
  sessionId: string;
  authenticated: true;
}

interface NegotiatedClient {
  labId: string;
  clientMachineId: string;
  serverMachineId: string;
  serviceInstanceId: string;
  dialect: number;
  clientGuid: Uint8Array;
  expiresAt: number;
}

interface SmbSession {
  trees: Map<number, string>;
  labId: string;
  clientMachineId: string;
  serverMachineId: string;
  serviceInstanceId: string;
  sessionId: bigint;
  connectionKey: string;
  dialect: number;
  logonId: string;
  expiresAt: number;
}

interface DispatchResult {
  payload: Uint8Array;
  status: number;
  command: number;
  authenticated: boolean;
  dialect?: number;
  sessionId?: bigint;
  eventType: string;
  eventPayload: Record<string, unknown>;
}

interface SmbHostState {
  negotiations: Map<string, NegotiatedClient>;
  sessions: Map<string, SmbSession>;
  serverStartedAt: number;
}

const smbHostStates = new WeakMap<object, SmbHostState>();

const SMB_SERVICE_PORT = 445;
const NEGOTIATION_TTL_MS = 5 * 60 * 1000;
const MAX_NEGOTIATIONS = 1024;
const MAX_SESSIONS = 2048;
const SUPPORTED_DIALECTS = [SMB2_DIALECT.SMB_2_1, SMB2_DIALECT.SMB_2_0_2];

function error(code: string, message: string, details?: Record<string, unknown>): SmbServiceError {
  return { code, message, ...(details ? { details } : {}) };
}

function validDnsHost(value: string): boolean {
  return value.length > 0 && value.length <= 253
    && value.split('.').every(label =>
      label.length >= 1 && label.length <= 63
      && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label));
}

function normalizeCifsSpn(value: string): string | null {
  if (typeof value !== 'string' || value.length > 512) return null;
  const match = /^CIFS\/(.+)$/i.exec(value.trim());
  if (!match || !validDnsHost(match[1])) return null;
  return 'CIFS/' + match[1].toLowerCase();
}

function randomSourcePort(cryptoProvider: Crypto): number {
  return 49152 + (cryptoProvider.getRandomValues(new Uint16Array(1))[0] % 16384);
}

function sameReversePath(request: HostUdpDeliveryPath, response: HostUdpDeliveryPath): boolean {
  return response.sourceMachineId === request.destinationMachineId
    && response.sourceInterfaceId === request.destinationInterfaceId
    && response.sourceAddress === request.destinationAddress
    && response.sourcePort === request.destinationPort
    && response.destinationMachineId === request.sourceMachineId
    && response.destinationInterfaceId === request.sourceInterfaceId
    && response.destinationAddress === request.sourceAddress
    && response.destinationPort === request.sourcePort
    && response.segmentId === request.segmentId;
}

function appendServiceEvent(
  lab: LabRecord,
  hostMachineId: string,
  serviceInstanceId: string,
  correlationId: string,
  simulatedAt: number,
  recordedAt: number,
  type: string,
  payload: Record<string, unknown>
): void {
  const events = lab.runtimeState.serviceEvents;
  const event: ProtocolServiceEvent = {
    id: crypto.randomUUID(),
    labId: lab.metadata.id,
    hostMachineId,
    serviceInstanceId,
    correlationId,
    sequence: (events.at(-1)?.sequence || 0) + 1,
    simulatedAt,
    recordedAt,
    type,
    payload
  };
  events.push(event);
  if (events.length > 1000) events.splice(0, events.length - 1000);
}

function networkError(code: string, message: string, details?: Record<string, unknown>): SmbServiceError {
  if (code === 'NoRoute') return error('TRANSPORT_NO_ROUTE', message, details);
  if (code === 'HostUnreachable' || code === 'InterfaceDown' || code === 'MachinePoweredOff') {
    return error('TRANSPORT_HOST_UNREACHABLE', message, details);
  }
  if (code === 'PayloadTooLarge') return error('TRANSPORT_PAYLOAD_TOO_LARGE', message, details);
  return error('SMB_SERVICE_UNAVAILABLE', message, details);
}

function uuidBytes(value: string): Uint8Array {
  const hex = value.replace(/-/g, '');
  const canonical = Uint8Array.from({ length: 16 }, (_, index) =>
    Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16));
  return Uint8Array.of(
    canonical[3], canonical[2], canonical[1], canonical[0],
    canonical[5], canonical[4], canonical[7], canonical[6],
    ...canonical.slice(8)
  );
}

function base64Decode(value: string): Uint8Array | null {
  if (!value || value.length > 6000
    || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) return null;
  try {
    const binary = atob(value);
    const result = Uint8Array.from(binary, character => character.charCodeAt(0));
    return result;
  } catch {
    return null;
  }
}

function randomSessionId(cryptoProvider: Crypto): bigint {
  const bytes = cryptoProvider.getRandomValues(new Uint8Array(8));
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const value = view.getBigUint64(0, true);
  bytes.fill(0);
  return value === 0n ? 1n : value;
}

function sessionKey(sessionId: bigint): string {
  return sessionId.toString(16).padStart(16, '0');
}

function negotiationKey(labId: string, path: HostUdpDeliveryPath): string {
  return [
    labId, path.sourceMachineId, path.sourceInterfaceId, path.sourceAddress, path.sourcePort,
    path.destinationMachineId, path.destinationInterfaceId, path.destinationAddress,
    path.destinationPort, path.segmentId
  ].join(':');
}

/**
 * Host-owned SMB2.1 authentication endpoint. This first vertical slice supports
 * NEGOTIATE and one-round Kerberos SESSION_SETUP only. It does not implement
 * Tree Connect, share enumeration, file operations, SMB signing or SMB 3.x.
 */
export class SmbServiceEngine {
  private readonly negotiations: Map<string, NegotiatedClient>;
  private readonly sessions: Map<string, SmbSession>;
  private readonly serverStartedAt: number;

  constructor(
    private readonly repository: LabRepository,
    private readonly network: NetworkEngine,
    private readonly kerberosAp: KerberosApEngine,
    private readonly ticketCacheService: Pick<KerberosTicketCacheService, 'createSpnegoToken'>,
    private readonly lsass: LsassSessionEngine,
    private readonly now: () => number = () => Date.now(),
    private readonly cryptoProvider: Crypto = globalThis.crypto,
    private readonly directoryEngine?: DirectoryEngine
  ) {
    const owner = lsass;
    let state = smbHostStates.get(owner);
    if (!state) {
      state = {
        negotiations: new Map<string, NegotiatedClient>(),
        sessions: new Map<string, SmbSession>(),
        serverStartedAt: this.now()
      };
      smbHostStates.set(owner, state);
    }
    this.negotiations = state.negotiations;
    this.sessions = state.sessions;
    this.serverStartedAt = state.serverStartedAt;
  }

  async syncService(
    labId: string,
    callerMachineId: string,
    argumentsValue: unknown,
    correlationId: string = this.cryptoProvider.randomUUID()
  ): Promise<SmbServiceResult<SmbServiceSyncResult>> {
    const parsed = SmbServiceSyncRequestSchema.safeParse(argumentsValue);
    if (!parsed.success) {
      return { ok: false, error: error('SMB_INVALID_CONFIGURATION', 'The SMB service synchronization request failed schema validation.', {
        issues: parsed.error.issues.map(issue => ({ path: issue.path, message: issue.message }))
      }) };
    }
    const request = parsed.data;
    const normalized = [...new Set(request.servicePrincipalNames.map(normalizeCifsSpn))];
    if (normalized.some(value => value === null)) {
      return { ok: false, error: error('SMB_INVALID_CONFIGURATION', 'Every SMB service SPN must use the form CIFS/hostname.') };
    }
    const servicePrincipalNames = normalized as string[];

    try {
      return await this.repository.mutateLab<SmbServiceResult<SmbServiceSyncResult>>(labId, current => {
        const simulatedAt = current.runtimeState.clock.mode === 'manual'
          ? current.runtimeState.clock.simulatedNow : this.now();
        const recordedAt = this.now();
        const existing = Object.values(current.runtimeState.services).filter(
          (candidate): candidate is SmbServiceInstanceState =>
            candidate.hostMachineId === callerMachineId && candidate.serviceType === 'smb'
        );
        const serviceId = existing[0]?.id || 'smb-' + callerMachineId;
        if (!request.installed) {
          for (const service of existing) {
            delete current.runtimeState.services[service.id];
            appendServiceEvent(current, callerMachineId, service.id, correlationId,
              simulatedAt, recordedAt, 'protocol.smb.service.removed', {
                serviceInstanceId: service.id, reason: 'server-service-uninstalled'
              });
            this.removeMachineState(labId, callerMachineId, service.id);
          }
          if (existing.length) {
            current.runtimeState.serviceRevision += 1;
            current.metadata.runtimeRevision += 1;
          }
          return {
            changed: existing.length > 0,
            value: { ok: true, result: {
              installed: false, serviceInstanceId: null, status: 'stopped',
              bindings: [], servicePrincipalNames: [], supportedDialects: [], revision: null
            } }
          };
        }
        if (!current.blueprint.machines[callerMachineId] || !current.runtimeState.machines[callerMachineId]) {
          return { changed: false, value: { ok: false, error: error('SMB_SERVICE_UNAVAILABLE', 'The caller Machine does not exist in this Lab.') } };
        }
        if (existing.length > 1) {
          return { changed: false, value: { ok: false, error: error('SMB_SERVICE_UNAVAILABLE', 'More than one SMB Service Instance is registered on this Machine.') } };
        }
        if (request.status === 'running' && current.runtimeState.machines[callerMachineId].powerState !== 'running') {
          return { changed: false, value: { ok: false, error: error('SMB_SERVICE_UNAVAILABLE', 'The SMB service cannot run while its host Machine is powered off.') } };
        }
        const machineNetwork = current.runtimeState.machineNetworks[callerMachineId];
        const interfaceIds = machineNetwork
          ? Object.keys(machineNetwork.interfaces).filter(interfaceId =>
              current.blueprint.networkInterfaces[interfaceId]?.machineId === callerMachineId)
          : [];
        if (!interfaceIds.length) {
          return { changed: false, value: { ok: false, error: error('SMB_SERVICE_UNAVAILABLE', 'The SMB Server Machine has no registered Network Interface.') } };
        }
        const bindings = interfaceIds.map(interfaceId => ({
          interfaceId, port: SMB_SERVICE_PORT, transport: 'tcp' as const
        }));
        const collision = current.runtimeState.services[serviceId];
        if (collision && collision.serviceType !== 'smb') {
          return { changed: false, value: { ok: false, error: error('SMB_SERVICE_UNAVAILABLE', 'The stable SMB Service Instance ID is already used by another Protocol Service.') } };
        }
        const service: SmbServiceInstanceState = existing[0] || {
          id: serviceId,
          hostMachineId: callerMachineId,
          serviceType: 'smb',
          status: request.status,
          bindings,
          configuration: {
            listenOn: 'bound-interfaces',
            authentication: 'kerberos',
            servicePrincipalNames,
            supportedDialects: [...SUPPORTED_DIALECTS],
            serverGuid: this.cryptoProvider.randomUUID()
          },
          runtimeData: { negotiateCount: 0, sessionSetupCount: 0 },
          revision: 0
        };
        const wasRegistered = existing.length === 0;
        const statusChanged = service.status !== request.status;
        const bindingsChanged = JSON.stringify(service.bindings) !== JSON.stringify(bindings);
        const spnsChanged = JSON.stringify(service.configuration.servicePrincipalNames) !== JSON.stringify(servicePrincipalNames);
        if (!wasRegistered && !statusChanged && !bindingsChanged && !spnsChanged) {
          return { changed: false, value: { ok: true, result: {
            installed: true, serviceInstanceId: service.id, status: service.status as 'running' | 'stopped',
            bindings: structuredClone(service.bindings),
            servicePrincipalNames: [...service.configuration.servicePrincipalNames],
            supportedDialects: [...service.configuration.supportedDialects],
            revision: service.revision
          } } };
        }
        service.status = request.status;
        service.bindings = bindings;
        service.configuration = {
          listenOn: 'bound-interfaces',
          authentication: 'kerberos',
          servicePrincipalNames,
          supportedDialects: [...SUPPORTED_DIALECTS],
          serverGuid: service.configuration.serverGuid
        };
        if (statusChanged && request.status === 'stopped' || bindingsChanged || spnsChanged) {
          this.removeMachineState(current.metadata.id, callerMachineId, service.id);
        }
        service.revision += 1;
        current.runtimeState.services[service.id] = service;
        if (wasRegistered) {
          appendServiceEvent(current, callerMachineId, service.id, correlationId,
            simulatedAt, recordedAt, 'protocol.smb.service.registered', {
              serviceInstanceId: service.id, bindingCount: bindings.length, spnCount: servicePrincipalNames.length
            });
        } else if (bindingsChanged || spnsChanged) {
          appendServiceEvent(current, callerMachineId, service.id, correlationId,
            simulatedAt, recordedAt, 'protocol.smb.service.configuration.changed', {
              serviceInstanceId: service.id, bindingCount: bindings.length, spnCount: servicePrincipalNames.length
            });
        }
        if (statusChanged || wasRegistered) {
          appendServiceEvent(current, callerMachineId, service.id, correlationId,
            simulatedAt, recordedAt,
            request.status === 'running' ? 'protocol.smb.service.started' : 'protocol.smb.service.stopped',
            { serviceInstanceId: service.id, status: service.status });
        }
        current.runtimeState.serviceRevision += 1;
        current.metadata.runtimeRevision += 1;
        return { changed: true, value: { ok: true, result: {
          installed: true, serviceInstanceId: service.id, status: service.status as 'running' | 'stopped',
          bindings: structuredClone(service.bindings),
          servicePrincipalNames: [...service.configuration.servicePrincipalNames],
          supportedDialects: [...service.configuration.supportedDialects],
          revision: service.revision
        } } };
      });
    } catch (cause) {
      return { ok: false, error: error('SMB_SERVICE_UNAVAILABLE', cause instanceof Error ? cause.message : 'The SMB Service state could not be updated.') };
    }
  }

  async request(
    labId: string,
    callerMachineId: string,
    argumentsValue: unknown,
    correlationId: string = this.cryptoProvider.randomUUID()
  ): Promise<SmbServiceResult<SmbExchangeResult>> {
    const parsed = SmbExchangeRequestSchema.safeParse(argumentsValue);
    if (!parsed.success) {
      return { ok: false, error: error('SMB_INVALID_REQUEST', 'The SMB exchange request failed schema validation.') };
    }
    const requestPayload = parsed.data.requestPayload;
    let requestHeader: ReturnType<typeof decodeSmb2Header>;
    try { requestHeader = decodeSmb2Header(requestPayload, 'client'); }
    catch (cause) {
      return { ok: false, error: error('SMB_INVALID_REQUEST', cause instanceof Error ? cause.message : 'The SMB2 request header is malformed.') };
    }
    if (requestHeader.command !== SMB2_COMMAND.NEGOTIATE
      && requestHeader.command !== SMB2_COMMAND.SESSION_SETUP && requestHeader.command !== SMB2_COMMAND.TREE_CONNECT) {
      return { ok: false, error: error('SMB_COMMAND_NOT_SUPPORTED', 'Unsupported SMB2 command.') };
    }

    const requestPath = await this.network.deliverTcpPdu(labId, {
      sourceMachineId: callerMachineId,
      sourcePort: parsed.data.sourcePort ?? randomSourcePort(this.cryptoProvider),
      destinationAddress: parsed.data.serverAddress,
      destinationPort: SMB_SERVICE_PORT,
      payload: requestPayload,
      correlationId
    });
    if (!requestPath.ok) {
      return { ok: false, error: networkError(requestPath.error.code, requestPath.error.message, requestPath.error.details) };
    }
    const path = requestPath.result;
    if (path.payloadLength !== requestPayload.length || path.destinationPort !== SMB_SERVICE_PORT) {
      return { ok: false, error: error('SMB_INVALID_REQUEST', 'The Host network path does not match the SMB2 request PDU.') };
    }

    let lab: LabRecord;
    try { lab = await this.repository.getLab(labId); }
    catch { return { ok: false, error: error('SMB_SERVICE_UNAVAILABLE', 'The Lab state could not be read after network delivery.') }; }
    const services = Object.values(lab.runtimeState.services).filter(
      (candidate): candidate is SmbServiceInstanceState =>
        candidate.hostMachineId === path.destinationMachineId
        && candidate.serviceType === 'smb'
        && candidate.bindings.some(binding => binding.interfaceId === path.destinationInterfaceId
          && binding.port === SMB_SERVICE_PORT && binding.transport === 'tcp'
          && (!binding.address || binding.address === path.destinationAddress))
    );
    if (services.length !== 1) {
      return { ok: false, error: error('SMB_PORT_UNREACHABLE', 'No unique Host SMB Service is bound to the delivered network endpoint.') };
    }
    const service = services[0];
    if (!smbServiceRunning(lab.runtimeState, service)) {
      return { ok: false, error: error('SMB_SERVICE_STOPPED', 'The Host SMB Service is stopped.') };
    }
    this.pruneNegotiations();
    this.pruneSessions();

    let dispatched: DispatchResult;
    try {
      dispatched = requestHeader.command === SMB2_COMMAND.TREE_CONNECT
        ? this.treeConnect(lab, service, path, requestHeader, requestPayload)
        : requestHeader.command === SMB2_COMMAND.NEGOTIATE
        ? this.dispatchNegotiate(lab, service, path, requestPayload, requestHeader)
        : await this.dispatchSessionSetup(lab, service, path, requestPayload, requestHeader);
    } catch {
      return { ok: false, error: error('SMB_REQUEST_FAILED', 'The Host SMB service could not process the SMB2 request.') };
    }
    return this.deliverResponse(
      labId, callerMachineId, path, service, dispatched, correlationId, requestHeader
    );
  }

  private treeConnect(lab: LabRecord, service: SmbServiceInstanceState, path: HostUdpDeliveryPath,
    header: ReturnType<typeof decodeSmb2Header>, payload: Uint8Array): DispatchResult {
    this.pruneSessions();
    const session = this.sessions.get(sessionKey(header.sessionId));
    if (!session || session.connectionKey !== negotiationKey(lab.metadata.id, path)
      || session.serviceInstanceId !== service.id || header.treeId !== 0) {
      return this.errorDispatch(header, SMB2_STATUS.ACCESS_DENIED, 'protocol.smb.tree.failed', {});
    }
    const unc = decodeTreeConnectPath(payload);
    const share = registeredShares(lab.runtimeState, path.destinationMachineId)
      .find(item => item.name.toLowerCase() === unc.share.toLowerCase() && item.type === 'disk');
    if (!share || !service.configuration.servicePrincipalNames.includes(normalizeCifsSpn('CIFS/' + unc.host) ?? '')) {
      return this.errorDispatch(header, 0xc00000cc, 'protocol.smb.tree.failed', {});
    }
    let treeId = [...session.trees].find(([, name]) => name === share.name)?.[0];
    if (!treeId) {
      treeId = session.trees.size + 1;
      session.trees.set(treeId, share.name);
    }
    return { status: 0, command: header.command, authenticated: true, sessionId: header.sessionId,
      payload: encodeTreeConnectResponse(header, treeId), eventType: 'protocol.smb.tree.connected',
      eventPayload: { treeId, share: share.name } };
  }

  async accessShares(labId: string, machineId: string, runtimeId: string,
    args: Record<string, unknown>, correlationId: string | undefined): Promise<SmbServiceResult<unknown>> {
    const { host, serverAddress, share } = args;
    if (share !== undefined && (typeof share !== 'string' || !share || share.length > 80 || /[\\/\0]/.test(share))) {
      return { ok: false, error: error('SMB_INVALID_REQUEST', 'Invalid share name.') };
    }
    const setup = await this.sessionSetupWithCachedTicket(labId, machineId, runtimeId, { host, serverAddress }, correlationId);
    if (!setup.ok) return setup;
    const lab = await this.repository.getLab(labId);
    const target = setup.result.serverMachineId;
    const service = lab.runtimeState.services[setup.result.serviceInstanceId];
    if (service?.serviceType !== 'smb' || !smbServiceRunning(lab.runtimeState, service)) {
      return { ok: false, error: error('SMB_SERVICE_STOPPED', 'SMB is unavailable.') };
    }
    if (share === undefined) return { ok: true, result: { shares: registeredShares(lab.runtimeState, target)
      .map(({ name, type }) => ({ name, type })) } };
    const connected = await this.request(labId, machineId, { serverAddress, sourcePort: setup.result.sourcePort,
      requestPayload: encodeTreeConnectRequest(BigInt('0x' + setup.result.sessionId), '\\\\' + host + '\\' + share) }, correlationId);
    if (!connected.ok) return connected;
    if (connected.result.status !== 0) return { ok: false, error: error('SMB_TREE_CONNECT_FAILED', 'Share connection rejected.') };
    return { ok: true, result: { treeId: decodeSmb2Header(connected.result.responsePayload).treeId,
      sessionId: setup.result.sessionId } };
  }

  async sessionSetupWithCachedTicket(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    argumentsValue: unknown,
    correlationId: string = this.cryptoProvider.randomUUID()
  ): Promise<SmbServiceResult<SmbSessionSetupResult>> {
    const parsed = SmbSessionSetupRequestSchema.safeParse(argumentsValue);
    if (!parsed.success) {
      return { ok: false, error: error('SMB_INVALID_REQUEST', 'The SMB session setup request failed schema validation.') };
    }
    const host = parsed.data.host.toLowerCase();
    const sourcePort = randomSourcePort(this.cryptoProvider);
    const servicePrincipalName = normalizeCifsSpn('CIFS/' + host);
    if (!servicePrincipalName) {
      return { ok: false, error: error('SMB_INVALID_REQUEST', 'The SMB host must be a valid DNS hostname.') };
    }
    const negotiated = await this.request(labId, callerMachineId, {
      serverAddress: parsed.data.serverAddress,
      sourcePort,
      requestPayload: encodeSmb2NegotiateRequest({
        messageId: 1n,
        clientGuid: this.cryptoProvider.getRandomValues(new Uint8Array(16))
      })
    }, correlationId);
    if (!negotiated.ok) return { ok: false, error: negotiated.error };
    if (negotiated.result.status !== SMB2_STATUS.SUCCESS) {
      return { ok: false, error: error('SMB_NEGOTIATE_FAILED', 'The SMB server rejected protocol negotiation.', {
        status: negotiated.result.status
      }) };
    }
    let negotiateResponse: ReturnType<typeof decodeSmb2NegotiateResponse>;
    try { negotiateResponse = decodeSmb2NegotiateResponse(negotiated.result.responsePayload); }
    catch { return { ok: false, error: error('SMB_NEGOTIATE_INVALID_RESPONSE', 'The SMB server returned an invalid NEGOTIATE response.') }; }

    const token = await this.ticketCacheService.createSpnegoToken(
      labId, callerMachineId, runtimeId, { servicePrincipalName }
    );
    if (!token.ok) return { ok: false, error: error(token.error.code, token.error.message) };
    const match = /^Negotiate ([A-Za-z0-9+/]+={0,2})$/i.exec(token.result.authorization);
    const spnegoToken = match ? base64Decode(match[1]) : null;
    if (!spnegoToken) return { ok: false, error: error('SMB_GSS_TOKEN_INVALID', 'The Host could not decode its Kerberos SPNEGO token.') };
    const requestPayload = encodeSmb2SessionSetupRequest({ messageId: 2n, securityBuffer: spnegoToken });
    try {
      const setup = await this.request(labId, callerMachineId, {
        serverAddress: parsed.data.serverAddress, sourcePort, requestPayload
      }, correlationId);
      if (!setup.ok) return { ok: false, error: setup.error };
      const response = decodeSmb2SessionSetupResponse(setup.result.responsePayload);
      if (setup.result.status !== SMB2_STATUS.SUCCESS || response.header.sessionId === 0n
        || !setup.result.authenticated) {
        return { ok: false, error: error('SMB_SESSION_SETUP_FAILED', 'The SMB server rejected Kerberos SESSION_SETUP.', {
          status: setup.result.status
        }) };
      }
      return {
        ok: true,
        result: {
          sourcePort,
          serverAddress: setup.result.serverAddress,
          serverMachineId: setup.result.serverMachineId,
          serviceInstanceId: setup.result.serviceInstanceId,
          dialect: negotiateResponse.dialect,
          sessionId: sessionKey(response.header.sessionId),
          authenticated: true
        }
      };
    } finally {
      spnegoToken.fill(0);
      requestPayload.fill(0);
    }
  }

  private dispatchNegotiate(
    lab: LabRecord,
    service: SmbServiceInstanceState,
    path: HostUdpDeliveryPath,
    payload: Uint8Array,
    header: ReturnType<typeof decodeSmb2Header>
  ): DispatchResult {
    let request: ReturnType<typeof decodeSmb2NegotiateRequest>;
    try { request = decodeSmb2NegotiateRequest(payload); }
    catch {
      return this.errorDispatch(header, SMB2_STATUS.INVALID_PARAMETER, 'protocol.smb.negotiate.failed', { reason: 'malformed-request' });
    }
    if ((request.securityMode & 0x02) !== 0) {
      return this.errorDispatch(header, SMB2_STATUS.NOT_SUPPORTED, 'protocol.smb.negotiate.failed', { reason: 'signing-required' });
    }
    const dialect = service.configuration.supportedDialects.find(value => request.dialects.includes(value));
    if (dialect === undefined) {
      return this.errorDispatch(header, SMB2_STATUS.NOT_SUPPORTED, 'protocol.smb.negotiate.failed', { reason: 'no-common-dialect' });
    }
    const key = negotiationKey(lab.metadata.id, path);
    this.pruneNegotiations();
    if (!this.negotiations.has(key) && this.negotiations.size >= MAX_NEGOTIATIONS) {
      return this.errorDispatch(header, SMB2_STATUS.INSUFFICIENT_RESOURCES, 'protocol.smb.negotiate.failed', { reason: 'negotiation-cache-full' });
    }
    this.negotiations.get(key)?.clientGuid.fill(0);
    this.negotiations.set(key, {
      labId: lab.metadata.id,
      clientMachineId: path.sourceMachineId,
      serverMachineId: path.destinationMachineId,
      serviceInstanceId: service.id,
      dialect,
      clientGuid: request.clientGuid.slice(),
      expiresAt: this.now() + NEGOTIATION_TTL_MS
    });
    return {
      payload: encodeSmb2NegotiateResponse(
        header, dialect, uuidBytes(service.configuration.serverGuid), this.now(), this.serverStartedAt
      ),
      status: SMB2_STATUS.SUCCESS,
      command: SMB2_COMMAND.NEGOTIATE,
      authenticated: false,
      dialect,
      eventType: 'protocol.smb.negotiate.completed',
      eventPayload: { serviceInstanceId: service.id, dialect, clientMachineId: path.sourceMachineId }
    };
  }

  private async dispatchSessionSetup(
    lab: LabRecord,
    service: SmbServiceInstanceState,
    path: HostUdpDeliveryPath,
    payload: Uint8Array,
    header: ReturnType<typeof decodeSmb2Header>
  ): Promise<DispatchResult> {
    let request: ReturnType<typeof decodeSmb2SessionSetupRequest>;
    try { request = decodeSmb2SessionSetupRequest(payload); }
    catch {
      return this.errorDispatch(header, SMB2_STATUS.INVALID_PARAMETER, 'protocol.smb.session.setup.failed', { reason: 'malformed-request' });
    }
    if ((request.securityMode & 0x02) !== 0) {
      request.securityBuffer.fill(0);
      return this.errorDispatch(header, SMB2_STATUS.NOT_SUPPORTED, 'protocol.smb.session.setup.failed', { reason: 'signing-required' });
    }
    const key = negotiationKey(lab.metadata.id, path);
    const negotiation = this.negotiations.get(key);
    if (!negotiation || negotiation.expiresAt <= this.now()
      || negotiation.serviceInstanceId !== service.id) {
      request.securityBuffer.fill(0);
      return this.errorDispatch(header, SMB2_STATUS.INVALID_PARAMETER, 'protocol.smb.session.setup.failed', { reason: 'negotiate-required' });
    }

    let token: Uint8Array | null = null;
    let apReq: Uint8Array | null = null;
    let parsedApReq: ReturnType<typeof decodeApReq> | null = null;
    try {
      token = request.securityBuffer.slice();
      apReq = decodeSpnegoInitialToken(token).apReq;
      parsedApReq = decodeApReq(apReq);
      if (parsedApReq.ticket.sname.nameType !== 2
        || parsedApReq.ticket.sname.nameString.length !== 2
        || parsedApReq.ticket.sname.nameString[0].toLowerCase() !== 'cifs') {
        return this.errorDispatch(header, SMB2_STATUS.LOGON_FAILURE, 'protocol.smb.session.setup.failed', { reason: 'wrong-service-principal' });
      }
      const servicePrincipalName = normalizeCifsSpn('CIFS/' + parsedApReq.ticket.sname.nameString[1]);
      if (!servicePrincipalName || !service.configuration.servicePrincipalNames.includes(servicePrincipalName)) {
        return this.errorDispatch(header, SMB2_STATUS.LOGON_FAILURE, 'protocol.smb.session.setup.failed', { reason: 'service-principal-not-registered' });
      }
      const authentication = await this.kerberosAp.authenticate(
        lab.metadata.id, path.destinationMachineId, servicePrincipalName, apReq
      );
      if (!authentication.ok) {
        return this.errorDispatch(header, SMB2_STATUS.LOGON_FAILURE, 'protocol.smb.session.setup.failed', {
          reason: authentication.error.code,
          kerberosErrorCode: authentication.error.kerberosErrorCode
        });
      }
      const networkLogon = await this.evaluateNetworkLogonRight(
        lab, service, authentication.result
      );
      if (!networkLogon.allowed) {
        return this.errorDispatch(header, SMB2_STATUS.LOGON_FAILURE, 'protocol.smb.session.setup.failed', {
          reason: networkLogon.reason,
          userRight: 'SeNetworkLogonRight',
          principalSid: authentication.result.clientSid
        });
      }
      this.pruneSessions();
      if (this.sessions.size >= MAX_SESSIONS) {
        return this.errorDispatch(header, SMB2_STATUS.INSUFFICIENT_RESOURCES, 'protocol.smb.session.setup.failed', { reason: 'session-cache-full' });
      }
      let sessionId = randomSessionId(this.cryptoProvider);
      let attempts = 0;
      while (this.sessions.has(sessionKey(sessionId)) && attempts < 8) {
        sessionId = randomSessionId(this.cryptoProvider);
        attempts += 1;
      }
      if (this.sessions.has(sessionKey(sessionId))) {
        return this.errorDispatch(header, SMB2_STATUS.INSUFFICIENT_RESOURCES, 'protocol.smb.session.setup.failed', { reason: 'session-id-collision' });
      }
      const principal = authentication.result;
      const logon = this.lsass.registerLogonSession({
        labId: lab.metadata.id, machineId: path.destinationMachineId,
        username: principal.clientName, principalSid: principal.clientSid, domain: principal.realm,
        tokenSids: [...principal.groupSids, ...principal.extraSids],
        verifiedGroups: principal.authorizationGroups, primaryGroupSid: principal.primaryGroupSid, logonType: 'Network',
        authPackage: 'Kerberos', logonServer: path.destinationMachineId
      });
      const session: SmbSession = {
        trees: new Map(),
        labId: lab.metadata.id,
        clientMachineId: path.sourceMachineId,
        serverMachineId: path.destinationMachineId,
        serviceInstanceId: service.id,
        sessionId,
        connectionKey: negotiationKey(lab.metadata.id, path),
        dialect: negotiation.dialect,
        logonId: logon.logonId,
        expiresAt: Date.parse(authentication.result.endTime)
      };
      this.sessions.set(sessionKey(sessionId), session);
      negotiation.clientGuid.fill(0);
      this.negotiations.delete(key);
      return {
        payload: encodeSmb2SessionSetupResponse(
          header, SMB2_STATUS.SUCCESS, sessionId, encodeSpnegoAcceptCompleted()
        ),
        status: SMB2_STATUS.SUCCESS,
        command: SMB2_COMMAND.SESSION_SETUP,
        authenticated: true,
        dialect: negotiation.dialect,
        sessionId,
        eventType: 'protocol.smb.session.authenticated',
        eventPayload: {
          serviceInstanceId: service.id,
          sessionId: sessionKey(sessionId),
          clientMachineId: path.sourceMachineId,
          principalName: authentication.result.clientName,
          principalSid: authentication.result.clientSid,
          servicePrincipalName: authentication.result.servicePrincipalName,
          groupCount: authentication.result.groupSids.length,
          dialect: negotiation.dialect
        }
      };
    } catch {
      return this.errorDispatch(header, SMB2_STATUS.LOGON_FAILURE, 'protocol.smb.session.setup.failed', { reason: 'invalid-spnego-token' });
    } finally {
      token?.fill(0);
      apReq?.fill(0);
      parsedApReq?.ticket.encryptedPart.cipher.fill(0);
      parsedApReq?.authenticator.cipher.fill(0);
      request.securityBuffer.fill(0);
    }
  }

  private async evaluateNetworkLogonRight(
    lab: LabRecord,
    service: SmbServiceInstanceState,
    identity: KerberosApAuthentication
  ): Promise<{ allowed: boolean; reason: string }> {
    if (!this.directoryEngine) return { allowed: true, reason: 'not-configured' };
    const machine = lab.runtimeState.machines[service.hostMachineId];
    const membership = machine?.domainMembership;
    // Account provisioning alone is not a domain join. Enforce domain policy
    // only after the Host records the machine's completed membership.
    if (!membership || membership.phase !== 'joined') return { allowed: true, reason: 'not-domain-joined' };
    if (membership.secureChannelState === 'not-established') {
      return { allowed: false, reason: 'machine-secure-channel-unavailable' };
    }
    const domain = lab.runtimeState.domains[membership.domainId];
    const targetReplica = domain && Object.values(lab.runtimeState.directoryReplicas).find(replica =>
      replica.domainControllerId === membership.domainControllerId
      && replica.partitionId === domain.namingContextPartitionId);
    const targetObject = targetReplica?.objects[membership.computerObjectId];
    if (!domain || !targetReplica || !targetObject || targetObject.lifecycle !== 'live'
      || !targetObject.objectClasses.some(name => name.toLowerCase() === 'computer')) {
      return { allowed: false, reason: 'joined-computer-object-unavailable' };
    }
    const facts = lab.runtimeState.machineCapabilities[service.hostMachineId];
    if (!facts?.runtimeId) return { allowed: false, reason: 'machine-runtime-unavailable' };
    const processed = await this.directoryEngine.execute(
      lab.metadata.id,
      service.hostMachineId,
      facts.runtimeId,
      'gpo.process',
      { targetObjectId: targetObject.id, category: 'computer', domainControllerId: targetReplica.domainControllerId },
      'smb-user-rights:' + identity.clientSid
    );
    if (!processed.ok) return { allowed: false, reason: 'computer-policy-unavailable' };
    const result = processed.result as {
      resultantSecurityTemplate?: Array<{ section: string; name: string; value: string }>;
    };
    const entries = result.resultantSecurityTemplate || [];
    const findRight = (name: string) => entries.find(entry =>
      entry.section.toLowerCase() === 'privilege rights' && entry.name.toLowerCase() === name.toLowerCase());
    const allowEntry = findRight('SeNetworkLogonRight');
    const denyEntry = findRight('SeDenyNetworkLogonRight');
    const policy = {
      ...(allowEntry ? { allow: parseUserRightSidList(allowEntry.value) } : {}),
      ...(denyEntry ? { deny: parseUserRightSidList(denyEntry.value) } : {})
    };
    const tokenSids = [
      identity.clientSid,
      ...identity.groupSids,
      ...identity.extraSids,
      'S-1-1-0',  // Everyone
      'S-1-5-11', // Authenticated Users
      'S-1-5-2'   // Network
    ];
    const decision = evaluateUserRight(policy, tokenSids);
    return { allowed: decision.allowed, reason: decision.reason };
  }

  private errorDispatch(
    header: ReturnType<typeof decodeSmb2Header>,
    status: number,
    eventType: string,
    eventPayload: Record<string, unknown>
  ): DispatchResult {
    return {
      payload: encodeSmb2ErrorResponse(header, status),
      status,
      command: header.command,
      authenticated: false,
      eventType,
      eventPayload
    };
  }

  private async deliverResponse(
    labId: string,
    callerMachineId: string,
    requestPath: HostUdpDeliveryPath,
    service: SmbServiceInstanceState,
    dispatched: DispatchResult,
    correlationId: string,
    requestHeader: ReturnType<typeof decodeSmb2Header>
  ): Promise<SmbServiceResult<SmbExchangeResult>> {
    const reversePath = await this.network.deliverTcpPdu(labId, {
      sourceMachineId: requestPath.destinationMachineId,
      sourcePort: requestPath.destinationPort,
      destinationAddress: requestPath.sourceAddress,
      destinationPort: requestPath.sourcePort,
      payload: dispatched.payload,
      correlationId
    }, true);
    if (!reversePath.ok) {
      return { ok: false, error: error('SMB_RESPONSE_UNREACHABLE', reversePath.error.message, reversePath.error.details) };
    }
    if (!sameReversePath(requestPath, reversePath.result)) {
      return { ok: false, error: error('SMB_RESPONSE_PATH_MISMATCH', 'The SMB2 response was delivered through a different reverse network path.') };
    }

    try {
      await this.repository.mutateLab(labId, current => {
        const simulatedAt = current.runtimeState.clock.mode === 'manual'
          ? current.runtimeState.clock.simulatedNow : this.now();
        const recordedAt = this.now();
        const currentService = current.runtimeState.services[service.id];
        if (currentService?.serviceType === 'smb') {
          if (dispatched.command === SMB2_COMMAND.NEGOTIATE) currentService.runtimeData.negotiateCount += 1;
          if (dispatched.command === SMB2_COMMAND.SESSION_SETUP) currentService.runtimeData.sessionSetupCount += 1;
          currentService.revision += 1;
        }
        appendServiceEvent(current, requestPath.destinationMachineId, service.id, correlationId,
          simulatedAt, recordedAt, dispatched.eventType, dispatched.eventPayload);
        current.runtimeState.serviceRevision += 1;
        current.metadata.runtimeRevision += 1;
        return { changed: true, value: undefined };
      });
    } catch {
      return { ok: false, error: error('SMB_SERVICE_UNAVAILABLE', 'The SMB service event could not be recorded.') };
    }

    return {
      ok: true,
      result: {
        serverAddress: requestPath.destinationAddress,
        serverMachineId: requestPath.destinationMachineId,
        serviceInstanceId: service.id,
        command: requestHeader.command,
        status: dispatched.status,
        responsePayload: dispatched.payload,
        responsePayloadLength: dispatched.payload.length,
        authenticated: dispatched.authenticated,
        ...(dispatched.dialect !== undefined ? { dialect: dispatched.dialect } : {}),
        ...(dispatched.sessionId !== undefined ? { sessionId: sessionKey(dispatched.sessionId) } : {})
      }
    };
  }

  private pruneNegotiations(): void {
    const now = this.now();
    for (const [key, value] of this.negotiations) {
      if (value.expiresAt <= now) {
        value.clientGuid.fill(0);
        this.negotiations.delete(key);
      }
    }
  }

  private pruneSessions(): void {
    const now = this.now();
    for (const [key, value] of this.sessions) {
      if (value.expiresAt <= now || !this.lsass.getSession(value.labId, value.serverMachineId, value.logonId))
        this.removeSession(key, value);
    }
  }

  private removeMachineState(labId: string, machineId: string, serviceInstanceId: string): void {
    for (const [key, value] of this.negotiations) {
      if (value.labId === labId && value.serverMachineId === machineId && value.serviceInstanceId === serviceInstanceId) {
        value.clientGuid.fill(0);
        this.negotiations.delete(key);
      }
    }
    for (const [key, value] of this.sessions) {
      if (value.labId === labId && value.serverMachineId === machineId && value.serviceInstanceId === serviceInstanceId) {
        this.removeSession(key, value);
      }
    }
  }

  private removeSession(key: string, session: SmbSession): void {
    this.sessions.delete(key);
    this.lsass.logoffSession(session.labId, session.serverMachineId, session.logonId);
  }
}
