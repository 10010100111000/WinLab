import type {
  HttpServiceInstanceState,
  LabRecord,
  ProtocolServiceEvent
} from '../../types';
import type { LabRepository } from '../../storage/LabRepository';
import { NetworkEngine, type HostUdpDeliveryPath } from '../network/NetworkEngine';
import { KerberosApEngine } from './KerberosApEngine';
import type { KerberosTicketCacheService } from './KerberosTicketCacheService';
import { decodeSpnegoInitialToken } from './KerberosGssWire';
import { decodeHttpRequest, encodeHttpResponse } from './HttpWire';
import {
  HttpExchangeRequestSchema,
  HttpServiceSyncRequestSchema,
  HttpWhoAmIRequestSchema
} from './schemas';

export interface HttpServiceError {
  code: string;
  message: string;
  details?: Record<string, unknown>;
}

export type HttpServiceResult<T> =
  | { ok: true; result: T }
  | { ok: false; error: HttpServiceError };

export interface HttpServiceSyncResult {
  installed: boolean;
  serviceInstanceId: string | null;
  status: 'running' | 'stopped';
  bindings: HttpServiceInstanceState['bindings'];
  servicePrincipalNames: string[];
  revision: number | null;
}

export interface HttpExchangeResult {
  serverAddress: string;
  serverMachineId: string;
  serviceInstanceId: string;
  status: number;
  responsePayload: Uint8Array;
  responsePayloadLength: number;
  authenticated: boolean;
  principalSid?: string;
  servicePrincipalName?: string;
}

const HTTP_SERVICE_PORT = 80;
const MAX_REPLAY_SAFE_BODY_GROUPS = 32;

function error(code: string, message: string, details?: Record<string, unknown>): HttpServiceError {
  return { code, message, ...(details ? { details } : {}) };
}

function validDnsHost(value: string): boolean {
  return value.length > 0 && value.length <= 253
    && value.split('.').every(label =>
      label.length >= 1 && label.length <= 63
      && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label));
}

function normalizeHttpSpn(value: string): string | null {
  if (typeof value !== 'string' || value.length > 512) return null;
  const match = /^HTTP\/(.+)$/i.exec(value.trim());
  if (!match || !validDnsHost(match[1])) return null;
  return 'HTTP/' + match[1].toLowerCase();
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
  serviceInstanceId: string | undefined,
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
    ...(serviceInstanceId ? { serviceInstanceId } : {}),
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

function networkError(code: string, message: string, details?: Record<string, unknown>): HttpServiceError {
  if (code === 'NoRoute') return error('TRANSPORT_NO_ROUTE', message, details);
  if (code === 'HostUnreachable' || code === 'InterfaceDown' || code === 'MachinePoweredOff') {
    return error('TRANSPORT_HOST_UNREACHABLE', message, details);
  }
  if (code === 'PayloadTooLarge') return error('TRANSPORT_PAYLOAD_TOO_LARGE', message, details);
  return error('HTTP_SERVICE_UNAVAILABLE', message, details);
}

function base64Encode(value: Uint8Array): string {
  let binary = '';
  for (let index = 0; index < value.length; index += 1) binary += String.fromCharCode(value[index]);
  return btoa(binary);
}

function base64Decode(value: string): Uint8Array | null {
  if (!value || value.length > 6000 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    return null;
  }
  try {
    const binary = atob(value);
    const result = Uint8Array.from(binary, character => character.charCodeAt(0));
    return base64Encode(result) === value ? result : null;
  } catch {
    return null;
  }
}

function response(status: number, headers: Record<string, string> = {}, body: Uint8Array = new Uint8Array()): Uint8Array {
  return encodeHttpResponse({ status, headers, body });
}

function identityBody(
  identity: {
    clientName: string;
    clientSid: string;
    realm: string;
    servicePrincipalName: string;
    groupSids: string[];
    extraSids: string[];
    authTime: string;
    endTime: string;
    ticketEncryptionType: number;
  }
): Uint8Array {
  const document = {
    authenticated: true,
    principalName: identity.clientName,
    principalSid: identity.clientSid,
    realm: identity.realm,
    servicePrincipalName: identity.servicePrincipalName,
    groupSids: identity.groupSids.slice(0, MAX_REPLAY_SAFE_BODY_GROUPS),
    groupSidsTruncated: identity.groupSids.length > MAX_REPLAY_SAFE_BODY_GROUPS,
    extraSids: identity.extraSids.slice(0, 16),
    authTime: identity.authTime,
    ticketEndTime: identity.endTime,
    ticketEncryptionType: identity.ticketEncryptionType
  };
  return new TextEncoder().encode(JSON.stringify(document));
}

/**
 * Host-owned HTTP Negotiate service.
 *
 * v1 deliberately exposes only GET /__winlab/whoami. It accepts an initial
 * SPNEGO token selecting Kerberos V5 and a one-request GSS context using
 * RFC 4121 replay/sequence flags. HTTP request bodies, NTLM, SPNEGO MIC,
 * delegation, mutual authentication and GSS Wrap/MIC data tokens are not
 * implemented by this endpoint.
 */
export class HttpServiceEngine {
  constructor(
    private readonly repository: LabRepository,
    private readonly network: NetworkEngine,
    private readonly kerberosAp: KerberosApEngine,
    private readonly ticketCacheService: Pick<KerberosTicketCacheService, 'createSpnegoToken'>,
    private readonly now: () => number = () => Date.now(),
    private readonly cryptoProvider: Crypto = globalThis.crypto
  ) {}

  async syncService(
    labId: string,
    callerMachineId: string,
    argumentsValue: unknown,
    correlationId: string = this.cryptoProvider.randomUUID()
  ): Promise<HttpServiceResult<HttpServiceSyncResult>> {
    const parsed = HttpServiceSyncRequestSchema.safeParse(argumentsValue);
    if (!parsed.success) {
      return {
        ok: false,
        error: error('HTTP_INVALID_CONFIGURATION', 'The HTTP Service synchronization request failed schema validation.', {
          issues: parsed.error.issues.map(issue => ({ path: issue.path, message: issue.message }))
        })
      };
    }
    const syncRequest = parsed.data;
    const servicePrincipalNames = [...new Set(syncRequest.servicePrincipalNames.map(normalizeHttpSpn))];
    if (servicePrincipalNames.some(value => value === null)) {
      return { ok: false, error: error('HTTP_INVALID_CONFIGURATION', 'Every HTTP service SPN must use the form HTTP/hostname.') };
    }
    const normalizedSpns = servicePrincipalNames as string[];
    try {
      return await this.repository.mutateLab<HttpServiceResult<HttpServiceSyncResult>>(labId, current => {
        const simulatedAt = current.runtimeState.clock.mode === 'manual'
          ? current.runtimeState.clock.simulatedNow : this.now();
        const recordedAt = this.now();
        const existing = Object.values(current.runtimeState.services).filter(
          (candidate): candidate is HttpServiceInstanceState =>
            candidate.hostMachineId === callerMachineId && candidate.serviceType === 'http'
        );
        const serviceId = existing[0]?.id || 'http-' + callerMachineId;

        if (!syncRequest.installed) {
          if (!existing.length) {
            return {
              changed: false,
              value: {
                ok: true,
                result: {
                  installed: false, serviceInstanceId: null, status: 'stopped',
                  bindings: [], servicePrincipalNames: [], revision: null
                }
              }
            };
          }
          for (const service of existing) {
            delete current.runtimeState.services[service.id];
            appendServiceEvent(current, callerMachineId, service.id, correlationId,
              simulatedAt, recordedAt, 'protocol.http.service.removed', {
                serviceInstanceId: service.id, reason: 'web-server-role-uninstalled'
              });
          }
          current.runtimeState.serviceRevision += 1;
          current.metadata.runtimeRevision += 1;
          return {
            changed: true,
            value: {
              ok: true,
              result: {
                installed: false, serviceInstanceId: null, status: 'stopped',
                bindings: [], servicePrincipalNames: [], revision: null
              }
            }
          };
        }

        if (!current.blueprint.machines[callerMachineId] || !current.runtimeState.machines[callerMachineId]) {
          return { changed: false, value: { ok: false, error: error('HTTP_SERVICE_UNAVAILABLE', 'The caller Machine does not exist in this Lab.') } };
        }
        if (existing.length > 1) {
          return {
            changed: false,
            value: { ok: false, error: error('HTTP_SERVICE_UNAVAILABLE', 'More than one HTTP Service Instance is registered on this Machine.') }
          };
        }
        const machineNetwork = current.runtimeState.machineNetworks[callerMachineId];
        const interfaceIds = machineNetwork
          ? Object.keys(machineNetwork.interfaces).filter(interfaceId =>
              current.blueprint.networkInterfaces[interfaceId]?.machineId === callerMachineId)
          : [];
        if (!interfaceIds.length) {
          return { changed: false, value: { ok: false, error: error('HTTP_SERVICE_UNAVAILABLE', 'The HTTP Server Machine has no registered Network Interface.') } };
        }
        if (syncRequest.status === 'running' && current.runtimeState.machines[callerMachineId].powerState !== 'running') {
          return { changed: false, value: { ok: false, error: error('HTTP_SERVICE_UNAVAILABLE', 'The HTTP service cannot run while its host Machine is powered off.') } };
        }

        const bindings = interfaceIds.map(interfaceId => ({
          interfaceId, port: HTTP_SERVICE_PORT, transport: 'tcp' as const
        }));
        const collision = current.runtimeState.services[serviceId];
        if (collision && collision.serviceType !== 'http') {
          return {
            changed: false,
            value: { ok: false, error: error('HTTP_SERVICE_UNAVAILABLE', 'The stable HTTP Service Instance ID is already used by another Protocol Service.') }
          };
        }
        const service: HttpServiceInstanceState = existing[0] || {
          id: serviceId,
          hostMachineId: callerMachineId,
          serviceType: 'http',
          status: syncRequest.status,
          bindings,
          configuration: {
            listenOn: 'bound-interfaces',
            authentication: 'kerberos-negotiate',
            servicePrincipalNames: normalizedSpns
          },
          runtimeData: { requestCount: 0 },
          revision: 0
        };
        const wasRegistered = existing.length === 0;
        const statusChanged = service.status !== syncRequest.status;
        const bindingsChanged = JSON.stringify(service.bindings) !== JSON.stringify(bindings);
        const spnsChanged = JSON.stringify(service.configuration.servicePrincipalNames) !== JSON.stringify(normalizedSpns);
        if (!wasRegistered && !statusChanged && !bindingsChanged && !spnsChanged) {
          return {
            changed: false,
            value: {
              ok: true,
              result: {
                installed: true,
                serviceInstanceId: service.id,
                status: service.status as 'running' | 'stopped',
                bindings: structuredClone(service.bindings),
                servicePrincipalNames: [...service.configuration.servicePrincipalNames],
                revision: service.revision
              }
            }
          };
        }

        service.status = syncRequest.status;
        service.bindings = bindings;
        service.configuration = {
          listenOn: 'bound-interfaces',
          authentication: 'kerberos-negotiate',
          servicePrincipalNames: normalizedSpns
        };
        service.revision += 1;
        current.runtimeState.services[service.id] = service;
        if (wasRegistered) {
          appendServiceEvent(current, callerMachineId, service.id, correlationId,
            simulatedAt, recordedAt, 'protocol.http.service.registered', {
              serviceInstanceId: service.id, bindingCount: bindings.length, spnCount: normalizedSpns.length
            });
        } else if (bindingsChanged || spnsChanged) {
          appendServiceEvent(current, callerMachineId, service.id, correlationId,
            simulatedAt, recordedAt, 'protocol.http.service.configuration.changed', {
              serviceInstanceId: service.id, bindingCount: bindings.length, spnCount: normalizedSpns.length
            });
        }
        if (statusChanged || wasRegistered) {
          appendServiceEvent(current, callerMachineId, service.id, correlationId,
            simulatedAt, recordedAt,
            syncRequest.status === 'running' ? 'protocol.http.service.started' : 'protocol.http.service.stopped',
            { serviceInstanceId: service.id, status: service.status });
        }
        current.runtimeState.serviceRevision += 1;
        current.metadata.runtimeRevision += 1;
        return {
          changed: true,
          value: {
            ok: true,
            result: {
              installed: true,
              serviceInstanceId: service.id,
              status: service.status as 'running' | 'stopped',
              bindings: structuredClone(service.bindings),
              servicePrincipalNames: [...service.configuration.servicePrincipalNames],
              revision: service.revision
            }
          }
        };
      });
    } catch (cause) {
      return { ok: false, error: error('HTTP_SERVICE_UNAVAILABLE', cause instanceof Error ? cause.message : 'The HTTP Service state could not be updated.') };
    }
  }

  async requestWithCachedTicket(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    argumentsValue: unknown,
    correlationId: string = this.cryptoProvider.randomUUID()
  ): Promise<HttpServiceResult<HttpExchangeResult>> {
    const parsed = HttpWhoAmIRequestSchema.safeParse(argumentsValue);
    if (!parsed.success) {
      return {
        ok: false,
        error: error('HTTP_INVALID_REQUEST', 'The HTTP whoami request failed schema validation.', {
          issues: parsed.error.issues.map(issue => ({ path: issue.path, message: issue.message }))
        })
      };
    }
    const host = parsed.data.host.toLowerCase();
    const servicePrincipalName = 'HTTP/' + host;
    const token = await this.ticketCacheService.createSpnegoToken(
      labId, callerMachineId, runtimeId, { servicePrincipalName }
    );
    if (!token.ok) {
      return { ok: false, error: error(token.error.code, token.error.message) };
    }
    const requestPayload = new TextEncoder().encode(
      'GET /__winlab/whoami HTTP/1.1\r\n'
      + 'Host: ' + host + '\r\n'
      + 'Authorization: ' + token.result.authorization + '\r\n'
      + 'Connection: close\r\n\r\n'
    );
    try {
      return await this.request(labId, callerMachineId, {
        serverAddress: parsed.data.serverAddress,
        requestPayload
      }, correlationId);
    } finally {
      requestPayload.fill(0);
    }
  }

  async request(
    labId: string,
    callerMachineId: string,
    argumentsValue: unknown,
    correlationId: string = this.cryptoProvider.randomUUID()
  ): Promise<HttpServiceResult<HttpExchangeResult>> {
    const parsed = HttpExchangeRequestSchema.safeParse(argumentsValue);
    if (!parsed.success) {
      return {
        ok: false,
        error: error('HTTP_INVALID_REQUEST', 'The HTTP exchange request failed schema validation.', {
          issues: parsed.error.issues.map(issue => ({ path: issue.path, message: issue.message }))
        })
      };
    }
    const requestPayload = parsed.data.requestPayload;
    let httpRequest: ReturnType<typeof decodeHttpRequest>;
    try { httpRequest = decodeHttpRequest(requestPayload); }
    catch (cause) {
      return { ok: false, error: error('HTTP_INVALID_REQUEST', cause instanceof Error ? cause.message : 'The HTTP request PDU is malformed.') };
    }

    const requestPath = await this.network.deliverTcpPdu(labId, {
      sourceMachineId: callerMachineId,
      sourcePort: randomSourcePort(this.cryptoProvider),
      destinationAddress: parsed.data.serverAddress,
      destinationPort: HTTP_SERVICE_PORT,
      payload: requestPayload,
      correlationId
    });
    if (!requestPath.ok) {
      return { ok: false, error: networkError(requestPath.error.code, requestPath.error.message, requestPath.error.details) };
    }
    const path = requestPath.result;
    if (path.payloadLength !== requestPayload.length || path.destinationPort !== HTTP_SERVICE_PORT) {
      return { ok: false, error: error('HTTP_INVALID_REQUEST', 'The Host network path does not match the HTTP request PDU.') };
    }

    let lab: LabRecord;
    try { lab = await this.repository.getLab(labId); }
    catch {
      return { ok: false, error: error('HTTP_SERVICE_UNAVAILABLE', 'The Lab state could not be read after network delivery.') };
    }
    const services = Object.values(lab.runtimeState.services).filter(
      (candidate): candidate is HttpServiceInstanceState =>
        candidate.hostMachineId === path.destinationMachineId
        && candidate.serviceType === 'http'
        && candidate.bindings.some(binding => binding.interfaceId === path.destinationInterfaceId
          && binding.port === HTTP_SERVICE_PORT && binding.transport === 'tcp'
          && (!binding.address || binding.address === path.destinationAddress))
    );
    if (services.length !== 1) {
      return { ok: false, error: error('HTTP_PORT_UNREACHABLE', 'No unique Host HTTP Service is bound to the delivered network endpoint.') };
    }
    const service = services[0];
    if (service.status !== 'running') {
      return { ok: false, error: error('HTTP_SERVICE_STOPPED', 'The Host HTTP Service is stopped.') };
    }
    if (httpRequest.path !== '/__winlab/whoami') {
      return await this.deliverResponse(labId, callerMachineId, path, service, 404,
        response(404, { 'Content-Type': 'text/plain; charset=utf-8' }, new TextEncoder().encode('Not Found')),
        false, undefined, correlationId, httpRequest);
    }

    const expectedSpn = 'HTTP/' + httpRequest.host;
    if (!service.configuration.servicePrincipalNames.includes(expectedSpn)) {
      return await this.deliverResponse(labId, callerMachineId, path, service, 421,
        response(421, { 'Content-Type': 'text/plain; charset=utf-8' }, new TextEncoder().encode('Misdirected Request')),
        false, undefined, correlationId, httpRequest);
    }
    if (!httpRequest.authorization) {
      return await this.deliverResponse(labId, callerMachineId, path, service, 401,
        response(401, { 'WWW-Authenticate': 'Negotiate' }), false, undefined, correlationId, httpRequest);
    }

    const authorization = /^Negotiate[ \t]+([A-Za-z0-9+/]+={0,2})$/i.exec(httpRequest.authorization);
    const token = authorization ? base64Decode(authorization[1]) : null;
    if (!token) {
      return await this.deliverResponse(labId, callerMachineId, path, service, 401,
        response(401, { 'WWW-Authenticate': 'Negotiate' }), false, undefined, correlationId, httpRequest);
    }
    let apReq: Uint8Array | null = null;
    try { apReq = decodeSpnegoInitialToken(token).apReq; }
    catch {
      token.fill(0);
      return await this.deliverResponse(labId, callerMachineId, path, service, 401,
        response(401, { 'WWW-Authenticate': 'Negotiate' }), false, undefined, correlationId, httpRequest);
    }
    token.fill(0);

    const authentication = await this.kerberosAp.authenticate(
      labId, path.destinationMachineId, expectedSpn, apReq
    );
    apReq.fill(0);
    if (!authentication.ok) {
      return await this.deliverResponse(labId, callerMachineId, path, service, 401,
        response(401, { 'WWW-Authenticate': 'Negotiate' }), false, undefined, correlationId, httpRequest);
    }

    const body = identityBody(authentication.result);
    const payload = response(200, { 'Content-Type': 'application/json; charset=utf-8' }, body);
    return await this.deliverResponse(labId, callerMachineId, path, service, 200, payload,
      true, authentication.result, correlationId, httpRequest);
  }

  private async deliverResponse(
    labId: string,
    callerMachineId: string,
    requestPath: HostUdpDeliveryPath,
    service: HttpServiceInstanceState,
    status: number,
    responsePayload: Uint8Array,
    authenticated: boolean,
    identity: {
      clientName: string;
      clientSid: string;
      servicePrincipalName: string;
    } | undefined,
    correlationId: string,
    httpRequest: ReturnType<typeof decodeHttpRequest>
  ): Promise<HttpServiceResult<HttpExchangeResult>> {
    const reversePath = await this.network.deliverTcpPdu(labId, {
      sourceMachineId: requestPath.destinationMachineId,
      sourcePort: requestPath.destinationPort,
      destinationAddress: requestPath.sourceAddress,
      destinationPort: requestPath.sourcePort,
      payload: responsePayload,
      correlationId
    }, true);
    if (!reversePath.ok) {
      return { ok: false, error: error('HTTP_RESPONSE_UNREACHABLE', reversePath.error.message, reversePath.error.details) };
    }
    if (!sameReversePath(requestPath, reversePath.result)) {
      return { ok: false, error: error('HTTP_RESPONSE_PATH_MISMATCH', 'The HTTP response was delivered through a different reverse network path.') };
    }

    try {
      await this.repository.mutateLab(labId, current => {
        const simulatedAt = current.runtimeState.clock.mode === 'manual'
          ? current.runtimeState.clock.simulatedNow : this.now();
        const recordedAt = this.now();
        const currentService = current.runtimeState.services[service.id];
        if (currentService?.serviceType === 'http') {
          currentService.runtimeData.requestCount += 1;
          currentService.revision += 1;
        }
        appendServiceEvent(current, requestPath.destinationMachineId, service.id, correlationId,
          simulatedAt, recordedAt, 'protocol.http.request.completed', {
            serviceInstanceId: service.id,
            method: httpRequest.method,
            path: httpRequest.path,
            status,
            authenticated,
            ...(identity ? {
              principalName: identity.clientName,
              principalSid: identity.clientSid,
              servicePrincipalName: identity.servicePrincipalName
            } : {})
          });
        current.runtimeState.serviceRevision += 1;
        current.metadata.runtimeRevision += 1;
        return { changed: true, value: undefined };
      });
    } catch {
      return { ok: false, error: error('HTTP_SERVICE_UNAVAILABLE', 'The HTTP service event could not be recorded.') };
    }

    return {
      ok: true,
      result: {
        serverAddress: requestPath.destinationAddress,
        serverMachineId: requestPath.destinationMachineId,
        serviceInstanceId: service.id,
        status,
        responsePayload,
        responsePayloadLength: responsePayload.length,
        authenticated,
        ...(identity ? {
          principalSid: identity.clientSid,
          servicePrincipalName: identity.servicePrincipalName
        } : {})
      }
    };
  }
}
