import type {
  DnsResourceRecord,
  DnsServiceInstanceState,
  DnsZoneState,
  LabRecord
} from '../../types';
import type { LabRepository } from '../../storage/LabRepository';
import { NetworkEngine, type HostUdpDeliveryPath } from '../network/NetworkEngine';
import {
  canonicalizeDnsName,
  decodeDnsQuery,
  DnsWireError,
  encodeDnsQuery,
  encodeDnsResponse,
  type DnsWireQuery,
  type DnsWireResourceRecord,
  type DnsWireResponse
} from './DnsWire';
import { DnsResolveRequestSchema, type DnsRecordType } from './schemas';

export type ProtocolServiceErrorCode =
  | 'DNS_SERVER_NOT_CONFIGURED'
  | 'DNS_SERVER_UNAVAILABLE'
  | 'DNS_SERVICE_STOPPED'
  | 'DNS_PORT_UNREACHABLE'
  | 'DNS_INVALID_NAME'
  | 'DNS_INVALID_RECORD'
  | 'DNS_NOT_SUPPORTED'
  | 'TRANSPORT_NO_ROUTE'
  | 'TRANSPORT_HOST_UNREACHABLE'
  | 'TRANSPORT_PAYLOAD_TOO_LARGE';

export interface ProtocolServiceError {
  code: ProtocolServiceErrorCode;
  message: string;
  details?: Record<string, unknown>;
}

export type ProtocolServiceResult<T> =
  | { ok: true; result: T }
  | { ok: false; error: ProtocolServiceError };

export interface DnsResolutionResult {
  serverAddress: string;
  serverMachineId: string;
  serviceInstanceId: string;
  question: { name: string; type: DnsRecordType };
  responseCode: number;
  authoritative: boolean;
  truncated: boolean;
  answers: DnsWireResourceRecord[];
  authority: DnsWireResourceRecord[];
  responsePayloadLength: number;
}

interface DnsDispatchSuccess {
  ok: true;
  serviceInstanceId: string;
  response: DnsWireResponse;
  responsePayload: Uint8Array;
  answers: DnsWireResourceRecord[];
  authority: DnsWireResourceRecord[];
  truncated: boolean;
}

interface DnsDispatchFailure {
  ok: false;
  error: ProtocolServiceError;
}

type DnsDispatchResult = DnsDispatchSuccess | DnsDispatchFailure;

function error(code: ProtocolServiceErrorCode, message: string, details?: Record<string, unknown>): ProtocolServiceError {
  return { code, message, details };
}

function mapNetworkError(code: string, message: string, details?: Record<string, unknown>): ProtocolServiceError {
  if (code === 'NoRoute') return error('TRANSPORT_NO_ROUTE', message, details);
  if (code === 'HostUnreachable' || code === 'InterfaceDown' || code === 'MachinePoweredOff') {
    return error('TRANSPORT_HOST_UNREACHABLE', message, details);
  }
  if (code === 'PayloadTooLarge') return error('TRANSPORT_PAYLOAD_TOO_LARGE', message, details);
  if (code === 'CommandNotSupported') return error('DNS_NOT_SUPPORTED', message, details);
  return error('DNS_SERVER_UNAVAILABLE', message, details);
}

function absoluteOwner(ownerName: string, zoneName: string): string {
  const zone = canonicalizeDnsName(zoneName);
  if (ownerName === '@') return zone;
  const owner = ownerName.trim().toLowerCase().replace(/\.$/, '');
  const zoneWithoutRoot = zone.slice(0, -1);
  if (owner === zoneWithoutRoot || owner.endsWith('.' + zoneWithoutRoot)) {
    return canonicalizeDnsName(owner);
  }
  return canonicalizeDnsName(owner + '.' + zoneWithoutRoot);
}

function toWireRecord(record: DnsResourceRecord, zone: DnsZoneState): DnsWireResourceRecord {
  const base = { name: absoluteOwner(record.ownerName, zone.name), ttl: record.ttl };
  switch (record.type) {
    case 'A':
      return { ...base, type: 'A', data: { address: record.data.address } };
    case 'AAAA':
      return { ...base, type: 'AAAA', data: { address: record.data.address } };
    case 'CNAME':
      return { ...base, type: 'CNAME', data: { target: record.data.target } };
    case 'NS':
      return { ...base, type: 'NS', data: { target: record.data.target } };
    case 'PTR':
      return { ...base, type: 'PTR', data: { target: record.data.target } };
    case 'MX':
      return { ...base, type: 'MX', data: { preference: record.data.preference, exchange: record.data.exchange } };
    case 'SRV':
      return {
        ...base,
        type: 'SRV',
        data: {
          priority: record.data.priority,
          weight: record.data.weight,
          port: record.data.port,
          target: record.data.target
        }
      };
    case 'TXT':
      return { ...base, type: 'TXT', data: { strings: [...record.data.strings] } };
    case 'SOA':
      return {
        ...base,
        type: 'SOA',
        data: {
          primaryServer: record.data.primaryServer,
          responsibleParty: record.data.responsibleParty,
          serial: zone.serial,
          refresh: record.data.refresh,
          retry: record.data.retry,
          expire: record.data.expire,
          minimum: record.data.minimum
        }
      };
  }
}

function selectZone(zones: DnsZoneState[], name: string): DnsZoneState | null {
  return zones
    .filter(zone => !zone.paused)
    .filter(zone => {
      const zoneName = canonicalizeDnsName(zone.name);
      return name === zoneName || name.endsWith('.' + zoneName);
    })
    .sort((a, b) => canonicalizeDnsName(b.name).length - canonicalizeDnsName(a.name).length)[0] || null;
}

function soaAuthority(zone: DnsZoneState): DnsWireResourceRecord[] {
  const soa = zone.records.find(record => record.type === 'SOA' && record.ownerName === '@');
  return soa ? [toWireRecord(soa, zone)] : [];
}

function resolveAuthoritativeQuery(service: DnsServiceInstanceState, query: DnsWireQuery): DnsWireResponse {
  const questionName = canonicalizeDnsName(query.question.name);
  const zones = Object.values(service.runtimeData.zones);
  const initialZone = selectZone(zones, questionName);
  if (!initialZone) {
    return {
      id: query.id,
      requestFlags: query.flags,
      question: query.question,
      authoritative: false,
      rcode: 5,
      answers: [],
      authority: []
    };
  }

  const answers: DnsWireResourceRecord[] = [];
  let authority: DnsWireResourceRecord[] = [];
  let rcode = 0;
  let currentName = questionName;
  const visited = new Set<string>();

  for (let hop = 0; hop <= 8; hop++) {
    if (visited.has(currentName)) {
      rcode = 2;
      break;
    }
    visited.add(currentName);

    const zone = selectZone(zones, currentName);
    if (!zone) break;
    const ownerRecords = zone.records.filter(record => absoluteOwner(record.ownerName, zone.name) === currentName);
    if (!ownerRecords.length) {
      if (hop === 0 || answers.length > 0) {
        rcode = 3;
        authority = soaAuthority(zone);
      }
      break;
    }

    const cname = ownerRecords.find(record => record.type === 'CNAME');
    if (cname && query.question.type !== 'CNAME') {
      answers.push(toWireRecord(cname, zone));
      const target = canonicalizeDnsName(cname.data.target);
      if (visited.has(target) || hop === 8) {
        rcode = 2;
        break;
      }
      currentName = target;
      continue;
    }

    const matching = ownerRecords.filter(record => record.type === query.question.type);
    if (matching.length) {
      answers.push(...matching.map(record => toWireRecord(record, zone)));
    } else if (answers.length === 0) {
      authority = soaAuthority(zone);
    }
    break;
  }

  return {
    id: query.id,
    requestFlags: query.flags,
    question: query.question,
    authoritative: true,
    rcode,
    answers,
    authority
  };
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
  events.push({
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
  });
  if (events.length > 1000) events.splice(0, events.length - 1000);
}

function serviceFailure(
  lab: LabRecord,
  hostMachineId: string,
  serviceInstanceId: string | undefined,
  correlationId: string,
  now: number,
  recordedAt: number,
  failure: ProtocolServiceError,
  queryName: string,
  queryType: string
): DnsDispatchFailure {
  appendServiceEvent(lab, hostMachineId, serviceInstanceId, correlationId, now, recordedAt, 'protocol.dns.query.failed', {
    queryName,
    queryType,
    errorCode: failure.code
  });
  lab.runtimeState.serviceRevision += 1;
  lab.metadata.runtimeRevision += 1;
  return { ok: false, error: failure };
}

export class ProtocolServiceEngine {
  constructor(
    private readonly repository: LabRepository,
    private readonly networkEngine: NetworkEngine,
    private readonly now: () => number = () => Date.now()
  ) {}

  async resolveDns(
    labId: string,
    callerMachineId: string,
    request: unknown,
    correlationId: string = crypto.randomUUID()
  ): Promise<ProtocolServiceResult<DnsResolutionResult>> {
    const parsed = DnsResolveRequestSchema.safeParse(request);
    if (!parsed.success) {
      return {
        ok: false,
        error: error('DNS_INVALID_NAME', 'The DNS resolve request failed schema validation.', {
          issues: parsed.error.issues.map(issue => ({ path: issue.path, message: issue.message }))
        })
      };
    }

    let queryName: string;
    let queryPayload: Uint8Array;
    const queryIdBuffer = new Uint16Array(1);
    crypto.getRandomValues(queryIdBuffer);
    try {
      queryName = canonicalizeDnsName(parsed.data.name);
      queryPayload = encodeDnsQuery(queryIdBuffer[0], queryName, parsed.data.type);
    } catch (cause) {
      const failure = cause instanceof DnsWireError
        ? error(cause.code === 'NotSupported' ? 'DNS_NOT_SUPPORTED' : 'DNS_INVALID_NAME', cause.message)
        : error('DNS_INVALID_NAME', cause instanceof Error ? cause.message : 'The DNS name is invalid.');
      return { ok: false, error: failure };
    }

    let lab: LabRecord;
    try {
      lab = await this.repository.getLab(labId);
    } catch (cause) {
      return {
        ok: false,
        error: error('DNS_SERVER_NOT_CONFIGURED', cause instanceof Error ? cause.message : 'The Lab could not be read.')
      };
    }
    const callerNetwork = lab.runtimeState.machineNetworks[callerMachineId];
    if (!lab.blueprint.machines[callerMachineId] || !callerNetwork) {
      return { ok: false, error: error('DNS_SERVER_NOT_CONFIGURED', 'The caller Machine has no Lab Network configuration.') };
    }

    const configuredServers = parsed.data.server
      ? [parsed.data.server]
      : [...new Set(Object.values(callerNetwork.interfaces).flatMap(config => config.dnsServers))];
    if (!configuredServers.length) {
      return { ok: false, error: error('DNS_SERVER_NOT_CONFIGURED', 'No DNS Server is configured on the caller Machine.') };
    }

    let delivery: Awaited<ReturnType<NetworkEngine['deliverUdp']>> | null = null;
    let lastTransportError: ProtocolServiceError | null = null;
    for (const serverAddress of configuredServers) {
      delivery = await this.networkEngine.deliverUdp(labId, {
        sourceMachineId: callerMachineId,
        sourcePort: 53000,
        destinationAddress: serverAddress,
        destinationPort: 53,
        payload: queryPayload,
        correlationId
      });
      if (delivery.ok) break;
      lastTransportError = mapNetworkError(delivery.error.code, delivery.error.message, delivery.error.details);
      if (parsed.data.server) break;
    }
    if (!delivery || !delivery.ok) {
      return { ok: false, error: lastTransportError || error('DNS_SERVER_UNAVAILABLE', 'No configured DNS Server could be reached.') };
    }

    const path = delivery.result as HostUdpDeliveryPath;
    let dispatch: DnsDispatchResult;
    try {
      dispatch = await this.repository.mutateLab<DnsDispatchResult>(labId, current => {
        const simulatedAt = current.runtimeState.clock.mode === 'manual'
          ? current.runtimeState.clock.simulatedNow
          : this.now();
        const recordedAt = this.now();
        const hostServices = Object.values(current.runtimeState.services).filter((candidate): candidate is DnsServiceInstanceState =>
          candidate.hostMachineId === path.destinationMachineId && candidate.serviceType === 'dns');

        if (!hostServices.length) {
          return {
            changed: true,
            value: serviceFailure(
              current, path.destinationMachineId, undefined, correlationId, simulatedAt, recordedAt,
              error('DNS_SERVER_UNAVAILABLE', 'The destination Machine has no DNS Service Instance.'),
              queryName, parsed.data.type
            )
          };
        }

        const matchingServices = hostServices.filter(candidate => candidate.bindings.some(item =>
          item.interfaceId === path.destinationInterfaceId
          && item.port === 53
          && item.transport === 'udp'
          && (!item.address || item.address === path.destinationAddress)));

        if (!matchingServices.length) {
          return {
            changed: true,
            value: serviceFailure(
              current, path.destinationMachineId, hostServices[0].id, correlationId, simulatedAt, recordedAt,
              error('DNS_PORT_UNREACHABLE', 'No DNS UDP 53 binding matches the destination NIC and address.', {
                serviceInstanceIds: hostServices.map(candidate => candidate.id),
                interfaceId: path.destinationInterfaceId,
                address: path.destinationAddress
              }),
              queryName, parsed.data.type
            )
          };
        }

        if (matchingServices.length > 1) {
          return {
            changed: true,
            value: serviceFailure(
              current, path.destinationMachineId, undefined, correlationId, simulatedAt, recordedAt,
              error('DNS_SERVER_UNAVAILABLE', 'Multiple DNS Service Instances claim the same destination endpoint.', {
                serviceInstanceIds: matchingServices.map(candidate => candidate.id),
                interfaceId: path.destinationInterfaceId,
                address: path.destinationAddress
              }),
              queryName, parsed.data.type
            )
          };
        }

        const service = matchingServices[0];
        if (service.status !== 'running') {
          return {
            changed: true,
            value: serviceFailure(
              current, path.destinationMachineId, service.id, correlationId, simulatedAt, recordedAt,
              error('DNS_SERVICE_STOPPED', 'The destination DNS Service Instance is not running.', { serviceInstanceId: service.id }),
              queryName, parsed.data.type
            )
          };
        }

        try {
          const query = decodeDnsQuery(queryPayload);
          const response = resolveAuthoritativeQuery(service, query);
          const responsePayload = encodeDnsResponse(response);
          const responseView = new DataView(responsePayload.buffer, responsePayload.byteOffset, responsePayload.byteLength);
          const answerCount = responseView.getUint16(6, false);
          const authorityCount = responseView.getUint16(8, false);
          const truncated = (responseView.getUint16(2, false) & 0x0200) !== 0;
          const answers = response.answers.slice(0, answerCount);
          const authority = (response.authority || []).slice(0, authorityCount);

          appendServiceEvent(current, path.destinationMachineId, service.id, correlationId, simulatedAt, recordedAt, 'protocol.dns.query.received', {
            queryName,
            queryType: parsed.data.type,
            sourceMachineId: callerMachineId,
            sourceAddress: path.sourceAddress
          });
          appendServiceEvent(current, path.destinationMachineId, service.id, correlationId, simulatedAt, recordedAt, 'protocol.dns.query.answered', {
            queryName,
            queryType: parsed.data.type,
            responseCode: response.rcode,
            answerCount,
            authorityCount,
            responsePayloadLength: responsePayload.byteLength,
            truncated
          });
          current.runtimeState.serviceRevision += 1;
          current.metadata.runtimeRevision += 1;
          return {
            changed: true,
            value: {
              ok: true,
              serviceInstanceId: service.id,
              response,
              responsePayload,
              answers,
              authority,
              truncated
            } as DnsDispatchSuccess
          };
        } catch (cause) {
          const failure = cause instanceof DnsWireError
            ? error('DNS_INVALID_RECORD', cause.message)
            : error('DNS_INVALID_RECORD', cause instanceof Error ? cause.message : 'The DNS Service could not encode a response.');
          return {
            changed: true,
            value: serviceFailure(
              current, path.destinationMachineId, service.id, correlationId, simulatedAt, recordedAt,
              failure, queryName, parsed.data.type
            )
          };
        }
      });
    } catch (cause) {
      return {
        ok: false,
        error: error('DNS_SERVER_UNAVAILABLE', cause instanceof Error ? cause.message : 'The DNS Service could not process the query.')
      };
    }

    if (!dispatch.ok) return { ok: false, error: dispatch.error };

    const reverseDelivery = await this.networkEngine.deliverUdp(labId, {
      sourceMachineId: path.destinationMachineId,
      sourcePort: 53,
      destinationAddress: path.sourceAddress,
      destinationPort: path.sourcePort,
      payload: dispatch.responsePayload,
      correlationId
    });
    if (!reverseDelivery.ok) {
      return {
        ok: false,
        error: mapNetworkError(reverseDelivery.error.code, reverseDelivery.error.message, reverseDelivery.error.details)
      };
    }

    return {
      ok: true,
      result: {
        serverAddress: path.destinationAddress,
        serverMachineId: path.destinationMachineId,
        serviceInstanceId: dispatch.serviceInstanceId,
        question: { name: queryName, type: parsed.data.type },
        responseCode: dispatch.response.rcode,
        authoritative: dispatch.response.authoritative,
        truncated: dispatch.truncated,
        answers: dispatch.answers,
        authority: dispatch.authority,
        responsePayloadLength: dispatch.responsePayload.byteLength
      }
    };
  }
}
