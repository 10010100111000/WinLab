import type {
  AuthoritativeDnsZone,
  DirectoryDnsZoneState,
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
import {
  DnsRecordInputSchema,
  DnsResolveRequestSchema,
  ProtocolServiceAdminRequestSchema,
  type DnsRecordInput,
  type DnsRecordType,
  type ProtocolServiceAdminRequest
} from './schemas';

export type ProtocolServiceErrorCode =
  | 'DNS_SERVER_NOT_CONFIGURED'
  | 'DNS_SERVER_UNAVAILABLE'
  | 'DNS_SERVICE_STOPPED'
  | 'DNS_PORT_UNREACHABLE'
  | 'DNS_INVALID_NAME'
  | 'DNS_INVALID_RECORD'
  | 'DNS_ZONE_EXISTS'
  | 'DNS_ZONE_NOT_FOUND'
  | 'DNS_RECORD_EXISTS'
  | 'DNS_RECORD_NOT_FOUND'
  | 'DNS_NOT_AUTHORIZED'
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
  serverName?: string;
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
  forwardTargets?: string[];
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

// DNS reads the destination DC's application NC replicas. No service-owned
// copy is created. Role removal preserves Directory data. This slice has no
// independent DNS cache or cross-DC replication.
function directoryZones(lab: LabRecord, machineId: string, requireNtds = true): DirectoryDnsZoneState[] {
  const dc = Object.values(lab.runtimeState.domainControllers).find(candidate => candidate.machineId === machineId);
  if (!dc || (requireNtds && (dc.promotionState !== 'active' || dc.ntdsServiceState !== 'running'))) return [];
  return Object.values(lab.runtimeState.directoryReplicas)
    .filter(replica => replica.domainControllerId === dc.id && lab.runtimeState.directoryPartitions[replica.partitionId]?.kind === 'application')
    .flatMap(replica => Object.values(replica.dnsZones || {}));
}

export function serviceZones(lab: LabRecord, service: DnsServiceInstanceState): AuthoritativeDnsZone[] {
  return [...Object.values(service.runtimeData.zones), ...directoryZones(lab, service.hostMachineId)];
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

function toWireRecord(record: DnsResourceRecord, zone: AuthoritativeDnsZone): DnsWireResourceRecord {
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

function selectZone(zones: AuthoritativeDnsZone[], name: string): AuthoritativeDnsZone | null {
  return zones
    .filter(zone => !zone.paused)
    .filter(zone => {
      const zoneName = canonicalizeDnsName(zone.name);
      return name === zoneName || name.endsWith('.' + zoneName);
    })
    .sort((a, b) => canonicalizeDnsName(b.name).length - canonicalizeDnsName(a.name).length)[0] || null;
}

function soaAuthority(zone: AuthoritativeDnsZone): DnsWireResourceRecord[] {
  const soa = zone.records.find(record => record.type === 'SOA' && record.ownerName === '@');
  return soa ? [toWireRecord(soa, zone)] : [];
}

function resolveAuthoritativeQuery(zones: AuthoritativeDnsZone[], query: DnsWireQuery): DnsWireResponse {
  const questionName = canonicalizeDnsName(query.question.name);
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


function normalizeOwnerNameForZone(input: string, zoneName: string): string {
  const raw = input.trim().toLowerCase();
  if (!raw || raw === '@') return '@';
  const zone = canonicalizeDnsName(zoneName);
  const zoneWithoutRoot = zone.slice(0, -1);
  const absolute = raw.endsWith('.')
    ? canonicalizeDnsName(raw)
    : canonicalizeDnsName(raw);
  if (absolute === zone) return '@';
  if (absolute.endsWith('.' + zone)) {
    return absolute.slice(0, absolute.length - zone.length - 1);
  }
  if (raw.endsWith('.')) {
    throw new DnsWireError('InvalidRecord', 'The record owner name is outside the selected DNS zone.');
  }
  const relative = canonicalizeDnsName(raw + '.' + zoneWithoutRoot);
  return relative.slice(0, relative.length - zone.length - 1);
}

function normalizeDnsRecordInput(input: DnsRecordInput, zone: DnsZoneState, id: string): DnsResourceRecord {
  const ownerName = normalizeOwnerNameForZone(input.ownerName, zone.name);
  let data: DnsResourceRecord['data'];
  switch (input.type) {
    case 'A':
    case 'AAAA':
      data = { address: input.data.address };
      break;
    case 'CNAME':
    case 'NS':
    case 'PTR':
      data = { target: canonicalizeDnsName(input.data.target) };
      break;
    case 'MX':
      data = { preference: input.data.preference, exchange: canonicalizeDnsName(input.data.exchange) };
      break;
    case 'SRV':
      data = {
        priority: input.data.priority,
        weight: input.data.weight,
        port: input.data.port,
        target: canonicalizeDnsName(input.data.target)
      };
      break;
    case 'TXT':
      data = { strings: [...input.data.strings] };
      break;
    case 'SOA':
      data = {
        primaryServer: canonicalizeDnsName(input.data.primaryServer),
        responsibleParty: canonicalizeDnsName(input.data.responsibleParty),
        refresh: input.data.refresh,
        retry: input.data.retry,
        expire: input.data.expire,
        minimum: input.data.minimum
      };
      break;
  }
  const record = { id, ownerName, ttl: input.ttl, type: input.type, data } as DnsResourceRecord;
  const wireRecord = toWireRecord(record, zone);
  encodeDnsResponse({
    id: 1,
    requestFlags: 0,
    question: { name: zone.name, type: record.type },
    authoritative: true,
    rcode: 0,
    answers: [wireRecord]
  });
  return record;
}

function assertDnsRecordConstraints(zone: DnsZoneState, record: DnsResourceRecord, replacingRecordId?: string): void {
  const peers = zone.records.filter(candidate => candidate.id !== replacingRecordId);
  if (record.type === 'SOA' && record.ownerName !== '@') {
    throw new DnsWireError('InvalidRecord', 'A primary DNS zone SOA record must be at the zone apex.');
  }
  if (peers.some(candidate =>
    candidate.ownerName === record.ownerName
    && candidate.type === record.type
    && JSON.stringify(candidate.data) === JSON.stringify(record.data))) {
    throw new DnsWireError('InvalidRecord', 'An identical DNS resource record already exists.');
  }
  if (record.type === 'CNAME' && peers.some(candidate => candidate.ownerName === record.ownerName)) {
    throw new DnsWireError('InvalidRecord', 'A CNAME owner cannot contain other resource record types.');
  }
  if (record.type !== 'CNAME' && peers.some(candidate =>
    candidate.ownerName === record.ownerName && candidate.type === 'CNAME')) {
    throw new DnsWireError('InvalidRecord', 'A CNAME owner cannot contain other resource record types.');
  }
  if (record.type === 'SOA' && peers.some(candidate => candidate.type === 'SOA' && candidate.ownerName === '@')) {
    throw new DnsWireError('InvalidRecord', 'A primary DNS zone can contain only one apex SOA record.');
  }
}

function bumpZoneSerial(zone: DnsZoneState): void {
  zone.serial = zone.serial >= 0xffffffff ? 1 : zone.serial + 1;
}

function dnsZoneFileName(name: string, requested?: string): string {
  const defaultName = name.slice(0, -1) + '.dns';
  const basename = requested ? requested.split(/[\\/]/).pop() || '' : defaultName;
  if (!/^[a-z0-9._-]+\.dns$/i.test(basename) || basename === '..' || basename.includes('..')) {
    throw new DnsWireError('InvalidRecord', 'The DNS zone file name must be a simple .dns file name.');
  }
  return 'C:\\Windows\\System32\\dns\\' + basename;
}

function createDnsZoneSerial(now: number): number {
  const date = new Date(now);
  const value = Number(
    String(date.getUTCFullYear())
    + String(date.getUTCMonth() + 1).padStart(2, '0')
    + String(date.getUTCDate()).padStart(2, '0')
    + '01'
  );
  return value > 0 && value <= 0xffffffff ? value : 1;
}

function recordWithFqdn(record: DnsResourceRecord, zone: AuthoritativeDnsZone): DnsResourceRecord & { fqdn: string } {
  return { ...structuredClone(record), fqdn: absoluteOwner(record.ownerName, zone.name) };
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

function selectForwardTargets(service: DnsServiceInstanceState, queryName: string): string[] {
  const normalized = canonicalizeDnsName(queryName);
  const conditional = service.configuration.conditionalForwarders;
  if (conditional && normalized) {
    let bestDomain = '';
    let bestServers: string[] = [];
    for (const [domain, servers] of Object.entries(conditional)) {
      const dom = canonicalizeDnsName(domain);
      if (!dom || !servers.length) continue;
      if ((normalized === dom || normalized.endsWith('.' + dom)) && dom.length > bestDomain.length) {
        bestDomain = dom;
        bestServers = servers;
      }
    }
    if (bestServers.length > 0) return [...bestServers];
  }
  const forwarders = service.configuration.forwarders;
  return Array.isArray(forwarders) && forwarders.length > 0 ? [...forwarders] : [];
}

export class DnsServiceEngine {
  constructor(
    private readonly repository: LabRepository,
    private readonly networkEngine: NetworkEngine,
    private readonly now: () => number = () => Date.now()
  ) {}

  async manageDns(
    labId: string,
    callerMachineId: string,
    operation: string,
    serviceInstanceId: string | undefined,
    argumentsValue: unknown,
    correlationId: string = crypto.randomUUID()
  ): Promise<ProtocolServiceResult<unknown>> {
    const args = argumentsValue && typeof argumentsValue === 'object' && !Array.isArray(argumentsValue)
      ? argumentsValue as Record<string, unknown>
      : {};
    const parsed = ProtocolServiceAdminRequestSchema.safeParse({
      ...args,
      operation,
      ...(serviceInstanceId ? { serviceInstanceId } : {})
    });
    if (!parsed.success) {
      return {
        ok: false,
        error: error('DNS_INVALID_RECORD', 'The DNS administration request failed schema validation.', {
          issues: parsed.error.issues.map(issue => ({ path: issue.path, message: issue.message }))
        })
      };
    }

    let lab: LabRecord;
    try {
      lab = await this.repository.getLab(labId);
    } catch (cause) {
      return { ok: false, error: error('DNS_SERVER_UNAVAILABLE', cause instanceof Error ? cause.message : 'The Lab could not be read.') };
    }

    if (parsed.data.operation === 'service.list') {
      const services = Object.values(lab.runtimeState.services)
        .filter(service => service.hostMachineId === callerMachineId)
        .map(service => ({
          id: service.id,
          hostMachineId: service.hostMachineId,
          serviceType: service.serviceType,
          status: service.status,
          bindings: structuredClone(service.bindings),
          revision: service.revision,
          zoneCount: service.serviceType === 'dns' ? serviceZones(lab, service).length : 0
        }));
      return { ok: true, result: services };
    }

    if (parsed.data.operation === 'dns.service.sync') {
      const syncRequest = parsed.data;
      try {
        return await this.repository.mutateLab<ProtocolServiceResult<unknown>>(labId, current => {
          const simulatedAt = current.runtimeState.clock.mode === 'manual'
            ? current.runtimeState.clock.simulatedNow
            : this.now();
          const recordedAt = this.now();
          const existing = Object.values(current.runtimeState.services).filter((candidate): candidate is DnsServiceInstanceState =>
            candidate.hostMachineId === callerMachineId && candidate.serviceType === 'dns');

          if (!syncRequest.installed) {
            if (!existing.length) {
              return {
                changed: false,
                value: { ok: true, result: { installed: false, status: 'stopped', serviceInstanceId: null } }
              };
            }
            for (const service of existing) {
              delete current.runtimeState.services[service.id];
              appendServiceEvent(current, callerMachineId, service.id, correlationId, simulatedAt, recordedAt, 'protocol.dns.service.removed', {
                serviceInstanceId: service.id,
                reason: 'dns-role-uninstalled'
              });
            }
            current.runtimeState.serviceRevision += 1;
            current.metadata.runtimeRevision += 1;
            return {
              changed: true,
              value: { ok: true, result: { installed: false, status: 'stopped', serviceInstanceId: null } }
            };
          }

          if (!current.blueprint.machines[callerMachineId]) {
            return {
              changed: false,
              value: { ok: false, error: error('DNS_SERVER_UNAVAILABLE', 'The caller Machine does not exist in this Lab.') }
            };
          }
          const machineNetwork = current.runtimeState.machineNetworks[callerMachineId];
          const interfaceIds = machineNetwork
            ? Object.keys(machineNetwork.interfaces).filter(interfaceId =>
                current.blueprint.networkInterfaces[interfaceId]?.machineId === callerMachineId)
            : [];
          if (!interfaceIds.length) {
            return {
              changed: false,
              value: { ok: false, error: error('DNS_SERVER_UNAVAILABLE', 'The DNS Server Machine has no registered Network Interface.') }
            };
          }
          if (existing.length > 1) {
            return {
              changed: false,
              value: { ok: false, error: error('DNS_SERVER_UNAVAILABLE', 'More than one DNS Service Instance is registered on this Machine.', {
                serviceInstanceIds: existing.map(service => service.id)
              }) }
            };
          }

          const bindings = interfaceIds.map(interfaceId => ({
            interfaceId,
            port: 53,
            transport: 'udp' as const
          }));
          const serviceId = existing[0]?.id || 'dns-' + callerMachineId;
          const collision = current.runtimeState.services[serviceId];
          if (collision && collision.serviceType !== 'dns') {
            return {
              changed: false,
              value: { ok: false, error: error('DNS_SERVER_UNAVAILABLE', 'The stable DNS Service Instance ID is already used by another Protocol Service.') }
            };
          }

          const service: DnsServiceInstanceState = existing[0] || {
            id: serviceId,
            hostMachineId: callerMachineId,
            serviceType: 'dns',
            status: syncRequest.status,
            bindings,
            configuration: {
              recursionEnabled: false,
              allowZoneTransfers: false,
              listenOn: 'bound-interfaces'
            },
            runtimeData: { zones: {} },
            revision: 0
          };
          const wasRegistered = !existing.length;
          const statusChanged = service.status !== syncRequest.status;
          const bindingsChanged = JSON.stringify(service.bindings) !== JSON.stringify(bindings);
          if (!wasRegistered && !statusChanged && !bindingsChanged) {
            return {
              changed: false,
              value: {
                ok: true,
                result: {
                  installed: true,
                  serviceInstanceId: service.id,
                  status: service.status,
                  bindings: structuredClone(service.bindings),
                  revision: service.revision
                }
              }
            };
          }

          service.status = syncRequest.status;
          service.bindings = bindings;
          service.revision += 1;
          current.runtimeState.services[service.id] = service;
          if (wasRegistered) {
            appendServiceEvent(current, callerMachineId, service.id, correlationId, simulatedAt, recordedAt, 'protocol.dns.service.registered', {
              serviceInstanceId: service.id,
              bindingCount: bindings.length
            });
          } else if (bindingsChanged) {
            appendServiceEvent(current, callerMachineId, service.id, correlationId, simulatedAt, recordedAt, 'protocol.dns.service.bindings.reconciled', {
              serviceInstanceId: service.id,
              bindingCount: bindings.length
            });
          }
          if (statusChanged || wasRegistered) {
            appendServiceEvent(
              current,
              callerMachineId,
              service.id,
              correlationId,
              simulatedAt,
              recordedAt,
              syncRequest.status === 'running' ? 'protocol.dns.service.started' : 'protocol.dns.service.stopped',
              { serviceInstanceId: service.id, status: service.status }
            );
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
                status: service.status,
                bindings: structuredClone(service.bindings),
                revision: service.revision
              }
            }
          };
        });
      } catch (cause) {
        return { ok: false, error: error('DNS_SERVER_UNAVAILABLE', cause instanceof Error ? cause.message : 'The DNS Service Instance could not be synchronized.') };
      }
    }

    const request = parsed.data;
    try {
      return await this.repository.mutateLab<ProtocolServiceResult<unknown>>(labId, current => {
        const simulatedAt = current.runtimeState.clock.mode === 'manual'
          ? current.runtimeState.clock.simulatedNow
          : this.now();
        const recordedAt = this.now();
        const service = current.runtimeState.services[request.serviceInstanceId];

        if (!service || service.serviceType !== 'dns') {
          return {
            changed: false,
            value: { ok: false, error: error('DNS_SERVER_UNAVAILABLE', 'The selected DNS Service Instance does not exist.') }
          };
        }
        if (service.hostMachineId !== callerMachineId) {
          return {
            changed: false,
            value: { ok: false, error: error('DNS_NOT_AUTHORIZED', 'A Runtime may administer only DNS Service Instances hosted by its own Machine.') }
          };
        }
        if (service.status !== 'running') {
          return {
            changed: false,
            value: { ok: false, error: error('DNS_SERVICE_STOPPED', 'The DNS Service Instance must be running to accept administration requests.') }
          };
        }

        const zoneForId = (zoneId: string): DnsZoneState | null =>
          service.runtimeData.zones[zoneId] || null;
        const completeMutation = (eventType: string, eventPayload: Record<string, unknown>, result: unknown) => {
          service.revision += 1;
          current.runtimeState.serviceRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendServiceEvent(current, callerMachineId, service.id, correlationId, simulatedAt, recordedAt, eventType, eventPayload);
          return { changed: true, value: { ok: true, result } as ProtocolServiceResult<unknown> };
        };
        const failResult = (failure: ProtocolServiceError) => ({
          changed: false,
          value: { ok: false, error: failure } as ProtocolServiceResult<unknown>
        });

        // Directory-backed records are currently read-only via DNS administration.
        // A future authenticated dynamic-update path must use Directory ACLs.
        const managedZones = directoryZones(current, callerMachineId, false);
        if ('zoneId' in request && request.operation !== 'dns.record.list'
          && managedZones.some(zone => zone.id === request.zoneId)) {
          return failResult(error('DNS_NOT_SUPPORTED', 'Directory-backed DNS zones are system-managed in this release. Manual changes require a future authorized Directory DNS operation.'));
        }
        switch (request.operation) {
          case 'dns.zone.list': {
            const zones = serviceZones(current, service)
              .sort((a, b) => a.name.localeCompare(b.name))
              .map(zone => ({
                id: zone.id,
                name: zone.name,
                kind: zone.kind,
                storage: zone.storage,
                ...(zone.storage === 'file' ? { fileName: zone.fileName } : { partitionId: zone.partitionId, replicationScope: zone.replicationScope }),
                paused: zone.paused,
                serial: zone.serial,
                recordCount: zone.records.length
              }));
            return { changed: false, value: { ok: true, result: zones } };
          }
          case 'dns.zone.create': {
            let name: string;
            let fileName: string;
            try {
              name = canonicalizeDnsName(request.name);
              const labels = name.slice(0, -1).split('.');
              if (labels.some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))) {
                throw new DnsWireError('InvalidRecord', 'A primary DNS zone name must contain valid hostname labels.');
              }
              fileName = dnsZoneFileName(name, request.fileName);
            } catch (cause) {
              return failResult(error('DNS_INVALID_NAME', cause instanceof Error ? cause.message : 'The DNS zone name is invalid.'));
            }
            const existing = [...Object.values(service.runtimeData.zones), ...managedZones].find(zone => canonicalizeDnsName(zone.name) === name);
            if (existing) return failResult(error('DNS_ZONE_EXISTS', 'A DNS zone with this name already exists.', { zoneId: existing.id, name }));
            const serial = createDnsZoneSerial(simulatedAt);
            const zoneId = 'zone-' + crypto.randomUUID();
            const primaryServer = 'ns1.' + name;
            const responsibleParty = 'hostmaster.' + name;
            const records: DnsResourceRecord[] = [
              {
                id: 'dns-record-' + crypto.randomUUID(),
                ownerName: '@',
                ttl: 3600,
                type: 'SOA',
                data: { primaryServer, responsibleParty, refresh: 900, retry: 600, expire: 86400, minimum: 3600 }
              },
              {
                id: 'dns-record-' + crypto.randomUUID(),
                ownerName: '@',
                ttl: 3600,
                type: 'NS',
                data: { target: primaryServer }
              }
            ];
            const binding = service.bindings[0];
            const nic = binding ? current.runtimeState.machineNetworks[callerMachineId]?.interfaces[binding.interfaceId] : undefined;
            const address = binding?.address || nic?.addresses.find(item => item.origin === 'static')?.address;
            if (address) {
              records.push({
                id: 'dns-record-' + crypto.randomUUID(),
                ownerName: 'ns1',
                ttl: 3600,
                type: 'A',
                data: { address }
              });
            }
            const zone: DnsZoneState = {
              id: zoneId,
              name,
              kind: 'primary',
              storage: 'file',
              fileName,
              paused: false,
              serial,
              records
            };
            service.runtimeData.zones[zoneId] = zone;
            return completeMutation('protocol.dns.zone.created', { zoneId, name, fileName, serial }, structuredClone(zone));
          }
          case 'dns.zone.delete': {
            const zone = zoneForId(request.zoneId);
            if (!zone) return failResult(error('DNS_ZONE_NOT_FOUND', 'The selected DNS zone does not exist.', { zoneId: request.zoneId }));
            delete service.runtimeData.zones[request.zoneId];
            return completeMutation('protocol.dns.zone.deleted', { zoneId: zone.id, name: zone.name }, { zoneId: zone.id, name: zone.name });
          }
          case 'dns.zone.pause':
          case 'dns.zone.resume': {
            const zone = zoneForId(request.zoneId);
            if (!zone) return failResult(error('DNS_ZONE_NOT_FOUND', 'The selected DNS zone does not exist.', { zoneId: request.zoneId }));
            const paused = request.operation === 'dns.zone.pause';
            if (zone.paused === paused) return { changed: false, value: { ok: true, result: structuredClone(zone) } };
            zone.paused = paused;
            bumpZoneSerial(zone);
            return completeMutation(
              paused ? 'protocol.dns.zone.paused' : 'protocol.dns.zone.resumed',
              { zoneId: zone.id, name: zone.name, serial: zone.serial },
              structuredClone(zone)
            );
          }
          case 'dns.record.list': {
            const zone = serviceZones(current, service).find(candidate => candidate.id === request.zoneId);
            if (!zone) return failResult(error('DNS_ZONE_NOT_FOUND', 'The selected DNS zone does not exist.', { zoneId: request.zoneId }));
            const ownerFilter = request.ownerName
              ? normalizeOwnerNameForZone(request.ownerName, zone.name)
              : undefined;
            const records = zone.records
              .filter(record => !ownerFilter || record.ownerName === ownerFilter)
              .filter(record => !request.type || record.type === request.type)
              .sort((a, b) => a.ownerName.localeCompare(b.ownerName) || a.type.localeCompare(b.type))
              .map(record => recordWithFqdn(record, zone));
            return { changed: false, value: { ok: true, result: records } };
          }
          case 'dns.record.add': {
            const zone = zoneForId(request.zoneId);
            if (!zone) return failResult(error('DNS_ZONE_NOT_FOUND', 'The selected DNS zone does not exist.', { zoneId: request.zoneId }));
            try {
              const record = normalizeDnsRecordInput(request.record, zone, 'dns-record-' + crypto.randomUUID());
              assertDnsRecordConstraints(zone, record);
              zone.records.push(record);
              bumpZoneSerial(zone);
              return completeMutation('protocol.dns.record.added', {
                zoneId: zone.id, recordId: record.id, ownerName: record.ownerName, type: record.type, ttl: record.ttl, serial: zone.serial
              }, recordWithFqdn(record, zone));
            } catch (cause) {
              const message = cause instanceof Error ? cause.message : 'The DNS resource record is invalid.';
              const code = message.includes('already exists') ? 'DNS_RECORD_EXISTS' : 'DNS_INVALID_RECORD';
              return failResult(error(code, message, { zoneId: zone.id }));
            }
          }
          case 'dns.record.update': {
            const zone = zoneForId(request.zoneId);
            if (!zone) return failResult(error('DNS_ZONE_NOT_FOUND', 'The selected DNS zone does not exist.', { zoneId: request.zoneId }));
            const index = zone.records.findIndex(record => record.id === request.recordId);
            if (index < 0) return failResult(error('DNS_RECORD_NOT_FOUND', 'The selected DNS resource record does not exist.', { recordId: request.recordId }));
            const previous = zone.records[index];
            try {
              const merged = {
                ownerName: request.changes.ownerName ?? previous.ownerName,
                ttl: request.changes.ttl ?? previous.ttl,
                type: previous.type,
                data: request.changes.data ? { ...previous.data, ...request.changes.data } : previous.data
              };
              const input = DnsRecordInputSchema.parse(merged);
              const record = normalizeDnsRecordInput(input, zone, previous.id);
              assertDnsRecordConstraints(zone, record, previous.id);
              zone.records[index] = record;
              bumpZoneSerial(zone);
              return completeMutation('protocol.dns.record.updated', {
                zoneId: zone.id, recordId: record.id, ownerName: record.ownerName, type: record.type, ttl: record.ttl, serial: zone.serial
              }, recordWithFqdn(record, zone));
            } catch (cause) {
              const message = cause instanceof Error ? cause.message : 'The DNS resource record update is invalid.';
              const code = message.includes('already exists') ? 'DNS_RECORD_EXISTS' : 'DNS_INVALID_RECORD';
              return failResult(error(code, message, { zoneId: zone.id, recordId: request.recordId }));
            }
          }
          case 'dns.record.remove': {
            const zone = zoneForId(request.zoneId);
            if (!zone) return failResult(error('DNS_ZONE_NOT_FOUND', 'The selected DNS zone does not exist.', { zoneId: request.zoneId }));
            const index = zone.records.findIndex(record => record.id === request.recordId);
            if (index < 0) return failResult(error('DNS_RECORD_NOT_FOUND', 'The selected DNS resource record does not exist.', { recordId: request.recordId }));
            const record = zone.records[index];
            if (record.type === 'SOA' && record.ownerName === '@') {
              return failResult(error('DNS_INVALID_RECORD', 'The apex SOA record cannot be removed from a primary zone.'));
            }
            if (record.type === 'NS' && record.ownerName === '@'
              && zone.records.filter(candidate => candidate.type === 'NS' && candidate.ownerName === '@').length <= 1) {
              return failResult(error('DNS_INVALID_RECORD', 'A primary zone must retain at least one apex NS record.'));
            }
            zone.records.splice(index, 1);
            bumpZoneSerial(zone);
            return completeMutation('protocol.dns.record.removed', {
              zoneId: zone.id, recordId: record.id, ownerName: record.ownerName, type: record.type, serial: zone.serial
            }, { recordId: record.id, zoneId: zone.id });
          }
          case 'dns.forwarder.list': {
            return { changed: false, value: { ok: true, result: [...(service.configuration.forwarders ?? [])] } };
          }
          case 'dns.forwarder.set': {
            const unique = [...new Set(request.forwarders)];
            service.configuration.forwarders = unique;
            service.configuration.recursionEnabled = unique.length > 0 || Object.keys(service.configuration.conditionalForwarders ?? {}).length > 0;
            return completeMutation('protocol.dns.forwarders.updated', {
              forwarders: unique
            }, { forwarders: unique });
          }
          case 'dns.conditional-forwarder.list': {
            return {
              changed: false,
              value: { ok: true, result: structuredClone(service.configuration.conditionalForwarders ?? {}) }
            };
          }
          case 'dns.conditional-forwarder.set': {
            const domain = canonicalizeDnsName(request.domainName);
            if (!domain) return failResult(error('DNS_INVALID_NAME', 'A valid domain name is required for a conditional forwarder.'));
            const servers = [...new Set(request.servers)];
            service.configuration.conditionalForwarders = {
              ...(service.configuration.conditionalForwarders ?? {}),
              [domain]: servers
            };
            service.configuration.recursionEnabled = true;
            return completeMutation('protocol.dns.conditional-forwarder.updated', {
              domainName: domain, servers
            }, { domainName: domain, servers });
          }
          case 'dns.conditional-forwarder.remove': {
            const domain = canonicalizeDnsName(request.domainName);
            if (!domain || !service.configuration.conditionalForwarders?.[domain]) {
              return failResult(error('DNS_ZONE_NOT_FOUND', 'The conditional forwarder does not exist.', { domainName: request.domainName }));
            }
            const next = { ...service.configuration.conditionalForwarders };
            delete next[domain];
            service.configuration.conditionalForwarders = next;
            service.configuration.recursionEnabled = (service.configuration.forwarders?.length ?? 0) > 0 || Object.keys(next).length > 0;
            return completeMutation('protocol.dns.conditional-forwarder.removed', {
              domainName: domain
            }, { domainName: domain });
          }
          default:
            return failResult(error('DNS_NOT_SUPPORTED', 'The requested Protocol Service operation is not implemented.'));
        }
      });
    } catch (cause) {
      return { ok: false, error: error('DNS_SERVER_UNAVAILABLE', cause instanceof Error ? cause.message : 'The DNS administration operation failed.') };
    }
  }

  async resolveDns(
    labId: string,
    callerMachineId: string,
    request: unknown,
    correlationId: string = crypto.randomUUID(),
    visitedServers: ReadonlySet<string> = new Set()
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
          const response = resolveAuthoritativeQuery(serviceZones(current, service), query);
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
          const forwardTargets = response.rcode === 5
            ? selectForwardTargets(service, queryName)
            : [];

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
              truncated,
              ...(forwardTargets.length > 0 ? { forwardTargets } : {})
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

    let finalResponse = dispatch.response;
    let finalResponsePayload = dispatch.responsePayload;
    let finalAnswers = dispatch.answers;
    let finalAuthority = dispatch.authority;
    let finalTruncated = dispatch.truncated;

    if (
      dispatch.response.rcode === 5
      && dispatch.forwardTargets?.length
      && visitedServers.size < 4
    ) {
      const nextVisited = new Set(visitedServers);
      nextVisited.add(path.destinationAddress);
      for (const upstreamIp of dispatch.forwardTargets) {
        if (nextVisited.has(upstreamIp)) continue;
        const forwarded = await this.resolveDns(
          labId,
          path.destinationMachineId,
          { name: queryName, type: parsed.data.type, server: upstreamIp },
          correlationId,
          nextVisited
        );
        if (forwarded.ok && forwarded.result.responseCode !== 5) {
          finalResponse = {
            ...dispatch.response,
            rcode: forwarded.result.responseCode,
            authoritative: false,
            answers: forwarded.result.answers,
            authority: forwarded.result.authority
          };
          finalResponsePayload = encodeDnsResponse(finalResponse);
          finalAnswers = forwarded.result.answers;
          finalAuthority = forwarded.result.authority;
          finalTruncated = forwarded.result.truncated;
          break;
        }
      }
    }

    const reverseDelivery = await this.networkEngine.deliverUdp(labId, {
      sourceMachineId: path.destinationMachineId,
      sourcePort: 53,
      destinationAddress: path.sourceAddress,
      destinationPort: path.sourcePort,
      payload: finalResponsePayload,
      correlationId
    }, true);
    if (!reverseDelivery.ok) {
      return {
        ok: false,
        error: mapNetworkError(reverseDelivery.error.code, reverseDelivery.error.message, reverseDelivery.error.details)
      };
    }

    const machine = lab.blueprint.machines[path.destinationMachineId];
    const controller = Object.values(lab.runtimeState.domainControllers).find(dc =>
      dc.machineId === path.destinationMachineId && dc.promotionState === 'active');
    const membership = lab.runtimeState.machines[path.destinationMachineId]?.domainMembership;
    const domainId = controller?.domainId ?? (membership?.phase === 'joined' ? membership.domainId : undefined);
    const dnsSuffix = domainId && lab.runtimeState.domains[domainId]?.dnsName;
    return {
      ok: true,
      result: {
        serverName: dnsSuffix ? (machine.displayName + '.' + dnsSuffix).toLowerCase() : machine.displayName,
        serverAddress: path.destinationAddress,
        serverMachineId: path.destinationMachineId,
        serviceInstanceId: dispatch.serviceInstanceId,
        question: { name: queryName, type: parsed.data.type },
        responseCode: finalResponse.rcode,
        authoritative: finalResponse.authoritative,
        truncated: finalTruncated,
        answers: finalAnswers,
        authority: finalAuthority,
        responsePayloadLength: finalResponsePayload.byteLength
      }
    };
  }
}
