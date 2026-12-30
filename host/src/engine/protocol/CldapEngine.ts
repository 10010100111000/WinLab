import type { LabRecord } from '../../types';
import type { LabRepository } from '../../storage/LabRepository';
import type { NetworkEngine, HostUdpDeliveryPath } from '../network/NetworkEngine';
import { DcLocatorEngine, type DcLocatorCandidate } from './DcLocatorEngine';
import {
  DC_FLAGS, DOMAIN_GUID_PATTERN, decodeLdapPingQuery, decodeLdapPingResponse,
  encodeLdapPingQuery, encodeLdapPingResponse, type NetlogonResponse
} from './CldapWire';

type PingError = { code: string; message: string; details?: Record<string, unknown> };
type Result<T> = { ok: true; result: T } | { ok: false; error: PingError };
const fail = (code: string, message: string, details?: Record<string, unknown>): Result<never> =>
  ({ ok: false, error: { code, message, ...(details ? { details } : {}) } });

// Server-side dispatch only, AFTER NetworkEngine has delivered to a concrete
// destination Machine/NIC. Never select a DC by looking up the requested DNS
// name across the Lab. NTDS owns this first-DC CLDAP endpoint; a generic LDAP
// service registry / TCP LDAP endpoint is deliberately not fabricated.
function serverResponse(lab: LabRecord, path: HostUdpDeliveryPath, requestedDomain: string): Result<NetlogonResponse> {
  const state = lab.runtimeState;
  const machine = state.machines[path.destinationMachineId];
  const facts = state.machineCapabilities[path.destinationMachineId];
  const nic = state.machineNetworks[path.destinationMachineId]?.interfaces[path.destinationInterfaceId];
  const controllers = Object.values(state.domainControllers).filter(dc => dc.machineId === path.destinationMachineId);
  if (controllers.length !== 1) return fail('CLDAP_ENDPOINT_UNAVAILABLE', 'Destination does not host a unique Domain Controller.');
  const dc = controllers[0];
  if (machine?.powerState !== 'running' || machine.bootState !== 'ready'
    || nic?.adminState !== 'up' || !nic.addresses.some(a => a.address === path.destinationAddress)
    || dc.promotionState !== 'active' || dc.ntdsServiceState !== 'running'
    || !facts?.installedRoles.includes('AD-Domain-Services')
    || facts.windowsServices.NTDS !== 'running' || facts.windowsServices.Netlogon !== 'running') {
    return fail('CLDAP_SERVICE_UNAVAILABLE', 'Destination NTDS/Netlogon endpoint is not ready.');
  }
  const domain = state.domains[dc.domainId];
  const forest = domain && state.forests[domain.forestId];
  const root = forest && state.domains[forest.rootDomainId];
  if (!domain || !forest || !root || root.id !== domain.id
    || Object.values(state.domainControllers).length !== 1 || Object.values(state.domains).length !== 1) {
    return fail('CLDAP_NOT_SUPPORTED', 'Only the initial single-root-domain DC is supported.');
  }
  if (domain.dnsName.toLowerCase() !== requestedDomain) return fail('CLDAP_DOMAIN_MISMATCH', 'Requested Domain NC is not hosted by this DC.');
  const replicas = Object.values(state.directoryReplicas).filter(r => r.domainControllerId === dc.id);
  const config = replicas.find(r => r.partitionId === forest.configurationPartitionId);
  const nc = replicas.find(r => r.partitionId === domain.namingContextPartitionId);
  const domainRoot = nc?.objects[domain.rootObjectId];
  const server = config?.objects[dc.serverObjectId];
  const settings = config?.objects[dc.ntdsSettingsObjectId];
  const site = dc.siteId ? config?.objects[dc.siteId] : undefined;
  if (!config || !nc || !domainRoot || !server || !settings || !site
    || [domainRoot, server, settings, site].some(o => o.lifecycle !== 'live')
    || domainRoot.objectGuid.toLowerCase() !== domain.domainGuid.toLowerCase()
    || server.rdnValue.toLowerCase() !== lab.blueprint.machines[dc.machineId]?.displayName.toLowerCase()
    || !site.objectClasses.includes('site')) {
    return fail('CLDAP_DIRECTORY_NOT_READY', 'Destination Directory identity or Site is inconsistent.');
  }
  const sites = Object.values(config.objects).filter(o => o.lifecycle === 'live' && o.objectClasses.includes('site'));
  // MS-ADTS 6.3.3.2: the single-site case requires no subnet mapping.
  // For multiple sites the subnet-to-site model is not yet implemented.
  const clientSiteName = sites.length === 1 ? sites[0].rdnValue : '';
  // GC and KDC flags reflect modelled role/service capabilities, not a TCP
  // 3268 or Kerberos protocol handshake. Full FSMO transfer is deferred.
  let flags: number = DC_FLAGS.LDAP | DC_FLAGS.DS;
  if ((domain.pdcEmulatorDcId ?? domain.ridAllocation.ridMasterDcId) === dc.id) flags |= DC_FLAGS.PDC;
  if (dc.isGlobalCatalog) flags |= DC_FLAGS.GC;
  if (facts.windowsServices.Kdc === 'running') flags |= DC_FLAGS.KDC;
  if (facts.windowsServices.W32Time === 'running') flags |= DC_FLAGS.TIMESERV;
  if (nc.mode === 'writable') flags |= DC_FLAGS.WRITABLE;
  if (clientSiteName && clientSiteName.toLowerCase() === site.rdnValue.toLowerCase()) flags |= DC_FLAGS.CLOSEST;
  return { ok: true, result: {
    flags, domainGuid: domainRoot.objectGuid, dnsForestName: root.dnsName.toLowerCase(),
    dnsDomainName: domain.dnsName.toLowerCase(), dnsHostName: server.rdnValue.toLowerCase() + '.' + domain.dnsName.toLowerCase(),
    netbiosDomainName: domain.netbiosName, netbiosComputerName: server.rdnValue.toUpperCase(),
    dcSiteName: site.rdnValue, clientSiteName
  } };
}
export interface LdapPingResult extends NetlogonResponse {
  address: string;
  transport: 'udp';
  port: 389;
  responsePayloadLength: number;
}
export class CldapEngine {
  constructor(private readonly repository: LabRepository, private readonly network: Pick<NetworkEngine, 'deliverUdp'>) {}
  async ping(labId: string, callerMachineId: string, address: string, domainDnsName: string,
    correlationId: string): Promise<Result<LdapPingResult>> {
    const messageId = (crypto.getRandomValues(new Uint32Array(1))[0] & 0x7fffffff) || 1;
    const sourcePort = 49152 + (crypto.getRandomValues(new Uint16Array(1))[0] % 16384);
    let payload: Uint8Array;
    try { payload = encodeLdapPingQuery({ messageId, domainDnsName }); }
    catch { return fail('CLDAP_INVALID_REQUEST', 'LDAP Ping request cannot be encoded.'); }
    const delivery = await this.network.deliverUdp(labId, {
      sourceMachineId: callerMachineId, sourcePort, destinationAddress: address, destinationPort: 389, payload, correlationId
    });
    if (!delivery.ok) return fail('CLDAP_TRANSPORT_FAILURE', delivery.error.message, { causeCode: delivery.error.code });
    const path = delivery.result;
    if (path.sourceMachineId !== callerMachineId || path.destinationAddress !== address || path.destinationPort !== 389) {
      return fail('CLDAP_TRANSPORT_FAILURE', 'LDAP Ping delivery path does not match the request.');
    }
    try {
      const query = decodeLdapPingQuery(payload);
      const result = serverResponse(await this.repository.getLab(labId), path, query.domainDnsName);
      if (!result.ok && result.error.code !== 'CLDAP_DOMAIN_MISMATCH') return result;
      const response = encodeLdapPingResponse(query.messageId, result.ok ? result.result : null);
      const reverse = await this.network.deliverUdp(labId, {
        sourceMachineId: path.destinationMachineId, sourcePort: 389, destinationAddress: path.sourceAddress,
        destinationPort: path.sourcePort, payload: response, correlationId
      }, true);
      if (!reverse.ok) return fail('CLDAP_TRANSPORT_FAILURE', reverse.error.message, { causeCode: reverse.error.code });
      if (reverse.result.sourceMachineId !== path.destinationMachineId || reverse.result.sourceAddress !== path.destinationAddress
        || reverse.result.destinationMachineId !== callerMachineId || reverse.result.destinationAddress !== path.sourceAddress
        || reverse.result.sourcePort !== 389 || reverse.result.destinationPort !== path.sourcePort) {
        return fail('CLDAP_RESPONSE_MISMATCH', 'LDAP Ping response endpoint does not match the query.');
      }
      if (!result.ok) return result;
      const decoded = decodeLdapPingResponse(response, messageId);
      return { ok: true, result: { ...decoded, address, transport: 'udp', port: 389, responsePayloadLength: response.length } };
    } catch {
      return fail('CLDAP_INVALID_RESPONSE', 'Destination could not return a valid bounded LDAP Ping response.');
    }
  }
}

interface CandidateFailure { dnsHostName: string; address: string; error: PingError }
interface ValidatedController extends LdapPingResult { servicePort: number }
export interface DcValidation {
  phase: 'ldap-ping';
  verified: true;
  authenticated: false;
  trustEstablished: false;
  ldapPing: 'succeeded';
  domainDnsName: string;
  service: 'dc' | 'pdc' | 'gc' | 'kdc';
  dnsServer: string;
  usedGlobalFallback: boolean;
  selected: ValidatedController;
  rejected: CandidateFailure[];
}
const required = { dc: 0, pdc: DC_FLAGS.PDC, gc: DC_FLAGS.GC, kdc: DC_FLAGS.KDC } as const;
const MAX_PROBES = 32;
export class CldapDcLocator {
  constructor(private readonly discovery: Pick<DcLocatorEngine, 'discover'>, private readonly cldap: Pick<CldapEngine, 'ping'>) {}
  async locate(labId: string, callerMachineId: string, request: unknown,
    correlationId: string = crypto.randomUUID()): Promise<Result<DcValidation>> {
    if (!request || typeof request !== 'object' || Array.isArray(request)) {
      return fail('DC_LOCATOR_INVALID_REQUEST', 'Expected a DC Locator request.');
    }
    const { expectedDomainGuid, ...dnsRequest } = request as Record<string, unknown>;
    if (expectedDomainGuid !== undefined && (typeof expectedDomainGuid !== 'string'
      || !DOMAIN_GUID_PATTERN.test(expectedDomainGuid) || expectedDomainGuid === '00000000-0000-0000-0000-000000000000')) {
      return fail('DC_LOCATOR_INVALID_REQUEST', 'Expected Domain GUID must be a nonzero GUID.');
    }
    const found = await this.discovery.discover(labId, callerMachineId, dnsRequest, correlationId);
    if (!found.ok) return found;
    const dns = found.result;
    const probes: { candidate: DcLocatorCandidate; address: string }[] = [];
    const seen = new Set<string>();
    for (const candidate of dns.candidates) for (const address of candidate.addresses) {
      const key = JSON.stringify([candidate.dnsHostName, address]);
      if (!seen.has(key)) { seen.add(key); probes.push({ candidate, address }); }
    }
    if (probes.length > MAX_PROBES) return fail('DC_LOCATOR_LIMIT_EXCEEDED', 'LDAP Ping supports at most 32 distinct candidate endpoints.');
    const rejected: CandidateFailure[] = [];
    for (const { candidate, address } of probes) {
      const result = await this.cldap.ping(labId, callerMachineId, address, dns.domainDnsName, correlationId);
      let reason: PingError | undefined;
      if (!result.ok) reason = result.error;
      else {
        const response = result.result;
        const mask = DC_FLAGS.LDAP | DC_FLAGS.DS | required[dns.service];
        if (response.address !== address || response.dnsHostName.toLowerCase() !== candidate.dnsHostName.toLowerCase()
          || response.dnsDomainName.toLowerCase() !== dns.domainDnsName
          || (dns.service === 'gc' && response.dnsForestName.toLowerCase() !== dns.domainDnsName)
          || (expectedDomainGuid !== undefined && response.domainGuid.toLowerCase() !== String(expectedDomainGuid).toLowerCase())) {
          reason = { code: 'DC_LOCATOR_IDENTITY_MISMATCH', message: 'LDAP Ping identity does not match the DNS candidate or expected Domain GUID.' };
        } else if ((response.flags & mask) !== mask) {
          reason = { code: 'DC_LOCATOR_CAPABILITY_MISMATCH', message: 'DC does not advertise all required flags.' };
        } else if (dns.usedSiteName && response.dcSiteName.toLowerCase() !== dns.usedSiteName.toLowerCase()) {
          reason = { code: 'DC_LOCATOR_SITE_MISMATCH', message: 'DC does not belong to the advertised Site.' };
        } else {
          return { ok: true, result: {
            phase: 'ldap-ping', verified: true, authenticated: false, trustEstablished: false, ldapPing: 'succeeded',
            domainDnsName: dns.domainDnsName, service: dns.service, dnsServer: dns.dnsServer,
            usedGlobalFallback: dns.usedGlobalFallback, selected: { ...response, servicePort: candidate.port }, rejected
          } };
        }
      }
      rejected.push({ dnsHostName: candidate.dnsHostName, address, error: reason! });
    }
    return fail('DC_LOCATOR_NO_VERIFIED_CANDIDATE', 'No candidate returned an acceptable LDAP Ping response.', { rejected });
  }
}
