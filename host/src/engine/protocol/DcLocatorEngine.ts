import { canonicalizeDnsName, type DnsWireResourceRecord } from './DnsWire';
import type { DnsResolutionResult, ProtocolServiceEngine } from './ProtocolServiceEngine';
import { DcLocatorRequestSchema, type DcLocatorRequest } from './schemas';

export type DcLocatorErrorCode =
  | 'DC_LOCATOR_INVALID_REQUEST'
  | 'DC_LOCATOR_DNS_FAILURE'
  | 'DC_LOCATOR_UNSUPPORTED_RESPONSE'
  | 'DC_LOCATOR_INVALID_RECORD'
  | 'DC_LOCATOR_LIMIT_EXCEEDED'
  | 'DC_LOCATOR_NO_CANDIDATE';

type LocatorError = { code: DcLocatorErrorCode; message: string; details?: Record<string, unknown> };
type LocatorResult<T> = { ok: true; result: T } | { ok: false; error: LocatorError };

export interface DcLocatorCandidate {
  dnsHostName: string;
  addresses: string[];
  port: number;
  priority: number;
  weight: number;
}

export interface DcLocatorDiscovery {
  phase: 'dns-discovery';
  verified: false;
  ldapPing: 'not-implemented';
  domainDnsName: string;
  service: DcLocatorRequest['service'];
  requestedSiteName?: string;
  usedSiteName?: string;
  usedGlobalFallback: boolean;
  dnsServer: string;
  srvQueryName: string;
  candidates: DcLocatorCandidate[];
}

type SrvRecord = Extract<DnsWireResourceRecord, { type: 'SRV' }>;
type ARecord = Extract<DnsWireResourceRecord, { type: 'A' }>;

const MAX_CANDIDATES = 8;

function failure(code: DcLocatorErrorCode, message: string, details?: Record<string, unknown>): LocatorResult<never> {
  return { ok: false, error: { code, message, ...(details ? { details } : {}) } };
}

function queryName(request: DcLocatorRequest, siteName?: string): { name: string; port: number } {
  const prefix = request.service === 'kdc' ? '_kerberos._tcp' : '_ldap._tcp';
  const scope = siteName ? '.' + siteName + '._sites' : '';
  return {
    name: canonicalizeDnsName(prefix + scope + '.' + (request.service === 'kdc' ? 'dc' : request.service) + '._msdcs.' + request.domainDnsName),
    port: request.service === 'kdc' ? 88 : request.service === 'gc' ? 3268 : 389
  };
}

function validTarget(name: string): boolean {
  const labels = name.replace(/\.$/, '').split('.');
  return labels.length >= 2 && labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
}

// DNS discovery is deliberately independent from DirectoryEngine records.
// A file-backed zone can advertise a target too. The result is an unverified
// candidate, NEVER a trusted domain identity, authenticated DC, or join proof.
// A subsequent LDAP ping / domain join phase must independently validate it.
export class DcLocatorEngine {
  constructor(private readonly protocol: Pick<ProtocolServiceEngine, 'resolveDns'>) {}

  async discover(
    labId: string, callerMachineId: string, request: unknown,
    correlationId: string = crypto.randomUUID()
  ): Promise<LocatorResult<DcLocatorDiscovery>> {
    const parsed = DcLocatorRequestSchema.safeParse(request);
    if (!parsed.success) return failure('DC_LOCATOR_INVALID_REQUEST', 'A DNS domain name, supported service and optional site are required.');
    const options = parsed.data;
    let requested: ReturnType<typeof queryName>, global: ReturnType<typeof queryName>;
    try {
      requested = queryName(options, options.siteName);
      global = queryName(options);
    } catch {
      return failure('DC_LOCATOR_INVALID_REQUEST', 'The generated DC Locator SRV name exceeds DNS name limits.');
    }

    // A request uses the caller's configured DNS servers. Pin all follow-up
    // queries to the responding server so unrelated DNS views are not mixed.
    let dnsServer: string | undefined;
    const resolve = async (name: string, type: 'SRV' | 'A'): Promise<LocatorResult<DnsResolutionResult>> => {
      const resolved = await this.protocol.resolveDns(labId, callerMachineId, {
        name: name.replace(/\.$/, ''), type, ...(dnsServer ? { server: dnsServer } : {})
      }, correlationId);
      if (!resolved.ok) return failure('DC_LOCATOR_DNS_FAILURE', resolved.error.message, {
        queryName: name, queryType: type, causeCode: resolved.error.code
      });
      const result = resolved.result;
      if (!dnsServer) dnsServer = result.serverAddress;
      if (result.serverAddress !== dnsServer || result.question.name !== name || result.question.type !== type
        || !result.authoritative || result.truncated) {
        return failure('DC_LOCATOR_UNSUPPORTED_RESPONSE', 'DC discovery requires a complete authoritative DNS response from the same server.', {
          queryName: name, queryType: type, responseCode: result.responseCode, truncated: result.truncated
        });
      }
      if (result.responseCode !== 0 && result.responseCode !== 3) {
        return failure('DC_LOCATOR_DNS_FAILURE', 'The DNS server did not return a usable discovery answer.', {
          queryName: name, queryType: type, responseCode: result.responseCode
        });
      }
      if (result.responseCode === 3 && result.answers.length) {
        return failure('DC_LOCATOR_INVALID_RECORD', 'An NXDOMAIN discovery response contained answer records.');
      }
      if (result.answers.some(record => record.name !== name || record.type !== type)) {
        return failure('DC_LOCATOR_INVALID_RECORD', 'DC discovery requires direct SRV and A records, not aliases or unrelated answer records.', {
          queryName: name, queryType: type
        });
      }
      return { ok: true, result };
    };

    let selected = requested;
    let usedSiteName = options.siteName;
    let usedGlobalFallback = false;
    let srv = await resolve(selected.name, 'SRV');
    if (!srv.ok) return srv;
    // Only a valid negative answer can trigger fallback, not a transport
    // failure, SERVFAIL, REFUSED or a truncated answer.
    if (!srv.result.answers.length && options.siteName) {
      selected = global;
      usedSiteName = undefined;
      usedGlobalFallback = true;
      srv = await resolve(selected.name, 'SRV');
      if (!srv.ok) return srv;
    }
    const records = srv.result.answers as SrvRecord[];
    if (!records.length || (records.length === 1 && records[0].data.target === '.')) {
      return failure('DC_LOCATOR_NO_CANDIDATE', 'No DC Locator SRV target is advertised for this DNS name.', { queryName: selected.name });
    }
    if (records.length > MAX_CANDIDATES) return failure('DC_LOCATOR_LIMIT_EXCEEDED', 'The current discovery slice supports at most eight advertised targets.');
    if (records.some(record => record.data.port !== selected.port || !validTarget(record.data.target))) {
      return failure('DC_LOCATOR_INVALID_RECORD', 'The advertised target hostname or service port is invalid for the requested locator service.');
    }

    // Preserve priority and weight. Do not pretend to implement Windows
    // candidate selection or weighted RFC 2782 load balancing in this phase.
    const candidates: DcLocatorCandidate[] = [];
    const addressesByTarget = new Map<string, string[]>();
    const seen = new Set<string>();
    const ordered = [...records].sort((a, b) => a.data.priority - b.data.priority
      || a.data.target.localeCompare(b.data.target) || a.data.weight - b.data.weight);
    for (const record of ordered) {
      const { target, port, priority, weight } = record.data;
      const key = JSON.stringify([target, port, priority, weight]);
      if (seen.has(key)) continue;
      seen.add(key);
      let addresses = addressesByTarget.get(target);
      if (!addresses) {
        const a = await resolve(target, 'A');
        if (!a.ok) return a;
        addresses = [...new Set((a.result.answers as ARecord[]).map(item => item.data.address))].sort();
        addressesByTarget.set(target, addresses);
      }
      if (addresses.length) candidates.push({ dnsHostName: target.replace(/\.$/, ''), addresses, port, priority, weight });
    }
    if (!candidates.length) return failure('DC_LOCATOR_NO_CANDIDATE', 'The advertised DC targets have no directly resolvable IPv4 address.', { queryName: selected.name });
    return { ok: true, result: {
      phase: 'dns-discovery', verified: false, ldapPing: 'not-implemented',
      domainDnsName: options.domainDnsName, service: options.service,
      ...(options.siteName ? { requestedSiteName: options.siteName } : {}),
      ...(usedSiteName ? { usedSiteName } : {}),
      usedGlobalFallback, dnsServer: dnsServer!, srvQueryName: selected.name, candidates
    } };
  }
}
