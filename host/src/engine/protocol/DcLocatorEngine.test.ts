import { describe, expect, it } from 'vitest';
import { DcLocatorEngine } from './DcLocatorEngine';
import type { ProtocolServiceEngine, DnsResolutionResult, ProtocolServiceResult } from './ProtocolServiceEngine';
import type { DnsWireResourceRecord } from './DnsWire';

const globalName = '_ldap._tcp.dc._msdcs.corp.example.test.';
const siteName = '_ldap._tcp.training._sites.dc._msdcs.corp.example.test.';
const target = 'dc01.corp.example.test.';
const address = '192.168.10.11';
type Request = { name: string; type: 'A' | 'SRV'; server?: string };
function srv(name = globalName, targetName = target): DnsWireResourceRecord {
  return { name, type: 'SRV', ttl: 600, data: { target: targetName, priority: 0, weight: 100, port: 389 } };
}
function response(request: Request, answers: DnsWireResourceRecord[], changes: Partial<DnsResolutionResult> = {}): ProtocolServiceResult<DnsResolutionResult> {
  return { ok: true, result: {
    serverAddress: address, serverMachineId: 'server-02', serviceInstanceId: 'dns-server-02',
    question: { name: request.name + '.', type: request.type }, responseCode: 0, authoritative: true,
    truncated: false, answers, authority: [], responsePayloadLength: 150, ...changes
  } };
}
function fixture(handler: (request: Request) => ProtocolServiceResult<DnsResolutionResult>) {
  const calls: Array<{ labId: string; machineId: string; request: Request; correlationId?: string }> = [];
  const protocol: Pick<ProtocolServiceEngine, 'resolveDns'> = {
    async resolveDns(labId, machineId, raw, correlationId) {
      const request = raw as Request;
      calls.push({ labId, machineId, request, correlationId });
      return handler(request);
    }
  };
  const engine = new DcLocatorEngine(protocol);
  return { calls, discover: (options: unknown) => engine.discover('lab-1', 'client-1', options, 'corr-discovery') };
}
const a: DnsWireResourceRecord = { name: target, type: 'A', ttl: 600, data: { address } };

describe('DC Locator DNS candidate discovery', () => {
  it('uses site SRV then same-resolver A lookup and labels results as unverified', async () => {
    const { discover, calls } = fixture(request => response(request, request.type === 'SRV' ? [srv(siteName)] : [a]));
    const found = await discover({ domainDnsName: 'CORP.EXAMPLE.TEST.', siteName: 'Training' });
    expect(found).toMatchObject({ ok: true, result: {
      phase: 'dns-discovery', verified: false, ldapPing: 'not-implemented', domainDnsName: 'corp.example.test',
      usedSiteName: 'training', usedGlobalFallback: false, dnsServer: address, srvQueryName: siteName,
      candidates: [{ dnsHostName: 'dc01.corp.example.test', addresses: [address], port: 389, priority: 0, weight: 100 }]
    } });
    expect(calls.map(call => call.request)).toEqual([
      { name: siteName.slice(0, -1), type: 'SRV' },
      { name: target.slice(0, -1), type: 'A', server: address }
    ]);
    expect(calls.every(call => call.labId === 'lab-1' && call.machineId === 'client-1' && call.correlationId === 'corr-discovery')).toBe(true);
  });

  it('falls back to the global SRV only after a valid site-negative response', async () => {
    const { discover, calls } = fixture(request => {
      if (request.name === siteName.slice(0, -1)) return response(request, [], { responseCode: 3 });
      return response(request, request.type === 'SRV' ? [srv()] : [a]);
    });
    expect(await discover({ domainDnsName: 'corp.example.test', siteName: 'training' }))
      .toMatchObject({ ok: true, result: { usedGlobalFallback: true, srvQueryName: globalName } });
    expect(calls.map(call => call.request)).toEqual([
      { name: siteName.slice(0, -1), type: 'SRV' },
      { name: globalName.slice(0, -1), type: 'SRV', server: address },
      { name: target.slice(0, -1), type: 'A', server: address }
    ]);
  });

  it('does not fall back or accept incomplete, refused or transport-failed responses', async () => {
    const failures: Array<[(request: Request) => ProtocolServiceResult<DnsResolutionResult>, string]> = [
      [() => ({ ok: false, error: { code: 'DNS_SERVICE_STOPPED', message: 'Stopped' } }), 'DC_LOCATOR_DNS_FAILURE'],
      [request => response(request, [], { authoritative: false, responseCode: 5 }), 'DC_LOCATOR_UNSUPPORTED_RESPONSE'],
      [request => response(request, [srv(siteName)], { truncated: true }), 'DC_LOCATOR_UNSUPPORTED_RESPONSE'],
      [request => response(request, [], { responseCode: 2 }), 'DC_LOCATOR_DNS_FAILURE']
    ];
    for (const [handler, code] of failures) {
      const { discover, calls } = fixture(handler);
      expect(await discover({ domainDnsName: 'corp.example.test', siteName: 'training' }))
        .toMatchObject({ ok: false, error: { code } });
      expect(calls).toHaveLength(1);
    }
  });

  it('rejects foreign records, aliased targets, and candidates without direct IPv4 addresses', async () => {
    const { discover: alias } = fixture(request => response(request, request.type === 'SRV' ? [srv()] : [
      { name: target, type: 'CNAME', ttl: 600, data: { target: 'another.corp.example.test.' } }
    ]));
    expect(await alias({ domainDnsName: 'corp.example.test' }))
      .toMatchObject({ ok: false, error: { code: 'DC_LOCATOR_INVALID_RECORD' } });
    const { discover: missing } = fixture(request => response(request, request.type === 'SRV' ? [srv()] : [], { responseCode: request.type === 'A' ? 3 : 0 }));
    expect(await missing({ domainDnsName: 'corp.example.test' }))
      .toMatchObject({ ok: false, error: { code: 'DC_LOCATOR_NO_CANDIDATE' } });
    const { discover: foreign } = fixture(request => response(request, [srv('_other.corp.example.test.')]));
    expect(await foreign({ domainDnsName: 'corp.example.test' }))
      .toMatchObject({ ok: false, error: { code: 'DC_LOCATOR_INVALID_RECORD' } });
  });

  it('rejects unsupported request parameters before any query', async () => {
    const { discover, calls } = fixture(request => response(request, []));
    for (const args of [
      { domainDnsName: 'CORP' }, { domainDnsName: 'corp.example.test', server: address },
      { domainDnsName: 'corp.example.test', service: 'pdc', siteName: 'training' },
      { domainDnsName: 'corp.example.test', siteName: 'invalid.site' }
    ]) expect(await discover(args)).toMatchObject({ ok: false, error: { code: 'DC_LOCATOR_INVALID_REQUEST' } });
    expect(calls).toHaveLength(0);
  });
});
