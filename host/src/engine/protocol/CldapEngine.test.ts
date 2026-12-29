import { describe, expect, it } from 'vitest';
import { CldapDcLocator, type LdapPingResult } from './CldapEngine';
import type { DcLocatorEngine, DcLocatorCandidate, DcLocatorDiscovery } from './DcLocatorEngine';
import { DC_FLAGS } from './CldapWire';

const domainDnsName = 'corp.example.test';
const candidate: DcLocatorCandidate = { dnsHostName: 'dc01.corp.example.test', addresses: ['192.168.10.11'], port: 389, priority: 0, weight: 100 };
const answer: LdapPingResult = {
  address: '192.168.10.11', transport: 'udp', port: 389, responsePayloadLength: 180,
  flags: DC_FLAGS.DS | DC_FLAGS.LDAP | DC_FLAGS.WRITABLE,
  domainGuid: '00112233-4455-6677-8899-aabbccddeeff',
  dnsForestName: domainDnsName, dnsDomainName: domainDnsName, dnsHostName: candidate.dnsHostName,
  netbiosDomainName: 'CORP', netbiosComputerName: 'DC01', dcSiteName: 'Training', clientSiteName: 'Training'
};
function fixture(discovery: Partial<DcLocatorDiscovery> = {}, pingAnswer: Partial<LdapPingResult> = {}) {
  const calls: Array<{ labId: string; caller: string; address: string; domain: string; correlationId: string }> = [];
  const dns: Pick<DcLocatorEngine, 'discover'> = { async discover() {
    return { ok: true, result: { phase: 'dns-discovery', verified: false, ldapPing: 'not-implemented',
      domainDnsName, service: 'dc', usedSiteName: 'training', usedGlobalFallback: false,
      dnsServer: '192.168.10.12', srvQueryName: '_ldap._tcp.training._sites.dc._msdcs.corp.example.test.',
      candidates: [candidate], ...discovery } };
  } };
  const locator = new CldapDcLocator(dns, { async ping(labId, caller, address, domain, correlationId) {
    calls.push({ labId, caller, address, domain, correlationId });
    return { ok: true, result: { ...answer, ...pingAnswer } };
  } });
  return { calls, locate: (request: Record<string, unknown> = {}) => locator.locate('lab-1', 'client-1', { domainDnsName, ...request }, 'corr-ping') };
}
describe('CLDAP DC candidate validation', () => {
  it('checks identity and capability without establishing trust', async () => {
    const { locate, calls } = fixture();
    expect(await locate()).toMatchObject({ ok: true, result: {
      verified: true, authenticated: false, trustEstablished: false,
      selected: { domainGuid: answer.domainGuid, dnsHostName: candidate.dnsHostName }
    } });
    expect(calls).toEqual([{ labId: 'lab-1', caller: 'client-1', address: '192.168.10.11', domain: domainDnsName, correlationId: 'corr-ping' }]);
  });
  it('rejects DNS aliases, different domains, incorrect site and missing role flags', async () => {
    for (const [d, p, code] of [
      [{}, { dnsHostName: 'other.corp.example.test' }, 'DC_LOCATOR_IDENTITY_MISMATCH'],
      [{}, { dnsDomainName: 'wrong.example.test' }, 'DC_LOCATOR_IDENTITY_MISMATCH'],
      [{}, { dcSiteName: 'Other-Site' }, 'DC_LOCATOR_SITE_MISMATCH'],
      [{ service: 'gc' }, {}, 'DC_LOCATOR_CAPABILITY_MISMATCH']
    ] as Array<[Partial<DcLocatorDiscovery>, Partial<LdapPingResult>, string]>) {
      expect(await fixture(d, p).locate()).toMatchObject({ ok: false, error: { code: 'DC_LOCATOR_NO_VERIFIED_CANDIDATE',
        details: { rejected: [expect.objectContaining({ error: expect.objectContaining({ code }) })] } } });
    }
  });
  it('skips rejected endpoints and retains reasons before selecting a valid one', async () => {
    const { locate, calls } = fixture({ candidates: [{ ...candidate, addresses: ['192.168.10.99', '192.168.10.11'] }] });
    expect(await locate()).toMatchObject({ ok: true, result: {
      selected: { address: '192.168.10.11' }, rejected: [{ address: '192.168.10.99' }]
    } });
    expect(calls).toHaveLength(2);
  });
  it('rejects invalid expected GUID before attempting ping', async () => {
    const { locate, calls } = fixture();
    expect(await locate({ expectedDomainGuid: 'not-a-guid' })).toMatchObject({ ok: false, error: { code: 'DC_LOCATOR_INVALID_REQUEST' } });
    expect(calls).toHaveLength(0);
  });
});
