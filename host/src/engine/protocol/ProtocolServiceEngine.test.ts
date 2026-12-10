import { beforeEach, describe, expect, it } from 'vitest';
import type { LabRecord } from '../../types';
import { createDefaultLab, LabRepository } from '../../storage/LabRepository';
import { NetworkEngine } from '../network/NetworkEngine';
import { ProtocolServiceEngine } from './ProtocolServiceEngine';

class MemoryLabRepository {
  lab: LabRecord;

  constructor() {
    this.lab = createDefaultLab();
    for (const machine of Object.values(this.lab.runtimeState.machines)) {
      machine.powerState = 'running';
      machine.bootState = 'ready';
    }
    this.lab.runtimeState.machineNetworks['server-01'].interfaces['nic-server-01'].dnsServers = ['192.168.10.11'];
    this.lab.runtimeState.services['dns-server-02'] = {
      id: 'dns-server-02',
      hostMachineId: 'server-02',
      serviceType: 'dns',
      status: 'running',
      bindings: [{ interfaceId: 'nic-server-02', address: '192.168.10.11', port: 53, transport: 'udp' }],
      configuration: {
        recursionEnabled: false,
        allowZoneTransfers: false,
        listenOn: 'bound-interfaces'
      },
      runtimeData: {
        zones: {
          'zone-example-test': {
            id: 'zone-example-test',
            name: 'example.test',
            kind: 'primary',
            storage: 'file',
            fileName: 'C:\\Windows\\System32\\dns\\example.test.dns',
            paused: false,
            serial: 2026121001,
            records: [
              {
                id: 'record-soa', ownerName: '@', ttl: 3600, type: 'SOA',
                data: {
                  primaryServer: 'ns1.example.test.',
                  responsibleParty: 'hostmaster.example.test.',
                  refresh: 900, retry: 600, expire: 86400, minimum: 3600
                }
              },
              { id: 'record-ns', ownerName: '@', ttl: 3600, type: 'NS', data: { target: 'ns1.example.test.' } },
              { id: 'record-ns1', ownerName: 'ns1', ttl: 3600, type: 'A', data: { address: '192.168.10.11' } },
              { id: 'record-www', ownerName: 'www', ttl: 300, type: 'A', data: { address: '192.0.2.10' } },
              { id: 'record-alias', ownerName: 'alias', ttl: 300, type: 'CNAME', data: { target: 'www.example.test.' } },
              { id: 'record-dc', ownerName: 'dc', ttl: 300, type: 'A', data: { address: '192.168.10.11' } },
              {
                id: 'record-ldap-srv', ownerName: '_ldap._tcp', ttl: 300, type: 'SRV',
                data: { priority: 0, weight: 100, port: 389, target: 'dc.example.test.' }
              }
            ]
          }
        }
      },
      revision: 0
    };
  }

  async getLab(labId: string): Promise<LabRecord> {
    if (labId !== this.lab.metadata.id) throw new Error('Lab not found.');
    return structuredClone(this.lab);
  }

  async mutateLab<T>(labId: string, mutate: (lab: LabRecord) => { value: T; changed: boolean }): Promise<T> {
    if (labId !== this.lab.metadata.id) throw new Error('Lab not found.');
    const draft = structuredClone(this.lab);
    const result = mutate(draft);
    if (result.changed) this.lab = draft;
    return result.value;
  }
}

describe('Protocol Service Engine DNS v1', () => {
  let repository: MemoryLabRepository;
  let network: NetworkEngine;
  let engine: ProtocolServiceEngine;
  const labId = 'ad-lab-default';

  beforeEach(() => {
    repository = new MemoryLabRepository();
    network = new NetworkEngine(repository as unknown as LabRepository, () => 1_800_000_000_000);
    engine = new ProtocolServiceEngine(repository as unknown as LabRepository, network, () => 1_800_000_000_000);
  });

  it('resolves an A record through Host UDP delivery and the reverse response path', async () => {
    const result = await engine.resolveDns(labId, 'server-01', { name: 'www.example.test', type: 'A' }, 'corr-dns-a');
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.result).toMatchObject({
      serverAddress: '192.168.10.11',
      serverMachineId: 'server-02',
      question: { name: 'www.example.test.', type: 'A' },
      responseCode: 0,
      authoritative: true,
      truncated: false
    });
    expect(result.result.answers).toEqual([
      expect.objectContaining({ name: 'www.example.test.', type: 'A', data: { address: '192.0.2.10' } })
    ]);
    expect(repository.lab.runtimeState.networkEvents.filter(event => event.type === 'network.udp.datagram.delivered')).toHaveLength(2);
    expect(repository.lab.runtimeState.serviceEvents.map(event => event.type)).toContain('protocol.dns.query.received');
    expect(repository.lab.runtimeState.serviceEvents.map(event => event.type)).toContain('protocol.dns.query.answered');
    expect(repository.lab.runtimeState.serviceRevision).toBe(1);
    for (const event of repository.lab.runtimeState.serviceEvents) {
      expect(event.payload).not.toHaveProperty('payload');
      expect(event.payload).not.toHaveProperty('packet');
    }
  });

  it('follows CNAME chains and answers SRV records from the hosted zone', async () => {
    const alias = await engine.resolveDns(labId, 'server-01', { name: 'alias.example.test', type: 'A' }, 'corr-dns-cname');
    expect(alias.ok).toBe(true);
    if (!alias.ok) return;
    expect(alias.result.answers.map(record => record.type)).toEqual(['CNAME', 'A']);
    expect(alias.result.answers[1]).toMatchObject({ data: { address: '192.0.2.10' } });

    const srv = await engine.resolveDns(labId, 'server-01', { name: '_ldap._tcp.example.test', type: 'SRV' }, 'corr-dns-srv');
    expect(srv.ok).toBe(true);
    if (!srv.ok) return;
    expect(srv.result.answers).toEqual([
      expect.objectContaining({
        type: 'SRV',
        data: { priority: 0, weight: 100, port: 389, target: 'dc.example.test.' }
      })
    ]);
  });

  it('distinguishes NXDOMAIN, NODATA and REFUSED responses', async () => {
    const nx = await engine.resolveDns(labId, 'server-01', { name: 'missing.example.test', type: 'A' }, 'corr-dns-nx');
    expect(nx.ok).toBe(true);
    if (!nx.ok) return;
    expect(nx.result.responseCode).toBe(3);
    expect(nx.result.authority.map(record => record.type)).toContain('SOA');

    const nodata = await engine.resolveDns(labId, 'server-01', { name: 'www.example.test', type: 'AAAA' }, 'corr-dns-nodata');
    expect(nodata.ok).toBe(true);
    if (!nodata.ok) return;
    expect(nodata.result.responseCode).toBe(0);
    expect(nodata.result.answers).toEqual([]);
    expect(nodata.result.authority.map(record => record.type)).toContain('SOA');

    const refused = await engine.resolveDns(labId, 'server-01', { name: 'outside.invalid', type: 'A' }, 'corr-dns-refused');
    expect(refused.ok).toBe(true);
    if (!refused.ok) return;
    expect(refused.result.responseCode).toBe(5);
    expect(refused.result.authoritative).toBe(false);
  });

  it('does not answer from a paused zone', async () => {
    const service = repository.lab.runtimeState.services['dns-server-02'];
    if (service.serviceType !== 'dns') throw new Error('Expected DNS Service Instance.');
    service.runtimeData.zones['zone-example-test'].paused = true;
    const result = await engine.resolveDns(labId, 'server-01', { name: 'www.example.test', type: 'A' }, 'corr-dns-paused');
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.result.responseCode).toBe(5);
    expect(result.result.answers).toEqual([]);
  });

  it('selects a DNS Service Instance by the destination NIC binding, not insertion order', async () => {
    const first = repository.lab.runtimeState.services['dns-server-02'];
    if (first.serviceType !== 'dns') throw new Error('Expected DNS Service Instance.');
    first.bindings[0].interfaceId = 'nic-server-01';
    repository.lab.runtimeState.services['dns-server-02-secondary'] = {
      ...structuredClone(first),
      id: 'dns-server-02-secondary',
      bindings: [{ interfaceId: 'nic-server-02', address: '192.168.10.11', port: 53, transport: 'udp' }]
    };

    const result = await engine.resolveDns(
      labId, 'server-01', { name: 'www.example.test', type: 'A' }, 'corr-dns-binding-select'
    );
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.result.serviceInstanceId).toBe('dns-server-02-secondary');
    expect(result.result.answers[0]).toMatchObject({ type: 'A', data: { address: '192.0.2.10' } });
  });

  it('returns DNS_SERVICE_STOPPED when the endpoint is installed but stopped', async () => {
    repository.lab.runtimeState.services['dns-server-02'].status = 'stopped';
    const result = await engine.resolveDns(labId, 'server-01', { name: 'www.example.test', type: 'A' }, 'corr-dns-stopped');
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('DNS_SERVICE_STOPPED');
  });

  it('returns DNS_PORT_UNREACHABLE when no binding matches the destination NIC', async () => {
    repository.lab.runtimeState.services['dns-server-02'].bindings[0].interfaceId = 'nic-server-01';
    const result = await engine.resolveDns(labId, 'server-01', { name: 'www.example.test', type: 'A' }, 'corr-dns-binding');
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('DNS_PORT_UNREACHABLE');
  });

  it('requires configured DNS servers unless Server is explicitly supplied', async () => {
    repository.lab.runtimeState.machineNetworks['server-01'].interfaces['nic-server-01'].dnsServers = [];
    const missing = await engine.resolveDns(labId, 'server-01', { name: 'www.example.test', type: 'A' }, 'corr-dns-unconfigured');
    expect(missing.ok).toBe(false);
    if (!missing.ok) expect(missing.error.code).toBe('DNS_SERVER_NOT_CONFIGURED');

    const explicit = await engine.resolveDns(labId, 'server-01', {
      name: 'www.example.test', type: 'A', server: '192.168.10.11'
    }, 'corr-dns-explicit-server');
    expect(explicit.ok).toBe(true);
  });

  it('maps unreachable DNS servers to the Network Engine transport error contract', async () => {
    const result = await engine.resolveDns(labId, 'server-01', {
      name: 'www.example.test', type: 'A', server: '10.20.0.53'
    }, 'corr-dns-no-route');
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('TRANSPORT_NO_ROUTE');
  });
});
