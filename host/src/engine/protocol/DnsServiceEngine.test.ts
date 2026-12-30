import { beforeEach, describe, expect, it } from 'vitest';
import type { LabRecord } from '../../types';
import { createDefaultLab, LabRepository } from '../../storage/LabRepository';
import { NetworkEngine } from '../network/NetworkEngine';
import { DnsServiceEngine } from './DnsServiceEngine';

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
            name: 'example.test.',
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

function getDnsService(repository: MemoryLabRepository) {
  const service = repository.lab.runtimeState.services['dns-server-02'];
  if (service.serviceType !== 'dns') throw new Error('Expected DNS Service Instance.');
  return service;
}

describe('Protocol Service Engine DNS v1', () => {
  let repository: MemoryLabRepository;
  let network: NetworkEngine;
  let engine: DnsServiceEngine;
  const labId = 'ad-lab-default';

  beforeEach(() => {
    repository = new MemoryLabRepository();
    network = new NetworkEngine(repository as unknown as LabRepository, () => 1_800_000_000_000);
    engine = new DnsServiceEngine(repository as unknown as LabRepository, network, () => 1_800_000_000_000);
  });

  it('resolves an A record through Host UDP delivery and the reverse response path', async () => {
    const result = await engine.resolveDns(labId, 'server-01', { name: 'www.example.test', type: 'A' }, 'corr-dns-a');
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.result).toMatchObject({
      serverAddress: '192.168.10.11',
      serverMachineId: 'server-02',
      serverName: repository.lab.blueprint.machines['server-02'].displayName,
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

  it('registers, updates and removes the DNS Service Instance from Windows role lifecycle state', async () => {
    delete repository.lab.runtimeState.services['dns-server-02'];

    const installed = await engine.manageDns(
      labId, 'server-02', 'dns.service.sync', undefined,
      { installed: true, status: 'running' }, 'corr-dns-service-install'
    );
    expect(installed.ok).toBe(true);
    if (!installed.ok) return;
    expect(installed.result).toMatchObject({
      installed: true,
      serviceInstanceId: 'dns-server-02',
      status: 'running',
      bindings: [{ interfaceId: 'nic-server-02', port: 53, transport: 'udp' }]
    });
    expect(getDnsService(repository).runtimeData.zones).toEqual({});
    expect(repository.lab.runtimeState.serviceEvents.map(event => event.type)).toContain('protocol.dns.service.registered');
    expect(repository.lab.runtimeState.serviceEvents.map(event => event.type)).toContain('protocol.dns.service.started');

    const revision = repository.lab.runtimeState.serviceRevision;
    const unchanged = await engine.manageDns(
      labId, 'server-02', 'dns.service.sync', undefined,
      { installed: true, status: 'running' }, 'corr-dns-service-idempotent'
    );
    expect(unchanged.ok).toBe(true);
    expect(repository.lab.runtimeState.serviceRevision).toBe(revision);

    const stopped = await engine.manageDns(
      labId, 'server-02', 'dns.service.sync', undefined,
      { installed: true, status: 'stopped' }, 'corr-dns-service-stop'
    );
    expect(stopped.ok).toBe(true);
    if (!stopped.ok) return;
    expect(stopped.result).toMatchObject({ installed: true, status: 'stopped' });
    expect(getDnsService(repository).status).toBe('stopped');
    expect(repository.lab.runtimeState.serviceEvents.map(event => event.type)).toContain('protocol.dns.service.stopped');

    const removed = await engine.manageDns(
      labId, 'server-02', 'dns.service.sync', undefined,
      { installed: false, status: 'stopped' }, 'corr-dns-role-uninstall'
    );
    expect(removed.ok).toBe(true);
    expect(repository.lab.runtimeState.services['dns-server-02']).toBeUndefined();
    expect(repository.lab.runtimeState.serviceEvents.map(event => event.type)).toContain('protocol.dns.service.removed');
  });

  it('lists only Protocol Service Instances hosted by the caller Machine', async () => {
    const local = await engine.manageDns(labId, 'server-02', 'service.list', undefined, {}, 'corr-service-list-local');
    expect(local.ok).toBe(true);
    if (!local.ok) return;
    expect(local.result).toEqual([
      expect.objectContaining({ id: 'dns-server-02', hostMachineId: 'server-02', serviceType: 'dns', status: 'running' })
    ]);

    const remote = await engine.manageDns(labId, 'server-01', 'service.list', undefined, {}, 'corr-service-list-remote');
    expect(remote.ok).toBe(true);
    if (remote.ok) expect(remote.result).toEqual([]);
  });

  it('creates a persisted primary zone with SOA, NS and an in-zone nameserver address', async () => {
    const created = await engine.manageDns(
      labId, 'server-02', 'dns.zone.create', 'dns-server-02',
      { name: 'corp.example', fileName: 'corp.example.dns' }, 'corr-dns-zone-create'
    );
    expect(created.ok).toBe(true);
    if (!created.ok) return;
    expect(created.result).toMatchObject({
      name: 'corp.example.',
      kind: 'primary',
      storage: 'file',
      fileName: 'C:\\Windows\\System32\\dns\\corp.example.dns',
      paused: false
    });
    expect((created.result as any).records.map((record: { type: string; ownerName: string }) => [record.ownerName, record.type]))
      .toEqual([['@', 'SOA'], ['@', 'NS'], ['ns1', 'A']]);
    expect(getDnsService(repository).runtimeData.zones[(created.result as any).id]).toBeDefined();
    expect(repository.lab.runtimeState.serviceEvents.map(event => event.type)).toContain('protocol.dns.zone.created');

    const duplicate = await engine.manageDns(
      labId, 'server-02', 'dns.zone.create', 'dns-server-02',
      { name: 'CORP.EXAMPLE.' }, 'corr-dns-zone-duplicate'
    );
    expect(duplicate.ok).toBe(false);
    if (!duplicate.ok) expect(duplicate.error.code).toBe('DNS_ZONE_EXISTS');
  });

  it('enforces caller ownership for DNS administration', async () => {
    const result = await engine.manageDns(
      labId, 'server-01', 'dns.zone.list', 'dns-server-02', {}, 'corr-dns-admin-remote'
    );
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('DNS_NOT_AUTHORIZED');
  });

  it('pauses and resumes zones while advancing the SOA serial', async () => {
    const paused = await engine.manageDns(
      labId, 'server-02', 'dns.zone.pause', 'dns-server-02',
      { zoneId: 'zone-example-test' }, 'corr-dns-zone-pause'
    );
    expect(paused.ok).toBe(true);
    if (!paused.ok) return;
    expect((paused.result as any).paused).toBe(true);
    expect((paused.result as any).serial).toBe(2026121002);

    const resumed = await engine.manageDns(
      labId, 'server-02', 'dns.zone.resume', 'dns-server-02',
      { zoneId: 'zone-example-test' }, 'corr-dns-zone-resume'
    );
    expect(resumed.ok).toBe(true);
    if (!resumed.ok) return;
    expect((resumed.result as any).paused).toBe(false);
    expect((resumed.result as any).serial).toBe(2026121003);
    expect(repository.lab.runtimeState.serviceEvents.map(event => event.type)).toContain('protocol.dns.zone.paused');
    expect(repository.lab.runtimeState.serviceEvents.map(event => event.type)).toContain('protocol.dns.zone.resumed');
  });

  it('adds, lists, updates and removes resource records with zone invariants', async () => {
    const added = await engine.manageDns(
      labId, 'server-02', 'dns.record.add', 'dns-server-02',
      {
        zoneId: 'zone-example-test',
        record: { ownerName: 'portal', ttl: 300, type: 'A', data: { address: '192.0.2.20' } }
      }, 'corr-dns-record-add'
    );
    expect(added.ok).toBe(true);
    if (!added.ok) return;
    expect(added.result).toMatchObject({
      ownerName: 'portal',
      fqdn: 'portal.example.test.',
      type: 'A',
      data: { address: '192.0.2.20' }
    });

    const duplicate = await engine.manageDns(
      labId, 'server-02', 'dns.record.add', 'dns-server-02',
      {
        zoneId: 'zone-example-test',
        record: { ownerName: 'portal', ttl: 300, type: 'A', data: { address: '192.0.2.20' } }
      }, 'corr-dns-record-duplicate'
    );
    expect(duplicate.ok).toBe(false);
    if (!duplicate.ok) expect(duplicate.error.code).toBe('DNS_RECORD_EXISTS');

    const conflict = await engine.manageDns(
      labId, 'server-02', 'dns.record.add', 'dns-server-02',
      {
        zoneId: 'zone-example-test',
        record: { ownerName: 'portal', ttl: 300, type: 'CNAME', data: { target: 'www.example.test' } }
      }, 'corr-dns-record-cname-conflict'
    );
    expect(conflict.ok).toBe(false);
    if (!conflict.ok) expect(conflict.error.code).toBe('DNS_INVALID_RECORD');

    const updated = await engine.manageDns(
      labId, 'server-02', 'dns.record.update', 'dns-server-02',
      {
        zoneId: 'zone-example-test',
        recordId: (added.result as any).id,
        changes: { ttl: 600, data: { address: '192.0.2.21' } }
      }, 'corr-dns-record-update'
    );
    expect(updated.ok).toBe(true);
    if (!updated.ok) return;
    expect(updated.result).toMatchObject({ ttl: 600, data: { address: '192.0.2.21' } });

    const listed = await engine.manageDns(
      labId, 'server-02', 'dns.record.list', 'dns-server-02',
      { zoneId: 'zone-example-test', ownerName: 'portal', type: 'A' }, 'corr-dns-record-list'
    );
    expect(listed.ok).toBe(true);
    if (!listed.ok) return;
    expect(listed.result).toHaveLength(1);
    expect((listed.result as any)[0]).toMatchObject({ id: (added.result as any).id, fqdn: 'portal.example.test.' });

    const removed = await engine.manageDns(
      labId, 'server-02', 'dns.record.remove', 'dns-server-02',
      { zoneId: 'zone-example-test', recordId: (added.result as any).id }, 'corr-dns-record-remove'
    );
    expect(removed.ok).toBe(true);
    expect(getDnsService(repository).runtimeData.zones['zone-example-test'].records)
      .not.toEqual(expect.arrayContaining([expect.objectContaining({ id: (added.result as any).id })]));
    const events = repository.lab.runtimeState.serviceEvents.map(event => event.type);
    expect(events).toContain('protocol.dns.record.added');
    expect(events).toContain('protocol.dns.record.updated');
    expect(events).toContain('protocol.dns.record.removed');
  });

  it('accepts valid IPv6 AAAA records and rejects malformed addresses', async () => {
    const valid = await engine.manageDns(
      labId, 'server-02', 'dns.record.add', 'dns-server-02',
      {
        zoneId: 'zone-example-test',
        record: { ownerName: 'ipv6', ttl: 300, type: 'AAAA', data: { address: '2001:db8::10' } }
      }, 'corr-dns-record-aaaa-valid'
    );
    expect(valid.ok).toBe(true);

    const invalid = await engine.manageDns(
      labId, 'server-02', 'dns.record.add', 'dns-server-02',
      {
        zoneId: 'zone-example-test',
        record: { ownerName: 'invalid-ipv6', ttl: 300, type: 'AAAA', data: { address: '::::' } }
      }, 'corr-dns-record-aaaa-invalid'
    );
    expect(invalid.ok).toBe(false);
    if (!invalid.ok) expect(invalid.error.code).toBe('DNS_INVALID_RECORD');
  });

  it('protects primary zone apex SOA and the last NS record from deletion', async () => {
    const soa = await engine.manageDns(
      labId, 'server-02', 'dns.record.remove', 'dns-server-02',
      { zoneId: 'zone-example-test', recordId: 'record-soa' }, 'corr-dns-remove-soa'
    );
    expect(soa.ok).toBe(false);
    if (!soa.ok) expect(soa.error.code).toBe('DNS_INVALID_RECORD');

    const ns = await engine.manageDns(
      labId, 'server-02', 'dns.record.remove', 'dns-server-02',
      { zoneId: 'zone-example-test', recordId: 'record-ns' }, 'corr-dns-remove-last-ns'
    );
    expect(ns.ok).toBe(false);
    if (!ns.ok) expect(ns.error.code).toBe('DNS_INVALID_RECORD');
  });

  it('deletes a DNS zone by its stable Zone ID', async () => {
    const created = await engine.manageDns(
      labId, 'server-02', 'dns.zone.create', 'dns-server-02',
      { name: 'delete-me.example' }, 'corr-dns-zone-delete-create'
    );
    expect(created.ok).toBe(true);
    if (!created.ok) return;
    const deleted = await engine.manageDns(
      labId, 'server-02', 'dns.zone.delete', 'dns-server-02',
      { zoneId: (created.result as any).id }, 'corr-dns-zone-delete'
    );
    expect(deleted.ok).toBe(true);
    expect(getDnsService(repository).runtimeData.zones[(created.result as any).id]).toBeUndefined();
    expect(repository.lab.runtimeState.serviceEvents.map(event => event.type)).toContain('protocol.dns.zone.deleted');
  });

  it('maps unreachable DNS servers to the Network Engine transport error contract', async () => {
    const result = await engine.resolveDns(labId, 'server-01', {
      name: 'www.example.test', type: 'A', server: '10.20.0.53'
    }, 'corr-dns-no-route');
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('TRANSPORT_NO_ROUTE');
  });

  it('forwards non-authoritative queries via conditional forwarders and default forwarders with loop protection', async () => {
    // Provision a second DNS server on server-01 (192.168.10.10) hosting partner.local
    const synced = await engine.manageDns(
      labId, 'server-01', 'dns.service.sync', undefined,
      { installed: true, status: 'running' }, 'corr-dns-sync-s1'
    );
    expect(synced.ok).toBe(true);
    const s1ServiceId = Object.values(repository.lab.runtimeState.services)
      .find(s => s.hostMachineId === 'server-01' && s.serviceType === 'dns')!.id;

    const partnerZone = await engine.manageDns(
      labId, 'server-01', 'dns.zone.create', s1ServiceId,
      { name: 'partner.local' }, 'corr-dns-partner-zone'
    );
    expect(partnerZone.ok).toBe(true);
    if (!partnerZone.ok) return;
    const partnerZoneId = (partnerZone.result as any).id;

    const added = await engine.manageDns(
      labId, 'server-01', 'dns.record.add', s1ServiceId,
      { zoneId: partnerZoneId, record: { ownerName: 'app', type: 'A', ttl: 300, data: { address: '192.168.10.99' } } },
      'corr-dns-partner-record'
    );
    expect(added.ok).toBe(true);

    // Configure conditional forwarder on server-02 (192.168.10.11) for partner.local -> 192.168.10.10
    const setCond = await engine.manageDns(
      labId, 'server-02', 'dns.conditional-forwarder.set', 'dns-server-02',
      { domainName: 'partner.local', servers: ['192.168.10.10'] }, 'corr-dns-set-cond'
    );
    if (!setCond.ok) throw new Error(JSON.stringify(setCond));

    // Querying server-02 for app.partner.local forwards over real NetworkEngine UDP/53 to server-01
    const viaCond = await engine.resolveDns(labId, 'server-01', {
      name: 'app.partner.local', type: 'A', server: '192.168.10.11'
    }, 'corr-dns-via-cond');
    expect(viaCond.ok).toBe(true);
    if (!viaCond.ok) return;
    expect(viaCond.result.responseCode).toBe(0);
    expect(viaCond.result.authoritative).toBe(false);
    expect(viaCond.result.answers).toEqual([
      expect.objectContaining({ type: 'A', data: { address: '192.168.10.99' } })
    ]);

    // Remove conditional forwarder and set default forwarder on server-01 -> server-02 (192.168.10.11)
    const rmCond = await engine.manageDns(
      labId, 'server-02', 'dns.conditional-forwarder.remove', 'dns-server-02',
      { domainName: 'partner.local' }, 'corr-dns-rm-cond'
    );
    expect(rmCond.ok).toBe(true);

    const setFwd1 = await engine.manageDns(
      labId, 'server-01', 'dns.forwarder.set', s1ServiceId,
      { forwarders: ['192.168.10.11'] }, 'corr-dns-fwd-s1'
    );
    expect(setFwd1.ok).toBe(true);

    // Querying server-01 for www.example.test forwards to server-02
    const viaFwd = await engine.resolveDns(labId, 'server-02', {
      name: 'www.example.test', type: 'A', server: '192.168.10.10'
    }, 'corr-dns-via-fwd');
    expect(viaFwd.ok).toBe(true);
    if (!viaFwd.ok) return;
    expect(viaFwd.result.responseCode).toBe(0);
    expect(viaFwd.result.authoritative).toBe(false);
    expect(viaFwd.result.answers[0]).toMatchObject({ type: 'A', data: { address: '192.0.2.10' } });

    // Forwarding loop protection: server-01 <-> server-02 for unknown domain terminates cleanly with REFUSED (5)
    const setFwd2 = await engine.manageDns(
      labId, 'server-02', 'dns.forwarder.set', 'dns-server-02',
      { forwarders: ['192.168.10.10'] }, 'corr-dns-fwd-s2'
    );
    expect(setFwd2.ok).toBe(true);

    const loopResult = await engine.resolveDns(labId, 'server-01', {
      name: 'does-not-exist.invalid', type: 'A', server: '192.168.10.11'
    }, 'corr-dns-loop');
    expect(loopResult.ok).toBe(true);
    if (!loopResult.ok) return;
    expect(loopResult.result.responseCode).toBe(5);
  });
});

