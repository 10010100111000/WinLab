import { describe, expect, it } from 'vitest';
import { LabRecordSchema } from './lab-schema.js';
import { RuntimeProviderSnapshotSchema } from '../runtime/protocol.js';
import { createDefaultLab, migrateLabRecord } from './LabRepository.js';

type TestDnsZone = {
  records: Array<{
    id: string;
    ownerName: string;
    ttl: number;
    type: string;
    data: unknown;
  }>;
};

function dnsZone(lab: ReturnType<typeof createDefaultLab>): TestDnsZone {
  const services = lab.runtimeState.services as Record<string, { runtimeData: { zones: Record<string, TestDnsZone> } }>;
  return services['dns-server-01'].runtimeData.zones['zone-example-test'];
}

function withDnsService() {
  const lab = structuredClone(createDefaultLab());
  lab.runtimeState.services['dns-server-01'] = {
    id: 'dns-server-01',
    hostMachineId: 'server-01',
    serviceType: 'dns',
    status: 'stopped',
    bindings: [{ interfaceId: 'nic-server-01', port: 53, transport: 'udp' }],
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
          serial: 1,
          records: [
            {
              id: 'record-soa',
              ownerName: '@',
              ttl: 3600,
              type: 'SOA',
              data: {
                primaryServer: 'ns1.example.test.',
                responsibleParty: 'hostmaster.example.test.',
                refresh: 900,
                retry: 600,
                expire: 86400,
                minimum: 3600
              }
            },
            {
              id: 'record-ns',
              ownerName: '@',
              ttl: 3600,
              type: 'NS',
              data: { target: 'ns1.example.test.' }
            },
            {
              id: 'record-a',
              ownerName: 'ns1',
              ttl: 3600,
              type: 'A',
              data: { address: '192.168.10.10' }
            }
          ]
        }
      }
    },
    revision: 0
  };
  return lab;
}

describe('Protocol Service Lab schema', () => {
  it('creates a Lab with empty authoritative Service and Directory registries', () => {
    const lab = LabRecordSchema.parse(createDefaultLab());
    expect(lab.schemaVersion).toBe(5);
    expect(lab.runtimeState.services).toEqual({});
    expect(lab.runtimeState.serviceRevision).toBe(0);
    expect(lab.runtimeState.serviceEvents).toEqual([]);
    expect(lab.runtimeState.forests).toEqual({});
    expect(lab.runtimeState.domains).toEqual({});
    expect(lab.runtimeState.directoryPartitions).toEqual({});
    expect(lab.runtimeState.domainControllers).toEqual({});
    expect(lab.runtimeState.directoryReplicas).toEqual({});
    expect(lab.runtimeState.sysvolReplicas).toEqual({});
    expect(lab.runtimeState.machineCapabilities).toEqual({});
    expect(lab.runtimeState.directoryRevision).toBe(0);
    expect(lab.runtimeState.directoryEvents).toEqual([]);
    expect(lab.runtimeState.directoryEventSequence).toBe(0);
  });

  it('accepts a file-backed DNS primary zone bound to a NIC on its host Machine', () => {
    const parsed = LabRecordSchema.parse(withDnsService());
    expect(parsed.runtimeState.services['dns-server-01'].serviceType).toBe('dns');
  });

  it('retains historical service events across uninstall and rejects inconsistent live ownership', () => {
    const lab = withDnsService();
    lab.runtimeState.serviceEvents.push({
      id: 'historical-dns-event', labId: lab.metadata.id, hostMachineId: 'server-01',
      serviceInstanceId: 'dns-server-01', correlationId: 'dns-uninstall', sequence: 1,
      simulatedAt: 1_800_000_000_000, recordedAt: 1_800_000_000_000,
      type: 'protocol.dns.service.removed', payload: { reason: 'dns-role-uninstalled' }
    });
    expect(LabRecordSchema.safeParse(lab).success).toBe(true);
    lab.runtimeState.serviceEvents[0].hostMachineId = 'server-02';
    expect(LabRecordSchema.safeParse(lab).success).toBe(false);
    lab.runtimeState.serviceEvents[0].hostMachineId = 'server-01';
    delete lab.runtimeState.services['dns-server-01'];
    const restored = LabRecordSchema.parse(lab);
    expect(restored.runtimeState.serviceEvents).toEqual(lab.runtimeState.serviceEvents);
  });

  it('accepts valid compressed IPv6 AAAA records in persisted zones', () => {
    const lab = withDnsService();
    dnsZone(lab).records.push({
      id: 'record-aaaa',
      ownerName: 'ipv6',
      ttl: 300,
      type: 'AAAA',
      data: { address: '2001:db8::10' }
    });
    expect(LabRecordSchema.safeParse(lab).success).toBe(true);
  });

  it('rejects malformed IPv6 AAAA records in persisted zones', () => {
    const lab = withDnsService();
    dnsZone(lab).records.push({
      id: 'record-invalid-aaaa',
      ownerName: 'invalid-ipv6',
      ttl: 300,
      type: 'AAAA',
      data: { address: '::::' }
    });
    expect(LabRecordSchema.safeParse(lab).success).toBe(false);
  });

  it('rejects a DNS Service binding to another Machine NIC', () => {
    const lab = withDnsService();
    lab.runtimeState.services['dns-server-01'].bindings[0].interfaceId = 'nic-server-02';
    expect(LabRecordSchema.safeParse(lab).success).toBe(false);
  });

  it('rejects TCP DNS bindings before TCP transport is implemented', () => {
    const lab = withDnsService();
    lab.runtimeState.services['dns-server-01'].bindings[0].transport = 'tcp';
    expect(LabRecordSchema.safeParse(lab).success).toBe(false);
  });

  it('rejects a primary zone without exactly one apex SOA and an apex NS record', () => {
    const lab = withDnsService();
    const zone = dnsZone(lab);
    zone.records = zone.records.filter(record => record.type !== 'SOA');
    expect(LabRecordSchema.safeParse(lab).success).toBe(false);
  });

  it('rejects CNAME coexistence with other ordinary records at the same owner', () => {
    const lab = withDnsService();
    const zone = dnsZone(lab);
    zone.records.push({
      id: 'record-cname',
      ownerName: 'ns1',
      ttl: 3600,
      type: 'CNAME',
      data: { target: 'alias.example.test.' }
    });
    expect(LabRecordSchema.safeParse(lab).success).toBe(false);
  });

  it('rejects more than one DNS Service Instance on the same host Machine', () => {
    const lab = withDnsService();
    lab.runtimeState.services['dns-server-02'] = {
      ...lab.runtimeState.services['dns-server-01'],
      id: 'dns-server-02'
    };
    expect(LabRecordSchema.safeParse(lab).success).toBe(false);
  });

  it('migrates a schema v2 Lab directly to v4 with empty Service and Directory registries', () => {
    const lab = structuredClone(createDefaultLab()) as unknown as Record<string, unknown>;
    lab.schemaVersion = 2;
    const runtimeState = lab.runtimeState as Record<string, unknown>;
    delete runtimeState.services;
    delete runtimeState.serviceRevision;
    delete runtimeState.serviceEvents;

    const migrated = migrateLabRecord(lab);
    expect(migrated.changed).toBe(true);
    const parsed = LabRecordSchema.parse(migrated.value);
    expect(parsed.schemaVersion).toBe(5);
    expect(parsed.runtimeState.services).toEqual({});
    expect(parsed.runtimeState.serviceRevision).toBe(0);
    expect(parsed.runtimeState.forests).toEqual({});
    expect(parsed.runtimeState.directoryReplicas).toEqual({});
    expect(parsed.runtimeState.directoryRevision).toBe(0);
  });

  it('migrates schema v4 Domain records into explicit Forest Root / Child / Tree Root kinds', () => {
    const raw = structuredClone(createDefaultLab()) as unknown as Record<string, unknown>;
    raw.schemaVersion = 4;
    const runtimeState = raw.runtimeState as Record<string, unknown>;
    runtimeState.forests = {
      forest: { id: 'forest', rootDomainId: 'root', schemaPartitionId: 'schema', configurationPartitionId: 'configuration' }
    };
    runtimeState.domains = {
      root: { id: 'root', forestId: 'forest', dnsName: 'example.com', netbiosName: 'EXAMPLE' },
      child: { id: 'child', forestId: 'forest', dnsName: 'cn.example.com', netbiosName: 'CN' },
      tree: { id: 'tree', forestId: 'forest', dnsName: 'example.net', netbiosName: 'EXAMPLENET' }
    };
    const migrated = migrateLabRecord(raw);
    expect(migrated.changed).toBe(true);
    const value = migrated.value as { schemaVersion: number; runtimeState: { domains: Record<string, Record<string, unknown>> } };
    expect(value.schemaVersion).toBe(5);
    expect(value.runtimeState.domains.root).toMatchObject({ kind: 'forest-root' });
    expect(value.runtimeState.domains.child).toMatchObject({ kind: 'child', parentDomainId: 'root' });
    expect(value.runtimeState.domains.tree).toMatchObject({ kind: 'tree-root' });
  });

  it('migrates a schema v3 Lab without modifying existing Network and Protocol state', () => {
    const lab = structuredClone(createDefaultLab()) as unknown as Record<string, unknown>;
    lab.schemaVersion = 3;
    const runtimeState = lab.runtimeState as Record<string, unknown>;
    delete runtimeState.forests;
    delete runtimeState.domains;
    delete runtimeState.directoryPartitions;
    delete runtimeState.domainControllers;
    delete runtimeState.directoryReplicas;
    delete runtimeState.sysvolReplicas;
    delete runtimeState.directoryRevision;
    delete runtimeState.directoryEvents;
    delete runtimeState.directoryEventSequence;

    const migrated = migrateLabRecord(lab);
    expect(migrated.changed).toBe(true);
    const parsed = LabRecordSchema.parse(migrated.value);
    expect(parsed.schemaVersion).toBe(5);
    expect(parsed.runtimeState.networkRevision).toBe(0);
    expect(parsed.runtimeState.services).toEqual({});
    expect(parsed.runtimeState.forests).toEqual({});
    expect(parsed.runtimeState.directoryRevision).toBe(0);
  });
});


describe('Hosted Provider Snapshot ownership boundary', () => {
  const snapshot = {
    machineId: 'server-01', providerId: 'winlab', schemaVersion: 1, revision: 1,
    capturedAt: 1_800_000_000_000
  };
  it('accepts machine state without a directory and rejects standalone AD state', () => {
    for (const data of [{ meta: {} }, { meta: {}, ad: null, system: { domain: 'corp.example.test' } }]) {
      expect(RuntimeProviderSnapshotSchema.safeParse({ ...snapshot, data }).success).toBe(true);
    }
    for (const ad of [{}, { objects: [], gpos: [] }, [], false, 'legacy']) {
      const invalid = RuntimeProviderSnapshotSchema.safeParse({ ...snapshot, data: { meta: {}, ad } });
      expect(invalid.success).toBe(false);
    }
  });
});
