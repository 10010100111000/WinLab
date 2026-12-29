import { expect, it } from 'vitest';
import type { LabRecord } from '../../types';
import { getMachineRecords } from '../../types';
import { createDefaultLab } from '../../storage/LabRepository';
import { LabRecordSchema } from '../../storage/lab-schema';
import { SecretVault, type SecretVaultRecord, type SecretVaultStorage } from '../../storage/SecretVault';
import { DirectoryEngine } from './DirectoryEngine';
import { projectLabToBloodHoundGraph } from '../bloodhound/DirectoryToGraphProjector';

class MemorySecretVaultStorage implements SecretVaultStorage {
  readonly records = new Map<string, SecretVaultRecord>();
  async get(id: string): Promise<SecretVaultRecord | null> { return this.records.get(id) || null; }
  async put(record: SecretVaultRecord): Promise<void> { this.records.set(record.id, structuredClone(record)); }
  async delete(id: string): Promise<void> { this.records.delete(id); }
}

class MemoryLabRepository {
  lab: LabRecord;
  constructor() {
    this.lab = createDefaultLab();
    const machine = this.lab.runtimeState.machines['server-02'];
    machine.powerState = 'running';
    machine.bootState = 'ready';
    const nic = this.lab.runtimeState.machineNetworks['server-02'].interfaces['nic-server-02'];
    nic.adminState = 'up';
    nic.addresses = [{ address: '192.168.10.11', prefixLength: 24, origin: 'static' }];
    this.lab.runtimeState.machineCapabilities['server-02'] = {
      machineId: 'server-02',
      runtimeId: 'runtime-server-02',
      providerId: 'winlab',
      revision: 1,
      capturedAt: 1_800_000_000_000,
      installedRoles: ['AD-Domain-Services'],
      windowsServices: {}
    };
  }
  async getLab(labId: string): Promise<LabRecord> {
    if (labId !== this.lab.metadata.id) throw new Error('Lab not found.');
    return structuredClone(this.lab);
  }
  async getSnapshot(labId: string, machineId: string) {
    if (labId !== this.lab.metadata.id) throw new Error('Lab not found.');
    const machine = this.lab.blueprint.machines[machineId];
    if (!machine) return null;
    return {
      machineId, providerId: 'winlab' as const, schemaVersion: 1 as const, revision: 1,
      capturedAt: 1_800_000_000_000,
      data: { meta: {}, system: { computerName: machineId === 'server-01' ? 'MEMBER01' : machine.displayName } }
    };
  }
  async mutateLab<T>(labId: string, mutate: (lab: LabRecord) => { value: T; changed: boolean }): Promise<T> {
    if (labId !== this.lab.metadata.id) throw new Error('Lab not found.');
    const draft = structuredClone(this.lab);
    const result = mutate(draft);
    if (result.changed) this.lab = LabRecordSchema.parse(draft);
    return result.value;
  }
}


it('creates the specified empty standard groups and projects their high-value status', async () => {
  const repository = new MemoryLabRepository();
  const now = 1_800_000_000_000;
  const engine = new DirectoryEngine(repository as any, new SecretVault(new MemorySecretVaultStorage(), globalThis.crypto, () => now), () => now);
  const result = await engine.execute('ad-lab-default', 'server-02', 'runtime-server-02', 'forest.bootstrap', {
    domainDnsName: 'corp.example.test', netbiosName: 'CORP', dsrmPassword: 'DSRM-Lab-Pass!2026'
  }, 'test-groups');
  expect(result.ok).toBe(true);
  const lab = repository.lab;
  const domain = Object.values(lab.runtimeState.domains)[0];
  const replica = Object.values(lab.runtimeState.directoryReplicas).find(r => r.partitionId === domain.namingContextPartitionId)!;
  const graph = projectLabToBloodHoundGraph(lab, getMachineRecords(lab), 'corp.example.test');
  const cases: [string, string, string, number, boolean][] = [
    ['Account Operators', 'Builtin', 'S-1-5-32-548', -2147483644, true],
    ['Server Operators', 'Builtin', 'S-1-5-32-549', -2147483644, true],
    ['Print Operators', 'Builtin', 'S-1-5-32-550', -2147483644, true],
    ['Backup Operators', 'Builtin', 'S-1-5-32-551', -2147483644, true],
    ['Pre-Windows 2000 Compatible Access', 'Builtin', 'S-1-5-32-554', -2147483644, false],
    ['Cert Publishers', 'Users', domain.domainSid + '-517', -2147483644, true],
    ['Enterprise Read-only Domain Controllers', 'Users', domain.domainSid + '-498', -2147483640, false],
    ['DnsAdmins', 'Users', domain.domainSid + '-1101', -2147483644, true]
  ];
  for (const [name, container, sid, groupType, highValue] of cases) {
    const object = Object.values(replica.objects).find(o => o.objectSid === sid);
    expect(object).toBeDefined();
    expect(object!.distinguishedName).toBe('CN=' + name + ',CN=' + container + ',DC=corp,DC=example,DC=test');
    expect(object!.attributes.groupType).toEqual([{ type: 'integer', value: groupType }]);
    expect(object!.attributes.sAMAccountName).toEqual([{ type: 'string', value: name }]);
    expect(Object.values(replica.linkedValues).filter(link => link.sourceObjectId === object!.id && link.kind === 'member')).toHaveLength(0);
    expect(graph.nodes.find(n => n.kind === 'Group' && n.label.toLowerCase() === name.toLowerCase())?.highValue).toBe(highValue);
  }
});
