import { describe, expect, it } from 'vitest';
import { createDefaultLab } from '../../storage/LabRepository';
import { LabRecordSchema } from '../../storage/lab-schema';
import { SecretVault, type SecretVaultRecord, type SecretVaultStorage } from '../../storage/SecretVault';
import { DirectoryEngine } from '../directory/DirectoryEngine';
import { MachineStateEngine, type MachineStateChangeEvent } from './MachineStateEngine';
import type { LabRecord } from '../../types';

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
    this.lab.runtimeState.machines['server-01'].powerState = 'running';
    this.lab.runtimeState.machines['server-01'].bootState = 'ready';
    this.lab.runtimeState.machines['server-02'].powerState = 'running';
    this.lab.runtimeState.machines['server-02'].bootState = 'ready';
  }
  async getLab(labId: string): Promise<LabRecord> {
    if (labId !== this.lab.metadata.id) throw new Error('Lab not found.');
    return structuredClone(this.lab);
  }
  async getSnapshot() {
    return null;
  }
  async mutateLab<T>(labId: string, mutate: (lab: LabRecord) => { value: T; changed: boolean }): Promise<T> {
    if (labId !== this.lab.metadata.id) throw new Error('Lab not found.');
    const draft = structuredClone(this.lab);
    const result = mutate(draft);
    if (result.changed) {
      this.lab = LabRecordSchema.parse(draft);
    }
    return result.value;
  }
}

describe('MachineStateEngine — Host single source of truth', () => {
  const labId = 'ad-lab-default';

  it('derives authoritative DC + Member Server projections from real DirectoryEngine state', async () => {
    const now = 1_800_000_000_000;
    const repo = new MemoryLabRepository();
    const machineEngine = new MachineStateEngine(repo as any, () => now);
    const secretVault = new SecretVault(new MemorySecretVaultStorage(), globalThis.crypto, () => now);
    const directoryEngine = new DirectoryEngine(repo as any, secretVault, () => now);

    const events: MachineStateChangeEvent[] = [];
    const unsubscribe = machineEngine.onChange(evt => events.push(evt));

    // 1. Configure DC01 (server-01) and SRV01 (server-02) via MachineStateEngine
    await machineEngine.renameComputer(labId, 'server-01', 'DC01');
    await machineEngine.renameComputer(labId, 'server-02', 'SRV01');
    await machineEngine.configureNic(labId, 'server-01', {
      ip: '192.168.10.10',
      prefixLength: 24,
      gateway: '192.168.10.1',
      dnsServers: ['192.168.10.10'],
      searchSuffixes: ['corp.local']
    });
    await machineEngine.configureNic(labId, 'server-02', {
      ip: '192.168.10.20',
      prefixLength: 24,
      gateway: '192.168.10.1',
      dnsServers: ['192.168.10.10'],
      searchSuffixes: ['corp.local']
    });

    // 2. Install AD DS + DNS roles on DC01 and promote via real DirectoryEngine
    await machineEngine.installRoles(labId, 'server-01', ['AD-Domain-Services', 'DNS']);
    const runtimeId = repo.lab.runtimeState.machineCapabilities['server-01'].runtimeId;

    const bootstrapped = await directoryEngine.execute(labId, 'server-01', runtimeId, 'forest.bootstrap', {
      domainDnsName: 'corp.local',
      netbiosName: 'CORP',
      dsrmPassword: 'DSRM-Lab-Pass!2026'
    }, 'corr-bootstrap');
    if (!bootstrapped.ok) throw new Error(JSON.stringify(bootstrapped));

    await machineEngine.setServiceState(labId, 'server-01', 'NTDS', 'running');
    await machineEngine.setServiceState(labId, 'server-01', 'DNS', 'running');
    await machineEngine.setServiceState(labId, 'server-01', 'Kdc', 'running');
    await machineEngine.setServiceState(labId, 'server-01', 'Netlogon', 'running');

    const dc = Object.values(repo.lab.runtimeState.domainControllers)[0];
    const activated = await directoryEngine.execute(labId, 'server-01', runtimeId, 'dc.activate', {
      domainControllerId: dc.id
    }, 'corr-activate');
    if (!activated.ok) throw new Error(JSON.stringify(activated));

    const dcProjection = await machineEngine.notifyChanged(labId, 'server-01');
    expect(dcProjection).toMatchObject({
      machineId: 'server-01',
      computerName: 'DC01',
      domainRole: 'PrimaryDomainController',
      domain: 'corp.local',
      netbiosName: 'CORP',
      installedRoles: ['AD-Domain-Services', 'DNS'],
      windowsServices: {
        NTDS: 'running',
        DNS: 'running',
        Kdc: 'running',
        Netlogon: 'running'
      }
    });
    expect(dcProjection.nics[0]).toMatchObject({
      ip: '192.168.10.10',
      prefixLength: 24,
      gateway: '192.168.10.1',
      dnsServers: ['192.168.10.10'],
      dhcp: false
    });

    // 3. Create a real SRV01$ computer object in the active DC and reflect joined Member Server membership
    const domainId = dcProjection.domainId!;
    const dcId = dcProjection.domainControllerId!;
    const domainRec = repo.lab.runtimeState.domains[domainId];
    const replica = Object.values(repo.lab.runtimeState.directoryReplicas).find(
      r => r.domainControllerId === dcId && r.partitionId === domainRec.namingContextPartitionId
    )!;
    const computersContainer = Object.values(replica.objects).find(
      o => o.rdnValue.toLowerCase() === 'computers'
    )!;
    const createdComputer = await directoryEngine.execute(labId, 'server-01', runtimeId, 'object.create', {
      partitionId: domainRec.namingContextPartitionId,
      parentObjectId: computersContainer.id,
      objectClass: 'computer',
      rdnValue: 'SRV01',
      expectedRevision: repo.lab.runtimeState.directoryRevision,
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'SRV01$' }],
        dNSHostName: [{ type: 'string', value: 'srv01.corp.local' }],
        userAccountControl: [{ type: 'integer', value: 4096 }],
        primaryGroupID: [{ type: 'integer', value: 515 }]
      }
    }, 'corr-create-srv01');
    if (!createdComputer.ok) throw new Error(JSON.stringify(createdComputer));
    const createdObj = createdComputer.result as { id?: string; object?: { id?: string } };
    const computerObjectId = createdObj.id || createdObj.object?.id || '';
    expect(computerObjectId).toBeTruthy();

    await repo.mutateLab(labId, lab => {
      const targetReplica = Object.values(lab.runtimeState.directoryReplicas).find(
        r => r.domainControllerId === dcId && r.partitionId === domainRec.namingContextPartitionId
      )!;
      targetReplica.objects[computerObjectId].machineTrustRef = {
        id: 'trust-dc-srv01',
        pairId: 'pair-srv01',
        endpoint: 'dc',
        generation: 1,
        format: 'utf16le-machine-password'
      };
      lab.runtimeState.machines['server-02'].domainMembership = {
        kind: 'account-provisioned',
        phase: 'joined',
        secureChannelState: 'established',
        domainId,
        domainControllerId: dcId,
        computerObjectId,
        computerName: 'SRV01',
        preparedAt: now,
        machineTrustRef: {
          id: 'trust-member-srv01',
          pairId: 'pair-srv01',
          endpoint: 'member',
          generation: 1,
          format: 'utf16le-machine-password'
        }
      };
      return { value: true, changed: true };
    });

    const memberProjection = await machineEngine.notifyChanged(labId, 'server-02');
    expect(memberProjection).toMatchObject({
      machineId: 'server-02',
      computerName: 'SRV01',
      domainRole: 'MemberServer',
      domain: 'corp.local',
      netbiosName: 'CORP'
    });
    expect(memberProjection.nics[0]).toMatchObject({
      ip: '192.168.10.20',
      dnsServers: ['192.168.10.10']
    });

    // 4. Verify authoritative constraints on DC and Member Server
    await expect(machineEngine.renameComputer(labId, 'server-01', 'NEWDC')).rejects.toThrow(/Domain Controller/);
    await expect(machineEngine.setWorkgroup(labId, 'server-01', 'LABWG')).rejects.toThrow(/Domain Controller/);
    await expect(machineEngine.setWorkgroup(labId, 'server-02', 'LABWG')).rejects.toThrow(/Leave the Active Directory domain/);
    await expect(machineEngine.uninstallRoles(labId, 'server-01', ['AD-Domain-Services'])).rejects.toThrow(/active Domain Controller/);

    // 5. Stopping NTDS on DC updates DC's ntdsServiceState authoritatively
    const afterStop = await machineEngine.setServiceState(labId, 'server-01', 'NTDS', 'stopped');
    expect(afterStop.windowsServices.NTDS).toBe('stopped');
    expect(repo.lab.runtimeState.domainControllers[dcId].ntdsServiceState).toBe('stopped');

    expect(events.length).toBeGreaterThan(0);
    unsubscribe();
  });

  it('allows standalone rename, workgroup change, role install/uninstall, and DHCP toggle', async () => {
    const repo = new MemoryLabRepository();
    const machineEngine = new MachineStateEngine(repo as any);

    const renamed = await machineEngine.renameComputer(labId, 'server-01', 'app01');
    expect(renamed.computerName).toBe('APP01');
    expect(renamed.domainRole).toBe('StandaloneServer');

    const wg = await machineEngine.setWorkgroup(labId, 'server-01', 'corp-wg');
    expect(wg.workgroup).toBe('CORP-WG');

    const withWeb = await machineEngine.installRoles(labId, 'server-01', ['Web-Server', 'DNS']);
    expect(withWeb.installedRoles).toEqual(['Web-Server', 'DNS']);

    const withoutDns = await machineEngine.uninstallRoles(labId, 'server-01', ['DNS']);
    expect(withoutDns.installedRoles).toEqual(['Web-Server']);

    const dhcpNic = await machineEngine.configureNic(labId, 'server-01', { dhcp: true });
    expect(dhcpNic.nics[0].dhcp).toBe(true);
    expect(dhcpNic.nics[0].ip).toBeNull();
  });
});
