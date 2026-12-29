import { describe, expect, it } from 'vitest';
import { IDBFactory } from 'fake-indexeddb';
import { LabPackageSpecSchema, type LabPackageSpec } from '../../labs/schema';
import { SecretVault, type SecretVaultRecord, type SecretVaultStorage } from '../../storage/SecretVault';
import { KerberosKeyVault, MemoryKerberosKeyVaultStorage } from '../../storage/KerberosKeyVault';
import { MachineTrustVault, IndexedDbMachineTrustStorage } from '../../storage/MachineTrustVault';
import { prepareLabRecordFromSpec } from './LabProvisioner';
import { buildMachineProjection } from '../machine/MachineStateEngine';
import { ProtocolServiceEngine } from '../protocol/ProtocolServiceEngine';
import { NetworkEngine } from '../network/NetworkEngine';
import { KerberosTicketCacheService } from '../protocol/KerberosTicketCacheService';
import { CldapDcLocator, CldapEngine } from '../protocol/CldapEngine';
import { DcLocatorEngine } from '../protocol/DcLocatorEngine';
import { KerberosKdcEngine } from '../protocol/KerberosKdcEngine';
import type { LabRepository } from '../../storage/LabRepository';

class MemorySecretVaultStorage implements SecretVaultStorage {
  readonly records = new Map<string, SecretVaultRecord>();
  async get(id: string) { return this.records.get(id) || null; }
  async put(record: SecretVaultRecord) { this.records.set(record.id, structuredClone(record)); }
  async delete(id: string) { this.records.delete(id); }
}

function headlessSpec(): LabPackageSpec {
  const spec: LabPackageSpec = LabPackageSpecSchema.parse({
    schemaVersion: 1,
    id: 'headless-setup-test',
    title: 'Headless Setup Test',
    domain: 'corp.local',
    capabilities: ['ad', 'dns'],
    topology: {
      segments: [{ id: 'lan', name: 'LAN', cidr: '192.168.10.0/24' }],
      machines: [
        {
          id: 'dc-01', displayName: 'DC01', kind: 'windows-server',
          nics: [{ name: 'Ethernet', segmentId: 'lan', ip: '192.168.10.10', prefixLength: 24, dns: ['192.168.10.10'] }],
          initialPower: 'running'
        },
        {
          id: 'ws-01', displayName: 'WS01', kind: 'windows-workstation',
          osProfileId: 'windows-11-workstation',
          nics: [{ name: 'Ethernet', segmentId: 'lan', ip: '192.168.10.20', prefixLength: 24, dns: ['192.168.10.10'] }],
          initialPower: 'running'
        }
      ]
    },
    credentials: [],
    setup: { hostActions: [], machineActions: {} },
    tasks: [{ id: 't1', title: 'noop', body: 'noop', check: { type: 'none' } }]
  });
  spec.setup.run = async ctx => {
    await ctx.setupMachine('dc-01', { computerName: 'DC01' });
    await ctx.promoteFirstDC('dc-01', {
      domainDnsName: 'corp.local', netbiosName: 'CORP',
      dsrmPassword: 'DSRM-Lab-Pass!2026', adminPassword: 'Admin-Lab-Pass!2026'
    });
    await ctx.setupMachine('ws-01', { computerName: 'WS01' });
    await ctx.joinMember('ws-01', { domainDnsName: 'corp.local', dcMachineId: 'dc-01' });
    await ctx.createDomainUser({
      samAccountName: 'svc-sql', password: 'Winter-Blue-42!x', displayName: 'SQL Service'
    });
    await ctx.setSpn('svc-sql', ['MSSQLSvc/ws01.corp.local:1433']);
    await ctx.addGroupMember('Domain Admins', 'svc-sql');
    await ctx.configureDelegation('svc-sql', {
      allowedToDelegateTo: ['cifs/dc01.corp.local'], protocolTransition: true
    });
  };
  return spec;
}

describe('LabSetupContext headless provisioning', () => {
  it('builds DC + joined member + Kerberoastable user without any iframe', async () => {
    const secretVault = new SecretVault(new MemorySecretVaultStorage());
    const kerberosKeyVault = new KerberosKeyVault(new MemoryKerberosKeyVaultStorage());
    const machineTrustVault = new MachineTrustVault(new IndexedDbMachineTrustStorage(new IDBFactory()));
    const lab = await prepareLabRecordFromSpec(headlessSpec(), {
      secretVault, kerberosKeyVault, machineTrustVault
    });
    const state = lab.runtimeState;

    // AD: forest, active DC, joined member, user with SPN + delegation
    expect(Object.values(state.forests)).toHaveLength(1);
    const dc = Object.values(state.domainControllers)[0];
    expect(dc).toMatchObject({ machineId: 'dc-01', promotionState: 'active', ntdsServiceState: 'running' });
    const membership = state.machines['ws-01'].domainMembership;
    expect(membership).toMatchObject({ phase: 'joined', secureChannelState: 'established' });
    const domain = Object.values(state.domains)[0];
    const replica = Object.values(state.directoryReplicas)
      .find(entry => entry.partitionId === domain.namingContextPartitionId)!;
    const objects = Object.values(replica.objects);
    const svc = objects.find(entry => entry.attributes.sAMAccountName?.[0]?.value === 'svc-sql')!;
    expect(svc.attributes.servicePrincipalName?.map(v => v.value)).toContain('MSSQLSvc/ws01.corp.local:1433');
    expect(svc.attributes['msDS-AllowedToDelegateTo']?.map(v => v.value)).toContain('cifs/dc01.corp.local');
    expect(Number(svc.attributes.userAccountControl?.[0]?.value) & 0x1000000).toBeTruthy();
    expect(objects.some(entry => entry.attributes.sAMAccountName?.[0]?.value === 'WS01$')).toBe(true);

    // Machine projections
    expect(buildMachineProjection(lab, 'dc-01')).toMatchObject({
      computerName: 'DC01', domainRole: 'PrimaryDomainController', domain: 'corp.local'
    });
    expect(buildMachineProjection(lab, 'ws-01')).toMatchObject({
      computerName: 'WS01', domain: 'corp.local'
    });

    // DNS SRV/A through the real protocol engine over the built record
    const repository = {
      getLab: async () => structuredClone(lab),
      mutateLab: async (_id: string, mutate: (draft: typeof lab) => { value: unknown; changed: boolean }) => {
        const draft = structuredClone(lab);
        return mutate(draft).value;
      }
    } as unknown as LabRepository;
    const network = new NetworkEngine(repository);
    const protocol = new ProtocolServiceEngine(repository, network);
    expect(await protocol.resolveDns(lab.metadata.id, 'ws-01', {
      name: '_ldap._tcp.dc._msdcs.corp.local', type: 'SRV'
    })).toMatchObject({ ok: true });
    expect(await protocol.resolveDns(lab.metadata.id, 'ws-01', {
      name: 'dc01.corp.local', type: 'A'
    })).toMatchObject({ ok: true, result: { answers: [expect.objectContaining({ data: { address: '192.168.10.10' } })] } });

    // Kerberos: member acquires a real TGT for the SPN user
    const kdc = new KerberosKdcEngine(repository, network, kerberosKeyVault, undefined, undefined, machineTrustVault);
    const locator = new CldapDcLocator(new DcLocatorEngine(protocol), new CldapEngine(repository, network));
    const tickets = new KerberosTicketCacheService(repository, locator, kdc);
    const tgt = await tickets.acquireTgt(lab.metadata.id, 'ws-01', 'headless-ws-01', {
      principal: 'svc-sql', password: 'Winter-Blue-42!x'
    });
    expect(tgt.ok, JSON.stringify(tgt)).toBe(true);
  }, 60_000);
});
