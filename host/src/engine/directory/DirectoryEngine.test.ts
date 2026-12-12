import { beforeEach, describe, expect, it } from 'vitest';
import type { AccessControlEntry, DirectoryObjectRecord, LabRecord, SecurityDescriptor } from '../../types';
import { createDefaultLab, type LabRepository } from '../../storage/LabRepository';
import { NetworkEngine } from '../network/NetworkEngine';
import { ProtocolServiceEngine } from '../protocol/ProtocolServiceEngine';
import { DcLocatorEngine } from '../protocol/DcLocatorEngine';
import { CldapDcLocator, CldapEngine } from '../protocol/CldapEngine';
import { DC_FLAGS } from '../protocol/CldapWire';
import { DomainJoinEngine } from './DomainJoinEngine';
import { DirectoryAuthenticationEngine } from './DirectoryAuthenticationEngine';
import { LabRecordSchema } from '../../storage/lab-schema';
import {
  SecretVault,
  type SecretVaultRecord,
  type SecretVaultStorage
} from '../../storage/SecretVault';
import { DirectoryEngine, type DirectoryEngineResult } from './DirectoryEngine';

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
  async mutateLab<T>(labId: string, mutate: (lab: LabRecord) => { value: T; changed: boolean }): Promise<T> {
    if (labId !== this.lab.metadata.id) throw new Error('Lab not found.');
    const draft = structuredClone(this.lab);
    const result = mutate(draft);
    if (result.changed) this.lab = LabRecordSchema.parse(draft);
    return result.value;
  }
}

describe('Directory Engine v1 Forest bootstrap', () => {
  const labId = 'ad-lab-default';
  const runtimeId = 'runtime-server-02';
  const now = 1_800_000_000_000;
  let repository: MemoryLabRepository;
  let secretStorage: MemorySecretVaultStorage;
  let secretVault: SecretVault;
  let engine: DirectoryEngine;

  beforeEach(() => {
    repository = new MemoryLabRepository();
    secretStorage = new MemorySecretVaultStorage();
    secretVault = new SecretVault(secretStorage, globalThis.crypto, () => now);
    engine = new DirectoryEngine(repository as any, secretVault, () => now);
  });

  async function bootstrap(): Promise<DirectoryEngineResult<unknown>> {
    return engine.execute(labId, 'server-02', runtimeId, 'forest.bootstrap', {
      domainDnsName: 'corp.example.test',
      netbiosName: 'CORP',
      dsrmPassword: 'DSRM-Lab-Pass!2026'
    }, 'corr-directory-bootstrap');
  }

  it('preflights the exact Forest without mutating Directory state or storing a password', async () => {
    const before = structuredClone(repository.lab);
    const args = { domainDnsName: 'corp.example.test', netbiosName: 'CORP', functionalLevel: 'WindowsServer2025' };
    const check = () => engine.execute(labId, 'server-02', runtimeId, 'forest.preflight', args);
    expect(await check()).toMatchObject({ ok: true, result: { mode: 'create' } });
    expect(repository.lab).toEqual(before);
    expect(secretStorage.records.size).toBe(0);
    repository.lab.runtimeState.machineCapabilities['server-02'].installedRoles = [];
    expect(await check()).toMatchObject({ ok: false, error: { code: 'DIRECTORY_ADDS_ROLE_NOT_INSTALLED' } });
    repository.lab.runtimeState.machineCapabilities['server-02'].installedRoles = ['AD-Domain-Services'];
    expect(await engine.execute(labId, 'server-02', runtimeId, 'forest.preflight', {
      ...args, functionalLevel: 'UnsupportedLevel'
    })).toMatchObject({ ok: false, error: { code: 'DIRECTORY_INVALID_REQUEST' } });
    const created = await bootstrap();
    expect(created.ok).toBe(true);
    const afterBootstrap = structuredClone(repository.lab);
    const resume = await check();
    expect(resume).toMatchObject({ ok: true, result: {
      mode: 'resume', domain: { dnsName: 'corp.example.test' },
      domainController: { machineId: 'server-02', promotionState: 'provisioning' }
    } });
    expect(await engine.execute(labId, 'server-02', runtimeId, 'forest.preflight', {
      ...args, domainDnsName: 'different.example.test'
    })).toMatchObject({ ok: false, error: { code: 'DIRECTORY_FOREST_EXISTS' } });
    expect(repository.lab).toEqual(afterBootstrap);
    expect(secretStorage.records.size).toBe(1);
  });

  async function activateDirectoryWriter(): Promise<{ domainSid: string }> {
    const created = await bootstrap();
    if (!created.ok) throw new Error(JSON.stringify(created));
    const dc = Object.values(repository.lab.runtimeState.domainControllers)[0];
    repository.lab.runtimeState.machineCapabilities['server-02'].windowsServices.NTDS = 'running';
    const activated = await engine.execute(labId, 'server-02', runtimeId, 'dc.activate', {
      domainControllerId: dc.id
    }, 'corr-directory-test-activate');
    if (!activated.ok) throw new Error(JSON.stringify(activated));
    return { domainSid: Object.values(repository.lab.runtimeState.domains)[0].domainSid };
  }

  it('registers first-DC DNS zones in application NC replicas and serves them via real Host UDP DNS', async () => {
    await activateDirectoryWriter();
    const state = () => repository.lab.runtimeState;
    const dc = Object.values(state().domainControllers)[0];
    const domain = state().domains[dc.domainId];
    const config = Object.values(state().directoryReplicas).find(r => r.objects[dc.ntdsSettingsObjectId])!;
    const dsaGuid = config.objects[dc.ntdsSettingsObjectId].objectGuid;
    const register = (revision = state().directoryRevision, machine = 'server-02') => engine.execute(
      labId, machine, runtimeId, 'dc.dns.register', { domainControllerId: dc.id, expectedRevision: revision }, 'corr-dns-register');
    const before = structuredClone(repository.lab);
    expect(await register()).toMatchObject({ ok: false, error: { code: 'DIRECTORY_DNS_NOT_READY' } });
    expect(repository.lab).toEqual(before);
    const facts = state().machineCapabilities['server-02'];
    facts.installedRoles.push('DNS');
    facts.windowsServices = { NTDS: 'running', DNS: 'running', Netlogon: 'running', Kdc: 'running' };
    const network = new NetworkEngine(repository as unknown as LabRepository, () => now);
    const protocol = new ProtocolServiceEngine(repository as unknown as LabRepository, network, () => now);
    const sync = await protocol.manageDns(labId, 'server-02', 'dns.service.sync', undefined, { installed: true, status: 'running' });
    expect(sync.ok).toBe(true);
    const serviceId = 'dns-server-02';
    const manage = (operation: string, args: unknown) => protocol.manageDns(labId, 'server-02', operation, serviceId, args);
    const collision = await manage('dns.zone.create', { name: domain.dnsName });
    expect(collision.ok).toBe(true);
    if (!collision.ok) throw new Error('Expected file-backed collision fixture.');
    const beforeConflict = structuredClone(repository.lab);
    expect(await register()).toMatchObject({ ok: false, error: { code: 'DIRECTORY_DNS_ZONE_CONFLICT' } });
    expect(repository.lab).toEqual(beforeConflict);
    expect(await manage('dns.zone.delete', { zoneId: (collision.result as { id: string }).id })).toMatchObject({ ok: true });
    const revision = state().directoryRevision;
    expect(await register(revision - 1)).toMatchObject({ ok: false, error: { code: 'DIRECTORY_REVISION_CONFLICT' } });
    const registration = await register();
    expect(registration).toMatchObject({ ok: true, directoryRevision: revision + 1, result: {
      fqdn: 'server02.corp.example.test.', endpoints: [{ interfaceId: 'nic-server-02', address: '192.168.10.11' }]
    } });
    const partitions = Object.values(state().directoryPartitions).filter(p => p.kind === 'application');
    expect(partitions.map(p => p.namingContextDn).sort()).toEqual([
      'DC=DomainDnsZones,DC=corp,DC=example,DC=test',
      'DC=ForestDnsZones,DC=corp,DC=example,DC=test'
    ]);
    const zones = Object.values(state().directoryReplicas).flatMap(r => Object.values(r.dnsZones || {}));
    expect(zones).toHaveLength(2);
    for (const zone of zones) {
      const replica = Object.values(state().directoryReplicas).find(r => r.partitionId === zone.partitionId)!;
      expect(replica.objects[zone.id]).toMatchObject({ objectClasses: ['top', 'dnsZone'], lifecycle: 'live' });
      expect(zone.storage).toBe('directory');
    }
    const dns = state().services[serviceId];
    if (dns.serviceType !== 'dns') throw new Error('Expected DNS service.');
    expect(dns.runtimeData.zones).toEqual({});
    const stable = structuredClone(repository.lab);
    expect(await register()).toMatchObject({ ok: true, directoryRevision: revision + 1 });
    expect(repository.lab).toEqual(stable);
    // A different property/record insertion order is not a DNS data change.
    for (const replica of Object.values(state().directoryReplicas)) {
      for (const zone of Object.values(replica.dnsZones || {})) zone.records.reverse();
    }
    const reordered = structuredClone(repository.lab);
    expect(await register()).toMatchObject({ ok: true, directoryRevision: revision + 1 });
    expect(repository.lab).toEqual(reordered);
    const zoneList = await manage('dns.zone.list', {});
    expect(zoneList).toMatchObject({ ok: true, result: expect.arrayContaining([
      expect.objectContaining({ name: 'corp.example.test.', storage: 'directory', replicationScope: 'domain' }),
      expect.objectContaining({ name: '_msdcs.corp.example.test.', storage: 'directory', replicationScope: 'forest' })
    ]) });
    const forestZone = zones.find(z => z.replicationScope === 'forest')!;
    expect(await manage('dns.zone.delete', { zoneId: forestZone.id })).toMatchObject({ ok: false, error: { code: 'DNS_NOT_SUPPORTED' } });
    expect(await manage('dns.zone.create', { name: domain.dnsName })).toMatchObject({ ok: false, error: { code: 'DNS_ZONE_EXISTS' } });
    expect(await manage('dns.record.list', { zoneId: forestZone.id, ownerName: '_ldap._tcp.dc', type: 'SRV' }))
      .toMatchObject({ ok: true, result: [expect.objectContaining({ type: 'SRV', data: { port: 389, target: 'server02.corp.example.test.', priority: 0, weight: 100 } })] });
    expect(await manage('dns.record.add', { zoneId: forestZone.id, record: { ownerName: 'manual', ttl: 600, type: 'A', data: { address: '192.168.10.20' } } }))
      .toMatchObject({ ok: false, error: { code: 'DNS_NOT_SUPPORTED' } });

    // A second Machine uses the existing NetworkEngine request/response path.
    state().machines['server-01'].powerState = 'running';
    state().machines['server-01'].bootState = 'ready';
    const nic = state().machineNetworks['server-01'].interfaces['nic-server-01'];
    nic.adminState = 'up';
    nic.addresses = [{ address: '192.168.10.10', prefixLength: 24, origin: 'static' }];
    nic.dnsServers = ['192.168.10.11'];
    for (const [name, port] of [
      ['_ldap._tcp.dc._msdcs.corp.example.test', 389],
      ['_kerberos._tcp.corp.example.test', 88],
      ['_ldap._tcp.default-first-site-name._sites.dc._msdcs.corp.example.test', 389],
      ['_ldap._tcp.' + domain.domainGuid + '.domains._msdcs.corp.example.test', 389],
      ['_ldap._tcp.gc._msdcs.corp.example.test', 3268]
    ] as const) {
      expect(await protocol.resolveDns(labId, 'server-01', { name, type: 'SRV' }))
        .toMatchObject({ ok: true, result: { serverMachineId: 'server-02', responseCode: 0, authoritative: true,
          answers: [expect.objectContaining({ type: 'SRV', data: expect.objectContaining({ port, target: 'server02.corp.example.test.' }) })] } });
    }
    expect(await protocol.resolveDns(labId, 'server-01', { name: dsaGuid + '._msdcs.corp.example.test', type: 'A' }))
      .toMatchObject({ ok: true, result: { responseCode: 0, answers: [
        expect.objectContaining({ type: 'CNAME', data: { target: 'server02.corp.example.test.' } }),
        expect.objectContaining({ type: 'A', data: { address: '192.168.10.11' } })
      ] } });
    expect(await protocol.resolveDns(labId, 'server-01', { name: 'unknown._msdcs.corp.example.test', type: 'A' }))
      .toMatchObject({ ok: true, result: { responseCode: 3, answers: [] } });
    const locator = new DcLocatorEngine(protocol);
    const revisionBeforeDiscovery = state().directoryRevision;
    const discover = (args: Record<string, unknown> = {}) => locator.discover(labId, 'server-01', { domainDnsName: domain.dnsName, ...args });
    expect(await discover({ siteName: 'Default-First-Site-Name' })).toMatchObject({ ok: true, result: {
      phase: 'dns-discovery', verified: false, usedSiteName: 'default-first-site-name', usedGlobalFallback: false,
      candidates: [{ dnsHostName: 'server02.corp.example.test', addresses: ['192.168.10.11'], port: 389 }]
    } });
    expect(await discover({ siteName: 'other-site' })).toMatchObject({ ok: true, result: {
      usedGlobalFallback: true, srvQueryName: '_ldap._tcp.dc._msdcs.corp.example.test.'
    } });
    for (const [service, port] of [['pdc', 389], ['kdc', 88], ['gc', 3268]] as const) {
      expect(await discover({ service })).toMatchObject({ ok: true, result: { service, candidates: [
        expect.objectContaining({ port, dnsHostName: 'server02.corp.example.test' })
      ] } });
    }
    const verified = new CldapDcLocator(locator, new CldapEngine(repository as unknown as LabRepository, network));
    const locate = (args: Record<string, unknown> = {}) => verified.locate(labId, 'server-01', { domainDnsName: domain.dnsName, ...args });
    const validated = await locate({ siteName: 'Default-First-Site-Name', expectedDomainGuid: domain.domainGuid });
    expect(validated).toMatchObject({ ok: true, result: { phase: 'ldap-ping', verified: true, authenticated: false,
      trustEstablished: false, selected: { domainGuid: domain.domainGuid, dnsHostName: 'server02.corp.example.test',
        address: '192.168.10.11', port: 389, dcSiteName: 'Default-First-Site-Name', clientSiteName: 'Default-First-Site-Name' } } });
    if (!validated.ok) throw new Error(JSON.stringify(validated));
    expect(validated.result.selected.flags & (DC_FLAGS.DS | DC_FLAGS.LDAP | DC_FLAGS.PDC | DC_FLAGS.GC | DC_FLAGS.KDC | DC_FLAGS.WRITABLE | DC_FLAGS.CLOSEST))
      .toBe(DC_FLAGS.DS | DC_FLAGS.LDAP | DC_FLAGS.PDC | DC_FLAGS.GC | DC_FLAGS.KDC | DC_FLAGS.WRITABLE | DC_FLAGS.CLOSEST);
    expect(await locate({ expectedDomainGuid: '00112233-4455-6677-8899-aabbccddeeff' })).toMatchObject({
      ok: false, error: { code: 'DC_LOCATOR_NO_VERIFIED_CANDIDATE', details: { rejected: [
        expect.objectContaining({ error: expect.objectContaining({ code: 'DC_LOCATOR_IDENTITY_MISMATCH' }) })
      ] } }
    });
    state().machineCapabilities['server-02'].windowsServices.Netlogon = 'stopped';
    expect(await discover()).toMatchObject({ ok: true });
    expect(await locate()).toMatchObject({ ok: false, error: { code: 'DC_LOCATOR_NO_VERIFIED_CANDIDATE', details: {
      rejected: [expect.objectContaining({ error: expect.objectContaining({ code: 'CLDAP_SERVICE_UNAVAILABLE' }) })]
    } } });
    state().machineCapabilities['server-02'].windowsServices.Netlogon = 'running';
    state().machineCapabilities['server-02'].windowsServices.Kdc = 'stopped';
    expect(await locate({ service: 'kdc' })).toMatchObject({ ok: false, error: { code: 'DC_LOCATOR_NO_VERIFIED_CANDIDATE', details: {
      rejected: [expect.objectContaining({ error: expect.objectContaining({ code: 'DC_LOCATOR_CAPABILITY_MISMATCH' }) })]
    } } });
    state().machineCapabilities['server-02'].windowsServices.Kdc = 'running';
    expect(state().directoryRevision).toBe(revisionBeforeDiscovery);
    const directoryBeforeStop = structuredClone(state().directoryReplicas);
    expect(await protocol.manageDns(labId, 'server-02', 'dns.service.sync', undefined, { installed: true, status: 'stopped' })).toMatchObject({ ok: true });
    expect(await protocol.resolveDns(labId, 'server-01', { name: 'corp.example.test', type: 'A' }))
      .toMatchObject({ ok: false, error: { code: 'DNS_SERVICE_STOPPED' } });
    expect(await discover()).toMatchObject({ ok: false, error: { code: 'DC_LOCATOR_DNS_FAILURE', details: { causeCode: 'DNS_SERVICE_STOPPED' } } });
    expect(await protocol.manageDns(labId, 'server-02', 'dns.service.sync', undefined, { installed: false, status: 'stopped' })).toMatchObject({ ok: true });
    expect(state().directoryReplicas).toEqual(directoryBeforeStop);
    expect(LabRecordSchema.safeParse(repository.lab).success).toBe(true);
    expect(await protocol.manageDns(labId, 'server-02', 'dns.service.sync', undefined, { installed: true, status: 'running' })).toMatchObject({ ok: true });
    expect(await protocol.resolveDns(labId, 'server-01', { name: 'server02.corp.example.test', type: 'A' }))
      .toMatchObject({ ok: true, result: { answers: [expect.objectContaining({ data: { address: '192.168.10.11' } })] } });
  });

  it('prepares a disabled member account with authorized credentials and atomic persistent association', async () => {
    await activateDirectoryWriter();
    const state = () => repository.lab.runtimeState;
    const dc = Object.values(state().domainControllers)[0];
    const domain = state().domains[dc.domainId];
    state().machineCapabilities['server-02'].installedRoles.push('DNS');
    state().machineCapabilities['server-02'].windowsServices = { NTDS: 'running', DNS: 'running', Netlogon: 'running', Kdc: 'running' };
    const network = new NetworkEngine(repository as unknown as LabRepository, () => now);
    const protocol = new ProtocolServiceEngine(repository as unknown as LabRepository, network, () => now);
    expect(await protocol.manageDns(labId, 'server-02', 'dns.service.sync', undefined, { installed: true, status: 'running' })).toMatchObject({ ok: true });
    expect(await engine.execute(labId, 'server-02', runtimeId, 'dc.dns.register',
      { domainControllerId: dc.id, expectedRevision: state().directoryRevision })).toMatchObject({ ok: true });
    state().machines['server-01'].powerState = 'running';
    state().machines['server-01'].bootState = 'ready';
    const nic = state().machineNetworks['server-01'].interfaces['nic-server-01'];
    nic.adminState = 'up';
    nic.addresses = [{ address: '192.168.10.10', prefixLength: 24, origin: 'static' }];
    nic.dnsServers = ['192.168.10.11'];
    const clientRuntimeId = 'runtime-server-01';
    state().machineCapabilities['server-01'] = { machineId: 'server-01', runtimeId: clientRuntimeId, providerId: 'winlab',
      revision: 1, capturedAt: now, installedRoles: [], windowsServices: {} };
    const auth = new DirectoryAuthenticationEngine(repository as unknown as LabRepository, secretVault, () => now);
    const adminPassword = 'Domain-Join-Test!2026';
    expect(await auth.setPassword(labId, 'server-02', runtimeId, undefined, adminPassword, state().directoryRevision)).toMatchObject({ ok: true });
    const join = new DomainJoinEngine(repository as unknown as LabRepository,
      new CldapDcLocator(new DcLocatorEngine(protocol), new CldapEngine(repository as unknown as LabRepository, network)),
      auth, secretVault, () => now);
    const preflight = () => join.preflight(labId, 'server-01', clientRuntimeId, { domainDnsName: domain.dnsName });
    const status = () => join.status(labId, 'server-01', clientRuntimeId, {});
    expect(await status()).toMatchObject({ ok: true, result: { kind: 'workgroup', joined: false } });
    expect(await preflight()).toMatchObject({ ok: true, result: { readyForPreparation: true, readyForJoin: false, domainGuid: domain.domainGuid } });
    const revision = state().directoryRevision;
    const args = { domainDnsName: domain.dnsName, expectedDomainGuid: domain.domainGuid, expectedRevision: revision,
      username: 'CORP\\Administrator', password: adminPassword };
    const prepare = (changes: Record<string, unknown> = {}) => join.prepare(labId, 'server-01', clientRuntimeId, { ...args, ...changes });
    const baseline = secretStorage.records.size;
    expect(await prepare({ password: 'Wrong-Password!2026' })).toMatchObject({ ok: false, error: { code: 'INVALID_CREDENTIALS' } });
    expect(await prepare({ expectedRevision: revision - 1 })).toMatchObject({ ok: false, error: { code: 'DIRECTORY_REVISION_CONFLICT' } });
    expect(await prepare({ expectedDomainGuid: '00112233-4455-6677-8899-aabbccddeeff' })).toMatchObject({ ok: false });
    expect(state().directoryRevision).toBe(revision);
    expect(secretStorage.records.size).toBe(baseline);
    expect(await status()).toMatchObject({ ok: true, result: { kind: 'workgroup' } });
    const result = await prepare();
    expect(result).toMatchObject({ ok: true, result: { kind: 'account-provisioned', joined: false, trustEstablished: false,
      secureChannel: 'not-implemented', domainId: domain.id, directoryRevision: revision + 1 } });
    expect(await status()).toMatchObject({ ok: true, result: { kind: 'account-provisioned', joined: false, trustEstablished: false } });
    const pending = state().machines['server-01'].domainMembership!;
    const replica = Object.values(state().directoryReplicas).find(r => r.partitionId === domain.namingContextPartitionId)!;
    const account = replica.objects[pending.computerObjectId];
    expect(account).toMatchObject({ lifecycle: 'live', attributes: {
      sAMAccountName: [{ type: 'string', value: 'SERVER01
    objectClass: 'user' | 'group' | 'computer',
    name: string,
    attributes: Record<string, any> = {}
  ): Promise<DirectoryObjectRecord> {
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const users = Object.values(replica.objects).find(object =>
      object.rdnValue === 'Users' && object.objectClasses.includes('container')
    )!;
    const result = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass,
      rdnValue: name,
      attributes: { sAMAccountName: [{ type: 'string', value: name }], ...attributes },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-test-create-' + name);
    if (!result.ok) throw new Error(JSON.stringify(result));
    return result.result as DirectoryObjectRecord;
  }

  it('creates a persisted single-domain Forest, three Naming Context replicas and default AD objects', async () => {
    const result = await bootstrap();
    expect(result.ok).toBe(true);
    if (!result.ok) return;

    expect(result.result).toMatchObject({
      forest: { functionalLevel: 'WindowsServer2025' },
      domain: { functionalLevel: 'WindowsServer2025', ridAllocation: { nextRid: 1001 } },
      domainController: {
        machineId: 'server-02',
        promotionState: 'provisioning',
        ntdsServiceState: 'stopped',
        isGlobalCatalog: true,
        dsrmSecretRef: { purpose: 'dsrm-password', format: 'pbkdf2-sha256' }
      }
    });

    expect(Object.keys(repository.lab.runtimeState.forests)).toHaveLength(1);
    expect(Object.keys(repository.lab.runtimeState.domains)).toHaveLength(1);
    expect(Object.values(repository.lab.runtimeState.directoryPartitions).map(partition => partition.kind).sort())
      .toEqual(['configuration', 'domain', 'schema']);
    expect(Object.values(repository.lab.runtimeState.directoryReplicas)).toHaveLength(3);
    const replicas = Object.values(repository.lab.runtimeState.directoryReplicas);
    const committedUsns = replicas.flatMap(replica => [
      ...Object.values(replica.objects).map(object => object.usnCreated),
      ...Object.values(replica.linkedValues).map(link => link.originatingUsn)
    ]);
    expect(new Set(committedUsns).size).toBe(committedUsns.length);
    expect(new Set(replicas.map(replica => replica.highestCommittedUsn)).size).toBe(1);
    expect(Object.keys(repository.lab.runtimeState.sysvolReplicas)).toEqual(['dc-server-02']);
    expect(repository.lab.runtimeState.directoryEvents.map(event => event.type)).toEqual([
      'directory.forest.created',
      'directory.domain.created',
      'directory.dc.provisioning'
    ]);

    const domainReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(replica => repository.lab.runtimeState.directoryPartitions[replica.partitionId].kind === 'domain')!;
    const names = Object.values(domainReplica.objects).map(object => object.distinguishedName);
    expect(names).toContain('CN=Administrator,CN=Users,DC=corp,DC=example,DC=test');
    expect(names).toContain('OU=Domain Controllers,DC=corp,DC=example,DC=test');
    expect(Object.values(domainReplica.linkedValues).filter(link => link.kind === 'member').length).toBeGreaterThan(0);
    expect(Object.values(domainReplica.linkedValues).filter(link => link.kind === 'gpo-link')).toHaveLength(2);

    const dc = Object.values(repository.lab.runtimeState.domainControllers)[0];
    expect(await secretVault.verify(labId, dc.dsrmSecretRef, 'DSRM-Lab-Pass!2026', 'server-02')).toBe(true);
    expect(await secretVault.verify(labId, dc.dsrmSecretRef, 'wrong-password', 'server-02')).toBe(false);
    expect(JSON.stringify(repository.lab)).not.toContain('DSRM-Lab-Pass!2026');
  });

  it('requires fresh Host-bound AD DS capability facts from the calling Runtime', async () => {
    repository.lab.runtimeState.machineCapabilities['server-02'].runtimeId = 'another-runtime';
    const result = await bootstrap();
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('DIRECTORY_RUNTIME_MISMATCH');
    expect(Object.keys(repository.lab.runtimeState.forests)).toHaveLength(0);
    expect(secretStorage.records.size).toBe(0);
  });

  it('refuses promotion when AD DS is not installed', async () => {
    repository.lab.runtimeState.machineCapabilities['server-02'].installedRoles = [];
    const result = await bootstrap();
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('DIRECTORY_ADDS_ROLE_NOT_INSTALLED');
    expect(secretStorage.records.size).toBe(0);
  });

  it('refuses a second Forest and removes the unused DSRM verifier', async () => {
    expect((await bootstrap()).ok).toBe(true);
    const result = await bootstrap();
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('DIRECTORY_FOREST_EXISTS');
    expect(secretStorage.records.size).toBe(1);
  });

  it('activates a provisioning DC only after the Runtime reports NTDS running', async () => {
    const created = await bootstrap();
    expect(created.ok).toBe(true);
    if (!created.ok) return;
    const dc = Object.values(repository.lab.runtimeState.domainControllers)[0];

    const premature = await engine.execute(labId, 'server-02', runtimeId, 'dc.activate', {
      domainControllerId: dc.id
    }, 'corr-directory-activate-premature');
    expect(premature.ok).toBe(false);
    if (!premature.ok) expect(premature.error.code).toBe('DIRECTORY_NTDS_NOT_RUNNING');

    const facts = repository.lab.runtimeState.machineCapabilities['server-02'];
    facts.revision += 1;
    facts.capturedAt = now;
    facts.windowsServices.NTDS = 'running';

    const activated = await engine.execute(labId, 'server-02', runtimeId, 'dc.activate', {
      domainControllerId: dc.id
    }, 'corr-directory-activate');
    expect(activated.ok).toBe(true);
    expect(repository.lab.runtimeState.domainControllers[dc.id]).toMatchObject({
      promotionState: 'active',
      ntdsServiceState: 'running'
    });
    expect(repository.lab.runtimeState.directoryEvents.map(event => event.type)).toContain('directory.dc.activated');
  });

  it('lists Forest, Domain, Partitions, DCs and replica summaries through read operations', async () => {
    const created = await bootstrap();
    expect(created.ok).toBe(true);
    if (!created.ok) return;
    const forest = await engine.execute(labId, 'server-02', runtimeId, 'forest.get', {}, 'corr-directory-forest-get');
    const domain = await engine.execute(labId, 'server-02', runtimeId, 'domain.get', {}, 'corr-directory-domain-get');
    const partitions = await engine.execute(labId, 'server-02', runtimeId, 'partition.list', {}, 'corr-directory-partitions');
    const dcs = await engine.execute(labId, 'server-02', runtimeId, 'dc.list', {}, 'corr-directory-dcs');
    const replicas = await engine.execute(labId, 'server-02', runtimeId, 'replica.list', {}, 'corr-directory-replicas');

    expect(forest.ok).toBe(true);
    expect(domain.ok).toBe(true);
    expect(partitions.ok && partitions.result).toHaveLength(3);
    expect(dcs.ok && dcs.result).toHaveLength(1);
    expect(replicas.ok && replicas.result).toHaveLength(3);
  });

  it('resolves Directory Objects by stable ID, GUID, SID and DN', async () => {
    const created = await bootstrap();
    expect(created.ok).toBe(true);
    if (!created.ok) return;
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const administrator = Object.values(replica.objects)
      .find(object => object.attributes.sAMAccountName?.some(value => value.type === 'string' && value.value === 'Administrator'))!;
    for (const argumentsValue of [
      { objectId: administrator.id },
      { objectGuid: administrator.objectGuid },
      { objectSid: administrator.objectSid },
      { distinguishedName: administrator.distinguishedName }
    ]) {
      const result = await engine.execute(labId, 'server-02', runtimeId, 'object.get', argumentsValue);
      expect(result.ok, JSON.stringify({ argumentsValue, result })).toBe(true);
      if (result.ok) expect(result.result).toMatchObject({ id: administrator.id, objectGuid: administrator.objectGuid });
    }
  });

  it('searches a Naming Context with bounded typed filters and paging', async () => {
    const created = await bootstrap();
    expect(created.ok).toBe(true);
    if (!created.ok) return;
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const first = await engine.execute(labId, 'server-02', runtimeId, 'object.search', {
      partitionId: domain.namingContextPartitionId,
      baseDn: 'DC=corp,DC=example,DC=test',
      scope: 'subtree',
      filter: {
        op: 'and',
        filters: [
          { op: 'eq', attribute: 'sAMAccountName', value: { type: 'string', value: 'Administrator' } },
          { op: 'present', attribute: 'objectSid' }
        ]
      },
      pageSize: 1,
      offset: 0
    });
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    const page = first.result as {
      objects: Array<{ rdnValue: string }>;
      total: number;
      offset: number;
      pageSize: number;
      nextOffset: number | null;
    };
    expect(page).toMatchObject({ total: 1, offset: 0, pageSize: 1, nextOffset: null });
    expect(page.objects[0]).toMatchObject({ rdnValue: 'Administrator' });

    const invalid = await engine.execute(labId, 'server-02', runtimeId, 'object.search', {
      filter: { op: 'present', attribute: 'notARealAttribute' }
    });
    expect(invalid.ok).toBe(false);
    if (!invalid.ok) expect(invalid.error.code).toBe('DIRECTORY_INVALID_REQUEST');
  });


  it('creates and updates typed Directory Objects only through the active DC replica', async () => {
    const created = await bootstrap();
    expect(created.ok).toBe(true);
    if (!created.ok) return;
    const dc = Object.values(repository.lab.runtimeState.domainControllers)[0];
    const facts = repository.lab.runtimeState.machineCapabilities['server-02'];
    facts.windowsServices.NTDS = 'running';
    const activated = await engine.execute(labId, 'server-02', runtimeId, 'dc.activate', {
      domainControllerId: dc.id
    }, 'corr-directory-create-activate');
    expect(activated.ok).toBe(true);

    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const users = Object.values(replica.objects).find(object => object.rdnValue === 'Users')!;
    const createdUser = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'user',
      rdnValue: 'alice',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'alice' }],
        userPrincipalName: [{ type: 'string', value: 'alice@corp.example.test' }],
        description: [{ type: 'string', value: 'Lab user' }]
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-create-alice');
    expect(createdUser.ok, JSON.stringify(createdUser)).toBe(true);
    if (!createdUser.ok) return;
    const createdObject = createdUser.result as DirectoryObjectRecord;
    expect(createdObject).toMatchObject({
      rdnAttribute: 'CN',
      rdnValue: 'alice',
      objectSid: domain.domainSid + '-1001',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'alice' }],
        userAccountControl: [{ type: 'integer', value: 512 }],
        primaryGroupID: [{ type: 'integer', value: 513 }]
      }
    });
    expect(repository.lab.runtimeState.domains[domain.id].ridAllocation.nextRid).toBe(1002);

    const updatedUser = await engine.execute(labId, 'server-02', runtimeId, 'object.update', {
      objectId: createdObject.id,
      attributes: { displayName: [{ type: 'string', value: 'Alice Example' }] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-update-alice');
    expect(updatedUser.ok).toBe(true);
    if (updatedUser.ok) expect(updatedUser.result).toMatchObject({
      attributes: { displayName: [{ type: 'string', value: 'Alice Example' }] }
    });

    const duplicate = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'user',
      rdnValue: 'alice2',
      attributes: { sAMAccountName: [{ type: 'string', value: 'ALICE' }] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-create-duplicate');
    expect(duplicate.ok).toBe(false);
    if (!duplicate.ok) expect(duplicate.error.code, JSON.stringify(duplicate)).toBe('DIRECTORY_SAM_EXISTS');

    const staffOu = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: domain.rootObjectId,
      objectClass: 'organizationalUnit',
      rdnValue: 'Staff',
      attributes: {},
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-create-staff');
    expect(staffOu.ok).toBe(true);
    if (!staffOu.ok) return;
    const staff = staffOu.result as DirectoryObjectRecord;
    const engineeringOu = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: staff.id,
      objectClass: 'organizationalUnit',
      rdnValue: 'Engineering',
      attributes: {},
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-create-engineering');
    expect(engineeringOu.ok).toBe(true);
    if (!engineeringOu.ok) return;
    const engineering = engineeringOu.result as DirectoryObjectRecord;

    const renamed = await engine.execute(labId, 'server-02', runtimeId, 'object.rename', {
      objectId: createdObject.id,
      rdnValue: 'alice-renamed',
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-rename-alice');
    expect(renamed.ok).toBe(true);
    if (renamed.ok) expect(renamed.result).toMatchObject({ rdnValue: 'alice-renamed' });

    const moved = await engine.execute(labId, 'server-02', runtimeId, 'object.move', {
      objectId: createdObject.id,
      newParentId: staff.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-move-alice');
    expect(moved.ok).toBe(true);
    if (moved.ok) expect(moved.result).toMatchObject({
      parentId: staff.id,
      distinguishedName: 'CN=alice-renamed,OU=Staff,DC=corp,DC=example,DC=test'
    });

    const protectedDelete = await engine.execute(labId, 'server-02', runtimeId, 'object.delete', {
      objectId: staff.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-delete-nonempty-ou');
    expect(protectedDelete.ok).toBe(false);
    if (!protectedDelete.ok) expect(protectedDelete.error.code).toBe('DIRECTORY_OBJECT_PROTECTED');

    const renamedOu = await engine.execute(labId, 'server-02', runtimeId, 'object.rename', {
      objectId: staff.id,
      rdnValue: 'People',
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-rename-ou');
    expect(renamedOu.ok).toBe(true);
    expect(repository.lab.runtimeState.directoryReplicas[replica.id].objects[createdObject.id].distinguishedName)
      .toBe('CN=alice-renamed,OU=People,DC=corp,DC=example,DC=test');
    expect(repository.lab.runtimeState.directoryReplicas[replica.id].objects[engineering.id].distinguishedName)
      .toBe('OU=Engineering,OU=People,DC=corp,DC=example,DC=test');

    const deleted = await engine.execute(labId, 'server-02', runtimeId, 'object.delete', {
      objectId: createdObject.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-delete-alice');
    expect(deleted.ok).toBe(true);
    expect(repository.lab.runtimeState.directoryReplicas[replica.id].objects[createdObject.id].lifecycle).toBe('deleted');

    const restored = await engine.execute(labId, 'server-02', runtimeId, 'object.restore', {
      objectId: createdObject.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-restore-alice');
    expect(restored.ok).toBe(true);
    expect(repository.lab.runtimeState.directoryReplicas[replica.id].objects[createdObject.id].lifecycle).toBe('live');

    const stale = await engine.execute(labId, 'server-02', runtimeId, 'object.update', {
      objectId: createdObject.id,
      attributes: { description: [{ type: 'string', value: 'stale update' }] },
      expectedRevision: 0
    }, 'corr-directory-stale-update');
    expect(stale.ok).toBe(false);
    if (!stale.ok) expect(stale.error.code).toBe('DIRECTORY_REVISION_CONFLICT');
  });

  it('enforces Group Scope, maintains linked membership, projects memberOf and rejects nesting cycles', async () => {
    const { domainSid } = await activateDirectoryWriter();
    const alice = await createDirectoryObject('user', 'alice-membership');
    const globalA = await createDirectoryObject('group', 'Global-A');
    const universalB = await createDirectoryObject('group', 'Universal-B', {
      groupType: [{ type: 'integer', value: -2147483640 }]
    });
    const domainLocalC = await createDirectoryObject('group', 'DomainLocal-C', {
      groupType: [{ type: 'integer', value: -2147483644 }]
    });
    const add = async (groupId: string, memberId: string) => engine.execute(
      labId, 'server-02', runtimeId, 'group.member.add',
      { groupId, memberId, expectedRevision: repository.lab.runtimeState.directoryRevision }
    );
    expect((await add(globalA.id, alice.id)).ok).toBe(true);
    expect((await add(universalB.id, globalA.id)).ok).toBe(true);
    expect((await add(domainLocalC.id, universalB.id)).ok).toBe(true);

    const direct = await engine.execute(labId, 'server-02', runtimeId, 'group.members.list', { groupId: domainLocalC.id });
    expect(direct.ok).toBe(true);
    if (direct.ok) {
      const value = direct.result as { members: Array<{ object: DirectoryObjectRecord }> };
      expect(value.members.map(item => item.object.id)).toEqual([universalB.id]);
    }
    const recursive = await engine.execute(labId, 'server-02', runtimeId, 'group.members.list', {
      groupId: domainLocalC.id, recursive: true
    });
    expect(recursive.ok).toBe(true);
    if (recursive.ok) {
      const value = recursive.result as { members: Array<{ object: DirectoryObjectRecord; membershipTypes: string[] }> };
      expect(value.members.map(item => item.object.id)).toEqual(expect.arrayContaining([universalB.id, globalA.id, alice.id]));
      expect(value.members.find(item => item.object.id === alice.id)?.membershipTypes).toContain('linked');
    }

    const memberOf = await engine.execute(labId, 'server-02', runtimeId, 'object.memberOf.list', {
      objectId: alice.id, recursive: true
    });
    expect(memberOf.ok).toBe(true);
    if (memberOf.ok) {
      const value = memberOf.result as { groups: Array<{ group: DirectoryObjectRecord; membershipTypes: string[] }> };
      expect(value.groups.map(item => item.group.id)).toEqual(expect.arrayContaining([globalA.id, universalB.id, domainLocalC.id]));
      expect(value.groups.find(item => item.group.id === globalA.id)?.membershipTypes).toContain('linked');
      expect(value.groups.find(item => item.group.rdnValue === 'Domain Users')?.membershipTypes).toContain('primary-group');
    }

    const duplicate = await add(globalA.id, alice.id);
    expect(duplicate.ok).toBe(false);
    if (!duplicate.ok) expect(duplicate.error.code).toBe('DIRECTORY_OBJECT_EXISTS');

    const globalRejectsUniversal = await add(globalA.id, universalB.id);
    expect(globalRejectsUniversal.ok).toBe(false);
    if (!globalRejectsUniversal.ok) expect(globalRejectsUniversal.error.code).toBe('DIRECTORY_SCHEMA_VIOLATION');

    const universalRejectsDomainLocal = await add(universalB.id, domainLocalC.id);
    expect(universalRejectsDomainLocal.ok).toBe(false);
    if (!universalRejectsDomainLocal.ok) expect(universalRejectsDomainLocal.error.code).toBe('DIRECTORY_SCHEMA_VIOLATION');

    const cycleA = await createDirectoryObject('group', 'Cycle-A');
    const cycleB = await createDirectoryObject('group', 'Cycle-B');
    const cycleC = await createDirectoryObject('group', 'Cycle-C');
    expect((await add(cycleA.id, cycleB.id)).ok).toBe(true);
    expect((await add(cycleB.id, cycleC.id)).ok).toBe(true);
    const cycle = await add(cycleC.id, cycleA.id);
    expect(cycle.ok).toBe(false);
    if (!cycle.ok) expect(cycle.error.code).toBe('DIRECTORY_SCHEMA_VIOLATION');

    const removed = await engine.execute(labId, 'server-02', runtimeId, 'group.member.remove', {
      groupId: globalA.id, memberId: alice.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(removed.ok).toBe(true);
    const afterRemove = await engine.execute(labId, 'server-02', runtimeId, 'group.members.list', { groupId: globalA.id });
    expect(afterRemove.ok).toBe(true);
    if (afterRemove.ok) {
      const value = afterRemove.result as { members: Array<{ object: DirectoryObjectRecord }> };
      expect(value.members.some(item => item.object.id === alice.id)).toBe(false);
    }
    const currentDomain = Object.values(repository.lab.runtimeState.domains)[0];
    const currentReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === currentDomain.namingContextPartitionId)!;
    expect(Object.values(currentReplica.linkedValues).filter(link =>
      link.kind === 'member' && link.sourceObjectId === globalA.id && link.targetObjectId === alice.id
    )).toHaveLength(0);
    expect(domainSid).toBe(currentDomain.domainSid);
  });

  it('manages explicit DACL/SACL ACEs and calculates inherited ACL projections', async () => {
    await activateDirectoryWriter();
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const rootReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const createOu = async (name: string, parentObjectId: string) => {
      const result = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
        partitionId: domain.namingContextPartitionId,
        parentObjectId,
        objectClass: 'organizationalUnit',
        rdnValue: name,
        attributes: {},
        expectedRevision: repository.lab.runtimeState.directoryRevision
      });
      if (!result.ok) throw new Error(JSON.stringify(result));
      return result.result as DirectoryObjectRecord;
    };
    const parent = await createOu('ACL-Parent', domain.rootObjectId);
    const child = await createOu('ACL-Child', parent.id);
    const customAce = {
      aceType: 'allow' as const,
      trusteeSid: 'S-1-5-11',
      accessMask: 0x20,
      inheritanceFlags: ['container-inherit' as const, 'object-inherit' as const],
      propagationFlags: [] as Array<'no-propagate' | 'inherit-only'>,
      inherited: false as const
    };

    const added = await engine.execute(labId, 'server-02', runtimeId, 'security-descriptor.ace.add', {
      objectId: parent.id,
      section: 'dacl',
      ace: customAce,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(added.ok).toBe(true);

    const effectiveBefore = await engine.execute(labId, 'server-02', runtimeId, 'security-descriptor.effective.get', {
      objectId: child.id
    });
    expect(effectiveBefore.ok).toBe(true);
    if (effectiveBefore.ok) {
      const value = effectiveBefore.result as {
        inherited: { dacl: Array<AccessControlEntry & { inheritedFromObjectId: string }> };
        effective: SecurityDescriptor;
      };
      expect(value.inherited.dacl.some(ace =>
        ace.inheritedFromObjectId === parent.id && ace.accessMask === 0x20 && ace.inherited
      )).toBe(true);
      expect(value.effective.dacl.slice(0, 3).every(ace => !ace.inherited)).toBe(true);
    }

    const parentDescriptorResult = await engine.execute(labId, 'server-02', runtimeId, 'security-descriptor.get', {
      objectId: parent.id
    });
    expect(parentDescriptorResult.ok).toBe(true);
    if (!parentDescriptorResult.ok) return;
    const parentDescriptor = parentDescriptorResult.result as SecurityDescriptor;
    const customAceIndex = parentDescriptor.dacl.findIndex(ace => ace.accessMask === 0x20 && ace.trusteeSid === 'S-1-5-11');

    const protectedFlags = await engine.execute(labId, 'server-02', runtimeId, 'security-descriptor.control-flags.set', {
      objectId: parent.id,
      controlFlags: ['DACL_PRESENT', 'SACL_PRESENT', 'DACL_PROTECTED'],
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(protectedFlags.ok).toBe(true);

    const effectiveProtected = await engine.execute(labId, 'server-02', runtimeId, 'security-descriptor.effective.get', {
      objectId: child.id
    });
    expect(effectiveProtected.ok).toBe(true);
    if (effectiveProtected.ok) {
      const value = effectiveProtected.result as {
        inherited: { dacl: Array<AccessControlEntry & { inheritedFromObjectId: string }> };
      };
      expect(value.inherited.dacl.length).toBeGreaterThan(0);
      expect(value.inherited.dacl.every(ace => ace.inheritedFromObjectId === parent.id)).toBe(true);
    }

    const removed = await engine.execute(labId, 'server-02', runtimeId, 'security-descriptor.ace.remove', {
      objectId: parent.id,
      section: 'dacl',
      index: customAceIndex,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(removed.ok).toBe(true);

    const auditAce = {
      aceType: 'audit' as const,
      trusteeSid: 'S-1-5-11',
      accessMask: 0x1,
      inheritanceFlags: ['object-inherit' as const],
      propagationFlags: [] as Array<'no-propagate' | 'inherit-only'>,
      inherited: false as const
    };
    const auditAdded = await engine.execute(labId, 'server-02', runtimeId, 'security-descriptor.ace.add', {
      objectId: parent.id,
      section: 'sacl',
      ace: auditAce,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(auditAdded.ok).toBe(true);

    const effectiveAudit = await engine.execute(labId, 'server-02', runtimeId, 'security-descriptor.effective.get', {
      objectId: child.id
    });
    expect(effectiveAudit.ok).toBe(true);
    if (effectiveAudit.ok) {
      const value = effectiveAudit.result as {
        inherited: { sacl: Array<AccessControlEntry & { inheritedFromObjectId: string }> };
      };
      const inheritedAudit = value.inherited.sacl.find(ace => ace.accessMask === 0x1 && ace.inheritedFromObjectId === parent.id);
      expect(inheritedAudit).toBeDefined();
      expect(inheritedAudit?.propagationFlags).toContain('inherit-only');
    }

    const invalidDaclAudit = await engine.execute(labId, 'server-02', runtimeId, 'security-descriptor.ace.add', {
      objectId: parent.id,
      section: 'dacl',
      ace: auditAce,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(invalidDaclAudit.ok).toBe(false);
    if (!invalidDaclAudit.ok) expect(invalidDaclAudit.error.code).toBe('DIRECTORY_SCHEMA_VIOLATION');
    expect(rootReplica.securityDescriptors).toBeDefined();
  });

  it('exposes a read-only Schema Catalog and enforces class attributes and superior constraints', async () => {
    const classes = await engine.execute(labId, 'server-02', runtimeId, 'schema.class.list', {});
    expect(classes.ok).toBe(true);
    if (classes.ok) {
      const value = classes.result as Array<{ ldapDisplayName: string }>;
      expect(value.map(item => item.ldapDisplayName)).toEqual(expect.arrayContaining([
        'user', 'group', 'computer', 'organizationalUnit', 'container'
      ]));
    }

    const userClass = await engine.execute(labId, 'server-02', runtimeId, 'schema.class.get', { objectClass: 'user' });
    expect(userClass.ok).toBe(true);
    if (userClass.ok) {
      const value = userClass.result as { mustContain: string[]; mayContain: string[]; rdnAttribute: string };
      expect(value.mustContain).toContain('sAMAccountName');
      expect(value.mayContain).toContain('userPrincipalName');
      expect(value.rdnAttribute).toBe('CN');
    }

    const primaryGroupAttribute = await engine.execute(labId, 'server-02', runtimeId, 'schema.attribute.get', { attribute: 'primaryGroupID' });
    expect(primaryGroupAttribute.ok).toBe(true);
    if (primaryGroupAttribute.ok) {
      expect(primaryGroupAttribute.result).toMatchObject({
        ldapDisplayName: 'primaryGroupID',
        attributeSyntax: 'integer',
        singleValued: true,
        writePolicy: 'dedicated-operation',
        adSchema: { attributeId: '1.2.840.113556.1.4.98', attributeSyntaxOid: '2.5.5.9', omSyntax: 2, isSingleValued: true }
      });
    }

    const { domainSid } = await activateDirectoryWriter();
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const usersContainer = Object.values(replica.objects).find(object =>
      object.rdnValue === 'Users' && object.objectClasses.includes('container')
    )!;
    const invalidUserAttribute = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: usersContainer.id,
      objectClass: 'user',
      rdnValue: 'bad-user',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'bad-user' }],
        groupType: [{ type: 'integer', value: -2147483646 }]
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(invalidUserAttribute.ok).toBe(false);
    if (!invalidUserAttribute.ok) expect(invalidUserAttribute.error.code).toBe('DIRECTORY_SCHEMA_VIOLATION');

    const invalidOuSuperior = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: usersContainer.id,
      objectClass: 'organizationalUnit',
      rdnValue: 'Invalid-OU',
      attributes: {},
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(invalidOuSuperior.ok).toBe(false);
    if (!invalidOuSuperior.ok) expect(invalidOuSuperior.error.code).toBe('DIRECTORY_SCHEMA_VIOLATION');

    const validUser = await createDirectoryObject('user', 'schema-valid-user');
    const deleteRequiredSam = await engine.execute(labId, 'server-02', runtimeId, 'object.update', {
      objectId: validUser.id,
      attributes: { sAMAccountName: [] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(deleteRequiredSam.ok).toBe(false);
    if (!deleteRequiredSam.ok) expect(deleteRequiredSam.error.code).toBe('DIRECTORY_SCHEMA_VIOLATION');

    const validOu = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: domain.rootObjectId,
      objectClass: 'organizationalUnit',
      rdnValue: 'Schema-OU',
      attributes: {},
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(validOu.ok).toBe(true);
    if (!validOu.ok) return;
    const movedToInvalidSuperior = await engine.execute(labId, 'server-02', runtimeId, 'object.move', {
      objectId: (validOu.result as DirectoryObjectRecord).id,
      newParentId: usersContainer.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(movedToInvalidSuperior.ok).toBe(false);
    if (!movedToInvalidSuperior.ok) expect(movedToInvalidSuperior.error.code).toBe('DIRECTORY_SCHEMA_VIOLATION');
    expect(domainSid).toBe(Object.values(repository.lab.runtimeState.domains)[0].domainSid);
  });

  it('models primaryGroupID as a separate membership source and validates changes', async () => {
    const { domainSid } = await activateDirectoryWriter();
    const alice = await createDirectoryObject('user', 'alice-primary-group');
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const currentReplica = () => Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const domainUsers = Object.values(currentReplica().objects).find(object => object.objectSid === domainSid + '-513')!;
    const engineering = await createDirectoryObject('group', 'Engineering-Primary');

    const defaultMembers = await engine.execute(labId, 'server-02', runtimeId, 'group.members.list', { groupId: domainUsers.id });
    expect(defaultMembers.ok).toBe(true);
    if (defaultMembers.ok) {
      const value = defaultMembers.result as { members: Array<{ object: DirectoryObjectRecord; membershipTypes: string[] }> };
      expect(value.members.find(item => item.object.id === alice.id)?.membershipTypes).toEqual(['primary-group']);
    }

    const changed = await engine.execute(labId, 'server-02', runtimeId, 'object.primary-group.set', {
      objectId: alice.id, groupId: engineering.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(changed.ok).toBe(true);
    const currentAlice = currentReplica().objects[alice.id];
    expect(currentAlice.attributes.primaryGroupID).toEqual([
      { type: 'integer', value: Number(engineering.objectSid?.slice((domainSid + '-').length)) }
    ]);
    expect(Object.values(currentReplica().linkedValues).some(link =>
      link.kind === 'member' && link.sourceObjectId === engineering.id && link.targetObjectId === alice.id
    )).toBe(false);

    const engineeringMembers = await engine.execute(labId, 'server-02', runtimeId, 'group.members.list', { groupId: engineering.id });
    expect(engineeringMembers.ok).toBe(true);
    if (engineeringMembers.ok) {
      const value = engineeringMembers.result as { members: Array<{ object: DirectoryObjectRecord; membershipTypes: string[] }> };
      expect(value.members.find(item => item.object.id === alice.id)?.membershipTypes).toEqual(['primary-group']);
    }

    const oldPrimaryGroupMembers = await engine.execute(labId, 'server-02', runtimeId, 'group.members.list', { groupId: domainUsers.id });
    expect(oldPrimaryGroupMembers.ok).toBe(true);
    if (oldPrimaryGroupMembers.ok) {
      const value = oldPrimaryGroupMembers.result as { members: Array<{ object: DirectoryObjectRecord }> };
      expect(value.members.some(item => item.object.id === alice.id)).toBe(false);
    }

    const cannotRemovePrimaryGroup = await engine.execute(labId, 'server-02', runtimeId, 'group.member.remove', {
      groupId: engineering.id, memberId: alice.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(cannotRemovePrimaryGroup.ok).toBe(false);
    if (!cannotRemovePrimaryGroup.ok) expect(cannotRemovePrimaryGroup.error.code).toBe('DIRECTORY_OBJECT_PROTECTED');

    const memberOf = await engine.execute(labId, 'server-02', runtimeId, 'object.memberOf.list', { objectId: alice.id });
    expect(memberOf.ok).toBe(true);
    if (memberOf.ok) {
      const value = memberOf.result as { groups: Array<{ group: DirectoryObjectRecord; membershipTypes: string[] }> };
      expect(value.groups.map(item => item.group.id)).toContain(engineering.id);
      expect(value.groups.map(item => item.group.id)).not.toContain(domainUsers.id);
      expect(value.groups.find(item => item.group.id === engineering.id)?.membershipTypes).toContain('primary-group');
    }
  });
}); }], dNSHostName: [{ type: 'string', value: 'server01.corp.example.test' }],
      userAccountControl: [{ type: 'integer', value: 4098 }], primaryGroupID: [{ type: 'integer', value: 515 }]
    }, credentialRef: { purpose: 'trust-secret' } });
    expect(secretStorage.records.get(account.credentialRef!.id)?.ownerMachineId).toBe('server-01');
    expect(secretStorage.records.size).toBe(baseline + 1);
    expect(JSON.stringify(result)).not.toContain(account.credentialRef!.id);
    expect(JSON.stringify(repository.lab)).not.toContain(adminPassword);
    expect(LabRecordSchema.parse(repository.lab).runtimeState.machines['server-01'].domainMembership).toEqual(pending);
    const broken = structuredClone(repository.lab);
    broken.runtimeState.directoryReplicas[replica.id].objects[account.id].lifecycle = 'deleted';
    expect(LabRecordSchema.safeParse(broken).success).toBe(false);
    expect(await prepare({ expectedRevision: state().directoryRevision })).toMatchObject({ ok: false, error: { code: 'DOMAIN_JOIN_ALREADY_PREPARED' } });
    expect(await join.status(labId, 'server-01', 'wrong-runtime', {})).toMatchObject({ ok: false });
    expect((await auth.authenticate(labId, 'server-01', clientRuntimeId, 'Administrator', adminPassword)).ok).toBe(false);
    const login = await auth.authenticate(labId, 'server-02', runtimeId, 'Administrator', adminPassword);
    if (!login.ok) throw new Error(JSON.stringify(login));
    const context = auth.getContext(login.session.sessionId, labId, 'server-02', runtimeId);
    if (!context) throw new Error('Missing administrator session.');
    expect(await engine.execute(labId, 'server-02', runtimeId, 'object.delete',
      { objectId: account.id, expectedRevision: state().directoryRevision }, 'corr-protected', context)).toMatchObject({ ok: false, error: { code: 'DIRECTORY_OBJECT_PROTECTED' } });
  });

  async function createDirectoryObject(
    objectClass: 'user' | 'group' | 'computer',
    name: string,
    attributes: Record<string, any> = {}
  ): Promise<DirectoryObjectRecord> {
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const users = Object.values(replica.objects).find(object =>
      object.rdnValue === 'Users' && object.objectClasses.includes('container')
    )!;
    const result = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass,
      rdnValue: name,
      attributes: { sAMAccountName: [{ type: 'string', value: name }], ...attributes },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-test-create-' + name);
    if (!result.ok) throw new Error(JSON.stringify(result));
    return result.result as DirectoryObjectRecord;
  }

  it('creates a persisted single-domain Forest, three Naming Context replicas and default AD objects', async () => {
    const result = await bootstrap();
    expect(result.ok).toBe(true);
    if (!result.ok) return;

    expect(result.result).toMatchObject({
      forest: { functionalLevel: 'WindowsServer2025' },
      domain: { functionalLevel: 'WindowsServer2025', ridAllocation: { nextRid: 1001 } },
      domainController: {
        machineId: 'server-02',
        promotionState: 'provisioning',
        ntdsServiceState: 'stopped',
        isGlobalCatalog: true,
        dsrmSecretRef: { purpose: 'dsrm-password', format: 'pbkdf2-sha256' }
      }
    });

    expect(Object.keys(repository.lab.runtimeState.forests)).toHaveLength(1);
    expect(Object.keys(repository.lab.runtimeState.domains)).toHaveLength(1);
    expect(Object.values(repository.lab.runtimeState.directoryPartitions).map(partition => partition.kind).sort())
      .toEqual(['configuration', 'domain', 'schema']);
    expect(Object.values(repository.lab.runtimeState.directoryReplicas)).toHaveLength(3);
    const replicas = Object.values(repository.lab.runtimeState.directoryReplicas);
    const committedUsns = replicas.flatMap(replica => [
      ...Object.values(replica.objects).map(object => object.usnCreated),
      ...Object.values(replica.linkedValues).map(link => link.originatingUsn)
    ]);
    expect(new Set(committedUsns).size).toBe(committedUsns.length);
    expect(new Set(replicas.map(replica => replica.highestCommittedUsn)).size).toBe(1);
    expect(Object.keys(repository.lab.runtimeState.sysvolReplicas)).toEqual(['dc-server-02']);
    expect(repository.lab.runtimeState.directoryEvents.map(event => event.type)).toEqual([
      'directory.forest.created',
      'directory.domain.created',
      'directory.dc.provisioning'
    ]);

    const domainReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(replica => repository.lab.runtimeState.directoryPartitions[replica.partitionId].kind === 'domain')!;
    const names = Object.values(domainReplica.objects).map(object => object.distinguishedName);
    expect(names).toContain('CN=Administrator,CN=Users,DC=corp,DC=example,DC=test');
    expect(names).toContain('OU=Domain Controllers,DC=corp,DC=example,DC=test');
    expect(Object.values(domainReplica.linkedValues).filter(link => link.kind === 'member').length).toBeGreaterThan(0);
    expect(Object.values(domainReplica.linkedValues).filter(link => link.kind === 'gpo-link')).toHaveLength(2);

    const dc = Object.values(repository.lab.runtimeState.domainControllers)[0];
    expect(await secretVault.verify(labId, dc.dsrmSecretRef, 'DSRM-Lab-Pass!2026', 'server-02')).toBe(true);
    expect(await secretVault.verify(labId, dc.dsrmSecretRef, 'wrong-password', 'server-02')).toBe(false);
    expect(JSON.stringify(repository.lab)).not.toContain('DSRM-Lab-Pass!2026');
  });

  it('requires fresh Host-bound AD DS capability facts from the calling Runtime', async () => {
    repository.lab.runtimeState.machineCapabilities['server-02'].runtimeId = 'another-runtime';
    const result = await bootstrap();
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('DIRECTORY_RUNTIME_MISMATCH');
    expect(Object.keys(repository.lab.runtimeState.forests)).toHaveLength(0);
    expect(secretStorage.records.size).toBe(0);
  });

  it('refuses promotion when AD DS is not installed', async () => {
    repository.lab.runtimeState.machineCapabilities['server-02'].installedRoles = [];
    const result = await bootstrap();
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('DIRECTORY_ADDS_ROLE_NOT_INSTALLED');
    expect(secretStorage.records.size).toBe(0);
  });

  it('refuses a second Forest and removes the unused DSRM verifier', async () => {
    expect((await bootstrap()).ok).toBe(true);
    const result = await bootstrap();
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('DIRECTORY_FOREST_EXISTS');
    expect(secretStorage.records.size).toBe(1);
  });

  it('activates a provisioning DC only after the Runtime reports NTDS running', async () => {
    const created = await bootstrap();
    expect(created.ok).toBe(true);
    if (!created.ok) return;
    const dc = Object.values(repository.lab.runtimeState.domainControllers)[0];

    const premature = await engine.execute(labId, 'server-02', runtimeId, 'dc.activate', {
      domainControllerId: dc.id
    }, 'corr-directory-activate-premature');
    expect(premature.ok).toBe(false);
    if (!premature.ok) expect(premature.error.code).toBe('DIRECTORY_NTDS_NOT_RUNNING');

    const facts = repository.lab.runtimeState.machineCapabilities['server-02'];
    facts.revision += 1;
    facts.capturedAt = now;
    facts.windowsServices.NTDS = 'running';

    const activated = await engine.execute(labId, 'server-02', runtimeId, 'dc.activate', {
      domainControllerId: dc.id
    }, 'corr-directory-activate');
    expect(activated.ok).toBe(true);
    expect(repository.lab.runtimeState.domainControllers[dc.id]).toMatchObject({
      promotionState: 'active',
      ntdsServiceState: 'running'
    });
    expect(repository.lab.runtimeState.directoryEvents.map(event => event.type)).toContain('directory.dc.activated');
  });

  it('lists Forest, Domain, Partitions, DCs and replica summaries through read operations', async () => {
    const created = await bootstrap();
    expect(created.ok).toBe(true);
    if (!created.ok) return;
    const forest = await engine.execute(labId, 'server-02', runtimeId, 'forest.get', {}, 'corr-directory-forest-get');
    const domain = await engine.execute(labId, 'server-02', runtimeId, 'domain.get', {}, 'corr-directory-domain-get');
    const partitions = await engine.execute(labId, 'server-02', runtimeId, 'partition.list', {}, 'corr-directory-partitions');
    const dcs = await engine.execute(labId, 'server-02', runtimeId, 'dc.list', {}, 'corr-directory-dcs');
    const replicas = await engine.execute(labId, 'server-02', runtimeId, 'replica.list', {}, 'corr-directory-replicas');

    expect(forest.ok).toBe(true);
    expect(domain.ok).toBe(true);
    expect(partitions.ok && partitions.result).toHaveLength(3);
    expect(dcs.ok && dcs.result).toHaveLength(1);
    expect(replicas.ok && replicas.result).toHaveLength(3);
  });

  it('resolves Directory Objects by stable ID, GUID, SID and DN', async () => {
    const created = await bootstrap();
    expect(created.ok).toBe(true);
    if (!created.ok) return;
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const administrator = Object.values(replica.objects)
      .find(object => object.attributes.sAMAccountName?.some(value => value.type === 'string' && value.value === 'Administrator'))!;
    for (const argumentsValue of [
      { objectId: administrator.id },
      { objectGuid: administrator.objectGuid },
      { objectSid: administrator.objectSid },
      { distinguishedName: administrator.distinguishedName }
    ]) {
      const result = await engine.execute(labId, 'server-02', runtimeId, 'object.get', argumentsValue);
      expect(result.ok, JSON.stringify({ argumentsValue, result })).toBe(true);
      if (result.ok) expect(result.result).toMatchObject({ id: administrator.id, objectGuid: administrator.objectGuid });
    }
  });

  it('searches a Naming Context with bounded typed filters and paging', async () => {
    const created = await bootstrap();
    expect(created.ok).toBe(true);
    if (!created.ok) return;
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const first = await engine.execute(labId, 'server-02', runtimeId, 'object.search', {
      partitionId: domain.namingContextPartitionId,
      baseDn: 'DC=corp,DC=example,DC=test',
      scope: 'subtree',
      filter: {
        op: 'and',
        filters: [
          { op: 'eq', attribute: 'sAMAccountName', value: { type: 'string', value: 'Administrator' } },
          { op: 'present', attribute: 'objectSid' }
        ]
      },
      pageSize: 1,
      offset: 0
    });
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    const page = first.result as {
      objects: Array<{ rdnValue: string }>;
      total: number;
      offset: number;
      pageSize: number;
      nextOffset: number | null;
    };
    expect(page).toMatchObject({ total: 1, offset: 0, pageSize: 1, nextOffset: null });
    expect(page.objects[0]).toMatchObject({ rdnValue: 'Administrator' });

    const invalid = await engine.execute(labId, 'server-02', runtimeId, 'object.search', {
      filter: { op: 'present', attribute: 'notARealAttribute' }
    });
    expect(invalid.ok).toBe(false);
    if (!invalid.ok) expect(invalid.error.code).toBe('DIRECTORY_INVALID_REQUEST');
  });


  it('creates and updates typed Directory Objects only through the active DC replica', async () => {
    const created = await bootstrap();
    expect(created.ok).toBe(true);
    if (!created.ok) return;
    const dc = Object.values(repository.lab.runtimeState.domainControllers)[0];
    const facts = repository.lab.runtimeState.machineCapabilities['server-02'];
    facts.windowsServices.NTDS = 'running';
    const activated = await engine.execute(labId, 'server-02', runtimeId, 'dc.activate', {
      domainControllerId: dc.id
    }, 'corr-directory-create-activate');
    expect(activated.ok).toBe(true);

    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const users = Object.values(replica.objects).find(object => object.rdnValue === 'Users')!;
    const createdUser = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'user',
      rdnValue: 'alice',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'alice' }],
        userPrincipalName: [{ type: 'string', value: 'alice@corp.example.test' }],
        description: [{ type: 'string', value: 'Lab user' }]
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-create-alice');
    expect(createdUser.ok, JSON.stringify(createdUser)).toBe(true);
    if (!createdUser.ok) return;
    const createdObject = createdUser.result as DirectoryObjectRecord;
    expect(createdObject).toMatchObject({
      rdnAttribute: 'CN',
      rdnValue: 'alice',
      objectSid: domain.domainSid + '-1001',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'alice' }],
        userAccountControl: [{ type: 'integer', value: 512 }],
        primaryGroupID: [{ type: 'integer', value: 513 }]
      }
    });
    expect(repository.lab.runtimeState.domains[domain.id].ridAllocation.nextRid).toBe(1002);

    const updatedUser = await engine.execute(labId, 'server-02', runtimeId, 'object.update', {
      objectId: createdObject.id,
      attributes: { displayName: [{ type: 'string', value: 'Alice Example' }] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-update-alice');
    expect(updatedUser.ok).toBe(true);
    if (updatedUser.ok) expect(updatedUser.result).toMatchObject({
      attributes: { displayName: [{ type: 'string', value: 'Alice Example' }] }
    });

    const duplicate = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'user',
      rdnValue: 'alice2',
      attributes: { sAMAccountName: [{ type: 'string', value: 'ALICE' }] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-create-duplicate');
    expect(duplicate.ok).toBe(false);
    if (!duplicate.ok) expect(duplicate.error.code, JSON.stringify(duplicate)).toBe('DIRECTORY_SAM_EXISTS');

    const staffOu = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: domain.rootObjectId,
      objectClass: 'organizationalUnit',
      rdnValue: 'Staff',
      attributes: {},
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-create-staff');
    expect(staffOu.ok).toBe(true);
    if (!staffOu.ok) return;
    const staff = staffOu.result as DirectoryObjectRecord;
    const engineeringOu = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: staff.id,
      objectClass: 'organizationalUnit',
      rdnValue: 'Engineering',
      attributes: {},
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-create-engineering');
    expect(engineeringOu.ok).toBe(true);
    if (!engineeringOu.ok) return;
    const engineering = engineeringOu.result as DirectoryObjectRecord;

    const renamed = await engine.execute(labId, 'server-02', runtimeId, 'object.rename', {
      objectId: createdObject.id,
      rdnValue: 'alice-renamed',
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-rename-alice');
    expect(renamed.ok).toBe(true);
    if (renamed.ok) expect(renamed.result).toMatchObject({ rdnValue: 'alice-renamed' });

    const moved = await engine.execute(labId, 'server-02', runtimeId, 'object.move', {
      objectId: createdObject.id,
      newParentId: staff.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-move-alice');
    expect(moved.ok).toBe(true);
    if (moved.ok) expect(moved.result).toMatchObject({
      parentId: staff.id,
      distinguishedName: 'CN=alice-renamed,OU=Staff,DC=corp,DC=example,DC=test'
    });

    const protectedDelete = await engine.execute(labId, 'server-02', runtimeId, 'object.delete', {
      objectId: staff.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-delete-nonempty-ou');
    expect(protectedDelete.ok).toBe(false);
    if (!protectedDelete.ok) expect(protectedDelete.error.code).toBe('DIRECTORY_OBJECT_PROTECTED');

    const renamedOu = await engine.execute(labId, 'server-02', runtimeId, 'object.rename', {
      objectId: staff.id,
      rdnValue: 'People',
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-rename-ou');
    expect(renamedOu.ok).toBe(true);
    expect(repository.lab.runtimeState.directoryReplicas[replica.id].objects[createdObject.id].distinguishedName)
      .toBe('CN=alice-renamed,OU=People,DC=corp,DC=example,DC=test');
    expect(repository.lab.runtimeState.directoryReplicas[replica.id].objects[engineering.id].distinguishedName)
      .toBe('OU=Engineering,OU=People,DC=corp,DC=example,DC=test');

    const deleted = await engine.execute(labId, 'server-02', runtimeId, 'object.delete', {
      objectId: createdObject.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-delete-alice');
    expect(deleted.ok).toBe(true);
    expect(repository.lab.runtimeState.directoryReplicas[replica.id].objects[createdObject.id].lifecycle).toBe('deleted');

    const restored = await engine.execute(labId, 'server-02', runtimeId, 'object.restore', {
      objectId: createdObject.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-restore-alice');
    expect(restored.ok).toBe(true);
    expect(repository.lab.runtimeState.directoryReplicas[replica.id].objects[createdObject.id].lifecycle).toBe('live');

    const stale = await engine.execute(labId, 'server-02', runtimeId, 'object.update', {
      objectId: createdObject.id,
      attributes: { description: [{ type: 'string', value: 'stale update' }] },
      expectedRevision: 0
    }, 'corr-directory-stale-update');
    expect(stale.ok).toBe(false);
    if (!stale.ok) expect(stale.error.code).toBe('DIRECTORY_REVISION_CONFLICT');
  });

  it('enforces Group Scope, maintains linked membership, projects memberOf and rejects nesting cycles', async () => {
    const { domainSid } = await activateDirectoryWriter();
    const alice = await createDirectoryObject('user', 'alice-membership');
    const globalA = await createDirectoryObject('group', 'Global-A');
    const universalB = await createDirectoryObject('group', 'Universal-B', {
      groupType: [{ type: 'integer', value: -2147483640 }]
    });
    const domainLocalC = await createDirectoryObject('group', 'DomainLocal-C', {
      groupType: [{ type: 'integer', value: -2147483644 }]
    });
    const add = async (groupId: string, memberId: string) => engine.execute(
      labId, 'server-02', runtimeId, 'group.member.add',
      { groupId, memberId, expectedRevision: repository.lab.runtimeState.directoryRevision }
    );
    expect((await add(globalA.id, alice.id)).ok).toBe(true);
    expect((await add(universalB.id, globalA.id)).ok).toBe(true);
    expect((await add(domainLocalC.id, universalB.id)).ok).toBe(true);

    const direct = await engine.execute(labId, 'server-02', runtimeId, 'group.members.list', { groupId: domainLocalC.id });
    expect(direct.ok).toBe(true);
    if (direct.ok) {
      const value = direct.result as { members: Array<{ object: DirectoryObjectRecord }> };
      expect(value.members.map(item => item.object.id)).toEqual([universalB.id]);
    }
    const recursive = await engine.execute(labId, 'server-02', runtimeId, 'group.members.list', {
      groupId: domainLocalC.id, recursive: true
    });
    expect(recursive.ok).toBe(true);
    if (recursive.ok) {
      const value = recursive.result as { members: Array<{ object: DirectoryObjectRecord; membershipTypes: string[] }> };
      expect(value.members.map(item => item.object.id)).toEqual(expect.arrayContaining([universalB.id, globalA.id, alice.id]));
      expect(value.members.find(item => item.object.id === alice.id)?.membershipTypes).toContain('linked');
    }

    const memberOf = await engine.execute(labId, 'server-02', runtimeId, 'object.memberOf.list', {
      objectId: alice.id, recursive: true
    });
    expect(memberOf.ok).toBe(true);
    if (memberOf.ok) {
      const value = memberOf.result as { groups: Array<{ group: DirectoryObjectRecord; membershipTypes: string[] }> };
      expect(value.groups.map(item => item.group.id)).toEqual(expect.arrayContaining([globalA.id, universalB.id, domainLocalC.id]));
      expect(value.groups.find(item => item.group.id === globalA.id)?.membershipTypes).toContain('linked');
      expect(value.groups.find(item => item.group.rdnValue === 'Domain Users')?.membershipTypes).toContain('primary-group');
    }

    const duplicate = await add(globalA.id, alice.id);
    expect(duplicate.ok).toBe(false);
    if (!duplicate.ok) expect(duplicate.error.code).toBe('DIRECTORY_OBJECT_EXISTS');

    const globalRejectsUniversal = await add(globalA.id, universalB.id);
    expect(globalRejectsUniversal.ok).toBe(false);
    if (!globalRejectsUniversal.ok) expect(globalRejectsUniversal.error.code).toBe('DIRECTORY_SCHEMA_VIOLATION');

    const universalRejectsDomainLocal = await add(universalB.id, domainLocalC.id);
    expect(universalRejectsDomainLocal.ok).toBe(false);
    if (!universalRejectsDomainLocal.ok) expect(universalRejectsDomainLocal.error.code).toBe('DIRECTORY_SCHEMA_VIOLATION');

    const cycleA = await createDirectoryObject('group', 'Cycle-A');
    const cycleB = await createDirectoryObject('group', 'Cycle-B');
    const cycleC = await createDirectoryObject('group', 'Cycle-C');
    expect((await add(cycleA.id, cycleB.id)).ok).toBe(true);
    expect((await add(cycleB.id, cycleC.id)).ok).toBe(true);
    const cycle = await add(cycleC.id, cycleA.id);
    expect(cycle.ok).toBe(false);
    if (!cycle.ok) expect(cycle.error.code).toBe('DIRECTORY_SCHEMA_VIOLATION');

    const removed = await engine.execute(labId, 'server-02', runtimeId, 'group.member.remove', {
      groupId: globalA.id, memberId: alice.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(removed.ok).toBe(true);
    const afterRemove = await engine.execute(labId, 'server-02', runtimeId, 'group.members.list', { groupId: globalA.id });
    expect(afterRemove.ok).toBe(true);
    if (afterRemove.ok) {
      const value = afterRemove.result as { members: Array<{ object: DirectoryObjectRecord }> };
      expect(value.members.some(item => item.object.id === alice.id)).toBe(false);
    }
    const currentDomain = Object.values(repository.lab.runtimeState.domains)[0];
    const currentReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === currentDomain.namingContextPartitionId)!;
    expect(Object.values(currentReplica.linkedValues).filter(link =>
      link.kind === 'member' && link.sourceObjectId === globalA.id && link.targetObjectId === alice.id
    )).toHaveLength(0);
    expect(domainSid).toBe(currentDomain.domainSid);
  });

  it('manages explicit DACL/SACL ACEs and calculates inherited ACL projections', async () => {
    await activateDirectoryWriter();
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const rootReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const createOu = async (name: string, parentObjectId: string) => {
      const result = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
        partitionId: domain.namingContextPartitionId,
        parentObjectId,
        objectClass: 'organizationalUnit',
        rdnValue: name,
        attributes: {},
        expectedRevision: repository.lab.runtimeState.directoryRevision
      });
      if (!result.ok) throw new Error(JSON.stringify(result));
      return result.result as DirectoryObjectRecord;
    };
    const parent = await createOu('ACL-Parent', domain.rootObjectId);
    const child = await createOu('ACL-Child', parent.id);
    const customAce = {
      aceType: 'allow' as const,
      trusteeSid: 'S-1-5-11',
      accessMask: 0x20,
      inheritanceFlags: ['container-inherit' as const, 'object-inherit' as const],
      propagationFlags: [] as Array<'no-propagate' | 'inherit-only'>,
      inherited: false as const
    };

    const added = await engine.execute(labId, 'server-02', runtimeId, 'security-descriptor.ace.add', {
      objectId: parent.id,
      section: 'dacl',
      ace: customAce,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(added.ok).toBe(true);

    const effectiveBefore = await engine.execute(labId, 'server-02', runtimeId, 'security-descriptor.effective.get', {
      objectId: child.id
    });
    expect(effectiveBefore.ok).toBe(true);
    if (effectiveBefore.ok) {
      const value = effectiveBefore.result as {
        inherited: { dacl: Array<AccessControlEntry & { inheritedFromObjectId: string }> };
        effective: SecurityDescriptor;
      };
      expect(value.inherited.dacl.some(ace =>
        ace.inheritedFromObjectId === parent.id && ace.accessMask === 0x20 && ace.inherited
      )).toBe(true);
      expect(value.effective.dacl.slice(0, 3).every(ace => !ace.inherited)).toBe(true);
    }

    const parentDescriptorResult = await engine.execute(labId, 'server-02', runtimeId, 'security-descriptor.get', {
      objectId: parent.id
    });
    expect(parentDescriptorResult.ok).toBe(true);
    if (!parentDescriptorResult.ok) return;
    const parentDescriptor = parentDescriptorResult.result as SecurityDescriptor;
    const customAceIndex = parentDescriptor.dacl.findIndex(ace => ace.accessMask === 0x20 && ace.trusteeSid === 'S-1-5-11');

    const protectedFlags = await engine.execute(labId, 'server-02', runtimeId, 'security-descriptor.control-flags.set', {
      objectId: parent.id,
      controlFlags: ['DACL_PRESENT', 'SACL_PRESENT', 'DACL_PROTECTED'],
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(protectedFlags.ok).toBe(true);

    const effectiveProtected = await engine.execute(labId, 'server-02', runtimeId, 'security-descriptor.effective.get', {
      objectId: child.id
    });
    expect(effectiveProtected.ok).toBe(true);
    if (effectiveProtected.ok) {
      const value = effectiveProtected.result as {
        inherited: { dacl: Array<AccessControlEntry & { inheritedFromObjectId: string }> };
      };
      expect(value.inherited.dacl.length).toBeGreaterThan(0);
      expect(value.inherited.dacl.every(ace => ace.inheritedFromObjectId === parent.id)).toBe(true);
    }

    const removed = await engine.execute(labId, 'server-02', runtimeId, 'security-descriptor.ace.remove', {
      objectId: parent.id,
      section: 'dacl',
      index: customAceIndex,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(removed.ok).toBe(true);

    const auditAce = {
      aceType: 'audit' as const,
      trusteeSid: 'S-1-5-11',
      accessMask: 0x1,
      inheritanceFlags: ['object-inherit' as const],
      propagationFlags: [] as Array<'no-propagate' | 'inherit-only'>,
      inherited: false as const
    };
    const auditAdded = await engine.execute(labId, 'server-02', runtimeId, 'security-descriptor.ace.add', {
      objectId: parent.id,
      section: 'sacl',
      ace: auditAce,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(auditAdded.ok).toBe(true);

    const effectiveAudit = await engine.execute(labId, 'server-02', runtimeId, 'security-descriptor.effective.get', {
      objectId: child.id
    });
    expect(effectiveAudit.ok).toBe(true);
    if (effectiveAudit.ok) {
      const value = effectiveAudit.result as {
        inherited: { sacl: Array<AccessControlEntry & { inheritedFromObjectId: string }> };
      };
      const inheritedAudit = value.inherited.sacl.find(ace => ace.accessMask === 0x1 && ace.inheritedFromObjectId === parent.id);
      expect(inheritedAudit).toBeDefined();
      expect(inheritedAudit?.propagationFlags).toContain('inherit-only');
    }

    const invalidDaclAudit = await engine.execute(labId, 'server-02', runtimeId, 'security-descriptor.ace.add', {
      objectId: parent.id,
      section: 'dacl',
      ace: auditAce,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(invalidDaclAudit.ok).toBe(false);
    if (!invalidDaclAudit.ok) expect(invalidDaclAudit.error.code).toBe('DIRECTORY_SCHEMA_VIOLATION');
    expect(rootReplica.securityDescriptors).toBeDefined();
  });

  it('exposes a read-only Schema Catalog and enforces class attributes and superior constraints', async () => {
    const classes = await engine.execute(labId, 'server-02', runtimeId, 'schema.class.list', {});
    expect(classes.ok).toBe(true);
    if (classes.ok) {
      const value = classes.result as Array<{ ldapDisplayName: string }>;
      expect(value.map(item => item.ldapDisplayName)).toEqual(expect.arrayContaining([
        'user', 'group', 'computer', 'organizationalUnit', 'container'
      ]));
    }

    const userClass = await engine.execute(labId, 'server-02', runtimeId, 'schema.class.get', { objectClass: 'user' });
    expect(userClass.ok).toBe(true);
    if (userClass.ok) {
      const value = userClass.result as { mustContain: string[]; mayContain: string[]; rdnAttribute: string };
      expect(value.mustContain).toContain('sAMAccountName');
      expect(value.mayContain).toContain('userPrincipalName');
      expect(value.rdnAttribute).toBe('CN');
    }

    const primaryGroupAttribute = await engine.execute(labId, 'server-02', runtimeId, 'schema.attribute.get', { attribute: 'primaryGroupID' });
    expect(primaryGroupAttribute.ok).toBe(true);
    if (primaryGroupAttribute.ok) {
      expect(primaryGroupAttribute.result).toMatchObject({
        ldapDisplayName: 'primaryGroupID',
        attributeSyntax: 'integer',
        singleValued: true,
        writePolicy: 'dedicated-operation',
        adSchema: { attributeId: '1.2.840.113556.1.4.98', attributeSyntaxOid: '2.5.5.9', omSyntax: 2, isSingleValued: true }
      });
    }

    const { domainSid } = await activateDirectoryWriter();
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const usersContainer = Object.values(replica.objects).find(object =>
      object.rdnValue === 'Users' && object.objectClasses.includes('container')
    )!;
    const invalidUserAttribute = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: usersContainer.id,
      objectClass: 'user',
      rdnValue: 'bad-user',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'bad-user' }],
        groupType: [{ type: 'integer', value: -2147483646 }]
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(invalidUserAttribute.ok).toBe(false);
    if (!invalidUserAttribute.ok) expect(invalidUserAttribute.error.code).toBe('DIRECTORY_SCHEMA_VIOLATION');

    const invalidOuSuperior = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: usersContainer.id,
      objectClass: 'organizationalUnit',
      rdnValue: 'Invalid-OU',
      attributes: {},
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(invalidOuSuperior.ok).toBe(false);
    if (!invalidOuSuperior.ok) expect(invalidOuSuperior.error.code).toBe('DIRECTORY_SCHEMA_VIOLATION');

    const validUser = await createDirectoryObject('user', 'schema-valid-user');
    const deleteRequiredSam = await engine.execute(labId, 'server-02', runtimeId, 'object.update', {
      objectId: validUser.id,
      attributes: { sAMAccountName: [] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(deleteRequiredSam.ok).toBe(false);
    if (!deleteRequiredSam.ok) expect(deleteRequiredSam.error.code).toBe('DIRECTORY_SCHEMA_VIOLATION');

    const validOu = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: domain.rootObjectId,
      objectClass: 'organizationalUnit',
      rdnValue: 'Schema-OU',
      attributes: {},
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(validOu.ok).toBe(true);
    if (!validOu.ok) return;
    const movedToInvalidSuperior = await engine.execute(labId, 'server-02', runtimeId, 'object.move', {
      objectId: (validOu.result as DirectoryObjectRecord).id,
      newParentId: usersContainer.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(movedToInvalidSuperior.ok).toBe(false);
    if (!movedToInvalidSuperior.ok) expect(movedToInvalidSuperior.error.code).toBe('DIRECTORY_SCHEMA_VIOLATION');
    expect(domainSid).toBe(Object.values(repository.lab.runtimeState.domains)[0].domainSid);
  });

  it('models primaryGroupID as a separate membership source and validates changes', async () => {
    const { domainSid } = await activateDirectoryWriter();
    const alice = await createDirectoryObject('user', 'alice-primary-group');
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const currentReplica = () => Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const domainUsers = Object.values(currentReplica().objects).find(object => object.objectSid === domainSid + '-513')!;
    const engineering = await createDirectoryObject('group', 'Engineering-Primary');

    const defaultMembers = await engine.execute(labId, 'server-02', runtimeId, 'group.members.list', { groupId: domainUsers.id });
    expect(defaultMembers.ok).toBe(true);
    if (defaultMembers.ok) {
      const value = defaultMembers.result as { members: Array<{ object: DirectoryObjectRecord; membershipTypes: string[] }> };
      expect(value.members.find(item => item.object.id === alice.id)?.membershipTypes).toEqual(['primary-group']);
    }

    const changed = await engine.execute(labId, 'server-02', runtimeId, 'object.primary-group.set', {
      objectId: alice.id, groupId: engineering.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(changed.ok).toBe(true);
    const currentAlice = currentReplica().objects[alice.id];
    expect(currentAlice.attributes.primaryGroupID).toEqual([
      { type: 'integer', value: Number(engineering.objectSid?.slice((domainSid + '-').length)) }
    ]);
    expect(Object.values(currentReplica().linkedValues).some(link =>
      link.kind === 'member' && link.sourceObjectId === engineering.id && link.targetObjectId === alice.id
    )).toBe(false);

    const engineeringMembers = await engine.execute(labId, 'server-02', runtimeId, 'group.members.list', { groupId: engineering.id });
    expect(engineeringMembers.ok).toBe(true);
    if (engineeringMembers.ok) {
      const value = engineeringMembers.result as { members: Array<{ object: DirectoryObjectRecord; membershipTypes: string[] }> };
      expect(value.members.find(item => item.object.id === alice.id)?.membershipTypes).toEqual(['primary-group']);
    }

    const oldPrimaryGroupMembers = await engine.execute(labId, 'server-02', runtimeId, 'group.members.list', { groupId: domainUsers.id });
    expect(oldPrimaryGroupMembers.ok).toBe(true);
    if (oldPrimaryGroupMembers.ok) {
      const value = oldPrimaryGroupMembers.result as { members: Array<{ object: DirectoryObjectRecord }> };
      expect(value.members.some(item => item.object.id === alice.id)).toBe(false);
    }

    const cannotRemovePrimaryGroup = await engine.execute(labId, 'server-02', runtimeId, 'group.member.remove', {
      groupId: engineering.id, memberId: alice.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(cannotRemovePrimaryGroup.ok).toBe(false);
    if (!cannotRemovePrimaryGroup.ok) expect(cannotRemovePrimaryGroup.error.code).toBe('DIRECTORY_OBJECT_PROTECTED');

    const memberOf = await engine.execute(labId, 'server-02', runtimeId, 'object.memberOf.list', { objectId: alice.id });
    expect(memberOf.ok).toBe(true);
    if (memberOf.ok) {
      const value = memberOf.result as { groups: Array<{ group: DirectoryObjectRecord; membershipTypes: string[] }> };
      expect(value.groups.map(item => item.group.id)).toContain(engineering.id);
      expect(value.groups.map(item => item.group.id)).not.toContain(domainUsers.id);
      expect(value.groups.find(item => item.group.id === engineering.id)?.membershipTypes).toContain('primary-group');
    }
  });
});