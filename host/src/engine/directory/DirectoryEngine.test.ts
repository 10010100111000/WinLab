import { beforeEach, describe, expect, it } from 'vitest';
import {
  escapeRdnValue, normalizeWritableAttributes, stringValue,
  validateDirectoryClassAttributeChanges, validateUniqueDirectoryAttributes
} from './DirectoryObjects';
import { matchesDirectoryFilter, objectMatchesSearchScope } from './DirectoryQuery';
import type { AccessControlEntry, DirectoryObjectRecord, LabRecord, SecurityDescriptor } from '../../types';
import { createDefaultLab, migrateLabRecord, type LabRepository } from '../../storage/LabRepository';
import { NetworkEngine } from '../network/NetworkEngine';
import { DnsServiceEngine } from '../protocol/DnsServiceEngine';
import { DcLocatorEngine } from '../protocol/DcLocatorEngine';
import { CldapDcLocator, CldapEngine } from '../protocol/CldapEngine';
import { DC_FLAGS } from '../protocol/CldapWire';
import { DomainJoinEngine } from './DomainJoinEngine';
import { RpcEngine, RpcEndpointRegistry } from '../protocol/RpcEngine';
import { registerDirectoryNetlogonEndpoint, resolveDirectoryNetlogonAccount, negotiateNetlogonRpc,
  establishNetlogonSecureChannel, sameNetlogonAccountGeneration, netlogonGrantMatchesAccount } from '../protocol/NetlogonRpcEngine';
import { NTSTATUS } from '../protocol/NetlogonWire';
import { IDBFactory } from 'fake-indexeddb';
import { MachineTrustVault, IndexedDbMachineTrustStorage } from '../../storage/MachineTrustVault';
import { DirectoryAuthenticationEngine } from './DirectoryAuthenticationEngine';
import { LabRecordSchema } from '../../storage/lab-schema';
import {
  SecretVault,
  type SecretVaultRecord,
  type SecretVaultStorage
} from '../../storage/SecretVault';
import { DirectoryEngine, rotateDomainJoinMachineTrust, type DirectoryEngineResult } from './DirectoryEngine';
import { DirectoryAccessMask } from './access-check';
import { evaluateCheckRule } from '../validation/LabEvaluator';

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
    const args = { domainDnsName: 'corp.example.test', netbiosName: 'CORP', functionalLevel: 'WindowsServer2016' };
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

  it('accepts and records custom database/log/SYSVOL paths at promotion', async () => {
    const created = await engine.execute(labId, 'server-02', runtimeId, 'forest.bootstrap', {
      domainDnsName: 'corp.example.test',
      netbiosName: 'CORP',
      dsrmPassword: 'DSRM-Lab-Pass!2026',
      databasePath: 'D:\\AD\\Database',
      logPath: 'E:\\AD\\Logs\\',
      sysvolPath: 'D:\\AD\\SYSVOL'
    }, 'corr-directory-bootstrap-paths');
    expect(created.ok).toBe(true);
    const dc = Object.values(repository.lab.runtimeState.domainControllers)[0];
    expect(dc.databasePath).toBe('D:\\AD\\Database');
    expect(dc.logPath).toBe('E:\\AD\\Logs');
    expect(dc.sysvolPath).toBe('D:\\AD\\SYSVOL');
  });

  it('rejects a non-local logPath instead of promoting', async () => {
    const created = await engine.execute(labId, 'server-02', runtimeId, 'forest.bootstrap', {
      domainDnsName: 'corp.example.test',
      netbiosName: 'CORP',
      dsrmPassword: 'DSRM-Lab-Pass!2026',
      logPath: '\\\\fileserver\\logs'
    }, 'corr-directory-bootstrap-bad-path');
    expect(created).toMatchObject({ ok: false, error: { code: 'DIRECTORY_INVALID_REQUEST' } });
    expect(Object.keys(repository.lab.runtimeState.domainControllers)).toHaveLength(0);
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

  it('canonicalizes writable attributes without aliasing input and rejects removing required values', () => {
    const input = { samaccountname: stringValue('Example') };
    const normalized = normalizeWritableAttributes(input);
    input.samaccountname[0].value = 'Changed';
    expect(normalized).toEqual({ ok: true, attributes: { sAMAccountName: stringValue('Example') } });
    expect(validateDirectoryClassAttributeChanges('user', {}, input).ok).toBe(true);
    expect(validateDirectoryClassAttributeChanges('user', { sAMAccountName: [] }, input).ok).toBe(false);
  });

  it('checks account names within a partition and excludes the updated object', async () => {
    expect((await bootstrap()).ok).toBe(true);
    const replicas = repository.lab.runtimeState.directoryReplicas;
    const before = structuredClone(replicas);
    const admin = Object.values(replicas).flatMap(replica => Object.values(replica.objects))
      .find(object => object.attributes.sAMAccountName?.some(value => value.value === 'Administrator'))!;
    const attributes = { sAMAccountName: stringValue('ADMINISTRATOR') };
    expect(validateUniqueDirectoryAttributes(replicas, admin.partitionId, attributes)?.code).toBe('DIRECTORY_SAM_EXISTS');
    expect(validateUniqueDirectoryAttributes(replicas, admin.partitionId, attributes, admin.id)).toBeNull();
    expect(validateUniqueDirectoryAttributes(replicas, 'other-partition', attributes)).toBeNull();
    expect(replicas).toEqual(before);
  });

  it('keeps escaped commas inside the RDN and compares directory strings without case', async () => {
    expect((await bootstrap()).ok).toBe(true);
    const root = Object.values(repository.lab.runtimeState.directoryReplicas)
      .flatMap(replica => Object.values(replica.objects))
      .find(object => object.objectClasses.includes('domainDNS'))!;
    const name = 'Sales, East';
    expect(escapeRdnValue(name)).toBe('Sales\\, East');
    const entry = {
      ...root, rdnAttribute: 'CN', rdnValue: name,
      distinguishedName: 'CN=' + escapeRdnValue(name) + ',' + root.distinguishedName
    };
    expect(objectMatchesSearchScope(entry, root.distinguishedName.toLowerCase(), 'one-level')).toBe(true);
    expect(objectMatchesSearchScope(entry, root.distinguishedName, 'base')).toBe(false);
    expect(matchesDirectoryFilter(entry, {
      op: 'eq', attribute: 'cN', value: { type: 'string', value: 'SALES, EAST' }
    })).toBe(true);
    expect(matchesDirectoryFilter(entry, {
      op: 'eq', attribute: 'cn', value: { type: 'dn', value: name }
    })).toBe(false);
  });

  it('lists Forest Root Domain topology without confusing it with all Forest partitions', async () => {
    expect((await bootstrap()).ok).toBe(true);
    const before = structuredClone(repository.lab);
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const listed = await engine.execute(labId, 'server-02', runtimeId, 'domain.list', {});
    expect(listed).toMatchObject({
      ok: true,
      result: [{
        id: domain.id, forestId: domain.forestId,
        kind: 'forest-root', dnsName: domain.dnsName,
        namingContextPartitionId: domain.namingContextPartitionId,
        controllers: [{ id: 'dc-server-02', machineId: 'server-02', promotionState: 'provisioning' }]
      }]
    });
    expect(await engine.execute(labId, 'server-02', runtimeId, 'domain.list', { forestId: 'not-a-forest' }))
      .toMatchObject({ ok: true, result: [] });
    for (const operation of ['forest.get', 'domain.get', 'partition.list', 'dc.list', 'replica.list'] as const) {
      expect(await engine.execute(labId, 'server-02', runtimeId, operation, {}))
        .toMatchObject({ ok: true, directoryRevision: before.runtimeState.directoryRevision });
    }
    expect(repository.lab).toEqual(before);
  });

  it('rejects malformed Domain Naming Contexts before a multi-domain topology can be stored', async () => {
    expect((await bootstrap()).ok).toBe(true);
    const lab = structuredClone(repository.lab);
    const domain = Object.values(lab.runtimeState.domains)[0];
    const partition = lab.runtimeState.directoryPartitions[domain.namingContextPartitionId];
    expect(LabRecordSchema.safeParse(lab).success).toBe(true);
    partition.namingContextDn = 'DC=wrong,DC=example,DC=test';
    const result = LabRecordSchema.safeParse(lab);
    expect(result.success).toBe(false);
    if (!result.success) expect(result.error.issues.some(issue =>
      issue.message.includes('Domain Naming Context DN'))).toBe(true);
  });

  it('requires Child Domains to add only one DNS label to their immediate parent', async () => {
    expect((await bootstrap()).ok).toBe(true);
    const root = Object.values(repository.lab.runtimeState.domains)[0];
    const malformed = structuredClone(repository.lab);
    // Reuse the Root Domain metadata to isolate the hierarchy invariant.
    const domain = malformed.runtimeState.domains[root.id];
    domain.kind = 'child';
    domain.parentDomainId = root.id;
    domain.dnsName = 'eu.cn.corp.example.test';
    const result = LabRecordSchema.safeParse(malformed);
    expect(result.success).toBe(false);
    if (!result.success) expect(result.error.issues.some(issue =>
      issue.message.includes('immediate parent'))).toBe(true);
  });

  it('preflights a direct Child Domain without writing a Domain or Trust', async () => {
    await activateDirectoryWriter();
    const state = repository.lab.runtimeState;
    const parent = Object.values(state.domains)[0];
    const source = Object.values(state.domainControllers)[0];
    state.machineCapabilities['server-01'] = {
      machineId: 'server-01', runtimeId: 'runtime-server-01', providerId: 'winlab',
      revision: 1, capturedAt: now, installedRoles: ['AD-Domain-Services'], windowsServices: {}
    };
    state.machines['server-01'].powerState = 'running';
    state.machines['server-01'].bootState = 'ready';
    state.machineCapabilities['server-02'].windowsServices = {
      NTDS: 'running', Netlogon: 'running', Kdc: 'running'
    };
    const before = structuredClone(repository.lab);
    const params = {
      parentDomainId: parent.id, sourceDcId: source.id,
      domainDnsName: 'cn.corp.example.test', netbiosName: 'CN'
    };
    const check = (args = params) => engine.execute(labId, 'server-01', 'runtime-server-01',
      'domain.child.preflight', args, 'corr-child-preflight');
    expect(await check()).toMatchObject({
      ok: true, result: {
        mode: 'preflight-only', provisioningSupported: false,
        parentDomainId: parent.id, sourceDcId: source.id,
        domainDnsName: 'cn.corp.example.test',
        domainNamingContextDn: 'DC=cn,DC=corp,DC=example,DC=test',
        trustPlan: { type: 'parent-child', direction: 'bidirectional', transitive: true }
      }
    });
    expect(repository.lab).toEqual(before);
    expect(await check({ ...params, domainDnsName: 'CN.Corp.Example.Test.', netbiosName: 'cn' }))
      .toMatchObject({
        ok: true, directoryRevision: state.directoryRevision,
        result: { domainDnsName: params.domainDnsName, netbiosName: 'CN' }
      });
    // A collision takes precedence over the direct-child depth check.
    expect(await check({ ...params, domainDnsName: 'eu.cn.corp.example.test', netbiosName: 'corp' }))
      .toMatchObject({ ok: false, error: { code: 'DIRECTORY_DOMAIN_NAME_EXISTS' } });
    expect(repository.lab).toEqual(before);
    const unavailableSource = structuredClone(repository.lab);
    const sourceReplica = Object.values(unavailableSource.runtimeState.directoryReplicas).find(
      replica => replica.domainControllerId === source.id && replica.partitionId === parent.namingContextPartitionId)!;
    sourceReplica.mode = 'read-only';
    repository.lab = unavailableSource;
    expect(await check()).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_CHILD_PARENT_UNAVAILABLE' }
    });
    repository.lab = before;
    expect(await check({ ...params, domainDnsName: 'other.example.test' })).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_INVALID_CHILD_DOMAIN_NAME' }
    });
    expect(await check({ ...params, domainDnsName: 'eu.cn.corp.example.test' })).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_INVALID_CHILD_DOMAIN_NAME' }
    });
    expect(await check({ ...params, domainDnsName: 'cn.corp.example.test', netbiosName: 'CORP' })).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_DOMAIN_NAME_EXISTS' }
    });
    expect(await check({ ...params, sourceDcId: 'not-a-dc' })).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_CHILD_PARENT_UNAVAILABLE' }
    });
    expect(repository.lab).toEqual(before);
  });

  it('creates and enables the Recycle Bin forest optional feature through the Configuration NC scope', async () => {
    await activateDirectoryWriter();
    const state = () => repository.lab.runtimeState;
    const dc = Object.values(state().domainControllers)[0];
    const domain = state().domains[dc.domainId];
    const configPartition = state().directoryPartitions[state().forests[domain.forestId].configurationPartitionId];
    const configReplica = Object.values(state().directoryReplicas).find(replica =>
      replica.domainControllerId === dc.id && replica.partitionId === configPartition.id)!;
    const partitions = Object.values(configReplica.objects).find(object =>
      object.objectClasses.includes('crossRefContainer'))!;
    const ntdsSettings = configReplica.objects[dc.ntdsSettingsObjectId];
    const feature = Object.values(configReplica.objects).find(object =>
      object.objectClasses.includes('msDS-OptionalFeature')
      && object.attributes['msDS-OptionalFeatureGUID']?.some(value =>
        value.type === 'string' && value.value === '766ddcd8-acd0-445e-f3b9-a7f9b6744f2a'))!;
    expect(partitions).toMatchObject({
      attributes: {
        fSMORoleOwner: [{ type: 'dn', value: ntdsSettings.distinguishedName }],
        'msDS-Behavior-Version': [{ type: 'integer', value: 7 }]
      }
    });
    expect(feature).toMatchObject({
      rdnValue: 'Recycle Bin Feature',
      attributes: {
        'msDS-OptionalFeatureFlags': [{ type: 'integer', value: 1 }],
        'msDS-RequiredForestBehaviorVersion': [{ type: 'integer', value: 4 }]
      }
    });

    const authentication = new DirectoryAuthenticationEngine(repository as any, secretVault, () => now);
    const provisioned = await authentication.setPassword(
      labId, 'server-02', runtimeId, undefined, 'Hosted-Test-Local!2026',
      state().directoryRevision, 'corr-recycle-bin-admin-password'
    );
    expect(provisioned.ok).toBe(true);
    const authenticated = await authentication.authenticate(
      labId, 'server-02', runtimeId, 'Administrator', 'Hosted-Test-Local!2026'
    );
    expect(authenticated.ok).toBe(true);
    if (!authenticated.ok) return;
    const authContext = authentication.getContext(
      authenticated.session.sessionId, labId, 'server-02', runtimeId
    );
    if (!authContext) throw new Error('Administrator authentication did not issue a Host Auth Context.');
    expect(authContext.tokenSids).toContain(domain.domainSid + '-519');

    const featureReader = await createDirectoryObject('user', 'Feature-Reader', {
      userAccountControl: [{ type: 'integer', value: 512 }]
    });
    const readerPassword = await authentication.resetPassword(
      labId, 'server-02', runtimeId, authenticated.session.sessionId,
      featureReader.id, 'Access-Lab!2026', state().directoryRevision,
      'corr-recycle-bin-reader-password'
    );
    expect(readerPassword.ok).toBe(true);
    const readerAuthenticated = await authentication.authenticate(
      labId, 'server-02', runtimeId, 'Feature-Reader', 'Access-Lab!2026'
    );
    expect(readerAuthenticated.ok).toBe(true);
    if (!readerAuthenticated.ok) return;
    const readerContext = authentication.getContext(
      readerAuthenticated.session.sessionId, labId, 'server-02', runtimeId
    );
    if (!readerContext) throw new Error('Feature Reader authentication did not issue a Host Auth Context.');
    expect(readerContext.tokenSids).not.toContain(domain.domainSid + '-519');

    const beforeDenied = structuredClone(repository.lab);
    const denied = await engine.execute(labId, 'server-02', runtimeId, 'forest.optional-feature.enable', {
      featureGuid: '766ddcd8-acd0-445e-f3b9-a7f9b6744f2a',
      expectedRevision: state().directoryRevision
    }, 'corr-recycle-bin-enable-denied', readerContext);
    expect(denied).toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' } });
    expect(repository.lab).toEqual(beforeDenied);

    const enabled = await engine.execute(labId, 'server-02', runtimeId, 'forest.optional-feature.enable', {
      featureGuid: '766ddcd8-acd0-445e-f3b9-a7f9b6744f2a',
      expectedRevision: state().directoryRevision
    }, 'corr-recycle-bin-enable', authContext);
    expect(enabled).toMatchObject({
      ok: true,
      result: {
        featureGuid: '766ddcd8-acd0-445e-f3b9-a7f9b6744f2a',
        featureObjectId: feature.id,
        forestScopeObjectId: partitions.id,
        serverScopeObjectId: ntdsSettings.id,
        forestFunctionalLevel: 7
      }
    });
    // mutateLab commits a cloned Lab Package; refresh the replica instead of reading the pre-mutation snapshot.
    const enabledReplica = Object.values(state().directoryReplicas).find(replica =>
      replica.domainControllerId === dc.id && replica.partitionId === configPartition.id)!;
    const enabledLinks = Object.values(enabledReplica.linkedValues).filter(link =>
      link.kind === 'optional-feature' && link.targetObjectId === feature.id);
    expect(enabledLinks.map(link => link.sourceObjectId).sort()).toEqual([partitions.id, ntdsSettings.id].sort());

    const scopeRead = await engine.execute(labId, 'server-02', runtimeId, 'object.get', {
      objectId: partitions.id
    }, 'corr-recycle-bin-scope-read', authContext);
    expect(scopeRead).toMatchObject({
      ok: true,
      result: {
        attributes: {
          'msDS-EnabledFeature': [{ type: 'dn', value: feature.distinguishedName }]
        }
      }
    });
    const featureRead = await engine.execute(labId, 'server-02', runtimeId, 'object.get', {
      objectId: feature.id
    }, 'corr-recycle-bin-feature-read', authContext);
    expect(featureRead).toMatchObject({
      ok: true,
      result: {
        attributes: {
          'msDS-EnabledFeatureBL': expect.arrayContaining([
            { type: 'dn', value: partitions.distinguishedName },
            { type: 'dn', value: ntdsSettings.distinguishedName }
          ])
        }
      }
    });

    const duplicate = await engine.execute(labId, 'server-02', runtimeId, 'forest.optional-feature.enable', {
      featureGuid: '766ddcd8-acd0-445e-f3b9-a7f9b6744f2a',
      expectedRevision: state().directoryRevision
    }, 'corr-recycle-bin-enable-duplicate', authContext);
    expect(duplicate).toMatchObject({ ok: false, error: { code: 'DIRECTORY_OBJECT_EXISTS' } });

    const recycleUser = await createDirectoryObject('user', 'Recycle-User', {
      displayName: [{ type: 'string', value: 'Recycle User' }],
      description: [{ type: 'string', value: 'Must survive Recycle Bin deletion.' }]
    });
    const recycleGroup = await createDirectoryObject('group', 'Recycle-Group');
    const membership = await engine.execute(labId, 'server-02', runtimeId, 'group.member.add', {
      groupId: recycleGroup.id,
      memberId: recycleUser.id,
      expectedRevision: state().directoryRevision
    }, 'corr-recycle-bin-member-add', authContext);
    expect(membership).toMatchObject({ ok: true });

    const restoreTargetResult = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: domain.rootObjectId,
      objectClass: 'organizationalUnit',
      rdnValue: 'Restore-Target',
      attributes: {},
      expectedRevision: state().directoryRevision
    }, 'corr-recycle-bin-restore-target', authContext);
    expect(restoreTargetResult.ok, JSON.stringify(restoreTargetResult)).toBe(true);
    if (!restoreTargetResult.ok) return;
    const restoreTarget = restoreTargetResult.result as DirectoryObjectRecord;

    const deleted = await engine.execute(labId, 'server-02', runtimeId, 'object.delete', {
      objectId: recycleUser.id,
      expectedRevision: state().directoryRevision
    }, 'corr-recycle-bin-delete-user', authContext);
    expect(deleted.ok, JSON.stringify(deleted)).toBe(true);
    const domainReplica = () => Object.values(state().directoryReplicas).find(replica =>
      replica.domainControllerId === dc.id && replica.partitionId === domain.namingContextPartitionId)!;
    const domainPartition = state().directoryPartitions[domain.namingContextPartitionId];
    const deletedObjects = domainReplica().objects[domainPartition.deletedObjectsContainerId!];
    const deletedUser = domainReplica().objects[recycleUser.id];
    expect(deletedUser).toMatchObject({
      lifecycle: 'deleted',
      deletionKind: 'deleted-object',
      parentId: deletedObjects.id,
      attributes: {
        isDeleted: [{ type: 'boolean', value: true }],
        displayName: [{ type: 'string', value: 'Recycle User' }],
        description: [{ type: 'string', value: 'Must survive Recycle Bin deletion.' }],
        'msDS-LastKnownRDN': [{ type: 'string', value: 'Recycle-User' }]
      }
    });
    expect(deletedUser.attributes.objectCategory).toBeUndefined();
    expect(deletedUser.attributes.sAMAccountType).toBeUndefined();
    const deactivatedMembership = Object.values(domainReplica().deletedLinkedValues).find(link =>
      link.kind === 'member' && link.sourceObjectId === recycleGroup.id && link.targetObjectId === recycleUser.id);
    expect(deactivatedMembership?.deactivatedByDeletionOf).toContain(recycleUser.id);
    expect(Object.values(domainReplica().linkedValues).some(link =>
      link.kind === 'member' && link.sourceObjectId === recycleGroup.id && link.targetObjectId === recycleUser.id)).toBe(false);

    const beforeDeniedRestore = structuredClone(repository.lab);
    const deniedRestore = await engine.execute(labId, 'server-02', runtimeId, 'object.restore', {
      objectId: recycleUser.id,
      targetParentId: restoreTarget.id,
      expectedRevision: state().directoryRevision
    }, 'corr-recycle-bin-restore-denied', readerContext);
    expect(deniedRestore).toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' } });
    expect(repository.lab).toEqual(beforeDeniedRestore);

    const restored = await engine.execute(labId, 'server-02', runtimeId, 'object.restore', {
      objectId: recycleUser.id,
      targetParentId: restoreTarget.id,
      expectedRevision: state().directoryRevision
    }, 'corr-recycle-bin-restore-user', authContext);
    expect(restored.ok, JSON.stringify(restored)).toBe(true);
    const restoredUser = domainReplica().objects[recycleUser.id];
    expect(restoredUser).toMatchObject({
      lifecycle: 'live',
      parentId: restoreTarget.id,
      rdnValue: 'Recycle-User',
      distinguishedName: 'CN=Recycle-User,OU=Restore-Target,DC=corp,DC=example,DC=test',
      objectGuid: recycleUser.objectGuid,
      objectSid: recycleUser.objectSid,
      attributes: {
        displayName: [{ type: 'string', value: 'Recycle User' }],
        description: [{ type: 'string', value: 'Must survive Recycle Bin deletion.' }]
      }
    });
    expect(restoredUser.deletionKind).toBeUndefined();
    expect(restoredUser.attributes.isDeleted).toBeUndefined();
    expect(restoredUser.attributes.lastKnownParent).toBeUndefined();
    expect(restoredUser.attributes['msDS-LastKnownRDN']).toBeUndefined();
    expect(Object.values(domainReplica().linkedValues).some(link =>
      link.kind === 'member' && link.sourceObjectId === recycleGroup.id && link.targetObjectId === recycleUser.id)).toBe(true);
    const restoredMembers = await engine.execute(labId, 'server-02', runtimeId, 'group.members.list', {
      groupId: recycleGroup.id
    }, 'corr-recycle-bin-restored-members', authContext);
    expect(restoredMembers).toMatchObject({
      ok: true,
      result: { members: [expect.objectContaining({ object: expect.objectContaining({ id: recycleUser.id }) })] }
    });

    const gcUser = await createDirectoryObject('user', 'Garbage-User', {
      displayName: [{ type: 'string', value: 'Garbage User' }],
      description: [{ type: 'string', value: 'Removed by the simulated AD DS garbage collector.' }]
    });
    const gcDelete = await engine.execute(labId, 'server-02', runtimeId, 'object.delete', {
      objectId: gcUser.id,
      expectedRevision: state().directoryRevision
    }, 'corr-recycle-bin-gc-delete', authContext);
    expect(gcDelete.ok, JSON.stringify(gcDelete)).toBe(true);

    let gcNow = now;
    const gcEngine = new DirectoryEngine(repository as any, secretVault, () => gcNow);
    const gcAuthentication = new DirectoryAuthenticationEngine(repository as any, secretVault, () => gcNow);
    const authenticateGcUser = async (username: string, password: string) => {
      const result = await gcAuthentication.authenticate(labId, 'server-02', runtimeId, username, password);
      expect(result.ok, JSON.stringify(result)).toBe(true);
      if (!result.ok) throw new Error('Garbage collection test authentication failed.');
      const context = gcAuthentication.getContext(result.session.sessionId, labId, 'server-02', runtimeId);
      if (!context) throw new Error('Garbage collection test did not issue a Host Auth Context.');
      return context;
    };
    const runGc = (context: ReturnType<typeof gcAuthentication.getContext>) => gcEngine.execute(
      labId, 'server-02', runtimeId, 'dc.garbage-collect',
      { expectedRevision: state().directoryRevision },
      'corr-recycle-bin-garbage-collection', context || undefined
    );

    gcNow = now + 59 * 24 * 60 * 60 * 1000;
    let gcAdminContext = await authenticateGcUser('Administrator', 'Hosted-Test-Local!2026');
    const beforeLifetime = await runGc(gcAdminContext);
    expect(beforeLifetime).toMatchObject({
      ok: true,
      result: { recycledObjectCount: 0, purgedObjectCount: 0, deletedObjectLifetimeDays: 60 }
    });
    expect(domainReplica().objects[gcUser.id].deletionKind).toBe('deleted-object');

    gcNow = now + 60 * 24 * 60 * 60 * 1000;
    gcAdminContext = await authenticateGcUser('Administrator', 'Hosted-Test-Local!2026');
    const gcReaderContext = await authenticateGcUser('Feature-Reader', 'Access-Lab!2026');
    const beforeDeniedGc = structuredClone(repository.lab);
    const deniedGc = await runGc(gcReaderContext);
    expect(deniedGc).toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' } });
    expect(repository.lab).toEqual(beforeDeniedGc);

    const recycled = await runGc(gcAdminContext);
    expect(recycled).toMatchObject({
      ok: true,
      result: { recycledObjectCount: 1, purgedObjectCount: 0 }
    });
    const recycledUser = domainReplica().objects[gcUser.id];
    expect(recycledUser).toMatchObject({
      lifecycle: 'deleted',
      deletionKind: 'recycled-object',
      attributes: { isDeleted: [{ type: 'boolean', value: true }], isRecycled: [{ type: 'boolean', value: true }] }
    });
    expect(recycledUser.attributes.displayName).toBeUndefined();
    expect(recycledUser.attributes.description).toBeUndefined();
    const restoreRecycled = await gcEngine.execute(labId, 'server-02', runtimeId, 'object.restore', {
      objectId: gcUser.id,
      expectedRevision: state().directoryRevision
    }, 'corr-recycle-bin-gc-restore-recycled', gcAdminContext);
    expect(restoreRecycled).toMatchObject({ ok: false, error: { code: 'DIRECTORY_RECYCLE_BIN_DISABLED' } });

    gcNow = now + 120 * 24 * 60 * 60 * 1000;
    gcAdminContext = await authenticateGcUser('Administrator', 'Hosted-Test-Local!2026');
    const purged = await runGc(gcAdminContext);
    expect(purged).toMatchObject({
      ok: true,
      result: { recycledObjectCount: 0, purgedObjectCount: 1 }
    });
    expect(domainReplica().objects[gcUser.id]).toBeUndefined();
    expect(domainReplica().purgedObjectIds).toContain(gcUser.id);
  });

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
    const protocol = new DnsServiceEngine(repository as unknown as LabRepository, network, () => now);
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

  it('joins a member machine through authorized enablement, Netlogon and password rotation', async () => {
    await activateDirectoryWriter();
    const state = () => repository.lab.runtimeState;
    const dc = Object.values(state().domainControllers)[0];
    const domain = state().domains[dc.domainId];
    state().machineCapabilities['server-02'].installedRoles.push('DNS');
    state().machineCapabilities['server-02'].windowsServices = { NTDS: 'running', DNS: 'running', Netlogon: 'running', Kdc: 'running' };
    const network = new NetworkEngine(repository as unknown as LabRepository, () => now);
    const protocol = new DnsServiceEngine(repository as unknown as LabRepository, network, () => now);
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
    const trustVault = new MachineTrustVault(new IndexedDbMachineTrustStorage(new IDBFactory()));
    const join = new DomainJoinEngine(repository as unknown as LabRepository,
      new CldapDcLocator(new DcLocatorEngine(protocol), new CldapEngine(repository as unknown as LabRepository, network)),
      auth, trustVault, () => now, () => 'MEMBER01');
    const preflight = () => join.preflight(labId, 'server-01', clientRuntimeId, { domainDnsName: domain.dnsName });
    const status = () => join.status(labId, 'server-01', clientRuntimeId, {});
    expect(await status()).toMatchObject({ ok: true, result: { kind: 'workgroup', joined: false } });
    const preflightResult=await preflight();
    expect(preflightResult).toMatchObject({ ok: true, result: { readyForPreparation: true, readyForJoin: false, domainGuid: domain.domainGuid } });
    const selected=(preflightResult as any).result.selected;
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
    if (!result.ok) throw new Error('Domain Join preparation failed: ' + JSON.stringify(result));
    expect(result).toMatchObject({ ok: true, result: { kind: 'account-provisioned', computerName: 'MEMBER01',
      joined: false, trustEstablished: false, secureChannel: 'not-established', domainId: domain.id, directoryRevision: revision + 1 } });
    expect(await status()).toMatchObject({ ok: true, result: { kind: 'account-provisioned', computerName: 'MEMBER01',
      joined: false, trustEstablished: false } });
    const pending = state().machines['server-01'].domainMembership!;
    expect(pending.computerName).toBe('MEMBER01');
    const replica = Object.values(state().directoryReplicas).find(r => r.partitionId === domain.namingContextPartitionId)!;
    const account = replica.objects[pending.computerObjectId];
    expect(account).toMatchObject({ lifecycle: 'live', attributes: {
      sAMAccountName: [{ type: 'string', value: 'MEMBER01$' }], dNSHostName: [{ type: 'string', value: 'member01.corp.example.test' }],
      userAccountControl: [{ type: 'integer', value: 4098 }], primaryGroupID: [{ type: 'integer', value: 515 }]
    }, machineTrustRef: { endpoint: 'dc', generation: 1 } });
    expect(account.credentialRef).toBeUndefined();
    expect(pending.machineTrustRef).toMatchObject({ endpoint: 'member', pairId: account.machineTrustRef!.pairId, generation: 1 });
    const scope = { labId, domainId: domain.id, domainControllerId: dc.id, machineId: 'server-01' };
    const serialize = (v: Uint8Array) => [...v].join(',');
    const memberMaterial = await trustVault.withPassword(scope, 'member', pending.machineTrustRef!, serialize);
    const dcMaterial = await trustVault.withPassword(scope, 'dc', account.machineTrustRef!, serialize);
    expect(memberMaterial).not.toBeNull();
    expect(memberMaterial).toBe(dcMaterial);
    expect(secretStorage.records.size).toBe(baseline);
    expect(JSON.stringify(result)).not.toContain(account.machineTrustRef!.id);
    expect(JSON.stringify(result)).not.toContain(pending.machineTrustRef!.id);
    expect(JSON.stringify(await status())).not.toContain(pending.machineTrustRef!.pairId);
    expect(JSON.stringify(repository.lab)).not.toContain(adminPassword);
    expect(LabRecordSchema.parse(repository.lab).runtimeState.machines['server-01'].domainMembership).toEqual(pending);
    const broken = structuredClone(repository.lab);
    broken.runtimeState.directoryReplicas[replica.id].objects[account.id].lifecycle = 'deleted';
    expect(LabRecordSchema.safeParse(broken).success).toBe(false);
    const mismatched = structuredClone(repository.lab);
    mismatched.runtimeState.machines['server-01'].domainMembership!.machineTrustRef!.generation += 1;
    expect(LabRecordSchema.safeParse(mismatched).success).toBe(false);
    // The real writable Domain NC account is resolved by stable IDs and
    // credential generation, but is deliberately disabled and cannot authenticate.
    const peer = { ...scope, runtimeId: clientRuntimeId, dcRuntimeId: runtimeId, computerName: 'MEMBER01' };
    const resolved = resolveDirectoryNetlogonAccount(repository.lab, peer);
    expect(resolved).toMatchObject({ computerObjectId:account.id, accountName:'MEMBER01$', enabled:false, reference:account.machineTrustRef });
    expect(resolveDirectoryNetlogonAccount(repository.lab, {...peer,runtimeId:'stale-runtime'})).toBeNull();
    expect(resolveDirectoryNetlogonAccount(mismatched,peer)).toBeNull();
    if(!resolved)throw new Error('Canonical prepared account is missing.');
    const registry=new RpcEndpointRegistry();
    const unregister=await registerDirectoryNetlogonEndpoint(registry,repository as unknown as LabRepository,trustVault,{
      labId,domainControllerId:dc.id,machineId:'server-02',interfaceId:'nic-server-02',address:'192.168.10.11',port:49160
    },()=>now,undefined,()=>'MEMBER01');
    const rpc=new RpcEngine(network,registry);
    let nrpcSequence=0;
    const nrpc=()=>negotiateNetlogonRpc(rpc,trustVault,scope,pending.machineTrustRef!,{
      address:'192.168.10.11',port:49160,primaryName:'\\\\SERVER02'
    },'MEMBER01',resolved.accountRid,'canonical-nrpc-'+(++nrpcSequence),()=>now);
    const beforeNrpc=state().directoryRevision;
    expect(await nrpc()).toMatchObject({ok:false,error:{code:'NRPC_CHALLENGE_REJECTED',status:NTSTATUS.STATUS_NO_TRUST_SAM_ACCOUNT}});
    expect(state().directoryRevision).toBe(beforeNrpc);
    expect(await status()).toMatchObject({ok:true,result:{kind:'account-provisioned',joined:false,trustEstablished:false}});
    state().machineCapabilities['server-02'].windowsServices.Netlogon='stopped';
    expect(await nrpc()).toMatchObject({ok:false,error:{code:'RPC_ENDPOINT_UNAVAILABLE'}});
    state().machineCapabilities['server-02'].windowsServices.Netlogon='running';
    // Account enablement is a separate, credentialed Domain Admin operation.
    const enableArgs={domainDnsName:domain.dnsName,expectedDomainGuid:domain.domainGuid,
      expectedRevision:state().directoryRevision,username:'CORP\\Administrator',password:adminPassword};
    expect(await join.enableAccount(labId,'server-01',clientRuntimeId,{...enableArgs,password:'Wrong-Password!2026'}))
      .toMatchObject({ok:false,error:{code:'INVALID_CREDENTIALS'}});
    expect(await join.enableAccount(labId,'server-01',clientRuntimeId,{...enableArgs,expectedRevision:enableArgs.expectedRevision-1}))
      .toMatchObject({ok:false,error:{code:'DIRECTORY_REVISION_CONFLICT'}});
    expect(state().directoryRevision).toBe(enableArgs.expectedRevision);
    const beforeAclCheck=structuredClone(repository.lab);
    const protectedLab=structuredClone(beforeAclCheck);
    const pendingReplica=Object.values(state().directoryReplicas).find(r=>r.partitionId===domain.namingContextPartitionId)!;
    const pendingAccount=pendingReplica.objects[state().machines['server-01'].domainMembership!.computerObjectId];
    const protectedReplica=Object.values(protectedLab.runtimeState.directoryReplicas)
      .find(r=>r.partitionId===domain.namingContextPartitionId)!;
    const protectedDescriptor=protectedReplica.securityDescriptors[pendingAccount.securityDescriptorId!];
    protectedDescriptor.dacl.unshift({
      aceType:'deny',trusteeSid:domain.domainSid+'-512',accessMask:0x20,
      objectTypeGuid:'bf967a68-0de6-11d0-a285-00aa003049e2',
      inheritanceFlags:[],propagationFlags:[],inherited:false
    });
    repository.lab=LabRecordSchema.parse(protectedLab);
    expect(await join.enableAccount(labId,'server-01',clientRuntimeId,enableArgs,'corr-enable-denied-by-dacl'))
      .toMatchObject({ok:false,error:{code:'DIRECTORY_NOT_AUTHORIZED'}});
    expect(state().directoryRevision).toBe(enableArgs.expectedRevision);
    repository.lab=beforeAclCheck;
    // Use the already-validated CLDAP result so the concurrent writes race
    // at the Lab transaction boundary, not on independent DNS/ARP side effects.
    const stableJoin=new DomainJoinEngine(repository as unknown as LabRepository,
      {locate:async()=>({ok:true,result:{selected}})} as any,auth,trustVault,()=>now,()=>'MEMBER01');
    const concurrentEnable=await Promise.all([
      stableJoin.enableAccount(labId,'server-01',clientRuntimeId,enableArgs,'corr-enable-concurrent-a'),
      stableJoin.enableAccount(labId,'server-01',clientRuntimeId,enableArgs,'corr-enable-concurrent-b')
    ]);
    expect(concurrentEnable.filter(value=>value.ok)).toHaveLength(1);
    expect(concurrentEnable.filter(value=>!value.ok)).toHaveLength(1);
    const currentJoinArgs={...enableArgs,expectedRevision:state().directoryRevision};
    expect(await join.join(rpc,49160,labId,'server-01',clientRuntimeId,
      {...currentJoinArgs,expectedRevision:currentJoinArgs.expectedRevision-1},'corr-stale-join-retry'))
      .toMatchObject({ok:false,error:{code:'DIRECTORY_REVISION_CONFLICT'}});
    const joined=await join.join(rpc,49160,labId,'server-01',clientRuntimeId,currentJoinArgs,'corr-full-domain-join');
    if(!joined.ok)throw new Error('Domain Join failed: '+JSON.stringify(joined));
    expect(joined).toMatchObject({ok:true,result:{kind:'account-provisioned',phase:'joined',
      accountEnabled:true,secureChannelState:'established',joined:true,trustEstablished:true}});
    // Dynamic DNS registration publishes the joined member's A record in the
    // AD-integrated zone, resolvable through the real DNS service path.
    const memberZone = Object.values(state().directoryReplicas)
      .flatMap(replica => Object.values(replica.dnsZones || {}))
      .find(zone => zone.name === domain.dnsName + '.')!;
    expect(memberZone.records).toContainEqual(expect.objectContaining({
      ownerName: 'member01', type: 'A', data: { address: '192.168.10.10' }
    }));
    expect(await protocol.resolveDns(labId, 'server-01', { name: 'member01.corp.example.test', type: 'A' }))
      .toMatchObject({ ok: true, result: { responseCode: 0, answers: [
        expect.objectContaining({ type: 'A', data: { address: '192.168.10.10' } })
      ] } });

    // A second writable DC is promoted from a joined member, not from a
    // workgroup Machine or an untrusted/prepared Computer account.
    state().machineCapabilities['server-01'].installedRoles = ['AD-Domain-Services'];
    const promotionPreflight = () => engine.execute(
      labId, 'server-01', clientRuntimeId, 'dc.join.preflight', { sourceDcId: dc.id }
    );
    const beforePromotionPreflight = structuredClone(repository.lab);
    const promotionPlan = await promotionPreflight();
    expect(promotionPlan).toMatchObject({
      ok: true,
      result: {
        mode: 'promote-additional-dc',
        sourceDomainController: { id: dc.id, machineId: 'server-02' },
        targetMachine: {
          machineId: 'server-01', computerName: 'MEMBER01',
          fqdn: 'member01.corp.example.test', selectedDnsServer: '192.168.10.11'
        },
        computerAccount: { objectId: state().machines['server-01'].domainMembership!.computerObjectId,
          userAccountControl: 4096, machineTrustGeneration: 1 },
        site: { name: 'Default-First-Site-Name' },
        replicationPlan: expect.arrayContaining([
          expect.objectContaining({ kind: 'schema' }),
          expect.objectContaining({ kind: 'configuration' }),
          expect.objectContaining({ kind: 'domain' })
        ])
      }
    });
    expect(repository.lab).toEqual(beforePromotionPreflight);

    // A same-Forest sibling Domain NC must not be cloned as a writable
    // replica when promoting another DC in this Domain.
    const foreignPartitionId = 'partition-other-domain-test';
    state().directoryPartitions[foreignPartitionId] = {
      id: foreignPartitionId, forestId: domain.forestId,
      domainId: 'domain-other-test', kind: 'domain',
      namingContextDn: 'DC=eu,DC=corp,DC=example,DC=test',
      rootObjectId: 'object-other-test'
    };
    const withOtherDomain = await promotionPreflight();
    expect(withOtherDomain).toMatchObject({ ok: true, result: {
      replicationPlan: expect.arrayContaining([
        expect.objectContaining({ partitionId: domain.namingContextPartitionId })
      ])
    } });
    if (!withOtherDomain.ok) throw new Error('Expected domain-scoped promotion plan.');
    expect((withOtherDomain.result as { replicationPlan: Array<{ partitionId: string }> })
      .replicationPlan.map(item => item.partitionId)).not.toContain(foreignPartitionId);
    delete state().directoryPartitions[foreignPartitionId];

    // A sibling DomainDnsZones NC is not a replication source for this
    // Domain's DC, while this Domain's and forest-wide DNS NCs are.
    const foreignDnsPartitionId = 'partition-other-domain-dns-test';
    state().directoryPartitions[foreignDnsPartitionId] = {
      id: foreignDnsPartitionId, forestId: domain.forestId,
      domainId: 'domain-other-test', kind: 'application',
      namingContextDn: 'DC=DomainDnsZones,DC=eu,DC=corp,DC=example,DC=test',
      rootObjectId: 'object-other-domain-dns-test'
    };
    const domainDnsPlan = await promotionPreflight();
    expect(domainDnsPlan).toMatchObject({ ok: true, result: {
      replicationPlan: expect.arrayContaining([
        expect.objectContaining({ kind: 'application' }),
        expect.objectContaining({ kind: 'domain', partitionId: domain.namingContextPartitionId })
      ])
    } });
    if (!domainDnsPlan.ok) throw new Error('Expected current-domain DNS application NC replication.');
    expect((domainDnsPlan.result as { replicationPlan: Array<{ partitionId: string }> })
      .replicationPlan.map(item => item.partitionId)).not.toContain(foreignDnsPartitionId);
    delete state().directoryPartitions[foreignDnsPartitionId];

    const targetNetworkNics = Object.values(state().machineNetworks['server-01'].interfaces)
      .filter(item => item.adminState === 'up');
    const targetDns = targetNetworkNics.map(item => ({ item, dnsServers: [...item.dnsServers] }));
    for (const item of targetNetworkNics) item.dnsServers = [];
    expect(await promotionPreflight()).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_DNS_NOT_CONFIGURED' }
    });
    for (const saved of targetDns) saved.item.dnsServers = saved.dnsServers;

    const sourceKdcState = state().machineCapabilities['server-02'].windowsServices.Kdc;
    state().machineCapabilities['server-02'].windowsServices.Kdc = 'stopped';
    expect(await promotionPreflight()).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_DC_SOURCE_UNAVAILABLE' }
    });
    state().machineCapabilities['server-02'].windowsServices.Kdc = sourceKdcState;

    const joinedMembership=state().machines['server-01'].domainMembership!;
    const enabledReplica=Object.values(state().directoryReplicas).find(r=>r.partitionId===domain.namingContextPartitionId)!;
    const enabledAccount=enabledReplica.objects[joinedMembership.computerObjectId];
    expect(enabledAccount.attributes.userAccountControl).toEqual([{type:'integer',value:4096}]);
    expect(enabledReplica.attributeReplicationMetadata[enabledAccount.id+':useraccountcontrol']).toMatchObject({
      version:2,originatingChangeTime:now,originatingUsn:enabledAccount.usnChanged
    });
    const enableEvents=state().directoryEvents.filter(event=>event.type==='directory.domain-join.account-enabled');
    expect(enableEvents.at(-1)).toMatchObject({
      actorSid:domain.domainSid+'-500',
      payload:{computerObjectId:enabledAccount.id,previousUserAccountControl:4098,userAccountControl:4096}
    });
    const enabledResolved=resolveDirectoryNetlogonAccount(repository.lab,peer);
    expect(enabledResolved).toMatchObject({computerObjectId:enabledAccount.id,enabled:true});
    if(!enabledResolved)throw new Error('Enabled Computer account could not be resolved.');
    expect(await nrpc()).toMatchObject({ok:true,result:{mutualAuthentication:true,accountRid:resolved.accountRid}});
    expect(await status()).toMatchObject({ok:true,result:{phase:'joined',accountEnabled:true,
      secureChannelState:'established',joined:true,trustEstablished:true}});
    const idempotentJoin=await join.join(rpc,49160,labId,'server-01',clientRuntimeId,
      {...currentJoinArgs,expectedRevision:currentJoinArgs.expectedRevision-1},'corr-idempotent-join');
    expect(idempotentJoin).toMatchObject({ok:true,result:{phase:'joined',joined:true,trustEstablished:true}});
    const wrongDomainGuid=domain.domainGuid.replace(/^[0-9a-f]/i,value=>value.toLowerCase()==='0'?'1':'0');
    expect(await join.join(rpc,49160,labId,'server-01',clientRuntimeId,
      {...currentJoinArgs,expectedDomainGuid:wrongDomainGuid},'corr-wrong-domain-join'))
      .toMatchObject({ok:false,error:{code:'DOMAIN_JOIN_DC_UNAVAILABLE'}});
    const oldMemberRef=joinedMembership.machineTrustRef!;
    const oldDcRef=enabledAccount.machineTrustRef!;
    const stalePassword=new Uint8Array(128);for(let i=0;i<64;i++)stalePassword[i*2]=0x65;
    const stalePair=await trustVault.rotatePair(scope,{member:oldMemberRef,dc:oldDcRef},stalePassword);
    const staleMemberLab=structuredClone(repository.lab);
    staleMemberLab.runtimeState.machines['server-01'].domainMembership!.machineTrustRef={
      ...oldMemberRef,id:'raced-member-reference'
    };
    const staleMemberBefore=structuredClone(staleMemberLab);
    expect(rotateDomainJoinMachineTrust(staleMemberLab,'server-01',
      {member:oldMemberRef,dc:oldDcRef},stalePair,domain.domainSid+'-500','corr-stale-member-rotation',now))
      .toMatchObject({ok:false,error:{code:'DIRECTORY_REVISION_CONFLICT'}});
    expect(staleMemberLab).toEqual(staleMemberBefore);
    const staleDcLab=structuredClone(repository.lab);
    staleDcLab.runtimeState.directoryReplicas[enabledReplica.id].objects[enabledAccount.id].machineTrustRef={
      ...oldDcRef,id:'raced-dc-reference'
    };
    const staleDcBefore=structuredClone(staleDcLab);
    expect(rotateDomainJoinMachineTrust(staleDcLab,'server-01',
      {member:oldMemberRef,dc:oldDcRef},stalePair,domain.domainSid+'-500','corr-stale-dc-rotation',now))
      .toMatchObject({ok:false,error:{code:'DIRECTORY_REVISION_CONFLICT'}});
    expect(staleDcLab).toEqual(staleDcBefore);
    expect(await trustVault.deletePair(scope,stalePair)).toBe(true);
    expect(await trustVault.withPassword(scope,'member',stalePair.member,()=>true)).toBeNull();
    expect(await trustVault.withPassword(scope,'dc',stalePair.dc,()=>true)).toBeNull();
    stalePassword.fill(0);
    const channelResult=await establishNetlogonSecureChannel(rpc,trustVault,scope,oldMemberRef,{
      address:'192.168.10.11',port:49160,primaryName:'\\\\SERVER02'
    },{netbiosDomainName:'CORP',netbiosComputerName:'MEMBER01',dnsDomainName:'corp.example.test',
      dnsHostName:'member01.corp.example.test'},'MEMBER01',resolved.accountRid,'password-rotation-channel',()=>now);
    if(!channelResult.ok)throw new Error(JSON.stringify(channelResult));
    const newPassword=new Uint8Array(128);for(let i=0;i<64;i++)newPassword[i*2]=0x64;
    await channelResult.result.setMachinePassword(newPassword,'\\\\SERVER02','password-rotation-e2e');
    const rotatedMembership=state().machines['server-01'].domainMembership!;
    const rotatedReplica=Object.values(state().directoryReplicas).find(r=>r.partitionId===domain.namingContextPartitionId)!;
    const rotatedAccount=rotatedReplica.objects[rotatedMembership.computerObjectId];
    const rotatedResolved=resolveDirectoryNetlogonAccount(repository.lab,peer);
    expect(rotatedResolved).not.toBeNull();
    expect(sameNetlogonAccountGeneration(enabledResolved,rotatedResolved)).toBe(false);
    expect(sameNetlogonAccountGeneration(rotatedResolved,rotatedResolved)).toBe(true);
    const oldGrant={memberTrustReferenceId:enabledResolved.memberReference.id,
      dcTrustReferenceId:enabledResolved.reference.id,machineTrustPairId:enabledResolved.reference.pairId,
      machineTrustGeneration:enabledResolved.reference.generation};
    expect(netlogonGrantMatchesAccount(oldGrant,enabledResolved)).toBe(true);
    expect(netlogonGrantMatchesAccount(oldGrant,rotatedResolved)).toBe(false);
    expect(sameNetlogonAccountGeneration(
      {...rotatedResolved!,memberReference:{...rotatedResolved!.memberReference,id:'stale-member-ref'}},
      rotatedResolved
    )).toBe(false);
    expect(rotatedMembership.machineTrustRef).toMatchObject({endpoint:'member',generation:2});
    expect(rotatedMembership.phase).toBe('account-enabled');
    expect(rotatedMembership.secureChannelState).toBe('not-established');
    expect(rotatedAccount.machineTrustRef).toMatchObject({endpoint:'dc',generation:2});
    expect(await trustVault.withPassword(scope,'member',rotatedMembership.machineTrustRef!,value=>[...value].join(',')))
      .toBe([...newPassword].join(','));
    expect(await trustVault.withPassword(scope,'member',oldMemberRef,value=>value.length)).toBeNull();
    const rebuilt=await join.establishSecureChannel(rpc,49160,labId,'server-01',clientRuntimeId,
      {domainDnsName:domain.dnsName},'password-rotation-rebuild');
    if(!rebuilt.ok)throw new Error(JSON.stringify(rebuilt));
    expect(rebuilt).toMatchObject({ok:true,result:{kind:'account-provisioned',phase:'joined',
      secureChannelState:'established',joined:true,trustEstablished:true}});
    expect(await status()).toMatchObject({ok:true,result:{phase:'joined',
      secureChannelState:'established',joined:true,trustEstablished:true}});
    newPassword.fill(0);
    const leaveArgs = {
      domainDnsName: domain.dnsName, expectedDomainGuid: domain.domainGuid,
      expectedRevision: state().directoryRevision,
      username: 'CORP\\Administrator', password: adminPassword
    };
    expect(await join.leave(labId, 'server-01', clientRuntimeId,
      { ...leaveArgs, password: 'Wrong-Password!2026' }, 'corr-leave-invalid-credentials'))
      .toMatchObject({ ok: false, error: { code: 'INVALID_CREDENTIALS' } });
    expect(await join.leave(labId, 'server-01', clientRuntimeId,
      { ...leaveArgs, expectedRevision: leaveArgs.expectedRevision - 1 }, 'corr-leave-stale-revision'))
      .toMatchObject({ ok: false, error: { code: 'DIRECTORY_REVISION_CONFLICT' } });
    const left = await join.leave(labId, 'server-01', clientRuntimeId, leaveArgs, 'corr-domain-leave');
    if (!left.ok) throw new Error('Domain Leave failed: ' + JSON.stringify(left));
    expect(left).toMatchObject({ ok: true, result: {
      kind: 'workgroup', joined: false, trustEstablished: false,
      computerAccountRetained: true, computerAccountUserAccountControl: 4098
    } });
    expect(state().machines['server-01'].domainMembership).toBeUndefined();
    expect(await status()).toMatchObject({ ok: true, result: { kind: 'workgroup', joined: false } });
    const leftAccount = state().directoryReplicas[enabledReplica.id].objects[enabledAccount.id];
    expect(leftAccount).toMatchObject({ lifecycle: 'live', attributes: {
      userAccountControl: [{ type: 'integer', value: 4098 }]
    } });
    expect(leftAccount.machineTrustRef).toBeUndefined();
    expect(leftAccount.credentialRef).toBeUndefined();
    expect(state().directoryReplicas[enabledReplica.id].attributeReplicationMetadata[enabledAccount.id + ':useraccountcontrol'])
      .toMatchObject({ version: 3, originatingChangeTime: now });
    expect(resolveDirectoryNetlogonAccount(repository.lab, peer)).toBeNull();
    expect(await trustVault.withPassword(scope, 'member', rotatedMembership.machineTrustRef!, value => value.length)).toBeNull();

    // Rejoin reuses the retained disabled Computer object instead of creating
    // a duplicate object or allocating a second RID.
    const rejoinArgs = { ...enableArgs, expectedRevision: state().directoryRevision };
    const rejoinedPreparation = await join.prepare(labId, 'server-01', clientRuntimeId, rejoinArgs, 'corr-domain-rejoin-prepare');
    if (!rejoinedPreparation.ok) throw new Error('Domain rejoin preparation failed: ' + JSON.stringify(rejoinedPreparation));
    expect(rejoinedPreparation.result).toMatchObject({ computerObjectId: enabledAccount.id, phase: 'account-provisioned' });
    const reuseEvent = state().directoryEvents.find(event =>
      event.type === 'directory.domain-join.account-provisioned' &&
      event.payload.computerObjectId === enabledAccount.id && event.payload.reusedExistingAccount === true);
    expect(reuseEvent).toBeDefined();
    const rejoinEnableArgs = { ...enableArgs, expectedRevision: state().directoryRevision };
    expect(await join.enableAccount(labId, 'server-01', clientRuntimeId, rejoinEnableArgs, 'corr-domain-rejoin-enable'))
      .toMatchObject({ ok: true });
    const rejoinArgsFinal = { ...rejoinEnableArgs, expectedRevision: state().directoryRevision };
    const rejoined = await join.join(rpc, 49160, labId, 'server-01', clientRuntimeId, rejoinArgsFinal, 'corr-domain-rejoin');
    if (!rejoined.ok) throw new Error('Domain rejoin failed: ' + JSON.stringify(rejoined));
    expect(rejoined).toMatchObject({ ok: true, result: { phase: 'joined', secureChannelState: 'established', joined: true } });
    expect(state().directoryReplicas[enabledReplica.id].objects[enabledAccount.id].attributes.userAccountControl)
      .toEqual([{ type: 'integer', value: 4096 }]);
    unregister();
    expect(await prepare({ expectedRevision: state().directoryRevision })).toMatchObject({ ok: false, error: { code: 'DOMAIN_JOIN_ALREADY_JOINED' } });
    expect(await join.status(labId, 'server-01', 'wrong-runtime', {})).toMatchObject({ ok: false });
    expect((await auth.authenticate(labId, 'server-01', clientRuntimeId, 'Administrator', adminPassword)).ok).toBe(false);
    const login = await auth.authenticate(labId, 'server-02', runtimeId, 'Administrator', adminPassword);
    if (!login.ok) throw new Error(JSON.stringify(login));
    const context = auth.getContext(login.session.sessionId, labId, 'server-02', runtimeId);
    if (!context) throw new Error('Missing administrator session.');
    expect(await engine.execute(labId, 'server-02', runtimeId, 'object.delete',
      { objectId: account.id, expectedRevision: state().directoryRevision }, 'corr-protected', context)).toMatchObject({ ok: false, error: { code: 'DIRECTORY_OBJECT_PROTECTED' } });

    // Promotion consumes the existing joined machine account and seeds every
    // Forest Naming Context from the source DC after the source-side changes.
    const forest = state().forests[domain.forestId];
    const finalPromotionPlan = await promotionPreflight();
    expect(finalPromotionPlan).toMatchObject({ ok: true, result: { mode: 'promote-additional-dc' } });
    const promotionRevision = state().directoryRevision;
    const promotionArguments = {
      sourceDcId: dc.id, expectedRevision: promotionRevision,
      dsrmPassword: 'Second-DC-DSRM!2026'
    };
    const beforeUnauthenticatedPromotion = structuredClone(repository.lab);
    expect(await engine.execute(labId, 'server-01', clientRuntimeId, 'dc.promote',
      promotionArguments, 'corr-promote-unauthorized')).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' }
    });
    expect(repository.lab).toEqual(beforeUnauthenticatedPromotion);
    expect(await engine.execute(labId, 'server-01', clientRuntimeId, 'dc.promote',
      { ...promotionArguments, expectedRevision: promotionRevision - 1 },
      'corr-promote-stale-revision', context)).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_REVISION_CONFLICT' }
    });
    expect(repository.lab).toEqual(beforeUnauthenticatedPromotion);

    const promoted = await engine.execute(labId, 'server-01', clientRuntimeId, 'dc.promote',
      promotionArguments, 'corr-promote-second-dc', context);
    if (!promoted.ok) throw new Error('Additional DC promotion failed: ' + JSON.stringify(promoted));
    const secondDc = state().domainControllers['dc-server-01'];
    expect(secondDc).toMatchObject({
      machineId: 'server-01', domainId: domain.id, promotionState: 'provisioning',
      ntdsServiceState: 'stopped', isGlobalCatalog: true
    });
    expect(Object.keys(state().domainControllers)).toHaveLength(2);
    const resumedForest = await engine.execute(labId, 'server-02', runtimeId, 'forest.preflight', {
      domainDnsName: 'corp.example.test', netbiosName: 'CORP', functionalLevel: 'WindowsServer2016'
    });
    expect(resumedForest).toMatchObject({
      ok: true, result: { mode: 'resume', domainController: { id: dc.id } }
    });

    const sourceDomainReplicaSnapshot = Object.values(state().directoryReplicas).find(item =>
      item.domainControllerId === dc.id && item.partitionId === domain.namingContextPartitionId)!;
    const secondDomainReplica = Object.values(state().directoryReplicas).find(item =>
      item.domainControllerId === secondDc.id && item.partitionId === domain.namingContextPartitionId)!;
    const promotedComputer = sourceDomainReplicaSnapshot.objects[joinedMembership.computerObjectId];
    expect(promotedComputer).toMatchObject({
      distinguishedName: expect.stringContaining('OU=Domain Controllers'),
      attributes: {
        userAccountControl: [{ type: 'integer', value: 8192 }],
        primaryGroupID: [{ type: 'integer', value: 516 }]
      }
    });
    expect(promotedComputer.attributes.servicePrincipalName.map(value => value.value)).toEqual(
      expect.arrayContaining([
        'HOST/MEMBER01', 'HOST/member01.corp.example.test',
        'LDAP/member01.corp.example.test', 'GC/member01.corp.example.test'
      ])
    );
    expect(secondDomainReplica.objects[promotedComputer.id]).toMatchObject({
      objectGuid: promotedComputer.objectGuid, objectSid: promotedComputer.objectSid,
      distinguishedName: promotedComputer.distinguishedName, attributes: promotedComputer.attributes
    });

    const sourceConfigurationReplica = Object.values(state().directoryReplicas).find(item =>
      item.domainControllerId === dc.id && item.partitionId === forest.configurationPartitionId)!;
    const secondConfigurationReplica = Object.values(state().directoryReplicas).find(item =>
      item.domainControllerId === secondDc.id && item.partitionId === forest.configurationPartitionId)!;
    const secondServer = secondConfigurationReplica.objects[secondDc.serverObjectId];
    const secondNtds = secondConfigurationReplica.objects[secondDc.ntdsSettingsObjectId];
    expect(secondServer).toMatchObject({
      rdnValue: 'MEMBER01',
      attributes: { serverReference: [{ type: 'string', value: promotedComputer.distinguishedName }] }
    });
    expect(secondNtds).toMatchObject({ rdnValue: 'NTDS Settings', parentId: secondServer.id });
    expect(sourceConfigurationReplica.objects[secondDc.serverObjectId]).toMatchObject({
      objectGuid: secondServer.objectGuid, distinguishedName: secondServer.distinguishedName,
      attributes: secondServer.attributes
    });

    const sourceForestReplicas = Object.values(state().directoryReplicas)
      .filter(item => item.domainControllerId === dc.id);
    const secondForestReplicas = Object.values(state().directoryReplicas)
      .filter(item => item.domainControllerId === secondDc.id);
    // Copy all eligible NCs, including ForestDnsZones / DomainDnsZones.
    // The other Domain's writable Domain NC must never be copied.
    const eligiblePartitionIds = Object.values(state().directoryPartitions)
      .filter(partition => partition.forestId === forest.id
        && (partition.id === forest.schemaPartitionId
          || partition.id === forest.configurationPartitionId
          || (partition.kind === 'domain' && partition.domainId === domain.id)
          || (partition.kind === 'application' && (!partition.domainId || partition.domainId === domain.id))))
      .map(partition => partition.id);
    expect(new Set(secondForestReplicas.map(replica => replica.partitionId)))
      .toEqual(new Set(eligiblePartitionIds));
    expect(secondForestReplicas).toHaveLength(sourceForestReplicas.length);
    for (const replica of secondForestReplicas) {
      const sourceReplica = sourceForestReplicas.find(item => item.partitionId === replica.partitionId)!;
      expect(replica).toMatchObject({
        mode: 'writable',
        invocationId: secondForestReplicas[0].invocationId,
        upToDatenessVector: { [sourceReplica.invocationId]: sourceReplica.highestCommittedUsn }
      });
      expect(replica.invocationId).not.toBe(sourceReplica.invocationId);
    }
    expect(state().sysvolReplicas[secondDc.id].files).toEqual(state().sysvolReplicas[dc.id].files);
    expect(LabRecordSchema.parse(repository.lab).runtimeState.domainControllers['dc-server-01']).toEqual(secondDc);
    expect(JSON.stringify(repository.lab)).not.toContain('Second-DC-DSRM!2026');

    state().machineCapabilities['server-01'].windowsServices = {
      NTDS: 'running', Netlogon: 'running', Kdc: 'running'
    };
    const activatedSecondDc = await engine.execute(labId, 'server-01', clientRuntimeId,
      'dc.activate', { domainControllerId: secondDc.id }, 'corr-activate-second-dc');
    expect(activatedSecondDc).toMatchObject({
      ok: true, result: { promotionState: 'active', ntdsServiceState: 'running' }
    });
    const secondDcTrust = resolveDirectoryNetlogonAccount(repository.lab, peer);
    expect(secondDcTrust).toMatchObject({
      computerObjectId: joinedMembership.computerObjectId,
      accountName: 'MEMBER01$', enabled: true
    });

    const secondDcLogin = await auth.authenticate(
      labId, 'server-01', clientRuntimeId, 'Administrator', adminPassword, secondDc.id
    );
    if (!secondDcLogin.ok) throw new Error('Second DC could not authenticate a Domain Admin: ' + JSON.stringify(secondDcLogin));
    const secondDcContext = auth.getContext(
      secondDcLogin.session.sessionId, labId, 'server-01', clientRuntimeId
    );
    expect(secondDcContext?.domainControllerId).toBe(secondDc.id);
    expect(secondDcContext?.tokenSids).toContain(domain.domainSid + '-512');
    if (!secondDcContext) throw new Error('Missing second DC administrator context.');

    state().machineCapabilities['server-01'].installedRoles.push('DNS');
    state().machineCapabilities['server-01'].windowsServices.DNS = 'running';
    expect(await protocol.manageDns(labId, 'server-01', 'dns.service.sync', undefined,
      { installed: true, status: 'running' })).toMatchObject({ ok: true });
    const secondDnsRegistration = await engine.execute(labId, 'server-01', clientRuntimeId,
      'dc.dns.register', {
        domainControllerId: secondDc.id, expectedRevision: state().directoryRevision
      }, 'corr-register-second-dc-dns');
    expect(secondDnsRegistration).toMatchObject({
      ok: true, result: { fqdn: 'member01.corp.example.test.' }
    });
    const domainDnsPartition = Object.values(state().directoryPartitions).find(item =>
      item.namingContextDn === 'DC=DomainDnsZones,DC=corp,DC=example,DC=test')!;
    const sourceDnsReplica = Object.values(state().directoryReplicas).find(item =>
      item.domainControllerId === dc.id && item.partitionId === domainDnsPartition.id)!;
    const secondDnsReplica = Object.values(state().directoryReplicas).find(item =>
      item.domainControllerId === secondDc.id && item.partitionId === domainDnsPartition.id)!;
    const sourceDnsZone = Object.values(sourceDnsReplica.dnsZones || {})[0]!;
    const secondDnsZone = Object.values(secondDnsReplica.dnsZones || {})[0]!;
    expect(secondDnsZone.records).toEqual(sourceDnsZone.records);
    expect(secondDnsZone.records.filter(record => record.type === 'SRV' && record.ownerName === '_ldap._tcp')
      .map(record => (record.data as { target: string }).target).sort()).toEqual([
        'member01.corp.example.test.', 'server02.corp.example.test.'
      ]);
    expect(secondDnsZone.records.filter(record => record.type === 'A' && record.ownerName === '@')
      .map(record => (record.data as { address: string }).address).sort()).toEqual(['192.168.10.10', '192.168.10.11']);

    const drsUser = await createDirectoryObject('user', 'drs-user', {
      displayName: [{ type: 'string', value: 'DRS User v1' }]
    });
    const drsGroup = await createDirectoryObject('group', 'DRS-Readers');
    const addedMember = await engine.execute(labId, 'server-02', runtimeId, 'group.member.add', {
      groupId: drsGroup.id, memberId: drsUser.id,
      expectedRevision: state().directoryRevision
    }, 'corr-drs-add-member');
    expect(addedMember.ok).toBe(true);

    const sourceDomainReplica = () => Object.values(state().directoryReplicas).find(item =>
      item.domainControllerId === dc.id && item.partitionId === domain.namingContextPartitionId)!;
    const destinationDomainReplica = () => Object.values(state().directoryReplicas).find(item =>
      item.domainControllerId === secondDc.id && item.partitionId === domain.namingContextPartitionId)!;
    const syncDomain = (correlationId: string) => engine.execute(
      labId, 'server-01', clientRuntimeId, 'replica.sync', {
        sourceDcId: dc.id, partitionId: domain.namingContextPartitionId,
        expectedRevision: state().directoryRevision
      }, correlationId
    );
    const revisionBeforeStaleSync = state().directoryRevision;
    const sourceFactsForSync = state().machineCapabilities[dc.machineId];
    const destinationFactsForSync = state().machineCapabilities[secondDc.machineId];
    const sourceCapturedAt = sourceFactsForSync.capturedAt;
    sourceFactsForSync.capturedAt = now - 6 * 60_000;
    expect(await syncDomain('corr-drs-stale-source')).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_DC_SOURCE_UNAVAILABLE' }
    });
    sourceFactsForSync.capturedAt = sourceCapturedAt;
    const destinationCapturedAt = destinationFactsForSync.capturedAt;
    destinationFactsForSync.capturedAt = now - 6 * 60_000;
    expect(await syncDomain('corr-drs-stale-destination')).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_CAPABILITY_UNAVAILABLE' }
    });
    destinationFactsForSync.capturedAt = destinationCapturedAt;
    expect(state().directoryRevision).toBe(revisionBeforeStaleSync);

    const firstSync = await syncDomain('corr-drs-first-sync');
    expect(firstSync).toMatchObject({
      ok: true,
      result: {
        sourceDomainControllerId: dc.id,
        destinationDomainControllerId: secondDc.id,
        objectsApplied: expect.any(Number),
        linksAdded: 1
      }
    });
    expect(destinationDomainReplica().objects[drsUser.id]).toMatchObject({
      objectGuid: drsUser.objectGuid,
      attributes: { displayName: [{ type: 'string', value: 'DRS User v1' }] }
    });
    expect(destinationDomainReplica().objects[drsGroup.id]).toMatchObject({ objectGuid: drsGroup.objectGuid });
    expect(Object.values(destinationDomainReplica().linkedValues)).toEqual(expect.arrayContaining([
      expect.objectContaining({
        sourceObjectId: drsGroup.id, targetObjectId: drsUser.id, kind: 'member',
        originatingInvocationId: sourceDomainReplica().invocationId
      })
    ]));
    expect(destinationDomainReplica().objectReplicationMetadata[drsUser.id].originatingInvocationId)
      .toBe(sourceDomainReplica().invocationId);
    expect(destinationDomainReplica().objectReplicationMetadata[drsUser.id].localUsn)
      .toBe(destinationDomainReplica().objects[drsUser.id].usnChanged);
    expect(destinationDomainReplica().upToDatenessVector[sourceDomainReplica().invocationId])
      .toBe(sourceDomainReplica().highestCommittedUsn);

    const noOpSync = await syncDomain('corr-drs-no-op-sync');
    expect(noOpSync).toMatchObject({
      ok: true, result: { changed: false, objectsApplied: 0, attributesApplied: 0, linksAdded: 0, linksRemoved: 0 }
    });

    const departmentsOuResult = await engine.execute(labId, dc.machineId, runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: domain.rootObjectId,
      objectClass: 'organizationalUnit',
      rdnValue: 'Departments',
      attributes: {},
      expectedRevision: state().directoryRevision
    }, 'corr-drs-create-departments-ou');
    if (!departmentsOuResult.ok) throw new Error('Departments OU creation failed: ' + JSON.stringify(departmentsOuResult));
    const departmentsOu = departmentsOuResult.result as DirectoryObjectRecord;
    const peopleOuResult = await engine.execute(labId, dc.machineId, runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: domain.rootObjectId,
      objectClass: 'organizationalUnit',
      rdnValue: 'People',
      attributes: {},
      expectedRevision: state().directoryRevision
    }, 'corr-drs-create-people-ou');
    if (!peopleOuResult.ok) throw new Error('People OU creation failed: ' + JSON.stringify(peopleOuResult));
    const peopleOu = peopleOuResult.result as DirectoryObjectRecord;
    const nestedUserResult = await engine.execute(labId, dc.machineId, runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: peopleOu.id,
      objectClass: 'user',
      rdnValue: 'nested-child',
      attributes: { sAMAccountName: [{ type: 'string', value: 'nested-child' }] },
      expectedRevision: state().directoryRevision
    }, 'corr-drs-create-nested-child');
    if (!nestedUserResult.ok) throw new Error('Nested child creation failed: ' + JSON.stringify(nestedUserResult));
    const nestedUser = nestedUserResult.result as DirectoryObjectRecord;
    expect(await syncDomain('corr-drs-structural-seed')).toMatchObject({ ok: true });
    const sourceNestedUserUsn = sourceDomainReplica().objects[nestedUser.id].usnChanged;
    const sourceNestedUserMetadata = structuredClone(sourceDomainReplica().objectReplicationMetadata[nestedUser.id]);
    const destinationNestedUserUsn = destinationDomainReplica().objects[nestedUser.id].usnChanged;
    const destinationNestedUserMetadata = structuredClone(destinationDomainReplica().objectReplicationMetadata[nestedUser.id]);

    const renamedPeopleOu = await engine.execute(labId, dc.machineId, runtimeId, 'object.rename', {
      objectId: peopleOu.id,
      rdnValue: 'PeopleRenamed',
      expectedRevision: state().directoryRevision
    }, 'corr-drs-rename-people-ou');
    if (!renamedPeopleOu.ok) throw new Error('People OU rename failed: ' + JSON.stringify(renamedPeopleOu));
    expect(sourceDomainReplica().objects[nestedUser.id].distinguishedName)
      .toBe('CN=nested-child,OU=PeopleRenamed,DC=corp,DC=example,DC=test');

    const movedPeopleOu = await engine.execute(labId, secondDc.machineId, clientRuntimeId, 'object.move', {
      objectId: peopleOu.id,
      newParentId: departmentsOu.id,
      expectedRevision: state().directoryRevision
    }, 'corr-drs-move-people-ou', secondDcContext);
    if (!movedPeopleOu.ok) throw new Error('People OU move failed: ' + JSON.stringify(movedPeopleOu));
    expect(destinationDomainReplica().objects[nestedUser.id].distinguishedName)
      .toBe('CN=nested-child,OU=People,OU=Departments,DC=corp,DC=example,DC=test');

    expect(sourceDomainReplica().attributeReplicationMetadata[peopleOu.id + ':name'].localUsn)
      .toBe(sourceDomainReplica().objects[peopleOu.id].usnChanged);
    expect(destinationDomainReplica().attributeReplicationMetadata[peopleOu.id + ':parentid'].localUsn)
      .toBe(destinationDomainReplica().objects[peopleOu.id].usnChanged);

    // Concurrent Rename and Move are independent structural changes. They
    // must converge to the renamed RDN under the moved parent on both DCs.
    expect(await syncDomain('corr-drs-rename-people-ou-sync')).toMatchObject({ ok: true });
    expect(destinationDomainReplica().objects[peopleOu.id]).toMatchObject({
      parentId: departmentsOu.id,
      rdnValue: 'PeopleRenamed'
    });
    expect(destinationDomainReplica().objects[nestedUser.id].distinguishedName)
      .toBe('CN=nested-child,OU=PeopleRenamed,OU=Departments,DC=corp,DC=example,DC=test');
    expect(destinationDomainReplica().objects[nestedUser.id].usnChanged).toBe(destinationNestedUserUsn);
    expect(destinationDomainReplica().objectReplicationMetadata[nestedUser.id]).toEqual(destinationNestedUserMetadata);

    const reverseStructuralSync = await engine.execute(labId, dc.machineId, runtimeId, 'replica.sync', {
      sourceDcId: secondDc.id,
      partitionId: domain.namingContextPartitionId,
      expectedRevision: state().directoryRevision
    }, 'corr-drs-move-people-ou-sync', context);
    if (!reverseStructuralSync.ok) {
      throw new Error('Reverse structural replication failed: ' + JSON.stringify(reverseStructuralSync));
    }
    expect(sourceDomainReplica().objects[peopleOu.id]).toMatchObject({
      parentId: departmentsOu.id,
      rdnValue: 'PeopleRenamed'
    });
    expect(sourceDomainReplica().objects[nestedUser.id].distinguishedName)
      .toBe('CN=nested-child,OU=PeopleRenamed,OU=Departments,DC=corp,DC=example,DC=test');
    expect(sourceDomainReplica().objects[nestedUser.id].usnChanged).toBe(sourceNestedUserUsn);
    expect(sourceDomainReplica().objectReplicationMetadata[nestedUser.id]).toEqual(sourceNestedUserMetadata);
    expect(destinationDomainReplica().objects[nestedUser.id].usnChanged).toBe(destinationNestedUserUsn);
    expect(destinationDomainReplica().objectReplicationMetadata[nestedUser.id]).toEqual(destinationNestedUserMetadata);

    const concurrentUser = await createDirectoryObject('user', 'drs-concurrent-user');
    const concurrentGroup = await createDirectoryObject('group', 'DRS-Concurrent');
    expect(await syncDomain('corr-drs-concurrent-seed')).toMatchObject({ ok: true });
    const firstDcConcurrentAdd = await engine.execute(labId, dc.machineId, runtimeId, 'group.member.add', {
      groupId: concurrentGroup.id,
      memberId: concurrentUser.id,
      expectedRevision: state().directoryRevision
    }, 'corr-drs-concurrent-add-first-dc', context);
    const secondDcConcurrentAdd = await engine.execute(labId, secondDc.machineId, clientRuntimeId, 'group.member.add', {
      groupId: concurrentGroup.id,
      memberId: concurrentUser.id,
      expectedRevision: state().directoryRevision
    }, 'corr-drs-concurrent-add-second-dc', secondDcContext);
    expect(firstDcConcurrentAdd.ok).toBe(true);
    expect(secondDcConcurrentAdd.ok).toBe(true);
    const firstDcConcurrentLink = Object.values(sourceDomainReplica().linkedValues).find(link =>
      link.kind === 'member' && link.sourceObjectId === concurrentGroup.id && link.targetObjectId === concurrentUser.id)!;
    const secondDcConcurrentLink = Object.values(destinationDomainReplica().linkedValues).find(link =>
      link.kind === 'member' && link.sourceObjectId === concurrentGroup.id && link.targetObjectId === concurrentUser.id)!;
    expect(firstDcConcurrentLink.id).not.toBe(secondDcConcurrentLink.id);

    expect(await syncDomain('corr-drs-concurrent-add-forward')).toMatchObject({ ok: true });
    const destinationConcurrentLinks = Object.values(destinationDomainReplica().linkedValues).filter(link =>
      link.kind === 'member' && link.sourceObjectId === concurrentGroup.id && link.targetObjectId === concurrentUser.id);
    expect(destinationConcurrentLinks).toHaveLength(1);
    const convergedConcurrentLinkId = destinationConcurrentLinks[0].id;
    const losingConcurrentLinkId = convergedConcurrentLinkId === firstDcConcurrentLink.id
      ? secondDcConcurrentLink.id : firstDcConcurrentLink.id;
    expect(destinationDomainReplica().deletedLinkedValues[losingConcurrentLinkId]).toBeDefined();

    const reverseConcurrentSync = await engine.execute(labId, dc.machineId, runtimeId, 'replica.sync', {
      sourceDcId: secondDc.id,
      partitionId: domain.namingContextPartitionId,
      expectedRevision: state().directoryRevision
    }, 'corr-drs-concurrent-add-reverse');
    expect(reverseConcurrentSync).toMatchObject({ ok: true });
    const sourceConcurrentLinks = Object.values(sourceDomainReplica().linkedValues).filter(link =>
      link.kind === 'member' && link.sourceObjectId === concurrentGroup.id && link.targetObjectId === concurrentUser.id);
    const destinationConcurrentLinksAfterReverse = Object.values(destinationDomainReplica().linkedValues).filter(link =>
      link.kind === 'member' && link.sourceObjectId === concurrentGroup.id && link.targetObjectId === concurrentUser.id);
    expect(sourceConcurrentLinks).toHaveLength(1);
    expect(destinationConcurrentLinksAfterReverse).toHaveLength(1);
    expect(sourceConcurrentLinks[0].id).toBe(convergedConcurrentLinkId);
    expect(destinationConcurrentLinksAfterReverse[0].id).toBe(convergedConcurrentLinkId);
    expect(sourceDomainReplica().deletedLinkedValues[losingConcurrentLinkId]).toBeDefined();

    const changedUser = await engine.execute(labId, secondDc.machineId, clientRuntimeId, 'object.update', {
      objectId: drsUser.id,
      attributes: { displayName: [{ type: 'string', value: 'DRS User v2' }] },
      expectedRevision: state().directoryRevision
    }, 'corr-drs-update-user', secondDcContext);
    if (!changedUser.ok) throw new Error('Second DC object.update failed: ' + JSON.stringify(changedUser));
    const reverseAttributeSync = await engine.execute(labId, dc.machineId, runtimeId, 'replica.sync', {
      sourceDcId: secondDc.id,
      partitionId: domain.namingContextPartitionId,
      expectedRevision: state().directoryRevision
    }, 'corr-drs-attribute-update');
    expect(reverseAttributeSync).toMatchObject({ ok: true, result: { attributesApplied: expect.any(Number) } });
    expect(sourceDomainReplica().objects[drsUser.id].attributes.displayName)
      .toEqual([{ type: 'string', value: 'DRS User v2' }]);

    const primaryGroupUser = await createDirectoryObject('user', 'drs-primary-user');
    const primaryGroupTarget = await createDirectoryObject('group', 'DRS-Primary-Group');
    expect(await syncDomain('corr-drs-primary-group-seed')).toMatchObject({ ok: true });
    const primaryGroupChange = await engine.execute(labId, secondDc.machineId, clientRuntimeId, 'object.primary-group.set', {
      objectId: primaryGroupUser.id,
      groupId: primaryGroupTarget.id,
      expectedRevision: state().directoryRevision
    }, 'corr-drs-primary-group-set', secondDcContext);
    if (!primaryGroupChange.ok) throw new Error('Second DC primaryGroupID write failed: ' + JSON.stringify(primaryGroupChange));
    const reversePrimaryGroupSync = await engine.execute(labId, dc.machineId, runtimeId, 'replica.sync', {
      sourceDcId: secondDc.id,
      partitionId: domain.namingContextPartitionId,
      expectedRevision: state().directoryRevision
    }, 'corr-drs-primary-group-replication');
    expect(reversePrimaryGroupSync).toMatchObject({ ok: true, result: { attributesApplied: expect.any(Number) } });
    expect(sourceDomainReplica().objects[primaryGroupUser.id].attributes.primaryGroupID)
      .toEqual(destinationDomainReplica().objects[primaryGroupUser.id].attributes.primaryGroupID);

    const originalMembershipLink = Object.values(sourceDomainReplica().linkedValues).find(link =>
      link.kind === 'member' && link.sourceObjectId === drsGroup.id && link.targetObjectId === drsUser.id);
    if (!originalMembershipLink) throw new Error('The original DRS membership link is missing.');
    const originalLinkCreatedAt = originalMembershipLink.timeCreated;
    const removedMember = await engine.execute(labId, dc.machineId, runtimeId, 'group.member.remove', {
      groupId: drsGroup.id, memberId: drsUser.id,
      expectedRevision: state().directoryRevision
    }, 'corr-drs-remove-member-first-dc', context);
    const removedMemberSecondDc = await engine.execute(labId, secondDc.machineId, clientRuntimeId, 'group.member.remove', {
      groupId: drsGroup.id, memberId: drsUser.id,
      expectedRevision: state().directoryRevision
    }, 'corr-drs-remove-member-second-dc', secondDcContext);
    expect(removedMember.ok).toBe(true);
    expect(removedMemberSecondDc.ok).toBe(true);
    expect(sourceDomainReplica().deletedLinkedValues[originalMembershipLink.id]).toMatchObject({
      version: originalMembershipLink.version + 1,
      timeCreated: originalLinkCreatedAt,
      timeDeleted: now
    });
    expect(destinationDomainReplica().deletedLinkedValues[originalMembershipLink.id]).toMatchObject({
      version: originalMembershipLink.version + 1,
      timeCreated: originalLinkCreatedAt,
      timeDeleted: now
    });

    const readdedMemberFirstDc = await engine.execute(labId, dc.machineId, runtimeId, 'group.member.add', {
      groupId: drsGroup.id, memberId: drsUser.id,
      expectedRevision: state().directoryRevision
    }, 'corr-drs-readd-member-first-dc', context);
    const readdedMemberSecondDc = await engine.execute(labId, secondDc.machineId, clientRuntimeId, 'group.member.add', {
      groupId: drsGroup.id, memberId: drsUser.id,
      expectedRevision: state().directoryRevision
    }, 'corr-drs-readd-member-second-dc', secondDcContext);
    if (!readdedMemberFirstDc.ok) throw new Error('First DC link re-creation failed: ' + JSON.stringify(readdedMemberFirstDc));
    if (!readdedMemberSecondDc.ok) throw new Error('Second DC link re-creation failed: ' + JSON.stringify(readdedMemberSecondDc));
    const readdedLinkFirstDc = sourceDomainReplica().linkedValues[originalMembershipLink.id];
    const readdedLinkSecondDc = destinationDomainReplica().linkedValues[originalMembershipLink.id];
    expect(readdedLinkFirstDc).toMatchObject({
      id: originalMembershipLink.id,
      version: originalMembershipLink.version + 2,
      timeCreated: originalLinkCreatedAt,
      timeDeleted: 0,
      originatingChangeTime: now,
      originatingInvocationId: sourceDomainReplica().invocationId
    });
    expect(readdedLinkSecondDc).toMatchObject({
      id: originalMembershipLink.id,
      version: originalMembershipLink.version + 2,
      timeCreated: originalLinkCreatedAt,
      timeDeleted: 0,
      originatingChangeTime: now,
      originatingInvocationId: destinationDomainReplica().invocationId
    });
    expect(readdedLinkFirstDc.originatingInvocationId).not.toBe(readdedLinkSecondDc.originatingInvocationId);
    const expectedReaddOrigin = readdedLinkFirstDc.originatingInvocationId.localeCompare(
      readdedLinkSecondDc.originatingInvocationId
    ) > 0 ? readdedLinkFirstDc.originatingInvocationId : readdedLinkSecondDc.originatingInvocationId;

    expect(await syncDomain('corr-drs-concurrent-readd-forward')).toMatchObject({ ok: true });
    const reverseReaddSync = await engine.execute(labId, dc.machineId, runtimeId, 'replica.sync', {
      sourceDcId: secondDc.id,
      partitionId: domain.namingContextPartitionId,
      expectedRevision: state().directoryRevision
    }, 'corr-drs-concurrent-readd-reverse');
    expect(reverseReaddSync).toMatchObject({ ok: true });
    expect(sourceDomainReplica().linkedValues[originalMembershipLink.id].originatingInvocationId)
      .toBe(expectedReaddOrigin);
    expect(destinationDomainReplica().linkedValues[originalMembershipLink.id].originatingInvocationId)
      .toBe(expectedReaddOrigin);
    expect(sourceDomainReplica().linkedValues[originalMembershipLink.id].version)
      .toBe(originalMembershipLink.version + 2);
    expect(destinationDomainReplica().linkedValues[originalMembershipLink.id].version)
      .toBe(originalMembershipLink.version + 2);

    expect(await syncDomain('corr-drs-stale-delete-after-readd')).toMatchObject({ ok: true });
    expect(sourceDomainReplica().linkedValues[originalMembershipLink.id].version)
      .toBe(originalMembershipLink.version + 2);
    expect(destinationDomainReplica().linkedValues[originalMembershipLink.id].version)
      .toBe(originalMembershipLink.version + 2);
    expect(sourceDomainReplica().deletedLinkedValues[originalMembershipLink.id]).toBeUndefined();
    expect(destinationDomainReplica().deletedLinkedValues[originalMembershipLink.id]).toBeUndefined();

    const aclAce = {
      aceType: 'allow' as const,
      trusteeSid: 'S-1-5-11',
      accessMask: 0x20,
      inheritanceFlags: [],
      propagationFlags: [],
      inherited: false as const
    };
    const aclWrite = await engine.execute(labId, secondDc.machineId, clientRuntimeId, 'security-descriptor.ace.add', {
      objectId: drsUser.id,
      section: 'dacl',
      ace: aclAce,
      expectedRevision: state().directoryRevision
    }, 'corr-drs-second-dc-acl-write', secondDcContext);
    if (!aclWrite.ok) throw new Error('Second DC ACL write failed: ' + JSON.stringify(aclWrite));
    const aclReverseSync = await engine.execute(labId, dc.machineId, runtimeId, 'replica.sync', {
      sourceDcId: secondDc.id,
      partitionId: domain.namingContextPartitionId,
      expectedRevision: state().directoryRevision
    }, 'corr-drs-second-dc-acl-replication');
    expect(aclReverseSync).toMatchObject({ ok: true });
    const sourceAclObject = sourceDomainReplica().objects[drsUser.id];
    const sourceAcl = sourceDomainReplica().securityDescriptors[sourceAclObject.securityDescriptorId!];
    expect(sourceAcl.dacl).toContainEqual(aclAce);

    const savedCursor = destinationDomainReplica().upToDatenessVector[sourceDomainReplica().invocationId];
    destinationDomainReplica().upToDatenessVector[sourceDomainReplica().invocationId] =
      sourceDomainReplica().highestCommittedUsn + 1;
    const rollbackSnapshot = structuredClone(repository.lab);
    expect(await syncDomain('corr-drs-usn-rollback')).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_REPLICATION_USN_ROLLBACK' }
    });
    expect(repository.lab).toEqual(rollbackSnapshot);
    destinationDomainReplica().upToDatenessVector[sourceDomainReplica().invocationId] = savedCursor!;

    if (!secondDcContext) throw new Error('Missing second DC administrator context.');
    const secondDcGpoLink = Object.values(destinationDomainReplica().linkedValues)
      .find(link => link.kind === 'gpo-link');
    if (!secondDcGpoLink) throw new Error('The second DC is missing the seeded GPO link.');
    const gpoLinkUpdate = await engine.execute(labId, secondDc.machineId, clientRuntimeId, 'gpo.link.mutate', {
      action: 'update',
      scopeObjectId: secondDcGpoLink.sourceObjectId,
      gpoObjectId: secondDcGpoLink.targetObjectId,
      enabled: false,
      enforced: true,
      expectedRevision: state().directoryRevision
    }, 'corr-drs-gpo-link-update', secondDcContext);
    if (!gpoLinkUpdate.ok) throw new Error('Second DC GPO link update failed: ' + JSON.stringify(gpoLinkUpdate));
    const updatedSecondDcGpoLink = destinationDomainReplica().linkedValues[secondDcGpoLink.id];
    expect(updatedSecondDcGpoLink).toMatchObject({
      options: 3,
      originatingInvocationId: destinationDomainReplica().invocationId
    });
    expect(updatedSecondDcGpoLink.localUsn).toBe(updatedSecondDcGpoLink.originatingUsn);

    const reverseGpoSync = await engine.execute(labId, dc.machineId, runtimeId, 'replica.sync', {
      sourceDcId: secondDc.id,
      partitionId: domain.namingContextPartitionId,
      expectedRevision: state().directoryRevision
    }, 'corr-drs-gpo-link-replication');
    expect(reverseGpoSync).toMatchObject({
      ok: true,
      result: {
        sourceDomainControllerId: secondDc.id,
        destinationDomainControllerId: dc.id
      }
    });
    const firstDcGpoLink = sourceDomainReplica().linkedValues[secondDcGpoLink.id];
    expect(firstDcGpoLink).toMatchObject({
      options: 3,
      version: updatedSecondDcGpoLink.version,
      originatingInvocationId: destinationDomainReplica().invocationId,
      originatingUsn: updatedSecondDcGpoLink.originatingUsn
    });
    expect(firstDcGpoLink.localUsn).toBeGreaterThan(0);

    // Delete a live member on DC02, then verify the originating Tombstone
    // and all of its structural/attribute metadata converge on DC01.
    const deletedOnSecondDc = await engine.execute(
      labId, secondDc.machineId, clientRuntimeId, 'object.delete', {
        objectId: drsUser.id,
        expectedRevision: state().directoryRevision
      }, 'corr-drs-second-dc-tombstone-delete', secondDcContext
    );
    if (!deletedOnSecondDc.ok) {
      throw new Error('Second DC Tombstone deletion failed: ' + JSON.stringify(deletedOnSecondDc));
    }
    const secondDcTombstone = destinationDomainReplica().objects[drsUser.id];
    const tombstonePartition = state().directoryPartitions[domain.namingContextPartitionId];
    const secondDcDeletedObjects = destinationDomainReplica().objects[tombstonePartition.deletedObjectsContainerId!];
    expect(secondDcTombstone).toMatchObject({
      lifecycle: 'deleted',
      parentId: secondDcDeletedObjects.id,
      objectGuid: drsUser.objectGuid,
      attributes: {
        isDeleted: [{ type: 'boolean', value: true }],
        lastKnownParent: [{ type: 'dn', value: expect.any(String) }]
      }
    });
    expect(secondDcTombstone.attributes.displayName).toBeUndefined();
    const tombstoneParentId = secondDcTombstone.lastKnownParentId!;
    const tombstoneParentDn = secondDcTombstone.lastKnownParentDn!;
    expect(secondDcTombstone.attributes.lastKnownParent).toEqual([{ type: 'dn', value: tombstoneParentDn }]);
    expect(Object.values(destinationDomainReplica().linkedValues).some(link =>
      link.sourceObjectId === drsUser.id || link.targetObjectId === drsUser.id)).toBe(false);
    expect(Object.values(destinationDomainReplica().deletedLinkedValues).some(link =>
      link.sourceObjectId === drsUser.id || link.targetObjectId === drsUser.id)).toBe(false);

    const tombstoneForwardSync = await engine.execute(labId, dc.machineId, runtimeId, 'replica.sync', {
      sourceDcId: secondDc.id,
      partitionId: domain.namingContextPartitionId,
      expectedRevision: state().directoryRevision
    }, 'corr-drs-tombstone-forward');
    if (!tombstoneForwardSync.ok) {
      throw new Error('Tombstone forward replication failed: ' + JSON.stringify(tombstoneForwardSync));
    }
    const firstDcTombstone = sourceDomainReplica().objects[drsUser.id];
    const firstDcDeletedObjects = sourceDomainReplica().objects[tombstonePartition.deletedObjectsContainerId!];
    expect(firstDcTombstone).toMatchObject({
      lifecycle: 'deleted',
      parentId: firstDcDeletedObjects.id,
      objectGuid: secondDcTombstone.objectGuid,
      distinguishedName: secondDcTombstone.distinguishedName,
      lastKnownParentId: tombstoneParentId,
      lastKnownParentDn: tombstoneParentDn,
      attributes: secondDcTombstone.attributes
    });
    expect(firstDcDeletedObjects.objectGuid).toBe(secondDcDeletedObjects.objectGuid);
    expect(Object.values(sourceDomainReplica().linkedValues).some(link =>
      link.sourceObjectId === drsUser.id || link.targetObjectId === drsUser.id)).toBe(false);
    expect(Object.values(sourceDomainReplica().deletedLinkedValues).some(link =>
      link.sourceObjectId === drsUser.id || link.targetObjectId === drsUser.id)).toBe(false);

    const repeatedTombstoneSync = await engine.execute(labId, dc.machineId, runtimeId, 'replica.sync', {
      sourceDcId: secondDc.id,
      partitionId: domain.namingContextPartitionId,
      expectedRevision: state().directoryRevision
    }, 'corr-drs-tombstone-repeat');
    expect(repeatedTombstoneSync).toMatchObject({
      ok: true,
      result: { changed: false, objectsApplied: 0, attributesApplied: 0, linksAdded: 0, linksRemoved: 0 }
    });

    const reverseTombstoneSync = await engine.execute(
      labId, secondDc.machineId, clientRuntimeId, 'replica.sync', {
        sourceDcId: dc.id,
        partitionId: domain.namingContextPartitionId,
        expectedRevision: state().directoryRevision
      }, 'corr-drs-tombstone-reverse'
    );
    expect(reverseTombstoneSync.ok).toBe(true);
    expect(destinationDomainReplica().objects[drsUser.id].lifecycle).toBe('deleted');
    expect(Object.values(destinationDomainReplica().linkedValues).some(link =>
      link.sourceObjectId === drsUser.id || link.targetObjectId === drsUser.id)).toBe(false);

    expect(LabRecordSchema.parse(repository.lab).runtimeState.domainControllers['dc-server-01'])
      .toMatchObject({ promotionState: 'active', ntdsServiceState: 'running' });
  }, 15_000);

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

  it('migrates a real v4 single-domain directory without losing its replicas or membership links', async () => {
    expect((await bootstrap()).ok).toBe(true);
    const old = structuredClone(repository.lab) as LabRecord;
    (old as unknown as { schemaVersion: number }).schemaVersion = 4;
    const originalDomain = Object.values(old.runtimeState.domains)[0];
    delete (originalDomain as Partial<typeof originalDomain>).kind;
    const migrated = migrateLabRecord(old);
    expect(migrated.changed).toBe(true);
    const result = LabRecordSchema.parse(migrated.value);
    expect(result.schemaVersion).toBe(5);
    const domain = Object.values(result.runtimeState.domains)[0];
    expect(domain).toMatchObject({
      id: originalDomain.id,
      domainGuid: originalDomain.domainGuid,
      domainSid: originalDomain.domainSid,
      kind: 'forest-root'
    });
    expect(domain.parentDomainId).toBeUndefined();
    expect(result.runtimeState.directoryReplicas).toEqual(old.runtimeState.directoryReplicas);
    expect(result.runtimeState.directoryPartitions).toEqual(old.runtimeState.directoryPartitions);
    expect(result.runtimeState.directoryRevision).toBe(old.runtimeState.directoryRevision);
    expect(result.runtimeState.directoryEvents).toEqual(old.runtimeState.directoryEvents);
    expect(result.runtimeState.sysvolReplicas).toEqual(old.runtimeState.sysvolReplicas);
  });

  it('rejects invalid root, missing child parent and malformed child DNS hierarchy', async () => {
    expect((await bootstrap()).ok).toBe(true);
    const original = structuredClone(repository.lab);
    const root = Object.values(original.runtimeState.domains)[0];

    const invalidRoot = structuredClone(original);
    invalidRoot.runtimeState.domains[root.id].kind = 'tree-root';
    expect(LabRecordSchema.safeParse(invalidRoot).success).toBe(false);

    const missingParent = structuredClone(original);
    missingParent.runtimeState.domains[root.id].kind = 'child';
    const missing = LabRecordSchema.safeParse(missingParent);
    expect(missing.success).toBe(false);
    if (!missing.success) expect(missing.error.issues.some(issue =>
      issue.path.join('.').endsWith('parentDomainId'))).toBe(true);

    const invalidDns = structuredClone(original);
    invalidDns.runtimeState.domains[root.id].kind = 'child';
    invalidDns.runtimeState.domains[root.id].parentDomainId = root.id;
    const rejected = LabRecordSchema.safeParse(invalidDns);
    expect(rejected.success).toBe(false);
    if (!rejected.success) expect(rejected.error.issues.some(issue =>
      issue.message.includes('immediate parent'))).toBe(true);

    expect(LabRecordSchema.parse(original)).toEqual(original);
  });

  it('creates a persisted single-domain Forest, three Naming Context replicas and default AD objects', async () => {
    const result = await bootstrap();
    expect(result.ok).toBe(true);
    if (!result.ok) return;

    expect(result.result).toMatchObject({
      forest: { functionalLevel: 'WindowsServer2016' },
      domain: { kind: 'forest-root', functionalLevel: 'WindowsServer2016', ridAllocation: { nextRid: 1001 } },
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
    const gpoLinks = Object.values(domainReplica.linkedValues).filter(link => link.kind === 'gpo-link');
    expect(gpoLinks).toHaveLength(2);

    // The bootstrap GPOs have separate GPC (Directory) and GPT (SYSVOL)
    // representations. Keep their identity, link metadata and version in sync.
    const gpcs = Object.values(domainReplica.objects).filter(object =>
      object.objectClasses.includes('groupPolicyContainer'));
    expect(gpcs).toHaveLength(2);
    const sysvol = Object.values(repository.lab.runtimeState.sysvolReplicas)[0];
    for (const gpc of gpcs) {
      const guid = gpc.objectGuid.toUpperCase();
      const displayName = gpc.attributes.displayName?.[0]?.value;
      const filePath = gpc.attributes.gPCFileSysPath?.[0]?.value;
      const version = gpc.attributes.versionNumber?.[0]?.value;
      expect(typeof displayName).toBe('string');
      expect(filePath).toContain('\\\\corp.example.test\\SYSVOL\\corp.example.test\\Policies\\{' + guid + '}');
      expect(version).toBe(0);
      expect(gpc.attributes.gPCFunctionalityVersion).toEqual([{ type: 'integer', value: 2 }]);
      const relativePath = 'Policies/{' + guid + '}/GPT.INI';
      expect(sysvol.files[relativePath]).toMatchObject({
        path: relativePath,
        version: 0,
        contentBase64: 'W0dlbmVyYWxdDQpWZXJzaW9uPTANCg=='
      });
      expect(Object.keys(gpc.attributes)).not.toContain('gptContent');
      expect(gpoLinks.some(link => link.targetObjectId === gpc.id && link.order === 1 && link.options === 0)).toBe(true);
    }

    const dc = Object.values(repository.lab.runtimeState.domainControllers)[0];
    expect(await secretVault.verify(labId, dc.dsrmSecretRef, 'DSRM-Lab-Pass!2026', 'server-02')).toBe(true);
    expect(await secretVault.verify(labId, dc.dsrmSecretRef, 'wrong-password', 'server-02')).toBe(false);
    expect(JSON.stringify(repository.lab)).not.toContain('DSRM-Lab-Pass!2026');
  });

  it('projects GPC, ordered links and SYSVOL file metadata without exposing GPT content', async () => {
    const created = await bootstrap();
    expect(created.ok).toBe(true);
    if (!created.ok) return;

    const result = await engine.execute(labId, 'server-02', runtimeId, 'gpo.list', {});
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const inventory = result.result as Array<{
      domainControllerId: string;
      object: DirectoryObjectRecord;
      links: Array<{ sourceObject: DirectoryObjectRecord; order: number; options: number }>;
      sysvolFiles: Array<{ path: string; version: number; modifiedAt: number }>;
      sysvolReplicaVersion: number | null;
    }>;
    expect(inventory).toHaveLength(2);
    const linkedScopeClasses = inventory.map(item => item.links[0]?.sourceObject.objectClasses || []);
    expect(linkedScopeClasses.some(classes => classes.includes('domainDNS'))).toBe(true);
    expect(linkedScopeClasses.some(classes => classes.includes('organizationalUnit'))).toBe(true);
    for (const item of inventory) {
      expect(item.object.objectClasses).toContain('groupPolicyContainer');
      expect(item.object.attributes.displayName?.[0]?.type).toBe('string');
      expect(item.object.attributes.gPCFileSysPath?.[0]?.type).toBe('string');
      expect(item.object.attributes.versionNumber?.[0]).toEqual({ type: 'integer', value: 0 });
      expect(item.links).toHaveLength(1);
      expect(item.links[0]).toMatchObject({ order: 1, options: 0 });
      expect(item.links[0].sourceObject.objectClasses.some(name => ['domainDNS', 'organizationalUnit'].includes(name))).toBe(true);
      const isDefaultDomainPolicy = item.object.attributes.displayName?.some(value =>
        value.type === 'string' && value.value === 'Default Domain Policy');
      expect(item.sysvolFiles).toHaveLength(isDefaultDomainPolicy ? 2 : 1);
      expect(item.sysvolFiles.some(file => file.path.endsWith('/GPT.INI'))).toBe(true);
      if (isDefaultDomainPolicy) {
        expect(item.sysvolFiles.some(file => file.path.endsWith('/GptTmpl.inf'))).toBe(true);
      }
      for (const file of item.sysvolFiles) {
        expect(file).toMatchObject({ version: 0 });
        expect(Object.keys(file)).not.toContain('contentBase64');
      }
      expect(item.sysvolReplicaVersion).toBe(0);
    }
    expect(JSON.stringify(inventory)).not.toContain('[General]');
    const filtered = await engine.execute(labId, 'server-02', runtimeId, 'gpo.list', {
      domainControllerId: 'missing-dc'
    });
    expect(filtered).toMatchObject({ ok: true, result: [] });
  });

  it('creates a GPC and its initial GPT.INI atomically on the active DC', async () => {
    const created = await bootstrap();
    expect(created.ok).toBe(true);
    if (!created.ok) return;
    const dc = Object.values(repository.lab.runtimeState.domainControllers)[0];
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const facts = repository.lab.runtimeState.machineCapabilities['server-02'];
    facts.revision += 1;
    facts.capturedAt = now;
    facts.windowsServices.NTDS = 'running';
    const activated = await engine.execute(labId, 'server-02', runtimeId, 'dc.activate', {
      domainControllerId: dc.id
    }, 'corr-gpo-create-activate');
    expect(activated.ok).toBe(true);

    const beforeRevision = repository.lab.runtimeState.directoryRevision;
    const createdGpo = await engine.execute(labId, 'server-02', runtimeId, 'gpo.create', {
      displayName: 'Workstation Security Baseline',
      expectedRevision: beforeRevision
    }, 'corr-gpo-create');
    expect(createdGpo.ok).toBe(true);
    if (!createdGpo.ok) return;
    expect(createdGpo.directoryRevision).toBe(beforeRevision + 1);
    const result = createdGpo.result as {
      object: DirectoryObjectRecord;
      sysvolFiles: Array<{ path: string; contentBase64?: string; version: number }>;
      sysvolReplicaVersion: number;
    };
    expect(result.object.objectClasses).toEqual(['top', 'groupPolicyContainer']);
    expect(result.object.attributes).toMatchObject({
      displayName: [{ type: 'string', value: 'Workstation Security Baseline' }],
      versionNumber: [{ type: 'integer', value: 0 }],
      gPCFunctionalityVersion: [{ type: 'integer', value: 2 }],
      flags: [{ type: 'integer', value: 0 }]
    });
    const guid = result.object.objectGuid.toUpperCase();
    expect(result.object.rdnValue).toBe('{' + guid + '}');
    expect(result.object.attributes.gPCFileSysPath?.[0]).toEqual({
      type: 'string',
      value: '\\\\corp.example.test\\SYSVOL\\corp.example.test\\Policies\\{' + guid + '}'
    });
    expect(result.sysvolFiles).toEqual([{
      path: 'Policies/{' + guid + '}/GPT.INI',
      contentBase64: 'W0dlbmVyYWxdDQpWZXJzaW9uPTANCg==',
      version: 0,
      modifiedAt: now
    }]);
    expect(result.sysvolReplicaVersion).toBe(1);

    const auth = new DirectoryAuthenticationEngine(repository as unknown as LabRepository, secretVault, () => now);
    const adminPassword = 'GPO-Inventory-Admin!2026';
    expect(await auth.setPassword(labId, 'server-02', runtimeId, undefined, adminPassword,
      repository.lab.runtimeState.directoryRevision)).toMatchObject({ ok: true });
    const loginAdmin = async () => {
      const currentLogin = await auth.authenticate(labId, 'server-02', runtimeId, 'Administrator', adminPassword);
      if (!currentLogin.ok) throw new Error(JSON.stringify(currentLogin));
      const currentContext = auth.getContext(currentLogin.session.sessionId, labId, 'server-02', runtimeId);
      if (!currentContext) throw new Error('Missing current administrator session.');
      return currentContext;
    };
    let context = await loginAdmin();
    const initialGptVersion = repository.lab.runtimeState.sysvolReplicas[dc.id]
      .files['Policies/{' + guid + '}/GPT.INI'].version;
    const statusCases = [
      { userDisabled: true, computerDisabled: false, flags: 1 },
      { userDisabled: false, computerDisabled: true, flags: 2 },
      { userDisabled: true, computerDisabled: true, flags: 3 },
      { userDisabled: false, computerDisabled: false, flags: 0 }
    ];
    for (const status of statusCases) {
      const statusResult = await engine.execute(labId, 'server-02', runtimeId, 'gpo.status.update', {
        gpoObjectId: result.object.id,
        userDisabled: status.userDisabled,
        computerDisabled: status.computerDisabled,
        expectedRevision: repository.lab.runtimeState.directoryRevision
      }, 'corr-gpo-status-' + status.flags, context);
      expect(statusResult).toMatchObject({
        ok: true,
        result: {
          flags: status.flags,
          userDisabled: status.userDisabled,
          computerDisabled: status.computerDisabled,
          changed: true
        }
      });
      if (!statusResult.ok) return;
      context = await loginAdmin();
      const statusReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
        .find(replica => replica.partitionId === domain.namingContextPartitionId)!;
      expect(statusReplica.objects[result.object.id].attributes.flags)
        .toEqual([{ type: 'integer', value: status.flags }]);
      expect(statusReplica.objects[result.object.id].attributes.versionNumber)
        .toEqual([{ type: 'integer', value: 0 }]);
      expect(repository.lab.runtimeState.sysvolReplicas[dc.id]
        .files['Policies/{' + guid + '}/GPT.INI'].version).toBe(initialGptVersion);
    }
    const noOpStatusRevision = repository.lab.runtimeState.directoryRevision;
    const noOpStatus = await engine.execute(labId, 'server-02', runtimeId, 'gpo.status.update', {
      gpoObjectId: result.object.id,
      userDisabled: false,
      computerDisabled: false,
      expectedRevision: noOpStatusRevision
    }, 'corr-gpo-status-noop', context);
    expect(noOpStatus).toMatchObject({ ok: true, result: { flags: 0, changed: false } });
    if (!noOpStatus.ok) return;
    expect(noOpStatus.directoryRevision).toBe(noOpStatusRevision);

    const flagsReplicas = Object.values(repository.lab.runtimeState.directoryReplicas)
      .filter(replica => replica.partitionId === domain.namingContextPartitionId
        && !!replica.objects[result.object.id]);
    expect(flagsReplicas.length).toBeGreaterThan(0);
    for (const replica of flagsReplicas) {
      replica.objects[result.object.id].attributes.flags = [{ type: 'integer', value: 0x80000000 }];
    }
    const unknownFlagsUpdate = await engine.execute(labId, 'server-02', runtimeId, 'gpo.status.update', {
      gpoObjectId: result.object.id,
      userDisabled: true,
      computerDisabled: false,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-status-preserve-unknown-bits', context);
    expect(unknownFlagsUpdate).toMatchObject({
      ok: true, result: { flags: 0x80000001, userDisabled: true, computerDisabled: false }
    });
    for (const replica of Object.values(repository.lab.runtimeState.directoryReplicas)
      .filter(item => item.partitionId === domain.namingContextPartitionId
        && !!item.objects[result.object.id])) {
      replica.objects[result.object.id].attributes.flags = [{ type: 'integer', value: 0 }];
    }

    const gpoRecord = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(replica => replica.partitionId === domain.namingContextPartitionId)!.objects[result.object.id];
    const originalFunctionalityVersion = structuredClone(gpoRecord.attributes.gPCFunctionalityVersion);
    const beforeUnsupportedFunctionality = structuredClone(repository.lab);
    gpoRecord.attributes.gPCFunctionalityVersion = [{ type: 'integer', value: 1 }];
    const unsupportedFunctionalityRead = await engine.execute(labId, 'server-02', runtimeId, 'gpo.gpt.read', {
      gpoObjectId: result.object.id, category: 'user'
    }, 'corr-gpo-read-unsupported-functionality', context);
    expect(unsupportedFunctionalityRead).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_NOT_SUPPORTED' }
    });
    const unsupportedFunctionalityUpdate = await engine.execute(labId, 'server-02', runtimeId, 'gpo.gpt.update', {
      gpoObjectId: result.object.id,
      category: 'user',
      relativePath: 'User/Registry.pol',
      contentBase64: 'UFJlZwEAAAA=',
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-update-unsupported-functionality', context);
    expect(unsupportedFunctionalityUpdate).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_NOT_SUPPORTED' }
    });
    gpoRecord.attributes.gPCFunctionalityVersion = originalFunctionalityVersion;
    const afterUnsupportedFunctionality = structuredClone(repository.lab);
    expect(afterUnsupportedFunctionality.runtimeState.directoryRevision)
      .toBe(beforeUnsupportedFunctionality.runtimeState.directoryRevision);
    expect(afterUnsupportedFunctionality.runtimeState.sysvolReplicas)
      .toEqual(beforeUnsupportedFunctionality.runtimeState.sysvolReplicas);

    const beforeMalformedRegistryPolicy = structuredClone(repository.lab);
    const malformedRegistryPolicy = await engine.execute(labId, 'server-02', runtimeId, 'gpo.gpt.update', {
      gpoObjectId: result.object.id,
      category: 'user',
      relativePath: 'User/Registry.pol',
      contentBase64: 'dGVzdA==',
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-reject-malformed-registry-policy', context);
    expect(malformedRegistryPolicy).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_SCHEMA_VIOLATION' }
    });
    expect(repository.lab).toEqual(beforeMalformedRegistryPolicy);

    const emptyUserPolicy = await engine.execute(labId, 'server-02', runtimeId, 'gpo.gpt.read', {
      gpoObjectId: result.object.id,
      category: 'user'
    }, 'corr-gpo-read-user-empty', context);
    expect(emptyUserPolicy).toMatchObject({
      ok: true,
      result: {
        category: 'user',
        path: 'Policies/{' + guid + '}/User/Registry.pol',
        exists: false,
        contentBase64: null,
        gpcVersion: 0,
        gptIniVersion: 0
      }
    });
    const inventory = await engine.execute(labId, 'server-02', runtimeId, 'gpo.list', {},
      'corr-gpo-inventory-authenticated', context);
    expect(inventory.ok).toBe(true);
    if (inventory.ok) {
      const authenticatedInventory = inventory.result as any[];
      const createdEntry = authenticatedInventory.find(item => item.object.id === result.object.id);
      expect(createdEntry).toBeTruthy();
      expect(createdEntry.object.attributes.displayName).toEqual([{ type: 'string', value: 'Workstation Security Baseline' }]);
      expect(createdEntry.object.attributes.flags).toEqual([{ type: 'integer', value: 0 }]);
      expect(createdEntry.object.attributes.gPCFileSysPath?.[0]?.value).toContain('\\\\corp.example.test\\SYSVOL\\');
      expect(createdEntry.object.attributes.versionNumber).toEqual([{ type: 'integer', value: 0 }]);
      expect(authenticatedInventory).toHaveLength(3);
    }

    const beforeLegacyToolMigration = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    // Force the User half to its maximum to verify MS-GPOL counter wrap.
    beforeLegacyToolMigration.objects[result.object.id].attributes.versionNumber = [{ type: 'integer', value: 0xffff0000 }];
    const userWrapGpt = repository.lab.runtimeState.sysvolReplicas[dc.id]
      .files['Policies/{' + guid + '}/GPT.INI'];
    userWrapGpt.contentBase64 = 'W0dlbmVyYWxdDQpWZXJzaW9uPTQyOTQ5MDE3NjANCg==';
    userWrapGpt.version = 0xffff0000;
    beforeLegacyToolMigration.objects[result.object.id].attributes.gPCUserExtensionNames = [{
      type: 'string',
      value: '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{0F6B957E-509E-11D1-A7CC-0000F87571E3}]'
        + '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{11111111-1111-1111-1111-111111111111}]'
    }];
    const userPolicy = await engine.execute(labId, 'server-02', runtimeId, 'gpo.gpt.update', {
      gpoObjectId: result.object.id,
      category: 'user',
      relativePath: 'User/Registry.pol',
      contentBase64: 'UFJlZwEAAABbAFMAbwBmAHQAdwBhAHIAZQBcAFAAbwBsAGkAYwBpAGUAcwBcAEUAeABhAG0AcABsAGUAAAA7AEUAbgBhAGIAbABlAGQAAAA7AAQAAAA7AAQAAAA7AAEAAABdAA==',
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-update-user-policy', context);
    expect(userPolicy.ok).toBe(true);
    if (!userPolicy.ok) return;
    context = await loginAdmin();
    expect(userPolicy.result).toMatchObject({
      gpoObjectId: result.object.id,
      category: 'user',
      relativePath: 'User/Registry.pol',
      gpcVersion: 65536,
      gPCUserExtensionNames: '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{11111111-1111-1111-1111-111111111111}]'
        + '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F73-3407-48AE-BA88-E8213C6761F1}]',
      gPCMachineExtensionNames: null,
      gptIniPath: 'Policies/{' + guid + '}/GPT.INI'
    });
    let currentReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    expect(currentReplica.objects[result.object.id].attributes.versionNumber).toEqual([{ type: 'integer', value: 65536 }]);
    expect(currentReplica.objects[result.object.id].attributes.gPCUserExtensionNames).toEqual([{
      type: 'string',
      value: '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{11111111-1111-1111-1111-111111111111}]'
        + '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F73-3407-48AE-BA88-E8213C6761F1}]'
    }]);
    expect(currentReplica.objects[result.object.id].attributes.gPCMachineExtensionNames).toBeUndefined();
    let currentSysvol = repository.lab.runtimeState.sysvolReplicas[dc.id];
    expect(currentSysvol.files['Policies/{' + guid + '}/User/Registry.pol']).toMatchObject({
      contentBase64: 'UFJlZwEAAABbAFMAbwBmAHQAdwBhAHIAZQBcAFAAbwBsAGkAYwBpAGUAcwBcAEUAeABhAG0AcABsAGUAAAA7AEUAbgBhAGIAbABlAGQAAAA7AAQAAAA7AAQAAAA7AAEAAABdAA==', version: 65536
    });
    expect(currentSysvol.files['Policies/{' + guid + '}/GPT.INI']).toMatchObject({
      contentBase64: 'W0dlbmVyYWxdDQpWZXJzaW9uPTY1NTM2DQo=',
      version: 65536
    });
    const readUserPolicy = await engine.execute(labId, 'server-02', runtimeId, 'gpo.gpt.read', {
      gpoObjectId: result.object.id,
      category: 'user'
    }, 'corr-gpo-read-user-policy', context);
    expect(readUserPolicy).toMatchObject({
      ok: true,
      result: {
        path: 'Policies/{' + guid + '}/User/Registry.pol',
        exists: true,
        contentBase64: 'UFJlZwEAAABbAFMAbwBmAHQAdwBhAHIAZQBcAFAAbwBsAGkAYwBpAGUAcwBcAEUAeABhAG0AcABsAGUAAAA7AEUAbgBhAGIAbABlAGQAAAA7AAQAAAA7AAQAAAA7AAEAAABdAA==',
        gpcVersion: 65536,
        gptIniVersion: 65536
      }
    });

    // Force the Computer half to its maximum while preserving User=1.
    const beforeComputerWrapReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    beforeComputerWrapReplica.objects[result.object.id].attributes.versionNumber = [{ type: 'integer', value: 0x0001ffff }];
    const computerWrapGpt = repository.lab.runtimeState.sysvolReplicas[dc.id]
      .files['Policies/{' + guid + '}/GPT.INI'];
    computerWrapGpt.contentBase64 = 'W0dlbmVyYWxdDQpWZXJzaW9uPTEzMTA3MQ0K';
    computerWrapGpt.version = 0x0001ffff;
    const userRegistryPath = 'Policies/{' + guid + '}/User/Registry.pol';
    const validUserRegistryContent = currentSysvol.files[userRegistryPath].contentBase64;
    currentSysvol.files[userRegistryPath].contentBase64 = 'dGVzdA==';
    const malformedRead = await engine.execute(labId, 'server-02', runtimeId, 'gpo.gpt.read', {
      gpoObjectId: result.object.id,
      category: 'user'
    }, 'corr-gpo-read-malformed-registry-policy', context);
    expect(malformedRead).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_SCHEMA_VIOLATION' }
    });
    currentSysvol.files[userRegistryPath].contentBase64 = validUserRegistryContent;

    const computerPolicy = await engine.execute(labId, 'server-02', runtimeId, 'gpo.gpt.update', {
      gpoObjectId: result.object.id,
      category: 'computer',
      relativePath: 'Machine/Registry.pol',
      contentBase64: 'UFJlZwEAAABbAFMAbwBmAHQAdwBhAHIAZQBcAFAAbwBsAGkAYwBpAGUAcwBcAEUAeABhAG0AcABsAGUAAAA7AEUAbgBhAGIAbABlAGQAAAA7AAQAAAA7AAQAAAA7AAEAAABdAA==',
      expectedRevision: userPolicy.directoryRevision
    }, 'corr-gpo-update-computer-policy', context);
    expect(computerPolicy).toMatchObject({ ok: true, result: { gpcVersion: 65537 } });
    if (!computerPolicy.ok) return;
    context = await loginAdmin();
    currentReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    expect(currentReplica.objects[result.object.id].attributes.gPCMachineExtensionNames).toEqual([{
      type: 'string',
      value: '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]'
    }]);
    currentSysvol = repository.lab.runtimeState.sysvolReplicas[dc.id];
    expect(currentSysvol.files['Policies/{' + guid + '}/Machine/Registry.pol']).toMatchObject({
      contentBase64: 'UFJlZwEAAABbAFMAbwBmAHQAdwBhAHIAZQBcAFAAbwBsAGkAYwBpAGUAcwBcAEUAeABhAG0AcABsAGUAAAA7AEUAbgBhAGIAbABlAGQAAAA7AAQAAAA7AAQAAAA7AAEAAABdAA==', version: 65537
    });
    const readComputerPolicy = await engine.execute(labId, 'server-02', runtimeId, 'gpo.gpt.read', {
      gpoObjectId: result.object.id,
      category: 'computer'
    }, 'corr-gpo-read-computer-policy', context);
    expect(readComputerPolicy).toMatchObject({
      ok: true,
      result: {
        path: 'Policies/{' + guid + '}/Machine/Registry.pol',
        exists: true,
        contentBase64: 'UFJlZwEAAABbAFMAbwBmAHQAdwBhAHIAZQBcAFAAbwBsAGkAYwBpAGUAcwBcAEUAeABhAG0AcABsAGUAAAA7AEUAbgBhAGIAbABlAGQAAAA7AAQAAAA7AAQAAAA7AAEAAABdAA==',
        gpcVersion: 65537,
        gptIniVersion: 65537
      }
    });
    if (!readComputerPolicy.ok) return;
    context = await loginAdmin();
    const securityTemplateContent = btoa('[Privilege Rights]\r\nSeNetworkLogonRight = *S-1-5-32-544\r\n');
    const securityTemplate = await engine.execute(labId, 'server-02', runtimeId, 'gpo.gpt.update', {
      gpoObjectId: result.object.id,
      category: 'computer',
      relativePath: 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf',
      contentBase64: securityTemplateContent,
      expectedRevision: readComputerPolicy.directoryRevision
    }, 'corr-gpo-update-security-template', context);
    expect(securityTemplate).toMatchObject({ ok: true, result: { gpcVersion: 65538 } });
    if (!securityTemplate.ok) return;
    context = await loginAdmin();
    const readSecurityTemplate = await engine.execute(labId, 'server-02', runtimeId, 'gpo.gpt.read', {
      gpoObjectId: result.object.id,
      category: 'computer'
    }, 'corr-gpo-read-security-template', context);
    expect(readSecurityTemplate).toMatchObject({
      ok: true,
      result: {
        securityTemplateExists: true,
        securityTemplateEntries: [
          { section: 'Privilege Rights', name: 'SeNetworkLogonRight', value: '*S-1-5-32-544' }
        ],
        securityTemplateFileVersion: 65538,
        gpcVersion: 65538,
        gptIniVersion: 65538
      }
    });
    if (!readSecurityTemplate.ok) return;
    const secondUserPolicy = await engine.execute(labId, 'server-02', runtimeId, 'gpo.gpt.update', {
      gpoObjectId: result.object.id,
      category: 'user',
      relativePath: 'User/Preferences.xml',
      contentBase64: 'dGVzdA==',
      expectedRevision: readSecurityTemplate.directoryRevision
    }, 'corr-gpo-update-user-policy-second', context);
    expect(secondUserPolicy).toMatchObject({ ok: true, result: { gpcVersion: 131074 } });
    if (!secondUserPolicy.ok) return;
    context = await loginAdmin();

    const beforeMismatch = structuredClone(repository.lab);
    repository.lab.runtimeState.sysvolReplicas[dc.id].files['Policies/{' + guid + '}/GPT.INI'].version = 1;
    const inconsistentSnapshot = structuredClone(repository.lab);
    const inconsistentVersionUpdate = await engine.execute(labId, 'server-02', runtimeId, 'gpo.gpt.update', {
      gpoObjectId: result.object.id,
      category: 'user',
      relativePath: 'User/Blocked.pol',
      contentBase64: 'dGVzdA==',
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-update-version-mismatch', context);
    expect(inconsistentVersionUpdate).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_SCHEMA_VIOLATION' }
    });
    expect(repository.lab).toEqual(inconsistentSnapshot);
    repository.lab.runtimeState.sysvolReplicas[dc.id].files['Policies/{' + guid + '}/GPT.INI'].version =
      beforeMismatch.runtimeState.sysvolReplicas[dc.id].files['Policies/{' + guid + '}/GPT.INI'].version;

    const beforeUnsafePath = structuredClone(repository.lab);
    const unsafePath = await engine.execute(labId, 'server-02', runtimeId, 'gpo.gpt.update', {
      gpoObjectId: result.object.id,
      category: 'user',
      relativePath: 'User/../../outside.txt',
      contentBase64: 'dGVzdA==',
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-update-unsafe-path', context);
    expect(unsafePath).toMatchObject({ ok: false, error: { code: 'DIRECTORY_SCHEMA_VIOLATION' } });
    expect(repository.lab).toEqual(beforeUnsafePath);

    const snapshot = structuredClone(repository.lab);
    const duplicate = await engine.execute(labId, 'server-02', runtimeId, 'gpo.create', {
      displayName: 'workstation security baseline',
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-create-duplicate');
    expect(duplicate).toMatchObject({ ok: false, error: { code: 'DIRECTORY_OBJECT_EXISTS' } });
    expect(repository.lab).toEqual(snapshot);

    const stale = await engine.execute(labId, 'server-02', runtimeId, 'gpo.create', {
      displayName: 'Stale Revision GPO',
      expectedRevision: beforeRevision
    }, 'corr-gpo-create-stale');
    expect(stale).toMatchObject({ ok: false, error: { code: 'DIRECTORY_REVISION_CONFLICT' } });
    expect(repository.lab).toEqual(snapshot);

    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const domainRoot = replica.objects[domain.rootObjectId];
    const linked = await engine.execute(labId, 'server-02', runtimeId, 'gpo.link.mutate', {
      action: 'link',
      scopeObjectId: domainRoot.id,
      gpoObjectId: result.object.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-create-test-link', context);
    expect(linked.ok).toBe(true);
    if (!linked.ok) return;
    context = await loginAdmin();

    const defaultGpoPaths = Object.values(replica.objects)
      .filter(object => object.objectClasses.includes('groupPolicyContainer') && object.id !== result.object.id)
      .map(object => 'Policies/{' + object.objectGuid.toUpperCase() + '}/GPT.INI');
    const ordinaryUser = await createDirectoryObject('user', 'gpo-reader');
    context = await loginAdmin();
    const ordinaryPassword = 'Policy-Access!2026';
    expect(await auth.resetPassword(labId, 'server-02', runtimeId, context.sessionId,
      ordinaryUser.id, ordinaryPassword, repository.lab.runtimeState.directoryRevision)).toMatchObject({ ok: true });
    const ordinaryLogin = await auth.authenticate(labId, 'server-02', runtimeId, 'gpo-reader', ordinaryPassword);
    expect(ordinaryLogin.ok).toBe(true);
    if (!ordinaryLogin.ok) return;
    let ordinaryContext = auth.getContext(ordinaryLogin.session.sessionId, labId, 'server-02', runtimeId);
    expect(ordinaryContext).toBeTruthy();
    if (!ordinaryContext) return;
    const ordinaryRead = await engine.execute(labId, 'server-02', runtimeId, 'gpo.gpt.read', {
      gpoObjectId: result.object.id,
      category: 'user'
    }, 'corr-gpo-read-ordinary-user', ordinaryContext);
    expect(ordinaryRead).toMatchObject({
      ok: true,
      result: { exists: true, contentBase64: 'UFJlZwEAAABbAFMAbwBmAHQAdwBhAHIAZQBcAFAAbwBsAGkAYwBpAGUAcwBcAEUAeABhAG0AcABsAGUAAAA7AEUAbgBhAGIAbABlAGQAAAA7AAQAAAA7AAQAAAA7AAEAAABdAA==' }
    });

    context = await loginAdmin();
    const versionOnlyAce = {
      aceType: 'allow' as const,
      trusteeSid: ordinaryUser.objectSid!,
      accessMask: 0x20,
      objectTypeGuid: 'bf967a76-0de6-11d0-a285-00aa003049e2',
      inheritanceFlags: [],
      propagationFlags: [] as Array<'no-propagate' | 'inherit-only'>,
      inherited: false as const
    };
    const grantVersionOnly = await engine.execute(labId, 'server-02', runtimeId, 'security-descriptor.ace.add', {
      objectId: result.object.id,
      section: 'dacl',
      ace: versionOnlyAce,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-grant-version-only-write', context);
    expect(grantVersionOnly.ok).toBe(true);
    context = await loginAdmin();
    const versionOnlyLogin = await auth.authenticate(labId, 'server-02', runtimeId, 'gpo-reader', ordinaryPassword);
    expect(versionOnlyLogin.ok).toBe(true);
    if (!versionOnlyLogin.ok) return;
    const versionOnlyContext = auth.getContext(versionOnlyLogin.session.sessionId, labId, 'server-02', runtimeId);
    expect(versionOnlyContext).toBeTruthy();
    if (!versionOnlyContext) return;
    const extensionWriteDenied = await engine.execute(labId, 'server-02', runtimeId, 'gpo.gpt.update', {
      gpoObjectId: result.object.id,
      category: 'user',
      relativePath: 'User/Registry.pol',
      contentBase64: 'UFJlZwEAAAA=',
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-extension-write-denied', versionOnlyContext);
    expect(extensionWriteDenied).toMatchObject({
      ok: false,
      error: { code: 'DIRECTORY_NOT_AUTHORIZED', message: expect.stringContaining('gPCUserExtensionNames') }
    });
    const statusWriteDenied = await engine.execute(labId, 'server-02', runtimeId, 'gpo.status.update', {
      gpoObjectId: result.object.id,
      userDisabled: true,
      computerDisabled: false,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-flags-write-denied', versionOnlyContext);
    expect(statusWriteDenied).toMatchObject({
      ok: false,
      error: { code: 'DIRECTORY_NOT_AUTHORIZED', message: expect.stringContaining('flags') }
    });

    context = await loginAdmin();
    const beforeExtensionCleanupReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const gpoForAclCleanup = beforeExtensionCleanupReplica.objects[result.object.id];
    expect(gpoForAclCleanup.securityDescriptorId).toBeTruthy();
    if (!gpoForAclCleanup.securityDescriptorId) return;
    const gpoDescriptor = beforeExtensionCleanupReplica.securityDescriptors[gpoForAclCleanup.securityDescriptorId];
    expect(gpoDescriptor).toBeTruthy();
    if (!gpoDescriptor) return;
    const versionAceIndex = gpoDescriptor.dacl.findIndex((ace: AccessControlEntry) =>
      ace.trusteeSid === ordinaryUser.objectSid && ace.objectTypeGuid === 'bf967a76-0de6-11d0-a285-00aa003049e2');
    expect(versionAceIndex).toBeGreaterThanOrEqual(0);
    const removeVersionOnlyAce = await engine.execute(labId, 'server-02', runtimeId, 'security-descriptor.ace.remove', {
      objectId: result.object.id,
      section: 'dacl',
      index: versionAceIndex,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-remove-version-only-write', context);
    expect(removeVersionOnlyAce.ok).toBe(true);
    context = await loginAdmin();
    beforeExtensionCleanupReplica.objects[result.object.id].attributes.gPCUserExtensionNames = [{
      type: 'string',
      value: '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{11111111-1111-1111-1111-111111111111}]'
        + '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F73-3407-48AE-BA88-E8213C6761F1}]'
    }];
    const clearedUserPolicy = await engine.execute(labId, 'server-02', runtimeId, 'gpo.gpt.update', {
      gpoObjectId: result.object.id,
      category: 'user',
      relativePath: 'User/Registry.pol',
      contentBase64: 'UFJlZwEAAAA=',
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-clear-user-registry-policy', context);
    expect(clearedUserPolicy).toMatchObject({ ok: true, result: { gpcVersion: 196610 } });
    if (!clearedUserPolicy.ok) return;
    const afterClearReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    expect(afterClearReplica.objects[result.object.id].attributes.gPCUserExtensionNames).toEqual([{
      type: 'string',
      value: '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{11111111-1111-1111-1111-111111111111}]'
    }]);
    expect(afterClearReplica.objects[result.object.id].attributes.gPCMachineExtensionNames).toEqual([{
      type: 'string',
      value: '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]'
    }]);
    const refreshedOrdinaryLogin = await auth.authenticate(labId, 'server-02', runtimeId, 'gpo-reader', ordinaryPassword);
    expect(refreshedOrdinaryLogin.ok).toBe(true);
    if (!refreshedOrdinaryLogin.ok) return;
    ordinaryContext = auth.getContext(refreshedOrdinaryLogin.session.sessionId, labId, 'server-02', runtimeId);
    expect(ordinaryContext).toBeTruthy();
    if (!ordinaryContext) return;

    const beforeUnauthorizedDelete = structuredClone(repository.lab);
    const unauthorizedStatusUpdate = await engine.execute(labId, 'server-02', runtimeId, 'gpo.status.update', {
      gpoObjectId: result.object.id,
      userDisabled: true,
      computerDisabled: true,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-status-update-denied', ordinaryContext);
    expect(unauthorizedStatusUpdate).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' }
    });
    expect(repository.lab).toEqual(beforeUnauthorizedDelete);

    const unauthorizedPolicyUpdate = await engine.execute(labId, 'server-02', runtimeId, 'gpo.gpt.update', {
      gpoObjectId: result.object.id,
      category: 'user',
      relativePath: 'User/Unauthorized.pol',
      contentBase64: 'dGVzdA==',
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-create-test-update-denied', ordinaryContext);
    expect(unauthorizedPolicyUpdate).toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' } });
    expect(repository.lab).toEqual(beforeUnauthorizedDelete);

    const unauthorizedCopy = await engine.execute(labId, 'server-02', runtimeId, 'gpo.copy', {
      sourceGpoObjectId: result.object.id,
      displayName: 'Unauthorized GPO Copy',
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-create-test-copy-denied', ordinaryContext);
    expect(unauthorizedCopy).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' }
    });
    expect(repository.lab).toEqual(beforeUnauthorizedDelete);

    const unauthorizedDelete = await engine.execute(labId, 'server-02', runtimeId, 'gpo.delete', {
      gpoObjectId: result.object.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-create-test-delete-denied', ordinaryContext);
    expect(unauthorizedDelete).toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' } });
    expect(repository.lab).toEqual(beforeUnauthorizedDelete);

    const sourceCopyReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const sourceCopySysvol = repository.lab.runtimeState.sysvolReplicas[dc.id];
    const sourceGptPath = 'Policies/{' + guid + '}/GPT.INI';
    const sourceGptOriginal = sourceCopySysvol.files[sourceGptPath].contentBase64;
    const sourceVersionOriginal = sourceCopyReplica.objects[result.object.id].attributes.versionNumber;
    sourceCopyReplica.objects[result.object.id].attributes.versionNumber = [{ type: 'integer', value: 99 }];
    const beforeRejectedCopy = structuredClone(repository.lab);
    const rejectedVersionCopy = await engine.execute(labId, 'server-02', runtimeId, 'gpo.copy', {
      sourceGpoObjectId: result.object.id,
      displayName: 'Rejected Inconsistent Copy',
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-copy-version-mismatch');
    expect(rejectedVersionCopy).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_SCHEMA_VIOLATION' }
    });
    expect(repository.lab).toEqual(beforeRejectedCopy);
    sourceCopySysvol.files[sourceGptPath].contentBase64 = sourceGptOriginal;
    sourceCopyReplica.objects[result.object.id].attributes.versionNumber = sourceVersionOriginal;

    const sourceRegistryPath = 'Policies/{' + guid + '}/User/Registry.pol';
    const sourceRegistryOriginal = sourceCopySysvol.files[sourceRegistryPath].contentBase64;
    sourceCopySysvol.files[sourceRegistryPath].contentBase64 = 'dGVzdA==';
    const beforeRejectedRegistryCopy = structuredClone(repository.lab);
    const rejectedRegistryCopy = await engine.execute(labId, 'server-02', runtimeId, 'gpo.copy', {
      sourceGpoObjectId: result.object.id,
      displayName: 'Rejected Malformed Registry Copy',
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-copy-malformed-registry');
    expect(rejectedRegistryCopy).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_SCHEMA_VIOLATION' }
    });
    expect(repository.lab).toEqual(beforeRejectedRegistryCopy);
    sourceCopySysvol.files[sourceRegistryPath].contentBase64 = sourceRegistryOriginal;

    const sourceBeforeCopy = sourceCopyReplica.objects[result.object.id];
    const sourceDescriptorBeforeCopy = sourceCopyReplica.securityDescriptors[sourceBeforeCopy.securityDescriptorId!];
    const sourcePrefixForCopy = 'Policies/{' + guid + '}/';
    const sourceFileContents = Object.entries(sourceCopySysvol.files)
      .filter(([path]) => path.startsWith(sourcePrefixForCopy))
      .map(([path, file]) => [path.slice(sourcePrefixForCopy.length), file.contentBase64] as const);
    const copiedGpo = await engine.execute(labId, 'server-02', runtimeId, 'gpo.copy', {
      sourceGpoObjectId: result.object.id,
      displayName: 'Workstation Security Baseline Copy',
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-copy-source');
    expect(copiedGpo).toMatchObject({
      ok: true,
      result: { sourceGpoObjectId: result.object.id, copiedLinkCount: 0 }
    });
    if (!copiedGpo.ok) return;
    const copyResult = copiedGpo.result as {
      object: DirectoryObjectRecord;
      copiedSysvolPaths: string[];
      sysvolReplicaVersion: number;
    };
    expect(copyResult.object.id).not.toBe(result.object.id);
    expect(copyResult.object.objectGuid).not.toBe(sourceBeforeCopy.objectGuid);
    expect(copyResult.object.attributes.displayName).toEqual([{
      type: 'string', value: 'Workstation Security Baseline Copy'
    }]);
    expect(copyResult.object.attributes.versionNumber).toEqual([{ type: 'integer', value: 0 }]);
    expect(copyResult.object.attributes.flags).toEqual(sourceBeforeCopy.attributes.flags);
    expect(copyResult.object.attributes.gPCUserExtensionNames)
      .toEqual(sourceBeforeCopy.attributes.gPCUserExtensionNames);
    expect(copyResult.object.attributes.gPCMachineExtensionNames)
      .toEqual(sourceBeforeCopy.attributes.gPCMachineExtensionNames);
    const afterCopyReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const afterCopySysvol = repository.lab.runtimeState.sysvolReplicas[dc.id];
    const copiedDescriptor = afterCopyReplica.securityDescriptors[copyResult.object.securityDescriptorId!];
    expect(copiedDescriptor.dacl).toEqual(sourceDescriptorBeforeCopy.dacl);
    expect(copiedDescriptor.ownerSid).toBe(sourceDescriptorBeforeCopy.ownerSid);
    const copiedGuid = '{' + copyResult.object.objectGuid.toUpperCase() + '}';
    const copiedGptIni = afterCopySysvol.files['Policies/' + copiedGuid + '/GPT.INI'];
    expect(copiedGptIni).toMatchObject({
      version: 0,
      contentBase64: 'W0dlbmVyYWxdDQpWZXJzaW9uPTANCg=='
    });
    expect(copyResult.copiedSysvolPaths).toHaveLength(5);
    expect(afterCopySysvol.files['Policies/' + copiedGuid + '/User/Registry.pol']).toBeTruthy();
    expect(afterCopySysvol.files['Policies/' + copiedGuid + '/Machine/Registry.pol']).toBeTruthy();
    expect(afterCopySysvol.files['Policies/' + copiedGuid + '/User/Preferences.xml']).toBeTruthy();
    for (const [relativePath, contentBase64] of sourceFileContents) {
      if (relativePath.toLowerCase() === 'gpt.ini') continue;
      expect(afterCopySysvol.files['Policies/' + copiedGuid + '/' + relativePath]?.contentBase64)
        .toBe(contentBase64);
    }
    expect(Object.values(afterCopyReplica.linkedValues).some(link =>
      link.kind === 'gpo-link' && link.targetObjectId === copyResult.object.id)).toBe(false);

    const deleted = await engine.execute(labId, 'server-02', runtimeId, 'gpo.delete', {
      gpoObjectId: result.object.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-create-test-delete', context);
    expect(deleted).toMatchObject({
      ok: true,
      result: { gpoObjectId: result.object.id, removedLinkCount: 1, removedSysvolFileCount: 5 }
    });
    const persistedReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const persistedGpo = persistedReplica.objects[result.object.id];
    const partition = repository.lab.runtimeState.directoryPartitions[domain.namingContextPartitionId];
    const deletedObjects = persistedReplica.objects[partition.deletedObjectsContainerId!];
    expect(persistedGpo).toMatchObject({
      lifecycle: 'deleted',
      parentId: deletedObjects.id,
      attributes: { isDeleted: [{ type: 'boolean', value: true }] }
    });
    expect(persistedGpo.attributes.displayName).toBeUndefined();
    expect(Object.values(persistedReplica.deletedLinkedValues).some(link =>
      link.kind === 'gpo-link' && link.targetObjectId === result.object.id)).toBe(false);
    const persistedSysvol = repository.lab.runtimeState.sysvolReplicas[dc.id];
    expect(persistedSysvol.files['Policies/{' + guid + '}/GPT.INI']).toBeUndefined();
    expect(persistedSysvol.files['Policies/{' + guid + '}/User/Registry.pol']).toBeUndefined();
    expect(persistedSysvol.files['Policies/{' + guid + '}/Machine/Registry.pol']).toBeUndefined();
    expect(persistedSysvol.files['Policies/{' + guid + '}/User/Preferences.xml']).toBeUndefined();
    for (const path of defaultGpoPaths) expect(persistedSysvol.files[path]).toBeTruthy();
    expect(Object.values(persistedReplica.linkedValues).some(link =>
      link.kind === 'gpo-link' && link.targetObjectId === result.object.id)).toBe(false);
    const afterDelete = await engine.execute(labId, 'server-02', runtimeId, 'gpo.list', {});
    expect(afterDelete.ok).toBe(true);
    if (afterDelete.ok) {
      const remaining = afterDelete.result as Array<{ object: DirectoryObjectRecord }>;
      expect(remaining).toHaveLength(3);
      expect(remaining.some(item => item.object.id === result.object.id)).toBe(false);
      expect(remaining.some(item => item.object.attributes.displayName?.[0]?.value
        === 'Workstation Security Baseline Copy')).toBe(true);
    }
  });

  it('creates, updates, reorders and removes GPO links on the active DC replica', async () => {
    const created = await bootstrap();
    expect(created.ok).toBe(true);
    if (!created.ok) return;
    const gPLinkSchema = await engine.execute(labId, 'server-02', runtimeId, 'schema.attribute.get', {
      attribute: 'gPLink'
    }, 'corr-gpo-gplink-schema');
    expect(gPLinkSchema).toMatchObject({
      ok: true,
      result: { ldapDisplayName: 'gPLink', schemaIdGuid: 'f30e3bbe-9ff0-11d1-b603-0000f80367c1', writePolicy: 'dedicated-operation' }
    });

    const dc = Object.values(repository.lab.runtimeState.domainControllers)[0];
    const facts = repository.lab.runtimeState.machineCapabilities['server-02'];
    facts.revision += 1;
    facts.capturedAt = now;
    facts.windowsServices.NTDS = 'running';
    const activated = await engine.execute(labId, 'server-02', runtimeId, 'dc.activate', {
      domainControllerId: dc.id
    }, 'corr-gpo-link-activate');
    expect(activated.ok).toBe(true);

    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const scope = Object.values(replica.objects).find(object =>
      object.objectClasses.includes('domainDNS') && object.namingContextRoot)!;
    const gpcs = Object.values(replica.objects).filter(object =>
      object.objectClasses.includes('groupPolicyContainer'));
    const domainPolicy = gpcs.find(object => object.attributes.displayName?.[0]?.value === 'Default Domain Policy')!;
    const dcPolicy = gpcs.find(object => object.attributes.displayName?.[0]?.value === 'Default Domain Controllers Policy')!;

    const linked = await engine.execute(labId, 'server-02', runtimeId, 'gpo.link.mutate', {
      action: 'link', scopeObjectId: scope.id, gpoObjectId: dcPolicy.id, order: 1,
      enabled: true, enforced: false, expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-link-create');
    expect(linked).toMatchObject({ ok: true });
    if (!linked.ok) return;
    const duplicate = await engine.execute(labId, 'server-02', runtimeId, 'gpo.link.mutate', {
      action: 'link', scopeObjectId: scope.id, gpoObjectId: dcPolicy.id,
      expectedRevision: linked.directoryRevision
    }, 'corr-gpo-link-duplicate');
    expect(duplicate).toMatchObject({ ok: false, error: { code: 'DIRECTORY_OBJECT_EXISTS' } });
    const stale = await engine.execute(labId, 'server-02', runtimeId, 'gpo.link.mutate', {
      action: 'unlink', scopeObjectId: scope.id, gpoObjectId: dcPolicy.id,
      expectedRevision: linked.directoryRevision - 1
    }, 'corr-gpo-link-stale-revision');
    expect(stale).toMatchObject({ ok: false, error: { code: 'DIRECTORY_REVISION_CONFLICT' } });
    let current = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    let links = Object.values(current.linkedValues).filter(link =>
      link.kind === 'gpo-link' && link.sourceObjectId === scope.id).sort((a, b) => (a.order || 1) - (b.order || 1));
    expect(links.map(link => ({ target: link.targetObjectId, order: link.order }))).toEqual([
      { target: dcPolicy.id, order: 1 },
      { target: domainPolicy.id, order: 2 }
    ]);

    const updated = await engine.execute(labId, 'server-02', runtimeId, 'gpo.link.mutate', {
      action: 'update', scopeObjectId: scope.id, gpoObjectId: dcPolicy.id,
      enabled: false, enforced: true, expectedRevision: linked.directoryRevision
    }, 'corr-gpo-link-update');
    expect(updated.ok).toBe(true);
    if (!updated.ok) return;
    current = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const changedLink = Object.values(current.linkedValues).find(link =>
      link.kind === 'gpo-link' && link.sourceObjectId === scope.id && link.targetObjectId === dcPolicy.id)!;
    expect(changedLink.options).toBe(3);
    expect(changedLink.version).toBe(2);

    const removed = await engine.execute(labId, 'server-02', runtimeId, 'gpo.link.mutate', {
      action: 'unlink', scopeObjectId: scope.id, gpoObjectId: dcPolicy.id,
      expectedRevision: updated.directoryRevision
    }, 'corr-gpo-link-remove');
    expect(removed.ok).toBe(true);
    current = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    links = Object.values(current.linkedValues).filter(link =>
      link.kind === 'gpo-link' && link.sourceObjectId === scope.id);
    expect(links).toHaveLength(1);
    expect(links[0]).toMatchObject({ targetObjectId: domainPolicy.id, order: 1 });
  });

  it('passes the gpo lab check after a real OU + GPO + link mutation', async () => {
    await activateDirectoryWriter();
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const ouResult = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: domain.rootObjectId,
      objectClass: 'organizationalUnit',
      rdnValue: 'Staff',
      attributes: {},
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-check-create-ou');
    if (!ouResult.ok) throw new Error(JSON.stringify(ouResult));
    const ou = ouResult.result as DirectoryObjectRecord;
    const gpoResult = await engine.execute(labId, 'server-02', runtimeId, 'gpo.create', {
      displayName: 'Staff Policy',
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-check-create-gpo');
    if (!gpoResult.ok) throw new Error(JSON.stringify(gpoResult));
    const gpo = (gpoResult.result as { object: DirectoryObjectRecord }).object;
    const rule = {
      type: 'gpo' as const, domainName: domain.dnsName, name: 'Staff Policy',
      linkedToOu: 'Staff', label: 'Staff Policy linked to Staff OU'
    };
    expect((await evaluateCheckRule(rule, { lab: repository.lab })).passed).toBe(false);
    const linked = await engine.execute(labId, 'server-02', runtimeId, 'gpo.link.mutate', {
      action: 'link', scopeObjectId: ou.id, gpoObjectId: gpo.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-check-link');
    expect(linked.ok, JSON.stringify(linked)).toBe(true);
    expect((await evaluateCheckRule(rule, { lab: repository.lab })).passed).toBe(true);
    const unlinked = await engine.execute(labId, 'server-02', runtimeId, 'gpo.link.mutate', {
      action: 'unlink', scopeObjectId: ou.id, gpoObjectId: gpo.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-check-unlink');
    expect(unlinked.ok, JSON.stringify(unlinked)).toBe(true);
    expect((await evaluateCheckRule(rule, { lab: repository.lab })).passed).toBe(false);
  });

  it('resolves GPO inheritance, Block Inheritance and Enforced precedence for computer targets', async () => {
    await activateDirectoryWriter();
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const gpoTestDc = Object.values(repository.lab.runtimeState.domainControllers)
      .find(item => item.machineId === 'server-02')!;
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const domainPolicy = Object.values(replica.objects).find(object =>
      object.objectClasses.includes('groupPolicyContainer')
      && object.attributes.displayName?.[0]?.value === 'Default Domain Policy')!;
    const createOu = async (name: string, parentObjectId: string) => {
      const result = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
        partitionId: domain.namingContextPartitionId,
        parentObjectId,
        objectClass: 'organizationalUnit',
        rdnValue: name,
        attributes: {},
        expectedRevision: repository.lab.runtimeState.directoryRevision
      }, 'corr-gpo-inheritance-create-' + name);
      if (!result.ok) throw new Error(JSON.stringify(result));
      return result.result as DirectoryObjectRecord;
    };
    const parentOu = await createOu('GPO-Parent', domain.rootObjectId);
    const childOu = await createOu('GPO-Child', parentOu.id);
    const computerResult = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: childOu.id,
      objectClass: 'computer',
      rdnValue: 'GPO-CLIENT-01',
      attributes: { sAMAccountName: [{ type: 'string', value: 'GPO-CLIENT-01$' }] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-inheritance-create-computer');
    expect(computerResult.ok, JSON.stringify(computerResult)).toBe(true);
    if (!computerResult.ok) return;
    const computer = computerResult.result as DirectoryObjectRecord;
    const createGpo = async (name: string) => {
      const result = await engine.execute(labId, 'server-02', runtimeId, 'gpo.create', {
        displayName: name,
        expectedRevision: repository.lab.runtimeState.directoryRevision
      }, 'corr-gpo-inheritance-create-' + name);
      if (!result.ok) throw new Error(JSON.stringify(result));
      return (result.result as { object: DirectoryObjectRecord }).object;
    };
    const parentGpo = await createGpo('Parent OU Baseline');
    const childGpo = await createGpo('Child OU Baseline');
    const mutateLink = (action: 'link' | 'update', scopeObjectId: string, gpoObjectId: string,
      options: { order?: number; enabled?: boolean; enforced?: boolean }) =>
      engine.execute(labId, 'server-02', runtimeId, 'gpo.link.mutate', {
        action, scopeObjectId, gpoObjectId, ...options,
        expectedRevision: repository.lab.runtimeState.directoryRevision
      });
    const domainEnforced = await mutateLink('update', domain.rootObjectId, domainPolicy.id,
      { enabled: true, enforced: true });
    expect(domainEnforced.ok).toBe(true);
    const parentLinked = await mutateLink('link', parentOu.id, parentGpo.id,
      { enabled: true, enforced: false });
    expect(parentLinked.ok).toBe(true);
    const childLinked = await mutateLink('link', childOu.id, childGpo.id,
      { enabled: true, enforced: false });
    expect(childLinked.ok).toBe(true);

    const blocked = await engine.execute(labId, 'server-02', runtimeId, 'gpo.scope.options.update', {
      scopeObjectId: childOu.id,
      blockInheritance: true,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-inheritance-block-child');
    expect(blocked).toMatchObject({
      ok: true, result: { gPOptions: 1, blockInheritance: true, changed: true }
    });
    const effectiveBlocked = await engine.execute(labId, 'server-02', runtimeId, 'gpo.effective', {
      targetObjectId: computer.id,
      category: 'computer',
      domainControllerId: gpoTestDc.id
    }, 'corr-gpo-inheritance-effective-blocked');
    expect(effectiveBlocked).toMatchObject({
      ok: true,
      result: {
        category: 'computer',
        appliedGpos: [
          { gpoObject: { id: domainPolicy.id }, enforced: true },
          { gpoObject: { id: childGpo.id }, enforced: false }
        ],
        ignoredGpos: [
          { gpoObjectId: parentGpo.id, reason: 'blocked-by-inheritance' }
        ]
      }
    });
    if (!effectiveBlocked.ok) return;
    const effectiveResult = effectiveBlocked.result as {
      appliedGpos: Array<{ gpoObject: DirectoryObjectRecord; applicationOrder: number }>;
      scopeChain: Array<{ objectId: string; blockInheritance: boolean }>;
    };
    expect(effectiveResult.appliedGpos.map(item => item.applicationOrder)).toEqual([1, 2]);
    expect(effectiveResult.scopeChain.map(item => item.objectId)).toEqual([
      domain.rootObjectId, parentOu.id, childOu.id
    ]);
    expect(effectiveResult.scopeChain[2].blockInheritance).toBe(true);

    const removeEnforced = await mutateLink('update', domain.rootObjectId, domainPolicy.id,
      { enabled: true, enforced: false });
    expect(removeEnforced.ok).toBe(true);
    const effectiveWithoutEnforced = await engine.execute(labId, 'server-02', runtimeId, 'gpo.effective', {
      targetObjectId: computer.id,
      category: 'computer',
      domainControllerId: gpoTestDc.id
    }, 'corr-gpo-inheritance-effective-nonenforced');
    expect(effectiveWithoutEnforced).toMatchObject({
      ok: true,
      result: {
        appliedGpos: [{ gpoObject: { id: childGpo.id } }],
        ignoredGpos: [
          { gpoObjectId: domainPolicy.id, reason: 'blocked-by-inheritance' },
          { gpoObjectId: parentGpo.id, reason: 'blocked-by-inheritance' }
        ]
      }
    });

    const unblocked = await engine.execute(labId, 'server-02', runtimeId, 'gpo.scope.options.update', {
      scopeObjectId: childOu.id,
      blockInheritance: false,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-inheritance-unblock-child');
    expect(unblocked).toMatchObject({
      ok: true, result: { gPOptions: 0, blockInheritance: false, changed: true }
    });
    const effectiveRestored = await engine.execute(labId, 'server-02', runtimeId, 'gpo.effective', {
      targetObjectId: computer.id,
      category: 'computer',
      domainControllerId: gpoTestDc.id
    }, 'corr-gpo-inheritance-effective-restored');
    expect(effectiveRestored).toMatchObject({
      ok: true,
      result: {
        appliedGpos: [
          { gpoObject: { id: domainPolicy.id } },
          { gpoObject: { id: parentGpo.id } },
          { gpoObject: { id: childGpo.id } }
        ],
        ignoredGpos: []
      }
    });

    // Security filtering uses the target user's token, not the GPMC operator.
    const userResult = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: childOu.id,
      objectClass: 'user',
      rdnValue: 'GPO-USER-01',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'gpo-user-01' }],
        userPrincipalName: [{ type: 'string', value: 'gpo-user-01@corp.example.test' }]
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-filter-create-user');
    expect(userResult.ok, JSON.stringify(userResult)).toBe(true);
    if (!userResult.ok) return;
    const targetUser = userResult.result as DirectoryObjectRecord;

    const groupResult = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: domain.rootObjectId,
      objectClass: 'group',
      rdnValue: 'GPO-Apply-Readers',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'GPO-Apply-Readers' }],
        groupType: [{ type: 'integer', value: -2147483646 }]
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-filter-create-group');
    expect(groupResult.ok, JSON.stringify(groupResult)).toBe(true);
    if (!groupResult.ok) return;
    const applyGroup = groupResult.result as DirectoryObjectRecord;

    const filteredGpo = await createGpo('Security Filtered User Policy');
    const filteredLink = await mutateLink('link', childOu.id, filteredGpo.id,
      { enabled: true, enforced: false });
    expect(filteredLink.ok).toBe(true);
    const filterDc = gpoTestDc;
    const filterReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.domainControllerId === filterDc.id && item.partitionId === domain.namingContextPartitionId)!;
    const filteredGpoRecord = filterReplica.objects[filteredGpo.id];
    let filteredDescriptor = filterReplica.securityDescriptors[filteredGpoRecord.securityDescriptorId!];
    const applyGuid = 'edacfd8f-ffb3-11d1-b41d-00a0c968f939';
    const authApplyIndex = filteredDescriptor.dacl.findIndex(ace =>
      ace.aceType === 'allow' && ace.trusteeSid === 'S-1-5-11'
      && ace.objectTypeGuid?.replace(/[{}]/g, '').toLowerCase() === applyGuid);
    expect(authApplyIndex).toBeGreaterThanOrEqual(0);
    if (authApplyIndex >= 0) filteredDescriptor.dacl.splice(authApplyIndex, 1);
    filteredDescriptor.dacl.push({
      aceType: 'allow',
      trusteeSid: applyGroup.objectSid!,
      accessMask: DirectoryAccessMask.ControlAccess,
      objectTypeGuid: applyGuid,
      inheritanceFlags: [],
      propagationFlags: [],
      inherited: false
    });

    // Distribution groups have the same scope dimension as security groups,
    // but their SIDs must not enter an access token or satisfy GPO security
    // filtering. The account remains a directory member of the group.
    const distributionResult = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: domain.rootObjectId,
      objectClass: 'group',
      rdnValue: 'GPO-Dist-Readers',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'GPO-Dist-Readers' }],
        groupType: [{ type: 'integer', value: 2 }]
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-filter-create-distribution-group');
    expect(distributionResult.ok, JSON.stringify(distributionResult)).toBe(true);
    if (!distributionResult.ok) return;
    const distributionGroup = distributionResult.result as DirectoryObjectRecord;
    const addDistributionMember = await engine.execute(labId, 'server-02', runtimeId, 'group.member.add', {
      groupId: distributionGroup.id,
      memberId: targetUser.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-filter-add-distribution-member');
    expect(addDistributionMember.ok).toBe(true);
    const distributionMembers = await engine.execute(labId, 'server-02', runtimeId, 'group.members.list', {
      groupId: distributionGroup.id
    });
    expect(distributionMembers).toMatchObject({
      ok: true,
      result: { members: [expect.objectContaining({ object: expect.objectContaining({ id: targetUser.id }) })] }
    });

    // Replace the security-group ACE with an otherwise identical ACE for the
    // distribution group. Membership alone must not grant Apply Group Policy.
    filteredDescriptor.dacl.splice(0, filteredDescriptor.dacl.length, {
      aceType: 'allow',
      trusteeSid: distributionGroup.objectSid!,
      accessMask: DirectoryAccessMask.ControlAccess,
      objectTypeGuid: applyGuid,
      inheritanceFlags: [],
      propagationFlags: [],
      inherited: false
    });
    const distributionCannotFilter = await engine.execute(labId, 'server-02', runtimeId, 'gpo.effective', {
      targetObjectId: targetUser.id,
      category: 'user',
      domainControllerId: gpoTestDc.id
    }, 'corr-gpo-filter-distribution-group-not-token');
    expect(distributionCannotFilter).toMatchObject({
      ok: true,
      result: {
        ignoredGpos: expect.arrayContaining([expect.objectContaining({
          gpoObjectId: filteredGpo.id, reason: 'security-filter-no-apply'
        })])
      }
    });

    // Restore the security-enabled group ACE; its membership is eligible for
    // the target user's token and the existing assertions below verify access.
    filteredDescriptor.dacl.splice(0, filteredDescriptor.dacl.length, {
      aceType: 'allow',
      trusteeSid: applyGroup.objectSid!,
      accessMask: DirectoryAccessMask.ControlAccess,
      objectTypeGuid: applyGuid,
      inheritanceFlags: [],
      propagationFlags: [],
      inherited: false
    });

    const deniedByFilter = await engine.execute(labId, 'server-02', runtimeId, 'gpo.effective', {
      targetObjectId: targetUser.id,
      category: 'user',
      domainControllerId: gpoTestDc.id
    }, 'corr-gpo-filter-user-not-member');
    expect(deniedByFilter).toMatchObject({
      ok: true,
      result: {
        ignoredGpos: expect.arrayContaining([expect.objectContaining({
          gpoObjectId: filteredGpo.id, reason: 'security-filter-no-apply'
        })])
      }
    });
    if (!deniedByFilter.ok) throw new Error('GPO security-filter evaluation failed.');
    expect((deniedByFilter.result as { appliedGpos: Array<{ gpoObject: DirectoryObjectRecord }> })
      .appliedGpos.some(item => item.gpoObject.id === filteredGpo.id)).toBe(false);

    const addApplyGroupMember = await engine.execute(labId, 'server-02', runtimeId, 'group.member.add', {
      groupId: applyGroup.id,
      memberId: targetUser.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-filter-add-user-to-group');
    expect(addApplyGroupMember.ok).toBe(true);
    const refreshedFilterReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.domainControllerId === filterDc.id && item.partitionId === domain.namingContextPartitionId)!;
    filteredDescriptor = refreshedFilterReplica.securityDescriptors[
      refreshedFilterReplica.objects[filteredGpo.id].securityDescriptorId!
    ];
    const allowedByFilter = await engine.execute(labId, 'server-02', runtimeId, 'gpo.effective', {
      targetObjectId: targetUser.id,
      category: 'user',
      domainControllerId: gpoTestDc.id
    }, 'corr-gpo-filter-user-member');
    expect(allowedByFilter.ok).toBe(true);
    if (!allowedByFilter.ok) throw new Error('GPO security-filter evaluation failed.');
    expect((allowedByFilter.result as { appliedGpos: Array<{ gpoObject: DirectoryObjectRecord }> })
      .appliedGpos.some(item => item.gpoObject.id === filteredGpo.id)).toBe(true);

    const filteredUserPolicy = await engine.execute(labId, 'server-02', runtimeId, 'gpo.gpt.update', {
      gpoObjectId: filteredGpo.id,
      category: 'user',
      relativePath: 'User/Registry.pol',
      contentBase64: 'UFJlZwEAAABbAFMAbwBmAHQAdwBhAHIAZQBcAFAAbwBsAGkAYwBpAGUAcwBcAEUAeABhAG0AcABsAGUAAAA7AEUAbgBhAGIAbABlAGQAAAA7AAQAAAA7AAQAAAA7AAEAAABdAA==',
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-gpo-filter-write-user-policy');
    expect(filteredUserPolicy.ok, JSON.stringify(filteredUserPolicy)).toBe(true);
    if (!filteredUserPolicy.ok) throw new Error('Could not write the filtered GPO test policy.');
    const processedUserPolicy = await engine.execute(labId, 'server-02', runtimeId, 'gpo.process', {
      targetObjectId: targetUser.id,
      category: 'user',
      domainControllerId: gpoTestDc.id
    }, 'corr-gpo-process-filtered-user-policy');
    expect(processedUserPolicy.ok, JSON.stringify(processedUserPolicy)).toBe(true);
    if (!processedUserPolicy.ok) throw new Error('GPO policy processing failed.');
    expect(processedUserPolicy.result).toMatchObject({
      targetObjectId: targetUser.id,
      category: 'user',
      resultantPolicy: [{
        key: 'Software\\Policies\\Example',
        valueName: 'Enabled',
        type: 4,
        data: 1,
        winningGpoId: filteredGpo.id,
        winningGpoName: 'Security Filtered User Policy'
      }]
    });
    const refreshedPolicyReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.domainControllerId === filterDc.id && item.partitionId === domain.namingContextPartitionId)!;
    filteredDescriptor = refreshedPolicyReplica.securityDescriptors[
      refreshedPolicyReplica.objects[filteredGpo.id].securityDescriptorId!
    ];

    const authReadIndex = filteredDescriptor.dacl.findIndex(ace =>
      ace.aceType === 'allow' && ace.trusteeSid === 'S-1-5-11'
      && (ace.accessMask & 0x00020094) === 0x00020094);
    expect(authReadIndex).toBeGreaterThanOrEqual(0);
    const authReadAce = authReadIndex >= 0
      ? structuredClone(filteredDescriptor.dacl.splice(authReadIndex, 1)[0]) : undefined;
    // Security filtering now evaluates the effective DACL through the
    // unified directory access entry, inherited ACEs included. The
    // uniform default DACL makes Authenticated Users Read inheritable
    // from the Policies container chain, so block inheritance here to
    // model a GPO whose Read grant was actually removed.
    if (!filteredDescriptor.controlFlags.includes('DACL_PROTECTED')) {
      filteredDescriptor.controlFlags.push('DACL_PROTECTED');
    }
    const deniedRead = await engine.execute(labId, 'server-02', runtimeId, 'gpo.effective', {
      targetObjectId: targetUser.id,
      category: 'user',
      domainControllerId: gpoTestDc.id
    }, 'corr-gpo-filter-user-no-read');
    expect(deniedRead).toMatchObject({
      ok: true,
      result: {
        ignoredGpos: expect.arrayContaining([expect.objectContaining({
          gpoObjectId: filteredGpo.id, reason: 'security-filter-no-read'
        })])
      }
    });
    if (!deniedRead.ok) throw new Error('GPO read permission evaluation failed.');
    expect((deniedRead.result as { appliedGpos: Array<{ gpoObject: DirectoryObjectRecord }> })
      .appliedGpos.some(item => item.gpoObject.id === filteredGpo.id)).toBe(false);
    if (authReadAce) filteredDescriptor.dacl.splice(Math.max(0, authReadIndex), 0, authReadAce);
    filteredDescriptor.controlFlags = filteredDescriptor.controlFlags
      .filter(flag => flag !== 'DACL_PROTECTED');

    // An explicit Deny Apply Group Policy ACE must override a later Allow.
    filteredDescriptor.dacl.unshift({
      aceType: 'deny',
      trusteeSid: applyGroup.objectSid!,
      accessMask: DirectoryAccessMask.ControlAccess,
      objectTypeGuid: applyGuid,
      inheritanceFlags: [],
      propagationFlags: [],
      inherited: false
    });
    const deniedByExplicitAce = await engine.execute(labId, 'server-02', runtimeId, 'gpo.effective', {
      targetObjectId: targetUser.id,
      category: 'user',
      domainControllerId: gpoTestDc.id
    }, 'corr-gpo-filter-explicit-deny');
    expect(deniedByExplicitAce).toMatchObject({
      ok: true,
      result: {
        ignoredGpos: expect.arrayContaining([expect.objectContaining({
          gpoObjectId: filteredGpo.id, reason: 'security-filter-no-apply'
        })])
      }
    });
    if (!deniedByExplicitAce.ok) throw new Error('GPO deny ACE evaluation failed.');
    expect((deniedByExplicitAce.result as { appliedGpos: Array<{ gpoObject: DirectoryObjectRecord }> })
      .appliedGpos.some(item => item.gpoObject.id === filteredGpo.id)).toBe(false);

    // The computer token is resolved independently and includes its primary group.
    if (!authReadAce) throw new Error('Authenticated Users read ACE fixture is missing.');
    filteredDescriptor.dacl.splice(0, filteredDescriptor.dacl.length, authReadAce, {
      aceType: 'allow',
      trusteeSid: domain.domainSid + '-515',
      accessMask: DirectoryAccessMask.ControlAccess,
      objectTypeGuid: applyGuid,
      inheritanceFlags: [],
      propagationFlags: [],
      inherited: false
    });
    expect(computer.attributes.primaryGroupID).toEqual([{ type: 'integer', value: 515 }]);
    const computerMembershipProjection = await engine.execute(labId, 'server-02', runtimeId, 'object.memberof.list', {
      objectId: computer.id,
      recursive: true
    }, 'corr-gpo-filter-computer-memberships');
    expect(computerMembershipProjection.ok).toBe(true);
    if (!computerMembershipProjection.ok) throw new Error('Computer membership projection failed.');
    expect((computerMembershipProjection.result as { groups: Array<{ group: DirectoryObjectRecord }> })
      .groups.some(item => item.group.objectSid === domain.domainSid + '-515')).toBe(true);

    const allowedComputerByPrimaryGroup = await engine.execute(labId, 'server-02', runtimeId, 'gpo.effective', {
      targetObjectId: computer.id,
      category: 'computer',
      domainControllerId: gpoTestDc.id
    }, 'corr-gpo-filter-computer-primary-group');
    expect(allowedComputerByPrimaryGroup.ok).toBe(true);
    if (!allowedComputerByPrimaryGroup.ok) throw new Error('Computer GPO security-filter evaluation failed.');
    const computerEffectiveResult = allowedComputerByPrimaryGroup.result as {
      targetDomainControllerId: string;
    };
    expect(computerEffectiveResult.targetDomainControllerId).toBe(filterDc.id);
    const computerAppliedFilteredGpo = (allowedComputerByPrimaryGroup.result as {
      appliedGpos: Array<{ gpoObject: DirectoryObjectRecord }>;
      ignoredGpos: Array<{ gpoObjectId: string; reason: string }>;
    }).appliedGpos.some(item => item.gpoObject.id === filteredGpo.id);
    if (!computerAppliedFilteredGpo) {
      const ignoredFiltered = (allowedComputerByPrimaryGroup.result as {
        ignoredGpos: Array<{ gpoObjectId: string; reason: string }>;
      }).ignoredGpos.filter(item => item.gpoObjectId === filteredGpo.id);
      throw new Error('Computer GPO security filtering diagnostics: ' + JSON.stringify({
        targetDomainControllerId: computerEffectiveResult.targetDomainControllerId,
        filteredGpoId: filteredGpo.id,
        ignoredFiltered
      }));
    }

    // Store an actual machine security template on the selected DC. The
    // member Runtime must fetch this GPT file from the DC's SYSVOL replica.
    const filterDcFacts = repository.lab.runtimeState.machineCapabilities[filterDc.machineId];
    if (!filterDcFacts) throw new Error('Selected GPO DC has no Host capability facts.');
    const machinePolicyText = '[Privilege Rights]\r\n'
      + 'SeRemoteInteractiveLogonRight = *' + domain.domainSid + '-512\r\n';
    const machinePolicyUpdate = await engine.execute(
      labId, filterDc.machineId, filterDcFacts.runtimeId, 'gpo.gpt.update', {
        gpoObjectId: filteredGpo.id,
        category: 'computer',
        relativePath: 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf',
        contentBase64: btoa(machinePolicyText),
        expectedRevision: repository.lab.runtimeState.directoryRevision
      }, 'corr-gpo-filter-write-machine-template');
    expect(machinePolicyUpdate.ok, JSON.stringify(machinePolicyUpdate)).toBe(true);
    if (!machinePolicyUpdate.ok) throw new Error('Could not write the selected DC machine security template.');

    // SERVER01 is a member Runtime. It has no AD DS role; it must obtain GPT
    // data from the DC selected by gpo.effective rather than impersonating a DC.
    repository.lab.runtimeState.machines['server-01'].powerState = 'running';
    repository.lab.runtimeState.machines['server-01'].bootState = 'ready';
    repository.lab.runtimeState.machineCapabilities['server-01'] = {
      machineId: 'server-01',
      runtimeId: 'runtime-member-server-01',
      providerId: 'winlab',
      revision: 1,
      capturedAt: now,
      installedRoles: [],
      windowsServices: {}
    };
    const processedFromMember = await engine.execute(
      labId, 'server-01', 'runtime-member-server-01', 'gpo.process', {
        targetObjectId: computer.id,
        category: 'computer',
        domainControllerId: filterDc.id
      }, 'corr-gpo-process-from-member-runtime');
    expect(processedFromMember.ok, JSON.stringify(processedFromMember)).toBe(true);
    if (!processedFromMember.ok) throw new Error('Member Runtime GPO processing failed.');
    expect(processedFromMember.result).toMatchObject({
      targetObjectId: computer.id,
      targetDomainControllerId: filterDc.id,
      category: 'computer',
      appliedGpos: expect.arrayContaining([expect.objectContaining({
        gpoObjectId: filteredGpo.id
      })]),
      resultantSecurityTemplate: expect.arrayContaining([expect.objectContaining({
        section: 'Privilege Rights',
        name: 'SeRemoteInteractiveLogonRight',
        value: '*' + domain.domainSid + '-512',
        winningGpoId: filteredGpo.id
      })])
    });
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

    const substring = await engine.execute(labId, 'server-02', runtimeId, 'object.search', {
      partitionId: domain.namingContextPartitionId,
      filter: { op: 'substring', attribute: 'sAMAccountName', initial: 'admin', any: [], final: 'trator' }
    });
    expect(substring).toMatchObject({ ok: true, result: { total: 1, objects: [{ rdnValue: 'Administrator' }] } });

    const personCategory = await engine.execute(labId, 'server-02', runtimeId, 'object.search', {
      partitionId: domain.namingContextPartitionId,
      filter: { op: 'eq', attribute: 'objectCategory', value: { type: 'string', value: 'person' } }
    });
    expect(personCategory.ok, JSON.stringify(personCategory)).toBe(true);
    if (personCategory.ok) {
      const personObjects = (personCategory.result as { objects: Array<{ rdnValue: string; objectClasses: string[] }> }).objects;
      expect(personObjects.some(object => object.rdnValue === 'Administrator')).toBe(true);
      expect(personObjects.every(object => object.objectClasses.includes('user') && !object.objectClasses.includes('computer'))).toBe(true);
    }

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

    const revisionBeforeDuplicate = repository.lab.runtimeState.directoryRevision;
    const ridBeforeDuplicate = repository.lab.runtimeState.domains[domain.id].ridAllocation.nextRid;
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
    expect(repository.lab.runtimeState.directoryRevision).toBe(revisionBeforeDuplicate);
    expect(repository.lab.runtimeState.domains[domain.id].ridAllocation.nextRid).toBe(ridBeforeDuplicate);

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

    const aliceReplicaObject = repository.lab.runtimeState.directoryReplicas[replica.id].objects[createdObject.id];
    aliceReplicaObject.attributes.systemFlags = [{ type: 'integer', value: 0 }];
    repository.lab.runtimeState.directoryReplicas[replica.id].attributeReplicationMetadata[createdObject.id + ':systemflags'] = {
      objectId: createdObject.id,
      attributeName: 'systemFlags',
      version: 1,
      originatingChangeTime: aliceReplicaObject.modifiedAt,
      originatingInvocationId: replica.invocationId,
      originatingUsn: aliceReplicaObject.usnChanged,
      localUsn: aliceReplicaObject.usnChanged
    };
    aliceReplicaObject.attributes.isRecycled = [{ type: 'boolean', value: false }];
    aliceReplicaObject.attributes['msDS-LastKnownRDN'] = [{ type: 'string', value: 'alice-renamed' }];
    for (const [key, attributeName] of [
      [createdObject.id + ':isrecycled', 'isRecycled'],
      [createdObject.id + ':msds-lastknownrdn', 'msDS-LastKnownRDN']
    ]) {
      repository.lab.runtimeState.directoryReplicas[replica.id].attributeReplicationMetadata[key] = {
        objectId: createdObject.id,
        attributeName,
        version: 1,
        originatingChangeTime: aliceReplicaObject.modifiedAt,
        originatingInvocationId: replica.invocationId,
        originatingUsn: aliceReplicaObject.usnChanged,
        localUsn: aliceReplicaObject.usnChanged
      };
    }
    const domainUsersGroup = Object.values(repository.lab.runtimeState.directoryReplicas[replica.id].objects)
      .find(item => item.objectSid === domain.domainSid + '-513')!;
    const deletionLinkId = 'directory-delete-linked-value-test';
    repository.lab.runtimeState.directoryReplicas[replica.id].linkedValues[deletionLinkId] = {
      id: deletionLinkId,
      partitionId: domain.namingContextPartitionId,
      sourceObjectId: domainUsersGroup.id,
      targetObjectId: createdObject.id,
      kind: 'member',
      version: 1,
      originatingChangeTime: aliceReplicaObject.modifiedAt,
      timeCreated: aliceReplicaObject.modifiedAt,
      timeDeleted: 0,
      originatingInvocationId: replica.invocationId,
      originatingUsn: aliceReplicaObject.usnChanged,
      localUsn: aliceReplicaObject.usnChanged
    };

    const deleted = await engine.execute(labId, 'server-02', runtimeId, 'object.delete', {
      objectId: createdObject.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-delete-alice');
    expect(deleted.ok).toBe(true);
    const tombstone = repository.lab.runtimeState.directoryReplicas[replica.id].objects[createdObject.id];
    const deletedObjects = repository.lab.runtimeState.directoryReplicas[replica.id]
      .objects[repository.lab.runtimeState.directoryPartitions[domain.namingContextPartitionId].deletedObjectsContainerId!];
    expect(deletedObjects).toMatchObject({
      isDeletedObjectsContainer: true,
      lifecycle: 'live',
      attributes: {
        isDeleted: [{ type: 'boolean', value: true }],
        systemFlags: [{ type: 'integer', value: -1946157056 }]
      }
    });
    expect(tombstone).toMatchObject({
      lifecycle: 'deleted',
      parentId: deletedObjects.id,
      lastKnownParentId: staff.id,
      lastKnownParentDn: 'OU=People,DC=corp,DC=example,DC=test',
      attributes: {
        isDeleted: [{ type: 'boolean', value: true }],
        isRecycled: [{ type: 'boolean', value: false }],
        lastKnownParent: [{ type: 'dn', value: 'OU=People,DC=corp,DC=example,DC=test' }],
        'msDS-LastKnownRDN': [{ type: 'string', value: 'alice-renamed' }],
        sAMAccountName: [{ type: 'string', value: 'alice' }],
        systemFlags: [{ type: 'integer', value: 0 }]
      }
    });
    expect(tombstone.rdnValue).toBe('alice-renamed\nDEL:' + createdObject.objectGuid.toLowerCase());
    expect(tombstone.distinguishedName).toBe(
      'CN=alice-renamed\\0ADEL:' + createdObject.objectGuid.toLowerCase() + ',CN=Deleted Objects,DC=corp,DC=example,DC=test'
    );
    expect(tombstone.attributes.description).toBeUndefined();
    expect(tombstone.attributes.userPrincipalName).toBeUndefined();
    expect(repository.lab.runtimeState.directoryReplicas[replica.id].linkedValues[deletionLinkId]).toBeUndefined();
    expect(repository.lab.runtimeState.directoryReplicas[replica.id].deletedLinkedValues[deletionLinkId]).toBeUndefined();

    const hiddenById = await engine.execute(labId, 'server-02', runtimeId, 'object.get', {
      objectId: createdObject.id
    }, 'corr-directory-get-tombstone');
    expect(hiddenById.ok).toBe(false);
    const ordinarySearch = await engine.execute(labId, 'server-02', runtimeId, 'object.search', {
      partitionId: domain.namingContextPartitionId,
      baseDn: 'DC=corp,DC=example,DC=test',
      scope: 'subtree',
      pageSize: 100,
      offset: 0
    }, 'corr-directory-search-tombstones');
    expect(ordinarySearch.ok).toBe(true);
    if (ordinarySearch.ok) {
      const objects = (ordinarySearch.result as { objects: DirectoryObjectRecord[] }).objects;
      expect(objects.some(object => object.id === createdObject.id || object.id === deletedObjects.id)).toBe(false);
    }

    const restored = await engine.execute(labId, 'server-02', runtimeId, 'object.restore', {
      objectId: createdObject.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-restore-alice');
    expect(restored.ok).toBe(false);
    if (!restored.ok) expect(restored.error.code).toBe('DIRECTORY_RECYCLE_BIN_DISABLED');
    expect(repository.lab.runtimeState.directoryReplicas[replica.id].objects[createdObject.id].lifecycle).toBe('deleted');

    const pinnedCreated = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'user',
      rdnValue: 'pinned',
      attributes: { sAMAccountName: [{ type: 'string', value: 'pinned' }] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-create-pinned');
    expect(pinnedCreated.ok).toBe(true);
    if (!pinnedCreated.ok) return;
    const pinned = pinnedCreated.result as DirectoryObjectRecord;
    const pinnedReplica = repository.lab.runtimeState.directoryReplicas[replica.id];
    pinnedReplica.objects[pinned.id].attributes.systemFlags = [{ type: 'integer', value: 0x02000000 }];
    pinnedReplica.attributeReplicationMetadata[pinned.id + ':systemflags'] = {
      objectId: pinned.id,
      attributeName: 'systemFlags',
      version: 1,
      originatingChangeTime: pinned.modifiedAt,
      originatingInvocationId: replica.invocationId,
      originatingUsn: pinned.usnChanged,
      localUsn: pinned.usnChanged
    };
    const pinnedDeleted = await engine.execute(labId, 'server-02', runtimeId, 'object.delete', {
      objectId: pinned.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-directory-delete-pinned');
    expect(pinnedDeleted.ok).toBe(true);
    const pinnedTombstone = repository.lab.runtimeState.directoryReplicas[replica.id].objects[pinned.id];
    expect(pinnedTombstone.lifecycle).toBe('deleted');
    expect(pinnedTombstone.parentId).toBe(users.id);
    expect(pinnedTombstone.lastKnownParentId).toBe(users.id);
    expect(pinnedTombstone.distinguishedName).toBe(
      'CN=pinned\\0ADEL:' + pinned.objectGuid.toLowerCase() + ',CN=Users,DC=corp,DC=example,DC=test'
    );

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

    const memberOf = await engine.execute(labId, 'server-02', runtimeId, 'object.memberof.list', {
      objectId: alice.id, recursive: true
    });
    expect(memberOf.ok).toBe(true);
    if (memberOf.ok) {
      const value = memberOf.result as { groups: Array<{ group: DirectoryObjectRecord; membershipTypes: string[] }> };
      expect(value.groups.map(item => item.group.id)).toEqual(expect.arrayContaining([globalA.id, universalB.id, domainLocalC.id]));
      expect(value.groups.find(item => item.group.id === globalA.id)?.membershipTypes).toContain('linked');
      expect(value.groups.find(item => item.group.rdnValue === 'Domain Users')?.membershipTypes).toContain('primary-group');
    }

    // LDAP-visible member / memberOf values come from linked values, not from
    // writable object.attributes. They are direct links; primaryGroupID is
    // deliberately not projected as memberOf.
    const memberSearch = await engine.execute(labId, 'server-02', runtimeId, 'object.search', {
      partitionId: Object.values(repository.lab.runtimeState.domains)[0].namingContextPartitionId,
      baseDn: globalA.distinguishedName,
      scope: 'base',
      filter: { op: 'eq', attribute: 'member', value: { type: 'dn', value: alice.distinguishedName } }
    });
    expect(memberSearch).toMatchObject({
      ok: true,
      result: { total: 1, objects: [{ id: globalA.id, attributes: { member: [{ type: 'dn', value: alice.distinguishedName }] } }] }
    });

    const memberOfSearch = await engine.execute(labId, 'server-02', runtimeId, 'object.search', {
      partitionId: Object.values(repository.lab.runtimeState.domains)[0].namingContextPartitionId,
      baseDn: alice.distinguishedName,
      scope: 'base',
      filter: { op: 'eq', attribute: 'memberOf', value: { type: 'dn', value: globalA.distinguishedName } }
    });
    expect(memberOfSearch).toMatchObject({
      ok: true,
      result: { total: 1, objects: [{ id: alice.id, attributes: { memberOf: expect.arrayContaining([
        { type: 'dn', value: globalA.distinguishedName }
      ]) } }] }
    });
    if (memberOfSearch.ok) {
      const result = memberOfSearch.result as { objects: DirectoryObjectRecord[] };
      expect(result.objects[0].attributes.memberOf?.some(value => value.type === 'dn'
        && value.value === Object.values(repository.lab.runtimeState.directoryReplicas)
          .flatMap(replica => Object.values(replica.objects)).find(object => object.rdnValue === 'Domain Users')?.distinguishedName)).toBe(false);
    }

    const revisionBeforeRejectedWrites = repository.lab.runtimeState.directoryRevision;
    const duplicate = await add(globalA.id, alice.id);
    expect(duplicate.ok).toBe(false);
    if (!duplicate.ok) expect(duplicate.error.code).toBe('DIRECTORY_OBJECT_EXISTS');

    const globalRejectsUniversal = await add(globalA.id, universalB.id);
    expect(globalRejectsUniversal.ok).toBe(false);
    if (!globalRejectsUniversal.ok) expect(globalRejectsUniversal.error.code).toBe('DIRECTORY_SCHEMA_VIOLATION');

    const universalRejectsDomainLocal = await add(universalB.id, domainLocalC.id);
    expect(universalRejectsDomainLocal.ok).toBe(false);
    if (!universalRejectsDomainLocal.ok) expect(universalRejectsDomainLocal.error.code).toBe('DIRECTORY_SCHEMA_VIOLATION');
    expect(repository.lab.runtimeState.directoryRevision).toBe(revisionBeforeRejectedWrites);

    const cycleA = await createDirectoryObject('group', 'Cycle-A');
    const cycleB = await createDirectoryObject('group', 'Cycle-B');
    const cycleC = await createDirectoryObject('group', 'Cycle-C');
    expect((await add(cycleA.id, cycleB.id)).ok).toBe(true);
    expect((await add(cycleB.id, cycleC.id)).ok).toBe(true);
    const revisionBeforeCycle = repository.lab.runtimeState.directoryRevision;
    const cycle = await add(cycleC.id, cycleA.id);
    expect(cycle.ok).toBe(false);
    if (!cycle.ok) expect(cycle.error.code).toBe('DIRECTORY_SCHEMA_VIOLATION');
    expect(repository.lab.runtimeState.directoryRevision).toBe(revisionBeforeCycle);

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

    const memberOf = await engine.execute(labId, 'server-02', runtimeId, 'object.memberof.list', { objectId: alice.id });
    expect(memberOf.ok).toBe(true);
    if (memberOf.ok) {
      const value = memberOf.result as { groups: Array<{ group: DirectoryObjectRecord; membershipTypes: string[] }> };
      expect(value.groups.map(item => item.group.id)).toContain(engineering.id);
      expect(value.groups.map(item => item.group.id)).not.toContain(domainUsers.id);
      expect(value.groups.find(item => item.group.id === engineering.id)?.membershipTypes).toContain('primary-group');
    }
  });
  it('delegates one attribute on an OU through the SRM: scoped grant, unscoped and deny-only denial', async () => {
    // ADUC (js/apps/aduc.js) and PowerShell AD (js/term/ps-cmdlets-ad.js)
    // both write through directory-client update -> object.update, so
    // this shared operation is the GUI/PowerShell consistency point.
    await activateDirectoryWriter();
    const state = () => repository.lab.runtimeState;
    const domain = Object.values(state().domains)[0];
    const authentication = new DirectoryAuthenticationEngine(repository as any, secretVault, () => now);
    const provisioned = await authentication.setPassword(
      labId, 'server-02', runtimeId, undefined, 'Delegation-Admin!2026',
      state().directoryRevision, 'corr-delegation-admin-password');
    expect(provisioned.ok).toBe(true);
    const admin = await authentication.authenticate(
      labId, 'server-02', runtimeId, 'Administrator', 'Delegation-Admin!2026');
    expect(admin.ok).toBe(true);
    if (!admin.ok) return;

    const ouResult = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: domain.rootObjectId,
      objectClass: 'organizationalUnit',
      rdnValue: 'Delegation-OU',
      attributes: {},
      expectedRevision: state().directoryRevision
    }, 'corr-delegation-ou');
    expect(ouResult.ok).toBe(true);
    if (!ouResult.ok) return;
    const ou = ouResult.result as DirectoryObjectRecord;
    const targetResult = await engine.execute(labId, 'server-02', runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: ou.id,
      objectClass: 'user',
      rdnValue: 'Delegation-Target',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'Delegation-Target' }],
        userAccountControl: [{ type: 'integer', value: 512 }]
      },
      expectedRevision: state().directoryRevision
    }, 'corr-delegation-target');
    expect(targetResult.ok).toBe(true);
    if (!targetResult.ok) return;
    const target = targetResult.result as DirectoryObjectRecord;

    const delegateGroup = await createDirectoryObject('group', 'Delegation-Operators');
    const delegate = await createDirectoryObject('user', 'Delegation-Operator', {
      userAccountControl: [{ type: 'integer', value: 512 }]
    });
    const outsider = await createDirectoryObject('user', 'Delegation-Outsider', {
      userAccountControl: [{ type: 'integer', value: 512 }]
    });
    const membership = await engine.execute(labId, 'server-02', runtimeId, 'group.member.add', {
      groupId: delegateGroup.id, memberId: delegate.id,
      expectedRevision: state().directoryRevision
    }, 'corr-delegation-member');
    expect(membership.ok).toBe(true);
    for (const user of [delegate, outsider]) {
      const reset = await authentication.resetPassword(
        labId, 'server-02', runtimeId, admin.session.sessionId, user.id,
        'Delegation-User!2026', state().directoryRevision,
        'corr-delegation-reset-' + user.rdnValue);
      expect(reset.ok).toBe(true);
    }
    const contextFor = async (name: string) => {
      const authenticated = await authentication.authenticate(
        labId, 'server-02', runtimeId, name, 'Delegation-User!2026');
      expect(authenticated.ok).toBe(true);
      if (!authenticated.ok) throw new Error(name + ' authentication failed');
      const context = authentication.getContext(
        authenticated.session.sessionId, labId, 'server-02', runtimeId);
      if (!context) throw new Error(name + ' has no Host Auth Context');
      // Password bind: the DC-side token is built from membership, so
      // the deny-only list is populated and empty.
      expect(context.denyOnlySids).toEqual([]);
      return context;
    };
    const delegateContext = await contextFor('Delegation-Operator');
    expect(delegateContext.tokenSids).toContain(delegateGroup.objectSid);
    const outsiderContext = await contextFor('Delegation-Outsider');

    const update = (context: typeof delegateContext, attribute: string, value: string) =>
      engine.execute(labId, 'server-02', runtimeId, 'object.update', {
        objectId: target.id,
        attributes: { [attribute]: [{ type: 'string', value }] },
        expectedRevision: state().directoryRevision
      }, 'corr-delegation-update-' + attribute, context);

    // Before delegation the operator cannot write the attribute.
    expect(await update(delegateContext, 'description', 'before delegation'))
      .toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' } });

    // Delegate Write Property for the description attribute only, on
    // user objects beneath the OU (delegation-wizard shape).
    const delegated = await engine.execute(labId, 'server-02', runtimeId,
      'security-descriptor.ace.add', {
        objectId: ou.id,
        section: 'dacl',
        ace: {
          aceType: 'allow' as const,
          trusteeSid: delegateGroup.objectSid!,
          accessMask: DirectoryAccessMask.WriteProperty,
          objectTypeGuid: 'bf967950-0de6-11d0-a285-00aa003049e2',
          inheritedObjectTypeGuid: 'bf967aba-0de6-11d0-a285-00aa003049e2',
          inheritanceFlags: ['container-inherit' as const, 'object-inherit' as const],
          propagationFlags: [] as Array<'no-propagate' | 'inherit-only'>,
          inherited: false as const
        },
        expectedRevision: state().directoryRevision
      }, 'corr-delegation-ace');
    expect(delegated.ok).toBe(true);

    // The delegated attribute can now be written through the shared
    // object.update path; other attributes and other principals cannot.
    expect((await update(delegateContext, 'description', 'delegated write')).ok).toBe(true);
    expect(await update(delegateContext, 'displayName', 'not delegated'))
      .toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' } });
    expect(await update(outsiderContext, 'description', 'outsider write'))
      .toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' } });

    // The same group marked deny-only in the token (PAC attribute)
    // never grants through the delegation ACE.
    const denyOnlyContext = { ...delegateContext, denyOnlySids: [delegateGroup.objectSid!] };
    expect(await update(denyOnlyContext, 'description', 'deny-only write'))
      .toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' } });
  });
});
