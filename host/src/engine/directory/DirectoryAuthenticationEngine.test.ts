import { beforeEach, describe, expect, it } from 'vitest';
import type { DirectoryObjectRecord, LabRecord } from '../../types';
import { createDefaultLab } from '../../storage/LabRepository';
import { LabRecordSchema } from '../../storage/lab-schema';
import { SecretVault, type SecretVaultRecord, type SecretVaultStorage } from '../../storage/SecretVault';
import { DirectoryEngine } from './DirectoryEngine';
import { DirectoryAuthenticationEngine } from './DirectoryAuthenticationEngine';
import { DirectoryAccessMask } from './access-check';

class MemorySecretStorage implements SecretVaultStorage {
  readonly records = new Map<string, SecretVaultRecord>();
  async get(id: string) { return this.records.get(id) || null; }
  async put(record: SecretVaultRecord) { this.records.set(record.id, structuredClone(record)); }
  async delete(id: string) { this.records.delete(id); }
}
class MemoryRepository {
  lab: LabRecord;
  constructor() {
    this.lab = createDefaultLab();
    this.lab.runtimeState.machines['server-02'].powerState = 'running';
    this.lab.runtimeState.machines['server-02'].bootState = 'ready';
    this.lab.runtimeState.machineCapabilities['server-02'] = {
      machineId: 'server-02', runtimeId: 'runtime-server-02', providerId: 'winlab', revision: 1,
      capturedAt: 1_800_000_000_000, installedRoles: ['AD-Domain-Services'], windowsServices: {}
    };
  }
  async getLab(labId: string) {
    if (labId !== this.lab.metadata.id) throw new Error('Lab not found');
    return structuredClone(this.lab);
  }
  async mutateLab<T>(labId: string, mutate: (lab: LabRecord) => { value: T; changed: boolean }): Promise<T> {
    if (labId !== this.lab.metadata.id) throw new Error('Lab not found');
    const draft = structuredClone(this.lab);
    const result = mutate(draft);
    if (result.changed) this.lab = LabRecordSchema.parse(draft);
    return result.value;
  }
}

describe('Directory Authentication Engine', () => {
  const labId = 'ad-lab-default';
  const machineId = 'server-02';
  const runtimeId = 'runtime-server-02';
  const fixedNow = 1_800_000_000_000;
  let repository: MemoryRepository;
  let secretStorage: MemorySecretStorage;
  let vault: SecretVault;
  let directory: DirectoryEngine;
  let auth: DirectoryAuthenticationEngine;

  beforeEach(() => {
    repository = new MemoryRepository();
    secretStorage = new MemorySecretStorage();
    vault = new SecretVault(secretStorage, globalThis.crypto, () => fixedNow);
    directory = new DirectoryEngine(repository as any, vault, () => fixedNow);
    auth = new DirectoryAuthenticationEngine(repository as any, vault, () => fixedNow);
  });

  async function setupUser() {
    const boot = await directory.execute(labId, machineId, runtimeId, 'forest.bootstrap', {
      domainDnsName: 'corp.example.test', netbiosName: 'CORP', dsrmPassword: 'DSRM-Lab-Pass!2026'
    });
    if (!boot.ok) throw new Error(JSON.stringify(boot));
    const dc = Object.values(repository.lab.runtimeState.domainControllers)[0];
    repository.lab.runtimeState.machineCapabilities[machineId].windowsServices.NTDS = 'running';
    const activated = await directory.execute(labId, machineId, runtimeId, 'dc.activate', { domainControllerId: dc.id });
    if (!activated.ok) throw new Error(JSON.stringify(activated));
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas).find(item => item.partitionId === domain.namingContextPartitionId)!;
    const users = Object.values(replica.objects).find(item => item.rdnValue === 'Users' && item.objectClasses.includes('container'))!;
    const created = await directory.execute(labId, machineId, runtimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'user',
      rdnValue: 'alice',
      attributes: { sAMAccountName: [{ type: 'string', value: 'alice' }] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    if (!created.ok) throw new Error(JSON.stringify(created));
    return { domain, user: created.result as DirectoryObjectRecord };
  }

  it('stores a SecretRef instead of plaintext and derives a Host-owned token', async () => {
    const { domain } = await setupUser();
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const administrator = Object.values(replica.objects).find(item => item.objectSid === domain.domainSid + '-500')!;
    const password = 'Strong-Password!2026';
    const provisioned = await auth.setPassword(
      labId, machineId, runtimeId, administrator.id, password, repository.lab.runtimeState.directoryRevision
    );
    expect(provisioned.ok).toBe(true);
    const stored = Object.values(repository.lab.runtimeState.directoryReplicas)
      .flatMap(replica => Object.values(replica.objects)).find(object => object.id === administrator.id)!;
    expect(stored.credentialRef?.purpose).toBe('directory-user-password');
    expect(JSON.stringify(stored)).not.toContain(password);
    expect(JSON.stringify(repository.lab.runtimeState.directoryEvents)).not.toContain(password);

    const result = await auth.authenticate(labId, machineId, runtimeId, 'Administrator', password);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.session.principalSid).toBe(administrator.objectSid);
    const context = auth.getContext(result.session.sessionId, labId, machineId, runtimeId);
    expect(context?.tokenSids).toEqual(expect.arrayContaining(['S-1-1-0', 'S-1-5-11', 'S-1-5-4', domain.domainSid + '-512']));
    expect(await auth.authenticate(labId, machineId, runtimeId, 'Administrator', 'Wrong-Password!2026'))
      .toMatchObject({ ok: false, code: 'INVALID_CREDENTIALS' });
  });

  it('uses the Host token for AccessCheck and enforces DACL on object creation', async () => {
    const { domain } = await setupUser();
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const administrator = Object.values(replica.objects).find(item => item.objectSid === domain.domainSid + '-500')!;
    const usersContainer = Object.values(replica.objects).find(item =>
      item.rdnValue === 'Users' && item.objectClasses.includes('container')
    )!;
    await auth.setPassword(
      labId, machineId, runtimeId, administrator.id, 'Strong-Password!2026',
      repository.lab.runtimeState.directoryRevision
    );
    const login = await auth.authenticate(labId, machineId, runtimeId, 'Administrator', 'Strong-Password!2026');
    expect(login.ok).toBe(true);
    if (!login.ok) return;
    const context = auth.getContext(login.session.sessionId, labId, machineId, runtimeId);
    expect(context).not.toBeNull();
    if (!context) return;
    expect(context.tokenSids).toContain('S-1-5-32-544');

    const allowed = await directory.execute(
      labId, machineId, runtimeId, 'security-descriptor.access-check',
      { objectId: usersContainer.id, requestedAccessMask: DirectoryAccessMask.CreateChild },
      'corr-access-check-allow', context
    );
    expect(allowed.ok).toBe(true);
    if (allowed.ok) expect((allowed.result as { granted: boolean }).granted).toBe(true);

    const denyAce = {
      aceType: 'deny' as const,
      trusteeSid: domain.domainSid + '-512',
      accessMask: DirectoryAccessMask.CreateChild,
      inheritanceFlags: [] as Array<'container-inherit' | 'object-inherit'>,
      propagationFlags: [] as Array<'no-propagate' | 'inherit-only'>,
      inherited: false as const
    };
    const inserted = await directory.execute(
      labId, machineId, runtimeId, 'security-descriptor.ace.add',
      {
        objectId: usersContainer.id, section: 'dacl', ace: denyAce, index: 0,
        expectedRevision: repository.lab.runtimeState.directoryRevision
      },
      'corr-access-check-insert-deny', context
    );
    expect(inserted.ok).toBe(true);

    const denied = await directory.execute(
      labId, machineId, runtimeId, 'security-descriptor.access-check',
      { objectId: usersContainer.id, requestedAccessMask: DirectoryAccessMask.CreateChild },
      'corr-access-check-deny', context
    );
    expect(denied.ok).toBe(true);
    if (denied.ok) expect((denied.result as { granted: boolean }).granted).toBe(false);

    const createDenied = await directory.execute(
      labId, machineId, runtimeId, 'object.create',
      {
        partitionId: domain.namingContextPartitionId,
        parentObjectId: usersContainer.id,
        objectClass: 'user',
        rdnValue: 'acl-denied-user',
        attributes: { sAMAccountName: [{ type: 'string', value: 'acl-denied-user' }] },
        expectedRevision: repository.lab.runtimeState.directoryRevision
      },
      'corr-access-check-create-denied', context
    );
    expect(createDenied.ok).toBe(false);
    if (!createDenied.ok) expect(createDenied.error.code).toBe('DIRECTORY_NOT_AUTHORIZED');
  });

  it('binds sessions to Lab, Machine and Runtime and revokes them', async () => {
    const { domain } = await setupUser();
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas).find(item => item.partitionId === domain.namingContextPartitionId)!;
    const user = Object.values(replica.objects).find(item => item.objectSid === domain.domainSid + '-500')!;
    await auth.setPassword(labId, machineId, runtimeId, user.id, 'Strong-Password!2026', repository.lab.runtimeState.directoryRevision);
    const result = await auth.authenticate(labId, machineId, runtimeId, 'Administrator', 'Strong-Password!2026');
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(auth.getContext(result.session.sessionId, labId, machineId, 'other-runtime')).toBeNull();
    expect(auth.getContext(result.session.sessionId, 'other-lab', machineId, runtimeId)).toBeNull();
    expect(auth.revoke(result.session.sessionId, labId, machineId, runtimeId)).toBe(true);
    expect(auth.getContext(result.session.sessionId, labId, machineId, runtimeId)).toBeNull();
  });

  it('rejects disabled accounts and refuses password provisioning from a non-DC Runtime', async () => {
    const { domain } = await setupUser();
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas).find(item => item.partitionId === domain.namingContextPartitionId)!;
    const user = Object.values(replica.objects).find(item => item.objectSid === domain.domainSid + '-500')!;
    await repository.mutateLab(labId, lab => {
      const userReplica = Object.values(lab.runtimeState.directoryReplicas).find(item => !!item.objects[user.id])!;
      userReplica.objects[user.id].attributes.userAccountControl = [{ type: 'integer', value: 514 }];
      return { value: true, changed: true };
    });
    const set = await auth.setPassword(labId, machineId, runtimeId, user.id, 'Strong-Password!2026', repository.lab.runtimeState.directoryRevision);
    expect(set.ok).toBe(true);
    expect(await auth.authenticate(labId, machineId, runtimeId, 'Administrator', 'Strong-Password!2026'))
      .toMatchObject({ ok: false, code: 'ACCOUNT_DISABLED' });
    expect(await auth.setPassword(labId, 'server-01', 'other-runtime', user.id, 'Another-Strong!2026', repository.lab.runtimeState.directoryRevision))
      .toMatchObject({ ok: false, code: 'RUNTIME_NOT_AUTHORIZED' });
  });
});
