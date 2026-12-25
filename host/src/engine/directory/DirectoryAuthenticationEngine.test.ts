import { beforeEach, describe, expect, it } from 'vitest';
import type { DirectoryObjectRecord, LabRecord } from '../../types';
import { createDefaultLab } from '../../storage/LabRepository';
import { LabRecordSchema } from '../../storage/lab-schema';
import { SecretVault, type SecretVaultRecord, type SecretVaultStorage } from '../../storage/SecretVault';
import { KerberosKeyVault, MemoryKerberosKeyVaultStorage, type KerberosKeyScope } from '../../storage/KerberosKeyVault';
import { DirectoryEngine } from './DirectoryEngine';
import { DirectoryAuthenticationEngine } from './DirectoryAuthenticationEngine';
import { buildTokenSids } from './DirectoryAuthenticationEngine';
import { DEFAULT_ACCOUNT_LOCKOUT_POLICY } from './AccountLockoutPolicy';
import { DirectoryAccessMask, DirectoryPasswordRight } from './access-check';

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
    this.lab.runtimeState.machines['server-01'].powerState = 'running';
    this.lab.runtimeState.machines['server-01'].bootState = 'ready';
    this.lab.runtimeState.machineCapabilities['server-01'] = {
      machineId: 'server-01', runtimeId: 'runtime-server-01', providerId: 'winlab', revision: 1,
      capturedAt: 1_800_000_000_000, installedRoles: [], windowsServices: {}
    };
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
  let kerberosKeyVault: KerberosKeyVault;
  let directory: DirectoryEngine;
  let auth: DirectoryAuthenticationEngine;

  beforeEach(() => {
    repository = new MemoryRepository();
    secretStorage = new MemorySecretStorage();
    vault = new SecretVault(secretStorage, globalThis.crypto, () => fixedNow);
    kerberosKeyVault = new KerberosKeyVault(new MemoryKerberosKeyVaultStorage(), globalThis.crypto, () => fixedNow);
    directory = new DirectoryEngine(repository as any, vault, () => fixedNow);
    auth = new DirectoryAuthenticationEngine(repository as any, vault, () => fixedNow, undefined, kerberosKeyVault);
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

  it('reads and enforces Default Domain Policy password settings', async () => {
    const { domain, user } = await setupUser();
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const administrator = Object.values(replica.objects).find(item => item.objectSid === domain.domainSid + '-500')!;
    const dc = Object.values(repository.lab.runtimeState.domainControllers)[0];
    const sysvol = repository.lab.runtimeState.sysvolReplicas[dc.id];
    const policyGpo = Object.values(replica.objects).find(item =>
      item.objectClasses.includes('groupPolicyContainer')
        && item.attributes.displayName?.some(value => value.type === 'string' && value.value === 'Default Domain Policy'))!;
    const path = 'Policies/{' + policyGpo.objectGuid.toUpperCase() + '}/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf';
    const content = ['[System Access]', 'MinimumPasswordAge = 0', 'MaximumPasswordAge = 42', 'MinimumPasswordLength = 12', 'PasswordComplexity = 1', 'PasswordHistorySize = 2', 'ClearTextPassword = 0', ''].join(String.fromCharCode(13, 10));
    sysvol.files[path] = { path, contentBase64: btoa(content), version: 0, modifiedAt: fixedNow };

    expect(await auth.setPassword(labId, machineId, runtimeId, administrator.id, 'A1!bcde', repository.lab.runtimeState.directoryRevision))
      .toMatchObject({ ok: false, code: 'PASSWORD_POLICY_VIOLATION' });
    expect(await auth.setPassword(labId, machineId, runtimeId, administrator.id, 'lowercase-only-password', repository.lab.runtimeState.directoryRevision))
      .toMatchObject({ ok: false, code: 'PASSWORD_POLICY_VIOLATION' });

    const administratorPassword = 'N0t-Related!2026';
    const initialized = await auth.setPassword(
      labId, machineId, runtimeId, administrator.id, administratorPassword,
      repository.lab.runtimeState.directoryRevision
    );
    expect(initialized.ok).toBe(true);
    const administratorLogin = await auth.authenticate(labId, machineId, runtimeId, 'Administrator', administratorPassword);
    expect(administratorLogin.ok).toBe(true);
    if (!administratorLogin.ok) return;

    const policy = await auth.getDomainPasswordPolicy(
      administratorLogin.session.sessionId, labId, machineId, runtimeId
    );
    expect(policy).toMatchObject({
      ok: true,
      result: {
        minimumPasswordLength: 12,
        passwordComplexityEnabled: true,
        maximumPasswordAgeDays: 42,
        minimumPasswordAgeDays: 0,
        passwordHistoryCount: 2,
        reversibleEncryptionEnabled: false
      }
    });

    const firstPassword = 'M8!ember-Alpha!2026';
    const nextPassword = 'M9!ember-Beta!2026';
    const reset = await auth.resetPassword(
      labId, machineId, runtimeId, administratorLogin.session.sessionId, user.id,
      firstPassword, repository.lab.runtimeState.directoryRevision
    );
    expect(reset.ok).toBe(true);
    const firstLogin = await auth.authenticate(labId, machineId, runtimeId, 'alice', firstPassword);
    expect(firstLogin.ok).toBe(true);
    if (!firstLogin.ok) return;

    const changed = await auth.changePassword(
      labId, machineId, runtimeId, firstLogin.session.sessionId, firstPassword, nextPassword,
      repository.lab.runtimeState.directoryRevision
    );
    expect(changed.ok).toBe(true);
    const nextLogin = await auth.authenticate(labId, machineId, runtimeId, 'alice', nextPassword);
    expect(nextLogin.ok).toBe(true);
    if (!nextLogin.ok) return;
    expect(await auth.changePassword(
      labId, machineId, runtimeId, nextLogin.session.sessionId, nextPassword, firstPassword,
      repository.lab.runtimeState.directoryRevision
    )).toMatchObject({ ok: false, code: 'PASSWORD_POLICY_VIOLATION' });

    const persisted = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!.objects[user.id];
    expect(persisted.passwordLastSetAt).toBe(fixedNow);
    expect(persisted.passwordHistoryRefs).toHaveLength(1);
    expect(JSON.stringify(persisted.passwordHistoryRefs)).not.toContain(firstPassword);
    expect(JSON.stringify(repository.lab)).not.toContain(firstPassword);
    const userContext = await auth.getValidatedContext(
      nextLogin.session.sessionId, labId, machineId, runtimeId
    );
    expect(userContext).not.toBeNull();
    if (!userContext) return;
    const readable = await directory.execute(
      labId, machineId, runtimeId, 'object.get', { objectId: user.id },
      'corr-password-history-not-readable', userContext
    );
    expect(readable.ok).toBe(true);
    if (readable.ok) expect(readable.result).not.toHaveProperty('passwordHistoryRefs');
  });

  it('enforces minimum password age for user changes while allowing an authorized administrator reset', async () => {
    const { domain, user } = await setupUser();
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const administrator = Object.values(replica.objects).find(item => item.objectSid === domain.domainSid + '-500')!;
    const dc = Object.values(repository.lab.runtimeState.domainControllers)[0];
    const sysvol = repository.lab.runtimeState.sysvolReplicas[dc.id];
    const policyGpo = Object.values(replica.objects).find(item =>
      item.objectClasses.includes('groupPolicyContainer')
        && item.attributes.displayName?.some(value => value.type === 'string' && value.value === 'Default Domain Policy'))!;
    const path = 'Policies/{' + policyGpo.objectGuid.toUpperCase() + '}/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf';
    const content = ['[System Access]', 'MinimumPasswordAge = 1', 'MaximumPasswordAge = 42', 'MinimumPasswordLength = 7', 'PasswordComplexity = 1', 'PasswordHistorySize = 2', 'ClearTextPassword = 0', ''].join(String.fromCharCode(13, 10));
    sysvol.files[path] = { path, contentBase64: btoa(content), version: 0, modifiedAt: fixedNow };

    const administratorPassword = 'N0t-Related!2026';
    expect((await auth.setPassword(labId, machineId, runtimeId, administrator.id, administratorPassword,
      repository.lab.runtimeState.directoryRevision)).ok).toBe(true);
    const administratorLogin = await auth.authenticate(labId, machineId, runtimeId, 'Administrator', administratorPassword);
    expect(administratorLogin.ok).toBe(true);
    if (!administratorLogin.ok) return;
    const firstPassword = 'M8!ember-Alpha!2026';
    const reset = await auth.resetPassword(
      labId, machineId, runtimeId, administratorLogin.session.sessionId, user.id,
      firstPassword, repository.lab.runtimeState.directoryRevision
    );
    expect(reset.ok).toBe(true);
    const userLogin = await auth.authenticate(labId, machineId, runtimeId, 'alice', firstPassword);
    expect(userLogin.ok).toBe(true);
    if (!userLogin.ok) return;
    expect(await auth.changePassword(
      labId, machineId, runtimeId, userLogin.session.sessionId, firstPassword, 'M9!ember-Beta!2026',
      repository.lab.runtimeState.directoryRevision
    )).toMatchObject({ ok: false, code: 'PASSWORD_POLICY_VIOLATION' });
    const administratorReset = await auth.resetPassword(
      labId, machineId, runtimeId, administratorLogin.session.sessionId, user.id,
      'M9!ember-Beta!2026', repository.lab.runtimeState.directoryRevision
    );
    expect(administratorReset.ok).toBe(true);
  });

  it('retains the configured number of previous passwords and evicts older verifiers', async () => {
    const { domain, user } = await setupUser();
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const administrator = Object.values(replica.objects).find(item => item.objectSid === domain.domainSid + '-500')!;
    const dc = Object.values(repository.lab.runtimeState.domainControllers).find(item => item.domainId === domain.id)!;
    const policyGpo = Object.values(replica.objects).find(item =>
      item.objectClasses.includes('groupPolicyContainer')
        && item.attributes.displayName?.some(value => value.type === 'string'
          && value.value === 'Default Domain Policy'))!;
    const path = 'Policies/{' + policyGpo.objectGuid.toUpperCase()
      + '}/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf';
    const content = ['[System Access]', 'MinimumPasswordAge = 0', 'MaximumPasswordAge = 42',
      'MinimumPasswordLength = 7', 'PasswordComplexity = 1', 'PasswordHistorySize = 1',
      'ClearTextPassword = 0', ''].join(String.fromCharCode(13, 10));
    repository.lab.runtimeState.sysvolReplicas[dc.id].files[path] = {
      path, contentBase64: btoa(content), version: 0, modifiedAt: fixedNow
    };

    const administratorPassword = 'N0t-Related!2026';
    expect((await auth.setPassword(labId, machineId, runtimeId, administrator.id,
      administratorPassword, repository.lab.runtimeState.directoryRevision)).ok).toBe(true);
    const administratorLogin = await auth.authenticate(
      labId, machineId, runtimeId, 'Administrator', administratorPassword
    );
    expect(administratorLogin.ok).toBe(true);
    if (!administratorLogin.ok) return;

    const firstPassword = 'P1!First-Password2026';
    const secondPassword = 'P2!Second-Password2026';
    const thirdPassword = 'P3!Third-Password2026';
    const reset = await auth.resetPassword(
      labId, machineId, runtimeId, administratorLogin.session.sessionId, user.id,
      firstPassword, repository.lab.runtimeState.directoryRevision
    );
    expect(reset.ok).toBe(true);
    if (!reset.ok) return;
    const firstReference = reset.result.credentialRef;
    const signIn = async (password: string) => {
      const result = await auth.authenticate(labId, machineId, runtimeId, 'alice', password);
      if (!result.ok) throw new Error(JSON.stringify(result));
      return result.session.sessionId;
    };

    const firstSession = await signIn(firstPassword);
    const firstChange = await auth.changePassword(
      labId, machineId, runtimeId, firstSession, firstPassword, secondPassword,
      repository.lab.runtimeState.directoryRevision
    );
    expect(firstChange.ok).toBe(true);
    if (!firstChange.ok) return;
    const secondReference = firstChange.result.credentialRef;
    expect(secretStorage.records.has(firstReference.id)).toBe(true);

    const secondSession = await signIn(secondPassword);
    expect(await auth.changePassword(
      labId, machineId, runtimeId, secondSession, secondPassword, firstPassword,
      repository.lab.runtimeState.directoryRevision
    )).toMatchObject({ ok: false, code: 'PASSWORD_POLICY_VIOLATION' });

    const secondChange = await auth.changePassword(
      labId, machineId, runtimeId, secondSession, secondPassword, thirdPassword,
      repository.lab.runtimeState.directoryRevision
    );
    expect(secondChange.ok).toBe(true);
    if (!secondChange.ok) return;
    expect(secretStorage.records.has(firstReference.id)).toBe(false);
    expect(secretStorage.records.has(secondReference.id)).toBe(true);

    const thirdSession = await signIn(thirdPassword);
    const reuseAfterEviction = await auth.changePassword(
      labId, machineId, runtimeId, thirdSession, thirdPassword, firstPassword,
      repository.lab.runtimeState.directoryRevision
    );
    expect(reuseAfterEviction.ok).toBe(true);
    if (!reuseAfterEviction.ok) return;
    expect(secretStorage.records.has(secondReference.id)).toBe(false);
    expect(repository.lab.runtimeState.directoryReplicas[replica.id].objects[user.id].passwordHistoryRefs)
      .toHaveLength(1);
  });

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

    const keyScope: KerberosKeyScope = {
      labId, domainId: domain.id, principalSid: administrator.objectSid!,
      principalName: 'Administrator', realm: domain.dnsName, kind: 'user'
    };
    const keyReference = await kerberosKeyVault.referenceById(keyScope, stored.credentialRef!.id);
    expect(keyReference).toMatchObject({ kvno: 1, etypes: [17, 18], salt: 'CORP.EXAMPLE.TESTAdministrator' });
    const keyLengths = await kerberosKeyVault.withKeySet(keyScope, keyReference!, keys => ({
      aes128: keys.aes128.length, aes256: keys.aes256.length
    }));
    expect(keyLengths).toEqual({ aes128: 16, aes256: 32 });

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

  it('authorizes directory reads, filters, membership projections and Security Descriptor views', async () => {
    const { domain, user: alice } = await setupUser();
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const administrator = Object.values(replica.objects).find(item => item.objectSid === domain.domainSid + '-500')!;
    const users = Object.values(replica.objects).find(item => item.rdnValue === 'Users' && item.objectClasses.includes('container'))!;
    const domainUsers = Object.values(replica.objects).find(item => item.objectSid === domain.domainSid + '-513')!;
    const deniedPrincipalSid = alice.objectSid!;
    const password = 'Strong-Password!2026';
    const provision = await auth.setPassword(labId, machineId, runtimeId, undefined, password, repository.lab.runtimeState.directoryRevision);
    expect(provision.ok).toBe(true);
    if (!provision.ok) throw new Error(JSON.stringify(provision));
    expect(provision.result.userObjectId).toBe(administrator.id);
    const repeated = await auth.setPassword(labId, machineId, runtimeId, undefined, password, repository.lab.runtimeState.directoryRevision);
    expect(repeated).toMatchObject({ ok: false, code: 'DIRECTORY_NOT_AUTHORIZED' });
    const adminLogin = await auth.authenticate(labId, machineId, runtimeId, 'Administrator', password);
    if (!adminLogin.ok) throw new Error(JSON.stringify(adminLogin));
    const adminContext = auth.getContext(adminLogin.session.sessionId, labId, machineId, runtimeId);
    if (!adminContext) throw new Error('Administrator session missing');

    const alicePassword = 'Member-Read-Test!2026';
    const credentialRef = await vault.create(labId, 'directory-user-password', alicePassword);
    await repository.mutateLab(labId, lab => {
      const draftReplica = lab.runtimeState.directoryReplicas[replica.id];
      draftReplica.objects[alice.id].credentialRef = credentialRef;
      return { value: true, changed: true };
    });
    const login = await auth.authenticate(labId, machineId, runtimeId, 'alice', alicePassword);
    if (!login.ok) throw new Error(JSON.stringify(login));
    const aliceContext = auth.getContext(login.session.sessionId, labId, machineId, runtimeId);
    if (!aliceContext) throw new Error('Alice session missing');

    const create = await directory.execute(labId, machineId, runtimeId, 'object.create', {
      partitionId: replica.partitionId, parentObjectId: users.id, objectClass: 'user', rdnValue: 'read-target',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'read-target' }],
        description: [{ type: 'string', value: 'Private description' }],
        displayName: [{ type: 'string', value: 'Visible display name' }]
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-read-create', adminContext);
    if (!create.ok) throw new Error(JSON.stringify(create));
    const target = create.result as DirectoryObjectRecord;
    const invoke = (operation: string, args: unknown, context = aliceContext) =>
      directory.execute(labId, machineId, runtimeId, operation, args, 'corr-read-' + operation, context);
    const get = (context = aliceContext) => invoke('object.get', { objectId: target.id }, context);

    const read = await get();
    expect(read).toMatchObject({ ok: true, result: { attributes: { description: [{ type: 'string', value: 'Private description' }] } } });
    const aliceRecord = await invoke('object.get', { objectId: alice.id });
    expect(aliceRecord.ok).toBe(true);
    if (aliceRecord.ok) expect(aliceRecord.result).not.toHaveProperty('credentialRef');

    const addAce = async (objectId: string, ace: Record<string, unknown>, section = 'dacl') => {
      const result = await invoke('security-descriptor.ace.add', {
        objectId, section, index: 0, ace: { inheritanceFlags: [], propagationFlags: [], inherited: false, ...ace },
        expectedRevision: repository.lab.runtimeState.directoryRevision
      }, adminContext);
      expect(result.ok).toBe(true);
      if (!result.ok) throw new Error(JSON.stringify(result));
    };

    await addAce(target.id, {
      aceType: 'deny', trusteeSid: deniedPrincipalSid,
      accessMask: DirectoryAccessMask.ReadProperty, objectTypeGuid: 'bf967950-0de6-11d0-a285-00aa003049e2'
    });
    const projected = await get();
    expect(projected.ok).toBe(true);
    if (!projected.ok) throw new Error(JSON.stringify(projected));
    expect((projected.result as DirectoryObjectRecord).attributes.description).toBeUndefined();
    expect((projected.result as DirectoryObjectRecord).attributes.displayName).toEqual([{ type: 'string', value: 'Visible display name' }]);
    expect(await get(adminContext)).toMatchObject({ ok: true, result: { attributes: { description: [{ type: 'string', value: 'Private description' }] } } });

    const searchArgs = { partitionId: replica.partitionId, baseDn: target.distinguishedName, scope: 'base', pageSize: 1 };
    expect(await invoke('object.search', { ...searchArgs, filter: { op: 'present', attribute: 'displayName' } }))
      .toMatchObject({ ok: true, result: { total: 1 } });
    for (const filter of [
      { op: 'present', attribute: 'description' },
      { op: 'not', filter: { op: 'present', attribute: 'description' } },
      { op: 'or', filters: [{ op: 'present', attribute: 'displayName' }, { op: 'present', attribute: 'description' }] }
    ]) {
      expect(await invoke('object.search', { ...searchArgs, filter }))
        .toMatchObject({ ok: true, result: { total: 0, objects: [], nextOffset: null } });
    }

    await addAce(target.id, {
      aceType: 'audit', trusteeSid: deniedPrincipalSid, accessMask: DirectoryAccessMask.ReadProperty
    }, 'sacl');
    expect(await invoke('security-descriptor.get', { objectId: target.id }))
      .toMatchObject({ ok: true, result: { saclReadable: false, sacl: [] } });
    const adminDescriptor = await invoke('security-descriptor.get', { objectId: target.id }, adminContext);
    expect(adminDescriptor).toMatchObject({ ok: true, result: { saclReadable: true, sacl: [{ aceType: 'audit' }] } });
    expect(await invoke('security-descriptor.effective.get', { objectId: target.id }))
      .toMatchObject({ ok: true, result: { saclReadable: false, inherited: { sacl: [] }, effective: { sacl: [] } } });

    await addAce(target.id, { aceType: 'deny', trusteeSid: deniedPrincipalSid, accessMask: DirectoryAccessMask.ReadControl });
    expect(await invoke('security-descriptor.get', { objectId: target.id }))
      .toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' } });
    expect(await invoke('security-descriptor.effective.get', { objectId: target.id }))
      .toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' } });

    const memberList = await invoke('group.members.list', { groupId: domainUsers.id, recursive: false });
    expect(memberList.ok).toBe(true);
    await addAce(domainUsers.id, {
      aceType: 'deny', trusteeSid: deniedPrincipalSid, accessMask: DirectoryAccessMask.ReadProperty,
      objectTypeGuid: 'bf9679c0-0de6-11d0-a285-00aa003049e2'
    });
    expect(await invoke('group.members.list', { groupId: domainUsers.id, recursive: false }))
      .toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' } });

    const membershipGroupResult = await directory.execute(labId, machineId, runtimeId, 'object.create', {
      partitionId: replica.partitionId,
      parentObjectId: users.id,
      objectClass: 'group',
      rdnValue: 'Read-Membership',
      attributes: { sAMAccountName: [{ type: 'string', value: 'Read-Membership' }] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-read-membership-group-create', adminContext);
    if (!membershipGroupResult.ok) throw new Error(JSON.stringify(membershipGroupResult));
    const membershipGroup = membershipGroupResult.result as DirectoryObjectRecord;
    const membershipAdded = await invoke('group.member.add', {
      groupId: membershipGroup.id, memberId: alice.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, adminContext);
    expect(membershipAdded.ok).toBe(true);

    const memberFilter = {
      partitionId: replica.partitionId, baseDn: membershipGroup.distinguishedName, scope: 'base',
      filter: { op: 'eq', attribute: 'member', value: { type: 'dn', value: alice.distinguishedName } }
    };
    const memberOfFilter = {
      partitionId: replica.partitionId, baseDn: alice.distinguishedName, scope: 'base',
      filter: { op: 'eq', attribute: 'memberOf', value: { type: 'dn', value: membershipGroup.distinguishedName } }
    };
    expect(await invoke('object.search', memberFilter)).toMatchObject({
      ok: true, result: { total: 1, objects: [{ attributes: { member: [{ type: 'dn', value: alice.distinguishedName }] } }] }
    });
    expect(await invoke('object.search', memberOfFilter)).toMatchObject({
      ok: true, result: { total: 1, objects: [{ attributes: { memberOf: [{ type: 'dn', value: membershipGroup.distinguishedName }] } }] }
    });

    const hiddenMemberResult = await directory.execute(labId, machineId, runtimeId, 'object.create', {
      partitionId: replica.partitionId,
      parentObjectId: users.id,
      objectClass: 'user',
      rdnValue: 'hidden-member',
      attributes: { sAMAccountName: [{ type: 'string', value: 'hidden-member' }] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-read-hidden-member-create', adminContext);
    if (!hiddenMemberResult.ok) throw new Error(JSON.stringify(hiddenMemberResult));
    const hiddenMember = hiddenMemberResult.result as DirectoryObjectRecord;
    const hiddenLink = await invoke('group.member.add', {
      groupId: membershipGroup.id, memberId: hiddenMember.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, adminContext);
    expect(hiddenLink.ok).toBe(true);
    await addAce(hiddenMember.id, {
      aceType: 'deny', trusteeSid: deniedPrincipalSid, accessMask: DirectoryAccessMask.ReadProperty
    });
    // A NOT filter must not interpret an unreadable linked DN as an absent
    // member attribute. The whole membership projection is withheld.
    expect(await invoke('object.search', {
      ...memberFilter,
      filter: { op: 'not', filter: { op: 'present', attribute: 'member' } }
    })).toMatchObject({ ok: true, result: { total: 0, objects: [] } });

    // Linked membership filters are subject to the linked attribute's own
    // Read Property ACE, not merely object visibility or the group list UI.
    await addAce(membershipGroup.id, {
      aceType: 'deny', trusteeSid: deniedPrincipalSid, accessMask: DirectoryAccessMask.ReadProperty,
      objectTypeGuid: 'bf9679c0-0de6-11d0-a285-00aa003049e2'
    });
    expect(await invoke('object.search', memberFilter))
      .toMatchObject({ ok: true, result: { total: 0, objects: [] } });
    await addAce(alice.id, {
      aceType: 'deny', trusteeSid: deniedPrincipalSid, accessMask: DirectoryAccessMask.ReadProperty,
      objectTypeGuid: 'bf967991-0de6-11d0-a285-00aa003049e2'
    });
    expect(await invoke('object.search', memberOfFilter))
      .toMatchObject({ ok: true, result: { total: 0, objects: [] } });

    await addAce(users.id, { aceType: 'deny', trusteeSid: deniedPrincipalSid, accessMask: DirectoryAccessMask.ListChildren });
    expect(await get()).toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_FOUND' } });
    expect(await invoke('object.search', searchArgs)).toMatchObject({ ok: true, result: { objects: [], total: 0, nextOffset: null } });
    expect((await get(adminContext)).ok).toBe(true);
  });

  it('manages ordinary user credentials, enforces authorization, and invalidates stale sessions', async () => {
    const { domain, user: alice } = await setupUser();
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const dc = Object.values(repository.lab.runtimeState.domainControllers)
      .find(item => item.domainId === domain.id)!;
    const defaultDomainPolicy = Object.values(replica.objects).find(item =>
      item.objectClasses.includes('groupPolicyContainer')
        && item.attributes.displayName?.some(value => value.type === 'string'
          && value.value === 'Default Domain Policy'))!;
    const policyPath = 'Policies/{' + defaultDomainPolicy.objectGuid.toUpperCase()
      + '}/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf';
    const policyContent = ['[System Access]', 'MinimumPasswordAge = 0', ''].join(String.fromCharCode(13, 10));
    repository.lab.runtimeState.sysvolReplicas[dc.id].files[policyPath] = {
      path: policyPath, contentBase64: btoa(policyContent), version: 0, modifiedAt: fixedNow
    };
    const admin = Object.values(replica.objects).find(item => item.objectSid === domain.domainSid + '-500')!;
    const revision = () => repository.lab.runtimeState.directoryRevision;
    const adminPassword = 'Admin-Credential-Test!2026';
    const firstPassword = 'Member-Credential-First!2026';
    const nextPassword = 'Member-Credential-Next!2026';
    const finalPassword = 'Member-Credential-Final!2026';
    const initial = await auth.setPassword(labId, machineId, runtimeId, admin.id, adminPassword, revision());
    expect(initial.ok).toBe(true);
    const signIn = async (identity: string, password: string, engine = auth) => {
      const result = await engine.authenticate(labId, machineId, runtimeId, identity, password);
      if (!result.ok) throw new Error(JSON.stringify(result));
      return result.session.sessionId;
    };
    const adminSession = await signIn('Administrator', adminPassword);
    const adminContext = auth.getContext(adminSession, labId, machineId, runtimeId)!;
    const denyRight = async (trusteeSid: string, objectTypeGuid: string) => {
      const added = await directory.execute(labId, machineId, runtimeId, 'security-descriptor.ace.add', {
        objectId: alice.id, section: 'dacl', index: 0,
        ace: { aceType: 'deny', trusteeSid, accessMask: DirectoryAccessMask.ControlAccess,
          objectTypeGuid, inheritanceFlags: [], propagationFlags: [], inherited: false },
        expectedRevision: revision()
      }, 'corr-password-deny', adminContext);
      expect(added.ok).toBe(true);
    };
    const clearDeny = async () => {
      const removed = await directory.execute(labId, machineId, runtimeId, 'security-descriptor.ace.remove', {
        objectId: alice.id, section: 'dacl', index: 0, expectedRevision: revision()
      }, 'corr-password-remove-deny', adminContext);
      expect(removed.ok).toBe(true);
    };
    expect(await auth.setPassword(labId, machineId, runtimeId, alice.id, firstPassword, revision()))
      .toMatchObject({ ok: false, code: 'DIRECTORY_NOT_AUTHORIZED' });
    await denyRight(admin.objectSid!, DirectoryPasswordRight.Reset);
    const beforeDeniedReset = structuredClone(repository.lab);
    expect(await auth.resetPassword(labId, machineId, runtimeId, adminSession, alice.id, firstPassword, revision()))
      .toMatchObject({ ok: false, code: 'DIRECTORY_NOT_AUTHORIZED' });
    expect(repository.lab).toEqual(beforeDeniedReset);
    await clearDeny();
    const initialReset = await auth.resetPassword(labId, machineId, runtimeId, adminSession, alice.id, firstPassword, revision());
    expect(initialReset.ok).toBe(true);
    if (!initialReset.ok) throw new Error(JSON.stringify(initialReset));
    const aliceKeyScope: KerberosKeyScope = {
      labId, domainId: domain.id, principalSid: alice.objectSid!,
      principalName: 'alice', realm: domain.dnsName, kind: 'user'
    };
    const firstKeyReference = await kerberosKeyVault.referenceById(aliceKeyScope, initialReset.result.credentialRef.id);
    expect(firstKeyReference).toMatchObject({ kvno: 1, etypes: [17, 18] });
    const aliceSession = await signIn('alice', firstPassword);
    const context = auth.getContext(aliceSession, labId, machineId, runtimeId)!;
    expect(context.tokenSids).toContain(domain.domainSid + '-513');
    const separateEngine = new DirectoryAuthenticationEngine(repository as any, vault, () => fixedNow);
    const separateSession = await signIn('alice', firstPassword, separateEngine);
    await denyRight(alice.objectSid!, DirectoryPasswordRight.Change);
    const beforeDeniedChange = structuredClone(repository.lab);
    expect(await auth.changePassword(labId, machineId, runtimeId, aliceSession, firstPassword, nextPassword, revision()))
      .toMatchObject({ ok: false, code: 'DIRECTORY_NOT_AUTHORIZED' });
    expect(repository.lab).toEqual(beforeDeniedChange);
    await clearDeny();

    const beforeDenied = structuredClone(repository.lab);
    const beforeSecretCount = secretStorage.records.size;
    expect(await auth.resetPassword(labId, machineId, runtimeId, aliceSession, admin.id, nextPassword, revision()))
      .toMatchObject({ ok: false, code: 'DIRECTORY_NOT_AUTHORIZED' });
    expect(await auth.changePassword(labId, machineId, runtimeId, aliceSession, 'Incorrect-password', nextPassword, revision()))
      .toMatchObject({ ok: false, code: 'INVALID_CREDENTIALS' });
    expect(await auth.changePassword(labId, machineId, runtimeId, aliceSession, firstPassword, 'short', revision()))
      .toMatchObject({ ok: false, code: 'PASSWORD_POLICY_VIOLATION' });
    expect(await auth.changePassword(labId, machineId, runtimeId, aliceSession, firstPassword, nextPassword, revision() - 1))
      .toMatchObject({ ok: false, code: 'DIRECTORY_REVISION_CONFLICT' });
    expect(repository.lab).toEqual(beforeDenied);
    expect(secretStorage.records.size).toBe(beforeSecretCount);

    const effectivePasswordPolicy = await auth.getDomainPasswordPolicy(
      aliceSession, labId, machineId, runtimeId
    );
    if (!effectivePasswordPolicy.ok) throw new Error(JSON.stringify(effectivePasswordPolicy));
    expect(effectivePasswordPolicy.result.minimumPasswordAgeDays).toBe(0);
    const change = await auth.changePassword(labId, machineId, runtimeId, aliceSession, firstPassword, nextPassword, revision());
    if (!change.ok) throw new Error(JSON.stringify({ change, effectivePasswordPolicy }));
    expect(change.ok).toBe(true);
    const nextKeyReference = await kerberosKeyVault.referenceById(aliceKeyScope, change.result.credentialRef.id);
    expect(nextKeyReference?.kvno).toBe(firstKeyReference!.kvno + 1);
    expect(await kerberosKeyVault.withKeySet(aliceKeyScope, firstKeyReference!, keys => keys.aes256.length)).toBe(32);
    expect(auth.getContext(aliceSession, labId, machineId, runtimeId)).toBeNull();
    expect(await separateEngine.getValidatedContext(separateSession, labId, machineId, runtimeId)).toBeNull();
    expect(await directory.execute(labId, machineId, runtimeId, 'object.get', { objectId: alice.id },
      'corr-stale-session', context)).toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' } });
    expect(secretStorage.records.has(initialReset.result.credentialRef.id)).toBe(true);
    expect(await auth.authenticate(labId, machineId, runtimeId, 'alice', firstPassword))
      .toMatchObject({ ok: false, code: 'INVALID_CREDENTIALS' });
    const currentAlice = await signIn('alice', nextPassword);

    const setAccountControl = async (value: number) => {
      const result = await directory.execute(labId, machineId, runtimeId, 'object.update', {
        objectId: alice.id, attributes: { userAccountControl: [{ type: 'integer', value }] }, expectedRevision: revision()
      }, 'corr-account-control', adminContext);
      expect(result.ok).toBe(true);
    };
    await setAccountControl(514);
    expect(await auth.authenticate(labId, machineId, runtimeId, 'alice', nextPassword))
      .toMatchObject({ ok: false, code: 'ACCOUNT_DISABLED' });
    await setAccountControl(512);
    expect(await auth.getValidatedContext(currentAlice, labId, machineId, runtimeId)).toBeNull();
    const beforeResetSession = await signIn('alice', nextPassword);
    const reset = await auth.resetPassword(labId, machineId, runtimeId, adminSession, alice.id, finalPassword, revision());
    expect(reset.ok).toBe(true);
    expect(auth.getContext(beforeResetSession, labId, machineId, runtimeId)).toBeNull();
    expect(await auth.authenticate(labId, machineId, runtimeId, 'alice', nextPassword))
      .toMatchObject({ ok: false, code: 'INVALID_CREDENTIALS' });
    expect(await auth.authenticate(labId, machineId, runtimeId, 'alice', finalPassword)).toMatchObject({ ok: true });
    expect(secretStorage.records.has(change.result.credentialRef.id)).toBe(true);
    const persisted = repository.lab.runtimeState.directoryReplicas[replica.id];
    expect(persisted.attributeReplicationMetadata[alice.id + ':unicodepwd'].version).toBe(3);
    expect(repository.lab.runtimeState.directoryEvents.map(event => event.type)).toEqual(expect.arrayContaining([
      'directory.authentication.password-reset', 'directory.authentication.password-changed'
    ]));
    for (const value of [adminPassword, firstPassword, nextPassword, finalPassword]) {
      expect(JSON.stringify(repository.lab)).not.toContain(value);
    }
  });

  it('authenticates a member Machine against a Host-validated remote Domain Controller', async () => {
    const { domain } = await setupUser();
    const dc = Object.values(repository.lab.runtimeState.domainControllers)[0];
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.domainControllerId === dc.id && item.partitionId === domain.namingContextPartitionId)!;
    const administrator = Object.values(replica.objects).find(item => item.objectSid === domain.domainSid + '-500')!;
    const password = 'Remote-Authentication!2026';
    const provisioned = await auth.setPassword(
      labId, machineId, runtimeId, administrator.id, password, repository.lab.runtimeState.directoryRevision
    );
    expect(provisioned.ok).toBe(true);

    const rejectedWithoutSelectedDc = await auth.authenticate(
      labId, 'server-01', 'runtime-server-01', 'Administrator', password
    );
    expect(rejectedWithoutSelectedDc).toMatchObject({ ok: false, code: 'RUNTIME_NOT_AUTHORIZED' });

    const login = await auth.authenticate(
      labId, 'server-01', 'runtime-server-01', 'Administrator', password, dc.id
    );
    expect(login.ok).toBe(true);
    if (!login.ok) return;
    const context = await auth.getValidatedContext(
      login.session.sessionId, labId, 'server-01', 'runtime-server-01'
    );
    expect(context).toMatchObject({
      callerMachineId: 'server-01',
      domainControllerId: dc.id,
      domainControllerMachineId: 'server-02',
      domainControllerRuntimeId: 'runtime-server-02'
    });
    const search = await directory.execute(
      labId, 'server-01', 'runtime-server-01', 'object.search',
      { partitionId: domain.namingContextPartitionId, scope: 'subtree',
        filter: { op: 'eq', attribute: 'sAMAccountName', value: { type: 'string', value: 'Administrator' } } },
      'corr-remote-auth-search', context || undefined
    );
    expect(search).toMatchObject({ ok: true, result: { total: 1, objects: [{ id: administrator.id }] } });

    await repository.mutateLab(labId, lab => {
      lab.runtimeState.machines['server-02'].powerState = 'stopped';
      lab.runtimeState.machines['server-02'].bootState = 'off';
      lab.runtimeState.domainControllers[dc.id].ntdsServiceState = 'stopped';
      lab.runtimeState.machineCapabilities['server-02'].windowsServices.NTDS = 'stopped';
      return { value: true, changed: true };
    });
    expect(await auth.getValidatedContext(login.session.sessionId, labId, 'server-01', 'runtime-server-01')).toBeNull();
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

  it('locks a domain account after repeated bad passwords and permits logon after automatic expiry', async () => {
    const { domain } = await setupUser();
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const administrator = Object.values(replica.objects).find(item => item.objectSid === domain.domainSid + '-500')!;
    const password = 'Lockout-Test!2026';
    const provisioned = await auth.setPassword(
      labId, machineId, runtimeId, administrator.id, password,
      repository.lab.runtimeState.directoryRevision
    );
    expect(provisioned.ok).toBe(true);

    let now = fixedNow;
    const timedAuth = new DirectoryAuthenticationEngine(
      repository as any, vault, () => now, undefined, kerberosKeyVault,
      { ...DEFAULT_ACCOUNT_LOCKOUT_POLICY, threshold: 5, durationMs: 15 * 60 * 1000, observationWindowMs: 15 * 60 * 1000 }
    );
    for (let attempt = 0; attempt < 4; attempt += 1) {
      expect(await timedAuth.authenticate(labId, machineId, runtimeId, 'Administrator', 'Wrong-Password!2026'))
        .toMatchObject({ ok: false, code: 'INVALID_CREDENTIALS' });
    }
    expect(await timedAuth.authenticate(labId, machineId, runtimeId, 'Administrator', 'Wrong-Password!2026'))
      .toMatchObject({ ok: false, code: 'ACCOUNT_LOCKED' });
    expect(await timedAuth.authenticate(labId, machineId, runtimeId, 'Administrator', password))
      .toMatchObject({ ok: false, code: 'ACCOUNT_LOCKED' });

    const updatedReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const lockedUser = updatedReplica.objects[administrator.id];
    expect(lockedUser.attributes.badPwdCount).toEqual([{ type: 'integer', value: 5 }]);
    expect(lockedUser.attributes.lockoutTime).toEqual([{ type: 'integer', value: fixedNow }]);

    now += 15 * 60 * 1000;
    const recovered = await timedAuth.authenticate(labId, machineId, runtimeId, 'Administrator', password);
    expect(recovered.ok).toBe(true);
    const recoveredUser = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!.objects[administrator.id];
    expect(recoveredUser.attributes.badPwdCount).toEqual([{ type: 'integer', value: 0 }]);
    expect(recoveredUser.attributes.lockoutTime).toEqual([{ type: 'integer', value: 0 }]);
  });

  it('allows a current Domain Admin to unlock another locked Domain user', async () => {
    const { domain, user: alice } = await setupUser();
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const administrator = Object.values(replica.objects).find(item => item.objectSid === domain.domainSid + '-500')!;
    const lockoutAuth = new DirectoryAuthenticationEngine(
      repository as any, vault, () => fixedNow, undefined, kerberosKeyVault,
      { ...DEFAULT_ACCOUNT_LOCKOUT_POLICY, threshold: 5, durationMs: 15 * 60 * 1000, observationWindowMs: 15 * 60 * 1000 }
    );
    const adminPassword = 'Domain-Admin!2026';
    const userPassword = 'Member-User!2026';
    expect((await auth.setPassword(labId, machineId, runtimeId, administrator.id, adminPassword,
      repository.lab.runtimeState.directoryRevision)).ok).toBe(true);
    const adminLogin = await lockoutAuth.authenticate(labId, machineId, runtimeId, 'Administrator', adminPassword);
    expect(adminLogin.ok).toBe(true);
    if (!adminLogin.ok) return;
    const reset = await lockoutAuth.resetPassword(labId, machineId, runtimeId, adminLogin.session.sessionId,
      alice.id, userPassword, repository.lab.runtimeState.directoryRevision);
    expect(reset.ok).toBe(true);
    for (let attempt = 0; attempt < 5; attempt += 1) {
      await lockoutAuth.authenticate(labId, machineId, runtimeId, 'alice', 'Wrong-Password!2026');
    }
    expect(await lockoutAuth.authenticate(labId, machineId, runtimeId, 'alice', userPassword))
      .toMatchObject({ ok: false, code: 'ACCOUNT_LOCKED' });

    // Verify the same ACL-filtered projection consumed by ADUC and PowerShell.
    // Internal durable state alone does not prove that an authorized query can see it.
    const context = lockoutAuth.getContext(adminLogin.session.sessionId, labId, machineId, runtimeId);
    if (!context) throw new Error('Administrator session missing');
    const invoke = (operation: string, args: unknown) =>
      directory.execute(labId, machineId, runtimeId, operation, args, 'corr-lockout-' + operation, context);
    const state = {
      badPwdCount: [{ type: 'integer', value: 5 }],
      badPasswordTime: [{ type: 'integer', value: fixedNow }],
      lockoutTime: [{ type: 'integer', value: fixedNow }]
    };
    expect(await invoke('object.get', { objectId: alice.id })).toMatchObject({
      ok: true, result: { attributes: state }
    });
    expect(await invoke('object.search', { partitionId: domain.namingContextPartitionId,
      baseDn: alice.distinguishedName, scope: 'base' })).toMatchObject({
      ok: true, result: { total: 1, objects: [{ attributes: state }] }
    });
    const before = repository.lab.runtimeState.directoryRevision;
    for (const name of ['badPwdCount', 'badPasswordTime', 'lockoutTime']) {
      const directWrite = await invoke('object.update', {
        objectId: alice.id, attributes: { [name]: [{ type: 'integer', value: 0 }] }, expectedRevision: before
      });
      expect(directWrite.ok).toBe(false);
      expect(repository.lab.runtimeState.directoryRevision).toBe(before);
    }
    expect(await invoke('object.get', { objectId: alice.id })).toMatchObject({
      ok: true, result: { attributes: state }
    });

    const unlocked = await lockoutAuth.unlockAccount(labId, machineId, runtimeId,
      adminLogin.session.sessionId, alice.id, repository.lab.runtimeState.directoryRevision);
    expect(unlocked).toMatchObject({ ok: true, result: { userObjectId: alice.id } });
    expect(await invoke('object.get', { objectId: alice.id })).toMatchObject({
      ok: true, result: { attributes: {
        badPwdCount: [{ type: 'integer', value: 0 }],
        badPasswordTime: [{ type: 'integer', value: 0 }],
        lockoutTime: [{ type: 'integer', value: 0 }]
      } }
    });
    expect(await lockoutAuth.authenticate(labId, machineId, runtimeId, 'alice', userPassword)).toMatchObject({ ok: true });
  });

  it('uses Default Domain Policy account lockout settings from the active DC SYSVOL template', async () => {
    const { domain } = await setupUser();
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const administrator = Object.values(replica.objects).find(item => item.objectSid === domain.domainSid + '-500')!;
    const dc = Object.values(repository.lab.runtimeState.domainControllers)[0];
    const sysvol = repository.lab.runtimeState.sysvolReplicas[dc.id];
    const policyGpo = Object.values(replica.objects).find(item =>
      item.objectClasses.includes('groupPolicyContainer')
        && item.attributes.displayName?.some(value => value.type === 'string' && value.value === 'Default Domain Policy'));
    expect(policyGpo).toBeTruthy();
    const guid = '{' + policyGpo!.objectGuid.toUpperCase() + '}';
    const path = 'Policies/' + guid + '/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf';
    const content = ['[System Access]', 'LockoutBadCount = 3', 'LockoutDuration = 2', 'ResetLockoutCount = 1', ''].join(String.fromCharCode(13, 10));
    sysvol.files[path] = { path, contentBase64: btoa(content), version: 1, modifiedAt: fixedNow };

    const password = 'Gpo-Lockout-Test!2026';
    expect((await auth.setPassword(labId, machineId, runtimeId, administrator.id, password,
      repository.lab.runtimeState.directoryRevision)).ok).toBe(true);
    for (let attempt = 0; attempt < 2; attempt += 1) {
      expect(await auth.authenticate(labId, machineId, runtimeId, 'Administrator', 'Wrong-GPO-Password!2026'))
        .toMatchObject({ ok: false, code: 'INVALID_CREDENTIALS' });
    }
    expect(await auth.authenticate(labId, machineId, runtimeId, 'Administrator', 'Wrong-GPO-Password!2026'))
      .toMatchObject({ ok: false, code: 'ACCOUNT_LOCKED' });
    expect(await auth.authenticate(labId, machineId, runtimeId, 'Administrator', password))
      .toMatchObject({ ok: false, code: 'ACCOUNT_LOCKED' });
    const locked = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!.objects[administrator.id];
    expect(locked.attributes.badPwdCount).toEqual([{ type: 'integer', value: 3 }]);

    const afterExpiry = new DirectoryAuthenticationEngine(
      repository as any, vault, () => fixedNow + 2 * 60 * 1000, undefined, kerberosKeyVault
    );
    expect(await afterExpiry.authenticate(labId, machineId, runtimeId, 'Administrator', password))
      .toMatchObject({ ok: true });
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
  it('enforces class-specific create, move and delete rights plus property-specific group delegation', async () => {
    const { domain, user: alice } = await setupUser();
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const administrator = Object.values(replica.objects).find(item => item.objectSid === domain.domainSid + '-500')!;
    const usersContainer = Object.values(replica.objects).find(item =>
      item.rdnValue === 'Users' && item.objectClasses.includes('container')
    )!;
    const domainRoot = Object.values(replica.objects).find(item =>
      item.namingContextRoot && item.objectClasses.includes('domainDNS')
    )!;
    const userClassGuid = 'bf967aba-0de6-11d0-a285-00aa003049e2';
    const displayNameGuid = 'bf967953-0de6-11d0-a285-00aa003049e2';

    const adminPassword = 'Strong-Password!2026';
    const provisioned = await auth.setPassword(
      labId, machineId, runtimeId, administrator.id, adminPassword,
      repository.lab.runtimeState.directoryRevision
    );
    expect(provisioned.ok).toBe(true);
    const adminLogin = await auth.authenticate(labId, machineId, runtimeId, 'Administrator', adminPassword);
    expect(adminLogin.ok).toBe(true);
    if (!adminLogin.ok) return;
    const adminContext = auth.getContext(adminLogin.session.sessionId, labId, machineId, runtimeId);
    expect(adminContext).not.toBeNull();
    if (!adminContext) return;

    const createObject = async (
      objectClass: 'user' | 'group' | 'organizationalUnit',
      rdnValue: string,
      parentObjectId: string,
      attributes: Record<string, unknown>,
      context: any
    ) => directory.execute(
      labId, machineId, runtimeId, 'object.create',
      {
        partitionId: domain.namingContextPartitionId,
        parentObjectId,
        objectClass,
        rdnValue,
        attributes,
        expectedRevision: repository.lab.runtimeState.directoryRevision
      },
      'corr-acl-create-' + rdnValue,
      context
    );

    const addAce = async (objectId: string, ace: Record<string, unknown>, context: any) => {
      const result = await directory.execute(
        labId, machineId, runtimeId, 'security-descriptor.ace.add',
        {
          objectId, section: 'dacl', ace,
          expectedRevision: repository.lab.runtimeState.directoryRevision
        },
        'corr-acl-ace-' + objectId + '-' + repository.lab.runtimeState.directoryRevision,
        context
      );
      expect(result.ok).toBe(true);
      if (!result.ok) throw new Error(JSON.stringify(result));
    };

    const bobResult = await createObject('user', 'bob', usersContainer.id, {
      sAMAccountName: [{ type: 'string', value: 'bob' }]
    }, adminContext);
    expect(bobResult.ok).toBe(true);
    if (!bobResult.ok) return;
    const bob = bobResult.result as DirectoryObjectRecord;

    const helpdeskResult = await createObject('group', 'Helpdesk', usersContainer.id, {
      sAMAccountName: [{ type: 'string', value: 'Helpdesk' }]
    }, adminContext);
    expect(helpdeskResult.ok).toBe(true);
    if (!helpdeskResult.ok) return;
    const helpdesk = helpdeskResult.result as DirectoryObjectRecord;

    const membership = await directory.execute(
      labId, machineId, runtimeId, 'group.member.add',
      {
        groupId: helpdesk.id, memberId: alice.id,
        expectedRevision: repository.lab.runtimeState.directoryRevision
      },
      'corr-acl-helpdesk-membership',
      adminContext
    );
    expect(membership.ok).toBe(true);

    const seedUserPassword = async (userId: string, password: string) => {
      const credentialRef = await vault.create(labId, 'directory-user-password', password);
      await repository.mutateLab(labId, lab => {
        const userReplica = Object.values(lab.runtimeState.directoryReplicas).find(item => !!item.objects[userId]);
        if (!userReplica) throw new Error('The test User was not found.');
        userReplica.objects[userId].credentialRef = credentialRef;
        return { value: true, changed: true };
      });
    };
    await seedUserPassword(alice.id, 'User-Password!2026');
    await seedUserPassword(bob.id, 'Bob-Password!2026');

    const aliceLogin = await auth.authenticate(labId, machineId, runtimeId, 'alice', 'User-Password!2026');
    const bobLogin = await auth.authenticate(labId, machineId, runtimeId, 'bob', 'Bob-Password!2026');
    expect(aliceLogin.ok).toBe(true);
    expect(bobLogin.ok).toBe(true);
    if (!aliceLogin.ok || !bobLogin.ok) return;
    const aliceContext = auth.getContext(aliceLogin.session.sessionId, labId, machineId, runtimeId);
    const bobContext = auth.getContext(bobLogin.session.sessionId, labId, machineId, runtimeId);
    expect(aliceContext).not.toBeNull();
    expect(bobContext).not.toBeNull();
    if (!aliceContext || !bobContext) return;

    expect(adminContext.tokenSids).toContain(domain.domainSid + '-512');
    expect(aliceContext.tokenSids).toContain(domain.domainSid + '-513');
    expect(aliceContext.tokenSids).toContain(helpdesk.objectSid);
    expect(bobContext.tokenSids).toContain(domain.domainSid + '-513');
    expect(bobContext.tokenSids).not.toContain(helpdesk.objectSid);

    await addAce(usersContainer.id, {
      aceType: 'allow', trusteeSid: domain.domainSid + '-513',
      accessMask: DirectoryAccessMask.CreateChild, objectTypeGuid: userClassGuid,
      inheritanceFlags: [], propagationFlags: [], inherited: false
    }, adminContext);

    const aliceCreated = await createObject('user', 'alice-created', usersContainer.id, {
      sAMAccountName: [{ type: 'string', value: 'alice-created' }]
    }, aliceContext);
    expect(aliceCreated.ok).toBe(true);
    if (!aliceCreated.ok) return;
    const aliceCreatedObject = aliceCreated.result as DirectoryObjectRecord;
    const aliceCreatedReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => !!item.objects[aliceCreatedObject.id])!;
    const aliceCreatedDescriptor = aliceCreatedReplica.securityDescriptors[aliceCreatedObject.securityDescriptorId!];
    expect(aliceCreatedDescriptor.ownerSid).toBe(alice.objectSid);

    const aliceGroupCreate = await createObject('group', 'alice-group-denied', usersContainer.id, {
      sAMAccountName: [{ type: 'string', value: 'alice-group-denied' }]
    }, aliceContext);
    expect(aliceGroupCreate.ok).toBe(false);
    if (!aliceGroupCreate.ok) expect(aliceGroupCreate.error.code).toBe('DIRECTORY_NOT_AUTHORIZED');

    const targetResult = await createObject('user', 'acl-target', usersContainer.id, {
      sAMAccountName: [{ type: 'string', value: 'acl-target' }]
    }, adminContext);
    expect(targetResult.ok).toBe(true);
    if (!targetResult.ok) return;
    const target = targetResult.result as DirectoryObjectRecord;

    await addAce(target.id, {
      aceType: 'allow', trusteeSid: helpdesk.objectSid!,
      accessMask: DirectoryAccessMask.WriteProperty, objectTypeGuid: displayNameGuid,
      inheritanceFlags: [], propagationFlags: [], inherited: false
    }, adminContext);

    const aliceUpdate = await directory.execute(
      labId, machineId, runtimeId, 'object.update',
      {
        objectId: target.id,
        attributes: { displayName: [{ type: 'string', value: 'Updated by Helpdesk' }] },
        expectedRevision: repository.lab.runtimeState.directoryRevision
      },
      'corr-acl-helpdesk-display-name',
      aliceContext
    );
    expect(aliceUpdate.ok).toBe(true);

    const beforeMixedUpdate = repository.lab.runtimeState.directoryRevision;
    const mixedUpdate = await directory.execute(
      labId, machineId, runtimeId, 'object.update',
      {
        objectId: target.id,
        attributes: {
          displayName: [{ type: 'string', value: 'Must not be committed' }],
          description: [{ type: 'string', value: 'Not delegated' }]
        },
        expectedRevision: beforeMixedUpdate
      },
      'corr-acl-mixed-attribute-denied',
      aliceContext
    );
    expect(mixedUpdate).toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' } });
    expect(repository.lab.runtimeState.directoryRevision).toBe(beforeMixedUpdate);
    const unchanged = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => !!item.objects[target.id])!.objects[target.id];
    expect(unchanged.attributes.displayName).toEqual([{ type: 'string', value: 'Updated by Helpdesk' }]);
    expect(unchanged.attributes.description).toBeUndefined();

    const bobUpdate = await directory.execute(
      labId, machineId, runtimeId, 'object.update',
      {
        objectId: target.id,
        attributes: { displayName: [{ type: 'string', value: 'Unauthorized update' }] },
        expectedRevision: repository.lab.runtimeState.directoryRevision
      },
      'corr-acl-bob-display-name-denied',
      bobContext
    );
    expect(bobUpdate.ok).toBe(false);
    if (!bobUpdate.ok) expect(bobUpdate.error.code).toBe('DIRECTORY_NOT_AUTHORIZED');

    const adminUpdate = await directory.execute(
      labId, machineId, runtimeId, 'object.update',
      {
        objectId: target.id,
        attributes: { description: [{ type: 'string', value: 'Updated by Domain Admins' }] },
        expectedRevision: repository.lab.runtimeState.directoryRevision
      },
      'corr-acl-domain-admin-description',
      adminContext
    );
    expect(adminUpdate.ok).toBe(true);

    const engineeringResult = await createObject('organizationalUnit', 'Engineering', domainRoot.id, {}, adminContext);
    expect(engineeringResult.ok).toBe(true);
    if (!engineeringResult.ok) return;
    const engineering = engineeringResult.result as DirectoryObjectRecord;

    // Denied writes must leave the entire persisted directory state unchanged.
    const beforeDeniedDelete = structuredClone(repository.lab);
    const deniedDelete = await directory.execute(
      labId, machineId, runtimeId, 'object.delete',
      { objectId: target.id, expectedRevision: beforeDeniedDelete.runtimeState.directoryRevision },
      'corr-acl-delete-without-permission',
      aliceContext
    );
    expect(deniedDelete).toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' } });
    expect(repository.lab).toEqual(beforeDeniedDelete);

    await addAce(usersContainer.id, {
      aceType: 'allow', trusteeSid: domain.domainSid + '-513',
      accessMask: DirectoryAccessMask.DeleteChild, objectTypeGuid: userClassGuid,
      inheritanceFlags: [], propagationFlags: [], inherited: false
    }, adminContext);
    const beforeDeniedMove = structuredClone(repository.lab);
    const deniedMove = await directory.execute(
      labId, machineId, runtimeId, 'object.move',
      {
        objectId: target.id, newParentId: engineering.id,
        expectedRevision: beforeDeniedMove.runtimeState.directoryRevision
      },
      'corr-acl-move-without-destination-permission',
      aliceContext
    );
    expect(deniedMove).toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' } });
    expect(repository.lab).toEqual(beforeDeniedMove);

    await addAce(engineering.id, {
      aceType: 'allow', trusteeSid: domain.domainSid + '-513',
      accessMask: DirectoryAccessMask.CreateChild, objectTypeGuid: userClassGuid,
      inheritanceFlags: [], propagationFlags: [], inherited: false
    }, adminContext);
    await addAce(engineering.id, {
      aceType: 'allow', trusteeSid: domain.domainSid + '-513',
      accessMask: DirectoryAccessMask.DeleteChild, objectTypeGuid: userClassGuid,
      inheritanceFlags: [], propagationFlags: [], inherited: false
    }, adminContext);

    const moved = await directory.execute(
      labId, machineId, runtimeId, 'object.move',
      {
        objectId: target.id, newParentId: engineering.id,
        expectedRevision: repository.lab.runtimeState.directoryRevision
      },
      'corr-acl-domain-users-move',
      aliceContext
    );
    expect(moved.ok).toBe(true);

    const deleted = await directory.execute(
      labId, machineId, runtimeId, 'object.delete',
      {
        objectId: target.id,
        expectedRevision: repository.lab.runtimeState.directoryRevision
      },
      'corr-acl-domain-users-delete',
      aliceContext
    );
    expect(deleted.ok).toBe(true);
  });

  it('requires WRITE_OWNER to take ownership and confines subsequent delegation to the selected object', async () => {
    const { domain, user: alice } = await setupUser();
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const administrator = Object.values(replica.objects).find(item => item.objectSid === domain.domainSid + '-500')!;
    const users = Object.values(replica.objects).find(item => item.rdnValue === 'Users' && item.objectClasses.includes('container'))!;
    const revision = () => repository.lab.runtimeState.directoryRevision;
    const initial = await auth.setPassword(labId, machineId, runtimeId, administrator.id, 'Owner-Admin-Test!2026', revision());
    expect(initial.ok).toBe(true);
    const login = async (username: string, password: string) => {
      const result = await auth.authenticate(labId, machineId, runtimeId, username, password);
      if (!result.ok) throw new Error(JSON.stringify(result));
      const context = auth.getContext(result.session.sessionId, labId, machineId, runtimeId);
      if (!context) throw new Error('Missing authenticated context');
      return context;
    };
    const admin = await login('Administrator', 'Owner-Admin-Test!2026');
    const reset = await auth.resetPassword(labId, machineId, runtimeId, admin.sessionId, alice.id, 'Owner-Member-Test!2026', revision());
    expect(reset.ok).toBe(true);
    const delegate = await login('alice', 'Owner-Member-Test!2026');
    const invoke = (operation: string, args: unknown, context = admin) =>
      directory.execute(labId, machineId, runtimeId, operation, args, 'corr-owner-' + operation, context);
    const create = async (name: string) => {
      const result = await invoke('object.create', {
        partitionId: domain.namingContextPartitionId, parentObjectId: users.id,
        objectClass: 'group', rdnValue: name, attributes: {
          sAMAccountName: [{ type: 'string', value: name }]
        }, expectedRevision: revision()
      });
      if (!result.ok) throw new Error(JSON.stringify(result));
      return result.result as DirectoryObjectRecord;
    };
    const target = await create('Owner-Training');
    const sibling = await create('Owner-Control');
    const descriptor = async () => {
      const result = await invoke('security-descriptor.get', { objectId: target.id });
      if (!result.ok) throw new Error(JSON.stringify(result));
      return result.result as { ownerSid: string; groupSid: string; revision: number; dacl: unknown[]; sacl: unknown[] };
    };
    const take = (expectedRevision = revision()) => invoke('security-descriptor.owner.take', {
      objectId: target.id, expectedRevision
    }, delegate);
    const add = (objectId: string, accessMask: number, context = admin, objectTypeGuid?: string) =>
      invoke('security-descriptor.ace.add', {
        objectId, section: 'dacl', ace: {
          aceType: 'allow', trusteeSid: alice.objectSid, accessMask,
          ...(objectTypeGuid ? { objectTypeGuid } : {}),
          inheritanceFlags: [], propagationFlags: [], inherited: false
        }, expectedRevision: revision()
      }, context);
    const original = await descriptor();
    expect(original.ownerSid).toBe(domain.domainSid + '-512');
    const beforeDenied = structuredClone(repository.lab);
    expect(await take()).toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' } });
    expect(await directory.execute(labId, machineId, runtimeId, 'security-descriptor.owner.take', {
      objectId: target.id, expectedRevision: revision()
    })).toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' } });
    expect(await invoke('security-descriptor.owner.take', {
      objectId: target.id, ownerSid: administrator.objectSid, expectedRevision: revision()
    }, delegate)).toMatchObject({ ok: false, error: { code: 'DIRECTORY_INVALID_REQUEST' } });
    expect(repository.lab).toEqual(beforeDenied);

    // Grant only the right to acquire ownership on the training group.
    expect(await add(target.id, DirectoryAccessMask.WriteOwner)).toMatchObject({ ok: true });
    const granted = await descriptor();
    const beforeTake = revision();
    expect(await take(beforeTake - 1)).toMatchObject({ ok: false, error: { code: 'DIRECTORY_REVISION_CONFLICT' } });
    expect(await add(target.id, DirectoryAccessMask.WriteProperty, delegate)).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' }
    });
    expect(revision()).toBe(beforeTake);
    expect(await take()).toMatchObject({ ok: true, result: { ownerSid: alice.objectSid } });
    const owned = await descriptor();
    expect(owned.ownerSid).toBe(alice.objectSid);
    expect(owned.groupSid).toBe(granted.groupSid);
    expect(owned.dacl).toEqual(granted.dacl);
    expect(owned.sacl).toEqual(granted.sacl);
    expect(owned.revision).toBe(granted.revision + 1);
    expect(revision()).toBe(beforeTake + 1);
    expect(repository.lab.runtimeState.directoryEvents.at(-1)).toMatchObject({
      type: 'directory.security-descriptor.owner.changed',
      payload: { objectId: target.id, previousOwnerSid: original.ownerSid, ownerSid: alice.objectSid }
    });
    const afterTake = structuredClone(repository.lab);
    expect(await take()).toMatchObject({ ok: true });
    expect(repository.lab).toEqual(afterTake);

    // Ownership supplies the simulator's implicit Write DACL right, not
    // blanket Write Property. Grant only the Description property on target.
    const update = (objectId: string, attribute: string, value: string) => invoke('object.update', {
      objectId, attributes: { [attribute]: [{ type: 'string', value }] }, expectedRevision: revision()
    }, delegate);
    expect(await update(target.id, 'description', 'Not delegated yet')).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' }
    });
    expect(await add(target.id, DirectoryAccessMask.WriteProperty, delegate, 'bf967950-0de6-11d0-a285-00aa003049e2'))
      .toMatchObject({ ok: true });
    expect(await update(target.id, 'description', 'Delegated description')).toMatchObject({ ok: true });
    const beforeSibling = structuredClone(repository.lab);
    expect(await update(sibling.id, 'description', 'Out of scope')).toMatchObject({
      ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' }
    });
    expect(repository.lab).toEqual(beforeSibling);
  });

  it('applies inherited ACEs, Creator Owner, Creator Group, Owner Rights and Principal Self', async () => {
    const { domain, user: alice } = await setupUser();
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const administrator = Object.values(replica.objects).find(item => item.objectSid === domain.domainSid + '-500')!;
    const usersContainer = Object.values(replica.objects).find(item =>
      item.rdnValue === 'Users' && item.objectClasses.includes('container')
    )!;
    const domainRoot = Object.values(replica.objects).find(item =>
      item.namingContextRoot && item.objectClasses.includes('domainDNS')
    )!;

    const userClassGuid = 'bf967aba-0de6-11d0-a285-00aa003049e2';
    const displayNameGuid = 'bf967953-0de6-11d0-a285-00aa003049e2';
    const descriptionGuid = 'bf967950-0de6-11d0-a285-00aa003049e2';
    const givenNameGuid = 'f0f8ff8e-1191-11d0-a060-00aa006c33ed';

    const adminPassword = 'Strong-Password!2026';
    const provisioned = await auth.setPassword(
      labId, machineId, runtimeId, administrator.id, adminPassword,
      repository.lab.runtimeState.directoryRevision
    );
    expect(provisioned.ok).toBe(true);
    const adminLogin = await auth.authenticate(labId, machineId, runtimeId, 'Administrator', adminPassword);
    expect(adminLogin.ok).toBe(true);
    if (!adminLogin.ok) return;
    const adminContext = auth.getContext(adminLogin.session.sessionId, labId, machineId, runtimeId);
    expect(adminContext).not.toBeNull();
    if (!adminContext) return;

    const createObject = async (
      objectClass: 'user' | 'group',
      rdnValue: string,
      parentObjectId: string,
      attributes: Record<string, unknown>,
      context: any
    ) => directory.execute(
      labId, machineId, runtimeId, 'object.create',
      {
        partitionId: domain.namingContextPartitionId,
        parentObjectId,
        objectClass,
        rdnValue,
        attributes,
        expectedRevision: repository.lab.runtimeState.directoryRevision
      },
      'corr-special-sid-create-' + rdnValue,
      context
    );

    const addAce = async (objectId: string, ace: Record<string, unknown>, context: any) => {
      const result = await directory.execute(
        labId, machineId, runtimeId, 'security-descriptor.ace.add',
        {
          objectId, section: 'dacl', ace,
          expectedRevision: repository.lab.runtimeState.directoryRevision
        },
        'corr-special-sid-ace-' + objectId + '-' + repository.lab.runtimeState.directoryRevision,
        context
      );
      expect(result.ok).toBe(true);
      if (!result.ok) throw new Error(JSON.stringify(result));
    };

    const bobResult = await createObject('user', 'bob-special', usersContainer.id, {
      sAMAccountName: [{ type: 'string', value: 'bob-special' }]
    }, adminContext);
    expect(bobResult.ok).toBe(true);
    if (!bobResult.ok) return;
    const bob = bobResult.result as DirectoryObjectRecord;

    const seedUserPassword = async (userId: string, password: string) => {
      const credentialRef = await vault.create(labId, 'directory-user-password', password);
      await repository.mutateLab(labId, lab => {
        const userReplica = Object.values(lab.runtimeState.directoryReplicas).find(item => !!item.objects[userId]);
        if (!userReplica) throw new Error('The test User was not found.');
        userReplica.objects[userId].credentialRef = credentialRef;
        return { value: true, changed: true };
      });
    };
    await seedUserPassword(alice.id, 'User-Password!2026');
    await seedUserPassword(bob.id, 'Bob-Password!2026');

    const aliceLogin = await auth.authenticate(labId, machineId, runtimeId, 'alice', 'User-Password!2026');
    const bobLogin = await auth.authenticate(labId, machineId, runtimeId, 'bob-special', 'Bob-Password!2026');
    expect(aliceLogin.ok).toBe(true);
    expect(bobLogin.ok).toBe(true);
    if (!aliceLogin.ok || !bobLogin.ok) return;
    const aliceContext = auth.getContext(aliceLogin.session.sessionId, labId, machineId, runtimeId);
    const bobContext = auth.getContext(bobLogin.session.sessionId, labId, machineId, runtimeId);
    expect(aliceContext).not.toBeNull();
    expect(bobContext).not.toBeNull();
    if (!aliceContext || !bobContext) return;

    const domainUsersSid = domain.domainSid + '-513';
    await addAce(usersContainer.id, {
      aceType: 'allow', trusteeSid: domainUsersSid,
      accessMask: DirectoryAccessMask.CreateChild, objectTypeGuid: userClassGuid,
      inheritanceFlags: [], propagationFlags: [], inherited: false
    }, adminContext);
    await addAce(usersContainer.id, {
      aceType: 'allow', trusteeSid: 'S-1-3-0',
      accessMask: DirectoryAccessMask.WriteProperty, objectTypeGuid: displayNameGuid,
      inheritedObjectTypeGuid: userClassGuid,
      inheritanceFlags: ['object-inherit'], propagationFlags: [], inherited: false
    }, adminContext);
    await addAce(usersContainer.id, {
      aceType: 'allow', trusteeSid: 'S-1-3-1',
      accessMask: DirectoryAccessMask.WriteProperty, objectTypeGuid: givenNameGuid,
      inheritedObjectTypeGuid: userClassGuid,
      inheritanceFlags: ['object-inherit'], propagationFlags: [], inherited: false
    }, adminContext);
    await addAce(domainRoot.id, {
      aceType: 'allow', trusteeSid: domainUsersSid,
      accessMask: DirectoryAccessMask.WriteProperty, objectTypeGuid: descriptionGuid,
      inheritedObjectTypeGuid: userClassGuid,
      inheritanceFlags: ['object-inherit'], propagationFlags: [], inherited: false
    }, adminContext);
    await addAce(usersContainer.id, {
      aceType: 'deny', trusteeSid: domainUsersSid,
      accessMask: DirectoryAccessMask.WriteProperty, objectTypeGuid: descriptionGuid,
      inheritedObjectTypeGuid: userClassGuid,
      inheritanceFlags: ['object-inherit'], propagationFlags: [], inherited: false
    }, adminContext);

    const aliceOwnedResult = await createObject('user', 'alice-owned', usersContainer.id, {
      sAMAccountName: [{ type: 'string', value: 'alice-owned' }]
    }, aliceContext);
    expect(aliceOwnedResult.ok).toBe(true);
    if (!aliceOwnedResult.ok) return;
    const aliceOwned = aliceOwnedResult.result as DirectoryObjectRecord;

    const groupResult = await createObject('group', 'special-group', usersContainer.id, {
      sAMAccountName: [{ type: 'string', value: 'special-group' }]
    }, adminContext);
    expect(groupResult.ok).toBe(true);
    if (!groupResult.ok) return;
    const specialGroup = groupResult.result as DirectoryObjectRecord;

    const checkAccess = async (objectId: string, requestedAccessMask: number, objectTypeGuid: string, context: any) => {
      const result = await directory.execute(
        labId, machineId, runtimeId, 'security-descriptor.access-check',
        { objectId, requestedAccessMask, objectTypeGuid },
        'corr-special-sid-check-' + objectId + '-' + objectTypeGuid,
        context
      );
      expect(result.ok).toBe(true);
      if (!result.ok) throw new Error(JSON.stringify(result));
      return result.result as { granted: boolean; remainingAccessMask: number };
    };

    expect((await checkAccess(aliceOwned.id, DirectoryAccessMask.WriteProperty, displayNameGuid, aliceContext)).granted).toBe(true);
    expect((await checkAccess(aliceOwned.id, DirectoryAccessMask.WriteProperty, displayNameGuid, bobContext)).granted).toBe(false);
    expect((await checkAccess(aliceOwned.id, DirectoryAccessMask.WriteProperty, givenNameGuid, bobContext)).granted).toBe(true);

    // The nearest parent Deny is inherited before the grandparent Allow.
    expect((await checkAccess(aliceOwned.id, DirectoryAccessMask.WriteProperty, descriptionGuid, aliceContext)).granted).toBe(false);
    // The inheritedObjectTypeGuid restricts the Creator Group ACE to User descendants.
    expect((await checkAccess(specialGroup.id, DirectoryAccessMask.WriteProperty, givenNameGuid, aliceContext)).granted).toBe(false);

    expect((await checkAccess(aliceOwned.id, DirectoryAccessMask.WriteDacl, displayNameGuid, aliceContext)).granted).toBe(true);
    const flags = (controlFlags: string[], context = aliceContext) => directory.execute(
      labId, machineId, runtimeId, 'security-descriptor.control-flags.set',
      { objectId: aliceOwned.id, controlFlags, expectedRevision: repository.lab.runtimeState.directoryRevision },
      'corr-special-sid-control-flags', context
    );
    const beforeSaclChange = structuredClone(repository.lab);
    expect(await flags(['DACL_PRESENT'])).toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' } });
    expect(await flags(['DACL_PRESENT', 'SACL_PRESENT', 'SACL_PROTECTED'])).toMatchObject({ ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED' } });
    expect(repository.lab).toEqual(beforeSaclChange);
    expect(await flags(['DACL_PRESENT', 'SACL_PRESENT', 'DACL_PROTECTED'])).toMatchObject({
      ok: true, result: { controlFlags: ['DACL_PRESENT', 'SACL_PRESENT', 'DACL_PROTECTED'] }
    });
    const protectedAcl = await directory.execute(labId, machineId, runtimeId, 'security-descriptor.effective.get',
      { objectId: aliceOwned.id }, 'corr-protected-dacl', aliceContext);
    expect(protectedAcl).toMatchObject({ ok: true, result: { inherited: { dacl: [] } } });
    expect(await flags(['DACL_PRESENT', 'SACL_PRESENT'])).toMatchObject({ ok: true });
    expect((await checkAccess(aliceOwned.id, DirectoryAccessMask.WriteProperty, displayNameGuid, aliceContext)).granted).toBe(true);
    await addAce(aliceOwned.id, {
      aceType: 'deny', trusteeSid: 'S-1-3-4',
      accessMask: DirectoryAccessMask.WriteDacl,
      inheritanceFlags: [], propagationFlags: [], inherited: false
    }, adminContext);
    expect((await checkAccess(aliceOwned.id, DirectoryAccessMask.WriteDacl, displayNameGuid, aliceContext)).granted).toBe(false);
    expect((await checkAccess(aliceOwned.id, DirectoryAccessMask.WriteOwner, displayNameGuid, aliceContext)).granted).toBe(true);

    await addAce(bob.id, {
      aceType: 'allow', trusteeSid: 'S-1-5-10',
      accessMask: DirectoryAccessMask.WriteProperty, objectTypeGuid: displayNameGuid,
      inheritanceFlags: [], propagationFlags: [], inherited: false
    }, adminContext);
    const selfUpdate = await directory.execute(
      labId, machineId, runtimeId, 'object.update',
      {
        objectId: bob.id,
        attributes: { displayName: [{ type: 'string', value: 'Bob can update his own display name' }] },
        expectedRevision: repository.lab.runtimeState.directoryRevision
      },
      'corr-principal-self-update',
      bobContext
    );
    expect(selfUpdate.ok).toBe(true);
  });

  it('expands nested security groups and primary groups, excludes distribution groups and rejects cycles', async () => {
    const { domain, user } = await setupUser();
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const users = Object.values(replica.objects)
      .find(item => item.rdnValue === 'Users' && item.objectClasses.includes('container'))!;

    const administrator = Object.values(replica.objects)
      .find(item => item.objectSid === domain.domainSid + '-500')!;
    const adminPassword = await auth.setPassword(
      labId, machineId, runtimeId, administrator.id, 'Token-Builder-Admin!2026',
      repository.lab.runtimeState.directoryRevision
    );
    expect(adminPassword.ok).toBe(true);
    const adminLogin = await auth.authenticate(labId, machineId, runtimeId, 'Administrator', 'Token-Builder-Admin!2026');
    expect(adminLogin.ok).toBe(true);
    if (!adminLogin.ok) return;
    const adminContext = auth.getContext(adminLogin.session.sessionId, labId, machineId, runtimeId);
    expect(adminContext).not.toBeNull();
    if (!adminContext) return;

    const createGroup = async (name: string, groupType = -2147483646) => {
      const result = await directory.execute(labId, machineId, runtimeId, 'object.create', {
        partitionId: domain.namingContextPartitionId,
        parentObjectId: users.id,
        objectClass: 'group',
        rdnValue: name,
        attributes: {
          sAMAccountName: [{ type: 'string', value: name }],
          groupType: [{ type: 'integer', value: groupType }]
        },
        expectedRevision: repository.lab.runtimeState.directoryRevision
      }, 'corr-token-group-' + name, adminContext);
      if (!result.ok) throw new Error(JSON.stringify(result));
      return result.result as DirectoryObjectRecord;
    };
    const addMember = (group: DirectoryObjectRecord, member: DirectoryObjectRecord) =>
      directory.execute(labId, machineId, runtimeId, 'group.member.add', {
        groupId: group.id,
        memberId: member.id,
        expectedRevision: repository.lab.runtimeState.directoryRevision
      }, 'corr-token-member-' + group.rdnValue + '-' + member.rdnValue, adminContext);

    const direct = await createGroup('Token-Direct');
    const nested = await createGroup('Token-Nested');
    const primary = await createGroup('Token-Primary');
    const distribution = await createGroup('Token-Distribution', 2);
    expect((await addMember(direct, user)).ok).toBe(true);
    expect((await addMember(nested, direct)).ok).toBe(true);
    expect((await addMember(distribution, user)).ok).toBe(true);
    const primaryChanged = await directory.execute(labId, machineId, runtimeId, 'object.primary-group.set', {
      objectId: user.id,
      groupId: primary.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, 'corr-token-primary-group', adminContext);
    expect(primaryChanged.ok).toBe(true);

    // AD DS rejects a nested-group cycle at write time. Verify that the
    // rejection is atomic and that the token builder handles the valid graph.
    const beforeCycle = repository.lab.runtimeState.directoryRevision;
    const cycle = await addMember(direct, nested);
    expect(cycle).toMatchObject({
      ok: false,
      error: { code: 'DIRECTORY_SCHEMA_VIOLATION' }
    });
    expect(repository.lab.runtimeState.directoryRevision).toBe(beforeCycle);

    const currentReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const currentUser = currentReplica.objects[user.id];
    const token = buildTokenSids(repository.lab, currentUser, domain.domainSid);
    expect(token).toContain(user.objectSid);
    expect(token).toContain(direct.objectSid);
    expect(token).toContain(nested.objectSid);
    expect(token).toContain(primary.objectSid);
    expect(token).not.toContain(distribution.objectSid);
    expect(token).toContain('S-1-5-11');
    expect(new Set(token).size).toBe(token.length);
  });

});
