import { describe, expect, it } from 'vitest';
import { MachineKernel } from '../machine/MachineKernel';
import { MachineSamEngine } from '../machine/MachineSamEngine';
import { RegistryEngine } from '../objects/registry/RegistryEngine';
import { SYSTEM, type RegistrySubject } from '../objects/registry/RegistryAccess';
import { SecretVault, type SecretVaultRecord, type SecretVaultStorage } from '../../storage/SecretVault';
import { LsassSessionEngine } from '../security/LsassSessionEngine';
import { createDefaultLab } from '../../storage/LabRepository';
import { LabRecordSchema } from '../../storage/lab-schema';
import { ntHashHex, verifyNtHash } from './SamCredentialStore';
import { SamProvider } from './SamProvider';
import type { LabRecord } from '../../types';

class MemoryVaultStorage implements SecretVaultStorage {
  readonly records = new Map<string, SecretVaultRecord>();
  async get(id: string) { return this.records.get(id) || null; }
  async put(record: SecretVaultRecord) { this.records.set(record.id, structuredClone(record)); }
  async delete(id: string) { this.records.delete(id); }
}
class MemoryRepo {
  lab: LabRecord = createDefaultLab();
  async getLab(id: string) {
    if (id !== this.lab.metadata.id) throw new Error('Lab not found.');
    return structuredClone(this.lab);
  }
  async mutateLab<T>(id: string, mutate: (lab: LabRecord) => { value: T; changed: boolean }): Promise<T> {
    if (id !== this.lab.metadata.id) throw new Error('Lab not found.');
    const draft = structuredClone(this.lab);
    const result = mutate(draft);
    if (result.changed) this.lab = LabRecordSchema.parse(draft);
    return result.value;
  }
}
const labId = 'ad-lab-default';
function setup() {
  const repo = new MemoryRepo();
  const vaultStorage = new MemoryVaultStorage();
  const vault = new SecretVault(vaultStorage);
  const kernels = new Map<string, MachineKernel>();
  const machine = (id: string) => {
    if (!kernels.has(id)) kernels.set(id, new MachineKernel({
      id, kind: 'windows-server', osProfileId: 'windows-server-2025', computerName: id.toUpperCase()
    }));
    return kernels.get(id)!;
  };
  const sam = new MachineSamEngine(repo as any, vault, new LsassSessionEngine(), {
    now: () => Date.now(), policy: () => ({}), machine
  });
  return { repo, vault, vaultStorage, machine, sam };
}

describe('M2 SAM hive authority', () => {
  it('computes real NTOWFv1 NT hashes (published vectors)', () => {
    expect(ntHashHex('password')).toBe('8846f7eaee8fb117ad06bdd830b7586c');
    expect(ntHashHex('')).toBe('31d6cfe0d16ae931b73c59d7e0c089c0');
    expect(verifyNtHash('password', '8846F7EAEE8FB117AD06BDD830B7586C')).toBe(true);
    expect(verifyNtHash('Password', '8846f7eaee8fb117ad06bdd830b7586c')).toBe(false);
  });

  it('stores accounts once: SAMR and the HKLM\\SAM view read the same container', async () => {
    const { repo, machine, sam } = setup();
    await sam.ensureDefaultSam(labId, 'server-01', { username: 'alice', password: 'WinLab2026!' });
    const registry = new RegistryEngine(machine('server-01'));
    const provider = new SamProvider(registry);
    expect(provider.listUserNames()).toContain('alice');
    expect(provider.userField('alice', 'Name')).toBe('alice');
    expect(provider.userField('alice', 'NtHash')).toBeNull();
    expect(provider.machineSid()).toBe((await sam.getProjection(labId, 'server-01')).machineSid);
    // Rename through SAMR; the registry view sees it with no sync step.
    await sam.renameUser(labId, 'server-01', 'alice', 'anna');
    expect(provider.listUserNames()).toContain('anna');
    expect(provider.listUserNames()).not.toContain('alice');
    // LabRecord holds no authoritative copy and no credential material.
    expect(JSON.stringify(repo.lab)).not.toContain('WinLab2026!');
    expect(repo.lab.runtimeState.machines['server-01'].localSam).toBeUndefined();
    registry.dispose();
  });

  it('rejects ordinary registry writes into SAM and SECURITY containers', async () => {
    const { machine, sam } = setup();
    await sam.ensureDefaultSam(labId, 'server-01', { username: 'alice', password: 'WinLab2026!' });
    const registry = new RegistryEngine(machine('server-01'));
    const sys = { subject: SYSTEM, userSid: null };
    const admin: RegistrySubject = {
      principalSid: 'S-1-5-21-1-2-3-1101',
      tokenSids: ['S-1-5-21-1-2-3-1101', 'S-1-5-32-544']
    };
    const asAdmin = { subject: admin, userSid: admin.principalSid };
    for (const caller of [sys, asAdmin]) {
      expect(() => registry.setValue('HKLM\\SAM\\Domains\\Account', 'NextRid', 'REG_DWORD', 9999, caller))
        .toThrow(/Access is denied/);
      expect(() => registry.createKey('HKLM\\SAM\\Domains\\Account\\Users\\000003E9', caller))
        .toThrow(/Access is denied/);
      expect(() => registry.deleteKey('HKLM\\SAM\\Domains', true, caller))
        .toThrow(/Access is denied/);
      expect(() => registry.setValue('HKLM\\SECURITY\\Policy', 'X', 'REG_SZ', 'y', caller))
        .toThrow(/Access is denied/);
    }
    // Account data unchanged after the rejected writes.
    expect((await sam.authenticateLocal(labId, 'server-01', 'alice', 'WinLab2026!')).ok).toBe(true);
    registry.dispose();
  });

  it('migrates a legacy PBKDF2 account on first logon with the original password', async () => {
    const { repo, vault, vaultStorage, machine, sam } = setup();
    await sam.ensureDefaultSam(labId, 'server-01');
    // Simulate a pre-M2 account: PBKDF2 verifier in the vault, no NT hash,
    // persisted only in LabRecord.localSam.
    const ref = await vault.create(labId, 'local-user-password', 'Legacy!2026', 'server-01');
    const projection = await sam.getProjection(labId, 'server-01');
    repo.lab.runtimeState.machines['server-01'].localSam = {
      machineSid: projection.machineSid, nextRid: 1100,
      users: { legacy: {
        id: 'sam-user-server-01-1099', name: 'legacy', sid: projection.machineSid + '-1099',
        enabled: true, passwordNeverExpires: true, credentialRef: ref,
        passwordLastSet: new Date().toISOString()
      } },
      groups: { users: {
        id: 'sam-group-server-01-545', name: 'Users', sid: 'S-1-5-32-545',
        description: '', builtIn: true, members: [projection.machineSid + '-1099']
      } }
    };
    // Fresh kernel: SAM container empty, so the legacy record is imported.
    const fresh = new MachineKernel({
      id: 'server-01', kind: 'windows-server', osProfileId: 'windows-server-2025', computerName: 'SERVER-01'
    });
    const migrated = new MachineSamEngine(repo as any, vault, new LsassSessionEngine(), {
      now: () => Date.now(), policy: () => ({}), machine: () => fresh
    });
    expect((await migrated.authenticateLocal(labId, 'server-01', 'legacy', 'Wrong!2026')).ok).toBe(false);
    expect(vaultStorage.records.size).toBe(1);
    expect((await migrated.authenticateLocal(labId, 'server-01', 'legacy', 'Legacy!2026')).ok).toBe(true);
    // Upgraded: vault verifier retired, NT hash now in the SAM container,
    // and logon keeps working with the vault empty.
    expect(vaultStorage.records.size).toBe(0);
    const registry = new RegistryEngine(fresh);
    const provider = new SamProvider(registry);
    expect(provider.listUserNames()).toContain('legacy');
    expect((await migrated.authenticateLocal(labId, 'server-01', 'legacy', 'Legacy!2026')).ok).toBe(true);
    registry.dispose();
    void machine;
  });
});
