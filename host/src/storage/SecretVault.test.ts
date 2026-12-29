import { describe, expect, it } from 'vitest';
import {
  SecretVault,
  type SecretVaultRecord,
  type SecretVaultStorage
} from './SecretVault';

class MemorySecretVaultStorage implements SecretVaultStorage {
  readonly records = new Map<string, SecretVaultRecord>();

  async get(id: string): Promise<SecretVaultRecord | null> {
    return this.records.get(id) || null;
  }

  async put(record: SecretVaultRecord): Promise<void> {
    this.records.set(record.id, structuredClone(record));
  }

  async delete(id: string): Promise<void> {
    this.records.delete(id);
  }
}

describe('SecretVault', () => {
  it('stores a PBKDF2 verifier instead of the plaintext secret', async () => {
    const storage = new MemorySecretVaultStorage();
    const vault = new SecretVault(storage, globalThis.crypto, () => 1_800_000_000_000);
    const password = 'DSRM-Lab-Pass!2026';
    const reference = await vault.create('lab-secret-test', 'dsrm-password', password, 'server-02');
    const record = await storage.get(reference.id);

    expect(reference).toMatchObject({
      purpose: 'dsrm-password',
      format: 'pbkdf2-sha256'
    });
    expect(record).toMatchObject({
      id: reference.id,
      labId: 'lab-secret-test',
      ownerMachineId: 'server-02',
      purpose: 'dsrm-password',
      format: 'pbkdf2-sha256',
      iterations: 120_000,
      createdAt: 1_800_000_000_000
    });
    expect(JSON.stringify(record)).not.toContain(password);
    expect(record).not.toHaveProperty('secret');
    expect(await vault.verify('lab-secret-test', reference, password, 'server-02')).toBe(true);
    expect(await vault.verify('lab-secret-test', reference, password, 'server-01')).toBe(false);
    expect(await vault.verify('lab-secret-test', reference, 'Wrong-Password!', 'server-02')).toBe(false);
  });

  it('allows domain passwords shorter than the DSRM safety minimum when AD policy permits them', async () => {
    const storage = new MemorySecretVaultStorage();
    const vault = new SecretVault(storage, globalThis.crypto);
    const reference = await vault.create('lab-one', 'directory-user-password', 'A1!bcde');
    expect(reference.purpose).toBe('directory-user-password');
    expect(await vault.verify('lab-one', reference, 'A1!bcde')).toBe(true);
  });

  it('binds SecretRefs to their Lab and purpose', async () => {
    const storage = new MemorySecretVaultStorage();
    const vault = new SecretVault(storage, globalThis.crypto);
    const reference = await vault.create('lab-one', 'dsrm-password', 'Another-DSRM!2026', 'server-01');

    expect(await vault.verify('lab-two', reference, 'Another-DSRM!2026', 'server-01')).toBe(false);
    expect(await vault.verify('lab-one', { ...reference, purpose: 'trust-secret' }, 'Another-DSRM!2026', 'server-01')).toBe(false);
  });

  it('deletes only the matching Lab SecretRef', async () => {
    const storage = new MemorySecretVaultStorage();
    const vault = new SecretVault(storage, globalThis.crypto);
    const reference = await vault.create('lab-one', 'dsrm-password', 'Delete-Me!2026', 'server-01');

    await vault.delete('lab-two', reference, 'server-01');
    expect(await storage.get(reference.id)).not.toBeNull();

    await vault.delete('lab-one', reference, 'server-02');
    expect(await storage.get(reference.id)).not.toBeNull();

    await vault.delete('lab-one', reference, 'server-01');
    expect(await storage.get(reference.id)).toBeNull();
  });

  it('rejects weak or empty secrets before persistence', async () => {
    const storage = new MemorySecretVaultStorage();
    const vault = new SecretVault(storage, globalThis.crypto);

    await expect(vault.create('lab-one', 'dsrm-password', 'short', 'server-01')).rejects.toThrow(/8 and 1024/);
    expect(storage.records.size).toBe(0);
  });
});
