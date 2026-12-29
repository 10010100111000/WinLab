import { describe, expect, it } from 'vitest';
import { kerberosAesStringToKey } from '../engine/protocol/KerberosAesCrypto';
import {
  KerberosKeyVault,
  type KerberosKeyVaultRecord,
  type KerberosKeyVaultStorage,
  type KerberosKeyScope
} from './KerberosKeyVault';

class MemoryKerberosKeyStorage implements KerberosKeyVaultStorage {
  readonly records = new Map<string, KerberosKeyVaultRecord>();
  async get(id: string) { return this.records.get(id) || null; }
  async add(record: KerberosKeyVaultRecord) {
    if (this.records.has(record.id)) throw new Error('Duplicate key record.');
    this.records.set(record.id, structuredClone(record));
  }
  async list(labId: string, domainId: string, principalSid: string) {
    return [...this.records.values()].filter(record =>
      record.scope.labId === labId && record.scope.domainId === domainId
      && record.scope.principalSid.toUpperCase() === principalSid.toUpperCase());
  }
  async delete(id: string) { this.records.delete(id); }
}

const userScope: KerberosKeyScope = {
  labId: 'lab-kerberos',
  domainId: 'domain-corp',
  principalSid: 'S-1-5-21-111-222-333-1104',
  principalName: 'alice',
  realm: 'corp.example.test',
  kind: 'user'
};
const hex = (value: Uint8Array) => [...value].map(byte => byte.toString(16).padStart(2, '0')).join('');

describe('Kerberos Key Vault', () => {
  it('seals AES128 / AES256 keys and returns them only through the Host callback', async () => {
    const storage = new MemoryKerberosKeyStorage();
    const vault = new KerberosKeyVault(storage, globalThis.crypto, () => 1_800_000_000_000);
    const password = 'Alice-Kerberos-Password!2026';
    const reference = await vault.createPasswordKeySet(userScope, password);
    expect(reference).toMatchObject({
      principalSid: userScope.principalSid, kvno: 1, etypes: [17, 18],
      salt: 'CORP.EXAMPLE.TESTalice', format: 'kerberos-aes-keyset-v1'
    });
    const expected128 = await kerberosAesStringToKey(password, reference.salt, 16);
    const expected256 = await kerberosAesStringToKey(password, reference.salt, 32);
    const result = await vault.withKeySet(userScope, reference, keys => ({
      kvno: keys.kvno, aes128: hex(keys.aes128), aes256: hex(keys.aes256)
    }));
    expect(result).toEqual({ kvno: 1, aes128: hex(expected128), aes256: hex(expected256) });
    const stored = [...storage.records.values()][0];
    expect(stored.ciphertext).not.toEqual(new Uint8Array([...expected128, ...expected256]));
    expect(JSON.stringify(stored)).not.toContain(password);
    expect(JSON.stringify(stored)).not.toContain(hex(expected128));
    expect(JSON.stringify(stored)).not.toContain(hex(expected256));
  });

  it('increments kvno and retains prior key generations for existing tickets', async () => {
    const storage = new MemoryKerberosKeyStorage();
    const vault = new KerberosKeyVault(storage);
    const first = await vault.createPasswordKeySet(userScope, 'First-Password!2026');
    const second = await vault.createPasswordKeySet(userScope, 'Second-Password!2026');
    expect(second.kvno).toBe(first.kvno + 1);
    expect(await vault.currentReference(userScope)).toMatchObject({ id: second.id, kvno: second.kvno });
    expect(await vault.listReferences(userScope)).toMatchObject([
      { id: first.id, kvno: first.kvno },
      { id: second.id, kvno: second.kvno }
    ]);
    expect(await vault.withKeySet(userScope, first, keys => hex(keys.aes256))).not.toBe(
      await vault.withKeySet(userScope, second, keys => hex(keys.aes256))
    );
  });

  it('binds keysets to Lab, Domain and principal identity', async () => {
    const vault = new KerberosKeyVault(new MemoryKerberosKeyStorage());
    const reference = await vault.createPasswordKeySet(userScope, 'Bound-Password!2026');
    expect(await vault.withKeySet({ ...userScope, labId: 'other-lab' }, reference, () => true)).toBeNull();
    expect(await vault.withKeySet({ ...userScope, domainId: 'other-domain' }, reference, () => true)).toBeNull();
    expect(await vault.withKeySet({ ...userScope, principalSid: 'S-1-5-21-111-222-333-1105' }, reference, () => true)).toBeNull();
    expect(await vault.deleteKeySet({ ...userScope, domainId: 'other-domain' }, reference)).toBe(false);
    expect(await vault.withKeySet(userScope, reference, () => true)).toBe(true);
  });

  it('uses the KILE computer salt for computer accounts and user salt for krbtgt', async () => {
    const vault = new KerberosKeyVault(new MemoryKerberosKeyStorage());
    const computerScope: KerberosKeyScope = {
      ...userScope,
      principalSid: 'S-1-5-21-111-222-333-2101',
      principalName: 'WS01$',
      kind: 'computer'
    };
    const computer = await vault.createPasswordKeySet(computerScope, 'Computer-Password!2026');
    expect(computer.salt).toBe('CORP.EXAMPLE.TESThostws01.corp.example.test');

    const krbtgtScope: KerberosKeyScope = {
      ...userScope,
      principalSid: 'S-1-5-21-111-222-333-502',
      principalName: 'krbtgt',
      kind: 'krbtgt'
    };
    const krbtgt = await vault.createPasswordKeySet(krbtgtScope, 'Random-Krbtgt-Secret!2026');
    expect(krbtgt.salt).toBe('CORP.EXAMPLE.TESTkrbtgt');
  });

  it('zeroes decrypted key buffers when the consumer throws and detects ciphertext tampering', async () => {
    const storage = new MemoryKerberosKeyStorage();
    const vault = new KerberosKeyVault(storage);
    const reference = await vault.createPasswordKeySet(userScope, 'Ephemeral-Password!2026');
    let captured: Uint8Array | undefined;
    await expect(vault.withKeySet(userScope, reference, keys => {
      captured = keys.aes256;
      throw new Error('consumer failed');
    })).rejects.toThrow('consumer failed');
    expect(captured && [...captured].every(value => value === 0)).toBe(true);

    const stored = storage.records.get(reference.id)!;
    stored.ciphertext[0] ^= 0x80;
    await expect(vault.withKeySet(userScope, reference, () => true)).rejects.toThrow();
  });

  it('deletes only the exact keyset reference for the matching principal', async () => {
    const vault = new KerberosKeyVault(new MemoryKerberosKeyStorage());
    const reference = await vault.createPasswordKeySet(userScope, 'Delete-Password!2026');
    expect(await vault.deleteKeySet(userScope, reference)).toBe(true);
    expect(await vault.currentReference(userScope)).toBeNull();
    expect(await vault.deleteKeySet(userScope, reference)).toBe(false);
  });

  it('derives standard Windows NT hash (MD4 UTF-16LE), seals it, and zeroes the buffer after callback', async () => {
    const storage = new MemoryKerberosKeyStorage();
    const vault = new KerberosKeyVault(storage);
    const reference = await vault.createPasswordKeySet(userScope, 'password');
    let capturedNt: Uint8Array | undefined;
    const ntHex = await vault.withKeySet(userScope, reference, keys => {
      capturedNt = keys.ntHash;
      return keys.ntHash ? hex(keys.ntHash) : '';
    });
    expect(ntHex).toBe('8846f7eaee8fb117ad06bdd830b7586c');
    expect(capturedNt && [...capturedNt].every(byte => byte === 0)).toBe(true);
    const stored = storage.records.get(reference.id)!;
    expect(JSON.stringify(stored)).not.toContain('8846f7eaee8fb117ad06bdd830b7586c');
  });
});
