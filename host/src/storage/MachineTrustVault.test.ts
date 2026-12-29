import { describe, expect, it } from 'vitest';
import { IDBFactory } from 'fake-indexeddb';
import { MachineTrustVault, IndexedDbMachineTrustStorage, type MachineTrustRecord, type MachineTrustStorage } from './MachineTrustVault';

class MemoryStorage implements MachineTrustStorage {
  readonly records = new Map<string, MachineTrustRecord>();
  async get(id: string) { return this.records.get(id) || null; }
  async add(record: MachineTrustRecord) {
    if (this.records.has(record.pairId)) throw new Error('Duplicate record.');
    this.records.set(record.pairId, structuredClone(record));
  }
  async delete(id: string) { this.records.delete(id); }
}
const scope = { labId: 'lab-one', domainId: 'domain-one', domainControllerId: 'dc-one', machineId: 'member-one' };
const hex = (value: Uint8Array) => [...value].map(b => b.toString(16).padStart(2, '0')).join('');
describe('MachineTrustVault', () => {
  it('stores independent encrypted endpoint envelopes for the same random password', async () => {
    const storage = new MemoryStorage();
    const vault = new MachineTrustVault(storage);
    const pair = await vault.createPair(scope);
    expect(pair.member.id).not.toBe(pair.dc.id);
    expect(pair.member.pairId).toBe(pair.dc.pairId);
    const record = storage.records.get(pair.member.pairId)!;
    expect(record.member.key.extractable).toBe(false);
    expect(record.dc.key.extractable).toBe(false);
    expect(hex(record.member.iv)).not.toBe(hex(record.dc.iv));
    expect(hex(record.member.ciphertext)).not.toBe(hex(record.dc.ciphertext));
    const read = (v: Uint8Array) => hex(v);
    const member = await vault.withPassword(scope, 'member', pair.member, read);
    const dc = await vault.withPassword(scope, 'dc', pair.dc, read);
    expect(member).toBe(dc);
    expect(member).toMatch(/^(?:[0-9a-f]{2}00){64}$/);
    expect(JSON.stringify(record)).not.toContain(member);
    let retained: Uint8Array | undefined;
    await vault.withPassword(scope, 'member', pair.member, material => { retained = material; });
    expect(retained?.every(b => b === 0)).toBe(true);
    expect(await vault.withPassword(scope, 'member', pair.dc, read)).toBeNull();
    expect(await vault.withPassword({ ...scope, machineId: 'member-two' }, 'member', pair.member, read)).toBeNull();
    expect(await vault.withPassword({ ...scope, labId: 'lab-two' }, 'member', pair.member, read)).toBeNull();
    expect(await vault.withPassword(scope, 'dc', { ...pair.dc, generation: 2 }, read)).toBeNull();
    expect(await vault.deletePair({ ...scope, domainId: 'other' }, pair)).toBe(false);
    expect(storage.records.size).toBe(1);
    expect(await vault.deletePair(scope, pair)).toBe(true);
    expect(await vault.withPassword(scope, 'member', pair.member, read)).toBeNull();
  });
  it('fails closed for corrupted ciphertext and does not invoke the consumer', async () => {
    const storage = new MemoryStorage();
    const vault = new MachineTrustVault(storage);
    const pair = await vault.createPair(scope);
    storage.records.get(pair.member.pairId)!.member.ciphertext[0] ^= 1;
    let used = false;
    await expect(vault.withPassword(scope, 'member', pair.member, () => { used = true; })).rejects.toThrow();
    expect(used).toBe(false);
  });
  it('rotates both endpoint envelopes as one immutable generation', async () => {
    const storage = new MemoryStorage(), vault = new MachineTrustVault(storage);
    const current = await vault.createPair(scope);
    const password = Uint8Array.from({ length: 96 }, (_, i) => i % 2 === 0 ? 0x72 : 0);
    const next = await vault.rotatePair(scope, current, password);
    expect(next.member.generation).toBe(current.member.generation + 1);
    expect(next.dc.generation).toBe(current.dc.generation + 1);
    expect(next.member.pairId).toBe(next.dc.pairId);
    expect(next.member.pairId).not.toBe(current.member.pairId);
    const read = (value: Uint8Array) => hex(value);
    expect(await vault.withPassword(scope, 'member', next.member, read)).toBe(read(password));
    expect(await vault.withPassword(scope, 'dc', next.dc, read)).toBe(read(password));
    expect(await vault.withPassword(scope, 'member', current.member, read)).not.toBeNull();
    expect(await vault.deletePair(scope, current)).toBe(true);
    expect(await vault.withPassword(scope, 'member', current.member, read)).toBeNull();
    expect(await vault.withPassword(scope, 'member', next.member, read)).toBe(read(password));
    password.fill(0);
  });
  it('rejects stale pairs and malformed machine-password material during rotation', async () => {
    const storage = new MemoryStorage(), vault = new MachineTrustVault(storage);
    const current = await vault.createPair(scope);
    await expect(vault.rotatePair(scope, current, new Uint8Array(3))).rejects.toThrow();
    await expect(vault.rotatePair({ ...scope, machineId: 'other' }, current, new Uint8Array(128))).rejects.toThrow();
    const next = await vault.rotatePair(scope, current, new Uint8Array(128));
    expect(await vault.deletePair(scope, current)).toBe(true);
    await expect(vault.rotatePair(scope, current, new Uint8Array(128))).rejects.toThrow();
    expect(await vault.withPassword(scope, 'dc', next.dc, value => hex(value))).not.toBeNull();
  });
  it('persists separate endpoint material across IndexedDB storage instances', async () => {
    const factory = new IDBFactory();
    const vault = new MachineTrustVault(new IndexedDbMachineTrustStorage(factory));
    const pair = await vault.createPair(scope, 2);
    const reopened = new MachineTrustVault(new IndexedDbMachineTrustStorage(factory));
    expect(await reopened.withPassword(scope, 'dc', pair.dc, bytes => hex(bytes))).toBe(
      await vault.withPassword(scope, 'member', pair.member, bytes => hex(bytes)));
    expect(await reopened.deletePair(scope, pair)).toBe(true);
    expect(await vault.withPassword(scope, 'dc', pair.dc, bytes => hex(bytes))).toBeNull();
  });
  it('rejects invalid generation or binding without writing records', async () => {
    const storage = new MemoryStorage();
    const vault = new MachineTrustVault(storage);
    await expect(vault.createPair(scope, 0)).rejects.toThrow();
    await expect(vault.createPair({ ...scope, labId: '' })).rejects.toThrow();
    expect(storage.records.size).toBe(0);
  });
});
