import { describe, expect, it, vi } from 'vitest';
import { emptyHive, RegistryHive } from './RegistryHive';

describe('logical registry hive', () => {
  it('preserves identity and case-insensitive names through JSON roundtrip', () => {
    const state = emptyHive(), dirty = vi.fn();
    const hive = new RegistryHive(state, dirty, () => 42);
    const id = hive.create('0', 'Software');
    expect(hive.create('0', 'SOFTWARE')).toBe(id);
    hive.set(id, '', { type: 'REG_QWORD', data: '18446744073709551615' });
    const restored = new RegistryHive(JSON.parse(JSON.stringify(state)), dirty, () => 43);
    expect(restored.find('0', 'software')).toBe(id);
    expect(restored.query(id)).toEqual({ type: 'REG_QWORD', data: '18446744073709551615' });
    expect(dirty).toHaveBeenCalledTimes(2);
  });
  it('rejects invalid writes without changing state and never reuses deleted IDs', () => {
    const state = emptyHive(), dirty = vi.fn();
    const hive = new RegistryHive(state, dirty, () => 42);
    const id = hive.create('0', 'A');
    const before = JSON.stringify(state);
    expect(() => hive.set(id, 'bad', { type: 'REG_QWORD', data: '18446744073709551616' })).toThrow();
    expect(JSON.stringify(state)).toBe(before);
    expect(dirty).toHaveBeenCalledTimes(1);
    const child = hive.create(id, 'B');
    expect(() => hive.deleteKey(id)).toThrow(/subkeys/);
    hive.deleteKey(child);
    hive.deleteKey(id);
    expect(hive.create('0', 'A')).not.toBe(id);
  });
  it('does not expose mutable records through reads', () => {
    const hive = new RegistryHive(emptyHive(), () => {}, () => 1);
    const id = hive.create('0', 'A');
    hive.set(id, 'Blob', { type: 'REG_BINARY', data: [1] });
    hive.read(id).values.length = 0;
    expect(hive.query(id, 'BLOB')).toEqual({ type: 'REG_BINARY', data: [1] });
  });
});
