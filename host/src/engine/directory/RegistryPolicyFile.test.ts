import { describe, expect, it } from 'vitest';
import { mergeRegistryPolicyEntries, parseRegistryPolicyFile } from './RegistryPolicyFile';
function utf16(value: string): number[] { const out: number[] = []; for (let i = 0; i < value.length; i++) { const n = value.charCodeAt(i); out.push(n & 255, n >>> 8); } return [...out, 0, 0]; }
function makePol(records: Array<{ key: string; name: string; type: number; data: number[] }>): Uint8Array {
  const out = [0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0];
  const wideChar = (s: string) => { for (let i = 0; i < s.length; i++) { const n = s.charCodeAt(i); out.push(n & 255, n >>> 8); } };
  const wideText = (s: string) => out.push(...utf16(s));
  for (const r of records) { wideChar('['); wideText(r.key); wideChar(';'); wideText(r.name); wideChar(';'); out.push(r.type & 255, (r.type >>> 8) & 255, 0, 0); wideChar(';'); const n = r.data.length; out.push(n & 255, (n >>> 8) & 255, 0, 0); wideChar(';'); out.push(...r.data); wideChar(']'); }
  return Uint8Array.from(out);
}
describe('Registry.pol parser', () => {
  it('decodes strings and DWORD values', () => {
    expect(parseRegistryPolicyFile(makePol([
      { key: 'Software\\Policies\\Example', name: 'Banner', type: 1, data: utf16('hello') },
      { key: 'Software\\Policies\\Example', name: 'Enabled', type: 4, data: [1, 0, 0, 0] }
    ]))).toMatchObject([{ valueName: 'Banner', data: 'hello', action: 'set' }, { valueName: 'Enabled', data: 1, action: 'set' }]);
  });
  it('preserves deletion directives as operations', () => {
    expect(parseRegistryPolicyFile(makePol([{ key: 'Software\\Policies\\Example', name: '**Del.LegacyValue', type: 1, data: utf16('') }]))[0].action).toBe('delete-value');
  });
  it('merges GPO values by application order and records the winning GPO', () => {
    const merged = mergeRegistryPolicyEntries([
      { gpoObjectId: 'domain', displayName: 'Domain Policy', applicationOrder: 1, enforced: false, entries: [
        { key: 'Software\\Policies\\Example', valueName: 'Mode', type: 4, data: 1, action: 'set' }
      ] },
      { gpoObjectId: 'ou', displayName: 'OU Policy', applicationOrder: 2, enforced: false, entries: [
        { key: 'software\\policies\\example', valueName: 'mode', type: 4, data: 2, action: 'set' }
      ] }
    ]);
    expect(merged.values).toHaveLength(1);
    expect(merged.values[0]).toMatchObject({ data: 2, winningGpoId: 'ou', winningGpoName: 'OU Policy', applicationOrder: 2 });
  });
  it('gives Enforced parent policy precedence over ordinary child policy', () => {
    const merged = mergeRegistryPolicyEntries([
      { gpoObjectId: 'domain-enforced', displayName: 'Enforced Domain', applicationOrder: 1, enforced: true, scopeOrder: 0, linkOrder: 1, entries: [
        { key: 'Software\\Policies\\Example', valueName: 'Mode', type: 4, data: 1, action: 'set' }
      ] },
      { gpoObjectId: 'child', displayName: 'Child OU', applicationOrder: 2, enforced: false, scopeOrder: 1, linkOrder: 1, entries: [
        { key: 'Software\\Policies\\Example', valueName: 'Mode', type: 4, data: 2, action: 'set' }
      ] }
    ]);
    expect(merged.values[0]).toMatchObject({ data: 1, winningGpoId: 'domain-enforced' });
  });
  it('honours link order 1 as the highest-precedence link within a scope', () => {
    const merged = mergeRegistryPolicyEntries([
      { gpoObjectId: 'link-1', displayName: 'Link 1', applicationOrder: 1, enforced: false, scopeOrder: 0, linkOrder: 1, entries: [
        { key: 'Software\\Policies\\Example', valueName: 'Mode', type: 4, data: 1, action: 'set' }
      ] },
      { gpoObjectId: 'link-2', displayName: 'Link 2', applicationOrder: 2, enforced: false, scopeOrder: 0, linkOrder: 2, entries: [
        { key: 'Software\\Policies\\Example', valueName: 'Mode', type: 4, data: 2, action: 'set' }
      ] }
    ]);
    expect(merged.values[0]).toMatchObject({ data: 1, winningGpoId: 'link-1' });
  });
  it('applies value deletion and delete-all-values directives from later GPOs', () => {
    const merged = mergeRegistryPolicyEntries([
      { gpoObjectId: 'base', displayName: 'Base', applicationOrder: 1, enforced: false, entries: [
        { key: 'Software\\Policies\\Example', valueName: 'Keep', type: 4, data: 1, action: 'set' },
        { key: 'Software\\Policies\\Example', valueName: 'Remove', type: 4, data: 2, action: 'set' }
      ] },
      { gpoObjectId: 'later', displayName: 'Later', applicationOrder: 2, enforced: false, entries: [
        { key: 'Software\\Policies\\Example', valueName: '**Del.Remove', type: 1, data: '', action: 'delete-value' }
      ] }
    ]);
    expect(merged.values.map(value => value.valueName)).toEqual(['Keep']);
    expect(merged.deletedValues).toMatchObject([{ valueName: 'Remove', deletedByGpoId: 'later' }]);
  });
  it('retains delete operations for values not configured by earlier GPOs', () => {
    const merged = mergeRegistryPolicyEntries([{
      gpoObjectId: 'cleanup', displayName: 'Cleanup', applicationOrder: 1, enforced: false, entries: [
        { key: 'Software\\\\Policies\\\\Example', valueName: '**Del.LocalOnly', type: 1, data: '', action: 'delete-value' },
        { key: 'Software\\\\Policies\\\\Example', valueName: '**DelVals', type: 1, data: '', action: 'delete-values' }
      ]
    }]);
    expect(merged.values).toEqual([]);
    expect(merged.deletedValues).toEqual(expect.arrayContaining([
      expect.objectContaining({ key: 'Software\\\\Policies\\\\Example', valueName: 'LocalOnly', deleteAll: false }),
      expect.objectContaining({ key: 'Software\\\\Policies\\\\Example', valueName: '*', deleteAll: true })
    ]));
  });
  it('rejects invalid signatures, unsupported types and truncated records', () => {
    expect(() => parseRegistryPolicyFile(new Uint8Array([1, 2, 3]))).toThrow(/signature/);
    expect(() => parseRegistryPolicyFile(makePol([{ key: 'Software\\Policies\\Example', name: 'Bad', type: 99, data: [] }]))).toThrow(/unsupported type/);
    const valid = makePol([{ key: 'Software\\Policies\\Example', name: 'Good', type: 4, data: [1, 0, 0, 0] }]);
    expect(() => parseRegistryPolicyFile(valid.slice(0, -1))).toThrow();
  });
});
