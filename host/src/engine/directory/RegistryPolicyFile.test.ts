import { describe, expect, it } from 'vitest';
import { parseRegistryPolicyFile } from './RegistryPolicyFile';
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
    expect(parseRegistryPolicyFile(makePol([{ key: 'Software\\Policies\\Example', name: '**Del.', type: 1, data: utf16('') }]))[0].action).toBe('delete-value');
  });
  it('rejects invalid signatures, unsupported types and truncated records', () => {
    expect(() => parseRegistryPolicyFile(new Uint8Array([1, 2, 3]))).toThrow(/signature/);
    expect(() => parseRegistryPolicyFile(makePol([{ key: 'Software\\Policies\\Example', name: 'Bad', type: 99, data: [] }]))).toThrow(/unsupported type/);
    const valid = makePol([{ key: 'Software\\Policies\\Example', name: 'Good', type: 4, data: [1, 0, 0, 0] }]);
    expect(() => parseRegistryPolicyFile(valid.slice(0, -1))).toThrow();
  });
});
