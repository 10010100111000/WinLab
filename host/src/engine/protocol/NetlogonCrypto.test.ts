import { describe, expect, it } from 'vitest';
import { computeAesCredential, deriveAesSessionKey, equalCredential, ntowfV1, validClientChallenge } from './NetlogonCrypto';

const hex = (v: Uint8Array) => [...v].map(b => b.toString(16).padStart(2, '0')).join('');
const fromHex = (v: string) => Uint8Array.from(v.match(/../g)!.map(b => parseInt(b, 16)));
function utf16le(s: string): Uint8Array {
  const value = new Uint8Array(s.length * 2);
  const view = new DataView(value.buffer);
  for (let i = 0; i < s.length; i++) view.setUint16(i * 2, s.charCodeAt(i), true);
  return value;
}
// Fixed vectors independently generated with Node/OpenSSL MD4, HMAC-SHA256,
// AES-128-CFB8. Include empty, multi-block and non-ASCII UTF-16LE inputs.
const cases = [
  ['Password', 'a4f49c406510bdcab6824ee7c30fd852', '4d3a03d51d7edf0a335fe2d11069c421', '150905d271db7966', '05f53059ac3f4d10'],
  ['', '31d6cfe0d16ae931b73c59d7e0c089c0', 'c9d6e5249ebe958acff67917b5abd18a', '8eff6abae6fb6e8b', '9e748f2f8548c621'],
  ['a'.repeat(64), 'f34bbe29984053cc83e112841f1d2178', '5c31b6c3b9d44557f4df7a1df6c177ba', 'e1de0efe1b7116e4', 'f1af268ad1ec1938'],
  ['WinLab-\u5b66\u4e60', '8ce986b755e5b77fe87006bea22913e3', 'cb0816fd50f0f26b088dc2c66d6af918', 'a9835c3254552db6', 'b9eed65d287f776f']
];
describe('MS-NRPC AES cryptographic primitives', () => {
  for (const [password, nt, key, clientCred, serverCred] of cases) {
    it('matches independent vector for ' + password.length + ' UTF-16 code units', async () => {
      const material = utf16le(password);
      const client = fromHex('0102030405060708');
      const server = fromHex('1122334455667788');
      expect(hex(ntowfV1(material))).toBe(nt);
      const sessionKey = await deriveAesSessionKey(material, client, server);
      expect(hex(sessionKey)).toBe(key);
      expect(hex(await computeAesCredential(sessionKey, client))).toBe(clientCred);
      expect(hex(await computeAesCredential(sessionKey, server))).toBe(serverCred);
      expect(hex(material)).toBe(hex(utf16le(password)));
    });
  }
  it('rejects malformed sizes and degenerate client challenges', async () => {
    expect(() => ntowfV1(new Uint8Array(3))).toThrow();
    expect(() => ntowfV1(new Uint8Array(514))).toThrow();
    await expect(deriveAesSessionKey(new Uint8Array(2), new Uint8Array(7), new Uint8Array(8))).rejects.toThrow();
    await expect(computeAesCredential(new Uint8Array(15), new Uint8Array(8))).rejects.toThrow();
    expect(validClientChallenge(new Uint8Array(8))).toBe(false);
    expect(validClientChallenge(fromHex('1111111111223344'))).toBe(false);
    expect(validClientChallenge(fromHex('0102030405060708'))).toBe(true);
    expect(equalCredential(new Uint8Array(8), new Uint8Array(7))).toBe(false);
    expect(equalCredential(fromHex('0102030405060708'), fromHex('0102030405060709'))).toBe(false);
  });
});
