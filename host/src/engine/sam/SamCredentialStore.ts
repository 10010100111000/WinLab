import { ntowfV1 } from '../protocol/NetlogonCrypto';

/** NTOWFv1 (MD4 over UTF-16LE) for the single local SAM credential authority.
 * This value is stored only in the machine SAM hive, never as a PBKDF2
 * verifier or in the ordinary registry projection.
 */
export function ntHashHex(password: string): string {
  const bytes = new Uint8Array(password.length * 2);
  for (let i = 0; i < password.length; i++) {
    const code = password.charCodeAt(i);
    bytes[i * 2] = code & 0xff;
    bytes[i * 2 + 1] = code >> 8;
  }
  try {
    return [...ntowfV1(bytes)].map(b => b.toString(16).padStart(2, '0')).join('');
  } finally {
    bytes.fill(0);
  }
}

export function isNtHashHex(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]{32}$/i.test(value);
}

export function verifyNtHash(password: string, expectedHex: string): boolean {
  if (!isNtHashHex(expectedHex)) return false;
  const actual = ntHashHex(password);
  let difference = 0;
  for (let i = 0; i < 32; i++) difference |= actual.charCodeAt(i) ^ expectedHex.toLowerCase().charCodeAt(i);
  return difference === 0;
}
