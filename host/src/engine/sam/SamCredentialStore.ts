import { ntowfV1 } from '../protocol/NetlogonCrypto';

/**
 * SAM credential material. New local passwords are stored as a real NT hash
 * (NTOWFv1 = MD4 of the UTF-16LE password, 16 bytes) inside the SAM hive
 * container, like Windows. This is deliberately distinct from the legacy
 * PBKDF2 verifier in SecretVault: a PBKDF2 verifier cannot be reversed into
 * an NT hash and must never be presented as NTLM material. Legacy accounts
 * keep verifying against PBKDF2 until the original password is presented
 * (successful logon or password change), at which point they upgrade.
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
