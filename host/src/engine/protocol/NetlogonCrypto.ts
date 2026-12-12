// MS-NRPC 3.1.4.3.1 / 3.1.4.4.1. AES-only educational protocol
// primitives. MD4 is required for NTOWFv1 interoperability; it is NOT
// a password storage algorithm. No MD5/DES or downgrade path is provided.
const buffer = (value: Uint8Array): ArrayBuffer => Uint8Array.from(value).buffer;
const rol = (value: number, bits: number) => ((value << bits) | (value >>> (32 - bits))) >>> 0;

// RFC 1320 MD4 on the exact UTF-16LE code units of a machine password.
// Bounded input, no Unicode normalization, no terminating NUL added.
export function ntowfV1(passwordUtf16le: Uint8Array): Uint8Array {
  if (passwordUtf16le.length > 512 || passwordUtf16le.length % 2 !== 0) {
    throw new Error('Invalid UTF-16LE password length.');
  }
  const padded = new Uint8Array(Math.ceil((passwordUtf16le.length + 9) / 64) * 64);
  padded.set(passwordUtf16le);
  padded[passwordUtf16le.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, passwordUtf16le.length * 8, true);
  const words = new Uint32Array(16);
  const state = new Uint32Array([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]);
  const order = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15],
    [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15]
  ];
  const shifts = [[3, 7, 11, 19], [3, 5, 9, 13], [3, 9, 11, 15]];
  const constants = [0, 0x5a827999, 0x6ed9eba1];
  try {
    for (let offset = 0; offset < padded.length; offset += 64) {
      for (let i = 0; i < 16; i++) words[i] = view.getUint32(offset + i * 4, true);
      let [a, b, c, d] = state;
      for (let round = 0; round < 3; round++) {
        for (let i = 0; i < 16; i++) {
          const f = round === 0 ? ((b & c) | (~b & d))
            : round === 1 ? ((b & c) | (b & d) | (c & d)) : (b ^ c ^ d);
          const next = rol((a + (f >>> 0) + words[order[round][i]] + constants[round]) >>> 0, shifts[round][i % 4]);
          a = d; d = c; c = b; b = next;
        }
      }
      state[0] = (state[0] + a) >>> 0;
      state[1] = (state[1] + b) >>> 0;
      state[2] = (state[2] + c) >>> 0;
      state[3] = (state[3] + d) >>> 0;
    }
    const result = new Uint8Array(16);
    const out = new DataView(result.buffer);
    for (let i = 0; i < 4; i++) out.setUint32(i * 4, state[i], true);
    return result;
  } finally {
    padded.fill(0); words.fill(0); state.fill(0);
  }
}

export function equalCredential(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== 8 || b.length !== 8) return false;
  let diff = 0;
  for (let i = 0; i < 8; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// Restrict the client challenge to the non-degenerate case required by
// modern NRPC negotiation. This is a local simulator policy, not a
// substitute for RPC authentication, signing or sealing.
export function validClientChallenge(value: Uint8Array): boolean {
  return value instanceof Uint8Array && value.length === 8 &&
    value.subarray(1, 5).some(b => b !== value[0]);
}
export function randomClientChallenge(cryptoProvider: Crypto = globalThis.crypto): Uint8Array {
  let challenge: Uint8Array;
  do { challenge = cryptoProvider.getRandomValues(new Uint8Array(8)); } while (!validClientChallenge(challenge));
  return challenge;
}

export async function deriveAesSessionKey(passwordUtf16le: Uint8Array, client: Uint8Array, server: Uint8Array,
  cryptoProvider: Crypto = globalThis.crypto): Promise<Uint8Array> {
  if (client.length !== 8 || server.length !== 8) throw new Error('Invalid Netlogon challenge length.');
  const nt = ntowfV1(passwordUtf16le);
  const challenges = new Uint8Array(16);
  challenges.set(client); challenges.set(server, 8);
  let digest: Uint8Array | undefined;
  try {
    const key = await cryptoProvider.subtle.importKey('raw', buffer(nt), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    digest = new Uint8Array(await cryptoProvider.subtle.sign('HMAC', key, buffer(challenges)));
    return digest.slice(0, 16);
  } finally { nt.fill(0); challenges.fill(0); digest?.fill(0); }
}

// AES-128-CFB8, zero IV, exactly eight input bytes. WebCrypto lacks CFB8.
// AES-CBC with zero IV supplies E(K, register) in its first ciphertext
// block; the second (padding) block is ignored. No external crypto library.
export async function computeAesCredential(sessionKey: Uint8Array, challenge: Uint8Array,
  cryptoProvider: Crypto = globalThis.crypto): Promise<Uint8Array> {
  if (sessionKey.length !== 16 || challenge.length !== 8) throw new Error('Invalid Netlogon credential input length.');
  const key = await cryptoProvider.subtle.importKey('raw', buffer(sessionKey), 'AES-CBC', false, ['encrypt']);
  const register = new Uint8Array(16);
  const zero = new Uint8Array(16);
  const output = new Uint8Array(8);
  try {
    for (let i = 0; i < 8; i++) {
      const block = new Uint8Array(await cryptoProvider.subtle.encrypt(
        { name: 'AES-CBC', iv: buffer(zero) }, key, buffer(register)));
      output[i] = challenge[i] ^ block[0];
      block.fill(0);
      register.copyWithin(0, 1);
      register[15] = output[i];
    }
    return output;
  } catch (error) { output.fill(0); throw error; }
  finally { register.fill(0); }
}
