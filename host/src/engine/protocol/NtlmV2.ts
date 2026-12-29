import { ntowfV1 } from './NetlogonCrypto';

// MS-NLMP NTLMv2 challenge/response. WebCrypto exposes neither MD5 nor
// RC4, so both are implemented here in bounded pure TypeScript.
// Server side verifies against the stored NT hash (NTOWFv1); the client
// side derives the same material from the password. Session keys follow
// MS-NLMP 3.4.5: SessionBaseKey = HMAC-MD5(NTOWFv2, NTProofStr), and the
// exported session key is RC4(SessionBaseKey, random 16 bytes).

function check(ok: unknown, message: string): asserts ok {
  if (!ok) throw new Error(message);
}
function join(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
}
function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
export function utf16le(text: string): Uint8Array {
  const out = new Uint8Array(text.length * 2);
  const view = new DataView(out.buffer);
  for (let i = 0; i < text.length; i++) view.setUint16(i * 2, text.charCodeAt(i), true);
  return out;
}

// RFC 1321 MD5.
const MD5_S = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
];
const MD5_K = new Uint32Array(64);
for (let i = 0; i < 64; i++) MD5_K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000);

export function md5(data: Uint8Array): Uint8Array {
  const padded = new Uint8Array(Math.ceil((data.length + 9) / 64) * 64);
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, (data.length * 8) >>> 0, true);
  view.setUint32(padded.length - 4, Math.floor(data.length / 0x20000000), true);
  const state = new Uint32Array([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]);
  const words = new Uint32Array(16);
  try {
    for (let offset = 0; offset < padded.length; offset += 64) {
      for (let i = 0; i < 16; i++) words[i] = view.getUint32(offset + i * 4, true);
      let [a, b, c, d] = state;
      for (let i = 0; i < 64; i++) {
        let f: number, g: number;
        if (i < 16) { f = (b & c) | (~b & d); g = i; }
        else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) % 16; }
        else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) % 16; }
        else { f = c ^ (b | ~d); g = (7 * i) % 16; }
        const sum = (a + (f >>> 0) + MD5_K[i] + words[g]) >>> 0;
        const rotated = ((sum << MD5_S[i]) | (sum >>> (32 - MD5_S[i]))) >>> 0;
        a = d; d = c; c = b; b = (b + rotated) >>> 0;
      }
      state[0] = (state[0] + a) >>> 0;
      state[1] = (state[1] + b) >>> 0;
      state[2] = (state[2] + c) >>> 0;
      state[3] = (state[3] + d) >>> 0;
    }
    const out = new Uint8Array(16);
    const outView = new DataView(out.buffer);
    for (let i = 0; i < 4; i++) outView.setUint32(i * 4, state[i], true);
    return out;
  } finally {
    padded.fill(0); words.fill(0); state.fill(0);
  }
}

export function hmacMd5(key: Uint8Array, data: Uint8Array): Uint8Array {
  const blockKey = key.length > 64 ? md5(key) : key;
  const inner = new Uint8Array(64).fill(0x36);
  const outer = new Uint8Array(64).fill(0x5c);
  for (let i = 0; i < blockKey.length; i++) { inner[i] ^= blockKey[i]; outer[i] ^= blockKey[i]; }
  try {
    return md5(join(outer, md5(join(inner, data))));
  } finally {
    inner.fill(0); outer.fill(0);
    if (blockKey !== key) blockKey.fill(0);
  }
}

// RC4 (MS-NLMP exported-session-key encryption only).
export function rc4(key: Uint8Array, data: Uint8Array): Uint8Array {
  check(key.length >= 1 && key.length <= 256, 'Invalid RC4 key length.');
  const s = new Uint8Array(256);
  for (let i = 0; i < 256; i++) s[i] = i;
  let j = 0;
  for (let i = 0; i < 256; i++) {
    j = (j + s[i] + key[i % key.length]) & 0xff;
    [s[i], s[j]] = [s[j], s[i]];
  }
  const out = new Uint8Array(data.length);
  let a = 0, b = 0;
  for (let n = 0; n < data.length; n++) {
    a = (a + 1) & 0xff;
    b = (b + s[a]) & 0xff;
    [s[a], s[b]] = [s[b], s[a]];
    out[n] = data[n] ^ s[(s[a] + s[b]) & 0xff];
  }
  s.fill(0);
  return out;
}

// MS-NLMP 3.3.2: NTOWFv2 = HMAC-MD5(NTOWFv1, UNICODE(Upper(User) + Domain)).
// Domain keeps its original case; only the user name is upper-cased.
export function ntowfV2FromNtHash(ntHash: Uint8Array, userName: string, domainName: string): Uint8Array {
  check(ntHash.length === 16, 'NT hash must be 16 bytes.');
  check(userName.length > 0 && userName.length <= 256 && domainName.length <= 256, 'Invalid NTLM identity.');
  const identity = utf16le(userName.toUpperCase() + domainName);
  try {
    return hmacMd5(ntHash, identity);
  } finally {
    identity.fill(0);
  }
}
export function ntowfV2(password: string, userName: string, domainName: string): Uint8Array {
  const passwordBytes = utf16le(password);
  let ntHash: Uint8Array | undefined;
  try {
    ntHash = ntowfV1(passwordBytes);
    return ntowfV2FromNtHash(ntHash, userName, domainName);
  } finally {
    passwordBytes.fill(0); ntHash?.fill(0);
  }
}

export interface NtlmV2AvPair { id: number; value: Uint8Array }
export const NTLM_AV_EOL = 0x0000;
export const NTLM_AV_NB_DOMAIN_NAME = 0x0002;
export const NTLM_AV_NB_COMPUTER_NAME = 0x0001;
export const NTLM_AV_TIMESTAMP = 0x0007;

function encodeAvPairs(pairs: readonly NtlmV2AvPair[]): Uint8Array {
  const parts: Uint8Array[] = [];
  for (const pair of pairs) {
    check(Number.isInteger(pair.id) && pair.id > 0 && pair.id <= 0xffff && pair.value.length <= 0xffff,
      'Invalid AV pair.');
    const header = new Uint8Array(4);
    const view = new DataView(header.buffer);
    view.setUint16(0, pair.id, true);
    view.setUint16(2, pair.value.length, true);
    parts.push(header, pair.value);
  }
  parts.push(new Uint8Array(4)); // MsvAvEOL
  return join(...parts);
}

// MS-NLMP 3.3.2 temp blob: RespType(1) HiRespType(1) Reserved1(2)
// Reserved2(4) TimeStamp(8) ClientChallenge(8) Reserved3(4) AV pairs.
export function buildNtlmV2Temp(
  clientChallenge: Uint8Array,
  timestampFileTime: bigint,
  avPairs: readonly NtlmV2AvPair[] = []
): Uint8Array {
  check(clientChallenge.length === 8, 'Client challenge must be 8 bytes.');
  const head = new Uint8Array(28);
  const view = new DataView(head.buffer);
  head[0] = 1; head[1] = 1;
  view.setBigUint64(8, timestampFileTime, true);
  head.set(clientChallenge, 16);
  return join(head, encodeAvPairs(avPairs));
}

export interface NtlmV2ClientResponse {
  ntChallengeResponse: Uint8Array; // NTProofStr (16) || temp
  lmChallengeResponse: Uint8Array; // HMAC (16) || client challenge (8)
  encryptedRandomSessionKey: Uint8Array; // RC4(SessionBaseKey, exported key)
  exportedSessionKey: Uint8Array;
}

export interface NtlmV2ClientOptions {
  clientChallenge?: Uint8Array;
  timestampFileTime?: bigint;
  avPairs?: readonly NtlmV2AvPair[];
  exportedSessionKey?: Uint8Array;
  cryptoProvider?: Crypto;
}

function fileTimeNow(): bigint {
  return BigInt(Date.now()) * 10000n + 116444736000000000n;
}

// Client side, from the password. Server challenge is the 8-byte value
// issued by the server handshake below.
export function computeNtlmV2Response(
  password: string,
  userName: string,
  domainName: string,
  serverChallenge: Uint8Array,
  options: NtlmV2ClientOptions = {}
): NtlmV2ClientResponse {
  check(serverChallenge.length === 8, 'Server challenge must be 8 bytes.');
  const provider = options.cryptoProvider ?? globalThis.crypto;
  const clientChallenge = options.clientChallenge ?? provider.getRandomValues(new Uint8Array(8));
  check(clientChallenge.length === 8, 'Client challenge must be 8 bytes.');
  const exportedSessionKey = options.exportedSessionKey ?? provider.getRandomValues(new Uint8Array(16));
  check(exportedSessionKey.length === 16, 'Exported session key must be 16 bytes.');
  const ntowfv2 = ntowfV2(password, userName, domainName);
  let sessionBaseKey: Uint8Array | undefined;
  try {
    const temp = buildNtlmV2Temp(
      clientChallenge,
      options.timestampFileTime ?? fileTimeNow(),
      options.avPairs ?? []
    );
    const ntProofStr = hmacMd5(ntowfv2, join(serverChallenge, temp));
    const lmProof = hmacMd5(ntowfv2, join(serverChallenge, clientChallenge));
    sessionBaseKey = hmacMd5(ntowfv2, ntProofStr);
    return {
      ntChallengeResponse: join(ntProofStr, temp),
      lmChallengeResponse: join(lmProof, clientChallenge),
      encryptedRandomSessionKey: rc4(sessionBaseKey, exportedSessionKey),
      exportedSessionKey: exportedSessionKey.slice()
    };
  } finally {
    ntowfv2.fill(0); sessionBaseKey?.fill(0);
  }
}

export interface NtlmV2Verification {
  ok: boolean;
  // Present only when ok. SessionBaseKey is the MS-NLMP key-exchange key;
  // exportedSessionKey is the decrypted random session key for signing/sealing.
  sessionBaseKey?: Uint8Array;
  exportedSessionKey?: Uint8Array;
  reason?: string;
}

// Server side, from the stored NT hash. Recomputes NTProofStr over the
// issued server challenge and the client-supplied temp blob, so a response
// captured for one challenge cannot verify against another.
export function verifyNtlmV2Response(
  ntHash: Uint8Array,
  userName: string,
  domainName: string,
  serverChallenge: Uint8Array,
  ntChallengeResponse: Uint8Array,
  encryptedRandomSessionKey?: Uint8Array
): NtlmV2Verification {
  check(serverChallenge.length === 8, 'Server challenge must be 8 bytes.');
  if (ntChallengeResponse.length < 16 + 28 + 4) {
    return { ok: false, reason: 'NT challenge response is truncated.' };
  }
  const ntProofStr = ntChallengeResponse.slice(0, 16);
  const temp = ntChallengeResponse.slice(16);
  if (temp[0] !== 1 || temp[1] !== 1) {
    return { ok: false, reason: 'Unsupported NTLMv2 response type.' };
  }
  const ntowfv2 = ntowfV2FromNtHash(ntHash, userName, domainName);
  let expected: Uint8Array | undefined;
  try {
    expected = hmacMd5(ntowfv2, join(serverChallenge, temp));
    if (!equal(expected, ntProofStr)) {
      return { ok: false, reason: 'NTProofStr mismatch (wrong password or stale challenge).' };
    }
    const sessionBaseKey = hmacMd5(ntowfv2, ntProofStr);
    const exportedSessionKey = encryptedRandomSessionKey && encryptedRandomSessionKey.length === 16
      ? rc4(sessionBaseKey, encryptedRandomSessionKey)
      : sessionBaseKey.slice();
    return { ok: true, sessionBaseKey, exportedSessionKey };
  } finally {
    ntowfv2.fill(0); expected?.fill(0);
  }
}

// One-shot server handshake: each issued challenge verifies exactly once.
// A second verify (replay against the same challenge) and a response made
// for a previous challenge both fail.
export class NtlmV2ServerHandshake {
  #challenge: Uint8Array;
  #consumed = false;

  constructor(challenge?: Uint8Array, cryptoProvider: Crypto = globalThis.crypto) {
    this.#challenge = challenge
      ? challenge.slice()
      : cryptoProvider.getRandomValues(new Uint8Array(8));
    check(this.#challenge.length === 8, 'Server challenge must be 8 bytes.');
  }

  get serverChallenge(): Uint8Array {
    return this.#challenge.slice();
  }
  get consumed(): boolean {
    return this.#consumed;
  }

  verify(
    ntHash: Uint8Array,
    userName: string,
    domainName: string,
    ntChallengeResponse: Uint8Array,
    encryptedRandomSessionKey?: Uint8Array
  ): NtlmV2Verification {
    if (this.#consumed) {
      return { ok: false, reason: 'Server challenge already consumed.' };
    }
    this.#consumed = true;
    return verifyNtlmV2Response(
      ntHash, userName, domainName, this.#challenge,
      ntChallengeResponse, encryptedRandomSessionKey
    );
  }
}
