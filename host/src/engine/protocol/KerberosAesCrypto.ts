// Kerberos AES cryptographic profile for RFC 3961 / RFC 3962.
// This module deliberately supports only AES128/256 CTS HMAC-SHA1-96.
// It does not implement ASN.1, tickets, PAC or KDC policy.
const BLOCK_SIZE = 16;
const CHECKSUM_SIZE = 12;
const DEFAULT_ITERATIONS = 4096;
const MAX_ITERATIONS = 1_000_000;
const encoder = new TextEncoder();
const ZERO_IV = new Uint8Array(BLOCK_SIZE);

export type KerberosAesKeyLength = 16 | 32;
export const KERBEROS_AES_ETYPE = {
  AES128_CTS_HMAC_SHA1_96: 17,
  AES256_CTS_HMAC_SHA1_96: 18
} as const;

function requireCrypto(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function toArrayBuffer(value: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(value.length);
  copy.set(value);
  return copy.buffer;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const length = parts.reduce((sum, part) => sum + part.length, 0);
  const result = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

function xor(left: Uint8Array, right: Uint8Array): Uint8Array {
  requireCrypto(left.length === right.length, 'Kerberos AES XOR operands must have equal lengths.');
  const result = new Uint8Array(left.length);
  for (let index = 0; index < left.length; index += 1) result[index] = left[index] ^ right[index];
  return result;
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) difference |= left[index] ^ right[index];
  return difference === 0;
}

function gcd(left: number, right: number): number {
  let a = left, b = right;
  while (b !== 0) [a, b] = [b, a % b];
  return a;
}

function readBit(value: Uint8Array, index: number): number {
  return (value[Math.floor(index / 8)] >>> (7 - (index % 8))) & 1;
}

function writeBit(value: Uint8Array, index: number, bit: number): void {
  if (bit) value[Math.floor(index / 8)] |= 1 << (7 - (index % 8));
}

function readBigEndianBits(value: Uint8Array, offset: number, count: number): bigint {
  let result = 0n;
  for (let index = 0; index < count; index += 1) result = (result << 1n) | BigInt(readBit(value, offset + index));
  return result;
}

function writeBigEndian(value: Uint8Array, number: bigint): void {
  for (let index = value.length - 1; index >= 0; index -= 1) {
    value[index] = Number(number & 0xffn);
    number >>= 8n;
  }
}

// RFC 3961 section 5.1: replicate to the least common multiple, rotate each
// repetition right by 13 bits, then add output-sized chunks with end-around carry.
export function kerberosNfold(input: Uint8Array, outputLength: number): Uint8Array {
  requireCrypto(input instanceof Uint8Array && input.length > 0 && input.length <= 1024,
    'Kerberos n-fold input must contain 1 to 1024 octets.');
  requireCrypto(Number.isInteger(outputLength) && outputLength >= 1 && outputLength <= 64,
    'Kerberos n-fold output length must contain 1 to 64 octets.');
  const inputBits = input.length * 8;
  const outputBits = outputLength * 8;
  const commonBits = (inputBits / gcd(inputBits, outputBits)) * outputBits;
  requireCrypto(commonBits <= 262144, 'Kerberos n-fold expansion exceeds its bound.');
  const repeated = new Uint8Array(commonBits / 8);
  const repetitions = commonBits / inputBits;
  for (let repetition = 0; repetition < repetitions; repetition += 1) {
    const shift = (13 * repetition) % inputBits;
    for (let bit = 0; bit < inputBits; bit += 1) {
      const source = (bit - shift + inputBits) % inputBits;
      writeBit(repeated, repetition * inputBits + bit, readBit(input, source));
    }
  }
  const mask = (1n << BigInt(outputBits)) - 1n;
  let sum = 0n;
  for (let offset = 0; offset < commonBits; offset += outputBits) {
    sum += readBigEndianBits(repeated, offset, outputBits);
    sum = (sum & mask) + (sum >> BigInt(outputBits));
  }
  while (sum > mask) sum = (sum & mask) + (sum >> BigInt(outputBits));
  const result = new Uint8Array(outputLength);
  writeBigEndian(result, sum);
  return result;
}

class AesBlockCipher {
  private constructor(private readonly key: CryptoKey, private readonly cryptoProvider: Crypto) {}

  static async create(keyBytes: Uint8Array, cryptoProvider: Crypto): Promise<AesBlockCipher> {
    requireCrypto(keyBytes.length === 16 || keyBytes.length === 32, 'Kerberos AES key must be 128 or 256 bits.');
    const key = await cryptoProvider.subtle.importKey(
      'raw', Uint8Array.from(keyBytes).buffer, { name: 'AES-CBC' }, false, ['encrypt', 'decrypt']
    );
    return new AesBlockCipher(key, cryptoProvider);
  }

  async encryptBlock(block: Uint8Array): Promise<Uint8Array> {
    requireCrypto(block.length === BLOCK_SIZE, 'AES block encryption requires exactly 16 octets.');
    // WebCrypto AES-CBC applies PKCS#7 padding. The first ciphertext block is
    // still exactly AES_K(block XOR IV); the added padding block is discarded.
    const encrypted = new Uint8Array(await this.cryptoProvider.subtle.encrypt(
      { name: 'AES-CBC', iv: Uint8Array.from(ZERO_IV).buffer },
      this.key,
      Uint8Array.from(block).buffer
    ));
    return encrypted.slice(0, BLOCK_SIZE);
  }

  async decryptBlock(block: Uint8Array): Promise<Uint8Array> {
    requireCrypto(block.length === BLOCK_SIZE, 'AES block decryption requires exactly 16 octets.');
    // Construct a second CBC block whose decrypted plaintext is a valid
    // PKCS#7 block. WebCrypto then returns the first raw AES-decrypted block.
    const padding = new Uint8Array(BLOCK_SIZE).fill(BLOCK_SIZE);
    const secondCipher = await this.encryptBlock(xor(block, padding));
    const plaintext = new Uint8Array(await this.cryptoProvider.subtle.decrypt(
      { name: 'AES-CBC', iv: Uint8Array.from(ZERO_IV).buffer },
      this.key,
      toArrayBuffer(concat(block, secondCipher))
    ));
    requireCrypto(plaintext.length === BLOCK_SIZE, 'AES block decryption did not produce one block.');
    return plaintext;
  }
}

export async function kerberosAesCtsEncrypt(
  keyBytes: Uint8Array,
  plaintext: Uint8Array,
  cryptoProvider: Crypto = globalThis.crypto
): Promise<Uint8Array> {
  requireCrypto(plaintext instanceof Uint8Array && plaintext.length >= BLOCK_SIZE && plaintext.length <= 65536,
    'Kerberos AES CTS plaintext must contain 16 to 65536 octets.');
  const cipher = await AesBlockCipher.create(keyBytes, cryptoProvider);
  const fullBlocks = Math.floor(plaintext.length / BLOCK_SIZE);
  const remainder = plaintext.length % BLOCK_SIZE;
  const prior: Uint8Array[] = [];
  let previous: Uint8Array<ArrayBufferLike> = Uint8Array.from(ZERO_IV);

  if (remainder === 0) {
    for (let index = 0; index < fullBlocks; index += 1) {
      const block = plaintext.slice(index * BLOCK_SIZE, (index + 1) * BLOCK_SIZE);
      previous = await cipher.encryptBlock(xor(block, previous));
      prior.push(previous);
    }
    if (prior.length === 1) return prior[0];
    const penultimate = prior[prior.length - 2];
    prior[prior.length - 2] = prior[prior.length - 1];
    prior[prior.length - 1] = penultimate;
    return concat(...prior);
  }

  for (let index = 0; index < fullBlocks - 1; index += 1) {
    const block = plaintext.slice(index * BLOCK_SIZE, (index + 1) * BLOCK_SIZE);
    previous = await cipher.encryptBlock(xor(block, previous));
    prior.push(previous);
  }
  const lastFull = plaintext.slice((fullBlocks - 1) * BLOCK_SIZE, fullBlocks * BLOCK_SIZE);
  const stolen = await cipher.encryptBlock(xor(lastFull, previous));
  const finalBlock = new Uint8Array(BLOCK_SIZE);
  finalBlock.set(plaintext.slice(fullBlocks * BLOCK_SIZE));
  const finalCipher = await cipher.encryptBlock(xor(finalBlock, stolen));
  return concat(...prior, finalCipher, stolen.slice(0, remainder));
}

export async function kerberosAesCtsDecrypt(
  keyBytes: Uint8Array,
  ciphertext: Uint8Array,
  cryptoProvider: Crypto = globalThis.crypto
): Promise<Uint8Array> {
  requireCrypto(ciphertext instanceof Uint8Array && ciphertext.length >= BLOCK_SIZE && ciphertext.length <= 65536,
    'Kerberos AES CTS ciphertext must contain 16 to 65536 octets.');
  const cipher = await AesBlockCipher.create(keyBytes, cryptoProvider);
  const fullBlocks = Math.floor(ciphertext.length / BLOCK_SIZE);
  const remainder = ciphertext.length % BLOCK_SIZE;

  if (remainder === 0) {
    if (fullBlocks === 1) return cipher.decryptBlock(ciphertext);
    const ordered = ciphertext.slice();
    const lastOffset = (fullBlocks - 1) * BLOCK_SIZE;
    const penultimateOffset = (fullBlocks - 2) * BLOCK_SIZE;
    const penultimate = ordered.slice(penultimateOffset, lastOffset);
    ordered.set(ordered.slice(lastOffset), penultimateOffset);
    ordered.set(penultimate, lastOffset);
    const plaintext: Uint8Array[] = [];
    let previous = Uint8Array.from(ZERO_IV);
    for (let offset = 0; offset < ordered.length; offset += BLOCK_SIZE) {
      const block = ordered.slice(offset, offset + BLOCK_SIZE);
      plaintext.push(xor(await cipher.decryptBlock(block), previous));
      previous = block;
    }
    return concat(...plaintext);
  }

  const priorCount = fullBlocks - 1;
  const priorCiphertext = ciphertext.slice(0, priorCount * BLOCK_SIZE);
  const finalCipher = ciphertext.slice(priorCount * BLOCK_SIZE, (priorCount + 1) * BLOCK_SIZE);
  const stolenPrefix = ciphertext.slice((priorCount + 1) * BLOCK_SIZE);
  const decryptedFinal = await cipher.decryptBlock(finalCipher);
  const stolen = concat(stolenPrefix, decryptedFinal.slice(remainder));
  const partialPadded = xor(decryptedFinal, stolen);
  const previous = priorCount
    ? priorCiphertext.slice((priorCount - 1) * BLOCK_SIZE, priorCount * BLOCK_SIZE)
    : Uint8Array.from(ZERO_IV);
  const lastFullPlaintext = xor(await cipher.decryptBlock(stolen), previous);
  const priorPlaintext: Uint8Array[] = [];
  let chain: Uint8Array<ArrayBufferLike> = Uint8Array.from(ZERO_IV);
  for (let offset = 0; offset < priorCiphertext.length; offset += BLOCK_SIZE) {
    const block = priorCiphertext.slice(offset, offset + BLOCK_SIZE);
    priorPlaintext.push(xor(await cipher.decryptBlock(block), chain));
    chain = block;
  }
  return concat(...priorPlaintext, lastFullPlaintext, partialPadded.slice(0, remainder));
}

async function deriveKey(
  baseKey: Uint8Array,
  constant: Uint8Array,
  cryptoProvider: Crypto
): Promise<Uint8Array> {
  const cipher = await AesBlockCipher.create(baseKey, cryptoProvider);
  const seed = constant.length < BLOCK_SIZE ? kerberosNfold(constant, BLOCK_SIZE) : constant;
  requireCrypto(seed.length === BLOCK_SIZE, 'Kerberos AES DK constant must not exceed one AES block.');
  const output: Uint8Array[] = [];
  let block = seed;
  let generated = 0;
  while (generated < baseKey.length) {
    block = await cipher.encryptBlock(block);
    output.push(block);
    generated += block.length;
  }
  return concat(...output).slice(0, baseKey.length);
}

export async function kerberosAesStringToKey(
  password: string,
  salt: string,
  keyLength: KerberosAesKeyLength,
  iterations = DEFAULT_ITERATIONS,
  cryptoProvider: Crypto = globalThis.crypto
): Promise<Uint8Array> {
  requireCrypto(typeof password === 'string' && password.length > 0 && password.length <= 1024,
    'Kerberos password must contain 1 to 1024 characters.');
  requireCrypto(typeof salt === 'string' && salt.length > 0 && salt.length <= 1024,
    'Kerberos salt must contain 1 to 1024 characters.');
  requireCrypto(keyLength === 16 || keyLength === 32, 'Unsupported Kerberos AES key length.');
  requireCrypto(Number.isInteger(iterations) && iterations >= 1 && iterations <= MAX_ITERATIONS,
    'Kerberos PBKDF2 iteration count is outside the supported range.');
  const passwordBytes = encoder.encode(password);
  const saltBytes = encoder.encode(salt);
  const imported = await cryptoProvider.subtle.importKey('raw', passwordBytes.buffer, 'PBKDF2', false, ['deriveBits']);
  const intermediate = new Uint8Array(await cryptoProvider.subtle.deriveBits({
    name: 'PBKDF2',
    salt: saltBytes.buffer,
    iterations,
    hash: 'SHA-1'
  }, imported, keyLength * 8));
  try {
    return await deriveKey(intermediate, encoder.encode('kerberos'), cryptoProvider);
  } finally {
    intermediate.fill(0);
    passwordBytes.fill(0);
  }
}

function usageConstant(usage: number, marker: number): Uint8Array {
  requireCrypto(Number.isSafeInteger(usage) && usage >= 1 && usage <= 0xffffffff,
    'Kerberos key usage must be a non-zero unsigned 32-bit integer.');
  return Uint8Array.of(
    (usage >>> 24) & 0xff,
    (usage >>> 16) & 0xff,
    (usage >>> 8) & 0xff,
    usage & 0xff,
    marker
  );
}

async function hmacSha1(keyBytes: Uint8Array, message: Uint8Array, cryptoProvider: Crypto): Promise<Uint8Array> {
  const key = await cryptoProvider.subtle.importKey(
    'raw', Uint8Array.from(keyBytes).buffer, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']
  );
  return new Uint8Array(await cryptoProvider.subtle.sign('HMAC', key, Uint8Array.from(message).buffer));
}

export async function kerberosAesChecksum(
  baseKey: Uint8Array,
  usage: number,
  message: Uint8Array,
  cryptoProvider: Crypto = globalThis.crypto
): Promise<Uint8Array> {
  requireCrypto(baseKey.length === 16 || baseKey.length === 32,
    'Kerberos AES checksum key must be 128 or 256 bits.');
  requireCrypto(message instanceof Uint8Array && message.length <= 65536,
    'Kerberos checksum message exceeds the supported size.');
  const checksumKey = await deriveKey(baseKey, usageConstant(usage, 0x99), cryptoProvider);
  try {
    return (await hmacSha1(checksumKey, message, cryptoProvider)).slice(0, CHECKSUM_SIZE);
  } finally {
    checksumKey.fill(0);
  }
}

export async function kerberosAesVerifyChecksum(
  baseKey: Uint8Array,
  usage: number,
  message: Uint8Array,
  checksum: Uint8Array,
  cryptoProvider: Crypto = globalThis.crypto
): Promise<boolean> {
  if (!(checksum instanceof Uint8Array) || checksum.length !== CHECKSUM_SIZE) return false;
  const expected = await kerberosAesChecksum(baseKey, usage, message, cryptoProvider);
  try { return equalBytes(expected, checksum); }
  finally { expected.fill(0); }
}

export async function kerberosAesEncryptWithSignData(
  baseKey: Uint8Array,
  usage: number,
  plaintext: Uint8Array,
  signData: Uint8Array,
  cryptoProvider: Crypto = globalThis.crypto,
  confounderInput?: Uint8Array
): Promise<Uint8Array> {
  requireCrypto(baseKey.length === 16 || baseKey.length === 32, 'Kerberos AES base key must be 128 or 256 bits.');
  requireCrypto(plaintext instanceof Uint8Array && plaintext.length <= 65520
    && signData instanceof Uint8Array && signData.length <= 65536,
  'Kerberos AES plaintext or signed data exceeds the supported size.');
  requireCrypto(confounderInput === undefined || confounderInput.length === BLOCK_SIZE,
    'Kerberos AES confounder must be exactly one block.');
  const encryptionKey = await deriveKey(baseKey, usageConstant(usage, 0xaa), cryptoProvider);
  const integrityKey = await deriveKey(baseKey, usageConstant(usage, 0x55), cryptoProvider);
  const confounder = confounderInput
    ? Uint8Array.from(confounderInput) : cryptoProvider.getRandomValues(new Uint8Array(BLOCK_SIZE));
  const encryptedCleartext = concat(confounder, plaintext);
  const signedCleartext = concat(confounder, signData);
  try {
    const encrypted = await kerberosAesCtsEncrypt(encryptionKey, encryptedCleartext, cryptoProvider);
    const checksum = (await hmacSha1(integrityKey, signedCleartext, cryptoProvider)).slice(0, CHECKSUM_SIZE);
    return concat(encrypted, checksum);
  } finally {
    encryptionKey.fill(0);
    integrityKey.fill(0);
    confounder.fill(0);
    encryptedCleartext.fill(0);
    signedCleartext.fill(0);
  }
}

export async function kerberosAesEncrypt(
  baseKey: Uint8Array,
  usage: number,
  plaintext: Uint8Array,
  cryptoProvider: Crypto = globalThis.crypto
): Promise<Uint8Array> {
  return kerberosAesEncryptWithSignData(baseKey, usage, plaintext, plaintext, cryptoProvider);
}

export async function kerberosAesDecryptWithSignData(
  baseKey: Uint8Array,
  usage: number,
  ciphertext: Uint8Array,
  createSignData: (plaintext: Uint8Array) => Uint8Array,
  cryptoProvider: Crypto = globalThis.crypto
): Promise<Uint8Array> {
  requireCrypto(baseKey.length === 16 || baseKey.length === 32, 'Kerberos AES base key must be 128 or 256 bits.');
  requireCrypto(ciphertext instanceof Uint8Array && ciphertext.length >= BLOCK_SIZE + CHECKSUM_SIZE
    && ciphertext.length <= 65536 + CHECKSUM_SIZE, 'Kerberos ciphertext is outside the supported size.');
  const encrypted = ciphertext.slice(0, -CHECKSUM_SIZE);
  const suppliedChecksum = ciphertext.slice(-CHECKSUM_SIZE);
  const encryptionKey = await deriveKey(baseKey, usageConstant(usage, 0xaa), cryptoProvider);
  const integrityKey = await deriveKey(baseKey, usageConstant(usage, 0x55), cryptoProvider);
  let cleartext: Uint8Array | null = null;
  let plaintext: Uint8Array | null = null;
  let signData: Uint8Array | null = null;
  let signedCleartext: Uint8Array | null = null;
  try {
    cleartext = await kerberosAesCtsDecrypt(encryptionKey, encrypted, cryptoProvider);
    requireCrypto(cleartext.length >= BLOCK_SIZE, 'Kerberos AES confounder is missing.');
    plaintext = cleartext.slice(BLOCK_SIZE);
    signData = createSignData(plaintext);
    requireCrypto(signData instanceof Uint8Array && signData.length <= 65536,
      'Kerberos AES signed data exceeds the supported size.');
    signedCleartext = concat(cleartext.subarray(0, BLOCK_SIZE), signData);
    const expectedChecksum = (await hmacSha1(integrityKey, signedCleartext, cryptoProvider)).slice(0, CHECKSUM_SIZE);
    try {
      requireCrypto(equalBytes(suppliedChecksum, expectedChecksum), 'Kerberos AES integrity verification failed.');
    } finally {
      expectedChecksum.fill(0);
    }
    return plaintext.slice();
  } finally {
    encryptionKey.fill(0);
    integrityKey.fill(0);
    encrypted.fill(0);
    cleartext?.fill(0);
    plaintext?.fill(0);
    signData?.fill(0);
    signedCleartext?.fill(0);
  }
}

export async function kerberosAesDecrypt(
  baseKey: Uint8Array,
  usage: number,
  ciphertext: Uint8Array,
  cryptoProvider: Crypto = globalThis.crypto
): Promise<Uint8Array> {
  return kerberosAesDecryptWithSignData(baseKey, usage, ciphertext, plaintext => plaintext, cryptoProvider);
}

export function kerberosUserSalt(realm: string, accountName: string): string {
  requireCrypto(typeof realm === 'string' && realm.length > 0 && realm.length <= 253
    && typeof accountName === 'string' && accountName.length > 0 && accountName.length <= 256,
    'Invalid Kerberos user salt components.');
  return realm.toUpperCase() + accountName;
}

export function kerberosComputerSalt(realm: string, computerSamAccountName: string): string {
  requireCrypto(typeof realm === 'string' && realm.length > 0 && realm.length <= 253
    && typeof computerSamAccountName === 'string' && computerSamAccountName.length >= 2
    && computerSamAccountName.length <= 256 && computerSamAccountName.endsWith('$'),
    'Invalid Kerberos computer salt components.');
  const computerName = computerSamAccountName.slice(0, -1).toLowerCase();
  return realm.toUpperCase() + 'host' + computerName + '.' + realm.toLowerCase();
}
