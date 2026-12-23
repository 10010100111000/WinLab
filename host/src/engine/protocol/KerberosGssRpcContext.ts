import {
  kerberosAesDecrypt,
  kerberosAesDecryptWithSignData,
  kerberosAesEncryptWithSignData
} from './KerberosAesCrypto';
import {
  RPC_SECURITY_AUTHN_GSS_KERBEROS,
  type RpcProtectedMessage,
  type RpcSecurityContext,
  type RpcSecurityHeader,
  type RpcSecurityRole
} from './RpcSecurityContext';
import { RPC_MAX_FRAGMENT } from './RpcWire';
import { decodeKerberosGssApRep } from './KerberosGssWire';
import { decodeApRep, decodeEncApRepPart } from './KerberosTgsWire';

const HEADER_LENGTH = 16;
const AES_BLOCK_LENGTH = 16;
const GSS_EC = 16;
const GSS_RRC_PRIVACY = 28;
const RPC_TOKEN_LENGTH = 76;
const MAX_SEQUENCE = (1n << 64n) - 1n;

function check(ok: unknown, message: string): asserts ok {
  if (!ok) throw new Error(message);
}
function concat(...parts: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}
function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) difference |= left[index] ^ right[index];
  return difference === 0;
}
function rotateRight(data: Uint8Array, amount: number): Uint8Array {
  if (!data.length) return data.slice();
  const count = amount % data.length;
  if (!count) return data.slice();
  return concat(data.slice(data.length - count), data.slice(0, data.length - count));
}
function rotateLeft(data: Uint8Array, amount: number): Uint8Array {
  if (!data.length) return data.slice();
  const count = amount % data.length;
  if (!count) return data.slice();
  return concat(data.slice(count), data.slice(0, count));
}
function wrapHeader(flags: number, ec: number, rrc: number, sequence: bigint): Uint8Array {
  check(Number.isInteger(flags) && flags >= 0 && flags <= 0xff, 'Invalid Kerberos GSS flags.');
  check(Number.isInteger(ec) && ec >= 0 && ec <= 0xffff, 'Invalid Kerberos GSS EC.');
  check(Number.isInteger(rrc) && rrc >= 0 && rrc <= 0xffff, 'Invalid Kerberos GSS RRC.');
  check(sequence >= 0n && sequence <= MAX_SEQUENCE, 'Kerberos GSS sequence exhausted.');
  const header = new Uint8Array(HEADER_LENGTH);
  header.set([0x05, 0x04, flags, 0xff]);
  const view = new DataView(header.buffer);
  view.setUint16(4, ec, false);
  view.setUint16(6, rrc, false);
  view.setBigUint64(8, sequence, false);
  return header;
}

export interface KerberosGssRpcContextOptions {
  baseKey: Uint8Array;
  associationId: string;
  contextId: number;
  role: RpcSecurityRole;
  sendSequence?: number | bigint;
  receiveSequence?: number | bigint;
  acceptorSubkey?: boolean;
  authenticationService?: number;
  cryptoProvider?: Crypto;
}

/**
 * AES-only RFC 4121 / MS-KILE GSS_WrapEx context for DCE/RPC packet privacy.
 * The caller supplies a key already selected by the Kerberos AP exchange.
 * It protects the RPC header and sec_trailer as sign-only buffers and seals
 * the RPC body, matching the three-buffer layout in MS-RPCE.
 */
export class KerberosGssRpcContext implements RpcSecurityContext {
  #key: Uint8Array;
  #associationId: string;
  #contextId: number;
  #role: RpcSecurityRole;
  #sendSequence: bigint;
  #receiveSequence: bigint;
  #acceptorSubkey: boolean;
  #authenticationService: number;
  #provider: Crypto;
  #busy = false;
  #disposed = false;

  constructor(options: KerberosGssRpcContextOptions) {
    check(options.baseKey instanceof Uint8Array && (options.baseKey.length === 16 || options.baseKey.length === 32),
      'Kerberos GSS requires an AES128 or AES256 session key.');
    check(options.associationId.length > 0 && Number.isInteger(options.contextId)
      && options.contextId >= 0 && options.contextId <= 0xffffffff,
    'Invalid Kerberos GSS RPC association binding.');
    check(options.role === 'client' || options.role === 'server', 'Invalid Kerberos GSS RPC role.');
    const sendSequence = BigInt(options.sendSequence ?? 0);
    const receiveSequence = BigInt(options.receiveSequence ?? 0);
    check(sendSequence >= 0n && sendSequence <= MAX_SEQUENCE
      && receiveSequence >= 0n && receiveSequence <= MAX_SEQUENCE,
    'Kerberos GSS initial sequence number is outside the supported range.');
    const authenticationService = options.authenticationService ?? RPC_SECURITY_AUTHN_GSS_KERBEROS;
    check(Number.isInteger(authenticationService) && authenticationService >= 0 && authenticationService <= 255,
      'Invalid RPC authentication service.');
    this.#key = Uint8Array.from(options.baseKey);
    this.#associationId = options.associationId;
    this.#contextId = options.contextId;
    this.#role = options.role;
    this.#sendSequence = sendSequence;
    this.#receiveSequence = receiveSequence;
    this.#acceptorSubkey = options.acceptorSubkey === true;
    this.#authenticationService = authenticationService;
    this.#provider = options.cryptoProvider ?? globalThis.crypto;
  }

  get contextId(): number { return this.#contextId; }
  get protection(): 'privacy' { return 'privacy'; }
  get role(): RpcSecurityRole { return this.#role; }
  get authenticationService(): number { return this.#authenticationService; }
  get disposed(): boolean { return this.#disposed; }

  getTokenLength(protectedMessageLength: number): number {
    check(Number.isInteger(protectedMessageLength) && protectedMessageLength >= 0
      && protectedMessageLength <= RPC_MAX_FRAGMENT, 'Invalid Kerberos GSS protected message length.');
    // auth_value = clear GSS header (16) + confounder (16) + filler (16)
    // + encrypted inner GSS header (16) + HMAC-SHA1-96 checksum (12).
    return RPC_TOKEN_LENGTH;
  }

  getRpcPaddingLength(pduLength: number): number {
    check(Number.isInteger(pduLength) && pduLength >= 0 && pduLength <= RPC_MAX_FRAGMENT,
      'Invalid RPC PDU length.');
    return (4 - (pduLength % 4)) % 4;
  }

  getRpcTrailerAlignment(): number { return 4; }

  dispose(): void {
    this.#disposed = true;
    this.#key.fill(0);
  }

  assertBinding(associationId: string): void {
    if (this.#disposed || associationId !== this.#associationId) {
      this.dispose();
      throw new Error('Kerberos GSS context is closed or belongs to another RPC association.');
    }
  }

  private begin(associationId: string, sending: boolean, messageLength: number): void {
    this.assertBinding(associationId);
    if (this.#busy || messageLength > RPC_MAX_FRAGMENT
      || (sending ? this.#sendSequence : this.#receiveSequence) > MAX_SEQUENCE) {
      this.dispose();
      throw new Error('Invalid or out-of-order Kerberos GSS RPC operation.');
    }
    this.#busy = true;
  }

  async protect(
    associationId: string,
    message: Uint8Array,
    rpcProtection?: RpcSecurityHeader
  ): Promise<RpcProtectedMessage> {
    this.begin(associationId, true, message.length);
    let body: Uint8Array | undefined;
    let filler: Uint8Array | undefined;
    let innerHeader: Uint8Array | undefined;
    let encryptedPlaintext: Uint8Array | undefined;
    let signData: Uint8Array | undefined;
    let ciphertext: Uint8Array | undefined;
    let outerHeader: Uint8Array | undefined;
    let rotated: Uint8Array | undefined;
    try {
      check(rpcProtection?.pduHeader.length === 24 && rpcProtection.secTrailer.length === 8,
        'Kerberos GSS RPC protection requires the complete PDU header and sec_trailer.');
      body = Uint8Array.from(message);
      filler = new Uint8Array(GSS_EC);
      const sequence = this.#sendSequence;
      const flags = (this.#role === 'server' ? 0x01 : 0) | 0x02 | (this.#acceptorSubkey ? 0x04 : 0);
      innerHeader = wrapHeader(flags, GSS_EC, 0, sequence);
      encryptedPlaintext = concat(body, filler, innerHeader);
      signData = concat(rpcProtection.pduHeader, body, rpcProtection.secTrailer, filler, innerHeader);
      const usage = this.#role === 'client' ? 24 : 22;
      ciphertext = await kerberosAesEncryptWithSignData(
        this.#key, usage, encryptedPlaintext, signData, this.#provider
      );
      check(ciphertext.length - body.length === 60, 'Unexpected Kerberos GSS AES token layout.');
      outerHeader = wrapHeader(flags, GSS_EC, GSS_RRC_PRIVACY, sequence);
      rotated = rotateRight(ciphertext, GSS_EC + GSS_RRC_PRIVACY);
      const tokenDataLength = ciphertext.length - body.length;
      const token = concat(outerHeader, rotated.slice(0, tokenDataLength));
      const protectedData = rotated.slice(tokenDataLength);
      check(token.length === RPC_TOKEN_LENGTH && protectedData.length === body.length,
        'Kerberos GSS RPC output has an invalid split.');
      this.#sendSequence += 1n;
      return { data: protectedData, token };
    } catch (cause) {
      this.dispose();
      throw cause;
    } finally {
      body?.fill(0);
      filler?.fill(0);
      innerHeader?.fill(0);
      encryptedPlaintext?.fill(0);
      signData?.fill(0);
      ciphertext?.fill(0);
      outerHeader?.fill(0);
      rotated?.fill(0);
      this.#busy = false;
    }
  }

  async unprotect(
    associationId: string,
    message: Uint8Array,
    signature: Uint8Array,
    rpcProtection?: RpcSecurityHeader
  ): Promise<Uint8Array> {
    this.begin(associationId, false, message.length);
    let header: Uint8Array | undefined;
    let rotated: Uint8Array | undefined;
    let ciphertext: Uint8Array | undefined;
    let plaintext: Uint8Array | undefined;
    try {
      check(rpcProtection?.pduHeader.length === 24 && rpcProtection.secTrailer.length === 8,
        'Kerberos GSS RPC verification requires the complete PDU header and sec_trailer.');
      check(signature instanceof Uint8Array && signature.length === RPC_TOKEN_LENGTH,
        'Kerberos GSS RPC auth_value has an invalid length.');
      header = signature.slice(0, HEADER_LENGTH);
      const flags = (this.#role === 'client' ? 0x01 : 0) | 0x02 | (this.#acceptorSubkey ? 0x04 : 0);
      const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
      check(header[0] === 0x05 && header[1] === 0x04 && header[2] === flags && header[3] === 0xff,
        'Kerberos GSS Wrap token identifier or direction flags are invalid.');
      const ec = view.getUint16(4, false);
      const rrc = view.getUint16(6, false);
      const sequence = view.getBigUint64(8, false);
      check(ec === GSS_EC && rrc === GSS_RRC_PRIVACY && sequence === this.#receiveSequence,
        'Kerberos GSS Wrap token padding, rotation or sequence is invalid.');
      rotated = concat(signature.slice(HEADER_LENGTH), message);
      ciphertext = rotateLeft(rotated, ec + rrc);
      const usage = this.#role === 'client' ? 22 : 24;
      plaintext = await kerberosAesDecryptWithSignData(this.#key, usage, ciphertext, decrypted => {
        check(decrypted.length === message.length + ec + HEADER_LENGTH,
          'Kerberos GSS decrypted RPC body has an invalid length.');
        const body = decrypted.subarray(0, message.length);
        const filler = decrypted.subarray(message.length, message.length + ec);
        const innerHeader = decrypted.subarray(decrypted.length - HEADER_LENGTH);
        check(filler.every(value => value === 0), 'Kerberos GSS filler bytes are invalid.');
        const expectedInnerHeader = header!.slice();
        expectedInnerHeader[6] = 0;
        expectedInnerHeader[7] = 0;
        const headerMatches = equalBytes(innerHeader, expectedInnerHeader);
        expectedInnerHeader.fill(0);
        check(headerMatches, 'Kerberos GSS encrypted and clear Wrap headers do not match.');
        return concat(rpcProtection.pduHeader, body, rpcProtection.secTrailer, filler, innerHeader);
      }, this.#provider);
      const body = plaintext.slice(0, message.length);
      this.#receiveSequence += 1n;
      return body;
    } catch (cause) {
      this.dispose();
      throw cause;
    } finally {
      header?.fill(0);
      rotated?.fill(0);
      ciphertext?.fill(0);
      plaintext?.fill(0);
      this.#busy = false;
    }
  }
}

/**
 * Verify the acceptor's AP-REP with the ticket session key and build the
 * initiator-side RPC context from the negotiated acceptor subkey. The key
 * material is copied into the context and cleared from the decoded AP-REP.
 */
export async function createKerberosGssRpcClientContext(
  ticketSessionKey: Uint8Array,
  authenticator: { ctime: Date; cusec: number; sequenceNumber: number },
  apRepToken: Uint8Array,
  associationId: string,
  contextId: number,
  cryptoProvider: Crypto = globalThis.crypto
): Promise<KerberosGssRpcContext> {
  check(ticketSessionKey instanceof Uint8Array
    && (ticketSessionKey.length === 16 || ticketSessionKey.length === 32),
  'Kerberos AP-REP requires an AES ticket session key.');
  check(authenticator.ctime instanceof Date && Number.isFinite(authenticator.ctime.getTime())
    && Number.isInteger(authenticator.cusec) && authenticator.cusec >= 0 && authenticator.cusec <= 999999
    && Number.isInteger(authenticator.sequenceNumber) && authenticator.sequenceNumber >= 0
    && authenticator.sequenceNumber <= 0xffffffff,
  'The AP-REQ Authenticator context is invalid.');
  const etype = ticketSessionKey.length === 16 ? 17 : 18;
  let plaintext: Uint8Array | undefined;
  let acceptorSubkey: Uint8Array | undefined;
  try {
    const apRep = decodeApRep(decodeKerberosGssApRep(apRepToken));
    check(apRep.encryptedPart.etype === etype,
      'The AP-REP encryption type does not match the ticket session key.');
    plaintext = await kerberosAesDecrypt(ticketSessionKey, 12, apRep.encryptedPart.cipher, cryptoProvider);
    const part = decodeEncApRepPart(plaintext);
    check(part.ctime.getTime() === authenticator.ctime.getTime() && part.cusec === authenticator.cusec,
      'The AP-REP does not echo the AP-REQ Authenticator timestamp.');
    check(part.subkey?.etype === etype && part.sequenceNumber !== undefined,
      'The AP-REP must provide an AES acceptor subkey and initial sequence number.');
    acceptorSubkey = part.subkey.value;
    return new KerberosGssRpcContext({
      baseKey: acceptorSubkey,
      associationId,
      contextId,
      role: 'client',
      sendSequence: authenticator.sequenceNumber,
      receiveSequence: part.sequenceNumber,
      acceptorSubkey: true,
      authenticationService: RPC_SECURITY_AUTHN_GSS_KERBEROS,
      cryptoProvider
    });
  } finally {
    plaintext?.fill(0);
    acceptorSubkey?.fill(0);
  }
}
