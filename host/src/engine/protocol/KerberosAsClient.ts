import {
  kerberosAesDecrypt,
  kerberosAesEncrypt,
  kerberosAesStringToKey
} from './KerberosAesCrypto';
import {
  decodeAsRep,
  decodeEtypeInfo2,
  decodeEncAsRepPart,
  decodeKrbError,
  decodeMethodData,
  encodeAsReq,
  encodeEncryptedData,
  encodePaEncTsEnc,
  kerberosFlags,
  type KerberosPaData,
  type KerberosTicket
} from './KerberosWire';
import { decodeSingleDerElement } from './KerberosDer';
import type { KerberosTransport, KerberosExchangeResult } from './KerberosKdcEngine';

export interface KerberosAsExchangeTransport {
  exchangeAs(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    serverAddress: string,
    transport: KerberosTransport,
    requestPayload: Uint8Array,
    correlationId?: string
  ): Promise<
    | { ok: true; result: KerberosExchangeResult }
    | { ok: false; error: { code: string; message: string } }
  >;
}

export interface KerberosTgt {
  realm: string;
  clientName: string;
  ticket: KerberosTicket;
  sessionKey: { etype: number; value: Uint8Array };
  flags: Uint8Array;
  authTime: Date;
  startTime: Date;
  endTime: Date;
  renewTill?: Date;
}

export type KerberosAsClientResult =
  | { ok: true; result: KerberosTgt }
  | { ok: false; error: { code: string; message: string; kerberosErrorCode?: number } };

const DEFAULT_S2K_ITERATIONS = 4096;
const MAX_S2K_ITERATIONS = 1_000_000;
const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;
const SUPPORTED_ETYPES = [18, 17] as const;

function failure(code: string, message: string, kerberosErrorCode?: number): KerberosAsClientResult {
  return { ok: false, error: { code, message, ...(kerberosErrorCode !== undefined ? { kerberosErrorCode } : {}) } };
}

function readIterations(value?: Uint8Array): number {
  if (!value) return DEFAULT_S2K_ITERATIONS;
  if (value.length !== 4) throw new Error('ETYPE-INFO2 s2kparams must contain four octets.');
  const iterations = new DataView(value.buffer, value.byteOffset, value.byteLength).getUint32(0, false);
  if (iterations === 0) return DEFAULT_S2K_ITERATIONS;
  if (iterations > MAX_S2K_ITERATIONS) throw new Error('ETYPE-INFO2 iteration count exceeds the client policy limit.');
  return iterations;
}

function isKrbError(response: Uint8Array): boolean {
  return decodeSingleDerElement(response).tag === 0x7e;
}

function randomNonce(cryptoProvider: Crypto): number {
  return cryptoProvider.getRandomValues(new Uint32Array(1))[0];
}

function randomMicroseconds(cryptoProvider: Crypto): number {
  return cryptoProvider.getRandomValues(new Uint32Array(1))[0] % 1_000_000;
}

export class KerberosAsClient {
  constructor(
    private readonly transport: KerberosAsExchangeTransport,
    private readonly now: () => number = () => Date.now(),
    private readonly cryptoProvider: Crypto = globalThis.crypto
  ) {}

  async requestTgt(args: {
    labId: string;
    callerMachineId: string;
    runtimeId: string;
    serverAddress: string;
    realm: string;
    principal: string;
    password: string;
    transport?: KerberosTransport;
  }): Promise<KerberosAsClientResult> {
    const realm = args.realm.toUpperCase();
    const principal = args.principal.trim();
    const initialTransport = args.transport || 'udp';
    if (!realm || !principal || !args.password || !args.labId || !args.callerMachineId || !args.runtimeId) {
      return failure('KRB_CLIENT_INVALID_ARGUMENT', 'Realm, principal, password and Machine context are required.');
    }
    const nonce = randomNonce(this.cryptoProvider);
    const requestTime = new Date(Math.floor(this.now() / 1000) * 1000);
    const till = new Date(requestTime.getTime() + 10 * 60 * 60 * 1000);
    const cname = { nameType: 1, nameString: [principal] };
    const sname = { nameType: 2, nameString: ['krbtgt', realm] };
    const baseRequest = {
      padata: [] as KerberosPaData[],
      kdcOptions: kerberosFlags(1),
      cname,
      realm,
      sname,
      till,
      nonce,
      etypes: [...SUPPORTED_ETYPES]
    };
    let initial: Awaited<ReturnType<KerberosAsExchangeTransport['exchangeAs']>>;
    try {
      initial = await this.transport.exchangeAs(
        args.labId, args.callerMachineId, args.runtimeId, args.serverAddress,
        initialTransport, encodeAsReq(baseRequest)
      );
    } catch (cause) {
      return failure('KRB_CLIENT_TRANSPORT_FAILED', cause instanceof Error ? cause.message : 'The KDC request failed.');
    }
    if (!initial.ok) return failure(initial.error.code, initial.error.message);
    let initialError: ReturnType<typeof decodeKrbError>;
    try {
      if (!isKrbError(initial.result.response)) {
        return failure('KRB_CLIENT_UNEXPECTED_REPLY', 'The KDC returned an AS reply before the pre-authentication challenge.');
      }
      initialError = decodeKrbError(initial.result.response);
    } catch {
      return failure('KRB_CLIENT_MALFORMED_REPLY', 'The KDC pre-authentication response is malformed.');
    }
    if (initialError.errorCode !== 25 || !initialError.eData) {
      return failure('KRB_CLIENT_PREAUTH_CHALLENGE_FAILED',
        initialError.text || 'The KDC did not return PREAUTH_REQUIRED.', initialError.errorCode);
    }

    let selectedEtype: 17 | 18;
    let salt: string;
    let iterations: number;
    try {
      const methodData = decodeMethodData(initialError.eData);
      const info = methodData.find(item => item.type === 19);
      if (!info) throw new Error('The KDC did not return ETYPE-INFO2.');
      const entries = decodeEtypeInfo2(info.value);
      const selected = entries.find(entry => SUPPORTED_ETYPES.includes(entry.etype as 17 | 18));
      if (!selected?.salt) throw new Error('The KDC did not advertise a supported AES salt.');
      selectedEtype = selected.etype as 17 | 18;
      salt = selected.salt;
      iterations = readIterations(selected.s2kparams);
    } catch (cause) {
      return failure('KRB_CLIENT_INVALID_ETYPE_INFO', cause instanceof Error ? cause.message : 'Invalid ETYPE-INFO2.');
    }

    let clientKey: Uint8Array;
    try {
      clientKey = await kerberosAesStringToKey(
        args.password, salt, selectedEtype === 18 ? 32 : 16, iterations, this.cryptoProvider
      );
    } catch (cause) {
      return failure('KRB_CLIENT_KEY_DERIVATION_FAILED', cause instanceof Error ? cause.message : 'Kerberos key derivation failed.');
    }

    let timestampPlaintext: Uint8Array | null = null;
    let requestPayload: Uint8Array;
    try {
      const timestamp = encodePaEncTsEnc(requestTime, randomMicroseconds(this.cryptoProvider));
      timestampPlaintext = timestamp;
      const cipher = await kerberosAesEncrypt(clientKey, 1, timestamp, this.cryptoProvider);
      requestPayload = encodeAsReq({
        ...baseRequest,
        padata: [{ type: 2, value: encodeEncryptedData({ etype: selectedEtype, cipher }) }],
        etypes: [...SUPPORTED_ETYPES]
      });
    } catch (cause) {
      clientKey.fill(0);
      timestampPlaintext?.fill(0);
      return failure('KRB_CLIENT_PREAUTH_BUILD_FAILED', cause instanceof Error ? cause.message : 'Could not build PA-ENC-TIMESTAMP.');
    } finally {
      timestampPlaintext?.fill(0);
    }

    try {
      let response = await this.transport.exchangeAs(
        args.labId, args.callerMachineId, args.runtimeId, args.serverAddress,
        initialTransport, requestPayload
      );
      if (!response.ok) return failure(response.error.code, response.error.message);
      if (isKrbError(response.result.response)) {
        const error = decodeKrbError(response.result.response);
        if (error.errorCode === 52 && initialTransport === 'udp') {
          // Reuse the exact same bytes. The Host replay cache permits this
          // retransmission only for the same source Machine and address.
          response = await this.transport.exchangeAs(
            args.labId, args.callerMachineId, args.runtimeId, args.serverAddress,
            'tcp', requestPayload
          );
          if (!response.ok) return failure(response.error.code, response.error.message);
        } else {
          return failure('KRB_CLIENT_AS_EXCHANGE_FAILED', error.text || 'The KDC rejected the AS exchange.', error.errorCode);
        }
      }
      if (isKrbError(response.result.response)) {
        const error = decodeKrbError(response.result.response);
        return failure('KRB_CLIENT_AS_EXCHANGE_FAILED', error.text || 'The KDC rejected the AS exchange.', error.errorCode);
      }
      const asRep = decodeAsRep(response.result.response);
      if (asRep.crealm.toUpperCase() !== realm
        || asRep.cname.nameString.length !== 1
        || asRep.cname.nameString[0].toLowerCase() !== principal.toLowerCase()
        || asRep.encryptedPart.etype !== selectedEtype
        || asRep.ticket.realm.toUpperCase() !== realm
        || asRep.ticket.sname.nameString.length !== 2
        || asRep.ticket.sname.nameString[0].toLowerCase() !== 'krbtgt'
        || asRep.ticket.sname.nameString[1].toUpperCase() !== realm
        || asRep.ticket.encryptedPart.etype !== selectedEtype) {
        return failure('KRB_CLIENT_AS_REP_MISMATCH', 'The AS-REP identity or encryption type does not match the request.');
      }
      const plaintext = await kerberosAesDecrypt(clientKey, 3, asRep.encryptedPart.cipher, this.cryptoProvider);
      try {
        const encryptedPart = decodeEncAsRepPart(plaintext);
        if (encryptedPart.nonce !== nonce || encryptedPart.srealm.toUpperCase() !== realm
          || encryptedPart.sname.nameString.length !== 2
          || encryptedPart.sname.nameString[0].toLowerCase() !== 'krbtgt'
          || encryptedPart.sname.nameString[1].toUpperCase() !== realm
          || encryptedPart.key.etype !== selectedEtype
          || encryptedPart.endtime.getTime() <= this.now()
          || Math.abs(encryptedPart.authtime.getTime() - requestTime.getTime()) > MAX_CLOCK_SKEW_MS) {
          return failure('KRB_CLIENT_AS_REP_VALIDATION_FAILED', 'The decrypted AS-REP fields do not match the request.');
        }
        return {
          ok: true,
          result: {
            realm,
            clientName: principal,
            ticket: asRep.ticket,
            sessionKey: { etype: encryptedPart.key.etype, value: encryptedPart.key.value.slice() },
            flags: encryptedPart.flags.slice(),
            authTime: encryptedPart.authtime,
            startTime: encryptedPart.starttime,
            endTime: encryptedPart.endtime,
            ...(encryptedPart.renewTill ? { renewTill: encryptedPart.renewTill } : {})
          }
        };
      } finally {
        plaintext.fill(0);
      }
    } catch (cause) {
      return failure('KRB_CLIENT_AS_REPLY_INVALID', cause instanceof Error ? cause.message : 'The AS-REP could not be verified.');
    } finally {
      clientKey.fill(0);
      requestPayload.fill(0);
    }
  }
}
