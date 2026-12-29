import { kerberosAesChecksum, kerberosAesDecrypt, kerberosAesEncrypt } from './KerberosAesCrypto';
import { decodeSingleDerElement } from './KerberosDer';
import { decodeKrbError, kerberosFlags, type KerberosTicket } from './KerberosWire';
import {
  decodeEncTgsRepPart,
  decodeTgsRep,
  encodeApReq,
  encodeAuthenticator,
  encodeKdcReqBody,
  encodeTgsReq
} from './KerberosTgsWire';
import type { KerberosTransport, KerberosExchangeResult } from './KerberosKdcEngine';
import type { KerberosTgt } from './KerberosAsClient';

export interface KerberosTgsExchangeTransport {
  exchangeTgs(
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

export interface KerberosServiceTicket {
  realm: string;
  clientName: string;
  servicePrincipalName: string;
  ticket: KerberosTicket;
  sessionKey: { etype: number; value: Uint8Array };
  flags: Uint8Array;
  authTime: Date;
  startTime: Date;
  endTime: Date;
  renewTill?: Date;
}

export type KerberosTgsClientResult =
  | { ok: true; result: KerberosServiceTicket }
  | { ok: false; error: { code: string; message: string; kerberosErrorCode?: number } };

const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;
const MAX_TICKET_LIFETIME_MS = 10 * 60 * 60 * 1000;
const SUPPORTED_ETYPES = [18, 17] as const;

function failure(code: string, message: string, kerberosErrorCode?: number): KerberosTgsClientResult {
  return { ok: false, error: { code, message, ...(kerberosErrorCode !== undefined ? { kerberosErrorCode } : {}) } };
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

export class KerberosTgsClient {
  constructor(
    private readonly transport: KerberosTgsExchangeTransport,
    private readonly now: () => number = () => Date.now(),
    private readonly cryptoProvider: Crypto = globalThis.crypto
  ) {}

  async requestServiceTicket(args: {
    labId: string;
    callerMachineId: string;
    runtimeId: string;
    serverAddress: string;
    tgt: KerberosTgt;
    servicePrincipalName: string;
    transport?: KerberosTransport;
  }): Promise<KerberosTgsClientResult> {
    const spn = args.servicePrincipalName.trim();
    const components = spn.split('/');
    const initialTransport = args.transport || 'udp';
    const tgt = args.tgt;
    if (!args.labId || !args.callerMachineId || !args.runtimeId || !args.serverAddress
      || !tgt || !tgt.sessionKey || !spn || components.length !== 2
      || components.some(value => !value || value.length > 256)
      || ![17, 18].includes(tgt.sessionKey.etype)
      || (tgt.sessionKey.etype === 17 && tgt.sessionKey.value.length !== 16)
      || (tgt.sessionKey.etype === 18 && tgt.sessionKey.value.length !== 32)) {
      return failure('KRB_TGS_CLIENT_INVALID_ARGUMENT', 'A valid TGT, Machine context and service principal name are required.');
    }
    const now = Math.floor(this.now() / 1000) * 1000;
    if (tgt.endTime.getTime() <= now || tgt.startTime.getTime() > now + MAX_CLOCK_SKEW_MS) {
      return failure('KRB_TGS_CLIENT_TGT_EXPIRED', 'The supplied TGT is not currently valid.');
    }
    const requestTime = new Date(now);
    const till = new Date(Math.min(now + MAX_TICKET_LIFETIME_MS, tgt.endTime.getTime()));
    const nonce = randomNonce(this.cryptoProvider);
    const cname = { nameType: 1, nameString: [tgt.clientName] };
    const sname = { nameType: 2, nameString: components };
    const body = {
      kdcOptions: kerberosFlags(),
      cname,
      realm: tgt.realm.toUpperCase(),
      sname,
      till,
      nonce,
      etypes: [...SUPPORTED_ETYPES]
    };
    const checksumType = tgt.sessionKey.etype === 18 ? 16 : 15;
    let checksum: Uint8Array | null = null;
    let authenticatorPlaintext: Uint8Array | null = null;
    let requestPayload: Uint8Array | null = null;
    try {
      const bodyDer = encodeKdcReqBody(body);
      checksum = await kerberosAesChecksum(tgt.sessionKey.value, 6, bodyDer, this.cryptoProvider);
      authenticatorPlaintext = encodeAuthenticator({
        crealm: tgt.realm.toUpperCase(),
        cname,
        checksum: { type: checksumType, value: checksum },
        cusec: randomMicroseconds(this.cryptoProvider),
        ctime: requestTime
      });
      const authenticatorCipher = await kerberosAesEncrypt(
        tgt.sessionKey.value, 7, authenticatorPlaintext, this.cryptoProvider
      );
      const apReq = encodeApReq({
        apOptions: new Uint8Array(4),
        ticket: tgt.ticket,
        authenticator: { etype: tgt.sessionKey.etype, cipher: authenticatorCipher }
      });
      requestPayload = encodeTgsReq({ padata: [{ type: 1, value: apReq }], body });

      let response = await this.transport.exchangeTgs(
        args.labId, args.callerMachineId, args.runtimeId, args.serverAddress,
        initialTransport, requestPayload
      );
      if (!response.ok && initialTransport === 'udp' && response.error.code === 'KDC_REQUEST_TOO_BIG') {
        // TGS requests carry the TGT and Authenticator and commonly exceed
        // the bounded UDP datagram size; use TCP before expecting a KRB-ERROR.
        response = await this.transport.exchangeTgs(
          args.labId, args.callerMachineId, args.runtimeId, args.serverAddress,
          'tcp', requestPayload
        );
      }
      if (!response.ok) return failure(response.error.code, response.error.message);
      if (isKrbError(response.result.response)) {
        const error = decodeKrbError(response.result.response);
        if (error.errorCode === 52 && initialTransport === 'udp') {
          // Preserve the same AP-REQ and Authenticator bytes for the TCP retry.
          response = await this.transport.exchangeTgs(
            args.labId, args.callerMachineId, args.runtimeId, args.serverAddress,
            'tcp', requestPayload
          );
          if (!response.ok) return failure(response.error.code, response.error.message);
        } else {
          return failure('KRB_TGS_CLIENT_EXCHANGE_FAILED',
            error.text || 'The KDC rejected the TGS exchange.', error.errorCode);
        }
      }
      if (isKrbError(response.result.response)) {
        const error = decodeKrbError(response.result.response);
        return failure('KRB_TGS_CLIENT_EXCHANGE_FAILED',
          error.text || 'The KDC rejected the TGS exchange.', error.errorCode);
      }
      const tgsRep = decodeTgsRep(response.result.response);
      if (tgsRep.crealm.toUpperCase() !== tgt.realm.toUpperCase()
        || tgsRep.cname.nameString.length !== 1
        || tgsRep.cname.nameString[0].toLowerCase() !== tgt.clientName.toLowerCase()
        || tgsRep.ticket.realm.toUpperCase() !== tgt.realm.toUpperCase()
        || tgsRep.ticket.sname.nameString.map(value => value.toLowerCase()).join('/') !==
          components.map(value => value.toLowerCase()).join('/')
        || tgsRep.encryptedPart.etype !== tgt.sessionKey.etype
        || tgsRep.encryptedPart.kvno !== undefined) {
        return failure('KRB_TGS_CLIENT_REPLY_MISMATCH', 'The TGS-REP identity or encryption type does not match the request.');
      }
      const plaintext = await kerberosAesDecrypt(
        tgt.sessionKey.value, 8, tgsRep.encryptedPart.cipher, this.cryptoProvider
      );
      try {
        const encryptedPart = decodeEncTgsRepPart(plaintext);
        if (encryptedPart.nonce !== nonce
          || encryptedPart.srealm.toUpperCase() !== tgt.realm.toUpperCase()
          || encryptedPart.sname.nameString.map(value => value.toLowerCase()).join('/') !==
            components.map(value => value.toLowerCase()).join('/')
          || encryptedPart.key.etype !== tgsRep.ticket.encryptedPart.etype
          || encryptedPart.endtime.getTime() <= this.now()
          || encryptedPart.endtime.getTime() > tgt.endTime.getTime()
          || Math.abs(encryptedPart.authtime.getTime() - tgt.authTime.getTime()) > MAX_CLOCK_SKEW_MS) {
          return failure('KRB_TGS_CLIENT_REPLY_VALIDATION_FAILED', 'The decrypted TGS-REP fields do not match the request or TGT.');
        }
        return {
          ok: true,
          result: {
            realm: tgt.realm.toUpperCase(),
            clientName: tgt.clientName,
            servicePrincipalName: spn,
            ticket: tgsRep.ticket,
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
      return failure('KRB_TGS_CLIENT_REPLY_INVALID', cause instanceof Error ? cause.message : 'The TGS-REP could not be verified.');
    } finally {
      checksum?.fill(0);
      authenticatorPlaintext?.fill(0);
      requestPayload?.fill(0);
    }
  }
}
