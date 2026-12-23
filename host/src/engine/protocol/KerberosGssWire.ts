// Bounded RFC 4178 SPNEGO and RFC 4121 Kerberos GSS token framing.
// This profile accepts an initial SPNEGO NegTokenInit selecting Kerberos V5.
// It deliberately rejects mechanism-list MICs and continuation tokens.
import {
  KerberosDerError,
  KerberosDerReader,
  derExplicit,
  derObjectIdentifier,
  derOctetString,
  derSequence,
  derTlv
} from './KerberosDer';

export const SPNEGO_OID = '1.3.6.1.5.5.2';
export const KERBEROS_V5_OID = '1.2.840.113554.1.2.2';

const TOKEN_ID_AP_REQ = Uint8Array.of(0x01, 0x00);
const TOKEN_ID_AP_REP = Uint8Array.of(0x02, 0x00);
const MAX_GSS_TOKEN_LENGTH = 65_535;
const MAX_MECHANISMS = 8;

function requireGss(condition: unknown, message: string): asserts condition {
  if (!condition) throw new KerberosDerError(message);
}

function readExplicit<T>(
  reader: KerberosDerReader,
  tag: number,
  parse: (value: KerberosDerReader) => T
): T {
  const wrapper = reader.readExplicit(tag);
  const result = parse(wrapper);
  wrapper.finish();
  return result;
}

export interface KerberosSpnegoInitialToken {
  mechanismOid: typeof KERBEROS_V5_OID;
  apReq: Uint8Array;
}

export function encodeKerberosGssApReq(apReq: Uint8Array): Uint8Array {
  requireGss(apReq instanceof Uint8Array && apReq.length > 0 && apReq.length <= 60_000
    && apReq[0] === 0x6e, 'Kerberos GSS AP-REQ message is invalid.');
  const value = new Uint8Array(TOKEN_ID_AP_REQ.length + apReq.length);
  value.set(TOKEN_ID_AP_REQ);
  value.set(apReq, TOKEN_ID_AP_REQ.length);
  const content = new Uint8Array(derObjectIdentifier(KERBEROS_V5_OID).length + value.length);
  const oid = derObjectIdentifier(KERBEROS_V5_OID);
  content.set(oid);
  content.set(value, oid.length);
  return derTlv(0x60, content);
}

export function encodeKerberosGssApRep(apRep: Uint8Array): Uint8Array {
  requireGss(apRep instanceof Uint8Array && apRep.length > 0 && apRep.length <= 60_000
    && apRep[0] === 0x6f, 'Kerberos GSS AP-REP message is invalid.');
  const value = new Uint8Array(TOKEN_ID_AP_REP.length + apRep.length);
  value.set(TOKEN_ID_AP_REP);
  value.set(apRep, TOKEN_ID_AP_REP.length);
  const oid = derObjectIdentifier(KERBEROS_V5_OID);
  const content = new Uint8Array(oid.length + value.length);
  content.set(oid);
  content.set(value, oid.length);
  return derTlv(0x60, content);
}

export function decodeKerberosGssApRep(data: Uint8Array): Uint8Array {
  requireGss(data instanceof Uint8Array && data.length >= 8 && data.length <= MAX_GSS_TOKEN_LENGTH,
    'Kerberos GSS AP-REP token is outside the supported size.');
  const message = new KerberosDerReader(data);
  const application = message.readApplication(0);
  message.finish();
  requireGss(application.readObjectIdentifier() === KERBEROS_V5_OID,
    'The GSS mechanism token is not Kerberos V5.');
  const tokenId = application.readBytes(2);
  requireGss(tokenId[0] === TOKEN_ID_AP_REP[0] && tokenId[1] === TOKEN_ID_AP_REP[1],
    'The Kerberos GSS mechanism token is not an AP-REP token.');
  const apRep = application.readBytes(application.remaining);
  application.finish();
  requireGss(apRep.length > 0 && apRep[0] === 0x6f, 'The Kerberos GSS token does not contain a KRB-AP-REP.');
  return apRep;
}

export function encodeSpnegoInitialToken(apReq: Uint8Array): Uint8Array {
  const mechanismToken = encodeKerberosGssApReq(apReq);
  const negotiation = derExplicit(0, derSequence(
    derExplicit(0, derSequence(derObjectIdentifier(KERBEROS_V5_OID))),
    derExplicit(2, derOctetString(mechanismToken))
  ));
  const oid = derObjectIdentifier(SPNEGO_OID);
  const content = new Uint8Array(oid.length + negotiation.length);
  content.set(oid);
  content.set(negotiation, oid.length);
  return derTlv(0x60, content);
}

/**
 * RFC 4178 NegTokenResp for a single-round Kerberos acceptor which completed
 * authentication without AP-REP or a GSS continuation token.
 */
export function encodeSpnegoAcceptCompleted(): Uint8Array {
  const state = derExplicit(0, derTlv(0x0a, Uint8Array.of(0)));
  const mechanism = derExplicit(1, derObjectIdentifier(KERBEROS_V5_OID));
  return derExplicit(1, derSequence(state, mechanism));
}

export function decodeKerberosGssApReq(data: Uint8Array): Uint8Array {
  requireGss(data instanceof Uint8Array && data.length >= 8 && data.length <= MAX_GSS_TOKEN_LENGTH,
    'Kerberos GSS mechanism token is outside the supported size.');
  const message = new KerberosDerReader(data);
  const application = message.readApplication(0);
  message.finish();
  const mechanismOid = application.readObjectIdentifier();
  requireGss(mechanismOid === KERBEROS_V5_OID, 'The GSS mechanism token is not Kerberos V5.');
  const tokenId = application.readBytes(2);
  requireGss(tokenId[0] === TOKEN_ID_AP_REQ[0] && tokenId[1] === TOKEN_ID_AP_REQ[1],
    'The Kerberos GSS mechanism token is not an AP-REQ token.');
  const apReq = application.readBytes(application.remaining);
  application.finish();
  requireGss(apReq.length > 0 && apReq[0] === 0x6e, 'The Kerberos GSS token does not contain a KRB-AP-REQ.');
  return apReq;
}

export function decodeSpnegoInitialToken(data: Uint8Array): KerberosSpnegoInitialToken {
  requireGss(data instanceof Uint8Array && data.length >= 1 && data.length <= MAX_GSS_TOKEN_LENGTH,
    'SPNEGO initial token is outside the supported size.');
  const message = new KerberosDerReader(data);
  const application = message.readApplication(0);
  message.finish();
  const mechanismOid = application.readObjectIdentifier();
  requireGss(mechanismOid === SPNEGO_OID, 'The GSS token does not use the SPNEGO mechanism.');
  const choice = application.readExplicit(0);
  application.finish();
  const sequence = choice.readSequence();
  choice.finish();

  const mechanisms = readExplicit(sequence, 0, value => {
    const list = value.readSequence();
    const result: string[] = [];
    while (!list.done) {
      requireGss(result.length < MAX_MECHANISMS, 'SPNEGO offers too many mechanisms.');
      result.push(list.readObjectIdentifier());
    }
    list.finish();
    return result;
  });
  requireGss(mechanisms.length > 0 && mechanisms[0] === KERBEROS_V5_OID,
    'SPNEGO must offer Kerberos V5 as its preferred mechanism.');

  if (sequence.peekTag() === 0xa1) {
    const flags = readExplicit(sequence, 1, value => value.readBitString());
    requireGss(flags.unusedBits >= 0 && flags.unusedBits <= 7
      && (flags.value.length > 0 || flags.unusedBits === 0),
      'SPNEGO request flags BIT STRING is malformed.');
    const bitCount = flags.value.length * 8 - flags.unusedBits;
    requireGss(bitCount <= 32, 'SPNEGO request flags exceed the supported size.');
    let requestedFlags = 0;
    for (let index = 0; index < Math.min(bitCount, 32); index += 1) {
      if ((flags.value[Math.floor(index / 8)] & (0x80 >>> (index % 8))) !== 0) {
        requestedFlags |= 1 << index;
      }
    }
    requireGss((requestedFlags & ~0x0c) === 0,
      'SPNEGO requested delegation, mutual authentication or per-message GSS protection not supported by this HTTP profile.');
  }
  const mechanismToken = sequence.peekTag() === 0xa2
    ? readExplicit(sequence, 2, value => value.readOctetString())
    : null;
  if (sequence.peekTag() === 0xa3) {
    const mic = readExplicit(sequence, 3, value => value.readOctetString());
    requireGss(mic.length === 0, 'SPNEGO mechanism-list MIC verification is not supported.');
  }
  sequence.finish();
  requireGss(!!mechanismToken, 'SPNEGO NegTokenInit is missing its Kerberos mechanism token.');
  return {
    mechanismOid: KERBEROS_V5_OID,
    apReq: decodeKerberosGssApReq(mechanismToken)
  };
}
