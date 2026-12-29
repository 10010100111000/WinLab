import { describe, expect, it } from 'vitest';
import {
  KerberosDerError,
  derApplication,
  derExplicit,
  derObjectIdentifier,
  derOctetString,
  derSequence,
  derTlv
} from './KerberosDer';
import {
  decodeKerberosGssApRep,
  decodeKerberosGssApReq,
  decodeSpnegoInitialToken,
  encodeKerberosGssApRep,
  encodeKerberosGssApReq,
  encodeSpnegoInitialToken,
  KERBEROS_V5_OID,
  SPNEGO_OID
} from './KerberosGssWire';

const apReq = Uint8Array.of(0x6e, 0x00);

describe('RFC 4178 SPNEGO and RFC 4121 Kerberos GSS token framing', () => {
  it('round-trips a SPNEGO NegTokenInit containing a Kerberos GSS AP-REQ', () => {
    const token = encodeSpnegoInitialToken(apReq);
    const decoded = decodeSpnegoInitialToken(token);
    expect(decoded).toEqual({ mechanismOid: KERBEROS_V5_OID, apReq });
    expect(decodeKerberosGssApReq(encodeKerberosGssApReq(apReq))).toEqual(apReq);
  });

  it('round-trips a Kerberos GSS AP-REP token independently of the AP-REQ token', () => {
    const apRep = Uint8Array.of(0x6f, 0x01, 0x02, 0x03);
    const token = encodeKerberosGssApRep(apRep);
    expect(decodeKerberosGssApRep(token)).toEqual(apRep);
    const wrongId = token.slice();
    wrongId[wrongId.length - apRep.length - 2] = 0x01;
    expect(() => decodeKerberosGssApRep(wrongId)).toThrow(KerberosDerError);
  });

  it('rejects a non-SPNEGO outer mechanism and a non-Kerberos inner mechanism', () => {
    const wrongOuter = derApplication(0, derObjectIdentifier(KERBEROS_V5_OID));
    expect(() => decodeSpnegoInitialToken(wrongOuter)).toThrow(KerberosDerError);

    const inner = derApplication(0, derSequence(
      derObjectIdentifier('1.2.3.4'),
      derTlv(0x04, Uint8Array.of(0x01, 0x00, 0x6e, 0x00))
    ));
    expect(() => decodeKerberosGssApReq(inner)).toThrow(KerberosDerError);
  });

  it('rejects wrong GSS token identifiers and non-AP-REQ Kerberos messages', () => {
    const wrongTokenId = derTlv(0x60, Uint8Array.from([
      ...derObjectIdentifier(KERBEROS_V5_OID),
      0x02, 0x00, 0x6e, 0x00
    ]));
    expect(() => decodeKerberosGssApReq(wrongTokenId)).toThrow(KerberosDerError);

    const wrongMessage = derTlv(0x60, Uint8Array.from([
      ...derObjectIdentifier(KERBEROS_V5_OID),
      0x01, 0x00, 0x6d, 0x00
    ]));
    expect(() => decodeKerberosGssApReq(wrongMessage)).toThrow(KerberosDerError);
  });

  it('requires Kerberos to be the preferred SPNEGO mechanism and rejects MIC tokens', () => {
    const nonKerberosFirst = derTlv(0x60, Uint8Array.from([
      ...derObjectIdentifier(SPNEGO_OID),
      ...derExplicit(0, derSequence(
        derExplicit(0, derSequence(derObjectIdentifier('1.3.6.1.4.1.311.2.2.10'))),
        derExplicit(2, derOctetString(encodeKerberosGssApReq(apReq)))
      ))
    ]));
    expect(() => decodeSpnegoInitialToken(nonKerberosFirst)).toThrow(KerberosDerError);

    const withMic = derTlv(0x60, Uint8Array.from([
      ...derObjectIdentifier(SPNEGO_OID),
      ...derExplicit(0, derSequence(
        derExplicit(0, derSequence(derObjectIdentifier(KERBEROS_V5_OID))),
        derExplicit(2, derOctetString(encodeKerberosGssApReq(apReq))),
        derExplicit(3, derOctetString(Uint8Array.of(0x01)))
      ))
    ]));
    expect(() => decodeSpnegoInitialToken(withMic)).toThrow(/MIC/);
  });
});
