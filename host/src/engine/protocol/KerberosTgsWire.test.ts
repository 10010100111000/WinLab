import { describe, expect, it } from 'vitest';
import { decodeSingleDerElement, derApplication, derSequence } from './KerberosDer';
import {
  decodeAuthenticator,
  decodeApReq,
  decodeApRep,
  decodeEncApRepPart,
  decodeEncTgsRepPart,
  decodePaForUser,
  decodeTgsRep,
  decodeTgsReq,
  encodeAuthenticator,
  encodeApReq,
  encodeApRep,
  encodeEncApRepPart,
  encodeEncTgsRepPart,
  encodeKdcReqBody,
  encodePaForUser,
  encodeTgsRep,
  encodeTgsReq,
  paForUserChecksumInput,
  type KerberosKdcReqBody
} from './KerberosTgsWire';
import type { KerberosTicket } from './KerberosWire';

const realm = 'CORP.EXAMPLE.TEST';
const alice = { nameType: 1, nameString: ['alice'] };
const service = { nameType: 2, nameString: ['HTTP', 'web.corp.example.test'] };
const krbtgt = { nameType: 2, nameString: ['krbtgt', realm] };
const now = new Date('2026-12-13T09:00:00.000Z');
const key = { etype: 18, value: new Uint8Array(32).fill(0x44) };
const tgt: KerberosTicket = {
  realm,
  sname: krbtgt,
  encryptedPart: { etype: 18, kvno: 1, cipher: new Uint8Array(64).fill(0x55) }
};

const body: KerberosKdcReqBody = {
  kdcOptions: new Uint8Array(4),
  cname: alice,
  realm,
  sname: service,
  till: new Date('2026-12-13T19:00:00.000Z'),
  nonce: 0x12345678,
  etypes: [18, 17]
};

describe('RFC 4120 Kerberos TGS wire structures', () => {
  it('round-trips an Authenticator with a keyed checksum, subkey and sequence number', () => {
    const authenticator = {
      crealm: realm,
      cname: alice,
      checksum: { type: 16, value: new Uint8Array(12).fill(0x11) },
      cusec: 123456,
      ctime: now,
      subkey: key,
      sequenceNumber: 0x12345678
    };
    const decoded = decodeAuthenticator(encodeAuthenticator(authenticator));
    expect(decoded).toEqual(authenticator);
  });

  it('round-trips AP-REQ with a TGT and encrypted Authenticator', () => {
    const apReq = {
      apOptions: new Uint8Array(4),
      ticket: tgt,
      authenticator: { etype: 18, cipher: new Uint8Array(64).fill(0x66) }
    };
    const encoded = encodeApReq(apReq);
    expect(decodeSingleDerElement(encoded).tag).toBe(0x6e);
    expect(decodeApReq(encoded)).toEqual(apReq);
  });

  it('round-trips AP-REP and EncAPRepPart with a negotiated acceptor subkey', () => {
    const part = {
      ctime: now,
      cusec: 654321,
      subkey: { etype: 18, value: new Uint8Array(32).fill(0x77) },
      sequenceNumber: 0x87654321
    };
    const decodedPart = decodeEncApRepPart(encodeEncApRepPart(part));
    expect(decodedPart).toEqual(part);
    const response = { encryptedPart: { etype: 18, kvno: 3, cipher: new Uint8Array(96).fill(0x55) } };
    const encoded = encodeApRep(response);
    expect(decodeSingleDerElement(encoded).tag).toBe(0x6f);
    expect(decodeApRep(encoded)).toEqual(response);
  });

  it('rejects malformed AP-REP versions and invalid EncAPRepPart sequence values', () => {
    expect(() => encodeEncApRepPart({ ctime: now, cusec: 1_000_000 })).toThrow(/microseconds/);
    expect(() => encodeEncApRepPart({ ctime: now, cusec: 0, sequenceNumber: 0x1_0000_0000 })).toThrow(/sequence/);
    expect(() => decodeApRep(derApplication(15, derSequence()))).toThrow();
  });

  it('round-trips TGS-REQ and exposes the exact DER KDC-REQ-BODY for checksum verification', () => {
    const apReq = encodeApReq({
      apOptions: new Uint8Array(4),
      ticket: tgt,
      authenticator: { etype: 18, cipher: new Uint8Array(64).fill(0x66) }
    });
    const request = { padata: [{ type: 1, value: apReq }], body };
    const encoded = encodeTgsReq(request);
    expect(decodeSingleDerElement(encoded).tag).toBe(0x6c);
    const decoded = decodeTgsReq(encoded);
    expect(decoded).toEqual(request);
    expect(encodeKdcReqBody(decoded.body)).toEqual(encodeKdcReqBody(body));
  });

  it('rejects malformed TGS requests without PA-TGS-REQ and unsupported KDC options lengths', () => {
    expect(() => encodeTgsReq({ padata: [{ type: 2, value: new Uint8Array() }], body }))
      .toThrow(/PA-TGS-REQ/);
    const wrongVersion = derApplication(12, derSequence());
    expect(() => decodeTgsReq(wrongVersion)).toThrow();
    expect(() => encodeTgsReq({
      padata: [{ type: 1, value: new Uint8Array([1]) }],
      body: { ...body, kdcOptions: new Uint8Array(3) }
    })).toThrow(/KDCOptions/);
  });

  it('round-trips TGS-REP and EncTGSRepPart with application tag 26', () => {
    const ticket = {
      realm,
      sname: service,
      encryptedPart: { etype: 18, kvno: 3, cipher: new Uint8Array(96).fill(0x77) }
    };
    const reply = {
      crealm: realm,
      cname: alice,
      ticket,
      encryptedPart: { etype: 18, cipher: new Uint8Array(80).fill(0x88) },
      padata: []
    };
    const encodedReply = encodeTgsRep(reply);
    expect(decodeSingleDerElement(encodedReply).tag).toBe(0x6d);
    expect(decodeTgsRep(encodedReply)).toEqual(reply);

    const flags = Uint8Array.of(0x00, 0x60, 0x00, 0x00);
    const part = {
      key,
      nonce: 0x12345678,
      flags,
      authtime: now,
      starttime: now,
      endtime: new Date('2026-12-13T19:00:00.000Z'),
      srealm: realm,
      sname: service
    };
    const encodedPart = encodeEncTgsRepPart(part);
    expect(decodeSingleDerElement(encodedPart).tag).toBe(0x7a);
    expect(decodeEncTgsRepPart(encodedPart)).toEqual(part);
  });

  it('rejects malformed Authenticator fields and replay-unsafe microseconds', () => {
    const encoded = encodeAuthenticator({
      crealm: realm, cname: alice, cusec: 123456, ctime: now
    });
    const decoded = decodeAuthenticator(encoded);
    expect(decoded.checksum).toBeUndefined();
    expect(() => encodeAuthenticator({
      crealm: realm, cname: alice, cusec: 1_000_000, ctime: now
    })).toThrow(/microseconds/);
  });

  it('round-trips PA-FOR-USER and builds S4UByteArray checksum input', () => {
    const paForUser = {
      userName: alice,
      userRealm: realm,
      cksum: { type: 16, value: new Uint8Array(12).fill(0xab) },
      authPackage: 'Kerberos'
    };
    const encoded = encodePaForUser(paForUser);
    expect(decodePaForUser(encoded)).toEqual(paForUser);
    const input = paForUserChecksumInput(alice, realm, 'Kerberos');
    expect(input.slice(0, 4)).toEqual(Uint8Array.of(1, 0, 0, 0));
    expect(new TextDecoder().decode(input.slice(4))).toBe('aliceCORP.EXAMPLE.TESTKerberos');
  });
});
