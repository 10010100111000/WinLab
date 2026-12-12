import { describe, expect, it } from 'vitest';
import {
  KerberosDerReader,
  derApplication,
  derBitString,
  derExplicit,
  derGeneralString,
  derGeneralizedTime,
  derInteger,
  derOctetString,
  derSequence,
  decodeSingleDerElement
} from './KerberosDer';
import {
  decodeAsReq,
  decodeAuthorizationData,
  decodeEncTicketPart,
  decodeEncryptedData,
  decodeKrbError,
  decodeMethodData,
  decodePaEncTsEnc,
  encodeAsRep,
  encodeAuthorizationData,
  encodeEncAsRepPart,
  encodeEncTicketPart,
  encodeEncryptedData,
  encodeEtypeInfo2PaData,
  encodeKrbError,
  encodeMethodData,
  encodePaEncTsEnc,
  encodePrincipalName,
  encodeTicket,
  kerberosFlags,
  type KerberosPrincipalName
} from './KerberosWire';

const alice: KerberosPrincipalName = { nameType: 1, nameString: ['alice'] };
const krbtgt: KerberosPrincipalName = { nameType: 2, nameString: ['krbtgt', 'CORP.EXAMPLE.TEST'] };
const now = new Date('2026-12-13T09:00:00.000Z');
const etypes = [18, 17] as const;

describe('RFC 4120 Kerberos wire structures', () => {
  it('decodes an AS-REQ with PA-ENC-TIMESTAMP and a bounded KDC-REQ-BODY', () => {
    const timestamp = encodePaEncTsEnc(now, 123456);
    const encryptedTimestamp = encodeEncryptedData({
      etype: 18, cipher: Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28])
    });
    const padata = derSequence(derSequence(
      derExplicit(1, derInteger(2)),
      derExplicit(2, derOctetString(encryptedTimestamp))
    ));
    const body = derSequence(
      derExplicit(0, derBitString(new Uint8Array(4))),
      derExplicit(1, encodePrincipalName(alice)),
      derExplicit(2, derGeneralString('CORP.EXAMPLE.TEST')),
      derExplicit(3, encodePrincipalName(krbtgt)),
      derExplicit(5, derGeneralizedTime(new Date('2026-12-13T10:00:00.000Z'))),
      derExplicit(7, derInteger(0x12345678)),
      derExplicit(8, derSequence(...etypes.map(derInteger)))
    );
    const request = derApplication(10, derSequence(
      derExplicit(1, derInteger(5)),
      derExplicit(2, derInteger(10)),
      derExplicit(3, padata),
      derExplicit(4, body)
    ));
    const decoded = decodeAsReq(request);
    expect(decoded).toMatchObject({
      pvno: 5, msgType: 10, realm: 'CORP.EXAMPLE.TEST',
      cname: alice, sname: krbtgt, nonce: 0x12345678, etypes: [18, 17]
    });
    expect(decoded.padata).toHaveLength(1);
    expect(decoded.padata[0].type).toBe(2);
    const encrypted = decodeEncryptedData(decoded.padata[0].value);
    expect(encrypted.etype).toBe(18);
    expect(encrypted.cipher.length).toBe(28);
    const ts = decodePaEncTsEnc(timestamp);
    expect(ts).toEqual({ timestamp: now, microseconds: 123456 });
  });

  it('rejects an AS-REQ with the wrong application tag, message type or missing cname', () => {
    const minimalBody = derSequence(
      derExplicit(0, derBitString(new Uint8Array(4))),
      derExplicit(2, derGeneralString('CORP.EXAMPLE.TEST')),
      derExplicit(5, derGeneralizedTime(now)),
      derExplicit(7, derInteger(7)),
      derExplicit(8, derSequence(derInteger(18)))
    );
    const wrongType = derApplication(10, derSequence(
      derExplicit(1, derInteger(5)),
      derExplicit(2, derInteger(12)),
      derExplicit(4, minimalBody)
    ));
    expect(() => decodeAsReq(wrongType)).toThrow(/message type/i);
    const missingCname = derApplication(10, derSequence(
      derExplicit(1, derInteger(5)),
      derExplicit(2, derInteger(10)),
      derExplicit(4, minimalBody)
    ));
    expect(() => decodeAsReq(missingCname)).toThrow(/cname/i);
    expect(() => decodeAsReq(derApplication(12, new Uint8Array()))).toThrow();
  });

  it('encodes KRB-ERROR with ETYPE-INFO2 pre-authentication hints', () => {
    const salt = 'CORP.EXAMPLE.TESTalice';
    const s2kparams = Uint8Array.of(0x00, 0x00, 0x10, 0x00);
    const hint = encodeEtypeInfo2PaData(etypes.map(etype => ({ etype, salt, s2kparams })));
    const methodData = encodeMethodData([hint]);
    const error = encodeKrbError({
      stime: now, susec: 0, errorCode: 25, realm: 'CORP.EXAMPLE.TEST',
      sname: krbtgt, text: 'Additional pre-authentication required', eData: methodData
    });
    const decoded = decodeKrbError(error);
    expect(decoded).toMatchObject({
      errorCode: 25, realm: 'CORP.EXAMPLE.TEST', sname: krbtgt,
      text: 'Additional pre-authentication required'
    });
    const entries = decodeMethodData(decoded.eData!);
    expect(entries).toHaveLength(1);
    expect(entries[0].type).toBe(19);
    const infoReader = new KerberosDerReader(entries[0].value);
    const info = infoReader.readSequence();
    const decodedHints = [];
    while (!info.done) {
      const entry = info.readSequence();
      const etype = entry.readExplicit(0).readInt32();
      const entrySalt = entry.readExplicit(1).readGeneralString();
      const params = entry.readExplicit(2).readOctetString();
      entry.finish();
      decodedHints.push({ etype, salt: entrySalt, params });
    }
    info.finish();
    infoReader.finish();
    expect(decodedHints.map(item => ({ etype: item.etype, salt: item.salt })))
      .toEqual([{ etype: 18, salt }, { etype: 17, salt }]);
    expect(decodedHints[0].params).toEqual(s2kparams);
  });

  it('encodes AS-REP, TGT and encrypted ticket parts using the RFC application tags', () => {
    const sessionKey = { etype: 18, value: new Uint8Array(32).fill(0x44) };
    const flags = kerberosFlags(1, 8, 9, 10, 12);
    const ticketPart = encodeEncTicketPart({
      flags, key: sessionKey, crealm: 'CORP.EXAMPLE.TEST', cname: alice,
      authtime: now, starttime: now, endtime: new Date('2026-12-13T19:00:00.000Z'),
      renewTill: new Date('2026-12-20T09:00:00.000Z')
    });
    expect(decodeSingleDerElement(ticketPart).tag).toBe(0x63);

    const ticket = {
      realm: 'CORP.EXAMPLE.TEST',
      sname: krbtgt,
      encryptedPart: { etype: 18, kvno: 2, cipher: new Uint8Array(64).fill(0x55) }
    };
    expect(decodeSingleDerElement(encodeTicket(ticket)).tag).toBe(0x61);

    const encAsRepPart = encodeEncAsRepPart({
      key: sessionKey, nonce: 0x12345678, flags, authtime: now, starttime: now,
      endtime: new Date('2026-12-13T19:00:00.000Z'),
      renewTill: new Date('2026-12-20T09:00:00.000Z'),
      srealm: 'CORP.EXAMPLE.TEST', sname: krbtgt
    });
    expect(decodeSingleDerElement(encAsRepPart).tag).toBe(0x79);
    const reply = encodeAsRep({
      crealm: 'CORP.EXAMPLE.TEST', cname: alice, ticket,
      encryptedPart: { etype: 18, kvno: 1, cipher: new Uint8Array(80).fill(0x66) }
    });
    expect(decodeSingleDerElement(reply).tag).toBe(0x6b);
  });

  it('encodes AuthorizationData inside EncTicketPart and decodes nested AD-IF-RELEVANT data', () => {
    const pac = Uint8Array.of(0x50, 0x41, 0x43, 0x01);
    const inner = encodeAuthorizationData([{ type: 128, data: pac }]);
    const authorizationData = [{ type: 1, data: inner }];
    const encoded = encodeEncTicketPart({
      flags: kerberosFlags(10, 12),
      key: { etype: 18, value: new Uint8Array(32).fill(0x44) },
      crealm: 'CORP.EXAMPLE.TEST',
      cname: alice,
      authtime: now,
      starttime: now,
      endtime: new Date('2026-12-13T19:00:00.000Z'),
      authorizationData
    });
    const decoded = decodeEncTicketPart(encoded);
    expect(decoded.authorizationData).toEqual(authorizationData);
    expect(decodeAuthorizationData(decoded.authorizationData![0].data)).toEqual([{ type: 128, data: pac }]);
  });

  it('uses the standard Kerberos bit positions for ticket flags', () => {
    expect(kerberosFlags(1, 8, 9, 10, 12)).toEqual(Uint8Array.of(0x40, 0xe8, 0x00, 0x00));
  });
});
