import { describe, expect, it } from 'vitest';
import {
  decodePac,
  decodePacSignatureData,
  decodeWindowsSid,
  decodePacClientInfo,
  decodePacLogonInfo,
  decodePacRequestorSid,
  encodePac,
  buildPacForTicket,
  verifyPacForTicket,
  signPac,
  signPacTgt,
  verifyPacTgtSignatures,
  verifyPacSignatures,
  encodePacAuthorizationData,
  decodePacAuthorizationData,
  encodePacClientInfo,
  encodePacLogonInfo,
  encodePacRequestorSid,
  encodePacSignatureData,
  encodeWindowsSid,
  fileTimeFromDate,
  PAC_BUFFER_TYPE,
  type PacLogonInfo
} from './KerberosPac';

const sid = 'S-1-5-21-111-222-333-1104';
const domainSid = 'S-1-5-21-111-222-333';
const now = new Date('2026-12-13T09:00:00.000Z');

const logonInfo: PacLogonInfo = {
  logonTime: fileTimeFromDate(now),
  logoffTime: 0x7fffffffffffffffn,
  kickOffTime: 0x7fffffffffffffffn,
  passwordLastSet: fileTimeFromDate(new Date('2026-12-01T00:00:00.000Z')),
  passwordCanChange: 0n,
  passwordMustChange: 0x7fffffffffffffffn,
  effectiveName: 'alice',
  fullName: 'Alice Example',
  logonScript: '',
  profilePath: '',
  homeDirectory: '',
  homeDirectoryDrive: '',
  logonCount: 4,
  badPasswordCount: 0,
  userId: 1104,
  primaryGroupId: 513,
  groupIds: [
    { relativeId: 513, attributes: 7 },
    { relativeId: 512, attributes: 7 }
  ],
  userFlags: 0x20,
  userSessionKey: new Uint8Array(16),
  logonServer: 'DC01',
  logonDomainName: 'CORP',
  logonDomainId: domainSid,
  userAccountControl: 512,
  subAuthStatus: 0,
  lastSuccessfulILogon: 0n,
  lastFailedILogon: 0n,
  failedILogonCount: 0,
  extraSids: [{ sid: 'S-1-18-1', attributes: 7 }]
};

describe('MS-PAC buffer and NDR32 serialization', () => {
  it('encodes Windows SID authority and subauthorities in their specified byte order', () => {
    const encoded = encodeWindowsSid(sid);
    expect(decodeWindowsSid(encoded)).toBe(sid);
    expect([...encoded.slice(0, 8)]).toEqual([1, 5, 0, 0, 0, 0, 0, 5]);
    const view = new DataView(encoded.buffer, encoded.byteOffset, encoded.byteLength);
    expect(view.getUint32(8, true)).toBe(21);
    expect(view.getUint32(12, true)).toBe(111);
    expect(view.getUint32(16, true)).toBe(222);
    expect(view.getUint32(20, true)).toBe(333);
    expect(view.getUint32(24, true)).toBe(1104);
  });

  it('writes the Type Serialization 1 header and a bounded KERB_VALIDATION_INFO referent graph', () => {
    const encoded = encodePacLogonInfo(logonInfo);
    expect([...encoded.slice(0, 8)]).toEqual([1, 0x10, 8, 0, 0xcc, 0xcc, 0xcc, 0xcc]);
    const view = new DataView(encoded.buffer, encoded.byteOffset, encoded.byteLength);
    expect(view.getUint32(8, true)).toBe(encoded.length - 16);
    expect(view.getUint32(16, true)).toBe(0x00020000);

    // Six RPC_UNICODE_STRING descriptors and the GroupIds pointer all use
    // distinct non-null NDR referents when their values are present.
    const pointers = [
      view.getUint32(72, true), view.getUint32(80, true),
      view.getUint32(132, true), view.getUint32(160, true),
      view.getUint32(168, true), view.getUint32(172, true)
    ];
    expect(pointers.every(value => value !== 0)).toBe(true);
    expect(new Set(pointers).size).toBe(pointers.length);
    // KERB_VALIDATION_INFO has one Reserved3 ULONG followed by SidCount
    // and its pointer; ResourceGroupDomainSid / ResourceGroupIds are null.
    expect(view.getUint32(212, true)).toBe(0);
    expect(view.getUint32(216, true)).toBe(1);
    expect(view.getUint32(220, true)).not.toBe(0);
    expect(view.getUint32(224, true)).toBe(0);
    expect(view.getUint32(228, true)).toBe(0);
    expect(view.getUint32(232, true)).toBe(0);
    expect(encoded.length).toBeLessThan(16_384);
  });

  it('decodes the NDR32 KERB_VALIDATION_INFO referent graph and account identity', () => {
    const encoded = encodePacLogonInfo(logonInfo);
    const ndrView = new DataView(encoded.buffer, encoded.byteOffset, encoded.byteLength);
    expect(Array.from(encoded.subarray(0, 8))).toEqual([1, 0x10, 8, 0, 0xcc, 0xcc, 0xcc, 0xcc]);
    expect(ndrView.getUint32(8, true)).toBe(encoded.length - 16);
    expect(ndrView.getUint32(12, true)).toBe(0);
    expect(ndrView.getUint32(16, true)).toBe(0x00020000);
    const decoded = decodePacLogonInfo(encoded);
    expect(decoded).toMatchObject({
      accountName: 'alice',
      fullName: 'Alice Example',
      logonServer: 'DC01',
      domainNetbiosName: 'CORP',
      domainSid,
      userId: 1104,
      primaryGroupId: 513,
      groupIds: [
        { relativeId: 513, attributes: 7 },
        { relativeId: 512, attributes: 7 }
      ],
      userAccountControl: 512,
      extraSids: [{ sid: 'S-1-18-1', attributes: 7 }],
      resourceGroupIds: []
    });
    expect(decoded.logonTime.getTime()).toBe(now.getTime());
    expect(decoded.logoffTime).toBe(0x7fffffffffffffffn);
    expect(decoded.passwordLastSet).toBe(fileTimeFromDate(new Date('2026-12-01T00:00:00.000Z')));
  });

  it('rejects truncated NDR data and duplicate unique-pointer referents', () => {
    const encoded = encodePacLogonInfo(logonInfo);
    expect(() => decodePacLogonInfo(encoded.slice(0, -1))).toThrow(/length|truncated/i);
    const duplicatePointer = encoded.slice();
    const view = new DataView(duplicatePointer.buffer, duplicatePointer.byteOffset, duplicatePointer.byteLength);
    view.setUint32(80, view.getUint32(72, true), true);
    expect(() => decodePacLogonInfo(duplicatePointer)).toThrow(/duplicate/i);
  });

  it('encodes PAC_CLIENT_INFO and PAC_REQUESTOR_SID', () => {
    const client = encodePacClientInfo(fileTimeFromDate(now), 'alice');
    const view = new DataView(client.buffer, client.byteOffset, client.byteLength);
    expect(view.getBigUint64(0, true)).toBe(fileTimeFromDate(now));
    expect(view.getUint16(8, true)).toBe(10);
    expect(new TextDecoder('utf-16le').decode(client.slice(10))).toBe('alice');
    expect(decodePacClientInfo(client)).toEqual({ clientId: fileTimeFromDate(now), accountName: 'alice' });
    expect(encodePacRequestorSid(sid)).toEqual(encodeWindowsSid(sid));
    expect(decodePacRequestorSid(encodePacRequestorSid(sid))).toBe(sid);
  });

  it('packs PAC_INFO_BUFFER entries at 8-byte aligned offsets and round-trips them', () => {
    const buffers = [
      { type: PAC_BUFFER_TYPE.LOGON_INFO, data: encodePacLogonInfo(logonInfo) },
      { type: PAC_BUFFER_TYPE.CLIENT_INFO, data: encodePacClientInfo(fileTimeFromDate(now), 'alice') },
      { type: PAC_BUFFER_TYPE.REQUESTOR_SID, data: encodePacRequestorSid(sid) }
    ];
    const encoded = encodePac(buffers);
    const view = new DataView(encoded.buffer, encoded.byteOffset, encoded.byteLength);
    expect(view.getUint32(0, true)).toBe(3);
    expect(view.getUint32(4, true)).toBe(0);
    for (let index = 0; index < 3; index += 1) {
      expect(view.getBigUint64(8 + index * 16 + 8, true) % 8n).toBe(0n);
    }
    const decoded = decodePac(encoded);
    expect(decoded.map(buffer => buffer.type)).toEqual([
      PAC_BUFFER_TYPE.LOGON_INFO, PAC_BUFFER_TYPE.CLIENT_INFO, PAC_BUFFER_TYPE.REQUESTOR_SID
    ]);
    expect(decoded[0].data).toEqual(buffers[0].data);
    expect(decoded[1].data).toEqual(buffers[1].data);
    expect(decoded[2].data).toEqual(buffers[2].data);
  });

  it('wraps AD-WIN2K-PAC in AD-IF-RELEVANT AuthorizationData', () => {
    const pac = encodePac([
      { type: PAC_BUFFER_TYPE.CLIENT_INFO, data: encodePacClientInfo(fileTimeFromDate(now), 'alice') },
      { type: PAC_BUFFER_TYPE.REQUESTOR_SID, data: encodePacRequestorSid(sid) }
    ]);
    const wrapped = encodePacAuthorizationData(pac);
    expect(wrapped).toHaveLength(1);
    expect(wrapped[0].type).toBe(1);
    expect(decodePacAuthorizationData(wrapped)).toEqual(pac);
    expect(decodePacAuthorizationData([{ type: 2, data: Uint8Array.of(1) }])).toBeNull();
  });

  it('builds a signed PAC and binds its requestor SID to the ticket client', async () => {
    const serviceKey = new Uint8Array(16).fill(0x11);
    const krbtgtKey = new Uint8Array(32).fill(0x22);
    const checksumInput = Uint8Array.of(0x30, 0x00);
    const pac = await buildPacForTicket(
      logonInfo, fileTimeFromDate(now), 'alice', sid,
      { serviceKey, krbtgtKey }, checksumInput
    );
    expect(await verifyPacForTicket(pac, sid, { serviceKey, krbtgtKey }, checksumInput)).toBe(true);
    expect(await verifyPacForTicket(pac, 'S-1-5-21-111-222-333-1105',
      { serviceKey, krbtgtKey }, checksumInput)).toBe(false);
    serviceKey.fill(0);
    krbtgtKey.fill(0);
  });

  it('encodes and decodes AES PAC signature data', () => {
    const signature = new Uint8Array(12).map((_, index) => index + 1);
    for (const signatureType of [15, 16]) {
      const encoded = encodePacSignatureData(signatureType, signature);
      expect(decodePacSignatureData(encoded)).toEqual({ signatureType, signature });
    }
  });

  it('signs PAC buffers with separate service and KDC AES keys and rejects tampering', async () => {
    const serviceKey = new Uint8Array(32).fill(0x31);
    const krbtgtKey = new Uint8Array(32).fill(0x52);
    const ticketChecksumInput = Uint8Array.from([0x30, 0x04, 0x00, 0x01]);
    const baseBuffers = [
      { type: PAC_BUFFER_TYPE.LOGON_INFO, data: encodePacLogonInfo(logonInfo) },
      { type: PAC_BUFFER_TYPE.CLIENT_INFO, data: encodePacClientInfo(fileTimeFromDate(now), 'alice') },
      { type: PAC_BUFFER_TYPE.REQUESTOR_SID, data: encodePacRequestorSid(sid) }
    ];
    const signed = await signPac(baseBuffers, { serviceKey, krbtgtKey }, ticketChecksumInput);
    expect(decodePac(signed).map(buffer => buffer.type)).toEqual([
      PAC_BUFFER_TYPE.LOGON_INFO,
      PAC_BUFFER_TYPE.SERVER_CHECKSUM,
      PAC_BUFFER_TYPE.KDC_CHECKSUM,
      PAC_BUFFER_TYPE.CLIENT_INFO,
      PAC_BUFFER_TYPE.TICKET_CHECKSUM,
      PAC_BUFFER_TYPE.REQUESTOR_SID,
      PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM
    ]);
    expect(await verifyPacSignatures(signed, { serviceKey, krbtgtKey }, ticketChecksumInput)).toBe(true);

    const tampered = signed.slice();
    const clientRange = new DataView(tampered.buffer, tampered.byteOffset, tampered.byteLength);
    const count = clientRange.getUint32(0, true);
    let clientOffset = -1;
    for (let index = 0; index < count; index += 1) {
      const entry = 8 + index * 16;
      if (clientRange.getUint32(entry, true) === PAC_BUFFER_TYPE.CLIENT_INFO) {
        clientOffset = Number(clientRange.getBigUint64(entry + 8, true));
      }
    }
    expect(clientOffset).toBeGreaterThan(0);
    tampered[clientOffset + 10] ^= 0x01;
    expect(await verifyPacSignatures(tampered, { serviceKey, krbtgtKey }, ticketChecksumInput)).toBe(false);
    serviceKey.fill(0);
    krbtgtKey.fill(0);
  });

  it('signs and verifies a TGT PAC with only the krbtgt server and KDC checksums', async () => {
    const krbtgtKey = new Uint8Array(32).fill(0x5a);
    const baseBuffers = [
      { type: PAC_BUFFER_TYPE.LOGON_INFO, data: encodePacLogonInfo(logonInfo) },
      { type: PAC_BUFFER_TYPE.CLIENT_INFO, data: encodePacClientInfo(fileTimeFromDate(now), 'alice') },
      { type: PAC_BUFFER_TYPE.REQUESTOR_SID, data: encodePacRequestorSid(sid) }
    ];
    const pac = await signPacTgt(baseBuffers, krbtgtKey);
    expect(decodePac(pac).map(buffer => buffer.type)).toEqual([
      PAC_BUFFER_TYPE.LOGON_INFO,
      PAC_BUFFER_TYPE.SERVER_CHECKSUM,
      PAC_BUFFER_TYPE.KDC_CHECKSUM,
      PAC_BUFFER_TYPE.CLIENT_INFO,
      PAC_BUFFER_TYPE.REQUESTOR_SID
    ]);
    expect(await verifyPacTgtSignatures(pac, krbtgtKey)).toBe(true);
    const tampered = pac.slice();
    const clientOffset = decodePac(tampered).find(buffer => buffer.type === PAC_BUFFER_TYPE.CLIENT_INFO);
    expect(clientOffset).toBeDefined();
    if (clientOffset) {
      const view = new DataView(tampered.buffer, tampered.byteOffset, tampered.byteLength);
      for (let index = 0; index < view.getUint32(0, true); index += 1) {
        const entry = 8 + index * 16;
        if (view.getUint32(entry, true) === PAC_BUFFER_TYPE.CLIENT_INFO) {
          tampered[Number(view.getBigUint64(entry + 8, true)) + 10] ^= 0x01;
        }
      }
    }
    expect(await verifyPacTgtSignatures(tampered, krbtgtKey)).toBe(false);
    krbtgtKey.fill(0);
  });

  it('rejects duplicate buffer types, unsupported signature lengths and invalid PAC offsets', () => {
    const buffer = { type: PAC_BUFFER_TYPE.CLIENT_INFO, data: Uint8Array.of(1, 2, 3) };
    expect(() => encodePac([buffer, buffer])).toThrow(/duplicate/i);
    expect(() => encodePacSignatureData(16, new Uint8Array(16))).toThrow(/12 octets/i);
    const encoded = encodePac([buffer, { type: PAC_BUFFER_TYPE.REQUESTOR_SID, data: encodeWindowsSid(sid) }]);
    const corrupted = encoded.slice();
    new DataView(corrupted.buffer).setBigUint64(8 + 16 + 8, 8n, true);
    expect(() => decodePac(corrupted)).toThrow(/offset|alignment/i);
  });
});
