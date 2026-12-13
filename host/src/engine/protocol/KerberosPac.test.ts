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
  verifyPacServerSignature,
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

function appendU32(bytes: number[], value: number): void {
  bytes.push(value & 0xff, (value >>> 8) & 0xff, (value >>> 16) & 0xff, (value >>> 24) & 0xff);
}

function appendSidReferent(bytes: number[], sid: string): void {
  const encoded = encodeWindowsSid(sid);
  appendU32(bytes, encoded[1]);
  bytes.push(...encoded);
  while (bytes.length % 4 !== 0) bytes.push(0);
}

// This fixture deliberately does not call encodePacLogonInfo for the ExtraSids
// referent graph. It starts with a baseline KERB_VALIDATION_INFO, patches the
// structure's count / pointer fields, then writes the conformant array and
// nested RPC_SID referents independently from the production encoder.
function makeExtraSidsNdrFixture(includeResourceGroups = false): Uint8Array {
  const base = encodePacLogonInfo({
    ...logonInfo,
    userFlags: 0,
    extraSids: [],
    resourceGroupDomainSid: undefined,
    resourceGroupIds: []
  });
  const bytes = [...base];
  const patchU32 = (offset: number, value: number): void => {
    bytes[offset] = value & 0xff;
    bytes[offset + 1] = (value >>> 8) & 0xff;
    bytes[offset + 2] = (value >>> 16) & 0xff;
    bytes[offset + 3] = (value >>> 24) & 0xff;
  };
  patchU32(136, includeResourceGroups ? 0x220 : 0x20);
  patchU32(216, 2);
  patchU32(220, 0x0002002c);

  if (includeResourceGroups) {
    patchU32(224, 0x00020030);
    patchU32(228, 1);
    patchU32(232, 0x00020034);
  }

  // Deferred referent: conformant KERB_SID_AND_ATTRIBUTES array.
  appendU32(bytes, 2);
  appendU32(bytes, 0x00020038);
  appendU32(bytes, 7);
  appendU32(bytes, 0x0002003c);
  appendU32(bytes, 0x00000020);

  // Nested SID referents are emitted before the following sibling fields.
  appendSidReferent(bytes, 'S-1-5-21-444-555-666-519');
  appendSidReferent(bytes, 'S-1-5-21-777-888-999-1104');

  if (includeResourceGroups) {
    appendSidReferent(bytes, 'S-1-5-21-777-888-999');
    appendU32(bytes, 1);
    appendU32(bytes, 2001);
    appendU32(bytes, 7);
  }

  const result = Uint8Array.from(bytes);
  const resultView = new DataView(result.buffer, result.byteOffset, result.byteLength);
  resultView.setUint32(8, result.length - 16, true);
  return result;
}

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

  it('enforces KILE UserFlags D/H semantics and ignores reserved or unknown fields on receipt', () => {
    const encoded = encodePacLogonInfo(logonInfo);
    const withoutD = encoded.slice();
    new DataView(withoutD.buffer).setUint32(136, 0, true);
    expect(() => decodePacLogonInfo(withoutD)).toThrow(/D bit/i);

    const sessionKey = encoded.slice();
    sessionKey[140] = 1;
    expect(() => decodePacLogonInfo(sessionKey)).toThrow(/UserSessionKey/i);

    const ignoredFields = encoded.slice();
    const ignoredView = new DataView(ignoredFields.buffer);
    ignoredView.setUint32(136, 0x80000020, true);
    ignoredView.setUint32(176, 1, true);
    ignoredView.setUint32(180, 2, true);
    ignoredView.setUint32(212, 3, true);
    expect(decodePacLogonInfo(ignoredFields)).toMatchObject({
      userFlags: 0x80000020,
      reserved1: [1, 2],
      reserved3: 3
    });
  });

  it('decodes an independently assembled ExtraSids conformant array and nested RPC_SID pointers', () => {
    const decoded = decodePacLogonInfo(makeExtraSidsNdrFixture());
    expect(decoded.userFlags).toBe(0x20);
    expect(decoded.extraSids).toEqual([
      { sid: 'S-1-5-21-444-555-666-519', attributes: 7 },
      { sid: 'S-1-5-21-777-888-999-1104', attributes: 0x20 }
    ]);
  });

  it('matches an independently assembled depth-first ExtraSids and resource-group NDR graph', () => {
    const resourceInfo: PacLogonInfo = {
      ...logonInfo,
      userFlags: 0x220,
      extraSids: [
        { sid: 'S-1-5-21-444-555-666-519', attributes: 7 },
        { sid: 'S-1-5-21-777-888-999-1104', attributes: 0x20 }
      ],
      resourceGroupDomainSid: 'S-1-5-21-777-888-999',
      resourceGroupIds: [{ relativeId: 2001, attributes: 7 }]
    };
    const referenceNdr = makeExtraSidsNdrFixture(true);
    expect(encodePacLogonInfo(resourceInfo)).toEqual(referenceNdr);
    expect(decodePacLogonInfo(referenceNdr)).toMatchObject({
      userFlags: 0x220,
      extraSids: [
        { sid: 'S-1-5-21-444-555-666-519', attributes: 7 },
        { sid: 'S-1-5-21-777-888-999-1104', attributes: 0x20 }
      ],
      resourceGroupDomainSid: 'S-1-5-21-777-888-999',
      resourceGroupIds: [{ relativeId: 2001, attributes: 7 }]
    });
  });

  it('rejects malformed ExtraSids counts, duplicate referents and truncated SID data', () => {
    const fixture = makeExtraSidsNdrFixture();
    const baseLength = encodePacLogonInfo({
      ...logonInfo,
      userFlags: 0,
      extraSids: [],
      resourceGroupDomainSid: undefined,
      resourceGroupIds: []
    }).length;

    const countMismatch = fixture.slice();
    new DataView(countMismatch.buffer).setUint32(baseLength, 1, true);
    expect(() => decodePacLogonInfo(countMismatch)).toThrow(/ExtraSids array count/i);

    const duplicateSidPointer = fixture.slice();
    const duplicateView = new DataView(duplicateSidPointer.buffer);
    duplicateView.setUint32(baseLength + 12, duplicateView.getUint32(baseLength + 4, true), true);
    expect(() => decodePacLogonInfo(duplicateSidPointer)).toThrow(/duplicate NDR referent/i);

    const missingDFlag = fixture.slice();
    new DataView(missingDFlag.buffer).setUint32(136, 0, true);
    expect(() => decodePacLogonInfo(missingDFlag)).toThrow(/D bit/i);

    const truncatedSid = fixture.slice(0, -1);
    new DataView(truncatedSid.buffer).setUint32(8, truncatedSid.length - 16, true);
    expect(() => decodePacLogonInfo(truncatedSid)).toThrow(/SID sub-authorities are truncated/i);
  });

  it('requires UserFlags H when a resource-group SID or membership array is present', () => {
    const fixture = makeExtraSidsNdrFixture(true);
    new DataView(fixture.buffer).setUint32(136, 0x20, true);
    expect(() => decodePacLogonInfo(fixture)).toThrow(/H bit/i);
  });

  it('rejects malformed ExtraSids counts, duplicate referents and truncated SID data', () => {
    const fixture = makeExtraSidsNdrFixture();
    const baseLength = encodePacLogonInfo({
      ...logonInfo,
      userFlags: 0,
      extraSids: [],
      resourceGroupDomainSid: undefined,
      resourceGroupIds: []
    }).length;

    const countMismatch = fixture.slice();
    new DataView(countMismatch.buffer).setUint32(baseLength, 1, true);
    expect(() => decodePacLogonInfo(countMismatch)).toThrow(/ExtraSids array count/i);

    const duplicateSidPointer = fixture.slice();
    const duplicateView = new DataView(duplicateSidPointer.buffer);
    duplicateView.setUint32(baseLength + 12, duplicateView.getUint32(baseLength + 4, true), true);
    expect(() => decodePacLogonInfo(duplicateSidPointer)).toThrow(/duplicate NDR referent/i);

    const missingDFlag = fixture.slice();
    new DataView(missingDFlag.buffer).setUint32(136, 0, true);
    expect(() => decodePacLogonInfo(missingDFlag)).toThrow(/D bit/i);

    const truncatedSid = fixture.slice(0, -1);
    new DataView(truncatedSid.buffer).setUint32(8, truncatedSid.length - 16, true);
    expect(() => decodePacLogonInfo(truncatedSid)).toThrow(/SID sub-authorities are truncated/i);
  });

  it('requires UserFlags H when a resource-group SID or membership array is present', () => {
    const fixture = makeExtraSidsNdrFixture(true);
    new DataView(fixture.buffer).setUint32(136, 0x20, true);
    expect(() => decodePacLogonInfo(fixture)).toThrow(/H bit/i);
  });

  it('rejects truncated NDR data and duplicate unique-pointer referents', () => {
    const encoded = encodePacLogonInfo(logonInfo);
    expect(() => decodePacLogonInfo(encoded.slice(0, -1))).toThrow(/length|truncated/i);
    const duplicatePointer = encoded.slice();
    const view = new DataView(duplicatePointer.buffer, duplicatePointer.byteOffset, duplicatePointer.byteLength);
    view.setUint32(80, view.getUint32(72, true), true);
    expect(() => decodePacLogonInfo(duplicatePointer)).toThrow(/duplicate/i);
  });

  it('decodes the Microsoft MS-PAC KERB_VALIDATION_INFO NDR example', () => {
    // Microsoft [MS-PAC] 3.1 example, bytes from PAC offset 0x50 through 0x2f7.
    // The sample's trailing ExtraSids array is intentionally elided after
    // clearing SidCount / ExtraSids and adjusting the Type Serialization length.
    const sampleHex = `
      00 00 14 00 00 00 28 05 00 00 00 00 00 00 01 10
      08 00 cc cc cc cc a0 04 00 00 00 00 00 00 00 00
      02 00 d1 86 66 0f 65 6a c6 01 ff ff ff ff ff ff
      ff 7f ff ff ff ff ff ff ff 7f 17 d4 39 fe 78 4a
      c6 01 17 94 a3 28 42 4b c6 01 17 54 24 97 7a 81
      c6 01 08 00 08 00 04 00 02 00 24 00 24 00 08 00
      02 00 12 00 12 00 0c 00 02 00 00 00 00 00 10 00
      02 00 00 00 00 00 14 00 02 00 00 00 00 00 18 00
      02 00 54 10 00 00 97 79 2c 00 01 02 00 00 1a 00
      00 00 1c 00 02 00 20 00 00 00 00 00 00 00 00 00
      00 00 00 00 00 00 00 00 00 00 16 00 18 00 20 00
      02 00 0a 00 0c 00 24 00 02 00 28 00 02 00 00 00
      00 00 00 00 00 00 10 00 00 00 00 00 00 00 00 00
      00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
      00 00 00 00 00 00 0d 00 00 00 2c 00 02 00 00 00
      00 00 00 00 00 00 00 00 00 00 04 00 00 00 00 00
      00 00 04 00 00 00 6c 00 7a 00 68 00 75 00 12 00
      00 00 00 00 00 00 12 00 00 00 4c 00 69 00 71 00
      69 00 61 00 6e 00 67 00 28 00 4c 00 61 00 72 00
      72 00 79 00 29 00 20 00 5a 00 68 00 75 00 09 00
      00 00 00 00 00 00 09 00 00 00 6e 00 74 00 64 00
      73 00 32 00 2e 00 62 00 61 00 74 00 00 00 00 00
      00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
      00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
      00 00 1a 00 00 00 61 c4 33 00 07 00 00 00 09 c3
      2d 00 07 00 00 00 5e b4 32 00 07 00 00 00 01 02
      00 00 07 00 00 00 97 b9 2c 00 07 00 00 00 2b f1
      32 00 07 00 00 00 ce 30 33 00 07 00 00 00 a7 2e
      2e 00 07 00 00 00 2a f1 32 00 07 00 00 00 98 b9
      2c 00 07 00 00 00 62 c4 33 00 07 00 00 00 94 01
      33 00 07 00 00 00 76 c4 33 00 07 00 00 00 ae fe
      2d 00 07 00 00 00 32 d2 2c 00 07 00 00 00 16 08
      32 00 07 00 00 00 42 5b 2e 00 07 00 00 00 5f b4
      32 00 07 00 00 00 ca 9c 35 00 07 00 00 00 85 44
      2d 00 07 00 00 00 c2 f0 32 00 07 00 00 00 e9 ea
      31 00 07 00 00 00 ed 8e 2e 00 07 00 00 00 b6 eb
      31 00 07 00 00 00 ab 2e 2e 00 07 00 00 00 72 0e
      2e 00 07 00 00 00 0c 00 00 00 00 00 00 00 0b 00
      00 00 4e 00 54 00 44 00 45 00 56 00 2d 00 44 00
      43 00 2d 00 30 00 35 00 00 00 06 00 00 00 00 00
      00 00 05 00 00 00 4e 00 54 00 44 00 45 00 56 00
      00 00 04 00 00 00 01 04 00 00 00 00 00 05 15 00
      00 00 59 51 b8 17 66 72 5d 25 64 63 3b 0b 0d 00
    `;
    const allBytes = Uint8Array.from(sampleHex.trim().split(/\s+/).map(byte => Number.parseInt(byte, 16)));
    const pacPrefix = allBytes.slice(0, 0x2ae);
    expect(pacPrefix).toHaveLength(0x2ae);
    const ndr = pacPrefix.slice(0x0e);
    const view = new DataView(ndr.buffer, ndr.byteOffset, ndr.byteLength);
    view.setUint32(8, ndr.length - 16, true);
    view.setUint32(136, 0, true);
    view.setUint32(216, 0, true);
    view.setUint32(220, 0, true);

    const decoded = decodePacLogonInfo(ndr);
    expect(decoded).toMatchObject({
      accountName: 'lzhu',
      fullName: 'Liqiang(Larry) Zhu',
      logonScript: 'ntds2.bat',
      logonServer: 'NTDEV-DC-05',
      domainNetbiosName: 'NTDEV',
      domainSid: 'S-1-5-21-397955417-626881126-188441444',
      userId: 0x002c7997,
      primaryGroupId: 513,
      groupIds: expect.arrayContaining([
        { relativeId: 0x0033c461, attributes: 7 }
      ]),
      userFlags: 0
    });
    expect(decoded.groupIds).toHaveLength(26);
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

  it('verifies the service-key PAC checksum without claiming KDC-key verification', async () => {
    const serviceKey = new Uint8Array(32).fill(0x31);
    const krbtgtKey = new Uint8Array(32).fill(0x72);
    const ticketChecksumInput = new Uint8Array([1, 2, 3, 4, 5]);
    const baseBuffers = [
      { type: PAC_BUFFER_TYPE.LOGON_INFO, data: encodePacLogonInfo(logonInfo) },
      { type: PAC_BUFFER_TYPE.CLIENT_INFO, data: encodePacClientInfo(fileTimeFromDate(now), 'alice') },
      { type: PAC_BUFFER_TYPE.REQUESTOR_SID, data: encodePacRequestorSid(sid) }
    ];
    const pac = await signPac(baseBuffers, { serviceKey, krbtgtKey }, ticketChecksumInput);
    expect(await verifyPacServerSignature(pac, serviceKey)).toBe(true);

    const tampered = pac.slice();
    const buffers = decodePac(tampered);
    const logonIndex = buffers.findIndex(buffer => buffer.type === PAC_BUFFER_TYPE.LOGON_INFO);
    const view = new DataView(tampered.buffer, tampered.byteOffset, tampered.byteLength);
    const dataOffset = Number(view.getBigUint64(8 + logonIndex * 16 + 8, true));
    tampered[dataOffset] ^= 1;
    expect(await verifyPacServerSignature(tampered, serviceKey)).toBe(false);

    pac.fill(0);
    tampered.fill(0);
    serviceKey.fill(0);
    krbtgtKey.fill(0);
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
