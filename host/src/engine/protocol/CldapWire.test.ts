import { describe, expect, it } from 'vitest';
import { DC_FLAGS, decodeLdapPingQuery, decodeLdapPingResponse, decodeNetlogonResponse,
  encodeLdapPingQuery, encodeLdapPingResponse, encodeNetlogonResponse, type NetlogonResponse } from './CldapWire';

const fixture: NetlogonResponse = {
  flags: DC_FLAGS.PDC | DC_FLAGS.GC | DC_FLAGS.LDAP | DC_FLAGS.DS | DC_FLAGS.KDC | DC_FLAGS.WRITABLE,
  domainGuid: '00112233-4455-6677-8899-aabbccddeeff',
  dnsForestName: 'corp.example.test', dnsDomainName: 'corp.example.test', dnsHostName: 'dc01.corp.example.test',
  netbiosDomainName: 'CORP', netbiosComputerName: 'DC01', dcSiteName: 'Default-First-Site-Name', clientSiteName: 'Default-First-Site-Name'
};
const hex = (v: Uint8Array) => [...v].map(x => x.toString(16).padStart(2, '0')).join('');
describe('CLDAP LDAP Ping wire subset', () => {
  it('encodes rootDSE LDAP SearchRequest and the binary NtVer filter', () => {
    const query = { messageId: 1, domainDnsName: 'corp.example.test' };
    const encoded = encodeLdapPingQuery(query);
    expect(hex(encoded)).toBe('3053020101634e04000a01000a0100020100020100010100a02f a31e0409446e73446f6d61696e0411636f72702e6578616d706c652e74657374 a30d04054e74566572040405000000 300a04084e65746c6f676f6e'.replace(/ /g, ''));
    expect(decodeLdapPingQuery(encoded)).toEqual(query);
  });
  it('roundtrips EX response with mixed-endian GUID, opcode and tokens', () => {
    const wire = encodeNetlogonResponse(fixture);
    expect(hex(wire.slice(0, 24))).toBe('170000003d01000033221100554477668899aabbccddeeff');
    expect(hex(wire.slice(-8))).toBe('05000000ffffffff');
    expect(decodeNetlogonResponse(wire)).toEqual(fixture);
    expect(decodeLdapPingResponse(encodeLdapPingResponse(193, fixture), 193)).toEqual(fixture);
  });
  it('accepts a backward compression reference to the previous DNS name', () => {
    const original = encodeNetlogonResponse(fixture);
    const firstNameLength = 19;
    const compressed = new Uint8Array(original.length - firstNameLength + 2);
    compressed.set(original.slice(0, 24 + firstNameLength));
    compressed.set([0xc0, 24], 24 + firstNameLength);
    compressed.set(original.slice(24 + firstNameLength * 2), 24 + firstNameLength + 2);
    expect(decodeNetlogonResponse(compressed)).toEqual(fixture);
    compressed[24 + firstNameLength + 1] = 24 + firstNameLength;
    expect(() => decodeNetlogonResponse(compressed)).toThrow();
  });
  it('rejects mismatched IDs, missing entry, truncation, unsupported versions and invalid tokens', () => {
    const response = encodeLdapPingResponse(1, fixture);
    expect(() => decodeLdapPingResponse(response, 2)).toThrow();
    expect(() => decodeLdapPingResponse(encodeLdapPingResponse(1, null), 1)).toThrow();
    expect(() => decodeLdapPingResponse(response.slice(0, -1), 1)).toThrow();
    const netlogon = encodeNetlogonResponse(fixture);
    netlogon[netlogon.length - 1] = 0;
    expect(() => decodeNetlogonResponse(netlogon)).toThrow();
    expect(() => decodeLdapPingQuery(new Uint8Array(513))).toThrow();
  });
});
