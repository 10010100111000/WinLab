import { describe, expect, it } from 'vitest';
import {
  decodeGuidValue,
  decodeLdapRequest,
  decodeLdapResponse,
  decodeOffsetCookie,
  encodeAddRequest,
  encodeBindRequest,
  encodeBindResponse,
  encodeDeleteRequest,
  encodeModifyRequest,
  encodeSaslBindRequest,
  encodeWriteResponse,
  encodeGuidValue,
  encodeOffsetCookie,
  encodeSearchDone,
  encodeSearchEntry,
  encodeSearchRequest,
  encodeSidValue,
  LdapWireError
} from './LdapWire';

describe('LDAPv3 BER wire codec', () => {
  it('round-trips a simple LDAPv3 Bind request and response', () => {
    const request = decodeLdapRequest(encodeBindRequest(7, 'alice@corp.example.test', 'S3cure-Password!'));
    expect(request).toMatchObject({
      kind: 'bind', messageId: 7, version: 3,
      name: 'alice@corp.example.test', password: 'S3cure-Password!'
    });
    expect(decodeLdapResponse(encodeBindResponse(7, 0))).toMatchObject({
      kind: 'bind', messageId: 7, resultCode: 0, matchedDn: '', diagnosticMessage: ''
    });
  });

  it('round-trips SearchRequest scope, compound filters, attributes and paged-results control', () => {
    const payload = encodeSearchRequest({
      messageId: 12,
      baseDn: 'DC=corp,DC=example,DC=test',
      scope: 'subtree',
      filter: {
        op: 'and',
        filters: [
          { op: 'eq', attribute: 'objectClass', value: 'user' },
          { op: 'or', filters: [
            { op: 'present', attribute: 'sAMAccountName' },
            { op: 'substring', attribute: 'displayName', initial: 'Alice', any: [' Smith'], final: '!' }
          ] }
        ]
      },
      attributes: ['cn', 'sAMAccountName', 'objectGUID'],
      pageSize: 100,
      cookie: encodeOffsetCookie(200)
    });
    expect(decodeLdapRequest(payload)).toMatchObject({
      kind: 'search',
      messageId: 12,
      baseDn: 'DC=corp,DC=example,DC=test',
      scope: 'subtree',
      pageSize: 100,
      cookie: encodeOffsetCookie(200),
      attributes: ['cn', 'sAMAccountName', 'objectGUID'],
      filter: {
        op: 'and',
        filters: [
          { op: 'eq', attribute: 'objectClass', value: 'user' },
          { op: 'or', filters: [
            { op: 'present', attribute: 'sAMAccountName' },
            { op: 'substring', attribute: 'displayName', initial: 'Alice', any: [' Smith'], final: '!' }
          ] }
        ]
      }
    });
    expect(decodeOffsetCookie(encodeOffsetCookie(200))).toBe(200);
    const unpaged = encodeSearchRequest({ messageId: 13, baseDn: 'DC=corp,DC=example,DC=test',
      scope: 'subtree', filter: { op: 'present', attribute: 'objectClass' } });
    expect(decodeLdapRequest(unpaged)).toMatchObject({ kind: 'search', messageId: 13, pageSize: 0, cookie: new Uint8Array() });
  });

  it('encodes and decodes SearchResultEntry and SearchResultDone', () => {
    const entry = decodeLdapResponse(encodeSearchEntry(4, 'CN=Alice,DC=corp,DC=example,DC=test', [
      { type: 'cn', values: [new TextEncoder().encode('Alice')] },
      { type: 'objectClass', values: [new TextEncoder().encode('top'), new TextEncoder().encode('person')] }
    ]));
    expect(entry).toMatchObject({
      kind: 'search-entry',
      messageId: 4,
      objectName: 'CN=Alice,DC=corp,DC=example,DC=test',
      attributes: [{ type: 'cn' }, { type: 'objectClass' }]
    });
    if (entry.kind !== 'search-entry') throw new Error('Expected SearchResultEntry.');
    expect(new TextDecoder().decode(entry.attributes[1].values[1])).toBe('person');

    const done = decodeLdapResponse(encodeSearchDone(4, 0, '', 1234, encodeOffsetCookie(100)));
    expect(done).toMatchObject({ kind: 'search-done', messageId: 4, resultCode: 0, estimatedSize: 1234 });
    if (done.kind !== 'search-done' || !done.cookie) throw new Error('Expected paged SearchResultDone.');
    expect(decodeOffsetCookie(done.cookie)).toBe(100);
    const emptyPage = decodeLdapResponse(encodeSearchDone(5, 0, '', 0, new Uint8Array(), '', true));
    expect(emptyPage).toMatchObject({ kind: 'search-done', messageId: 5, estimatedSize: 0, cookie: new Uint8Array() });
  });

  it('uses Active Directory binary encodings for GUID and SID values', () => {
    const guid = '00112233-4455-6677-8899-aabbccddeeff';
    expect(decodeGuidValue(encodeGuidValue(guid))).toBe(guid);
    const sid = encodeSidValue('S-1-5-21-111-222-333-1104');
    expect([...sid.slice(0, 8)]).toEqual([1, 5, 0, 0, 0, 0, 0, 5]);
    expect(new DataView(sid.buffer).getUint32(8, true)).toBe(21);
    expect(new DataView(sid.buffer).getUint32(24, true)).toBe(1104);
  });

  it('rejects deeply nested, cyclic and oversized filters before BER encoding', () => {
    let nested: any = { op: 'present', attribute: 'cn' };
    for (let index = 0; index < 10; index += 1) nested = { op: 'not', filter: nested };
    expect(() => encodeSearchRequest({
      messageId: 21, baseDn: 'DC=corp,DC=example,DC=test', scope: 'subtree',
      filter: nested, pageSize: 0
    })).toThrow(LdapWireError);

    const cyclic: any = { op: 'not' };
    cyclic.filter = cyclic;
    expect(() => encodeSearchRequest({
      messageId: 22, baseDn: 'DC=corp,DC=example,DC=test', scope: 'subtree',
      filter: cyclic, pageSize: 0
    })).toThrow(LdapWireError);

    expect(() => encodeSearchRequest({
      messageId: 23, baseDn: 'DC=corp,DC=example,DC=test', scope: 'subtree',
      filter: { op: 'or', filters: Array.from({ length: 17 }, () => ({ op: 'present', attribute: 'cn' })) },
      pageSize: 0
    })).toThrow(LdapWireError);
  });

  it('round-trips SASL bind and Add/Modify/Delete write operations', () => {
    const credentials = Uint8Array.from([0x6e, 0x81, 0x02, 0x03, 0x04]);
    expect(decodeLdapRequest(encodeSaslBindRequest(31, 'GSSAPI', credentials))).toMatchObject({
      kind: 'sasl-bind', messageId: 31, mechanism: 'GSSAPI', credentials
    });
    expect(decodeLdapResponse(encodeBindResponse(31, 0, '', '', Uint8Array.from([2, 255, 255, 255]))))
      .toMatchObject({ kind: 'bind', resultCode: 0, serverSaslCreds: Uint8Array.from([2, 255, 255, 255]) });

    const dn = 'CN=carol,CN=Users,DC=corp,DC=example,DC=test';
    expect(decodeLdapRequest(encodeAddRequest(32, dn, [
      { type: 'objectClass', values: ['user'] },
      { type: 'sAMAccountName', values: ['carol'] }
    ]))).toMatchObject({ kind: 'add', dn, attributes: [
      { type: 'objectClass', values: ['user'] },
      { type: 'sAMAccountName', values: ['carol'] }
    ] });
    expect(decodeLdapRequest(encodeModifyRequest(33, dn, [
      { operation: 'replace', attribute: { type: 'description', values: ['x'] } },
      { operation: 'delete', attribute: { type: 'title', values: [] } }
    ]))).toMatchObject({ kind: 'modify', dn, changes: [
      { operation: 'replace', attribute: { type: 'description', values: ['x'] } },
      { operation: 'delete', attribute: { type: 'title', values: [] } }
    ] });
    expect(decodeLdapRequest(encodeDeleteRequest(34, dn))).toMatchObject({ kind: 'delete', dn });
    expect(decodeLdapResponse(encodeWriteResponse('add', 32, 50, 'denied')))
      .toMatchObject({ kind: 'add', messageId: 32, resultCode: 50, diagnosticMessage: 'denied' });
  });
});
