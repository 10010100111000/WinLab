import { describe, expect, it } from 'vitest';
import {
  canonicalizeDnsName,
  decodeDnsQuery,
  encodeDnsQuery,
  DnsWireError,
  encodeDnsResponse,
  type DnsWireResourceRecord
} from './DnsWire';

function queryPacket(name = 'example.test', typeCode = 1, flags = 0x0100): Uint8Array {
  const labels = name.split('.');
  const bytes = [0x12, 0x34, flags >>> 8, flags & 0xff, 0, 1, 0, 0, 0, 0, 0, 0];
  for (const label of labels) {
    const encoded = new TextEncoder().encode(label);
    bytes.push(encoded.byteLength, ...encoded);
  }
  bytes.push(0, (typeCode >>> 8) & 0xff, typeCode & 0xff, 0, 1);
  return Uint8Array.from(bytes);
}

describe('DNS wire codec', () => {
  it('canonicalizes DNS names case-insensitively and preserves the root dot', () => {
    expect(canonicalizeDnsName('WWW.Example.Test')).toBe('www.example.test.');
    expect(canonicalizeDnsName('example.test.')).toBe('example.test.');
    expect(canonicalizeDnsName('.')).toBe('.');
  });

  it('encodes standard single-question IN queries that decode back to the same question', () => {
    const packet = encodeDnsQuery(0x4321, 'WWW.Example.Test', 'SRV');
    const decoded = decodeDnsQuery(packet);
    expect(decoded).toEqual({
      id: 0x4321, flags: 0x0100, question: { name: 'www.example.test.', type: 'SRV' }
    });
  });
  it('decodes a standard single-question IN A query', () => {
    const decoded = decodeDnsQuery(queryPacket());
    expect(decoded).toEqual({
      id: 0x1234,
      flags: 0x0100,
      question: { name: 'example.test.', type: 'A' }
    });
  });

  it('decodes supported DNS question record types', () => {
    const types = [
      [1, 'A'], [28, 'AAAA'], [5, 'CNAME'], [2, 'NS'], [12, 'PTR'],
      [15, 'MX'], [33, 'SRV'], [16, 'TXT'], [6, 'SOA']
    ] as const;
    for (const [code, type] of types) {
      expect(decodeDnsQuery(queryPacket('example.test', code)).question.type).toBe(type);
    }
  });

  it('rejects malformed headers, multi-question packets and unsupported query sections', () => {
    expect(() => decodeDnsQuery(new Uint8Array(11))).toThrow(DnsWireError);
    const multiQuestion = queryPacket();
    multiQuestion[5] = 2;
    expect(() => decodeDnsQuery(multiQuestion)).toThrow(/exactly one question/);
    const withAdditional = queryPacket();
    withAdditional[11] = 1;
    expect(() => decodeDnsQuery(withAdditional)).toThrow(/no query resource-record sections/);
  });

  it('rejects compression pointer loops and pointers outside the packet', () => {
    const loop = Uint8Array.from([
      0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
      1, 0x61, 0xc0, 0x0c, 0, 1, 0, 1
    ]);
    expect(() => decodeDnsQuery(loop)).toThrow(/pointer contains a loop/);
    const outside = Uint8Array.from([
      0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
      0xc0, 0xff, 0, 1, 0, 1
    ]);
    expect(() => decodeDnsQuery(outside)).toThrow(/outside the packet/);
  });

  it('rejects unsupported opcodes, record types, classes and payload sizes', () => {
    expect(() => decodeDnsQuery(queryPacket('example.test', 1, 0x0900))).toThrow(/QUERY opcode only/);
    expect(() => decodeDnsQuery(queryPacket('example.test', 99))).toThrow(/unsupported record type/);
    const classChaos = queryPacket();
    classChaos[classChaos.length - 1] = 3;
    expect(() => decodeDnsQuery(classChaos)).toThrow(/IN question class only/);
    expect(() => decodeDnsQuery(new Uint8Array(513))).toThrow(/up to 512 bytes/);
  });

  it('encodes every supported DNS resource-record type into a standard response', () => {
    const answers: DnsWireResourceRecord[] = [
      { name: 'www.example.test.', type: 'A', ttl: 300, data: { address: '192.0.2.10' } },
      { name: 'www.example.test.', type: 'AAAA', ttl: 300, data: { address: '2001:db8::10' } },
      { name: 'alias.example.test.', type: 'CNAME', ttl: 300, data: { target: 'www.example.test.' } },
      { name: 'example.test.', type: 'NS', ttl: 300, data: { target: 'ns1.example.test.' } },
      { name: '10.2.0.192.in-addr.arpa.', type: 'PTR', ttl: 300, data: { target: 'www.example.test.' } },
      { name: 'example.test.', type: 'MX', ttl: 300, data: { preference: 10, exchange: 'mail.example.test.' } },
      { name: '_ldap._tcp.example.test.', type: 'SRV', ttl: 300, data: { priority: 0, weight: 100, port: 389, target: 'dc.example.test.' } },
      { name: 'example.test.', type: 'TXT', ttl: 300, data: { strings: ['hello', 'world'] } },
      {
        name: 'example.test.', type: 'SOA', ttl: 300,
        data: {
          primaryServer: 'ns1.example.test.', responsibleParty: 'hostmaster.example.test.',
          serial: 2026121001, refresh: 900, retry: 600, expire: 86400, minimum: 3600
        }
      }
    ];
    const packet = encodeDnsResponse({
      id: 0x1234,
      requestFlags: 0x0100,
      question: { name: 'example.test.', type: 'A' },
      authoritative: true,
      rcode: 0,
      answers
    });
    const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
    expect(view.getUint16(0, false)).toBe(0x1234);
    expect(view.getUint16(2, false)).toBe(0x8500);
    expect(view.getUint16(4, false)).toBe(1);
    expect(view.getUint16(6, false)).toBe(9);
    expect(view.getUint16(8, false)).toBe(0);
    expect(packet.byteLength).toBeLessThanOrEqual(512);
  });

  it('sets TC and truncates only at a complete resource-record boundary', () => {
    const answers: DnsWireResourceRecord[] = [
      { name: 'example.test.', type: 'TXT', ttl: 60, data: { strings: ['a'.repeat(220)] } },
      { name: 'example.test.', type: 'TXT', ttl: 60, data: { strings: ['b'.repeat(220)] } }
    ];
    const packet = encodeDnsResponse({
      id: 1,
      requestFlags: 0,
      question: { name: 'example.test.', type: 'TXT' },
      authoritative: true,
      rcode: 0,
      answers
    });
    const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
    expect(packet.byteLength).toBeLessThanOrEqual(512);
    expect(view.getUint16(2, false) & 0x0200).toBe(0x0200);
    expect(view.getUint16(6, false)).toBe(1);
  });

  it('rejects invalid address data and out-of-range record fields', () => {
    expect(() => encodeDnsResponse({
      id: 1, requestFlags: 0, question: { name: 'example.test.', type: 'A' },
      authoritative: true, rcode: 0,
      answers: [{ name: 'example.test.', type: 'A', ttl: 60, data: { address: '999.0.0.1' } }]
    })).toThrow(DnsWireError);
    expect(() => encodeDnsResponse({
      id: 1, requestFlags: 0, question: { name: 'example.test.', type: 'MX' },
      authoritative: true, rcode: 0,
      answers: [{ name: 'example.test.', type: 'MX', ttl: 60, data: { preference: 65536, exchange: 'mail.example.test.' } }]
    })).toThrow(/unsigned 16-bit range/);
    expect(() => canonicalizeDnsName('a..example.test')).toThrow(DnsWireError);
    expect(() => canonicalizeDnsName('bücher.example')).toThrow(/printable ASCII/);
  });
});
