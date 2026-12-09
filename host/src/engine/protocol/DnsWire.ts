export type DnsRecordType = 'A' | 'AAAA' | 'CNAME' | 'NS' | 'PTR' | 'MX' | 'SRV' | 'TXT' | 'SOA';

const TYPE_CODE: Record<DnsRecordType, number> = {
  A: 1,
  NS: 2,
  CNAME: 5,
  SOA: 6,
  PTR: 12,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  SRV: 33
};

const CODE_TYPE = new Map<number, DnsRecordType>(
  Object.entries(TYPE_CODE).map(([type, code]) => [code, type as DnsRecordType])
);

export type DnsWireErrorCode = 'MalformedPacket' | 'NotSupported' | 'InvalidRecord';

export class DnsWireError extends Error {
  constructor(readonly code: DnsWireErrorCode, message: string) {
    super(message);
    this.name = 'DnsWireError';
  }
}

export interface DnsWireQuestion {
  name: string;
  type: DnsRecordType;
}

export interface DnsWireQuery {
  id: number;
  flags: number;
  question: DnsWireQuestion;
}

interface DnsWireRecordBase {
  name: string;
  ttl: number;
}

export type DnsWireResourceRecord =
  | (DnsWireRecordBase & { type: 'A'; data: { address: string } })
  | (DnsWireRecordBase & { type: 'AAAA'; data: { address: string } })
  | (DnsWireRecordBase & { type: 'CNAME' | 'NS' | 'PTR'; data: { target: string } })
  | (DnsWireRecordBase & { type: 'MX'; data: { preference: number; exchange: string } })
  | (DnsWireRecordBase & { type: 'SRV'; data: { priority: number; weight: number; port: number; target: string } })
  | (DnsWireRecordBase & { type: 'TXT'; data: { strings: string[] } })
  | (DnsWireRecordBase & { type: 'SOA'; data: {
      primaryServer: string;
      responsibleParty: string;
      serial: number;
      refresh: number;
      retry: number;
      expire: number;
      minimum: number;
    } });

export interface DnsWireResponse {
  id: number;
  requestFlags: number;
  question: DnsWireQuestion;
  authoritative: boolean;
  rcode: number;
  answers: DnsWireResourceRecord[];
  authority?: DnsWireResourceRecord[];
  truncated?: boolean;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

export function canonicalizeDnsName(input: string): string {
  if (typeof input !== 'string' || !input.trim()) {
    throw new DnsWireError('InvalidRecord', 'A DNS name must be a non-empty string.');
  }
  const trimmed = input.trim().toLowerCase();
  if (trimmed === '.') return '.';
  const withoutRoot = trimmed.endsWith('.') ? trimmed.slice(0, -1) : trimmed;
  const labels = withoutRoot.split('.');
  if (labels.some(label => !label || textEncoder.encode(label).byteLength > 63)) {
    throw new DnsWireError('InvalidRecord', 'A DNS name contains an empty or oversized label.');
  }
  if (labels.some(label => [...label].some(character => {
    const code = character.codePointAt(0) || 0;
    return code < 0x21 || code > 0x7e;
  }))) {
    throw new DnsWireError('InvalidRecord', 'DNS v1 accepts printable ASCII labels only.');
  }
  const wireLength = labels.reduce((sum, label) => sum + textEncoder.encode(label).byteLength + 1, 1);
  if (wireLength > 255) {
    throw new DnsWireError('InvalidRecord', 'A DNS name exceeds the 255-byte wire limit.');
  }
  return labels.join('.') + '.';
}

function encodeName(input: string): number[] {
  const name = canonicalizeDnsName(input);
  if (name === '.') return [0];
  const output: number[] = [];
  for (const label of name.slice(0, -1).split('.')) {
    const bytes = textEncoder.encode(label);
    output.push(bytes.byteLength, ...bytes);
  }
  output.push(0);
  return output;
}

function readUint16(data: Uint8Array, offset: number): number {
  if (offset < 0 || offset + 2 > data.byteLength) {
    throw new DnsWireError('MalformedPacket', 'A DNS 16-bit field is truncated.');
  }
  return new DataView(data.buffer, data.byteOffset, data.byteLength).getUint16(offset, false);
}

function readName(data: Uint8Array, start: number): { name: string; nextOffset: number } {
  let offset = start;
  let nextOffset = -1;
  let jumped = false;
  const labels: string[] = [];
  const visited = new Set<number>();

  for (let steps = 0; steps < 128; steps++) {
    if (offset >= data.byteLength) {
      throw new DnsWireError('MalformedPacket', 'A DNS name extends beyond the packet.');
    }
    if (visited.has(offset)) {
      throw new DnsWireError('MalformedPacket', 'A DNS compression pointer contains a loop.');
    }
    visited.add(offset);

    const length = data[offset];
    if ((length & 0xc0) === 0xc0) {
      if (offset + 1 >= data.byteLength) {
        throw new DnsWireError('MalformedPacket', 'A DNS compression pointer is truncated.');
      }
      const pointer = ((length & 0x3f) << 8) | data[offset + 1];
      if (pointer >= data.byteLength) {
        throw new DnsWireError('MalformedPacket', 'A DNS compression pointer is outside the packet.');
      }
      if (pointer < 12 || pointer >= offset) {
        throw new DnsWireError('MalformedPacket', 'A DNS compression pointer must refer to an earlier name offset.');
      }
      if (!jumped) nextOffset = offset + 2;
      jumped = true;
      offset = pointer;
      continue;
    }
    if ((length & 0xc0) !== 0) {
      throw new DnsWireError('MalformedPacket', 'A DNS label uses a reserved length encoding.');
    }

    offset += 1;
    if (length === 0) {
      if (nextOffset < 0) nextOffset = offset;
      return { name: labels.length ? labels.join('.') + '.' : '.', nextOffset };
    }
    if (length > 63 || offset + length > data.byteLength) {
      throw new DnsWireError('MalformedPacket', 'A DNS label is invalid or truncated.');
    }

    let label: string;
    try {
      label = textDecoder.decode(data.subarray(offset, offset + length));
    } catch {
      throw new DnsWireError('MalformedPacket', 'A DNS label is not valid UTF-8.');
    }
    if ([...label].some(character => {
      const code = character.codePointAt(0) || 0;
      return code < 0x21 || code > 0x7e;
    })) {
      throw new DnsWireError('MalformedPacket', 'DNS v1 accepts printable ASCII labels only.');
    }
    labels.push(label.toLowerCase());
    offset += length;
  }

  throw new DnsWireError('MalformedPacket', 'A DNS name exceeds the compression pointer hop limit.');
}

function decodeType(code: number): DnsRecordType {
  const type = CODE_TYPE.get(code);
  if (!type) throw new DnsWireError('NotSupported', 'The DNS question uses an unsupported record type: ' + code + '.');
  return type;
}

export function encodeDnsQuery(id: number, name: string, type: DnsRecordType, recursionDesired = true): Uint8Array {
  if (!Number.isInteger(id) || id < 0 || id > 65535) {
    throw new DnsWireError('InvalidRecord', 'A DNS message ID must be an unsigned 16-bit value.');
  }
  const writer = new ByteWriter();
  writer.u16(id);
  writer.u16(recursionDesired ? 0x0100 : 0);
  writer.u16(1);
  writer.u16(0);
  writer.u16(0);
  writer.u16(0);
  writer.bytes(encodeName(name));
  writer.u16(TYPE_CODE[type]);
  writer.u16(1);
  if (writer.length > 512) {
    throw new DnsWireError('NotSupported', 'DNS v1 accepts UDP queries up to 512 bytes.');
  }
  return writer.toUint8Array();
}

export function decodeDnsQuery(packet: Uint8Array): DnsWireQuery {
  if (!(packet instanceof Uint8Array) || packet.byteLength < 12) {
    throw new DnsWireError('MalformedPacket', 'A DNS query must contain a complete 12-byte header.');
  }
  if (packet.byteLength > 512) {
    throw new DnsWireError('NotSupported', 'DNS v1 accepts UDP queries up to 512 bytes.');
  }

  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
  const id = view.getUint16(0, false);
  const flags = view.getUint16(2, false);
  const questionCount = view.getUint16(4, false);
  const answerCount = view.getUint16(6, false);
  const authorityCount = view.getUint16(8, false);
  const additionalCount = view.getUint16(10, false);

  if ((flags & 0x8000) !== 0) {
    throw new DnsWireError('MalformedPacket', 'A DNS query must not have the QR response bit set.');
  }
  if ((flags & 0x7800) !== 0) {
    throw new DnsWireError('NotSupported', 'DNS v1 supports the standard QUERY opcode only.');
  }
  if (questionCount !== 1 || answerCount !== 0 || authorityCount !== 0 || additionalCount !== 0) {
    throw new DnsWireError('NotSupported', 'DNS v1 accepts exactly one question and no query resource-record sections.');
  }

  const decodedName = readName(packet, 12);
  const typeCode = readUint16(packet, decodedName.nextOffset);
  const classCode = readUint16(packet, decodedName.nextOffset + 2);
  if (classCode !== 1) {
    throw new DnsWireError('NotSupported', 'DNS v1 supports the IN question class only.');
  }
  if (decodedName.nextOffset + 4 !== packet.byteLength) {
    throw new DnsWireError('MalformedPacket', 'The DNS query contains trailing or incomplete question data.');
  }

  return {
    id,
    flags,
    question: { name: decodedName.name, type: decodeType(typeCode) }
  };
}

class ByteWriter {
  private readonly output: number[] = [];

  u8(value: number): void {
    this.output.push(value & 0xff);
  }

  u16(value: number): void {
    this.output.push((value >>> 8) & 0xff, value & 0xff);
  }

  u32(value: number): void {
    this.output.push((value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff);
  }

  bytes(value: Uint8Array | number[]): void {
    this.output.push(...value);
  }

  get length(): number {
    return this.output.length;
  }

  toUint8Array(): Uint8Array {
    return Uint8Array.from(this.output);
  }
}

function ipv4Bytes(value: string): Uint8Array {
  const parts = value.split('.');
  if (parts.length !== 4 || parts.some(part => !/^(0|[1-9]\d{0,2})$/.test(part) || Number(part) > 255)) {
    throw new DnsWireError('InvalidRecord', 'An A record contains an invalid IPv4 address.');
  }
  return Uint8Array.from(parts.map(Number));
}

function ipv6Bytes(value: string): Uint8Array {
  let input = value.toLowerCase();
  const dottedTail = input.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (dottedTail) {
    const v4 = ipv4Bytes(dottedTail[1]);
    const first = ((v4[0] << 8) | v4[1]).toString(16);
    const second = ((v4[2] << 8) | v4[3]).toString(16);
    input = input.slice(0, -dottedTail[1].length) + first + ':' + second;
  }

  const halves = input.split('::');
  if (halves.length > 2) throw new DnsWireError('InvalidRecord', 'An AAAA record contains an invalid IPv6 address.');
  const parseHalf = (half: string): number[] => {
    if (!half) return [];
    return half.split(':').map(part => {
      if (!/^[0-9a-f]{1,4}$/.test(part)) {
        throw new DnsWireError('InvalidRecord', 'An AAAA record contains an invalid IPv6 group.');
      }
      return parseInt(part, 16);
    });
  };
  const left = parseHalf(halves[0]);
  const right = halves.length === 2 ? parseHalf(halves[1]) : [];
  const missing = 8 - left.length - right.length;
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 1)) {
    throw new DnsWireError('InvalidRecord', 'An AAAA record must contain exactly eight IPv6 groups.');
  }
  const groups = [...left, ...Array(missing).fill(0), ...right];
  const writer = new ByteWriter();
  for (const group of groups) writer.u16(group);
  return writer.toUint8Array();
}

function uint16(value: number, field: string): number {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff) {
    throw new DnsWireError('InvalidRecord', 'The DNS ' + field + ' field is outside the unsigned 16-bit range.');
  }
  return value;
}

function uint32(value: number, field: string): number {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new DnsWireError('InvalidRecord', 'The DNS ' + field + ' field is outside the unsigned 32-bit range.');
  }
  return value;
}

function encodeRecordData(record: DnsWireResourceRecord): Uint8Array {
  const writer = new ByteWriter();
  switch (record.type) {
    case 'A':
      return ipv4Bytes(record.data.address);
    case 'AAAA':
      return ipv6Bytes(record.data.address);
    case 'CNAME':
    case 'NS':
    case 'PTR':
      writer.bytes(encodeName(record.data.target));
      break;
    case 'MX':
      writer.u16(uint16(record.data.preference, 'MX preference'));
      writer.bytes(encodeName(record.data.exchange));
      break;
    case 'SRV':
      writer.u16(uint16(record.data.priority, 'SRV priority'));
      writer.u16(uint16(record.data.weight, 'SRV weight'));
      writer.u16(uint16(record.data.port, 'SRV port'));
      writer.bytes(encodeName(record.data.target));
      break;
    case 'TXT':
      if (record.data.strings.length < 1 || record.data.strings.length > 16) {
        throw new DnsWireError('InvalidRecord', 'A TXT record must contain between one and sixteen character-strings.');
      }
      for (const value of record.data.strings) {
        const bytes = textEncoder.encode(value);
        if (bytes.byteLength > 255) {
          throw new DnsWireError('InvalidRecord', 'A TXT character-string cannot exceed 255 bytes.');
        }
        writer.u8(bytes.byteLength);
        writer.bytes(bytes);
      }
      break;
    case 'SOA':
      writer.bytes(encodeName(record.data.primaryServer));
      writer.bytes(encodeName(record.data.responsibleParty));
      writer.u32(uint32(record.data.serial, 'SOA serial'));
      writer.u32(uint32(record.data.refresh, 'SOA refresh'));
      writer.u32(uint32(record.data.retry, 'SOA retry'));
      writer.u32(uint32(record.data.expire, 'SOA expire'));
      writer.u32(uint32(record.data.minimum, 'SOA minimum'));
      break;
  }
  return writer.toUint8Array();
}

function encodeResourceRecord(record: DnsWireResourceRecord): Uint8Array {
  if (!Number.isInteger(record.ttl) || record.ttl < 0 || record.ttl > 0xffffffff) {
    throw new DnsWireError('InvalidRecord', 'A DNS resource-record TTL is outside the unsigned 32-bit range.');
  }
  const data = encodeRecordData(record);
  const writer = new ByteWriter();
  writer.bytes(encodeName(record.name));
  writer.u16(TYPE_CODE[record.type]);
  writer.u16(1);
  writer.u32(record.ttl);
  writer.u16(data.byteLength);
  writer.bytes(data);
  return writer.toUint8Array();
}

export function encodeDnsResponse(response: DnsWireResponse, maximumBytes = 512): Uint8Array {
  if (!Number.isInteger(response.id) || response.id < 0 || response.id > 65535) {
    throw new DnsWireError('InvalidRecord', 'A DNS message ID must be an unsigned 16-bit value.');
  }
  if (!Number.isInteger(response.rcode) || response.rcode < 0 || response.rcode > 15) {
    throw new DnsWireError('InvalidRecord', 'A DNS response code must fit in four bits.');
  }
  if (!Number.isInteger(maximumBytes) || maximumBytes < 12 || maximumBytes > 512) {
    throw new DnsWireError('InvalidRecord', 'DNS v1 response size must be between 12 and 512 bytes.');
  }

  const questionWriter = new ByteWriter();
  questionWriter.bytes(encodeName(response.question.name));
  questionWriter.u16(TYPE_CODE[response.question.type]);
  questionWriter.u16(1);
  const questionBytes = questionWriter.toUint8Array();
  if (12 + questionBytes.byteLength > maximumBytes) {
    throw new DnsWireError('InvalidRecord', 'The DNS question does not fit in the response size limit.');
  }

  const encodedAnswers: Uint8Array[] = [];
  const encodedAuthority: Uint8Array[] = [];
  let usedBytes = 12 + questionBytes.byteLength;
  let truncated = !!response.truncated;

  outer: for (const [records, destination] of [
    [response.answers, encodedAnswers],
    [response.authority || [], encodedAuthority]
  ] as const) {
    for (const record of records) {
      const encoded = encodeResourceRecord(record);
      if (usedBytes + encoded.byteLength > maximumBytes) {
        truncated = true;
        break outer;
      }
      destination.push(encoded);
      usedBytes += encoded.byteLength;
    }
  }

  const flags = 0x8000
    | (response.authoritative ? 0x0400 : 0)
    | (response.requestFlags & 0x0100)
    | (truncated ? 0x0200 : 0)
    | response.rcode;

  const header = new ByteWriter();
  header.u16(response.id);
  header.u16(flags);
  header.u16(1);
  header.u16(encodedAnswers.length);
  header.u16(encodedAuthority.length);
  header.u16(0);
  header.bytes(questionBytes);
  for (const record of encodedAnswers) header.bytes(record);
  for (const record of encodedAuthority) header.bytes(record);
  return header.toUint8Array();
}
