// Bounded ASN.1 DER primitives for Kerberos protocol messages.
// The codec intentionally supports only the one-octet tags used by RFC 4120.
const MAX_MESSAGE_LENGTH = 65_535;
const MAX_ELEMENT_LENGTH = 65_535;
const MAX_LENGTH_OCTETS = 4;
const MAX_CHILDREN = 256;
const MAX_DEPTH = 16;
const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

export class KerberosDerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KerberosDerError';
  }
}

function requireDer(condition: unknown, message: string): asserts condition {
  if (!condition) throw new KerberosDerError(message);
}

function copyBuffer(value: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(value.length);
  copy.set(value);
  return copy.buffer;
}

function encodeLength(length: number): Uint8Array {
  requireDer(Number.isSafeInteger(length) && length >= 0 && length <= MAX_ELEMENT_LENGTH,
    'DER element length is outside the supported bound.');
  if (length < 0x80) return Uint8Array.of(length);
  const bytes: number[] = [];
  let remaining = length;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining = Math.floor(remaining / 256);
  }
  requireDer(bytes.length <= MAX_LENGTH_OCTETS, 'DER length requires too many octets.');
  return Uint8Array.of(0x80 | bytes.length, ...bytes);
}

export function derTlv(tag: number, value: Uint8Array): Uint8Array {
  requireDer(Number.isInteger(tag) && tag >= 0 && tag <= 0xff && (tag & 0x1f) !== 0x1f,
    'DER tag must use the supported one-octet tag form.');
  requireDer(value instanceof Uint8Array && value.length <= MAX_ELEMENT_LENGTH,
    'DER value is outside the supported bound.');
  const length = encodeLength(value.length);
  requireDer(1 + length.length + value.length <= MAX_MESSAGE_LENGTH,
    'Encoded DER element exceeds the supported message size.');
  const result = new Uint8Array(1 + length.length + value.length);
  result[0] = tag;
  result.set(length, 1);
  result.set(value, 1 + length.length);
  return result;
}

function concat(parts: Uint8Array[]): Uint8Array {
  const length = parts.reduce((sum, part) => sum + part.length, 0);
  requireDer(length <= MAX_MESSAGE_LENGTH, 'DER message exceeds the supported size.');
  const result = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

export function derSequence(...encodedChildren: Uint8Array[]): Uint8Array {
  return derTlv(0x30, concat(encodedChildren));
}

export function derApplication(tagNumber: number, encodedValue: Uint8Array): Uint8Array {
  requireDer(Number.isInteger(tagNumber) && tagNumber >= 0 && tagNumber <= 30,
    'DER application tag is outside the supported range.');
  return derTlv(0x60 + tagNumber, encodedValue);
}

export function derExplicit(tagNumber: number, encodedValue: Uint8Array): Uint8Array {
  requireDer(Number.isInteger(tagNumber) && tagNumber >= 0 && tagNumber <= 30,
    'DER context tag is outside the supported range.');
  return derTlv(0xa0 + tagNumber, encodedValue);
}

export function derInteger(value: number | bigint): Uint8Array {
  let number = typeof value === 'bigint' ? value : BigInt(value);
  requireDer(typeof value === 'bigint' || Number.isSafeInteger(value), 'DER INTEGER must be a safe integer.');
  let length = 1;
  while (number < -(1n << BigInt(length * 8 - 1)) || number > (1n << BigInt(length * 8 - 1)) - 1n) {
    length += 1;
    requireDer(length <= 8, 'DER INTEGER exceeds the supported 64-bit range.');
  }
  let unsigned = number < 0n ? (1n << BigInt(length * 8)) + number : number;
  const bytes = new Uint8Array(length);
  for (let index = length - 1; index >= 0; index -= 1) {
    bytes[index] = Number(unsigned & 0xffn);
    unsigned >>= 8n;
  }
  return derTlv(0x02, bytes);
}

export function derOctetString(value: Uint8Array): Uint8Array {
  return derTlv(0x04, value);
}

export function derObjectIdentifier(value: string): Uint8Array {
  requireDer(typeof value === 'string' && value.length <= 128, 'DER OBJECT IDENTIFIER is invalid.');
  const parts = value.split('.').map(part => {
    requireDer(/^(0|[1-9]\\d*)$/.test(part), 'DER OBJECT IDENTIFIER arc is invalid.');
    const arc = BigInt(part);
    requireDer(arc >= 0n && arc <= 0xffffffffffffffffn, 'DER OBJECT IDENTIFIER arc is outside the supported range.');
    return arc;
  });
  requireDer(parts.length >= 2 && parts[0] <= 2n
    && (parts[0] === 2n || parts[1] <= 39n), 'DER OBJECT IDENTIFIER has invalid first arcs.');
  const encoded: number[] = [];
  const appendArc = (arc: bigint) => {
    const bytes = [Number(arc & 0x7fn)];
    let remaining = arc >> 7n;
    while (remaining > 0n) {
      bytes.unshift(Number(remaining & 0x7fn) | 0x80);
      remaining >>= 7n;
    }
    encoded.push(...bytes);
  };
  appendArc(parts[0] * 40n + parts[1]);
  for (const arc of parts.slice(2)) appendArc(arc);
  return derTlv(0x06, Uint8Array.from(encoded));
}


export function derGeneralString(value: string): Uint8Array {
  requireDer(typeof value === 'string' && value.length <= 1024 && !value.includes('\0'),
    'Kerberos GeneralString is invalid or too long.');
  return derTlv(0x1b, utf8Encoder.encode(value));
}

export function derGeneralizedTime(value: Date): Uint8Array {
  requireDer(value instanceof Date && Number.isFinite(value.getTime()), 'Kerberos time must be a valid Date.');
  const iso = value.toISOString();
  requireDer(iso.endsWith('.000Z'), 'Kerberos DER time requires whole-second precision.');
  const text = iso.slice(0, 4) + iso.slice(5, 7) + iso.slice(8, 10)
    + iso.slice(11, 13) + iso.slice(14, 16) + iso.slice(17, 19) + 'Z';
  return derTlv(0x18, utf8Encoder.encode(text));
}

export function derBitString(value: Uint8Array, unusedBits = 0): Uint8Array {
  requireDer(value instanceof Uint8Array && value.length <= 64
    && Number.isInteger(unusedBits) && unusedBits >= 0 && unusedBits <= 7,
    'DER BIT STRING parameters are invalid.');
  requireDer(value.length > 0 || unusedBits === 0, 'An empty DER BIT STRING cannot have unused bits.');
  if (value.length && unusedBits) {
    const mask = (1 << unusedBits) - 1;
    requireDer((value[value.length - 1] & mask) === 0, 'Unused DER BIT STRING bits must be zero.');
  }
  return derTlv(0x03, concat([Uint8Array.of(unusedBits), value]));
}

export interface KerberosDerElement {
  tag: number;
  tagClass: 'universal' | 'application' | 'context' | 'private';
  constructed: boolean;
  value: Uint8Array;
}

export class KerberosDerReader {
  private offset = 0;
  private children = 0;

  constructor(private readonly data: Uint8Array, private readonly depth = 0) {
    requireDer(data instanceof Uint8Array && data.length <= MAX_MESSAGE_LENGTH,
      'DER input exceeds the supported message size.');
    requireDer(depth <= MAX_DEPTH, 'DER nesting exceeds the supported depth.');
  }

  get done(): boolean {
    return this.offset === this.data.length;
  }

  get remaining(): number {
    return this.data.length - this.offset;
  }

  peekTag(): number | null {
    return this.done ? null : this.data[this.offset];
  }

  readElement(expectedTag?: number): KerberosDerElement {
    requireDer(!this.done, 'Unexpected end of DER input.');
    this.children += 1;
    requireDer(this.children <= MAX_CHILDREN, 'DER sequence contains too many elements.');

    const tag = this.data[this.offset++];
    const tagNumber = tag & 0x1f;
    requireDer(tagNumber !== 0x1f, 'High-tag-number DER form is not supported.');
    requireDer(tag !== 0x00, 'End-of-contents is not valid in DER.');
    if (expectedTag !== undefined) requireDer(tag === expectedTag, 'Unexpected DER tag.');

    requireDer(this.offset < this.data.length, 'DER length is missing.');
    const firstLength = this.data[this.offset++];
    let length: number;
    if (firstLength < 0x80) {
      length = firstLength;
    } else {
      const octetCount = firstLength & 0x7f;
      requireDer(octetCount > 0, 'Indefinite-length encoding is not valid in DER.');
      requireDer(octetCount <= MAX_LENGTH_OCTETS && this.offset + octetCount <= this.data.length,
        'DER length encoding is invalid.');
      requireDer(this.data[this.offset] !== 0, 'DER long-form length has a leading zero.');
      length = 0;
      for (let index = 0; index < octetCount; index += 1) {
        length = length * 256 + this.data[this.offset++];
      }
      requireDer(length >= 0x80, 'DER long-form length is not minimally encoded.');
    }
    requireDer(length <= MAX_ELEMENT_LENGTH && this.offset + length <= this.data.length,
      'DER element length exceeds the available input.');
    const value = this.data.slice(this.offset, this.offset + length);
    this.offset += length;
    const tagClass = (tag >>> 6) === 0 ? 'universal'
      : (tag >>> 6) === 1 ? 'application'
        : (tag >>> 6) === 2 ? 'context' : 'private';
    return { tag, tagClass, constructed: (tag & 0x20) !== 0, value };
  }

  readSequence(): KerberosDerReader {
    const element = this.readElement(0x30);
    requireDer(element.constructed, 'DER SEQUENCE must be constructed.');
    return new KerberosDerReader(element.value, this.depth + 1);
  }

  readApplication(tagNumber: number): KerberosDerReader {
    requireDer(Number.isInteger(tagNumber) && tagNumber >= 0 && tagNumber <= 30,
      'DER application tag is outside the supported range.');
    const element = this.readElement(0x60 + tagNumber);
    requireDer(element.constructed, 'Kerberos application value must be constructed.');
    return new KerberosDerReader(element.value, this.depth + 1);
  }

  readExplicit(tagNumber: number): KerberosDerReader {
    requireDer(Number.isInteger(tagNumber) && tagNumber >= 0 && tagNumber <= 30,
      'DER context tag is outside the supported range.');
    const element = this.readElement(0xa0 + tagNumber);
    requireDer(element.constructed, 'Kerberos explicit context value must be constructed.');
    return new KerberosDerReader(element.value, this.depth + 1);
  }

  readInteger(): bigint {
    const element = this.readElement(0x02);
    requireDer(!element.constructed && element.value.length > 0 && element.value.length <= 8,
      'DER INTEGER must contain 1 to 8 octets.');
    const bytes = element.value;
    if (bytes.length > 1) {
      requireDer(!(bytes[0] === 0x00 && (bytes[1] & 0x80) === 0)
        && !(bytes[0] === 0xff && (bytes[1] & 0x80) !== 0),
        'DER INTEGER is not minimally encoded.');
    }
    let number = 0n;
    for (const byte of bytes) number = (number << 8n) | BigInt(byte);
    if (bytes[0] & 0x80) number -= 1n << BigInt(bytes.length * 8);
    return number;
  }

  readInt32(): number {
    const value = this.readInteger();
    requireDer(value >= -0x80000000n && value <= 0x7fffffffn, 'DER INTEGER is outside the signed 32-bit range.');
    return Number(value);
  }

  readUInt32(): number {
    const value = this.readInteger();
    requireDer(value >= 0n && value <= 0xffffffffn, 'DER INTEGER is outside the unsigned 32-bit range.');
    return Number(value);
  }

  readOctetString(): Uint8Array {
    const element = this.readElement(0x04);
    requireDer(!element.constructed, 'DER OCTET STRING must be primitive.');
    return element.value;
  }

  readObjectIdentifier(): string {
    const element = this.readElement(0x06);
    requireDer(!element.constructed && element.value.length > 0 && element.value.length <= 128,
      'DER OBJECT IDENTIFIER is invalid.');
    const arcs: bigint[] = [];
    let offset = 0;
    while (offset < element.value.length) {
      let arc = 0n;
      let octets = 0;
      let first = true;
      while (true) {
        requireDer(offset < element.value.length && octets < 10,
          'DER OBJECT IDENTIFIER arc is truncated or too large.');
        const byte = element.value[offset++];
        if (first) requireDer(byte !== 0x80, 'DER OBJECT IDENTIFIER arc is not minimally encoded.');
        first = false;
        arc = (arc << 7n) | BigInt(byte & 0x7f);
        octets += 1;
        if ((byte & 0x80) === 0) break;
      }
      arcs.push(arc);
    }
    const firstCombined = arcs.shift()!;
    const firstArc = firstCombined < 40n ? 0n : firstCombined < 80n ? 1n : 2n;
    const secondArc = firstCombined - firstArc * 40n;
    return [firstArc, secondArc, ...arcs].map(arc => arc.toString()).join('.');
  }

  readBytes(length: number): Uint8Array {
    requireDer(Number.isInteger(length) && length >= 0 && this.offset + length <= this.data.length,
      'DER raw byte range exceeds the available input.');
    const value = this.data.slice(this.offset, this.offset + length);
    this.offset += length;
    return value;
  }

  readGeneralString(): string {
    const element = this.readElement(0x1b);
    requireDer(!element.constructed && element.value.length <= 1024, 'Kerberos GeneralString is invalid or too long.');
    let value: string;
    try { value = utf8Decoder.decode(element.value); }
    catch { throw new KerberosDerError('Kerberos GeneralString is not valid UTF-8.'); }
    requireDer(!value.includes('\0'), 'Kerberos GeneralString cannot contain NUL.');
    return value;
  }

  readGeneralizedTime(): Date {
    const element = this.readElement(0x18);
    requireDer(!element.constructed, 'DER GeneralizedTime must be primitive.');
    let value: string;
    try { value = utf8Decoder.decode(element.value); }
    catch { throw new KerberosDerError('Kerberos GeneralizedTime is not valid ASCII.'); }
    const match = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(value);
    requireDer(!!match, 'Kerberos GeneralizedTime must use YYYYMMDDHHMMSSZ.');
    const [, year, month, day, hour, minute, second] = match!;
    const date = new Date(Date.UTC(Number(year), Number(month) - 1, Number(day),
      Number(hour), Number(minute), Number(second)));
    requireDer(Number.isFinite(date.getTime())
      && date.getUTCFullYear() === Number(year)
      && date.getUTCMonth() + 1 === Number(month)
      && date.getUTCDate() === Number(day)
      && date.getUTCHours() === Number(hour)
      && date.getUTCMinutes() === Number(minute)
      && date.getUTCSeconds() === Number(second),
      'Kerberos GeneralizedTime contains an invalid calendar value.');
    return date;
  }

  readBitString(): { value: Uint8Array; unusedBits: number } {
    const element = this.readElement(0x03);
    requireDer(!element.constructed && element.value.length >= 1, 'DER BIT STRING is invalid.');
    const unusedBits = element.value[0];
    requireDer(unusedBits <= 7 && (element.value.length > 1 || unusedBits === 0),
      'DER BIT STRING unused-bit count is invalid.');
    const value = element.value.slice(1);
    if (value.length && unusedBits) {
      const mask = (1 << unusedBits) - 1;
      requireDer((value[value.length - 1] & mask) === 0, 'DER BIT STRING has non-zero unused bits.');
    }
    return { value, unusedBits };
  }

  finish(): void {
    requireDer(this.done, 'Unexpected trailing DER data.');
  }
}

export function decodeSingleDerElement(data: Uint8Array, expectedTag?: number): KerberosDerElement {
  const reader = new KerberosDerReader(data);
  const element = reader.readElement(expectedTag);
  reader.finish();
  return element;
}

export function derEncodeSequenceOf(values: Uint8Array[]): Uint8Array {
  return derSequence(...values);
}

export function derDecodeSequenceOf(data: Uint8Array, expectedTag = 0x30): KerberosDerReader {
  const reader = new KerberosDerReader(data);
  const element = reader.readElement(expectedTag);
  requireDer(element.constructed, 'DER sequence-of value must be constructed.');
  reader.finish();
  return new KerberosDerReader(element.value, 1);
}
