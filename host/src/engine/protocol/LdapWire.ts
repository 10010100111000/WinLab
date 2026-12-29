// Bounded LDAPv3 BER codec for the WinLab Host protocol service.
// One LDAP message is transported as one bounded simulated TCP PDU. This is
// not a general-purpose LDAP library or a complete TCP implementation.
const MAX_PDU = 4280;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

export type LdapFilter =
  | { op: 'and' | 'or'; filters: LdapFilter[] }
  | { op: 'not'; filter: LdapFilter }
  | { op: 'eq'; attribute: string; value: string }
  | { op: 'present'; attribute: string }
  | { op: 'substring'; attribute: string; initial?: string; any: string[]; final?: string };

export interface LdapBindRequest {
  kind: 'bind';
  messageId: number;
  version: number;
  name: string;
  password: string;
}

export interface LdapSaslBindRequest {
  kind: 'sasl-bind';
  messageId: number;
  version: number;
  name: string;
  mechanism: string;
  credentials: Uint8Array;
}

export interface LdapAttributeValues {
  type: string;
  values: string[];
}

export interface LdapAddRequest {
  kind: 'add';
  messageId: number;
  dn: string;
  attributes: LdapAttributeValues[];
}

export interface LdapModifyRequest {
  kind: 'modify';
  messageId: number;
  dn: string;
  changes: Array<{ operation: 'add' | 'delete' | 'replace'; attribute: LdapAttributeValues }>;
}

export interface LdapDeleteRequest {
  kind: 'delete';
  messageId: number;
  dn: string;
}

export interface LdapSearchRequest {
  kind: 'search';
  messageId: number;
  baseDn: string;
  scope: 'base' | 'one-level' | 'subtree';
  sizeLimit: number;
  timeLimit: number;
  typesOnly: boolean;
  filter: LdapFilter;
  attributes: string[];
  pageSize: number;
  cookie: Uint8Array;
}

export interface LdapUnbindRequest {
  kind: 'unbind';
  messageId: number;
}

export type LdapRequest = LdapBindRequest | LdapSaslBindRequest | LdapSearchRequest
  | LdapAddRequest | LdapModifyRequest | LdapDeleteRequest | LdapUnbindRequest;

export type LdapResponse =
  | { kind: 'bind'; messageId: number; resultCode: number; matchedDn: string; diagnosticMessage: string; serverSaslCreds?: Uint8Array }
  | { kind: 'add' | 'modify' | 'delete'; messageId: number; resultCode: number; matchedDn: string; diagnosticMessage: string }
  | { kind: 'search-entry'; messageId: number; objectName: string; attributes: Array<{ type: string; values: Uint8Array[] }> }
  | { kind: 'search-done'; messageId: number; resultCode: number; matchedDn: string; diagnosticMessage: string; estimatedSize?: number; cookie?: Uint8Array };

export class LdapWireError extends Error {
  constructor(readonly resultCode: number, message: string) {
    super(message);
    this.name = 'LdapWireError';
  }
}

const bytes = (...values: number[]) => Uint8Array.from(values);

function join(...parts: Uint8Array[]): Uint8Array {
  const size = parts.reduce((total, part) => total + part.length, 0);
  const result = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

function requireWire(condition: unknown, resultCode: number, message: string): asserts condition {
  if (!condition) throw new LdapWireError(resultCode, message);
}

function encodeLength(length: number): Uint8Array {
  requireWire(Number.isInteger(length) && length >= 0 && length <= MAX_PDU, 2, 'Invalid BER length.');
  if (length < 128) return bytes(length);
  const encoded: number[] = [];
  let value = length;
  while (value > 0) {
    encoded.unshift(value & 255);
    value = Math.floor(value / 256);
  }
  return bytes(0x80 | encoded.length, ...encoded);
}

function tlv(tag: number, ...parts: Uint8Array[]): Uint8Array {
  const value = join(...parts);
  requireWire(value.length <= MAX_PDU, 2, 'BER value exceeds the LDAP PDU limit.');
  return join(bytes(tag), encodeLength(value.length), value);
}

const octets = (value: string | Uint8Array) => tlv(0x04, typeof value === 'string' ? encoder.encode(value) : value);

function integer(value: number, tag = 0x02): Uint8Array {
  requireWire(Number.isSafeInteger(value) && value >= 0 && value <= 0x7fffffff, 2, 'Invalid LDAP integer.');
  const encoded: number[] = [];
  let current = value;
  do {
    encoded.unshift(current & 255);
    current = Math.floor(current / 256);
  } while (current > 0);
  if (encoded[0] & 0x80) encoded.unshift(0);
  return tlv(tag, bytes(...encoded));
}

function boolean(value: boolean): Uint8Array {
  return tlv(0x01, bytes(value ? 0xff : 0x00));
}

function sequence(...parts: Uint8Array[]): Uint8Array {
  return tlv(0x30, ...parts);
}

function ldapMessage(messageId: number, protocolOp: Uint8Array, controls?: Uint8Array[]): Uint8Array {
  requireWire(Number.isInteger(messageId) && messageId > 0 && messageId <= 0x7fffffff, 2, 'Invalid LDAP message ID.');
  return tlv(0x30, integer(messageId), protocolOp, ...(controls?.length ? [tlv(0xa0, ...controls)] : []));
}

class Reader {
  private offset = 0;
  constructor(private readonly data: Uint8Array) {}

  get done(): boolean {
    return this.offset === this.data.length;
  }

  readAny(): { tag: number; value: Uint8Array } {
    requireWire(this.offset + 2 <= this.data.length, 2, 'Truncated BER element.');
    const tag = this.data[this.offset++];
    let length = this.data[this.offset++];
    if (length & 0x80) {
      const count = length & 0x7f;
      requireWire(count >= 1 && count <= 4 && this.offset + count <= this.data.length, 2, 'Invalid BER length encoding.');
      requireWire(this.data[this.offset] !== 0, 2, 'Non-minimal BER length encoding.');
      length = 0;
      for (let index = 0; index < count; index += 1) length = length * 256 + this.data[this.offset++];
      requireWire(length >= 128, 2, 'Non-minimal BER long-form length.');
    }
    requireWire(length <= MAX_PDU && this.offset + length <= this.data.length, 2, 'Truncated or oversized BER value.');
    const value = this.data.slice(this.offset, this.offset + length);
    this.offset += length;
    return { tag, value };
  }

  take(tag: number): Uint8Array {
    const item = this.readAny();
    requireWire(item.tag === tag, 2, 'Unexpected BER tag.');
    return item.value;
  }

  child(tag: number): Reader {
    return new Reader(this.take(tag));
  }

  str(tag = 0x04): string {
    try {
      return decoder.decode(this.take(tag));
    } catch {
      throw new LdapWireError(2, 'LDAP string is not valid UTF-8.');
    }
  }

  number(tag = 0x02): number {
    const value = this.take(tag);
    requireWire(value.length > 0 && value.length <= 4 && !(value[0] & 0x80), 2, 'Invalid non-negative BER integer.');
    let result = 0;
    for (const byte of value) result = result * 256 + byte;
    requireWire(Number.isSafeInteger(result), 2, 'BER integer is outside the supported range.');
    return result;
  }

  bool(): boolean {
    const value = this.take(0x01);
    requireWire(value.length === 1, 2, 'Invalid BER Boolean.');
    return value[0] !== 0;
  }

  finish(): void {
    requireWire(this.done, 2, 'Unexpected trailing BER data.');
  }
}

function encodeFilter(filter: LdapFilter, depth = 1, counter = { count: 0 }): Uint8Array {
  counter.count += 1;
  requireWire(depth <= 8 && counter.count <= 64, 18, 'LDAP filter exceeds the supported depth or condition count.');
  requireWire(!!filter && typeof filter === 'object', 18, 'Invalid LDAP filter node.');
  if (filter.op === 'and' || filter.op === 'or') {
    requireWire(Array.isArray(filter.filters) && filter.filters.length > 0 && filter.filters.length <= 16,
      18, 'LDAP filter exceeds the supported condition count.');
    return tlv(filter.op === 'and' ? 0xa0 : 0xa1,
      ...filter.filters.map(child => encodeFilter(child, depth + 1, counter)));
  }
  if (filter.op === 'not') return tlv(0xa2, encodeFilter(filter.filter, depth + 1, counter));
  if (filter.op === 'eq') {
    requireWire(typeof filter.attribute === 'string' && filter.attribute.length > 0 && filter.attribute.length <= 128
      && typeof filter.value === 'string', 18, 'Invalid LDAP equality filter.');
    return tlv(0xa3, octets(filter.attribute), octets(filter.value));
  }
  if (filter.op === 'present') {
    requireWire(typeof filter.attribute === 'string' && filter.attribute.length > 0 && filter.attribute.length <= 128,
      18, 'Invalid LDAP presence filter.');
    return tlv(0x87, encoder.encode(filter.attribute));
  }
  if (filter.op !== 'substring') throw new LdapWireError(18, 'The LDAP filter type is not supported.');
  requireWire(typeof filter.attribute === 'string' && filter.attribute.length > 0 && filter.attribute.length <= 128
    && Array.isArray(filter.any) && filter.any.length <= 16
    && filter.any.every(value => typeof value === 'string')
    && (filter.initial === undefined || typeof filter.initial === 'string')
    && (filter.final === undefined || typeof filter.final === 'string'),
    18, 'Invalid LDAP substring filter.');
  const components: Uint8Array[] = [];
  if (filter.initial !== undefined) components.push(tlv(0x80, encoder.encode(filter.initial)));
  for (const value of filter.any) components.push(tlv(0x81, encoder.encode(value)));
  if (filter.final !== undefined) components.push(tlv(0x82, encoder.encode(filter.final)));
  requireWire(components.length > 0, 18, 'LDAP substring filter is empty.');
  return tlv(0xa4, octets(filter.attribute), sequence(...components));
}

function decodeFilter(reader: Reader, depth = 1, counter = { count: 0 }): LdapFilter {
  counter.count += 1;
  requireWire(depth <= 8 && counter.count <= 64, 18, 'LDAP filter exceeds the supported depth or condition count.');
  const item = reader.readAny();
  if (item.tag === 0xa0 || item.tag === 0xa1) {
    const children = new Reader(item.value);
    const filters: LdapFilter[] = [];
    while (!children.done) filters.push(decodeFilter(children, depth + 1, counter));
    requireWire(filters.length > 0 && filters.length <= 16, 18, 'LDAP compound filter must contain 1 to 16 children.');
    return { op: item.tag === 0xa0 ? 'and' : 'or', filters };
  }
  if (item.tag === 0xa2) {
    const child = new Reader(item.value);
    const filter = decodeFilter(child, depth + 1, counter);
    child.finish();
    return { op: 'not', filter };
  }
  if (item.tag === 0xa3) {
    const pair = new Reader(item.value);
    const attribute = pair.str();
    const value = pair.str();
    pair.finish();
    requireWire(attribute.length > 0 && attribute.length <= 128, 18, 'Invalid LDAP equality attribute.');
    return { op: 'eq', attribute, value };
  }
  if (item.tag === 0x87) {
    let attribute: string;
    try { attribute = decoder.decode(item.value); }
    catch { throw new LdapWireError(18, 'Invalid LDAP presence attribute.'); }
    requireWire(attribute.length > 0 && attribute.length <= 128, 18, 'Invalid LDAP presence attribute.');
    return { op: 'present', attribute };
  }
  if (item.tag === 0xa4) {
    const pair = new Reader(item.value);
    const attribute = pair.str();
    const components = pair.child(0x30);
    pair.finish();
    let initial: string | undefined;
    let final: string | undefined;
    const any: string[] = [];
    let phase = 0;
    while (!components.done) {
      const part = components.readAny();
      let value: string;
      try { value = decoder.decode(part.value); }
      catch { throw new LdapWireError(18, 'Invalid LDAP substring component.'); }
      if (part.tag === 0x80) {
        requireWire(initial === undefined && phase === 0, 18, 'LDAP substring initial component is out of order.');
        initial = value;
        phase = 1;
      } else if (part.tag === 0x81) {
        requireWire(final === undefined, 18, 'LDAP substring any component follows final component.');
        any.push(value);
        phase = 2;
      } else if (part.tag === 0x82) {
        requireWire(final === undefined, 18, 'LDAP substring has multiple final components.');
        final = value;
        phase = 3;
      } else {
        throw new LdapWireError(18, 'Unsupported LDAP substring component.');
      }
    }
    requireWire(attribute.length > 0 && attribute.length <= 128 && (initial !== undefined || any.length || final !== undefined), 18, 'Invalid LDAP substring filter.');
    return { op: 'substring', attribute, ...(initial !== undefined ? { initial } : {}), any, ...(final !== undefined ? { final } : {}) };
  }
  throw new LdapWireError(18, 'The LDAP filter type is not supported.');
}

function encodePagedControl(size: number, cookie: Uint8Array): Uint8Array {
  requireWire(Number.isInteger(size) && size >= 0 && size <= 1_000_000 && cookie.length <= 64, 2, 'Invalid LDAP Paged Results size or cookie.');
  const value = sequence(integer(size), octets(cookie));
  return sequence(octets('1.2.840.113556.1.4.319'), octets(value));
}

function decodeControls(reader: Reader, maximumSize = 1_000_000, minimumSize = 0): { size: number; cookie: Uint8Array } {
  let size = 0;
  let cookie: Uint8Array<ArrayBufferLike> = new Uint8Array();
  while (!reader.done) {
    const control = reader.child(0x30);
    const oid = control.str();
    let critical = false;
    let value: Uint8Array | undefined;
    if (!control.done) {
      const next = control.readAny();
      if (next.tag === 0x01) {
        requireWire(next.value.length === 1, 2, 'Invalid LDAP control criticality.');
        critical = next.value[0] !== 0;
        if (!control.done) value = control.take(0x04);
      } else if (next.tag === 0x04) {
        value = next.value;
      } else {
        throw new LdapWireError(2, 'Invalid LDAP control encoding.');
      }
    }
    control.finish();
    if (oid === '1.2.840.113556.1.4.319') {
      requireWire(value !== undefined, 2, 'Paged Results control requires a value.');
      const paged = new Reader(value);
      const inner = paged.child(0x30);
      size = inner.number();
      cookie = inner.take(0x04);
      inner.finish();
      paged.finish();
      requireWire(size >= minimumSize && size <= maximumSize && cookie.length <= 64, 2, 'Invalid LDAP Paged Results control.');
    } else if (critical) {
      throw new LdapWireError(12, 'A critical LDAP control is not supported.');
    }
  }
  return { size, cookie };
}

export function encodeBindRequest(messageId: number, name: string, password: string): Uint8Array {
  const operation = tlv(0x60, integer(3), octets(name), tlv(0x80, encoder.encode(password)));
  const payload = ldapMessage(messageId, operation);
  requireWire(payload.length <= MAX_PDU, 2, 'LDAP Bind request exceeds the PDU limit.');
  return payload;
}

export function encodeSaslBindRequest(
  messageId: number, mechanism: string, credentials: Uint8Array, name = ''
): Uint8Array {
  requireWire(mechanism.length > 0 && mechanism.length <= 64, 2, 'Invalid SASL mechanism.');
  const sasl = tlv(0xa3, octets(mechanism), octets(credentials));
  const operation = tlv(0x60, integer(3), octets(name), sasl);
  const payload = ldapMessage(messageId, operation);
  requireWire(payload.length <= MAX_PDU, 2, 'LDAP SASL Bind request exceeds the PDU limit.');
  return payload;
}

function encodeAttributeValues(attribute: LdapAttributeValues): Uint8Array {
  requireWire(attribute.type.length > 0 && attribute.type.length <= 128
    && attribute.values.length <= 64
    && attribute.values.every(value => value.length <= 2048), 2, 'Invalid LDAP attribute values.');
  return sequence(octets(attribute.type), tlv(0x31, ...attribute.values.map(value => octets(value))));
}

export function encodeAddRequest(messageId: number, dn: string, attributes: LdapAttributeValues[]): Uint8Array {
  requireWire(dn.length > 0 && dn.length <= 2048 && attributes.length >= 1 && attributes.length <= 64,
    2, 'Invalid LDAP Add request.');
  const operation = tlv(0x68, octets(dn), sequence(...attributes.map(encodeAttributeValues)));
  const payload = ldapMessage(messageId, operation);
  requireWire(payload.length <= MAX_PDU, 2, 'LDAP Add request exceeds the PDU limit.');
  return payload;
}

export function encodeModifyRequest(
  messageId: number,
  dn: string,
  changes: LdapModifyRequest['changes']
): Uint8Array {
  requireWire(dn.length > 0 && dn.length <= 2048 && changes.length >= 1 && changes.length <= 64,
    2, 'Invalid LDAP Modify request.');
  const operations = { add: 0, delete: 1, replace: 2 } as const;
  const operation = tlv(0x66, octets(dn), sequence(...changes.map(change =>
    sequence(integer(operations[change.operation], 0x0a), encodeAttributeValues(change.attribute)))));
  const payload = ldapMessage(messageId, operation);
  requireWire(payload.length <= MAX_PDU, 2, 'LDAP Modify request exceeds the PDU limit.');
  return payload;
}

export function encodeDeleteRequest(messageId: number, dn: string): Uint8Array {
  requireWire(dn.length > 0 && dn.length <= 2048, 2, 'Invalid LDAP Delete request.');
  return ldapMessage(messageId, tlv(0x4a, encoder.encode(dn)));
}

export function encodeSearchRequest(input: {
  messageId: number;
  baseDn: string;
  scope: 'base' | 'one-level' | 'subtree';
  filter: LdapFilter;
  attributes?: string[];
  pageSize?: number;
  cookie?: Uint8Array;
  sizeLimit?: number;
  timeLimit?: number;
  typesOnly?: boolean;
}): Uint8Array {
  const scopes = { base: 0, 'one-level': 1, subtree: 2 } as const;
  const attrs = input.attributes || [];
  requireWire(attrs.length <= 128 && attrs.every(value => value.length > 0 && value.length <= 128), 2, 'Invalid LDAP attribute selection.');
  const operation = tlv(0x63,
    octets(input.baseDn),
    integer(scopes[input.scope], 0x0a),
    integer(0, 0x0a),
    integer(input.sizeLimit || 0),
    integer(input.timeLimit || 0),
    boolean(input.typesOnly === true),
    encodeFilter(input.filter),
    sequence(...attrs.map(octets))
  );
  const pageSize = input.pageSize || 0;
  const pageCookie = input.cookie || new Uint8Array();
  requireWire(pageSize === 0 ? pageCookie.length === 0 : pageSize >= 1 && pageSize <= 500, 2, 'Invalid LDAP paging request.');
  const controls = pageSize > 0 ? [encodePagedControl(pageSize, pageCookie)] : undefined;
  const payload = ldapMessage(input.messageId, operation, controls);
  requireWire(payload.length <= MAX_PDU, 2, 'LDAP Search request exceeds the PDU limit.');
  return payload;
}

export function encodeUnbindRequest(messageId: number): Uint8Array {
  return ldapMessage(messageId, tlv(0x42));
}

export function decodeLdapRequest(payload: Uint8Array): LdapRequest {
  requireWire(payload instanceof Uint8Array && payload.length > 0 && payload.length <= MAX_PDU, 2, 'Invalid LDAP PDU size.');
  const packet = new Reader(payload);
  const message = packet.child(0x30);
  const messageId = message.number();
  requireWire(messageId > 0, 2, 'LDAP message ID must be positive.');
  const operation = message.readAny();
  let request: LdapRequest;
  if (operation.tag === 0x60) {
    const body = new Reader(operation.value);
    const version = body.number();
    const name = body.str();
    const authentication = body.readAny();
    body.finish();
    requireWire(version === 3, 2, 'Only LDAP version 3 is supported.');
    if (authentication.tag === 0xa3) {
      const sasl = new Reader(authentication.value);
      const mechanism = sasl.str();
      const credentials = sasl.done ? new Uint8Array() : sasl.take(0x04);
      sasl.finish();
      requireWire(mechanism.length > 0 && mechanism.length <= 64, 2, 'Invalid SASL mechanism.');
      request = { kind: 'sasl-bind', messageId, version, name, mechanism, credentials };
    } else {
      requireWire(authentication.tag === 0x80, 7, 'The LDAP Bind authentication method is not supported.');
      let password: string;
      try { password = decoder.decode(authentication.value); }
      catch { throw new LdapWireError(2, 'LDAP Bind password is not valid UTF-8.'); }
      request = { kind: 'bind', messageId, version, name, password };
    }
  } else if (operation.tag === 0x63) {
    const body = new Reader(operation.value);
    const baseDn = body.str();
    const scopeValue = body.number(0x0a);
    const derefAliases = body.number(0x0a);
    const sizeLimit = body.number();
    const timeLimit = body.number();
    const typesOnly = body.bool();
    const filter = decodeFilter(body);
    const attributesReader = body.child(0x30);
    const attributes: string[] = [];
    while (!attributesReader.done) attributes.push(attributesReader.str());
    body.finish();
    requireWire(scopeValue <= 2 && derefAliases === 0, 2, 'The LDAP Search scope or alias dereferencing mode is not supported.');
    requireWire(attributes.length <= 128 && attributes.every(value => value.length > 0 && value.length <= 128), 2, 'Invalid LDAP attribute selection.');
    let pageSize = 0;
    let cookie: Uint8Array<ArrayBufferLike> = new Uint8Array();
    if (!message.done) {
      const controls = message.child(0xa0);
      const parsed = decodeControls(controls, 500, 1);
      controls.finish();
      pageSize = parsed.size;
      cookie = parsed.cookie;
    }
    request = {
      kind: 'search', messageId, baseDn,
      scope: scopeValue === 0 ? 'base' : scopeValue === 1 ? 'one-level' : 'subtree',
      sizeLimit, timeLimit, typesOnly, filter, attributes, pageSize, cookie
    };
  } else if (operation.tag === 0x68 || operation.tag === 0x66) {
    const body = new Reader(operation.value);
    const dn = body.str();
    requireWire(dn.length > 0 && dn.length <= 2048, 2, 'Invalid LDAP write DN.');
    const list = body.child(0x30);
    body.finish();
    const readAttribute = (reader: Reader): LdapAttributeValues => {
      const type = reader.str();
      const valuesReader = reader.child(0x31);
      const values: string[] = [];
      while (!valuesReader.done) values.push(valuesReader.str());
      reader.finish();
      requireWire(type.length > 0 && type.length <= 128 && values.length <= 64, 2, 'Invalid LDAP attribute values.');
      return { type, values };
    };
    if (operation.tag === 0x68) {
      const attributes: LdapAttributeValues[] = [];
      while (!list.done) attributes.push(readAttribute(list.child(0x30)));
      requireWire(attributes.length >= 1 && attributes.length <= 64, 2, 'Invalid LDAP Add request.');
      request = { kind: 'add', messageId, dn, attributes };
    } else {
      const names = ['add', 'delete', 'replace'] as const;
      const changes: LdapModifyRequest['changes'] = [];
      while (!list.done) {
        const change = list.child(0x30);
        const op = change.number(0x0a);
        requireWire(op <= 2, 2, 'Invalid LDAP Modify operation.');
        const attribute = readAttribute(change.child(0x30));
        change.finish();
        changes.push({ operation: names[op], attribute });
      }
      requireWire(changes.length >= 1 && changes.length <= 64, 2, 'Invalid LDAP Modify request.');
      request = { kind: 'modify', messageId, dn, changes };
    }
  } else if (operation.tag === 0x4a) {
    let dn: string;
    try { dn = decoder.decode(operation.value); }
    catch { throw new LdapWireError(2, 'LDAP Delete DN is not valid UTF-8.'); }
    requireWire(dn.length > 0 && dn.length <= 2048, 2, 'Invalid LDAP Delete DN.');
    request = { kind: 'delete', messageId, dn };
  } else if (operation.tag === 0x42) {
    requireWire(operation.value.length === 0, 2, 'LDAP Unbind must have an empty value.');
    request = { kind: 'unbind', messageId };
  } else {
    throw new LdapWireError(2, 'The LDAP operation is not supported.');
  }
  if (message.done) {
    // No controls.
  } else if (request.kind !== 'search') {
    throw new LdapWireError(2, 'Controls are only supported on LDAP Search in this phase.');
  }
  message.finish();
  packet.finish();
  return request;
}

export function encodeBindResponse(
  messageId: number, resultCode: number, diagnosticMessage = '', matchedDn = '',
  serverSaslCreds?: Uint8Array
): Uint8Array {
  return ldapMessage(messageId, tlv(0x61, integer(resultCode, 0x0a), octets(matchedDn), octets(diagnosticMessage),
    ...(serverSaslCreds ? [tlv(0x87, serverSaslCreds)] : [])));
}

export function encodeWriteResponse(
  kind: 'add' | 'modify' | 'delete', messageId: number, resultCode: number,
  diagnosticMessage = '', matchedDn = ''
): Uint8Array {
  const tags = { add: 0x69, modify: 0x67, delete: 0x6b } as const;
  return ldapMessage(messageId, tlv(tags[kind], integer(resultCode, 0x0a), octets(matchedDn), octets(diagnosticMessage)));
}

export function encodeSearchEntry(messageId: number, objectName: string, attributes: Array<{ type: string; values: Uint8Array[] }>): Uint8Array {
  const partial = attributes.map(attribute => sequence(
    octets(attribute.type),
    tlv(0x31, ...attribute.values.map(value => octets(value)))
  ));
  return ldapMessage(messageId, tlv(0x64, octets(objectName), sequence(...partial)));
}

export function encodeSearchDone(
  messageId: number,
  resultCode: number,
  diagnosticMessage = '',
  estimatedSize = 0,
  cookie: Uint8Array<ArrayBufferLike> = new Uint8Array(),
  matchedDn = '',
  includePagedControl = estimatedSize > 0 || cookie.length > 0
): Uint8Array {
  const controls = includePagedControl ? [encodePagedControl(estimatedSize, cookie)] : undefined;
  return ldapMessage(messageId, tlv(0x65, integer(resultCode, 0x0a), octets(matchedDn), octets(diagnosticMessage)), controls);
}

export function decodeLdapResponse(payload: Uint8Array): LdapResponse {
  requireWire(payload instanceof Uint8Array && payload.length > 0 && payload.length <= MAX_PDU, 2, 'Invalid LDAP response size.');
  const packet = new Reader(payload);
  const message = packet.child(0x30);
  const messageId = message.number();
  const operation = message.readAny();
  let response: LdapResponse;
  if (operation.tag === 0x61 || operation.tag === 0x65
    || operation.tag === 0x69 || operation.tag === 0x67 || operation.tag === 0x6b) {
    const body = new Reader(operation.value);
    const resultCode = body.number(0x0a);
    const matchedDn = body.str();
    const diagnosticMessage = body.str();
    let serverSaslCreds: Uint8Array | undefined;
    if (!body.done) serverSaslCreds = body.take(0x87);
    body.finish();
    if (operation.tag === 0x61) {
      response = { kind: 'bind', messageId, resultCode, matchedDn, diagnosticMessage, serverSaslCreds };
    } else if (operation.tag !== 0x65) {
      const kinds = { 0x69: 'add', 0x67: 'modify', 0x6b: 'delete' } as const;
      response = { kind: kinds[operation.tag as 0x69 | 0x67 | 0x6b], messageId, resultCode, matchedDn, diagnosticMessage };
    } else {
      let estimatedSize: number | undefined;
      let cookie: Uint8Array | undefined;
      if (!message.done) {
        const controls = message.child(0xa0);
        const parsed = decodeControls(controls, 1_000_000, 0);
        controls.finish();
        estimatedSize = parsed.size;
        cookie = parsed.cookie;
      }
      response = { kind: 'search-done', messageId, resultCode, matchedDn, diagnosticMessage, estimatedSize, cookie };
    }
  } else if (operation.tag === 0x64) {
    const body = new Reader(operation.value);
    const objectName = body.str();
    const list = body.child(0x30);
    const attributes: Array<{ type: string; values: Uint8Array[] }> = [];
    while (!list.done) {
      const item = list.child(0x30);
      const type = item.str();
      const values = item.child(0x31);
      const decoded: Uint8Array[] = [];
      while (!values.done) decoded.push(values.take(0x04));
      item.finish();
      attributes.push({ type, values: decoded });
    }
    body.finish();
    response = { kind: 'search-entry', messageId, objectName, attributes };
  } else {
    throw new LdapWireError(2, 'The LDAP response operation is not supported.');
  }
  if (!message.done) {
    const controls = message.child(0xa0);
    controls.finish();
  }
  message.finish();
  packet.finish();
  return response;
}

export function encodeOffsetCookie(offset: number): Uint8Array {
  requireWire(Number.isSafeInteger(offset) && offset >= 0 && offset <= 0x7fffffff, 2, 'Invalid LDAP paging offset.');
  if (offset === 0) return new Uint8Array();
  const result = new Uint8Array(4);
  new DataView(result.buffer).setUint32(0, offset, false);
  return result;
}

export function decodeOffsetCookie(cookie: Uint8Array): number {
  requireWire(cookie.length === 0 || cookie.length === 4, 2, 'Invalid LDAP paging cookie.');
  return cookie.length ? new DataView(cookie.buffer, cookie.byteOffset, cookie.byteLength).getUint32(0, false) : 0;
}

export function encodeSidValue(sid: string): Uint8Array {
  const parts = sid.split('-');
  requireWire(parts.length >= 4 && parts[0] === 'S' && parts[1] === '1', 21, 'Invalid SID.');
  const revision = Number(parts[1]);
  const authority = Number(parts[2]);
  const subAuthorities = parts.slice(3).map(Number);
  requireWire(revision === 1 && Number.isInteger(authority) && authority >= 0 && authority <= 0xffffffffffff
    && subAuthorities.length <= 15 && subAuthorities.every(value => Number.isInteger(value) && value >= 0 && value <= 0xffffffff), 21, 'Invalid SID.');
  const result = new Uint8Array(8 + subAuthorities.length * 4);
  result[0] = revision;
  result[1] = subAuthorities.length;
  let remaining = authority;
  for (let index = 7; index >= 2; index -= 1) {
    result[index] = remaining & 255;
    remaining = Math.floor(remaining / 256);
  }
  const view = new DataView(result.buffer);
  subAuthorities.forEach((value, index) => view.setUint32(8 + index * 4, value, true));
  return result;
}

export function encodeGuidValue(guid: string): Uint8Array {
  requireWire(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(guid), 21, 'Invalid GUID.');
  const raw = guid.replace(/-/g, '').match(/../g)!.map(value => parseInt(value, 16));
  return Uint8Array.from([...raw.slice(0, 4).reverse(), ...raw.slice(4, 6).reverse(), ...raw.slice(6, 8).reverse(), ...raw.slice(8)]);
}

export function decodeGuidValue(value: Uint8Array): string {
  requireWire(value.length === 16, 21, 'Invalid GUID value.');
  const hex = (part: Uint8Array) => [...part].map(byte => byte.toString(16).padStart(2, '0')).join('');
  return [
    hex(value.slice(0, 4).reverse()),
    hex(value.slice(4, 6).reverse()),
    hex(value.slice(6, 8).reverse()),
    hex(value.slice(8, 10)),
    hex(value.slice(10, 16))
  ].join('-');
}
