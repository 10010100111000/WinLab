// Bounded LDAP Ping wire subset: RFC 4511 SearchRequest/SearchResultEntry/
// SearchResultDone and MS-ADTS 6.3.1.9, 6.3.3 (NETLOGON_NT_VERSION_5EX).
// The simulated UDP transport is limited to 512 bytes. No bind, general
// LDAP, credentials, account lookup, or optional Netlogon versions here.
const MAX = 512;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });
const bytes = (...values: number[]) => Uint8Array.from(values);
function join(...parts: Uint8Array[]): Uint8Array {
  const size = parts.reduce((n, p) => n + p.length, 0);
  const result = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) { result.set(part, offset); offset += part.length; }
  return result;
}
function requireWire(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}
function tlv(tag: number, ...parts: Uint8Array[]): Uint8Array {
  const value = join(...parts);
  requireWire(value.length <= MAX, 'BER value exceeds UDP limit.');
  const length = value.length < 128 ? bytes(value.length)
    : value.length < 256 ? bytes(0x81, value.length) : bytes(0x82, value.length >> 8, value.length & 255);
  return join(bytes(tag), length, value);
}
const octets = (value: string | Uint8Array) => tlv(4, typeof value === 'string' ? textEncoder.encode(value) : value);
function integer(value: number, tag = 2): Uint8Array {
  requireWire(Number.isInteger(value) && value >= 0 && value <= 0x7fffffff, 'Invalid BER integer.');
  const data: number[] = [];
  do { data.unshift(value & 255); value >>>= 8; } while (value);
  if (data[0] & 128) data.unshift(0);
  return tlv(tag, bytes(...data));
}
function packet(...parts: Uint8Array[]): Uint8Array {
  const value = join(...parts);
  requireWire(value.length <= MAX, 'LDAP Ping exceeds UDP limit.');
  return value;
}
class Reader {
  private offset = 0;
  constructor(private readonly data: Uint8Array) {}
  get done(): boolean { return this.offset === this.data.length; }
  take(tag: number): Uint8Array {
    requireWire(this.offset + 2 <= this.data.length && this.data[this.offset++] === tag, 'Unexpected BER tag.');
    let size = this.data[this.offset++];
    if (size & 128) {
      const count = size & 127;
      requireWire(count >= 1 && count <= 2 && this.offset + count <= this.data.length, 'Invalid BER length.');
      size = 0;
      for (let i = 0; i < count; i++) size = size * 256 + this.data[this.offset++];
    }
    requireWire(size <= MAX && this.offset + size <= this.data.length, 'Truncated BER value.');
    const value = this.data.slice(this.offset, this.offset + size);
    this.offset += size;
    return value;
  }
  child(tag: number): Reader { return new Reader(this.take(tag)); }
  str(): string { return textDecoder.decode(this.take(4)); }
  number(tag = 2): number {
    const value = this.take(tag);
    requireWire(value.length > 0 && value.length <= 4 && !(value[0] & 128), 'Invalid BER integer.');
    return value.reduce((n, b) => n * 256 + b, 0);
  }
  finish(): void { requireWire(this.done, 'Unexpected trailing BER data.'); }
}
function readPacket(payload: Uint8Array): Reader {
  requireWire(payload.length > 0 && payload.length <= MAX, 'Invalid LDAP Ping size.');
  return new Reader(payload);
}
function le(value: number, size: 2 | 4): Uint8Array {
  const result = new Uint8Array(size);
  const view = new DataView(result.buffer);
  if (size === 2) view.setUint16(0, value, true); else view.setUint32(0, value, true);
  return result;
}
const NT_VERSION = 5; // NETLOGON_NT_VERSION_1 | NETLOGON_NT_VERSION_5EX
const hostname = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
export const DOMAIN_GUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function validGuid(guid: string): boolean {
  return DOMAIN_GUID_PATTERN.test(guid) && guid !== '00000000-0000-0000-0000-000000000000';
}
function guidWire(guid: string): Uint8Array {
  requireWire(validGuid(guid), 'Invalid Domain GUID.');
  const raw = guid.replace(/-/g, '').match(/../g)!.map(x => parseInt(x, 16));
  return bytes(...raw.slice(0, 4).reverse(), ...raw.slice(4, 6).reverse(),
    ...raw.slice(6, 8).reverse(), ...raw.slice(8));
}
function readGuid(raw: Uint8Array): string {
  const h = (p: Uint8Array) => [...p].map(b => b.toString(16).padStart(2, '0')).join('');
  const guid = [h(raw.slice(0, 4).reverse()), h(raw.slice(4, 6).reverse()), h(raw.slice(6, 8).reverse()),
    h(raw.slice(8, 10)), h(raw.slice(10, 16))].join('-');
  requireWire(validGuid(guid), 'Invalid Domain GUID.');
  return guid;
}
function encodeName(value: string): Uint8Array {
  if (!value) return bytes(0);
  const parts = value.split('.').map(label => {
    const b = textEncoder.encode(label);
    requireWire(b.length > 0 && b.length <= 63 && !label.includes('\0'), 'Invalid Netlogon name label.');
    return join(bytes(b.length), b);
  });
  const encoded = join(...parts, bytes(0));
  requireWire(encoded.length <= 255, 'Netlogon name too long.');
  return encoded;
}
// Netlogon names use RFC 1035-style compression relative to the structure,
// not to the enclosing LDAP message. Emit literal labels; accept bounded
// backward references (including pointers to prior name suffixes).
function decodeName(data: Uint8Array, offset: number, end: number): { value: string; next: number } {
  const labels: string[] = [];
  let cursor = offset;
  let next = -1;
  let total = 1;
  const visited = new Set<number>();
  while (true) {
    requireWire(cursor >= 24 && cursor < end && !visited.has(cursor), 'Invalid Netlogon name reference.');
    visited.add(cursor);
    const size = data[cursor++];
    if (size === 0) return { value: labels.join('.'), next: next === -1 ? cursor : next };
    if ((size & 0xc0) === 0xc0) {
      requireWire(cursor < end, 'Truncated Netlogon name pointer.');
      const pointer = ((size & 0x3f) << 8) | data[cursor++];
      requireWire(pointer < cursor - 2, 'Non-backward Netlogon name pointer.');
      if (next === -1) next = cursor;
      cursor = pointer;
      continue;
    }
    requireWire(size <= 63 && cursor + size <= end, 'Invalid Netlogon name label.');
    const label = textDecoder.decode(data.slice(cursor, cursor + size));
    requireWire(!label.includes('\0') && !label.includes('.'), 'Invalid Netlogon label text.');
    labels.push(label);
    cursor += size;
    total += size + 1;
    requireWire(total <= 255, 'Netlogon name too long.');
  }
}
export const DC_FLAGS = {
  PDC: 0x00000001, GC: 0x00000004, LDAP: 0x00000008, DS: 0x00000010,
  KDC: 0x00000020, TIMESERV: 0x00000040, CLOSEST: 0x00000080, WRITABLE: 0x00000100
} as const;
export interface NetlogonResponse {
  flags: number;
  domainGuid: string;
  dnsForestName: string;
  dnsDomainName: string;
  dnsHostName: string;
  netbiosDomainName: string;
  netbiosComputerName: string;
  dcSiteName: string;
  clientSiteName: string;
}
export interface LdapPingQuery { messageId: number; domainDnsName: string }
function ldapMessage(messageId: number, operation: Uint8Array): Uint8Array {
  requireWire(messageId > 0, 'LDAP message ID must be positive.');
  return tlv(0x30, integer(messageId), operation);
}
export function encodeLdapPingQuery(query: LdapPingQuery): Uint8Array {
  requireWire(hostname.test(query.domainDnsName) && query.domainDnsName.length <= 253, 'Invalid DNS domain.');
  const filter = tlv(0xa0,
    tlv(0xa3, octets('DnsDomain'), octets(query.domainDnsName)),
    tlv(0xa3, octets('NtVer'), octets(le(NT_VERSION, 4))));
  return packet(ldapMessage(query.messageId, tlv(0x63, octets(''),
    integer(0, 10), integer(0, 10), integer(0), integer(0), tlv(1, bytes(0)),
    filter, tlv(0x30, octets('Netlogon')))));
}
export function decodeLdapPingQuery(payload: Uint8Array): LdapPingQuery {
  const root = readPacket(payload);
  const message = root.child(0x30);
  const messageId = message.number();
  requireWire(messageId > 0, 'Invalid LDAP message ID.');
  const search = message.child(0x63);
  requireWire(search.str() === '' && search.number(10) === 0 && search.number(10) === 0
    && search.number() === 0 && search.number() === 0, 'Expected base-scope rootDSE LDAP Ping.');
  const typesOnly = search.take(1);
  requireWire(typesOnly.length === 1 && typesOnly[0] === 0, 'Expected LDAP attribute values.');
  const filter = search.child(0xa0);
  const values = new Map<string, Uint8Array>();
  while (!filter.done) {
    const entry = filter.child(0xa3);
    const key = entry.str().toLowerCase();
    requireWire((key === 'dnsdomain' || key === 'ntver') && !values.has(key), 'Unsupported LDAP Ping filter.');
    values.set(key, entry.take(4)); entry.finish();
  }
  const domainDnsName = textDecoder.decode(values.get('dnsdomain') || bytes()).toLowerCase();
  const version = values.get('ntver');
  requireWire(hostname.test(domainDnsName) && domainDnsName.length <= 253 && version?.length === 4
    && new DataView(version.buffer, version.byteOffset, 4).getUint32(0, true) === NT_VERSION, 'Unsupported LDAP Ping domain or version.');
  const attributes = search.child(0x30);
  requireWire(attributes.str().toLowerCase() === 'netlogon', 'Expected Netlogon attribute.');
  attributes.finish(); search.finish(); message.finish(); root.finish();
  return { messageId, domainDnsName };
}
export function encodeNetlogonResponse(response: NetlogonResponse): Uint8Array {
  return packet(le(23, 2), le(0, 2), le(response.flags, 4), guidWire(response.domainGuid),
    ...[response.dnsForestName, response.dnsDomainName, response.dnsHostName, response.netbiosDomainName,
      response.netbiosComputerName, '', response.dcSiteName, response.clientSiteName].map(encodeName),
    le(NT_VERSION, 4), le(0xffff, 2), le(0xffff, 2));
}
export function decodeNetlogonResponse(data: Uint8Array): NetlogonResponse {
  requireWire(data.length >= 40 && data.length <= MAX, 'Invalid Netlogon response length.');
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  requireWire(view.getUint16(0, true) === 23 && view.getUint16(2, true) === 0, 'Unsupported Netlogon response opcode.');
  const end = data.length - 8;
  requireWire(view.getUint32(end, true) === NT_VERSION && view.getUint16(end + 4, true) === 0xffff
    && view.getUint16(end + 6, true) === 0xffff, 'Invalid Netlogon version or tokens.');
  const names: string[] = [];
  let offset = 24;
  for (let i = 0; i < 8; i++) {
    const name = decodeName(data, offset, end);
    names.push(name.value); offset = name.next;
  }
  const [dnsForestName, dnsDomainName, dnsHostName, netbiosDomainName, netbiosComputerName, user, dcSiteName, clientSiteName] = names;
  requireWire(offset === end && [dnsForestName, dnsDomainName, dnsHostName].every(x => hostname.test(x))
    && !!netbiosDomainName && !!netbiosComputerName && !user && !!dcSiteName, 'Invalid Netlogon identity fields.');
  return { flags: view.getUint32(4, true), domainGuid: readGuid(data.slice(8, 24)),
    dnsForestName, dnsDomainName, dnsHostName, netbiosDomainName, netbiosComputerName, dcSiteName, clientSiteName };
}
export function encodeLdapPingResponse(messageId: number, response: NetlogonResponse | null): Uint8Array {
  const done = ldapMessage(messageId, tlv(0x65, integer(0, 10), octets(''), octets('')));
  if (!response) return packet(done);
  const entry = ldapMessage(messageId, tlv(0x64, octets(''), tlv(0x30,
    tlv(0x30, octets('Netlogon'), tlv(0x31, octets(encodeNetlogonResponse(response)))))));
  return packet(entry, done);
}
export function decodeLdapPingResponse(payload: Uint8Array, messageId: number): NetlogonResponse {
  const root = readPacket(payload);
  const message = root.child(0x30);
  requireWire(message.number() === messageId, 'LDAP response message ID mismatch.');
  const entry = message.child(0x64);
  requireWire(entry.str() === '', 'Expected rootDSE response.');
  const attributes = entry.child(0x30);
  const attribute = attributes.child(0x30);
  requireWire(attribute.str().toLowerCase() === 'netlogon', 'Expected Netlogon response attribute.');
  const values = attribute.child(0x31);
  const response = decodeNetlogonResponse(values.take(4));
  values.finish(); attribute.finish(); attributes.finish(); entry.finish(); message.finish();
  const completion = root.child(0x30);
  requireWire(completion.number() === messageId, 'LDAP completion message ID mismatch.');
  const done = completion.child(0x65);
  requireWire(done.number(10) === 0 && done.str() === '' && done.str() === '', 'LDAP search did not complete successfully.');
  done.finish(); completion.finish(); root.finish();
  return response;
}
