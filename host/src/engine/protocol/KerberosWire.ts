// Bounded RFC 4120 ASN.1 message codecs used by the Host Kerberos service.
// This is an explicit subset, not a general-purpose ASN.1 implementation.
import {
  KerberosDerReader,
  KerberosDerError,
  derApplication,
  derBitString,
  derExplicit,
  derGeneralString,
  derGeneralizedTime,
  derInteger,
  derOctetString,
  derSequence
} from './KerberosDer';

const MAX_PADATA = 16;
const MAX_ETYPES = 8;
const MAX_PRINCIPAL_COMPONENTS = 8;
const MAX_PADATA_VALUE = 8192;

export interface KerberosPrincipalName {
  nameType: number;
  nameString: string[];
}

export interface KerberosPaData {
  type: number;
  value: Uint8Array;
}

export interface KerberosEncryptedData {
  etype: number;
  kvno?: number;
  cipher: Uint8Array;
}

export interface KerberosAuthorizationDataElement {
  type: number;
  data: Uint8Array;
}

export interface KerberosAsReq {
  pvno: 5;
  msgType: 10;
  padata: KerberosPaData[];
  kdcOptions: Uint8Array;
  cname: KerberosPrincipalName;
  realm: string;
  sname?: KerberosPrincipalName;
  from?: Date;
  till: Date;
  rtime?: Date;
  nonce: number;
  etypes: number[];
}

export interface KerberosKrbError {
  stime: Date;
  susec?: number;
  errorCode: number;
  realm: string;
  sname: KerberosPrincipalName;
  ctime?: Date;
  cusec?: number;
  crealm?: string;
  cname?: KerberosPrincipalName;
  text?: string;
  eData?: Uint8Array;
}

export interface KerberosEtypeInfo2Entry {
  etype: number;
  salt: string;
  s2kparams?: Uint8Array;
}

export interface KerberosTicket {
  realm: string;
  sname: KerberosPrincipalName;
  encryptedPart: KerberosEncryptedData;
}

export interface KerberosEncTicketPart {
  flags: Uint8Array;
  key: { etype: number; value: Uint8Array };
  crealm: string;
  cname: KerberosPrincipalName;
  authtime: Date;
  starttime: Date;
  endtime: Date;
  renewTill?: Date;
  authorizationData?: KerberosAuthorizationDataElement[];
}

export interface KerberosEncAsRepPart {
  key: { etype: number; value: Uint8Array };
  nonce: number;
  flags: Uint8Array;
  authtime: Date;
  starttime: Date;
  endtime: Date;
  renewTill?: Date;
  srealm: string;
  sname: KerberosPrincipalName;
}

function requireWire(condition: unknown, message: string): asserts condition {
  if (!condition) throw new KerberosDerError(message);
}

function readContext<T>(reader: KerberosDerReader, tag: number, parse: (value: KerberosDerReader) => T): T {
  const wrapper = reader.readExplicit(tag);
  const result = parse(wrapper);
  wrapper.finish();
  return result;
}

function readContextInteger(reader: KerberosDerReader, tag: number): number {
  return readContext(reader, tag, value => value.readInt32());
}

function readContextUInt32(reader: KerberosDerReader, tag: number): number {
  return readContext(reader, tag, value => value.readUInt32());
}

function readContextString(reader: KerberosDerReader, tag: number): string {
  return readContext(reader, tag, value => value.readGeneralString());
}

function readContextTime(reader: KerberosDerReader, tag: number): Date {
  return readContext(reader, tag, value => value.readGeneralizedTime());
}

function readContextOctets(reader: KerberosDerReader, tag: number): Uint8Array {
  return readContext(reader, tag, value => value.readOctetString());
}

function readContextSequence<T>(
  reader: KerberosDerReader,
  tag: number,
  parse: (sequence: KerberosDerReader) => T
): T {
  return readContext(reader, tag, value => parse(value.readSequence()));
}

function readPrincipalName(reader: KerberosDerReader): KerberosPrincipalName {
  const sequence = reader.readSequence();
  const nameType = readContextInteger(sequence, 0);
  const names = readContextSequence(sequence, 1, nameSequence => {
    const values: string[] = [];
    while (!nameSequence.done) {
      requireWire(values.length < MAX_PRINCIPAL_COMPONENTS, 'Kerberos PrincipalName contains too many components.');
      values.push(nameSequence.readGeneralString());
    }
    return values;
  });
  sequence.finish();
  requireWire(names.length > 0, 'Kerberos PrincipalName must contain at least one component.');
  return { nameType, nameString: names };
}

export function decodePrincipalName(data: Uint8Array): KerberosPrincipalName {
  const reader = new KerberosDerReader(data);
  const value = readPrincipalName(reader);
  reader.finish();
  return value;
}

export function encodePrincipalName(value: KerberosPrincipalName): Uint8Array {
  requireWire(Number.isInteger(value.nameType) && value.nameType >= -0x80000000 && value.nameType <= 0x7fffffff,
    'Kerberos PrincipalName type is invalid.');
  requireWire(Array.isArray(value.nameString) && value.nameString.length > 0
    && value.nameString.length <= MAX_PRINCIPAL_COMPONENTS,
    'Kerberos PrincipalName must contain 1 to 8 components.');
  return derSequence(
    derExplicit(0, derInteger(value.nameType)),
    derExplicit(1, derSequence(...value.nameString.map(derGeneralString)))
  );
}

function readPaData(reader: KerberosDerReader): KerberosPaData {
  const sequence = reader.readSequence();
  const type = readContextInteger(sequence, 1);
  const value = readContextOctets(sequence, 2);
  sequence.finish();
  requireWire(value.length <= MAX_PADATA_VALUE, 'Kerberos PA-DATA value exceeds the supported size.');
  return { type, value };
}

function encodePaData(value: KerberosPaData): Uint8Array {
  requireWire(Number.isInteger(value.type) && value.type >= -0x80000000 && value.type <= 0x7fffffff,
    'Kerberos PA-DATA type is invalid.');
  requireWire(value.value instanceof Uint8Array && value.value.length <= MAX_PADATA_VALUE,
    'Kerberos PA-DATA value exceeds the supported size.');
  return derSequence(
    derExplicit(1, derInteger(value.type)),
    derExplicit(2, derOctetString(value.value))
  );
}

export function decodeEncryptedData(data: Uint8Array): KerberosEncryptedData {
  const reader = new KerberosDerReader(data);
  const value = readEncryptedData(reader);
  reader.finish();
  return value;
}

function readEncryptedData(reader: KerberosDerReader): KerberosEncryptedData {
  const sequence = reader.readSequence();
  const etype = readContextInteger(sequence, 0);
  let kvno: number | undefined;
  if (sequence.peekTag() === 0xa1) kvno = readContextUInt32(sequence, 1);
  const cipher = readContextOctets(sequence, 2);
  sequence.finish();
  requireWire(cipher.length >= 1 && cipher.length <= MAX_PADATA_VALUE,
    'Kerberos EncryptedData cipher is empty or exceeds the supported size.');
  return { etype, ...(kvno !== undefined ? { kvno } : {}), cipher };
}

function readEncryptionKey(reader: KerberosDerReader): { etype: number; value: Uint8Array } {
  const sequence = reader.readSequence();
  const etype = readContextInteger(sequence, 0);
  const value = readContextOctets(sequence, 1);
  sequence.finish();
  requireWire((value.length === 16 || value.length === 32) && (etype === 17 || etype === 18),
    'Kerberos EncryptionKey must contain an AES128 or AES256 key.');
  return { etype, value };
}

function readTicket(reader: KerberosDerReader): KerberosTicket {
  const application = reader.readApplication(1);
  const sequence = application.readSequence();
  application.finish();
  const version = readContextInteger(sequence, 0);
  requireWire(version === 5, 'Kerberos Ticket version is invalid.');
  const realm = readContextString(sequence, 1);
  const sname = readContext(sequence, 2, value => readPrincipalName(value));
  const encryptedPart = readContext(sequence, 3, value => readEncryptedData(value));
  sequence.finish();
  return { realm, sname, encryptedPart };
}

export function encodeEncryptedData(value: KerberosEncryptedData): Uint8Array {
  requireWire(Number.isInteger(value.etype) && value.etype >= -0x80000000 && value.etype <= 0x7fffffff,
    'Kerberos encryption type is invalid.');
  requireWire(value.kvno === undefined || (Number.isInteger(value.kvno) && value.kvno >= 0 && value.kvno <= 0xffffffff),
    'Kerberos key version number is invalid.');
  requireWire(value.cipher instanceof Uint8Array && value.cipher.length >= 1 && value.cipher.length <= MAX_PADATA_VALUE,
    'Kerberos EncryptedData cipher is empty or exceeds the supported size.');
  return derSequence(
    derExplicit(0, derInteger(value.etype)),
    ...(value.kvno !== undefined ? [derExplicit(1, derInteger(value.kvno))] : []),
    derExplicit(2, derOctetString(value.cipher))
  );
}

export function encodeAsReq(value: Omit<KerberosAsReq, 'pvno' | 'msgType'>): Uint8Array {
  requireWire(value.kdcOptions instanceof Uint8Array && value.kdcOptions.length === 4,
    'Kerberos KDCOptions must contain exactly 32 bits.');
  requireWire(Number.isInteger(value.nonce) && value.nonce >= 0 && value.nonce <= 0xffffffff,
    'Kerberos AS-REQ nonce is invalid.');
  requireWire(value.etypes.length > 0 && value.etypes.length <= MAX_ETYPES,
    'Kerberos AS-REQ must offer 1 to 8 encryption types.');
  requireWire(value.padata.length <= MAX_PADATA, 'Kerberos AS-REQ contains too many PA-DATA entries.');
  const body = derSequence(
    derExplicit(0, derBitString(value.kdcOptions)),
    derExplicit(1, encodePrincipalName(value.cname)),
    derExplicit(2, derGeneralString(value.realm)),
    ...(value.sname ? [derExplicit(3, encodePrincipalName(value.sname))] : []),
    ...(value.from ? [derExplicit(4, derGeneralizedTime(value.from))] : []),
    derExplicit(5, derGeneralizedTime(value.till)),
    ...(value.rtime ? [derExplicit(6, derGeneralizedTime(value.rtime))] : []),
    derExplicit(7, derInteger(value.nonce)),
    derExplicit(8, derSequence(...value.etypes.map(derInteger)))
  );
  return derApplication(10, derSequence(
    derExplicit(1, derInteger(5)),
    derExplicit(2, derInteger(10)),
    ...(value.padata.length ? [derExplicit(3, encodeMethodData(value.padata))] : []),
    derExplicit(4, body)
  ));
}

export function decodeAsReq(data: Uint8Array): KerberosAsReq {
  const message = new KerberosDerReader(data);
  const application = message.readApplication(10);
  message.finish();
  const sequence = application.readSequence();
  application.finish();

  const pvno = readContextInteger(sequence, 1);
  const msgType = readContextInteger(sequence, 2);
  requireWire(pvno === 5 && msgType === 10, 'Kerberos AS-REQ protocol version or message type is invalid.');

  const padata: KerberosPaData[] = [];
  if (sequence.peekTag() === 0xa3) {
    const values = readContextSequence(sequence, 3, padataSequence => {
      const entries: KerberosPaData[] = [];
      while (!padataSequence.done) {
        requireWire(entries.length < MAX_PADATA, 'Kerberos AS-REQ contains too many PA-DATA entries.');
        entries.push(readPaData(padataSequence));
      }
      return entries;
    });
    padata.push(...values);
  }

  const body = readContextSequence(sequence, 4, bodySequence => {
    const options = readContext(bodySequence, 0, value => value.readBitString());
    requireWire(options.unusedBits === 0 && options.value.length >= 4 && options.value.length <= 8,
      'Kerberos KDCOptions must contain at least 32 whole bits.');
    const cname = bodySequence.peekTag() === 0xa1
      ? readContext(bodySequence, 1, value => readPrincipalName(value))
      : undefined;
    const realm = readContextString(bodySequence, 2);
    const sname = bodySequence.peekTag() === 0xa3
      ? readContext(bodySequence, 3, value => readPrincipalName(value))
      : undefined;
    const from = bodySequence.peekTag() === 0xa4 ? readContextTime(bodySequence, 4) : undefined;
    const till = readContextTime(bodySequence, 5);
    const rtime = bodySequence.peekTag() === 0xa6 ? readContextTime(bodySequence, 6) : undefined;
    const nonce = readContextUInt32(bodySequence, 7);
    const etypes = readContextSequence(bodySequence, 8, etypeSequence => {
      const values: number[] = [];
      while (!etypeSequence.done) {
        requireWire(values.length < MAX_ETYPES, 'Kerberos AS-REQ contains too many encryption types.');
        values.push(etypeSequence.readInt32());
      }
      return values;
    });
    bodySequence.finish();
    requireWire(cname, 'Kerberos AS-REQ must include cname.');
    requireWire(etypes.length > 0, 'Kerberos AS-REQ must offer at least one encryption type.');
    return {
      kdcOptions: options.value, cname, realm, ...(sname ? { sname } : {}),
      ...(from ? { from } : {}), till, ...(rtime ? { rtime } : {}), nonce, etypes
    };
  });
  sequence.finish();
  return { pvno: 5, msgType: 10, padata, ...body };
}

export function decodePaEncTsEnc(data: Uint8Array): { timestamp: Date; microseconds?: number } {
  const reader = new KerberosDerReader(data);
  const sequence = reader.readSequence();
  reader.finish();
  const timestamp = readContextTime(sequence, 0);
  const microseconds = sequence.peekTag() === 0xa1 ? readContextInteger(sequence, 1) : undefined;
  sequence.finish();
  requireWire(microseconds === undefined || (microseconds >= 0 && microseconds <= 999999),
    'Kerberos PA-ENC-TS-ENC microseconds are invalid.');
  return { timestamp, ...(microseconds !== undefined ? { microseconds } : {}) };
}

export function encodePaEncTsEnc(timestamp: Date, microseconds?: number): Uint8Array {
  requireWire(microseconds === undefined || (Number.isInteger(microseconds) && microseconds >= 0 && microseconds <= 999999),
    'Kerberos PA-ENC-TS-ENC microseconds are invalid.');
  return derSequence(
    derExplicit(0, derGeneralizedTime(timestamp)),
    ...(microseconds !== undefined ? [derExplicit(1, derInteger(microseconds))] : [])
  );
}

export function encodeEtypeInfo2(entries: KerberosEtypeInfo2Entry[]): Uint8Array {
  requireWire(Array.isArray(entries) && entries.length > 0 && entries.length <= MAX_ETYPES,
    'Kerberos ETYPE-INFO2 must contain 1 to 8 entries.');
  return derSequence(...entries.map(entry => {
    requireWire(Number.isInteger(entry.etype) && entry.etype >= -0x80000000 && entry.etype <= 0x7fffffff,
      'Kerberos ETYPE-INFO2 encryption type is invalid.');
    requireWire(typeof entry.salt === 'string' && entry.salt.length > 0 && entry.salt.length <= 1024,
      'Kerberos ETYPE-INFO2 salt is invalid.');
    requireWire(entry.s2kparams === undefined || entry.s2kparams.length === 4,
      'Kerberos ETYPE-INFO2 s2kparams must be four octets.');
    return derSequence(
      derExplicit(0, derInteger(entry.etype)),
      derExplicit(1, derGeneralString(entry.salt)),
      ...(entry.s2kparams ? [derExplicit(2, derOctetString(entry.s2kparams))] : [])
    );
  }));
}

export function decodeEtypeInfo2(data: Uint8Array): KerberosEtypeInfo2Entry[] {
  const reader = new KerberosDerReader(data);
  const sequence = reader.readSequence();
  reader.finish();
  const entries: KerberosEtypeInfo2Entry[] = [];
  while (!sequence.done) {
    requireWire(entries.length < MAX_ETYPES, 'Kerberos ETYPE-INFO2 contains too many entries.');
    const entry = sequence.readSequence();
    const etype = readContextInteger(entry, 0);
    const salt = readContextString(entry, 1);
    const s2kparams = entry.peekTag() === 0xa2 ? readContextOctets(entry, 2) : undefined;
    entry.finish();
    requireWire(s2kparams === undefined || s2kparams.length === 4,
      'Kerberos ETYPE-INFO2 s2kparams must be four octets.');
    entries.push({ etype, salt, ...(s2kparams ? { s2kparams } : {}) });
  }
  requireWire(entries.length > 0, 'Kerberos ETYPE-INFO2 must contain at least one entry.');
  sequence.finish();
  return entries;
}

export function encodeMethodData(entries: KerberosPaData[]): Uint8Array {
  requireWire(Array.isArray(entries) && entries.length <= MAX_PADATA,
    'Kerberos METHOD-DATA contains too many entries.');
  return derSequence(...entries.map(encodePaData));
}

export function encodeEtypeInfo2PaData(entries: KerberosEtypeInfo2Entry[]): KerberosPaData {
  return { type: 19, value: encodeEtypeInfo2(entries) };
}

export function encodeKrbError(value: KerberosKrbError): Uint8Array {
  requireWire(value.stime instanceof Date && Number.isFinite(value.stime.getTime()),
    'Kerberos KRB-ERROR stime is invalid.');
  requireWire(Number.isInteger(value.errorCode) && value.errorCode >= 0 && value.errorCode <= 0x7fffffff,
    'Kerberos KRB-ERROR error-code is invalid.');
  requireWire(Number.isInteger(value.susec ?? 0) && (value.susec ?? 0) >= 0 && (value.susec ?? 0) <= 999999,
    'Kerberos KRB-ERROR susec is invalid.');
  requireWire(Number.isInteger(value.cusec ?? 0) && (value.cusec ?? 0) >= 0 && (value.cusec ?? 0) <= 999999,
    'Kerberos KRB-ERROR cusec is invalid.');
  const fields = [
    derExplicit(0, derInteger(5)),
    derExplicit(1, derInteger(30)),
    ...(value.ctime ? [derExplicit(2, derGeneralizedTime(value.ctime))] : []),
    ...(value.ctime ? [derExplicit(3, derInteger(value.cusec ?? 0))] : []),
    derExplicit(4, derGeneralizedTime(value.stime)),
    derExplicit(5, derInteger(value.susec ?? 0)),
    derExplicit(6, derInteger(value.errorCode)),
    ...(value.crealm ? [derExplicit(7, derGeneralString(value.crealm))] : []),
    ...(value.cname ? [derExplicit(8, encodePrincipalName(value.cname))] : []),
    derExplicit(9, derGeneralString(value.realm)),
    derExplicit(10, encodePrincipalName(value.sname)),
    ...(value.text ? [derExplicit(11, derGeneralString(value.text))] : []),
    ...(value.eData ? [derExplicit(12, derOctetString(value.eData))] : [])
  ];
  return derApplication(30, derSequence(...fields));
}

export function decodeKrbError(data: Uint8Array): KerberosKrbError {
  const message = new KerberosDerReader(data);
  const application = message.readApplication(30);
  message.finish();
  const sequence = application.readSequence();
  application.finish();
  const pvno = readContextInteger(sequence, 0);
  const msgType = readContextInteger(sequence, 1);
  requireWire(pvno === 5 && msgType === 30, 'Kerberos KRB-ERROR protocol version or message type is invalid.');
  const ctime = sequence.peekTag() === 0xa2 ? readContextTime(sequence, 2) : undefined;
  const cusec = sequence.peekTag() === 0xa3 ? readContextInteger(sequence, 3) : undefined;
  const stime = readContextTime(sequence, 4);
  const susec = readContextInteger(sequence, 5);
  const errorCode = readContextInteger(sequence, 6);
  const crealm = sequence.peekTag() === 0xa7 ? readContextString(sequence, 7) : undefined;
  const cname = sequence.peekTag() === 0xa8 ? readContext(sequence, 8, value => readPrincipalName(value)) : undefined;
  const realm = readContextString(sequence, 9);
  const sname = readContext(sequence, 10, value => readPrincipalName(value));
  const text = sequence.peekTag() === 0xab ? readContextString(sequence, 11) : undefined;
  const eData = sequence.peekTag() === 0xac ? readContextOctets(sequence, 12) : undefined;
  sequence.finish();
  requireWire(errorCode >= 0 && susec >= 0 && susec <= 999999
    && (cusec === undefined || (cusec >= 0 && cusec <= 999999)),
    'Kerberos KRB-ERROR numeric field is outside its supported range.');
  return {
    stime, susec, errorCode, realm, sname,
    ...(ctime ? { ctime } : {}), ...(cusec !== undefined ? { cusec } : {}),
    ...(crealm ? { crealm } : {}), ...(cname ? { cname } : {}),
    ...(text ? { text } : {}), ...(eData ? { eData } : {})
  };
}

export function encodeAuthorizationData(values: KerberosAuthorizationDataElement[]): Uint8Array {
  requireWire(Array.isArray(values) && values.length <= 64,
    'Kerberos AuthorizationData contains too many elements.');
  return derSequence(...values.map(value => {
    requireWire(Number.isInteger(value.type) && value.type >= -0x80000000 && value.type <= 0x7fffffff
      && value.data instanceof Uint8Array && value.data.length <= MAX_PADATA_VALUE,
      'Kerberos AuthorizationData element is invalid or too large.');
    return derSequence(
      derExplicit(0, derInteger(value.type)),
      derExplicit(1, derOctetString(value.data))
    );
  }));
}

export function decodeAuthorizationData(data: Uint8Array): KerberosAuthorizationDataElement[] {
  const reader = new KerberosDerReader(data);
  const sequence = reader.readSequence();
  reader.finish();
  const entries: KerberosAuthorizationDataElement[] = [];
  while (!sequence.done) {
    requireWire(entries.length < 64, 'Kerberos AuthorizationData contains too many elements.');
    const entry = sequence.readSequence();
    const type = readContextInteger(entry, 0);
    const value = readContextOctets(entry, 1);
    entry.finish();
    requireWire(value.length <= MAX_PADATA_VALUE, 'Kerberos AuthorizationData element exceeds the supported size.');
    entries.push({ type, data: value });
  }
  sequence.finish();
  return entries;
}

function encodeEncryptionKey(value: { etype: number; value: Uint8Array }): Uint8Array {
  requireWire(Number.isInteger(value.etype) && value.value instanceof Uint8Array
    && value.value.length > 0 && value.value.length <= 32,
    'Kerberos EncryptionKey is invalid.');
  return derSequence(
    derExplicit(0, derInteger(value.etype)),
    derExplicit(1, derOctetString(value.value))
  );
}

function encodeFlags(value: Uint8Array): Uint8Array {
  requireWire(value instanceof Uint8Array && value.length === 4,
    'Kerberos flags must contain exactly 32 bits in this implementation.');
  return derBitString(value);
}

export function kerberosFlags(...positions: number[]): Uint8Array {
  const bytes = new Uint8Array(4);
  for (const position of positions) {
    requireWire(Number.isInteger(position) && position >= 0 && position < 32,
      'Kerberos flag position must be between 0 and 31.');
    bytes[Math.floor(position / 8)] |= 1 << (7 - (position % 8));
  }
  return bytes;
}

function encodeTransitedEncoding(): Uint8Array {
  return derSequence(
    derExplicit(0, derInteger(0)),
    derExplicit(1, derOctetString(new Uint8Array()))
  );
}

export function encodeEncTicketPart(value: KerberosEncTicketPart): Uint8Array {
  requireWire(value.starttime.getTime() <= value.endtime.getTime()
    && value.authtime.getTime() <= value.endtime.getTime(),
    'Kerberos ticket lifetime is invalid.');
  return derApplication(3, derSequence(
    derExplicit(0, encodeFlags(value.flags)),
    derExplicit(1, encodeEncryptionKey(value.key)),
    derExplicit(2, derGeneralString(value.crealm)),
    derExplicit(3, encodePrincipalName(value.cname)),
    derExplicit(4, encodeTransitedEncoding()),
    derExplicit(5, derGeneralizedTime(value.authtime)),
    derExplicit(6, derGeneralizedTime(value.starttime)),
    derExplicit(7, derGeneralizedTime(value.endtime)),
    ...(value.renewTill ? [derExplicit(8, derGeneralizedTime(value.renewTill))] : []),
    ...(value.authorizationData?.length
      ? [derExplicit(10, encodeAuthorizationData(value.authorizationData))] : [])
  ));
}

export function decodeTicket(data: Uint8Array): KerberosTicket {
  const message = new KerberosDerReader(data);
  const ticket = readTicket(message);
  message.finish();
  return ticket;
}

export function encodeEncTicketPartForPacChecksum(value: KerberosEncTicketPart): Uint8Array {
  const authorizationData = value.authorizationData?.map(element => {
    if (element.type !== 1) return element;
    const nested = decodeAuthorizationData(element.data);
    let replaced = false;
    const normalized = nested.map(entry => {
      if (entry.type !== 128) return entry;
      replaced = true;
      return { type: 128, data: Uint8Array.of(0) };
    });
    return replaced ? { type: 1, data: encodeAuthorizationData(normalized) } : element;
  });
  return encodeEncTicketPart({ ...value, ...(authorizationData ? { authorizationData } : {}) });
}

export function encodeTicket(value: KerberosTicket): Uint8Array {
  return derApplication(1, derSequence(
    derExplicit(0, derInteger(5)),
    derExplicit(1, derGeneralString(value.realm)),
    derExplicit(2, encodePrincipalName(value.sname)),
    derExplicit(3, encodeEncryptedData(value.encryptedPart))
  ));
}

export function encodeEncAsRepPart(value: KerberosEncAsRepPart): Uint8Array {
  requireWire(value.starttime.getTime() <= value.endtime.getTime()
    && value.authtime.getTime() <= value.endtime.getTime(),
    'Kerberos AS-REP lifetime is invalid.');
  const lastReq = derSequence(derSequence(
    derExplicit(0, derInteger(0)),
    derExplicit(1, derGeneralizedTime(value.authtime))
  ));
  return derApplication(25, derSequence(
    derExplicit(0, encodeEncryptionKey(value.key)),
    derExplicit(1, lastReq),
    derExplicit(2, derInteger(value.nonce)),
    derExplicit(4, encodeFlags(value.flags)),
    derExplicit(5, derGeneralizedTime(value.authtime)),
    derExplicit(6, derGeneralizedTime(value.starttime)),
    derExplicit(7, derGeneralizedTime(value.endtime)),
    ...(value.renewTill ? [derExplicit(8, derGeneralizedTime(value.renewTill))] : []),
    derExplicit(9, derGeneralString(value.srealm)),
    derExplicit(10, encodePrincipalName(value.sname))
  ));
}

export function encodeAsRep(value: {
  crealm: string;
  cname: KerberosPrincipalName;
  ticket: KerberosTicket;
  encryptedPart: KerberosEncryptedData;
  padata?: KerberosPaData[];
}): Uint8Array {
  return derApplication(11, derSequence(
    derExplicit(0, derInteger(5)),
    derExplicit(1, derInteger(11)),
    ...(value.padata?.length ? [derExplicit(2, encodeMethodData(value.padata))] : []),
    derExplicit(3, derGeneralString(value.crealm)),
    derExplicit(4, encodePrincipalName(value.cname)),
    derExplicit(5, encodeTicket(value.ticket)),
    derExplicit(6, encodeEncryptedData(value.encryptedPart))
  ));
}

export function decodeAsRep(data: Uint8Array): {
  crealm: string;
  cname: KerberosPrincipalName;
  ticket: KerberosTicket;
  encryptedPart: KerberosEncryptedData;
  padata: KerberosPaData[];
} {
  const message = new KerberosDerReader(data);
  const application = message.readApplication(11);
  message.finish();
  const sequence = application.readSequence();
  application.finish();
  const pvno = readContextInteger(sequence, 0);
  const msgType = readContextInteger(sequence, 1);
  requireWire(pvno === 5 && msgType === 11, 'Kerberos AS-REP protocol version or message type is invalid.');
  const padata = sequence.peekTag() === 0xa2
    ? readContextSequence(sequence, 2, values => {
        const entries: KerberosPaData[] = [];
        while (!values.done) {
          requireWire(entries.length < MAX_PADATA, 'Kerberos AS-REP contains too many PA-DATA entries.');
          entries.push(readPaData(values));
        }
        return entries;
      })
    : [];
  const crealm = readContextString(sequence, 3);
  const cname = readContext(sequence, 4, value => readPrincipalName(value));
  const ticket = readContext(sequence, 5, value => readTicket(value));
  const encryptedPart = readContext(sequence, 6, value => readEncryptedData(value));
  sequence.finish();
  return { crealm, cname, ticket, encryptedPart, padata };
}

export function decodeEncAsRepPart(data: Uint8Array): KerberosEncAsRepPart {
  const message = new KerberosDerReader(data);
  const application = message.readApplication(25);
  message.finish();
  const sequence = application.readSequence();
  application.finish();
  const key = readContext(sequence, 0, value => readEncryptionKey(value));
  const lastReq = readContextSequence(sequence, 1, values => {
    const entries: Array<{ type: number; time: Date }> = [];
    while (!values.done) {
      requireWire(entries.length < 16, 'Kerberos LastReq contains too many entries.');
      const entry = values.readSequence();
      const type = readContextInteger(entry, 0);
      const time = readContextTime(entry, 1);
      entry.finish();
      entries.push({ type, time });
    }
    return entries;
  });
  requireWire(lastReq.length > 0, 'Kerberos LastReq must contain at least one entry.');
  const nonce = readContextUInt32(sequence, 2);
  if (sequence.peekTag() === 0xa3) readContextTime(sequence, 3);
  const flags = readContext(sequence, 4, value => value.readBitString());
  requireWire(flags.unusedBits === 0 && flags.value.length === 4, 'Kerberos AS-REP flags must contain 32 bits.');
  const authtime = readContextTime(sequence, 5);
  const starttime = readContextTime(sequence, 6);
  const endtime = readContextTime(sequence, 7);
  const renewTill = sequence.peekTag() === 0xa8 ? readContextTime(sequence, 8) : undefined;
  const srealm = readContextString(sequence, 9);
  const sname = readContext(sequence, 10, value => readPrincipalName(value));
  sequence.finish();
  return {
    key, nonce, flags: flags.value, authtime, starttime, endtime,
    ...(renewTill ? { renewTill } : {}), srealm, sname
  };
}

export function decodeEncTicketPart(data: Uint8Array): KerberosEncTicketPart {
  const message = new KerberosDerReader(data);
  const application = message.readApplication(3);
  message.finish();
  const sequence = application.readSequence();
  application.finish();
  const flags = readContext(sequence, 0, value => value.readBitString());
  requireWire(flags.unusedBits === 0 && flags.value.length === 4, 'Kerberos Ticket flags must contain 32 bits.');
  const key = readContext(sequence, 1, value => readEncryptionKey(value));
  const crealm = readContextString(sequence, 2);
  const cname = readContext(sequence, 3, value => readPrincipalName(value));
  readContextSequence(sequence, 4, transited => {
    const type = readContextInteger(transited, 0);
    const contents = readContextOctets(transited, 1);
    requireWire(type === 0 && contents.length === 0, 'Only the local Kerberos transited encoding is supported.');
    return true;
  });
  const authtime = readContextTime(sequence, 5);
  const starttime = readContextTime(sequence, 6);
  const endtime = readContextTime(sequence, 7);
  const renewTill = sequence.peekTag() === 0xa8 ? readContextTime(sequence, 8) : undefined;
  const authorizationData = sequence.peekTag() === 0xaa
    ? readContextSequence(sequence, 10, values => {
        const entries: KerberosAuthorizationDataElement[] = [];
        while (!values.done) {
          requireWire(entries.length < 64, 'Kerberos AuthorizationData contains too many elements.');
          const entry = values.readSequence();
          const type = readContextInteger(entry, 0);
          const data = readContextOctets(entry, 1);
          entry.finish();
          requireWire(data.length <= MAX_PADATA_VALUE, 'Kerberos AuthorizationData element exceeds the supported size.');
          entries.push({ type, data });
        }
        return entries;
      })
    : undefined;
  sequence.finish();
  return {
    flags: flags.value, key, crealm, cname, authtime, starttime, endtime,
    ...(renewTill ? { renewTill } : {}),
    ...(authorizationData ? { authorizationData } : {})
  };
}

export function decodeMethodData(data: Uint8Array): KerberosPaData[] {
  const reader = new KerberosDerReader(data);
  const sequence = reader.readSequence();
  reader.finish();
  const entries: KerberosPaData[] = [];
  while (!sequence.done) {
    requireWire(entries.length < MAX_PADATA, 'Kerberos METHOD-DATA contains too many entries.');
    entries.push(readPaData(sequence));
  }
  return entries;
}
