// Bounded RFC 4120 TGS-REQ / TGS-REP and PA-TGS-REQ codecs.
// Unsupported KDC-REQ-BODY extensions are rejected rather than ignored.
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
  derSequence,
  derTlv
} from './KerberosDer';
import {
  decodeEncryptedData,
  decodeTicket,
  encodeEncryptedData,
  encodePrincipalName,
  encodeTicket,
  type KerberosEncryptedData,
  type KerberosPaData,
  type KerberosPrincipalName,
  type KerberosTicket
} from './KerberosWire';

const MAX_PADATA = 16;
const MAX_ETYPES = 8;
const MAX_PADATA_VALUE = 8192;
const MAX_PRINCIPAL_COMPONENTS = 8;

function requireTgs(condition: unknown, message: string): asserts condition {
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

function readContextPrincipal(reader: KerberosDerReader, tag: number): KerberosPrincipalName {
  return readContext(reader, tag, value => {
    const sequence = value.readSequence();
    const nameType = readContextInteger(sequence, 0);
    const nameString = readContext(sequence, 1, names => {
      const list = names.readSequence();
      const values: string[] = [];
      while (!list.done) {
        requireTgs(values.length < MAX_PRINCIPAL_COMPONENTS, 'Kerberos PrincipalName contains too many components.');
        values.push(list.readGeneralString());
      }
      list.finish();
      return values;
    });
    sequence.finish();
    requireTgs(nameString.length > 0, 'Kerberos PrincipalName must contain at least one component.');
    return { nameType, nameString };
  });
}

function encodePaData(value: KerberosPaData): Uint8Array {
  requireTgs(Number.isInteger(value.type) && value.type >= -0x80000000 && value.type <= 0x7fffffff,
    'Kerberos PA-DATA type is invalid.');
  requireTgs(value.value instanceof Uint8Array && value.value.length <= MAX_PADATA_VALUE,
    'Kerberos PA-DATA value exceeds the supported size.');
  return derSequence(
    derExplicit(1, derInteger(value.type)),
    derExplicit(2, derOctetString(value.value))
  );
}

function decodePaData(reader: KerberosDerReader): KerberosPaData {
  const sequence = reader.readSequence();
  const type = readContextInteger(sequence, 1);
  const value = readContextOctets(sequence, 2);
  sequence.finish();
  requireTgs(value.length <= MAX_PADATA_VALUE, 'Kerberos PA-DATA value exceeds the supported size.');
  return { type, value };
}

export interface KerberosChecksum {
  type: number;
  value: Uint8Array;
}

export interface KerberosPaForUser {
  userName: KerberosPrincipalName;
  userRealm: string;
  cksum: KerberosChecksum;
  authPackage: string;
}

export function paForUserChecksumInput(
  userName: KerberosPrincipalName,
  userRealm: string,
  authPackage: string
): Uint8Array {
  const encoder = new TextEncoder();
  const parts: Uint8Array[] = [];
  const nameTypeBytes = new Uint8Array(4);
  new DataView(nameTypeBytes.buffer).setInt32(0, userName.nameType, true);
  parts.push(nameTypeBytes);
  for (const component of userName.nameString) {
    parts.push(encoder.encode(component));
  }
  parts.push(encoder.encode(userRealm));
  parts.push(encoder.encode(authPackage));
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const output = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

export function encodePaForUser(value: KerberosPaForUser): Uint8Array {
  requireTgs(typeof value.userRealm === 'string' && value.userRealm.length > 0 && value.userRealm.length <= 253,
    'PA-FOR-USER userRealm is invalid.');
  requireTgs(typeof value.authPackage === 'string' && value.authPackage.length > 0 && value.authPackage.length <= 64,
    'PA-FOR-USER authPackage is invalid.');
  requireTgs(Number.isInteger(value.cksum.type) && value.cksum.type > 0
    && value.cksum.value instanceof Uint8Array && value.cksum.value.length > 0 && value.cksum.value.length <= 64,
    'PA-FOR-USER checksum is invalid.');
  return derSequence(
    derExplicit(0, encodePrincipalName(value.userName)),
    derExplicit(1, derGeneralString(value.userRealm)),
    derExplicit(2, derSequence(
      derExplicit(0, derInteger(value.cksum.type)),
      derExplicit(1, derOctetString(value.cksum.value))
    )),
    derExplicit(3, derGeneralString(value.authPackage))
  );
}

export function decodePaForUser(data: Uint8Array): KerberosPaForUser {
  const reader = new KerberosDerReader(data);
  const sequence = reader.readSequence();
  reader.finish();
  const userName = readContextPrincipal(sequence, 0);
  const userRealm = readContextString(sequence, 1);
  const cksum = readContext(sequence, 2, value => {
    const fields = value.readSequence();
    const type = readContextInteger(fields, 0);
    const cksumValue = readContextOctets(fields, 1);
    fields.finish();
    return { type, value: cksumValue };
  });
  const authPackage = readContextString(sequence, 3);
  sequence.finish();
  requireTgs(userRealm.length > 0 && userRealm.length <= 253, 'PA-FOR-USER userRealm is invalid.');
  requireTgs(authPackage.length > 0 && authPackage.length <= 64, 'PA-FOR-USER authPackage is invalid.');
  requireTgs(cksum.value.length > 0 && cksum.value.length <= 64, 'PA-FOR-USER checksum is invalid.');
  return { userName, userRealm, cksum, authPackage };
}

export interface KerberosAuthenticator {
  crealm: string;
  cname: KerberosPrincipalName;
  checksum?: KerberosChecksum;
  cusec: number;
  ctime: Date;
  subkey?: { etype: number; value: Uint8Array };
  sequenceNumber?: number;
}

export interface KerberosApReq {
  apOptions: Uint8Array;
  ticket: KerberosTicket;
  authenticator: KerberosEncryptedData;
}

export interface KerberosEncApRepPart {
  ctime: Date;
  cusec: number;
  subkey?: { etype: number; value: Uint8Array };
  sequenceNumber?: number;
}

export interface KerberosApRep {
  encryptedPart: KerberosEncryptedData;
}

export function encodeEncApRepPart(value: KerberosEncApRepPart): Uint8Array {
  requireTgs(value.ctime instanceof Date && Number.isFinite(value.ctime.getTime()),
    'Kerberos EncAPRepPart time is invalid.');
  requireTgs(Number.isInteger(value.cusec) && value.cusec >= 0 && value.cusec <= 999999,
    'Kerberos EncAPRepPart microseconds are invalid.');
  requireTgs(value.subkey === undefined || (
    (value.subkey.etype === 17 && value.subkey.value.length === 16)
      || (value.subkey.etype === 18 && value.subkey.value.length === 32)
  ), 'Kerberos EncAPRepPart subkey must be AES128 or AES256.');
  requireTgs(value.sequenceNumber === undefined || (
    Number.isInteger(value.sequenceNumber) && value.sequenceNumber >= 0 && value.sequenceNumber <= 0xffffffff
  ), 'Kerberos EncAPRepPart sequence number is invalid.');
  return derApplication(27, derSequence(
    derExplicit(0, derGeneralizedTime(value.ctime)),
    derExplicit(1, derInteger(value.cusec)),
    ...(value.subkey ? [derExplicit(2, derSequence(
      derExplicit(0, derInteger(value.subkey.etype)),
      derExplicit(1, derOctetString(value.subkey.value))
    ))] : []),
    ...(value.sequenceNumber !== undefined ? [derExplicit(3, derInteger(value.sequenceNumber))] : [])
  ));
}

export function decodeEncApRepPart(data: Uint8Array): KerberosEncApRepPart {
  const message = new KerberosDerReader(data);
  const application = message.readApplication(27);
  message.finish();
  const sequence = application.readSequence();
  application.finish();
  const ctime = readContextTime(sequence, 0);
  const cusec = readContextInteger(sequence, 1);
  let subkey: KerberosEncApRepPart['subkey'];
  if (sequence.peekTag() === 0xa2) {
    subkey = readContext(sequence, 2, value => {
      const fields = value.readSequence();
      const etype = readContextInteger(fields, 0);
      const key = readContextOctets(fields, 1);
      fields.finish();
      requireTgs((etype === 17 && key.length === 16) || (etype === 18 && key.length === 32),
        'Kerberos EncAPRepPart subkey must be AES128 or AES256.');
      return { etype, value: key };
    });
  }
  const sequenceNumber = sequence.peekTag() === 0xa3 ? readContextUInt32(sequence, 3) : undefined;
  sequence.finish();
  requireTgs(cusec >= 0 && cusec <= 999999, 'Kerberos EncAPRepPart microseconds are invalid.');
  return { ctime, cusec, ...(subkey ? { subkey } : {}),
    ...(sequenceNumber !== undefined ? { sequenceNumber } : {}) };
}

export function encodeApRep(value: KerberosApRep): Uint8Array {
  return derApplication(15, derSequence(
    derExplicit(0, derInteger(5)),
    derExplicit(1, derInteger(15)),
    derExplicit(2, encodeEncryptedData(value.encryptedPart))
  ));
}

export function decodeApRep(data: Uint8Array): KerberosApRep {
  const message = new KerberosDerReader(data);
  const application = message.readApplication(15);
  message.finish();
  const sequence = application.readSequence();
  application.finish();
  const version = readContextInteger(sequence, 0);
  const msgType = readContextInteger(sequence, 1);
  requireTgs(version === 5 && msgType === 15, 'Kerberos AP-REP version or message type is invalid.');
  const encryptedPart = readContext(sequence, 2, value => {
    const encoded = value.readElement(0x30);
    value.finish();
    return decodeEncryptedData(derTlv(0x30, encoded.value));
  });
  sequence.finish();
  return { encryptedPart };
}

export interface KerberosKdcReqBody {
  kdcOptions: Uint8Array;
  cname?: KerberosPrincipalName;
  realm: string;
  sname: KerberosPrincipalName;
  from?: Date;
  till: Date;
  rtime?: Date;
  nonce: number;
  etypes: number[];
  additionalTickets?: KerberosTicket[];
}

export interface KerberosTgsReq {
  padata: KerberosPaData[];
  body: KerberosKdcReqBody;
}

export interface KerberosEncTgsRepPart {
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

export interface KerberosTgsRep {
  crealm: string;
  cname: KerberosPrincipalName;
  ticket: KerberosTicket;
  encryptedPart: KerberosEncryptedData;
  padata: KerberosPaData[];
}

export function encodeAuthenticator(value: KerberosAuthenticator): Uint8Array {
  requireTgs(typeof value.crealm === 'string' && value.crealm.length > 0 && value.crealm.length <= 253,
    'Kerberos Authenticator realm is invalid.');
  requireTgs(Number.isInteger(value.cusec) && value.cusec >= 0 && value.cusec <= 999999,
    'Kerberos Authenticator microseconds are invalid.');
  requireTgs(value.ctime instanceof Date && Number.isFinite(value.ctime.getTime()),
    'Kerberos Authenticator time is invalid.');
  requireTgs(value.checksum === undefined || (
    Number.isInteger(value.checksum.type) && value.checksum.type > 0
      && value.checksum.value instanceof Uint8Array && value.checksum.value.length > 0
      && value.checksum.value.length <= 64
  ), 'Kerberos Authenticator checksum is invalid.');
  requireTgs(value.subkey === undefined || (
    (value.subkey.etype === 17 && value.subkey.value.length === 16)
      || (value.subkey.etype === 18 && value.subkey.value.length === 32)
  ), 'Kerberos Authenticator subkey must be AES128 or AES256.');
  requireTgs(value.sequenceNumber === undefined || (
    Number.isInteger(value.sequenceNumber) && value.sequenceNumber >= 0 && value.sequenceNumber <= 0xffffffff
  ), 'Kerberos Authenticator sequence number is invalid.');
  return derApplication(2, derSequence(
    derExplicit(0, derInteger(5)),
    derExplicit(1, derGeneralString(value.crealm)),
    derExplicit(2, encodePrincipalName(value.cname)),
    ...(value.checksum ? [derExplicit(3, derSequence(
      derExplicit(0, derInteger(value.checksum.type)),
      derExplicit(1, derOctetString(value.checksum.value))
    ))] : []),
    derExplicit(4, derInteger(value.cusec)),
    derExplicit(5, derGeneralizedTime(value.ctime)),
    ...(value.subkey ? [derExplicit(6, derSequence(
      derExplicit(0, derInteger(value.subkey.etype)),
      derExplicit(1, derOctetString(value.subkey.value))
    ))] : []),
    ...(value.sequenceNumber !== undefined ? [derExplicit(7, derInteger(value.sequenceNumber))] : [])
  ));
}

export function decodeAuthenticator(data: Uint8Array): KerberosAuthenticator {
  const message = new KerberosDerReader(data);
  const application = message.readApplication(2);
  message.finish();
  const sequence = application.readSequence();
  application.finish();
  const version = readContextInteger(sequence, 0);
  requireTgs(version === 5, 'Kerberos Authenticator version is invalid.');
  const crealm = readContextString(sequence, 1);
  const cname = readContextPrincipal(sequence, 2);
  let checksum: KerberosChecksum | undefined;
  if (sequence.peekTag() === 0xa3) {
    checksum = readContext(sequence, 3, value => {
      const fields = value.readSequence();
      const type = readContextInteger(fields, 0);
      const checksumValue = readContextOctets(fields, 1);
      fields.finish();
      return { type, value: checksumValue };
    });
  }
  const cusec = readContextInteger(sequence, 4);
  const ctime = readContextTime(sequence, 5);
  let subkey: KerberosAuthenticator['subkey'];
  if (sequence.peekTag() === 0xa6) {
    subkey = readContext(sequence, 6, value => {
      const fields = value.readSequence();
      const etype = readContextInteger(fields, 0);
      const key = readContextOctets(fields, 1);
      fields.finish();
      requireTgs((etype === 17 && key.length === 16) || (etype === 18 && key.length === 32),
        'Kerberos Authenticator subkey must be AES128 or AES256.');
      return { etype, value: key };
    });
  }
  const sequenceNumber = sequence.peekTag() === 0xa7 ? readContextUInt32(sequence, 7) : undefined;
  sequence.finish();
  requireTgs(cusec >= 0 && cusec <= 999999, 'Kerberos Authenticator microseconds are invalid.');
  requireTgs(!checksum || checksum.value.length > 0 && checksum.value.length <= 64,
    'Kerberos Authenticator checksum length is invalid.');
  return {
    crealm, cname, ...(checksum ? { checksum } : {}), cusec, ctime,
    ...(subkey ? { subkey } : {}),
    ...(sequenceNumber !== undefined ? { sequenceNumber } : {})
  };
}

export function encodeApReq(value: KerberosApReq): Uint8Array {
  requireTgs(value.apOptions instanceof Uint8Array && value.apOptions.length === 4,
    'Kerberos APOptions must contain exactly 32 bits.');
  return derApplication(14, derSequence(
    derExplicit(0, derInteger(5)),
    derExplicit(1, derInteger(14)),
    derExplicit(2, derBitString(value.apOptions)),
    derExplicit(3, encodeTicket(value.ticket)),
    derExplicit(4, encodeEncryptedData(value.authenticator))
  ));
}

export function decodeApReq(data: Uint8Array): KerberosApReq {
  const message = new KerberosDerReader(data);
  const application = message.readApplication(14);
  message.finish();
  const sequence = application.readSequence();
  application.finish();
  const version = readContextInteger(sequence, 0);
  const msgType = readContextInteger(sequence, 1);
  requireTgs(version === 5 && msgType === 14, 'Kerberos AP-REQ version or message type is invalid.');
  const apOptions = readContext(sequence, 2, value => {
    const flags = value.readBitString();
    requireTgs(flags.unusedBits === 0 && flags.value.length === 4,
      'Kerberos APOptions must contain 32 bits.');
    return flags.value;
  });
  const ticket = readContext(sequence, 3, value => {
    const element = value.readElement(0x61);
    value.finish();
    return decodeTicket(derTlv(0x61, element.value));
  });
  const authenticator = readContext(sequence, 4, value => {
    const encoded = value.readElement(0x30);
    value.finish();
    return decodeEncryptedData(derTlv(0x30, encoded.value));
  });
  sequence.finish();
  return { apOptions, ticket, authenticator };
}

export function encodeKdcReqBody(value: KerberosKdcReqBody): Uint8Array {
  requireTgs(value.kdcOptions instanceof Uint8Array && value.kdcOptions.length === 4,
    'Kerberos KDCOptions must contain exactly 32 bits.');
  requireTgs(typeof value.realm === 'string' && value.realm.length > 0 && value.realm.length <= 253,
    'Kerberos KDC request realm is invalid.');
  requireTgs(Number.isInteger(value.nonce) && value.nonce >= 0 && value.nonce <= 0xffffffff,
    'Kerberos KDC request nonce is invalid.');
  requireTgs(Array.isArray(value.etypes) && value.etypes.length > 0 && value.etypes.length <= MAX_ETYPES,
    'Kerberos KDC request must offer 1 to 8 encryption types.');
  return derSequence(
    derExplicit(0, derBitString(value.kdcOptions)),
    ...(value.cname ? [derExplicit(1, encodePrincipalName(value.cname))] : []),
    derExplicit(2, derGeneralString(value.realm)),
    derExplicit(3, encodePrincipalName(value.sname)),
    ...(value.from ? [derExplicit(4, derGeneralizedTime(value.from))] : []),
    derExplicit(5, derGeneralizedTime(value.till)),
    ...(value.rtime ? [derExplicit(6, derGeneralizedTime(value.rtime))] : []),
    derExplicit(7, derInteger(value.nonce)),
    derExplicit(8, derSequence(...value.etypes.map(derInteger))),
    ...(value.additionalTickets?.length
      ? [derExplicit(11, derSequence(...value.additionalTickets.map(encodeTicket)))]
      : [])
  );
}

function decodeKdcReqBody(reader: KerberosDerReader): KerberosKdcReqBody {
  const sequence = reader.readSequence();
  const options = readContext(sequence, 0, value => value.readBitString());
  requireTgs(options.unusedBits === 0 && options.value.length === 4,
    'Kerberos KDCOptions must contain exactly 32 bits.');
  const cname = sequence.peekTag() === 0xa1 ? readContextPrincipal(sequence, 1) : undefined;
  const realm = readContextString(sequence, 2);
  const sname = readContextPrincipal(sequence, 3);
  const from = sequence.peekTag() === 0xa4 ? readContextTime(sequence, 4) : undefined;
  const till = readContextTime(sequence, 5);
  const rtime = sequence.peekTag() === 0xa6 ? readContextTime(sequence, 6) : undefined;
  const nonce = readContextUInt32(sequence, 7);
  const etypes = readContext(sequence, 8, value => {
    const values = value.readSequence();
    const result: number[] = [];
    while (!values.done) {
      requireTgs(result.length < MAX_ETYPES, 'Kerberos KDC request contains too many encryption types.');
      result.push(values.readInt32());
    }
    values.finish();
    return result;
  });
  const additionalTickets = sequence.peekTag() === 0xab ? readContext(sequence, 11, value => {
    const values = value.readSequence();
    const result: KerberosTicket[] = [];
    while (!values.done) {
      requireTgs(result.length < 4, 'Kerberos KDC request contains too many additional tickets.');
      const element = values.readElement(0x61);
      result.push(decodeTicket(derTlv(0x61, element.value)));
    }
    values.finish();
    return result;
  }) : undefined;
  sequence.finish();
  requireTgs(etypes.length > 0, 'Kerberos KDC request must offer at least one encryption type.');
  return { kdcOptions: options.value, ...(cname ? { cname } : {}), realm, sname,
    ...(from ? { from } : {}), till, ...(rtime ? { rtime } : {}), nonce, etypes,
    ...(additionalTickets?.length ? { additionalTickets } : {}) };
}

export function encodeTgsReq(value: KerberosTgsReq): Uint8Array {
  requireTgs(Array.isArray(value.padata) && value.padata.length > 0 && value.padata.length <= MAX_PADATA,
    'Kerberos TGS-REQ must contain 1 to 16 PA-DATA entries.');
  requireTgs(value.padata.filter(entry => entry.type === 1).length === 1,
    'Kerberos TGS-REQ must contain exactly one PA-TGS-REQ entry.');
  return derApplication(12, derSequence(
    derExplicit(1, derInteger(5)),
    derExplicit(2, derInteger(12)),
    derExplicit(3, derSequence(...value.padata.map(encodePaData))),
    derExplicit(4, encodeKdcReqBody(value.body))
  ));
}

export function decodeTgsReq(data: Uint8Array): KerberosTgsReq {
  const message = new KerberosDerReader(data);
  const application = message.readApplication(12);
  message.finish();
  const sequence = application.readSequence();
  application.finish();
  const version = readContextInteger(sequence, 1);
  const msgType = readContextInteger(sequence, 2);
  requireTgs(version === 5 && msgType === 12, 'Kerberos TGS-REQ version or message type is invalid.');
  const padata = readContext(sequence, 3, value => {
    const values = value.readSequence();
    const entries: KerberosPaData[] = [];
    while (!values.done) {
      requireTgs(entries.length < MAX_PADATA, 'Kerberos TGS-REQ contains too many PA-DATA entries.');
      entries.push(decodePaData(values));
    }
    values.finish();
    return entries;
  });
  const body = readContext(sequence, 4, value => decodeKdcReqBody(value));
  sequence.finish();
  requireTgs(padata.filter(entry => entry.type === 1).length === 1,
    'Kerberos TGS-REQ must contain exactly one PA-TGS-REQ entry.');
  return { padata, body };
}

export function encodeTgsRep(value: KerberosTgsRep): Uint8Array {
  requireTgs(Array.isArray(value.padata) && value.padata.length <= MAX_PADATA,
    'Kerberos TGS-REP contains too many PA-DATA entries.');
  return derApplication(13, derSequence(
    derExplicit(0, derInteger(5)),
    derExplicit(1, derInteger(13)),
    ...(value.padata.length ? [derExplicit(2, derSequence(...value.padata.map(encodePaData)))] : []),
    derExplicit(3, derGeneralString(value.crealm)),
    derExplicit(4, encodePrincipalName(value.cname)),
    derExplicit(5, encodeTicket(value.ticket)),
    derExplicit(6, encodeEncryptedData(value.encryptedPart))
  ));
}

export function decodeTgsRep(data: Uint8Array): KerberosTgsRep {
  const message = new KerberosDerReader(data);
  const application = message.readApplication(13);
  message.finish();
  const sequence = application.readSequence();
  application.finish();
  const version = readContextInteger(sequence, 0);
  const msgType = readContextInteger(sequence, 1);
  requireTgs(version === 5 && msgType === 13, 'Kerberos TGS-REP version or message type is invalid.');
  const padata = sequence.peekTag() === 0xa2 ? readContext(sequence, 2, value => {
    const values = value.readSequence();
    const entries: KerberosPaData[] = [];
    while (!values.done) {
      requireTgs(entries.length < MAX_PADATA, 'Kerberos TGS-REP contains too many PA-DATA entries.');
      entries.push(decodePaData(values));
    }
    values.finish();
    return entries;
  }) : [];
  const crealm = readContextString(sequence, 3);
  const cname = readContextPrincipal(sequence, 4);
  const ticket = readContext(sequence, 5, value => {
    const element = value.readElement(0x61);
    value.finish();
    return decodeTicket(derTlv(0x61, element.value));
  });
  const encryptedPart = readContext(sequence, 6, value => {
    const element = value.readElement(0x30);
    value.finish();
    return decodeEncryptedData(derTlv(0x30, element.value));
  });
  sequence.finish();
  return { crealm, cname, ticket, encryptedPart, padata };
}

function encodeEncryptionKey(value: { etype: number; value: Uint8Array }): Uint8Array {
  requireTgs((value.etype === 17 && value.value.length === 16)
    || (value.etype === 18 && value.value.length === 32),
    'Kerberos EncryptionKey must be AES128 or AES256.');
  return derSequence(
    derExplicit(0, derInteger(value.etype)),
    derExplicit(1, derOctetString(value.value))
  );
}

function readEncryptionKey(reader: KerberosDerReader): { etype: number; value: Uint8Array } {
  const sequence = reader.readSequence();
  const etype = readContextInteger(sequence, 0);
  const value = readContextOctets(sequence, 1);
  sequence.finish();
  requireTgs((etype === 17 && value.length === 16) || (etype === 18 && value.length === 32),
    'Kerberos EncryptionKey must be AES128 or AES256.');
  return { etype, value };
}

function encodeFlags(value: Uint8Array): Uint8Array {
  requireTgs(value instanceof Uint8Array && value.length === 4, 'Kerberos ticket flags must contain 32 bits.');
  return derBitString(value);
}

export function encodeEncTgsRepPart(value: KerberosEncTgsRepPart): Uint8Array {
  requireTgs(value.starttime.getTime() <= value.endtime.getTime()
    && value.authtime.getTime() <= value.endtime.getTime(),
    'Kerberos TGS ticket lifetime is invalid.');
  const lastReq = derSequence(derSequence(
    derExplicit(0, derInteger(0)),
    derExplicit(1, derGeneralizedTime(value.authtime))
  ));
  return derApplication(26, derSequence(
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

export function decodeEncTgsRepPart(data: Uint8Array): KerberosEncTgsRepPart {
  const message = new KerberosDerReader(data);
  const application = message.readApplication(26);
  message.finish();
  const sequence = application.readSequence();
  application.finish();
  const key = readContext(sequence, 0, value => readEncryptionKey(value));
  const lastReq = readContext(sequence, 1, value => {
    const entries = value.readSequence();
    const result: Array<{ type: number; time: Date }> = [];
    while (!entries.done) {
      requireTgs(result.length < 16, 'Kerberos LastReq contains too many entries.');
      const entry = entries.readSequence();
      const type = readContextInteger(entry, 0);
      const time = readContextTime(entry, 1);
      entry.finish();
      result.push({ type, time });
    }
    entries.finish();
    return result;
  });
  requireTgs(lastReq.length > 0, 'Kerberos LastReq must contain at least one entry.');
  const nonce = readContextUInt32(sequence, 2);
  if (sequence.peekTag() === 0xa3) readContextTime(sequence, 3);
  const flags = readContext(sequence, 4, value => {
    const result = value.readBitString();
    requireTgs(result.unusedBits === 0 && result.value.length === 4,
      'Kerberos TGS-REP flags must contain 32 bits.');
    return result.value;
  });
  const authtime = readContextTime(sequence, 5);
  const starttime = readContextTime(sequence, 6);
  const endtime = readContextTime(sequence, 7);
  const renewTill = sequence.peekTag() === 0xa8 ? readContextTime(sequence, 8) : undefined;
  const srealm = readContextString(sequence, 9);
  const sname = readContextPrincipal(sequence, 10);
  sequence.finish();
  return { key, nonce, flags, authtime, starttime, endtime,
    ...(renewTill ? { renewTill } : {}), srealm, sname };
}
