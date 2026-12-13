import { describe, expect, it } from 'vitest';
import {
  decodeSingleDerElement,
  derApplication,
  derBitString,
  derExplicit,
  derGeneralString,
  derGeneralizedTime,
  derInteger,
  derOctetString,
  derObjectIdentifier,
  derSequence,
  derTlv,
  KerberosDerError,
  KerberosDerReader
} from './KerberosDer';

const hex = (value: Uint8Array) => [...value].map(byte => byte.toString(16).padStart(2, '0')).join('');

describe('Bounded Kerberos ASN.1 DER codec', () => {
  it('encodes and decodes application, sequence and explicit context tags', () => {
    const request = derApplication(10, derSequence(
      derExplicit(1, derInteger(5)),
      derExplicit(2, derInteger(10)),
      derExplicit(4, derSequence(derExplicit(0, derGeneralString('CORP.EXAMPLE.TEST'))))
    ));
    const message = new KerberosDerReader(request);
    const application = message.readApplication(10);
    const sequence = application.readSequence();
    expect(sequence.readExplicit(1).readInt32()).toBe(5);
    expect(sequence.readExplicit(2).readInt32()).toBe(10);
    const body = sequence.readExplicit(4).readSequence();
    expect(body.readExplicit(0).readGeneralString()).toBe('CORP.EXAMPLE.TEST');
    body.finish();
    sequence.finish();
    application.finish();
    message.finish();
  });

  it('uses canonical signed INTEGER encodings', () => {
    expect(hex(derInteger(0))).toBe('020100');
    expect(hex(derInteger(127))).toBe('02017f');
    expect(hex(derInteger(128))).toBe('02020080');
    expect(hex(derInteger(-1))).toBe('0201ff');
    expect(hex(derInteger(-129))).toBe('0202ff7f');

    const reader = new KerberosDerReader(derSequence(
      derInteger(0), derInteger(127), derInteger(128), derInteger(-1), derInteger(-129)
    ));
    const sequence = reader.readSequence();
    expect(sequence.readInt32()).toBe(0);
    expect(sequence.readInt32()).toBe(127);
    expect(sequence.readInt32()).toBe(128);
    expect(sequence.readInt32()).toBe(-1);
    expect(sequence.readInt32()).toBe(-129);
    sequence.finish();
    reader.finish();
  });

  it('encodes and decodes long-form DER lengths canonically', () => {
    const value = new Uint8Array(200).fill(0x5a);
    const encoded = derOctetString(value);
    expect(hex(encoded.slice(0, 3))).toBe('0481c8');
    const reader = new KerberosDerReader(encoded);
    expect(reader.readOctetString()).toEqual(value);
    reader.finish();
  });

  it('encodes and decodes Kerberos GeneralString, GeneralizedTime and flags', () => {
    const time = new Date('2026-12-13T09:08:07.000Z');
    const flags = Uint8Array.of(0x40, 0x80, 0x00, 0x00);
    const encoded = derSequence(
      derGeneralString('Administrator'),
      derGeneralizedTime(time),
      derBitString(flags)
    );
    const reader = new KerberosDerReader(encoded);
    const sequence = reader.readSequence();
    expect(sequence.readGeneralString()).toBe('Administrator');
    expect(sequence.readGeneralizedTime().toISOString()).toBe(time.toISOString());
    expect(sequence.readBitString()).toEqual({ value: flags, unusedBits: 0 });
    sequence.finish();
    reader.finish();
  });

  it('rejects indefinite, non-minimal and truncated length encodings', () => {
    for (const invalid of [
      [0x04, 0x80, 0x00, 0x00], // indefinite length
      [0x04, 0x81, 0x7f, ...new Array(127).fill(0)], // long form for short length
      [0x04, 0x82, 0x00, 0x80, ...new Array(128).fill(0)], // leading zero in length
      [0x04, 0x02, 0x00], // truncated value
      [0x04, 0x82, 0x01] // truncated length
    ]) {
      expect(() => new KerberosDerReader(Uint8Array.from(invalid)).readElement()).toThrow(KerberosDerError);
    }
  });

  it('rejects non-minimal INTEGERs, invalid BIT STRING padding and trailing data', () => {
    expect(() => new KerberosDerReader(Uint8Array.of(0x02, 0x02, 0x00, 0x01)).readInteger())
      .toThrow(KerberosDerError);
    expect(() => new KerberosDerReader(Uint8Array.of(0x03, 0x02, 0x03, 0x07)).readBitString())
      .toThrow(KerberosDerError);
    expect(() => decodeSingleDerElement(Uint8Array.of(0x05, 0x00, 0x05, 0x00)))
      .toThrow(KerberosDerError);
    expect(() => new KerberosDerReader(Uint8Array.of(0x02, 0x00)).readInteger())
      .toThrow(KerberosDerError);
  });

  it('round-trips standard OBJECT IDENTIFIER arcs and rejects malformed identifiers', () => {
    for (const value of ['1.3.6.1.5.5.2', '1.2.840.113554.1.2.2', '2.999.3.4']) {
      const reader = new KerberosDerReader(derObjectIdentifier(value));
      expect(reader.readObjectIdentifier()).toBe(value);
      reader.finish();
    }
    expect(() => derObjectIdentifier('1.40.1')).toThrow(KerberosDerError);
    expect(() => derObjectIdentifier('1.02.3')).toThrow(KerberosDerError);
    expect(() => new KerberosDerReader(Uint8Array.of(0x06, 0x02, 0x80, 0x01)).readObjectIdentifier())
      .toThrow(KerberosDerError);
  });

  it('rejects unsupported high tags and excessive nesting', () => {
    expect(() => new KerberosDerReader(Uint8Array.of(0x1f, 0x01, 0x00)).readElement())
      .toThrow(KerberosDerError);
    let nested = derInteger(1);
    for (let index = 0; index < 18; index += 1) nested = derSequence(nested);
    const reader = new KerberosDerReader(nested);
    expect(() => {
      let current = reader;
      for (let index = 0; index < 18; index += 1) current = current.readSequence();
    }).toThrow(KerberosDerError);
  });

  it('rejects malformed tag and BIT STRING construction inputs', () => {
    expect(() => derTlv(0x1f, new Uint8Array())).toThrow(KerberosDerError);
    expect(() => derBitString(Uint8Array.of(0x01), 1)).toThrow(KerberosDerError);
    expect(() => derApplication(31, new Uint8Array())).toThrow(KerberosDerError);
    expect(() => derExplicit(-1, new Uint8Array())).toThrow(KerberosDerError);
  });
});
