import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const source = fs.readFileSync(new URL('../js/model/registry-pol.js', import.meta.url), 'utf8');

function loadCodec() {
  const WS = {};
  vm.runInNewContext(source, {
    window: { WS },
    Uint8Array,
    ArrayBuffer,
    DataView,
    btoa: globalThis.btoa,
    atob: globalThis.atob
  });
  return WS.registryPol;
}

test('encodes the MS-GPREG PReg header and a DWORD instruction byte-for-byte', () => {
  const codec = loadCodec();
  const key = 'Software\\Policies\\Example';
  const value = 'Enabled';
  const actual = codec.encode([{ key, value, type: 'REG_DWORD', data: 1 }]);
  const expected = Buffer.concat([
    Buffer.from([0x50, 0x52, 0x65, 0x67, 0x01, 0x00, 0x00, 0x00]),
    Buffer.from('[', 'utf16le'),
    Buffer.from(key + '\0', 'utf16le'),
    Buffer.from(';', 'utf16le'),
    Buffer.from(value + '\0', 'utf16le'),
    Buffer.from(';', 'utf16le'),
    Buffer.from([0x04, 0x00, 0x00, 0x00]),
    Buffer.from(';', 'utf16le'),
    Buffer.from([0x04, 0x00, 0x00, 0x00]),
    Buffer.from(';', 'utf16le'),
    Buffer.from([0x01, 0x00, 0x00, 0x00]),
    Buffer.from(']', 'utf16le')
  ]);
  assert.deepEqual(Buffer.from(actual), expected);
  const decoded = codec.decode(actual);
  assert.equal(decoded.length, 1);
  assert.equal(decoded[0].key, key);
  assert.equal(decoded[0].value, value);
  assert.equal(decoded[0].type, 4);
  assert.equal(decoded[0].typeName, 'REG_DWORD');
  assert.equal(decoded[0].data, 1);
});

test('round-trips all Registry Extension Encoding data types without changing instruction order', () => {
  const codec = loadCodec();
  const entries = [
    { key: 'Software\\Policies\\Example', value: 'Text', type: 'REG_SZ', data: 'hello' },
    { key: 'Software\\Policies\\Example', value: 'Path', type: 'REG_EXPAND_SZ', data: '%SystemRoot%\\Temp' },
    { key: 'Software\\Policies\\Example', value: 'Blob', type: 'REG_BINARY', data: [0, 1, 127, 255] },
    { key: 'Software\\Policies\\Example', value: 'Little', type: 'REG_DWORD', data: 0x12345678 },
    { key: 'Software\\Policies\\Example', value: 'Big', type: 'REG_DWORD_BIG_ENDIAN', data: 0x12345678 },
    { key: 'Software\\Policies\\Example', value: 'Names', type: 'REG_MULTI_SZ', data: ['one', 'two'] },
    { key: 'Software\\Policies\\Example', value: 'Large', type: 'REG_QWORD', data: 0x123456789abcdef0n }
  ];
  const encoded = codec.encode(entries);
  const decoded = codec.decode(encoded);
  assert.deepEqual(Array.from(decoded, entry => entry.value), entries.map(entry => entry.value));
  assert.deepEqual(Array.from(decoded, entry => entry.typeName), entries.map(entry => entry.type));
  assert.deepEqual(Array.from(decoded, entry => Array.isArray(entry.data) || ArrayBuffer.isView(entry.data) ? Array.from(entry.data) : entry.data), [
    'hello',
    '%SystemRoot%\\Temp',
    [0, 1, 127, 255],
    0x12345678,
    0x12345678,
    ['one', 'two'],
    0x123456789abcdef0n
  ]);
  assert.deepEqual(Buffer.from(codec.encode(decoded)), Buffer.from(encoded));
});


test('accepts backslashes in value names and rejects out-of-spec identifiers and types', () => {
  const codec = loadCodec();
  const entries = [
    { key: 'Software\\Policies\\Example', value: 'Value\\Name', type: 'REG_SZ', data: 'ok' }
  ];
  const encoded = codec.encode(entries);
  const decoded = codec.decode(encoded);
  assert.equal(decoded[0].value, 'Value\\Name');
  assert.equal(decoded[0].data, 'ok');
  assert.deepEqual(Buffer.from(codec.encode(decoded)), Buffer.from(encoded));
  assert.throws(() => codec.encode([
    { key: 'Software\\Policies\\示例', value: 'Enabled', type: 4, data: 1 }
  ]), /IdCharacter range/);
  assert.throws(() => codec.encode([
    { key: 'Software\\Policies\\Example', value: '', type: 1, data: 'x' }
  ]), /1 to 259 characters/);
  assert.throws(() => codec.encode([
    { key: 'Software\\Policies\\Example', value: 'Enabled', type: 42, data: new Uint8Array([1]) }
  ]), /unsupported registry data type/);
});

test('rejects empty REG_MULTI_SZ elements during decoding', () => {
  const codec = loadCodec();
  const key = 'Software\\Policies\\Example';
  const value = 'Names';
  const bytes = new Uint8Array(codec.encode([
    { key, value, type: 'REG_MULTI_SZ', data: ['one', 'two'] }
  ]));
  const dataOffset = 8 + 2 + Buffer.byteLength(key + '\0', 'utf16le') + 2
    + Buffer.byteLength(value + '\0', 'utf16le') + 2 + 4 + 2 + 4 + 2;
  bytes[dataOffset] = 0;
  bytes[dataOffset + 1] = 0;
  assert.throws(() => codec.decode(bytes), /empty item/);
});

test('supports an empty policy file and canonical Base64 transport', () => {
  const codec = loadCodec();
  const empty = codec.empty();
  assert.deepEqual(Array.from(empty), [0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0]);
  assert.equal(codec.decode(empty).length, 0);
  const encoded = codec.toBase64(empty);
  assert.deepEqual(Buffer.from(codec.fromBase64(encoded)), Buffer.from(empty));
  assert.throws(() => codec.fromBase64(encoded + ' '), /Base64/);
});

test('rejects invalid headers, unsupported versions and malformed instruction boundaries', () => {
  const codec = loadCodec();
  const valid = codec.encode([{ key: 'Software\\Policies\\Example', value: 'Enabled', type: 4, data: 1 }]);
  const badSignature = new Uint8Array(valid);
  badSignature[0] = 0;
  assert.throws(() => codec.decode(badSignature), /signature/);
  const badVersion = new Uint8Array(valid);
  badVersion[4] = 2;
  assert.throws(() => codec.decode(badVersion), /version/);
  assert.throws(() => codec.decode(valid.subarray(0, valid.length - 1)), /expected UTF-16LE|truncated/);
});

test('rejects invalid keys, hive-qualified paths, unknown named types and oversized values', () => {
  const codec = loadCodec();
  assert.throws(() => codec.encode([{ key: 'HKLM\\Software\\Policies', value: 'X', type: 4, data: 1 }]), /must not include HKLM/);
  assert.throws(() => codec.encode([{ key: 'Software\\Policies\\Example', value: 'X', type: 'REG_INVALID', data: 1 }]), /unsupported registry data type/);
  assert.throws(() => codec.encode([{ key: 'Software\\Policies\\Example', value: 'X'.repeat(260), type: 1, data: 'x' }]), /259 characters/);
  assert.throws(() => codec.encode([{ key: 'Software\\Policies\\Example', value: 'Names', type: 7, data: ['one', ''] }]), /non-empty strings/);
  assert.throws(() => codec.encode([{ key: 'Software\\Policies\\Example', value: 'Blob', type: 3, data: new Uint8Array(65536) }]), /65535-byte limit/);
});

test('does not silently accept an incorrect data-size field', () => {
  const codec = loadCodec();
  const encoded = codec.encode([{ key: 'Software\\Policies\\Example', value: 'Enabled', type: 4, data: 1 }]);
  const bytes = new Uint8Array(encoded);
  // The DWORD size follows: header, '[', key NUL, ';', value NUL, ';', type, ';'.
  let offset = 8 + 2 + Buffer.byteLength('Software\\Policies\\Example\0', 'utf16le') + 2
    + Buffer.byteLength('Enabled\0', 'utf16le') + 2 + 4 + 2;
  bytes[offset] = 3;
  assert.throws(() => codec.decode(bytes), /truncated|expected UTF-16LE/);
});
