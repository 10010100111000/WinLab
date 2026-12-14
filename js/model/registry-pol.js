/* Registry.pol codec for the Group Policy Registry Extension Encoding.
 * Wire format follows Microsoft [MS-GPREG] v20240423 section 2.2.1:
 * PReg signature, DWORD version 1, UTF-16LE terminated key/value fields,
 * DWORD little-endian type and size fields, then exactly Size raw data bytes.
 * Instruction order is preserved because it is semantically significant.
 */
(function () {
  'use strict';

  const WS = window.WS;
  const TYPE_CODES = Object.freeze({
    REG_NONE: 0,
    REG_SZ: 1,
    REG_EXPAND_SZ: 2,
    REG_BINARY: 3,
    REG_DWORD: 4,
    REG_DWORD_BIG_ENDIAN: 5,
    REG_LINK: 6,
    REG_MULTI_SZ: 7,
    REG_RESOURCE_LIST: 8,
    REG_FULL_RESOURCE_DESCRIPTOR: 9,
    REG_RESOURCE_REQUIREMENTS_LIST: 10,
    REG_QWORD: 11
  });
  const TYPE_NAMES = Object.freeze(Object.fromEntries(
    Object.entries(TYPE_CODES).map(([name, code]) => [code, name])
  ));
  const SIGNATURE = [0x50, 0x52, 0x65, 0x67];
  const VERSION = 1;
  const MAX_DATA_BYTES = 0xffff;

  function fail(message) { throw new TypeError('Invalid Registry.pol: ' + message); }

  function normalizeType(type) {
    if (typeof type === 'number' && Number.isInteger(type) && type >= 0 && type <= 0xffffffff) return type;
    if (typeof type !== 'string') fail('the registry data type is unsupported');
    const name = type.trim().toUpperCase();
    const aliases = {
      SZ: 'REG_SZ',
      STRING: 'REG_SZ',
      EXPAND_SZ: 'REG_EXPAND_SZ',
      BINARY: 'REG_BINARY',
      DWORD: 'REG_DWORD',
      REG_DWORD_LITTLE_ENDIAN: 'REG_DWORD',
      DWORD_BIG_ENDIAN: 'REG_DWORD_BIG_ENDIAN',
      MULTI_SZ: 'REG_MULTI_SZ',
      QWORD: 'REG_QWORD',
      REG_QWORD_LITTLE_ENDIAN: 'REG_QWORD'
    };
    const canonical = aliases[name] || name;
    const code = TYPE_CODES[canonical];
    if (code === undefined) fail('unsupported registry data type ' + type);
    return code;
  }

  function validateRegistryString(value, label, allowBackslash, allowEmpty) {
    if (typeof value !== 'string' || value.includes('\0')) fail(label + ' must be a string without embedded NULs');
    if (!allowEmpty && !value.length) fail(label + ' cannot be empty');
    for (let i = 0; i < value.length; i += 1) {
      const code = value.charCodeAt(i);
      if (code < 0x20 || code === 0x7f || (!allowBackslash && code === 0x5c)) {
        fail(label + ' contains a character that is not valid in a Registry.pol identifier');
      }
      if (code >= 0xd800 && code <= 0xdbff) {
        const next = value.charCodeAt(i + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) fail(label + ' contains an unpaired UTF-16 high surrogate');
        i += 1;
      } else if (code >= 0xdc00 && code <= 0xdfff) {
        fail(label + ' contains an unpaired UTF-16 low surrogate');
      }
    }
    return value;
  }

  function validateKey(key) {
    validateRegistryString(key, 'Registry key', true, false);
    const segments = key.split('\\');
    if (segments.some(segment => !segment)) fail('registry key path contains an empty segment');
    for (const segment of segments) validateRegistryString(segment, 'Registry key segment', false, false);
    if (/^(HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKLM|HKCU)(\\|$)/i.test(key)) {
      fail('registry key must not include HKLM or HKCU');
    }
    return key;
  }

  function validateValue(value) {
    validateRegistryString(value, 'Registry value name', false, true);
    if (value.length > 259) fail('registry value name exceeds 259 characters');
    return value;
  }

  function utf16le(value, terminate) {
    const length = value.length + (terminate ? 1 : 0);
    const bytes = new Uint8Array(length * 2);
    for (let i = 0; i < value.length; i += 1) {
      const code = value.charCodeAt(i);
      bytes[i * 2] = code & 0xff;
      bytes[i * 2 + 1] = code >>> 8;
    }
    return bytes;
  }

  function decodeUtf16le(bytes) {
    if (bytes.length % 2) fail('UTF-16LE field has an odd byte length');
    let value = '';
    const step = 0x4000;
    for (let offset = 0; offset < bytes.length; offset += step * 2) {
      const end = Math.min(bytes.length, offset + step * 2);
      const chars = [];
      for (let i = offset; i < end; i += 2) chars.push(bytes[i] | (bytes[i + 1] << 8));
      value += String.fromCharCode(...chars);
    }
    return value;
  }

  function asBytes(value, label) {
    if (value instanceof Uint8Array) return new Uint8Array(value);
    if (value instanceof ArrayBuffer) return new Uint8Array(value.slice(0));
    if (ArrayBuffer.isView(value)) {
      return new Uint8Array(value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength));
    }
    if (Array.isArray(value)) {
      for (const byte of value) {
        if (!Number.isInteger(byte) || byte < 0 || byte > 255) fail(label + ' contains a non-byte value');
      }
      return Uint8Array.from(value);
    }
    fail(label + ' must be a byte array');
  }

  function u32le(value) {
    const bytes = new Uint8Array(4);
    new DataView(bytes.buffer).setUint32(0, value, true);
    return bytes;
  }

  function u32be(value) {
    const bytes = new Uint8Array(4);
    new DataView(bytes.buffer).setUint32(0, value, false);
    return bytes;
  }

  function encodeData(type, value) {
    switch (type) {
      case 1:
      case 2:
        if (typeof value !== 'string' || value.includes('\0')) fail('REG_SZ and REG_EXPAND_SZ data must be strings without embedded NULs');
        return utf16le(value, true);
      case 3:
        return asBytes(value, 'REG_BINARY data');
      case 4:
        if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) fail('REG_DWORD data must be an unsigned 32-bit integer');
        return u32le(value);
      case 5:
        if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) fail('REG_DWORD_BIG_ENDIAN data must be an unsigned 32-bit integer');
        return u32be(value);
      case 7: {
        if (!Array.isArray(value) || value.some(item => typeof item !== 'string' || !item.length || item.includes('\0'))) {
          fail('REG_MULTI_SZ data must be an array of non-empty strings without embedded NULs');
        }
        return utf16le(value.length ? value.join('\0') + '\0\0' : '\0\0', false);
      }
      case 11: {
        let number;
        try {
          if (typeof value === 'number' && !Number.isSafeInteger(value)) {
            fail('REG_QWORD numeric input must be a safe integer; use BigInt or a decimal string for larger values');
          }
          if (typeof value !== 'bigint' && typeof value !== 'number' && typeof value !== 'string') {
            fail('REG_QWORD data must be an unsigned 64-bit integer');
          }
          number = typeof value === 'bigint' ? value : BigInt(value);
        } catch (cause) {
          if (cause instanceof TypeError && cause.message.startsWith('Invalid Registry.pol:')) throw cause;
          fail('REG_QWORD data must be an unsigned 64-bit integer');
        }
        if (number < 0n || number > 0xffffffffffffffffn) fail('REG_QWORD data is outside the unsigned 64-bit range');
        const bytes = new Uint8Array(8);
        for (let i = 0; i < 8; i += 1) bytes[i] = Number((number >> BigInt(i * 8)) & 0xffn);
        return bytes;
      }
      default:
        return asBytes(value, 'Registry raw data');
    }
  }

  function decodeData(type, bytes) {
    switch (type) {
      case 1:
      case 2: {
        if (bytes.length < 2 || bytes.length % 2 || bytes[bytes.length - 2] !== 0 || bytes[bytes.length - 1] !== 0) {
          fail(TYPE_NAMES[type] + ' data must be a null-terminated UTF-16LE string');
        }
        const value = decodeUtf16le(bytes.subarray(0, bytes.length - 2));
        if (value.includes('\0')) fail(TYPE_NAMES[type] + ' data contains an embedded NUL');
        return value;
      }
      case 3:
        return new Uint8Array(bytes);
      case 4:
        if (bytes.length !== 4) fail('REG_DWORD data must contain exactly four bytes');
        return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0, true);
      case 5:
        if (bytes.length !== 4) fail('REG_DWORD_BIG_ENDIAN data must contain exactly four bytes');
        return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0, false);
      case 7: {
        if (bytes.length < 4 || bytes.length % 2
          || bytes[bytes.length - 4] !== 0 || bytes[bytes.length - 3] !== 0
          || bytes[bytes.length - 2] !== 0 || bytes[bytes.length - 1] !== 0) {
          fail('REG_MULTI_SZ data must end with two UTF-16LE NUL characters');
        }
        const value = decodeUtf16le(bytes);
        const body = value.slice(0, -2);
        if (!body) return [];
        return body.split('\0');
      }
      case 11: {
        if (bytes.length !== 8) fail('REG_QWORD data must contain exactly eight bytes');
        let value = 0n;
        for (let i = 7; i >= 0; i -= 1) value = (value << 8n) | BigInt(bytes[i]);
        return value;
      }
      default:
        return new Uint8Array(bytes);
    }
  }

  function concat(parts) {
    const length = parts.reduce((sum, part) => sum + part.length, 0);
    const out = new Uint8Array(length);
    let offset = 0;
    for (const part of parts) { out.set(part, offset); offset += part.length; }
    return out;
  }

  function encode(entries) {
    if (!Array.isArray(entries)) fail('entries must be an array');
    const parts = [Uint8Array.from([...SIGNATURE, VERSION, 0, 0, 0])];
    for (const entry of entries) {
      if (!entry || typeof entry !== 'object') fail('each instruction must be an object');
      const key = validateKey(entry.key);
      const value = validateValue(entry.value);
      const type = normalizeType(entry.type);
      const data = entry.dataBytes !== undefined
        ? asBytes(entry.dataBytes, 'Registry data')
        : encodeData(type, entry.data);
      if (data.length > MAX_DATA_BYTES) fail('registry data exceeds the MS-GPREG 65535-byte limit');
      parts.push(
        utf16le('[', false),
        utf16le(key, true),
        utf16le(';', false),
        utf16le(value, true),
        utf16le(';', false),
        u32le(type),
        utf16le(';', false),
        u32le(data.length),
        utf16le(';', false),
        data,
        utf16le(']', false)
      );
    }
    return concat(parts);
  }

  function decode(input) {
    const bytes = asBytes(input, 'Registry.pol file');
    if (bytes.length < 8) fail('file is shorter than the eight-byte header');
    for (let i = 0; i < SIGNATURE.length; i += 1) {
      if (bytes[i] !== SIGNATURE[i]) fail('signature is not PReg');
    }
    const headerVersion = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(4, true);
    if (headerVersion !== VERSION) fail('unsupported Registry.pol version ' + headerVersion);

    const cursor = { offset: 8 };
    const expectWide = character => {
      if (cursor.offset + 2 > bytes.length || bytes[cursor.offset] !== character.charCodeAt(0) || bytes[cursor.offset + 1] !== 0) {
        fail('expected UTF-16LE "' + character + '" at offset ' + cursor.offset);
      }
      cursor.offset += 2;
    };
    const readWideString = label => {
      const start = cursor.offset;
      while (cursor.offset + 1 < bytes.length) {
        if (bytes[cursor.offset] === 0 && bytes[cursor.offset + 1] === 0) {
          const value = decodeUtf16le(bytes.subarray(start, cursor.offset));
          cursor.offset += 2;
          return value;
        }
        cursor.offset += 2;
      }
      fail('unterminated UTF-16LE ' + label);
    };
    const readU32 = label => {
      if (cursor.offset + 4 > bytes.length) fail('truncated ' + label);
      const value = new DataView(bytes.buffer, bytes.byteOffset + cursor.offset, 4).getUint32(0, true);
      cursor.offset += 4;
      return value;
    };

    const entries = [];
    while (cursor.offset < bytes.length) {
      expectWide('[');
      const key = validateKey(readWideString('registry key'));
      expectWide(';');
      const value = validateValue(readWideString('registry value name'));
      expectWide(';');
      const type = normalizeType(readU32('registry data type'));
      expectWide(';');
      const size = readU32('registry data size');
      if (size > MAX_DATA_BYTES) fail('registry data exceeds the MS-GPREG 65535-byte limit');
      expectWide(';');
      if (cursor.offset + size > bytes.length) fail('registry data is truncated');
      const dataBytes = new Uint8Array(bytes.subarray(cursor.offset, cursor.offset + size));
      cursor.offset += size;
      expectWide(']');
      entries.push({ key, value, type, typeName: TYPE_NAMES[type] || ('REG_TYPE_' + type), data: decodeData(type, dataBytes), dataBytes });
    }
    return entries;
  }

  function empty() { return encode([]); }

  function toBase64(input) {
    const bytes = asBytes(input, 'Registry.pol data');
    let binary = '';
    const chunkSize = 0x8000;
    for (let offset = 0; offset < bytes.length; offset += chunkSize) {
      const chunk = bytes.subarray(offset, Math.min(bytes.length, offset + chunkSize));
      binary += String.fromCharCode(...chunk);
    }
    return btoa(binary);
  }

  function fromBase64(value) {
    if (typeof value !== 'string' || !value.length || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
      fail('Base64 content is malformed');
    }
    let binary;
    try { binary = atob(value); } catch (_) { fail('Base64 content is malformed'); }
    const bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
    if (toBase64(bytes) !== value) fail('Base64 content is not canonical');
    return bytes;
  }

  WS.registryPol = Object.freeze({
    typeCodes: TYPE_CODES,
    typeNames: TYPE_NAMES,
    normalizeType,
    encode,
    decode,
    empty,
    toBase64,
    fromBase64
  });
})();
