export type RegistryValue =
  | { type: 'REG_SZ' | 'REG_EXPAND_SZ' | 'REG_LINK'; data: string }
  | { type: 'REG_DWORD' | 'REG_DWORD_BIG_ENDIAN'; data: number }
  | { type: 'REG_QWORD'; data: string }
  | { type: 'REG_BINARY' | 'REG_NONE'; data: number[] }
  | { type: 'REG_MULTI_SZ'; data: string[] };

export function validateValue(value: RegistryValue): RegistryValue {
  const { type, data } = value;
  switch (type) {
    case 'REG_SZ': case 'REG_EXPAND_SZ': case 'REG_LINK':
      if (typeof data !== 'string') throw new TypeError('Expected string');
      break;
    case 'REG_DWORD': case 'REG_DWORD_BIG_ENDIAN':
      if (!Number.isInteger(data) || data < 0 || data > 0xffffffff) throw new TypeError('Invalid DWORD');
      break;
    case 'REG_QWORD':
      if (typeof data !== 'string' || !/^\d+$/.test(data) || BigInt(data) > 0xffffffffffffffffn) throw new TypeError('Invalid QWORD');
      break;
    case 'REG_BINARY': case 'REG_NONE':
      if (!Array.isArray(data) || data.some(x => !Number.isInteger(x) || x < 0 || x > 255)) throw new TypeError('Invalid byte array');
      break;
    case 'REG_MULTI_SZ':
      if (!Array.isArray(data) || data.some(x => typeof x !== 'string' || !x || x.includes('\0'))) throw new TypeError('Invalid MULTI_SZ');
      break;
    default: throw new TypeError('Unsupported registry value type');
  }
  return structuredClone(value);
}
