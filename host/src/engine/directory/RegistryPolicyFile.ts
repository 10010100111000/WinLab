export type RegistryPolicyValueType = 1 | 2 | 3 | 4 | 5 | 7 | 11;
export interface RegistryPolicyEntry {
  key: string; valueName: string; type: RegistryPolicyValueType;
  data: string | string[] | number | number[] | null;
  action: 'set' | 'delete-value' | 'delete-values' | 'delete-key' | 'unsupported-directive';
}
const TYPE_CODES = new Set<number>([1, 2, 3, 4, 5, 7, 11]);
const decodeUtf16 = (bytes: Uint8Array): string => {
  if (bytes.length % 2 !== 0) throw new Error('Registry.pol contains an odd-length UTF-16LE string.');
  let value = '';
  for (let i = 0; i < bytes.length; i += 2) value += String.fromCharCode(bytes[i] | (bytes[i + 1] << 8));
  return value.replace(/\u0000+$/g, '');
};
export function parseRegistryPolicyFile(bytes: Uint8Array): RegistryPolicyEntry[] {
  if (bytes.length < 8 || bytes[0] !== 0x50 || bytes[1] !== 0x52 || bytes[2] !== 0x65 || bytes[3] !== 0x67) throw new Error('Registry.pol has an invalid signature.');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (view.getUint32(4, true) !== 1) throw new Error('Registry.pol has an unsupported version.');
  let offset = 8;
  const readWide = (): number => { if (offset + 2 > bytes.length) throw new Error('Registry.pol is truncated.'); const n = bytes[offset] | (bytes[offset + 1] << 8); offset += 2; return n; };
  const expect = (ch: string): void => { if (readWide() !== ch.charCodeAt(0)) throw new Error('Registry.pol has an invalid record delimiter.'); };
  const readText = (kind: 'key' | 'value'): string => {
    let value = '';
    while (true) {
      const code = readWide(); if (code === 0) break;
      const valid = kind === 'key' ? (code >= 0x20 && code <= 0x5b) || (code >= 0x5d && code <= 0x7e) || code === 0x5c : code >= 0x20 && code <= 0x7e;
      if (!valid) throw new Error('Registry.pol contains an invalid identifier character.');
      value += String.fromCharCode(code); if (value.length > 1024) throw new Error('Registry.pol identifier exceeds the supported length.');
    }
    return value;
  };
  const entries: RegistryPolicyEntry[] = [];
  while (offset < bytes.length) {
    expect('['); const key = readText('key');
    if (!key || key.split('\\').some(part => !part) || /^(HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKLM|HKCU)(\\|$)/i.test(key)) throw new Error('Registry.pol contains an invalid policy key path.');
    expect(';'); const valueName = readText('value'); expect(';');
    if (offset + 4 > bytes.length) throw new Error('Registry.pol is truncated before the value type.');
    const type = view.getUint32(offset, true); offset += 4; expect(';');
    if (offset + 4 > bytes.length) throw new Error('Registry.pol is truncated before the data length.');
    const size = view.getUint32(offset, true); offset += 4; expect(';');
    if (!TYPE_CODES.has(type) || size > 0xffff || offset + size > bytes.length) throw new Error('Registry.pol contains an unsupported type or invalid data length.');
    const dataBytes = bytes.slice(offset, offset + size); offset += size; expect(']');
    let data: RegistryPolicyEntry['data'];
    if (type === 1 || type === 2) {
      if (size < 2 || size % 2 || dataBytes[size - 2] !== 0 || dataBytes[size - 1] !== 0) throw new Error('Registry.pol contains an invalid string value.');
      data = decodeUtf16(dataBytes);
    } else if (type === 4 || type === 5) {
      if (size !== 4) throw new Error('Registry.pol contains an invalid DWORD.');
      data = new DataView(dataBytes.buffer, dataBytes.byteOffset, 4).getUint32(0, type === 4);
    } else if (type === 11) {
      if (size !== 8) throw new Error('Registry.pol contains an invalid QWORD.');
      const n = new DataView(dataBytes.buffer, dataBytes.byteOffset, 8).getBigUint64(0, true);
      data = n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : n.toString();
    } else if (type === 7) {
      if (size < 4 || size % 2 || dataBytes[size - 1] !== 0 || dataBytes[size - 2] !== 0 || dataBytes[size - 3] !== 0 || dataBytes[size - 4] !== 0) throw new Error('Registry.pol contains an invalid multi-string value.');
      data = decodeUtf16(dataBytes).split('\u0000').filter(Boolean);
    } else data = Array.from(dataBytes);
    const directive = valueName.toLowerCase();
    const action: RegistryPolicyEntry['action'] = directive.startsWith('**del.') && valueName.length > 6
      ? 'delete-value' : directive === '**delvals' || directive === '**delvals.'
        ? 'delete-values' : directive.startsWith('**') ? 'unsupported-directive' : 'set';
    entries.push({ key, valueName, type: type as RegistryPolicyValueType, data, action });
  }
  return entries;
}
export function decodeRegistryPolicyBase64(value: string): RegistryPolicyEntry[] {
  let binary: string; try { binary = atob(value); } catch { throw new Error('Registry.pol is not valid Base64.'); }
  let canonical = ''; for (let i = 0; i < binary.length; i += 1) canonical += String.fromCharCode(binary.charCodeAt(i));
  if (btoa(canonical) !== value) throw new Error('Registry.pol Base64 is not canonical.');
  return parseRegistryPolicyFile(Uint8Array.from(binary, character => character.charCodeAt(0)));
}


export interface RegistryPolicySource {
  gpoObjectId: string;
  displayName: string;
  applicationOrder: number;
  enforced: boolean;
  scopeOrder?: number;
  linkOrder?: number;
  entries: RegistryPolicyEntry[];
}
export interface ResultantRegistryPolicyValue {
  key: string;
  valueName: string;
  type: RegistryPolicyValueType;
  data: RegistryPolicyEntry['data'];
  winningGpoId: string;
  winningGpoName: string;
  applicationOrder: number;
}
export function mergeRegistryPolicyEntries(sources: RegistryPolicySource[]): {
  values: ResultantRegistryPolicyValue[];
  deletedValues: Array<{ key: string; valueName: string; deleteAll?: boolean; deletedByGpoId: string; deletedByGpoName: string }>;
  unsupportedDirectives: Array<{ key: string; valueName: string; gpoObjectId: string; displayName: string }>;
} {
  const values = new Map<string, ResultantRegistryPolicyValue>();
  const deletedValues: Array<{ key: string; valueName: string; deleteAll?: boolean; deletedByGpoId: string; deletedByGpoName: string }> = [];
  const unsupportedDirectives: Array<{ key: string; valueName: string; gpoObjectId: string; displayName: string }> = [];
  const keyId = (key: string) => key.toLowerCase();
  const valueId = (key: string, name: string) => keyId(key) + '\\u0000' + name.toLowerCase();
  // Apply ordinary links first, then Enforced links. Within each class,
  // process scopes from domain toward the target and lower-precedence links
  // before link order 1, so the highest-precedence value is written last.
  const orderedSources = [...sources].sort((a, b) => {
    const enforcement = Number(a.enforced) - Number(b.enforced);
    if (enforcement) return enforcement;
    const scope = (a.scopeOrder ?? a.applicationOrder) - (b.scopeOrder ?? b.applicationOrder);
    if (scope) return scope;
    const link = (b.linkOrder ?? 0) - (a.linkOrder ?? 0);
    return link || a.applicationOrder - b.applicationOrder;
  });
  orderedSources.forEach((source, sourceIndex) => {
    for (const entry of source.entries) {
      if (entry.action === 'set') {
        values.set(valueId(entry.key, entry.valueName), {
          key: entry.key, valueName: entry.valueName, type: entry.type, data: entry.data,
          winningGpoId: source.gpoObjectId, winningGpoName: source.displayName,
          applicationOrder: sourceIndex + 1
        });
        continue;
      }
      if (entry.action === 'delete-value') {
        const targetName = entry.valueName.slice(6);
        values.delete(valueId(entry.key, targetName));
        // Preserve the operation even when no earlier GPO set this value:
        // the client-side extension must also delete a pre-existing local value.
        deletedValues.push({
          key: entry.key, valueName: targetName, deleteAll: false,
          deletedByGpoId: source.gpoObjectId, deletedByGpoName: source.displayName
        });
        continue;
      }
      if (entry.action === 'delete-values') {
        for (const [id, existing] of [...values.entries()]) {
          if (keyId(existing.key) !== keyId(entry.key)) continue;
          values.delete(id);
          deletedValues.push({
            key: existing.key, valueName: existing.valueName, deleteAll: false,
            deletedByGpoId: source.gpoObjectId, deletedByGpoName: source.displayName
          });
        }
        // A wildcard operation is required to remove values that existed
        // locally but were never configured by an earlier GPO.
        deletedValues.push({
          key: entry.key, valueName: '*', deleteAll: true,
          deletedByGpoId: source.gpoObjectId, deletedByGpoName: source.displayName
        });
        continue;
      }
      unsupportedDirectives.push({
        key: entry.key, valueName: entry.valueName,
        gpoObjectId: source.gpoObjectId, displayName: source.displayName
      });
    }
  });
  return { values: [...values.values()], deletedValues, unsupportedDirectives };
}
