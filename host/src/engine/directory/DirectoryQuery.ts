import type { DirectoryAttributeValue, DirectoryObjectRecord } from '../../types';
import { getStructuralDirectoryClass } from './DirectoryObjects';

function directoryObjectAttributeValues(object: DirectoryObjectRecord, attribute: string): DirectoryAttributeValue[] {
  const key = attribute.toLowerCase();
  if (key === 'objectguid') return [{ type: 'guid', value: object.objectGuid }];
  if (key === 'objectsid') return object.objectSid ? [{ type: 'sid', value: object.objectSid }] : [];
  if (key === 'objectclass') return object.objectClasses.map(value => ({ type: 'string', value }));
  if (key === 'objectcategory') {
    const structural = getStructuralDirectoryClass(object);
    const category = structural === 'user' ? 'Person'
      : structural === 'computer' ? 'Computer'
      : structural === 'group' ? 'Group'
      : structural === 'organizationalUnit' ? 'Organizational-Unit'
      : structural === 'container' ? 'Container'
      : object.objectClasses.includes('domainDNS') ? 'Domain-DNS' : null;
    if (!category) return object.attributes.objectCategory || [];
    const marker = object.distinguishedName.search(/,DC=/i);
    const domainDn = marker >= 0 ? object.distinguishedName.slice(marker + 1)
      : /^DC=/i.test(object.distinguishedName) ? object.distinguishedName : '';
    if (!domainDn) return [];
    return [{ type: 'string', value: 'CN=' + category + ',CN=Schema,CN=Configuration,' + domainDn }];
  }
  if (key === 'distinguishedname') return [{ type: 'dn', value: object.distinguishedName }];
  if (key === 'cn' && object.rdnAttribute.toLowerCase() === 'cn') return [{ type: 'string', value: object.rdnValue }];
  if (key === 'ou' && object.rdnAttribute.toLowerCase() === 'ou') return [{ type: 'string', value: object.rdnValue }];
  if (key === 'dc' && object.rdnAttribute.toLowerCase() === 'dc') {
    const values = object.attributes.dc;
    return values || [{ type: 'string', value: object.rdnValue }];
  }
  const name = Object.keys(object.attributes).find(candidate => candidate.toLowerCase() === key);
  return name ? object.attributes[name] : [];
}

function directoryAttributeValueEquals(left: DirectoryAttributeValue, right: DirectoryAttributeValue): boolean {
  if (left.type !== right.type) return false;
  if (left.type === 'string' && right.type === 'string') return left.value.toLowerCase() === right.value.toLowerCase();
  if (left.type === 'dn' && right.type === 'dn') return left.value.toLowerCase() === right.value.toLowerCase();
  return left.value === right.value;
}

export function matchesDirectoryFilter(object: DirectoryObjectRecord, filter: {
  op: 'and' | 'or' | 'not' | 'eq' | 'present' | 'prefix' | 'substring';
  filters?: any[];
  filter?: any;
  attribute?: string;
  value?: any;
  initial?: string;
  any?: string[];
  final?: string;
}): boolean {
  if (filter.op === 'and') return (filter.filters || []).every(child => matchesDirectoryFilter(object, child));
  if (filter.op === 'or') return (filter.filters || []).some(child => matchesDirectoryFilter(object, child));
  if (filter.op === 'not') return !matchesDirectoryFilter(object, filter.filter);
  const values = directoryObjectAttributeValues(object, filter.attribute || '');
  if (filter.op === 'present') return values.length > 0;
  if (filter.op === 'eq') {
    if ((filter.attribute || '').toLowerCase() === 'objectcategory' && filter.value?.type === 'string') {
      const expected = filter.value.value.toLowerCase();
      return values.some(value => {
        if (value.type !== 'string') return false;
        const actual = value.value.toLowerCase();
        return expected.includes(',') ? actual === expected : actual.startsWith('cn=' + expected + ',');
      });
    }
    return values.some(value => directoryAttributeValueEquals(value, filter.value));
  }
  if (filter.op === 'prefix') {
    return values.some(value => value.type === 'string' && value.value.toLowerCase().startsWith(String(filter.value || '').toLowerCase()));
  }
  if (filter.op === 'substring') {
    const initial = filter.initial?.toLowerCase();
    const final = filter.final?.toLowerCase();
    const any = (filter.any || []).map(part => part.toLowerCase());
    return values.some(value => {
      if (value.type !== 'string') return false;
      const candidate = value.value.toLowerCase();
      if (initial !== undefined && !candidate.startsWith(initial)) return false;
      if (final !== undefined && !candidate.endsWith(final)) return false;
      let cursor = initial?.length || 0;
      for (const part of any) {
        const found = candidate.indexOf(part, cursor);
        if (found < 0) return false;
        cursor = found + part.length;
      }
      return cursor <= candidate.length - (final?.length || 0);
    });
  }
  return false;
}

function parentDistinguishedName(dn: string): string | null {
  let escaped = false;
  for (let index = 0; index < dn.length; index += 1) {
    const character = dn[index];
    if (escaped) { escaped = false; continue; }
    if (character === '\\') { escaped = true; continue; }
    if (character === ',') return dn.slice(index + 1);
  }
  return null;
}

function isWithinDistinguishedName(dn: string, baseDn: string): boolean {
  const candidate = dn.toLowerCase();
  const base = baseDn.toLowerCase();
  return candidate === base || candidate.endsWith(',' + base);
}

export function objectMatchesSearchScope(object: DirectoryObjectRecord, baseDn: string | undefined, scope: 'base' | 'one-level' | 'subtree'): boolean {
  if (!baseDn) return true;
  if (scope === 'base') return object.distinguishedName.toLowerCase() === baseDn.toLowerCase();
  if (scope === 'one-level') return parentDistinguishedName(object.distinguishedName)?.toLowerCase() === baseDn.toLowerCase();
  return isWithinDistinguishedName(object.distinguishedName, baseDn);
}
