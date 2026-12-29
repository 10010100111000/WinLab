import type { DirectoryAttributeValue, DirectoryObjectRecord, DirectoryReplicaState } from '../../types';
import { DIRECTORY_ATTRIBUTE_CATALOG, DIRECTORY_CLASS_CATALOG, type DirectoryObjectClassName } from './schema-catalog';
import { normalizeDomainDnsName } from './DirectoryDomain';
import type { DirectoryEngineError, DirectoryEngineErrorCode } from './DirectoryResult';
import { findPrimaryGroupByRid, groupTypeInfo, groupTypeInfoFromValue } from './DirectoryGroups';

export function stringValue(value: string) {
  return [{ type: 'string' as const, value }];
}

export function integerValue(value: number) {
  return [{ type: 'integer' as const, value }];
}

export function booleanValue(value: boolean) {
  return [{ type: 'boolean' as const, value }];
}

export function getStructuralDirectoryClass(object: DirectoryObjectRecord): DirectoryObjectClassName | null {
  if (object.objectClasses.includes('computer')) return 'computer';
  if (object.objectClasses.includes('group')) return 'group';
  if (object.objectClasses.includes('user')) return 'user';
  if (object.objectClasses.includes('organizationalUnit')) return 'organizationalUnit';
  if (object.objectClasses.includes('container')) return 'container';
  return null;
}

export function escapeRdnValue(value: string): string {
  return value
    .replace(/\\/g, '\\\\')
    .replace(/,/g, '\\,')
    .replace(/\+/g, '\\+')
    .replace(/"/g, '\\"')
    .replace(/</g, '\\<')
    .replace(/>/g, '\\>')
    .replace(/;/g, '\\;')
    .replace(/=/g, '\\=')
    .replace(/^ /, '\\ ')
    .replace(/ $/, '\\ ')
    .replace(/^#/, '\\#')
    .replace(/[\u0000-\u001f\u007f]/g, character =>
      '\\' + character.charCodeAt(0).toString(16).padStart(2, '0').toUpperCase());
}

export function hasInvalidRdnControlCharacters(value: string): boolean {
  return Array.from(value).some(character => character.charCodeAt(0) < 32 || character.charCodeAt(0) === 127);
}

/** Resolve rename/move rules on the transaction's replica after authorization. */
export function prepareDirectoryRelocation(
  replica: DirectoryReplicaState, object: DirectoryObjectRecord, subtreeIds: ReadonlySet<string>,
  operation: { kind: 'rename'; rdnValue: string } | { kind: 'move'; parentId: string }
): { ok: true; parent: DirectoryObjectRecord | null; rdnValue: string | null } | { ok: false; error: DirectoryEngineError } {
  const reject = (code: DirectoryEngineErrorCode, message: string): { ok: false; error: DirectoryEngineError } => ({ ok: false, error: { code, message } });
  let parent: DirectoryObjectRecord | null;
  let rdnValue: string;
  if (operation.kind === 'rename') {
    parent = object.parentId ? replica.objects[object.parentId] : null;
    rdnValue = operation.rdnValue.trim();
    if (!rdnValue || hasInvalidRdnControlCharacters(rdnValue)) return reject('DIRECTORY_INVALID_DN', 'The new RDN contains invalid control characters.');
  } else {
    parent = replica.objects[operation.parentId];
    if (!parent || parent.lifecycle !== 'live' || parent.isDeletedObjectsContainer || !['domainDNS', 'organizationalUnit', 'container', 'builtinDomain'].some(name => parent!.objectClasses.includes(name))) {
      return reject('DIRECTORY_SCHEMA_VIOLATION', 'The destination must be a live container in the same Naming Context.');
    }
    const objectClass = getStructuralDirectoryClass(object);
    if (!objectClass) return reject('DIRECTORY_NOT_SUPPORTED', 'Move is not implemented for this Directory Object class.');
    if (!DIRECTORY_CLASS_CATALOG[objectClass].systemPossSuperiors.some(superior => parent!.objectClasses.includes(superior))) {
      return reject('DIRECTORY_SCHEMA_VIOLATION', 'The destination is not an allowed superior for the ' + objectClass + ' object class.');
    }
    if (subtreeIds.has(parent.id)) return reject('DIRECTORY_SCHEMA_VIOLATION', 'A Directory Object cannot be moved into its own subtree.');
    rdnValue = object.rdnValue;
  }
  const newDn = object.rdnAttribute + '=' + escapeRdnValue(rdnValue) + (parent ? ',' + parent.distinguishedName : '');
  if (Object.values(replica.objects).some(candidate => candidate.lifecycle === 'live' && !subtreeIds.has(candidate.id)
    && candidate.distinguishedName.toLowerCase() === newDn.toLowerCase())) {
    return reject('DIRECTORY_OBJECT_EXISTS', operation.kind === 'rename' ? 'The new distinguished name is already in use.' : 'The destination already contains an object with this distinguished name.');
  }
  return { ok: true, parent, rdnValue: operation.kind === 'rename' ? rdnValue : null };
}

export function validateDirectoryClassAttributeChanges(
  objectClass: DirectoryObjectClassName,
  changes: Record<string, DirectoryAttributeValue[]>,
  existingAttributes?: Record<string, DirectoryAttributeValue[]>
): { ok: true } | { ok: false; message: string } {
  const definition = DIRECTORY_CLASS_CATALOG[objectClass];
  const allowed = new Set(definition.mayContain.map(name => name.toLowerCase()));
  for (const name of Object.keys(changes)) {
    if (!allowed.has(name.toLowerCase())) {
      return { ok: false, message: 'The attribute ' + name + ' is not permitted on the ' + objectClass + ' object class.' };
    }
  }
  for (const required of definition.mustContain) {
    const changedName = Object.keys(changes).find(name => name.toLowerCase() === required.toLowerCase());
    const existingName = Object.keys(existingAttributes || {}).find(name => name.toLowerCase() === required.toLowerCase());
    const values = changedName ? changes[changedName] : existingName ? existingAttributes?.[existingName] : undefined;
    if (!values?.length) {
      return { ok: false, message: 'The required attribute ' + required + ' must be present on the ' + objectClass + ' object class.' };
    }
  }
  return { ok: true };
}

/** Prepare attribute changes before per-attribute authorization and uniqueness checks. */
export function prepareDirectoryObjectUpdate(
  object: DirectoryObjectRecord,
  input: Record<string, DirectoryAttributeValue[]>
): { ok: true; attributes: Record<string, DirectoryAttributeValue[]> } | { ok: false; error: DirectoryEngineError } {
  const normalized = normalizeWritableAttributes(input);
  if (!normalized.ok) return { ok: false, error: { code: 'DIRECTORY_SCHEMA_VIOLATION', message: normalized.message } };
  const objectClass = getStructuralDirectoryClass(object);
  if (!objectClass) return { ok: false, error: { code: 'DIRECTORY_NOT_SUPPORTED', message: 'Updates for this Directory Object class are not implemented by the current Schema Catalog.' } };
  const validation = validateDirectoryClassAttributeChanges(objectClass, normalized.attributes, object.attributes);
  if (!validation.ok) return { ok: false, error: { code: 'DIRECTORY_SCHEMA_VIOLATION', message: validation.message } };
  if (Object.prototype.hasOwnProperty.call(normalized.attributes, 'primaryGroupID')) {
    return { ok: false, error: { code: 'DIRECTORY_SCHEMA_VIOLATION', message: 'Use object.primary-group.set to change primaryGroupID so the referenced Group is validated.' } };
  }
  if (Object.prototype.hasOwnProperty.call(normalized.attributes, 'groupType')) {
    return { ok: false, error: { code: 'DIRECTORY_SCHEMA_VIOLATION', message: 'Changing group scope is not supported by object.update; create a Group with its intended scope.' } };
  }
  return normalized;
}

export function normalizeWritableAttributes(input: Record<string, DirectoryAttributeValue[]>): {
  ok: true;
  attributes: Record<string, DirectoryAttributeValue[]>;
} | { ok: false; message: string } {
  const attributes: Record<string, DirectoryAttributeValue[]> = {};
  const canonicalNames = new Map(Object.values(DIRECTORY_ATTRIBUTE_CATALOG).map(definition => [definition.ldapDisplayName.toLowerCase(), definition.ldapDisplayName]));
  for (const [providedName, values] of Object.entries(input)) {
    const name = canonicalNames.get(providedName.toLowerCase());
    if (!name) return { ok: false, message: 'The attribute ' + providedName + ' is unknown, linked, or system-managed.' };
    const definition = DIRECTORY_ATTRIBUTE_CATALOG[name];
    if (!Array.isArray(values)) return { ok: false, message: 'The attribute ' + name + ' must be represented as a value array.' };
    if (definition.systemOnly) return { ok: false, message: 'The attribute ' + name + ' is system-managed.' };
    if (definition.singleValued && values.length > 1) return { ok: false, message: 'The attribute ' + name + ' is single-valued.' };
    if (values.some(value => value.type !== definition.attributeSyntax)) return { ok: false, message: 'The attribute ' + name + ' has an invalid value syntax.' };
    if (definition.maxLength && values.some(value => value.type === 'string' && value.value.length > definition.maxLength!)) {
      return { ok: false, message: 'The attribute ' + name + ' exceeds its maximum length.' };
    }
    if (name === 'sAMAccountName' && values.some(value => value.type === 'string'
      && (value.value.length < 1 || value.value.length > 20
        || ['"', '/', String.fromCharCode(92), '[', ']', ':', ';', '|', '=', ',', '+', '*', '?', '<', '>'].some(character => value.value.includes(character))
        || value.value.endsWith('.')))) {
      return { ok: false, message: 'The sAMAccountName contains unsupported characters or is too long.' };
    }
    if (name === 'userPrincipalName' && values.some(value => value.type === 'string'
      && (!value.value.includes('@') || value.value.startsWith('@') || value.value.endsWith('@')))) {
      return { ok: false, message: 'The userPrincipalName must contain a valid account and suffix.' };
    }
    if (name === 'dNSHostName' && values.some(value => value.type === 'string' && !normalizeDomainDnsName(value.value))) {
      return { ok: false, message: 'The dNSHostName must be a valid fully-qualified DNS name.' };
    }
    if (name === 'userAccountControl' && values.some(value => value.type === 'integer' && (value.value < 0 || value.value > 0xffffffff))) {
      return { ok: false, message: 'The userAccountControl value is outside the supported range.' };
    }
    if (name === 'primaryGroupID' && values.some(value => value.type === 'integer' && (value.value < 1 || value.value > 0xffffffff))) {
      return { ok: false, message: 'The primaryGroupID value is outside the supported range.' };
    }
    if (name === 'groupType' && values.some(value => value.type === 'integer' && (value.value < -0x80000000 || value.value > 0x7fffffff))) {
      return { ok: false, message: 'The groupType value is outside the signed 32-bit range.' };
    }
    attributes[name] = structuredClone(values);
  }
  return { ok: true, attributes };
}

export function validateUniqueDirectoryAttributes(
  replicas: Readonly<Record<string, DirectoryReplicaState>>,
  partitionId: string,
  attributes: Record<string, DirectoryAttributeValue[]>,
  exceptObjectId?: string
): DirectoryEngineError | null {
  const sam = attributes.sAMAccountName?.find(value => value.type === 'string');
  if (sam && Object.values(replicas).some(replica => replica.partitionId === partitionId
    && Object.values(replica.objects).some(object => object.id !== exceptObjectId && object.lifecycle === 'live'
      && object.attributes.sAMAccountName?.some(value => value.type === 'string' && value.value.toLowerCase() === sam.value.toLowerCase())))) {
    return { code: 'DIRECTORY_SAM_EXISTS', message: 'The sAMAccountName is already in use in this Domain.' };
  }
  const upn = attributes.userPrincipalName?.find(value => value.type === 'string');
  if (upn && Object.values(replicas).some(replica =>
    Object.values(replica.objects).some(object => object.id !== exceptObjectId && object.lifecycle === 'live'
      && object.attributes.userPrincipalName?.some(value => value.type === 'string' && value.value.toLowerCase() === upn.value.toLowerCase())))) {
    return { code: 'DIRECTORY_UPN_EXISTS', message: 'The userPrincipalName is already in use in this Forest.' };
  }
  return null;
}

/** Build a read-only creation plan after the caller has authorized CreateChild. */
export function prepareDirectoryObjectCreation(
  replicas: Readonly<Record<string, DirectoryReplicaState>>,
  replica: DirectoryReplicaState,
  parent: DirectoryObjectRecord,
  objectClass: DirectoryObjectClassName,
  rdnInput: string,
  inputAttributes: Record<string, DirectoryAttributeValue[]>,
  domainSid: string,
  authenticated: boolean
): { ok: true; rdnAttribute: string; rdnValue: string; attributes: Record<string, DirectoryAttributeValue[]>; requiredAccount: boolean }
  | { ok: false; error: DirectoryEngineError } {
  const reject = (code: DirectoryEngineErrorCode, message: string): { ok: false; error: DirectoryEngineError } =>
    ({ ok: false, error: { code, message } });
  const definition = DIRECTORY_CLASS_CATALOG[objectClass];
  if (!definition.systemPossSuperiors.some(superior => parent.objectClasses.includes(superior))) {
    return reject('DIRECTORY_SCHEMA_VIOLATION', 'The selected parent object is not an allowed superior for the ' + objectClass + ' object class.');
  }
  const rdnAttribute = definition.rdnAttribute;
  const rdnValue = rdnInput.trim();
  if (!rdnValue || hasInvalidRdnControlCharacters(rdnValue)) {
    return reject('DIRECTORY_SCHEMA_VIOLATION', 'The RDN value contains invalid control characters.');
  }
  const normalized = normalizeWritableAttributes(inputAttributes);
  if (!normalized.ok) return reject('DIRECTORY_SCHEMA_VIOLATION', normalized.message);
  const attributes = normalized.attributes;
  const classValidation = validateDirectoryClassAttributeChanges(objectClass, attributes);
  if (!classValidation.ok) return reject('DIRECTORY_SCHEMA_VIOLATION', classValidation.message);
  if (Object.values(replica.objects).some(object => object.lifecycle === 'live'
    && object.parentId === parent.id
    && object.rdnAttribute.toLowerCase() === rdnAttribute.toLowerCase()
    && object.rdnValue.toLowerCase() === rdnValue.toLowerCase())) {
    return reject('DIRECTORY_OBJECT_EXISTS', 'A child object with this RDN already exists.');
  }
  const unique = validateUniqueDirectoryAttributes(replicas, replica.partitionId, attributes);
  if (unique) return { ok: false, error: unique };

  const systemAttributes = { ...attributes };
  systemAttributes.name = stringValue(rdnValue);
  systemAttributes[rdnAttribute.toLowerCase()] = stringValue(rdnValue);
  if (objectClass === 'user' && !systemAttributes.userAccountControl) systemAttributes.userAccountControl = integerValue(512);
  if (objectClass === 'user' && !systemAttributes.primaryGroupID) systemAttributes.primaryGroupID = integerValue(513);
  if (objectClass === 'computer' && !systemAttributes.userAccountControl) systemAttributes.userAccountControl = integerValue(4096);
  if (objectClass === 'computer' && !systemAttributes.primaryGroupID) systemAttributes.primaryGroupID = integerValue(515);
  if (objectClass === 'group' && !systemAttributes.groupType) systemAttributes.groupType = integerValue(-2147483646);
  if (objectClass === 'group') {
    const groupType = systemAttributes.groupType?.find(value => value.type === 'integer');
    if (groupType?.type !== 'integer' || !groupTypeInfoFromValue(groupType.value)) {
      return reject('DIRECTORY_SCHEMA_VIOLATION', 'The groupType must define exactly one supported Global, Universal or Domain Local scope.');
    }
  } else if (systemAttributes.groupType) {
    return reject('DIRECTORY_SCHEMA_VIOLATION', 'groupType can only be assigned to a Group object.');
  }
  if (objectClass !== 'user' && objectClass !== 'computer' && systemAttributes.primaryGroupID) {
    return reject('DIRECTORY_SCHEMA_VIOLATION', 'primaryGroupID is only valid on User and Computer objects.');
  }
  if (objectClass === 'user' || objectClass === 'computer') {
    const primaryGroupValue = systemAttributes.primaryGroupID?.find(value => value.type === 'integer');
    const defaultPrimaryGroupRid = objectClass === 'user' ? 513 : 515;
    if (authenticated && primaryGroupValue?.type === 'integer' && primaryGroupValue.value !== defaultPrimaryGroupRid) {
      return reject('DIRECTORY_NOT_SUPPORTED', 'Authenticated object creation currently supports only the default primary group.');
    }
    const primaryGroup = primaryGroupValue?.type === 'integer'
      ? findPrimaryGroupByRid(replica, domainSid, primaryGroupValue.value) : null;
    const primaryGroupType = primaryGroup ? groupTypeInfo(primaryGroup) : null;
    if (!primaryGroup || !primaryGroupType || primaryGroupType.scope !== 'global' || !primaryGroupType.securityEnabled) {
      return reject('DIRECTORY_SCHEMA_VIOLATION', 'primaryGroupID must reference an existing security-enabled Global Group in this Domain.');
    }
  }
  return { ok: true, rdnAttribute, rdnValue, attributes: systemAttributes,
    requiredAccount: objectClass === 'user' || objectClass === 'group' || objectClass === 'computer' };
}
