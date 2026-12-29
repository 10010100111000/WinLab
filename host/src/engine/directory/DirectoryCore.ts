import type {
  AccessControlEntry,
  DirectoryAttributeValue,
  DirectoryEvent,
  DirectoryLinkedValue,
  DirectoryObjectRecord,
  DirectoryPartitionState,
  DirectoryReplicaState,
  DomainControllerState,
  DomainState,
  LabRecord,
  MachineCapabilitySnapshot,
  SecurityDescriptor
} from "../../types";
import type { LabRepository } from "../../storage/LabRepository";
import type { SecretVault } from "../../storage/SecretVault";
import type { DirectoryAuthContext } from "./DirectoryAuthenticationEngine";
import { DirectoryAccessMask, DirectoryPasswordRight, evaluateDirectoryAccess, mapGenericRights } from "./access-check";
import {
  DIRECTORY_ATTRIBUTE_CATALOG,
  DIRECTORY_CLASS_CATALOG,
  DIRECTORY_LINKED_ATTRIBUTE_SCHEMA,
  DIRECTORY_MEMBERSHIP_READ_GUIDS,
  DIRECTORY_SCHEMA_CLASS_GUIDS
} from "./schema-catalog";
import { isDirectoryAuthContextCurrent } from "./session-validation";
import {
  booleanValue, escapeRdnValue, getStructuralDirectoryClass, integerValue, stringValue
} from "./DirectoryObjects";
import { matchesDirectoryFilter } from "./DirectoryQuery";
import { compareLinkedValueReplicationMetadata, rebuildDirectoryDistinguishedNames } from "./DirectoryReplication";
import { type DirectoryEngineError } from "./DirectoryResult";

export interface DirectoryExecutionContext {
  repository: LabRepository;
  secretVault: SecretVault;
  now: () => number;
  labId: string;
  callerMachineId: string;
  runtimeId: string;
  correlationId: string;
  authContext?: DirectoryAuthContext;
}

export const RECYCLE_BIN_OPTIONAL_FEATURE_GUID = "766ddcd8-acd0-445e-f3b9-a7f9b6744f2a";
export const MANAGE_OPTIONAL_FEATURES_RIGHT_GUID = "7c0e2a7c-a419-48e4-a995-10180aad54dd";
export const REANIMATE_TOMBSTONES_RIGHT_GUID = "45ec5156-db7e-47bb-b53f-dbeb2d03c40f";
export const DO_GARBAGE_COLLECTION_RIGHT_GUID = "fec364e0-0a98-11d1-adbb-00c04fd8d5cd";
export const NTDS_DSA_CLASS_GUID = "f0f8ffab-1191-11d0-a060-00aa006c33ed";
export const CROSS_REF_CONTAINER_CLASS_GUID = "ef9e60e0-56f7-11d1-a9c6-0000f80367c1";
export const FOREST_OPTIONAL_FEATURE = 0x00000001;
export const DS_BEHAVIOR_WIN2008R2 = 4;

export function makeId(prefix: string): string {
  return prefix + '-' + crypto.randomUUID();
}

export function createDomainSid(): string {
  const values = crypto.getRandomValues(new Uint32Array(3));
  return 'S-1-5-21-' + values[0] + '-' + values[1] + '-' + values[2];
}

export function encodeBase64(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function decodeBase64Bytes(value: string): Uint8Array | null {
  try {
    const binary = atob(value);
    let canonical = '';
    for (let index = 0; index < binary.length; index += 1) canonical += String.fromCharCode(binary.charCodeAt(index));
    if (btoa(canonical) !== value) return null;
    return Uint8Array.from(binary, character => character.charCodeAt(0));
  } catch {
    return null;
  }
}


export function decodeBase64Utf8(value: string): string | null {
  const bytes = decodeBase64Bytes(value);
  if (!bytes) return null;
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

export function defaultDacl(domainSid: string): AccessControlEntry[] {
  const full = 0x000f01ff;
  const read = 0x00020094;
  const inherited = ['container-inherit', 'object-inherit'] as Array<'container-inherit' | 'object-inherit'>;
  return [
    { aceType: 'allow', trusteeSid: 'S-1-5-18', accessMask: full, inheritanceFlags: inherited, propagationFlags: [], inherited: false },
    { aceType: 'allow', trusteeSid: domainSid + '-512', accessMask: full, inheritanceFlags: inherited, propagationFlags: [], inherited: false },
    { aceType: 'allow', trusteeSid: 'S-1-5-11', accessMask: read, inheritanceFlags: inherited, propagationFlags: [], inherited: false }
  ];
}

export function addDefaultGpoApplyAce(replica: DirectoryReplicaState, gpo: DirectoryObjectRecord): void {
  const descriptor = gpo.securityDescriptorId
    ? replica.securityDescriptors[gpo.securityDescriptorId] : undefined;
  if (!descriptor) throw new Error('A Group Policy Object has no Security Descriptor.');
  const applyGuid = 'edacfd8f-ffb3-11d1-b41d-00a0c968f939';
  if (!descriptor.dacl.some(ace => ace.aceType === 'allow'
    && ace.trusteeSid.toUpperCase() === 'S-1-5-11'
    && ace.objectTypeGuid?.replace(/^\\{|\\}$/g, '').toLowerCase() === applyGuid)) {
    descriptor.dacl.push({
      aceType: 'allow',
      trusteeSid: 'S-1-5-11',
      accessMask: DirectoryAccessMask.ControlAccess,
      objectTypeGuid: applyGuid,
      inheritanceFlags: [],
      propagationFlags: [],
      inherited: false
    });
    descriptor.revision += 1;
  }
}

export function recordObjectReplicationChange(
  replica: DirectoryReplicaState,
  object: DirectoryObjectRecord,
  now: number,
  usn: number
): void {
  const previous = replica.objectReplicationMetadata[object.id];
  replica.objectReplicationMetadata[object.id] = {
    objectId: object.id,
    version: (previous?.version || 0) + 1,
    originatingChangeTime: now,
    originatingInvocationId: replica.invocationId,
    originatingUsn: usn,
    localUsn: usn
  };
}

export function recordDirectoryAttributeReplicationChange(
  replica: DirectoryReplicaState,
  object: DirectoryObjectRecord,
  attributeName: string,
  now: number,
  usn: number
): void {
  const key = object.id + ':' + attributeName.toLowerCase();
  const previous = replica.attributeReplicationMetadata[key];
  replica.attributeReplicationMetadata[key] = {
    objectId: object.id,
    attributeName,
    version: (previous?.version || 0) + 1,
    originatingChangeTime: now,
    originatingInvocationId: replica.invocationId,
    originatingUsn: usn,
    localUsn: usn
  };
}

export function writeLinkedValueTombstone(
  replica: DirectoryReplicaState,
  link: DirectoryLinkedValue,
  allocator: { value: number },
  now: number,
  version = link.version + 1
): void {
  const usn = ++allocator.value;
  replica.deletedLinkedValues[link.id] = {
    ...link,
    version,
    originatingChangeTime: now,
    timeCreated: link.timeCreated ?? link.originatingChangeTime ?? now,
    timeDeleted: now,
    originatingInvocationId: replica.invocationId,
    originatingUsn: usn,
    localUsn: usn
  };
}

export function tombstoneLinkedValue(
  replica: DirectoryReplicaState,
  linkId: string,
  allocator: { value: number },
  now: number
): void {
  const link = replica.linkedValues[linkId];
  if (!link) return;
  writeLinkedValueTombstone(replica, link, allocator, now);
  delete replica.linkedValues[linkId];
  replica.highestCommittedUsn = allocator.value;
  replica.revision += 1;
}

export function addObject(
  replica: DirectoryReplicaState,
  partitionId: string,
  domainSid: string,
  now: number,
  usnAllocator: { value: number },
  objectClasses: string[],
  rdnAttribute: string,
  rdnValue: string,
  parent: DirectoryObjectRecord | null,
  attributes: DirectoryObjectRecord['attributes'] = {},
  options: { rootDn?: string; objectGuid?: string; objectSid?: string; ownerSid?: string; groupSid?: string } = {}
): DirectoryObjectRecord {
  const objectId = makeId('directory-object');
  const descriptorId = makeId('security-descriptor');
  const descriptor: SecurityDescriptor = {
    id: descriptorId,
    revision: 1,
    ownerSid: options.ownerSid || domainSid + '-512',
    groupSid: options.groupSid || domainSid + '-512',
    controlFlags: ['DACL_PRESENT', 'SACL_PRESENT'],
    dacl: [
      ...defaultDacl(domainSid),
      ...(objectClasses.includes('user') && !objectClasses.includes('computer') ? [{
        aceType: 'allow' as const, trusteeSid: 'S-1-5-10', accessMask: DirectoryAccessMask.ControlAccess,
        objectTypeGuid: DirectoryPasswordRight.Change,
        inheritanceFlags: [], propagationFlags: [], inherited: false
      }] : [])
    ],
    sacl: []
  };
  replica.securityDescriptors[descriptorId] = descriptor;

  const distinguishedName = options.rootDn
    || (rdnAttribute + '=' + escapeRdnValue(rdnValue) + (parent ? ',' + parent.distinguishedName : ''));
  const usn = ++usnAllocator.value;
  replica.highestCommittedUsn = usn;
  replica.revision += 1;

  const object: DirectoryObjectRecord = {
    id: objectId,
    objectGuid: options.objectGuid || crypto.randomUUID(),
    ...(options.objectSid ? { objectSid: options.objectSid } : {}),
    partitionId,
    objectClasses,
    rdnAttribute,
    rdnValue,
    namingContextRoot: !parent,
    distinguishedName,
    ...(parent ? { parentId: parent.id } : {}),
    attributes,
    securityDescriptorId: descriptorId,
    lifecycle: 'live',
    createdAt: now,
    modifiedAt: now,
    usnCreated: usn,
    usnChanged: usn
  };
  replica.objects[objectId] = object;
  recordObjectReplicationChange(replica, object, now, usn);
  for (const attributeName of Object.keys(attributes)) {
    replica.attributeReplicationMetadata[objectId + ':' + attributeName.toLowerCase()] = {
      objectId,
      attributeName,
      version: 1,
      originatingChangeTime: now,
      originatingInvocationId: replica.invocationId,
      originatingUsn: usn,
      localUsn: usn
    };
  }
  recordDirectoryAttributeReplicationChange(replica, object, 'objectClass', now, usn);
  recordDirectoryAttributeReplicationChange(replica, object, 'instanceType', now, usn);
  if (object.objectSid) recordDirectoryAttributeReplicationChange(replica, object, 'objectSid', now, usn);
  recordDirectoryAttributeReplicationChange(replica, object, 'nTSecurityDescriptor', now, usn);
  return object;
}

export function addDeletedObjectsContainer(
  replica: DirectoryReplicaState,
  partitionId: string,
  domainSid: string,
  now: number,
  allocator: { value: number },
  namingContextRoot: DirectoryObjectRecord
): DirectoryObjectRecord {
  // FLAG_DISALLOW_DELETE | FLAG_DOMAIN_DISALLOW_RENAME | FLAG_DOMAIN_DISALLOW_MOVE.
  const systemFlags = 0x80000000 | 0x08000000 | 0x04000000;
  const object = addObject(
    replica, partitionId, domainSid, now, allocator,
    ['top', 'container'], 'CN', 'Deleted Objects', namingContextRoot,
    {
      name: stringValue('Deleted Objects'),
      cn: stringValue('Deleted Objects'),
      isDeleted: booleanValue(true),
      systemFlags: integerValue(systemFlags)
    }
  );
  object.isDeletedObjectsContainer = true;
  return object;
}

export function getTombstoneRetainedAttributes(): Set<string> {
  const retained = new Set([
    'attributeid','attributesyntax','dnreferenceupdate','dnshostname','flatname','governsid',
    'grouptype','instancetype','ldapdisplayname','legacyexchangedn','m-s-ds-creatorsid',
    'msmqownerid','ncname','objectclass','distinguishedname','objectguid','objectsid',
    'omsyntax','proxiedobjectname','name','replpropertymetadata','samaccountname',
    'securityidentifier','sidhistory','subclassof','systemflags','isrecycled','msds-lastknownrdn','trustpartner',
    'trustdirection','trusttype','trustattributes','useraccountcontrol','usnchanged',
    'usncreated','whencreated','ntsecuritydescriptor','isdeleted','lastknownparent'
  ]);
  for (const [attributeName, definition] of Object.entries(DIRECTORY_ATTRIBUTE_CATALOG)) {
    if (((definition.adSchema.searchFlags || 0) & 0x8) !== 0) retained.add(attributeName.toLowerCase());
  }
  return retained;
}

export function transformDeletedObjectToRecycledObject(
  replica: DirectoryReplicaState,
  object: DirectoryObjectRecord,
  allocator: { value: number },
  now: number
): void {
  const retained = getTombstoneRetainedAttributes();
  retained.add(object.rdnAttribute.toLowerCase());
  const removedAttributes = Object.keys(object.attributes).filter(name => !retained.has(name.toLowerCase()));
  object.attributes = Object.fromEntries(Object.entries(object.attributes).filter(([name]) =>
    retained.has(name.toLowerCase())));
  object.attributes.isDeleted = booleanValue(true);
  object.attributes.isRecycled = booleanValue(true);
  object.deletionKind = 'recycled-object';
  object.localEffectiveDeletionTime = now;
  object.modifiedAt = now;
  object.usnChanged = ++allocator.value;
  for (const attributeName of [...removedAttributes, 'isRecycled']) {
    recordDirectoryAttributeReplicationChange(replica, object, attributeName, now, object.usnChanged);
  }
  recordObjectReplicationChange(replica, object, now, object.usnChanged);

  // Once an object is recycled, none of its deactivated forward links can be
  // reanimated. Remove both active and deactivated link records locally.
  for (const [linkId, link] of Object.entries(replica.linkedValues)) {
    if (link.sourceObjectId === object.id || link.targetObjectId === object.id) {
      delete replica.linkedValues[linkId];
    }
  }
  for (const [linkId, link] of Object.entries(replica.deletedLinkedValues)) {
    if (link.sourceObjectId === object.id || link.targetObjectId === object.id) {
      delete replica.deletedLinkedValues[linkId];
    }
  }
  replica.highestCommittedUsn = allocator.value;
  replica.revision += 1;
}

export function purgeDirectoryObject(replica: DirectoryReplicaState, objectId: string): void {
  const object = replica.objects[objectId];
  if (!object) return;
  const descriptorId = object.securityDescriptorId;
  delete replica.objects[objectId];
  delete replica.objectReplicationMetadata[objectId];
  for (const key of Object.keys(replica.attributeReplicationMetadata)) {
    if (key.startsWith(objectId + ':')) delete replica.attributeReplicationMetadata[key];
  }
  for (const [linkId, link] of Object.entries(replica.linkedValues)) {
    if (link.sourceObjectId === objectId || link.targetObjectId === objectId) delete replica.linkedValues[linkId];
  }
  for (const [linkId, link] of Object.entries(replica.deletedLinkedValues)) {
    if (link.sourceObjectId === objectId || link.targetObjectId === objectId) delete replica.deletedLinkedValues[linkId];
  }
  if (descriptorId && !Object.values(replica.objects).some(candidate => candidate.securityDescriptorId === descriptorId)) {
    delete replica.securityDescriptors[descriptorId];
  }
  replica.purgedObjectIds ||= [];
  if (!replica.purgedObjectIds.includes(objectId)) replica.purgedObjectIds.push(objectId);
  replica.revision += 1;
}

export function isRecycleBinEnabled(
  lab: LabRecord,
  domainControllerId: string,
  forestId: string
): boolean {
  const forest = lab.runtimeState.forests[forestId];
  const configurationPartition = forest
    ? lab.runtimeState.directoryPartitions[forest.configurationPartitionId] : undefined;
  const replica = configurationPartition
    ? Object.values(lab.runtimeState.directoryReplicas).find(candidate =>
      candidate.domainControllerId === domainControllerId
      && candidate.partitionId === configurationPartition.id
      && candidate.mode === 'writable')
    : undefined;
  if (!replica) return false;
  const partitions = Object.values(replica.objects).find(object =>
    object.lifecycle === 'live'
    && object.objectClasses.some(name => name.toLowerCase() === 'crossrefcontainer'));
  if (!partitions) return false;
  return Object.values(replica.linkedValues).some(link => {
    if (link.kind !== 'optional-feature' || link.sourceObjectId !== partitions.id) return false;
    const feature = replica.objects[link.targetObjectId];
    if (!feature || feature.lifecycle !== 'live') return false;
    const guid = Object.entries(feature.attributes)
      .find(([name]) => name.toLowerCase() === 'msds-optionalfeatureguid')?.[1]
      ?.find(value => value.type === 'string');
    return guid?.type === 'string'
      && guid.value.toLowerCase() === RECYCLE_BIN_OPTIONAL_FEATURE_GUID;
  });
}

export function transformDirectoryObjectToTombstone(
  replica: DirectoryReplicaState,
  partition: DirectoryPartitionState,
  domainSid: string,
  object: DirectoryObjectRecord,
  parent: DirectoryObjectRecord,
  allocator: { value: number },
  now: number,
  recycleBinEnabled = false
): { ok: true; removedLinkedValueIds: string[] } | { ok: false; message: string } {
  let deletedObjects = partition.deletedObjectsContainerId
    ? replica.objects[partition.deletedObjectsContainerId] : undefined;
  if (!partition.deletedObjectsContainerId) {
    const existingContainer = Object.values(replica.objects)
      .find(candidate => candidate.isDeletedObjectsContainer && candidate.lifecycle === 'live');
    if (existingContainer) {
      deletedObjects = existingContainer;
      partition.deletedObjectsContainerId = existingContainer.id;
    } else {
      const root = replica.objects[partition.rootObjectId];
      if (!root || root.lifecycle !== 'live') {
        return { ok: false, message: 'The Naming Context root is unavailable for Tombstone provisioning.' };
      }
      deletedObjects = addDeletedObjectsContainer(replica, partition.id, domainSid, now, allocator, root);
      partition.deletedObjectsContainerId = deletedObjects.id;
    }
  }
  if (!deletedObjects || deletedObjects.lifecycle !== 'live' || !deletedObjects.isDeletedObjectsContainer) {
    return { ok: false, message: 'The Naming Context Deleted Objects container is unavailable on this DC replica.' };
  }

  const originalParentDn = parent.distinguishedName;
  const originalParentId = parent.id;
  const originalRdnValue = object.rdnValue;
  const nameEntry = Object.entries(object.attributes).find(([name]) => name.toLowerCase() === 'name');
  const originalName = nameEntry?.[1].find(value => value.type === 'string');
  const nameValue = originalName?.type === 'string' ? originalName.value : originalRdnValue;
  const suffix = '\nDEL:' + object.objectGuid.toLowerCase();
  const mangledRdn = nameValue.slice(0, Math.max(0, 255 - suffix.length)) + suffix;
  const retained = getTombstoneRetainedAttributes();
  retained.add(object.rdnAttribute.toLowerCase());

  const removedAttributes = recycleBinEnabled
    ? Object.keys(object.attributes).filter(name =>
      name.toLowerCase() === 'objectcategory' || name.toLowerCase() === 'samaccounttype')
    : Object.keys(object.attributes).filter(name => {
      const key = name.toLowerCase();
      return key === 'objectcategory' || key === 'samaccounttype'
        || (key !== 'name' && key !== object.rdnAttribute.toLowerCase()
          && key !== 'isdeleted' && key !== 'lastknownparent' && !retained.has(key));
    });

  if (recycleBinEnabled) {
    // A deleted-object retains the original object's attributes (except objectCategory
    // and sAMAccountType). The original RDN is kept separately for lossless restore.
    object.attributes = Object.fromEntries(Object.entries(object.attributes).filter(([name]) => {
      const key = name.toLowerCase();
      return key !== 'objectcategory' && key !== 'samaccounttype';
    }));
  } else {
    object.attributes = Object.fromEntries(Object.entries(object.attributes).filter(([name]) => {
      const key = name.toLowerCase();
      return key !== 'objectcategory' && key !== 'samaccounttype'
        && (retained.has(key) || key === object.rdnAttribute.toLowerCase());
    }));
    for (const key of Object.keys(object.attributes)) {
      if (key.toLowerCase() === 'name' || key.toLowerCase() === object.rdnAttribute.toLowerCase()) {
        delete object.attributes[key];
      }
    }
  }

  object.rdnValue = mangledRdn;
  object.attributes.name = stringValue(mangledRdn);
  object.attributes[object.rdnAttribute.toLowerCase()] = stringValue(mangledRdn);
  object.attributes.isDeleted = booleanValue(true);
  object.attributes.lastKnownParent = [{ type: 'dn', value: originalParentDn }];
  object.lastKnownParentId = originalParentId;
  object.lastKnownParentDn = originalParentDn;
  object.deletedAt = now;
  object.localEffectiveDeletionTime = now;
  object.deletionKind = recycleBinEnabled ? 'deleted-object' : 'tombstone';
  if (recycleBinEnabled) {
    object.attributes['msDS-LastKnownRDN'] = stringValue(originalRdnValue);
    delete object.attributes.isRecycled;
  }

  // FLAG_DISALLOW_MOVE_ON_DELETE keeps the deleted object under its current parent.
  const staysInPlace = (directorySystemFlags(object) & 0x02000000) !== 0;
  if (!staysInPlace) {
    object.parentId = deletedObjects.id;
    object.distinguishedName = object.rdnAttribute + '=' + escapeRdnValue(mangledRdn)
      + ',' + deletedObjects.distinguishedName;
  } else {
    object.distinguishedName = object.rdnAttribute + '=' + escapeRdnValue(mangledRdn)
      + ',' + originalParentDn;
  }
  object.lifecycle = 'deleted';
  object.modifiedAt = now;
  object.usnChanged = ++allocator.value;
  for (const attributeName of new Set([
    ...removedAttributes,'name',object.rdnAttribute,'isDeleted','lastKnownParent',
    ...(recycleBinEnabled ? ['msDS-LastKnownRDN','isRecycled'] : [])
  ])) {
    recordDirectoryAttributeReplicationChange(replica, object, attributeName, now, object.usnChanged);
  }
  if (!staysInPlace && originalParentId !== object.parentId) {
    recordDirectoryAttributeReplicationChange(replica, object, 'parentId', now, object.usnChanged);
  }
  recordObjectReplicationChange(replica, object, now, object.usnChanged);

  const removedLinkedValueIds = new Set<string>();
  if (recycleBinEnabled) {
    // Forward links are retained as deactivated links, not exposed as active
    // membership. Track every deleted endpoint so restore order does not matter.
    for (const [linkId, link] of Object.entries(replica.linkedValues)) {
      if (link.sourceObjectId !== object.id && link.targetObjectId !== object.id) continue;
      writeLinkedValueTombstone(replica, link, allocator, now);
      replica.deletedLinkedValues[linkId].deactivatedByDeletionOf = [
        ...new Set([...(link.deactivatedByDeletionOf || []), object.id])
      ];
      delete replica.linkedValues[linkId];
      removedLinkedValueIds.add(linkId);
    }
    for (const [linkId, link] of Object.entries(replica.deletedLinkedValues)) {
      if ((link.sourceObjectId === object.id || link.targetObjectId === object.id)
        && link.deactivatedByDeletionOf?.length
        && !link.deactivatedByDeletionOf.includes(object.id)) {
        const deactivatedByDeletionOf = [...link.deactivatedByDeletionOf, object.id];
        writeLinkedValueTombstone(replica, link, allocator, now, link.version + 1);
        replica.deletedLinkedValues[linkId].deactivatedByDeletionOf = deactivatedByDeletionOf;
        removedLinkedValueIds.add(linkId);
      }
    }
  } else {
    for (const [linkId, link] of Object.entries(replica.linkedValues)) {
      if (link.sourceObjectId === object.id || link.targetObjectId === object.id) {
        removedLinkedValueIds.add(linkId);
        delete replica.linkedValues[linkId];
      }
    }
    for (const [linkId, link] of Object.entries(replica.deletedLinkedValues)) {
      if (link.sourceObjectId === object.id || link.targetObjectId === object.id) {
        removedLinkedValueIds.add(linkId);
        delete replica.deletedLinkedValues[linkId];
      }
    }
  }
  replica.highestCommittedUsn = allocator.value;
  replica.revision += 1;
  return { ok: true, removedLinkedValueIds: [...removedLinkedValueIds] };
}

export function addLinkedValue(
  replica: DirectoryReplicaState,
  partitionId: string,
  invocationId: string,
  usnAllocator: { value: number },
  sourceObjectId: string,
  targetObjectId: string,
  kind: 'member' | 'gpo-link' | 'optional-feature',
  options: { order?: number; flags?: number } = {},
  now = 0
): void {
  const previousTombstone = Object.values(replica.deletedLinkedValues)
    .filter(link => link.partitionId === partitionId && link.kind === kind
      && link.sourceObjectId === sourceObjectId && link.targetObjectId === targetObjectId)
    .sort(compareLinkedValueReplicationMetadata)
    .at(-1);
  const id = previousTombstone?.id || makeId('directory-link');
  const version = previousTombstone ? previousTombstone.version + 1 : 1;
  const timeCreated = previousTombstone?.timeCreated ?? previousTombstone?.originatingChangeTime ?? now;
  if (previousTombstone) delete replica.deletedLinkedValues[id];
  const usn = ++usnAllocator.value;
  replica.highestCommittedUsn = usn;
  replica.revision += 1;
  replica.linkedValues[id] = {
    id,
    partitionId,
    sourceObjectId,
    targetObjectId,
    kind,
    ...(kind === 'gpo-link' ? { order: options.order || 1, options: options.flags ?? 0 } : {}),
    version,
    originatingChangeTime: now,
    timeCreated,
    timeDeleted: 0,
    originatingInvocationId: invocationId,
    originatingUsn: usn,
    localUsn: usn
  };
}

export function createReplica(
  id: string,
  partitionId: string,
  domainControllerId: string,
  invocationId: string
): DirectoryReplicaState {
  return {
    id,
    partitionId,
    domainControllerId,
    mode: 'writable',
    objects: {},
    securityDescriptors: {},
    linkedValues: {},
    deletedLinkedValues: {},
    invocationId,
    highestCommittedUsn: 0,
    upToDatenessVector: {},
    objectReplicationMetadata: {},
    attributeReplicationMetadata: {},
    revision: 0
  };
}

export function appendDirectoryEvent(
  lab: LabRecord,
  callerMachineId: string,
  correlationId: string,
  now: number,
  type: string,
  payload: Record<string, unknown>,
  domainControllerId?: string
): DirectoryEvent {
  const sequence = lab.runtimeState.directoryEventSequence + 1;
  lab.runtimeState.directoryEventSequence = sequence;
  const event: DirectoryEvent = {
    id: makeId('directory-event'),
    labId: lab.metadata.id,
    ...(domainControllerId ? { domainControllerId } : {}),
    correlationId,
    sequence,
    simulatedAt: now,
    recordedAt: now,
    type,
    payload: { callerMachineId, ...payload }
  };
  lab.runtimeState.directoryEvents.push(event);
  if (lab.runtimeState.directoryEvents.length > 2000) lab.runtimeState.directoryEvents.shift();
  return event;
}

export function addGroup(
  replica: DirectoryReplicaState,
  partitionId: string,
  domainSid: string,
  now: number,
  usnAllocator: { value: number },
  parent: DirectoryObjectRecord,
  name: string,
  rid: number,
  scope: 'global' | 'universal' | 'domain-local'
): DirectoryObjectRecord {
  const groupType = scope === 'global' ? -2147483646 : scope === 'universal' ? -2147483640 : -2147483644;
  return addObject(replica, partitionId, domainSid, now, usnAllocator, ['top', 'group'], 'CN', name, parent, {
    sAMAccountName: stringValue(name),
    groupType: integerValue(groupType),
    description: stringValue(name)
  }, { objectSid: domainSid + '-' + rid });
}

export function addUser(
  replica: DirectoryReplicaState,
  partitionId: string,
  domainSid: string,
  now: number,
  usnAllocator: { value: number },
  parent: DirectoryObjectRecord,
  name: string,
  rid: number,
  userAccountControl: number,
  primaryGroupId: number
): DirectoryObjectRecord {
  return addObject(replica, partitionId, domainSid, now, usnAllocator, ['top', 'person', 'organizationalPerson', 'user'], 'CN', name, parent, {
    sAMAccountName: stringValue(name),
    displayName: stringValue(name),
    userAccountControl: integerValue(userAccountControl),
    primaryGroupID: integerValue(primaryGroupId)
  }, { objectSid: domainSid + '-' + rid });
}

export const DIRECTORY_FILTER_ATTRIBUTES = new Set([
  'cn', 'ou', 'name', 'distinguishedname', 'objectclass', 'objectcategory', 'objectguid', 'objectsid',
  'samaccountname', 'userprincipalname', 'displayname', 'description', 'givenname', 'sn',
  'useraccountcontrol', 'primarygroupid', 'member', 'memberof', 'msds-enabledfeature', 'msds-enabledfeaturebl', 'manager', 'dnshostname',
  'serviceprincipalname', 'gplink', 'gpoptions', 'fsmoroleowner', 'gpcfilesyspath',
  'versionnumber', 'flags', 'grouptype', 'dc', 'netbiosname', 'ntsecuritydescriptor'
]);

export function getDirectoryObjectClassGuidPath(objectClasses: string[]): string[] {
  return objectClasses
    .map(name => DIRECTORY_SCHEMA_CLASS_GUIDS[name.toLowerCase()])
    .filter((guid): guid is string => !!guid);
}

export function getDirectoryObjectClassGuids(object: DirectoryObjectRecord): Set<string> {
  return new Set(getDirectoryObjectClassGuidPath(object.objectClasses).map(guid => guid.toLowerCase()));
}

export function getDirectoryAttributeObjectTypePath(object: DirectoryObjectRecord, attributeName: string): string[] {
  const normalizedName = attributeName.toLowerCase();
  const catalogEntry = Object.values(DIRECTORY_ATTRIBUTE_CATALOG)
    .find(attribute => attribute.ldapDisplayName.toLowerCase() === normalizedName);
  const linkedEntry = Object.values(DIRECTORY_LINKED_ATTRIBUTE_SCHEMA)
    .find(attribute => attribute.ldapDisplayName.toLowerCase() === normalizedName);
  if (!catalogEntry && !linkedEntry) return [];
  const structuralClass = getStructuralDirectoryClass(object);
  const classGuid = object.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')
    ? 'f30e3bc2-9ff0-11d1-b603-0000f80367c1'
    : structuralClass ? DIRECTORY_CLASS_CATALOG[structuralClass].schemaIdGuid : undefined;
  const linkedAttributeSecurityGuid = linkedEntry && 'attributeSecurityGuid' in linkedEntry
    ? linkedEntry.attributeSecurityGuid : undefined;
  return [classGuid, catalogEntry?.attributeSecurityGuid || linkedAttributeSecurityGuid,
    catalogEntry?.schemaIdGuid || linkedEntry?.schemaIdGuid]
    .filter((guid): guid is string => !!guid);
}

// Identity metadata is a separate, minimal projection in the simulator.
// Only cataloged attributes are exposed through the authenticated attribute bag.
export const DIRECTORY_IDENTITY_READ_FIELDS = new Set([
  'name', 'cn', 'ou', 'dc', 'distinguishedname', 'objectclass', 'objectcategory', 'objectguid', 'objectsid'
]);


export function directoryFilterAttributeNames(filter: Parameters<typeof matchesDirectoryFilter>[1]): string[] {
  if (filter.op === 'and' || filter.op === 'or') return (filter.filters || []).flatMap(directoryFilterAttributeNames);
  if (filter.op === 'not') return filter.filter ? directoryFilterAttributeNames(filter.filter) : [];
  return [String(filter.attribute || '').toLowerCase()];
}

export function findDirectoryWriter(
  lab: LabRecord,
  callerMachineId: string,
  runtimeId: string,
  partitionId: string
): { ok: true; domain: DomainState; dc: DomainControllerState; replica: DirectoryReplicaState } | { ok: false; error: DirectoryEngineError } {
  const machine = lab.blueprint.machines[callerMachineId];
  const machineRuntime = lab.runtimeState.machines[callerMachineId];
  if (!machine || !machineRuntime) return { ok: false, error: { code: 'DIRECTORY_MACHINE_NOT_FOUND', message: 'The caller Machine does not exist.' } };
  if (machineRuntime.powerState !== 'running' || machineRuntime.bootState !== 'ready') {
    return { ok: false, error: { code: 'DIRECTORY_MACHINE_NOT_READY', message: 'Directory writes require a running, ready Domain Controller.' } };
  }
  const facts = lab.runtimeState.machineCapabilities[callerMachineId];
  if (!facts || facts.runtimeId !== runtimeId) {
    return { ok: false, error: { code: 'DIRECTORY_RUNTIME_MISMATCH', message: 'The capability snapshot does not belong to the calling Runtime.' } };
  }
  if (!facts.installedRoles.includes('AD-Domain-Services') || facts.windowsServices.NTDS !== 'running') {
    return { ok: false, error: { code: 'DIRECTORY_NTDS_NOT_RUNNING', message: 'The caller Runtime has not reported an active AD DS / NTDS service.' } };
  }
  const dc = Object.values(lab.runtimeState.domainControllers)
    .find(candidate => candidate.machineId === callerMachineId && candidate.promotionState === 'active' && candidate.ntdsServiceState === 'running');
  if (!dc) return { ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED', message: 'Directory writes are currently restricted to an active Domain Controller Runtime.' } };
  const domain = lab.runtimeState.domains[dc.domainId];
  const partition = lab.runtimeState.directoryPartitions[partitionId];
  if (!domain || !partition || partition.kind !== 'domain' || partition.domainId !== domain.id || partition.forestId !== domain.forestId) {
    return { ok: false, error: { code: 'DIRECTORY_PARTITION_NOT_FOUND', message: 'The selected writable Domain Naming Context does not exist.' } };
  }
  const replica = Object.values(lab.runtimeState.directoryReplicas)
    .find(candidate => candidate.domainControllerId === dc.id && candidate.partitionId === partitionId);
  if (!replica || replica.mode !== 'writable') {
    return { ok: false, error: { code: 'DIRECTORY_REPLICA_UNAVAILABLE', message: 'The Domain Controller has no writable Replica for this Naming Context.' } };
  }
  return { ok: true, domain, dc, replica };
}

export function findDirectoryReader(
  lab: LabRecord,
  callerMachineId: string,
  runtimeId: string,
  partitionId: string
): { ok: true; domain: DomainState; dc: DomainControllerState; replica: DirectoryReplicaState } | { ok: false; error: DirectoryEngineError } {
  const machine = lab.blueprint.machines[callerMachineId];
  const machineRuntime = lab.runtimeState.machines[callerMachineId];
  if (!machine || !machineRuntime) return { ok: false, error: { code: 'DIRECTORY_MACHINE_NOT_FOUND', message: 'The caller Machine does not exist.' } };
  if (machineRuntime.powerState !== 'running' || machineRuntime.bootState !== 'ready') {
    return { ok: false, error: { code: 'DIRECTORY_MACHINE_NOT_READY', message: 'GPO reads require a running, ready Domain Controller.' } };
  }
  const facts = lab.runtimeState.machineCapabilities[callerMachineId];
  if (!facts || facts.runtimeId !== runtimeId) {
    return { ok: false, error: { code: 'DIRECTORY_RUNTIME_MISMATCH', message: 'The capability snapshot does not belong to the calling Runtime.' } };
  }
  if (!facts.installedRoles.includes('AD-Domain-Services') || facts.windowsServices.NTDS !== 'running') {
    return { ok: false, error: { code: 'DIRECTORY_NTDS_NOT_RUNNING', message: 'The caller Runtime has not reported an active AD DS / NTDS service.' } };
  }
  const dc = Object.values(lab.runtimeState.domainControllers)
    .find(candidate => candidate.machineId === callerMachineId && candidate.promotionState === 'active' && candidate.ntdsServiceState === 'running');
  if (!dc) return { ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED', message: 'GPO reads are restricted to an active Domain Controller Runtime.' } };
  const domain = lab.runtimeState.domains[dc.domainId];
  const partition = lab.runtimeState.directoryPartitions[partitionId];
  if (!domain || !partition || partition.kind !== 'domain' || partition.domainId !== domain.id || partition.forestId !== domain.forestId) {
    return { ok: false, error: { code: 'DIRECTORY_PARTITION_NOT_FOUND', message: 'The selected Domain Naming Context does not exist.' } };
  }
  const replica = Object.values(lab.runtimeState.directoryReplicas)
    .find(candidate => candidate.domainControllerId === dc.id && candidate.partitionId === partitionId);
  if (!replica) return { ok: false, error: { code: 'DIRECTORY_REPLICA_UNAVAILABLE', message: 'The Domain Controller has no Replica for this Naming Context.' } };
  return { ok: true, domain, dc, replica };
}

export function collectDirectorySubtree(replica: DirectoryReplicaState, rootId: string): DirectoryObjectRecord[] {
  const result: DirectoryObjectRecord[] = [];
  const queue = [rootId];
  const seen = new Set<string>();
  while (queue.length) {
    const id = queue.shift()!;
    if (seen.has(id)) continue;
    seen.add(id);
    const object = replica.objects[id];
    if (!object) continue;
    result.push(object);
    for (const child of Object.values(replica.objects)) {
      if (child.lifecycle === 'live' && child.parentId === id) queue.push(child.id);
    }
  }
  return result;
}

export function directoryDnConflict(
  replica: DirectoryReplicaState,
  distinguishedName: string,
  excludedIds: Set<string>
): boolean {
  const canonical = distinguishedName.toLowerCase();
  return Object.values(replica.objects).some(object =>
    object.lifecycle === 'live' && !excludedIds.has(object.id)
    && object.distinguishedName.toLowerCase() === canonical
  );
}

export function isDirectoryContainer(object: DirectoryObjectRecord): boolean {
  return ['domainDNS', 'organizationalUnit', 'container', 'builtinDomain'].some(name => object.objectClasses.includes(name));
}

export function directorySystemFlags(object: DirectoryObjectRecord): number {
  const entry = Object.entries(object.attributes).find(([name]) => name.toLowerCase() === 'systemflags');
  const value = entry?.[1].find(candidate => candidate.type === 'integer');
  return value?.type === 'integer' ? value.value : 0;
}

export function isProtectedDirectoryObject(object: DirectoryObjectRecord): boolean {
  if (object.isDeletedObjectsContainer || object.namingContextRoot || object.objectClasses.includes('domainDNS')) return true;
  if ((directorySystemFlags(object) & 0x80000000) !== 0) return true;
  if (object.objectSid && /-(500|502)$/.test(object.objectSid)) return true;
  return ['Domain Admins', 'Domain Controllers', 'Enterprise Admins', 'Schema Admins', 'Administrators']
    .some(name => object.rdnValue.toLowerCase() === name.toLowerCase());
}

type SecurityDescriptorSection = 'dacl' | 'sacl';
type InheritedAceView = AccessControlEntry & {
  inheritedFromObjectId: string;
  inheritedFromDistinguishedName: string;
};

export function computeInheritedAces(
  replica: DirectoryReplicaState,
  object: DirectoryObjectRecord,
  section: SecurityDescriptorSection
): { ok: true; aces: InheritedAceView[] } | { ok: false; message: string } {
  const descriptorId = object.securityDescriptorId;
  const targetDescriptor = descriptorId ? replica.securityDescriptors[descriptorId] : undefined;
  if (!targetDescriptor) return { ok: false, message: 'The target Directory Object has no Security Descriptor.' };
  const protectedFlag = section === 'dacl' ? 'DACL_PROTECTED' : 'SACL_PROTECTED';
  if (targetDescriptor.controlFlags.includes(protectedFlag)) return { ok: true, aces: [] };

  const ancestors: DirectoryObjectRecord[] = [];
  const visited = new Set<string>();
  let parentId = object.parentId;
  while (parentId) {
    if (visited.has(parentId)) return { ok: false, message: 'The Directory parent chain contains a cycle.' };
    visited.add(parentId);
    const parent = replica.objects[parentId];
    if (!parent) return { ok: false, message: 'The Directory parent chain references a missing object.' };
    ancestors.push(parent);
    if (ancestors.length > 256) return { ok: false, message: 'The Directory parent chain exceeds the inheritance depth limit.' };
    parentId = parent.parentId;
  }
  ancestors.reverse();

  const targetIsContainer = isDirectoryContainer(object);
  const targetClassGuids = getDirectoryObjectClassGuids(object);
  const inherited: InheritedAceView[] = [];
  // Windows places ACEs inherited from the direct parent before ACEs inherited
  // from the grandparent and more distant ancestors.
  for (let ancestorIndex = ancestors.length - 1; ancestorIndex >= 0; ancestorIndex -= 1) {
    const ancestor = ancestors[ancestorIndex];
    const ancestorDescriptor = ancestor.securityDescriptorId
      ? replica.securityDescriptors[ancestor.securityDescriptorId]
      : undefined;
    if (!ancestorDescriptor) return { ok: false, message: 'An ancestor Directory Object has no Security Descriptor.' };

    const blockedByProtectedIntermediate = ancestors.slice(ancestorIndex + 1).some(intermediate => {
      const descriptor = intermediate.securityDescriptorId
        ? replica.securityDescriptors[intermediate.securityDescriptorId]
        : undefined;
      return descriptor?.controlFlags.includes(protectedFlag) || false;
    });
    if (blockedByProtectedIntermediate) continue;

    const distance = ancestors.length - ancestorIndex;
    for (const ace of ancestorDescriptor[section]) {
      if (ace.inherited || ace.inheritanceFlags.length === 0) continue;
      if (ace.inheritedObjectTypeGuid
        && !targetClassGuids.has(ace.inheritedObjectTypeGuid.replace(/[{}]/g, '').toLowerCase())) continue;

      const noPropagate = ace.propagationFlags.includes('no-propagate');
      if (noPropagate && distance > 1) continue;
      const containerInherit = ace.inheritanceFlags.includes('container-inherit');
      const objectInherit = ace.inheritanceFlags.includes('object-inherit');
      const appliesToTarget = targetIsContainer ? containerInherit : objectInherit;
      const propagatesThroughTarget = targetIsContainer && (containerInherit || objectInherit) && !noPropagate;
      if (!appliesToTarget && !propagatesThroughTarget) continue;

      let propagationFlags = ace.propagationFlags.filter(flag => flag !== 'no-propagate');
      if (targetIsContainer && !containerInherit && objectInherit) {
        if (!propagationFlags.includes('inherit-only')) propagationFlags.push('inherit-only');
      } else {
        propagationFlags = propagationFlags.filter(flag => flag !== 'inherit-only');
      }
      let inheritanceFlags = [...ace.inheritanceFlags];
      if (noPropagate || !targetIsContainer) {
        inheritanceFlags = [];
        propagationFlags = [];
      }

      const creatorSid = ace.trusteeSid.toUpperCase();
      const inheritedTrusteeSid = creatorSid === 'S-1-3-0'
        ? targetDescriptor.ownerSid || ace.trusteeSid
        : creatorSid === 'S-1-3-1'
          ? targetDescriptor.groupSid || ace.trusteeSid
          : ace.trusteeSid;
      inherited.push({
        ...ace,
        trusteeSid: inheritedTrusteeSid,
        inheritanceFlags,
        propagationFlags,
        inherited: true,
        inheritedFromObjectId: ancestor.id,
        inheritedFromDistinguishedName: ancestor.distinguishedName
      });
    }
  }
  return { ok: true, aces: inherited };
}

// Use the same effective DACL for directory and credential operations.
export function checkDirectoryObjectAccess(
  replica: DirectoryReplicaState, object: DirectoryObjectRecord,
  context: Pick<DirectoryAuthContext, 'principalSid' | 'tokenSids' | 'denyOnlySids'>,
  requestedAccessMask: number, objectTypeGuid?: string, objectTypePath?: string[]
): { granted: boolean; result?: ReturnType<typeof evaluateDirectoryAccess> } {
  const descriptor = object.securityDescriptorId ? replica.securityDescriptors[object.securityDescriptorId] : undefined;
  if (!descriptor) return { granted: false };
  const inherited = computeInheritedAces(replica, object, 'dacl');
  if (!inherited.ok) return { granted: false };
  const result = evaluateDirectoryAccess({
    descriptor, object, principalSid: context.principalSid, tokenSids: context.tokenSids,
    denyOnlySids: context.denyOnlySids,
    requestedAccessMask, objectTypeGuid, objectTypePath, inheritedAces: inherited.aces
  });
  return { granted: result.granted, result };
}

export function updateDirectorySubtreeDns(
  replica: DirectoryReplicaState,
  subtree: DirectoryObjectRecord[],
  root: DirectoryObjectRecord,
  parent: DirectoryObjectRecord | null,
  newRdnValue: string | null,
  allocator: { value: number },
  now: number
): void {
  if (newRdnValue != null) {
    root.rdnValue = newRdnValue;
    root.attributes.name = stringValue(newRdnValue);
    root.attributes[root.rdnAttribute.toLowerCase()] = stringValue(newRdnValue);
  }
  const parentChanged = root.parentId !== parent?.id;
  root.parentId = parent?.id;
  if (!subtree.some(object => object.id === root.id)) {
    throw new Error('Directory subtree does not contain its structural root.');
  }
  rebuildDirectoryDistinguishedNames(replica);

  // distinguishedName is a derived projection of parent + RDN. A subtree
  // rename/move changes descendant DN indexes, not their stored object state
  // or uSNChanged. Only the root receives the originating update.
  root.modifiedAt = now;
  root.usnChanged = ++allocator.value;
  // Parent and RDN are independent structural updates. A Move receives an
  // internal parentId replication stamp; a Rename updates name and the RDN
  // attribute. A Move does not fabricate a change to the name attribute.
  if (parentChanged) {
    recordDirectoryAttributeReplicationChange(replica, root, 'parentId', now, root.usnChanged);
  }
  if (newRdnValue != null) {
    recordDirectoryAttributeReplicationChange(replica, root, 'name', now, root.usnChanged);
    recordDirectoryAttributeReplicationChange(replica, root, root.rdnAttribute, now, root.usnChanged);
  }
  recordObjectReplicationChange(replica, root, now, root.usnChanged);
  replica.highestCommittedUsn = allocator.value;
  replica.revision += 1;
}

export function synchronizeDirectoryUsn(lab: LabRecord, dcId: string, allocator: { value: number }): void {
  for (const replica of Object.values(lab.runtimeState.directoryReplicas)) {
    if (replica.domainControllerId !== dcId) continue;
    replica.highestCommittedUsn = Math.max(replica.highestCommittedUsn, allocator.value);
    replica.upToDatenessVector[replica.invocationId] = Math.max(replica.upToDatenessVector[replica.invocationId] || 0, allocator.value);
  }
}

export function isPendingJoinAccount(lab: LabRecord, objectId: string): boolean {
  return Object.values(lab.runtimeState.machines).some(m => m.domainMembership?.computerObjectId === objectId);
}

export function createDirectoryAccessHelpers(ctx: DirectoryExecutionContext) {
  const { callerMachineId, runtimeId, authContext } = ctx;
    const checkAccess = (
      lab: LabRecord,
      replica: DirectoryReplicaState,
      object: DirectoryObjectRecord,
      requestedAccessMask: number,
      objectTypeGuid?: string,
      objectTypePath?: string[]
    ): { granted: boolean; result?: ReturnType<typeof evaluateDirectoryAccess> } => {
      // Calls without an Auth Context are reserved for trusted Host bootstrap/
      // provisioning code. WinLabRuntimeAdapter requires a live context for
      // every user-originated Directory mutation.
      if (!authContext) return { granted: true };
      if (!isDirectoryAuthContextCurrent(lab, authContext, callerMachineId, runtimeId, ctx.now())) return { granted: false };
      return checkDirectoryObjectAccess(replica, object, authContext, requestedAccessMask, objectTypeGuid, objectTypePath);
    };

    // Hosted Runtime requires a live Host Auth Context for directory data
    // reads. Calls without a context here remain trusted Host-internal calls.
    // This deliberately conservative v1 visibility model requires ListChildren
    // on the ancestor chain, rather than simulating optional AD List Object mode.
    const isReadableIdentity = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord): boolean => {
      if (!authContext) return true;
      if (object.lifecycle !== 'live' || replica.domainControllerId !== authContext.domainControllerId) return false;
      const visited = new Set<string>([object.id]);
      let parentId = object.parentId;
      while (parentId) {
        if (visited.has(parentId) || visited.size > 256) return false;
        visited.add(parentId);
        const parent = replica.objects[parentId];
        if (!parent || parent.lifecycle !== 'live'
          || !checkAccess(lab, replica, parent, DirectoryAccessMask.ListChildren).granted) return false;
        parentId = parent.parentId;
      }
      return true;
    };

    const canReadAttribute = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord, attribute: string): boolean => {
      if (!authContext) return true;
      const name = attribute.toLowerCase();
      if (DIRECTORY_IDENTITY_READ_FIELDS.has(name)) return true;
      const path = getDirectoryAttributeObjectTypePath(object, attribute);
      if (!path.length) return false;
      return checkAccess(lab, replica, object, DirectoryAccessMask.ReadProperty, undefined, path).granted;
    };


    const projectReadableObject = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord): DirectoryObjectRecord | null => {
      if (object.lifecycle !== 'live' || object.isDeletedObjectsContainer) return null;
      const addOptionalFeatureLinkAttributes = (attributes: DirectoryObjectRecord['attributes']) => {
        const classes = new Set(object.objectClasses.map(name => name.toLowerCase()));
        if (classes.has('crossrefcontainer') || classes.has('ntdsdsa')) {
          const enabled = Object.values(replica.linkedValues)
            .filter(link => link.kind === 'optional-feature' && link.sourceObjectId === object.id)
            .map(link => replica.objects[link.targetObjectId])
            .filter((target): target is DirectoryObjectRecord => !!target && target.lifecycle === 'live')
            .map(target => ({ type: 'dn' as const, value: target.distinguishedName }));
          if (enabled.length && canReadAttribute(lab, replica, object, 'msDS-EnabledFeature')) {
            attributes['msDS-EnabledFeature'] = enabled;
          }
        }
        if (classes.has('msds-optionalfeature')) {
          const enabledIn = Object.values(replica.linkedValues)
            .filter(link => link.kind === 'optional-feature' && link.targetObjectId === object.id)
            .map(link => replica.objects[link.sourceObjectId])
            .filter((scope): scope is DirectoryObjectRecord => !!scope && scope.lifecycle === 'live')
            .map(scope => ({ type: 'dn' as const, value: scope.distinguishedName }));
          if (enabledIn.length && canReadAttribute(lab, replica, object, 'msDS-EnabledFeatureBL')) {
            attributes['msDS-EnabledFeatureBL'] = enabledIn;
          }
        }
      };

      if (!authContext) {
        const { credentialRef: _credentialRef, machineTrustRef: _machineTrustRef,
          passwordHistoryRefs: _passwordHistoryRefs, ...record } = object;
        const attributes = { ...object.attributes };
        addOptionalFeatureLinkAttributes(attributes);
        return { ...record, attributes };
      }
      if (!isReadableIdentity(lab, replica, object)
        || !checkAccess(lab, replica, object, DirectoryAccessMask.ReadProperty).granted) return null;
      const { credentialRef: _credentialRef, machineTrustRef: _machineTrustRef,
        passwordHistoryRefs: _passwordHistoryRefs, ...record } = object;
      const attributes: DirectoryObjectRecord['attributes'] = {};
      for (const [name, values] of Object.entries(object.attributes)) {
        if (DIRECTORY_IDENTITY_READ_FIELDS.has(name.toLowerCase())) continue;
        if (canReadAttribute(lab, replica, object, name)) attributes[name] = values;
      }
      attributes.name = stringValue(object.rdnValue);
      attributes[object.rdnAttribute.toLowerCase()] = stringValue(object.rdnValue);
      addOptionalFeatureLinkAttributes(attributes);
      return { ...record, attributes };
    };

    const mutationObjectResult = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord) =>
      projectReadableObject(lab, replica, object) || { id: object.id, redacted: true };

    const findCallerReplicaContaining = (lab: LabRecord, objectId: string): DirectoryReplicaState | undefined => {
      const replicas = Object.values(lab.runtimeState.directoryReplicas);
      const callerDcId = authContext?.domainControllerId
        ?? Object.values(lab.runtimeState.domainControllers).find(dc =>
          dc.machineId === callerMachineId && dc.promotionState === 'active' && dc.ntdsServiceState === 'running')?.id;
      if (callerDcId) {
        const localReplica = replicas.find(replica =>
          replica.domainControllerId === callerDcId && !!replica.objects[objectId]);
        if (localReplica || authContext) return localReplica;
      }
      return replicas.find(replica => !!replica.objects[objectId]);
    };

    const canReadDescriptor = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord): boolean =>
      !authContext || (isReadableIdentity(lab, replica, object)
        && checkAccess(lab, replica, object, DirectoryAccessMask.ReadControl).granted);

    const canReadSacl = (): boolean => !authContext
      || authContext.principalSid === 'S-1-5-18'
      || authContext.tokenSids.includes('S-1-5-32-544');

    const visibleDescriptor = (descriptor: SecurityDescriptor) => !authContext ? descriptor : {
      ...descriptor,
      sacl: canReadSacl() ? descriptor.sacl : [],
      saclReadable: canReadSacl()
    };

    const canReadMembership = (lab: LabRecord, replica: DirectoryReplicaState, object: DirectoryObjectRecord, attribute: 'member' | 'memberof'): boolean => {
      if (!authContext) return true;
      const path = [...getDirectoryObjectClassGuidPath(object.objectClasses).slice(-1), ...DIRECTORY_MEMBERSHIP_READ_GUIDS[attribute]];
      return !!projectReadableObject(lab, replica, object)
        && checkAccess(lab, replica, object, DirectoryAccessMask.ReadProperty, undefined, path).granted;
    };

    // member / memberOf are linked attributes in AD DS, not ordinary values in
    // the writable attribute bag. Project only direct links and apply the same
    // visibility checks used by the dedicated membership read operations.
    const projectSearchObject = (
      lab: LabRecord,
      replica: DirectoryReplicaState,
      object: DirectoryObjectRecord,
      requiredLinkedAttributes: string[] = []
    ): DirectoryObjectRecord | null => {
      const projected = projectReadableObject(lab, replica, object);
      if (!projected) return null;
      const attributes = { ...projected.attributes };
      delete attributes.member;
      delete attributes.memberOf;

      const linkedDns = (attribute: 'member' | 'memberof'): DirectoryAttributeValue[] | null => {
        if (!canReadMembership(lab, replica, object, attribute)) return null;
        const relatedIds = Object.values(replica.linkedValues)
          .filter(link => link.kind === 'member' && (attribute === 'member'
            ? link.sourceObjectId === object.id : link.targetObjectId === object.id))
          .map(link => attribute === 'member' ? link.targetObjectId : link.sourceObjectId);
        const values: DirectoryAttributeValue[] = [];
        for (const relatedId of relatedIds) {
          const related = replica.objects[relatedId];
          if (!related || related.lifecycle !== 'live' || !projectReadableObject(lab, replica, related)) return null;
          if (attribute === 'memberof' && !canReadMembership(lab, replica, related, 'member')) return null;
          values.push({ type: 'dn', value: related.distinguishedName });
        }
        return values;
      };

      if (object.objectClasses.includes('group')) {
        const memberValues = linkedDns('member');
        if (memberValues === null && requiredLinkedAttributes.includes('member')) return null;
        if (memberValues !== null) attributes.member = memberValues;
      } else if (requiredLinkedAttributes.includes('member')) {
        // A non-Group has no member attribute; this is a real absence, not
        // an unreadable linked-value projection.
        delete attributes.member;
      }
      const memberOfValues = linkedDns('memberof');
      if (memberOfValues === null && requiredLinkedAttributes.includes('memberof')) return null;
      if (memberOfValues !== null) attributes.memberOf = memberOfValues;
      return { ...projected, attributes };
    };
  return {
    checkAccess,
    isReadableIdentity,
    canReadAttribute,
    canReadMembership,
    canReadDescriptor,
    canReadSacl,
    visibleDescriptor,
    projectReadableObject,
    mutationObjectResult,
    findCallerReplicaContaining,
    projectSearchObject,
    DIRECTORY_IDENTITY_READ_FIELDS
  };
}

export function preflightFailure(
  lab: LabRecord,
  callerMachineId: string,
  runtimeId: string,
  now: number
): DirectoryEngineError | null {
  const machine = lab.blueprint.machines[callerMachineId];
  const machineRuntime = lab.runtimeState.machines[callerMachineId];
  if (!machine || !machineRuntime) return { code: 'DIRECTORY_MACHINE_NOT_FOUND', message: 'The caller Machine does not exist in this Lab.' };
  if (machine.kind !== 'windows-server') return { code: 'DIRECTORY_MACHINE_NOT_READY', message: 'Forest Bootstrap requires a Windows Server Machine.' };
  if (machineRuntime.powerState !== 'running' || machineRuntime.bootState !== 'ready') {
    return { code: 'DIRECTORY_MACHINE_NOT_READY', message: 'The Domain Controller Machine must be running and ready.' };
  }
  const facts: MachineCapabilitySnapshot | undefined = lab.runtimeState.machineCapabilities[callerMachineId];
  if (!facts) return { code: 'DIRECTORY_CAPABILITY_UNAVAILABLE', message: 'The Host has not received Machine Capability facts from this Runtime.' };
  if (facts.runtimeId !== runtimeId) return { code: 'DIRECTORY_RUNTIME_MISMATCH', message: 'Machine Capability facts belong to a different Runtime instance.' };
  if (now - facts.capturedAt > 5 * 60_000) return { code: 'DIRECTORY_CAPABILITY_UNAVAILABLE', message: 'Machine Capability facts are stale; reconnect the Runtime and retry.' };
  if (!facts.installedRoles.includes('AD-Domain-Services')) {
    return { code: 'DIRECTORY_ADDS_ROLE_NOT_INSTALLED', message: 'The Active Directory Domain Services role is not installed on this Machine.' };
  }
  const network = lab.runtimeState.machineNetworks[callerMachineId];
  const hasStaticAddress = network && Object.values(network.interfaces).some(config =>
    config.adminState === 'up' && config.addresses.some(address => address.origin === 'static'));
  if (!hasStaticAddress) return { code: 'DIRECTORY_NETWORK_NOT_READY', message: 'The Domain Controller requires an active NIC with a static IPv4 address.' };
  return null;
}

export function isIpv4Address(value: string): boolean {
  const parts = value.split('.');
  return parts.length === 4 && parts.every(part =>
    /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255);
}

/**
 * Read-only promotion preflight for an additional writable Domain Controller.
 * The target must already be a joined member with a live machine trust channel;
 * this operation does not create a DC object or mutate any replica.
 */
// Writable core NCs are the forest's Schema + Configuration and this DC's
// own Domain NC. DNS application NCs can also be writable on this DC:
// forest-wide ForestDnsZones and this Domain's DomainDnsZones. Never clone
// another Domain's writable Domain NC or domain-scoped application NCs.

