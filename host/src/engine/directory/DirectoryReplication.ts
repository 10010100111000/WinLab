import type { DirectoryLinkedValue, DirectoryObjectRecord, DirectoryReplicaState } from '../../types';
import { escapeRdnValue } from './DirectoryObjects';

export function compareLinkedValueReplicationMetadata(
  left: Pick<DirectoryLinkedValue, 'id' | 'version' | 'originatingChangeTime' | 'originatingInvocationId' | 'originatingUsn'>,
  right: Pick<DirectoryLinkedValue, 'id' | 'version' | 'originatingChangeTime' | 'originatingInvocationId' | 'originatingUsn'>
): number {
  return left.version - right.version
    || (left.originatingChangeTime || 0) - (right.originatingChangeTime || 0)
    || left.originatingInvocationId.localeCompare(right.originatingInvocationId)
    || left.originatingUsn - right.originatingUsn
    || left.id.localeCompare(right.id);
}

function sameLinkedValueIdentity(left: DirectoryLinkedValue, right: DirectoryLinkedValue): boolean {
  return left.partitionId === right.partitionId
    && left.kind === right.kind
    && left.sourceObjectId === right.sourceObjectId
    && left.targetObjectId === right.targetObjectId;
}

function compareReplicationMetadata(
  left: { version: number; originatingChangeTime: number; originatingInvocationId: string; originatingUsn: number },
  right: { version: number; originatingChangeTime: number; originatingInvocationId: string; originatingUsn: number }
): number {
  return left.version - right.version
    || left.originatingChangeTime - right.originatingChangeTime
    || left.originatingInvocationId.localeCompare(right.originatingInvocationId)
    || left.originatingUsn - right.originatingUsn;
}

function writeLinkedValueTombstone(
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

export function rebuildDirectoryDistinguishedNames(replica: DirectoryReplicaState): void {
  const resolved = new Map<string, string>();
  const resolving = new Set<string>();
  const resolve = (object: DirectoryObjectRecord): string => {
    const cached = resolved.get(object.id);
    if (cached) return cached;
    if (object.namingContextRoot || !object.parentId) {
      resolved.set(object.id, object.distinguishedName);
      return object.distinguishedName;
    }
    if (resolving.has(object.id)) {
      throw new Error('Directory object parent cycle while rebuilding distinguishedName indexes.');
    }
    const parent = replica.objects[object.parentId];
    if (!parent) {
      resolved.set(object.id, object.distinguishedName);
      return object.distinguishedName;
    }
    resolving.add(object.id);
    const dn = object.rdnAttribute + '=' + escapeRdnValue(object.rdnValue) + ',' + resolve(parent);
    resolving.delete(object.id);
    resolved.set(object.id, dn);
    return dn;
  };

  for (const object of Object.values(replica.objects)) {
    object.distinguishedName = resolve(object);
  }
}
export function applyDirectoryReplicaChanges(
  source: DirectoryReplicaState,
  destination: DirectoryReplicaState,
  allocator: { value: number },
  now: number
): {
  changed: boolean;
  sourceCursor: number;
  sourceHighWatermark: number;
  objectsApplied: number;
  attributesApplied: number;
  linksAdded: number;
  linksRemoved: number;
  dnsZonesApplied: number;
} {
  const sourceCursor = destination.upToDatenessVector[source.invocationId] || 0;
  const startingUsn = allocator.value;
  let objectsApplied = 0;
  let attributesApplied = 0;
  let linksAdded = 0;
  let linksRemoved = 0;
  let dnsZonesApplied = 0;

  const metadataIsNew = (metadata: {
    originatingInvocationId: string; originatingUsn: number;
  }) => metadata.originatingUsn > (destination.upToDatenessVector[metadata.originatingInvocationId] || 0);

  const assignLocalUsn = (object: DirectoryObjectRecord): number => {
    const usn = ++allocator.value;
    object.usnChanged = usn;
    object.modifiedAt = Math.max(object.modifiedAt, source.objects[object.id]?.modifiedAt || object.modifiedAt);
    return usn;
  };

  for (const sourceObject of Object.values(source.objects)) {
    const sourceObjectMetadata = source.objectReplicationMetadata[sourceObject.id] || {
      objectId: sourceObject.id,
      version: 1,
      originatingChangeTime: sourceObject.modifiedAt,
      originatingInvocationId: source.invocationId,
      originatingUsn: sourceObject.usnChanged,
      localUsn: sourceObject.usnChanged
    };
    const objectMetadataFresh = metadataIsNew(sourceObjectMetadata);
    const sourceObjectChanged = sourceObject.usnChanged > sourceCursor;
    let targetObject = destination.objects[sourceObject.id];

    if (!targetObject) {
      if (destination.purgedObjectIds?.includes(sourceObject.id)) continue;
      if (!sourceObjectChanged && !objectMetadataFresh) continue;
      targetObject = structuredClone(sourceObject);
      if (targetObject.lifecycle === 'deleted') targetObject.localEffectiveDeletionTime = now;
      else delete targetObject.localEffectiveDeletionTime;
      const localUsn = ++allocator.value;
      targetObject.usnCreated = localUsn;
      targetObject.usnChanged = localUsn;
      destination.objects[targetObject.id] = targetObject;
      if (sourceObject.securityDescriptorId) {
        const descriptor = source.securityDescriptors[sourceObject.securityDescriptorId];
        if (descriptor) destination.securityDescriptors[descriptor.id] = structuredClone(descriptor);
      }
      destination.objectReplicationMetadata[sourceObject.id] = {
        ...sourceObjectMetadata,
        localUsn
      };
      for (const [key, metadata] of Object.entries(source.attributeReplicationMetadata)) {
        if (metadata.objectId !== sourceObject.id) continue;
        destination.attributeReplicationMetadata[key] = { ...metadata, localUsn };
        attributesApplied += 1;
      }
      objectsApplied += 1;
      if (targetObject.lifecycle === 'deleted' && targetObject.deletionKind !== 'deleted-object') {
        for (const [linkId, link] of Object.entries(destination.linkedValues)) {
          if (link.sourceObjectId === targetObject.id || link.targetObjectId === targetObject.id) {
            delete destination.linkedValues[linkId];
            linksRemoved += 1;
          }
        }
        for (const [linkId, link] of Object.entries(destination.deletedLinkedValues)) {
          if (link.sourceObjectId === targetObject.id || link.targetObjectId === targetObject.id) {
            delete destination.deletedLinkedValues[linkId];
          }
        }
      }
      continue;
    }

    let objectChanged = false;
    let structuralMetadataApplied = false;
    const previousLifecycle = targetObject.lifecycle;
    const previousDeletionKind = targetObject.deletionKind;
    const appliedAttributeKeys: string[] = [];
    const currentObjectMetadata = destination.objectReplicationMetadata[sourceObject.id];
    if (objectMetadataFresh && (!currentObjectMetadata
      || compareReplicationMetadata(sourceObjectMetadata, currentObjectMetadata) > 0)) {
      targetObject.objectClasses = [...sourceObject.objectClasses];
      targetObject.rdnAttribute = sourceObject.rdnAttribute;
      targetObject.namingContextRoot = sourceObject.namingContextRoot;
      // parentId and rdnValue have independent replication metadata. Applying
      // the object-level stamp must not overwrite a concurrent Move or Rename.
      targetObject.lifecycle = sourceObject.lifecycle;
      targetObject.deletionKind = sourceObject.deletionKind;
      if (sourceObject.lifecycle === 'live') {
        delete targetObject.localEffectiveDeletionTime;
      } else if (previousLifecycle !== 'deleted' || previousDeletionKind !== sourceObject.deletionKind) {
        targetObject.localEffectiveDeletionTime = now;
      }
      targetObject.isDeletedObjectsContainer = sourceObject.isDeletedObjectsContainer;
      targetObject.lastKnownParentId = sourceObject.lastKnownParentId;
      targetObject.lastKnownParentDn = sourceObject.lastKnownParentDn;
      targetObject.deletedAt = sourceObject.deletedAt;
      targetObject.securityDescriptorId = sourceObject.securityDescriptorId;
      if (sourceObject.securityDescriptorId) {
        const descriptor = source.securityDescriptors[sourceObject.securityDescriptorId];
        if (descriptor) destination.securityDescriptors[descriptor.id] = structuredClone(descriptor);
      }
      destination.objectReplicationMetadata[sourceObject.id] = { ...sourceObjectMetadata };
      objectChanged = true;
      structuralMetadataApplied = true;
    }

    for (const [key, metadata] of Object.entries(source.attributeReplicationMetadata)) {
      if (metadata.objectId !== sourceObject.id || !metadataIsNew(metadata)) continue;
      const currentMetadata = destination.attributeReplicationMetadata[key];
      if (currentMetadata && compareReplicationMetadata(metadata, currentMetadata) <= 0) continue;
      const normalizedAttributeName = metadata.attributeName.toLowerCase();
      if (normalizedAttributeName === 'parentid') {
        if (sourceObject.parentId) targetObject.parentId = sourceObject.parentId;
        else delete targetObject.parentId;
        destination.attributeReplicationMetadata[key] = { ...metadata };
        appliedAttributeKeys.push(key);
        objectChanged = true;
        structuralMetadataApplied = true;
        continue;
      }
      const sourceAttributeName = Object.keys(sourceObject.attributes)
        .find(name => name.toLowerCase() === normalizedAttributeName);
      const destinationAttributeName = Object.keys(targetObject.attributes)
        .find(name => name.toLowerCase() === normalizedAttributeName) || metadata.attributeName;
      if (sourceAttributeName) {
        targetObject.attributes[destinationAttributeName] = structuredClone(sourceObject.attributes[sourceAttributeName]);
        if (normalizedAttributeName === targetObject.rdnAttribute.toLowerCase()) {
          targetObject.rdnValue = sourceObject.rdnValue;
          structuralMetadataApplied = true;
        }
      } else {
        delete targetObject.attributes[destinationAttributeName];
      }
      if (metadata.attributeName.toLowerCase() === 'unicodepwd') {
        if (sourceObject.credentialRef) targetObject.credentialRef = structuredClone(sourceObject.credentialRef);
        else delete targetObject.credentialRef;
        if (sourceObject.machineTrustRef) targetObject.machineTrustRef = structuredClone(sourceObject.machineTrustRef);
        else delete targetObject.machineTrustRef;
      }
      destination.attributeReplicationMetadata[key] = { ...metadata };
      appliedAttributeKeys.push(key);
      objectChanged = true;
      attributesApplied += 1;
    }

    if (targetObject.lifecycle === 'deleted' && targetObject.deletionKind !== 'deleted-object') {
      for (const [linkId, link] of Object.entries(destination.linkedValues)) {
        if (link.sourceObjectId === targetObject.id || link.targetObjectId === targetObject.id) {
          delete destination.linkedValues[linkId];
          linksRemoved += 1;
        }
      }
      for (const [linkId, link] of Object.entries(destination.deletedLinkedValues)) {
        if (link.sourceObjectId === targetObject.id || link.targetObjectId === targetObject.id) {
          delete destination.deletedLinkedValues[linkId];
        }
      }
    }

    if (objectChanged) {
      const localUsn = assignLocalUsn(targetObject);
      if (structuralMetadataApplied) {
        destination.objectReplicationMetadata[sourceObject.id].localUsn = localUsn;
      }
      for (const key of appliedAttributeKeys) {
        const metadata = destination.attributeReplicationMetadata[key];
        destination.attributeReplicationMetadata[key] = { ...metadata, localUsn };
      }
      objectsApplied += 1;
    }
  }

  // Parent/RDN updates change descendant DNs as derived projections. Rebuild
  // destination DN indexes after applying all object identities; descendants
  // do not need independent replicated object updates.
  rebuildDirectoryDistinguishedNames(destination);

  for (const [linkId, sourceLink] of Object.entries(source.linkedValues)) {
    if (!metadataIsNew(sourceLink)) continue;
    const currentTombstone = destination.deletedLinkedValues[linkId];
    if (currentTombstone && compareLinkedValueReplicationMetadata(currentTombstone, sourceLink) >= 0) continue;

    const logicalCandidates = Object.values(destination.linkedValues)
      .filter(candidate => sameLinkedValueIdentity(candidate, sourceLink));
    let winner: DirectoryLinkedValue = sourceLink;
    for (const candidate of logicalCandidates) {
      if (compareLinkedValueReplicationMetadata(candidate, winner) >= 0) winner = candidate;
    }

    if (winner !== sourceLink) {
      if (winner.id !== sourceLink.id) {
        const rejectedTombstone = destination.deletedLinkedValues[linkId];
        const version = Math.max(sourceLink.version, rejectedTombstone?.version || 0) + 1;
        writeLinkedValueTombstone(destination, sourceLink, allocator, now, version);
      }
      continue;
    }

    for (const candidate of logicalCandidates) {
      if (candidate.id === linkId) continue;
      writeLinkedValueTombstone(destination, candidate, allocator, now);
      delete destination.linkedValues[candidate.id];
      linksRemoved += 1;
    }

    const localUsn = ++allocator.value;
    destination.linkedValues[linkId] = { ...structuredClone(sourceLink), localUsn };
    delete destination.deletedLinkedValues[linkId];
    linksAdded += 1;
  }

  for (const [linkId, sourceTombstone] of Object.entries(source.deletedLinkedValues)) {
    if (!metadataIsNew(sourceTombstone)) continue;
    const existing = destination.linkedValues[linkId];
    const currentTombstone = destination.deletedLinkedValues[linkId];
    if (currentTombstone && compareLinkedValueReplicationMetadata(currentTombstone, sourceTombstone) > 0) continue;
    if (existing && compareLinkedValueReplicationMetadata(existing, sourceTombstone) > 0) continue;
    const localUsn = ++allocator.value;
    if (existing) {
      delete destination.linkedValues[linkId];
      linksRemoved += 1;
    }
    destination.deletedLinkedValues[linkId] = { ...structuredClone(sourceTombstone), localUsn };
  }

  for (const [zoneId, sourceZone] of Object.entries(source.dnsZones || {})) {
    const zoneObject = source.objects[zoneId];
    const existing = destination.dnsZones?.[zoneId];
    if (!existing || (zoneObject && zoneObject.usnChanged > sourceCursor)) {
      destination.dnsZones ||= {};
      destination.dnsZones[zoneId] = structuredClone(sourceZone);
      const destinationZoneObject = destination.objects[zoneId];
      if (destinationZoneObject && zoneObject) {
        destinationZoneObject.modifiedAt = zoneObject.modifiedAt;
        destinationZoneObject.usnChanged = ++allocator.value;
      }
      dnsZonesApplied += 1;
    }
  }

  const previousVector = JSON.stringify(destination.upToDatenessVector);
  for (const [originatingInvocationId, usn] of Object.entries(source.upToDatenessVector)) {
    if (originatingInvocationId === destination.invocationId) continue;
    destination.upToDatenessVector[originatingInvocationId] = Math.max(
      destination.upToDatenessVector[originatingInvocationId] || 0, usn
    );
  }
  destination.upToDatenessVector[source.invocationId] = Math.max(
    destination.upToDatenessVector[source.invocationId] || 0, source.highestCommittedUsn
  );

  const vectorChanged = previousVector !== JSON.stringify(destination.upToDatenessVector);
  const changed = allocator.value !== startingUsn || vectorChanged;
  if (changed) {
    destination.highestCommittedUsn = allocator.value;
    destination.revision += 1;
  }
  return {
    changed,
    sourceCursor,
    sourceHighWatermark: source.highestCommittedUsn,
    objectsApplied,
    attributesApplied,
    linksAdded,
    linksRemoved,
    dnsZonesApplied
  };
}

