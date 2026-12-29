import type { DirectoryObjectRecord, DirectoryReplicaState, LabRecord } from "../../types";
import type { DirectoryEngineRequest } from "./schemas";
import { DirectoryAccessMask } from "./access-check";
import {
  DIRECTORY_ATTRIBUTE_CATALOG,
  DIRECTORY_CLASS_CATALOG,
  DIRECTORY_LINKED_ATTRIBUTE_SCHEMA,
  DIRECTORY_MEMBERSHIP_READ_GUIDS,
  DIRECTORY_SCHEMA_CLASS_GUIDS
} from "./schema-catalog";
import {
  escapeRdnValue, getStructuralDirectoryClass, hasInvalidRdnControlCharacters,
  integerValue, prepareDirectoryObjectCreation, prepareDirectoryObjectUpdate,
  prepareDirectoryRelocation, stringValue, validateUniqueDirectoryAttributes
} from "./DirectoryObjects";
import { matchesDirectoryFilter, objectMatchesSearchScope } from "./DirectoryQuery";
import { compareLinkedValueReplicationMetadata } from "./DirectoryReplication";
import {
  findPrimaryGroupByRid, groupRidForDomain, groupTypeInfo, isUserOrComputer,
  listGroupMembers, listObjectMemberOfGroups, primaryGroupIdOf, validateGroupMembershipChange,
  type GroupMemberProjection, type MemberOfProjection
} from "./DirectoryGroups";
import { failure, type DirectoryEngineResult } from "./DirectoryResult";
import {
  addLinkedValue, addObject, appendDirectoryEvent, checkDirectoryObjectAccess,
  collectDirectorySubtree, directoryDnConflict, directoryFilterAttributeNames,
  findDirectoryReader, findDirectoryWriter, getDirectoryAttributeObjectTypePath,
  getDirectoryObjectClassGuidPath, isDirectoryContainer, isPendingJoinAccount,
  isProtectedDirectoryObject, isRecycleBinEnabled, REANIMATE_TOMBSTONES_RIGHT_GUID,
  recordDirectoryAttributeReplicationChange, recordObjectReplicationChange,
  synchronizeDirectoryUsn, tombstoneLinkedValue, transformDirectoryObjectToTombstone,
  createDirectoryAccessHelpers, DIRECTORY_FILTER_ATTRIBUTES, updateDirectorySubtreeDns,
  writeLinkedValueTombstone, type DirectoryExecutionContext
} from "./DirectoryCore";

export async function executeObjectMutation(
  ctx: DirectoryExecutionContext,
  request: DirectoryEngineRequest
): Promise<DirectoryEngineResult<unknown> | null> {
  const { labId, callerMachineId, runtimeId, correlationId, authContext } = ctx;
  const { checkAccess, mutationObjectResult } = createDirectoryAccessHelpers(ctx);
    if (request.operation === 'object.create') {
      const createArguments = request.arguments;
      try {
        return await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== createArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: createArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, createArguments.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const objectClass = createArguments.objectClass;
          const classDefinition = DIRECTORY_CLASS_CATALOG[objectClass];
          const parent = writer.replica.objects[createArguments.parentObjectId];
          if (!parent || parent.lifecycle !== 'live' || parent.isDeletedObjectsContainer) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The parent Directory Object does not exist or is deleted.'), changed: false };
          }
          const createPermission = checkAccess(current, writer.replica, parent, DirectoryAccessMask.CreateChild, classDefinition.schemaIdGuid);
          if (!createPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Create Child permission on the parent object.', createPermission.result as unknown as Record<string, unknown>), changed: false };
          }
          const creation = prepareDirectoryObjectCreation(
            current.runtimeState.directoryReplicas, writer.replica, parent, objectClass,
            createArguments.rdnValue, createArguments.attributes, writer.domain.domainSid, !!authContext
          );
          if (!creation.ok) return { value: { ok: false, error: creation.error }, changed: false };
          const { rdnAttribute, rdnValue, attributes: systemAttributes, requiredAccount } = creation;
          let objectSid: string | undefined;
          if (requiredAccount) {
            const rid = writer.domain.ridAllocation.nextRid;
            if (rid > (writer.domain.ridAllocation.poolEnd || 0xffffffff)) {
              return { value: failure('DIRECTORY_RID_POOL_EXHAUSTED', 'The Domain RID allocation pool is exhausted.'), changed: false };
            }
            objectSid = writer.domain.domainSid + '-' + rid;
            writer.domain.ridAllocation.nextRid = rid + 1;
          }
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const object = addObject(
            writer.replica,
            createArguments.partitionId,
            writer.domain.domainSid,
            ctx.now(),
            allocator,
            classDefinition.objectClasses,
            rdnAttribute,
            rdnValue,
            parent,
            systemAttributes,
            {
              ...(objectSid ? { objectSid } : {}),
              ...(authContext?.principalSid ? {
                ownerSid: authContext.tokenSids.some(sid => sid.toUpperCase() === (writer.domain.domainSid + '-512').toUpperCase())
                  ? writer.domain.domainSid + '-512'
                  : authContext.principalSid
              } : {}),
              ...(authContext?.principalObjectId && writer.replica.objects[authContext.principalObjectId]
                ? {
                  groupSid: writer.domain.domainSid + '-' + (primaryGroupIdOf(writer.replica.objects[authContext.principalObjectId]) ?? 512)
                }
                : {})
            }
          );
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, ctx.now(), 'directory.object.created', {
            objectId: object.id,
            partitionId: object.partitionId,
            objectClass,
            distinguishedName: object.distinguishedName
          }, writer.dc.id);
          return {
            value: { ok: true, result: mutationObjectResult(current, writer.replica, object), directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Directory Object could not be created.');
      }
    }

    if (request.operation === 'object.update') {
      const updateArguments = request.arguments;
      try {
        return await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== updateArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: updateArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const sourceReplica = Object.values(current.runtimeState.directoryReplicas)
            .find(replica => !!replica.objects[updateArguments.objectId]);
          if (!sourceReplica) return { value: failure('DIRECTORY_NOT_FOUND', 'The Directory Object was not found.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, sourceReplica.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const replica = writer.replica;
          const object = replica.objects[updateArguments.objectId];
          if (!object) return { value: failure('DIRECTORY_REPLICA_UNAVAILABLE', 'The Directory Object is not present on the calling DC replica.'), changed: false };
          if (isPendingJoinAccount(current, object.id)) {
            return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'Pending join accounts require the dedicated membership lifecycle.'), changed: false };
          }
          if (object.lifecycle !== 'live' || object.namingContextRoot) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Deleted objects and Naming Context roots cannot be updated through object.update.'), changed: false };
          }
          const attributesResult = prepareDirectoryObjectUpdate(object, updateArguments.attributes);
          if (!attributesResult.ok) return { value: { ok: false, error: attributesResult.error }, changed: false };
          const attributes = attributesResult.attributes;
          for (const attributeName of Object.keys(attributes)) {
            const attributePermission = checkAccess(
              current,
              replica,
              object,
              DirectoryAccessMask.WriteProperty,
              undefined,
              getDirectoryAttributeObjectTypePath(object, attributeName)
            );
            if (!attributePermission.granted) {
              return { value: failure(
                'DIRECTORY_NOT_AUTHORIZED',
                'The authenticated principal lacks Write Property permission on attribute ' + attributeName + '.',
                { attributeName, accessCheck: attributePermission.result }
              ), changed: false };
            }
          }
          const uniqueError = validateUniqueDirectoryAttributes(current.runtimeState.directoryReplicas, object.partitionId, attributes, object.id);
          if (uniqueError) return { value: { ok: false, error: uniqueError }, changed: false };
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          for (const [attributeName, values] of Object.entries(attributes)) {
            const key = attributeName.toLowerCase();
            const existing = Object.keys(object.attributes).find(candidate => candidate.toLowerCase() === key);
            if (!values.length) {
              if (existing) delete object.attributes[existing];
            } else {
              object.attributes[attributeName] = structuredClone(values);
            }
            const metadataKey = object.id + ':' + key;
            const previous = replica.attributeReplicationMetadata[metadataKey];
            const usn = ++allocator.value;
            replica.attributeReplicationMetadata[metadataKey] = {
              objectId: object.id,
              attributeName,
              version: (previous?.version || 0) + 1,
              originatingChangeTime: ctx.now(),
              originatingInvocationId: replica.invocationId,
              originatingUsn: usn,
              localUsn: usn
            };
          }
          object.modifiedAt = ctx.now();
          object.usnChanged = allocator.value;
          replica.highestCommittedUsn = allocator.value;
          replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, ctx.now(), 'directory.object.updated', {
            objectId: object.id,
            partitionId: object.partitionId,
            attributes: Object.keys(attributes)
          }, writer.dc.id);
          return {
            value: { ok: true, result: mutationObjectResult(current, replica, object), directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Directory Object could not be updated.');
      }
    }

    if (request.operation === 'group.member.add' || request.operation === 'group.member.remove') {
      const membershipRequest = request;
      const membershipArguments = membershipRequest.arguments;
      try {
        return await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== membershipArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: membershipArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const groupSourceReplica = Object.values(current.runtimeState.directoryReplicas)
            .find(replica => !!replica.objects[membershipArguments.groupId]);
          const memberSourceReplica = Object.values(current.runtimeState.directoryReplicas)
            .find(replica => !!replica.objects[membershipArguments.memberId]);
          if (!groupSourceReplica || !groupSourceReplica.objects[membershipArguments.groupId]) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The target Group does not exist.'), changed: false };
          }
          if (!memberSourceReplica || !memberSourceReplica.objects[membershipArguments.memberId]) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The target Group member does not exist.'), changed: false };
          }
          if (groupSourceReplica.partitionId !== memberSourceReplica.partitionId) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED', 'Cross-Naming-Context and cross-Domain group membership is not supported in Directory Engine v1.'), changed: false };
          }
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, groupSourceReplica.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const groupReplica = writer.replica;
          const group = groupReplica.objects[membershipArguments.groupId];
          const member = groupReplica.objects[membershipArguments.memberId];
          if (!group || !member) {
            return { value: failure('DIRECTORY_REPLICA_UNAVAILABLE', 'The Group or member is not present on the calling DC replica.'), changed: false };
          }
          if (group.lifecycle !== 'live' || !group.objectClasses.includes('group')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The source object must be a live Group.'), changed: false };
          }
          if (member.lifecycle !== 'live') return { value: failure('DIRECTORY_NOT_FOUND', 'A deleted Directory Object cannot be added to or removed from a Group.'), changed: false };
          const membershipPermission = checkAccess(current, groupReplica, group, DirectoryAccessMask.WriteProperty);
          if (!membershipPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Write Property permission on the Group.', membershipPermission.result as unknown as Record<string, unknown>), changed: false };
          }
          const membership = validateGroupMembershipChange(
            groupReplica, group, member, writer.domain.domainSid, membershipRequest.operation
          );
          if (!membership.ok) return { value: { ok: false, error: membership.error }, changed: false };
          if (membershipRequest.operation === 'group.member.add') {
            const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
              .filter(replica => replica.domainControllerId === writer.dc.id)
              .map(replica => replica.highestCommittedUsn)) };
            addLinkedValue(groupReplica, groupReplica.partitionId, groupReplica.invocationId, allocator, group.id, member.id, 'member', {}, ctx.now());
            synchronizeDirectoryUsn(current, writer.dc.id, allocator);
            current.runtimeState.directoryRevision += 1;
            current.metadata.runtimeRevision += 1;
            const link = Object.values(groupReplica.linkedValues).find(candidate =>
              candidate.kind === 'member' && candidate.sourceObjectId === group.id && candidate.targetObjectId === member.id
            )!;
            appendDirectoryEvent(current, callerMachineId, correlationId, ctx.now(), 'directory.group.member.added', {
              groupId: group.id, memberId: member.id, linkedValueId: link.id
            }, writer.dc.id);
            return {
              value: { ok: true, result: { groupId: group.id, memberId: member.id, linkedValueId: link.id }, directoryRevision: current.runtimeState.directoryRevision },
              changed: true
            };
          }
          const existingLink = membership.existingLink!;
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          tombstoneLinkedValue(groupReplica, existingLink.id, allocator, ctx.now());
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, ctx.now(), 'directory.group.member.removed', {
            groupId: group.id, memberId: member.id, linkedValueId: existingLink.id
          }, writer.dc.id);
          return {
            value: { ok: true, result: { groupId: group.id, memberId: member.id, removedLinkedValueId: existingLink.id }, directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Group membership change could not be persisted.');
      }
    }

    if (request.operation === 'object.primary-group.set') {
      const primaryGroupArguments = request.arguments;
      try {
        return await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== primaryGroupArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: primaryGroupArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const objectSourceReplica = Object.values(current.runtimeState.directoryReplicas)
            .find(replica => !!replica.objects[primaryGroupArguments.objectId]);
          const groupSourceReplica = Object.values(current.runtimeState.directoryReplicas)
            .find(replica => !!replica.objects[primaryGroupArguments.groupId]);
          if (!objectSourceReplica || !objectSourceReplica.objects[primaryGroupArguments.objectId]) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The target User or Computer does not exist.'), changed: false };
          }
          if (!groupSourceReplica || !groupSourceReplica.objects[primaryGroupArguments.groupId]
            || groupSourceReplica.partitionId !== objectSourceReplica.partitionId) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The primary Group must exist in the same Domain Naming Context.'), changed: false };
          }
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, objectSourceReplica.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const objectReplica = writer.replica;
          const object = objectReplica.objects[primaryGroupArguments.objectId];
          const group = objectReplica.objects[primaryGroupArguments.groupId];
          if (!object || !group) {
            return { value: failure('DIRECTORY_REPLICA_UNAVAILABLE', 'The User, Computer or primary Group is not present on the calling DC replica.'), changed: false };
          }
          if (object.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The target User or Computer does not exist.'), changed: false };
          }
          if (isPendingJoinAccount(current, object.id)) {
            return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'Pending join accounts require the dedicated membership lifecycle.'), changed: false };
          }
          if (!isUserOrComputer(object)) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'primaryGroupID can only be assigned to a User or Computer object.'), changed: false };
          }
          if (group.lifecycle !== 'live' || !group.objectClasses.includes('group')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The primary Group must be a live Group object.'), changed: false };
          }
          const primaryGroupPermission = checkAccess(current, objectReplica, object, DirectoryAccessMask.WriteProperty);
          if (!primaryGroupPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Write Property permission on the User or Computer.', primaryGroupPermission.result as unknown as Record<string, unknown>), changed: false };
          }
          const groupType = groupTypeInfo(group);
          const groupRid = groupRidForDomain(group, writer.domain.domainSid);
          if (!groupType || groupType.scope !== 'global' || !groupType.securityEnabled || groupRid == null) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'A primary Group must be a security-enabled Global Group in the same Domain.'), changed: false };
          }
          const previousPrimaryGroupId = primaryGroupIdOf(object);
          if (previousPrimaryGroupId === groupRid) {
            return { value: { ok: true, result: mutationObjectResult(current, objectReplica, object), directoryRevision: current.runtimeState.directoryRevision }, changed: false };
          }
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          object.attributes.primaryGroupID = integerValue(groupRid);
          object.modifiedAt = ctx.now();
          object.usnChanged = ++allocator.value;
          const metadataKey = object.id + ':primarygroupid';
          const previous = objectReplica.attributeReplicationMetadata[metadataKey];
          objectReplica.attributeReplicationMetadata[metadataKey] = {
            objectId: object.id,
            attributeName: 'primaryGroupID',
            version: (previous?.version || 0) + 1,
            originatingChangeTime: ctx.now(),
            originatingInvocationId: objectReplica.invocationId,
            originatingUsn: allocator.value,
            localUsn: allocator.value
          };
          objectReplica.highestCommittedUsn = allocator.value;
          objectReplica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, ctx.now(), 'directory.object.primary-group.changed', {
            objectId: object.id, previousPrimaryGroupId, primaryGroupId: groupRid, groupId: group.id
          }, writer.dc.id);
          return {
            value: { ok: true, result: mutationObjectResult(current, objectReplica, object), directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The primary Group change could not be persisted.');
      }
    }

    if (request.operation === 'object.rename'
      || request.operation === 'object.move'
      || request.operation === 'object.delete'
      || request.operation === 'object.restore') {
      const mutation = request;
      try {
        return await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          const expectedRevision = mutation.arguments.expectedRevision;
          if (current.runtimeState.directoryRevision !== expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const sourceReplica = Object.values(current.runtimeState.directoryReplicas)
            .find(replica => !!replica.objects[mutation.arguments.objectId]);
          if (!sourceReplica) return { value: failure('DIRECTORY_NOT_FOUND', 'The Directory Object was not found.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, sourceReplica.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const replica = writer.replica;
          const object = replica.objects[mutation.arguments.objectId];
          if (!object) return { value: failure('DIRECTORY_REPLICA_UNAVAILABLE', 'The Directory Object is not present on the calling DC replica.'), changed: false };
          if (object.namingContextRoot || isProtectedDirectoryObject(object) || isPendingJoinAccount(current, object.id)) {
            return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'The selected Directory Object is protected from this operation.'), changed: false };
          }
          if (object.lifecycle !== 'live' && mutation.operation !== 'object.restore') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The Directory Object is already deleted.'), changed: false };
          }
          const subtree = collectDirectorySubtree(replica, object.id);
          const subtreeIds = new Set(subtree.map(item => item.id));
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(item => item.domainControllerId === writer.dc.id)
            .map(item => item.highestCommittedUsn)) };
          const now = ctx.now();
          const structuralClass = getStructuralDirectoryClass(object);
          const objectClassGuid = structuralClass ? DIRECTORY_CLASS_CATALOG[structuralClass].schemaIdGuid : undefined;

          if (mutation.operation === 'object.rename') {
            const permissionParent = object.parentId ? replica.objects[object.parentId] : undefined;
            const deletePermission = permissionParent ? checkAccess(current, replica, permissionParent, DirectoryAccessMask.DeleteChild, objectClassGuid) : { granted: false };
            const createPermission = permissionParent ? checkAccess(current, replica, permissionParent, DirectoryAccessMask.CreateChild, objectClassGuid) : { granted: false };
            if (!deletePermission.granted || !createPermission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Renaming requires Delete Child and Create Child permissions on the parent object.'), changed: false };
            }
            const plan = prepareDirectoryRelocation(replica, object, subtreeIds, { kind: 'rename', rdnValue: mutation.arguments.rdnValue });
            if (!plan.ok) return { value: { ok: false, error: plan.error }, changed: false };
            updateDirectorySubtreeDns(replica, subtree, object, plan.parent, plan.rdnValue, allocator, now);
          } else if (mutation.operation === 'object.move') {
            const oldParent = object.parentId ? replica.objects[object.parentId] : undefined;
            const oldParentPermission = oldParent ? checkAccess(current, replica, oldParent, DirectoryAccessMask.DeleteChild, objectClassGuid) : { granted: false };
            const parent = replica.objects[mutation.arguments.newParentId];
            const newParentPermission = parent ? checkAccess(current, replica, parent, DirectoryAccessMask.CreateChild, objectClassGuid) : { granted: false };
            if (!oldParentPermission.granted || !newParentPermission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Moving an object requires Delete Child on its current parent and Create Child on its destination.'), changed: false };
            }
            const plan = prepareDirectoryRelocation(replica, object, subtreeIds, { kind: 'move', parentId: mutation.arguments.newParentId });
            if (!plan.ok) return { value: { ok: false, error: plan.error }, changed: false };
            updateDirectorySubtreeDns(replica, subtree, object, plan.parent, plan.rdnValue, allocator, now);
          } else if (mutation.operation === 'object.delete') {
            if (object.lifecycle !== 'live') {
              return { value: failure('DIRECTORY_NOT_FOUND', 'The Directory Object is already deleted.'), changed: false };
            }
            const parent = object.parentId ? replica.objects[object.parentId] : undefined;
            if (!parent || parent.lifecycle !== 'live' || parent.isDeletedObjectsContainer) {
              return { value: failure('DIRECTORY_NOT_FOUND', 'The current parent of the Directory Object is unavailable.'), changed: false };
            }
            const deleteChild = checkAccess(current, replica, parent, DirectoryAccessMask.DeleteChild, objectClassGuid);
            const deleteObject = checkAccess(current, replica, object, DirectoryAccessMask.Delete);
            if (!deleteChild.granted && !deleteObject.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Deleting an object requires Delete Child on its parent or Delete permission on the object.'), changed: false };
            }
            if (subtree.length > 1) {
              return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'A container with live child objects cannot be tombstoned until its children are moved or deleted.'), changed: false };
            }

            const partition = current.runtimeState.directoryPartitions[object.partitionId];
            if (!partition) {
              return { value: failure('DIRECTORY_PARTITION_NOT_FOUND', 'The Directory Object Naming Context is unavailable.'), changed: false };
            }
            const recycleBinEnabled = isRecycleBinEnabled(current, writer.dc.id, writer.domain.forestId);
            const tombstone = transformDirectoryObjectToTombstone(
              replica, partition, writer.domain.domainSid, object, parent, allocator, now, recycleBinEnabled
            );
            if (!tombstone.ok) {
              return { value: failure('DIRECTORY_REPLICA_UNAVAILABLE', tombstone.message), changed: false };
            }
          } else {
            if (object.lifecycle !== 'deleted' || object.deletionKind !== 'deleted-object') {
              return { value: failure('DIRECTORY_RECYCLE_BIN_DISABLED',
                'Only a deleted-object created while the forest Recycle Bin was enabled can be restored.'), changed: false };
            }
            if (!isRecycleBinEnabled(current, writer.dc.id, writer.domain.forestId)) {
              return { value: failure('DIRECTORY_RECYCLE_BIN_DISABLED',
                'The Recycle Bin optional feature is not enabled for this forest.'), changed: false };
            }
            const partition = current.runtimeState.directoryPartitions[object.partitionId];
            const namingContextRoot = partition ? replica.objects[partition.rootObjectId] : undefined;
            if (!partition || !namingContextRoot) {
              return { value: failure('DIRECTORY_PARTITION_NOT_FOUND', 'The deleted object\'s Naming Context is unavailable.'), changed: false };
            }
            const reanimatePermission = checkAccess(
              current, replica, namingContextRoot, DirectoryAccessMask.ControlAccess,
              REANIMATE_TOMBSTONES_RIGHT_GUID
            );
            if (!reanimatePermission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED',
                'Restoring a deleted object requires the Reanimate-Tombstones control access right on the Naming Context root.',
                reanimatePermission.result as unknown as Record<string, unknown>), changed: false };
            }
            const restoreArguments = mutation.arguments as { objectId: string; targetParentId?: string; expectedRevision: number };
            const parentId = restoreArguments.targetParentId || object.lastKnownParentId;
            const parent = parentId ? replica.objects[parentId] : undefined;
            if (!parent || parent.lifecycle !== 'live' || parent.partitionId !== object.partitionId
              || parent.isDeletedObjectsContainer || !isDirectoryContainer(parent)) {
              return { value: failure('DIRECTORY_NOT_FOUND',
                'The original or requested restore parent is unavailable in this Naming Context.'), changed: false };
            }
            if (!structuralClass) {
              return { value: failure('DIRECTORY_NOT_SUPPORTED',
                'Restore is not implemented for this Directory Object class.'), changed: false };
            }
            const classDefinition = DIRECTORY_CLASS_CATALOG[structuralClass];
            if (!classDefinition.systemPossSuperiors.some(superior => parent.objectClasses.includes(superior))) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
                'The requested restore parent is not an allowed superior for the ' + structuralClass + ' object class.'), changed: false };
            }
            const createPermission = checkAccess(
              current, replica, parent, DirectoryAccessMask.CreateChild, classDefinition.schemaIdGuid
            );
            if (!createPermission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED',
                'Restoring an object requires Create Child permission for its object class on the destination parent.',
                createPermission.result as unknown as Record<string, unknown>), changed: false };
            }
            const lastKnownRdn = Object.entries(object.attributes)
              .find(([name]) => name.toLowerCase() === 'msds-lastknownrdn')?.[1]
              ?.find(value => value.type === 'string');
            const originalRdn = lastKnownRdn?.type === 'string'
              ? lastKnownRdn.value
              : object.rdnValue.split('\nDEL:')[0];
            if (!originalRdn || hasInvalidRdnControlCharacters(originalRdn)) {
              return { value: failure('DIRECTORY_INVALID_DN', 'The deleted object\'s original RDN is unavailable or invalid.'), changed: false };
            }
            const restoredDn = object.rdnAttribute + '=' + escapeRdnValue(originalRdn) + ',' + parent.distinguishedName;
            if (directoryDnConflict(replica, restoredDn, new Set([object.id]))) {
              return { value: failure('DIRECTORY_OBJECT_EXISTS',
                'An object with the original RDN already exists under the requested restore parent.'), changed: false };
            }

            object.lifecycle = 'live';
            delete object.deletionKind;
            object.parentId = parent.id;
            object.rdnValue = originalRdn;
            object.distinguishedName = restoredDn;
            object.attributes.name = stringValue(originalRdn);
            object.attributes[object.rdnAttribute.toLowerCase()] = stringValue(originalRdn);
            delete object.attributes.isDeleted;
            delete object.attributes.isRecycled;
            delete object.attributes.lastKnownParent;
            delete object.attributes['msDS-LastKnownRDN'];
            delete object.lastKnownParentId;
            delete object.lastKnownParentDn;
            delete object.deletedAt;
            delete object.localEffectiveDeletionTime;
            object.modifiedAt = now;
            object.usnChanged = ++allocator.value;
            for (const attributeName of [
              'name', object.rdnAttribute, 'isDeleted', 'isRecycled',
              'lastKnownParent', 'msDS-LastKnownRDN', 'parentId'
            ]) {
              recordDirectoryAttributeReplicationChange(replica, object, attributeName, now, object.usnChanged);
            }
            recordObjectReplicationChange(replica, object, now, object.usnChanged);

            // Reactivate only links deactivated by deleted-object state. Explicitly
            // removed links stay removed, and links remain inactive until both
            // endpoints have been restored.
            for (const [linkId, link] of Object.entries({ ...replica.deletedLinkedValues })) {
              if (!link.deactivatedByDeletionOf?.includes(object.id)) continue;
              const remaining = link.deactivatedByDeletionOf.filter(id => id !== object.id);
              const source = replica.objects[link.sourceObjectId];
              const target = replica.objects[link.targetObjectId];
              if (remaining.length === 0 && source?.lifecycle === 'live' && target?.lifecycle === 'live') {
                addLinkedValue(
                  replica, link.partitionId, replica.invocationId, allocator,
                  link.sourceObjectId, link.targetObjectId, link.kind,
                  { order: link.order, flags: link.options }, now
                );
              } else if (remaining.length) {
                writeLinkedValueTombstone(
                  replica, { ...link, deactivatedByDeletionOf: remaining }, allocator, now, link.version + 1
                );
                replica.deletedLinkedValues[linkId].deactivatedByDeletionOf = remaining;
              } else {
                delete replica.deletedLinkedValues[linkId];
              }
            }
            replica.highestCommittedUsn = allocator.value;
            replica.revision += 1;
          }
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.object.' + mutation.operation.split('.')[1], {
            objectId: object.id,
            partitionId: object.partitionId,
            distinguishedName: object.distinguishedName,
            affectedObjectIds: subtree.map(item => item.id)
          }, writer.dc.id);
          return {
            value: { ok: true, result: mutationObjectResult(current, replica, object), directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Directory Object mutation could not be persisted.');
      }
    }

  return null;
}

export function executeObjectRead(
  ctx: DirectoryExecutionContext,
  lab: LabRecord,
  request: DirectoryEngineRequest
): DirectoryEngineResult<unknown> | null {
  const { callerMachineId, runtimeId, authContext } = ctx;
  const { findCallerReplicaContaining, canReadMembership, canReadAttribute, projectReadableObject, projectSearchObject, DIRECTORY_IDENTITY_READ_FIELDS } = createDirectoryAccessHelpers(ctx);
  switch (request.operation) {
        case 'schema.class.list': {
          return { ok: true, result: Object.values(DIRECTORY_CLASS_CATALOG), directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'schema.class.get': {
          const definition = DIRECTORY_CLASS_CATALOG[request.arguments.objectClass];
          return {
            ok: true,
            result: { ...definition, attributes: definition.mayContain.map(name => DIRECTORY_ATTRIBUTE_CATALOG[name]) },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
        case 'schema.attribute.list': {
          return { ok: true, result: Object.values(DIRECTORY_ATTRIBUTE_CATALOG), directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'schema.attribute.get': {
          const definition = DIRECTORY_ATTRIBUTE_CATALOG[request.arguments.attribute];
          return definition
            ? { ok: true, result: definition, directoryRevision: lab.runtimeState.directoryRevision }
            : failure('DIRECTORY_NOT_FOUND', 'The requested Schema Attribute was not found.');
        }
        case 'group.members.list': {
          const groupId = request.arguments.groupId;
          const replica = findCallerReplicaContaining(lab, groupId);
          const group = replica?.objects[groupId];
          if (!replica || !group || group.lifecycle !== 'live') return failure('DIRECTORY_NOT_FOUND', 'The requested Group does not exist.');
          if (!group.objectClasses.includes('group')) return failure('DIRECTORY_SCHEMA_VIOLATION', 'The selected Directory Object is not a Group.');
          const domain = Object.values(lab.runtimeState.domains).find(item => item.namingContextPartitionId === replica.partitionId);
          if (!domain) return failure('DIRECTORY_NOT_SUPPORTED', 'Group membership projections are currently available only for Domain Naming Contexts.');
          if (!canReadMembership(lab, replica, group, 'member')) return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading Group membership requires Read Property on member.');
          const members = listGroupMembers(replica, group, domain.domainSid, request.arguments.recursive);
          const visibleMembers: GroupMemberProjection[] = [];
          for (const member of members) {
            const projected = projectReadableObject(lab, replica, member.object);
            const pathsReadable = member.viaGroupIds.every(id => {
              const source = replica.objects[id];
              return !!source && canReadMembership(lab, replica, source, 'member');
            });
            if (!projected || !pathsReadable || (member.membershipTypes.includes('primary-group')
              && !canReadAttribute(lab, replica, member.object, 'primaryGroupID'))) {
              return failure('DIRECTORY_NOT_AUTHORIZED', 'The membership projection is not fully readable in this context.');
            }
            visibleMembers.push({ ...member, object: projected });
          }
          return { ok: true, result: { groupId, recursive: request.arguments.recursive, members: visibleMembers }, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'object.memberof.list': {
          const objectId = request.arguments.objectId;
          const replica = findCallerReplicaContaining(lab, objectId);
          const object = replica?.objects[objectId];
          if (!replica || !object || object.lifecycle !== 'live') return failure('DIRECTORY_NOT_FOUND', 'The requested Directory Object does not exist.');
          const domain = Object.values(lab.runtimeState.domains).find(item => item.namingContextPartitionId === replica.partitionId);
          if (!domain) return failure('DIRECTORY_NOT_SUPPORTED', 'Membership projections are currently available only for Domain Naming Contexts.');
          if (!canReadMembership(lab, replica, object, 'memberof')) return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading reverse membership requires Read Property on memberOf.');
          const groups = listObjectMemberOfGroups(replica, object, domain.domainSid, request.arguments.recursive);
          const visibleGroups: MemberOfProjection[] = [];
          for (const membership of groups) {
            const projected = projectReadableObject(lab, replica, membership.group);
            const pathsReadable = membership.viaObjectIds.every(id => {
              const source = replica.objects[id];
              return !!source && canReadMembership(lab, replica, source, 'memberof')
                && (!membership.membershipTypes.includes('primary-group') || !isUserOrComputer(source)
                  || canReadAttribute(lab, replica, source, 'primaryGroupID'));
            });
            if (!projected || !pathsReadable || !canReadMembership(lab, replica, membership.group, 'member')) {
              return failure('DIRECTORY_NOT_AUTHORIZED', 'The membership projection is not fully readable in this context.');
            }
            visibleGroups.push({ ...membership, group: projected });
          }
          return { ok: true, result: { objectId, recursive: request.arguments.recursive, groups: visibleGroups }, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'object.get': {
          const lookup = request.arguments;
          const replicas = Object.values(lab.runtimeState.directoryReplicas)
            .filter(replica => !lookup.partitionId || replica.partitionId === lookup.partitionId);
          const matches = replicas.flatMap(replica => Object.values(replica.objects)
            .filter(object => {
              if (lookup.objectId) return object.id === lookup.objectId;
              if (lookup.objectGuid) return object.objectGuid.toLowerCase() === lookup.objectGuid.toLowerCase();
              if (lookup.objectSid) return object.objectSid?.toLowerCase() === lookup.objectSid.toLowerCase();
              return object.distinguishedName.toLowerCase() === lookup.distinguishedName?.toLowerCase();
            })
            .map(object => projectReadableObject(lab, replica, object))
            .filter((object): object is DirectoryObjectRecord => object !== null));
          if (!matches.length) return failure('DIRECTORY_NOT_FOUND', 'The Directory Object was not found.');
          if (matches.length > 1) return failure('DIRECTORY_NOT_FOUND', 'The Directory Object identifier is ambiguous across Naming Contexts.');
          return { ok: true, result: matches[0], directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'object.search': {
          const search = request.arguments;
          if (search.filter) {
            const unsupportedAttribute = (() => {
              const visit = (filter: any): string | null => {
                if (filter.op === 'and' || filter.op === 'or') {
                  for (const child of filter.filters) { const result = visit(child); if (result) return result; }
                  return null;
                }
                if (filter.op === 'not') return visit(filter.filter);
                const attribute = String(filter.attribute || '').toLowerCase();
                return DIRECTORY_FILTER_ATTRIBUTES.has(attribute) ? null : attribute;
              };
              return visit(search.filter);
            })();
            if (unsupportedAttribute) return failure('DIRECTORY_FILTER_INVALID', 'The filter uses an attribute that is not supported by the Directory Schema Catalog.', { attribute: unsupportedAttribute });
          }
          const filterAttributes = search.filter ? directoryFilterAttributeNames(search.filter) : [];
          if (authContext && filterAttributes.some(name => !DIRECTORY_IDENTITY_READ_FIELDS.has(name)
            && !(name in DIRECTORY_LINKED_ATTRIBUTE_SCHEMA)
            && !Object.values(DIRECTORY_ATTRIBUTE_CATALOG).some(attribute => attribute.ldapDisplayName.toLowerCase() === name))) {
            return failure('DIRECTORY_NOT_SUPPORTED', 'Authenticated search supports identity fields, linked membership attributes and cataloged attributes only.');
          }
          const canReadFilterAttribute = (replica: DirectoryReplicaState, object: DirectoryObjectRecord, name: string): boolean => {
            if (name === 'member' || name === 'memberof') return canReadMembership(lab, replica, object, name);
            return canReadAttribute(lab, replica, object, name);
          };
          const candidates = Object.values(lab.runtimeState.directoryReplicas)
            .filter(replica => !search.partitionId || replica.partitionId === search.partitionId)
            .flatMap(replica => Object.values(replica.objects)
              .filter(object => object.lifecycle === 'live' && !object.isDeletedObjectsContainer
                && objectMatchesSearchScope(object, search.baseDn, search.scope))
              // Check all filter leaves before evaluating the expression, including
              // negation and disjunction, so hidden attributes are not searchable.
              .filter(object => filterAttributes.every(name => canReadFilterAttribute(replica, object, name)))
              .map(object => projectSearchObject(lab, replica, object,
                filterAttributes.filter(name => name === 'member' || name === 'memberof')))
              .filter((object): object is DirectoryObjectRecord => object !== null))
            .filter(object => !search.filter || matchesDirectoryFilter(object, search.filter))
            .sort((left, right) => left.distinguishedName.localeCompare(right.distinguishedName));
          const total = candidates.length;
          const objects = candidates.slice(search.offset, search.offset + search.pageSize);
          const nextOffset = search.offset + objects.length < total ? search.offset + objects.length : null;
          return {
            ok: true,
            result: { objects, total, offset: search.offset, pageSize: search.pageSize, nextOffset },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
    default:
      return null;
  }
}
