import type { LabRecord } from "../../types";
import type { DirectoryEngineRequest } from "./schemas";
import { DirectoryAccessMask, DirectoryPasswordRight, evaluateDirectoryAccess, mapGenericRights } from "./access-check";
import { DIRECTORY_ATTRIBUTE_CATALOG } from "./schema-catalog";
import { isDirectoryAuthContextCurrent } from "./session-validation";
import { failure, type DirectoryEngineResult } from "./DirectoryResult";
import {
  appendDirectoryEvent, checkDirectoryObjectAccess, computeInheritedAces,
  findDirectoryReader, findDirectoryWriter, getDirectoryObjectClassGuids,
  recordDirectoryAttributeReplicationChange, recordObjectReplicationChange, synchronizeDirectoryUsn,
  createDirectoryAccessHelpers, getDirectoryAttributeObjectTypePath, makeId,
  type DirectoryExecutionContext
} from "./DirectoryCore";

export async function executeSecurityOperation(
  ctx: DirectoryExecutionContext,
  request: DirectoryEngineRequest
): Promise<DirectoryEngineResult<unknown> | null> {
  const { labId, callerMachineId, runtimeId, correlationId, authContext } = ctx;
  const { checkAccess, findCallerReplicaContaining, canReadDescriptor, visibleDescriptor } = createDirectoryAccessHelpers(ctx);
    if (request.operation === 'security-descriptor.audit-check') {
      const auditArguments = request.arguments;
      if (!authContext) return failure('DIRECTORY_NOT_AUTHORIZED', 'An authenticated Host Principal Context is required for SACL auditing.');
      try {
        return await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (!isDirectoryAuthContextCurrent(current, authContext, callerMachineId, runtimeId, ctx.now())) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The Host Authentication Context is invalid or expired.'), changed: false };
          }
          const domain = current.runtimeState.domains[authContext.domainId];
          const locatedReplica = domain ? Object.values(current.runtimeState.directoryReplicas).find(candidate =>
            candidate.domainControllerId === authContext.domainControllerId
            && candidate.partitionId === domain.namingContextPartitionId
            && !!candidate.objects[auditArguments.objectId]
          ) : undefined;
          const object = locatedReplica?.objects[auditArguments.objectId];
          if (!locatedReplica || !object || object.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The audited Directory Object does not exist on the authenticated Domain Controller.'), changed: false };
          }
          const descriptor = object.securityDescriptorId
            ? locatedReplica.securityDescriptors[object.securityDescriptorId] : undefined;
          if (!descriptor) return { value: failure('DIRECTORY_NOT_FOUND', 'The audited object has no Security Descriptor.'), changed: false };
          if (!descriptor.controlFlags.includes('SACL_PRESENT')) {
            return { value: { ok: true, result: { objectId: object.id, matched: false, matchedAceIndexes: [] },
              directoryRevision: current.runtimeState.directoryRevision }, changed: false };
          }
          const inherited = computeInheritedAces(locatedReplica, object, 'sacl');
          if (!inherited.ok) return { value: failure('DIRECTORY_NOT_SUPPORTED', inherited.message), changed: false };
          const token = new Set([authContext.principalSid, ...authContext.tokenSids].map(value => value.toUpperCase()));
          const objectTypeGuids = new Set(getDirectoryObjectClassGuids(object));
          for (const attributeName of auditArguments.attributeNames) {
            for (const guid of getDirectoryAttributeObjectTypePath(object, attributeName)) objectTypeGuids.add(guid.toLowerCase());
          }
          const aces = [...descriptor.sacl, ...inherited.aces];
          const matched = aces.map((ace, index) => ({ ace, index })).filter(({ ace }) => {
            const auditFlags = ace.auditFlags || ['success', 'failure'];
            const objectTypeMatches = !ace.objectTypeGuid
              || objectTypeGuids.has(ace.objectTypeGuid.replace(/[{}]/g, '').toLowerCase());
            return ace.aceType === 'audit'
              && token.has(ace.trusteeSid.toUpperCase())
              && auditFlags.includes(auditArguments.outcome)
              && objectTypeMatches
              && (mapGenericRights(ace.accessMask) & auditArguments.requestedAccessMask) !== 0
              && !ace.propagationFlags.includes('inherit-only');
          });
          if (!matched.length) {
            return { value: { ok: true, result: { objectId: object.id, matched: false, matchedAceIndexes: [] },
              directoryRevision: current.runtimeState.directoryRevision }, changed: false };
          }
          const sequence = current.runtimeState.directoryEventSequence + 1;
          current.runtimeState.directoryEventSequence = sequence;
          const event = {
            id: makeId('directory-event'),
            labId: current.metadata.id,
            domainControllerId: authContext.domainControllerId,
            actorSid: authContext.principalSid,
            correlationId,
            sequence,
            simulatedAt: ctx.now(),
            recordedAt: ctx.now(),
            type: 'directory.object.access.audited',
            payload: {
              objectId: object.id,
              distinguishedName: object.distinguishedName,
              principalSid: authContext.principalSid,
              requestedAccessMask: auditArguments.requestedAccessMask,
              outcome: auditArguments.outcome,
              matchedAceIndexes: matched.map(item => item.index),
              matchedTrustees: [...new Set(matched.map(item => item.ace.trusteeSid))]
            }
          };
          current.runtimeState.directoryEvents.push(event);
          if (current.runtimeState.directoryEvents.length > 2000) current.runtimeState.directoryEvents.shift();
          return { value: { ok: true, result: { objectId: object.id, matched: true,
            matchedAceIndexes: matched.map(item => item.index), eventId: event.id },
            directoryRevision: current.runtimeState.directoryRevision }, changed: true };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'SACL audit evaluation could not be persisted.');
      }
    }

    if (request.operation === 'security-descriptor.access-check') {
      const accessArguments = request.arguments;
      if (!authContext) return failure('DIRECTORY_NOT_AUTHORIZED', 'An authenticated Host Principal Context is required for AccessCheck.');
      try {
        const lab = await ctx.repository.getLab(labId);
        if (!isDirectoryAuthContextCurrent(lab, authContext, callerMachineId, runtimeId, ctx.now())) {
          return failure('DIRECTORY_NOT_AUTHORIZED', 'The Host Authentication Context is invalid or expired.');
        }
        const locatedReplica = findCallerReplicaContaining(lab, accessArguments.objectId);
        const located = locatedReplica ? { replica: locatedReplica, object: locatedReplica.objects[accessArguments.objectId] } : undefined;
        if (!located || !located.object || located.object.lifecycle !== 'live') {
          return failure('DIRECTORY_NOT_FOUND', 'The target Directory Object does not exist.');
        }
        if (!canReadDescriptor(lab, located.replica, located.object)) {
          return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading AccessCheck diagnostics requires READ_CONTROL on the object.');
        }
        const descriptor = located.object.securityDescriptorId
          ? located.replica.securityDescriptors[located.object.securityDescriptorId]
          : undefined;
        if (!descriptor) return failure('DIRECTORY_NOT_FOUND', 'The target object has no Security Descriptor.');
        const inherited = computeInheritedAces(located.replica, located.object, 'dacl');
        if (!inherited.ok) return failure('DIRECTORY_NOT_SUPPORTED', inherited.message);
        const attributeDefinition = accessArguments.objectTypeGuid
          ? Object.values(DIRECTORY_ATTRIBUTE_CATALOG).find(attribute =>
              attribute.schemaIdGuid.toLowerCase() === accessArguments.objectTypeGuid?.toLowerCase())
          : undefined;
        const propertyOnly = (accessArguments.requestedAccessMask
          & ~(DirectoryAccessMask.ReadProperty | DirectoryAccessMask.WriteProperty)) === 0;
        const result = evaluateDirectoryAccess({
          descriptor, object: located.object,
          principalSid: authContext.principalSid,
          tokenSids: authContext.tokenSids,
          denyOnlySids: authContext.denyOnlySids,
          requestedAccessMask: accessArguments.requestedAccessMask,
          objectTypeGuid: accessArguments.objectTypeGuid,
          ...(propertyOnly && attributeDefinition
            ? { objectTypePath: getDirectoryAttributeObjectTypePath(located.object, attributeDefinition.ldapDisplayName) }
            : {}),
          inheritedAces: inherited.aces
        });
        return { ok: true, result: { ...result, objectId: located.object.id, principalSid: authContext.principalSid }, directoryRevision: lab.runtimeState.directoryRevision };
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'AccessCheck could not be completed.');
      }
    }

    if (request.operation === 'security-descriptor.ace.add'
      || request.operation === 'security-descriptor.ace.remove'
      || request.operation === 'security-descriptor.control-flags.set'
      || request.operation === 'security-descriptor.owner.take') {
      const aclRequest = request;
      const objectId = aclRequest.arguments.objectId;
      const expectedRevision = aclRequest.arguments.expectedRevision;
      try {
        return await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const sourceReplica = Object.values(current.runtimeState.directoryReplicas)
            .find(candidate => !!candidate.objects[objectId]);
          if (!sourceReplica) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The target Directory Object does not exist.'), changed: false };
          }
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, sourceReplica.partitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const replica = writer.replica;
          const object = replica.objects[objectId];
          if (!object || object.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_REPLICA_UNAVAILABLE', 'The target Directory Object is not present on the calling DC replica.'), changed: false };
          }
          const descriptor = object.securityDescriptorId
            ? replica.securityDescriptors[object.securityDescriptorId]
            : undefined;
          if (!descriptor) return { value: failure('DIRECTORY_NOT_FOUND', 'The target object has no Security Descriptor.'), changed: false };
          const takingOwnership = aclRequest.operation === 'security-descriptor.owner.take';
          // This operation deliberately has no target SID parameter. WinLab
          // does not model owner-enabled group attributes or restore privilege.
          if (takingOwnership && !authContext) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Taking ownership requires an authenticated Host principal.'), changed: false };
          }
          const aclPermission = checkAccess(current, replica, object,
            takingOwnership ? DirectoryAccessMask.WriteOwner : DirectoryAccessMask.WriteDacl);
          if (!aclPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              takingOwnership ? 'The authenticated principal lacks WRITE_OWNER permission on this object.'
                : 'The authenticated principal lacks WRITE_DAC permission on this object.',
              aclPermission.result as unknown as Record<string, unknown>), changed: false };
          }

          let eventType: string;
          let eventPayload: Record<string, unknown>;
          if (aclRequest.operation === 'security-descriptor.owner.take') {
            if (!authContext || !authContext.principalSid) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Taking ownership requires an authenticated Host principal.'), changed: false };
            }
            const previousOwnerSid = descriptor.ownerSid;
            const ownerSid = authContext.principalSid;
            if (previousOwnerSid?.toUpperCase() === ownerSid.toUpperCase()) {
              return { value: { ok: true, result: canReadDescriptor(current, replica, object)
                ? visibleDescriptor(descriptor) : { id: descriptor.id, redacted: true },
                directoryRevision: current.runtimeState.directoryRevision }, changed: false };
            }
            descriptor.ownerSid = ownerSid;
            eventType = 'directory.security-descriptor.owner.changed';
            eventPayload = { objectId, previousOwnerSid: previousOwnerSid || null, ownerSid };
          } else if (aclRequest.operation === 'security-descriptor.ace.add') {
            const args = aclRequest.arguments;
            if (args.section === 'dacl' && args.ace.aceType === 'audit') {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Audit ACEs belong in the SACL, not the DACL.'), changed: false };
            }
            if (args.section === 'sacl' && args.ace.aceType !== 'audit') {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The SACL accepts audit ACEs only.'), changed: false };
            }
            if (args.section === 'sacl' && !descriptor.controlFlags.includes('SACL_PRESENT')) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'SACL_PRESENT must be enabled before adding an audit ACE.'), changed: false };
            }
            if (args.section === 'sacl' && authContext && !authContext.tokenSids.includes('S-1-5-32-544')
              && authContext.principalSid !== 'S-1-5-18') {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'SACL modification requires the Host token to hold SeSecurityPrivilege.'), changed: false };
            }
            const entries = args.section === 'dacl' ? descriptor.dacl : descriptor.sacl;
            const index = args.index ?? entries.length;
            if (index > entries.length) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The ACE insertion index is outside the explicit ACL.'), changed: false };
            }
            entries.splice(index, 0, args.ace);
            eventType = 'directory.security-descriptor.ace.added';
            eventPayload = { objectId, section: args.section, index, aceType: args.ace.aceType, trusteeSid: args.ace.trusteeSid };
          } else if (aclRequest.operation === 'security-descriptor.ace.remove') {
            const args = aclRequest.arguments;
            if (args.section === 'sacl' && authContext && !authContext.tokenSids.includes('S-1-5-32-544')
              && authContext.principalSid !== 'S-1-5-18') {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'SACL modification requires the Host token to hold SeSecurityPrivilege.'), changed: false };
            }
            const entries = args.section === 'dacl' ? descriptor.dacl : descriptor.sacl;
            const ace = entries[args.index];
            if (!ace) return { value: failure('DIRECTORY_NOT_FOUND', 'The requested explicit ACE index does not exist.'), changed: false };
            if (ace.inherited) return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'Inherited ACEs are projections and cannot be removed from the persisted Security Descriptor.'), changed: false };
            entries.splice(args.index, 1);
            eventType = 'directory.security-descriptor.ace.removed';
            eventPayload = { objectId, section: args.section, index: args.index, aceType: ace.aceType, trusteeSid: ace.trusteeSid };
          } else {
            const args = aclRequest.arguments;
            const saclFlagsChanged = ['SACL_PRESENT', 'SACL_PROTECTED'].some(flag =>
              args.controlFlags.includes(flag as typeof args.controlFlags[number]) !== descriptor.controlFlags.includes(flag));
            if (saclFlagsChanged && authContext && !authContext.tokenSids.includes('S-1-5-32-544')
              && authContext.principalSid !== 'S-1-5-18') {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Changing SACL control flags requires SeSecurityPrivilege.'), changed: false };
            }
            if (!args.controlFlags.includes('DACL_PRESENT')) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'DACL_PRESENT is required; a null DACL is not supported.'), changed: false };
            }
            if (args.controlFlags.includes('SACL_PROTECTED') && !args.controlFlags.includes('SACL_PRESENT')) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'SACL_PROTECTED requires SACL_PRESENT.'), changed: false };
            }
            if (!args.controlFlags.includes('SACL_PRESENT') && descriptor.sacl.length) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'SACL_PRESENT cannot be removed while explicit audit ACEs remain.'), changed: false };
            }
            descriptor.controlFlags = [...args.controlFlags];
            eventType = 'directory.security-descriptor.control-flags.updated';
            eventPayload = { objectId, controlFlags: [...args.controlFlags] };
          }

          descriptor.revision += 1;
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(candidate => candidate.domainControllerId === writer.dc.id)
            .map(candidate => candidate.highestCommittedUsn)) };
          const changedAt = ctx.now();
          object.modifiedAt = changedAt;
          object.usnChanged = ++allocator.value;
          recordObjectReplicationChange(replica, object, changedAt, object.usnChanged);
          recordDirectoryAttributeReplicationChange(replica, object, 'nTSecurityDescriptor', changedAt, object.usnChanged);
          replica.highestCommittedUsn = allocator.value;
          replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, ctx.now(), eventType, {
            ...eventPayload,
            securityDescriptorId: descriptor.id,
            securityDescriptorRevision: descriptor.revision
          }, writer.dc.id);
          return {
            value: { ok: true, result: canReadDescriptor(current, replica, object)
              ? visibleDescriptor(descriptor) : { id: descriptor.id, redacted: true }, directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Security Descriptor change could not be persisted.');
      }
    }

  return null;
}

export function executeSecurityRead(
  ctx: DirectoryExecutionContext,
  lab: LabRecord,
  request: DirectoryEngineRequest
): DirectoryEngineResult<unknown> | null {
  const { callerMachineId, runtimeId, authContext } = ctx;
  const { findCallerReplicaContaining, canReadDescriptor, canReadSacl, visibleDescriptor } = createDirectoryAccessHelpers(ctx);
  switch (request.operation) {
        case 'security-descriptor.get': {
          const objectId = request.arguments.objectId;
          const replica = findCallerReplicaContaining(lab, objectId);
          const object = replica?.objects[objectId];
          if (!replica || !object || object.lifecycle !== 'live') return failure('DIRECTORY_NOT_FOUND', 'The requested Directory Object does not exist.');
          if (!canReadDescriptor(lab, replica, object)) return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading a Security Descriptor requires READ_CONTROL.');
          const descriptor = object.securityDescriptorId ? replica.securityDescriptors[object.securityDescriptorId] : undefined;
          return descriptor
            ? { ok: true, result: visibleDescriptor(descriptor), directoryRevision: lab.runtimeState.directoryRevision }
            : failure('DIRECTORY_NOT_FOUND', 'The requested object has no Security Descriptor.');
        }
        case 'security-descriptor.effective.get': {
          const objectId = request.arguments.objectId;
          const replica = findCallerReplicaContaining(lab, objectId);
          const object = replica?.objects[objectId];
          if (!replica || !object || object.lifecycle !== 'live') return failure('DIRECTORY_NOT_FOUND', 'The requested Directory Object does not exist.');
          const descriptor = object.securityDescriptorId ? replica.securityDescriptors[object.securityDescriptorId] : undefined;
          if (!descriptor) return failure('DIRECTORY_NOT_FOUND', 'The requested object has no Security Descriptor.');
          if (!canReadDescriptor(lab, replica, object)) return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading a Security Descriptor requires READ_CONTROL.');
          const inheritedDacl = computeInheritedAces(replica, object, 'dacl');
          if (!inheritedDacl.ok) return failure('DIRECTORY_NOT_SUPPORTED', inheritedDacl.message);
          const inheritedSacl = canReadSacl() ? computeInheritedAces(replica, object, 'sacl') : { ok: true as const, aces: [] };
          if (!inheritedSacl.ok) return failure('DIRECTORY_NOT_SUPPORTED', inheritedSacl.message);
          return {
            ok: true,
            result: {
              objectId,
              explicit: visibleDescriptor(descriptor),
              inherited: { dacl: inheritedDacl.aces, sacl: inheritedSacl.aces },
              effective: {
                ...visibleDescriptor(descriptor),
                dacl: [...descriptor.dacl, ...inheritedDacl.aces],
                sacl: canReadSacl() ? [...descriptor.sacl, ...inheritedSacl.aces] : []
              },
              ...(authContext ? { saclReadable: canReadSacl() } : {})
            },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
    default:
      return null;
  }
}
