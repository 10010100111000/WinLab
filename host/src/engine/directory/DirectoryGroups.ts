import type { DirectoryLinkedValue, DirectoryObjectRecord, DirectoryReplicaState } from '../../types';
import type { DirectoryEngineError, DirectoryEngineErrorCode } from './DirectoryResult';

type DirectoryGroupScope = 'global' | 'universal' | 'domain-local';
type MembershipSource = 'linked' | 'primary-group';

interface DirectoryGroupTypeInfo {
  scope: DirectoryGroupScope;
  securityEnabled: boolean;
}

export interface GroupMemberProjection {
  object: DirectoryObjectRecord;
  membershipTypes: MembershipSource[];
  viaGroupIds: string[];
}

export interface MemberOfProjection {
  group: DirectoryObjectRecord;
  membershipTypes: MembershipSource[];
  viaObjectIds: string[];
}

export function groupTypeInfoFromValue(value: number): DirectoryGroupTypeInfo | null {
  const flags = value >>> 0;
  const scopeBits = flags & 0x0000000e;
  const scope: DirectoryGroupScope | null = scopeBits === 0x2
    ? 'global'
    : scopeBits === 0x4
      ? 'domain-local'
      : scopeBits === 0x8
        ? 'universal'
        : null;
  return scope ? { scope, securityEnabled: (flags & 0x80000000) !== 0 } : null;
}

export function groupTypeInfo(group: DirectoryObjectRecord): DirectoryGroupTypeInfo | null {
  if (!group.objectClasses.includes('group')) return null;
  const value = group.attributes.groupType?.find(item => item.type === 'integer');
  return value?.type === 'integer' ? groupTypeInfoFromValue(value.value) : null;
}

export function isUserOrComputer(object: DirectoryObjectRecord): boolean {
  return object.objectClasses.includes('user') || object.objectClasses.includes('computer');
}

export function primaryGroupIdOf(object: DirectoryObjectRecord): number | null {
  const value = object.attributes.primaryGroupID?.find(item => item.type === 'integer');
  return value?.type === 'integer' ? value.value : null;
}

export function groupRidForDomain(group: DirectoryObjectRecord, domainSid: string): number | null {
  const prefix = domainSid + '-';
  if (!group.objectSid?.startsWith(prefix)) return null;
  const ridText = group.objectSid.slice(prefix.length);
  if (!/^\d+$/.test(ridText)) return null;
  const rid = Number(ridText);
  return Number.isSafeInteger(rid) && rid > 0 ? rid : null;
}

export function findPrimaryGroupByRid(replica: DirectoryReplicaState, domainSid: string, rid: number): DirectoryObjectRecord | null {
  const sid = domainSid + '-' + rid;
  return Object.values(replica.objects).find(object =>
    object.lifecycle === 'live' && object.objectClasses.includes('group') && object.objectSid === sid
  ) || null;
}

export function isPrimaryGroupMember(group: DirectoryObjectRecord, member: DirectoryObjectRecord, domainSid: string): boolean {
  const groupRid = groupRidForDomain(group, domainSid);
  return groupRid != null && primaryGroupIdOf(member) === groupRid;
}

export function groupScopeAllowsMember(parentScope: DirectoryGroupScope, memberScope: DirectoryGroupScope): boolean {
  if (parentScope === 'global') return memberScope === 'global';
  if (parentScope === 'universal') return memberScope === 'global' || memberScope === 'universal';
  return true;
}

export function wouldCreateGroupCycle(replica: DirectoryReplicaState, parentGroupId: string, memberGroupId: string): boolean {
  const pending: Array<{ groupId: string; depth: number }> = [{ groupId: memberGroupId, depth: 0 }];
  const visited = new Set<string>();
  while (pending.length) {
    const current = pending.pop()!;
    if (current.groupId === parentGroupId) return true;
    if (visited.has(current.groupId)) continue;
    visited.add(current.groupId);
    if (current.depth >= 32) return true;
    for (const link of Object.values(replica.linkedValues)) {
      if (link.kind !== 'member' || link.sourceObjectId !== current.groupId) continue;
      const target = replica.objects[link.targetObjectId];
      if (target?.lifecycle === 'live' && target.objectClasses.includes('group')) {
        pending.push({ groupId: target.id, depth: current.depth + 1 });
      }
    }
  }
  return visited.size > 10000;
}

/** Validate a membership write against the caller's already selected writable replica. */
export function validateGroupMembershipChange(
  replica: DirectoryReplicaState,
  group: DirectoryObjectRecord,
  member: DirectoryObjectRecord,
  domainSid: string,
  operation: 'group.member.add' | 'group.member.remove'
): { ok: true; existingLink?: DirectoryLinkedValue } | { ok: false; error: DirectoryEngineError } {
  const reject = (code: DirectoryEngineErrorCode, message: string): { ok: false; error: DirectoryEngineError } =>
    ({ ok: false, error: { code, message } });
  const parentGroupType = groupTypeInfo(group);
  if (!parentGroupType) return reject('DIRECTORY_SCHEMA_VIOLATION', 'The Group has an invalid or unsupported groupType.');
  const memberIsGroup = member.objectClasses.includes('group');
  if (member.objectClasses.includes('foreignSecurityPrincipal')) {
    return reject('DIRECTORY_NOT_SUPPORTED', 'Foreign Security Principal membership requires Trust and SID resolution, which are not implemented yet.');
  }
  if (!memberIsGroup && !isUserOrComputer(member)) {
    return reject('DIRECTORY_SCHEMA_VIOLATION', 'A Group can contain only User, Computer or Group security principals in this phase.');
  }
  if (memberIsGroup) {
    const memberGroupType = groupTypeInfo(member);
    if (!memberGroupType) return reject('DIRECTORY_SCHEMA_VIOLATION', 'The member Group has an invalid or unsupported groupType.');
    if (!groupScopeAllowsMember(parentGroupType.scope, memberGroupType.scope)) {
      return reject('DIRECTORY_SCHEMA_VIOLATION', 'The member Group scope is not permitted by the target Group scope.');
    }
  }
  const existingLink = Object.values(replica.linkedValues).find(link =>
    link.kind === 'member' && link.sourceObjectId === group.id && link.targetObjectId === member.id
  );
  if (operation === 'group.member.add') {
    if (isPrimaryGroupMember(group, member, domainSid)) {
      return reject('DIRECTORY_OBJECT_EXISTS', 'The object is already a member through primaryGroupID; a duplicate member link is not created.');
    }
    if (existingLink) return reject('DIRECTORY_OBJECT_EXISTS', 'The object is already present in the Group member link.');
    if (memberIsGroup && wouldCreateGroupCycle(replica, group.id, member.id)) {
      return reject('DIRECTORY_SCHEMA_VIOLATION', 'Adding this nested Group would create a membership cycle or exceed the maximum nesting depth.');
    }
  } else if (!existingLink) {
    if (isPrimaryGroupMember(group, member, domainSid)) {
      return reject('DIRECTORY_OBJECT_PROTECTED', 'The member belongs to this Group through primaryGroupID. Change its primary Group before removing that membership.');
    }
    return reject('DIRECTORY_NOT_FOUND', 'The requested member link does not exist.');
  }
  return { ok: true, existingLink };
}

function directGroupMembers(replica: DirectoryReplicaState, group: DirectoryObjectRecord, domainSid: string): GroupMemberProjection[] {
  const members = new Map<string, GroupMemberProjection>();
  for (const link of Object.values(replica.linkedValues)) {
    if (link.kind !== 'member' || link.sourceObjectId !== group.id) continue;
    const object = replica.objects[link.targetObjectId];
    if (!object || object.lifecycle !== 'live') continue;
    members.set(object.id, { object, membershipTypes: ['linked'], viaGroupIds: [group.id] });
  }
  const groupRid = groupRidForDomain(group, domainSid);
  if (groupRid != null) {
    for (const object of Object.values(replica.objects)) {
      if (object.lifecycle !== 'live' || !isUserOrComputer(object) || primaryGroupIdOf(object) !== groupRid) continue;
      const existing = members.get(object.id);
      if (existing) {
        if (!existing.membershipTypes.includes('primary-group')) existing.membershipTypes.push('primary-group');
      } else {
        members.set(object.id, { object, membershipTypes: ['primary-group'], viaGroupIds: [group.id] });
      }
    }
  }
  return [...members.values()];
}

export function listGroupMembers(replica: DirectoryReplicaState, rootGroup: DirectoryObjectRecord, domainSid: string, recursive: boolean): GroupMemberProjection[] {
  const results = new Map<string, GroupMemberProjection>();
  const pending: Array<{ groupId: string; depth: number; path: string[] }> = [
    { groupId: rootGroup.id, depth: 0, path: [] }
  ];
  const visitedGroups = new Set<string>();
  while (pending.length) {
    const current = pending.shift()!;
    if (visitedGroups.has(current.groupId)) continue;
    visitedGroups.add(current.groupId);
    const group = replica.objects[current.groupId];
    if (!group || group.lifecycle !== 'live' || !group.objectClasses.includes('group')) continue;
    const path = [...current.path, group.id];
    for (const member of directGroupMembers(replica, group, domainSid)) {
      const existing = results.get(member.object.id);
      if (existing) {
        for (const source of member.membershipTypes) if (!existing.membershipTypes.includes(source)) existing.membershipTypes.push(source);
        for (const groupId of path) if (!existing.viaGroupIds.includes(groupId)) existing.viaGroupIds.push(groupId);
      } else {
        results.set(member.object.id, { object: member.object, membershipTypes: [...member.membershipTypes], viaGroupIds: path });
      }
      if (recursive && member.object.objectClasses.includes('group') && current.depth < 32) {
        pending.push({ groupId: member.object.id, depth: current.depth + 1, path });
      }
    }
  }
  return [...results.values()].sort((left, right) => left.object.distinguishedName.localeCompare(right.object.distinguishedName));
}

function directMemberOfGroups(replica: DirectoryReplicaState, object: DirectoryObjectRecord, domainSid: string): MemberOfProjection[] {
  const groups = new Map<string, MemberOfProjection>();
  for (const link of Object.values(replica.linkedValues)) {
    if (link.kind !== 'member' || link.targetObjectId !== object.id) continue;
    const group = replica.objects[link.sourceObjectId];
    if (!group || group.lifecycle !== 'live' || !group.objectClasses.includes('group')) continue;
    groups.set(group.id, { group, membershipTypes: ['linked'], viaObjectIds: [object.id] });
  }
  const primaryGroupId = primaryGroupIdOf(object);
  if (primaryGroupId != null) {
    const group = findPrimaryGroupByRid(replica, domainSid, primaryGroupId);
    if (group) {
      const existing = groups.get(group.id);
      if (existing) {
        if (!existing.membershipTypes.includes('primary-group')) existing.membershipTypes.push('primary-group');
      } else {
        groups.set(group.id, { group, membershipTypes: ['primary-group'], viaObjectIds: [object.id] });
      }
    }
  }
  return [...groups.values()];
}

export function listObjectMemberOfGroups(replica: DirectoryReplicaState, object: DirectoryObjectRecord, domainSid: string, recursive: boolean): MemberOfProjection[] {
  const results = new Map<string, MemberOfProjection>();
  const pending: Array<{ objectId: string; depth: number; path: string[] }> = [
    { objectId: object.id, depth: 0, path: [] }
  ];
  const visitedObjects = new Set<string>();
  while (pending.length) {
    const current = pending.shift()!;
    if (visitedObjects.has(current.objectId)) continue;
    visitedObjects.add(current.objectId);
    const currentObject = replica.objects[current.objectId];
    if (!currentObject || currentObject.lifecycle !== 'live') continue;
    const path = [...current.path, current.objectId];
    for (const membership of directMemberOfGroups(replica, currentObject, domainSid)) {
      const existing = results.get(membership.group.id);
      if (existing) {
        for (const source of membership.membershipTypes) if (!existing.membershipTypes.includes(source)) existing.membershipTypes.push(source);
        for (const objectId of path) if (!existing.viaObjectIds.includes(objectId)) existing.viaObjectIds.push(objectId);
      } else {
        results.set(membership.group.id, { group: membership.group, membershipTypes: [...membership.membershipTypes], viaObjectIds: path });
      }
      if (recursive && current.depth < 32) pending.push({ objectId: membership.group.id, depth: current.depth + 1, path });
    }
  }
  return [...results.values()].sort((left, right) => left.group.distinguishedName.localeCompare(right.group.distinguishedName));
}
