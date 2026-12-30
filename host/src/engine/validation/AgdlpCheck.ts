import { z } from 'zod';
import type { DirectoryObjectRecord, DirectoryReplicaState } from '../../types';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import { buildTokenSids } from '../directory/DirectoryAuthenticationEngine';
import { computeInheritedAces } from '../directory/DirectoryCore';
import { DirectoryAccessMask, evaluateDirectoryAccess } from '../directory/access-check';

export const AGDLP_CHECK = 'directory.agdlp';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  domainName: z.string().min(1),
  userDn: z.string().min(1),
  globalGroupDn: z.string().min(1),
  domainLocalGroupDn: z.string().min(1),
  resourceDn: z.string().min(1),
  step: z.enum(['groups', 'membership', 'permission'])
});

const scope = { global: -2147483646, domainLocal: -2147483644 };
const sameName = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

function findLiveObject(replica: DirectoryReplicaState, dn: string, className: string) {
  return Object.values(replica.objects).find(object => object.lifecycle === 'live'
    && object.objectClasses.includes(className) && sameName(object.distinguishedName, dn));
}

function hasDirectMember(replica: DirectoryReplicaState, group: DirectoryObjectRecord, member: DirectoryObjectRecord): boolean {
  return Object.values(replica.linkedValues).some(link =>
    link.kind === 'member' && link.sourceObjectId === group.id && link.targetObjectId === member.id
    && link.timeDeleted === undefined && !link.deactivatedByDeletionOf?.length);
}

export const checkAgdlp: CustomCheckHandler = async (input, { lab }) => {
  const { machineId, domainName, userDn, globalGroupDn, domainLocalGroupDn, resourceDn, step } = parametersSchema.parse(input);
  const state = lab.runtimeState;
  const domain = Object.values(state.domains).find(record => sameName(record.dnsName, domainName));
  const controller = Object.values(state.domainControllers).find(dc => dc.machineId === machineId
    && dc.domainId === domain?.id && dc.promotionState === 'active' && dc.ntdsServiceState === 'running');
  const replica = Object.values(state.directoryReplicas).find(record => record.domainControllerId === controller?.id
    && record.partitionId === domain?.namingContextPartitionId && record.mode === 'writable');
  const result = (label: string, passed: boolean, detail?: string) =>
    ({ passed, items: [{ label, passed, detail: passed ? undefined : detail }] });

  if (!domain || !replica) return result('Domain available', false, `No active writable replica for ${domainName} on ${machineId}.`);
  const global = findLiveObject(replica, globalGroupDn, 'group');
  const domainLocal = findLiveObject(replica, domainLocalGroupDn, 'group');
  if (!global || global.attributes.groupType?.[0]?.value !== scope.global) {
    return result('Global security group', false, `Create a Global security group at ${globalGroupDn}.`);
  }
  if (!domainLocal || domainLocal.attributes.groupType?.[0]?.value !== scope.domainLocal) {
    return result('Domain Local security group', false, `Create a Domain Local security group at ${domainLocalGroupDn}.`);
  }
  if (step === 'groups') return result('Global and Domain Local security groups exist', true);

  const user = findLiveObject(replica, userDn, 'user');
  const flags = user?.attributes.userAccountControl?.[0]?.value;
  if (!user?.objectSid || user.objectClasses.includes('computer') || !user.credentialRef
    || typeof flags !== 'number' || (flags & 2) !== 0) {
    return result('Enabled user account', false, `Set a password and enable the user at ${userDn}.`);
  }
  if (!hasDirectMember(replica, global, user) || !hasDirectMember(replica, domainLocal, global)) {
    return result('Nested group membership', false, 'Add the user to the Global group, then add that group to the Domain Local group.');
  }
  if (step === 'membership') return result('Account → Global group → Domain Local group', true);

  const object = findLiveObject(replica, resourceDn, 'organizationalUnit');
  const descriptor = object?.securityDescriptorId ? replica.securityDescriptors[object.securityDescriptorId] : undefined;
  const mask = DirectoryAccessMask.WriteProperty;
  const trusteeSid = domainLocal.objectSid;
  if (!object || !descriptor || !trusteeSid || !descriptor.dacl.some(ace =>
    !ace.inherited && ace.aceType === 'allow' && sameName(ace.trusteeSid, trusteeSid)
    && ace.accessMask === mask && !ace.objectTypeGuid && !ace.inheritedObjectTypeGuid
    && ace.inheritanceFlags.length === 0 && ace.propagationFlags.length === 0)) {
    return result('Permission assigned to the Domain Local group', false, 'Add an explicit Write Property allow entry to the resource OU for the Domain Local group.');
  }

  const inherited = computeInheritedAces(replica, object, 'dacl');
  if (!inherited.ok) return result('Resource inheritance', false, inherited.message);
  const access = evaluateDirectoryAccess({ descriptor, object, principalSid: user.objectSid,
    tokenSids: buildTokenSids(lab, user, domain.domainSid), requestedAccessMask: mask,
    inheritedAces: inherited.aces });
  return result('User receives Write Property through the nested groups', access.granted,
    'The directory access check denied Write Property for the user token.');
};
