import type { LabRecord, DirectoryObjectRecord, DirectoryReplicaState } from '../../types';
import type { DirectoryAuthContext } from './DirectoryAuthenticationEngine';

export function accountControlVersion(replica: DirectoryReplicaState, user: DirectoryObjectRecord): number {
  return replica.attributeReplicationMetadata[user.id + ':useraccountcontrol']?.version || 0;
}

export function isDirectoryAuthContextCurrent(
  lab: LabRecord, context: DirectoryAuthContext, machineId: string, runtimeId: string, now: number
): boolean {
  if (context.labId !== lab.metadata.id || context.callerMachineId !== machineId
    || context.runtimeId !== runtimeId || context.expiresAt <= now) return false;
  const machine = lab.runtimeState.machines[machineId];
  const facts = lab.runtimeState.machineCapabilities[machineId];
  const dcMachineId = context.domainControllerMachineId || machineId;
  const dcRuntimeId = context.domainControllerRuntimeId || runtimeId;
  const dcMachine = lab.runtimeState.machines[dcMachineId];
  const dcFacts = lab.runtimeState.machineCapabilities[dcMachineId];
  const dc = lab.runtimeState.domainControllers[context.domainControllerId];
  const domain = lab.runtimeState.domains[context.domainId];
  if (!machine || machine.powerState !== 'running' || machine.bootState !== 'ready'
    || !facts || facts.runtimeId !== runtimeId
    || !dcMachine || dcMachine.powerState !== 'running' || dcMachine.bootState !== 'ready'
    || !dcFacts || dcFacts.runtimeId !== dcRuntimeId || !dcFacts.installedRoles.includes('AD-Domain-Services')
    || dcFacts.windowsServices.NTDS !== 'running'
    || !dc || dc.machineId !== dcMachineId || dc.domainId !== context.domainId
    || dc.promotionState !== 'active' || dc.ntdsServiceState !== 'running' || !domain) return false;
  const replica = Object.values(lab.runtimeState.directoryReplicas).find(item =>
    item.domainControllerId === dc.id && item.partitionId === domain.namingContextPartitionId && item.mode === 'writable');
  const user = replica?.objects[context.principalObjectId];
  if (!replica || !user || user.lifecycle !== 'live' || user.objectSid !== context.principalSid
    || !user.objectClasses.includes('user') || user.objectClasses.includes('computer')
    || !user.credentialRef || user.credentialRef.purpose !== 'directory-user-password'
    || user.credentialRef.id !== context.credentialRefId
    || accountControlVersion(replica, user) !== context.accountControlVersion) return false;
  const uac = user.attributes.userAccountControl?.find(value => value.type === 'integer');
  return uac?.type === 'integer' && (uac.value & 2) === 0;
}
