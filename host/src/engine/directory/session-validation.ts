import type { LabRecord, DirectoryObjectRecord, DirectoryReplicaState } from '../../types';
import type { DirectoryAuthContext } from './DirectoryAuthenticationEngine';

// Undefined denotes a non-DC. A DC outside the KDC's supported scope must
// never fall back to member credentials, even if membership data remains.
export function localKerberosController(lab: LabRecord, machineId: string) {
  const state = lab.runtimeState;
  const controllers = Object.values(state.domainControllers).filter(item => item.machineId === machineId);
  const dc = controllers[0];
  if (!dc) return undefined;
  const domain = state.domains[dc.domainId];
  const facts = state.machineCapabilities[machineId];
  if (controllers.length !== 1 || !domain || !state.forests[domain.forestId]
    || dc.promotionState !== 'active' || dc.ntdsServiceState !== 'running'
    || !facts?.installedRoles.includes('AD-Domain-Services')
    || facts.windowsServices.NTDS !== 'running' || facts.windowsServices.Kdc !== 'running') return null;
  return dc;
}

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
  if (uac?.type !== 'integer' || (uac.value & 2) !== 0) return false;
  if (context.authenticationType === 'kerberos') {
    if (dcMachineId === machineId) return localKerberosController(lab, machineId)?.id === dc.id;
    const membership = machine.domainMembership;
    if (!membership || membership.phase !== 'joined' || membership.secureChannelState !== 'established'
      || membership.domainId !== context.domainId || membership.domainControllerId !== context.domainControllerId
      || !membership.machineTrustRef || membership.machineTrustRef.endpoint !== 'member'
      || dcFacts.windowsServices.Kdc !== 'running') return false;
    const computer = replica.objects[membership.computerObjectId];
    const memberRef = membership.machineTrustRef;
    const dcRef = computer?.machineTrustRef;
    if (!computer || computer.lifecycle !== 'live' || !computer.objectClasses.includes('computer')
      || !computer.objectSid || !dcRef || dcRef.endpoint !== 'dc'
      || dcRef.pairId !== memberRef.pairId || dcRef.generation !== memberRef.generation
      || dcRef.id === memberRef.id || dcRef.format !== 'utf16le-machine-password'
      || memberRef.format !== 'utf16le-machine-password') return false;
  }
  return true;
}
