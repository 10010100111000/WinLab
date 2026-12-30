import type {
  DirectoryObjectRecord,
  DirectoryReplicaState,
  DomainControllerState,
  DomainState,
  LabRecord
} from "../../types";
import type { MachineTrustPair, MachineTrustReference } from "../../storage/MachineTrustVault";
import { DIRECTORY_CLASS_CATALOG } from "./schema-catalog";
import { escapeRdnValue, integerValue, stringValue, validateUniqueDirectoryAttributes } from "./DirectoryObjects";
import { findPrimaryGroupByRid, groupTypeInfo } from "./DirectoryGroups";
import { failure, type DirectoryEngineResult } from "./DirectoryResult";
import {
  addLinkedValue, addObject, appendDirectoryEvent,
  recordDirectoryAttributeReplicationChange, recordObjectReplicationChange, synchronizeDirectoryUsn
} from "./DirectoryCore";
import { syncMemberDnsRegistration } from "./DirectoryDnsRegistrationService";

// Internal transaction helper. Caller is responsible for revalidating the
// selected DC, credentials, revisions and CreateChild permission.
export function stageDomainJoinAccount(
  lab: LabRecord, machineId: string, computerName: string, dc: DomainControllerState, domain: DomainState,
  replica: DirectoryReplicaState, parent: DirectoryObjectRecord, credential: MachineTrustPair,
  actorSid: string, correlationId: string, now: number
): DirectoryEngineResult<{ computerObjectId: string }> {
  const machine = lab.runtimeState.machines[machineId];
  const machineName = String(computerName || '').trim().toUpperCase();
  if (!/^[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?$/i.test(machineName) || /^\d+$/.test(machineName)) {
    return failure('DIRECTORY_INVALID_REQUEST', 'The Runtime computer name must be a valid 1 to 15 character Windows name.');
  }
  if (!machine) return failure('DIRECTORY_NOT_FOUND', 'The member Machine does not exist.');
  const fqdn = machineName.toLowerCase() + '.' + domain.dnsName.toLowerCase();
  if (machine.domainMembership) return failure('DIRECTORY_OBJECT_EXISTS', 'A membership preparation already exists.');
  const attributes = {
    name: stringValue(machineName), cn: stringValue(machineName),
    sAMAccountName: stringValue(machineName + '$'), dNSHostName: stringValue(fqdn),
    servicePrincipalName: ['HOST/' + machineName, 'HOST/' + fqdn, 'RestrictedKrbHost/' + machineName, 'RestrictedKrbHost/' + fqdn].map(value => ({ type: 'string' as const, value })),
    userAccountControl: integerValue(4098), primaryGroupID: integerValue(515)
  };
  const spns = new Set(attributes.servicePrincipalName.map(v => v.value.toLowerCase()));
  const candidates = Object.values(replica.objects).filter(object => object.lifecycle === 'live' &&
    ((object.parentId === parent.id && object.rdnValue.toLowerCase() === machineName.toLowerCase()) ||
      object.attributes.sAMAccountName?.some(v => v.type === 'string' && v.value.toLowerCase() === (machineName + '$').toLowerCase()) ||
      object.attributes.dNSHostName?.some(v => v.type === 'string' && v.value.toLowerCase() === fqdn) ||
      object.attributes.servicePrincipalName?.some(v => v.type === 'string' && spns.has(v.value.toLowerCase()))));
  if (candidates.length > 1) return failure('DIRECTORY_OBJECT_EXISTS', 'Multiple Computer objects match this machine identity.');
  const existing = candidates[0];
  const primary = findPrimaryGroupByRid(replica, domain.domainSid, 515);
  const groupType = primary && groupTypeInfo(primary);
  if (!primary || !groupType || groupType.scope !== 'global' || !groupType.securityEnabled) {
    return failure('DIRECTORY_SCHEMA_VIOLATION', 'Domain Computers must be a live security-enabled Global Group.');
  }
  const allocator = { value: Math.max(0, ...Object.values(lab.runtimeState.directoryReplicas)
    .filter(r => r.domainControllerId === dc.id).map(r => r.highestCommittedUsn)) };
  let object: DirectoryObjectRecord;
  let reusedExistingAccount = false;
  if (existing) {
    const existingSam = existing.attributes.sAMAccountName?.find(v => v.type === 'string');
    const existingDns = existing.attributes.dNSHostName?.find(v => v.type === 'string');
    const existingUac = existing.attributes.userAccountControl?.find(v => v.type === 'integer');
    const metadata = replica.attributeReplicationMetadata[existing.id + ':unicodepwd'];
    if (!existing.objectClasses.includes('computer') || existing.parentId !== parent.id ||
      existing.rdnValue.toLowerCase() !== machineName.toLowerCase() ||
      existingSam?.value.toLowerCase() !== (machineName + '$').toLowerCase() ||
      existingDns?.value.toLowerCase() !== fqdn ||
      existingUac?.type !== 'integer' || (existingUac.value & 0x1000) === 0 || (existingUac.value & 2) === 0 ||
      existing.machineTrustRef || existing.credentialRef || !metadata) {
      return failure('DIRECTORY_OBJECT_EXISTS', 'A matching Computer object exists but is not a reusable disabled domain member account.');
    }
    const unique = validateUniqueDirectoryAttributes(lab.runtimeState.directoryReplicas, replica.partitionId, attributes, existing.id);
    if (unique) return { ok: false, error: unique };
    const usn = ++allocator.value;
    existing.attributes = { ...existing.attributes, ...attributes };
    existing.machineTrustRef = credential.dc;
    existing.modifiedAt = now;
    existing.usnChanged = usn;
    metadata.version += 1;
    metadata.originatingChangeTime = now;
    metadata.originatingInvocationId = replica.invocationId;
    metadata.originatingUsn = usn;
    metadata.localUsn = usn;
    object = existing;
    reusedExistingAccount = true;
  } else {
    const unique = validateUniqueDirectoryAttributes(lab.runtimeState.directoryReplicas, replica.partitionId, attributes);
    if (unique) return { ok: false, error: unique };
    const rid = domain.ridAllocation.nextRid;
    if (rid > (domain.ridAllocation.poolEnd || 0xffffffff)) return failure('DIRECTORY_RID_POOL_EXHAUSTED', 'The Domain RID pool is exhausted.');
    domain.ridAllocation.nextRid = rid + 1;
    object = addObject(replica, replica.partitionId, domain.domainSid, now, allocator,
      DIRECTORY_CLASS_CATALOG.computer.objectClasses, 'CN', machineName, parent, attributes,
      { objectSid: domain.domainSid + '-' + rid });
    object.machineTrustRef = credential.dc;
    replica.attributeReplicationMetadata[object.id + ':unicodepwd'] = {
      objectId: object.id, attributeName: 'unicodePwd', version: 1,
      originatingChangeTime: now, originatingInvocationId: replica.invocationId,
      originatingUsn: object.usnChanged, localUsn: object.usnChanged
    };
  }
  machine.domainMembership = { kind: 'account-provisioned', phase:'account-provisioned',
    secureChannelState:'not-established',domainId: domain.id,
    domainControllerId: dc.id, computerObjectId: object.id, computerName: machineName,
    preparedAt: now, machineTrustRef: credential.member };
  machine.revision += 1;
  synchronizeDirectoryUsn(lab, dc.id, allocator);
  lab.runtimeState.directoryRevision += 1;
  lab.metadata.runtimeRevision += 1;
  const event = appendDirectoryEvent(lab, machineId, correlationId, now, 'directory.domain-join.account-provisioned',
    { machineId, domainId: domain.id, computerObjectId: object.id, trustEstablished: false, reusedExistingAccount }, dc.id);
  event.actorSid = actorSid;
  return { ok: true, result: { computerObjectId: object.id }, directoryRevision: lab.runtimeState.directoryRevision };
}
function sameMachineTrustReference(a:MachineTrustReference|undefined,b:MachineTrustReference|undefined):boolean{
  return !!a&&!!b&&a.id===b.id&&a.pairId===b.pairId&&a.generation===b.generation&&
    a.endpoint===b.endpoint&&a.format===b.format;
}

// Internal transaction helper. The caller must have authenticated the existing
// secure channel and atomically rotated the encrypted member/DC vault pair.
export function disableDomainJoinMachineAccount(
  lab: LabRecord, machineId: string, expectedMemberReference: MachineTrustReference,
  expectedDcReference: MachineTrustReference, actorSid: string, correlationId: string, now: number
): DirectoryEngineResult<{ computerObjectId: string; userAccountControl: number; accountRetained: true }> {
  const machine = lab.runtimeState.machines[machineId], membership = machine?.domainMembership;
  if (!machine || !membership?.machineTrustRef) return failure('DIRECTORY_NOT_FOUND', 'The machine has no domain membership.');
  if (membership.phase !== 'joined' || membership.secureChannelState !== 'established') {
    return failure('DIRECTORY_REVISION_CONFLICT', 'Only a joined machine with an established secure channel can leave the Domain.');
  }
  if (!sameMachineTrustReference(membership.machineTrustRef, expectedMemberReference) ||
    expectedMemberReference.endpoint !== 'member' || expectedDcReference.endpoint !== 'dc' ||
    expectedMemberReference.pairId !== expectedDcReference.pairId ||
    expectedMemberReference.generation !== expectedDcReference.generation ||
    expectedMemberReference.id === expectedDcReference.id) {
    return failure('DIRECTORY_REVISION_CONFLICT', 'The member/DC machine-trust pair changed before Domain Leave.');
  }
  const domain = lab.runtimeState.domains[membership.domainId];
  const dc = lab.runtimeState.domainControllers[membership.domainControllerId];
  const replica = domain && dc && dc.domainId === domain.id
    ? Object.values(lab.runtimeState.directoryReplicas).find(value =>
      value.domainControllerId === dc.id && value.partitionId === domain.namingContextPartitionId && value.mode === 'writable')
    : undefined;
  const account = replica?.objects[membership.computerObjectId];
  if (!domain || !dc || !replica || !account || account.lifecycle !== 'live' || !account.objectClasses.includes('computer')) {
    return failure('DIRECTORY_NOT_FOUND', 'The joined Computer account or writable Domain NC is unavailable.');
  }
  if (!account.machineTrustRef || !sameMachineTrustReference(account.machineTrustRef, expectedDcReference) || account.credentialRef) {
    return failure('DIRECTORY_REVISION_CONFLICT', 'The Domain Computer account no longer matches the established machine-trust pair.');
  }
  const uac = account.attributes.userAccountControl?.find(value => value.type === 'integer');
  const metadata = replica.attributeReplicationMetadata[account.id + ':useraccountcontrol'];
  if (!uac || uac.type !== 'integer' || (uac.value & 0x1000) === 0 || (uac.value & 2) !== 0 || !metadata) {
    return failure('DIRECTORY_SCHEMA_VIOLATION', 'The Computer account is not an enabled workstation-trust account with replication metadata.');
  }
  const allocator = { value: Math.max(0, ...Object.values(lab.runtimeState.directoryReplicas)
    .filter(value => value.domainControllerId === dc.id).map(value => value.highestCommittedUsn)) };
  const usn = ++allocator.value;
  const disabledValue = uac.value | 2;
  account.attributes.userAccountControl = [{ type: 'integer', value: disabledValue }];
  account.modifiedAt = now;
  account.usnChanged = usn;
  metadata.version += 1;
  metadata.originatingChangeTime = now;
  metadata.originatingInvocationId = replica.invocationId;
  metadata.originatingUsn = usn;
  metadata.localUsn = usn;
  delete account.machineTrustRef;
  const departedComputerName = membership.computerName;
  delete machine.domainMembership;
  // Withdraw the member's dynamic A registration on domain leave.
  syncMemberDnsRegistration(lab, domain, machineId, departedComputerName);
  replica.highestCommittedUsn = usn;
  replica.revision += 1;
  synchronizeDirectoryUsn(lab, dc.id, allocator);
  machine.revision += 1;
  lab.runtimeState.directoryRevision += 1;
  lab.metadata.runtimeRevision += 1;
  const event = appendDirectoryEvent(lab, machineId, correlationId, now, 'directory.domain-leave.completed', {
    machineId, domainId: domain.id, computerObjectId: account.id,
    previousUserAccountControl: uac.value, userAccountControl: disabledValue,
    computerAccountDeleted: false, machineTrustInvalidated: true
  }, dc.id);
  event.actorSid = actorSid;
  return { ok: true, result: { computerObjectId: account.id, userAccountControl: disabledValue, accountRetained: true },
    directoryRevision: lab.runtimeState.directoryRevision };
}

export function rotateDomainJoinMachineTrust(
  lab:LabRecord,machineId:string,currentPair:MachineTrustPair,nextPair:MachineTrustPair,
  actorSid:string,correlationId:string,now:number
):DirectoryEngineResult<{computerObjectId:string}>{
  const machine=lab.runtimeState.machines[machineId],membership=machine?.domainMembership;
  if(!machine||!membership?.machineTrustRef)
    return failure('DIRECTORY_NOT_FOUND','The machine has no paired domain-join credential.');
  if((membership.phase??'account-provisioned')==='account-provisioned')
    return failure('DIRECTORY_NOT_AUTHORIZED','The Computer account must be enabled before its machine password can rotate.');
  if(currentPair.member.endpoint!=='member'||currentPair.dc.endpoint!=='dc'||
    currentPair.member.pairId!==currentPair.dc.pairId||
    currentPair.member.generation!==currentPair.dc.generation||
    !sameMachineTrustReference(membership.machineTrustRef,currentPair.member))
    return failure('DIRECTORY_REVISION_CONFLICT','The member machine-trust reference changed before password rotation.');
  if(nextPair.member.endpoint!=='member'||nextPair.dc.endpoint!=='dc'||
    nextPair.member.pairId!==nextPair.dc.pairId||nextPair.member.generation!==nextPair.dc.generation||
    nextPair.member.pairId===currentPair.member.pairId||
    nextPair.member.generation!==currentPair.member.generation+1||
    nextPair.dc.generation!==currentPair.dc.generation+1||
    nextPair.member.format!=='utf16le-machine-password'||nextPair.dc.format!=='utf16le-machine-password')
    return failure('DIRECTORY_SCHEMA_VIOLATION','The replacement machine-trust generation is invalid.');
  const domain=lab.runtimeState.domains[membership.domainId];
  const dc=lab.runtimeState.domainControllers[membership.domainControllerId];
  const replica=domain&&dc&&dc.domainId===domain.id?Object.values(lab.runtimeState.directoryReplicas).find(r=>
    r.domainControllerId===dc.id&&r.partitionId===domain.namingContextPartitionId&&r.mode==='writable'):undefined;
  const account=replica?.objects[membership.computerObjectId];
  if(!domain||!dc||!replica||!account||account.lifecycle!=='live'||!account.objectClasses.includes('computer'))
    return failure('DIRECTORY_NOT_FOUND','The prepared Computer account or writable Domain NC is unavailable.');
  if(!sameMachineTrustReference(account.machineTrustRef,currentPair.dc))
    return failure('DIRECTORY_REVISION_CONFLICT','The DC machine-trust reference changed before password rotation.');
  const uac=account.attributes.userAccountControl?.find(value=>value.type==='integer');
  if(!uac||uac.type!=='integer'||(uac.value&2)!==0)
    return failure('DIRECTORY_NOT_AUTHORIZED','The Computer account must be enabled before its machine password can rotate.');
  const metadataKey=account.id+':unicodepwd';
  const metadata=replica.attributeReplicationMetadata[metadataKey];
  if(!metadata)return failure('DIRECTORY_SCHEMA_VIOLATION','The unicodePwd replication metadata is missing.');
  const allocator={value:Math.max(0,...Object.values(lab.runtimeState.directoryReplicas)
    .filter(value=>value.domainControllerId===dc.id).map(value=>value.highestCommittedUsn))};
  const usn=++allocator.value;
  account.machineTrustRef=nextPair.dc;
  membership.machineTrustRef=nextPair.member;
  membership.phase='account-enabled';
  membership.secureChannelState='not-established';
  account.modifiedAt=now;
  account.usnChanged=usn;
  metadata.version+=1;
  metadata.originatingChangeTime=now;
  metadata.originatingInvocationId=replica.invocationId;
  metadata.originatingUsn=usn;
  metadata.localUsn=usn;
  replica.highestCommittedUsn=usn;
  replica.revision+=1;
  synchronizeDirectoryUsn(lab,dc.id,allocator);
  machine.revision+=1;
  lab.runtimeState.directoryRevision+=1;
  lab.metadata.runtimeRevision+=1;
  const event=appendDirectoryEvent(lab,machineId,correlationId,now,'directory.domain-join.machine-password-rotated',{
    machineId,domainId:domain.id,computerObjectId:account.id,trustGeneration:nextPair.dc.generation
  },dc.id);
  event.actorSid=actorSid;
  return {ok:true,result:{computerObjectId:account.id},directoryRevision:lab.runtimeState.directoryRevision};
}

// The member must first receive a disabled Computer object. Enabling it is a
// separate authorized directory mutation, not an incidental side effect of
// object creation or a test fixture edit.
export function enableDomainJoinMachineAccount(
  lab:LabRecord,machineId:string,expectedMemberReference:MachineTrustReference,
  actorSid:string,correlationId:string,now:number
):DirectoryEngineResult<{computerObjectId:string;userAccountControl:number}>{
  const machine=lab.runtimeState.machines[machineId],membership=machine?.domainMembership;
  if(!machine||!membership?.machineTrustRef)
    return failure('DIRECTORY_NOT_FOUND','The machine has no prepared domain account.');
  if((membership.phase??'account-provisioned')!=='account-provisioned')
    return failure('DIRECTORY_REVISION_CONFLICT','The machine account is not awaiting enablement.');
  if(!sameMachineTrustReference(membership.machineTrustRef,expectedMemberReference)||
    expectedMemberReference.endpoint!=='member')
    return failure('DIRECTORY_REVISION_CONFLICT','The member trust reference changed before account enablement.');
  const domain=lab.runtimeState.domains[membership.domainId];
  const dc=lab.runtimeState.domainControllers[membership.domainControllerId];
  const replica=domain&&dc&&dc.domainId===domain.id?Object.values(lab.runtimeState.directoryReplicas).find(r=>
    r.domainControllerId===dc.id&&r.partitionId===domain.namingContextPartitionId&&r.mode==='writable'):undefined;
  const account=replica?.objects[membership.computerObjectId];
  if(!domain||!dc||!replica||!account||account.lifecycle!=='live'||!account.objectClasses.includes('computer'))
    return failure('DIRECTORY_NOT_FOUND','The prepared Computer account or writable Domain NC is unavailable.');
  const dcReference=account.machineTrustRef;
  if(!dcReference||dcReference.endpoint!=='dc'||dcReference.pairId!==expectedMemberReference.pairId||
    dcReference.generation!==expectedMemberReference.generation||dcReference.id===expectedMemberReference.id||
    account.credentialRef)
    return failure('DIRECTORY_SCHEMA_VIOLATION','The member and DC machine-trust references are not a valid pair.');
  const uac=account.attributes.userAccountControl?.find(value=>value.type==='integer');
  if(!uac||uac.type!=='integer'||(uac.value&0x1000)===0||(uac.value&2)===0)
    return failure('DIRECTORY_SCHEMA_VIOLATION','The Computer account is not in the expected disabled workstation-trust state.');
  const metadataKey=account.id+':useraccountcontrol';
  const metadata=replica.attributeReplicationMetadata[metadataKey];
  if(!metadata)return failure('DIRECTORY_SCHEMA_VIOLATION','The userAccountControl replication metadata is missing.');
  const allocator={value:Math.max(0,...Object.values(lab.runtimeState.directoryReplicas)
    .filter(value=>value.domainControllerId===dc.id).map(value=>value.highestCommittedUsn))};
  const usn=++allocator.value;
  const enabledValue=uac.value&~2;
  account.attributes.userAccountControl=[{type:'integer',value:enabledValue}];
  account.modifiedAt=now;
  account.usnChanged=usn;
  metadata.version+=1;
  metadata.originatingChangeTime=now;
  metadata.originatingInvocationId=replica.invocationId;
  metadata.originatingUsn=usn;
  metadata.localUsn=usn;
  membership.phase='account-enabled';
  membership.secureChannelState='not-established';
  replica.highestCommittedUsn=usn;
  replica.revision+=1;
  synchronizeDirectoryUsn(lab,dc.id,allocator);
  machine.revision+=1;
  lab.runtimeState.directoryRevision+=1;
  lab.metadata.runtimeRevision+=1;
  const event=appendDirectoryEvent(lab,machineId,correlationId,now,'directory.domain-join.account-enabled',{
    machineId,domainId:domain.id,computerObjectId:account.id,
    previousUserAccountControl:uac.value,userAccountControl:enabledValue
  },dc.id);
  event.actorSid=actorSid;
  return {ok:true,result:{computerObjectId:account.id,userAccountControl:enabledValue},
    directoryRevision:lab.runtimeState.directoryRevision};
}

// Called only after the Host has verified mutual Netlogon authentication and
// both GetCapabilities authenticators. A new machine password invalidates
// this state and requires the channel to be established again.
export function markDomainJoinSecureChannelEstablished(
  lab:LabRecord,machineId:string,expectedMemberReference:MachineTrustReference,
  correlationId:string,now:number
):DirectoryEngineResult<{computerObjectId:string}>{
  const machine=lab.runtimeState.machines[machineId],membership=machine?.domainMembership;
  if(!machine||!membership?.machineTrustRef)
    return failure('DIRECTORY_NOT_FOUND','The machine has no prepared domain account.');
  if((membership.phase??'account-provisioned')==='account-provisioned')
    return failure('DIRECTORY_NOT_AUTHORIZED','A disabled Computer account cannot establish a machine secure channel.');
  if(!sameMachineTrustReference(membership.machineTrustRef,expectedMemberReference)||
    expectedMemberReference.endpoint!=='member')
    return failure('DIRECTORY_REVISION_CONFLICT','The machine-trust generation changed during secure-channel establishment.');
  const domain=lab.runtimeState.domains[membership.domainId];
  const dc=lab.runtimeState.domainControllers[membership.domainControllerId];
  const replica=domain&&dc&&dc.domainId===domain.id?Object.values(lab.runtimeState.directoryReplicas).find(r=>
    r.domainControllerId===dc.id&&r.partitionId===domain.namingContextPartitionId&&r.mode==='writable'):undefined;
  const account=replica?.objects[membership.computerObjectId];
  const dcReference=account?.machineTrustRef;
  const uac=account?.attributes.userAccountControl?.find(value=>value.type==='integer');
  if(!domain||!dc||!replica||!account||account.lifecycle!=='live'||!account.objectClasses.includes('computer')||
    !dcReference||dcReference.endpoint!=='dc'||dcReference.pairId!==expectedMemberReference.pairId||
    dcReference.generation!==expectedMemberReference.generation||!uac||uac.type!=='integer'||(uac.value&2)!==0)
    return failure('DIRECTORY_REVISION_CONFLICT','The enabled Computer account no longer matches the authenticated machine trust.');
  if(membership.phase==='joined'&&membership.secureChannelState==='established')
    return {ok:true,result:{computerObjectId:account.id},directoryRevision:lab.runtimeState.directoryRevision};
  if(membership.phase!=='account-enabled')
    return failure('DIRECTORY_REVISION_CONFLICT','The membership lifecycle is not ready to establish its secure channel.');
  membership.phase='joined';
  membership.secureChannelState='established';
  // Dynamic DNS registration: publish the member A record in the
  // AD-integrated zone now that the secure channel is established.
  syncMemberDnsRegistration(lab,domain,machineId);
  machine.revision+=1;
  lab.runtimeState.directoryRevision+=1;
  lab.metadata.runtimeRevision+=1;
  const event=appendDirectoryEvent(lab,machineId,correlationId,now,'directory.domain-join.secure-channel-established',{
    machineId,domainId:domain.id,computerObjectId:account.id,trustGeneration:expectedMemberReference.generation
  },dc.id);
  event.actorSid=account.objectSid??'S-1-5-18';
  return {ok:true,result:{computerObjectId:account.id},directoryRevision:lab.runtimeState.directoryRevision};
}
