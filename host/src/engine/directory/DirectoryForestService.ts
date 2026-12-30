import { registerControllerShares } from '../protocol/SmbShareRegistry';
import type {
  DirectoryObjectRecord,
  DirectoryPartitionState,
  DirectoryReplicaState,
  DomainControllerState,
  DomainState,
  ForestState,
  LabRecord,
  MachineCapabilitySnapshot,
  SecretRef,
  SysvolReplicaState
} from "../../types";
import type { DirectoryEngineRequest } from "./schemas";
import { DirectoryAccessMask } from "./access-check";
import { DIRECTORY_CLASS_CATALOG } from "./schema-catalog";
import { isDirectoryAuthContextCurrent } from "./session-validation";
import { findPrimaryGroupByRid } from "./DirectoryGroups";
import { normalizeDomainDnsName, normalizeNetbiosName, preflightChildDomain } from "./DirectoryDomain";
import { booleanValue, integerValue, stringValue, validateUniqueDirectoryAttributes } from "./DirectoryObjects";
import { applyDirectoryReplicaChanges } from "./DirectoryReplication";
import { failure, type DirectoryEngineError, type DirectoryEngineResult } from "./DirectoryResult";
import { registerDirectoryDns } from "./DirectoryDnsRegistrationService";
import {
  addDefaultGpoApplyAce, addDeletedObjectsContainer, addGroup, addLinkedValue, addObject, addUser,
  appendDirectoryEvent, checkDirectoryObjectAccess, collectDirectorySubtree, createDomainSid, createReplica,
  CROSS_REF_CONTAINER_CLASS_GUID, DO_GARBAGE_COLLECTION_RIGHT_GUID, DS_BEHAVIOR_WIN2008R2,
  encodeBase64, findDirectoryWriter, FOREST_OPTIONAL_FEATURE, isRecycleBinEnabled, makeId,
  MANAGE_OPTIONAL_FEATURES_RIGHT_GUID, NTDS_DSA_CLASS_GUID, purgeDirectoryObject,
  RECYCLE_BIN_OPTIONAL_FEATURE_GUID, recordDirectoryAttributeReplicationChange, recordObjectReplicationChange,
  synchronizeDirectoryUsn, transformDeletedObjectToRecycledObject, updateDirectorySubtreeDns,
  createDirectoryAccessHelpers, isIpv4Address, preflightFailure, REANIMATE_TOMBSTONES_RIGHT_GUID,
  type DirectoryExecutionContext
} from "./DirectoryCore";

function writablePartitionsForDomain(
  lab: LabRecord, forest: ForestState, domain: DomainState
): DirectoryPartitionState[] {
  const core = [forest.schemaPartitionId, forest.configurationPartitionId, domain.namingContextPartitionId]
    .map(id => lab.runtimeState.directoryPartitions[id])
    .filter((partition): partition is DirectoryPartitionState => !!partition);
  const application = Object.values(lab.runtimeState.directoryPartitions)
    .filter(partition => partition.forestId === forest.id
      && partition.kind === 'application'
      && (!partition.domainId || partition.domainId === domain.id))
    .sort((a, b) => a.id.localeCompare(b.id));
  return [...core, ...application];
}

function preflightAdditionalDcJoin(
  lab: LabRecord,
  targetMachineId: string,
  targetRuntimeId: string,
  sourceDcId: string,
  requestedSiteId: string | undefined,
  now: number
): DirectoryEngineResult<unknown> {
  const targetPreflight = preflightFailure(lab, targetMachineId, targetRuntimeId, now);
  if (targetPreflight) return { ok: false, error: targetPreflight };
  if (Object.values(lab.runtimeState.domainControllers).some(dc => dc.machineId === targetMachineId)) {
    return failure('DIRECTORY_DC_ALREADY_EXISTS', 'This Machine is already registered as a Domain Controller.');
  }

  const target = lab.runtimeState.machines[targetMachineId];
  const membership = target?.domainMembership;
  if (!membership || membership.phase !== 'joined' || membership.secureChannelState !== 'established'
    || membership.machineTrustRef?.endpoint !== 'member') {
    return failure('DIRECTORY_DOMAIN_MEMBERSHIP_REQUIRED',
      'Promoting an additional Domain Controller requires an already joined member with an established machine Secure Channel.');
  }
  const domain = lab.runtimeState.domains[membership.domainId];
  const forest = domain && lab.runtimeState.forests[domain.forestId];
  const sourceDc = lab.runtimeState.domainControllers[sourceDcId];
  if (!domain || !forest || !sourceDc || sourceDc.domainId !== domain.id
    || membership.domainControllerId !== sourceDc.id) {
    return failure('DIRECTORY_DC_NOT_FOUND', 'The selected source Domain Controller does not match the member machine Domain membership.');
  }

  const sourceMachine = lab.runtimeState.machines[sourceDc.machineId];
  const sourceFacts = lab.runtimeState.machineCapabilities[sourceDc.machineId];
  if (!sourceMachine || sourceMachine.powerState !== 'running' || sourceMachine.bootState !== 'ready'
    || sourceDc.promotionState !== 'active' || sourceDc.ntdsServiceState !== 'running'
    || !sourceFacts || now - sourceFacts.capturedAt > 5 * 60_000
    || !sourceFacts.installedRoles.includes('AD-Domain-Services')
    || sourceFacts.windowsServices.NTDS !== 'running'
    || sourceFacts.windowsServices.Netlogon !== 'running'
    || sourceFacts.windowsServices.Kdc !== 'running') {
    return failure('DIRECTORY_DC_SOURCE_UNAVAILABLE',
      'The source Domain Controller must be active, fresh and serving NTDS, Netlogon and KDC.');
  }

  const sourceNetwork = lab.runtimeState.machineNetworks[sourceDc.machineId];
  const sourceAddresses = sourceNetwork ? Object.values(sourceNetwork.interfaces)
    .filter(nic => nic.adminState === 'up')
    .flatMap(nic => nic.addresses
      .filter(address => address.origin === 'static' && isIpv4Address(address.address))
      .map(address => address.address)) : [];
  const sourceIpv4 = [...new Set(sourceAddresses)];
  if (!sourceIpv4.length) {
    return failure('DIRECTORY_DC_SOURCE_UNAVAILABLE', 'The source Domain Controller has no active static IPv4 address.');
  }

  const targetNetwork = lab.runtimeState.machineNetworks[targetMachineId];
  const targetNics = targetNetwork ? Object.values(targetNetwork.interfaces)
    .filter(nic => nic.adminState === 'up') : [];
  const targetAddresses = [...new Set(targetNics.flatMap(nic => nic.addresses
    .filter(address => address.origin === 'static' && isIpv4Address(address.address))
    .map(address => address.address)))];
  if (!targetAddresses.length) {
    return failure('DIRECTORY_NETWORK_NOT_READY', 'The additional Domain Controller requires an active NIC with a static IPv4 address.');
  }
  const configuredDnsServers = new Set(targetNics.flatMap(nic => nic.dnsServers));
  const selectedDnsServer = sourceIpv4.find(address => configuredDnsServers.has(address));
  if (!selectedDnsServer) {
    return failure('DIRECTORY_DNS_NOT_CONFIGURED',
      'The joined member must use an active source Domain Controller IPv4 address as a DNS resolver before promotion.');
  }

  const domainReplica = Object.values(lab.runtimeState.directoryReplicas).find(replica =>
    replica.domainControllerId === sourceDc.id
      && replica.partitionId === domain.namingContextPartitionId && replica.mode === 'writable');
  if (!domainReplica) {
    return failure('DIRECTORY_REPLICA_UNAVAILABLE', 'The source writable Domain Naming Context is unavailable.');
  }
  const account = domainReplica.objects[membership.computerObjectId];
  const accountString = (name: string): string | undefined => {
    const key = Object.keys(account?.attributes || {}).find(value => value.toLowerCase() === name.toLowerCase());
    const value = key ? account.attributes[key].find(item => item.type === 'string') : undefined;
    return value?.type === 'string' ? value.value : undefined;
  };
  const accountInteger = (name: string): number | undefined => {
    const key = Object.keys(account?.attributes || {}).find(value => value.toLowerCase() === name.toLowerCase());
    const value = key ? account.attributes[key].find(item => item.type === 'integer') : undefined;
    return value?.type === 'integer' ? value.value : undefined;
  };
  const computerName = membership.computerName?.trim().toUpperCase() || '';
  const fqdn = computerName.toLowerCase() + '.' + domain.dnsName.toLowerCase();
  const samAccountName = computerName + String.fromCharCode(36);
  const accountUac = accountInteger('userAccountControl');
  if (!computerName || !/^[A-Z0-9](?:[A-Z0-9-]{0,13}[A-Z0-9])?$/.test(computerName)
    || !account || account.lifecycle !== 'live' || !account.objectClasses.includes('computer')
    || account.objectSid == null || account.id !== membership.computerObjectId
    || accountString('sAMAccountName')?.toLowerCase() !== samAccountName.toLowerCase()
    || accountString('dNSHostName')?.toLowerCase() !== fqdn
    || accountUac == null || (accountUac & 0x1000) === 0 || (accountUac & 0x2) !== 0
    || accountInteger('primaryGroupID') !== 515
    || account.machineTrustRef?.endpoint !== 'dc'
    || membership.machineTrustRef.pairId !== account.machineTrustRef.pairId
    || membership.machineTrustRef.generation !== account.machineTrustRef.generation
    || membership.machineTrustRef.format !== account.machineTrustRef.format) {
    return failure('DIRECTORY_DC_ACCOUNT_MISMATCH',
      'The joined Computer account, enabled workstation trust and member/DC machine-trust generation do not agree.');
  }

  const conflictingAccount = Object.values(domainReplica.objects).some(object => {
    if (object.id === account.id || object.lifecycle !== 'live' || !object.objectClasses.includes('computer')) return false;
    const samKey = Object.keys(object.attributes).find(value => value.toLowerCase() === 'samaccountname');
    const sam = samKey ? object.attributes[samKey].find(value => value.type === 'string') : undefined;
    return sam?.type === 'string' && sam.value.toLowerCase() === samAccountName.toLowerCase();
  });
  if (conflictingAccount) {
    return failure('DIRECTORY_DC_ACCOUNT_MISMATCH', 'Another live Computer account already uses this machine SAM account name.');
  }

  const configurationReplica = Object.values(lab.runtimeState.directoryReplicas).find(replica =>
    replica.domainControllerId === sourceDc.id
      && replica.partitionId === forest.configurationPartitionId && replica.mode === 'writable');
  const siteId = requestedSiteId || sourceDc.siteId;
  const site = siteId && configurationReplica?.objects[siteId];
  if (!configurationReplica || !site || site.lifecycle !== 'live' || !site.objectClasses.includes('site')) {
    return failure('DIRECTORY_SITE_NOT_FOUND', 'The selected Active Directory Site does not exist on the source Configuration Naming Context.');
  }

  const forestPartitions = writablePartitionsForDomain(lab, forest, domain);
  const replicationPlan = forestPartitions.map(partition => {
    const replica = Object.values(lab.runtimeState.directoryReplicas).find(item =>
      item.domainControllerId === sourceDc.id && item.partitionId === partition.id && item.mode === 'writable');
    return replica ? {
      partitionId: partition.id,
      kind: partition.kind,
      namingContextDn: partition.namingContextDn,
      sourceReplicaId: replica.id,
      sourceUsn: replica.highestCommittedUsn
    } : null;
  });
  if (forestPartitions.length < 3 || replicationPlan.some(item => item === null)) {
    return failure('DIRECTORY_REPLICA_UNAVAILABLE',
      'The source Domain Controller must have writable Schema, Configuration and its own Domain Naming Context.');
  }
  if (!lab.runtimeState.sysvolReplicas[sourceDc.id]) {
    return failure('DIRECTORY_REPLICA_UNAVAILABLE', 'The source Domain Controller has no SYSVOL replica to seed the additional DC.');
  }

  return {
    ok: true,
    result: {
      mode: 'promote-additional-dc',
      forest,
      domain,
      sourceDomainController: {
        id: sourceDc.id, machineId: sourceDc.machineId,
        siteId: sourceDc.siteId, isGlobalCatalog: sourceDc.isGlobalCatalog
      },
      targetMachine: {
        machineId: targetMachineId, computerName, fqdn,
        addresses: targetAddresses, selectedDnsServer
      },
      computerAccount: {
        objectId: account.id, objectSid: account.objectSid,
        distinguishedName: account.distinguishedName,
        userAccountControl: accountUac, machineTrustGeneration: membership.machineTrustRef.generation
      },
      site: { id: site.id, name: site.rdnValue },
      replicationPlan
    },
    directoryRevision: lab.runtimeState.directoryRevision
  };
}

function cloneDirectoryReplicaForDc(
  source: DirectoryReplicaState,
  targetDcId: string,
  targetInvocationId: string,
  allocator: { value: number }
): DirectoryReplicaState {
  const replica = structuredClone(source);
  replica.id = makeId('directory-replica');
  replica.domainControllerId = targetDcId;
  replica.invocationId = targetInvocationId;
  replica.mode = 'writable';
  replica.revision = 0;
  replica.upToDatenessVector = {
    ...source.upToDatenessVector,
    [source.invocationId]: source.highestCommittedUsn
  };

  for (const object of Object.values(replica.objects)) {
    object.usnCreated = ++allocator.value;
    for (const metadata of Object.values(replica.attributeReplicationMetadata)) {
      if (metadata.objectId === object.id) metadata.localUsn = ++allocator.value;
    }
    const objectMetadata = replica.objectReplicationMetadata[object.id];
    if (objectMetadata) objectMetadata.localUsn = ++allocator.value;
    object.usnChanged = allocator.value;
  }
  for (const link of Object.values(replica.linkedValues)) link.localUsn = ++allocator.value;
  for (const link of Object.values(replica.deletedLinkedValues)) link.localUsn = ++allocator.value;
  replica.highestCommittedUsn = allocator.value;
  replica.upToDatenessVector[targetInvocationId] = allocator.value;
  return replica;
}

function promoteAdditionalDc(
  lab: LabRecord,
  targetMachineId: string,
  targetRuntimeId: string,
  sourceDcId: string,
  requestedSiteId: string | undefined,
  expectedRevision: number,
  dsrmSecretRef: SecretRef,
  now: number,
  correlationId: string
): DirectoryEngineResult<unknown> {
  if (lab.runtimeState.directoryRevision !== expectedRevision) {
    return failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed after the additional DC promotion preflight.');
  }
  const preflight = preflightAdditionalDcJoin(
    lab, targetMachineId, targetRuntimeId, sourceDcId, requestedSiteId, now
  );
  if (!preflight.ok) return preflight;

  const target = lab.runtimeState.machines[targetMachineId];
  const membership = target?.domainMembership;
  if (!target || !membership || !membership.computerName || !membership.machineTrustRef) {
    return failure('DIRECTORY_DOMAIN_MEMBERSHIP_REQUIRED', 'The target machine no longer has a valid joined Domain membership.');
  }
  const domain = lab.runtimeState.domains[membership.domainId];
  const forest = domain && lab.runtimeState.forests[domain.forestId];
  const sourceDc = lab.runtimeState.domainControllers[sourceDcId];
  if (!domain || !forest || !sourceDc) {
    return failure('DIRECTORY_DC_SOURCE_UNAVAILABLE', 'The source Domain Controller or Forest is no longer available.');
  }

  const targetDcId = 'dc-' + targetMachineId;
  if (lab.runtimeState.domainControllers[targetDcId]
    || Object.values(lab.runtimeState.domainControllers).some(dc => dc.machineId === targetMachineId)) {
    return failure('DIRECTORY_DC_ALREADY_EXISTS', 'The target Machine already has a Domain Controller record.');
  }

  const sourceReplicas = Object.values(lab.runtimeState.directoryReplicas)
    .filter(replica => replica.domainControllerId === sourceDc.id);
  const forestPartitions = writablePartitionsForDomain(lab, forest, domain);
  if (forestPartitions.length < 3 || forestPartitions.some(partition =>
    sourceReplicas.filter(replica => replica.partitionId === partition.id && replica.mode === 'writable').length !== 1)) {
    return failure('DIRECTORY_REPLICA_UNAVAILABLE',
      'The source DC must host writable Schema, Configuration, its own Domain NC and eligible application NC replicas.');
  }

  const sourceConfigurationReplica = sourceReplicas.find(replica =>
    replica.partitionId === forest.configurationPartitionId && replica.mode === 'writable');
  const sourceDomainReplica = sourceReplicas.find(replica =>
    replica.partitionId === domain.namingContextPartitionId && replica.mode === 'writable');
  const configurationPartition = lab.runtimeState.directoryPartitions[forest.configurationPartitionId];
  const domainPartition = lab.runtimeState.directoryPartitions[domain.namingContextPartitionId];
  if (!sourceConfigurationReplica || !sourceDomainReplica || !configurationPartition || !domainPartition) {
    return failure('DIRECTORY_REPLICA_UNAVAILABLE', 'The source Configuration or Domain Naming Context replica is unavailable.');
  }

  const siteId = requestedSiteId || sourceDc.siteId;
  const site = siteId ? sourceConfigurationReplica.objects[siteId] : undefined;
  const servers = site && Object.values(sourceConfigurationReplica.objects).find(object =>
    object.lifecycle === 'live' && object.parentId === site.id
      && object.rdnValue.toLowerCase() === 'servers' && object.objectClasses.includes('container'));
  if (!site || site.lifecycle !== 'live' || !servers) {
    return failure('DIRECTORY_SITE_NOT_FOUND', 'The target Active Directory Site has no Servers container.');
  }

  const computer = sourceDomainReplica.objects[membership.computerObjectId];
  const domainControllersOu = Object.values(sourceDomainReplica.objects).find(object =>
    object.lifecycle === 'live' && object.rdnValue.toLowerCase() === 'domain controllers'
      && object.objectClasses.includes('organizationalUnit'));
  const domainControllersGroup = findPrimaryGroupByRid(sourceDomainReplica, domain.domainSid, 516);
  if (!computer || !domainControllersOu || !domainControllersGroup) {
    return failure('DIRECTORY_DC_ACCOUNT_MISMATCH', 'The target Computer, Domain Controllers OU or Domain Controllers group is unavailable.');
  }
  if (Object.values(sourceConfigurationReplica.objects).some(object =>
    object.lifecycle === 'live' && object.parentId === servers.id
      && object.rdnValue.toLowerCase() === membership.computerName!.toLowerCase())) {
    return failure('DIRECTORY_OBJECT_EXISTS', 'The target Server object already exists in the selected Site.');
  }

  const computerName = membership.computerName.toUpperCase();
  const fqdn = computerName.toLowerCase() + '.' + domain.dnsName.toLowerCase();
  const sourceAllocator = {
    value: Math.max(0, ...sourceReplicas.map(replica => replica.highestCommittedUsn))
  };

  const subtree = collectDirectorySubtree(sourceDomainReplica, computer.id);
  updateDirectorySubtreeDns(sourceDomainReplica, subtree, computer, domainControllersOu, null, sourceAllocator, now);

  const server = addObject(sourceConfigurationReplica, configurationPartition.id, domain.domainSid,
    now, sourceAllocator, ['top', 'server'], 'CN', computerName, servers, {
      name: stringValue(computerName),
      serverReference: stringValue(computer.distinguishedName)
    });
  const ntdsSettings = addObject(sourceConfigurationReplica, configurationPartition.id, domain.domainSid,
    now, sourceAllocator, ['top', 'nTDSDSA'], 'CN', 'NTDS Settings', server, {
      options: integerValue(0)
    });

  const servicePrincipalNames = [
    'HOST/' + computerName,
    'HOST/' + fqdn,
    'RestrictedKrbHost/' + computerName,
    'RestrictedKrbHost/' + fqdn,
    'LDAP/' + computerName,
    'LDAP/' + fqdn,
    'LDAP/' + ntdsSettings.objectGuid.toLowerCase() + '._msdcs.' + domain.dnsName.toLowerCase(),
    'GC/' + fqdn,
    'E3514235-4B06-11D1-AB04-00C04FC2DCD2/' + ntdsSettings.objectGuid.toLowerCase()
      + '/' + domain.domainGuid.toLowerCase()
  ].map(value => ({ type: 'string' as const, value }));
  const uniqueError = validateUniqueDirectoryAttributes(lab.runtimeState.directoryReplicas, domainPartition.id, {
    servicePrincipalName: servicePrincipalNames
  }, computer.id);
  if (uniqueError) return { ok: false, error: uniqueError };

  computer.attributes.userAccountControl = integerValue(8192);
  computer.attributes.primaryGroupID = integerValue(516);
  computer.attributes.servicePrincipalName = servicePrincipalNames;
  computer.modifiedAt = now;
  computer.usnChanged = ++sourceAllocator.value;
  recordObjectReplicationChange(sourceDomainReplica, computer, now, computer.usnChanged);
  for (const attributeName of ['userAccountControl', 'primaryGroupID', 'servicePrincipalName']) {
    const key = computer.id + ':' + attributeName.toLowerCase();
    const metadata = sourceDomainReplica.attributeReplicationMetadata[key];
    if (!metadata) {
      return failure('DIRECTORY_REPLICA_UNAVAILABLE', 'The source Computer is missing ' + attributeName + ' replication metadata.');
    }
    metadata.version += 1;
    metadata.originatingChangeTime = now;
    metadata.originatingInvocationId = sourceDomainReplica.invocationId;
    metadata.originatingUsn = computer.usnChanged;
    metadata.localUsn = computer.usnChanged;
  }

  addLinkedValue(sourceDomainReplica, domainPartition.id, sourceDomainReplica.invocationId,
    sourceAllocator, domainControllersGroup.id, computer.id, 'member', {}, now);
  synchronizeDirectoryUsn(lab, sourceDc.id, sourceAllocator);

  // Seed the new DC from the post-promotion source state. Object GUIDs, SIDs,
  // linked-value origins and originating attribute metadata remain stable;
  // local USNs and the new invocation ID are independent.
  const targetInvocationId = crypto.randomUUID();
  const targetAllocator = { value: 0 };
  const replicasByPartition = new Map<string, DirectoryReplicaState>();
  for (const partition of forestPartitions) {
    const source = sourceReplicas.find(replica =>
      replica.partitionId === partition.id && replica.mode === 'writable');
    if (!source) return failure('DIRECTORY_REPLICA_UNAVAILABLE', 'A required source Naming Context replica disappeared.');
    replicasByPartition.set(partition.id,
      cloneDirectoryReplicaForDc(source, targetDcId, targetInvocationId, targetAllocator));
  }
  for (const replica of replicasByPartition.values()) {
    replica.highestCommittedUsn = targetAllocator.value;
    replica.upToDatenessVector[targetInvocationId] = targetAllocator.value;
    replica.revision += 1;
  }

  const sysvolSource = lab.runtimeState.sysvolReplicas[sourceDc.id];
  if (!sysvolSource) return failure('DIRECTORY_REPLICA_UNAVAILABLE', 'The source SYSVOL replica is unavailable.');
  const sysvolReplica = structuredClone(sysvolSource);
  sysvolReplica.domainControllerId = targetDcId;

  const dc: DomainControllerState = {
    id: targetDcId,
    machineId: targetMachineId,
    domainId: domain.id,
    serverObjectId: server.id,
    ntdsSettingsObjectId: ntdsSettings.id,
    dsrmSecretRef,
    siteId: site.id,
    isGlobalCatalog: true,
    promotionState: 'provisioning',
    ntdsServiceState: 'stopped'
  };

  for (const replica of replicasByPartition.values()) {
    lab.runtimeState.directoryReplicas[replica.id] = replica;
  }
  lab.runtimeState.sysvolReplicas[targetDcId] = sysvolReplica;
  lab.runtimeState.domainControllers[targetDcId] = dc;
  registerControllerShares(lab.runtimeState, dc);
  target.revision += 1;
  lab.runtimeState.directoryRevision += 1;
  lab.metadata.runtimeRevision += 1;
  appendDirectoryEvent(lab, targetMachineId, correlationId, now, 'directory.dc.provisioning', {
    domainControllerId: targetDcId,
    sourceDomainControllerId: sourceDc.id,
    machineId: targetMachineId,
    computerObjectId: computer.id,
    serverObjectId: server.id,
    ntdsSettingsObjectId: ntdsSettings.id,
    namingContexts: forestPartitions.map(partition => partition.namingContextDn),
    invocationId: targetInvocationId,
    ntdsServiceState: 'stopped'
  }, targetDcId);

  return {
    ok: true,
    result: {
      domainController: dc,
      computerAccount: {
        objectId: computer.id,
        distinguishedName: computer.distinguishedName,
        objectSid: computer.objectSid,
        userAccountControl: 8192,
        primaryGroupID: 516,
        servicePrincipalNames: servicePrincipalNames.map(value => value.value)
      },
      server,
      ntdsSettings,
      replicas: [...replicasByPartition.values()].map(replica => ({
        id: replica.id, partitionId: replica.partitionId, mode: replica.mode,
        invocationId: replica.invocationId, highestCommittedUsn: replica.highestCommittedUsn,
        upToDatenessVector: replica.upToDatenessVector
      })),
      sysvolVersion: sysvolReplica.version
    },
    directoryRevision: lab.runtimeState.directoryRevision
  };
}

/** AD DS storage folder chosen at promotion; trailing separators trimmed. */
function normalizeFolderPath(value: string | undefined, fallback: string): string {
  const trimmed = String(value || '').trim().replace(/\\+$/, '');
  return trimmed.length >= 3 ? trimmed : fallback;
}

function createForest(
  lab: LabRecord,
  callerMachineId: string,
  runtimeId: string,
  request: Extract<DirectoryEngineRequest, { operation: 'forest.bootstrap' }>['arguments'],
  dsrmSecretRef: SecretRef,
  now: number,
  correlationId: string
): DirectoryEngineResult<unknown> {
  const preflight = preflightFailure(lab, callerMachineId, runtimeId, now);
  if (preflight) return { ok: false, error: preflight };
  if (Object.keys(lab.runtimeState.forests).length || Object.keys(lab.runtimeState.domains).length || Object.keys(lab.runtimeState.domainControllers).length) {
    return failure('DIRECTORY_FOREST_EXISTS', 'This Lab already contains Forest or Domain Controller state. Multi-Forest bootstrap is not implemented in Directory Engine v1.');
  }

  const domainDnsName = normalizeDomainDnsName(request.domainDnsName);
  if (!domainDnsName) return failure('DIRECTORY_INVALID_DOMAIN_NAME', 'The DNS Domain Name must contain at least two valid ASCII labels.');
  const netbiosName = normalizeNetbiosName(request.netbiosName);
  if (!netbiosName) return failure('DIRECTORY_INVALID_NETBIOS_NAME', 'The NetBIOS name must contain 1 to 15 letters, digits or internal hyphens.');

  const labels = domainDnsName.split('.');
  const domainDn = labels.map(label => 'DC=' + label).join(',');
  const configurationDn = 'CN=Configuration,' + domainDn;
  const schemaDn = 'CN=Schema,' + configurationDn;
  const forestId = makeId('forest');
  const domainId = makeId('domain');
  const schemaPartitionId = makeId('partition-schema');
  const configurationPartitionId = makeId('partition-configuration');
  const domainPartitionId = makeId('partition-domain');
  const domainControllerId = 'dc-' + callerMachineId;
  const invocationId = crypto.randomUUID();
  const domainSid = createDomainSid();
  const usnAllocator = { value: 0 };
  const functionalLevel = (request.functionalLevel || 'WindowsServer2016') as ForestState['functionalLevel'];
  const behaviorVersion = functionalLevel === 'WindowsServer2025' ? 10
    : functionalLevel === 'WindowsServer2016' ? 7 : 0;

  const schemaReplica = createReplica(makeId('directory-replica'), schemaPartitionId, domainControllerId, invocationId);
  const configurationReplica = createReplica(makeId('directory-replica'), configurationPartitionId, domainControllerId, invocationId);
  const domainReplica = createReplica(makeId('directory-replica'), domainPartitionId, domainControllerId, invocationId);

  const schemaRoot = addObject(schemaReplica, schemaPartitionId, domainSid, now, usnAllocator, ['top', 'dMD'], 'CN', 'Schema', null, {
    name: stringValue('Schema')
  }, { rootDn: schemaDn });
  const configurationRoot = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'configuration'], 'CN', 'Configuration', null, {
    name: stringValue('Configuration')
  }, { rootDn: configurationDn });
  const domainRoot = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'domainDNS'], 'DC', labels[0], null, {
    dc: labels.map(label => ({ type: 'string' as const, value: label })),
    nETBIOSName: stringValue(netbiosName),
    name: stringValue(domainDnsName),
    'msDS-Behavior-Version': integerValue(behaviorVersion)
  }, { rootDn: domainDn, objectSid: domainSid });

  const schemaPartition: DirectoryPartitionState = {
    id: schemaPartitionId, forestId, kind: 'schema', namingContextDn: schemaDn, rootObjectId: schemaRoot.id
  };
  const configurationPartition: DirectoryPartitionState = {
    id: configurationPartitionId, forestId, kind: 'configuration', namingContextDn: configurationDn, rootObjectId: configurationRoot.id
  };
  const domainPartition: DirectoryPartitionState = {
    id: domainPartitionId, forestId, kind: 'domain', namingContextDn: domainDn, rootObjectId: domainRoot.id, domainId
  };
  schemaPartition.deletedObjectsContainerId = addDeletedObjectsContainer(
    schemaReplica, schemaPartitionId, domainSid, now, usnAllocator, schemaRoot
  ).id;
  configurationPartition.deletedObjectsContainerId = addDeletedObjectsContainer(
    configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, configurationRoot
  ).id;
  domainPartition.deletedObjectsContainerId = addDeletedObjectsContainer(
    domainReplica, domainPartitionId, domainSid, now, usnAllocator, domainRoot
  ).id;

  const sites = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Sites', configurationRoot, {});
  const site = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'site'], 'CN', 'Default-First-Site-Name', sites, {
    name: stringValue('Default-First-Site-Name')
  });
  const servers = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Servers', site, {});
  const machineName = lab.blueprint.machines[callerMachineId].displayName.toUpperCase();
  const server = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'server'], 'CN', machineName, servers, {
    name: stringValue(machineName)
  });
  const ntdsSettings = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator, ['top', 'nTDSDSA'], 'CN', 'NTDS Settings', server, {
    options: integerValue(0),
    'msDS-Behavior-Version': integerValue(behaviorVersion)
  });
  const partitions = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator,
    ['top', 'crossRefContainer'], 'CN', 'Partitions', configurationRoot, {
      name: stringValue('Partitions'),
      'msDS-Behavior-Version': integerValue(behaviorVersion),
      fSMORoleOwner: [{ type: 'dn', value: ntdsSettings.distinguishedName }],
      systemFlags: integerValue(-2147483648),
      objectCategory: stringValue('CN=Cross-Ref-Container,CN=Schema,CN=Configuration,' + domainDn)
    });
  const partitionsDescriptor = configurationReplica.securityDescriptors[partitions.securityDescriptorId!];
  partitionsDescriptor.dacl = [
    { aceType: 'allow', trusteeSid: 'S-1-5-18', accessMask: 0x000f01ff,
      inheritanceFlags: ['container-inherit', 'object-inherit'], propagationFlags: [], inherited: false },
    { aceType: 'allow', trusteeSid: 'S-1-5-11', accessMask: 0x00020094,
      inheritanceFlags: ['container-inherit', 'object-inherit'], propagationFlags: [], inherited: false },
    { aceType: 'allow', trusteeSid: domainSid + '-519', accessMask: DirectoryAccessMask.ControlAccess,
      objectTypeGuid: MANAGE_OPTIONAL_FEATURES_RIGHT_GUID,
      inheritanceFlags: [], propagationFlags: [], inherited: false }
  ];
  partitionsDescriptor.controlFlags.push('DACL_PROTECTED');
  partitionsDescriptor.revision += 1;

  const services = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator,
    ['top', 'container'], 'CN', 'Services', configurationRoot, { name: stringValue('Services') });
  const windowsNt = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator,
    ['top', 'container'], 'CN', 'Windows NT', services, { name: stringValue('Windows NT') });
  const directoryService = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator,
    ['top', 'nTDSService'], 'CN', 'Directory Service', windowsNt, {
      name: stringValue('Directory Service'),
      tombstoneLifetime: integerValue(60),
      systemFlags: integerValue(-2147483648),
      objectCategory: stringValue('CN=NTDS-Service,CN=Schema,CN=Configuration,' + domainDn)
    });
  const optionalFeatures = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator,
    ['top', 'container'], 'CN', 'Optional Features', directoryService, { name: stringValue('Optional Features') });
  const extendedRights = addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator,
    ['top', 'container'], 'CN', 'Extended-Rights', configurationRoot, { name: stringValue('Extended-Rights') });
  addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator,
    ['top', 'controlAccessRight'], 'CN', 'Manage-Optional-Features', extendedRights, {
      name: stringValue('Manage-Optional-Features'),
      displayName: stringValue('Manage Optional Features for Active Directory'),
      rightsGuid: stringValue(MANAGE_OPTIONAL_FEATURES_RIGHT_GUID),
      appliesTo: stringValue(CROSS_REF_CONTAINER_CLASS_GUID),
      validAccesses: integerValue(DirectoryAccessMask.ControlAccess),
      localizationDisplayId: integerValue(79),
      systemFlags: integerValue(-2147483648)
    });
  addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator,
    ['top', 'controlAccessRight'], 'CN', 'Reanimate-Tombstones', extendedRights, {
      name: stringValue('Reanimate-Tombstones'),
      displayName: stringValue('Reanimate Tombstones'),
      rightsGuid: stringValue(REANIMATE_TOMBSTONES_RIGHT_GUID),
      appliesTo: [
        stringValue('bf967a8f-0de6-11d0-a285-00aa003049e2')[0],
        stringValue('bf967a87-0de6-11d0-a285-00aa003049e2')[0],
        stringValue('19195a5b-6da0-11d0-afd3-00c04fd930c9')[0]
      ],
      validAccesses: integerValue(DirectoryAccessMask.ControlAccess),
      hideFromAB: booleanValue(true),
      systemFlags: integerValue(-2147483648)
    });
  addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator,
    ['top', 'controlAccessRight'], 'CN', 'Do-Garbage-Collection', extendedRights, {
      name: stringValue('Do-Garbage-Collection'),
      displayName: stringValue('Do Garbage Collection'),
      rightsGuid: stringValue(DO_GARBAGE_COLLECTION_RIGHT_GUID),
      appliesTo: stringValue(NTDS_DSA_CLASS_GUID),
      validAccesses: integerValue(DirectoryAccessMask.ControlAccess),
      localizationDisplayId: integerValue(31),
      hideFromAB: booleanValue(true),
      systemFlags: integerValue(-2147483648)
    });
  addObject(configurationReplica, configurationPartitionId, domainSid, now, usnAllocator,
    ['top', 'msDS-OptionalFeature'], 'CN', 'Recycle Bin Feature', optionalFeatures, {
      name: stringValue('Recycle Bin Feature'),
      'msDS-OptionalFeatureGUID': stringValue(RECYCLE_BIN_OPTIONAL_FEATURE_GUID),
      'msDS-OptionalFeatureFlags': integerValue(FOREST_OPTIONAL_FEATURE),
      'msDS-RequiredForestBehaviorVersion': integerValue(DS_BEHAVIOR_WIN2008R2),
      systemFlags: integerValue(-1946157056),
      objectCategory: stringValue('CN=ms-DS-Optional-Feature,CN=Schema,CN=Configuration,' + domainDn)
    }, { ownerSid: domainSid + '-519', groupSid: domainSid + '-519' });

  const users = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Users', domainRoot, {});
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Computers', domainRoot, {});
  const domainControllersOu = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'organizationalUnit'], 'OU', 'Domain Controllers', domainRoot, {
    ou: stringValue('Domain Controllers')
  });
  const builtin = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'builtinDomain'], 'CN', 'Builtin', domainRoot, {});
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'ForeignSecurityPrincipals', domainRoot, {});
  const system = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'System', domainRoot, {});
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Managed Service Accounts', domainRoot, {});
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Keys', domainRoot, {});

  const domainAdmins = addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Domain Admins', 512, 'global');
  addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Domain Users', 513, 'global');
  addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Domain Guests', 514, 'global');
  addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Domain Computers', 515, 'global');
  const domainControllers = addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Domain Controllers', 516, 'global');
  const schemaAdmins = addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Schema Admins', 518, 'universal');
  const enterpriseAdmins = addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Enterprise Admins', 519, 'universal');
  addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Group Policy Creator Owners', 520, 'global');

  addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Cert Publishers', 517, 'domain-local');
  addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Enterprise Read-only Domain Controllers', 498, 'universal');
  addGroup(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'DnsAdmins', 1101, 'domain-local');

  const builtinAdministrators = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'group'], 'CN', 'Administrators', builtin, {
    sAMAccountName: stringValue('Administrators'),
    groupType: integerValue(-2147483644)
  }, { objectSid: 'S-1-5-32-544' });
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'group'], 'CN', 'Users', builtin, {
    sAMAccountName: stringValue('Users'),
    groupType: integerValue(-2147483644)
  }, { objectSid: 'S-1-5-32-545' });
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'group'], 'CN', 'Guests', builtin, {
    sAMAccountName: stringValue('Guests'),
    groupType: integerValue(-2147483644)
  }, { objectSid: 'S-1-5-32-546' });
  addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'group'], 'CN', 'Remote Desktop Users', builtin, {
    sAMAccountName: stringValue('Remote Desktop Users'),
    groupType: integerValue(-2147483644)
  }, { objectSid: 'S-1-5-32-555' });

  for (const [name, rid] of [
    ['Account Operators', 548],
    ['Server Operators', 549],
    ['Print Operators', 550],
    ['Backup Operators', 551],
    ['Pre-Windows 2000 Compatible Access', 554]
  ] as const) {
    addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'group'], 'CN', name, builtin, {
      sAMAccountName: stringValue(name),
      groupType: integerValue(-2147483644)
    }, { objectSid: 'S-1-5-32-' + rid });
  }

  const administrator = addUser(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Administrator', 500, 512, 513);
  // The built-in domain Administrator supports both down-level and UPN logon names.
  administrator.attributes.userPrincipalName = stringValue('Administrator@' + domainDnsName);
  addUser(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Guest', 501, 514, 514);
  addUser(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'krbtgt', 502, 514, 513);

  const computer = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'person', 'organizationalPerson', 'user', 'computer'], 'CN', machineName, domainControllersOu, {
    sAMAccountName: stringValue(machineName + '$'),
    dNSHostName: stringValue(machineName.toLowerCase() + '.' + domainDnsName),
    userAccountControl: integerValue(8192),
    primaryGroupID: integerValue(516),
    servicePrincipalName: [
      { type: 'string', value: 'HOST/' + machineName.toLowerCase() + '.' + domainDnsName },
      { type: 'string', value: 'LDAP/' + machineName.toLowerCase() + '.' + domainDnsName },
      { type: 'string', value: 'CIFS/' + machineName.toLowerCase() + '.' + domainDnsName },
      { type: 'string', value: 'GC/' + machineName.toLowerCase() + '.' + domainDnsName }
    ]
  }, { objectSid: domainSid + '-1000' });

  server.attributes.serverReference = stringValue(computer.distinguishedName);

  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, domainAdmins.id, administrator.id, 'member', {}, now);
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, enterpriseAdmins.id, administrator.id, 'member', {}, now);
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, schemaAdmins.id, administrator.id, 'member', {}, now);
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, builtinAdministrators.id, administrator.id, 'member', {}, now);
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, builtinAdministrators.id, domainAdmins.id, 'member', {}, now);
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, builtinAdministrators.id, enterpriseAdmins.id, 'member', {}, now);
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, domainControllers.id, computer.id, 'member', {}, now);

  const policies = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Policies', system, {});
  const defaultDomainPolicyGuid = '31b2f340-016d-11d2-945f-00c04fb984f9';
  const defaultDcPolicyGuid = '6ac1786c-016f-11d2-945f-00c04fb984f9';
  const domainPolicyPath = '\\\\' + domainDnsName + '\\SYSVOL\\' + domainDnsName + '\\Policies\\{' + defaultDomainPolicyGuid.toUpperCase() + '}';
  const dcPolicyPath = '\\\\' + domainDnsName + '\\SYSVOL\\' + domainDnsName + '\\Policies\\{' + defaultDcPolicyGuid.toUpperCase() + '}';
  const defaultDomainPolicy = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'groupPolicyContainer'], 'CN', '{' + defaultDomainPolicyGuid.toUpperCase() + '}', policies, {
    displayName: stringValue('Default Domain Policy'),
    gPCFileSysPath: stringValue(domainPolicyPath),
    versionNumber: integerValue(0),
    gPCFunctionalityVersion: integerValue(2),
    flags: integerValue(0)
  }, { objectGuid: defaultDomainPolicyGuid });
  const defaultDcPolicy = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'groupPolicyContainer'], 'CN', '{' + defaultDcPolicyGuid.toUpperCase() + '}', policies, {
    displayName: stringValue('Default Domain Controllers Policy'),
    gPCFileSysPath: stringValue(dcPolicyPath),
    versionNumber: integerValue(0),
    gPCFunctionalityVersion: integerValue(2),
    flags: integerValue(0)
  }, { objectGuid: defaultDcPolicyGuid });
  addDefaultGpoApplyAce(domainReplica, defaultDomainPolicy);
  addDefaultGpoApplyAce(domainReplica, defaultDcPolicy);
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, domainRoot.id, defaultDomainPolicy.id, 'gpo-link', { order: 1, flags: 0 }, now);
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, domainControllersOu.id, defaultDcPolicy.id, 'gpo-link', { order: 1, flags: 0 }, now);

  const replicas: DirectoryReplicaState[] = [schemaReplica, configurationReplica, domainReplica];
  for (const replica of replicas) {
    replica.highestCommittedUsn = usnAllocator.value;
    replica.upToDatenessVector[invocationId] = usnAllocator.value;
  }

  const forest: ForestState = {
    id: forestId,
    rootDomainId: domainId,
    schemaMasterDcId: domainControllerId,
    domainNamingMasterDcId: domainControllerId,
    schemaPartitionId,
    configurationPartitionId,
    functionalLevel
  };
  const domain: DomainState = {
    id: domainId,
    forestId,
    kind: 'forest-root',
    pdcEmulatorDcId: domainControllerId,
    infrastructureMasterDcId: domainControllerId,
    namingContextPartitionId: domainPartitionId,
    rootObjectId: domainRoot.id,
    domainSid,
    domainGuid: domainRoot.objectGuid,
    dnsName: domainDnsName,
    netbiosName,
    ridAllocation: {
      nextRid: 1001,
      poolStart: 1000,
      poolEnd: 2000,
      ridMasterDcId: domainControllerId
    },
    functionalLevel: functionalLevel as DomainState['functionalLevel']
  };
  const domainController: DomainControllerState = {
    id: domainControllerId,
    machineId: callerMachineId,
    domainId,
    serverObjectId: server.id,
    ntdsSettingsObjectId: ntdsSettings.id,
    dsrmSecretRef,
    siteId: site.id,
    isGlobalCatalog: true,
    promotionState: 'provisioning',
    ntdsServiceState: 'stopped',
    databasePath: normalizeFolderPath(request.databasePath, 'C:\\Windows\\NTDS'),
    logPath: normalizeFolderPath(request.logPath, 'C:\\Windows\\NTDS'),
    sysvolPath: normalizeFolderPath(request.sysvolPath, 'C:\\Windows\\SYSVOL')
  };
  const sysvol: SysvolReplicaState = {
    domainControllerId,
    files: {
      ['Policies/{' + defaultDomainPolicyGuid.toUpperCase() + '}/GPT.INI']: {
        path: 'Policies/{' + defaultDomainPolicyGuid.toUpperCase() + '}/GPT.INI',
        contentBase64: encodeBase64('[General]\r\nVersion=0\r\n'),
        version: 0,
        modifiedAt: now
      },
      ['Policies/{' + defaultDcPolicyGuid.toUpperCase() + '}/GPT.INI']: {
        path: 'Policies/{' + defaultDcPolicyGuid.toUpperCase() + '}/GPT.INI',
        contentBase64: encodeBase64('[General]\r\nVersion=0\r\n'),
        version: 0,
        modifiedAt: now
      },
      ['Policies/{' + defaultDomainPolicyGuid.toUpperCase() + '}/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf']: {
        path: 'Policies/{' + defaultDomainPolicyGuid.toUpperCase() + '}/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf',
        contentBase64: encodeBase64('[System Access]\r\nMinimumPasswordAge = 1\r\nMaximumPasswordAge = 42\r\nMinimumPasswordLength = 7\r\nPasswordComplexity = 1\r\nPasswordHistorySize = 24\r\nClearTextPassword = 0\r\nLockoutBadCount = 0\r\nLockoutDuration = 10\r\nResetLockoutCount = 10\r\n'),
        version: 0,
        modifiedAt: now
      }
    },
    version: 0
  };

  lab.runtimeState.forests[forestId] = forest;
  lab.runtimeState.domains[domainId] = domain;
  lab.runtimeState.directoryPartitions[schemaPartitionId] = schemaPartition;
  lab.runtimeState.directoryPartitions[configurationPartitionId] = configurationPartition;
  lab.runtimeState.directoryPartitions[domainPartitionId] = domainPartition;
  lab.runtimeState.directoryReplicas[schemaReplica.id] = schemaReplica;
  lab.runtimeState.directoryReplicas[configurationReplica.id] = configurationReplica;
  lab.runtimeState.directoryReplicas[domainReplica.id] = domainReplica;
  lab.runtimeState.domainControllers[domainControllerId] = domainController;
  registerControllerShares(lab.runtimeState, domainController);
  lab.runtimeState.sysvolReplicas[domainControllerId] = sysvol;
  lab.runtimeState.directoryRevision += 1;
  lab.metadata.runtimeRevision += 1;

  appendDirectoryEvent(lab, callerMachineId, correlationId, now, 'directory.forest.created', {
    forestId,
    domainId,
    domainDnsName,
    netbiosName,
    partitionCount: 3
  }, domainControllerId);
  appendDirectoryEvent(lab, callerMachineId, correlationId, now, 'directory.domain.created', {
    domainId,
    namingContextPartitionId: domainPartitionId
  }, domainControllerId);
  appendDirectoryEvent(lab, callerMachineId, correlationId, now, 'directory.dc.provisioning', {
    domainControllerId,
    machineId: callerMachineId,
    ntdsServiceState: 'stopped'
  }, domainControllerId);

  return {
    ok: true,
    result: {
      forest,
      domain,
      domainController,
      partitions: [schemaPartition, configurationPartition, domainPartition],
      defaultObjectsCreated: Object.keys(schemaReplica.objects).length
        + Object.keys(configurationReplica.objects).length
        + Object.keys(domainReplica.objects).length
    },
    directoryRevision: lab.runtimeState.directoryRevision
  };
}

export async function executeForestOperation(
  ctx: DirectoryExecutionContext,
  request: DirectoryEngineRequest
): Promise<DirectoryEngineResult<unknown> | null> {
  const { labId, callerMachineId, runtimeId, correlationId, authContext } = ctx;
    if (request.operation === 'forest.preflight') {
      const preflightArgs = request.arguments;
      try {
        const lab = await ctx.repository.getLab(labId);
        const preflight = preflightFailure(lab, callerMachineId, runtimeId, ctx.now());
        if (preflight) return { ok: false, error: preflight };
        const dnsName = normalizeDomainDnsName(preflightArgs.domainDnsName);
        const netbiosName = normalizeNetbiosName(preflightArgs.netbiosName);
        if (!dnsName) return failure('DIRECTORY_INVALID_DOMAIN_NAME', 'The DNS Domain Name must contain at least two valid ASCII labels.');
        if (!netbiosName) return failure('DIRECTORY_INVALID_NETBIOS_NAME', 'The NetBIOS name must contain 1 to 15 letters, digits or internal hyphens.');
        const functionalLevel = preflightArgs.functionalLevel || 'WindowsServer2016';
        const forests = Object.values(lab.runtimeState.forests);
        const domains = Object.values(lab.runtimeState.domains);
        const controllers = Object.values(lab.runtimeState.domainControllers);
        if (!forests.length && !domains.length && !controllers.length) {
          return { ok: true, result: { mode: 'create' }, directoryRevision: lab.runtimeState.directoryRevision };
        }
        // This is a read-only recovery hint, not a second bootstrap. Only the
        // same single forest, domain and DC can be resumed by its own Runtime.
        const dc = controllers.find(item => item.machineId === callerMachineId);
        const domain = dc && lab.runtimeState.domains[dc.domainId];
        const forest = domain && lab.runtimeState.forests[domain.forestId];
        // Resuming the root DC's original bootstrap is valid after additional
        // DCs or Child Domains are created. Never reinterpret another Domain's
        // DC as the owner of the Forest Root bootstrap.
        const sameForestControllers = forest && controllers.filter(item =>
          lab.runtimeState.domains[item.domainId]?.forestId === forest.id);
        if (forests.length !== 1 || !dc || !domain || !forest || dc.promotionState === 'failed'
          || domain.kind !== 'forest-root' || forest.rootDomainId !== domain.id
          || !sameForestControllers?.some(item => item.id === dc.id)
          || domain.dnsName !== dnsName || domain.netbiosName !== netbiosName
          || forest.functionalLevel !== functionalLevel || domain.functionalLevel !== functionalLevel) {
          return failure('DIRECTORY_FOREST_EXISTS', 'The requested Forest Root bootstrap does not belong to this Domain Controller.');
        }
        return {
          ok: true, result: { mode: 'resume', domain, domainController: dc },
          directoryRevision: lab.runtimeState.directoryRevision
        };
      } catch {
        return failure('DIRECTORY_PERSISTENCE_FAILED', 'The Forest prerequisites could not be read.');
      }
    }

    if (request.operation === 'domain.child.preflight') {
      try {
        const lab = await ctx.repository.getLab(labId);
        const preflight = preflightFailure(lab, callerMachineId, runtimeId, ctx.now());
        if (preflight) return { ok: false, error: preflight };
        return preflightChildDomain(lab.runtimeState, callerMachineId, request.arguments);
      } catch {
        return failure('DIRECTORY_PERSISTENCE_FAILED', 'Child Domain prerequisites could not be read.');
      }
    }

    if (request.operation === 'dc.join.preflight') {
      try {
        const lab = await ctx.repository.getLab(labId);
        return preflightAdditionalDcJoin(
          lab, callerMachineId, runtimeId, request.arguments.sourceDcId,
          request.arguments.siteId, ctx.now()
        );
      } catch {
        return failure('DIRECTORY_PERSISTENCE_FAILED', 'The additional Domain Controller prerequisites could not be read.');
      }
    }

    if (request.operation === 'dc.promote') {
      const promotionArguments = request.arguments;
      let initial: LabRecord;
      try {
        initial = await ctx.repository.getLab(labId);
      } catch {
        return failure('DIRECTORY_PERSISTENCE_FAILED', 'The Lab could not be read for additional DC promotion.');
      }
      const target = initial.runtimeState.machines[callerMachineId];
      const membership = target?.domainMembership;
      const domain = membership ? initial.runtimeState.domains[membership.domainId] : undefined;
      if (!authContext || !domain
        || authContext.domainId !== domain.id
        || authContext.domainControllerId !== promotionArguments.sourceDcId
        || !isDirectoryAuthContextCurrent(initial, authContext,
          authContext.callerMachineId, authContext.runtimeId, ctx.now())
        || (!authContext.tokenSids.includes(domain.domainSid + '-512')
          && !authContext.tokenSids.includes(domain.domainSid + '-519'))) {
        return failure('DIRECTORY_NOT_AUTHORIZED',
          'Additional Domain Controller promotion requires a current Domain Admin or Enterprise Admin authentication context from the selected source DC.');
      }
      if (promotionArguments.expectedRevision !== initial.runtimeState.directoryRevision) {
        return failure('DIRECTORY_REVISION_CONFLICT', 'Refresh the additional DC promotion preflight before continuing.');
      }
      const preflight = preflightAdditionalDcJoin(initial, callerMachineId, runtimeId,
        promotionArguments.sourceDcId, promotionArguments.siteId, ctx.now());
      if (!preflight.ok) return preflight;

      let dsrmSecretRef: SecretRef;
      try {
        dsrmSecretRef = await ctx.secretVault.create(
          labId, 'dsrm-password', promotionArguments.dsrmPassword, callerMachineId
        );
      } catch (cause) {
        return failure('DIRECTORY_DSRM_SECRET_FAILED',
          cause instanceof Error ? cause.message : 'The additional DC DSRM secret could not be created.');
      }
      try {
        const result = await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (!isDirectoryAuthContextCurrent(current, authContext,
            authContext.callerMachineId, authContext.runtimeId, ctx.now())) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The Domain Admin authentication context expired during DC promotion.'), changed: false };
          }
          const currentTarget = current.runtimeState.machines[callerMachineId]?.domainMembership;
          const currentDomain = currentTarget ? current.runtimeState.domains[currentTarget.domainId] : undefined;
          if (!currentDomain || authContext.domainId !== currentDomain.id
            || authContext.domainControllerId !== promotionArguments.sourceDcId
            || (!authContext.tokenSids.includes(currentDomain.domainSid + '-512')
              && !authContext.tokenSids.includes(currentDomain.domainSid + '-519'))) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The Domain Admin context no longer authorizes this promotion.'), changed: false };
          }
          const value = promoteAdditionalDc(current, callerMachineId, runtimeId,
            promotionArguments.sourceDcId, promotionArguments.siteId,
            promotionArguments.expectedRevision, dsrmSecretRef, ctx.now(), correlationId);
          return { value, changed: value.ok };
        });
        if (!result.ok) await ctx.secretVault.delete(labId, dsrmSecretRef, callerMachineId);
        return result;
      } catch (cause) {
        await ctx.secretVault.delete(labId, dsrmSecretRef, callerMachineId).catch(() => {});
        return failure('DIRECTORY_PERSISTENCE_FAILED',
          cause instanceof Error ? cause.message : 'The additional Domain Controller could not be persisted.');
      }
    }

    if (request.operation === 'forest.bootstrap') {
      const bootstrapArguments = request.arguments;
      let secretRef: SecretRef;
      try {
        secretRef = await ctx.secretVault.create(labId, 'dsrm-password', bootstrapArguments.dsrmPassword, callerMachineId);
      } catch (cause) {
        return failure('DIRECTORY_DSRM_SECRET_FAILED', cause instanceof Error ? cause.message : 'The DSRM SecretRef could not be created.');
      }
      try {
        const result = await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          const value = createForest(current, callerMachineId, runtimeId, bootstrapArguments, secretRef, ctx.now(), correlationId);
          return { value, changed: value.ok };
        });
        if (!result.ok) await ctx.secretVault.delete(labId, secretRef, callerMachineId);
        return result;
      } catch (cause) {
        await ctx.secretVault.delete(labId, secretRef, callerMachineId).catch(() => {});
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Forest could not be persisted.');
      }
    }

  const { checkAccess } = createDirectoryAccessHelpers(ctx);
    if (request.operation === 'forest.optional-feature.enable') {
      const enableArguments = request.arguments;
      if (!authContext) {
        return failure('DIRECTORY_NOT_AUTHORIZED', 'Enabling a forest optional feature requires an authenticated Directory session.');
      }
      try {
        return await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== enableArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: enableArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          if (!isDirectoryAuthContextCurrent(current, authContext, callerMachineId, runtimeId, ctx.now())) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'A current authenticated Host session is required.'), changed: false };
          }
          const dc = current.runtimeState.domainControllers[authContext.domainControllerId];
          const domain = dc ? current.runtimeState.domains[dc.domainId] : undefined;
          const forest = domain ? current.runtimeState.forests[domain.forestId] : undefined;
          if (!dc || dc.promotionState !== 'active' || dc.ntdsServiceState !== 'running' || !domain || !forest) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Forest optional feature changes require an active Domain Controller endpoint.'), changed: false };
          }
          const configPartition = current.runtimeState.directoryPartitions[forest.configurationPartitionId];
          const configReplica = configPartition
            ? Object.values(current.runtimeState.directoryReplicas).find(replica =>
              replica.domainControllerId === dc.id && replica.partitionId === configPartition.id && replica.mode === 'writable')
            : undefined;
          const partitions = configReplica && Object.values(configReplica.objects).find(object =>
            object.lifecycle === 'live' && object.objectClasses.some(name => name.toLowerCase() === 'crossrefcontainer'));
          const ntdsSettings = configReplica?.objects[dc.ntdsSettingsObjectId];
          if (!configPartition || !configReplica || !partitions || !ntdsSettings) {
            return { value: failure('DIRECTORY_REPLICA_UNAVAILABLE', 'The Configuration NC optional-feature scope is unavailable on this DC.'), changed: false };
          }
          const roleOwner = partitions.attributes.fSMORoleOwner?.find(value => value.type === 'dn');
          if (roleOwner?.type !== 'dn' || roleOwner.value.toLowerCase() !== ntdsSettings.distinguishedName.toLowerCase()) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED', 'Forest-wide optional features must be enabled on the Domain Naming Master.'), changed: false };
          }
          const feature = Object.values(configReplica.objects).find(object => {
            if (object.lifecycle !== 'live'
              || !object.objectClasses.some(name => name.toLowerCase() === 'msds-optionalfeature')) return false;
            const value = Object.entries(object.attributes)
              .find(([name]) => name.toLowerCase() === 'msds-optionalfeatureguid')?.[1]
              ?.find(item => item.type === 'string');
            return value?.type === 'string' && value.value.toLowerCase() === enableArguments.featureGuid.toLowerCase();
          });
          if (!feature) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The requested optional feature GUID is not present in the Configuration NC.'), changed: false };
          }
          const featureFlags = Object.entries(feature.attributes)
            .find(([name]) => name.toLowerCase() === 'msds-optionalfeatureflags')?.[1]
            ?.find(value => value.type === 'integer');
          const requiredForestVersion = Object.entries(feature.attributes)
            .find(([name]) => name.toLowerCase() === 'msds-requiredforestbehaviorversion')?.[1]
            ?.find(value => value.type === 'integer');
          const currentForestVersion = Object.entries(partitions.attributes)
            .find(([name]) => name.toLowerCase() === 'msds-behavior-version')?.[1]
            ?.find(value => value.type === 'integer');
          if (featureFlags?.type !== 'integer' || (featureFlags.value & FOREST_OPTIONAL_FEATURE) === 0) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED', 'The optional feature is not valid for a forest-wide scope.'), changed: false };
          }
          if (requiredForestVersion?.type === 'integer'
            && (currentForestVersion?.type !== 'integer' || currentForestVersion.value < requiredForestVersion.value)) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED', 'The forest functional level is below the optional feature requirement.'), changed: false };
          }
          const permission = checkAccess(current, configReplica, partitions,
            DirectoryAccessMask.ControlAccess, MANAGE_OPTIONAL_FEATURES_RIGHT_GUID);
          if (!permission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              'The authenticated principal lacks the Manage-Optional-Features control access right on CN=Partitions.',
              permission.result as unknown as Record<string, unknown>), changed: false };
          }
          const alreadyEnabled = Object.values(configReplica.linkedValues).some(link =>
            link.kind === 'optional-feature' && link.sourceObjectId === partitions.id && link.targetObjectId === feature.id);
          if (alreadyEnabled) {
            return { value: failure('DIRECTORY_OBJECT_EXISTS', 'The optional feature is already enabled in the forest.'), changed: false };
          }
          const allocator = { value: configReplica.highestCommittedUsn };
          const now = ctx.now();
          addLinkedValue(configReplica, configPartition.id, configReplica.invocationId, allocator,
            partitions.id, feature.id, 'optional-feature', {}, now);
          addLinkedValue(configReplica, configPartition.id, configReplica.invocationId, allocator,
            ntdsSettings.id, feature.id, 'optional-feature', {}, now);
          synchronizeDirectoryUsn(current, dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.optional-feature.enabled', {
            featureGuid: enableArguments.featureGuid,
            featureObjectId: feature.id,
            forestScopeObjectId: partitions.id,
            serverScopeObjectId: ntdsSettings.id
          }, dc.id);
          return {
            value: {
              ok: true,
              result: {
                featureGuid: enableArguments.featureGuid,
                featureObjectId: feature.id,
                forestScopeObjectId: partitions.id,
                serverScopeObjectId: ntdsSettings.id,
                forestFunctionalLevel: currentForestVersion?.type === 'integer' ? currentForestVersion.value : 0
              },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED',
          cause instanceof Error ? cause.message : 'The optional feature could not be enabled.');
      }
    }

    if (request.operation === 'dc.dns.register') {
      const args = request.arguments;
      try {
        return await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current =>
          registerDirectoryDns(current, callerMachineId, runtimeId, args.domainControllerId,
            args.expectedRevision, ctx.now(), correlationId));
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'Directory DNS registration failed.');
      }
    }

    if (request.operation === 'dc.activate') {
      const activationArguments = request.arguments;
      try {
        return await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          const dc = current.runtimeState.domainControllers[activationArguments.domainControllerId];
          if (!dc) return { value: failure('DIRECTORY_DC_NOT_FOUND', 'The selected Domain Controller does not exist.'), changed: false };
          if (dc.machineId !== callerMachineId) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Only the Domain Controller Machine can activate its own NTDS Service.'), changed: false };
          const facts = current.runtimeState.machineCapabilities[callerMachineId];
          if (!facts || facts.runtimeId !== runtimeId) return { value: failure('DIRECTORY_RUNTIME_MISMATCH', 'The latest Machine Capability Snapshot belongs to another Runtime.'), changed: false };
          if (!facts.installedRoles.includes('AD-Domain-Services')) return { value: failure('DIRECTORY_ADDS_ROLE_NOT_INSTALLED', 'The Active Directory Domain Services role is no longer installed.'), changed: false };
          if (current.runtimeState.machines[callerMachineId]?.powerState !== 'running') return { value: failure('DIRECTORY_MACHINE_NOT_READY', 'The Domain Controller Machine must remain powered on during activation.'), changed: false };
          if (facts.windowsServices.NTDS !== 'running') return { value: failure('DIRECTORY_NTDS_NOT_RUNNING', 'The Runtime has not reported the NTDS Service as running.'), changed: false };
          if (dc.promotionState === 'active' && dc.ntdsServiceState === 'running') {
            return { value: { ok: true, result: dc, directoryRevision: current.runtimeState.directoryRevision }, changed: false };
          }
          dc.promotionState = 'active';
          dc.ntdsServiceState = 'running';
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, ctx.now(), 'directory.dc.activated', {
            domainControllerId: dc.id,
            machineId: callerMachineId
          }, dc.id);
          return {
            value: { ok: true, result: dc, directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Domain Controller activation could not be persisted.');
      }
    }

    if (request.operation === 'dc.garbage-collect') {
      const gcArguments = request.arguments;
      if (!authContext) {
        return failure('DIRECTORY_NOT_AUTHORIZED', 'Garbage collection requires an authenticated Directory session.');
      }
      try {
        return await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== gcArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since garbage collection was requested.', {
              expectedRevision: gcArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          if (!isDirectoryAuthContextCurrent(current, authContext, callerMachineId, runtimeId, ctx.now())) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'A current authenticated Host session is required.'), changed: false };
          }
          const dc = current.runtimeState.domainControllers[authContext.domainControllerId];
          const domain = dc ? current.runtimeState.domains[dc.domainId] : undefined;
          const domainPartition = domain ? current.runtimeState.directoryPartitions[domain.namingContextPartitionId] : undefined;
          if (!dc || dc.machineId !== callerMachineId || !domain || !domainPartition) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Garbage collection must be requested on the authenticated Domain Controller.'), changed: false };
          }
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, domainPartition.id);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const forest = current.runtimeState.forests[writer.domain.forestId];
          const configurationPartition = forest
            ? current.runtimeState.directoryPartitions[forest.configurationPartitionId] : undefined;
          const configurationReplica = configurationPartition
            ? Object.values(current.runtimeState.directoryReplicas).find(replica =>
              replica.domainControllerId === dc.id && replica.partitionId === configurationPartition.id
              && replica.mode === 'writable')
            : undefined;
          const ntdsSettings = configurationReplica?.objects[dc.ntdsSettingsObjectId];
          const directoryService = configurationReplica
            ? Object.values(configurationReplica.objects).find(object =>
              object.lifecycle === 'live'
              && object.objectClasses.some(name => name.toLowerCase() === 'ntdsservice'))
            : undefined;
          if (!configurationPartition || !configurationReplica || !ntdsSettings || !directoryService) {
            return { value: failure('DIRECTORY_REPLICA_UNAVAILABLE', 'The Configuration NC DSA and Directory Service objects are unavailable.'), changed: false };
          }
          const permission = checkAccess(
            current, configurationReplica, ntdsSettings,
            DirectoryAccessMask.ControlAccess, DO_GARBAGE_COLLECTION_RIGHT_GUID
          );
          if (!permission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              'The authenticated principal lacks the Do-Garbage-Collection control access right on the DC DSA object.',
              permission.result as unknown as Record<string, unknown>), changed: false };
          }
          const readInteger = (object: DirectoryObjectRecord, attributeName: string) => {
            const values = Object.entries(object.attributes)
              .find(([name]) => name.toLowerCase() === attributeName.toLowerCase())?.[1];
            return values?.find(value => value.type === 'integer');
          };
          const tombstoneValue = readInteger(directoryService, 'tombstoneLifetime');
          const tombstoneLifetimeDays = Math.max(2, tombstoneValue?.type === 'integer' ? tombstoneValue.value : 60);
          const deletedObjectValue = readInteger(directoryService, 'msDS-DeletedObjectLifetime');
          const deletedObjectLifetimeDays = Math.max(2,
            deletedObjectValue?.type === 'integer' ? deletedObjectValue.value : tombstoneLifetimeDays);
          const tombstoneLifetimeMs = tombstoneLifetimeDays * 24 * 60 * 60 * 1000;
          const deletedObjectLifetimeMs = deletedObjectLifetimeDays * 24 * 60 * 60 * 1000;
          const now = ctx.now();
          const recycleBinEnabled = isRecycleBinEnabled(current, dc.id, writer.domain.forestId);
          const replicas = Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === dc.id);
          const allocator = {
            value: Math.max(0, ...replicas.map(replica => replica.highestCommittedUsn))
          };
          let recycledObjectCount = 0;
          let purgedObjectCount = 0;
          for (const replica of replicas) {
            for (const object of Object.values({ ...replica.objects })) {
              if (object.lifecycle !== 'deleted' || object.isDeletedObjectsContainer) continue;
              const localEffectiveTime = object.localEffectiveDeletionTime ?? object.deletedAt ?? object.modifiedAt;
              const age = Math.max(0, now - localEffectiveTime);
              if (object.deletionKind === 'deleted-object' && recycleBinEnabled) {
                if (age >= deletedObjectLifetimeMs) {
                  transformDeletedObjectToRecycledObject(replica, object, allocator, now);
                  recycledObjectCount += 1;
                }
                continue;
              }
              const deletionKind = object.deletionKind || 'tombstone';
              if ((deletionKind === 'tombstone' || deletionKind === 'recycled-object' || deletionKind === 'deleted-object')
                && age >= tombstoneLifetimeMs) {
                purgeDirectoryObject(replica, object.id);
                purgedObjectCount += 1;
              }
            }
          }
          const changed = recycledObjectCount > 0 || purgedObjectCount > 0;
          if (changed) {
            synchronizeDirectoryUsn(current, dc.id, allocator);
            current.runtimeState.directoryRevision += 1;
            current.metadata.runtimeRevision += 1;
            appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.garbage-collection.completed', {
              domainControllerId: dc.id,
              recycledObjectCount,
              purgedObjectCount,
              deletedObjectLifetimeDays,
              tombstoneLifetimeDays
            }, dc.id);
          }
          return {
            value: {
              ok: true,
              result: {
                domainControllerId: dc.id,
                recycledObjectCount,
                purgedObjectCount,
                deletedObjectLifetimeDays,
                tombstoneLifetimeDays,
                recycleBinEnabled
              },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED',
          cause instanceof Error ? cause.message : 'Directory garbage collection could not be completed.');
      }
    }

    if (request.operation === 'replica.sync') {
      const syncArguments = request.arguments;
      try {
        return await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== syncArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed after the replication request was prepared.', {
              expectedRevision: syncArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const destinationDc = Object.values(current.runtimeState.domainControllers).find(item =>
            item.machineId === callerMachineId && item.promotionState === 'active' && item.ntdsServiceState === 'running');
          if (!destinationDc) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Incremental replication must be requested by an active destination Domain Controller Runtime.'), changed: false };
          }
          const destinationFacts = current.runtimeState.machineCapabilities[callerMachineId];
          const destinationMachine = current.runtimeState.machines[callerMachineId];
          if (!destinationFacts || destinationFacts.runtimeId !== runtimeId) {
            return { value: failure('DIRECTORY_RUNTIME_MISMATCH', 'The destination capability snapshot belongs to another Runtime.'), changed: false };
          }
          const syncNow = ctx.now();
          if (syncNow - destinationFacts.capturedAt > 5 * 60_000) {
            return { value: failure('DIRECTORY_CAPABILITY_UNAVAILABLE', 'The destination Machine Capability snapshot is stale; reconnect the Runtime and retry.'), changed: false };
          }
          if (!destinationMachine || destinationMachine.powerState !== 'running' || destinationMachine.bootState !== 'ready'
            || !destinationFacts.installedRoles.includes('AD-Domain-Services')
            || destinationFacts.windowsServices.NTDS !== 'running'
            || destinationFacts.windowsServices.Netlogon !== 'running') {
            return { value: failure('DIRECTORY_NTDS_NOT_RUNNING', 'The destination DC must be ready with NTDS and Netlogon running.'), changed: false };
          }

          const sourceDc = current.runtimeState.domainControllers[syncArguments.sourceDcId];
          if (!sourceDc || sourceDc.promotionState !== 'active' || sourceDc.ntdsServiceState !== 'running') {
            return { value: failure('DIRECTORY_DC_SOURCE_UNAVAILABLE', 'The source Domain Controller is not active.'), changed: false };
          }
          if (sourceDc.id === destinationDc.id) {
            return { value: failure('DIRECTORY_INVALID_REQUEST', 'A Domain Controller cannot replicate a Naming Context from itself.'), changed: false };
          }
          const sourceMachine = current.runtimeState.machines[sourceDc.machineId];
          const sourceFacts = current.runtimeState.machineCapabilities[sourceDc.machineId];
          if (!sourceFacts || syncNow - sourceFacts.capturedAt > 5 * 60_000) {
            return { value: failure('DIRECTORY_DC_SOURCE_UNAVAILABLE', 'The source DC capability snapshot is missing or stale.'), changed: false };
          }
          if (!sourceMachine || sourceMachine.powerState !== 'running' || sourceMachine.bootState !== 'ready'
            || !sourceFacts.installedRoles.includes('AD-Domain-Services')
            || sourceFacts.windowsServices.NTDS !== 'running' || sourceFacts.windowsServices.Netlogon !== 'running') {
            return { value: failure('DIRECTORY_DC_SOURCE_UNAVAILABLE', 'The source DC Runtime is not ready with NTDS and Netlogon running.'), changed: false };
          }

          const sourceDomain = current.runtimeState.domains[sourceDc.domainId];
          const destinationDomain = current.runtimeState.domains[destinationDc.domainId];
          const partition = current.runtimeState.directoryPartitions[syncArguments.partitionId];
          if (!sourceDomain || !destinationDomain || !partition
            || sourceDomain.forestId !== destinationDomain.forestId
            || partition.forestId !== sourceDomain.forestId
            || (partition.kind === 'domain'
              && (partition.domainId !== sourceDomain.id || partition.domainId !== destinationDomain.id))
            || (partition.domainId !== undefined
              && (partition.domainId !== sourceDomain.id || partition.domainId !== destinationDomain.id))) {
            return { value: failure('DIRECTORY_PARTITION_NOT_FOUND', 'The selected Naming Context is not shared by the source and destination Forest.'), changed: false };
          }

          const sourceReplica = Object.values(current.runtimeState.directoryReplicas).find(item =>
            item.domainControllerId === sourceDc.id && item.partitionId === partition.id && item.mode === 'writable');
          const destinationReplica = Object.values(current.runtimeState.directoryReplicas).find(item =>
            item.domainControllerId === destinationDc.id && item.partitionId === partition.id && item.mode === 'writable');
          if (!sourceReplica || !destinationReplica) {
            return { value: failure('DIRECTORY_REPLICA_UNAVAILABLE', 'Both DCs must host a writable Replica for the selected Naming Context.'), changed: false };
          }
          if (sourceReplica.invocationId === destinationReplica.invocationId) {
            return { value: failure('DIRECTORY_REPLICA_UNAVAILABLE', 'The source and destination Replicas cannot share an Invocation ID.'), changed: false };
          }

          const sourceCursor = destinationReplica.upToDatenessVector[sourceReplica.invocationId] || 0;
          if (sourceCursor > sourceReplica.highestCommittedUsn) {
            return { value: failure('DIRECTORY_REPLICATION_USN_ROLLBACK',
              'The destination has already seen a USN beyond the source high-watermark for this Invocation ID. Replication is blocked until the source Invocation ID is reset.'), changed: false };
          }

          const allocator = {
            value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
              .filter(item => item.domainControllerId === destinationDc.id)
              .map(item => item.highestCommittedUsn))
          };
          const result = applyDirectoryReplicaChanges(sourceReplica, destinationReplica, allocator, ctx.now());
          if (!result.changed) {
            return {
              value: { ok: true, result: {
                sourceDomainControllerId: sourceDc.id,
                destinationDomainControllerId: destinationDc.id,
                partitionId: partition.id,
                ...result
              }, directoryRevision: current.runtimeState.directoryRevision },
              changed: false
            };
          }

          synchronizeDirectoryUsn(current, destinationDc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, ctx.now(), 'directory.replica.synced', {
            sourceDomainControllerId: sourceDc.id,
            destinationDomainControllerId: destinationDc.id,
            partitionId: partition.id,
            sourceInvocationId: sourceReplica.invocationId,
            destinationInvocationId: destinationReplica.invocationId,
            sourceCursor: result.sourceCursor,
            sourceHighWatermark: result.sourceHighWatermark,
            objectsApplied: result.objectsApplied,
            attributesApplied: result.attributesApplied,
            linksAdded: result.linksAdded,
            linksRemoved: result.linksRemoved,
            dnsZonesApplied: result.dnsZonesApplied
          }, destinationDc.id);
          return {
            value: { ok: true, result: {
              sourceDomainControllerId: sourceDc.id,
              destinationDomainControllerId: destinationDc.id,
              partitionId: partition.id,
              ...result,
              destinationHighWatermark: destinationReplica.highestCommittedUsn,
              destinationUpToDatenessVector: destinationReplica.upToDatenessVector
            }, directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED',
          cause instanceof Error ? cause.message : 'The Naming Context replication could not be committed.');
      }
    }
  return null;
}
