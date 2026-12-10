import type {
  AccessControlEntry,
  DirectoryAttributeValue,
  DirectoryEvent,
  DirectoryObjectRecord,
  DirectoryPartitionState,
  DirectoryReplicaState,
  DomainControllerState,
  DomainState,
  ForestState,
  LabRecord,
  MachineCapabilitySnapshot,
  SecretRef,
  SecurityDescriptor,
  SysvolReplicaState
} from '../../types';
import type { LabRepository } from '../../storage/LabRepository';
import { SecretVault } from '../../storage/SecretVault';
import { DirectoryEngineRequestSchema, type DirectoryEngineRequest } from './schemas';

export type DirectoryEngineErrorCode =
  | 'DIRECTORY_INVALID_REQUEST'
  | 'DIRECTORY_MACHINE_NOT_FOUND'
  | 'DIRECTORY_MACHINE_NOT_READY'
  | 'DIRECTORY_CAPABILITY_UNAVAILABLE'
  | 'DIRECTORY_RUNTIME_MISMATCH'
  | 'DIRECTORY_ADDS_ROLE_NOT_INSTALLED'
  | 'DIRECTORY_NETWORK_NOT_READY'
  | 'DIRECTORY_DSRM_SECRET_FAILED'
  | 'DIRECTORY_FOREST_EXISTS'
  | 'DIRECTORY_NOT_FOUND'
  | 'DIRECTORY_INVALID_DN'
  | 'DIRECTORY_FILTER_INVALID'
  | 'DIRECTORY_INVALID_DOMAIN_NAME'
  | 'DIRECTORY_INVALID_NETBIOS_NAME'
  | 'DIRECTORY_DC_NOT_FOUND'
  | 'DIRECTORY_NTDS_NOT_RUNNING'
  | 'DIRECTORY_NOT_AUTHORIZED'
  | 'DIRECTORY_PERSISTENCE_FAILED'
  | 'DIRECTORY_NOT_SUPPORTED';

export interface DirectoryEngineError {
  code: DirectoryEngineErrorCode;
  message: string;
  details?: Record<string, unknown>;
}

export type DirectoryEngineResult<T> =
  | { ok: true; result: T; directoryRevision: number }
  | { ok: false; error: DirectoryEngineError };

function failure(code: DirectoryEngineErrorCode, message: string, details?: Record<string, unknown>): DirectoryEngineResult<never> {
  return { ok: false, error: { code, message, details } };
}

function makeId(prefix: string): string {
  return prefix + '-' + crypto.randomUUID();
}

function stringValue(value: string) {
  return [{ type: 'string' as const, value }];
}

function integerValue(value: number) {
  return [{ type: 'integer' as const, value }];
}

function escapeRdnValue(value: string): string {
  return value
    .replace(/\\/g, '\\\\')
    .replace(/,/g, '\\,')
    .replace(/\+/g, '\\+')
    .replace(/"/g, '\\"')
    .replace(/</g, '\\<')
    .replace(/>/g, '\\>')
    .replace(/;/g, '\\;')
    .replace(/=/g, '\\=')
    .replace(/^ /, '\\ ')
    .replace(/ $/, '\\ ')
    .replace(/^#/, '\\#');
}

function normalizeDomainDnsName(value: string): string | null {
  const name = value.trim().replace(/\.$/, '').toLowerCase();
  const labels = name.split('.');
  if (labels.length < 2 || name.length > 253) return null;
  if (labels.some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return null;
  return name;
}

function normalizeNetbiosName(value: string): string | null {
  const name = value.trim().toUpperCase();
  return /^[A-Z0-9](?:[A-Z0-9-]{0,13}[A-Z0-9])?$/.test(name) ? name : null;
}

function createDomainSid(): string {
  const values = crypto.getRandomValues(new Uint32Array(3));
  return 'S-1-5-21-' + values[0] + '-' + values[1] + '-' + values[2];
}

function encodeBase64(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function defaultDacl(domainSid: string): AccessControlEntry[] {
  const full = 0x000f01ff;
  const read = 0x00020094;
  const inherited = ['container-inherit', 'object-inherit'] as Array<'container-inherit' | 'object-inherit'>;
  return [
    { aceType: 'allow', trusteeSid: 'S-1-5-18', accessMask: full, inheritanceFlags: inherited, propagationFlags: [], inherited: false },
    { aceType: 'allow', trusteeSid: domainSid + '-512', accessMask: full, inheritanceFlags: inherited, propagationFlags: [], inherited: false },
    { aceType: 'allow', trusteeSid: 'S-1-5-11', accessMask: read, inheritanceFlags: inherited, propagationFlags: [], inherited: false }
  ];
}

function addObject(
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
  options: { rootDn?: string; objectGuid?: string; objectSid?: string } = {}
): DirectoryObjectRecord {
  const objectId = makeId('directory-object');
  const descriptorId = makeId('security-descriptor');
  const descriptor: SecurityDescriptor = {
    id: descriptorId,
    revision: 1,
    ownerSid: domainSid + '-512',
    groupSid: domainSid + '-512',
    controlFlags: ['DACL_PRESENT', 'SACL_PRESENT'],
    dacl: defaultDacl(domainSid),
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
  return object;
}

function addLinkedValue(
  replica: DirectoryReplicaState,
  partitionId: string,
  invocationId: string,
  usnAllocator: { value: number },
  sourceObjectId: string,
  targetObjectId: string,
  kind: 'member' | 'gpo-link',
  options: { order?: number; flags?: number } = {}
): void {
  const id = makeId('directory-link');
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
    version: 1,
    originatingInvocationId: invocationId,
    originatingUsn: usn
  };
}

function createReplica(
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
    invocationId,
    highestCommittedUsn: 0,
    upToDatenessVector: {},
    attributeReplicationMetadata: {},
    revision: 0
  };
}

function appendDirectoryEvent(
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

function addGroup(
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

function addUser(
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

function preflightFailure(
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
  if (Object.keys(lab.runtimeState.forests).length || Object.keys(lab.runtimeState.domainControllers).length) {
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
  const functionalLevel = (request.functionalLevel || 'WindowsServer2025') as ForestState['functionalLevel'];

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
    name: stringValue(domainDnsName)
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
    options: integerValue(0)
  });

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

  const administrator = addUser(domainReplica, domainPartitionId, domainSid, now, usnAllocator, users, 'Administrator', 500, 512, 513);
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
      { type: 'string', value: 'GC/' + machineName.toLowerCase() + '.' + domainDnsName }
    ]
  }, { objectSid: domainSid + '-1000' });

  server.attributes.serverReference = stringValue(computer.distinguishedName);

  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, domainAdmins.id, administrator.id, 'member');
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, enterpriseAdmins.id, administrator.id, 'member');
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, schemaAdmins.id, administrator.id, 'member');
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, builtinAdministrators.id, domainAdmins.id, 'member');
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, builtinAdministrators.id, enterpriseAdmins.id, 'member');
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, domainControllers.id, computer.id, 'member');

  const policies = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'container'], 'CN', 'Policies', system, {});
  const defaultDomainPolicyGuid = '31b2f340-016d-11d2-945f-00c04fb984f9';
  const defaultDcPolicyGuid = '6ac1786c-016f-11d2-945f-00c04fb984f9';
  const domainPolicyPath = '\\\\' + domainDnsName + '\\SYSVOL\\' + domainDnsName + '\\Policies\\{' + defaultDomainPolicyGuid.toUpperCase() + '}';
  const dcPolicyPath = '\\\\' + domainDnsName + '\\SYSVOL\\' + domainDnsName + '\\Policies\\{' + defaultDcPolicyGuid.toUpperCase() + '}';
  const defaultDomainPolicy = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'groupPolicyContainer'], 'CN', '{' + defaultDomainPolicyGuid.toUpperCase() + '}', policies, {
    displayName: stringValue('Default Domain Policy'),
    gPCFileSysPath: stringValue(domainPolicyPath),
    versionNumber: integerValue(0),
    flags: integerValue(0)
  }, { objectGuid: defaultDomainPolicyGuid });
  const defaultDcPolicy = addObject(domainReplica, domainPartitionId, domainSid, now, usnAllocator, ['top', 'groupPolicyContainer'], 'CN', '{' + defaultDcPolicyGuid.toUpperCase() + '}', policies, {
    displayName: stringValue('Default Domain Controllers Policy'),
    gPCFileSysPath: stringValue(dcPolicyPath),
    versionNumber: integerValue(0),
    flags: integerValue(0)
  }, { objectGuid: defaultDcPolicyGuid });
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, domainRoot.id, defaultDomainPolicy.id, 'gpo-link', { order: 1, flags: 0 });
  addLinkedValue(domainReplica, domainPartitionId, invocationId, usnAllocator, domainControllersOu.id, defaultDcPolicy.id, 'gpo-link', { order: 1, flags: 0 });

  const replicas: DirectoryReplicaState[] = [schemaReplica, configurationReplica, domainReplica];
  for (const replica of replicas) {
    replica.highestCommittedUsn = usnAllocator.value;
    replica.upToDatenessVector[invocationId] = usnAllocator.value;
  }

  const forest: ForestState = {
    id: forestId,
    rootDomainId: domainId,
    schemaPartitionId,
    configurationPartitionId,
    functionalLevel
  };
  const domain: DomainState = {
    id: domainId,
    forestId,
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
    ntdsServiceState: 'stopped'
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

const DIRECTORY_FILTER_ATTRIBUTES = new Set([
  'cn', 'ou', 'name', 'distinguishedname', 'objectclass', 'objectguid', 'objectsid',
  'samaccountname', 'userprincipalname', 'displayname', 'description', 'givenname', 'sn',
  'useraccountcontrol', 'primarygroupid', 'member', 'memberof', 'manager', 'dnshostname',
  'serviceprincipalname', 'gplink', 'gpoptions', 'fsmoroleowner', 'gpcfilesyspath',
  'versionnumber', 'flags', 'grouptype', 'dc', 'netbiosname', 'ntsecuritydescriptor'
]);

function directoryObjectAttributeValues(object: DirectoryObjectRecord, attribute: string): DirectoryAttributeValue[] {
  const key = attribute.toLowerCase();
  if (key === 'objectguid') return [{ type: 'guid', value: object.objectGuid }];
  if (key === 'objectsid') return object.objectSid ? [{ type: 'sid', value: object.objectSid }] : [];
  if (key === 'objectclass') return object.objectClasses.map(value => ({ type: 'string', value }));
  if (key === 'distinguishedname') return [{ type: 'dn', value: object.distinguishedName }];
  if (key === 'cn' && object.rdnAttribute.toLowerCase() === 'cn') return [{ type: 'string', value: object.rdnValue }];
  if (key === 'ou' && object.rdnAttribute.toLowerCase() === 'ou') return [{ type: 'string', value: object.rdnValue }];
  if (key === 'dc' && object.rdnAttribute.toLowerCase() === 'dc') {
    const values = object.attributes.dc;
    return values || [{ type: 'string', value: object.rdnValue }];
  }
  const name = Object.keys(object.attributes).find(candidate => candidate.toLowerCase() === key);
  return name ? object.attributes[name] : [];
}

function directoryAttributeValueEquals(left: DirectoryAttributeValue, right: DirectoryAttributeValue): boolean {
  if (left.type !== right.type) return false;
  if (left.type === 'string' && right.type === 'string') return left.value.toLowerCase() === right.value.toLowerCase();
  if (left.type === 'dn' && right.type === 'dn') return left.value.toLowerCase() === right.value.toLowerCase();
  return left.value === right.value;
}

function matchesDirectoryFilter(object: DirectoryObjectRecord, filter: {
  op: 'and' | 'or' | 'not' | 'eq' | 'present' | 'prefix';
  filters?: any[];
  filter?: any;
  attribute?: string;
  value?: any;
}): boolean {
  if (filter.op === 'and') return (filter.filters || []).every(child => matchesDirectoryFilter(object, child));
  if (filter.op === 'or') return (filter.filters || []).some(child => matchesDirectoryFilter(object, child));
  if (filter.op === 'not') return !matchesDirectoryFilter(object, filter.filter);
  const values = directoryObjectAttributeValues(object, filter.attribute || '');
  if (filter.op === 'present') return values.length > 0;
  if (filter.op === 'eq') return values.some(value => directoryAttributeValueEquals(value, filter.value));
  if (filter.op === 'prefix') {
    return values.some(value => value.type === 'string' && value.value.toLowerCase().startsWith(String(filter.value || '').toLowerCase()));
  }
  return false;
}

function parentDistinguishedName(dn: string): string | null {
  let escaped = false;
  for (let index = 0; index < dn.length; index += 1) {
    const character = dn[index];
    if (escaped) { escaped = false; continue; }
    if (character === '\\\\') { escaped = true; continue; }
    if (character === ',') return dn.slice(index + 1);
  }
  return null;
}

function isWithinDistinguishedName(dn: string, baseDn: string): boolean {
  const candidate = dn.toLowerCase();
  const base = baseDn.toLowerCase();
  return candidate === base || candidate.endsWith(',' + base);
}

function objectMatchesSearchScope(object: DirectoryObjectRecord, baseDn: string | undefined, scope: 'base' | 'one-level' | 'subtree'): boolean {
  if (!baseDn) return true;
  if (scope === 'base') return object.distinguishedName.toLowerCase() === baseDn.toLowerCase();
  if (scope === 'one-level') return parentDistinguishedName(object.distinguishedName)?.toLowerCase() === baseDn.toLowerCase();
  return isWithinDistinguishedName(object.distinguishedName, baseDn);
}

export class DirectoryEngine {
  constructor(
    private readonly repository: LabRepository,
    private readonly secretVault: SecretVault = new SecretVault(),
    private readonly now: () => number = () => Date.now()
  ) {}

  async execute(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    operation: string,
    argumentsValue: unknown,
    correlationId: string = crypto.randomUUID()
  ): Promise<DirectoryEngineResult<unknown>> {
    const args = argumentsValue && typeof argumentsValue === 'object' && !Array.isArray(argumentsValue)
      ? argumentsValue as Record<string, unknown>
      : {};
    const parsed = DirectoryEngineRequestSchema.safeParse({ operation, arguments: args });
    if (!parsed.success) {
      return failure('DIRECTORY_INVALID_REQUEST', 'The Directory Engine request failed schema validation.', {
        issues: parsed.error.issues.map(issue => ({ path: issue.path, message: issue.message }))
      });
    }

    if (parsed.data.operation === 'forest.bootstrap') {
      const bootstrapArguments = parsed.data.arguments;
      let secretRef: SecretRef;
      try {
        secretRef = await this.secretVault.create(labId, 'dsrm-password', bootstrapArguments.dsrmPassword, callerMachineId);
      } catch (cause) {
        return failure('DIRECTORY_DSRM_SECRET_FAILED', cause instanceof Error ? cause.message : 'The DSRM SecretRef could not be created.');
      }
      try {
        const result = await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          const value = createForest(current, callerMachineId, runtimeId, bootstrapArguments, secretRef, this.now(), correlationId);
          return { value, changed: value.ok };
        });
        if (!result.ok) await this.secretVault.delete(labId, secretRef, callerMachineId);
        return result;
      } catch (cause) {
        await this.secretVault.delete(labId, secretRef, callerMachineId).catch(() => {});
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Forest could not be persisted.');
      }
    }

    if (parsed.data.operation === 'dc.activate') {
      const activationArguments = parsed.data.arguments;
      try {
        return await this.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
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
          appendDirectoryEvent(current, callerMachineId, correlationId, this.now(), 'directory.dc.activated', {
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

    try {
      const lab = await this.repository.getLab(labId);
      if (!lab.blueprint.machines[callerMachineId]) return failure('DIRECTORY_MACHINE_NOT_FOUND', 'The caller Machine does not exist in this Lab.');
      const request = parsed.data;
      switch (request.operation) {
        case 'forest.get': {
          const forestId = request.arguments.forestId || Object.keys(lab.runtimeState.forests)[0];
          const forest = forestId ? lab.runtimeState.forests[forestId] : undefined;
          return forest
            ? { ok: true, result: forest, directoryRevision: lab.runtimeState.directoryRevision }
            : failure('DIRECTORY_NOT_FOUND', 'No Forest was found in this Lab.');
        }
        case 'domain.get': {
          const domainId = request.arguments.domainId || Object.keys(lab.runtimeState.domains)[0];
          const domain = domainId ? lab.runtimeState.domains[domainId] : undefined;
          return domain
            ? { ok: true, result: domain, directoryRevision: lab.runtimeState.directoryRevision }
            : failure('DIRECTORY_NOT_FOUND', 'No Domain was found in this Lab.');
        }
        case 'partition.list': {
          const partitions = Object.values(lab.runtimeState.directoryPartitions)
            .filter(partition => !request.arguments.forestId || partition.forestId === request.arguments.forestId);
          return { ok: true, result: partitions, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'dc.list': {
          const domainControllers = Object.values(lab.runtimeState.domainControllers)
            .filter(dc => !request.arguments.domainId || dc.domainId === request.arguments.domainId);
          return { ok: true, result: domainControllers, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'replica.list': {
          const replicas = Object.values(lab.runtimeState.directoryReplicas)
            .filter(replica => !request.arguments.domainControllerId || replica.domainControllerId === request.arguments.domainControllerId)
            .map(replica => ({
              id: replica.id,
              partitionId: replica.partitionId,
              domainControllerId: replica.domainControllerId,
              mode: replica.mode,
              objectCount: Object.keys(replica.objects).length,
              revision: replica.revision,
              highestCommittedUsn: replica.highestCommittedUsn
            }));
          return { ok: true, result: replicas, directoryRevision: lab.runtimeState.directoryRevision };
        }
        case 'object.get': {
          const lookup = request.arguments;
          const replicas = Object.values(lab.runtimeState.directoryReplicas)
            .filter(replica => !lookup.partitionId || replica.partitionId === lookup.partitionId);
          const matches = replicas.flatMap(replica => Object.values(replica.objects).filter(object => {
            if (lookup.objectId) return object.id === lookup.objectId;
            if (lookup.objectGuid) return object.objectGuid.toLowerCase() === lookup.objectGuid.toLowerCase();
            if (lookup.objectSid) return object.objectSid?.toLowerCase() === lookup.objectSid.toLowerCase();
            return object.distinguishedName.toLowerCase() === lookup.distinguishedName?.toLowerCase();
          }));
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
          const candidates = Object.values(lab.runtimeState.directoryReplicas)
            .filter(replica => !search.partitionId || replica.partitionId === search.partitionId)
            .flatMap(replica => Object.values(replica.objects))
            .filter(object => object.lifecycle === 'live')
            .filter(object => objectMatchesSearchScope(object, search.baseDn, search.scope))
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
      }
    } catch (cause) {
      return failure('DIRECTORY_NOT_FOUND', cause instanceof Error ? cause.message : 'The Lab could not be read.');
    }

    return failure('DIRECTORY_NOT_SUPPORTED', 'The requested Directory Engine operation is not implemented in this phase.', { operation });
  }
}
