import { z } from 'zod';
import {
  MachineNetworkConfigSchema,
  NetworkAttachmentDefinitionSchema,
  NetworkDeviceDefinitionSchema,
  NetworkDeviceRuntimeStateSchema,
  NetworkInterfaceDefinitionSchema,
  NetworkLinkDefinitionSchema,
  NetworkSegmentDefinitionSchema,
  SubnetDefinitionSchema
} from '../engine/network/schemas';

const id = z.string().min(1).max(128);

const MachineDefinitionSchema = z.object({
  id,
  labId: id,
  displayName: z.string().min(1).max(64),
  kind: z.enum(['windows-server', 'windows-workstation', 'linux-host']),
  osProfileId: id,
  osProfileVersion: id,
  hardware: z.object({
    vcpu: z.number().int().min(1).max(256),
    memoryMB: z.number().int().min(256).max(4_194_304),
    diskMB: z.number().int().positive().optional()
  }),
  tags: z.array(z.string().max(64))
});

const MachineTrustReferenceSchema = z.object({
  id, pairId: id, generation: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  endpoint: z.enum(['member', 'dc']), format: z.literal('utf16le-machine-password')
}).strict();

const MachineRuntimeBaseSchema = z.object({
  domainMembership: z.object({
    kind: z.literal('account-provisioned'),
    phase: z.enum(['account-provisioned','account-enabled','joined']).optional(),
    secureChannelState: z.enum(['not-established','established']).optional(),
    domainId: id, domainControllerId: id,
    computerObjectId: id,
    computerName: z.string().regex(/^(?!\\d+$)[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?$/i).optional(),
    preparedAt: z.number().finite(),
    machineTrustRef: MachineTrustReferenceSchema.extend({ endpoint: z.literal('member') }).optional()
  }).strict().optional(),
  machineId: id,
  revision: z.number().int().nonnegative(),
  powerState: z.enum(['stopped', 'starting', 'running', 'stopping', 'error']),
  bootState: z.enum(['off', 'booting', 'ready', 'restarting', 'failed'])
});

const MachineRuntimeStateSchema = z.discriminatedUnion('ownershipMode', [
  MachineRuntimeBaseSchema.extend({
    ownershipMode: z.literal('legacy-isolated'),
    providerSnapshotRevision: z.number().int().nonnegative()
  }),
  MachineRuntimeBaseSchema.extend({
    ownershipMode: z.literal('canonical'),
    system: z.record(z.string(), z.unknown()),
    localSecurity: z.record(z.string(), z.unknown()),
    installedRoles: z.record(z.string(), z.unknown()),
    windowsServices: z.record(z.string(), z.unknown()),
    filesystem: z.record(z.string(), z.unknown()),
    registry: z.record(z.string(), z.unknown()),
    eventLog: z.record(z.string(), z.unknown()),
    extensions: z.record(z.string(), z.unknown())
  })
]);

const NetworkSimulationEventSchema = z.object({
  id,
  labId: id,
  machineId: id.optional(),
  correlationId: id,
  sequence: z.number().int().nonnegative(),
  simulatedAt: z.number().finite(),
  type: z.string().min(1).max(128),
  payload: z.record(z.string(), z.unknown())
});

const ipv4Text = z.string().regex(/^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/);
const dnsName = z.string().min(1).max(253);
const ServiceBindingSchema = z.object({
  interfaceId: id,
  address: ipv4Text.optional(),
  port: z.number().int().min(1).max(65535),
  transport: z.enum(['tcp', 'udp'])
});
const DnsRecordBaseSchema = z.object({
  id,
  ownerName: z.string().min(1).max(253),
  ttl: z.number().int().min(0).max(2147483647)
});
const ipv6Text = z.ipv6();
const DnsResourceRecordSchema = z.discriminatedUnion('type', [
  DnsRecordBaseSchema.extend({ type: z.literal('A'), data: z.object({ address: ipv4Text }) }),
  DnsRecordBaseSchema.extend({ type: z.literal('AAAA'), data: z.object({ address: ipv6Text }) }),
  DnsRecordBaseSchema.extend({ type: z.literal('CNAME'), data: z.object({ target: dnsName }) }),
  DnsRecordBaseSchema.extend({ type: z.literal('NS'), data: z.object({ target: dnsName }) }),
  DnsRecordBaseSchema.extend({ type: z.literal('PTR'), data: z.object({ target: dnsName }) }),
  DnsRecordBaseSchema.extend({ type: z.literal('MX'), data: z.object({ preference: z.number().int().min(0).max(65535), exchange: dnsName }) }),
  DnsRecordBaseSchema.extend({ type: z.literal('SRV'), data: z.object({
    priority: z.number().int().min(0).max(65535),
    weight: z.number().int().min(0).max(65535),
    port: z.number().int().min(0).max(65535),
    target: dnsName
  }) }),
  DnsRecordBaseSchema.extend({ type: z.literal('TXT'), data: z.object({ strings: z.array(z.string().max(255)).min(1).max(16) }) }),
  DnsRecordBaseSchema.extend({ type: z.literal('SOA'), data: z.object({
    primaryServer: dnsName,
    responsibleParty: dnsName,
    refresh: z.number().int().min(0).max(2147483647),
    retry: z.number().int().min(0).max(2147483647),
    expire: z.number().int().min(0).max(2147483647),
    minimum: z.number().int().min(0).max(2147483647)
  }) })
]);
const DnsZoneStateSchema = z.object({
  id,
  name: dnsName,
  kind: z.literal('primary'),
  storage: z.literal('file'),
  fileName: z.string().min(1).max(512),
  paused: z.boolean(),
  serial: z.number().int().min(1).max(4294967295),
  records: z.array(DnsResourceRecordSchema).max(10000)
});
const DirectoryDnsZoneStateSchema = DnsZoneStateSchema.omit({ fileName: true, storage: true }).extend({
  storage: z.literal('directory'),
  partitionId: id,
  replicationScope: z.enum(['domain', 'forest'])
}).strict();
const DnsServiceConfigurationSchema = z.object({
  recursionEnabled: z.literal(false),
  allowZoneTransfers: z.literal(false),
  listenOn: z.literal('bound-interfaces')
});
const DnsServiceRuntimeDataSchema = z.object({
  zones: z.record(z.string(), DnsZoneStateSchema)
});

const HttpServiceConfigurationSchema = z.object({
  listenOn: z.literal('bound-interfaces'),
  authentication: z.literal('kerberos-negotiate'),
  servicePrincipalNames: z.array(z.string().min(6).max(512)
    .regex(/^HTTP\/[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/i)).max(32)
}).strict();
const HttpServiceRuntimeDataSchema = z.object({
  requestCount: z.number().int().nonnegative()
}).strict();
const SmbServiceConfigurationSchema = z.object({
  listenOn: z.literal('bound-interfaces'),
  authentication: z.literal('kerberos'),
  servicePrincipalNames: z.array(z.string().min(6).max(512)
    .regex(/^CIFS\/[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/i)).max(32),
  supportedDialects: z.array(z.union([z.literal(0x0202), z.literal(0x0210)])).min(1).max(2),
  serverGuid: z.string().uuid()
}).strict();
const SmbServiceRuntimeDataSchema = z.object({
  negotiateCount: z.number().int().nonnegative(),
  sessionSetupCount: z.number().int().nonnegative(),
}).strict();
const ServiceInstanceBaseSchema = z.object({
  id,
  hostMachineId: id,
  status: z.enum(['stopped', 'starting', 'running', 'failed']),
  bindings: z.array(ServiceBindingSchema).max(32),
  revision: z.number().int().nonnegative()
});
const DnsServiceInstanceSchema = ServiceInstanceBaseSchema.extend({
  serviceType: z.literal('dns'),
  bindings: z.array(ServiceBindingSchema.refine(binding => binding.port === 53 && binding.transport === 'udp', 'DNS v1 bindings must use UDP port 53')).min(1).max(32),
  configuration: DnsServiceConfigurationSchema,
  runtimeData: DnsServiceRuntimeDataSchema
});
const HttpServiceInstanceSchema = ServiceInstanceBaseSchema.extend({
  serviceType: z.literal('http'),
  bindings: z.array(ServiceBindingSchema.refine(
    binding => binding.port === 80 && binding.transport === 'tcp',
    'HTTP v1 bindings must use TCP port 80'
  )).min(1).max(32),
  configuration: HttpServiceConfigurationSchema,
  runtimeData: HttpServiceRuntimeDataSchema
});
const SmbServiceInstanceSchema = ServiceInstanceBaseSchema.extend({
  serviceType: z.literal('smb'),
  bindings: z.array(ServiceBindingSchema.refine(
    binding => binding.port === 445 && binding.transport === 'tcp',
    'SMB v1 bindings must use TCP port 445'
  )).min(1).max(32),
  configuration: SmbServiceConfigurationSchema,
  runtimeData: SmbServiceRuntimeDataSchema
});
const ReservedProtocolServiceInstanceSchema = ServiceInstanceBaseSchema.extend({
  serviceType: z.enum(['dhcp', 'ldap', 'kerberos-kdc', 'rpc', 'winrm']),
  status: z.literal('stopped'),
  bindings: z.tuple([]),
  configuration: z.record(z.string(), z.unknown()),
  runtimeData: z.record(z.string(), z.unknown())
});
const ServiceInstanceSchema = z.discriminatedUnion('serviceType', [
  DnsServiceInstanceSchema,
  HttpServiceInstanceSchema,
  SmbServiceInstanceSchema,
  ReservedProtocolServiceInstanceSchema
]);
const ProtocolServiceEventSchema = z.object({
  id,
  labId: id,
  serviceInstanceId: id.optional(),
  hostMachineId: id.optional(),
  correlationId: id,
  sequence: z.number().int().nonnegative(),
  simulatedAt: z.number().finite(),
  recordedAt: z.number().finite(),
  type: z.string().min(1).max(128),
  payload: z.record(z.string(), z.unknown())
});

const directoryGuid = z.string().uuid();
const directorySid = z.string().regex(/^S-1-(?:\d+-)*\d+$/i);
const DirectoryAttributeValueSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('string'), value: z.string().max(1_000_000) }),
  z.object({ type: z.literal('integer'), value: z.number().int().min(-Number.MAX_SAFE_INTEGER).max(Number.MAX_SAFE_INTEGER) }),
  z.object({ type: z.literal('boolean'), value: z.boolean() }),
  z.object({ type: z.literal('guid'), value: directoryGuid }),
  z.object({ type: z.literal('sid'), value: directorySid }),
  z.object({ type: z.literal('dn'), value: z.string().min(1).max(2048) }),
  z.object({ type: z.literal('binary-base64'), value: z.string().max(1_000_000) })
]);
const SecretRefSchema = z.object({
  id,
  purpose: z.enum(['dsrm-password', 'directory-user-password', 'trust-secret']),
  format: z.literal('pbkdf2-sha256')
});
const DirectoryObjectRecordSchema = z.object({
  id,
  objectGuid: directoryGuid,
  objectSid: directorySid.optional(),
  partitionId: id,
  objectClasses: z.array(z.string().min(1).max(128)).min(1).max(32),
  rdnAttribute: z.string().min(1).max(128),
  rdnValue: z.string().min(1).max(1024),
  namingContextRoot: z.boolean(),
  distinguishedName: z.string().min(1).max(2048),
  parentId: id.optional(),
  attributes: z.record(z.string().min(1).max(128), z.array(DirectoryAttributeValueSchema).max(1000)),
  credentialRef: SecretRefSchema.optional(),
  machineTrustRef: MachineTrustReferenceSchema.extend({ endpoint: z.literal('dc') }).optional(),
  securityDescriptorId: id.optional(),
  lifecycle: z.enum(['live', 'deleted']),
  createdAt: z.number().finite(),
  modifiedAt: z.number().finite(),
  usnCreated: z.number().int().nonnegative(),
  usnChanged: z.number().int().nonnegative()
});
const AccessControlEntrySchema = z.object({
  aceType: z.enum(['allow', 'deny', 'audit']),
  trusteeSid: directorySid,
  accessMask: z.number().int().min(0).max(0xffffffff),
  objectTypeGuid: directoryGuid.optional(),
  inheritedObjectTypeGuid: directoryGuid.optional(),
  inheritanceFlags: z.array(z.enum(['container-inherit', 'object-inherit'])).max(2),
  propagationFlags: z.array(z.enum(['no-propagate', 'inherit-only'])).max(2),
  inherited: z.boolean(),
  auditFlags: z.array(z.enum(['success', 'failure'])).max(2).optional()
}).superRefine((ace, context) => {
  if (ace.auditFlags && (ace.aceType !== 'audit' || new Set(ace.auditFlags).size !== ace.auditFlags.length)) {
    context.addIssue({ code: 'custom', path: ['auditFlags'], message: 'Audit flags must be unique and are valid only on audit ACEs.' });
  }
});
const SecurityDescriptorSchema = z.object({
  id,
  revision: z.number().int().positive(),
  ownerSid: directorySid.optional(),
  groupSid: directorySid.optional(),
  controlFlags: z.array(z.string().min(1).max(64)).max(32),
  dacl: z.array(AccessControlEntrySchema).max(4096),
  sacl: z.array(AccessControlEntrySchema).max(4096)
});
const DirectoryLinkedValueSchema = z.object({
  id,
  partitionId: id,
  sourceObjectId: id,
  targetObjectId: id,
  kind: z.enum(['member', 'gpo-link']),
  order: z.number().int().positive().optional(),
  options: z.number().int().min(0).max(3).optional(),
  version: z.number().int().positive(),
  originatingInvocationId: directoryGuid,
  originatingUsn: z.number().int().nonnegative()
}).superRefine((value, context) => {
  if (value.kind === 'member' && (value.order != null || value.options != null)) {
    context.addIssue({ code: 'custom', path: ['options'], message: 'Membership links cannot carry GPO ordering or option flags.' });
  }
  if (value.kind === 'gpo-link' && value.order == null) {
    context.addIssue({ code: 'custom', path: ['order'], message: 'GPO links require an explicit one-based link order.' });
  }
});
const AttributeReplicationMetadataSchema = z.object({
  objectId: id,
  attributeName: z.string().min(1).max(128),
  version: z.number().int().positive(),
  originatingChangeTime: z.number().finite(),
  originatingInvocationId: directoryGuid,
  originatingUsn: z.number().int().nonnegative(),
  localUsn: z.number().int().nonnegative()
});
const DirectoryReplicaStateSchema = z.object({
  id,
  partitionId: id,
  domainControllerId: id,
  mode: z.enum(['writable', 'read-only', 'partial']),
  objects: z.record(z.string(), DirectoryObjectRecordSchema),
  securityDescriptors: z.record(z.string(), SecurityDescriptorSchema),
  linkedValues: z.record(z.string(), DirectoryLinkedValueSchema),
  invocationId: directoryGuid,
  highestCommittedUsn: z.number().int().nonnegative(),
  upToDatenessVector: z.record(z.string(), z.number().int().nonnegative()),
  attributeReplicationMetadata: z.record(z.string(), AttributeReplicationMetadataSchema),
  dnsZones: z.record(z.string(), DirectoryDnsZoneStateSchema).optional(),
  revision: z.number().int().nonnegative()
});
const MachineCapabilitySnapshotSchema = z.object({
  machineId: id,
  runtimeId: id,
  providerId: z.literal('winlab'),
  revision: z.number().int().nonnegative(),
  capturedAt: z.number().finite(),
  installedRoles: z.array(z.string().min(1).max(128)).max(512),
  windowsServices: z.record(z.string().min(1).max(128), z.enum(['running', 'stopped', 'failed']))
});
const ForestStateSchema = z.object({
  id,
  rootDomainId: id,
  schemaPartitionId: id,
  configurationPartitionId: id,
  functionalLevel: z.string().min(1).max(64).optional()
});
const RidAllocationStateSchema = z.object({
  nextRid: z.number().int().min(1000).max(0xffffffff),
  poolStart: z.number().int().min(1000).max(0xffffffff).optional(),
  poolEnd: z.number().int().min(1000).max(0xffffffff).optional(),
  ridMasterDcId: id.optional()
}).refine(value => value.poolStart == null || value.poolEnd == null || value.poolStart <= value.poolEnd,
  'RID pool start must not exceed its end.');
const DomainStateSchema = z.object({
  id,
  forestId: id,
  namingContextPartitionId: id,
  rootObjectId: id,
  netbiosName: z.string().min(1).max(15),
  dnsName: z.string().min(1).max(253),
  domainGuid: z.string().uuid(),
  domainSid: z.string().min(1).max(128),
  ridAllocation: RidAllocationStateSchema,
  functionalLevel: z.string().min(1).max(64).optional()
});
const DirectoryPartitionStateSchema = z.object({
  id,
  forestId: id,
  kind: z.enum(['domain', 'schema', 'configuration', 'application']),
  namingContextDn: z.string().min(1).max(2048),
  rootObjectId: id,
  domainId: id.optional()
});
const DomainControllerStateSchema = z.object({
  id,
  machineId: id,
  domainId: id,
  serverObjectId: id,
  ntdsSettingsObjectId: id,
  dsrmSecretRef: SecretRefSchema,
  siteId: id.optional(),
  isGlobalCatalog: z.boolean(),
  promotionState: z.enum(['provisioning', 'active', 'failed']),
  ntdsServiceState: z.enum(['running', 'stopped', 'failed'])
});
const SysvolFileStateSchema = z.object({
  path: z.string().min(1).max(2048),
  contentRef: z.string().min(1).max(512).optional(),
  contentBase64: z.string().max(4_000_000).optional(),
  version: z.number().int().nonnegative(),
  modifiedAt: z.number().finite()
}).refine(value => Number(value.contentRef != null) + Number(value.contentBase64 != null) === 1,
  'A SYSVOL file must contain exactly one content reference or inline Base64 payload.');
const SysvolReplicaStateSchema = z.object({
  domainControllerId: id,
  files: z.record(z.string(), SysvolFileStateSchema),
  version: z.number().int().nonnegative()
});
const DirectoryEventSchema = z.object({
  id,
  labId: id,
  partitionId: id.optional(),
  replicaId: id.optional(),
  domainControllerId: id.optional(),
  actorSid: directorySid.optional(),
  correlationId: id,
  sequence: z.number().int().positive(),
  simulatedAt: z.number().finite(),
  recordedAt: z.number().finite(),
  type: z.string().min(1).max(128),
  payload: z.record(z.string(), z.unknown())
});

const LabRecordBaseSchema = z.object({
  format: z.literal('ad-lab'),
  schemaVersion: z.literal(4),
  metadata: z.object({
    id,
    name: z.string().min(1).max(128),
    createdAt: z.number().finite(),
    updatedAt: z.number().finite(),
    blueprintRevision: z.number().int().nonnegative(),
    runtimeRevision: z.number().int().nonnegative(),
    layoutRevision: z.number().int().nonnegative(),
    tags: z.array(z.string().max(64))
  }),
  blueprint: z.object({
    labId: id,
    machines: z.record(z.string(), MachineDefinitionSchema),
    networkInterfaces: z.record(z.string(), NetworkInterfaceDefinitionSchema),
    networkSegments: z.record(z.string(), NetworkSegmentDefinitionSchema),
    subnets: z.record(z.string(), SubnetDefinitionSchema),
    networkDevices: z.record(z.string(), NetworkDeviceDefinitionSchema),
    networkAttachments: z.record(z.string(), NetworkAttachmentDefinitionSchema),
    networkLinks: z.record(z.string(), NetworkLinkDefinitionSchema)
  }),
  runtimeState: z.object({
    machines: z.record(z.string(), MachineRuntimeStateSchema),
    machineNetworks: z.record(z.string(), MachineNetworkConfigSchema),
    networkDevices: z.record(z.string(), NetworkDeviceRuntimeStateSchema),
    networkRevision: z.number().int().nonnegative(),
    networkEvents: z.array(NetworkSimulationEventSchema).max(1000),
    services: z.record(z.string(), ServiceInstanceSchema),
    serviceRevision: z.number().int().nonnegative(),
    serviceEvents: z.array(ProtocolServiceEventSchema).max(1000),
    machineCapabilities: z.record(z.string(), MachineCapabilitySnapshotSchema),
    forests: z.record(z.string(), ForestStateSchema),
    domains: z.record(z.string(), DomainStateSchema),
    directoryPartitions: z.record(z.string(), DirectoryPartitionStateSchema),
    domainControllers: z.record(z.string(), DomainControllerStateSchema),
    directoryReplicas: z.record(z.string(), DirectoryReplicaStateSchema),
    sysvolReplicas: z.record(z.string(), SysvolReplicaStateSchema),
    directoryRevision: z.number().int().nonnegative(),
    directoryEvents: z.array(DirectoryEventSchema).max(2000),
    directoryEventSequence: z.number().int().nonnegative(),
    clock: z.object({
      mode: z.enum(['realtime', 'manual']),
      simulatedNow: z.number().finite(),
      speed: z.number().positive(),
      paused: z.boolean()
    })
  }),
  layout: z.object({
    nodes: z.record(z.string(), z.object({
      x: z.number().finite(),
      y: z.number().finite(),
      width: z.number().positive().optional(),
      height: z.number().positive().optional()
    })),
    viewport: z.object({
      x: z.number().finite(),
      y: z.number().finite(),
      zoom: z.number().positive()
    })
  })
});

export const LabRecordSchema = LabRecordBaseSchema.superRefine((lab, context) => {
  const labId = lab.metadata.id;
  const { blueprint, runtimeState, layout } = lab;
  const resourceIds = new Set<string>();

  const issue = (path: Array<string | number>, message: string) => {
    context.addIssue({ code: 'custom', path, message });
  };

  if (blueprint.labId !== labId) issue(['blueprint', 'labId'], 'Blueprint must belong to metadata.id.');
  for (const [machineId, machine] of Object.entries(blueprint.machines)) {
    resourceIds.add(machineId);
    if (machine.id !== machineId) issue(['blueprint', 'machines', machineId, 'id'], 'Machine record key must equal Machine.id.');
    if (machine.labId !== labId) issue(['blueprint', 'machines', machineId, 'labId'], 'Machine must belong to this Lab.');
    const runtime = runtimeState.machines[machineId];
    if (!runtime) issue(['runtimeState', 'machines', machineId], 'Every Machine requires Runtime State.');
    else {
      if (runtime.machineId !== machineId) issue(['runtimeState', 'machines', machineId, 'machineId'], 'Runtime State must belong to its Machine key.');
      const expectedBoot = {
        stopped: 'off',
        starting: 'booting',
        running: 'ready',
        stopping: 'restarting',
        error: 'failed'
      }[runtime.powerState];
      if (runtime.bootState !== expectedBoot) issue(['runtimeState', 'machines', machineId, 'bootState'], 'Machine Power State and Boot State are inconsistent.');
    }
    if (!runtimeState.machineNetworks[machineId]) {
      issue(['runtimeState', 'machineNetworks', machineId], 'Every Machine requires canonical Network Runtime State, even when it has no NICs.');
    }
  }

  for (const [machineId, runtime] of Object.entries(runtimeState.machines)) {
    if (!blueprint.machines[machineId]) issue(['runtimeState', 'machines', machineId], 'Runtime State references a missing Machine.');
    if (runtime.machineId !== machineId) issue(['runtimeState', 'machines', machineId, 'machineId'], 'Runtime State key and machineId must match.');
  }

  for (const [interfaceId, nic] of Object.entries(blueprint.networkInterfaces)) {
    resourceIds.add(interfaceId);
    if (nic.id !== interfaceId) issue(['blueprint', 'networkInterfaces', interfaceId, 'id'], 'NIC record key must equal NIC.id.');
    if (nic.labId !== labId) issue(['blueprint', 'networkInterfaces', interfaceId, 'labId'], 'NIC must belong to this Lab.');
    if (!blueprint.machines[nic.machineId]) issue(['blueprint', 'networkInterfaces', interfaceId, 'machineId'], 'NIC references a missing Machine.');
    const config = runtimeState.machineNetworks[nic.machineId]?.interfaces[interfaceId];
    if (!config) issue(['runtimeState', 'machineNetworks', nic.machineId, 'interfaces', interfaceId], 'Every NIC requires one Machine Network Runtime configuration.');
    else if (config.interfaceId !== interfaceId) issue(['runtimeState', 'machineNetworks', nic.machineId, 'interfaces', interfaceId, 'interfaceId'], 'NIC Runtime key and interfaceId must match.');
  }

  for (const [machineId, network] of Object.entries(runtimeState.machineNetworks)) {
    if (!blueprint.machines[machineId]) issue(['runtimeState', 'machineNetworks', machineId], 'Network Runtime State references a missing Machine.');
    for (const [interfaceId, config] of Object.entries(network.interfaces)) {
      const nic = blueprint.networkInterfaces[interfaceId];
      if (!nic) issue(['runtimeState', 'machineNetworks', machineId, 'interfaces', interfaceId], 'Network Runtime references a missing NIC.');
      else if (nic.machineId !== machineId) issue(['runtimeState', 'machineNetworks', machineId, 'interfaces', interfaceId], 'A Machine cannot own another Machine NIC.');
      if (config.interfaceId !== interfaceId) issue(['runtimeState', 'machineNetworks', machineId, 'interfaces', interfaceId, 'interfaceId'], 'Network Runtime key and interfaceId must match.');
    }
    network.routes.forEach((route, index) => {
      if (route.interface.kind === 'machine-nic') {
        const nic = blueprint.networkInterfaces[route.interface.interfaceId];
        if (!nic || nic.machineId !== machineId) issue(['runtimeState', 'machineNetworks', machineId, 'routes', index, 'interface'], 'Route egress NIC must belong to this Machine.');
      } else {
        const device = blueprint.networkDevices[route.interface.deviceId];
        if (!device?.ports[route.interface.portId]) issue(['runtimeState', 'machineNetworks', machineId, 'routes', index, 'interface'], 'Route references a missing Network Device port.');
      }
    });
    network.arpCache.forEach((entry, index) => {
      const nic = blueprint.networkInterfaces[entry.interfaceId];
      if (!nic || nic.machineId !== machineId) issue(['runtimeState', 'machineNetworks', machineId, 'arpCache', index, 'interfaceId'], 'ARP cache entries must belong to a NIC owned by this Machine.');
    });
  }

  for (const [segmentId, segment] of Object.entries(blueprint.networkSegments)) {
    resourceIds.add(segmentId);
    if (segment.id !== segmentId) issue(['blueprint', 'networkSegments', segmentId, 'id'], 'Segment record key must equal Segment.id.');
    if (segment.labId !== labId) issue(['blueprint', 'networkSegments', segmentId, 'labId'], 'Segment must belong to this Lab.');
  }

  for (const [subnetId, subnet] of Object.entries(blueprint.subnets)) {
    resourceIds.add(subnetId);
    if (subnet.id !== subnetId) issue(['blueprint', 'subnets', subnetId, 'id'], 'Subnet record key must equal Subnet.id.');
    if (subnet.labId !== labId) issue(['blueprint', 'subnets', subnetId, 'labId'], 'Subnet must belong to this Lab.');
    if (subnet.addressFamily === 'ipv4' && !/^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\/(?:[0-9]|[12]\d|3[0-2])$/.test(subnet.cidr)) {
      issue(['blueprint', 'subnets', subnetId, 'cidr'], 'IPv4 Subnet must use a valid IPv4 CIDR prefix.');
    }
    if (subnet.addressFamily === 'ipv6' && !subnet.cidr.includes('/')) {
      issue(['blueprint', 'subnets', subnetId, 'cidr'], 'IPv6 Subnet must include a prefix length.');
    }
  }

  for (const [deviceId, device] of Object.entries(blueprint.networkDevices)) {
    resourceIds.add(deviceId);
    if (device.id !== deviceId) issue(['blueprint', 'networkDevices', deviceId, 'id'], 'Network Device record key must equal device.id.');
    if (device.labId !== labId) issue(['blueprint', 'networkDevices', deviceId, 'labId'], 'Network Device must belong to this Lab.');
    const runtime = runtimeState.networkDevices[deviceId];
    if (!runtime) issue(['runtimeState', 'networkDevices', deviceId], 'Every Network Device requires Runtime State.');
    else if (runtime.deviceId !== deviceId) issue(['runtimeState', 'networkDevices', deviceId, 'deviceId'], 'Network Device Runtime key and deviceId must match.');
    for (const [portId, port] of Object.entries(device.ports)) {
      if (port.id !== portId) issue(['blueprint', 'networkDevices', deviceId, 'ports', portId, 'id'], 'Port record key must equal port.id.');
      if (runtime && !runtime.ports[portId]) issue(['runtimeState', 'networkDevices', deviceId, 'ports', portId], 'Every Network Device port requires Runtime State.');
    }
    if (runtime) {
      for (const portId of Object.keys(runtime.ports)) {
        if (!device.ports[portId]) issue(['runtimeState', 'networkDevices', deviceId, 'ports', portId], 'Network Device Runtime references a missing port.');
      }
      runtime.macForwardingTable.forEach((entry, index) => {
        if (!device.ports[entry.portId]) issue(['runtimeState', 'networkDevices', deviceId, 'macForwardingTable', index, 'portId'], 'MAC forwarding entry references a missing device port.');
      });
      runtime.routes.forEach((route, index) => {
        if (route.interface.kind !== 'network-device-port'
          || route.interface.deviceId !== deviceId
          || !device.ports[route.interface.portId]) {
          issue(['runtimeState', 'networkDevices', deviceId, 'routes', index, 'interface'], 'Network Device routes must use an egress port owned by that device.');
        }
      });
    }
  }

  for (const [deviceId, runtime] of Object.entries(runtimeState.networkDevices)) {
    if (!blueprint.networkDevices[deviceId]) issue(['runtimeState', 'networkDevices', deviceId], 'Network Device Runtime references a missing definition.');
    if (runtime.deviceId !== deviceId) issue(['runtimeState', 'networkDevices', deviceId, 'deviceId'], 'Network Device Runtime key and deviceId must match.');
  }

  for (const [attachmentId, attachment] of Object.entries(blueprint.networkAttachments)) {
    if (attachment.id !== attachmentId) issue(['blueprint', 'networkAttachments', attachmentId, 'id'], 'Attachment record key must equal Attachment.id.');
    if (attachment.labId !== labId) issue(['blueprint', 'networkAttachments', attachmentId, 'labId'], 'Attachment must belong to this Lab.');
    if (!blueprint.networkSegments[attachment.segmentId]) issue(['blueprint', 'networkAttachments', attachmentId, 'segmentId'], 'Attachment references a missing Segment.');
    if (attachment.endpoint.kind === 'machine-nic') {
      if (!blueprint.networkInterfaces[attachment.endpoint.interfaceId]) issue(['blueprint', 'networkAttachments', attachmentId, 'endpoint'], 'Attachment references a missing NIC.');
    } else {
      if (!blueprint.networkDevices[attachment.endpoint.deviceId]?.ports[attachment.endpoint.portId]) {
        issue(['blueprint', 'networkAttachments', attachmentId, 'endpoint'], 'Attachment references a missing Network Device port.');
      }
    }
  }

  const validateLinkEndpoint = (endpoint: { kind: string; interfaceId?: string; deviceId?: string; portId?: string }, path: Array<string | number>) => {
    if (endpoint.kind === 'machine-nic') {
      if (!endpoint.interfaceId || !blueprint.networkInterfaces[endpoint.interfaceId]) issue(path, 'NetworkLink references a missing NIC.');
    } else if (!endpoint.deviceId || !endpoint.portId || !blueprint.networkDevices[endpoint.deviceId]?.ports[endpoint.portId]) {
      issue(path, 'NetworkLink references a missing Network Device port.');
    }
  };

  for (const [linkId, link] of Object.entries(blueprint.networkLinks)) {
    if (link.id !== linkId) issue(['blueprint', 'networkLinks', linkId, 'id'], 'NetworkLink record key must equal NetworkLink.id.');
    if (link.labId !== labId) issue(['blueprint', 'networkLinks', linkId, 'labId'], 'NetworkLink must belong to this Lab.');
    validateLinkEndpoint(link.a, ['blueprint', 'networkLinks', linkId, 'a']);
    validateLinkEndpoint(link.b, ['blueprint', 'networkLinks', linkId, 'b']);
  }

  const serviceKeys = new Set<string>();
  for (const [serviceId, service] of Object.entries(runtimeState.services)) {
    if (service.id !== serviceId) issue(['runtimeState', 'services', serviceId, 'id'], 'Service Instance key must equal ServiceInstance.id.');
    if (!blueprint.machines[service.hostMachineId]) issue(['runtimeState', 'services', serviceId, 'hostMachineId'], 'Service Instance references a missing host Machine.');
    const hostRuntime = runtimeState.machines[service.hostMachineId];
    if (service.status === 'running' && hostRuntime?.powerState !== 'running') {
      issue(['runtimeState', 'services', serviceId, 'status'], 'A Service Instance cannot be running while its host Machine is not running.');
    }
    const uniqueKey = service.hostMachineId + ':' + service.serviceType;
    if (serviceKeys.has(uniqueKey)) issue(['runtimeState', 'services', serviceId], 'A Machine may host at most one Service Instance of each service type.');
    serviceKeys.add(uniqueKey);

    for (const [bindingIndex, binding] of service.bindings.entries()) {
      const nic = blueprint.networkInterfaces[binding.interfaceId];
      if (!nic || nic.machineId !== service.hostMachineId) {
        issue(['runtimeState', 'services', serviceId, 'bindings', bindingIndex, 'interfaceId'], 'Service binding NIC must belong to the host Machine.');
        continue;
      }
      if (binding.address) {
        const assigned = runtimeState.machineNetworks[service.hostMachineId]?.interfaces[binding.interfaceId]?.addresses
          .some(address => address.address === binding.address);
        if (!assigned) issue(['runtimeState', 'services', serviceId, 'bindings', bindingIndex, 'address'], 'Service binding address must be assigned to its NIC.');
      }
    }

    if (service.serviceType === 'dns') {
      const zoneNames = new Set<string>();
      for (const [zoneId, zone] of Object.entries(service.runtimeData.zones)) {
        if (zone.id !== zoneId) issue(['runtimeState', 'services', serviceId, 'runtimeData', 'zones', zoneId, 'id'], 'DNS Zone key must equal DnsZone.id.');
        const canonicalName = zone.name.toLowerCase().replace(/\.$/, '');
        if (zoneNames.has(canonicalName)) issue(['runtimeState', 'services', serviceId, 'runtimeData', 'zones', zoneId, 'name'], 'DNS Zone names must be unique within a Service Instance.');
        zoneNames.add(canonicalName);
        const recordIds = new Set<string>();
        const recordsByOwner = new Map<string, string[]>();
        for (const [recordIndex, record] of zone.records.entries()) {
          if (recordIds.has(record.id)) issue(['runtimeState', 'services', serviceId, 'runtimeData', 'zones', zoneId, 'records', recordIndex, 'id'], 'DNS Record IDs must be unique within a Zone.');
          recordIds.add(record.id);
          const owner = record.ownerName.toLowerCase();
          recordsByOwner.set(owner, [...(recordsByOwner.get(owner) || []), record.type]);
        }
        const soa = zone.records.filter(record => record.type === 'SOA' && record.ownerName === '@');
        const ns = zone.records.filter(record => record.type === 'NS' && record.ownerName === '@');
        if (soa.length !== 1) issue(['runtimeState', 'services', serviceId, 'runtimeData', 'zones', zoneId, 'records'], 'A primary DNS Zone must have exactly one apex SOA record.');
        if (ns.length < 1) issue(['runtimeState', 'services', serviceId, 'runtimeData', 'zones', zoneId, 'records'], 'A primary DNS Zone must have at least one apex NS record.');
        for (const [owner, recordTypes] of recordsByOwner) {
          if (recordTypes.includes('CNAME') && recordTypes.length > 1) {
            issue(['runtimeState', 'services', serviceId, 'runtimeData', 'zones', zoneId, 'records'], 'A CNAME owner cannot contain other ordinary record types.');
          }
        }
      }
    }
  }

  const directoryObjectOwners = new Map<string, { objectId: string; field: 'objectGuid' | 'objectSid' }>();
  const replicaPairs = new Set<string>();
  for (const [machineId, facts] of Object.entries(runtimeState.machineCapabilities)) {
    if (facts.machineId !== machineId) issue(['runtimeState', 'machineCapabilities', machineId, 'machineId'], 'Machine capability record key must equal machineId.');
    if (!blueprint.machines[machineId]) issue(['runtimeState', 'machineCapabilities', machineId], 'Machine capability record references a missing Machine.');
  }

  for (const [machineId, facts] of Object.entries(runtimeState.machineCapabilities)) {
    if (facts.machineId !== machineId) issue(['runtimeState', 'machineCapabilities', machineId, 'machineId'], 'Machine capability record key must equal machineId.');
    if (!blueprint.machines[machineId]) issue(['runtimeState', 'machineCapabilities', machineId], 'Machine capability record references a missing Machine.');
  }

  for (const [forestId, forest] of Object.entries(runtimeState.forests)) {
    if (forest.id !== forestId) issue(['runtimeState', 'forests', forestId, 'id'], 'Forest record key must equal Forest.id.');
    if (!runtimeState.domains[forest.rootDomainId]) issue(['runtimeState', 'forests', forestId, 'rootDomainId'], 'Forest references a missing Root Domain.');
    if (!runtimeState.directoryPartitions[forest.schemaPartitionId]) issue(['runtimeState', 'forests', forestId, 'schemaPartitionId'], 'Forest references a missing Schema Partition.');
    if (!runtimeState.directoryPartitions[forest.configurationPartitionId]) issue(['runtimeState', 'forests', forestId, 'configurationPartitionId'], 'Forest references a missing Configuration Partition.');
  }

  for (const [domainId, domain] of Object.entries(runtimeState.domains)) {
    const domainRoot = Object.values(runtimeState.directoryReplicas)
      .flatMap(replica => Object.values(replica.objects))
      .find(object => object.id === domain.rootObjectId);
    if (domainRoot && (domainRoot.objectSid !== domain.domainSid || domainRoot.objectGuid !== domain.domainGuid)) {
      issue(['runtimeState', 'domains', domainId], 'Domain SID and GUID must match the root naming-context object.');
    }
    if (domain.id !== domainId) issue(['runtimeState', 'domains', domainId, 'id'], 'Domain record key must equal Domain.id.');
    if (!runtimeState.forests[domain.forestId]) issue(['runtimeState', 'domains', domainId, 'forestId'], 'Domain references a missing Forest.');
    const partition = runtimeState.directoryPartitions[domain.namingContextPartitionId];
    if (!partition || partition.kind !== 'domain' || partition.domainId !== domainId) {
      issue(['runtimeState', 'domains', domainId, 'namingContextPartitionId'], 'Domain must reference its own Domain Naming Context Partition.');
    }
    const rootExists = Object.values(runtimeState.directoryReplicas).some(replica =>
      replica.partitionId === domain.namingContextPartitionId && !!replica.objects[domain.rootObjectId]);
    if (!rootExists) issue(['runtimeState', 'domains', domainId, 'rootObjectId'], 'Domain Root Object must exist in a replica of its Naming Context.');
  }

  for (const [partitionId, partition] of Object.entries(runtimeState.directoryPartitions)) {
    if (partition.id !== partitionId) issue(['runtimeState', 'directoryPartitions', partitionId, 'id'], 'Directory Partition record key must equal Partition.id.');
    if (!runtimeState.forests[partition.forestId]) issue(['runtimeState', 'directoryPartitions', partitionId, 'forestId'], 'Directory Partition references a missing Forest.');
    if (partition.domainId && !runtimeState.domains[partition.domainId]) issue(['runtimeState', 'directoryPartitions', partitionId, 'domainId'], 'Directory Partition references a missing Domain.');
    const rootObjects = Object.values(runtimeState.directoryReplicas)
      .filter(replica => replica.partitionId === partitionId)
      .map(replica => replica.objects[partition.rootObjectId])
      .filter((object): object is NonNullable<typeof object> => !!object);
    if (!rootObjects.length) issue(['runtimeState', 'directoryPartitions', partitionId, 'rootObjectId'], 'Partition Root Object must exist in a replica of that Partition.');
    if (rootObjects.some(object => !object.namingContextRoot)) {
      issue(['runtimeState', 'directoryPartitions', partitionId, 'rootObjectId'], 'Partition Root Object must be marked as a Naming Context Root.');
    }
  }

  for (const [dcId, dc] of Object.entries(runtimeState.domainControllers)) {
    if (dc.id !== dcId) issue(['runtimeState', 'domainControllers', dcId, 'id'], 'Domain Controller record key must equal DomainController.id.');
    if (!blueprint.machines[dc.machineId]) issue(['runtimeState', 'domainControllers', dcId, 'machineId'], 'Domain Controller references a missing Machine.');
    if (!runtimeState.domains[dc.domainId]) issue(['runtimeState', 'domainControllers', dcId, 'domainId'], 'Domain Controller references a missing Domain.');
    if (dc.ntdsServiceState === 'running' && runtimeState.machines[dc.machineId]?.powerState !== 'running') {
      issue(['runtimeState', 'domainControllers', dcId, 'ntdsServiceState'], 'NTDS cannot be running while its Machine is not running.');
    }
    if (dc.ntdsServiceState === 'running' && dc.promotionState !== 'active') {
      issue(['runtimeState', 'domainControllers', dcId, 'promotionState'], 'An active NTDS Service requires an active DC promotion state.');
    }
  }

  // A membership preparation is a one-to-one relation with a Computer in the
  // selected DC's writable Domain NC. Its UAC must match the explicit phase.
  const preparedAccounts = new Set<string>();
  const trustPairIds = new Set<string>();
  const trustReferenceIds = new Set<string>();
  for (const [machineId, machine] of Object.entries(runtimeState.machines)) {
    const pending = machine.domainMembership;
    if (!pending) continue;
    const path = ['runtimeState', 'machines', machineId, 'domainMembership'];
    const dc = runtimeState.domainControllers[pending.domainControllerId];
    const domain = runtimeState.domains[pending.domainId];
    const replica = domain && Object.values(runtimeState.directoryReplicas).find(r =>
      r.domainControllerId === pending.domainControllerId && r.partitionId === domain.namingContextPartitionId && r.mode === 'writable');
    const account = replica?.objects[pending.computerObjectId];
    const name = (pending.computerName || blueprint.machines[machineId]?.displayName || '').toLowerCase();
    const sam = account?.attributes.sAMAccountName?.find(v => v.type === 'string');
    const dns = account?.attributes.dNSHostName?.find(v => v.type === 'string');
    const uac = account?.attributes.userAccountControl?.find(v => v.type === 'integer');
    const primary = account?.attributes.primaryGroupID?.find(v => v.type === 'integer');
    const memberRef = pending.machineTrustRef;
    const dcRef = account?.machineTrustRef;
    const paired = !!memberRef && !!dcRef && !account?.credentialRef &&
      memberRef.pairId === dcRef.pairId && memberRef.generation === dcRef.generation &&
      memberRef.id !== dcRef.id && !trustPairIds.has(memberRef.pairId) &&
      !trustReferenceIds.has(memberRef.id) && !trustReferenceIds.has(dcRef.id);
    // Old preparation records remain readable, but a verifier is never
    // converted into a usable password or accepted as paired material.
    const legacy = !memberRef && !dcRef && account?.credentialRef?.purpose === 'trust-secret';
    if (memberRef && dcRef) {
      trustPairIds.add(memberRef.pairId);
      trustReferenceIds.add(memberRef.id); trustReferenceIds.add(dcRef.id);
    }
    const phase=pending.phase??'account-provisioned';
    const channelState=pending.secureChannelState??'not-established';
    const promotedDc = Object.values(runtimeState.domainControllers).find(item => item.machineId === machineId);
    const expectedUac=phase==='account-provisioned'?4098:(promotedDc?8192:4096);
    const expectedPrimaryGroup=promotedDc?516:515;
    if (!domain || !dc || dc.domainId !== domain.id || !name ||
      blueprint.machines[machineId]?.kind === 'linux-host' ||
      (promotedDc && (promotedDc.domainId !== domain.id || phase !== 'joined' || channelState !== 'established')) ||
      !account || account.lifecycle !== 'live' || !account.objectClasses.includes('computer') ||
      !account.objectSid?.startsWith(domain.domainSid + '-') || (!paired && !legacy) ||
      sam?.value.toLowerCase() !== name + String.fromCharCode(36) || dns?.value.toLowerCase() !== name + '.' + domain.dnsName.toLowerCase() ||
      uac?.value !== expectedUac || (channelState==='established'&&phase!=='joined') ||
      primary?.value !== expectedPrimaryGroup || preparedAccounts.has(pending.computerObjectId)) {
      issue(path, 'Membership requires a unique Computer whose UAC matches its recorded lifecycle phase in the writable Domain Replica.');
    }
    preparedAccounts.add(pending.computerObjectId);
  }

  for (const [replicaId, replica] of Object.entries(runtimeState.directoryReplicas)) {
    if (replica.id !== replicaId) issue(['runtimeState', 'directoryReplicas', replicaId, 'id'], 'Directory Replica record key must equal Replica.id.');
    if (!runtimeState.directoryPartitions[replica.partitionId]) issue(['runtimeState', 'directoryReplicas', replicaId, 'partitionId'], 'Directory Replica references a missing Partition.');
    if (!runtimeState.domainControllers[replica.domainControllerId]) issue(['runtimeState', 'directoryReplicas', replicaId, 'domainControllerId'], 'Directory Replica references a missing Domain Controller.');
    const pair = replica.domainControllerId + ':' + replica.partitionId;
    if (replicaPairs.has(pair)) issue(['runtimeState', 'directoryReplicas', replicaId], 'A DC may host only one Replica for a given Partition.');
    replicaPairs.add(pair);

    const partition = runtimeState.directoryPartitions[replica.partitionId];
    const dc = runtimeState.domainControllers[replica.domainControllerId];
    const domain = dc && runtimeState.domains[dc.domainId];
    const forest = domain && runtimeState.forests[domain.forestId];
    const forestRoot = forest && runtimeState.domains[forest.rootDomainId];
    for (const [zoneId, zone] of Object.entries(replica.dnsZones || {})) {
      const path = ['runtimeState', 'directoryReplicas', replicaId, 'dnsZones', zoneId];
      const zoneObject = replica.objects[zoneId];
      const container = zoneObject?.parentId ? replica.objects[zoneObject.parentId] : undefined;
      const scopeDomain = zone.replicationScope === 'domain' ? domain : forestRoot;
      const expectedName = scopeDomain && (zone.replicationScope === 'forest' ? '_msdcs.' : '') + scopeDomain.dnsName;
      const expectedDn = scopeDomain && 'DC=' + (zone.replicationScope === 'domain' ? 'DomainDnsZones' : 'ForestDnsZones') + ','
        + scopeDomain.dnsName.split('.').map(label => 'DC=' + label).join(',');
      if (zone.id !== zoneId || zone.partitionId !== replica.partitionId || partition?.kind !== 'application'
        || !domain || !forest || partition.forestId !== forest.id || !expectedName || !expectedDn
        || (zone.replicationScope === 'domain' ? partition.domainId !== domain.id : partition.domainId !== undefined)
        || partition.namingContextDn.toLowerCase() !== expectedDn.toLowerCase()
        || zone.name.toLowerCase().replace(/\.$/, '') !== expectedName.toLowerCase()
        || !zoneObject || zoneObject.lifecycle !== 'live' || !zoneObject.objectClasses.includes('dnsZone')
        || zoneObject.rdnValue.toLowerCase() !== expectedName.toLowerCase()
        || !container || container.lifecycle !== 'live' || container.rdnValue.toLowerCase() !== 'microsoftdns'
        || container.parentId !== partition.rootObjectId) {
        issue(path, 'Directory DNS zone must belong to its matching DNS Application Partition and live dnsZone object.');
      }
      const ids = new Set<string>();
      const owners = new Map<string, string[]>();
      for (const record of zone.records) {
        if (ids.has(record.id)) issue(path, 'DNS Record IDs must be unique within a Zone.');
        ids.add(record.id);
        const owner = record.ownerName.toLowerCase();
        owners.set(owner, [...(owners.get(owner) || []), record.type]);
      }
      if (zone.records.filter(record => record.type === 'SOA' && record.ownerName === '@').length !== 1
        || !zone.records.some(record => record.type === 'NS' && record.ownerName === '@')) {
        issue(path, 'A primary DNS Zone must have exactly one apex SOA and at least one apex NS record.');
      }
      for (const types of owners.values()) if (types.includes('CNAME') && types.length > 1) issue(path, 'A CNAME owner cannot contain other ordinary record types.');
      for (const service of Object.values(runtimeState.services)) {
        if (dc && service.hostMachineId === dc.machineId && service.serviceType === 'dns'
          && Object.values(service.runtimeData.zones).some(fileZone =>
            fileZone.name.toLowerCase().replace(/\.$/, '') === zone.name.toLowerCase().replace(/\.$/, ''))) {
          issue(path, 'File-backed zones cannot shadow a Directory DNS zone on its DC.');
        }
      }
    }

    const distinguishedNames = new Set<string>();
    for (const [objectId, object] of Object.entries(replica.objects)) {
      if (object.machineTrustRef && !preparedAccounts.has(objectId)) {
        issue(['runtimeState', 'directoryReplicas', replicaId, 'objects', objectId, 'machineTrustRef'], 'Machine trust reference must belong to a prepared member account.');
      }
      if (object.id !== objectId) issue(['runtimeState', 'directoryReplicas', replicaId, 'objects', objectId, 'id'], 'Directory Object key must equal Object.id.');
      if (object.partitionId !== replica.partitionId) issue(['runtimeState', 'directoryReplicas', replicaId, 'objects', objectId, 'partitionId'], 'Directory Object must belong to its Replica Partition.');
      const dn = object.distinguishedName.toLowerCase();
      if (distinguishedNames.has(dn)) issue(['runtimeState', 'directoryReplicas', replicaId, 'objects', objectId, 'distinguishedName'], 'DN must be unique within a Directory Partition.');
      distinguishedNames.add(dn);
      if (object.namingContextRoot && object.parentId) {
        issue(['runtimeState', 'directoryReplicas', replicaId, 'objects', objectId, 'parentId'], 'A Naming Context Root cannot have a parent object.');
      }
      if (!object.namingContextRoot && !object.parentId) {
        issue(['runtimeState', 'directoryReplicas', replicaId, 'objects', objectId, 'parentId'], 'A non-root Directory Object must reference its parent object.');
      }
      if (object.parentId) {
        const parent = replica.objects[object.parentId];
        if (!parent || parent.partitionId !== object.partitionId) issue(['runtimeState', 'directoryReplicas', replicaId, 'objects', objectId, 'parentId'], 'Directory Object parent must exist in the same Partition Replica.');
        if (object.parentId === objectId) issue(['runtimeState', 'directoryReplicas', replicaId, 'objects', objectId, 'parentId'], 'Directory Object cannot be its own parent.');
      }
      if (object.securityDescriptorId && !replica.securityDescriptors[object.securityDescriptorId]) {
        issue(['runtimeState', 'directoryReplicas', replicaId, 'objects', objectId, 'securityDescriptorId'], 'Directory Object references a missing Security Descriptor.');
      }
      for (const [field, value] of [['objectGuid', object.objectGuid], ['objectSid', object.objectSid]] as const) {
        if (!value) continue;
        const key = field + ':' + value.toLowerCase();
        const owner = directoryObjectOwners.get(key);
        if (owner && owner.objectId !== objectId) issue(['runtimeState', 'directoryReplicas', replicaId, 'objects', objectId, field], field + ' must identify only one Directory Object in the Forest.');
        else directoryObjectOwners.set(key, { objectId, field });
      }
    }
    for (const [descriptorId, descriptor] of Object.entries(replica.securityDescriptors)) {
      if (descriptor.id !== descriptorId) issue(['runtimeState', 'directoryReplicas', replicaId, 'securityDescriptors', descriptorId, 'id'], 'Security Descriptor key must equal descriptor.id.');
    }
    for (const [linkId, link] of Object.entries(replica.linkedValues)) {
      if (link.id !== linkId) issue(['runtimeState', 'directoryReplicas', replicaId, 'linkedValues', linkId, 'id'], 'Linked Value key must equal LinkedValue.id.');
      if (link.partitionId !== replica.partitionId) issue(['runtimeState', 'directoryReplicas', replicaId, 'linkedValues', linkId, 'partitionId'], 'Linked Value must belong to its Replica Partition.');
      const source = replica.objects[link.sourceObjectId];
      const target = replica.objects[link.targetObjectId];
      if (!source || !target) issue(['runtimeState', 'directoryReplicas', replicaId, 'linkedValues', linkId], 'Linked Value source and target must exist in the same Replica.');
      if (link.kind === 'member' && source && !source.objectClasses.some(objectClass => objectClass.toLowerCase() === 'group')) {
        issue(['runtimeState', 'directoryReplicas', replicaId, 'linkedValues', linkId, 'sourceObjectId'], 'Membership Linked Value source must be a Group Object.');
      }
      if (link.kind === 'gpo-link' && target && !target.objectClasses.some(objectClass => objectClass.toLowerCase() === 'grouppolicycontainer')) {
        issue(['runtimeState', 'directoryReplicas', replicaId, 'linkedValues', linkId, 'targetObjectId'], 'GPO Link target must be a Group Policy Container Object.');
      }
    }
  }

  for (const [dcId, sysvol] of Object.entries(runtimeState.sysvolReplicas)) {
    if (sysvol.domainControllerId !== dcId) issue(['runtimeState', 'sysvolReplicas', dcId, 'domainControllerId'], 'SYSVOL Replica key must equal domainControllerId.');
    if (!runtimeState.domainControllers[dcId]) issue(['runtimeState', 'sysvolReplicas', dcId], 'SYSVOL Replica references a missing Domain Controller.');
    for (const [filePath, file] of Object.entries(sysvol.files)) {
      if (file.path !== filePath) issue(['runtimeState', 'sysvolReplicas', dcId, 'files', filePath, 'path'], 'SYSVOL file key must equal its normalized path.');
    }
  }

  for (const [eventIndex, event] of runtimeState.directoryEvents.entries()) {
    if (event.labId !== labId) issue(['runtimeState', 'directoryEvents', eventIndex, 'labId'], 'Directory Event must belong to this Lab.');
    if (event.partitionId && !runtimeState.directoryPartitions[event.partitionId]) issue(['runtimeState', 'directoryEvents', eventIndex, 'partitionId'], 'Directory Event references a missing Partition.');
    if (event.replicaId && !runtimeState.directoryReplicas[event.replicaId]) issue(['runtimeState', 'directoryEvents', eventIndex, 'replicaId'], 'Directory Event references a missing Replica.');
    if (event.domainControllerId && !runtimeState.domainControllers[event.domainControllerId]) issue(['runtimeState', 'directoryEvents', eventIndex, 'domainControllerId'], 'Directory Event references a missing Domain Controller.');
    if (eventIndex > 0 && event.sequence <= runtimeState.directoryEvents[eventIndex - 1].sequence) {
      issue(['runtimeState', 'directoryEvents', eventIndex, 'sequence'], 'Directory Event sequence must increase monotonically.');
    }
  }
  if (runtimeState.directoryEvents.length
    && runtimeState.directoryEventSequence < runtimeState.directoryEvents[runtimeState.directoryEvents.length - 1].sequence) {
    issue(['runtimeState', 'directoryEventSequence'], 'Directory Event Sequence cannot be behind the latest persisted event.');
  }

  for (const [eventIndex, event] of runtimeState.serviceEvents.entries()) {
    if (event.labId !== labId) issue(['runtimeState', 'serviceEvents', eventIndex, 'labId'], 'Protocol Service event must belong to this Lab.');
    // Event IDs are historical references, not live foreign keys. A DNS
    // role can be uninstalled without destroying its audit history. When a
    // referenced service still exists, its host must agree with the event.
    const service = event.serviceInstanceId ? runtimeState.services[event.serviceInstanceId] : undefined;
    if (service && event.hostMachineId && service.hostMachineId !== event.hostMachineId) {
      issue(['runtimeState', 'serviceEvents', eventIndex, 'hostMachineId'], 'Protocol Service event host does not match the referenced Service Instance.');
    }
    if (event.hostMachineId && !blueprint.machines[event.hostMachineId]) {
      issue(['runtimeState', 'serviceEvents', eventIndex, 'hostMachineId'], 'Protocol Service event references a missing host Machine.');
    }
    if (eventIndex > 0 && event.sequence <= runtimeState.serviceEvents[eventIndex - 1].sequence) {
      issue(['runtimeState', 'serviceEvents', eventIndex, 'sequence'], 'Protocol Service event sequence must increase monotonically.');
    }
  }

  for (const [eventIndex, event] of runtimeState.networkEvents.entries()) {
    if (event.labId !== labId) issue(['runtimeState', 'networkEvents', eventIndex, 'labId'], 'Network event must belong to this Lab.');
    if (event.machineId && !blueprint.machines[event.machineId]) issue(['runtimeState', 'networkEvents', eventIndex, 'machineId'], 'Network event references a missing Machine.');
    if (eventIndex > 0 && event.sequence <= runtimeState.networkEvents[eventIndex - 1].sequence) {
      issue(['runtimeState', 'networkEvents', eventIndex, 'sequence'], 'Network event sequence must increase monotonically.');
    }
  }

  for (const nodeId of Object.keys(layout.nodes)) {
    if (!resourceIds.has(nodeId)) issue(['layout', 'nodes', nodeId], 'Topology layout node must reference a Lab resource.');
  }
});

export type ValidatedLabRecord = z.infer<typeof LabRecordSchema>;
 || dns?.value.toLowerCase() !== name + '.' + domain.dnsName.toLowerCase() ||
      uac?.value !== expectedUac || (channelState==='established'&&phase!=='joined') ||
      primary?.value !== expectedPrimaryGroup || preparedAccounts.has(pending.computerObjectId)) {
      issue(path, 'Membership requires a unique Computer whose UAC matches its recorded lifecycle phase in the writable Domain Replica.');
    }
    preparedAccounts.add(pending.computerObjectId);
  }

  for (const [replicaId, replica] of Object.entries(runtimeState.directoryReplicas)) {
    if (replica.id !== replicaId) issue(['runtimeState', 'directoryReplicas', replicaId, 'id'], 'Directory Replica record key must equal Replica.id.');
    if (!runtimeState.directoryPartitions[replica.partitionId]) issue(['runtimeState', 'directoryReplicas', replicaId, 'partitionId'], 'Directory Replica references a missing Partition.');
    if (!runtimeState.domainControllers[replica.domainControllerId]) issue(['runtimeState', 'directoryReplicas', replicaId, 'domainControllerId'], 'Directory Replica references a missing Domain Controller.');
    const pair = replica.domainControllerId + ':' + replica.partitionId;
    if (replicaPairs.has(pair)) issue(['runtimeState', 'directoryReplicas', replicaId], 'A DC may host only one Replica for a given Partition.');
    replicaPairs.add(pair);

    const partition = runtimeState.directoryPartitions[replica.partitionId];
    const dc = runtimeState.domainControllers[replica.domainControllerId];
    const domain = dc && runtimeState.domains[dc.domainId];
    const forest = domain && runtimeState.forests[domain.forestId];
    const forestRoot = forest && runtimeState.domains[forest.rootDomainId];
    for (const [zoneId, zone] of Object.entries(replica.dnsZones || {})) {
      const path = ['runtimeState', 'directoryReplicas', replicaId, 'dnsZones', zoneId];
      const zoneObject = replica.objects[zoneId];
      const container = zoneObject?.parentId ? replica.objects[zoneObject.parentId] : undefined;
      const scopeDomain = zone.replicationScope === 'domain' ? domain : forestRoot;
      const expectedName = scopeDomain && (zone.replicationScope === 'forest' ? '_msdcs.' : '') + scopeDomain.dnsName;
      const expectedDn = scopeDomain && 'DC=' + (zone.replicationScope === 'domain' ? 'DomainDnsZones' : 'ForestDnsZones') + ','
        + scopeDomain.dnsName.split('.').map(label => 'DC=' + label).join(',');
      if (zone.id !== zoneId || zone.partitionId !== replica.partitionId || partition?.kind !== 'application'
        || !domain || !forest || partition.forestId !== forest.id || !expectedName || !expectedDn
        || (zone.replicationScope === 'domain' ? partition.domainId !== domain.id : partition.domainId !== undefined)
        || partition.namingContextDn.toLowerCase() !== expectedDn.toLowerCase()
        || zone.name.toLowerCase().replace(/\.$/, '') !== expectedName.toLowerCase()
        || !zoneObject || zoneObject.lifecycle !== 'live' || !zoneObject.objectClasses.includes('dnsZone')
        || zoneObject.rdnValue.toLowerCase() !== expectedName.toLowerCase()
        || !container || container.lifecycle !== 'live' || container.rdnValue.toLowerCase() !== 'microsoftdns'
        || container.parentId !== partition.rootObjectId) {
        issue(path, 'Directory DNS zone must belong to its matching DNS Application Partition and live dnsZone object.');
      }
      const ids = new Set<string>();
      const owners = new Map<string, string[]>();
      for (const record of zone.records) {
        if (ids.has(record.id)) issue(path, 'DNS Record IDs must be unique within a Zone.');
        ids.add(record.id);
        const owner = record.ownerName.toLowerCase();
        owners.set(owner, [...(owners.get(owner) || []), record.type]);
      }
      if (zone.records.filter(record => record.type === 'SOA' && record.ownerName === '@').length !== 1
        || !zone.records.some(record => record.type === 'NS' && record.ownerName === '@')) {
        issue(path, 'A primary DNS Zone must have exactly one apex SOA and at least one apex NS record.');
      }
      for (const types of owners.values()) if (types.includes('CNAME') && types.length > 1) issue(path, 'A CNAME owner cannot contain other ordinary record types.');
      for (const service of Object.values(runtimeState.services)) {
        if (dc && service.hostMachineId === dc.machineId && service.serviceType === 'dns'
          && Object.values(service.runtimeData.zones).some(fileZone =>
            fileZone.name.toLowerCase().replace(/\.$/, '') === zone.name.toLowerCase().replace(/\.$/, ''))) {
          issue(path, 'File-backed zones cannot shadow a Directory DNS zone on its DC.');
        }
      }
    }

    const distinguishedNames = new Set<string>();
    for (const [objectId, object] of Object.entries(replica.objects)) {
      if (object.machineTrustRef && !preparedAccounts.has(objectId)) {
        issue(['runtimeState', 'directoryReplicas', replicaId, 'objects', objectId, 'machineTrustRef'], 'Machine trust reference must belong to a prepared member account.');
      }
      if (object.id !== objectId) issue(['runtimeState', 'directoryReplicas', replicaId, 'objects', objectId, 'id'], 'Directory Object key must equal Object.id.');
      if (object.partitionId !== replica.partitionId) issue(['runtimeState', 'directoryReplicas', replicaId, 'objects', objectId, 'partitionId'], 'Directory Object must belong to its Replica Partition.');
      const dn = object.distinguishedName.toLowerCase();
      if (distinguishedNames.has(dn)) issue(['runtimeState', 'directoryReplicas', replicaId, 'objects', objectId, 'distinguishedName'], 'DN must be unique within a Directory Partition.');
      distinguishedNames.add(dn);
      if (object.namingContextRoot && object.parentId) {
        issue(['runtimeState', 'directoryReplicas', replicaId, 'objects', objectId, 'parentId'], 'A Naming Context Root cannot have a parent object.');
      }
      if (!object.namingContextRoot && !object.parentId) {
        issue(['runtimeState', 'directoryReplicas', replicaId, 'objects', objectId, 'parentId'], 'A non-root Directory Object must reference its parent object.');
      }
      if (object.parentId) {
        const parent = replica.objects[object.parentId];
        if (!parent || parent.partitionId !== object.partitionId) issue(['runtimeState', 'directoryReplicas', replicaId, 'objects', objectId, 'parentId'], 'Directory Object parent must exist in the same Partition Replica.');
        if (object.parentId === objectId) issue(['runtimeState', 'directoryReplicas', replicaId, 'objects', objectId, 'parentId'], 'Directory Object cannot be its own parent.');
      }
      if (object.securityDescriptorId && !replica.securityDescriptors[object.securityDescriptorId]) {
        issue(['runtimeState', 'directoryReplicas', replicaId, 'objects', objectId, 'securityDescriptorId'], 'Directory Object references a missing Security Descriptor.');
      }
      for (const [field, value] of [['objectGuid', object.objectGuid], ['objectSid', object.objectSid]] as const) {
        if (!value) continue;
        const key = field + ':' + value.toLowerCase();
        const owner = directoryObjectOwners.get(key);
        if (owner && owner.objectId !== objectId) issue(['runtimeState', 'directoryReplicas', replicaId, 'objects', objectId, field], field + ' must identify only one Directory Object in the Forest.');
        else directoryObjectOwners.set(key, { objectId, field });
      }
    }
    for (const [descriptorId, descriptor] of Object.entries(replica.securityDescriptors)) {
      if (descriptor.id !== descriptorId) issue(['runtimeState', 'directoryReplicas', replicaId, 'securityDescriptors', descriptorId, 'id'], 'Security Descriptor key must equal descriptor.id.');
    }
    for (const [linkId, link] of Object.entries(replica.linkedValues)) {
      if (link.id !== linkId) issue(['runtimeState', 'directoryReplicas', replicaId, 'linkedValues', linkId, 'id'], 'Linked Value key must equal LinkedValue.id.');
      if (link.partitionId !== replica.partitionId) issue(['runtimeState', 'directoryReplicas', replicaId, 'linkedValues', linkId, 'partitionId'], 'Linked Value must belong to its Replica Partition.');
      const source = replica.objects[link.sourceObjectId];
      const target = replica.objects[link.targetObjectId];
      if (!source || !target) issue(['runtimeState', 'directoryReplicas', replicaId, 'linkedValues', linkId], 'Linked Value source and target must exist in the same Replica.');
      if (link.kind === 'member' && source && !source.objectClasses.some(objectClass => objectClass.toLowerCase() === 'group')) {
        issue(['runtimeState', 'directoryReplicas', replicaId, 'linkedValues', linkId, 'sourceObjectId'], 'Membership Linked Value source must be a Group Object.');
      }
      if (link.kind === 'gpo-link' && target && !target.objectClasses.some(objectClass => objectClass.toLowerCase() === 'grouppolicycontainer')) {
        issue(['runtimeState', 'directoryReplicas', replicaId, 'linkedValues', linkId, 'targetObjectId'], 'GPO Link target must be a Group Policy Container Object.');
      }
    }
  }

  for (const [dcId, sysvol] of Object.entries(runtimeState.sysvolReplicas)) {
    if (sysvol.domainControllerId !== dcId) issue(['runtimeState', 'sysvolReplicas', dcId, 'domainControllerId'], 'SYSVOL Replica key must equal domainControllerId.');
    if (!runtimeState.domainControllers[dcId]) issue(['runtimeState', 'sysvolReplicas', dcId], 'SYSVOL Replica references a missing Domain Controller.');
    for (const [filePath, file] of Object.entries(sysvol.files)) {
      if (file.path !== filePath) issue(['runtimeState', 'sysvolReplicas', dcId, 'files', filePath, 'path'], 'SYSVOL file key must equal its normalized path.');
    }
  }

  for (const [eventIndex, event] of runtimeState.directoryEvents.entries()) {
    if (event.labId !== labId) issue(['runtimeState', 'directoryEvents', eventIndex, 'labId'], 'Directory Event must belong to this Lab.');
    if (event.partitionId && !runtimeState.directoryPartitions[event.partitionId]) issue(['runtimeState', 'directoryEvents', eventIndex, 'partitionId'], 'Directory Event references a missing Partition.');
    if (event.replicaId && !runtimeState.directoryReplicas[event.replicaId]) issue(['runtimeState', 'directoryEvents', eventIndex, 'replicaId'], 'Directory Event references a missing Replica.');
    if (event.domainControllerId && !runtimeState.domainControllers[event.domainControllerId]) issue(['runtimeState', 'directoryEvents', eventIndex, 'domainControllerId'], 'Directory Event references a missing Domain Controller.');
    if (eventIndex > 0 && event.sequence <= runtimeState.directoryEvents[eventIndex - 1].sequence) {
      issue(['runtimeState', 'directoryEvents', eventIndex, 'sequence'], 'Directory Event sequence must increase monotonically.');
    }
  }
  if (runtimeState.directoryEvents.length
    && runtimeState.directoryEventSequence < runtimeState.directoryEvents[runtimeState.directoryEvents.length - 1].sequence) {
    issue(['runtimeState', 'directoryEventSequence'], 'Directory Event Sequence cannot be behind the latest persisted event.');
  }

  for (const [eventIndex, event] of runtimeState.serviceEvents.entries()) {
    if (event.labId !== labId) issue(['runtimeState', 'serviceEvents', eventIndex, 'labId'], 'Protocol Service event must belong to this Lab.');
    // Event IDs are historical references, not live foreign keys. A DNS
    // role can be uninstalled without destroying its audit history. When a
    // referenced service still exists, its host must agree with the event.
    const service = event.serviceInstanceId ? runtimeState.services[event.serviceInstanceId] : undefined;
    if (service && event.hostMachineId && service.hostMachineId !== event.hostMachineId) {
      issue(['runtimeState', 'serviceEvents', eventIndex, 'hostMachineId'], 'Protocol Service event host does not match the referenced Service Instance.');
    }
    if (event.hostMachineId && !blueprint.machines[event.hostMachineId]) {
      issue(['runtimeState', 'serviceEvents', eventIndex, 'hostMachineId'], 'Protocol Service event references a missing host Machine.');
    }
    if (eventIndex > 0 && event.sequence <= runtimeState.serviceEvents[eventIndex - 1].sequence) {
      issue(['runtimeState', 'serviceEvents', eventIndex, 'sequence'], 'Protocol Service event sequence must increase monotonically.');
    }
  }

  for (const [eventIndex, event] of runtimeState.networkEvents.entries()) {
    if (event.labId !== labId) issue(['runtimeState', 'networkEvents', eventIndex, 'labId'], 'Network event must belong to this Lab.');
    if (event.machineId && !blueprint.machines[event.machineId]) issue(['runtimeState', 'networkEvents', eventIndex, 'machineId'], 'Network event references a missing Machine.');
    if (eventIndex > 0 && event.sequence <= runtimeState.networkEvents[eventIndex - 1].sequence) {
      issue(['runtimeState', 'networkEvents', eventIndex, 'sequence'], 'Network event sequence must increase monotonically.');
    }
  }

  for (const nodeId of Object.keys(layout.nodes)) {
    if (!resourceIds.has(nodeId)) issue(['layout', 'nodes', nodeId], 'Topology layout node must reference a Lab resource.');
  }
});

export type ValidatedLabRecord = z.infer<typeof LabRecordSchema>;
