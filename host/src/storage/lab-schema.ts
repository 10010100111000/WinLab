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

const MachineRuntimeBaseSchema = z.object({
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

const ipv4Text = z.string().regex(/^(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$/);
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
const ipv6Text = z.string().min(2).max(45).regex(/^[0-9a-f:]+$/i).refine(value => value.includes(':'));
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
const DnsServiceConfigurationSchema = z.object({
  recursionEnabled: z.literal(false),
  allowZoneTransfers: z.literal(false),
  listenOn: z.literal('bound-interfaces')
});
const DnsServiceRuntimeDataSchema = z.object({
  zones: z.record(z.string(), DnsZoneStateSchema)
});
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
const ReservedProtocolServiceInstanceSchema = ServiceInstanceBaseSchema.extend({
  serviceType: z.enum(['dhcp', 'ldap', 'kerberos-kdc', 'smb', 'rpc', 'winrm']),
  status: z.literal('stopped'),
  bindings: z.array(ServiceBindingSchema).max(0),
  configuration: z.record(z.string(), z.unknown()),
  runtimeData: z.record(z.string(), z.unknown())
});
const ServiceInstanceSchema = z.discriminatedUnion('serviceType', [
  DnsServiceInstanceSchema,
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

const LabRecordBaseSchema = z.object({
  format: z.literal('ad-lab'),
  schemaVersion: z.literal(3),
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
        const canonicalName = zone.name.toLowerCase().replace(/\\.$/, '');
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

  for (const [eventIndex, event] of runtimeState.serviceEvents.entries()) {
    if (event.labId !== labId) issue(['runtimeState', 'serviceEvents', eventIndex, 'labId'], 'Protocol Service event must belong to this Lab.');
    if (event.serviceInstanceId && !runtimeState.services[event.serviceInstanceId]) {
      issue(['runtimeState', 'serviceEvents', eventIndex, 'serviceInstanceId'], 'Protocol Service event references a missing Service Instance.');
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
