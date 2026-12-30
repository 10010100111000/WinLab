import { z } from 'zod';

const id = z.string().min(1).max(128);
const ipv4Text = z.string().regex(/^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/);

export const NetworkInterfaceDefinitionSchema = z.object({
  id,
  labId: id,
  machineId: id,
  name: z.string().min(1).max(64),
  macAddress: z.string().regex(/^(?:[0-9A-F]{2}-){5}[0-9A-F]{2}$/i),
  adapterType: z.enum(['ethernet', 'wireless', 'loopback']),
  enabledByDefault: z.boolean()
});

export const NetworkSegmentDefinitionSchema = z.object({
  id,
  labId: id,
  name: z.string().min(1).max(64),
  kind: z.enum(['ethernet', 'isolated']),
  vlanId: z.number().int().min(1).max(4094).optional(),
  mtu: z.number().int().min(576).max(9000),
  description: z.string().max(500).optional()
});

export const SubnetDefinitionSchema = z.object({
  id,
  labId: id,
  cidr: z.string().min(3).max(64),
  addressFamily: z.enum(['ipv4', 'ipv6']),
  description: z.string().max(500).optional()
});

const AttachableEndpointSchema = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('machine-nic'), interfaceId: id }),
  z.object({ kind: z.literal('routed-device-port'), deviceId: id, portId: id })
]);

export const NetworkAttachmentDefinitionSchema = z.object({
  id,
  labId: id,
  endpoint: AttachableEndpointSchema,
  segmentId: id,
  enabled: z.boolean()
});

const LinkEndpointSchema = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('machine-nic'), interfaceId: id }),
  z.object({ kind: z.literal('device-port'), deviceId: id, portId: id })
]);

export const NetworkLinkDefinitionSchema = z.object({
  id,
  labId: id,
  a: LinkEndpointSchema,
  b: LinkEndpointSchema,
  enabled: z.boolean(),
  properties: z.object({
    latencyMs: z.number().nonnegative().optional(),
    bandwidthMbps: z.number().positive().optional(),
    packetLossPercent: z.number().min(0).max(100).optional()
  }).optional()
});

export const NetworkDevicePortDefinitionSchema = z.object({
  id,
  name: z.string().min(1).max(64),
  layer: z.enum(['layer2', 'layer3', 'management']),
  macAddress: z.string().regex(/^(?:[0-9A-F]{2}-){5}[0-9A-F]{2}$/i).optional()
});

export const NetworkDeviceDefinitionSchema = z.object({
  id,
  labId: id,
  displayName: z.string().min(1).max(64),
  kind: z.enum(['router', 'switch', 'firewall']),
  ports: z.record(z.string(), NetworkDevicePortDefinitionSchema),
  profileId: id
});

export const IpAddressAssignmentSchema = z.object({
  address: ipv4Text,
  prefixLength: z.number().int().min(1).max(32),
  origin: z.enum(['static', 'dhcp', 'link-local']),
  leaseId: id.optional()
});

export const NetworkInterfaceRuntimeConfigSchema = z.object({
  interfaceId: id,
  interfaceIndex: z.number().int().min(1).max(65535),
  adminState: z.enum(['up', 'down']),
  addresses: z.array(IpAddressAssignmentSchema),
  dhcp: z.object({
    enabled: z.boolean(),
    leaseId: id.optional(),
    state: z.enum(['disabled', 'discovering', 'bound', 'renewing', 'failed'])
  }),
  dnsServers: z.array(ipv4Text),
  searchSuffixes: z.array(z.string().max(253))
});

export const RoutedInterfaceRefSchema = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('machine-nic'), interfaceId: id }),
  z.object({ kind: z.literal('network-device-port'), deviceId: id, portId: id })
]);

export const RouteEntrySchema = z.object({
  id,
  destination: z.string().min(3).max(64),
  nextHop: ipv4Text.optional(),
  interface: RoutedInterfaceRefSchema,
  metric: z.number().int().min(0).max(999999),
  origin: z.enum(['static', 'system'])
});

export const ArpCacheEntrySchema = z.object({
  interfaceId: id,
  address: ipv4Text,
  macAddress: z.string().regex(/^(?:[0-9A-F]{2}-){5}[0-9A-F]{2}$/i),
  expiresAtSimulated: z.number().finite()
});

export const MachineNetworkConfigSchema = z.object({
  interfaces: z.record(z.string(), NetworkInterfaceRuntimeConfigSchema),
  routes: z.array(RouteEntrySchema.extend({ origin: z.literal('static') })),
  arpCache: z.array(ArpCacheEntrySchema)
});

export const FirewallRuleSchema = z.object({
  id,
  action: z.enum(['allow', 'deny']),
  direction: z.enum(['inbound', 'outbound', 'forward']),
  protocol: z.enum(['any', 'tcp', 'udp', 'icmp']),
  source: z.string().max(64).optional(),
  destination: z.string().max(64).optional(),
  destinationPort: z.number().int().min(1).max(65535).optional(),
  enabled: z.boolean()
});

export const NetworkDevicePortRuntimeStateSchema = z.object({
  adminState: z.enum(['up', 'down']),
  operState: z.enum(['up', 'down']),
  addresses: z.array(IpAddressAssignmentSchema),
  vlanMode: z.enum(['access', 'trunk']).optional(),
  accessVlanId: z.number().int().min(1).max(4094).optional(),
  allowedVlanIds: z.array(z.number().int().min(1).max(4094)).optional()
});

export const NetworkDeviceRuntimeStateSchema = z.object({
  deviceId: id,
  powerState: z.enum(['off', 'booting', 'running', 'failed']),
  ports: z.record(z.string(), NetworkDevicePortRuntimeStateSchema),
  macForwardingTable: z.array(z.object({
    macAddress: z.string().regex(/^(?:[0-9A-F]{2}-){5}[0-9A-F]{2}$/i),
    portId: id,
    vlanId: z.number().int().min(1).max(4094).optional(),
    learnedAtSimulated: z.number().finite()
  })),
  routes: z.array(RouteEntrySchema),
  firewallRules: z.array(FirewallRuleSchema).optional(),
  revision: z.number().int().nonnegative()
});

const NetworkTargetSchema = z.object({
  machineId: id
});

const EmptyArgsSchema = z.object({}).strict();

const HostUdpDeliveryRequestSchema = z.object({
  sourceMachineId: id,
  sourcePort: z.number().int().min(1).max(65535),
  destinationAddress: ipv4Text,
  destinationPort: z.number().int().min(1).max(65535),
  payload: z.custom<Uint8Array>((value): value is Uint8Array => value instanceof Uint8Array),
  correlationId: id
}).strict();

export { HostUdpDeliveryRequestSchema };
export type HostUdpDeliveryRequest = z.infer<typeof HostUdpDeliveryRequestSchema>;

export const NetworkEngineRequestSchema = z.discriminatedUnion('operation', [
  z.object({ engine: z.literal('network'), operation: z.literal('interface.list'), target: NetworkTargetSchema, arguments: EmptyArgsSchema }),
  z.object({ engine: z.literal('network'), operation: z.literal('interface.set-admin-state'), target: NetworkTargetSchema, arguments: z.object({ interfaceId: id, adminState: z.enum(['up', 'down']) }).strict() }),
  z.object({ engine: z.literal('network'), operation: z.literal('interface.set-dns'), target: NetworkTargetSchema, arguments: z.object({ interfaceId: id, dnsServers: z.array(ipv4Text).optional(), searchSuffixes: z.array(z.string().max(253)).optional() }).strict().refine(args => args.dnsServers !== undefined || args.searchSuffixes !== undefined, 'At least one DNS setting must be provided.') }),
  z.object({ engine: z.literal('network'), operation: z.literal('address.add'), target: NetworkTargetSchema, arguments: z.object({ interfaceId: id, address: ipv4Text, prefixLength: z.number().int().min(1).max(30) }).strict() }),
  z.object({ engine: z.literal('network'), operation: z.literal('address.remove'), target: NetworkTargetSchema, arguments: z.object({ interfaceId: id, address: ipv4Text }).strict() }),
  z.object({ engine: z.literal('network'), operation: z.literal('route.list'), target: NetworkTargetSchema, arguments: EmptyArgsSchema }),
  z.object({ engine: z.literal('network'), operation: z.literal('route.add'), target: NetworkTargetSchema, arguments: z.object({ id, destination: z.string().min(3).max(64), nextHop: ipv4Text.optional(), interface: z.object({ kind: z.literal('machine-nic'), interfaceId: id }).strict(), metric: z.number().int().min(0).max(999999) }).strict() }),
  z.object({ engine: z.literal('network'), operation: z.literal('route.remove'), target: NetworkTargetSchema, arguments: z.object({ routeId: id }).strict() }),
  z.object({ engine: z.literal('network'), operation: z.literal('route.lookup'), target: NetworkTargetSchema, arguments: z.object({ destination: ipv4Text }).strict() }),
  z.object({ engine: z.literal('network'), operation: z.literal('arp.resolve'), target: NetworkTargetSchema, arguments: z.object({ interfaceId: id, address: ipv4Text }).strict() }),
  z.object({ engine: z.literal('network'), operation: z.literal('arp.list'), target: NetworkTargetSchema, arguments: z.object({ interfaceId: id.optional() }).strict() }),
  z.object({ engine: z.literal('network'), operation: z.literal('arp.remove'), target: NetworkTargetSchema, arguments: z.object({ interfaceId: id, address: ipv4Text }).strict() }),
  z.object({ engine: z.literal('network'), operation: z.literal('arp.clear'), target: NetworkTargetSchema, arguments: z.object({ interfaceId: id.optional() }).strict() }),
  z.object({ engine: z.literal('network'), operation: z.literal('icmp.echo'), target: NetworkTargetSchema, arguments: z.object({ destination: ipv4Text, count: z.number().int().min(1).max(4).optional() }).strict() }),
  z.object({ engine: z.literal('network'), operation: z.literal('tcp.probe'), target: NetworkTargetSchema, arguments: z.object({ destination: ipv4Text, port: z.number().int().min(1).max(65535) }).strict() }),
  z.object({ engine: z.literal('network'), operation: z.literal('topology.validate'), target: NetworkTargetSchema, arguments: EmptyArgsSchema })
]);

export type NetworkEngineRequest = z.infer<typeof NetworkEngineRequestSchema>;
export type NetworkEngineOperation = NetworkEngineRequest['operation'];
export type NetworkEngineErrorCode =
  | 'InvalidMessage'
  | 'InvalidReference'
  | 'InvalidAddress'
  | 'AddressConflict'
  | 'MacConflict'
  | 'InterfaceDown'
  | 'MachinePoweredOff'
  | 'NoRoute'
  | 'HostUnreachable'
  | 'GatewayUnreachable'
  | 'CommandNotSupported'
  | 'RevisionConflict'
  | 'PersistenceFailed'
  | 'PayloadTooLarge'
  | 'PORT_CLOSED'
  | 'HANDLER_ERROR'
  | 'MACHINE_OFF'
  | 'FIREWALL_BLOCKED'
  | 'NO_ROUTE'
  | 'HOST_UNREACHABLE';

export interface NetworkEngineError {
  code: NetworkEngineErrorCode;
  message: string;
  details?: Record<string, unknown>;
  retryable?: boolean;
}

export type NetworkEngineResult<T = unknown> =
  | { ok: true; result: T; networkRevision: number }
  | { ok: false; error: NetworkEngineError; networkRevision: number };
