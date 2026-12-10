export type MachineId = string;
export type NetworkInterfaceId = string;
export type NetworkSegmentId = string;
export type SubnetId = string;
export type NetworkDeviceId = string;
export type NetworkDevicePortId = string;
export type NetworkAttachmentId = string;
export type NetworkLinkId = string;
export type ServiceInstanceId = string;
export type DnsZoneId = string;
export type DnsRecordId = string;

export type MachinePowerState = 'stopped' | 'starting' | 'running' | 'stopping' | 'error';
export type OsBootState = 'off' | 'booting' | 'ready' | 'restarting' | 'failed';
export type MachineOwnershipMode = 'legacy-isolated' | 'canonical';

export interface LabMetadata {
  id: string;
  name: string;
  createdAt: number;
  updatedAt: number;
  blueprintRevision: number;
  runtimeRevision: number;
  layoutRevision: number;
  tags: string[];
}

export interface MachineDefinition {
  id: MachineId;
  labId: string;
  displayName: string;
  kind: 'windows-server' | 'windows-workstation' | 'linux-host';
  osProfileId: string;
  osProfileVersion: string;
  hardware: { vcpu: number; memoryMB: number; diskMB?: number };
  tags: string[];
}

export interface MachineRuntimeStateBase {
  machineId: MachineId;
  revision: number;
  powerState: MachinePowerState;
  bootState: OsBootState;
}

export interface LegacyIsolatedMachineRuntimeState extends MachineRuntimeStateBase {
  ownershipMode: 'legacy-isolated';
  providerSnapshotRevision: number;
}

export interface CanonicalMachineRuntimeState extends MachineRuntimeStateBase {
  ownershipMode: 'canonical';
  system: Record<string, unknown>;
  localSecurity: Record<string, unknown>;
  installedRoles: Record<string, unknown>;
  windowsServices: Record<string, unknown>;
  filesystem: Record<string, unknown>;
  registry: Record<string, unknown>;
  eventLog: Record<string, unknown>;
  extensions: Record<string, unknown>;
}

export type MachineRuntimeState = LegacyIsolatedMachineRuntimeState | CanonicalMachineRuntimeState;

/** A joined view for the React Machine selector. This is derived, never persisted. */
export interface MachineRecord extends MachineDefinition {
  powerState: MachinePowerState;
  bootState: OsBootState;
  ownershipMode: MachineOwnershipMode;
  revision: number;
  providerSnapshotRevision: number;
}

export interface NetworkInterfaceDefinition {
  id: NetworkInterfaceId;
  labId: string;
  machineId: MachineId;
  name: string;
  macAddress: string;
  adapterType: 'ethernet' | 'wireless' | 'loopback';
  enabledByDefault: boolean;
}

export interface NetworkSegmentDefinition {
  id: NetworkSegmentId;
  labId: string;
  name: string;
  kind: 'ethernet' | 'isolated';
  vlanId?: number;
  mtu: number;
  description?: string;
}

export interface SubnetDefinition {
  id: SubnetId;
  labId: string;
  cidr: string;
  addressFamily: 'ipv4' | 'ipv6';
  description?: string;
}

export type AttachableEndpoint =
  | { kind: 'machine-nic'; interfaceId: NetworkInterfaceId }
  | { kind: 'routed-device-port'; deviceId: NetworkDeviceId; portId: NetworkDevicePortId };

export interface NetworkAttachmentDefinition {
  id: NetworkAttachmentId;
  labId: string;
  endpoint: AttachableEndpoint;
  segmentId: NetworkSegmentId;
  enabled: boolean;
}

export type LinkEndpoint =
  | { kind: 'machine-nic'; interfaceId: NetworkInterfaceId }
  | { kind: 'device-port'; deviceId: NetworkDeviceId; portId: NetworkDevicePortId };

export interface NetworkLinkDefinition {
  id: NetworkLinkId;
  labId: string;
  a: LinkEndpoint;
  b: LinkEndpoint;
  enabled: boolean;
  properties?: { latencyMs?: number; bandwidthMbps?: number; packetLossPercent?: number };
}

export type NetworkDeviceKind = 'router' | 'switch' | 'firewall';

export interface NetworkDevicePortDefinition {
  id: NetworkDevicePortId;
  name: string;
  layer: 'layer2' | 'layer3' | 'management';
  macAddress?: string;
}

export interface NetworkDeviceDefinition {
  id: NetworkDeviceId;
  labId: string;
  displayName: string;
  kind: NetworkDeviceKind;
  ports: Record<NetworkDevicePortId, NetworkDevicePortDefinition>;
  profileId: string;
}

export interface IpAddressAssignment {
  address: string;
  prefixLength: number;
  origin: 'static' | 'dhcp' | 'link-local';
  leaseId?: string;
}

export interface NetworkInterfaceRuntimeConfig {
  interfaceId: NetworkInterfaceId;
  interfaceIndex: number;
  adminState: 'up' | 'down';
  addresses: IpAddressAssignment[];
  dhcp: {
    enabled: boolean;
    leaseId?: string;
    state: 'disabled' | 'discovering' | 'bound' | 'renewing' | 'failed';
  };
  dnsServers: string[];
  searchSuffixes: string[];
}

export type RoutedInterfaceRef =
  | { kind: 'machine-nic'; interfaceId: NetworkInterfaceId }
  | { kind: 'network-device-port'; deviceId: NetworkDeviceId; portId: NetworkDevicePortId };

export interface RouteEntry {
  id: string;
  destination: string;
  nextHop?: string;
  interface: RoutedInterfaceRef;
  metric: number;
  origin: 'static' | 'system';
}

export type StaticRouteEntry = Omit<RouteEntry, 'origin'> & { origin: 'static' };

export interface ArpCacheEntry {
  interfaceId: NetworkInterfaceId;
  address: string;
  macAddress: string;
  expiresAtSimulated: number;
}

export interface MachineNetworkConfig {
  interfaces: Record<NetworkInterfaceId, NetworkInterfaceRuntimeConfig>;
  routes: StaticRouteEntry[];
  arpCache: ArpCacheEntry[];
}

export interface NetworkDevicePortRuntimeState {
  adminState: 'up' | 'down';
  operState: 'up' | 'down';
  addresses: IpAddressAssignment[];
  vlanMode?: 'access' | 'trunk';
  accessVlanId?: number;
  allowedVlanIds?: number[];
}

export interface FirewallRule {
  id: string;
  action: 'allow' | 'deny';
  direction: 'inbound' | 'outbound' | 'forward';
  protocol: 'any' | 'tcp' | 'udp' | 'icmp';
  source?: string;
  destination?: string;
  destinationPort?: number;
  enabled: boolean;
}

export interface NetworkDeviceRuntimeState {
  deviceId: NetworkDeviceId;
  powerState: 'off' | 'booting' | 'running' | 'failed';
  ports: Record<NetworkDevicePortId, NetworkDevicePortRuntimeState>;
  macForwardingTable: Array<{ macAddress: string; portId: NetworkDevicePortId; vlanId?: number; learnedAtSimulated: number }>;
  routes: RouteEntry[];
  firewallRules?: FirewallRule[];
  revision: number;
}

export interface NetworkSimulationEvent {
  id: string;
  labId: string;
  machineId?: MachineId;
  correlationId: string;
  sequence: number;
  simulatedAt: number;
  type: string;
  payload: Record<string, unknown>;
}

export type ProtocolServiceKind = 'dns' | 'dhcp' | 'ldap' | 'kerberos-kdc' | 'smb' | 'rpc' | 'winrm';
export type ProtocolServiceStatus = 'stopped' | 'starting' | 'running' | 'failed';

export interface ServiceBinding {
  interfaceId: NetworkInterfaceId;
  address?: string;
  port: number;
  transport: 'tcp' | 'udp';
}

export interface DnsRecordBase {
  id: DnsRecordId;
  ownerName: string;
  ttl: number;
}

export type DnsResourceRecord =
  | (DnsRecordBase & { type: 'A'; data: { address: string } })
  | (DnsRecordBase & { type: 'AAAA'; data: { address: string } })
  | (DnsRecordBase & { type: 'CNAME'; data: { target: string } })
  | (DnsRecordBase & { type: 'NS'; data: { target: string } })
  | (DnsRecordBase & { type: 'PTR'; data: { target: string } })
  | (DnsRecordBase & { type: 'MX'; data: { preference: number; exchange: string } })
  | (DnsRecordBase & { type: 'SRV'; data: { priority: number; weight: number; port: number; target: string } })
  | (DnsRecordBase & { type: 'TXT'; data: { strings: string[] } })
  | (DnsRecordBase & { type: 'SOA'; data: { primaryServer: string; responsibleParty: string; refresh: number; retry: number; expire: number; minimum: number } });

export interface DnsZoneState {
  id: DnsZoneId;
  name: string;
  kind: 'primary';
  storage: 'file';
  fileName: string;
  paused: boolean;
  serial: number;
  records: DnsResourceRecord[];
}

export interface DnsServiceConfiguration {
  recursionEnabled: false;
  allowZoneTransfers: false;
  listenOn: 'bound-interfaces';
}

export interface DnsServiceRuntimeData {
  zones: Record<DnsZoneId, DnsZoneState>;
}

export interface ServiceInstanceBase {
  id: ServiceInstanceId;
  hostMachineId: MachineId;
  status: ProtocolServiceStatus;
  bindings: ServiceBinding[];
  revision: number;
}

export interface DnsServiceInstanceState extends ServiceInstanceBase {
  serviceType: 'dns';
  configuration: DnsServiceConfiguration;
  runtimeData: DnsServiceRuntimeData;
}

export interface ReservedProtocolServiceInstanceState extends ServiceInstanceBase {
  serviceType: Exclude<ProtocolServiceKind, 'dns'>;
  status: 'stopped';
  bindings: [];
  configuration: Record<string, unknown>;
  runtimeData: Record<string, unknown>;
}

export type ServiceInstanceState = DnsServiceInstanceState | ReservedProtocolServiceInstanceState;

export interface ProtocolServiceEvent {
  id: string;
  labId: string;
  serviceInstanceId?: ServiceInstanceId;
  hostMachineId?: MachineId;
  correlationId: string;
  sequence: number;
  simulatedAt: number;
  recordedAt: number;
  type: string;
  payload: Record<string, unknown>;
}

export interface LabClockState {
  mode: 'realtime' | 'manual';
  simulatedNow: number;
  speed: number;
  paused: boolean;
}

export interface LabBlueprint {
  labId: string;
  machines: Record<MachineId, MachineDefinition>;
  networkInterfaces: Record<NetworkInterfaceId, NetworkInterfaceDefinition>;
  networkSegments: Record<NetworkSegmentId, NetworkSegmentDefinition>;
  subnets: Record<SubnetId, SubnetDefinition>;
  networkDevices: Record<NetworkDeviceId, NetworkDeviceDefinition>;
  networkAttachments: Record<NetworkAttachmentId, NetworkAttachmentDefinition>;
  networkLinks: Record<NetworkLinkId, NetworkLinkDefinition>;
}

export interface LabRuntimeState {
  machines: Record<MachineId, MachineRuntimeState>;
  machineNetworks: Record<MachineId, MachineNetworkConfig>;
  networkDevices: Record<NetworkDeviceId, NetworkDeviceRuntimeState>;
  networkRevision: number;
  networkEvents: NetworkSimulationEvent[];
  services: Record<ServiceInstanceId, ServiceInstanceState>;
  serviceRevision: number;
  serviceEvents: ProtocolServiceEvent[];
  clock: LabClockState;
}

export interface TopologyLayout {
  nodes: Record<string, { x: number; y: number; width?: number; height?: number }>;
  viewport: { x: number; y: number; zoom: number };
}

export interface LabRecord {
  format: 'ad-lab';
  schemaVersion: 3;
  metadata: LabMetadata;
  blueprint: LabBlueprint;
  runtimeState: LabRuntimeState;
  layout: TopologyLayout;
}

export function getMachineRecord(lab: LabRecord, machineId: MachineId): MachineRecord | null {
  const definition = lab.blueprint.machines[machineId];
  const runtime = lab.runtimeState.machines[machineId];
  if (!definition || !runtime) return null;
  return {
    ...definition,
    powerState: runtime.powerState,
    bootState: runtime.bootState,
    ownershipMode: runtime.ownershipMode,
    revision: runtime.revision,
    providerSnapshotRevision: runtime.ownershipMode === 'legacy-isolated' ? runtime.providerSnapshotRevision : 0
  };
}

export function getMachineRecords(lab: LabRecord): MachineRecord[] {
  return Object.keys(lab.blueprint.machines)
    .map(machineId => getMachineRecord(lab, machineId))
    .filter((machine): machine is MachineRecord => machine !== null);
}
