import type { MachineTrustReference } from './storage/MachineTrustVault';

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
export type ForestId = string;
export type DomainId = string;
export type DirectoryPartitionId = string;
export type DomainControllerId = string;
export type DirectoryReplicaId = string;
export type DirectoryObjectId = string;
export type DirectoryLinkedValueId = string;
export type SecurityDescriptorId = string;
export type AdSiteId = string;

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
  /**
   * Reset epoch: incremented atomically by LabRepository.resetLab.
   * Absent means 0 (records written before this field existed).
   * Whole-record writes carrying a lower generation than the stored
   * record are stale pre-reset writes and are dropped by saveLab.
   */
  generation?: number;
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

// Host-owned preparation, not an established domain membership.
export interface DomainMembershipPreparation {
  kind: 'account-provisioned';
  phase?: 'account-provisioned' | 'account-enabled' | 'joined';
  secureChannelState?: 'not-established' | 'established';
  domainId: DomainId;
  domainControllerId: DomainControllerId;
  computerObjectId: DirectoryObjectId;
  /** Windows Runtime computer name captured when the member account was prepared. */
  computerName?: string;
  preparedAt: number;
  machineTrustRef?: MachineTrustReference;
}

export interface SmbShare {
  name: string;
  path: string;
  type: 'disk' | 'print' | 'ipc';
  domainControllerId?: DomainControllerId;
}

export interface LocalSamUserRecord {
  id: string;
  name: string;
  fullName?: string;
  description?: string;
  sid: string;
  enabled: boolean;
  passwordNeverExpires: boolean;
  mustChange?: boolean;
  cannotChange?: boolean;
  profilePath?: string;
  logonScript?: string;
  homeDirectory?: string;
  passwordLastSet?: string;
  /** NT hash (NTOWFv1) hex, stored inside the SAM hive container. */
  ntHashHex?: string;
  ntPasswordHistory?: string[];
  badPasswordCount?: number;
  lastBadPasswordAt?: number;
  lockedAt?: number;
}

export interface LocalSamGroupRecord {
  id: string;
  name: string;
  description?: string;
  sid: string;
  builtIn: boolean;
  members: string[];
  memberNames?: Record<string, string>;
}

export interface LocalSamState {
  machineSid: string;
  nextRid: number;
  users: Record<string, LocalSamUserRecord>;
  groups: Record<string, LocalSamGroupRecord>;
}

export interface MachineRuntimeStateBase {
  smbShares?: SmbShare[];
  domainMembership?: DomainMembershipPreparation;
  workgroup?: string;
  /** Credential-free checker snapshot, never imported by SAMR as authority. */
  localSam?: LocalSamState;
  machineId: MachineId;
  revision: number;
  powerState: MachinePowerState;
  bootState: OsBootState;
}

export interface LegacyIsolatedMachineRuntimeState extends MachineRuntimeStateBase {
  ownershipMode: 'legacy-isolated';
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

export type ProtocolServiceKind = 'dns' | 'http' | 'dhcp' | 'ldap' | 'kerberos-kdc' | 'smb' | 'rpc' | 'winrm';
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

// Directory-backed zones are held by a Directory Application Partition
// replica, never copied into the DNS Service Instance's file-zone map.
export interface DirectoryDnsZoneState extends Omit<DnsZoneState, 'storage' | 'fileName'> {
  storage: 'directory';
  partitionId: DirectoryPartitionId;
  replicationScope: 'domain' | 'forest';
}
export type AuthoritativeDnsZone = DnsZoneState | DirectoryDnsZoneState;

export interface DnsServiceConfiguration {
  recursionEnabled: boolean;
  allowZoneTransfers: false;
  listenOn: 'bound-interfaces';
  forwarders?: string[];
  conditionalForwarders?: Record<string, string[]>;
}

export interface DnsServiceRuntimeData {
  zones: Record<DnsZoneId, DnsZoneState>;
}

export interface ServiceInstanceBase {
  id: ServiceInstanceId;
  hostMachineId: MachineId;
  status: ProtocolServiceStatus;
  /** Service was running before this Machine powered off. */
  resumeOnBoot?: boolean;
  bindings: ServiceBinding[];
  revision: number;
}

export interface DnsServiceInstanceState extends ServiceInstanceBase {
  serviceType: 'dns';
  configuration: DnsServiceConfiguration;
  runtimeData: DnsServiceRuntimeData;
}

export interface HttpServiceConfiguration {
  listenOn: 'bound-interfaces';
  authentication: 'kerberos-negotiate';
  servicePrincipalNames: string[];
}

export interface HttpServiceRuntimeData {
  requestCount: number;
}

export interface HttpServiceInstanceState extends ServiceInstanceBase {
  serviceType: 'http';
  bindings: ServiceBinding[];
  configuration: HttpServiceConfiguration;
  runtimeData: HttpServiceRuntimeData;
}

export interface SmbServiceConfiguration {
  listenOn: 'bound-interfaces';
  authentication: 'kerberos';
  servicePrincipalNames: string[];
  supportedDialects: number[];
  serverGuid: string;
}

export interface SmbServiceRuntimeData {
  negotiateCount: number;
  sessionSetupCount: number;
}

export interface SmbServiceInstanceState extends ServiceInstanceBase {
  serviceType: 'smb';
  bindings: ServiceBinding[];
  configuration: SmbServiceConfiguration;
  runtimeData: SmbServiceRuntimeData;
}

export interface ReservedProtocolServiceInstanceState extends ServiceInstanceBase {
  serviceType: Exclude<ProtocolServiceKind, 'dns' | 'http' | 'smb'>;
  status: 'stopped';
  bindings: [];
  configuration: Record<string, unknown>;
  runtimeData: Record<string, unknown>;
}

export type ServiceInstanceState = DnsServiceInstanceState | HttpServiceInstanceState | SmbServiceInstanceState | ReservedProtocolServiceInstanceState;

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

export type DirectoryAttributeValue =
  | { type: 'string'; value: string }
  | { type: 'integer'; value: number }
  | { type: 'boolean'; value: boolean }
  | { type: 'guid'; value: string }
  | { type: 'sid'; value: string }
  | { type: 'dn'; value: string }
  | { type: 'binary-base64'; value: string };

export interface MachineCapabilitySnapshot {
  localGroupMembership?: import('./engine/security/LocalGroupMembership').LocalGroupMembership;
  machineId: MachineId;
  runtimeId: string;
  providerId: 'winlab';
  revision: number;
  capturedAt: number;
  installedRoles: string[];
  windowsServices: Record<string, 'running' | 'stopped' | 'failed'>;
}

export interface ForestState {
  id: ForestId;
  rootDomainId: DomainId;
  schemaMasterDcId?: DomainControllerId;
  domainNamingMasterDcId?: DomainControllerId;
  schemaPartitionId: DirectoryPartitionId;
  configurationPartitionId: DirectoryPartitionId;
  functionalLevel?: string;
}

export interface RidAllocationState {
  nextRid: number;
  poolStart?: number;
  poolEnd?: number;
  ridMasterDcId?: DomainControllerId;
}

export type DomainKind = 'forest-root' | 'child' | 'tree-root';

export interface DomainState {
  id: DomainId;
  forestId: ForestId;
  kind: DomainKind;
  parentDomainId?: DomainId;
  namingContextPartitionId: DirectoryPartitionId;
  rootObjectId: DirectoryObjectId;
  netbiosName: string;
  dnsName: string;
  domainGuid: string;
  domainSid: string;
  ridAllocation: RidAllocationState;
  pdcEmulatorDcId?: DomainControllerId;
  infrastructureMasterDcId?: DomainControllerId;
  functionalLevel?: string;
}

export interface DirectoryPartitionState {
  id: DirectoryPartitionId;
  forestId: ForestId;
  kind: 'domain' | 'schema' | 'configuration' | 'application';
  namingContextDn: string;
  rootObjectId: DirectoryObjectId;
  deletedObjectsContainerId?: DirectoryObjectId;
  domainId?: DomainId;
}

export type SecretPurpose = 'dsrm-password' | 'directory-user-password' | 'local-user-password' | 'trust-secret';

export interface SecretRef {
  id: string;
  purpose: SecretPurpose;
  format: 'pbkdf2-sha256';
}

export interface DomainControllerState {
  id: DomainControllerId;
  machineId: MachineId;
  domainId: DomainId;
  serverObjectId: DirectoryObjectId;
  ntdsSettingsObjectId: DirectoryObjectId;
  dsrmSecretRef: SecretRef;
  siteId?: AdSiteId;
  isGlobalCatalog: boolean;
  promotionState: 'provisioning' | 'active' | 'failed';
  ntdsServiceState: 'running' | 'stopped' | 'failed';
  resumeNtdsOnBoot?: boolean;
  /** Local AD DS storage locations chosen at promotion (real AD allows
   * custom database/log/SYSVOL folders). Absent on records created before
   * these were tracked; defaults are C:\Windows\NTDS and C:\Windows\SYSVOL. */
  databasePath?: string;
  logPath?: string;
  sysvolPath?: string;
}

export interface DirectoryObjectRecord {
  id: DirectoryObjectId;
  objectGuid: string;
  objectSid?: string;
  partitionId: DirectoryPartitionId;
  objectClasses: string[];
  rdnAttribute: string;
  rdnValue: string;
  namingContextRoot: boolean;
  distinguishedName: string;
  parentId?: DirectoryObjectId;
  attributes: Record<string, DirectoryAttributeValue[]>;
  credentialRef?: SecretRef;
  /** Host-private PBKDF2 verifiers for the previous domain passwords. */
  passwordHistoryRefs?: SecretRef[];
  /** Simulated Unix-millisecond equivalent of the AD PasswordLastSet value. */
  passwordLastSetAt?: number;
  machineTrustRef?: MachineTrustReference;
  securityDescriptorId?: SecurityDescriptorId;
  /** Marks the per-NC Deleted Objects special container. */
  isDeletedObjectsContainer?: boolean;
  /** Original parent identity retained after a deleted-object transformation. */
  lastKnownParentId?: DirectoryObjectId;
  lastKnownParentDn?: string;
  /** Distinguishes classic tombstones from Recycle Bin deleted-objects and recycled-objects. */
  deletionKind?: 'tombstone' | 'deleted-object' | 'recycled-object';
  deletedAt?: number;
  /** Per-DC start time for the current deleted-object or recycled-object lifetime. */
  localEffectiveDeletionTime?: number;
  lifecycle: 'live' | 'deleted';
  createdAt: number;
  modifiedAt: number;
  usnCreated: number;
  usnChanged: number;
}

export type DirectoryLinkedValueKind = 'member' | 'gpo-link' | 'optional-feature';

export interface DirectoryLinkedValue {
  id: DirectoryLinkedValueId;
  partitionId: DirectoryPartitionId;
  sourceObjectId: DirectoryObjectId;
  targetObjectId: DirectoryObjectId;
  kind: DirectoryLinkedValueKind;
  order?: number;
  options?: number;
  version: number;
  originatingChangeTime?: number;
  timeCreated?: number;
  timeDeleted?: number;
  /** Deleted-object identities that currently deactivate this otherwise retained link. */
  deactivatedByDeletionOf?: DirectoryObjectId[];
  originatingInvocationId: string;
  originatingUsn: number;
  localUsn: number;
}

export interface AccessControlEntry {
  aceType: 'allow' | 'deny' | 'audit';
  trusteeSid: string;
  accessMask: number;
  objectTypeGuid?: string;
  inheritedObjectTypeGuid?: string;
  auditFlags?: Array<'success' | 'failure'>;
  inheritanceFlags: string[];
  propagationFlags: string[];
  inherited: boolean;
}

export interface SecurityDescriptor {
  id: SecurityDescriptorId;
  revision: number;
  ownerSid?: string;
  groupSid?: string;
  controlFlags: string[];
  dacl: AccessControlEntry[];
  sacl: AccessControlEntry[];
}

export interface AttributeReplicationMetadata {
  objectId: DirectoryObjectId;
  attributeName: string;
  version: number;
  originatingChangeTime: number;
  originatingInvocationId: string;
  originatingUsn: number;
  localUsn: number;
}

export interface DirectoryObjectReplicationMetadata {
  objectId: DirectoryObjectId;
  version: number;
  originatingChangeTime: number;
  originatingInvocationId: string;
  originatingUsn: number;
  localUsn: number;
}

export type DirectoryReplicaMode = 'writable' | 'read-only' | 'partial';

export interface DirectoryReplicaState {
  id: DirectoryReplicaId;
  partitionId: DirectoryPartitionId;
  domainControllerId: DomainControllerId;
  mode: DirectoryReplicaMode;
  objects: Record<DirectoryObjectId, DirectoryObjectRecord>;
  securityDescriptors: Record<SecurityDescriptorId, SecurityDescriptor>;
  linkedValues: Record<DirectoryLinkedValueId, DirectoryLinkedValue>;
  deletedLinkedValues: Record<DirectoryLinkedValueId, DirectoryLinkedValue>;
  /** Local GC tombstones that must not be reintroduced by a lagging replica. */
  purgedObjectIds?: DirectoryObjectId[];
  invocationId: string;
  highestCommittedUsn: number;
  upToDatenessVector: Record<string, number>;
  objectReplicationMetadata: Record<DirectoryObjectId, DirectoryObjectReplicationMetadata>;
  attributeReplicationMetadata: Record<string, AttributeReplicationMetadata>;
  dnsZones?: Record<DnsZoneId, DirectoryDnsZoneState>;
  revision: number;
}

export interface SysvolFileState {
  path: string;
  contentRef?: string;
  contentBase64?: string;
  version: number;
  modifiedAt: number;
}

export interface SysvolReplicaState {
  domainControllerId: DomainControllerId;
  files: Record<string, SysvolFileState>;
  version: number;
}

export interface DirectoryEvent {
  id: string;
  labId: string;
  partitionId?: DirectoryPartitionId;
  replicaId?: DirectoryReplicaId;
  domainControllerId?: DomainControllerId;
  actorSid?: string;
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
  machineCapabilities: Record<MachineId, MachineCapabilitySnapshot>;
  forests: Record<ForestId, ForestState>;
  domains: Record<DomainId, DomainState>;
  directoryPartitions: Record<DirectoryPartitionId, DirectoryPartitionState>;
  domainControllers: Record<DomainControllerId, DomainControllerState>;
  directoryReplicas: Record<DirectoryReplicaId, DirectoryReplicaState>;
  sysvolReplicas: Record<DomainControllerId, SysvolReplicaState>;
  directoryRevision: number;
  directoryEvents: DirectoryEvent[];
  directoryEventSequence: number;
  clock: LabClockState;
}

export interface TopologyLayout {
  nodes: Record<string, { x: number; y: number; width?: number; height?: number }>;
  viewport: { x: number; y: number; zoom: number };
}

export interface LabRecord {
  format: 'ad-lab';
  schemaVersion: 5;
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
  };
}

export function getMachineRecords(lab: LabRecord): MachineRecord[] {
  return Object.keys(lab.blueprint.machines)
    .map(machineId => getMachineRecord(lab, machineId))
    .filter((machine): machine is MachineRecord => machine !== null);
}
