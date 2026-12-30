import type {
  DirectoryDnsZoneState,
  DnsResourceRecord,
  DirectoryObjectRecord,
  DirectoryPartitionState,
  DirectoryReplicaState,
  DomainControllerState,
  LabRecord
} from "../../types";
import { canonicalizeDnsName } from "../protocol/DnsWire";
import { stringValue } from "./DirectoryObjects";
import { failure, type DirectoryEngineErrorCode, type DirectoryEngineResult } from "./DirectoryResult";
import {
  addDeletedObjectsContainer, addObject, appendDirectoryEvent, createReplica, isIpv4Address, makeId, preflightFailure, synchronizeDirectoryUsn
} from "./DirectoryCore";

// Compare DNS resource records semantically, not by JSON property insertion
// order (the persistence schema reconstructs both record and RDATA objects).
// Retain the stable IDs of unchanged records when a DC is re-registered.
export function directoryDnsRecordKey(record: DnsResourceRecord): string {
  return JSON.stringify([record.ownerName, record.type, record.ttl,
    Object.entries(record.data).sort(([a], [b]) => a.localeCompare(b))]);
}

// Windows dynamic DNS registration (DHCP Client / Netlogon) publishes the
// member's A record with a 20-minute TTL and refreshes it at join/boot.
const MEMBER_A_TTL = 1200;

function memberIpv4Addresses(lab: LabRecord, machineId: string): string[] {
  const network = lab.runtimeState.machineNetworks[machineId];
  if (!network) return [];
  return [...new Set(Object.values(network.interfaces)
    .filter(nic => nic.adminState === 'up')
    .flatMap(nic => nic.addresses
      .filter(address => isIpv4Address(address.address))
      .map(address => address.address)))].sort();
}

/** Desired dynamic A records for every joined member of the Domain. */
export function joinedMemberARecords(
  lab: LabRecord, domain: { id: string }, excludeOwners: ReadonlySet<string> = new Set()
): DnsResourceRecord[] {
  const records: DnsResourceRecord[] = [];
  for (const [machineId, machine] of Object.entries(lab.runtimeState.machines)) {
    const membership = machine.domainMembership;
    if (!membership || membership.phase !== 'joined'
      || membership.secureChannelState !== 'established'
      || membership.domainId !== domain.id || !membership.computerName) continue;
    const ownerName = membership.computerName.toLowerCase();
    if (excludeOwners.has(ownerName)) continue;
    for (const address of memberIpv4Addresses(lab, machineId)) {
      records.push({ id: '', ownerName, ttl: MEMBER_A_TTL, type: 'A', data: { address } });
    }
  }
  return records.sort((a, b) => a.ownerName.localeCompare(b.ownerName)
    || (a.type === 'A' ? a.data.address : '').localeCompare(b.type === 'A' ? b.data.address : ''));
}

/**
 * Dynamic-update equivalent for one member: upsert its A record into every
 * writable DomainDnsZones replica when joined, remove it when no longer
 * joined. No-op until the AD-integrated zone exists; dc.dns.register then
 * reconciles the same desired member records via joinedMemberARecords.
 */
export function syncMemberDnsRegistration(
  lab: LabRecord, domain: { id: string; dnsName: string }, machineId: string, ownerNameHint?: string
): boolean {
  const membership = lab.runtimeState.machines[machineId]?.domainMembership;
  const ownerName = (ownerNameHint || membership?.computerName || '').toLowerCase();
  if (!ownerName) return false;
  const joined = !!membership && membership.phase === 'joined'
    && membership.secureChannelState === 'established' && membership.domainId === domain.id;
  const addresses = joined ? memberIpv4Addresses(lab, machineId) : [];
  const partition = Object.values(lab.runtimeState.directoryPartitions).find(item =>
    item.kind === 'application' && item.domainId === domain.id
    && item.namingContextDn.toLowerCase().startsWith('dc=domaindnszones,'));
  if (!partition) return false;
  let changed = false;
  for (const replica of Object.values(lab.runtimeState.directoryReplicas)) {
    if (replica.partitionId !== partition.id || replica.mode !== 'writable') continue;
    const zone = Object.values(replica.dnsZones || {}).find(item =>
      item.name.toLowerCase().replace(/\.$/, '') === domain.dnsName.toLowerCase());
    if (!zone) continue;
    const existing = zone.records.filter(record => record.ownerName === ownerName && record.type === 'A');
    const existingAddresses = existing.map(record => record.type === 'A' ? record.data.address : '').sort();
    if (existingAddresses.length === addresses.length
      && existingAddresses.every((address, index) => address === addresses[index])
      && existing.every(record => record.ttl === MEMBER_A_TTL)) continue;
    const reusable = new Map(existing.map(record => [record.type === 'A' ? record.data.address : '', record.id]));
    zone.records = [
      ...zone.records.filter(record => !(record.ownerName === ownerName && record.type === 'A')),
      ...addresses.map(address => ({
        id: reusable.get(address) || makeId('dns-record'),
        ownerName, ttl: MEMBER_A_TTL, type: 'A' as const, data: { address }
      }))
    ];
    zone.serial = zone.serial === 0xffffffff ? 1 : zone.serial + 1;
    replica.revision += 1;
    changed = true;
  }
  return changed;
}

// First-DC registration is a system-owned provisioning operation. Callers
// cannot supply records, partition IDs, hostnames, addresses or trustee SIDs.
// DNS records are typed replica payloads, not serialized LDAP dnsRecord
// octet strings. The application NC, MicrosoftDNS container and dnsZone
// object provide stable directory identities and ownership.
export function registerDirectoryDns(
  lab: LabRecord, callerMachineId: string, runtimeId: string, dcId: string,
  expectedRevision: number, now: number, correlationId: string
): { value: DirectoryEngineResult<unknown>; changed: boolean } {
  const reject = (code: DirectoryEngineErrorCode, message: string) => ({ value: failure(code, message), changed: false });
  if (lab.runtimeState.directoryRevision !== expectedRevision) return reject('DIRECTORY_REVISION_CONFLICT', 'The Directory changed before DNS registration.');
  const preflight = preflightFailure(lab, callerMachineId, runtimeId, now);
  if (preflight) return { value: { ok: false, error: preflight }, changed: false };
  const dc = lab.runtimeState.domainControllers[dcId];
  if (!dc || dc.machineId !== callerMachineId) return reject('DIRECTORY_NOT_AUTHORIZED', 'Only the owning Domain Controller may register its DNS records.');
  if (dc.promotionState !== 'active' || dc.ntdsServiceState !== 'running') return reject('DIRECTORY_NTDS_NOT_RUNNING', 'Activate NTDS before DNS registration.');
  const facts = lab.runtimeState.machineCapabilities[callerMachineId];
  if (facts.windowsServices.NTDS !== 'running' || facts.windowsServices.Netlogon !== 'running'
    || facts.windowsServices.Kdc !== 'running' || !facts.installedRoles.includes('DNS') || facts.windowsServices.DNS !== 'running') {
    return reject('DIRECTORY_DNS_NOT_READY', 'Registration requires AD DS, Netlogon, Kdc and the DNS Server role/service.');
  }
  const domain = lab.runtimeState.domains[dc.domainId];
  const forest = domain && lab.runtimeState.forests[domain.forestId];
  if (!domain || !forest || forest.rootDomainId !== domain.id) {
    return reject('DIRECTORY_NOT_SUPPORTED', 'Managed DNS registration currently supports the root Domain of a single Forest.');
  }
  const domainPartition = lab.runtimeState.directoryPartitions[domain.namingContextPartitionId];
  if (!domainPartition) return reject('DIRECTORY_DNS_NOT_READY', 'The Domain Naming Context is unavailable.');

  const service = Object.values(lab.runtimeState.services).find(item =>
    item.hostMachineId === callerMachineId && item.serviceType === 'dns');
  if (!service || service.serviceType !== 'dns' || service.status !== 'running') {
    return reject('DIRECTORY_DNS_NOT_READY', 'Synchronize the running DNS Service Instance before registration.');
  }
  const network = lab.runtimeState.machineNetworks[callerMachineId];
  const endpoints = service.bindings.flatMap(binding => {
    if (binding.port !== 53 || binding.transport !== 'udp') return [];
    const nic = network?.interfaces[binding.interfaceId];
    if (!nic || nic.adminState !== 'up' || lab.blueprint.networkInterfaces[binding.interfaceId]?.machineId !== callerMachineId) return [];
    return nic.addresses.filter(address => address.origin === 'static'
      && isIpv4Address(address.address) && (!binding.address || binding.address === address.address))
      .map(address => ({ interfaceId: binding.interfaceId, address: address.address }));
  }).sort((a, b) => a.interfaceId.localeCompare(b.interfaceId) || a.address.localeCompare(b.address));
  const currentAddresses = [...new Set(endpoints.map(endpoint => endpoint.address))];
  if (!currentAddresses.length) return reject('DIRECTORY_DNS_NOT_READY', 'The DNS Service needs a binding on an active NIC with a static IPv4 address.');

  type DcDnsContext = {
    dc: DomainControllerState;
    invocationId: string;
    server: DirectoryObjectRecord;
    settings: DirectoryObjectRecord;
    siteName: string;
    hostname: string;
    fqdn: string;
    addresses: string[];
  };
  const activeDcs = Object.values(lab.runtimeState.domainControllers)
    .filter(item => item.domainId === domain.id && item.promotionState === 'active' && item.ntdsServiceState === 'running')
    .sort((a, b) => a.id.localeCompare(b.id));
  const dcContexts: DcDnsContext[] = [];
  for (const candidate of activeDcs) {
    const candidateFacts = lab.runtimeState.machineCapabilities[candidate.machineId];
    if (!candidateFacts || candidateFacts.windowsServices.NTDS !== 'running'
      || candidateFacts.windowsServices.Netlogon !== 'running' || candidateFacts.windowsServices.Kdc !== 'running') {
      return reject('DIRECTORY_DNS_NOT_READY', 'Every active Domain Controller must have NTDS, Netlogon and KDC running before DNS records are reconciled.');
    }
    const config = Object.values(lab.runtimeState.directoryReplicas).find(replica =>
      replica.domainControllerId === candidate.id && replica.partitionId === forest.configurationPartitionId
        && replica.mode === 'writable');
    const server = config?.objects[candidate.serverObjectId];
    const settings = config?.objects[candidate.ntdsSettingsObjectId];
    const site = candidate.siteId ? config?.objects[candidate.siteId] : undefined;
    if (!config || !server || !settings || !site
      || [server, settings, site].some(object => object.lifecycle !== 'live')) {
      return reject('DIRECTORY_DNS_NOT_READY', 'An active DC is missing its Server, NTDS Settings or Site object.');
    }
    const hostname = server.rdnValue.toLowerCase();
    const siteName = site.rdnValue.toLowerCase();
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(hostname)
      || !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(siteName)) {
      return reject('DIRECTORY_DNS_NOT_READY', 'Every active DC and Site must have valid DNS labels.');
    }
    const expectedName = lab.runtimeState.machines[candidate.machineId]?.domainMembership?.computerName
      || lab.blueprint.machines[candidate.machineId]?.displayName;
    if (!expectedName || hostname !== expectedName.toLowerCase()) {
      return reject('DIRECTORY_NOT_SUPPORTED', 'Domain Controller rename reconciliation is not implemented.');
    }
    const candidateNetwork = lab.runtimeState.machineNetworks[candidate.machineId];
    const addresses = candidate.id === dc.id ? currentAddresses
      : [...new Set(candidateNetwork ? Object.values(candidateNetwork.interfaces)
        .filter(nic => nic.adminState === 'up')
        .flatMap(nic => nic.addresses.filter(address =>
          address.origin === 'static' && isIpv4Address(address.address)).map(address => address.address)) : [])];
    if (!addresses.length) return reject('DIRECTORY_DNS_NOT_READY', 'An active DC has no usable static IPv4 address.');
    dcContexts.push({
      dc: candidate, invocationId: config.invocationId, server, settings, siteName, hostname,
      fqdn: hostname + '.' + domain.dnsName.toLowerCase() + '.', addresses
    });
  }
  const currentContext = dcContexts.find(item => item.dc.id === dc.id);
  if (!currentContext) return reject('DIRECTORY_DNS_NOT_READY', 'The current Domain Controller is not in the active DC set.');
  const pdcId = domain.pdcEmulatorDcId ?? domain.ridAllocation.ridMasterDcId;
  const primaryContext = dcContexts.find(item => item.dc.id === pdcId) || dcContexts[0];
  const dnsName = domain.dnsName.toLowerCase();
  const msdcs = '_msdcs.' + dnsName;
  const domainDns = 'DC=DomainDnsZones,' + domainPartition.namingContextDn;
  const forestDns = 'DC=ForestDnsZones,' + domainPartition.namingContextDn;

  const records = (forestScope: boolean): DnsResourceRecord[] => {
    const zoneName = forestScope ? msdcs : dnsName;
    const output: DnsResourceRecord[] = [
      { id: '', ownerName: '@', ttl: 3600, type: 'SOA', data: {
        primaryServer: primaryContext.fqdn, responsibleParty: 'hostmaster.' + dnsName + '.',
        refresh: 900, retry: 600, expire: 86400, minimum: 3600
      } },
      { id: '', ownerName: '@', ttl: 3600, type: 'NS', data: { target: primaryContext.fqdn } }
    ];
    const addA = (ownerName: string, addresses: string[]) => {
      for (const address of addresses) output.push({ id: '', ownerName, ttl: 600, type: 'A', data: { address } });
    };
    const srv = (ownerName: string, target: DcDnsContext, port: number) => output.push({
      id: '', ownerName, ttl: 600, type: 'SRV',
      data: { target: target.fqdn, port, priority: 0, weight: 100 }
    });
    if (!forestScope) {
      addA('@', [...new Set(dcContexts.flatMap(context => context.addresses))]);
      // Joined members' dynamic A registrations are part of the desired
      // zone state, so DC re-registration reconciles instead of deleting them.
      output.push(...joinedMemberARecords(lab, domain,
        new Set(dcContexts.map(context => context.hostname))));
      output.push({ id: '', ownerName: '_msdcs', ttl: 3600, type: 'NS', data: { target: primaryContext.fqdn } });
      for (const context of dcContexts) {
        addA(context.hostname, context.addresses);
        srv('_ldap._tcp', context, 389);
        srv('_ldap._tcp.' + context.siteName + '._sites', context, 389);
        srv('_kerberos._tcp', context, 88);
        srv('_kerberos._udp', context, 88);
        srv('_kerberos._tcp.' + context.siteName + '._sites', context, 88);
        srv('_kpasswd._tcp', context, 464);
        srv('_kpasswd._udp', context, 464);
        if (context.dc.isGlobalCatalog) {
          srv('_gc._tcp', context, 3268);
          srv('_gc._tcp.' + context.siteName + '._sites', context, 3268);
        }
      }
    } else {
      for (const context of dcContexts) {
        srv('_ldap._tcp.dc', context, 389);
        srv('_ldap._tcp.' + context.siteName + '._sites.dc', context, 389);
        srv('_kerberos._tcp.dc', context, 88);
        srv('_kerberos._tcp.' + context.siteName + '._sites.dc', context, 88);
        srv('_ldap._tcp.' + domain.domainGuid.toLowerCase() + '.domains', context, 389);
        if (context.dc.id === pdcId) srv('_ldap._tcp.pdc', context, 389);
        if (context.dc.isGlobalCatalog) {
          addA('gc', context.addresses);
          srv('_ldap._tcp.gc', context, 3268);
          srv('_ldap._tcp.' + context.siteName + '._sites.gc', context, 3268);
        }
        output.push({
          id: '', ownerName: context.settings.objectGuid.toLowerCase(), ttl: 600,
          type: 'CNAME', data: { target: context.fqdn }
        });
      }
    }
    canonicalizeDnsName(zoneName);
    canonicalizeDnsName(primaryContext.fqdn);
    canonicalizeDnsName('hostmaster.' + dnsName);
    for (const record of output) canonicalizeDnsName(
      record.ownerName === '@' ? zoneName : record.ownerName + '.' + zoneName
    );
    return output;
  };

  const specs = [
    { scope: 'domain' as const, name: dnsName, nc: domainDns, label: 'DomainDnsZones' },
    { scope: 'forest' as const, name: msdcs, nc: forestDns, label: 'ForestDnsZones' }
  ];
  const plans: Array<{
    spec: typeof specs[number];
    partition?: DirectoryPartitionState;
    replicas: DirectoryReplicaState[];
    existing: DirectoryDnsZoneState[];
    desired: DnsResourceRecord[];
  }> = [];
  for (const spec of specs) {
    if (Object.values(service.runtimeData.zones).some(zone =>
      zone.name.toLowerCase().replace(/\.$/, '') === spec.name)) {
      return reject('DIRECTORY_DNS_ZONE_CONFLICT', 'A file-backed zone already uses ' + spec.name + '. Automatic conversion is not supported.');
    }
    const partition = Object.values(lab.runtimeState.directoryPartitions).find(item =>
      item.namingContextDn.toLowerCase() === spec.nc.toLowerCase());
    let replicas: DirectoryReplicaState[] = [];
    let existing: DirectoryDnsZoneState[] = [];
    if (partition) {
      if (partition.kind !== 'application' || partition.forestId !== forest.id
        || partition.domainId !== (spec.scope === 'domain' ? domain.id : undefined)) {
        return reject('DIRECTORY_DNS_ZONE_CONFLICT', 'An existing DNS Application Partition does not match the managed zone.');
      }
      for (const context of dcContexts) {
        const replica = Object.values(lab.runtimeState.directoryReplicas).find(item =>
          item.partitionId === partition.id && item.domainControllerId === context.dc.id && item.mode === 'writable');
        const zone = replica && Object.values(replica.dnsZones || {}).find(item =>
          item.name.toLowerCase().replace(/\.$/, '') === spec.name);
        if (!replica || !zone || zone.replicationScope !== spec.scope) {
          return reject('DIRECTORY_DNS_ZONE_CONFLICT', 'An active DC does not host the expected writable DNS Application Partition replica.');
        }
        replicas.push(replica);
        existing.push(zone);
      }
    } else if (dcContexts.length !== 1) {
      return reject('DIRECTORY_REPLICA_UNAVAILABLE', 'Managed DNS Application Partitions must exist before multiple DCs become active.');
    }
    let desired: DnsResourceRecord[];
    try { desired = records(spec.scope === 'forest'); }
    catch { return reject('DIRECTORY_DNS_NOT_READY', 'A generated DNS record exceeds the supported DNS name limits.'); }
    plans.push({ spec, partition, replicas, existing, desired });
  }

  const allocators = new Map<string, { value: number }>();
  for (const context of dcContexts) {
    allocators.set(context.dc.id, {
      value: Math.max(0, ...Object.values(lab.runtimeState.directoryReplicas)
        .filter(replica => replica.domainControllerId === context.dc.id)
        .map(replica => replica.highestCommittedUsn))
    });
  }
  let changed = false;
  const currentZones: DirectoryDnsZoneState[] = [];
  for (const plan of plans) {
    if (!plan.partition) {
      const partitionId = makeId('partition-dns');
      const replica = createReplica(makeId('directory-replica'), partitionId, dc.id, currentContext.invocationId);
      const allocator = allocators.get(dc.id)!;
      const root = addObject(replica, partitionId, domain.domainSid, now, allocator,
        ['top', 'domainDNS'], 'DC', plan.spec.label, null, { name: stringValue(plan.spec.label) },
        { rootDn: plan.spec.nc });
      const deletedObjects = addDeletedObjectsContainer(replica, partitionId, domain.domainSid, now, allocator, root);
      const container = addObject(replica, partitionId, domain.domainSid, now, allocator,
        ['top', 'container'], 'CN', 'MicrosoftDNS', root, {});
      const zoneObject = addObject(replica, partitionId, domain.domainSid, now, allocator,
        ['top', 'dnsZone'], 'DC', plan.spec.name, container, {});
      lab.runtimeState.directoryPartitions[partitionId] = {
        id: partitionId, forestId: forest.id, kind: 'application', namingContextDn: plan.spec.nc,
        rootObjectId: root.id, deletedObjectsContainerId: deletedObjects.id,
        ...(plan.spec.scope === 'domain' ? { domainId: domain.id } : {})
      };
      lab.runtimeState.directoryReplicas[replica.id] = replica;
      const zone: DirectoryDnsZoneState = {
        id: zoneObject.id, name: plan.spec.name + '.', kind: 'primary', storage: 'directory',
        partitionId, replicationScope: plan.spec.scope, paused: false, serial: 1,
        records: plan.desired.map(record => ({ ...record, id: makeId('dns-record') }))
      };
      replica.dnsZones = { [zone.id]: zone };
      replica.highestCommittedUsn = allocator.value;
      replica.upToDatenessVector[replica.invocationId] = allocator.value;
      replica.revision += 1;
      if (dc.id === currentContext.dc.id) currentZones.push(zone);
      changed = true;
      continue;
    }
    const stableRecords = new Map<string, DnsResourceRecord>();
    for (const zone of plan.existing) {
      for (const record of zone.records) {
        const key = directoryDnsRecordKey(record);
        if (!stableRecords.has(key)) stableRecords.set(key, record);
      }
    }
    const next = plan.desired.map(record => {
      const key = directoryDnsRecordKey(record);
      const previous = stableRecords.get(key);
      if (previous) return { ...record, id: previous.id };
      const created = { ...record, id: makeId('dns-record') };
      stableRecords.set(key, created);
      return created;
    });
    for (let index = 0; index < plan.replicas.length; index++) {
      const replica = plan.replicas[index];
      const zone = plan.existing[index];
      const previous = new Map(zone.records.map(record => [directoryDnsRecordKey(record), record]));
      const unchanged = next.length === zone.records.length
        && next.every(record => previous.has(directoryDnsRecordKey(record)));
      if (!unchanged) {
        zone.records = next.map(record => ({ ...record }));
        zone.serial = zone.serial === 0xffffffff ? 1 : zone.serial + 1;
        const object = replica.objects[zone.id];
        const allocator = allocators.get(replica.domainControllerId)!;
        object.usnChanged = ++allocator.value;
        object.modifiedAt = now;
        replica.revision += 1;
        changed = true;
      }
      if (replica.domainControllerId === dc.id) currentZones.push(zone);
    }
  }
  if (changed) {
    for (const context of dcContexts) {
      const allocator = allocators.get(context.dc.id)!;
      synchronizeDirectoryUsn(lab, context.dc.id, allocator);
    }
    lab.runtimeState.directoryRevision += 1;
    lab.metadata.runtimeRevision += 1;
    appendDirectoryEvent(lab, callerMachineId, correlationId, now, 'directory.dns.registered', {
      domainControllerId: dc.id, domainControllerIds: dcContexts.map(context => context.dc.id),
      zoneIds: currentZones.map(zone => zone.id), addresses: currentAddresses, fqdn: currentContext.fqdn
    }, dc.id);
  }
  return { changed, value: { ok: true, result: {
    zones: currentZones.map(({ records: list, ...zone }) => ({ ...zone, recordCount: list.length })),
    fqdn: currentContext.fqdn, endpoints, domainDnsName: dnsName
  }, directoryRevision: lab.runtimeState.directoryRevision } };
}
