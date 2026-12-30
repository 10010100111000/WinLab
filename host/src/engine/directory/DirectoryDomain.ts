import type { LabRecord } from '../../types';
import type { DirectoryEngineRequest } from './schemas';
import { failure, type DirectoryEngineResult } from './DirectoryResult';

export function normalizeDomainDnsName(value: string): string | null {
  const name = value.trim().replace(/\.$/, '').toLowerCase();
  const labels = name.split('.');
  if (labels.length < 2 || name.length > 253) return null;
  if (labels.some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return null;
  return name;
}

export function normalizeNetbiosName(value: string): string | null {
  const name = value.trim().toUpperCase();
  return /^[A-Z0-9](?:[A-Z0-9-]{0,13}[A-Z0-9])?$/.test(name) ? name : null;
}

type ChildRequest = Extract<DirectoryEngineRequest, { operation: 'domain.child.preflight' }>['arguments'];

export function preflightChildDomain(
  state: Readonly<LabRecord['runtimeState']>,
  callerMachineId: string,
  request: ChildRequest
) {
  if (Object.values(state.domainControllers).some(dc => dc.machineId === callerMachineId)
    || state.machines[callerMachineId]?.domainMembership) {
    return failure('DIRECTORY_CHILD_TARGET_NOT_READY',
      'Child Domain creation requires an unpromoted Windows Server not joined to another Domain.');
  }
  const parent = state.domains[request.parentDomainId];
  const sourceDc = state.domainControllers[request.sourceDcId];
  const forest = parent && state.forests[parent.forestId];
  if (!parent || !forest || !sourceDc || sourceDc.domainId !== parent.id
    || sourceDc.promotionState !== 'active' || sourceDc.ntdsServiceState !== 'running') {
    return failure('DIRECTORY_CHILD_PARENT_UNAVAILABLE',
      'An active parent Domain Controller and its Forest are required.');
  }
  const sourceMachine = state.machines[sourceDc.machineId];
  const sourceFacts = state.machineCapabilities[sourceDc.machineId];
  const sourceDomainReplica = Object.values(state.directoryReplicas).find(replica =>
    replica.domainControllerId === sourceDc.id
    && replica.partitionId === parent.namingContextPartitionId && replica.mode === 'writable'
    && replica.objects[parent.rootObjectId]?.lifecycle === 'live');
  const sourceConfigurationReplica = Object.values(state.directoryReplicas).find(replica =>
    replica.domainControllerId === sourceDc.id && replica.partitionId === forest.configurationPartitionId
    && replica.objects[sourceDc.serverObjectId]?.lifecycle === 'live');
  if (sourceMachine?.powerState !== 'running' || sourceMachine.bootState !== 'ready'
    || sourceFacts?.windowsServices.NTDS !== 'running'
    || sourceFacts?.windowsServices.Netlogon !== 'running'
    || sourceFacts?.windowsServices.Kdc !== 'running'
    || !sourceDomainReplica || !sourceConfigurationReplica) {
    return failure('DIRECTORY_CHILD_PARENT_UNAVAILABLE',
      'The parent Domain Controller must have running Directory and Kerberos services.');
  }
  const dnsName = normalizeDomainDnsName(request.domainDnsName);
  const netbiosName = normalizeNetbiosName(request.netbiosName);
  if (!dnsName || !dnsName.endsWith('.' + parent.dnsName.toLowerCase())
    || dnsName === parent.dnsName.toLowerCase()) {
    return failure('DIRECTORY_INVALID_CHILD_DOMAIN_NAME',
      'A Child Domain must use a distinct DNS namespace below its parent Domain.');
  }
  if (!netbiosName) return failure('DIRECTORY_INVALID_NETBIOS_NAME', 'The Child Domain requires a valid NetBIOS name.');
  if (Object.values(state.domains).some(domain =>
    domain.dnsName.toLowerCase() === dnsName || domain.netbiosName.toUpperCase() === netbiosName)) {
    return failure('DIRECTORY_DOMAIN_NAME_EXISTS', 'A Domain with the same DNS or NetBIOS name already exists.');
  }
  const ancestorDns = dnsName.slice(0, -('.' + parent.dnsName.toLowerCase()).length);
  if (ancestorDns.includes('.')) {
    return failure('DIRECTORY_INVALID_CHILD_DOMAIN_NAME',
      'Provisioning a direct Child Domain requires exactly one new DNS label.');
  }
  return {
    ok: true as const,
    result: {
      mode: 'preflight-only',
      provisioningSupported: false,
      forestId: forest.id,
      parentDomainId: parent.id,
      sourceDcId: sourceDc.id,
      targetMachineId: callerMachineId,
      domainDnsName: dnsName,
      netbiosName,
      domainNamingContextDn: dnsName.split('.').map(label => 'DC=' + label).join(','),
      trustPlan: { type: 'parent-child', direction: 'bidirectional', transitive: true },
      sharedPartitions: [forest.schemaPartitionId, forest.configurationPartitionId],
      parentWritableReplicaId: sourceDomainReplica.id,
      parentConfigurationReplicaId: sourceConfigurationReplica.id
    },
    directoryRevision: state.directoryRevision
  };
}

type TopologyRequest = Extract<DirectoryEngineRequest, {
  operation: 'forest.get' | 'domain.get' | 'domain.list' | 'partition.list' | 'dc.list' | 'replica.list'
}>;

export function readDirectoryTopology(
  state: Readonly<LabRecord['runtimeState']>,
  request: TopologyRequest
): DirectoryEngineResult<unknown> {
  switch (request.operation) {
    case 'forest.get': {
      const forestId = request.arguments.forestId || Object.keys(state.forests)[0];
      const forest = forestId ? state.forests[forestId] : undefined;
      return forest
        ? { ok: true, result: forest, directoryRevision: state.directoryRevision }
        : failure('DIRECTORY_NOT_FOUND', 'No Forest was found in this Lab.');
    }
    case 'domain.get': {
      const domainId = request.arguments.domainId || Object.keys(state.domains)[0];
      const domain = domainId ? state.domains[domainId] : undefined;
      return domain
        ? { ok: true, result: domain, directoryRevision: state.directoryRevision }
        : failure('DIRECTORY_NOT_FOUND', 'No Domain was found in this Lab.');
    }
    case 'domain.list': {
      const domains = Object.values(state.domains)
        .filter(domain => !request.arguments.forestId || domain.forestId === request.arguments.forestId)
        .sort((a, b) => a.dnsName.localeCompare(b.dnsName) || a.id.localeCompare(b.id))
        .map(domain => ({
          id: domain.id,
          forestId: domain.forestId,
          kind: domain.kind,
          parentDomainId: domain.parentDomainId,
          dnsName: domain.dnsName,
          netbiosName: domain.netbiosName,
          domainSid: domain.domainSid,
          namingContextPartitionId: domain.namingContextPartitionId,
          controllers: Object.values(state.domainControllers)
            .filter(dc => dc.domainId === domain.id)
            .map(dc => ({ id: dc.id, machineId: dc.machineId, promotionState: dc.promotionState }))
        }));
      return { ok: true, result: domains, directoryRevision: state.directoryRevision };
    }
    case 'partition.list': {
      const partitions = Object.values(state.directoryPartitions)
        .filter(partition => !request.arguments.forestId || partition.forestId === request.arguments.forestId);
      return { ok: true, result: partitions, directoryRevision: state.directoryRevision };
    }
    case 'dc.list': {
      const domainControllers = Object.values(state.domainControllers)
        .filter(dc => !request.arguments.domainId || dc.domainId === request.arguments.domainId)
        .map(dc => {
          const domain = state.domains[dc.domainId];
          const forest = domain && state.forests[domain.forestId];
          const config = forest && Object.values(state.directoryReplicas).find(replica =>
            replica.domainControllerId === dc.id && replica.partitionId === forest.configurationPartitionId);
          const server = config?.objects[dc.serverObjectId];
          const site = dc.siteId ? config?.objects[dc.siteId] : undefined;
          const addresses = Object.values(state.machineNetworks[dc.machineId]?.interfaces ?? {})
            .filter(nic => nic.adminState === 'up')
            .flatMap(nic => nic.addresses.map(address => address.address));
          return {
            ...dc,
            hostName: server?.rdnValue,
            dnsHostName: server && domain ? server.rdnValue.toLowerCase() + '.' + domain.dnsName : undefined,
            distinguishedName: server?.distinguishedName,
            siteName: site?.rdnValue,
            domainDnsName: domain?.dnsName,
            ipv4Address: addresses[0],
            isPdcEmulator: domain?.pdcEmulatorDcId === dc.id
          };
        });
      return { ok: true, result: domainControllers, directoryRevision: state.directoryRevision };
    }
    case 'replica.list': {
      const replicas = Object.values(state.directoryReplicas)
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
      return { ok: true, result: replicas, directoryRevision: state.directoryRevision };
    }
  }
}
