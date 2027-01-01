import type { PortHandler } from '../machine/PortBindingTable';
import type { VirtualNetwork } from '../world/VirtualNetwork';
import type {
  ArpCacheEntry,
  LabRecord,
  MachineNetworkConfig,
  NetworkAttachmentDefinition,
  NetworkInterfaceDefinition,
  NetworkInterfaceRuntimeConfig,
  RouteEntry,
  StaticRouteEntry
} from '../../types';
import type { LabRepository } from '../../storage/LabRepository';
import {
  NetworkEngineRequestSchema,
  type NetworkEngineError,
  type NetworkEngineResult,
  HostUdpDeliveryRequestSchema,
  type HostUdpDeliveryRequest
} from './schemas';

export interface HostUdpDeliveryPath {
  sourceMachineId: string;
  sourceInterfaceId: string;
  sourceAddress: string;
  sourcePort: number;
  destinationMachineId: string;
  destinationInterfaceId: string;
  destinationAddress: string;
  destinationPort: number;
  segmentId: string;
  payloadLength: number;
}

interface OperationOutcome {
  ok: boolean;
  result?: unknown;
  error?: NetworkEngineError;
  changed: boolean;
}

interface ParsedCidr {
  network: number;
  prefixLength: number;
  text: string;
}

interface ActiveEndpoint {
  machineId: string;
  interfaceId: string;
  definition: NetworkInterfaceDefinition;
  config: NetworkInterfaceRuntimeConfig;
  segmentId: string;
  address: string;
}

const ARP_TTL_MS = 60_000;
const MAX_ARP_CACHE_ENTRIES_PER_INTERFACE = 256;
const MAX_EVENTS = 1000;

function fail(code: NetworkEngineError['code'], message: string, details?: Record<string, unknown>): OperationOutcome {
  return { ok: false, error: { code, message, details }, changed: false };
}

function success(result: unknown, changed = false): OperationOutcome {
  return { ok: true, result, changed };
}

function ipv4ToInt(value: string): number | null {
  const parts = value.split('.');
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    result = ((result << 8) | octet) >>> 0;
  }
  return result;
}

function intToIpv4(value: number): string {
  return [24, 16, 8, 0].map(shift => ((value >>> shift) & 255).toString()).join('.');
}

function prefixMask(prefixLength: number): number {
  if (prefixLength === 0) return 0;
  return (0xffffffff << (32 - prefixLength)) >>> 0;
}

function parseCidr(value: string): ParsedCidr | null {
  const [address, prefixText, extra] = value.split('/');
  if (extra !== undefined || prefixText === undefined) return null;
  const ip = ipv4ToInt(address);
  const prefixLength = Number(prefixText);
  if (ip === null || !/^(0|[1-9]\d?)$/.test(prefixText) || prefixLength < 0 || prefixLength > 32) return null;
  const network = (ip & prefixMask(prefixLength)) >>> 0;
  return { network, prefixLength, text: intToIpv4(network) + '/' + prefixLength };
}

function containsAddress(cidr: ParsedCidr, address: string): boolean {
  const ip = ipv4ToInt(address);
  return ip !== null && ((ip & prefixMask(cidr.prefixLength)) >>> 0) === cidr.network;
}

function hostAddressIsUsable(address: string, prefixLength: number): boolean {
  const ip = ipv4ToInt(address);
  if (ip === null || prefixLength < 1 || prefixLength > 30) return false;
  const mask = prefixMask(prefixLength);
  const network = (ip & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  return ip !== network && ip !== broadcast && (ip >>> 24) !== 0 && (ip >>> 24) !== 127 && (ip >>> 24) < 224;
}

function getMachineNetwork(lab: LabRecord, machineId: string): MachineNetworkConfig | null {
  return lab.runtimeState.machineNetworks[machineId] || null;
}

function getMachinePower(lab: LabRecord, machineId: string): string | null {
  return lab.runtimeState.machines[machineId]?.powerState || null;
}

function getEnabledAttachmentsForInterface(lab: LabRecord, interfaceId: string): NetworkAttachmentDefinition[] {
  return Object.values(lab.blueprint.networkAttachments)
    .filter(attachment => attachment.enabled
      && attachment.endpoint.kind === 'machine-nic'
      && attachment.endpoint.interfaceId === interfaceId);
}

function getAttachmentForInterface(lab: LabRecord, interfaceId: string): NetworkAttachmentDefinition | null {
  const attachments = getEnabledAttachmentsForInterface(lab, interfaceId);
  return attachments.length === 1 ? attachments[0] : null;
}

function getInterface(lab: LabRecord, machineId: string, interfaceId: string): {
  definition: NetworkInterfaceDefinition;
  config: NetworkInterfaceRuntimeConfig;
} | null {
  const definition = lab.blueprint.networkInterfaces[interfaceId];
  const machineNetwork = getMachineNetwork(lab, machineId);
  const config = machineNetwork?.interfaces[interfaceId];
  if (!definition || definition.machineId !== machineId || !config) return null;
  return { definition, config };
}

function getActiveEndpoints(lab: LabRecord, segmentId: string, address?: string): ActiveEndpoint[] {
  const found: ActiveEndpoint[] = [];
  for (const attachment of Object.values(lab.blueprint.networkAttachments)) {
    if (!attachment.enabled || attachment.segmentId !== segmentId || attachment.endpoint.kind !== 'machine-nic') continue;
    const interfaceId = attachment.endpoint.interfaceId;
    const definition = lab.blueprint.networkInterfaces[interfaceId];
    if (!definition || !definition.enabledByDefault) continue;
    if (getAttachmentForInterface(lab, interfaceId)?.id !== attachment.id) continue;
    const machineId = definition.machineId;
    if (getMachinePower(lab, machineId) !== 'running') continue;
    const config = lab.runtimeState.machineNetworks[machineId]?.interfaces[interfaceId];
    if (!config || config.adminState !== 'up') continue;
    for (const assignment of config.addresses) {
      if (assignment.origin !== 'static') continue;
      if (address && assignment.address !== address) continue;
      found.push({ machineId, interfaceId, definition, config, segmentId, address: assignment.address });
    }
  }
  return found;
}

function addEvent(
  lab: LabRecord,
  machineId: string | undefined,
  type: string,
  payload: Record<string, unknown>,
  simulatedAt: number,
  correlationId: string
): void {
  const events = lab.runtimeState.networkEvents;
  events.push({
    id: crypto.randomUUID(),
    labId: lab.metadata.id,
    ...(machineId ? { machineId } : {}),
    correlationId,
    sequence: (events.at(-1)?.sequence || 0) + 1,
    simulatedAt,
    type,
    payload
  });
  if (events.length > MAX_EVENTS) events.splice(0, events.length - MAX_EVENTS);
}

function connectedRoutes(lab: LabRecord, machineId: string): RouteEntry[] {
  const machineNetwork = getMachineNetwork(lab, machineId);
  if (!machineNetwork) return [];
  const routes: RouteEntry[] = [];
  for (const [interfaceId, config] of Object.entries(machineNetwork.interfaces)) {
    if (config.adminState !== 'up' || !getAttachmentForInterface(lab, interfaceId)) continue;
    for (const assignment of config.addresses) {
      if (assignment.origin !== 'static') continue;
      const ip = ipv4ToInt(assignment.address);
      if (ip === null) continue;
      const network = (ip & prefixMask(assignment.prefixLength)) >>> 0;
      routes.push({
        id: 'connected:' + interfaceId + ':' + intToIpv4(network) + '/' + assignment.prefixLength,
        destination: intToIpv4(network) + '/' + assignment.prefixLength,
        interface: { kind: 'machine-nic', interfaceId },
        metric: 0,
        origin: 'system'
      });
    }
  }
  return routes;
}

function routeTable(lab: LabRecord, machineId: string): RouteEntry[] {
  const machineNetwork = getMachineNetwork(lab, machineId);
  if (!machineNetwork) return [];
  const staticRoutes = machineNetwork.routes.filter(route => {
    if (route.interface.kind !== 'machine-nic') return false;
    const config = machineNetwork.interfaces[route.interface.interfaceId];
    return !!config && config.adminState === 'up' && !!getAttachmentForInterface(lab, route.interface.interfaceId);
  });
  return [...connectedRoutes(lab, machineId), ...staticRoutes];
}

function selectRoute(lab: LabRecord, machineId: string, destination: string): RouteEntry | null {
  const candidates = routeTable(lab, machineId)
    .map(route => ({ route, cidr: parseCidr(route.destination) }))
    .filter((entry): entry is { route: RouteEntry; cidr: ParsedCidr } => !!entry.cidr && containsAddress(entry.cidr, destination));
  candidates.sort((a, b) =>
    b.cidr.prefixLength - a.cidr.prefixLength
    || a.route.metric - b.route.metric
    || a.route.id.localeCompare(b.route.id)
  );
  return candidates[0]?.route || null;
}

function getSegmentId(lab: LabRecord, interfaceId: string): string | null {
  return getAttachmentForInterface(lab, interfaceId)?.segmentId || null;
}

function validateTopology(lab: LabRecord): { valid: boolean; issues: Array<{ code: string; message: string; resourceId?: string }> } {
  const issues: Array<{ code: string; message: string; resourceId?: string }> = [];
  const attached = new Map<string, string>();
  for (const attachment of Object.values(lab.blueprint.networkAttachments)) {
    if (!attachment.enabled) continue;
    if (!lab.blueprint.networkSegments[attachment.segmentId]) {
      issues.push({ code: 'InvalidReference', message: 'Attachment references a missing Segment.', resourceId: attachment.id });
      continue;
    }
    if (attachment.endpoint.kind !== 'machine-nic') {
      issues.push({ code: 'NotSupported', message: 'Routed device ports are not active in Network Engine v1.', resourceId: attachment.id });
      continue;
    }
    const nic = lab.blueprint.networkInterfaces[attachment.endpoint.interfaceId];
    if (!nic || !lab.blueprint.machines[nic.machineId]) {
      issues.push({ code: 'InvalidReference', message: 'Attachment references a missing NIC or Machine.', resourceId: attachment.id });
      continue;
    }
    const previous = attached.get(nic.id);
    if (previous) {
      issues.push({ code: 'MultipleAttachments', message: 'A NIC can have only one enabled direct Attachment in Network Engine v1.', resourceId: nic.id });
    } else {
      attached.set(nic.id, attachment.segmentId);
    }
  }

  for (const link of Object.values(lab.blueprint.networkLinks)) {
    if (link.enabled) issues.push({ code: 'NotSupported', message: 'NetworkLink data-plane forwarding is not implemented in Network Engine v1.', resourceId: link.id });
  }
  for (const device of Object.values(lab.blueprint.networkDevices)) {
    issues.push({ code: 'NotSupported', message: device.kind + ' forwarding is not implemented in Network Engine v1.', resourceId: device.id });
  }

  for (const segment of Object.values(lab.blueprint.networkSegments)) {
    const macOwners = new Map<string, string>();
    const ipOwners = new Map<string, string>();
    const seenNics = new Set<string>();
    for (const attachment of Object.values(lab.blueprint.networkAttachments)) {
      if (!attachment.enabled || attachment.segmentId !== segment.id || attachment.endpoint.kind !== 'machine-nic') continue;
      const nic = lab.blueprint.networkInterfaces[attachment.endpoint.interfaceId];
      if (!nic || seenNics.has(nic.id)) continue;
      seenNics.add(nic.id);
      const mac = nic.macAddress.toUpperCase();
      if (macOwners.has(mac)) issues.push({ code: 'MacConflict', message: 'Duplicate MAC address on the same Segment.', resourceId: nic.id });
      else macOwners.set(mac, nic.id);
      const config = lab.runtimeState.machineNetworks[nic.machineId]?.interfaces[nic.id];
      for (const assignment of config?.addresses || []) {
        if (ipOwners.has(assignment.address)) issues.push({ code: 'AddressConflict', message: 'Duplicate IPv4 address on the same Segment.', resourceId: nic.id });
        else ipOwners.set(assignment.address, nic.id);
      }
    }
  }
  return { valid: issues.length === 0, issues };
}

function validateMachineAndInterface(lab: LabRecord, machineId: string, interfaceId: string): OperationOutcome | null {
  if (!lab.blueprint.machines[machineId] || !lab.runtimeState.machines[machineId]) {
    return fail('InvalidReference', 'The source Machine does not exist in this Lab.', { machineId });
  }
  if (!getInterface(lab, machineId, interfaceId)) {
    return fail('InvalidReference', 'The NIC does not belong to the calling Machine or has no Runtime configuration.', { machineId, interfaceId });
  }
  const attachments = getEnabledAttachmentsForInterface(lab, interfaceId);
  if (attachments.length > 1) {
    return fail('InvalidReference', 'The NIC has multiple enabled Attachments; Network Engine v1 requires exactly one.', {
      interfaceId,
      attachmentIds: attachments.map(attachment => attachment.id)
    });
  }
  return null;
}

function resolveArp(
  lab: LabRecord,
  sourceMachineId: string,
  interfaceId: string,
  address: string,
  now: number,
  correlationId: string
): OperationOutcome {
  const invalid = validateMachineAndInterface(lab, sourceMachineId, interfaceId);
  if (invalid) return invalid;
  if (getMachinePower(lab, sourceMachineId) !== 'running') {
    return fail('MachinePoweredOff', 'The source Machine must be running to send an ARP request.', { machineId: sourceMachineId });
  }
  const source = getInterface(lab, sourceMachineId, interfaceId)!;
  if (source.config.adminState !== 'up') return fail('InterfaceDown', 'The source NIC is administratively down.', { interfaceId });
  const segmentId = getSegmentId(lab, interfaceId);
  if (!segmentId) return fail('HostUnreachable', 'The source NIC is not attached to an active L2 Segment.', { interfaceId });

  const sourceOwnsAddress = source.config.addresses.some(item => item.address === address);
  if (sourceOwnsAddress) {
    return success({ address, macAddress: source.definition.macAddress, interfaceId, cacheHit: true, targetMachineId: sourceMachineId }, false);
  }

  const candidates = getActiveEndpoints(lab, segmentId, address);
  if (candidates.length > 1) {
    addEvent(lab, sourceMachineId, 'network.arp.conflict', {
      interfaceId,
      address,
      segmentId,
      interfaceIds: candidates.map(item => item.interfaceId)
    }, now, correlationId);
    return { ...fail('AddressConflict', 'More than one active NIC on this Segment owns the requested IPv4 address.', {
      address,
      interfaceIds: candidates.map(item => item.interfaceId)
    }), changed: true };
  }
  if (!candidates.length) {
    addEvent(lab, sourceMachineId, 'network.arp.request', { interfaceId, address, segmentId }, now, correlationId);
    return { ...fail('HostUnreachable', 'No active NIC on the local Segment answered the ARP request.', { address, segmentId }), changed: true };
  }

  const target = candidates[0];
  const machineNetwork = getMachineNetwork(lab, sourceMachineId)!;
  const cached = machineNetwork.arpCache.find(entry =>
    entry.interfaceId === interfaceId && entry.address === address && entry.expiresAtSimulated > now);
  if (cached && cached.macAddress.toUpperCase() === target.definition.macAddress.toUpperCase()) {
    return success({ address, macAddress: cached.macAddress, interfaceId, cacheHit: true, targetMachineId: target.machineId }, false);
  }

  addEvent(lab, sourceMachineId, 'network.arp.request', { interfaceId, address, segmentId }, now, correlationId);
  machineNetwork.arpCache = machineNetwork.arpCache.filter(entry =>
    entry.expiresAtSimulated > now && !(entry.interfaceId === interfaceId && entry.address === address));
  const interfaceEntries = machineNetwork.arpCache.filter(entry => entry.interfaceId === interfaceId);
  if (interfaceEntries.length >= MAX_ARP_CACHE_ENTRIES_PER_INTERFACE) {
    const oldest = interfaceEntries[0];
    machineNetwork.arpCache = machineNetwork.arpCache.filter(entry => entry !== oldest);
    addEvent(lab, sourceMachineId, 'network.arp.cache.evicted', {
      interfaceId,
      address: oldest.address,
      macAddress: oldest.macAddress
    }, now, correlationId);
  }
  const entry: ArpCacheEntry = {
    interfaceId,
    address,
    macAddress: target.definition.macAddress,
    expiresAtSimulated: now + ARP_TTL_MS
  };
  machineNetwork.arpCache.push(entry);
  addEvent(lab, sourceMachineId, 'network.arp.reply', {
    interfaceId,
    address,
    macAddress: target.definition.macAddress,
    targetMachineId: target.machineId,
    targetInterfaceId: target.interfaceId
  }, now, correlationId);
  return success({ address, macAddress: target.definition.macAddress, interfaceId, cacheHit: false, targetMachineId: target.machineId }, true);
}

function deliverTransportOperation(
  lab: LabRecord,
  request: HostUdpDeliveryRequest,
  now: number,
  transport: 'udp' | 'tcp',
  allowNextHop = false
): OperationOutcome {
  const machineId = request.sourceMachineId;
  const destination = request.destinationAddress;
  const machineNetwork = getMachineNetwork(lab, machineId);
  if (!lab.blueprint.machines[machineId] || !lab.runtimeState.machines[machineId] || !machineNetwork) {
    return fail('InvalidReference', 'The source Machine does not exist in this Lab.', { machineId });
  }
  if (getMachinePower(lab, machineId) !== 'running') {
    return fail('MachinePoweredOff', 'The source Machine must be running.', { machineId });
  }

  const route = selectRoute(lab, machineId, destination);
  if (!route) {
    const hasDownConnectedInterface = Object.entries(machineNetwork.interfaces).some(([interfaceId, config]) =>
      config.adminState === 'down'
      && !!getAttachmentForInterface(lab, interfaceId)
      && config.addresses.some(assignment => assignment.origin === 'static'
        && containsAddress({
          network: (ipv4ToInt(assignment.address)! & prefixMask(assignment.prefixLength)) >>> 0,
          prefixLength: assignment.prefixLength,
          text: ''
        }, destination)));
    return hasDownConnectedInterface
      ? fail('InterfaceDown', 'The only matching connected route belongs to an administratively down NIC.', { destination })
      : fail('NoRoute', 'No route matches the transport destination IPv4 address.', { destination });
  }
  if (route.nextHop && !allowNextHop) {
    return fail('CommandNotSupported', 'Host on-link transport v1 does not forward through a Router or static next hop.', { routeId: route.id, nextHop: route.nextHop });
  }
  if (route.interface.kind !== 'machine-nic') {
    return fail('CommandNotSupported', 'Host on-link transport v1 supports Machine NIC egress only.', { routeId: route.id });
  }

  const interfaceId = route.interface.interfaceId;
  const source = getInterface(lab, machineId, interfaceId);
  if (!source || source.config.adminState !== 'up') {
    return fail('InterfaceDown', 'The selected transport egress NIC is not operational.', { interfaceId });
  }
  const sourceAddress = source.config.addresses.find(assignment => assignment.origin === 'static' && (
    route.origin === 'static' || containsAddress({
      network: (ipv4ToInt(assignment.address)! & prefixMask(assignment.prefixLength)) >>> 0,
      prefixLength: assignment.prefixLength,
      text: ''
    }, destination)
  ));
  if (!sourceAddress) {
    return fail('NoRoute', 'The selected transport route has no usable source IPv4 address.', { interfaceId });
  }
  const segmentId = getSegmentId(lab, interfaceId);
  if (!segmentId) {
    return fail('HostUnreachable', 'The transport egress NIC is not attached to an active L2 Segment.', { interfaceId });
  }

  if (route.nextHop && allowNextHop) {
    const path = {
      sourceMachineId: machineId,
      sourceInterfaceId: interfaceId,
      sourceAddress: sourceAddress.address,
      sourcePort: request.sourcePort,
      destinationMachineId: '',
      destinationInterfaceId: '',
      destinationAddress: destination,
      destinationPort: request.destinationPort,
      segmentId,
      payloadLength: request.payload.byteLength
    };
    addEvent(lab, machineId, transport === 'udp' ? 'network.udp.datagram.delivered' : 'network.tcp.pdu.delivered', path, now, request.correlationId);
    return success(path, true);
  }

  const targets = getActiveEndpoints(lab, segmentId, destination);
  if (targets.length > 1) {
    return resolveArp(lab, machineId, interfaceId, destination, now, request.correlationId);
  }
  if (!targets.length) {
    return resolveArp(lab, machineId, interfaceId, destination, now, request.correlationId);
  }

  const arp = resolveArp(lab, machineId, interfaceId, destination, now, request.correlationId);
  if (!arp.ok) return arp;
  const target = targets[0];
  const targetMachineId = String((arp.result as { targetMachineId?: string }).targetMachineId || machineId);
  if (target.machineId !== targetMachineId) {
    return fail('AddressConflict', 'ARP resolution and the active destination endpoint disagree.', {
      destination,
      arpMachineId: targetMachineId,
      endpointMachineId: target.machineId
    });
  }

  const path = {
    sourceMachineId: machineId,
    sourceInterfaceId: interfaceId,
    sourceAddress: sourceAddress.address,
    sourcePort: request.sourcePort,
    destinationMachineId: target.machineId,
    destinationInterfaceId: target.interfaceId,
    destinationAddress: destination,
    destinationPort: request.destinationPort,
    segmentId,
    payloadLength: request.payload.byteLength
  };
  addEvent(lab, machineId, transport === 'udp' ? 'network.udp.datagram.delivered' : 'network.tcp.pdu.delivered', path, now, request.correlationId);
  return success(path, true);
}
function executeOperation(
  lab: LabRecord,
  machineId: string,
  operation: string,
  args: Record<string, unknown>,
  now: number,
  correlationId: string
): OperationOutcome {
  const machineNetwork = getMachineNetwork(lab, machineId);
  if (!lab.blueprint.machines[machineId] || !lab.runtimeState.machines[machineId] || !machineNetwork) {
    return fail('InvalidReference', 'The calling Machine is missing its canonical Network Runtime State.', { machineId });
  }

  switch (operation) {
    case 'interface.list': {
      const interfaces = Object.values(lab.blueprint.networkInterfaces)
        .filter(definition => definition.machineId === machineId)
        .map(definition => ({
          definition,
          configuration: machineNetwork.interfaces[definition.id] || null,
          attachment: getAttachmentForInterface(lab, definition.id),
          segment: (() => {
            const attachment = getAttachmentForInterface(lab, definition.id);
            return attachment ? lab.blueprint.networkSegments[attachment.segmentId] || null : null;
          })()
        }));
      return success({ interfaces });
    }

    case 'interface.set-admin-state': {
      const interfaceId = String(args.interfaceId);
      const invalid = validateMachineAndInterface(lab, machineId, interfaceId);
      if (invalid) return invalid;
      const config = machineNetwork.interfaces[interfaceId];
      const adminState = args.adminState as 'up' | 'down';
      if (config.adminState === adminState) return success({ interfaceId, adminState }, false);
      config.adminState = adminState;
      if (adminState === 'down') machineNetwork.arpCache = machineNetwork.arpCache.filter(entry => entry.interfaceId !== interfaceId);
      addEvent(lab, machineId, 'network.interface.state.changed', { interfaceId, adminState }, now, correlationId);
      return success({ interfaceId, adminState }, true);
    }

    case 'interface.set-dns': {
      const interfaceId = String(args.interfaceId);
      const invalid = validateMachineAndInterface(lab, machineId, interfaceId);
      if (invalid) return invalid;
      const config = machineNetwork.interfaces[interfaceId];
      const dnsServers = args.dnsServers as string[] | undefined;
      const searchSuffixes = args.searchSuffixes as string[] | undefined;
      const nextServers = dnsServers ? [...dnsServers] : config.dnsServers;
      const nextSuffixes = searchSuffixes ? [...searchSuffixes] : config.searchSuffixes;
      if (JSON.stringify(config.dnsServers) === JSON.stringify(nextServers)
        && JSON.stringify(config.searchSuffixes) === JSON.stringify(nextSuffixes)) {
        return success({ interfaceId, dnsServers: nextServers, searchSuffixes: nextSuffixes }, false);
      }
      config.dnsServers = nextServers;
      config.searchSuffixes = nextSuffixes;
      addEvent(lab, machineId, 'network.interface.dns.changed', { interfaceId, dnsServers: nextServers, searchSuffixes: nextSuffixes }, now, correlationId);
      return success({ interfaceId, dnsServers: nextServers, searchSuffixes: nextSuffixes }, true);
    }

    case 'address.add': {
      const interfaceId = String(args.interfaceId);
      const address = String(args.address);
      const prefixLength = Number(args.prefixLength);
      const invalid = validateMachineAndInterface(lab, machineId, interfaceId);
      if (invalid) return invalid;
      if (!hostAddressIsUsable(address, prefixLength)) {
        return fail('InvalidAddress', 'The IPv4 address or prefix is not a usable Ethernet host assignment.', { address, prefixLength });
      }
      const config = machineNetwork.interfaces[interfaceId];
      if (config.addresses.some(item => item.address === address)) {
        addEvent(lab, machineId, 'network.address.conflict', {
          interfaceId,
          address,
          conflictingInterfaceId: interfaceId,
          reason: 'same-interface'
        }, now, correlationId);
        return { ...fail('AddressConflict', 'The NIC already has this IPv4 address.', { address, interfaceId }), changed: true };
      }
      const segmentId = getSegmentId(lab, interfaceId);
      if (segmentId) {
        for (const attachment of Object.values(lab.blueprint.networkAttachments)) {
          if (!attachment.enabled || attachment.segmentId !== segmentId || attachment.endpoint.kind !== 'machine-nic') continue;
          const nic = lab.blueprint.networkInterfaces[attachment.endpoint.interfaceId];
          if (!nic || (nic.machineId === machineId && nic.id === interfaceId)) continue;
          const otherConfig = lab.runtimeState.machineNetworks[nic.machineId]?.interfaces[nic.id];
          if (otherConfig?.addresses.some(item => item.address === address)) {
            addEvent(lab, machineId, 'network.address.conflict', {
              address,
              interfaceId,
              conflictingInterfaceId: nic.id,
              conflictingMachineId: nic.machineId
            }, now, correlationId);
            return { ...fail('AddressConflict', 'The IPv4 address is already configured on another NIC in this L2 Segment.', {
              address,
              interfaceId,
              conflictingInterfaceId: nic.id,
              conflictingMachineId: nic.machineId
            }), changed: true };
          }
          if (nic.macAddress.toUpperCase() === lab.blueprint.networkInterfaces[interfaceId].macAddress.toUpperCase()) {
            addEvent(lab, machineId, 'network.mac.conflict', {
              interfaceId,
              conflictingInterfaceId: nic.id,
              segmentId
            }, now, correlationId);
            return { ...fail('MacConflict', 'The MAC address is already used on another NIC in this L2 Segment.', {
              interfaceId,
              conflictingInterfaceId: nic.id
            }), changed: true };
          }
        }
      }
      config.addresses.push({ address, prefixLength, origin: 'static' });
      addEvent(lab, machineId, 'network.address.added', { interfaceId, address, prefixLength }, now, correlationId);
      return success({ interfaceId, address, prefixLength }, true);
    }

    case 'address.remove': {
      const interfaceId = String(args.interfaceId);
      const address = String(args.address);
      const invalid = validateMachineAndInterface(lab, machineId, interfaceId);
      if (invalid) return invalid;
      const config = machineNetwork.interfaces[interfaceId];
      const before = config.addresses.length;
      config.addresses = config.addresses.filter(item => item.address !== address);
      if (config.addresses.length === before) return fail('InvalidReference', 'The requested IPv4 address is not configured on this NIC.', { interfaceId, address });
      machineNetwork.arpCache = machineNetwork.arpCache.filter(entry => entry.interfaceId !== interfaceId);
      addEvent(lab, machineId, 'network.address.removed', { interfaceId, address }, now, correlationId);
      return success({ interfaceId, address }, true);
    }

    case 'route.list': {
      return success({ routes: routeTable(lab, machineId) });
    }

    case 'route.add': {
      const routeId = String(args.id);
      const destination = String(args.destination);
      const cidr = parseCidr(destination);
      if (!cidr) return fail('InvalidAddress', 'The route destination must be an IPv4 CIDR prefix.', { destination });
      const routeInterface = args.interface as { kind: 'machine-nic'; interfaceId: string };
      const interfaceId = routeInterface.interfaceId;
      const invalid = validateMachineAndInterface(lab, machineId, interfaceId);
      if (invalid) return invalid;
      if (machineNetwork.routes.some(route => route.id === routeId)) {
        return fail('InvalidReference', 'A static route with this ID already exists.', { routeId });
      }
      const config = machineNetwork.interfaces[interfaceId];
      if (!getAttachmentForInterface(lab, interfaceId)) return fail('InvalidReference', 'The NIC is not attached to an L2 Segment.', { interfaceId });
      if (config.adminState !== 'up') return fail('InterfaceDown', 'The selected NIC is administratively down.', { interfaceId });
      const nextHop = args.nextHop ? String(args.nextHop) : undefined;
      if (nextHop) {
        const config = machineNetwork.interfaces[interfaceId];
        const reachable = config.addresses.some(item => item.origin === 'static'
          && nextHop !== item.address
          && hostAddressIsUsable(nextHop, item.prefixLength)
          && containsAddress({ network: (ipv4ToInt(item.address)! & prefixMask(item.prefixLength)) >>> 0, prefixLength: item.prefixLength, text: '' }, nextHop));
        if (!reachable) return fail('GatewayUnreachable', 'The next hop must be on a directly connected IPv4 prefix of the selected NIC.', { nextHop, interfaceId });
      }
      const route: StaticRouteEntry = {
        id: routeId,
        destination: cidr.text,
        ...(nextHop ? { nextHop } : {}),
        interface: { kind: 'machine-nic', interfaceId },
        metric: Number(args.metric),
        origin: 'static'
      };
      machineNetwork.routes.push(route);
      addEvent(lab, machineId, 'network.route.added', { routeId, destination: route.destination, nextHop, interfaceId, metric: route.metric }, now, correlationId);
      return success({ route }, true);
    }

    case 'route.remove': {
      const routeId = String(args.routeId);
      const index = machineNetwork.routes.findIndex(route => route.id === routeId && route.origin === 'static');
      if (index < 0) return fail('InvalidReference', 'The requested static route does not exist.', { routeId });
      const [removed] = machineNetwork.routes.splice(index, 1);
      addEvent(lab, machineId, 'network.route.removed', { routeId }, now, correlationId);
      return success({ route: removed }, true);
    }

    case 'route.lookup': {
      const destination = String(args.destination);
      const route = selectRoute(lab, machineId, destination);
      return route ? success({ destination, route }) : fail('NoRoute', 'No route matches the destination IPv4 address.', { destination });
    }

    case 'arp.resolve': {
      return resolveArp(lab, machineId, String(args.interfaceId), String(args.address), now, correlationId);
    }

    case 'arp.list': {
      const interfaceId = args.interfaceId ? String(args.interfaceId) : undefined;
      if (interfaceId) {
        const invalid = validateMachineAndInterface(lab, machineId, interfaceId);
        if (invalid) return invalid;
      }
      const entries = machineNetwork.arpCache
        .filter(entry => entry.expiresAtSimulated > now && (!interfaceId || entry.interfaceId === interfaceId))
        .sort((a, b) => a.interfaceId.localeCompare(b.interfaceId) || a.address.localeCompare(b.address));
      return success({ entries }, false);
    }

    case 'arp.remove': {
      const interfaceId = String(args.interfaceId);
      const address = String(args.address);
      const invalid = validateMachineAndInterface(lab, machineId, interfaceId);
      if (invalid) return invalid;
      const before = machineNetwork.arpCache.length;
      machineNetwork.arpCache = machineNetwork.arpCache.filter(entry =>
        !(entry.interfaceId === interfaceId && entry.address === address));
      if (machineNetwork.arpCache.length === before) {
        return fail('InvalidReference', 'The requested ARP cache entry does not exist on this NIC.', { interfaceId, address });
      }
      addEvent(lab, machineId, 'network.arp.cache.removed', { interfaceId, address }, now, correlationId);
      return success({ interfaceId, address }, true);
    }

    case 'arp.clear': {
      const interfaceId = args.interfaceId ? String(args.interfaceId) : undefined;
      if (interfaceId) {
        const invalid = validateMachineAndInterface(lab, machineId, interfaceId);
        if (invalid) return invalid;
      }
      const before = machineNetwork.arpCache.length;
      machineNetwork.arpCache = machineNetwork.arpCache.filter(entry =>
        interfaceId ? entry.interfaceId !== interfaceId : false);
      const removed = before - machineNetwork.arpCache.length;
      if (!removed) return success({ removed: 0 }, false);
      addEvent(lab, machineId, 'network.arp.cache.cleared', { interfaceId, removed }, now, correlationId);
      return success({ removed }, true);
    }

    case 'icmp.echo': {
      const destination = String(args.destination);
      const count = Number(args.count || 4);
      if (getMachinePower(lab, machineId) !== 'running') {
        return fail('MachinePoweredOff', 'The source Machine must be running to send ICMP Echo requests.', { machineId });
      }
      const route = selectRoute(lab, machineId, destination);
      if (!route) {
        const hasDownConnectedInterface = Object.entries(machineNetwork.interfaces).some(([interfaceId, config]) =>
          config.adminState === 'down'
          && !!getAttachmentForInterface(lab, interfaceId)
          && config.addresses.some(assignment => assignment.origin === 'static'
            && containsAddress({
              network: (ipv4ToInt(assignment.address)! & prefixMask(assignment.prefixLength)) >>> 0,
              prefixLength: assignment.prefixLength,
              text: ''
            }, destination)));
        return hasDownConnectedInterface
          ? fail('InterfaceDown', 'The only matching connected route belongs to an administratively down NIC.', { destination })
          : fail('NoRoute', 'No route matches the destination IPv4 address.', { destination });
      }
      if (route.nextHop) {
        return fail('CommandNotSupported', 'Network Engine v1 does not forward packets through a Router or static next hop.', { routeId: route.id, nextHop: route.nextHop });
      }
      if (route.interface.kind !== 'machine-nic') {
        return fail('CommandNotSupported', 'Network Engine v1 supports Machine NIC egress only.', { routeId: route.id });
      }
      const interfaceId = route.interface.interfaceId;
      const source = getInterface(lab, machineId, interfaceId);
      if (!source || source.config.adminState !== 'up') return fail('InterfaceDown', 'The selected egress NIC is not operational.', { interfaceId });
      const sourceAddress = source.config.addresses.find(item => item.origin === 'static' && (
        route.origin === 'static' || containsAddress({
          network: (ipv4ToInt(item.address)! & prefixMask(item.prefixLength)) >>> 0,
          prefixLength: item.prefixLength,
          text: ''
        }, destination)
      ));
      if (!sourceAddress) return fail('NoRoute', 'The selected route has no usable source IPv4 address.', { interfaceId });
      const segmentId = getSegmentId(lab, interfaceId);
      if (!segmentId) return fail('HostUnreachable', 'The egress NIC is not attached to an active L2 Segment.', { interfaceId });
      const arp = resolveArp(lab, machineId, interfaceId, destination, now, correlationId);
      if (!arp.ok) return arp;
      const targetMachineId = String((arp.result as { targetMachineId?: string }).targetMachineId || machineId);
      const replies = [];
      for (let sequence = 1; sequence <= count; sequence++) {
        addEvent(lab, machineId, 'network.icmp.echo.request', {
          sequence,
          sourceAddress: sourceAddress.address,
          destinationAddress: destination,
          targetMachineId
        }, now, correlationId);
        addEvent(lab, targetMachineId, 'network.icmp.echo.reply', {
          sequence,
          sourceAddress: destination,
          destinationAddress: sourceAddress.address,
          targetMachineId: machineId
        }, now, correlationId);
        replies.push({ sequence, timeMs: 1, ttl: 128, address: destination });
      }
      return success({
        sourceMachineId: machineId,
        destinationMachineId: targetMachineId,
        sourceAddress: sourceAddress.address,
        destinationAddress: destination,
        interfaceId,
        route,
        sent: count,
        received: replies.length,
        lossPercent: 0,
        replies
      }, true);
    }

    case 'topology.validate': {
      return success(validateTopology(lab));
    }

    default:
      return fail('CommandNotSupported', 'The requested Network Engine operation is not implemented.', { operation });
  }
}

export class NetworkEngine {
  /**
   * Internal Host-only UDP delivery. This method is intentionally not exposed
   * through RuntimeEngineRequestSchema or the Runtime MessagePort bridge.
   */
  async deliverUdp(labId: string, request: unknown, response = false): Promise<NetworkEngineResult<HostUdpDeliveryPath>> {
    return this.deliverTransport(labId, request, 'udp', 512, response);
  }

  // One bounded application PDU through the existing on-link IPv4 path.
  // Not a TCP segment/byte-stream implementation (no SYN, ACK, retransmit,
  // fragmentation or flow control). RPC owns association state above it.
  async deliverTcpPdu(labId: string, request: unknown, response = false, receive?: PortHandler, serviceName?: string): Promise<NetworkEngineResult<HostUdpDeliveryPath>> {
    return this.deliverTransport(labId, request, 'tcp', 4280, response, receive, serviceName);
  }

  private async deliverTransport(labId: string, request: unknown, transport: 'udp' | 'tcp', maximumLength: number, response: boolean, receive?: PortHandler, serviceName?: string): Promise<NetworkEngineResult<HostUdpDeliveryPath>> {
    const parsed = HostUdpDeliveryRequestSchema.safeParse(request);
    if (!parsed.success) {
      return {
        ok: false,
        error: {
          code: 'InvalidMessage',
          message: 'The Host transport delivery request failed schema validation.',
          details: { issues: parsed.error.issues.map(issue => ({ path: issue.path, message: issue.message })) }
        },
        networkRevision: 0
      };
    }
    if (parsed.data.payload.byteLength > maximumLength) {
      return {
        ok: false,
        error: {
          code: 'PayloadTooLarge',
          message: 'Host transport payload exceeds its bounded size.',
          details: { payloadLength: parsed.data.payload.byteLength, maximumLength }
        },
        networkRevision: 0
      };
    }

    try {
      const delivery = await this.repository.mutateLab(labId, lab => {
        const outcome = deliverTransportOperation(
          lab,
          parsed.data,
          lab.runtimeState.clock.mode === 'manual' ? lab.runtimeState.clock.simulatedNow : this.now(),
          transport,
          !!this.virtualNetwork
        );
        if (outcome.changed) {
          lab.runtimeState.networkRevision += 1;
          lab.metadata.runtimeRevision += 1;
        }
        const networkRevision = lab.runtimeState.networkRevision;
        return {
          changed: outcome.changed,
          value: outcome.ok
            ? { ok: true, result: outcome.result as HostUdpDeliveryPath, networkRevision } as NetworkEngineResult<HostUdpDeliveryPath>
            : { ok: false, error: outcome.error!, networkRevision } as NetworkEngineResult<HostUdpDeliveryPath>
        };
      });
      if (delivery.ok && this.virtualNetwork) {
        const path = delivery.result;
        const packet = await this.virtualNetwork.send(path.sourceMachineId, path.destinationAddress, transport,
          path.destinationPort, parsed.data.payload,
          {
            srcPort: path.sourcePort,
            response,
            receive,
            serviceName,
            ...(path.destinationMachineId
              ? { expectedPeer: { sourceIp: path.sourceAddress, destinationMachineId: path.destinationMachineId } }
              : {})
          });
        if (!packet.accepted) return { ok: false, networkRevision: delivery.networkRevision,
          error: { code: packet.code ?? 'HOST_UNREACHABLE', message: packet.error ?? 'Network delivery rejected.' } };
      }
      return delivery;
    } catch (error) {
      return {
        ok: false,
        error: {
          code: 'PersistenceFailed',
          message: error instanceof Error ? error.message : 'The Lab Network State could not be committed.',
          retryable: true
        },
        networkRevision: 0
      };
    }
  }

  constructor(
    private readonly repository: LabRepository,
    private readonly now: () => number = () => Date.now(),
    private readonly virtualNetwork?: VirtualNetwork
  ) {}

  async execute(
    labId: string,
    callerMachineId: string,
    request: unknown,
    correlationId: string = crypto.randomUUID()
  ): Promise<NetworkEngineResult> {
    const parsed = NetworkEngineRequestSchema.safeParse(request);
    if (!parsed.success) {
      return {
        ok: false,
        error: {
          code: 'InvalidMessage',
          message: 'The Network Engine request failed operation-specific schema validation.',
          details: { issues: parsed.error.issues.map(issue => ({ path: issue.path, message: issue.message })) }
        },
        networkRevision: 0
      };
    }
    if (parsed.data.target.machineId !== callerMachineId) {
      return {
        ok: false,
        error: {
          code: 'InvalidReference',
          message: 'A Runtime may issue Network Engine commands only for its bound Machine.',
          details: { callerMachineId, targetMachineId: parsed.data.target.machineId }
        },
        networkRevision: 0
      };
    }

    if (parsed.data.operation === 'tcp.probe') {
      if (!this.virtualNetwork) {
        return {
          ok: false,
          error: { code: 'CommandNotSupported', message: 'TCP probe requires an attached VirtualNetwork.' },
          networkRevision: 0
        };
      }
      const { destination, port } = parsed.data.arguments;
      const route = this.virtualNetwork.resolveRouteFor(callerMachineId, destination);
      const packet = await this.virtualNetwork.send(callerMachineId, destination, 'tcp', port, { probe: true });
      const accepted = packet.accepted;
      return {
        ok: true,
        result: {
          destinationAddress: destination,
          destinationPort: port,
          tcpTestSucceeded: accepted,
          sourceAddress: route?.srcIp,
          interfaceId: route?.interfaceId ?? undefined,
          nextHopIp: route?.nextHopIp,
          code: accepted ? undefined : (packet.code ?? 'HOST_UNREACHABLE'),
          message: accepted ? undefined : (packet.error ?? 'TCP probe rejected.')
        },
        networkRevision: 0
      };
    }

    if (parsed.data.operation === 'icmp.echo' && this.virtualNetwork) {
      const { destination, count = 4 } = parsed.data.arguments;
      const replies: Array<{ sequence: number; timeMs: number; ttl: number; address: string; sourceAddress?: string; interfaceId?: string; nextHopIp?: string }> = [];
      let lastError: { code: string; message: string } | undefined;
      for (let sequence = 1; sequence <= count; sequence++) {
        const packet = this.virtualNetwork.sendIcmpEcho(callerMachineId, destination);
        if (packet.accepted) {
          const response = packet.response as { sourceAddress?: string; interfaceId?: string; nextHopIp?: string } | undefined;
          replies.push({ sequence, timeMs: 1, ttl: 128, address: destination,
            ...(response?.sourceAddress ? { sourceAddress: response.sourceAddress } : {}),
            ...(response?.interfaceId ? { interfaceId: response.interfaceId } : {}),
            ...(response?.nextHopIp ? { nextHopIp: response.nextHopIp } : {}) } as typeof replies[number]);
        } else {
          lastError = { code: packet.code ?? 'HOST_UNREACHABLE', message: packet.error ?? 'ICMP Echo failed.' };
        }
      }
      if (!replies.length && lastError) {
        return {
          ok: false,
          error: { code: lastError.code as NetworkEngineError['code'], message: lastError.message },
          networkRevision: 0
        };
      }
      return {
        ok: true,
        result: {
          sourceMachineId: callerMachineId,
          destinationAddress: destination,
          sourceAddress: replies[0]?.sourceAddress,
          interfaceId: replies[0]?.interfaceId,
          sent: count,
          received: replies.length,
          lossPercent: Math.round(((count - replies.length) / count) * 100),
          replies
        },
        networkRevision: 0
      };
    }

    try {
      return await this.repository.mutateLab(labId, lab => {
        const outcome = executeOperation(
          lab,
          callerMachineId,
          parsed.data.operation,
          parsed.data.arguments as Record<string, unknown>,
          lab.runtimeState.clock.mode === 'manual'
            ? lab.runtimeState.clock.simulatedNow
            : this.now(),
          correlationId
        );
        if (outcome.changed) {
          lab.runtimeState.networkRevision += 1;
          lab.metadata.runtimeRevision += 1;
        }
        const networkRevision = lab.runtimeState.networkRevision;
        return {
          changed: outcome.changed,
          value: outcome.ok
            ? { ok: true, result: outcome.result, networkRevision } as NetworkEngineResult
            : { ok: false, error: outcome.error!, networkRevision } as NetworkEngineResult
        };
      });
    } catch (error) {
      return {
        ok: false,
        error: {
          code: 'PersistenceFailed',
          message: error instanceof Error ? error.message : 'The Lab Network State could not be committed.',
          retryable: true
        },
        networkRevision: 0
      };
    }
  }
}
