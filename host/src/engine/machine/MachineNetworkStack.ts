import type { MachineEventBus } from './MachineEventBus';
import type { PortPacket } from './PortBindingTable';

export interface MachineNicConfig {
  readonly id: string;
  readonly name: string;
  readonly macAddress: string;
  readonly segmentId: string;
  readonly enabled: boolean;
  readonly dhcp: boolean;
  readonly ip: string | null;
  readonly prefixLength: number;
  readonly gateway: string | null;
  readonly dnsServers: readonly string[];
  readonly searchSuffixes: readonly string[];
  /** InterfaceMetric: added to every route metric on this interface. */
  readonly interfaceMetric?: number;
  /** DHCP lease facts (present only while a lease is held). */
  readonly dhcpServer?: string | null;
  readonly leaseObtained?: string | null;
  readonly leaseExpires?: string | null;
}

export interface ConfigureNicPatch {
  readonly name?: string;
  readonly segmentId?: string;
  readonly enabled?: boolean;
  readonly dhcp?: boolean;
  readonly ip?: string | null;
  readonly prefixLength?: number;
  readonly gateway?: string | null;
  readonly dnsServers?: readonly string[];
  readonly searchSuffixes?: readonly string[];
  readonly interfaceMetric?: number;
  readonly dhcpServer?: string | null;
  readonly leaseObtained?: string | null;
  readonly leaseExpires?: string | null;
}

export interface MachineRouteEntry {
  readonly id: string;
  readonly destination: string; // IPv4 network address, e.g. '0.0.0.0' or '10.20.0.0'
  readonly prefixLength: number; // 0..32
  readonly gateway: string | null; // null => on-link
  readonly interfaceId: string;
  readonly metric: number;
}

export interface RouteResolution {
  readonly kind: 'loopback' | 'local' | 'on-link' | 'gateway';
  readonly interfaceId: string | null;
  readonly srcIp: string;
  readonly nextHopIp: string;
  readonly segmentId: string | null;
  readonly routeId?: string;
  /** Destination prefix length of the winning route (32 = host/loopback). */
  readonly prefixLength?: number;
  /** Effective metric (route metric + interface metric) of the winner. */
  readonly metric?: number;
}

export interface NetworkHookDecision {
  readonly allowed: boolean;
  readonly reason?: string;
  readonly ruleId?: string;
}

export interface NetworkHookPlugin {
  readonly id: string;
  readonly priority?: number; // lower runs first, default 100
  readonly onInbound?: (packet: PortPacket) => NetworkHookDecision;
  readonly onOutbound?: (packet: PortPacket) => NetworkHookDecision;
}

export interface ArpCacheEntry {
  readonly ip: string;
  readonly macAddress: string;
  readonly interfaceId: string;
  readonly updatedAt: number;
}

export interface DnsCacheEntry {
  readonly name: string;
  readonly type: string;
  readonly value: string;
  readonly expiresAt: number;
}

export interface PersistedNetworkState {
  readonly nics: MachineNicConfig[];
  readonly routes: MachineRouteEntry[];
}

const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

export function isValidIpv4(ip: string): boolean {
  return IPV4_RE.test(ip.trim());
}

export function ipv4ToUint32(ip: string): number {
  if (!isValidIpv4(ip)) {
    throw new Error(`Invalid IPv4 address "${ip}".`);
  }
  const parts = ip.trim().split('.').map(Number);
  return (((parts[0] << 24) >>> 0) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

export function prefixToMaskUint32(prefixLength: number): number {
  if (!Number.isInteger(prefixLength) || prefixLength < 0 || prefixLength > 32) {
    throw new Error(`Invalid IPv4 prefix length "${prefixLength}". Must be 0..32.`);
  }
  if (prefixLength === 0) return 0;
  return (0xffffffff << (32 - prefixLength)) >>> 0;
}

export function ipInCidr(ip: string, networkAddress: string, prefixLength: number): boolean {
  const mask = prefixToMaskUint32(prefixLength);
  return ((ipv4ToUint32(ip) & mask) >>> 0) === ((ipv4ToUint32(networkAddress) & mask) >>> 0);
}

/**
 * Single-machine network stack:
 * - Persistent: NIC configs, static/default routes.
 * - Volatile (RAM-only): ARP cache, DNS client cache, active firewall/packet hooks.
 * - Supports Longest Prefix Match (LPM) IPv4 routing.
 */
export class MachineNetworkStack {
  private readonly machineId: string;
  private readonly events: MachineEventBus;
  private readonly nics = new Map<string, MachineNicConfig>();
  private readonly routes = new Map<string, MachineRouteEntry>();
  private readonly hooks = new Map<string, NetworkHookPlugin>();

  // Volatile RAM caches (cleared on shutdown)
  private readonly arpCache = new Map<string, ArpCacheEntry>();
  private readonly dnsCache = new Map<string, DnsCacheEntry>();

  constructor(machineId: string, events: MachineEventBus) {
    this.machineId = machineId;
    this.events = events;
  }

  addNic(config: MachineNicConfig): MachineNicConfig {
    if (!config.id.trim()) {
      throw new Error('NIC requires a non-empty id.');
    }
    if (this.nics.has(config.id)) {
      throw new Error(`NIC "${config.id}" already exists on machine "${this.machineId}".`);
    }
    const validated = this.validateNic(config);
    this.nics.set(validated.id, validated);
    this.events.emit('network:changed', {
      machineId: this.machineId,
      reason: 'nic-added',
      interfaceId: validated.id
    });
    this.events.emit('persisted:dirty', { machineId: this.machineId, domain: 'network' });
    return this.cloneNic(validated);
  }

  configureNic(interfaceId: string, patch: ConfigureNicPatch): MachineNicConfig {
    const existing = this.nics.get(interfaceId);
    if (!existing) {
      throw new Error(`NIC "${interfaceId}" not found on machine "${this.machineId}".`);
    }
    const updated = this.validateNic({
      ...existing,
      name: patch.name !== undefined ? patch.name : existing.name,
      segmentId: patch.segmentId !== undefined ? patch.segmentId : existing.segmentId,
      enabled: patch.enabled !== undefined ? patch.enabled : existing.enabled,
      dhcp: patch.dhcp !== undefined ? patch.dhcp : existing.dhcp,
      ip: patch.ip !== undefined ? patch.ip : existing.ip,
      prefixLength: patch.prefixLength !== undefined ? patch.prefixLength : existing.prefixLength,
      gateway: patch.gateway !== undefined ? patch.gateway : existing.gateway,
      dnsServers: patch.dnsServers !== undefined ? [...patch.dnsServers] : [...existing.dnsServers],
      searchSuffixes: patch.searchSuffixes !== undefined ? [...patch.searchSuffixes] : [...existing.searchSuffixes],
      interfaceMetric: patch.interfaceMetric !== undefined ? patch.interfaceMetric : existing.interfaceMetric,
      dhcpServer: patch.dhcpServer !== undefined ? patch.dhcpServer : existing.dhcpServer,
      leaseObtained: patch.leaseObtained !== undefined ? patch.leaseObtained : existing.leaseObtained,
      leaseExpires: patch.leaseExpires !== undefined ? patch.leaseExpires : existing.leaseExpires
    });
    this.nics.set(interfaceId, updated);
    this.events.emit('network:changed', {
      machineId: this.machineId,
      reason: 'nic-configured',
      interfaceId
    });
    this.events.emit('persisted:dirty', { machineId: this.machineId, domain: 'network' });
    return this.cloneNic(updated);
  }

  removeNic(interfaceId: string): boolean {
    if (!this.nics.has(interfaceId)) return false;
    this.nics.delete(interfaceId);
    // Remove routes bound to this interface
    for (const [routeId, route] of this.routes.entries()) {
      if (route.interfaceId === interfaceId) {
        this.routes.delete(routeId);
      }
    }
    this.events.emit('network:changed', {
      machineId: this.machineId,
      reason: 'nic-removed',
      interfaceId
    });
    this.events.emit('persisted:dirty', { machineId: this.machineId, domain: 'network' });
    return true;
  }

  getNic(interfaceId: string): MachineNicConfig | undefined {
    const nic = this.nics.get(interfaceId);
    return nic ? this.cloneNic(nic) : undefined;
  }

  listNics(): MachineNicConfig[] {
    return [...this.nics.values()].map(n => this.cloneNic(n));
  }

  findNicByIp(ip: string): MachineNicConfig | undefined {
    for (const nic of this.nics.values()) {
      if (nic.enabled && nic.ip === ip) {
        return this.cloneNic(nic);
      }
    }
    return undefined;
  }

  addRoute(route: MachineRouteEntry): MachineRouteEntry {
    if (!route.id.trim()) {
      throw new Error('Route requires a non-empty id.');
    }
    if (!this.nics.has(route.interfaceId)) {
      throw new Error(`Route "${route.id}" references unknown NIC "${route.interfaceId}".`);
    }
    if (!isValidIpv4(route.destination)) {
      throw new Error(`Invalid route destination IPv4 "${route.destination}".`);
    }
    prefixToMaskUint32(route.prefixLength);
    if (route.gateway !== null && !isValidIpv4(route.gateway)) {
      throw new Error(`Invalid route gateway IPv4 "${route.gateway}".`);
    }
    const copy: MachineRouteEntry = { ...route };
    this.routes.set(copy.id, copy);
    this.events.emit('network:changed', {
      machineId: this.machineId,
      reason: 'route-added',
      routeId: copy.id,
      interfaceId: copy.interfaceId
    });
    this.events.emit('persisted:dirty', { machineId: this.machineId, domain: 'network' });
    return { ...copy };
  }

  removeRoute(routeId: string): boolean {
    if (!this.routes.delete(routeId)) return false;
    this.events.emit('network:changed', {
      machineId: this.machineId,
      reason: 'route-removed',
      routeId
    });
    this.events.emit('persisted:dirty', { machineId: this.machineId, domain: 'network' });
    return true;
  }

  listRoutes(): MachineRouteEntry[] {
    return [...this.routes.values()].map(r => ({ ...r }));
  }

  /**
   * Longest Prefix Match (LPM) IPv4 route resolution.
   */
  resolveRoute(dstIp: string): RouteResolution | null {
    if (!isValidIpv4(dstIp)) return null;

    // 1. Loopback 127.0.0.0/8
    if (ipInCidr(dstIp, '127.0.0.0', 8)) {
      return {
        kind: 'loopback',
        interfaceId: null,
        srcIp: '127.0.0.1',
        nextHopIp: dstIp,
        segmentId: null
      };
    }

    const enabledNics = [...this.nics.values()].filter(n => n.enabled && n.ip !== null);

    // 2. Local interface IP exact match
    for (const nic of enabledNics) {
      if (nic.ip === dstIp) {
        return {
          kind: 'local',
          interfaceId: nic.id,
          srcIp: nic.ip,
          nextHopIp: dstIp,
          segmentId: nic.segmentId
        };
      }
    }

    // 3. Collect all candidate routes: directly connected subnets + explicit static routes + NIC default gateways
    type Candidate = {
      prefixLength: number;
      metric: number;
      resolution: RouteResolution;
    };
    const candidates: Candidate[] = [];

    for (const nic of enabledNics) {
      if (!nic.ip) continue;
      if (ipInCidr(dstIp, nic.ip, nic.prefixLength)) {
        candidates.push({
          prefixLength: nic.prefixLength,
          metric: nic.interfaceMetric ?? 15,
          resolution: {
            kind: 'on-link',
            interfaceId: nic.id,
            srcIp: nic.ip,
            nextHopIp: dstIp,
            segmentId: nic.segmentId
          }
        });
      }
      if (nic.gateway) {
        candidates.push({
          prefixLength: 0,
          metric: 10 + (nic.interfaceMetric ?? 15),
          resolution: {
            kind: 'gateway',
            interfaceId: nic.id,
            srcIp: nic.ip,
            nextHopIp: nic.gateway,
            segmentId: nic.segmentId
          }
        });
      }
    }

    for (const route of this.routes.values()) {
      const nic = this.nics.get(route.interfaceId);
      if (!nic || !nic.enabled || !nic.ip) continue;
      if (!ipInCidr(dstIp, route.destination, route.prefixLength)) continue;
      candidates.push({
        prefixLength: route.prefixLength,
        metric: route.metric + (nic.interfaceMetric ?? 15),
        resolution: {
          kind: route.gateway ? 'gateway' : 'on-link',
          interfaceId: nic.id,
          srcIp: nic.ip,
          nextHopIp: route.gateway ?? dstIp,
          segmentId: nic.segmentId,
          routeId: route.id
        }
      });
    }

    if (candidates.length === 0) return null;
    candidates.sort((a, b) => b.prefixLength - a.prefixLength || a.metric - b.metric);
    const winner = candidates[0];
    return { ...winner.resolution, prefixLength: winner.prefixLength, metric: winner.metric };
  }

  // --- Pluggable Firewall / Packet Hooks ---

  registerHook(hook: NetworkHookPlugin): void {
    if (!hook.id.trim()) {
      throw new Error('NetworkHookPlugin requires a non-empty id.');
    }
    this.hooks.set(hook.id, hook);
    this.events.emit('network:changed', {
      machineId: this.machineId,
      reason: 'hook-changed'
    });
  }

  unregisterHook(hookId: string): boolean {
    const removed = this.hooks.delete(hookId);
    if (removed) {
      this.events.emit('network:changed', {
        machineId: this.machineId,
        reason: 'hook-changed'
      });
    }
    return removed;
  }

  evaluateInbound(packet: PortPacket): NetworkHookDecision {
    for (const hook of this.sortedHooks()) {
      if (!hook.onInbound) continue;
      const decision = hook.onInbound(packet);
      if (!decision.allowed) return decision;
    }
    return { allowed: true };
  }

  evaluateOutbound(packet: PortPacket): NetworkHookDecision {
    for (const hook of this.sortedHooks()) {
      if (!hook.onOutbound) continue;
      const decision = hook.onOutbound(packet);
      if (!decision.allowed) return decision;
    }
    return { allowed: true };
  }

  // --- Volatile ARP & DNS Caches ---

  setArpEntry(entry: ArpCacheEntry): void {
    this.arpCache.set(entry.ip, { ...entry });
  }

  getArpEntry(ip: string): ArpCacheEntry | undefined {
    const entry = this.arpCache.get(ip);
    return entry ? { ...entry } : undefined;
  }

  listArpCache(): ArpCacheEntry[] {
    return [...this.arpCache.values()].map(e => ({ ...e }));
  }

  removeArpEntry(ip: string): boolean {
    return this.arpCache.delete(ip);
  }

  clearArpCache(interfaceId?: string): number {
    if (!interfaceId) {
      const removed = this.arpCache.size;
      this.arpCache.clear();
      return removed;
    }
    let removed = 0;
    for (const [ip, entry] of this.arpCache.entries()) {
      if (entry.interfaceId === interfaceId) {
        this.arpCache.delete(ip);
        removed++;
      }
    }
    return removed;
  }

  setDnsCacheEntry(entry: DnsCacheEntry): void {
    this.dnsCache.set(`${entry.type.toUpperCase()}:${entry.name.toLowerCase()}`, { ...entry });
  }

  getDnsCacheEntry(name: string, type: string, now: number = Date.now()): DnsCacheEntry | undefined {
    const key = `${type.toUpperCase()}:${name.toLowerCase()}`;
    const entry = this.dnsCache.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt <= now) {
      this.dnsCache.delete(key);
      return undefined;
    }
    return { ...entry };
  }

  listDnsCache(now: number = Date.now()): DnsCacheEntry[] {
    const live: DnsCacheEntry[] = [];
    for (const [key, entry] of this.dnsCache.entries()) {
      if (entry.expiresAt <= now) this.dnsCache.delete(key);
      else live.push({ ...entry });
    }
    return live;
  }

  clearDnsCache(): void {
    this.dnsCache.clear();
  }

  clearVolatileState(): void {
    this.arpCache.clear();
    this.dnsCache.clear();
  }

  // --- Persistence Slice (excludes volatile caches & hooks) ---

  exportPersistentState(): PersistedNetworkState {
    return {
      nics: this.listNics(),
      routes: this.listRoutes()
    };
  }

  importPersistentState(state: PersistedNetworkState): void {
    this.nics.clear();
    this.routes.clear();
    for (const nic of state.nics) {
      const validated = this.validateNic(nic);
      this.nics.set(validated.id, validated);
    }
    for (const route of state.routes) {
      if (this.nics.has(route.interfaceId)) {
        this.routes.set(route.id, { ...route });
      }
    }
  }

  private sortedHooks(): NetworkHookPlugin[] {
    return [...this.hooks.values()].sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100));
  }

  private validateNic(nic: MachineNicConfig): MachineNicConfig {
    if (nic.ip !== null && !isValidIpv4(nic.ip)) {
      throw new Error(`Invalid NIC IPv4 address "${nic.ip}".`);
    }
    prefixToMaskUint32(nic.prefixLength);
    if (nic.gateway !== null && !isValidIpv4(nic.gateway)) {
      throw new Error(`Invalid NIC gateway IPv4 address "${nic.gateway}".`);
    }
    for (const dns of nic.dnsServers) {
      if (!isValidIpv4(dns)) {
        throw new Error(`Invalid DNS server IPv4 address "${dns}".`);
      }
    }
    return this.cloneNic(nic);
  }

  private cloneNic(nic: MachineNicConfig): MachineNicConfig {
    return {
      ...nic,
      dnsServers: [...nic.dnsServers],
      searchSuffixes: [...nic.searchSuffixes]
    };
  }
}
