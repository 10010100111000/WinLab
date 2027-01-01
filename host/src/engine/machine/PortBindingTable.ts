import type { MachineEventBus } from './MachineEventBus';

export type TransportProtocol = 'tcp' | 'udp';
/** ICMP echo rides the same firewall hooks; it never binds a port. */
export type PacketProtocol = TransportProtocol | 'icmp';

export interface PortPacket {
  readonly protocol: PacketProtocol;
  readonly srcMachineId: string;
  readonly srcIp: string;
  readonly srcPort: number;
  readonly dstMachineId: string;
  readonly dstIp: string;
  readonly dstPort: number;
  readonly payload: unknown;
}

export type PortHandler = (packet: PortPacket) => Promise<unknown> | unknown;

export interface PortBindingSpec {
  readonly protocol: TransportProtocol;
  readonly port: number;
  readonly address?: string;
  readonly serviceName: string;
  readonly description?: string;
}

export interface PortBinding {
  readonly protocol: TransportProtocol;
  readonly port: number;
  readonly address: string;
  readonly serviceName: string;
  readonly description?: string;
  readonly boundAt: number;
}

export interface PortDispatchResult {
  readonly accepted: boolean;
  readonly response?: unknown;
  readonly error?: string;
  readonly code?: 'PORT_CLOSED' | 'HANDLER_ERROR' | 'MACHINE_OFF' | 'FIREWALL_BLOCKED' | 'NO_ROUTE' | 'HOST_UNREACHABLE';
}

export class PortAlreadyInUseError extends Error {
  readonly code = 'EADDRINUSE';
  readonly protocol: TransportProtocol;
  readonly port: number;
  readonly address: string;
  readonly existingService: string;

  constructor(protocol: TransportProtocol, port: number, address: string, existingService: string) {
    super(
      `Port ${protocol.toUpperCase()}/${port} on ${address} is already bound by service "${existingService}".`
    );
    this.name = 'PortAlreadyInUseError';
    this.protocol = protocol;
    this.port = port;
    this.address = address;
    this.existingService = existingService;
  }
}

interface InternalPortEntry {
  readonly binding: PortBinding;
  readonly handler: PortHandler;
}

const WILDCARD_ADDR = '0.0.0.0';

function assertValidPort(port: number): void {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid port number "${port}". Must be an integer between 1 and 65535.`);
  }
}

function normalizeAddress(address?: string): string {
  const trimmed = (address ?? WILDCARD_ADDR).trim();
  return trimmed || WILDCARD_ADDR;
}

function bindingKey(protocol: TransportProtocol, port: number, address: string): string {
  return `${protocol}:${address}:${port}`;
}

/**
 * Volatile (RAM-only) TCP/UDP port binding registry for a single Machine.
 * Services bind ports on start() and release them on stop() or machine shutdown().
 */
export class PortBindingTable {
  private readonly entries = new Map<string, InternalPortEntry>();
  private readonly machineId: string;
  private readonly events: MachineEventBus;

  constructor(machineId: string, events: MachineEventBus) {
    this.machineId = machineId;
    this.events = events;
  }

  bind(spec: PortBindingSpec, handler: PortHandler): PortBinding {
    assertValidPort(spec.port);
    if (!spec.serviceName.trim()) {
      throw new Error('Port binding requires a non-empty serviceName.');
    }
    const address = normalizeAddress(spec.address);

    // Check exact match or wildcard/specific conflict on same protocol+port
    for (const existing of this.entries.values()) {
      const b = existing.binding;
      if (b.protocol !== spec.protocol || b.port !== spec.port) continue;
      if (b.address === address || b.address === WILDCARD_ADDR || address === WILDCARD_ADDR) {
        throw new PortAlreadyInUseError(spec.protocol, spec.port, address, b.serviceName);
      }
    }

    const binding: PortBinding = {
      protocol: spec.protocol,
      port: spec.port,
      address,
      serviceName: spec.serviceName,
      description: spec.description,
      boundAt: Date.now()
    };

    const key = bindingKey(spec.protocol, spec.port, address);
    this.entries.set(key, { binding, handler });
    this.events.emit('ports:changed', {
      machineId: this.machineId,
      action: 'bound',
      protocol: binding.protocol,
      port: binding.port,
      address: binding.address,
      serviceName: binding.serviceName
    });
    return { ...binding };
  }

  unbind(protocol: TransportProtocol, port: number, address: string = WILDCARD_ADDR): boolean {
    const normalized = normalizeAddress(address);
    const key = bindingKey(protocol, port, normalized);
    const entry = this.entries.get(key);
    if (!entry) return false;
    this.entries.delete(key);
    this.events.emit('ports:changed', {
      machineId: this.machineId,
      action: 'unbound',
      protocol: entry.binding.protocol,
      port: entry.binding.port,
      address: entry.binding.address,
      serviceName: entry.binding.serviceName
    });
    return true;
  }

  unbindByService(serviceName: string): number {
    const target = serviceName.toLowerCase();
    const toRemove: InternalPortEntry[] = [];
    for (const [key, entry] of this.entries.entries()) {
      if (entry.binding.serviceName.toLowerCase() === target) {
        toRemove.push(entry);
        this.entries.delete(key);
      }
    }
    for (const entry of toRemove) {
      this.events.emit('ports:changed', {
        machineId: this.machineId,
        action: 'unbound',
        protocol: entry.binding.protocol,
        port: entry.binding.port,
        address: entry.binding.address,
        serviceName: entry.binding.serviceName
      });
    }
    return toRemove.length;
  }

  isListening(protocol: TransportProtocol, port: number, dstIp?: string): boolean {
    return this.resolveEntry(protocol, port, dstIp) !== undefined;
  }

  list(): PortBinding[] {
    return [...this.entries.values()]
      .map(e => ({ ...e.binding }))
      .sort((a, b) => a.port - b.port || a.protocol.localeCompare(b.protocol) || a.address.localeCompare(b.address));
  }

  listByService(serviceName: string): PortBinding[] {
    const target = serviceName.toLowerCase();
    return this.list().filter(b => b.serviceName.toLowerCase() === target);
  }

  async dispatch(packet: PortPacket, receive?: PortHandler, serviceName?: string): Promise<PortDispatchResult> {
    if (packet.protocol === 'icmp') {
      return { accepted: false, code: 'PORT_CLOSED', error: 'ICMP has no port binding.' };
    }
    const entry = this.resolveEntry(packet.protocol, packet.dstPort, packet.dstIp);
    if (!entry || (serviceName && entry.binding.serviceName.toLowerCase() !== serviceName.toLowerCase())) {
      return {
        accepted: false,
        code: 'PORT_CLOSED',
        error: `No service listening on ${packet.dstIp}:${packet.dstPort}/${packet.protocol} on machine "${this.machineId}".`
      };
    }
    try {
      const response = await (receive ?? entry.handler)(packet);
      return { accepted: true, response };
    } catch (err) {
      return {
        accepted: false,
        code: 'HANDLER_ERROR',
        error: err instanceof Error ? err.message : String(err)
      };
    }
  }

  clear(): void {
    const existing = [...this.entries.values()];
    this.entries.clear();
    for (const entry of existing) {
      this.events.emit('ports:changed', {
        machineId: this.machineId,
        action: 'unbound',
        protocol: entry.binding.protocol,
        port: entry.binding.port,
        address: entry.binding.address,
        serviceName: entry.binding.serviceName
      });
    }
  }

  private resolveEntry(protocol: TransportProtocol, port: number, dstIp?: string): InternalPortEntry | undefined {
    if (dstIp) {
      const exact = this.entries.get(bindingKey(protocol, port, dstIp));
      if (exact) return exact;
    }
    return this.entries.get(bindingKey(protocol, port, WILDCARD_ADDR));
  }
}
