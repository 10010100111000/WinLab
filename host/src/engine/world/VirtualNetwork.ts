import type { MachineKernel } from '../machine/MachineKernel';
import { ipInCidr, isValidIpv4, prefixToMaskUint32 } from '../machine/MachineNetworkStack';
import type { PortDispatchResult, PortHandler, PortPacket, TransportProtocol } from '../machine/PortBindingTable';

export interface NetworkSegmentSpec {
  readonly id: string;
  readonly name: string;
  readonly cidr: string; // e.g. '192.168.10.0/24'
  readonly gateway?: string | null;
}

export interface PacketTraceEntry {
  readonly timestamp: number;
  readonly packet: PortPacket;
  readonly result: PortDispatchResult;
}

export type PacketTraceListener = (entry: PacketTraceEntry) => void;

export interface SendPacketOptions {
  readonly srcPort?: number;
  /** Server responses are delivered to a client endpoint checked by the protocol engine. */
  readonly response?: boolean;
  readonly receive?: PortHandler;
  readonly serviceName?: string;
  readonly expectedPeer?: { sourceIp: string; destinationMachineId: string };
}

function parseCidr(cidr: string): { network: string; prefixLength: number } {
  const parts = cidr.trim().split('/');
  if (parts.length !== 2) {
    throw new Error(`Invalid CIDR "${cidr}". Expected "a.b.c.d/prefix".`);
  }
  const network = parts[0];
  const prefixLength = Number(parts[1]);
  if (!isValidIpv4(network)) {
    throw new Error(`Invalid CIDR network address "${network}".`);
  }
  prefixToMaskUint32(prefixLength);
  return { network, prefixLength };
}

/**
 * Virtual L2/L3 network switch and router connecting MachineKernel instances in a LabWorld.
 * - Enforces machine powerState, outbound/inbound firewall hooks, LPM routing,
 *   same-segment L2 delivery, and gateway-routed inter-segment delivery.
 * - Dispatches arriving packets directly to target MachineKernel.ports.
 */
export class VirtualNetwork {
  private readonly segments = new Map<string, NetworkSegmentSpec>();
  private readonly machines = new Map<string, MachineKernel>();
  private readonly traceListeners = new Set<PacketTraceListener>();
  private ephemeralPortCounter = 49152;

  addSegment(spec: NetworkSegmentSpec): NetworkSegmentSpec {
    if (!spec.id.trim()) {
      throw new Error('Network segment requires a non-empty id.');
    }
    const { network, prefixLength } = parseCidr(spec.cidr);
    if (spec.gateway && !ipInCidr(spec.gateway, network, prefixLength)) {
      throw new Error(`Segment gateway "${spec.gateway}" is outside CIDR "${spec.cidr}".`);
    }
    const copy: NetworkSegmentSpec = {
      id: spec.id,
      name: spec.name,
      cidr: spec.cidr,
      gateway: spec.gateway ?? null
    };
    this.segments.set(copy.id, copy);
    return { ...copy };
  }

  removeSegment(segmentId: string): boolean {
    return this.segments.delete(segmentId);
  }

  getSegment(segmentId: string): NetworkSegmentSpec | undefined {
    const seg = this.segments.get(segmentId);
    return seg ? { ...seg } : undefined;
  }

  listSegments(): NetworkSegmentSpec[] {
    return [...this.segments.values()].map(s => ({ ...s }));
  }

  attachMachine(machine: MachineKernel): void {
    this.machines.set(machine.id, machine);
  }

  detachMachine(machineId: string): boolean {
    return this.machines.delete(machineId);
  }

  /** Winning route for a destination, as the sender's stack selects it. */
  resolveRouteFor(fromMachineId: string, dstIp: string) {
    return this.machines.get(fromMachineId)?.net.resolveRoute(dstIp) ?? null;
  }

  /** Machine owning an IP on a segment (gateway MAC / tracert hop facts). */
  ownerOf(ip: string, segmentId?: string | null) {
    for (const machine of this.machines.values()) {
      const nic = machine.net.findNicByIp(ip);
      if (nic && (!segmentId || nic.segmentId === segmentId)) return { machine, nic };
    }
    return null;
  }

  onTrace(listener: PacketTraceListener): () => void {
    this.traceListeners.add(listener);
    return () => {
      this.traceListeners.delete(listener);
    };
  }

  /**
   * Sends an ICMP Echo request from one Machine to a destination IP.
   * Respects powerState, LPM routing, and outbound/inbound firewall hooks.
   */
  sendIcmpEcho(fromMachineId: string, dstIp: string): PortDispatchResult {
    const sender = this.machines.get(fromMachineId);
    if (!sender) {
      return { accepted: false, code: 'HOST_UNREACHABLE', error: `Source machine "${fromMachineId}" is not attached to VirtualNetwork.` };
    }
    if (sender.powerState !== 'running') {
      return { accepted: false, code: 'MACHINE_OFF', error: `Source machine "${fromMachineId}" is not running (state: ${sender.powerState}).` };
    }
    const route = sender.net.resolveRoute(dstIp);
    if (!route) {
      return { accepted: false, code: 'NO_ROUTE', error: `No route to host ${dstIp} from machine "${fromMachineId}".` };
    }
    const target = (route.kind === 'loopback' || route.kind === 'local')
      ? sender
      : this.findDestination(dstIp, route.kind, route.segmentId, route.nextHopIp)?.machine;
    if (!target) {
      return { accepted: false, code: 'HOST_UNREACHABLE', error: `Destination host ${dstIp} is unreachable from "${fromMachineId}".` };
    }
    if (target.powerState !== 'running') {
      return { accepted: false, code: 'MACHINE_OFF', error: `Destination machine "${target.id}" is not running (state: ${target.powerState}).` };
    }
    if (!this.hasReturnRoute(sender, target, route.srcIp)) {
      return { accepted: false, code: 'HOST_UNREACHABLE', error: `Destination host ${dstIp} has no return route to ${route.srcIp}.` };
    }
    this.learnNextHop(sender, route);
    const packet: PortPacket = {
      protocol: 'icmp',
      srcMachineId: sender.id,
      srcIp: route.srcIp,
      srcPort: 0,
      dstMachineId: target.id,
      dstIp,
      dstPort: 0,
      payload: { icmp: 'echo', icmpType: 8 }
    };
    const outDecision = sender.net.evaluateOutbound(packet);
    if (!outDecision.allowed) {
      return { accepted: false, code: 'FIREWALL_BLOCKED', error: outDecision.reason ?? 'Blocked by outbound firewall hook.' };
    }
    const inDecision = target.net.evaluateInbound(packet);
    if (!inDecision.allowed) {
      return { accepted: false, code: 'FIREWALL_BLOCKED', error: inDecision.reason ?? 'Blocked by inbound firewall hook.' };
    }
    return { accepted: true, response: { targetMachineId: target.id, address: dstIp, ttl: 128, timeMs: 1,
      sourceAddress: route.srcIp, interfaceId: route.interfaceId, nextHopIp: route.nextHopIp } };
  }

  /**
   * Sends a TCP/UDP packet from one Machine to a destination IP:port.
   */
  async send(
    fromMachineId: string,
    dstIp: string,
    protocol: TransportProtocol,
    dstPort: number,
    payload: unknown,
    options: SendPacketOptions = {}
  ): Promise<PortDispatchResult> {
    const sender = this.machines.get(fromMachineId);
    if (!sender) {
      return {
        accepted: false,
        code: 'HOST_UNREACHABLE',
        error: `Source machine "${fromMachineId}" is not attached to VirtualNetwork.`
      };
    }
    if (sender.powerState !== 'running') {
      return {
        accepted: false,
        code: 'MACHINE_OFF',
        error: `Source machine "${fromMachineId}" is not running (state: ${sender.powerState}).`
      };
    }

    const route = sender.net.resolveRoute(dstIp);
    if (!route) {
      return {
        accepted: false,
        code: 'NO_ROUTE',
        error: `No route to host ${dstIp} from machine "${fromMachineId}".`
      };
    }

    const srcPort = options.srcPort ?? this.nextEphemeralPort();

    // Local loopback or own interface IP
    if (route.kind === 'loopback' || route.kind === 'local') {
      const packet: PortPacket = {
        protocol,
        srcMachineId: sender.id,
        srcIp: route.srcIp,
        srcPort,
        dstMachineId: sender.id,
        dstIp,
        dstPort,
        payload
      };
      const outDecision = sender.net.evaluateOutbound(packet);
      if (!outDecision.allowed) {
        const blocked: PortDispatchResult = {
          accepted: false,
          code: 'FIREWALL_BLOCKED',
          error: outDecision.reason ?? 'Blocked by outbound firewall hook.'
        };
        this.emitTrace(packet, blocked);
        return blocked;
      }
      const inbound = sender.net.evaluateInbound(packet);
      if (!inbound.allowed) {
        const blocked: PortDispatchResult = { accepted: false, code: 'FIREWALL_BLOCKED', error: inbound.reason };
        this.emitTrace(packet, blocked);
        return blocked;
      }
      const result = await this.deliverPacket(sender, packet, options);
      this.emitTrace(packet, result);
      return result;
    }

    // Locate destination machine owning dstIp
    const targetMatch = this.findDestination(dstIp, route.kind, route.segmentId, route.nextHopIp);
    if (!targetMatch) {
      return {
        accepted: false,
        code: 'HOST_UNREACHABLE',
        error: `Destination host ${dstIp} is unreachable from "${fromMachineId}".`
      };
    }

    const { machine: target, nic: targetNic } = targetMatch;
    const packet: PortPacket = {
      protocol,
      srcMachineId: sender.id,
      srcIp: route.srcIp,
      srcPort,
      dstMachineId: target.id,
      dstIp,
      dstPort,
      payload
    };

    // Outbound firewall check on sender
    const outDecision = sender.net.evaluateOutbound(packet);
    if (!outDecision.allowed) {
      const blocked: PortDispatchResult = {
        accepted: false,
        code: 'FIREWALL_BLOCKED',
        error: outDecision.reason ?? `Blocked by outbound firewall on "${sender.id}".`
      };
      this.emitTrace(packet, blocked);
      return blocked;
    }

    // Target must be powered on
    if (target.powerState !== 'running') {
      const offResult: PortDispatchResult = {
        accepted: false,
        code: 'MACHINE_OFF',
        error: `Destination machine "${target.id}" (${dstIp}) is powered off.`
      };
      this.emitTrace(packet, offResult);
      return offResult;
    }

    if (!this.hasReturnRoute(sender, target, route.srcIp)) {
      const noReturn: PortDispatchResult = {
        accepted: false,
        code: 'HOST_UNREACHABLE',
        error: `Destination host ${dstIp} has no return route to ${route.srcIp}.`
      };
      this.emitTrace(packet, noReturn);
      return noReturn;
    }

    // ARP resolves the next hop on the local link: the destination
    // itself when on-link, the gateway when routed. The remote
    // host's MAC is never learned across a router.
    this.learnNextHop(sender, route, targetNic.macAddress);

    // Inbound firewall check on target
    const inDecision = target.net.evaluateInbound(packet);
    if (!inDecision.allowed) {
      const blocked: PortDispatchResult = {
        accepted: false,
        code: 'FIREWALL_BLOCKED',
        error: inDecision.reason ?? `Blocked by inbound firewall on "${target.id}".`
      };
      this.emitTrace(packet, blocked);
      return blocked;
    }

    const result = await this.deliverPacket(target, packet, options);
    this.emitTrace(packet, result);
    return result;
  }

  private learnNextHop(
    sender: MachineKernel,
    route: NonNullable<ReturnType<MachineKernel['net']['resolveRoute']>>,
    onLinkMac?: string
  ): void {
    if (!route.interfaceId || route.kind === 'loopback' || route.kind === 'local') return;
    const mac = route.kind === 'on-link'
      ? onLinkMac ?? this.ownerOf(route.nextHopIp, route.segmentId)?.nic.macAddress
      : this.ownerOf(route.nextHopIp, route.segmentId)?.nic.macAddress;
    if (!mac) return;
    sender.net.setArpEntry({
      ip: route.nextHopIp,
      macAddress: mac,
      interfaceId: route.interfaceId,
      updatedAt: Date.now()
    });
  }

  /** The destination must be able to route back to the source address;
   *  a one-way path does not establish communication. */
  private hasReturnRoute(sender: MachineKernel, target: MachineKernel, srcIp: string): boolean {
    if (target.id === sender.id) return true;
    const back = target.net.resolveRoute(srcIp);
    if (!back) return false;
    if (back.kind === 'gateway') {
      const seg = back.segmentId ? this.segments.get(back.segmentId) : undefined;
      if (!seg || seg.gateway !== back.nextHopIp) return false;
    }
    return true;
  }

  private async deliverPacket(target: MachineKernel, packet: PortPacket, options: SendPacketOptions): Promise<PortDispatchResult> {
    const peer = options.expectedPeer;
    if (peer && (packet.srcIp !== peer.sourceIp || packet.dstMachineId !== peer.destinationMachineId)) {
      return { accepted: false, code: 'HOST_UNREACHABLE', error: 'Network endpoint differs from the protocol connection.' };
    }
    if (options.response) {
      try {
        await options.receive?.(packet);
        return { accepted: true };
      } catch (cause) {
        return { accepted: false, code: 'HANDLER_ERROR', error: cause instanceof Error ? cause.message : String(cause) };
      }
    }
    return target.ports.dispatch(packet, options.receive, options.serviceName);
  }

  private findDestination(
    dstIp: string,
    routeKind: 'on-link' | 'gateway',
    srcSegmentId: string | null,
    nextHopIp: string
  ): { machine: MachineKernel; nic: NonNullable<ReturnType<MachineKernel['net']['findNicByIp']>> } | null {
    // If routed via gateway, verify source segment has a matching gateway configured
    if (routeKind === 'gateway') {
      const srcSegment = srcSegmentId ? this.segments.get(srcSegmentId) : undefined;
      if (!srcSegment || !srcSegment.gateway || srcSegment.gateway !== nextHopIp) {
        return null;
      }
    }

    for (const machine of this.machines.values()) {
      const nic = machine.net.findNicByIp(dstIp);
      if (!nic) continue;
      if (routeKind === 'on-link') {
        if (nic.segmentId === srcSegmentId) {
          return { machine, nic };
        }
      } else {
        // Inter-segment gateway routing: destination segment must also be registered on the virtual router
        const dstSegment = this.segments.get(nic.segmentId);
        if (dstSegment) {
          return { machine, nic };
        }
      }
    }
    return null;
  }

  private nextEphemeralPort(): number {
    const port = this.ephemeralPortCounter;
    this.ephemeralPortCounter = port >= 65535 ? 49152 : port + 1;
    return port;
  }

  private emitTrace(packet: PortPacket, result: PortDispatchResult): void {
    if (this.traceListeners.size === 0) return;
    const entry: PacketTraceEntry = {
      timestamp: Date.now(),
      packet: { ...packet, payload: undefined },
      result: { ...result, response: undefined }
    };
    for (const listener of [...this.traceListeners]) {
      listener(entry);
    }
  }
}
