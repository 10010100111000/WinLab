import type { MachineKernel } from '../machine/MachineKernel';
import { ipInCidr, ipv4ToUint32, isValidIpv4 } from '../machine/MachineNetworkStack';
import type { LabWorld } from '../world/LabWorld';

export const DHCP_SERVER_PORT = 67;
export const DHCP_CLIENT_PORT = 68;

export interface DhcpExclusion {
  readonly start: string;
  readonly end: string;
}

export interface DhcpReservation {
  readonly ip: string;
  readonly mac: string;
  readonly name?: string;
  readonly description?: string;
}

export interface DhcpLease {
  readonly ip: string;
  readonly mac: string;
  readonly hostname: string;
  readonly expires: string;
  readonly type: 'Active' | 'Reservation';
}

export interface DhcpScope {
  readonly id: string;
  readonly name: string;
  readonly start: string;
  readonly end: string;
  readonly prefix: number;
  readonly leaseDays?: number;
  readonly leaseUnlimited?: boolean;
  readonly active: boolean;
  readonly exclusions?: DhcpExclusion[];
  readonly reservations?: DhcpReservation[];
  readonly options?: Record<string | number, unknown>;
  leases?: DhcpLease[];
}

export interface DhcpServerState {
  authorized?: boolean;
  configured?: boolean;
  serverOptions?: Record<string | number, unknown>;
  scopes: DhcpScope[];
}

export type DhcpMessageType = 'DHCPDISCOVER' | 'DHCPOFFER' | 'DHCPREQUEST' | 'DHCPACK' | 'DHCPNAK' | 'DHCPRELEASE';

export interface DhcpPacket {
  readonly messageType: DhcpMessageType;
  readonly xid: number;
  readonly clientMac: string;
  readonly clientHostname: string;
  readonly requestedIp?: string;
  readonly serverIp?: string;
  readonly offeredIp?: string;
  readonly prefixLength?: number;
  readonly gateway?: string | null;
  readonly dnsServers?: string[];
  readonly domainName?: string | null;
  readonly leaseSeconds?: number;
  readonly error?: string;
}

export type DhcpLeaseResult =
  | {
      readonly ok: true;
      readonly serverMachineId: string;
      readonly serverIp: string;
      readonly scopeId: string;
      readonly ip: string;
      readonly prefixLength: number;
      readonly gateway: string | null;
      readonly dnsServers: string[];
      readonly domainName: string | null;
      readonly leaseSeconds: number;
      readonly expiresAt: string;
    }
  | {
      readonly ok: false;
      readonly code: 'NO_DHCP_SERVER' | 'FIREWALL_BLOCKED' | 'NO_SCOPE' | 'SCOPE_EXHAUSTED' | 'INVALID_NIC' | 'MACHINE_OFF';
      readonly message: string;
    };

function normalizeMac(mac: string): string {
  const hex = mac.replace(/[^0-9a-f]/gi, '').toUpperCase();
  if (hex.length !== 12) return mac.toUpperCase();
  return hex.match(/../g)!.join('-');
}

function uint32ToIpv4(value: number): string {
  return [24, 16, 8, 0].map(shift => ((value >>> shift) & 255).toString()).join('.');
}

function isExcluded(ipInt: number, exclusions: readonly DhcpExclusion[] | undefined): boolean {
  if (!exclusions) return false;
  for (const ex of exclusions) {
    if (!isValidIpv4(ex.start) || !isValidIpv4(ex.end)) continue;
    const s = ipv4ToUint32(ex.start);
    const e = ipv4ToUint32(ex.end);
    if (ipInt >= Math.min(s, e) && ipInt <= Math.max(s, e)) return true;
  }
  return false;
}

function pickOption<T>(scope: DhcpScope, server: DhcpServerState, code: number): T | undefined {
  const fromScope = scope.options?.[code] ?? scope.options?.[String(code)];
  if (fromScope !== undefined) return fromScope as T;
  const fromServer = server.serverOptions?.[code] ?? server.serverOptions?.[String(code)];
  if (fromServer !== undefined) return fromServer as T;
  return undefined;
}

/**
 * VirtualNetwork-backed DHCPv4 server/client protocol engine operating over UDP/67-68.
 * Reads and writes the server MachineKernel's `os.dhcp` extension state directly so
 * DHCP Manager (dhcpmgmt.js), PowerShell (*-DhcpServerv4*), and live clients share one truth.
 */
export class DhcpServiceEngine {
  private readonly world: LabWorld;
  private xidCounter = 1;

  constructor(world: LabWorld) {
    this.world = world;
  }

  /**
   * Registers the UDP/67 DHCP server handler on a MachineKernel if it has the DHCPServer service.
   */
  attachServer(server: MachineKernel): () => void {
    const existing = server.ports.list().find(b => b.protocol === 'udp' && b.port === DHCP_SERVER_PORT && b.serviceName === 'DHCPServer');
    if (existing) server.ports.unbind(existing.protocol, existing.port, existing.address);
    const binding = server.ports.bind(
      { protocol: 'udp', port: DHCP_SERVER_PORT, serviceName: 'DHCPServer', description: 'DHCPv4 Server' },
      packet => {
        const msg = packet.payload as DhcpPacket | undefined;
        if (!msg || typeof msg.messageType !== 'string') {
          return { messageType: 'DHCPNAK', xid: 0, clientMac: '', clientHostname: '', error: 'Malformed DHCP packet.' } satisfies DhcpPacket;
        }
        return this.handleServerPacket(server, msg);
      }
    );
    return () => {
      server.ports.unbind(binding.protocol, binding.port, binding.address);
    };
  }

  private getServerState(server: MachineKernel): DhcpServerState | null {
    const state = server.getExtensionState<DhcpServerState>('os.dhcp');
    if (!state || !Array.isArray(state.scopes)) return null;
    return state;
  }

  private handleServerPacket(server: MachineKernel, msg: DhcpPacket): DhcpPacket {
    const state = this.getServerState(server);
    if (!state) {
      return { messageType: 'DHCPNAK', xid: msg.xid, clientMac: msg.clientMac, clientHostname: msg.clientHostname, error: 'DHCP state is not initialized.' };
    }
    if (!server.hasRole('dhcp') && !server.hasRole('DHCP')) {
      return { messageType: 'DHCPNAK', xid: msg.xid, clientMac: msg.clientMac, clientHostname: msg.clientHostname, error: 'DHCP role is not installed.' };
    }
    const service = server.services.get('DHCPServer');
    if (service && service.status !== 'running') {
      return { messageType: 'DHCPNAK', xid: msg.xid, clientMac: msg.clientMac, clientHostname: msg.clientHostname, error: 'DHCP Server service is not running.' };
    }
    const mac = normalizeMac(msg.clientMac);

    if (msg.messageType === 'DHCPRELEASE') {
      for (const scope of state.scopes) {
        if (scope.leases) {
          const next = scope.leases.filter(l => normalizeMac(l.mac) !== mac);
          if (next.length !== scope.leases.length) {
            (scope as { leases?: DhcpLease[] }).leases = next;
            server.setExtensionState('os.dhcp', state);
          }
        }
      }
      return { messageType: 'DHCPACK', xid: msg.xid, clientMac: mac, clientHostname: msg.clientHostname };
    }

    const activeScopes = state.scopes.filter(s => s.active);
    const scope = activeScopes.find(s => {
      const res = s.reservations?.find(r => normalizeMac(r.mac) === mac);
      if (res) return true;
      if (msg.requestedIp && isValidIpv4(msg.requestedIp) && ipInCidr(msg.requestedIp, s.id, s.prefix)) return true;
      return true;
    });

    if (!scope) {
      return { messageType: 'DHCPNAK', xid: msg.xid, clientMac: mac, clientHostname: msg.clientHostname, error: 'No active DHCP scope available.' };
    }

    const leaseSeconds = scope.leaseUnlimited ? 365 * 86400 : Math.max(60, Math.round((scope.leaseDays ?? 8) * 86400));
    const expires = new Date(Date.now() + leaseSeconds * 1000).toISOString();
    const reservation = scope.reservations?.find(r => normalizeMac(r.mac) === mac);
    const leases = (scope.leases ??= []);

    let offeredIp: string | null = reservation?.ip ?? null;
    if (!offeredIp) {
      const existing = leases.find(l => normalizeMac(l.mac) === mac && isValidIpv4(l.ip));
      if (existing) offeredIp = existing.ip;
    }
    if (!offeredIp && msg.requestedIp && isValidIpv4(msg.requestedIp)) {
      const reqInt = ipv4ToUint32(msg.requestedIp);
      const startInt = ipv4ToUint32(scope.start);
      const endInt = ipv4ToUint32(scope.end);
      const taken = leases.some(l => l.ip === msg.requestedIp && normalizeMac(l.mac) !== mac);
      if (reqInt >= startInt && reqInt <= endInt && !isExcluded(reqInt, scope.exclusions) && !taken) {
        offeredIp = msg.requestedIp;
      }
    }
    if (!offeredIp) {
      const startInt = ipv4ToUint32(scope.start);
      const endInt = ipv4ToUint32(scope.end);
      const used = new Set(leases.map(l => l.ip));
      for (const r of scope.reservations ?? []) used.add(r.ip);
      for (let ipInt = startInt; ipInt <= endInt; ipInt += 1) {
        if (isExcluded(ipInt, scope.exclusions)) continue;
        const candidate = uint32ToIpv4(ipInt);
        if (!used.has(candidate)) {
          offeredIp = candidate;
          break;
        }
      }
    }

    if (!offeredIp) {
      return { messageType: 'DHCPNAK', xid: msg.xid, clientMac: mac, clientHostname: msg.clientHostname, error: 'DHCP scope address pool exhausted.' };
    }

    const routerOpt = pickOption<string | string[]>(scope, state, 3);
    const dnsOpt = pickOption<string | string[]>(scope, state, 6);
    const domainOpt = pickOption<string>(scope, state, 15);
    const gateway = Array.isArray(routerOpt) ? routerOpt[0] ?? null : typeof routerOpt === 'string' ? routerOpt : null;
    const dnsServers = Array.isArray(dnsOpt) ? [...dnsOpt] : typeof dnsOpt === 'string' ? [dnsOpt] : [];
    const domainName = typeof domainOpt === 'string' ? domainOpt : null;

    if (msg.messageType === 'DHCPDISCOVER') {
      return {
        messageType: 'DHCPOFFER',
        xid: msg.xid,
        clientMac: mac,
        clientHostname: msg.clientHostname,
        offeredIp,
        prefixLength: scope.prefix,
        gateway,
        dnsServers,
        domainName,
        leaseSeconds
      };
    }

    if (msg.messageType === 'DHCPREQUEST') {
      const idx = leases.findIndex(l => normalizeMac(l.mac) === mac || l.ip === offeredIp);
      const leaseRecord: DhcpLease = {
        ip: offeredIp,
        mac,
        hostname: msg.clientHostname,
        expires,
        type: reservation ? 'Reservation' : 'Active'
      };
      if (idx >= 0) leases[idx] = leaseRecord;
      else leases.push(leaseRecord);
      server.setExtensionState('os.dhcp', state);

      return {
        messageType: 'DHCPACK',
        xid: msg.xid,
        clientMac: mac,
        clientHostname: msg.clientHostname,
        offeredIp,
        prefixLength: scope.prefix,
        gateway,
        dnsServers,
        domainName,
        leaseSeconds
      };
    }

    return { messageType: 'DHCPNAK', xid: msg.xid, clientMac: mac, clientHostname: msg.clientHostname, error: 'Unsupported DHCP message type.' };
  }

  private async sendDhcpPacket(
    client: MachineKernel,
    server: MachineKernel,
    serverIp: string,
    payload: DhcpPacket,
    clientNicIp: string | null
  ) {
    // DISCOVER/REQUEST are broadcast on the client NIC's segment; the
    // server answers because it has a NIC on that segment, not because
    // the client routed a unicast packet to it. Firewall hooks on both
    // ends still apply (UDP 68 -> 67).
    const packet = {
      protocol: 'udp' as const,
      srcMachineId: client.id,
      srcIp: clientNicIp ?? '0.0.0.0',
      srcPort: DHCP_CLIENT_PORT,
      dstMachineId: server.id,
      dstIp: serverIp,
      dstPort: DHCP_SERVER_PORT,
      payload
    };
    const outDecision = client.net.evaluateOutbound(packet);
    if (!outDecision.allowed) {
      return { accepted: false as const, code: 'FIREWALL_BLOCKED' as const, error: outDecision.reason ?? 'Blocked by outbound firewall.' };
    }
    const inDecision = server.net.evaluateInbound(packet);
    if (!inDecision.allowed) {
      return { accepted: false as const, code: 'FIREWALL_BLOCKED' as const, error: inDecision.reason ?? 'Blocked by inbound firewall.' };
    }
    return server.ports.dispatch(packet, undefined, 'DHCPServer');
  }

  /**
   * Performs a real DORA (DISCOVER -> OFFER -> REQUEST -> ACK) exchange over VirtualNetwork UDP/67-68
   * from a client machine NIC to any running DHCP server on the same segment.
   */
  async requestLease(clientMachineId: string, interfaceId?: string): Promise<DhcpLeaseResult> {
    const client = this.world.getMachine(clientMachineId);
    if (!client) return { ok: false, code: 'MACHINE_OFF', message: `Client machine "${clientMachineId}" not found.` };
    if (client.powerState !== 'running') {
      return { ok: false, code: 'MACHINE_OFF', message: `Client machine "${clientMachineId}" is not running.` };
    }
    const nic = interfaceId
      ? client.net.listNics().find(n => n.id === interfaceId)
      : client.net.listNics()[0];
    if (!nic || !nic.enabled) {
      return { ok: false, code: 'INVALID_NIC', message: 'No enabled network adapter found for DHCP renewal.' };
    }

    const xid = this.xidCounter++;
    const servers = this.world.listMachines().filter(m =>
      m.powerState === 'running' &&
      m.net.listNics().some(n => n.enabled && n.segmentId === nic.segmentId && n.ip)
    );

    let lastFirewallError: string | null = null;
    for (const server of servers) {
      const serverNic = server.net.listNics().find(n => n.enabled && n.segmentId === nic.segmentId && n.ip);
      if (!serverNic?.ip) continue;

      const discover: DhcpPacket = {
        messageType: 'DHCPDISCOVER',
        xid,
        clientMac: nic.macAddress,
        clientHostname: client.identity.computerName
      };
      const offerDispatch = await this.sendDhcpPacket(client, server, serverNic.ip, discover, nic.ip);
      if (!offerDispatch.accepted) {
        if (offerDispatch.code === 'FIREWALL_BLOCKED') lastFirewallError = offerDispatch.error ?? 'Blocked by firewall.';
        continue;
      }
      const offer = offerDispatch.response as DhcpPacket | undefined;
      if (!offer || offer.messageType !== 'DHCPOFFER' || !offer.offeredIp) continue;

      const request: DhcpPacket = {
        messageType: 'DHCPREQUEST',
        xid,
        clientMac: nic.macAddress,
        clientHostname: client.identity.computerName,
        requestedIp: offer.offeredIp,
        serverIp: serverNic.ip
      };
      const ackDispatch = await this.sendDhcpPacket(client, server, serverNic.ip, request, nic.ip);
      if (!ackDispatch.accepted) continue;
      const ack = ackDispatch.response as DhcpPacket | undefined;
      if (!ack || ack.messageType !== 'DHCPACK' || !ack.offeredIp) continue;

      const prefixLength = ack.prefixLength ?? 24;
      const gateway = ack.gateway ?? null;
      const dnsServers = ack.dnsServers ?? [];
      const domainName = ack.domainName ?? null;
      const leaseSeconds = ack.leaseSeconds ?? 8 * 86400;

      const obtainedAt = new Date();
      client.net.configureNic(nic.id, {
        dhcp: true,
        ip: ack.offeredIp,
        prefixLength,
        gateway,
        dnsServers,
        searchSuffixes: domainName ? [domainName] : [],
        dhcpServer: serverNic.ip,
        leaseObtained: obtainedAt.toISOString(),
        leaseExpires: new Date(obtainedAt.getTime() + leaseSeconds * 1000).toISOString()
      });

      const serverState = this.getServerState(server);
      const scopeId = serverState?.scopes.find(s => s.active && ipInCidr(ack.offeredIp!, s.id, s.prefix))?.id ?? '';

      return {
        ok: true,
        serverMachineId: server.id,
        serverIp: serverNic.ip,
        scopeId,
        ip: ack.offeredIp,
        prefixLength,
        gateway,
        dnsServers,
        domainName,
        leaseSeconds,
        expiresAt: new Date(Date.now() + leaseSeconds * 1000).toISOString()
      };
    }

    // No lease: Windows falls back to Automatic Private IP Addressing
    // (169.254.0.0/16) on a DHCP interface instead of keeping a stale
    // lease. The address is derived from the MAC so it is stable.
    if (nic.dhcp) {
      const hex = nic.macAddress.replace(/[^0-9a-f]/gi, '');
      const third = 1 + (parseInt(hex.slice(-4), 16) % 254);
      const fourth = 1 + (parseInt(hex.slice(-2), 16) % 254);
      client.net.configureNic(nic.id, {
        dhcp: true,
        ip: `169.254.${third}.${fourth}`,
        prefixLength: 16,
        gateway: null,
        dnsServers: [],
        dhcpServer: null,
        leaseObtained: null,
        leaseExpires: null
      });
    }
    if (lastFirewallError) {
      return { ok: false, code: 'FIREWALL_BLOCKED', message: lastFirewallError };
    }
    return { ok: false, code: 'NO_DHCP_SERVER', message: 'Unable to contact your DHCP server. Request has timed out.' };
  }

  /**
   * Sends a DHCPRELEASE over VirtualNetwork UDP/67-68 and clears the leased IP from the client NIC.
   */
  async releaseLease(clientMachineId: string, interfaceId?: string): Promise<boolean> {
    const client = this.world.getMachine(clientMachineId);
    if (!client || client.powerState !== 'running') return false;
    const nic = interfaceId
      ? client.net.listNics().find(n => n.id === interfaceId)
      : client.net.listNics()[0];
    if (!nic) return false;

    const servers = this.world.listMachines().filter(m =>
      m.powerState === 'running' &&
      m.net.listNics().some(n => n.enabled && n.segmentId === nic.segmentId && n.ip)
    );
    for (const server of servers) {
      const serverNic = server.net.listNics().find(n => n.enabled && n.segmentId === nic.segmentId && n.ip);
      if (!serverNic?.ip) continue;
      await this.sendDhcpPacket(client, server, serverNic.ip, {
        messageType: 'DHCPRELEASE',
        xid: this.xidCounter++,
        clientMac: nic.macAddress,
        clientHostname: client.identity.computerName,
        requestedIp: nic.ip ?? undefined
      }, nic.ip);
    }
    client.net.configureNic(nic.id, {
      dhcp: true, ip: null, gateway: null, dnsServers: [],
      dhcpServer: null, leaseObtained: null, leaseExpires: null
    });
    return true;
  }
}
