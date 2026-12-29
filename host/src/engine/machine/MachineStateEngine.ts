import type { LabRecord, MachineId } from '../../types';
import type { LabRepository } from '../../storage/LabRepository';

export type MachineDomainRole =
  | 'StandaloneServer'
  | 'MemberServer'
  | 'PrimaryDomainController';

export type MachineServiceStatus = 'running' | 'stopped' | 'failed';

export interface MachineNicProjection {
  interfaceId: string;
  interfaceIndex: number;
  name: string;
  macAddress: string;
  enabled: boolean;
  dhcp: boolean;
  ip: string | null;
  prefixLength: number;
  gateway: string | null;
  dnsServers: string[];
  searchSuffixes: string[];
}

export interface MachineStateProjection {
  machineId: string;
  revision: number;
  computerName: string;
  workgroup: string;
  domain: string | null;
  netbiosName: string | null;
  domainRole: MachineDomainRole;
  domainId: string | null;
  domainControllerId: string | null;
  nics: MachineNicProjection[];
  installedRoles: string[];
  windowsServices: Record<string, MachineServiceStatus>;
}

export interface MachineStateChangeEvent {
  labId: string;
  machineId: string;
  projection: MachineStateProjection;
}

export type MachineStateChangeListener = (event: MachineStateChangeEvent) => void;

export interface ConfigureNicInput {
  interfaceId?: string;
  dhcp?: boolean;
  ip?: string | null;
  prefixLength?: number;
  gateway?: string | null;
  dnsServers?: string[];
  searchSuffixes?: string[];
  enabled?: boolean;
}

const NETBIOS_NAME_RE = /^(?!\d+$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,13}[A-Za-z0-9])?$/;
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

function normalizeComputerName(raw: string): string {
  const cleaned = raw.trim().split('.')[0].toUpperCase();
  if (!cleaned || cleaned.length > 15 || !NETBIOS_NAME_RE.test(cleaned)) {
    throw new Error(`Invalid computer name "${raw}". Must be 1-15 alphanumeric/hyphen characters and not all digits.`);
  }
  return cleaned;
}

function normalizeWorkgroup(raw: string): string {
  const cleaned = raw.trim().toUpperCase();
  if (!cleaned || cleaned.length > 15 || /[\\/:*?"<>|,]/.test(cleaned)) {
    throw new Error(`Invalid workgroup name "${raw}".`);
  }
  return cleaned;
}

function slug(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9._-]/g, '-').slice(0, 80) || 'machine';
}

function ensureCapabilityRecord(lab: LabRecord, machineId: MachineId, timestamp: number) {
  let caps = lab.runtimeState.machineCapabilities[machineId];
  if (!caps) {
    caps = {
      machineId,
      runtimeId: `host-${slug(machineId)}`,
      providerId: 'winlab',
      revision: 0,
      capturedAt: timestamp,
      installedRoles: [],
      windowsServices: {}
    };
    lab.runtimeState.machineCapabilities[machineId] = caps;
  }
  return caps;
}

/**
 * Derive the single-source-of-truth MachineStateProjection directly from a LabRecord.
 * Pure function: no side effects, no React/DOM dependencies.
 */
export function buildMachineProjection(lab: LabRecord, machineId: MachineId): MachineStateProjection {
  const definition = lab.blueprint.machines[machineId];
  const runtime = lab.runtimeState.machines[machineId];
  if (!definition || !runtime) {
    throw new Error(`Machine not found in Lab: ${machineId}`);
  }

  const activeDc = Object.values(lab.runtimeState.domainControllers).find(
    dc => dc.machineId === machineId && dc.promotionState === 'active'
  );
  const membership = runtime.domainMembership;

  let domainRole: MachineDomainRole = 'StandaloneServer';
  let domain: string | null = null;
  let netbiosName: string | null = null;
  let domainId: string | null = null;
  let domainControllerId: string | null = null;

  if (activeDc) {
    const domainRec = lab.runtimeState.domains[activeDc.domainId];
    domainRole = 'PrimaryDomainController';
    domainId = activeDc.domainId;
    domainControllerId = activeDc.id;
    domain = domainRec?.dnsName ?? null;
    netbiosName = domainRec?.netbiosName ?? null;
  } else if (membership && membership.phase === 'joined') {
    const domainRec = lab.runtimeState.domains[membership.domainId];
    domainRole = 'MemberServer';
    domainId = membership.domainId;
    domainControllerId = membership.domainControllerId;
    domain = domainRec?.dnsName ?? null;
    netbiosName = domainRec?.netbiosName ?? null;
  }

  const rawName = membership?.computerName || definition.displayName || machineId;
  const computerName = rawName.trim().split('.')[0].toUpperCase();
  const workgroup = (runtime.workgroup || 'WORKGROUP').trim().toUpperCase();

  const netConfig = lab.runtimeState.machineNetworks[machineId];
  const defaultRoute = netConfig?.routes.find(r => r.destination === '0.0.0.0/0');
  const nicDefs = Object.values(lab.blueprint.networkInterfaces)
    .filter(nic => nic.machineId === machineId)
    .sort((a, b) => a.id.localeCompare(b.id));

  const nics: MachineNicProjection[] = nicDefs.map((def, idx) => {
    const state = netConfig?.interfaces[def.id];
    const primaryAddr = state?.addresses[0];
    const routeInterfaceId = defaultRoute?.interface?.kind === 'machine-nic' ? defaultRoute.interface.interfaceId : null;
    const gateway =
      defaultRoute && (!routeInterfaceId || routeInterfaceId === def.id)
        ? (defaultRoute.nextHop ?? null)
        : null;
    return {
      interfaceId: def.id,
      interfaceIndex: state?.interfaceIndex ?? (idx + 1),
      name: def.name || 'Ethernet',
      macAddress: def.macAddress,
      enabled: state ? state.adminState === 'up' : def.enabledByDefault,
      dhcp: state ? state.dhcp.enabled : !primaryAddr,
      ip: primaryAddr?.address ?? null,
      prefixLength: primaryAddr?.prefixLength ?? 24,
      gateway,
      dnsServers: state ? [...state.dnsServers] : [],
      searchSuffixes: state ? [...state.searchSuffixes] : []
    };
  });

  const caps = lab.runtimeState.machineCapabilities[machineId];
  const installedRoles = caps ? [...caps.installedRoles] : [];
  const windowsServices: Record<string, MachineServiceStatus> = caps
    ? { ...caps.windowsServices }
    : {};

  // Active DC authoritative NTDS service state overrides stale capability cache if present
  if (activeDc && activeDc.ntdsServiceState) {
    windowsServices.NTDS = activeDc.ntdsServiceState === 'running' ? 'running' : 'stopped';
  }

  return {
    machineId,
    revision: runtime.revision,
    computerName,
    workgroup,
    domain,
    netbiosName,
    domainRole,
    domainId,
    domainControllerId,
    nics,
    installedRoles,
    windowsServices
  };
}

/**
 * Authoritative Host service for per-machine identity, roles, services, and network state.
 * Used identically by Guest commands, Host provisioning, and Host UI so all layers
 * observe the exact same single source of truth.
 */
export class MachineStateEngine {
  private readonly listeners = new Set<MachineStateChangeListener>();

  constructor(
    private readonly repository: LabRepository,
    private readonly now: () => number = () => Date.now()
  ) {}

  onChange(listener: MachineStateChangeListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private emit(labId: string, machineId: string, projection: MachineStateProjection): void {
    for (const listener of this.listeners) {
      try {
        listener({ labId, machineId, projection });
      } catch {
        // Isolate subscriber errors so one adapter failure never breaks engine mutations
      }
    }
  }

  async getProjection(labId: string, machineId: MachineId): Promise<MachineStateProjection> {
    const lab = await this.repository.getLab(labId);
    return buildMachineProjection(lab, machineId);
  }

  /**
   * Re-read the authoritative projection from LabRepository and notify mounted runtimes.
   * Call this after external Host engines (e.g. DirectoryEngine dc.promote, DomainJoinEngine)
   * mutate a machine's domain membership or DC status.
   */
  async notifyChanged(labId: string, machineId: MachineId): Promise<MachineStateProjection> {
    const projection = await this.getProjection(labId, machineId);
    this.emit(labId, machineId, projection);
    return projection;
  }

  async renameComputer(labId: string, machineId: MachineId, newName: string): Promise<MachineStateProjection> {
    const normalized = normalizeComputerName(newName);
    const projection = await this.repository.mutateLab(labId, lab => {
      const def = lab.blueprint.machines[machineId];
      const runtime = lab.runtimeState.machines[machineId];
      if (!def || !runtime) throw new Error(`Machine not found in Lab: ${machineId}`);

      const isActiveDc = Object.values(lab.runtimeState.domainControllers).some(
        dc => dc.machineId === machineId && dc.promotionState === 'active'
      );
      if (isActiveDc) {
        throw new Error('Cannot rename an active Domain Controller directly.');
      }

      def.displayName = normalized;
      if (runtime.domainMembership) {
        runtime.domainMembership.computerName = normalized;
      }
      runtime.revision += 1;
      lab.metadata.runtimeRevision += 1;
      return { value: buildMachineProjection(lab, machineId), changed: true };
    });
    this.emit(labId, machineId, projection);
    return projection;
  }

  async setWorkgroup(labId: string, machineId: MachineId, workgroup: string): Promise<MachineStateProjection> {
    const normalized = normalizeWorkgroup(workgroup);
    const projection = await this.repository.mutateLab(labId, lab => {
      const runtime = lab.runtimeState.machines[machineId];
      if (!runtime) throw new Error(`Machine not found in Lab: ${machineId}`);

      const isActiveDc = Object.values(lab.runtimeState.domainControllers).some(
        dc => dc.machineId === machineId && dc.promotionState === 'active'
      );
      if (isActiveDc) {
        throw new Error('The domain membership of a Domain Controller cannot be changed.');
      }
      if (runtime.domainMembership?.phase === 'joined') {
        throw new Error('Leave the Active Directory domain before changing workgroup.');
      }

      runtime.workgroup = normalized;
      runtime.revision += 1;
      lab.metadata.runtimeRevision += 1;
      return { value: buildMachineProjection(lab, machineId), changed: true };
    });
    this.emit(labId, machineId, projection);
    return projection;
  }

  async installRoles(labId: string, machineId: MachineId, roleIds: string[]): Promise<MachineStateProjection> {
    const cleaned = [...new Set(roleIds.map(r => r.trim()).filter(Boolean))];
    const projection = await this.repository.mutateLab(labId, lab => {
      const runtime = lab.runtimeState.machines[machineId];
      if (!runtime) throw new Error(`Machine not found in Lab: ${machineId}`);
      const timestamp = this.now();
      const caps = ensureCapabilityRecord(lab, machineId, timestamp);
      const roleSet = new Set(caps.installedRoles);
      let changed = false;
      for (const role of cleaned) {
        if (!roleSet.has(role)) {
          roleSet.add(role);
          changed = true;
        }
      }
      if (changed) {
        caps.installedRoles = [...roleSet];
        caps.revision += 1;
        caps.capturedAt = timestamp;
        runtime.revision += 1;
        lab.metadata.runtimeRevision += 1;
      }
      return { value: buildMachineProjection(lab, machineId), changed };
    });
    this.emit(labId, machineId, projection);
    return projection;
  }

  async uninstallRoles(labId: string, machineId: MachineId, roleIds: string[]): Promise<MachineStateProjection> {
    const toRemove = new Set(roleIds.map(r => r.trim()).filter(Boolean));
    const projection = await this.repository.mutateLab(labId, lab => {
      const runtime = lab.runtimeState.machines[machineId];
      if (!runtime) throw new Error(`Machine not found in Lab: ${machineId}`);

      const isActiveDc = Object.values(lab.runtimeState.domainControllers).some(
        dc => dc.machineId === machineId && dc.promotionState === 'active'
      );
      if (isActiveDc && toRemove.has('AD-Domain-Services')) {
        throw new Error('Active Directory Domain Services cannot be removed from an active Domain Controller.');
      }

      const timestamp = this.now();
      const caps = ensureCapabilityRecord(lab, machineId, timestamp);
      const next = caps.installedRoles.filter(r => !toRemove.has(r));
      const changed = next.length !== caps.installedRoles.length;
      if (changed) {
        caps.installedRoles = next;
        caps.revision += 1;
        caps.capturedAt = timestamp;
        runtime.revision += 1;
        lab.metadata.runtimeRevision += 1;
      }
      return { value: buildMachineProjection(lab, machineId), changed };
    });
    this.emit(labId, machineId, projection);
    return projection;
  }

  async setServiceState(
    labId: string,
    machineId: MachineId,
    serviceName: string,
    status: MachineServiceStatus
  ): Promise<MachineStateProjection> {
    const trimmed = serviceName.trim();
    if (!trimmed) throw new Error('Service name is required.');
    const projection = await this.repository.mutateLab(labId, lab => {
      const runtime = lab.runtimeState.machines[machineId];
      if (!runtime) throw new Error(`Machine not found in Lab: ${machineId}`);
      const timestamp = this.now();
      const caps = ensureCapabilityRecord(lab, machineId, timestamp);
      const prev = caps.windowsServices[trimmed];
      const changed = prev !== status;
      caps.windowsServices[trimmed] = status;

      // Keep active Domain Controller NTDS service state consistent with capability facts
      if (trimmed.toLowerCase() === 'ntds') {
        for (const dc of Object.values(lab.runtimeState.domainControllers)) {
          if (dc.machineId === machineId && dc.promotionState === 'active') {
            dc.ntdsServiceState = status === 'running' ? 'running' : 'stopped';
          }
        }
      }

      if (changed) {
        caps.revision += 1;
        caps.capturedAt = timestamp;
        runtime.revision += 1;
        lab.metadata.runtimeRevision += 1;
      }
      return { value: buildMachineProjection(lab, machineId), changed };
    });
    this.emit(labId, machineId, projection);
    return projection;
  }

  async configureNic(
    labId: string,
    machineId: MachineId,
    input: ConfigureNicInput
  ): Promise<MachineStateProjection> {
    if (input.ip != null && input.ip !== '' && !IPV4_RE.test(input.ip)) {
      throw new Error(`Invalid IPv4 address: ${input.ip}`);
    }
    if (input.gateway != null && input.gateway !== '' && !IPV4_RE.test(input.gateway)) {
      throw new Error(`Invalid gateway IPv4 address: ${input.gateway}`);
    }
    if (input.dnsServers) {
      for (const dns of input.dnsServers) {
        if (!IPV4_RE.test(dns)) throw new Error(`Invalid DNS server IPv4 address: ${dns}`);
      }
    }

    const projection = await this.repository.mutateLab(labId, lab => {
      const runtime = lab.runtimeState.machines[machineId];
      const net = lab.runtimeState.machineNetworks[machineId];
      if (!runtime || !net) throw new Error(`Machine network not found in Lab: ${machineId}`);

      const targetId = input.interfaceId || Object.keys(net.interfaces)[0];
      const nic = targetId ? net.interfaces[targetId] : undefined;
      if (!nic) throw new Error(`Network interface not found: ${targetId || '(default)'}`);

      if (typeof input.enabled === 'boolean') {
        nic.adminState = input.enabled ? 'up' : 'down';
      }
      if (input.dhcp === true) {
        nic.dhcp = { enabled: true, state: 'discovering' };
        nic.addresses = [];
      } else if (input.ip !== undefined) {
        nic.dhcp = { enabled: false, state: 'disabled' };
        nic.addresses = input.ip
          ? [{ address: input.ip, prefixLength: input.prefixLength ?? 24, origin: 'static' }]
          : [];
      }
      if (input.dnsServers !== undefined) {
        nic.dnsServers = [...input.dnsServers];
      }
      if (input.searchSuffixes !== undefined) {
        nic.searchSuffixes = [...input.searchSuffixes];
      }
      if (input.gateway !== undefined) {
        net.routes = net.routes.filter(r => r.destination !== '0.0.0.0/0');
        if (input.gateway) {
          net.routes.push({
            id: `route-default-${slug(targetId)}`,
            destination: '0.0.0.0/0',
            nextHop: input.gateway,
            interface: { kind: 'machine-nic', interfaceId: targetId },
            metric: 10,
            origin: 'static'
          });
        }
      }

      runtime.revision += 1;
      lab.runtimeState.networkRevision += 1;
      lab.metadata.runtimeRevision += 1;
      return { value: buildMachineProjection(lab, machineId), changed: true };
    });
    this.emit(labId, machineId, projection);
    return projection;
  }
}
