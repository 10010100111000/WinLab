import { MachineClock } from './MachineClock';
import { MachineEventBus, type MachinePowerState } from './MachineEventBus';
import {
  MachineNetworkStack,
  type NetworkHookPlugin,
  type PersistedNetworkState
} from './MachineNetworkStack';
import { PortBindingTable } from './PortBindingTable';
import {
  ServiceManager,
  type PersistedServiceConfig,
  type ServicePluginDefinition
} from './ServiceManager';

export type MachineKind = 'windows-server' | 'windows-workstation' | 'linux-host';

export interface MachineIdentity {
  readonly computerName: string;
  readonly workgroup: string;
  readonly domain: string | null;
}

export interface RolePluginDefinition {
  readonly id: string;
  readonly aliases?: readonly string[];
  readonly displayName: string;
  readonly description?: string;
  readonly services?: readonly ServicePluginDefinition[];
  readonly networkHooks?: readonly NetworkHookPlugin[];
  readonly onInstall?: (machine: MachineKernel) => Promise<void> | void;
  readonly onUninstall?: (machine: MachineKernel) => Promise<void> | void;
}

export interface MachineInitOptions {
  readonly id: string;
  readonly displayName?: string;
  readonly kind: MachineKind;
  readonly osProfileId: string;
  readonly computerName: string;
  readonly workgroup?: string;
  readonly domain?: string | null;
}

/**
 * Durable configuration of a single Machine (saved to IndexedDB).
 * Volatile RAM state (powerState, port bindings, running service status,
 * ARP/DNS caches, LSASS sessions, Kerberos tickets, UI window state) is NEVER included.
 */
export interface MachineConfiguration {
  readonly id: string;
  readonly displayName: string;
  readonly kind: MachineKind;
  readonly osProfileId: string;
  readonly identity: MachineIdentity;
  readonly installedRoles: string[];
  readonly network: PersistedNetworkState;
  readonly services: Record<string, PersistedServiceConfig>;
  readonly extensions: Record<string, unknown>;
}

const NETBIOS_NAME_RE = /^(?!\d+$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,13}[A-Za-z0-9])?$/;

function normalizeComputerName(raw: string): string {
  const cleaned = raw.trim().split('.')[0].toUpperCase();
  if (!cleaned || cleaned.length > 15 || !NETBIOS_NAME_RE.test(cleaned)) {
    throw new Error(
      `Invalid computer name "${raw}". Must be 1-15 alphanumeric/hyphen characters and not all digits.`
    );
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

/**
 * Microkernel representing a single server/workstation/host in memory.
 * All capabilities (roles, services, ports, network hooks) attach via plugins.
 */
export class MachineKernel {
  readonly id: string;
  readonly displayName: string;
  readonly kind: MachineKind;
  readonly osProfileId: string;

  readonly events: MachineEventBus;
  readonly net: MachineNetworkStack;
  readonly ports: PortBindingTable;
  readonly services: ServiceManager;

  // Persistent state
  private identityState: MachineIdentity;
  private readonly installedRoleIds = new Set<string>();
  private readonly mountedRoles = new Map<string, RolePluginDefinition>();
  private readonly persistentExtensions = new Map<string, unknown>();

  // Volatile RAM state (wiped on shutdown)
  readonly clock = new MachineClock();
  private readonly pendingRequests = new Set<Promise<unknown>>();
  private bootCount = 0;
  private currentPowerState: MachinePowerState = 'stopped';
  private readonly volatileState = new Map<string, unknown>();

  constructor(options: MachineInitOptions) {
    if (!options.id.trim()) {
      throw new Error('MachineKernel requires a non-empty id.');
    }
    this.id = options.id;
    this.displayName = options.displayName ?? options.computerName;
    this.kind = options.kind;
    this.osProfileId = options.osProfileId;
    this.identityState = {
      computerName: normalizeComputerName(options.computerName),
      workgroup: normalizeWorkgroup(options.workgroup ?? 'WORKGROUP'),
      domain: options.domain ?? null
    };

    this.events = new MachineEventBus();
    this.ports = new PortBindingTable(this.id, this.events);
    this.net = new MachineNetworkStack(this.id, this.events);
    this.services = new ServiceManager(this.id, this.ports, this.events,
      <T>(key: string) => this.getExtensionState<T>(key));
  }

  get bootId(): number { return this.bootCount; }

  get powerState(): MachinePowerState {
    return this.currentPowerState;
  }

  get identity(): MachineIdentity {
    return { ...this.identityState };
  }

  // --- Identity Management (Persistent) ---

  setComputerName(computerName: string): MachineIdentity {
    const normalized = normalizeComputerName(computerName);
    if (this.identityState.computerName !== normalized) {
      this.identityState = { ...this.identityState, computerName: normalized };
      this.events.emit('identity:changed', { machineId: this.id, ...this.identityState });
      this.events.emit('persisted:dirty', { machineId: this.id, domain: 'identity' });
    }
    return this.identity;
  }

  setWorkgroup(workgroup: string): MachineIdentity {
    const normalized = normalizeWorkgroup(workgroup);
    if (this.identityState.domain !== null) {
      throw new Error(`Cannot change workgroup while machine "${this.id}" is joined to domain "${this.identityState.domain}".`);
    }
    if (this.identityState.workgroup !== normalized) {
      this.identityState = { ...this.identityState, workgroup: normalized };
      this.events.emit('identity:changed', { machineId: this.id, ...this.identityState });
      this.events.emit('persisted:dirty', { machineId: this.id, domain: 'identity' });
    }
    return this.identity;
  }

  setDomain(domain: string | null): MachineIdentity {
    const normalized = domain ? domain.trim().toLowerCase() : null;
    if (this.identityState.domain !== normalized) {
      this.identityState = { ...this.identityState, domain: normalized };
      this.events.emit('identity:changed', { machineId: this.id, ...this.identityState });
      this.events.emit('persisted:dirty', { machineId: this.id, domain: 'identity' });
    }
    return this.identity;
  }

  // --- Power Lifecycle ---

  // Stop accepting requests before draining this boot's in-flight operations.
  async runGuestRequest<T>(bootId: number, action: () => Promise<T>): Promise<T> {
    if (this.powerState !== 'running' || this.bootId !== bootId) {
      throw Object.assign(new Error('Machine runtime is no longer active.'), { code: 'RuntimeNotReady' });
    }
    const pending = Promise.resolve().then(action);
    this.pendingRequests.add(pending);
    try { return await pending; }
    finally { this.pendingRequests.delete(pending); }
  }

  async boot(): Promise<void> {
    if (this.currentPowerState === 'running') return;
    if (this.currentPowerState === 'booting' || this.currentPowerState === 'stopping') {
      throw new Error(`Machine "${this.id}" is currently "${this.currentPowerState}".`);
    }

    this.transitionPower('booting');
    try {
      await this.services.startAutoServices();
      this.bootCount += 1;
      this.transitionPower('running');
    } catch (err) {
      await this.stopServices();
      throw err;
    }
  }

  async shutdown(): Promise<void> {
    if (this.currentPowerState === 'stopped') return;
    if (this.currentPowerState !== 'running') {
      throw new Error(`Machine "${this.id}" is currently "${this.currentPowerState}".`);
    }

    this.transitionPower('stopping');
    await this.stopServices();
  }

  private async stopServices(): Promise<void> {
    try {
      await Promise.allSettled(this.pendingRequests);
      await this.services.stopAllServices();
    } finally {
      this.ports.clear();
      this.net.clearVolatileState();
      this.volatileState.clear();
      this.transitionPower('stopped');
      this.events.emit('volatile:cleared', { machineId: this.id });
    }
  }

  async reboot(): Promise<void> {
    await this.shutdown();
    await this.boot();
  }

  // --- Plugin Role Management ---

  async installRole(plugin: RolePluginDefinition): Promise<void> {
    const roleKey = plugin.id.trim().toLowerCase();
    if (!roleKey) {
      throw new Error('RolePluginDefinition requires a non-empty id.');
    }
    if (this.mountedRoles.has(roleKey)) {
      return;
    }

    const registeredServices: string[] = [];
    const registeredHooks: string[] = [];

    try {
      for (const hook of plugin.networkHooks ?? []) {
        this.net.registerHook(hook);
        registeredHooks.push(hook.id);
      }
      for (const svc of plugin.services ?? []) {
        this.services.register({ ...svc, roleId: svc.roleId ?? roleKey });
        registeredServices.push(svc.name);
      }
      if (plugin.onInstall) {
        await plugin.onInstall(this);
      }

      this.mountedRoles.set(roleKey, plugin);
      this.installedRoleIds.add(roleKey);

      // If machine is already running, auto-start newly installed 'auto' services
      if (this.currentPowerState === 'running') {
        for (const svcName of registeredServices) {
          const view = this.services.get(svcName);
          if (view && view.startupType === 'auto') {
            await this.services.start(svcName);
          }
        }
      }

      this.events.emit('roles:changed', { machineId: this.id, action: 'installed', roleId: roleKey });
      this.events.emit('persisted:dirty', { machineId: this.id, domain: 'roles' });
    } catch (err) {
      // Roll back partially mounted role
      for (const svcName of registeredServices) {
        await this.services.unregister(svcName);
      }
      for (const hookId of registeredHooks) {
        this.net.unregisterHook(hookId);
      }
      throw err;
    }
  }

  async uninstallRole(roleId: string): Promise<boolean> {
    const roleKey = roleId.trim().toLowerCase();
    const plugin = this.mountedRoles.get(roleKey);
    if (!plugin && !this.installedRoleIds.has(roleKey)) {
      return false;
    }

    if (plugin) {
      if (plugin.onUninstall) {
        await plugin.onUninstall(this);
      }
      for (const svc of plugin.services ?? []) {
        await this.services.unregister(svc.name);
      }
      for (const hook of plugin.networkHooks ?? []) {
        this.net.unregisterHook(hook.id);
      }
      this.mountedRoles.delete(roleKey);
    }

    this.installedRoleIds.delete(roleKey);
    this.events.emit('roles:changed', { machineId: this.id, action: 'uninstalled', roleId: roleKey });
    this.events.emit('persisted:dirty', { machineId: this.id, domain: 'roles' });
    return true;
  }

  hasRole(roleId: string): boolean {
    return this.installedRoleIds.has(roleId.trim().toLowerCase());
  }

  listRoleNames(): string[] {
    return [...new Set(this.listRoles().flatMap(id => [id, ...(this.mountedRoles.get(id)?.aliases ?? [])]))];
  }

  listRoles(): string[] {
    return [...this.installedRoleIds].sort();
  }

  // --- Volatile RAM Scratchpad (LSASS sessions, Kerberos tickets, SMB handles, UI window state) ---

  setVolatile<T>(key: string, value: T): void {
    this.volatileState.set(key, value);
  }

  getVolatile<T>(key: string): T | undefined {
    return this.volatileState.get(key) as T | undefined;
  }

  deleteVolatile(key: string): boolean {
    return this.volatileState.delete(key);
  }

  // --- Persistent Plugin Extension Slices (SAM, DNS zones, FS, Registry) ---

  setExtensionState<T>(key: string, value: T): void {
    this.persistentExtensions.set(key, structuredClone(value));
    this.events.emit('persisted:dirty', { machineId: this.id, domain: 'extensions' });
  }

  getExtensionState<T>(key: string): T | undefined {
    const val = this.persistentExtensions.get(key);
    return val === undefined ? undefined : (structuredClone(val) as T);
  }

  /** The sole mutable state for a machine-local plugin. Desktop compatibility views use copies. */
  getOrCreatePluginState<T>(key: string, initialize: () => T): T {
    if (!this.persistentExtensions.has(key)) this.setExtensionState(key, initialize());
    return this.persistentExtensions.get(key) as T;
  }

  markPluginStateDirty(): void {
    this.events.emit('persisted:dirty', { machineId: this.id, domain: 'extensions' });
  }

  // --- Durable configuration ---

  exportConfiguration(): MachineConfiguration {
    const extensions: Record<string, unknown> = {};
    for (const [key, val] of this.persistentExtensions.entries()) {
      extensions[key] = structuredClone(val);
    }
    return {
      id: this.id,
      displayName: this.displayName,
      kind: this.kind,
      osProfileId: this.osProfileId,
      identity: this.identity,
      installedRoles: this.listRoles(),
      network: this.net.exportPersistentState(),
      services: this.services.exportPersistentState(),
      extensions
    };
  }

  loadConfiguration(config: MachineConfiguration): void {
    if (config.id !== this.id) {
      throw new Error(`Configuration machine id "${config.id}" does not match "${this.id}".`);
    }
    this.identityState = {
      computerName: normalizeComputerName(config.identity.computerName),
      workgroup: normalizeWorkgroup(config.identity.workgroup),
      domain: config.identity.domain
    };
    this.installedRoleIds.clear();
    for (const roleId of config.installedRoles) {
      this.installedRoleIds.add(roleId.trim().toLowerCase());
    }
    this.net.importPersistentState(config.network);
    this.services.importPersistentState(config.services);
    this.persistentExtensions.clear();
    for (const [key, val] of Object.entries(config.extensions)) {
      // Pre-release local SAM and cached-domain-verifier slices have no
      // compatibility path: only the current SAM/SECURITY hive is authority.
      if (key === 'os.local' || key === 'os.domainLogonCache') continue;
      const value = structuredClone(val);
      if (key === 'os.settings' && value && typeof value === 'object' && 'adminPassword' in value) {
        delete value.adminPassword;
      }
      if (key === 'os.security' && value && typeof value === 'object') {
        // Account policy and user rights moved into the SECURITY hive;
        // a legacy guest copy is discarded, never migrated or read back.
        // Unrelated fixture flags in the slice are preserved.
        delete (value as Record<string, unknown>).policy;
        delete (value as Record<string, unknown>).userRights;
      }
      this.persistentExtensions.set(key, value);
    }
  }

  private transitionPower(next: MachinePowerState): void {
    const prev = this.currentPowerState;
    if (prev === next) return;
    this.currentPowerState = next;
    this.events.emit('power:changed', {
      machineId: this.id,
      from: prev,
      to: next
    });
  }
}
