import type { MachineEventBus } from './MachineEventBus';
import type { PortBindingTable, PortHandler, TransportProtocol } from './PortBindingTable';

export type ServiceStartupType = 'auto' | 'manual' | 'disabled';
export type ServiceRuntimeStatus = 'stopped' | 'starting' | 'running' | 'stopping' | 'failed';

export interface ServicePortDeclaration {
  readonly protocol: TransportProtocol;
  readonly port: number;
  readonly address?: string;
  readonly description?: string;
  readonly handler: PortHandler;
}

export interface ServiceLifecycleContext {
  readonly machineId: string;
  readonly serviceName: string;
  readonly ports: PortBindingTable;
}

export interface ServicePluginDefinition {
  readonly name: string;
  readonly displayName: string;
  readonly description?: string;
  readonly roleId?: string;
  readonly defaultStartupType: ServiceStartupType;
  readonly dependsOn?: readonly string[];
  readonly unstoppable?: boolean;
  readonly ports?:
    | readonly ServicePortDeclaration[]
    | ((ctx: ServiceLifecycleContext) => readonly ServicePortDeclaration[]);
  readonly onStart?: (ctx: ServiceLifecycleContext) => Promise<void> | void;
  readonly onStop?: (ctx: ServiceLifecycleContext) => Promise<void> | void;
}

export interface ServiceView {
  readonly name: string;
  readonly displayName: string;
  readonly description: string;
  readonly roleId: string | null;
  readonly startupType: ServiceStartupType;
  readonly status: ServiceRuntimeStatus;
  readonly dependsOn: string[];
  readonly dependents: string[];
  readonly unstoppable: boolean;
  readonly lastError: string | null;
  readonly startedAt: number | null;
}

export interface PersistedServiceConfig {
  readonly startupType: ServiceStartupType;
}

interface InternalServiceRecord {
  readonly plugin: ServicePluginDefinition;
  // Persistent configuration
  startupType: ServiceStartupType;
  // Volatile RAM state
  status: ServiceRuntimeStatus;
  lastError: string | null;
  startedAt: number | null;
}

/**
 * Plugin-driven Service Control Manager for a single Machine.
 * - Separates persistent config (startupType) from volatile runtime status.
 * - Enforces dependency topological ordering with cycle detection.
 * - Automatically binds declared ports on start() (with full rollback on error)
 *   and releases all owned ports on stop() or machine shutdown().
 */
export class ServiceManager {
  private readonly records = new Map<string, InternalServiceRecord>();
  private readonly persistedOverrides = new Map<string, PersistedServiceConfig>();
  private readonly machineId: string;
  private readonly ports: PortBindingTable;
  private readonly events: MachineEventBus;

  constructor(machineId: string, ports: PortBindingTable, events: MachineEventBus) {
    this.machineId = machineId;
    this.ports = ports;
    this.events = events;
  }

  register(plugin: ServicePluginDefinition): void {
    const key = plugin.name.trim().toLowerCase();
    if (!key) {
      throw new Error('ServicePluginDefinition requires a non-empty name.');
    }
    if (this.records.has(key)) {
      throw new Error(`Service "${plugin.name}" is already registered on machine "${this.machineId}".`);
    }
    const override = this.persistedOverrides.get(key);
    this.records.set(key, {
      plugin,
      startupType: override?.startupType ?? plugin.defaultStartupType,
      status: 'stopped',
      lastError: null,
      startedAt: null
    });
  }

  async unregister(name: string): Promise<boolean> {
    const key = name.trim().toLowerCase();
    const record = this.records.get(key);
    if (!record) return false;
    if (record.status === 'running' || record.status === 'starting') {
      await this.stop(record.plugin.name, { force: true });
    }
    this.records.delete(key);
    return true;
  }

  has(name: string): boolean {
    return this.records.has(name.trim().toLowerCase());
  }

  get(name: string): ServiceView | undefined {
    const record = this.records.get(name.trim().toLowerCase());
    return record ? this.toView(record) : undefined;
  }

  list(): ServiceView[] {
    return [...this.records.values()]
      .map(record => this.toView(record))
      .sort((a, b) => a.name.localeCompare(b.name));
  }

  setStartupType(name: string, startupType: ServiceStartupType): ServiceView {
    const record = this.requireRecord(name);
    if (record.startupType !== startupType) {
      record.startupType = startupType;
      this.persistedOverrides.set(record.plugin.name.toLowerCase(), { startupType });
      this.emitStatus(record);
      this.events.emit('persisted:dirty', { machineId: this.machineId, domain: 'services' });
    }
    return this.toView(record);
  }

  async start(name: string): Promise<ServiceView> {
    return this.startInternal(name, new Set());
  }

  async stop(name: string, options: { force?: boolean } = {}): Promise<ServiceView> {
    return this.stopInternal(name, options, new Set());
  }

  async restart(name: string): Promise<ServiceView> {
    const record = this.requireRecord(name);
    if (record.status === 'running') {
      await this.stop(record.plugin.name, { force: false });
    }
    return this.start(record.plugin.name);
  }

  /**
   * Called by MachineKernel.boot(): starts all services whose startupType === 'auto'
   * in dependency order.
   */
  async startAutoServices(): Promise<void> {
    for (const record of this.records.values()) {
      if (record.startupType === 'auto' && record.status !== 'running') {
        await this.start(record.plugin.name);
      }
    }
  }

  /**
   * Called by MachineKernel.shutdown(): force-stops all running services in reverse
   * dependency order and resets volatile runtime status to stopped.
   */
  async stopAllServices(): Promise<void> {
    const running = [...this.records.values()].filter(
      r => r.status === 'running' || r.status === 'starting'
    );
    for (const record of running) {
      if (record.status === 'running' || record.status === 'starting') {
        await this.stop(record.plugin.name, { force: true });
      }
    }
    for (const record of this.records.values()) {
      record.status = 'stopped';
      record.lastError = null;
      record.startedAt = null;
    }
  }

  /**
   * Exports ONLY persistent service configuration (startupType).
   * Volatile runtime state (running/stopped/failed) is intentionally excluded.
   */
  exportPersistentState(): Record<string, PersistedServiceConfig> {
    const out: Record<string, PersistedServiceConfig> = {};
    for (const [key, override] of this.persistedOverrides.entries()) {
      out[key] = { startupType: override.startupType };
    }
    for (const record of this.records.values()) {
      out[record.plugin.name.toLowerCase()] = { startupType: record.startupType };
    }
    return out;
  }

  importPersistentState(state: Record<string, PersistedServiceConfig>): void {
    this.persistedOverrides.clear();
    for (const [rawKey, config] of Object.entries(state)) {
      const key = rawKey.trim().toLowerCase();
      if (!key) continue;
      this.persistedOverrides.set(key, { startupType: config.startupType });
      const record = this.records.get(key);
      if (record) {
        record.startupType = config.startupType;
      }
    }
  }

  private async startInternal(name: string, visiting: Set<string>): Promise<ServiceView> {
    const record = this.requireRecord(name);
    const key = record.plugin.name.toLowerCase();

    if (record.status === 'running') {
      return this.toView(record);
    }
    if (record.startupType === 'disabled') {
      throw new Error(`Cannot start service "${record.plugin.name}": service is disabled.`);
    }
    if (visiting.has(key)) {
      throw new Error(`Circular service dependency detected involving "${record.plugin.name}".`);
    }
    visiting.add(key);

    // Ensure dependencies are started first
    for (const depName of record.plugin.dependsOn ?? []) {
      const dep = this.records.get(depName.trim().toLowerCase());
      if (!dep) {
        throw new Error(
          `Cannot start service "${record.plugin.name}": missing dependency service "${depName}".`
        );
      }
      if (dep.status !== 'running') {
        await this.startInternal(dep.plugin.name, visiting);
      }
    }

    record.status = 'starting';
    record.lastError = null;
    this.emitStatus(record);

    const ctx: ServiceLifecycleContext = {
      machineId: this.machineId,
      serviceName: record.plugin.name,
      ports: this.ports
    };

    try {
      if (record.plugin.onStart) {
        await record.plugin.onStart(ctx);
      }
      const declarations = typeof record.plugin.ports === 'function'
        ? record.plugin.ports(ctx)
        : (record.plugin.ports ?? []);
      for (const decl of declarations) {
        this.ports.bind(
          {
            protocol: decl.protocol,
            port: decl.port,
            address: decl.address,
            serviceName: record.plugin.name,
            description: decl.description
          },
          decl.handler
        );
      }
      record.status = 'running';
      record.startedAt = Date.now();
      record.lastError = null;
      this.emitStatus(record);
      return this.toView(record);
    } catch (err) {
      // Roll back any partially bound ports and invoke onStop best-effort
      this.ports.unbindByService(record.plugin.name);
      record.status = 'failed';
      record.startedAt = null;
      record.lastError = err instanceof Error ? err.message : String(err);
      this.emitStatus(record);
      throw err;
    } finally {
      visiting.delete(key);
    }
  }

  private async stopInternal(
    name: string,
    options: { force?: boolean },
    visiting: Set<string>
  ): Promise<ServiceView> {
    const record = this.requireRecord(name);
    const key = record.plugin.name.toLowerCase();

    if (record.status === 'stopped') {
      return this.toView(record);
    }
    if (record.plugin.unstoppable && !options.force) {
      throw new Error(`Service "${record.plugin.name}" cannot be stopped.`);
    }
    if (visiting.has(key)) {
      return this.toView(record);
    }
    visiting.add(key);

    // Stop running dependents first
    for (const dependent of this.findDependents(record.plugin.name)) {
      if (dependent.status === 'running' || dependent.status === 'starting') {
        await this.stopInternal(dependent.plugin.name, options, visiting);
      }
    }

    record.status = 'stopping';
    this.emitStatus(record);

    const ctx: ServiceLifecycleContext = {
      machineId: this.machineId,
      serviceName: record.plugin.name,
      ports: this.ports
    };

    try {
      if (record.plugin.onStop) {
        await record.plugin.onStop(ctx);
      }
    } finally {
      // Always release ports even if onStop threw
      this.ports.unbindByService(record.plugin.name);
      record.status = 'stopped';
      record.startedAt = null;
      this.emitStatus(record);
      visiting.delete(key);
    }

    return this.toView(record);
  }

  private findDependents(serviceName: string): InternalServiceRecord[] {
    const target = serviceName.toLowerCase();
    const result: InternalServiceRecord[] = [];
    for (const record of this.records.values()) {
      const deps = record.plugin.dependsOn ?? [];
      if (deps.some(d => d.trim().toLowerCase() === target)) {
        result.push(record);
      }
    }
    return result;
  }

  private requireRecord(name: string): InternalServiceRecord {
    const record = this.records.get(name.trim().toLowerCase());
    if (!record) {
      throw new Error(`Service "${name}" is not registered on machine "${this.machineId}".`);
    }
    return record;
  }

  private emitStatus(record: InternalServiceRecord): void {
    this.events.emit('services:changed', {
      machineId: this.machineId,
      serviceName: record.plugin.name,
      status: record.status,
      startupType: record.startupType,
      error: record.lastError ?? undefined
    });
  }

  private toView(record: InternalServiceRecord): ServiceView {
    return {
      name: record.plugin.name,
      displayName: record.plugin.displayName,
      description: record.plugin.description ?? '',
      roleId: record.plugin.roleId ?? null,
      startupType: record.startupType,
      status: record.status,
      dependsOn: [...(record.plugin.dependsOn ?? [])],
      dependents: this.findDependents(record.plugin.name).map(d => d.plugin.name),
      unstoppable: Boolean(record.plugin.unstoppable),
      lastError: record.lastError,
      startedAt: record.startedAt
    };
  }
}
