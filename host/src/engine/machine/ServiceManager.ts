import type { MachineEventBus } from './MachineEventBus';
import type { PortBindingTable, PortHandler, TransportProtocol } from './PortBindingTable';
import { srmAccessCheck, subjectFromSids } from '../security/SecurityReferenceMonitor';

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
  /** Read a machine extension domain (e.g. a teaching service's
   *  configured bind address) without coupling plugins to the kernel. */
  readonly extensionState?: <T>(key: string) => T | undefined;
}

export type ServiceRight = 'queryStatus' | 'queryConfig' | 'start' | 'stop' | 'changeConfig' | 'readSecurity';
export interface ServiceAce { readonly sid: string; readonly type: 'allow' | 'deny'; readonly rights: readonly ServiceRight[] }
/** Caller token facts from the host-issued projection: group
 *  attributes and integrity ride along so the SRM sees deny-only and
 *  disabled groups exactly as the token carries them. */
export interface ServiceCaller {
  readonly principalSid?: string;
  readonly tokenSids: readonly string[];
  readonly denyOnlySids?: readonly string[];
  readonly groups?: readonly { sid: string; attributes: number }[];
  readonly integrityRid?: number;
}
export class ServiceError extends Error {
  constructor(readonly code: number, message: string) { super(message); this.name = 'ServiceError'; }
}
export const DEFAULT_SERVICE_DACL: readonly ServiceAce[] = [
  { sid: 'S-1-5-18', type: 'allow', rights: ['queryStatus','queryConfig','start','stop','changeConfig','readSecurity'] },
  { sid: 'S-1-5-32-544', type: 'allow', rights: ['queryStatus','queryConfig','start','stop','changeConfig','readSecurity'] },
  { sid: 'S-1-5-32-545', type: 'allow', rights: ['queryStatus','queryConfig','readSecurity'] },
  { sid: 'S-1-5-11', type: 'allow', rights: ['queryStatus','queryConfig','readSecurity'] }
];

export interface ServicePluginDefinition {
  readonly name: string;
  readonly displayName: string;
  readonly description?: string;
  readonly roleId?: string;
  readonly defaultStartupType: ServiceStartupType;
  readonly delayedAutoStart?: boolean;
  readonly logonAccount?: string;
  readonly binaryPath?: string;
  readonly serviceType?: 'own' | 'share';
  readonly securityDescriptor?: readonly ServiceAce[];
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
  readonly delayedAutoStart: boolean;
  readonly logonAccount: string;
  readonly binaryPath: string;
  readonly serviceType: 'own' | 'share';
  readonly securityDescriptor: ServiceAce[];
  readonly status: ServiceRuntimeStatus;
  readonly dependsOn: string[];
  readonly dependents: string[];
  readonly unstoppable: boolean;
  readonly lastError: string | null;
  readonly startedAt: number | null;
}

export interface PersistedServiceConfig {
  readonly startupType: ServiceStartupType;
  readonly delayedAutoStart?: boolean;
}
export interface ServiceAuditEntry {
  readonly action: string; readonly serviceName: string; readonly ok: boolean;
  readonly code?: number; readonly callerSids?: string[];
  /** Config target (startup type) for 'config' entries. */
  readonly detail?: string;
}

interface InternalServiceRecord {
  readonly plugin: ServicePluginDefinition;
  // Persistent configuration
  startupType: ServiceStartupType;
  delayedAutoStart: boolean;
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
  private readonly auditLog: ServiceAuditEntry[] = [];
  private readonly machineId: string;
  private readonly ports: PortBindingTable;
  private readonly events: MachineEventBus;

  private readonly extensionStateReader?: <T>(key: string) => T | undefined;

  constructor(machineId: string, ports: PortBindingTable, events: MachineEventBus,
    extensionStateReader?: <T>(key: string) => T | undefined) {
    this.machineId = machineId;
    this.ports = ports;
    this.extensionStateReader = extensionStateReader;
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
      delayedAutoStart: override?.delayedAutoStart ?? plugin.delayedAutoStart ?? false,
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

  setStartupType(name: string, startupType: ServiceStartupType,
    options: { delayedAutoStart?: boolean; caller?: ServiceCaller } = {}): ServiceView {
    const record = this.requireRecord(name);
    this.authorize(record, 'changeConfig', options.caller, 'config');
    const delayed = startupType === 'auto' ? (options.delayedAutoStart ?? record.delayedAutoStart) : false;
    if (record.startupType !== startupType || record.delayedAutoStart !== delayed) {
      record.startupType = startupType;
      record.delayedAutoStart = delayed;
      this.persistedOverrides.set(record.plugin.name.toLowerCase(), { startupType, delayedAutoStart: delayed });
      this.audit('config', record, true, undefined, options.caller,
        delayed ? 'auto-delayed' : startupType);
      this.emitStatus(record);
      this.events.emit('persisted:dirty', { machineId: this.machineId, domain: 'services' });
    }
    return this.toView(record);
  }

  /** Service-object checkpoint of the host SRM (M6): deny-only and
   *  disabled groups, canonical ACE order and mandatory integrity
   *  NoWriteUp (a Low token cannot start/stop/reconfigure a service)
   *  are the SRM's semantics. No caller means SCM/system internal. */
  accessCheck(name: string, right: ServiceRight, caller?: ServiceCaller): boolean {
    const record = this.requireRecord(name);
    if (!caller) return true;
    const bits: Record<ServiceRight, number> = {
      queryStatus: 0x0004, queryConfig: 0x0001, start: 0x0010,
      stop: 0x0020, changeConfig: 0x0002, readSecurity: 0x00020000
    };
    const denyOnly = new Set((caller.denyOnlySids ?? []).map(x => x.toUpperCase()));
    const subject = subjectFromSids({
      userSid: caller.principalSid ?? caller.tokenSids[0] ?? '',
      groups: caller.groups,
      enabledSids: caller.groups ? undefined
        : caller.tokenSids.filter(sid => !denyOnly.has(sid.toUpperCase())),
      denyOnlySids: caller.groups ? undefined : caller.denyOnlySids,
      integrityRid: caller.integrityRid
    });
    const dacl = record.plugin.securityDescriptor ?? DEFAULT_SERVICE_DACL;
    return srmAccessCheck(subject, {
      ownerSid: null,
      dacl: dacl.map(ace => ({ sid: ace.sid, type: ace.type,
        mask: ace.rights.reduce((mask, r) => mask | bits[r], 0) }))
    }, bits[right], {
      ownerImplicitMask: 0,
      writeClassMask: bits.start | bits.stop | bits.changeConfig,
      readClassMask: bits.queryStatus | bits.queryConfig,
      executeClassMask: 0
    }).granted;
  }

  auditEntries(): ServiceAuditEntry[] { return this.auditLog.map(e => ({ ...e })); }

  private authorize(record: InternalServiceRecord, right: ServiceRight,
    caller: ServiceCaller | undefined, action: string): void {
    if (this.accessCheck(record.plugin.name, right, caller)) return;
    this.audit(action, record, false, 5, caller);
    throw new ServiceError(5, `Access is denied.`);
  }

  private audit(action: string, record: InternalServiceRecord, ok: boolean,
    code?: number, caller?: ServiceCaller, detail?: string): void {
    this.auditLog.push({ action, serviceName: record.plugin.name, ok, code, detail,
      callerSids: caller ? [...caller.tokenSids] : undefined });
    if (this.auditLog.length > 200) this.auditLog.splice(0, this.auditLog.length - 200);
  }

  async start(name: string, options: { caller?: ServiceCaller } = {}): Promise<ServiceView> {
    return this.startInternal(name, new Set(), options.caller);
  }

  async stop(name: string, options: { force?: boolean; caller?: ServiceCaller } = {}): Promise<ServiceView> {
    return this.stopInternal(name, options, new Set());
  }

  async restart(name: string, options: { force?: boolean; caller?: ServiceCaller } = {}): Promise<ServiceView> {
    const record = this.requireRecord(name);
    if (record.status === 'running') {
      await this.stop(record.plugin.name, { force: options.force, caller: options.caller });
    }
    return this.start(record.plugin.name, { caller: options.caller });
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
      out[key] = { startupType: override.startupType, delayedAutoStart: override.delayedAutoStart };
    }
    for (const record of this.records.values()) {
      out[record.plugin.name.toLowerCase()] = { startupType: record.startupType, delayedAutoStart: record.delayedAutoStart };
    }
    return out;
  }

  importPersistentState(state: Record<string, PersistedServiceConfig>): void {
    this.persistedOverrides.clear();
    for (const [rawKey, config] of Object.entries(state)) {
      const key = rawKey.trim().toLowerCase();
      if (!key) continue;
      this.persistedOverrides.set(key, { startupType: config.startupType, delayedAutoStart: config.delayedAutoStart });
      const record = this.records.get(key);
      if (record) {
        record.startupType = config.startupType;
        record.delayedAutoStart = config.delayedAutoStart ?? record.delayedAutoStart;
      }
    }
  }

  private async startInternal(name: string, visiting: Set<string>, caller?: ServiceCaller): Promise<ServiceView> {
    const record = this.requireRecord(name);
    const key = record.plugin.name.toLowerCase();

    if (record.status === 'running') {
      return this.toView(record);
    }
    this.authorize(record, 'start', caller, 'start');
    if (record.startupType === 'disabled') {
      this.audit('start', record, false, 1058, caller);
      throw new ServiceError(1058,
        `1058: The service cannot be started, either because it is disabled or because it has no enabled devices associated with it.`);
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
        await this.startInternal(dep.plugin.name, visiting, caller);
      }
    }

    record.status = 'starting';
    record.lastError = null;
    this.emitStatus(record);

    const ctx: ServiceLifecycleContext = {
      machineId: this.machineId,
      serviceName: record.plugin.name,
      ports: this.ports,
      extensionState: this.extensionStateReader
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
      this.audit('start', record, true, undefined, caller);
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
    options: { force?: boolean; caller?: ServiceCaller },
    visiting: Set<string>
  ): Promise<ServiceView> {
    const record = this.requireRecord(name);
    const key = record.plugin.name.toLowerCase();

    if (record.status === 'stopped') {
      return this.toView(record);
    }
    this.authorize(record, 'stop', options.caller, 'stop');
    if (record.plugin.unstoppable && !options.force) {
      this.audit('stop', record, false, 1052, options.caller);
      throw new ServiceError(1052, `Service "${record.plugin.name}" cannot be stopped.`);
    }
    const runningDependents = this.findDependents(record.plugin.name)
      .filter(d => d.status === 'running' || d.status === 'starting');
    if (runningDependents.length && !options.force) {
      this.audit('stop', record, false, 1051, options.caller);
      throw new ServiceError(1051,
        `Cannot stop ${record.plugin.name} service because it has dependent services.`);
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
      ports: this.ports,
      extensionState: this.extensionStateReader
    };

    try {
      if (record.plugin.onStop) {
        await record.plugin.onStop(ctx);
      }
    } finally {
      // Always release ports even if onStop threw
      this.ports.unbindByService(record.plugin.name);
      record.status = 'stopped';
      this.audit('stop', record, true, undefined, options.caller);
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
      delayedAutoStart: record.delayedAutoStart,
      logonAccount: record.plugin.logonAccount ?? 'LocalSystem',
      binaryPath: record.plugin.binaryPath ?? '',
      serviceType: record.plugin.serviceType ?? 'own',
      securityDescriptor: (record.plugin.securityDescriptor ?? DEFAULT_SERVICE_DACL)
        .map(ace => ({ ...ace, rights: [...ace.rights] })),
      status: record.status,
      dependsOn: [...(record.plugin.dependsOn ?? [])],
      dependents: this.findDependents(record.plugin.name).map(d => d.plugin.name),
      unstoppable: Boolean(record.plugin.unstoppable),
      lastError: record.lastError,
      startedAt: record.startedAt
    };
  }
}
