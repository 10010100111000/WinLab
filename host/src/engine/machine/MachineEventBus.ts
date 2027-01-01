export type MachinePowerState = 'stopped' | 'booting' | 'running' | 'stopping';

export type MachinePersistenceDomain =
  | 'identity'
  | 'network'
  | 'services'
  | 'roles'
  | 'extensions';

export interface MachineEventMap {
  'power:changed': {
    machineId: string;
    from: MachinePowerState;
    to: MachinePowerState;
  };
  'identity:changed': {
    machineId: string;
    computerName: string;
    workgroup: string;
    domain: string | null;
  };
  'network:changed': {
    machineId: string;
    reason: 'nic-added' | 'nic-configured' | 'nic-removed' | 'route-added' | 'route-removed' | 'hook-changed';
    interfaceId?: string;
    routeId?: string;
  };
  'ports:changed': {
    machineId: string;
    action: 'bound' | 'unbound';
    protocol: 'tcp' | 'udp';
    port: number;
    address: string;
    serviceName: string;
  };
  'services:changed': {
    machineId: string;
    serviceName: string;
    status: 'stopped' | 'starting' | 'running' | 'stopping' | 'failed';
    startupType: 'auto' | 'manual' | 'disabled';
    error?: string;
  };
  'roles:changed': {
    machineId: string;
    action: 'installed' | 'uninstalled';
    roleId: string;
  };
  'volatile:cleared': {
    machineId: string;
  };
  /** Cross-machine remote request (RDP/WinRM/SMB) delivered by the host
   * protocol handler to the target machine's guest, which authenticates
   * and executes it under a real target logon token. */
  'remote:request': {
    machineId: string;
    request: unknown;
    respond: (result: unknown) => void;
  };
  'persisted:dirty': {
    machineId: string;
    domain: MachinePersistenceDomain;
  };
}

export type MachineEventTopic = keyof MachineEventMap;
export type MachineEventListener<K extends MachineEventTopic> = (payload: MachineEventMap[K]) => void;
export type MachineAnyEventListener = <K extends MachineEventTopic>(
  topic: K,
  payload: MachineEventMap[K]
) => void;

/**
 * Typed fine-grained event bus owned by each MachineKernel instance.
 * Drives UI refresh (KVM windows) and PersistenceQueue dirty notifications
 * without full-snapshot overwrites.
 */
export class MachineEventBus {
  private readonly listeners = new Map<MachineEventTopic, Set<MachineEventListener<MachineEventTopic>>>();
  private readonly anyListeners = new Set<MachineAnyEventListener>();

  on<K extends MachineEventTopic>(topic: K, listener: MachineEventListener<K>): () => void {
    let bucket = this.listeners.get(topic);
    if (!bucket) {
      bucket = new Set();
      this.listeners.set(topic, bucket);
    }
    const wrapped = listener as MachineEventListener<MachineEventTopic>;
    bucket.add(wrapped);
    return () => {
      bucket?.delete(wrapped);
      if (bucket && bucket.size === 0) {
        this.listeners.delete(topic);
      }
    };
  }

  once<K extends MachineEventTopic>(topic: K, listener: MachineEventListener<K>): () => void {
    const off = this.on(topic, payload => {
      off();
      listener(payload);
    });
    return off;
  }

  onAny(listener: MachineAnyEventListener): () => void {
    this.anyListeners.add(listener);
    return () => {
      this.anyListeners.delete(listener);
    };
  }

  emit<K extends MachineEventTopic>(topic: K, payload: MachineEventMap[K]): void {
    const bucket = this.listeners.get(topic);
    if (bucket) {
      for (const listener of [...bucket]) {
        listener(payload);
      }
    }
    if (this.anyListeners.size > 0) {
      for (const listener of [...this.anyListeners]) {
        listener(topic, payload);
      }
    }
  }

  listenerCount(topic?: MachineEventTopic): number {
    if (topic) {
      return this.listeners.get(topic)?.size ?? 0;
    }
    let total = this.anyListeners.size;
    for (const bucket of this.listeners.values()) {
      total += bucket.size;
    }
    return total;
  }

  clear(): void {
    this.listeners.clear();
    this.anyListeners.clear();
  }
}
