import {
  MachineKernel,
  type MachineInitOptions,
  type MachineConfiguration
} from '../machine/MachineKernel';
import {
  InMemoryPersistenceDriver,
  PersistenceQueue,
  type PersistenceDriver,
  type PersistenceQueueOptions
} from './PersistenceQueue';
import { VirtualNetwork, type NetworkSegmentSpec } from './VirtualNetwork';

export interface WorldConfiguration {
  readonly schemaVersion: 1;
  readonly id: string;
  readonly name: string;
  readonly capabilities: string[];
  readonly segments: NetworkSegmentSpec[];
  readonly machines: Record<string, MachineConfiguration>;
  readonly updatedAt: number;
}

export interface LabWorldEventMap {
  'active-machine:changed': {
    worldId: string;
    previousMachineId: string | null;
    activeMachineId: string | null;
  };
  'machine:added': {
    worldId: string;
    machineId: string;
  };
  'machine:removed': {
    worldId: string;
    machineId: string;
  };
}

export type LabWorldEventTopic = keyof LabWorldEventMap;
export type LabWorldEventListener<K extends LabWorldEventTopic> = (
  payload: LabWorldEventMap[K]
) => void;

export interface LabWorldOptions {
  readonly id: string;
  readonly name?: string;
  readonly capabilities?: readonly string[];
  readonly deferPersistence?: boolean;
  readonly persistenceDriver?: PersistenceDriver<WorldConfiguration>;
  readonly persistenceOptions?: PersistenceQueueOptions;
}

/**
 * Single-runtime container for an entire WinLab lab instance.
 * - Owns the VirtualNetwork and all MachineKernel instances in the same JS memory space.
 * - Tracks the KVM activeMachineId pointer (zero IPC, zero duplicate state).
 * - Automatically wires Machine 'persisted:dirty' events to PersistenceQueue.
 */
export class LabWorld {
  readonly id: string;
  readonly name: string;
  readonly network: VirtualNetwork;
  readonly persistence: PersistenceQueue<WorldConfiguration>;

  private readonly capabilitiesSet: Set<string>;
  private readonly machines = new Map<string, MachineKernel>();
  private readonly machineUnsubscribers = new Map<string, () => void>();
  private readonly listeners = new Map<LabWorldEventTopic, Set<LabWorldEventListener<LabWorldEventTopic>>>();
  private currentActiveMachineId: string | null = null;
  private persistenceEnabled: boolean;

  constructor(options: LabWorldOptions) {
    if (!options.id.trim()) {
      throw new Error('LabWorld requires a non-empty id.');
    }
    this.id = options.id;
    this.name = options.name ?? options.id;
    this.persistenceEnabled = !options.deferPersistence;
    this.capabilitiesSet = new Set((options.capabilities ?? []).map(c => c.trim().toLowerCase()));
    this.network = new VirtualNetwork();
    this.persistence = new PersistenceQueue<WorldConfiguration>(
      options.persistenceDriver ?? new InMemoryPersistenceDriver<WorldConfiguration>(),
      options.persistenceOptions
    );
  }

  get capabilities(): readonly string[] {
    return [...this.capabilitiesSet];
  }

  hasCapability(capabilityId: string): boolean {
    return this.capabilitiesSet.has(capabilityId.trim().toLowerCase());
  }

  // --- Machine Pool Management ---

  createMachine(options: MachineInitOptions): MachineKernel {
    if (this.machines.has(options.id)) {
      throw new Error(`Machine "${options.id}" already exists in LabWorld "${this.id}".`);
    }
    const machine = new MachineKernel(options);
    this.machines.set(machine.id, machine);
    this.network.attachMachine(machine);

    const offDirty = machine.events.on('persisted:dirty', () => {
      this.schedulePersistence();
    });
    this.machineUnsubscribers.set(machine.id, offDirty);

    if (this.currentActiveMachineId === null) {
      this.setActiveMachine(machine.id);
    }

    this.emit('machine:added', { worldId: this.id, machineId: machine.id });
    this.schedulePersistence();
    return machine;
  }

  getMachine(machineId: string): MachineKernel | undefined {
    return this.machines.get(machineId);
  }

  requireMachine(machineId: string): MachineKernel {
    const machine = this.machines.get(machineId);
    if (!machine) {
      throw new Error(`Machine "${machineId}" not found in LabWorld "${this.id}".`);
    }
    return machine;
  }

  listMachines(): MachineKernel[] {
    return [...this.machines.values()];
  }

  async removeMachine(machineId: string): Promise<boolean> {
    const machine = this.machines.get(machineId);
    if (!machine) return false;
    await machine.shutdown();
    this.machineUnsubscribers.get(machineId)?.();
    this.machineUnsubscribers.delete(machineId);
    this.network.detachMachine(machineId);
    this.machines.delete(machineId);

    if (this.currentActiveMachineId === machineId) {
      const next = this.machines.keys().next().value ?? null;
      this.setActiveMachine(next);
    }

    this.emit('machine:removed', { worldId: this.id, machineId });
    this.schedulePersistence();
    return true;
  }

  // --- KVM Active Machine Pointer ---

  get activeMachineId(): string | null {
    return this.currentActiveMachineId;
  }

  getActiveMachine(): MachineKernel | null {
    if (!this.currentActiveMachineId) return null;
    return this.machines.get(this.currentActiveMachineId) ?? null;
  }

  setActiveMachine(machineId: string | null): void {
    if (machineId !== null && !this.machines.has(machineId)) {
      throw new Error(`Cannot switch KVM to unknown machine "${machineId}".`);
    }
    if (this.currentActiveMachineId === machineId) return;
    const prev = this.currentActiveMachineId;
    this.currentActiveMachineId = machineId;
    this.emit('active-machine:changed', {
      worldId: this.id,
      previousMachineId: prev,
      activeMachineId: machineId
    });
  }

  // --- World-level Power Helpers ---

  async bootAll(): Promise<void> {
    for (const machine of this.machines.values()) {
      await machine.boot();
    }
  }

  async shutdownAll(): Promise<void> {
    for (const machine of this.machines.values()) {
      await machine.shutdown();
    }
  }

  // --- Durable configuration ---

  exportConfiguration(): WorldConfiguration {
    const machines: Record<string, MachineConfiguration> = {};
    for (const [id, machine] of this.machines.entries()) {
      machines[id] = machine.exportConfiguration();
    }
    return {
      schemaVersion: 1,
      id: this.id,
      name: this.name,
      capabilities: [...this.capabilitiesSet],
      segments: this.network.listSegments(),
      machines,
      updatedAt: Date.now()
    };
  }

  enablePersistence(): void {
    this.persistenceEnabled = true;
  }

  async dispose(): Promise<void> {
    this.persistenceEnabled = false;
    this.persistence.cancelAll();
    await this.shutdownAll();
    this.listeners.clear();
  }

  loadConfiguration(config: WorldConfiguration): void {
    if (config.id !== this.id || this.machines.size || this.network.listSegments().length) {
      throw new Error('Saved configuration requires a new world with the same lab ID.');
    }
    for (const seg of config.segments) {
      this.network.addSegment(seg);
    }

    for (const machineConfig of Object.values(config.machines)) {
      const machine = this.createMachine({
        id: machineConfig.id,
        displayName: machineConfig.displayName,
        kind: machineConfig.kind,
        osProfileId: machineConfig.osProfileId,
        computerName: machineConfig.identity.computerName,
        workgroup: machineConfig.identity.workgroup,
        domain: machineConfig.identity.domain
      });
      machine.loadConfiguration(machineConfig);
    }
  }

  async saveNow(): Promise<void> {
    this.schedulePersistence();
    await this.persistence.flush();
  }

  // --- World Events ---

  on<K extends LabWorldEventTopic>(topic: K, listener: LabWorldEventListener<K>): () => void {
    let bucket = this.listeners.get(topic);
    if (!bucket) {
      bucket = new Set();
      this.listeners.set(topic, bucket);
    }
    const wrapped = listener as LabWorldEventListener<LabWorldEventTopic>;
    bucket.add(wrapped);
    return () => {
      bucket?.delete(wrapped);
    };
  }

  private schedulePersistence(): void {
    if (!this.persistenceEnabled) return;
    this.persistence.schedule(this.id, () => this.exportConfiguration());
  }

  private emit<K extends LabWorldEventTopic>(topic: K, payload: LabWorldEventMap[K]): void {
    const bucket = this.listeners.get(topic);
    if (!bucket) return;
    for (const listener of [...bucket]) {
      listener(payload);
    }
  }
}
