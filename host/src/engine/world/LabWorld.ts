import {
  MachineKernel,
  type MachineInitOptions,
  type MachinePersistentSnapshot
} from '../machine/MachineKernel';
import {
  InMemoryPersistenceDriver,
  PersistenceQueue,
  type PersistenceDriver,
  type PersistenceQueueOptions
} from './PersistenceQueue';
import { VirtualNetwork, type NetworkSegmentSpec } from './VirtualNetwork';

export interface WorldPersistentSnapshot {
  readonly schemaVersion: 1;
  readonly id: string;
  readonly name: string;
  /**
   * Hash of the LabPackageSpec this snapshot was provisioned from
   * (see specHashFor in UnifiedProvisioner). Absent on snapshots written
   * by older builds; a baseline whose hash is absent or differs from the
   * current spec must be rebuilt instead of restored.
   */
  readonly specHash?: string;
  readonly capabilities: string[];
  readonly segments: NetworkSegmentSpec[];
  readonly machines: Record<string, MachinePersistentSnapshot>;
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
  readonly specHash?: string;
  readonly persistenceDriver?: PersistenceDriver<WorldPersistentSnapshot>;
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
  readonly persistence: PersistenceQueue<WorldPersistentSnapshot>;

  private specHashValue: string | undefined;
  private readonly capabilitiesSet: Set<string>;
  private readonly machines = new Map<string, MachineKernel>();
  private readonly machineUnsubscribers = new Map<string, () => void>();
  private readonly listeners = new Map<LabWorldEventTopic, Set<LabWorldEventListener<LabWorldEventTopic>>>();
  private currentActiveMachineId: string | null = null;
  private isHydrating = false;

  constructor(options: LabWorldOptions) {
    if (!options.id.trim()) {
      throw new Error('LabWorld requires a non-empty id.');
    }
    this.id = options.id;
    this.name = options.name ?? options.id;
    this.specHashValue = options.specHash;
    this.capabilitiesSet = new Set((options.capabilities ?? []).map(c => c.trim().toLowerCase()));
    this.network = new VirtualNetwork();
    this.persistence = new PersistenceQueue<WorldPersistentSnapshot>(
      options.persistenceDriver ?? new InMemoryPersistenceDriver<WorldPersistentSnapshot>(),
      options.persistenceOptions
    );
  }

  get specHash(): string | undefined {
    return this.specHashValue;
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
      if (!this.isHydrating) {
        this.schedulePersistence();
      }
    });
    this.machineUnsubscribers.set(machine.id, offDirty);

    if (this.currentActiveMachineId === null) {
      this.setActiveMachine(machine.id);
    }

    this.emit('machine:added', { worldId: this.id, machineId: machine.id });
    if (!this.isHydrating) {
      this.schedulePersistence();
    }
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
    if (!this.isHydrating) {
      this.schedulePersistence();
    }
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

  // --- Persistence Snapshot Export & Hydration ---

  exportPersistentSnapshot(): WorldPersistentSnapshot {
    const machines: Record<string, MachinePersistentSnapshot> = {};
    for (const [id, machine] of this.machines.entries()) {
      machines[id] = machine.exportPersistentSnapshot();
    }
    return {
      schemaVersion: 1,
      id: this.id,
      name: this.name,
      ...(this.specHashValue !== undefined ? { specHash: this.specHashValue } : {}),
      capabilities: [...this.capabilitiesSet],
      segments: this.network.listSegments(),
      machines,
      updatedAt: Date.now()
    };
  }

  /**
   * Restores durable configuration from a WorldPersistentSnapshot into RAM.
   * All restored machines start in 'stopped' state (RAM volatile state is fresh);
   * call machine.boot() or world.bootAll() to bring them online.
   */
  async restoreFromSnapshot(snapshot: WorldPersistentSnapshot): Promise<void> {
    if (snapshot.id !== this.id) {
      throw new Error(`Snapshot world id "${snapshot.id}" does not match "${this.id}".`);
    }
    this.persistence.cancelAll();
    this.specHashValue = snapshot.specHash;
    this.isHydrating = true;
    try {
      // Shut down and clear existing machines
      for (const machineId of [...this.machines.keys()]) {
        await this.removeMachine(machineId);
      }
      for (const seg of this.network.listSegments()) {
        this.network.removeSegment(seg.id);
      }

      this.capabilitiesSet.clear();
      for (const cap of snapshot.capabilities) {
        this.capabilitiesSet.add(cap.trim().toLowerCase());
      }

      for (const seg of snapshot.segments) {
        this.network.addSegment(seg);
      }

      for (const machineSnap of Object.values(snapshot.machines)) {
        const machine = this.createMachine({
          id: machineSnap.id,
          displayName: machineSnap.displayName,
          kind: machineSnap.kind,
          osProfileId: machineSnap.osProfileId,
          computerName: machineSnap.identity.computerName,
          workgroup: machineSnap.identity.workgroup,
          domain: machineSnap.identity.domain
        });
        machine.hydratePersistentSnapshot(machineSnap);
      }
    } finally {
      this.isHydrating = false;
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
    this.persistence.schedule(this.id, () => this.exportPersistentSnapshot());
  }

  private emit<K extends LabWorldEventTopic>(topic: K, payload: LabWorldEventMap[K]): void {
    const bucket = this.listeners.get(topic);
    if (!bucket) return;
    for (const listener of [...bucket]) {
      listener(payload);
    }
  }
}
