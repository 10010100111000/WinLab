import type { LabPackageSpec } from '../../labs/schema';
import type { MachineKernel } from '../machine/MachineKernel';
import {
  type HostPluginRegistry,
  type UnifiedProvisionContext,
  type UnifiedProvisionStep
} from '../plugins/PluginRegistry';
import { LabWorld, type WorldPersistentSnapshot } from '../world/LabWorld';
import {
  InMemoryPersistenceDriver,
  type PersistenceDriver,
  type PersistenceQueueOptions
} from '../world/PersistenceQueue';

export interface UnifiedProvisionOptions {
  readonly persistenceDriver?: PersistenceDriver<WorldPersistentSnapshot>;
  readonly persistenceOptions?: PersistenceQueueOptions;
  /** If true, boots all machines regardless of spec.initialPower (useful for headless E2E tests). */
  readonly bootAll?: boolean;
}

export interface UnifiedProvisionResult {
  readonly world: LabWorld;
  readonly baselineSnapshot: WorldPersistentSnapshot;
  readonly executedSteps: number;
}

function slug(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9._-]/g, '-').slice(0, 80) || 'machine';
}

function macFor(index: number): string {
  const value = Math.max(1, index) >>> 0;
  return (
    '02-AD-00-' +
    [(value >>> 16) & 255, (value >>> 8) & 255, value & 255]
      .map(part => part.toString(16).padStart(2, '0'))
      .join('-')
      .toUpperCase()
  );
}

export function baselineKeyFor(labId: string): string {
  return `${labId}:baseline`;
}

function stableStringify(value: unknown): string {
  if (typeof value === 'function') return JSON.stringify(`fn:${value.toString()}`);
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'undefined';
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, entry]) => entry !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([key, entry]) => `${JSON.stringify(key)}:${stableStringify(entry)}`).join(',')}}`;
}

function cyrb53(text: string, seed: number): number {
  let h1 = 0xdeadbeef ^ seed;
  let h2 = 0x41c6ce57 ^ seed;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return 4294967296 * (2097151 & h2) + (h1 >>> 0);
}

/**
 * Deterministic fingerprint of a LabPackageSpec (topology, setup steps/run,
 * capabilities, tasks, credentials). Stamped into provisioned snapshots so a
 * baseline written by an older build/spec is detected and rebuilt on reset
 * instead of silently restoring stale machine/directory-era state.
 * Not a security hash: it only gates baseline reuse.
 */
export function specHashFor(spec: LabPackageSpec): string {
  const text = stableStringify(spec);
  return `${cyrb53(text, 0).toString(16)}-${cyrb53(text, 1).toString(16)}`;
}

/**
 * Re-attaches live RolePlugins (services, port handlers, network hooks) onto every MachineKernel
 * after restoring a WorldPersistentSnapshot from IndexedDB (which only stores durable IDs/config).
 */
export async function reattachRolePlugins(
  world: LabWorld,
  registry: HostPluginRegistry
): Promise<void> {
  const capabilities = world.capabilities;
  for (const machine of world.listMachines()) {
    const firewallPlugin = registry.getNetworkPlugin('windows-firewall', capabilities);
    if (firewallPlugin) {
      machine.net.registerHook(firewallPlugin.createHook(machine));
    }
    for (const roleId of machine.listRoles()) {
      const plugin = registry.getRolePlugin(roleId, capabilities);
      if (!plugin) {
        // Non-plugin Windows features or legacy role IDs preserved in snapshots:
        // skip mounting without throwing so persisted worlds always recover cleanly.
        continue;
      }
      await machine.installRole(plugin);
    }
  }
}

/**
 * Four-stage atomic provisioning pipeline for single-runtime LabWorld:
 * - Stage 1: Topology & Machine instantiation (segments, machines, NICs, initialRoles)
 * - Stage 2: Execute all spec.setup.steps via ProvisionActionPlugins in RAM
 * - Stage 3: Commit validated active + baseline snapshots atomically to persistence driver
 * - Stage 4: Boot machines where initialPower === 'running' (binds auto services & ports)
 *
 * Any error in Stage 1-2 discards the draft world without touching persisted data.
 */
export class UnifiedProvisioner {
  private readonly registry: HostPluginRegistry;

  constructor(registry: HostPluginRegistry) {
    this.registry = registry;
  }

  async provision(
    spec: LabPackageSpec,
    options: UnifiedProvisionOptions = {}
  ): Promise<UnifiedProvisionResult> {
    const driver = options.persistenceDriver ?? new InMemoryPersistenceDriver<WorldPersistentSnapshot>();

    // Stage 0: Lazily load declared capability modules
    await this.registry.loadCapabilities(spec.capabilities);

    // Stage 1: Build draft LabWorld in RAM (detached from real persistence driver until commit)
    const draftWorld = new LabWorld({
      id: spec.id,
      name: spec.title,
      capabilities: spec.capabilities,
      specHash: specHashFor(spec),
      persistenceDriver: driver,
      persistenceOptions: options.persistenceOptions
    });
    // Cancel any scheduled writes during draft construction so failed builds never touch DB
    draftWorld.persistence.cancelAll();

    const segmentById = new Map(spec.topology.segments.map(s => [s.id, s]));
    for (const seg of spec.topology.segments) {
      draftWorld.network.addSegment({
        id: seg.id,
        name: seg.name,
        cidr: seg.cidr,
        gateway: seg.gateway ?? null
      });
    }

    let macCounter = 1;
    const firewallPlugin = this.registry.getNetworkPlugin('windows-firewall', spec.capabilities);

    for (const machineSpec of spec.topology.machines) {
      const machine = draftWorld.createMachine({
        id: machineSpec.id,
        displayName: machineSpec.displayName,
        kind: machineSpec.kind,
        osProfileId: machineSpec.osProfileId,
        computerName: machineSpec.displayName
      });

      if (firewallPlugin) {
        machine.net.registerHook(firewallPlugin.createHook(machine));
      }

      machineSpec.nics.forEach((nicSpec, nicIdx) => {
        const seg = segmentById.get(nicSpec.segmentId);
        if (!seg) {
          throw new Error(
            `Machine "${machineSpec.id}" NIC "${nicSpec.name}" references unknown segment "${nicSpec.segmentId}".`
          );
        }
        machine.net.addNic({
          id: `nic-${slug(machineSpec.id)}-${nicIdx}`,
          name: nicSpec.name,
          macAddress: macFor(macCounter++),
          segmentId: nicSpec.segmentId,
          enabled: true,
          dhcp: !nicSpec.ip,
          ip: nicSpec.ip ?? null,
          prefixLength: nicSpec.prefixLength,
          gateway: nicSpec.gateway ?? seg.gateway ?? null,
          dnsServers: [...nicSpec.dns],
          searchSuffixes: []
        });
      });

      for (const roleId of machineSpec.initialRoles ?? []) {
        const rolePlugin = this.registry.getRolePlugin(roleId, spec.capabilities);
        if (!rolePlugin) {
          throw new Error(
            `Initial role "${roleId}" on machine "${machineSpec.id}" is not registered or not enabled.`
          );
        }
        await machine.installRole(rolePlugin);
      }

      for (const [svcName, desired] of Object.entries(machineSpec.initialServices ?? {})) {
        if (machine.services.has(svcName)) {
          machine.services.setStartupType(svcName, desired === 'running' ? 'auto' : 'manual');
        }
      }
    }

    // Stage 2: Execute all spec.setup.steps sequentially
    const steps: UnifiedProvisionStep[] = spec.setup.steps;
    const ctx: UnifiedProvisionContext = {
      world: draftWorld,
      registry: this.registry,
      capabilities: spec.capabilities,
      requireMachine: (machineId?: string): MachineKernel => {
        if (!machineId) {
          throw new Error('Provision action requires a target machineId.');
        }
        return draftWorld.requireMachine(machineId);
      }
    };

    try {
      for (const step of steps) {
        if (step.capability) {
          const allowed = spec.capabilities.some(
            c => c.trim().toLowerCase() === step.capability!.trim().toLowerCase()
          );
          if (!allowed) {
            throw new Error(
              `Provision action "${step.action}" requires capability "${step.capability}", which is not enabled in lab "${spec.id}".`
            );
          }
        }
        const handler = this.registry.getWorldProvisionAction(step.action, spec.capabilities);
        if (!handler) {
          throw new Error(
            `Unknown or capability-disabled provision action "${step.action}" in lab "${spec.id}".`
          );
        }
        await handler(step, ctx);
      }
    } catch (err) {
      // Discard draft completely; persistence driver was never written
      draftWorld.persistence.cancelAll();
      await draftWorld.shutdownAll();
      throw err;
    }

    // Stage 3: Commit active + immutable baseline snapshot atomically
    draftWorld.persistence.cancelAll();
    const baselineSnapshot = draftWorld.exportPersistentSnapshot();
    await driver.save(baselineKeyFor(spec.id), baselineSnapshot);
    await driver.save(spec.id, baselineSnapshot);

    // Stage 4: Boot machines configured to start running
    for (const machineSpec of spec.topology.machines) {
      if (options.bootAll || machineSpec.initialPower === 'running') {
        await draftWorld.requireMachine(machineSpec.id).boot();
      }
    }

    return {
      world: draftWorld,
      baselineSnapshot,
      executedSteps: steps.length
    };
  }

  /**
   * Resets a live LabWorld back to its persisted baseline snapshot, re-attaches role plugins,
   * and boots machines marked initialPower === 'running'.
   */
  async resetToBaseline(
    world: LabWorld,
    spec: LabPackageSpec,
    driver: PersistenceDriver<WorldPersistentSnapshot>,
    options: { bootAll?: boolean } = {}
  ): Promise<WorldPersistentSnapshot> {
    let baseline = await driver.load(baselineKeyFor(spec.id));
    // A baseline is only reusable for the exact spec that produced it.
    // Legacy baselines (no specHash) and baselines from a changed spec are
    // rebuilt from the current spec, which also overwrites the stored
    // baseline/active snapshots; restoring them would resurrect whatever
    // state the old build had baked in.
    if (!baseline || baseline.id !== spec.id || baseline.specHash !== specHashFor(spec)) {
      const rebuilt = await this.provision(spec, {
        persistenceDriver: driver,
        bootAll: options.bootAll
      });
      baseline = rebuilt.baselineSnapshot;
    }

    await world.restoreFromSnapshot(baseline);
    await reattachRolePlugins(world, this.registry);
    await driver.save(spec.id, baseline);

    for (const machineSpec of spec.topology.machines) {
      if (options.bootAll || machineSpec.initialPower === 'running') {
        await world.requireMachine(machineSpec.id).boot();
      }
    }
    return baseline;
  }
}
