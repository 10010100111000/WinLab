import { installWindowsServices } from '../plugins/windowsServices';
import type { LabPackageSpec } from '../../labs/schema';
import type { MachineKernel } from '../machine/MachineKernel';
import {
  type HostPluginRegistry,
  type UnifiedProvisionContext,
  type UnifiedProvisionStep
} from '../plugins/PluginRegistry';
import { LabWorld, type WorldConfiguration } from '../world/LabWorld';
import {
  InMemoryPersistenceDriver,
  type PersistenceDriver,
  type PersistenceQueueOptions
} from '../world/PersistenceQueue';

export interface UnifiedProvisionOptions {
  readonly persistenceDriver?: PersistenceDriver<WorldConfiguration>;
  readonly persistenceOptions?: PersistenceQueueOptions;
  /** If true, boots all machines regardless of spec.initialPower (useful for headless E2E tests). */
  readonly bootAll?: boolean;
}

export interface UnifiedProvisionResult {
  readonly world: LabWorld;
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

/**
 * Re-attaches live RolePlugins (services, port handlers, network hooks) onto every MachineKernel
 * after restoring a WorldConfiguration from IndexedDB (which only stores durable IDs/config).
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
        // Non-plugin Windows features or legacy role IDs in saved configuration:
        // skip mounting without throwing so persisted worlds always recover cleanly.
        continue;
      }
      await machine.installRole(plugin);
    }
  }
}

/**
 * Returns why a persisted configuration cannot be reopened under the current
 * preset, or null when it matches. Presets evolve between deployments (machine
 * IDs, kinds, OS profiles, segments); a save from an older preset must be
 * rebuilt from the spec instead of bricking the lab on an error page.
 */
export function savedConfigIncompatibility(
  saved: WorldConfiguration,
  spec: LabPackageSpec
): string | null {
  if (saved.schemaVersion !== 1) return `schemaVersion ${String(saved.schemaVersion)}`;
  if (saved.id !== spec.id) return `lab id "${saved.id}"`;
  const savedMachines = saved.machines ?? {};
  const specMachines = spec.topology.machines;
  const savedIds = Object.keys(savedMachines).sort();
  const specIds = specMachines.map(m => m.id).sort();
  if (savedIds.join('\n') !== specIds.join('\n')) {
    return `machines [${savedIds.join(', ')}] != preset [${specIds.join(', ')}]`;
  }
  for (const machineSpec of specMachines) {
    const savedMachine = savedMachines[machineSpec.id];
    if (!savedMachine || savedMachine.id !== machineSpec.id) {
      return `machine "${machineSpec.id}" record mismatch`;
    }
    if (savedMachine.kind !== machineSpec.kind) {
      return `machine "${machineSpec.id}" kind "${savedMachine.kind}" != preset "${machineSpec.kind}"`;
    }
    if (savedMachine.osProfileId !== machineSpec.osProfileId) {
      return `machine "${machineSpec.id}" osProfile "${savedMachine.osProfileId}" != preset "${machineSpec.osProfileId}"`;
    }
  }
  const savedSegments = (saved.segments ?? []).map(s => s.id).sort();
  const specSegments = spec.topology.segments.map(s => s.id).sort();
  if (savedSegments.join('\n') !== specSegments.join('\n')) {
    return `segments [${savedSegments.join(', ')}] != preset [${specSegments.join(', ')}]`;
  }
  return null;
}

export class UnifiedProvisioner {
  private readonly registry: HostPluginRegistry;

  constructor(registry: HostPluginRegistry) {
    this.registry = registry;
  }

  async open(spec: LabPackageSpec, options: UnifiedProvisionOptions): Promise<LabWorld> {
    const saved = await options.persistenceDriver?.load(spec.id);
    if (!saved) return (await this.provision(spec, options)).world;
    const incompatibility = savedConfigIncompatibility(saved, spec);
    if (incompatibility) {
      console.warn(
        `WinLab: discarding incompatible saved lab "${spec.id}" (${incompatibility}); rebuilding from preset.`
      );
      return (await this.provision(spec, options)).world;
    }
    await this.registry.loadCapabilities(spec.capabilities);
    const world = new LabWorld({ ...options, id: spec.id, name: spec.title, capabilities: spec.capabilities, deferPersistence: true });
    try {
      world.loadConfiguration(saved);
    } catch (error) {
      console.warn(
        `WinLab: saved lab "${spec.id}" failed to load (${error instanceof Error ? error.message : String(error)}); rebuilding from preset.`
      );
      await world.dispose();
      return (await this.provision(spec, options)).world;
    }
    await reattachRolePlugins(world, this.registry);
    await this.startMachines(world, spec, options);
    world.enablePersistence();
    return world;
  }

  private async startMachines(world: LabWorld, spec: LabPackageSpec, options: UnifiedProvisionOptions, fresh = false) {
    for (const machine of spec.topology.machines) {
      const kernel = world.requireMachine(machine.id);
      installWindowsServices(kernel, this.registry, machine);
      if (!options.bootAll && machine.initialPower !== 'running') continue;
      await kernel.boot();
      if (!fresh) continue;
      for (const [name, desired] of Object.entries(machine.initialServices ?? {})) {
        if (kernel.services.get(name)?.status === desired) continue;
        if (desired === 'running') await kernel.services.start(name);
        else await kernel.services.stop(name);
      }
    }
  }

  async provision(
    spec: LabPackageSpec,
    options: UnifiedProvisionOptions = {}
  ): Promise<UnifiedProvisionResult> {
    const driver = options.persistenceDriver ?? new InMemoryPersistenceDriver<WorldConfiguration>();

    // Stage 0: Lazily load declared capability modules
    await this.registry.loadCapabilities(spec.capabilities);

    // Stage 1: Build draft LabWorld in RAM (detached from real persistence driver until commit)
    const draftWorld = new LabWorld({
      id: spec.id,
      name: spec.title,
      capabilities: spec.capabilities,
      deferPersistence: true,
      persistenceDriver: driver,
      persistenceOptions: options.persistenceOptions
    });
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
      await this.startMachines(draftWorld, spec, options, true);
      await driver.save(spec.id, draftWorld.exportConfiguration());
      draftWorld.enablePersistence();
      return { world: draftWorld, executedSteps: steps.length };
    } catch (err) {
      await draftWorld.shutdownAll();
      throw err;
    }
  }
}
