import type {
  LabRecord,
  MachineDefinition,
  MachineNetworkConfig,
  MachineRuntimeState,
  NetworkAttachmentDefinition,
  NetworkInterfaceDefinition,
  NetworkSegmentDefinition,
  SubnetDefinition
} from '../../types';
import type { LabPackageSpec, UnifiedProvisionStepSpec } from '../../labs/schema';
import type { LabRepository } from '../../storage/LabRepository';
import { hostPlugins } from '../plugins/PluginRegistry';
import { LabSetupContext, type LabSetupVaults } from './LabSetupContext';

function configureNic(
  networks: LabRecord['runtimeState']['machineNetworks'],
  step: UnifiedProvisionStepSpec
) {
  const machineId = step.machineId ?? String(step.parameters.machineId ?? '');
  const interfaces = Object.values(networks[machineId]?.interfaces ?? {})
    .sort((a, b) => a.interfaceIndex - b.interfaceIndex);
  // Kernel NIC ids are nic-<machine>-<index>; blueprint ids differ, so
  // align by the trailing index when the step names one.
  const named = typeof step.parameters.interfaceId === 'string'
    ? /-(\d+)$/.exec(step.parameters.interfaceId) : null;
  const nic = named ? interfaces[Number(named[1])] : interfaces[0];
  if (!nic) throw new Error('Provision target NIC is unavailable: ' + machineId);
  if (typeof step.parameters.ip === 'string' && step.parameters.ip) {
    nic.addresses = [{ address: step.parameters.ip,
      prefixLength: Number(step.parameters.prefixLength ?? 24), origin: 'static' }];
  } else if (step.parameters.ip === null) {
    nic.addresses = [];
  }
  if (typeof step.parameters.dhcp === 'boolean') {
    nic.dhcp = step.parameters.dhcp
      ? { enabled: true, state: 'discovering' }
      : { enabled: false, state: 'disabled' };
  } else if (typeof step.parameters.ip === 'string' && step.parameters.ip) {
    nic.dhcp = { enabled: false, state: 'disabled' };
  }
  if (Array.isArray(step.parameters.dns)) {
    nic.dnsServers = step.parameters.dns.map(String);
  }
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
 * Builds a schemaVersion 5 LabRecord dynamically from any declarative LabPackageSpec.
 * Supports 1..N machines of any MachineKind (windows-server, windows-workstation, linux-host)
 * and multiple network segments.
 */
export function buildLabRecordFromSpec(spec: LabPackageSpec): LabRecord {
  if (spec.setup.steps.some(step => step.action === 'custom')) {
    throw new Error('Custom Provision actions require prepareLabRecordFromSpec.');
  }
  const now = Date.now();
  const labId = spec.id;

  const segments: Record<string, NetworkSegmentDefinition> = {};
  const subnets: Record<string, SubnetDefinition> = {};
  for (const seg of spec.topology.segments) {
    segments[seg.id] = {
      id: seg.id,
      labId,
      name: seg.name,
      kind: 'ethernet',
      mtu: 1500,
      description: `${seg.name} (${seg.cidr})`
    };
    const subnetId = `subnet-${slug(seg.id)}`;
    subnets[subnetId] = {
      id: subnetId,
      labId,
      cidr: seg.cidr,
      addressFamily: 'ipv4',
      description: `${seg.name} IPv4 subnet`
    };
  }

  const machineDefinitions: Record<string, MachineDefinition> = {};
  const machineRuntime: Record<string, MachineRuntimeState> = {};
  const machineCapabilities: LabRecord['runtimeState']['machineCapabilities'] = {};
  const networkInterfaces: Record<string, NetworkInterfaceDefinition> = {};
  const machineNetworks: Record<string, MachineNetworkConfig> = {};
  const networkAttachments: Record<string, NetworkAttachmentDefinition> = {};
  const nodes: Record<string, { x: number; y: number }> = {};

  let macIndex = 1;
  spec.topology.machines.forEach((machine, mIdx) => {
    machineDefinitions[machine.id] = {
      id: machine.id,
      labId,
      displayName: machine.displayName,
      kind: machine.kind,
      osProfileId: machine.osProfileId,
      osProfileVersion: machine.osProfileVersion,
      hardware: {
        vcpu: machine.kind === 'windows-workstation' ? 2 : 2,
        memoryMB: machine.kind === 'linux-host' ? 2048 : 4096
      },
      tags: machine.roleBadge ? [machine.roleBadge] : []
    };

    machineRuntime[machine.id] = {
      machineId: machine.id,
      revision: 0,
      powerState: machine.initialPower,
      bootState: machine.initialPower === 'running' ? 'ready' : 'off',
      ownershipMode: 'legacy-isolated',
    };

    if (
      machine.initialPower === 'running'
      || (machine.initialRoles && machine.initialRoles.length > 0)
      || (machine.initialServices && Object.keys(machine.initialServices).length > 0)
    ) {
      machineCapabilities[machine.id] = {
        machineId: machine.id,
        runtimeId: `headless-${slug(machine.id)}`,
        providerId: 'winlab',
        revision: 0,
        capturedAt: now,
        installedRoles: [...(machine.initialRoles ?? [])],
        windowsServices: { ...(machine.initialServices ?? {}) }
      };
    }

    const interfaces: MachineNetworkConfig['interfaces'] = {};
    machine.nics.forEach((nic, nicIdx) => {
      const nicId = nicIdx === 0 ? `nic-${slug(machine.id)}` : `nic-${slug(machine.id)}-${nicIdx + 1}`;
      const attachmentId = nicIdx === 0 ? `attachment-${slug(machine.id)}` : `attachment-${slug(machine.id)}-${nicIdx + 1}`;

      networkInterfaces[nicId] = {
        id: nicId,
        labId,
        machineId: machine.id,
        name: nic.name || 'Ethernet',
        macAddress: macFor(macIndex++),
        adapterType: 'ethernet',
        enabledByDefault: true
      };

      interfaces[nicId] = {
        interfaceId: nicId,
        interfaceIndex: nicIdx + 1,
        adminState: 'up',
        addresses: nic.ip
          ? [{ address: nic.ip, prefixLength: nic.prefixLength ?? 24, origin: 'static' }]
          : [],
        dhcp: {
          enabled: !nic.ip,
          state: nic.ip ? 'disabled' : 'discovering'
        },
        dnsServers: [...(nic.dns ?? [])],
        searchSuffixes: []
      };

      networkAttachments[attachmentId] = {
        id: attachmentId,
        labId,
        endpoint: { kind: 'machine-nic', interfaceId: nicId },
        segmentId: nic.segmentId,
        enabled: true
      };
    });

    machineNetworks[machine.id] = {
      interfaces,
      routes: [],
      arpCache: []
    };

    nodes[machine.id] = { x: 160 + mIdx * 240, y: 180 };
  });

  // Apply host-level network actions defined in setup.steps
  for (const step of spec.setup.steps) {
    if (step.action === 'network.configureNic') {
      configureNic(machineNetworks, step);
    }
  }

  return {
    format: 'ad-lab',
    schemaVersion: 5,
    metadata: {
      id: labId,
      name: spec.title,
      createdAt: now,
      updatedAt: now,
      blueprintRevision: 1,
      runtimeRevision: 0,
      layoutRevision: 1,
      tags: ['winlab', spec.difficulty]
    },
    blueprint: {
      labId,
      machines: machineDefinitions,
      networkInterfaces,
      networkSegments: segments,
      subnets,
      networkDevices: {},
      networkAttachments,
      networkLinks: {}
    },
    runtimeState: {
      machines: machineRuntime,
      machineNetworks,
      networkDevices: {},
      networkRevision: 0,
      networkEvents: [],
      services: {},
      serviceRevision: 0,
      serviceEvents: [],
      machineCapabilities,
      forests: {},
      domains: {},
      directoryPartitions: {},
      domainControllers: {},
      directoryReplicas: {},
      sysvolReplicas: {},
      directoryRevision: 0,
      directoryEvents: [],
      directoryEventSequence: 0,
      clock: { mode: 'realtime', simulatedNow: now, speed: 1, paused: false }
    },
    layout: {
      nodes,
      viewport: { x: 0, y: 0, zoom: 1 }
    }
  };
}

/**
 * Resets a lab cleanly back to the fresh baseline generated from its LabPackageSpec.
 */
export async function resetLabToSpecBaseline(
  spec: LabPackageSpec,
  repository: LabRepository,
  vaults?: LabSetupVaults
): Promise<LabRecord> {
  return repository.resetLab(await prepareLabRecordFromSpec(spec, vaults));
}

/** Run extensions against an unpublished draft before committing the complete baseline. */
export async function prepareLabRecordFromSpec(
  spec: LabPackageSpec,
  vaults?: LabSetupVaults
): Promise<LabRecord> {
  await hostPlugins.loadCapabilities(spec.capabilities);
  const lab = buildLabRecordFromSpec({ ...spec, setup: { ...spec.setup, steps: [] } });
  for (const step of spec.setup.steps) {
    if (step.action === 'custom') {
      const handlerName = String(step.parameters.handler ?? '');
      const cap = step.capability ?? '';
      const enabled = Boolean(cap) && spec.capabilities.some(id => id.toLowerCase() === cap.toLowerCase());
      const handler = enabled ? hostPlugins.getProvisionHandler(handlerName, [cap]) : undefined;
      if (!handler) throw new Error('Provision capability or handler is unavailable: ' + handlerName);
      await handler(structuredClone(step.parameters), lab);
    } else if (step.action === 'network.configureNic') {
      configureNic(lab.runtimeState.machineNetworks, step);
    }
  }
  if (spec.setup.run) {
    const ctx = new LabSetupContext(lab, vaults);
    await spec.setup.run(ctx);
    if (ctx.lab.metadata.id !== spec.id) throw new Error('Lab setup changed the Lab identity.');
    return ctx.lab;
  }
  if (lab.metadata.id !== spec.id) throw new Error('Provision handler changed the Lab identity.');
  return lab;
}
