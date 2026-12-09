import { z } from 'zod';
import {
  NetworkAttachmentDefinitionSchema,
  NetworkInterfaceDefinitionSchema,
  NetworkLinkDefinitionSchema,
  NetworkSegmentDefinitionSchema,
  MachineNetworkConfigSchema,
  SubnetDefinitionSchema
} from '../engine/network/schemas';

const id = z.string().min(1).max(128);

const MachineDefinitionSchema = z.object({
  id,
  labId: id,
  displayName: z.string().min(1).max(64),
  kind: z.enum(['windows-server', 'windows-workstation', 'linux-host']),
  osProfileId: id,
  osProfileVersion: id,
  hardware: z.object({
    vcpu: z.number().int().min(1).max(256),
    memoryMB: z.number().int().min(256).max(4_194_304),
    diskMB: z.number().int().positive().optional()
  }),
  tags: z.array(z.string().max(64))
});

const MachineRuntimeBaseSchema = z.object({
  machineId: id,
  revision: z.number().int().nonnegative(),
  powerState: z.enum(['stopped', 'starting', 'running', 'stopping', 'error']),
  bootState: z.enum(['off', 'booting', 'ready', 'restarting', 'failed'])
});

const MachineRuntimeStateSchema = z.discriminatedUnion('ownershipMode', [
  MachineRuntimeBaseSchema.extend({
    ownershipMode: z.literal('legacy-isolated'),
    providerSnapshotRevision: z.number().int().nonnegative()
  }),
  MachineRuntimeBaseSchema.extend({
    ownershipMode: z.literal('canonical'),
    system: z.record(z.string(), z.unknown()),
    localSecurity: z.record(z.string(), z.unknown()),
    installedRoles: z.record(z.string(), z.unknown()),
    windowsServices: z.record(z.string(), z.unknown()),
    filesystem: z.record(z.string(), z.unknown()),
    registry: z.record(z.string(), z.unknown()),
    eventLog: z.record(z.string(), z.unknown()),
    extensions: z.record(z.string(), z.unknown())
  })
]);

const NetworkSimulationEventSchema = z.object({
  id,
  labId: id,
  machineId: id.optional(),
  correlationId: id,
  sequence: z.number().int().nonnegative(),
  simulatedAt: z.number().finite(),
  type: z.string().min(1).max(128),
  payload: z.record(z.string(), z.unknown())
});

export const LabRecordSchema = z.object({
  format: z.literal('ad-lab'),
  schemaVersion: z.literal(2),
  metadata: z.object({
    id,
    name: z.string().min(1).max(128),
    createdAt: z.number().finite(),
    updatedAt: z.number().finite(),
    blueprintRevision: z.number().int().nonnegative(),
    runtimeRevision: z.number().int().nonnegative(),
    layoutRevision: z.number().int().nonnegative(),
    tags: z.array(z.string().max(64))
  }),
  blueprint: z.object({
    labId: id,
    machines: z.record(z.string(), MachineDefinitionSchema),
    networkInterfaces: z.record(z.string(), NetworkInterfaceDefinitionSchema),
    networkSegments: z.record(z.string(), NetworkSegmentDefinitionSchema),
    subnets: z.record(z.string(), SubnetDefinitionSchema),
    networkDevices: z.record(z.string(), z.unknown()),
    networkAttachments: z.record(z.string(), NetworkAttachmentDefinitionSchema),
    networkLinks: z.record(z.string(), NetworkLinkDefinitionSchema)
  }),
  runtimeState: z.object({
    machines: z.record(z.string(), MachineRuntimeStateSchema),
    machineNetworks: z.record(z.string(), MachineNetworkConfigSchema),
    networkDevices: z.record(z.string(), z.unknown()),
    networkRevision: z.number().int().nonnegative(),
    networkEvents: z.array(NetworkSimulationEventSchema).max(1000),
    clock: z.object({
      mode: z.enum(['realtime', 'manual']),
      simulatedNow: z.number().finite(),
      speed: z.number().positive(),
      paused: z.boolean()
    })
  }),
  layout: z.object({
    nodes: z.record(z.string(), z.object({
      x: z.number().finite(),
      y: z.number().finite(),
      width: z.number().positive().optional(),
      height: z.number().positive().optional()
    })),
    viewport: z.object({
      x: z.number().finite(),
      y: z.number().finite(),
      zoom: z.number().positive()
    })
  })
});

export type ValidatedLabRecord = z.infer<typeof LabRecordSchema>;
