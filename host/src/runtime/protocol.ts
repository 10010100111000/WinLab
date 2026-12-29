import { z } from 'zod';
import { LocalGroupMembershipSchema } from '../engine/security/LocalGroupMembership';

export const RuntimeEnvelopeSchema = z.object({
  protocolVersion: z.literal(1),
  messageId: z.string().min(1),
  requestId: z.string().optional(),
  correlationId: z.string().optional(),
  labId: z.string().min(1),
  machineId: z.string().min(1),
  runtimeId: z.string().min(1),
  sequence: z.number().int().positive(),
  type: z.string().min(1),
  payload: z.unknown()
});

export type RuntimeEnvelope = z.infer<typeof RuntimeEnvelopeSchema>;

export const RuntimeHelloSchema = z.object({
  type: z.literal('runtime.hello'),
  protocolVersion: z.literal(1),
  providerId: z.literal('winlab'),
  labId: z.string().min(1),
  machineId: z.string().min(1),
  runtimeId: z.string().min(1)
});

export const RuntimeProviderSnapshotSchema = z.object({
  machineId: z.string().min(1),
  providerId: z.literal('winlab'),
  schemaVersion: z.literal(1),
  revision: z.number().int().nonnegative(),
  capturedAt: z.number().finite(),
  data: z.record(z.string(), z.unknown()).refine(
    data => !!data.meta && typeof data.meta === 'object' && !Array.isArray(data.meta),
    'WinLab state snapshot must contain a meta object'
  ).refine(
    data => data.ad == null,
    'Hosted Provider Snapshots cannot contain a legacy local AD directory'
  )
});

export type RuntimeProviderSnapshot = z.infer<typeof RuntimeProviderSnapshotSchema>;

export const MachineNicProjectionSchema = z.object({
  interfaceId: z.string().min(1),
  interfaceIndex: z.number().int().positive(),
  name: z.string().min(1),
  macAddress: z.string().min(1),
  enabled: z.boolean(),
  dhcp: z.boolean(),
  ip: z.string().nullable(),
  prefixLength: z.number().int().min(0).max(32),
  gateway: z.string().nullable(),
  dnsServers: z.array(z.string()),
  searchSuffixes: z.array(z.string())
});

export const MachineStateProjectionSchema = z.object({
  machineId: z.string().min(1),
  revision: z.number().int().nonnegative(),
  computerName: z.string().min(1),
  workgroup: z.string().min(1),
  domain: z.string().nullable(),
  netbiosName: z.string().nullable(),
  domainRole: z.enum(['StandaloneServer', 'MemberServer', 'PrimaryDomainController']),
  domainId: z.string().nullable(),
  domainControllerId: z.string().nullable(),
  nics: z.array(MachineNicProjectionSchema),
  installedRoles: z.array(z.string()),
  windowsServices: z.record(z.string(), z.enum(['running', 'stopped', 'failed']))
});

export const RuntimeInitPayloadSchema = z.object({
  protocolVersion: z.literal(1),
  labId: z.string().min(1),
  machineId: z.string().min(1),
  runtimeId: z.string().min(1),
  osProfile: z.object({
    profileId: z.string().min(1),
    version: z.string().min(1),
    provider: z.literal('winlab')
  }),
  machinePowerState: z.enum(['stopped', 'running']),
  ownershipMode: z.literal('legacy-isolated'),
  startupMode: z.enum(['first-boot', 'locked', 'powered-off']),
  providerSnapshot: RuntimeProviderSnapshotSchema.optional(),
  machineState: MachineStateProjectionSchema.optional(),
  provisionSteps: z.array(z.record(z.string(), z.unknown())).optional(),
  labCapabilities: z.array(z.string()).optional(),
  autoLogon: z.object({ username: z.string().min(1), password: z.string() }).optional(),
  locale: z.enum(['en', 'zh']).optional(),
  capabilities: z.array(z.string())
});

export type RuntimeInitPayload = z.infer<typeof RuntimeInitPayloadSchema>;

export const RuntimeInspectionSnapshotSchema = z.object({
  machineId: z.string().min(1),
  computerName: z.string(),
  pendingComputerName: z.string().optional(),
  domain: z.string().optional(),
  workgroup: z.string().optional(),
  installedFeatures: z.array(z.string()),
  services: z.record(z.string(), z.string()),
  openWindows: z.array(
    z.object({
      appId: z.string(),
      title: z.string()
    })
  )
});

export type RuntimeInspectionSnapshot = z.infer<typeof RuntimeInspectionSnapshotSchema>;

export const RuntimeMachineFactsSchema = z.object({
  localGroupMembership: LocalGroupMembershipSchema.optional(),
  providerId: z.literal('winlab'),
  schemaVersion: z.literal(1),
  revision: z.number().int().nonnegative(),
  capturedAt: z.number().finite(),
  installedRoles: z.array(z.string().min(1).max(128)).max(512),
  windowsServices: z.record(z.string().min(1).max(128), z.enum(['running', 'stopped', 'failed']))
});

export const RuntimeLifecycleEventSchema = z.object({
  runtimeStatus: z.enum(['unmounted', 'mounting', 'awaiting-init', 'restoring', 'ready', 'flushing', 'unmounting', 'failed']),
  machinePowerState: z.enum(['stopped', 'starting', 'running', 'stopping', 'error']),
  bootState: z.enum(['off', 'booting', 'ready', 'restarting', 'failed']).optional(),
  reason: z.string().optional(),
  stateRevision: z.number().int().nonnegative()
});

export type RuntimeLifecycleEvent = z.infer<typeof RuntimeLifecycleEventSchema>;

export const RuntimeEngineRequestSchema = z.object({
  engine: z.enum(['network', 'directory', 'protocol', 'auth', 'security', 'machine']),
  operation: z.string().regex(/^[a-z][a-z0-9.-]{0,63}$/),
  target: z.object({
    machineId: z.string().optional(),
    serviceInstanceId: z.string().optional(),
    domainId: z.string().optional()
  }).optional(),
  arguments: z.record(z.string(), z.unknown())
});

export function createRuntimeEnvelope(
  identity: { labId: string; machineId: string; runtimeId: string },
  sequence: number,
  type: string,
  payload: unknown,
  requestId?: string
): RuntimeEnvelope {
  return {
    protocolVersion: 1,
    messageId: crypto.randomUUID(),
    ...identity,
    sequence,
    type,
    payload,
    ...(requestId ? { requestId } : {})
  };
}
