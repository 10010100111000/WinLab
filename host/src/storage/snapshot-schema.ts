import { z } from 'zod';

export const RuntimeProviderSnapshotSchema = z.object({
  machineId: z.string().min(1),
  providerId: z.literal('winlab'),
  schemaVersion: z.literal(1),
  revision: z.number().int().nonnegative(),
  capturedAt: z.number().finite(),
  data: z
    .record(z.string(), z.unknown())
    .refine(
      data => !!data.meta && typeof data.meta === 'object' && !Array.isArray(data.meta),
      'WinLab state snapshot must contain a meta object'
    )
    .refine(
      data => data.ad == null,
      'Hosted Provider Snapshots cannot contain a legacy local AD directory'
    )
});

export type RuntimeProviderSnapshot = z.infer<typeof RuntimeProviderSnapshotSchema>;

export interface RuntimeInspectionSnapshot {
  machineId: string;
  computerName: string;
  pendingComputerName?: string;
  domain?: string;
  workgroup?: string;
  installedFeatures: string[];
  services: Record<string, string>;
  openWindows: Array<{ appId: string; title: string }>;
}
