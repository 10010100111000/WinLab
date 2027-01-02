import { z } from 'zod';

export const MachineKindSchema = z.enum([
  'windows-server',
  'windows-workstation',
  'linux-host'
]);

export const LabNicSpecSchema = z.object({
  name: z.string().min(1).default('Ethernet'),
  segmentId: z.string().min(1),
  ip: z.string().min(1).optional(),
  prefixLength: z.number().int().min(1).max(32).default(24),
  gateway: z.string().min(1).optional(),
  dns: z.array(z.string().min(1)).default([])
});

export const LabMachineSpecSchema = z.object({
  id: z.string().min(1),
  displayName: z.string().min(1),
  kind: MachineKindSchema.default('windows-server'),
  osProfileId: z.string().min(1).default('windows-server-2025'),
  osProfileVersion: z.string().min(1).default('winlab-1'),
  roleBadge: z.string().optional(),
  nics: z.array(LabNicSpecSchema).min(1),
  initialPower: z.enum(['running', 'stopped']).default('stopped'),
  autoLogon: z.boolean().default(true),
  initialRoles: z.array(z.string().min(1)).default([]),
  serviceAccounts: z.record(z.string(), z.string().min(1)).optional(),
  initialServices: z.record(z.string(), z.enum(['running', 'stopped'])).default({})
});

export const LabSegmentSpecSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  cidr: z.string().min(1),
  gateway: z.string().min(1).optional()
});

export const LabCredentialSpecSchema = z.object({
  machine: z.string().min(1),
  username: z.string().min(1),
  password: z.string(),
  note: z.string().optional(),
  /** Seed this account into the local Administrators group. The first
   * credential for a machine is the preset admin when none is flagged. */
  administrator: z.boolean().optional(),
  /** SAM record fields seeded with the account (Lab 20 fixtures). */
  fullName: z.string().optional(),
  description: z.string().optional(),
  enabled: z.boolean().optional(),
  /** Rename the built-in account with this RID to `username` instead of
   * creating a new account (Lab 20: renamed RID 500 administrator). */
  builtInRid: z.number().int().positive().optional()
});

/** Preset local SAM group seeded with the machine (members by username). */
export const LabLocalGroupSpecSchema = z.object({
  machine: z.string().min(1),
  name: z.string().min(1),
  description: z.string().optional(),
  members: z.array(z.string().min(1)).default([])
});

export const UnifiedProvisionStepSchema = z.object({
  action: z.string().min(1),
  machineId: z.string().min(1).optional(),
  capability: z.string().trim().min(1).optional(),
  parameters: z.record(z.string(), z.unknown()).default({})
});

export type UnifiedProvisionStepSpec = z.infer<typeof UnifiedProvisionStepSchema>;

export type CheckRule =
  | { type: 'custom'; handler: string; capability: string; parameters: Record<string, unknown>; label: string }
  | { type: 'none'; label?: string }
  | { type: 'all'; rules: CheckRule[]; label?: string }
  | { type: 'any'; rules: CheckRule[]; label?: string }
  | { type: 'not'; rule: CheckRule; label?: string }
  | { type: 'nicConfig'; machine: string; ip?: string; dnsIncludes?: string[]; label: string }
  | { type: 'adForest'; domainName: string; netbios?: string; label: string }
  | { type: 'adDomainController'; machine: string; domainName: string; isGlobalCatalog?: boolean; label: string }
  | {
      type: 'adObject';
      domainName: string;
      objectType: 'user' | 'group' | 'ou' | 'computer';
      name: string;
      parentOu?: string;
      joinedMachine?: string;
      label: string;
    }
  | { type: 'adReplication'; domainName: string; sourceDc: string; targetDc: string; label: string }
  | { type: 'gpo'; domainName: string; name: string; linkedToOu?: string; label: string }
  | { type: 'dnsZone'; machine: string; zoneName: string; adIntegrated?: boolean; label: string }
  | {
      type: 'dnsRecord';
      machine: string;
      zoneName: string;
      name: string;
      recordType: 'A' | 'SRV' | 'CNAME' | 'PTR';
      targetIncludes?: string;
      label: string;
    }
  | { type: 'computerName'; machine: string; equals: string; requireApplied?: boolean; label: string }
  | { type: 'featureInstalled'; machine: string; featureId: string; label: string }
  | { type: 'serviceState'; machine: string; serviceName: string; status?: 'running' | 'stopped'; label: string }
  | { type: 'windowOpen'; machine: string; appId: string; label: string };

export const CheckRuleSchema: z.ZodType<CheckRule> = z.lazy(() =>
  z.discriminatedUnion('type', [
    z.object({
      type: z.literal('custom'), handler: z.string().min(1), capability: z.string().trim().min(1),
      parameters: z.record(z.string(), z.unknown()).default({}), label: z.string().min(1)
    }),
    z.object({ type: z.literal('none'), label: z.string().optional() }),
    z.object({ type: z.literal('all'), rules: z.array(CheckRuleSchema).min(1), label: z.string().optional() }),
    z.object({ type: z.literal('any'), rules: z.array(CheckRuleSchema).min(1), label: z.string().optional() }),
    z.object({ type: z.literal('not'), rule: CheckRuleSchema, label: z.string().optional() }),
    z.object({
      type: z.literal('nicConfig'),
      machine: z.string().min(1),
      ip: z.string().min(1).optional(),
      dnsIncludes: z.array(z.string().min(1)).optional(),
      label: z.string().min(1)
    }),
    z.object({
      type: z.literal('adForest'),
      domainName: z.string().min(1),
      netbios: z.string().min(1).optional(),
      label: z.string().min(1)
    }),
    z.object({
      type: z.literal('adDomainController'),
      machine: z.string().min(1),
      domainName: z.string().min(1),
      isGlobalCatalog: z.boolean().optional(),
      label: z.string().min(1)
    }),
    z.object({
      type: z.literal('adObject'),
      domainName: z.string().min(1),
      objectType: z.enum(['user', 'group', 'ou', 'computer']),
      name: z.string().min(1),
      parentOu: z.string().min(1).optional(),
      joinedMachine: z.string().min(1).optional(),
      label: z.string().min(1)
    }),
    z.object({
      type: z.literal('adReplication'),
      domainName: z.string().min(1),
      sourceDc: z.string().min(1),
      targetDc: z.string().min(1),
      label: z.string().min(1)
    }),
    z.object({
      type: z.literal('gpo'),
      domainName: z.string().min(1),
      name: z.string().min(1),
      linkedToOu: z.string().min(1).optional(),
      label: z.string().min(1)
    }),
    z.object({
      type: z.literal('dnsZone'),
      machine: z.string().min(1),
      zoneName: z.string().min(1),
      adIntegrated: z.boolean().optional(),
      label: z.string().min(1)
    }),
    z.object({
      type: z.literal('dnsRecord'),
      machine: z.string().min(1),
      zoneName: z.string().min(1),
      name: z.string().min(1),
      recordType: z.enum(['A', 'SRV', 'CNAME', 'PTR']),
      targetIncludes: z.string().min(1).optional(),
      label: z.string().min(1)
    }),
    z.object({
      type: z.literal('computerName'),
      machine: z.string().min(1),
      equals: z.string().min(1),
      requireApplied: z.boolean().optional(),
      label: z.string().min(1)
    }),
    z.object({
      type: z.literal('featureInstalled'),
      machine: z.string().min(1),
      featureId: z.string().min(1),
      label: z.string().min(1)
    }),
    z.object({
      type: z.literal('serviceState'),
      machine: z.string().min(1),
      serviceName: z.string().min(1),
      status: z.enum(['running', 'stopped']).optional(),
      label: z.string().min(1)
    }),
    z.object({
      type: z.literal('windowOpen'),
      machine: z.string().min(1),
      appId: z.string().min(1),
      label: z.string().min(1)
    })
  ])
);

export const LabTaskSpecSchema = z.object({
  id: z.string().min(1),
  title: z.string().min(1),
  targetMachine: z.string().min(1).optional(),
  body: z.string().min(1),
  challengeBody: z.string().min(1).optional(),
  code: z.string().optional(),
  hint: z.string().optional(),
  /** Lesson HTML rendered at build time from docs/labs/*.md (see scripts/build-lab-docs.mjs). */
  docHtml: z.string().optional(),
  /** 知识介绍 segment HTML split from the same lesson section at build time;
   * present only when the section carries a `### 知识介绍` subheading. */
  knowledgeHtml: z.string().optional(),
  /** 任务 segment HTML split from the same lesson section at build time;
   * present only when the section carries a `### 任务` subheading. */
  taskHtml: z.string().optional(),
  /** Reference-only cheatsheet HTML extracted at build time from the same lesson doc. */
  cheatsheetHtml: z.string().optional(),
  check: CheckRuleSchema
});

export const LabPackageSpecSchema = z.object({
  schemaVersion: z.literal(1),
  id: z.string().min(1),
  title: z.string().min(1),
  summary: z.string().optional(),
  /** Lab 导读 HTML (lesson doc intro section), shown above the first task
   * in guided mode when present. */
  introHtml: z.string().optional(),
  domain: z.string().optional(),
  difficulty: z.enum(['beginner', 'intermediate', 'advanced']).default('intermediate'),
  estimatedMinutes: z.number().int().positive().default(20),
  capabilities: z.array(z.string().trim().min(1)).default(['ad', 'dns']),
  topology: z.object({
    segments: z.array(LabSegmentSpecSchema).min(1),
    machines: z.array(LabMachineSpecSchema).min(1)
  }),
  credentials: z.array(LabCredentialSpecSchema),
  localGroups: z.array(LabLocalGroupSpecSchema).default([]),
  setup: z.object({
    steps: z.array(UnifiedProvisionStepSchema).default([])
  }),
  tasks: z.array(LabTaskSpecSchema).min(1)
});

export type LabTaskSpec = z.infer<typeof LabTaskSpecSchema>;
export type LabPackageSpec = z.infer<typeof LabPackageSpecSchema> & {
  setup: z.infer<typeof LabPackageSpecSchema>['setup'] & {
    /**
     * Code-first headless setup: runs against real Host engines on the
     * unpublished draft LabRecord before the baseline is persisted.
     * Not part of the JSON schema; only available to in-repo presets.
     */
    run?: (ctx: import('../engine/provisioning/LabSetupContext').LabSetupContext) => Promise<void> | void;
  };
};
export type LabMachineSpec = z.infer<typeof LabMachineSpecSchema>;
export type LabCredentialSpec = z.infer<typeof LabCredentialSpecSchema>;
