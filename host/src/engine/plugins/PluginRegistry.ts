import type { LabRecord } from '../../types';
import type { CheckEvaluationResult, EvaluationContext } from '../validation/LabEvaluator';
import type { MachineKernel, RolePluginDefinition } from '../machine/MachineKernel';
import type { NetworkHookPlugin } from '../machine/MachineNetworkStack';
import type { ServicePluginDefinition } from '../machine/ServiceManager';
import type { LabWorld } from '../world/LabWorld';

export type CapabilityLoader = () => Promise<void>;

export type CustomCheckHandler = (
  rule: Record<string, unknown>,
  ctx: EvaluationContext
) => Promise<CheckEvaluationResult>;

export type CustomProvisionHandler = (
  action: Record<string, unknown>,
  lab: LabRecord
) => Promise<void> | void;

// --- Unified 6-Category Plugin Types (Phase 2) ---

export interface NetworkPluginDefinition {
  readonly id: string;
  readonly displayName: string;
  readonly description?: string;
  readonly capabilityId?: string;
  readonly createHook: (machine: MachineKernel) => NetworkHookPlugin;
}

export interface RegisteredServicePlugin extends ServicePluginDefinition {
  readonly capabilityId?: string;
}

export interface RegisteredRolePlugin extends RolePluginDefinition {
  readonly aliases?: readonly string[];
  readonly capabilityId?: string;
}

export interface UnifiedProvisionStep {
  readonly action: string;
  readonly machineId?: string;
  readonly capability?: string;
  readonly parameters: Record<string, unknown>;
}

export interface UnifiedProvisionContext {
  readonly world: LabWorld;
  readonly registry: HostPluginRegistry;
  readonly capabilities: readonly string[];
  readonly requireMachine: (machineId?: string) => MachineKernel;
}

export type WorldProvisionActionHandler = (
  step: UnifiedProvisionStep,
  ctx: UnifiedProvisionContext
) => Promise<void> | void;

export type WorldCheckHandler = (
  rule: Record<string, unknown>,
  world: LabWorld
) => Promise<CheckEvaluationResult> | CheckEvaluationResult;

export type ToolPluginKind = 'cmdlet' | 'native' | 'app' | 'slot';

export interface ToolPluginDefinition {
  readonly id: string;
  readonly kind: ToolPluginKind;
  readonly name: string;
  readonly description?: string;
  readonly capabilityId?: string;
  readonly requiredRoles?: readonly string[];
  readonly slotId?: string;
  readonly loader?: () => Promise<unknown>;
}

export interface ToolQueryOptions {
  readonly capabilities?: readonly string[];
  readonly installedRoles?: readonly string[];
  readonly kind?: ToolPluginKind;
  readonly slotId?: string;
}

export interface HostPluginRegistry {
  // Capability lazy-loading
  registerCapabilityModule(capabilityId: string, loader: CapabilityLoader): void;
  loadCapabilities(capabilityIds: string[]): Promise<string[]>;
  isCapabilityLoaded(capabilityId: string): boolean;
  listRegisteredCapabilities(): string[];

  // Legacy LabRecord-based Check & Provision handlers (kept for compatibility with LabEvaluator/LabProvisioner)
  registerCheckHandler(ruleType: string, handler: CustomCheckHandler, capabilityId?: string): void;
  getCheckHandler(ruleType: string, capabilities?: readonly string[]): CustomCheckHandler | undefined;
  registerProvisionHandler(actionType: string, handler: CustomProvisionHandler, capabilityId?: string): void;
  getProvisionHandler(actionType: string, capabilities?: readonly string[]): CustomProvisionHandler | undefined;

  // 1. NetworkPlugin
  registerNetworkPlugin(plugin: NetworkPluginDefinition): void;
  getNetworkPlugin(id: string, capabilities?: readonly string[]): NetworkPluginDefinition | undefined;
  listNetworkPlugins(capabilities?: readonly string[]): NetworkPluginDefinition[];

  // 2. ServicePlugin
  registerServicePlugin(plugin: RegisteredServicePlugin): void;
  getServicePlugin(name: string, capabilities?: readonly string[]): RegisteredServicePlugin | undefined;
  listServicePlugins(capabilities?: readonly string[]): RegisteredServicePlugin[];

  // 3. RolePlugin (supports aliases like 'AD-Domain-Services' -> 'ad-ds')
  registerRolePlugin(plugin: RegisteredRolePlugin): void;
  getRolePlugin(roleIdOrAlias: string, capabilities?: readonly string[]): RegisteredRolePlugin | undefined;
  listRolePlugins(capabilities?: readonly string[]): RegisteredRolePlugin[];

  // 4. ProvisionActionPlugin (world-native unified provisioning)
  registerWorldProvisionAction(actionType: string, handler: WorldProvisionActionHandler, capabilityId?: string): void;
  getWorldProvisionAction(actionType: string, capabilities?: readonly string[]): WorldProvisionActionHandler | undefined;
  listWorldProvisionActions(capabilities?: readonly string[]): string[];

  // 5. World-native CheckPlugin
  registerWorldCheck(ruleType: string, handler: WorldCheckHandler, capabilityId?: string): void;
  getWorldCheck(ruleType: string, capabilities?: readonly string[]): WorldCheckHandler | undefined;

  // 6. ToolPlugin (PowerShell cmdlets, native CLI, GUI apps, UI slots)
  registerToolPlugin(plugin: ToolPluginDefinition): void;
  getToolPlugin(id: string, capabilities?: readonly string[]): ToolPluginDefinition | undefined;
  listToolPlugins(options?: ToolQueryOptions): ToolPluginDefinition[];
}

function normalizeId(raw: string): string {
  return raw.trim().toLowerCase();
}

function isAllowedByCapabilities(
  ownerCapability: string | undefined,
  capabilities?: readonly string[]
): boolean {
  if (capabilities === undefined) return true;
  if (!ownerCapability) return true;
  const owner = normalizeId(ownerCapability);
  return capabilities.some(id => normalizeId(id) === owner);
}

/**
 * Unified microkernel plugin registry for WinLab.
 * Manages all 6 plugin categories (Network, Service, Role, ProvisionAction, Check, Tool)
 * with lazy dynamic import(), deduplicated loading, and per-lab capability gating.
 */
export function createPluginRegistry(): HostPluginRegistry {
  const loaders = new Map<string, CapabilityLoader>();
  const loaded = new Set<string>();
  const inflight = new Map<string, Promise<void>>();

  // Legacy handlers
  const checkHandlers = new Map<string, CustomCheckHandler>();
  const checkOwners = new Map<string, string>();
  const provisionHandlers = new Map<string, CustomProvisionHandler>();
  const provisionOwners = new Map<string, string>();

  // 6 unified plugin categories
  const networkPlugins = new Map<string, NetworkPluginDefinition>();
  const servicePlugins = new Map<string, RegisteredServicePlugin>();
  const rolePlugins = new Map<string, RegisteredRolePlugin>();
  const roleAliases = new Map<string, string>();
  const worldProvisionActions = new Map<string, { handler: WorldProvisionActionHandler; capabilityId?: string }>();
  const worldCheckHandlers = new Map<string, { handler: WorldCheckHandler; capabilityId?: string }>();
  const toolPlugins = new Map<string, ToolPluginDefinition>();

  return {
    registerCapabilityModule(capabilityId, loader) {
      loaders.set(normalizeId(capabilityId), loader);
    },

    async loadCapabilities(capabilityIds) {
      const newlyLoaded: string[] = [];
      await Promise.all(
        capabilityIds.map(async rawId => {
          const id = normalizeId(rawId);
          if (loaded.has(id)) return;
          const loader = loaders.get(id);
          if (!loader) return;

          let promise = inflight.get(id);
          if (!promise) {
            promise = loader()
              .then(() => {
                loaded.add(id);
                newlyLoaded.push(id);
              })
              .finally(() => {
                inflight.delete(id);
              });
            inflight.set(id, promise);
          }
          await promise;
        })
      );
      return newlyLoaded;
    },

    isCapabilityLoaded(capabilityId) {
      return loaded.has(normalizeId(capabilityId));
    },

    listRegisteredCapabilities() {
      return [...loaders.keys()];
    },

    // --- Legacy Check & Provision ---

    registerCheckHandler(ruleType, handler, capabilityId) {
      if (checkHandlers.has(ruleType)) throw new Error('Duplicate Check handler: ' + ruleType);
      checkHandlers.set(ruleType, handler);
      if (capabilityId) checkOwners.set(ruleType, normalizeId(capabilityId));
    },

    getCheckHandler(ruleType, capabilities) {
      if (capabilities !== undefined) {
        const owner = checkOwners.get(ruleType);
        if (!owner || !capabilities.some(id => normalizeId(id) === owner)) return undefined;
      }
      return checkHandlers.get(ruleType);
    },

    registerProvisionHandler(actionType, handler, capabilityId) {
      if (provisionHandlers.has(actionType)) throw new Error('Duplicate Provision handler: ' + actionType);
      provisionHandlers.set(actionType, handler);
      if (capabilityId) provisionOwners.set(actionType, normalizeId(capabilityId));
    },

    getProvisionHandler(actionType, capabilities) {
      if (capabilities !== undefined) {
        const owner = provisionOwners.get(actionType);
        if (!owner || !capabilities.some(id => normalizeId(id) === owner)) return undefined;
      }
      return provisionHandlers.get(actionType);
    },

    // --- 1. NetworkPlugin ---

    registerNetworkPlugin(plugin) {
      const key = normalizeId(plugin.id);
      if (!key) throw new Error('NetworkPlugin requires a non-empty id.');
      if (networkPlugins.has(key)) throw new Error('Duplicate NetworkPlugin: ' + plugin.id);
      networkPlugins.set(key, plugin);
    },

    getNetworkPlugin(id, capabilities) {
      const plugin = networkPlugins.get(normalizeId(id));
      if (!plugin) return undefined;
      return isAllowedByCapabilities(plugin.capabilityId, capabilities) ? plugin : undefined;
    },

    listNetworkPlugins(capabilities) {
      return [...networkPlugins.values()].filter(p => isAllowedByCapabilities(p.capabilityId, capabilities));
    },

    // --- 2. ServicePlugin ---

    registerServicePlugin(plugin) {
      const key = normalizeId(plugin.name);
      if (!key) throw new Error('ServicePlugin requires a non-empty name.');
      if (servicePlugins.has(key)) throw new Error('Duplicate ServicePlugin: ' + plugin.name);
      servicePlugins.set(key, plugin);
    },

    getServicePlugin(name, capabilities) {
      const plugin = servicePlugins.get(normalizeId(name));
      if (!plugin) return undefined;
      return isAllowedByCapabilities(plugin.capabilityId, capabilities) ? plugin : undefined;
    },

    listServicePlugins(capabilities) {
      return [...servicePlugins.values()].filter(p => isAllowedByCapabilities(p.capabilityId, capabilities));
    },

    // --- 3. RolePlugin ---

    registerRolePlugin(plugin) {
      const key = normalizeId(plugin.id);
      if (!key) throw new Error('RolePlugin requires a non-empty id.');
      if (rolePlugins.has(key) || roleAliases.has(key)) {
        throw new Error('Duplicate RolePlugin: ' + plugin.id);
      }
      for (const alias of plugin.aliases ?? []) {
        const aliasKey = normalizeId(alias);
        if (rolePlugins.has(aliasKey) || roleAliases.has(aliasKey)) {
          throw new Error('Duplicate RolePlugin alias: ' + alias);
        }
      }
      rolePlugins.set(key, plugin);
      for (const alias of plugin.aliases ?? []) {
        roleAliases.set(normalizeId(alias), key);
      }
    },

    getRolePlugin(roleIdOrAlias, capabilities) {
      const key = normalizeId(roleIdOrAlias);
      const canonical = rolePlugins.has(key) ? key : roleAliases.get(key);
      if (!canonical) return undefined;
      const plugin = rolePlugins.get(canonical);
      if (!plugin) return undefined;
      return isAllowedByCapabilities(plugin.capabilityId, capabilities) ? plugin : undefined;
    },

    listRolePlugins(capabilities) {
      return [...rolePlugins.values()].filter(p => isAllowedByCapabilities(p.capabilityId, capabilities));
    },

    // --- 4. ProvisionActionPlugin ---

    registerWorldProvisionAction(actionType, handler, capabilityId) {
      const key = normalizeId(actionType);
      if (!key) throw new Error('ProvisionActionPlugin requires a non-empty actionType.');
      if (worldProvisionActions.has(key)) {
        throw new Error('Duplicate World ProvisionAction: ' + actionType);
      }
      worldProvisionActions.set(key, {
        handler,
        capabilityId: capabilityId ? normalizeId(capabilityId) : undefined
      });
    },

    getWorldProvisionAction(actionType, capabilities) {
      const entry = worldProvisionActions.get(normalizeId(actionType));
      if (!entry) return undefined;
      return isAllowedByCapabilities(entry.capabilityId, capabilities) ? entry.handler : undefined;
    },

    listWorldProvisionActions(capabilities) {
      const out: string[] = [];
      for (const [key, entry] of worldProvisionActions.entries()) {
        if (isAllowedByCapabilities(entry.capabilityId, capabilities)) {
          out.push(key);
        }
      }
      return out.sort();
    },

    // --- 5. World CheckPlugin ---

    registerWorldCheck(ruleType, handler, capabilityId) {
      const key = normalizeId(ruleType);
      if (!key) throw new Error('World CheckPlugin requires a non-empty ruleType.');
      if (worldCheckHandlers.has(key)) {
        throw new Error('Duplicate World Check handler: ' + ruleType);
      }
      worldCheckHandlers.set(key, {
        handler,
        capabilityId: capabilityId ? normalizeId(capabilityId) : undefined
      });
    },

    getWorldCheck(ruleType, capabilities) {
      const entry = worldCheckHandlers.get(normalizeId(ruleType));
      if (!entry) return undefined;
      return isAllowedByCapabilities(entry.capabilityId, capabilities) ? entry.handler : undefined;
    },

    // --- 6. ToolPlugin ---

    registerToolPlugin(plugin) {
      const key = normalizeId(plugin.id);
      if (!key) throw new Error('ToolPlugin requires a non-empty id.');
      if (toolPlugins.has(key)) throw new Error('Duplicate ToolPlugin: ' + plugin.id);
      toolPlugins.set(key, plugin);
    },

    getToolPlugin(id, capabilities) {
      const plugin = toolPlugins.get(normalizeId(id));
      if (!plugin) return undefined;
      return isAllowedByCapabilities(plugin.capabilityId, capabilities) ? plugin : undefined;
    },

    listToolPlugins(options = {}) {
      const installedSet = options.installedRoles
        ? new Set(options.installedRoles.map(normalizeId))
        : null;
      return [...toolPlugins.values()].filter(plugin => {
        if (!isAllowedByCapabilities(plugin.capabilityId, options.capabilities)) return false;
        if (options.kind && plugin.kind !== options.kind) return false;
        if (options.slotId && plugin.slotId !== options.slotId) return false;
        if (installedSet && plugin.requiredRoles && plugin.requiredRoles.length > 0) {
          return plugin.requiredRoles.every(role => installedSet.has(normalizeId(role)));
        }
        return true;
      });
    }
  };
}

export const hostPlugins = createPluginRegistry();
