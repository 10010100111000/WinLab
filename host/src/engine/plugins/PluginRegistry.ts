import type { LabRecord } from '../../types';
import type { CheckEvaluationResult, EvaluationContext } from '../validation/LabEvaluator';

export type CapabilityLoader = () => Promise<void>;

export type CustomCheckHandler = (
  rule: Record<string, unknown>,
  ctx: EvaluationContext
) => Promise<CheckEvaluationResult>;

export type CustomProvisionHandler = (
  action: Record<string, unknown>,
  lab: LabRecord
) => Promise<void> | void;

export interface HostPluginRegistry {
  registerCapabilityModule(capabilityId: string, loader: CapabilityLoader): void;
  loadCapabilities(capabilityIds: string[]): Promise<string[]>;
  isCapabilityLoaded(capabilityId: string): boolean;
  listRegisteredCapabilities(): string[];
  registerCheckHandler(ruleType: string, handler: CustomCheckHandler, capabilityId?: string): void;
  getCheckHandler(ruleType: string, capabilities?: readonly string[]): CustomCheckHandler | undefined;
  registerProvisionHandler(actionType: string, handler: CustomProvisionHandler, capabilityId?: string): void;
  getProvisionHandler(actionType: string, capabilities?: readonly string[]): CustomProvisionHandler | undefined;
}

/**
 * Microkernel plugin registry for the Host platform.
 * Enables lazy dynamic import() of capability modules, custom Check evaluators,
 * and custom Provisioning actions without bloating the core bundle.
 */
export function createPluginRegistry(): HostPluginRegistry {
  const loaders = new Map<string, CapabilityLoader>();
  const loaded = new Set<string>();
  const inflight = new Map<string, Promise<void>>();
  const checkHandlers = new Map<string, CustomCheckHandler>();
  const checkOwners = new Map<string, string>();
  const provisionHandlers = new Map<string, CustomProvisionHandler>();
  const provisionOwners = new Map<string, string>();

  return {
    registerCapabilityModule(capabilityId, loader) {
      loaders.set(capabilityId.toLowerCase(), loader);
    },

    async loadCapabilities(capabilityIds) {
      const newlyLoaded: string[] = [];
      await Promise.all(
        capabilityIds.map(async rawId => {
          const id = rawId.toLowerCase();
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
      return loaded.has(capabilityId.toLowerCase());
    },

    listRegisteredCapabilities() {
      return [...loaders.keys()];
    },

    registerCheckHandler(ruleType, handler, capabilityId) {
      if (checkHandlers.has(ruleType)) throw new Error('Duplicate Check handler: ' + ruleType);
      checkHandlers.set(ruleType, handler);
      if (capabilityId) checkOwners.set(ruleType, capabilityId.trim().toLowerCase());
    },

    getCheckHandler(ruleType, capabilities) {
      if (capabilities !== undefined) {
        const owner = checkOwners.get(ruleType);
        if (!owner || !capabilities.some(id => id.trim().toLowerCase() === owner)) return undefined;
      }
      return checkHandlers.get(ruleType);
    },

    registerProvisionHandler(actionType, handler, capabilityId) {
      if (provisionHandlers.has(actionType)) throw new Error('Duplicate Provision handler: ' + actionType);
      provisionHandlers.set(actionType, handler);
      if (capabilityId) provisionOwners.set(actionType, capabilityId.trim().toLowerCase());
    },

    getProvisionHandler(actionType, capabilities) {
      if (capabilities !== undefined) {
        const owner = provisionOwners.get(actionType);
        if (!owner || !capabilities.some(id => id.trim().toLowerCase() === owner)) return undefined;
      }
      return provisionHandlers.get(actionType);
    }
  };
}

export const hostPlugins = createPluginRegistry();
