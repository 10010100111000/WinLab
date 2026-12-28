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
  registerCheckHandler(ruleType: string, handler: CustomCheckHandler): void;
  getCheckHandler(ruleType: string): CustomCheckHandler | undefined;
  registerProvisionHandler(actionType: string, handler: CustomProvisionHandler): void;
  getProvisionHandler(actionType: string): CustomProvisionHandler | undefined;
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
  const provisionHandlers = new Map<string, CustomProvisionHandler>();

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

    registerCheckHandler(ruleType, handler) {
      checkHandlers.set(ruleType, handler);
    },

    getCheckHandler(ruleType) {
      return checkHandlers.get(ruleType);
    },

    registerProvisionHandler(actionType, handler) {
      provisionHandlers.set(actionType, handler);
    },

    getProvisionHandler(actionType) {
      return provisionHandlers.get(actionType);
    }
  };
}

export const hostPlugins = createPluginRegistry();
