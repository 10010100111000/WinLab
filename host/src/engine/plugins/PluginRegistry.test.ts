import { describe, expect, it, vi } from 'vitest';
import { createPluginRegistry } from './PluginRegistry';

describe('HostPluginRegistry', () => {
  it('lazily loads only requested capabilities and deduplicates concurrent loads', async () => {
    const registry = createPluginRegistry();
    const loadAd = vi.fn(async () => {
      await new Promise(resolve => setTimeout(resolve, 10));
    });
    const loadHyperV = vi.fn(async () => {});

    registry.registerCapabilityModule('ad', loadAd);
    registry.registerCapabilityModule('hyperv', loadHyperV);

    // Concurrent calls for the same capability should invoke loader only once
    await Promise.all([
      registry.loadCapabilities(['ad']),
      registry.loadCapabilities(['AD'])
    ]);

    expect(loadAd).toHaveBeenCalledTimes(1);
    expect(loadHyperV).not.toHaveBeenCalled();
    expect(registry.isCapabilityLoaded('ad')).toBe(true);
    expect(registry.isCapabilityLoaded('hyperv')).toBe(false);
  });

  it('registers and resolves custom Check and Provision handlers', async () => {
    const registry = createPluginRegistry();
    registry.registerCheckHandler('custom.aclCheck', async () => ({
      passed: true,
      items: [{ label: 'ACL verified', passed: true }]
    }));
    registry.registerProvisionHandler('custom.grantAcl', () => {});

    const checkFn = registry.getCheckHandler('custom.aclCheck');
    expect(checkFn).toBeDefined();
    const result = await checkFn!({}, {} as never);
    expect(result.passed).toBe(true);
    expect(registry.getProvisionHandler('custom.grantAcl')).toBeDefined();
  });
});
