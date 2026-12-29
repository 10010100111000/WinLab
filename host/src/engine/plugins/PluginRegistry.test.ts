import { describe, expect, it, vi } from 'vitest';
import { createPluginRegistry } from './PluginRegistry';

describe('HostPluginRegistry', () => {
  it('allows a fresh load after a failed activation', async () => {
    const registry = createPluginRegistry();
    const load = vi.fn(async () => {}).mockRejectedValueOnce(new Error('offline'));
    registry.registerCapabilityModule('ad', load);
    await expect(registry.loadCapabilities(['ad'])).rejects.toThrow('offline');
    expect(registry.isCapabilityLoaded('ad')).toBe(false);
    await expect(registry.loadCapabilities(['ad'])).resolves.toEqual(['ad']);
    expect(load).toHaveBeenCalledTimes(2);
  });

  it('gates cached Check handlers by the active lab and rejects duplicate ownership', () => {
    const registry = createPluginRegistry();
    const check = vi.fn();
    registry.registerCheckHandler('sample', check, 'ad');
    expect(registry.getCheckHandler('sample', ['AD'])).toBe(check);
    expect(registry.getCheckHandler('sample', ['dns'])).toBeUndefined();
    expect(registry.getCheckHandler('sample', [])).toBeUndefined();
    expect(registry.getCheckHandler('sample', ['ad'])).toBe(check);
    expect(() => registry.registerCheckHandler('sample', check, 'dns')).toThrow('Duplicate');
  });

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
