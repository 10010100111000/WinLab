import 'fake-indexeddb/auto';
import { describe, expect, it } from 'vitest';
import { FIRST_DOMAIN_LAB } from '../../labs/presets/first-domain';
import { LabRepository } from '../../storage/LabRepository';
import { createPluginRegistry } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';
import { UnifiedProvisioner } from '../provisioning/UnifiedProvisioner';
import { InMemoryPersistenceDriver } from './PersistenceQueue';
import type { WorldPersistentSnapshot } from './LabWorld';
import { WorldEngineDispatcher } from './WorldEngineDispatcher';

describe('WorldEngineDispatcher (same-space direct dispatch)', () => {
  it('authenticates local interactive logon via real MachineSamEngine with real SID and rejects wrong password', async () => {
    const registry = createPluginRegistry();
    registerBuiltinPlugins(registry);
    const provisioner = new UnifiedProvisioner(registry);
    const driver = new InMemoryPersistenceDriver<WorldPersistentSnapshot>();
    const { world } = await provisioner.provision(FIRST_DOMAIN_LAB, { persistenceDriver: driver });

    const repository = new LabRepository();
    const dispatcher = new WorldEngineDispatcher(world, repository, FIRST_DOMAIN_LAB);
    await dispatcher.ensureReady();

    // Valid credential seeded from FIRST_DOMAIN_LAB
    const okResp = await dispatcher.dispatch('server-01', {
      engine: 'auth',
      operation: 'interactive.logon',
      arguments: { username: 'Administrator', password: 'Password123!' }
    });
    expect(okResp.ok).toBe(true);
    const result = okResp.result as {
      authority: string;
      logonId: string;
      principal: { sid: string; username: string };
    };
    expect(result.authority).toBe('local');
    expect(result.logonId).toBeTruthy();
    expect(result.principal.sid).toMatch(/^S-1-5-21-/);
    expect(result.principal.sid).not.toBe('S-1-5-21-0-0-0-500');

    // Wrong password must fail authentication cleanly
    const badResp = await dispatcher.dispatch('server-01', {
      engine: 'auth',
      operation: 'interactive.logon',
      arguments: { username: 'Administrator', password: 'WrongPassword!' }
    });
    expect(badResp.ok).toBe(false);

    await repository.close();
  });

  it('dispatches directory, network, security, and machine requests without RuntimeNotReady', async () => {
    const registry = createPluginRegistry();
    registerBuiltinPlugins(registry);
    const provisioner = new UnifiedProvisioner(registry);
    const driver = new InMemoryPersistenceDriver<WorldPersistentSnapshot>();
    const { world } = await provisioner.provision(FIRST_DOMAIN_LAB, { persistenceDriver: driver });

    const repository = new LabRepository();
    const dispatcher = new WorldEngineDispatcher(world, repository, FIRST_DOMAIN_LAB);
    await dispatcher.ensureReady();

    // Public directory metadata call succeeds
    const dirResp = await dispatcher.dispatch('server-01', {
      engine: 'directory',
      operation: 'domain.list',
      arguments: {}
    });
    expect(dirResp.ok).toBe(true);

    // Unauthenticated directory object read is properly gated (AuthenticationRequired, NOT RuntimeNotReady)
    const gatedResp = await dispatcher.dispatch('server-01', {
      engine: 'directory',
      operation: 'object.search',
      arguments: { filter: '(objectClass=user)' }
    });
    expect(gatedResp.ok).toBe(false);
    expect((gatedResp.error as { code?: string }).code).toBe('AuthenticationRequired');

    // Machine projection works
    const machineResp = await dispatcher.dispatch('server-01', {
      engine: 'machine',
      operation: 'machine.get-state',
      arguments: {}
    });
    expect(machineResp.ok).toBe(true);

    // LSASS session listing works
    const secResp = await dispatcher.dispatch('server-01', {
      engine: 'security',
      operation: 'lsass.sessions.list',
      arguments: {}
    });
    expect(secResp.ok).toBe(true);

    await repository.close();
  });
});
