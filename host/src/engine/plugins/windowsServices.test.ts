import { expect, it } from 'vitest';
import { WINDOWS_SERVICES_LAB } from '../../labs/presets/windows-services';
import { UnifiedProvisioner } from '../provisioning/UnifiedProvisioner';
import { InMemoryPersistenceDriver } from '../world/PersistenceQueue';
import type { WorldConfiguration } from '../world/LabWorld';
import { createPluginRegistry } from './PluginRegistry';
import { registerBuiltinPlugins } from './builtinPlugins';

it('boots SCM without a desktop and keeps initial running state separate from startup policy', async () => {
  const registry = createPluginRegistry();
  registerBuiltinPlugins(registry);
  const provisioner = new UnifiedProvisioner(registry);
  const options = { persistenceDriver: new InMemoryPersistenceDriver<WorldConfiguration>() };
  const { world } = await provisioner.provision(WINDOWS_SERVICES_LAB, options);
  const machine = world.requireMachine('ws-01');
  expect(machine.services.get('WinLabReport')).toMatchObject({ status: 'running', startupType: 'manual' });
  expect(machine.services.get('Schedule')?.status).toBe('running');
  await machine.services.stop('Schedule');
  machine.services.setStartupType('Schedule', 'disabled');
  await machine.reboot();
  expect(machine.services.get('WinLabReport')?.status).toBe('stopped');
  expect(machine.services.get('Schedule')?.status).toBe('stopped');
  await world.dispose();
});
