import { describe, expect, it } from 'vitest';
import { createPluginRegistry } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins, type FirewallRule } from '../plugins/builtinPlugins';
import { InMemoryPersistenceDriver } from '../world/PersistenceQueue';
import { LabWorld, type WorldConfiguration } from '../world/LabWorld';
import { reattachRolePlugins, savedConfigIncompatibility, UnifiedProvisioner } from './UnifiedProvisioner';
import { WINDOWS_USERS_GROUPS_LAB } from '../../labs/presets/windows-users-groups';
import { LabPackageSpecSchema } from '../../labs/schema';

describe('UnifiedProvisioner', () => {
  it('provisions the real Lab 01 preset headlessly with zero iframe dependency', async () => {
    const registry = createPluginRegistry();
    registerBuiltinPlugins(registry);
    const provisioner = new UnifiedProvisioner(registry);

    const driver = new InMemoryPersistenceDriver<WorldConfiguration>();
    const res = await provisioner.provision(WINDOWS_USERS_GROUPS_LAB, { persistenceDriver: driver });
    expect(res.executedSteps).toBe(1); // machine.setIdentity on server-01
    expect(res.world.requireMachine('ws-01').identity.computerName).toBe('WS01');
    expect(res.world.requireMachine('ws-01').net.listNics()[0].ip).toBe('192.168.10.10');
    expect(driver.keys()).toEqual([WINDOWS_USERS_GROUPS_LAB.id]);
    expect(res.world.listMachines().every(machine => machine.powerState === 'running')).toBe(true);
    expect(await driver.load(WINDOWS_USERS_GROUPS_LAB.id)).not.toBeNull();
  });

  it('executes unified setup.steps, installs roles/ports, enforces firewall rules, and supports clean baseline reset', async () => {
    const registry = createPluginRegistry();
    registerBuiltinPlugins(registry);

    // Register a custom capability-gated provision action
    registry.registerWorldProvisionAction(
      'custom.seedLabFlag',
      (step, ctx) => {
        const m = ctx.requireMachine(step.machineId);
        m.setExtensionState('lab.flag', step.parameters.flag);
      },
      'custom-lab'
    );

    const spec = LabPackageSpecSchema.parse({
      schemaVersion: 1,
      id: 'unified-e2e-lab',
      title: 'Unified Provisioning E2E',
      domain: 'corp.local',
      capabilities: ['ad', 'dns', 'custom-lab'],
      topology: {
        segments: [
          { id: 'seg-lan', name: 'LAN', cidr: '192.168.50.0/24', gateway: '192.168.50.1' }
        ],
        machines: [
          {
            id: 'dc01',
            displayName: 'DC01',
            kind: 'windows-server',
            nics: [{ name: 'Ethernet', segmentId: 'seg-lan', ip: '192.168.50.10', prefixLength: 24, dns: ['127.0.0.1'] }],
            initialPower: 'running',
            initialRoles: ['DNS']
          },
          {
            id: 'ws01',
            displayName: 'WS01',
            kind: 'windows-workstation',
            nics: [{ name: 'Ethernet', segmentId: 'seg-lan', ip: '192.168.50.20', prefixLength: 24, dns: ['192.168.50.10'] }],
            initialPower: 'running'
          }
        ]
      },
      credentials: [],
      setup: {
        steps: [
          { action: 'machine.setIdentity', machineId: 'dc01', parameters: { computerName: 'DC01', domain: 'corp.local' } },
          { action: 'machine.installRoles', machineId: 'dc01', parameters: { roles: ['AD-Domain-Services'] } },
          { action: 'custom.seedLabFlag', machineId: 'dc01', capability: 'custom-lab', parameters: { flag: 'FLAG{READY}' } },
          {
            action: 'machine.setExtension',
            machineId: 'dc01',
            parameters: {
              key: 'firewall.rules',
              value: [
                { id: 'block-ldaps', direction: 'inbound', protocol: 'tcp', port: 636, action: 'block', enabled: true }
              ] satisfies FirewallRule[]
            }
          }
        ]
      },
      tasks: [{ id: 't1', title: 'Start', body: 'Start', check: { type: 'none' } }]
    });

    const driver = new InMemoryPersistenceDriver<WorldConfiguration>();
    const provisioner = new UnifiedProvisioner(registry);
    const { world } = await provisioner.provision(spec, { persistenceDriver: driver });

    const dc01 = world.requireMachine('dc01');
    expect(dc01.powerState).toBe('running');
    expect(dc01.hasRole('dns')).toBe(true);
    expect(dc01.hasRole('ad-ds')).toBe(true);
    expect(dc01.getExtensionState('lab.flag')).toBe('FLAG{READY}');

    // Cross-machine LDAP (389) and DNS (53) work over VirtualNetwork
    const dnsReply = await world.network.send('ws01', '192.168.50.10', 'udp', 53, 'corp.local');
    expect(dnsReply.accepted).toBe(true);
    const ldapReply = await world.network.send('ws01', '192.168.50.10', 'tcp', 389, 'RootDSE');
    expect(ldapReply.accepted).toBe(true);

    // LDAPS (636) is blocked by the Windows Firewall NetworkPlugin
    const ldapsReply = await world.network.send('ws01', '192.168.50.10', 'tcp', 636, 'RootDSE');
    expect(ldapsReply.accepted).toBe(false);
    expect(ldapsReply.code).toBe('FIREWALL_BLOCKED');

    // Mutate live state then reset to baseline
    dc01.setComputerName('RENAMED');
    await dc01.services.stop('DNS');
    expect(dc01.ports.isListening('udp', 53)).toBe(false);

    await world.dispose();
    expect(dc01.powerState).toBe('stopped');
    const reset = await provisioner.provision(spec, { persistenceDriver: driver });
    const restoredDc01 = reset.world.requireMachine('dc01');
    expect(restoredDc01).not.toBe(dc01);
    dc01.setComputerName('RETIRED');
    expect(world.persistence.hasPending()).toBe(false);
    expect(restoredDc01.identity.computerName).toBe('DC01');
    expect(restoredDc01.powerState).toBe('running');
    expect(restoredDc01.ports.isListening('udp', 53)).toBe(true);
    expect(restoredDc01.ports.isListening('tcp', 389)).toBe(true);
  });

  it('rolls back atomically without touching persisted data on unsupported role or disabled capability', async () => {
    const registry = createPluginRegistry();
    registerBuiltinPlugins(registry);
    const provisioner = new UnifiedProvisioner(registry);
    const driver = new InMemoryPersistenceDriver<WorldConfiguration>();

    // Pre-existing saved lab configuration must remain untouched when a new provision fails
    await driver.save('broken-lab', {
      schemaVersion: 1,
      id: 'broken-lab',
      name: 'Existing Good Configuration',
      capabilities: [],
      segments: [],
      machines: {},
      updatedAt: 1
    });

    const brokenSpec = LabPackageSpecSchema.parse({
      schemaVersion: 1,
      id: 'broken-lab',
      title: 'Broken Lab',
      capabilities: ['dns'],
      topology: {
        segments: [{ id: 'seg-1', name: 'LAN', cidr: '10.0.0.0/24' }],
        machines: [
          { id: 'm1', displayName: 'M1', nics: [{ name: 'Eth', segmentId: 'seg-1', ip: '10.0.0.2', prefixLength: 24 }] }
        ]
      },
      credentials: [],
      setup: {
        steps: [
          { action: 'machine.installRoles', machineId: 'm1', parameters: { roles: ['Hyper-V'] } }
        ]
      },
      tasks: [{ id: 't1', title: 'T', body: 'T', check: { type: 'none' } }]
    });

    await expect(provisioner.provision(brokenSpec, { persistenceDriver: driver })).rejects.toThrow(/NotSupported/);
    expect((await driver.load('broken-lab'))?.name).toBe('Existing Good Configuration');
  });

  it('rebuilds a stale save whose machine list no longer matches the preset instead of throwing', async () => {
    const registry = createPluginRegistry();
    registerBuiltinPlugins(registry);
    const provisioner = new UnifiedProvisioner(registry);
    const driver = new InMemoryPersistenceDriver<WorldConfiguration>();

    // Save from the previous Lab 01 preset: single server machine "server-01".
    const stale: WorldConfiguration = {
      schemaVersion: 1,
      id: WINDOWS_USERS_GROUPS_LAB.id,
      name: 'Lab 01：Windows 用户与组',
      capabilities: ['local-sam'],
      segments: [{ id: 'seg-lan-01', name: 'Default LAN', cidr: '192.168.10.0/24', gateway: '192.168.10.1' }],
      machines: {
        'server-01': {
          id: 'server-01',
          displayName: 'SERVER01',
          kind: 'windows-server',
          osProfileId: 'windows-server-2025',
          identity: { computerName: 'SERVER01', workgroup: 'WORKGROUP', domain: null },
          installedRoles: [],
          network: { nics: [], routes: [] },
          services: {},
          extensions: {}
        }
      },
      updatedAt: 1
    };
    expect(savedConfigIncompatibility(stale, WINDOWS_USERS_GROUPS_LAB)).toMatch(/server-01/);
    await driver.save(WINDOWS_USERS_GROUPS_LAB.id, stale);

    const world = await provisioner.open(WINDOWS_USERS_GROUPS_LAB, { persistenceDriver: driver });
    expect(world.listMachines().map(m => m.id)).toEqual(['ws-01']);
    expect(world.requireMachine('ws-01').powerState).toBe('running');
    // The rebuilt configuration replaces the stale save.
    expect(Object.keys((await driver.load(WINDOWS_USERS_GROUPS_LAB.id))?.machines ?? {})).toEqual(['ws-01']);
    await world.dispose();

    // A save that still matches the preset is reopened as-is, not rebuilt.
    const reopened = await provisioner.open(WINDOWS_USERS_GROUPS_LAB, { persistenceDriver: driver });
    expect(reopened.listMachines().map(m => m.id)).toEqual(['ws-01']);
    expect(savedConfigIncompatibility(reopened.exportConfiguration(), WINDOWS_USERS_GROUPS_LAB)).toBeNull();
    await reopened.dispose();
  });

  it('loads configuration containing non-plugin feature IDs (fileandstorage-services, rsat-ad-tools) without throwing', async () => {
    const registry = createPluginRegistry();
    registerBuiltinPlugins(registry);

    const legacyConfig: WorldConfiguration = {
      schemaVersion: 1,
      id: 'legacy-bricked-lab',
      name: 'Legacy Bricked Configuration',
      capabilities: ['dns', 'ad'],
      segments: [{ id: 'seg-lan', name: 'LAN', cidr: '192.168.10.0/24', gateway: '192.168.10.1' }],
      machines: {
        dc01: {
          id: 'dc01',
          displayName: 'DC01',
          kind: 'windows-server',
          osProfileId: 'ws2025',
          identity: { computerName: 'DC01', workgroup: 'WORKGROUP', domain: null },
          installedRoles: ['dns', 'fileandstorage-services', 'rsat-ad-tools'],
          network: {
            nics: [
              {
                id: 'nic-dc01-0',
                name: 'Ethernet',
                macAddress: '02-AD-00-00-00-01',
                segmentId: 'seg-lan',
                enabled: true,
                dhcp: false,
                ip: '192.168.10.10',
                prefixLength: 24,
                gateway: '192.168.10.1',
                dnsServers: ['127.0.0.1'],
                searchSuffixes: []
              }
            ],
            routes: []
          },
          services: {},
          extensions: {}
        }
      },
      updatedAt: Date.now()
    };

    const world = new LabWorld({ id: 'legacy-bricked-lab', name: 'Legacy Bricked Configuration', capabilities: ['dns', 'ad'] });
    world.loadConfiguration(legacyConfig);
    await expect(reattachRolePlugins(world, registry)).resolves.toBeUndefined();

    const dc01 = world.requireMachine('dc01');
    expect(dc01.listRoles()).toEqual(['dns', 'fileandstorage-services', 'rsat-ad-tools']);
    await dc01.boot();
    expect(dc01.ports.isListening('udp', 53)).toBe(true);
  });
});
