import { describe, expect, it } from 'vitest';
import { createPluginRegistry } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins, type FirewallRule } from '../plugins/builtinPlugins';
import { InMemoryPersistenceDriver } from '../world/PersistenceQueue';
import { LabWorld, type WorldPersistentSnapshot } from '../world/LabWorld';
import { baselineKeyFor, reattachRolePlugins, specHashFor, UnifiedProvisioner } from './UnifiedProvisioner';
import { FIRST_DOMAIN_LAB } from '../../labs/presets/first-domain';
import { ADD_SECOND_DC_LAB } from '../../labs/presets/add-second-dc';
import { LabPackageSpecSchema } from '../../labs/schema';

describe('UnifiedProvisioner', () => {
  it('provisions real presets (first-domain and add-second-dc) headlessly with zero iframe dependency', async () => {
    const registry = createPluginRegistry();
    registerBuiltinPlugins(registry);
    const provisioner = new UnifiedProvisioner(registry);

    // 1. FIRST_DOMAIN_LAB
    const driver1 = new InMemoryPersistenceDriver<WorldPersistentSnapshot>();
    const res1 = await provisioner.provision(FIRST_DOMAIN_LAB, { persistenceDriver: driver1 });
    expect(res1.executedSteps).toBe(2); // os.setIdentity on server-01 and ws-01
    expect(res1.world.requireMachine('server-01').identity.computerName).toBe('SERVER01');
    expect(res1.world.requireMachine('server-01').net.listNics()[0].ip).toBe('192.168.10.10');
    expect(res1.world.requireMachine('ws-01').identity.computerName).toBe('WS01');
    expect(res1.world.requireMachine('ws-01').net.listNics()[0].dnsServers).toEqual(['192.168.10.10']);
    // Both active and baseline snapshots are committed
    expect(await driver1.load(FIRST_DOMAIN_LAB.id)).not.toBeNull();
    expect(await driver1.load(baselineKeyFor(FIRST_DOMAIN_LAB.id))).not.toBeNull();

    // 2. ADD_SECOND_DC_LAB
    const driver2 = new InMemoryPersistenceDriver<WorldPersistentSnapshot>();
    const res2 = await provisioner.provision(ADD_SECOND_DC_LAB, { persistenceDriver: driver2 });
    expect(res2.world.requireMachine('server-01').net.listNics()[0].ip).toBe('192.168.10.10');
    expect(res2.world.requireMachine('server-02').net.listNics()[0].ip).toBe('192.168.10.11');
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

    const driver = new InMemoryPersistenceDriver<WorldPersistentSnapshot>();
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

    await provisioner.resetToBaseline(world, spec, driver);
    const restoredDc01 = world.requireMachine('dc01');
    expect(restoredDc01.identity.computerName).toBe('DC01');
    expect(restoredDc01.powerState).toBe('running');
    expect(restoredDc01.ports.isListening('udp', 53)).toBe(true);
    expect(restoredDc01.ports.isListening('tcp', 389)).toBe(true);
  });

  it('rolls back atomically without touching persisted data on unsupported role or disabled capability', async () => {
    const registry = createPluginRegistry();
    registerBuiltinPlugins(registry);
    const provisioner = new UnifiedProvisioner(registry);
    const driver = new InMemoryPersistenceDriver<WorldPersistentSnapshot>();

    // Pre-existing saved lab snapshot must remain untouched when a new provision fails
    await driver.save('broken-lab', {
      schemaVersion: 1,
      id: 'broken-lab',
      name: 'Existing Good Snapshot',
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
    expect((await driver.load('broken-lab'))?.name).toBe('Existing Good Snapshot');
    expect(await driver.load(baselineKeyFor('broken-lab'))).toBeNull();
  });

  it('rebuilds a legacy baseline without specHash instead of restoring stale pre-reset state', async () => {
    const registry = createPluginRegistry();
    registerBuiltinPlugins(registry);
    const provisioner = new UnifiedProvisioner(registry);
    const driver = new InMemoryPersistenceDriver<WorldPersistentSnapshot>();
    const { world, baselineSnapshot } = await provisioner.provision(FIRST_DOMAIN_LAB, {
      persistenceDriver: driver
    });
    expect(baselineSnapshot.specHash).toBe(specHashFor(FIRST_DOMAIN_LAB));

    // Simulate a baseline baked by an older build (no specHash) in which the
    // learner had already promoted a DC and created Staff/alice/Staff Policy:
    // resetting must not resurrect any of it (tasks 10-13 must not pre-pass).
    const stale = structuredClone(baselineSnapshot);
    delete (stale as { specHash?: string }).specHash;
    const staleServer = stale.machines['server-01'] as unknown as {
      identity: { domain: string | null };
      installedRoles: string[];
      extensions: Record<string, unknown>;
    };
    staleServer.identity.domain = 'contoso.local';
    staleServer.installedRoles = ['ad-ds', 'dns'];
    staleServer.extensions['legacy.directory'] = ['Staff', 'alice', 'Staff Policy'];
    await driver.save(baselineKeyFor(FIRST_DOMAIN_LAB.id), stale);
    await driver.save(FIRST_DOMAIN_LAB.id, stale);

    const reset = await provisioner.resetToBaseline(world, FIRST_DOMAIN_LAB, driver);
    const server = world.requireMachine('server-01');
    expect(server.identity.domain).toBeNull();
    expect(server.listRoles()).toEqual([]);
    expect(server.getExtensionState('legacy.directory')).toBeUndefined();
    expect(reset.specHash).toBe(specHashFor(FIRST_DOMAIN_LAB));
    expect((await driver.load(baselineKeyFor(FIRST_DOMAIN_LAB.id)))?.specHash)
      .toBe(specHashFor(FIRST_DOMAIN_LAB));
    expect((await driver.load(FIRST_DOMAIN_LAB.id))?.machines['server-01'].identity.domain)
      .toBeNull();
  });

  it('rebuilds the baseline when the spec changed since it was provisioned', async () => {
    const registry = createPluginRegistry();
    registerBuiltinPlugins(registry);
    const provisioner = new UnifiedProvisioner(registry);
    const driver = new InMemoryPersistenceDriver<WorldPersistentSnapshot>();
    const { world } = await provisioner.provision(FIRST_DOMAIN_LAB, { persistenceDriver: driver });

    const changedSpec = {
      ...FIRST_DOMAIN_LAB,
      setup: {
        ...FIRST_DOMAIN_LAB.setup,
        steps: FIRST_DOMAIN_LAB.setup.steps.map(step =>
          step.machineId === 'server-01'
            ? { ...step, parameters: { ...step.parameters, computerName: 'DC01' } }
            : step
        )
      }
    };
    expect(specHashFor(changedSpec)).not.toBe(specHashFor(FIRST_DOMAIN_LAB));

    await provisioner.resetToBaseline(world, changedSpec, driver);
    expect(world.requireMachine('server-01').identity.computerName).toBe('DC01');
    expect((await driver.load(baselineKeyFor(FIRST_DOMAIN_LAB.id)))?.specHash)
      .toBe(specHashFor(changedSpec));

    // Same-spec reset reuses the rebuilt baseline without another rebuild:
    // tampering only the active snapshot still resets to DC01.
    await provisioner.resetToBaseline(world, changedSpec, driver);
    expect(world.requireMachine('server-01').identity.computerName).toBe('DC01');
  });

  it('restores snapshots containing non-plugin feature IDs (fileandstorage-services, rsat-ad-tools) without throwing', async () => {
    const registry = createPluginRegistry();
    registerBuiltinPlugins(registry);

    const legacySnapshot: WorldPersistentSnapshot = {
      schemaVersion: 1,
      id: 'legacy-bricked-lab',
      name: 'Legacy Bricked Snapshot',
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

    const world = new LabWorld({ id: 'legacy-bricked-lab', name: 'Legacy Bricked Snapshot', capabilities: ['dns', 'ad'] });
    await world.restoreFromSnapshot(legacySnapshot);
    await expect(reattachRolePlugins(world, registry)).resolves.toBeUndefined();

    const dc01 = world.requireMachine('dc01');
    expect(dc01.listRoles()).toEqual(['dns', 'fileandstorage-services', 'rsat-ad-tools']);
    await dc01.boot();
    expect(dc01.ports.isListening('udp', 53)).toBe(true);
  });
});
