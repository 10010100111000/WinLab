import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { LabWorld } from '../world/LabWorld';
import { evaluateCheckRule } from './LabEvaluator';
import { WINDOWS_USERS_GROUPS_LAB } from '../../labs/presets/windows-users-groups';
import { LabPackageSpecSchema } from '../../labs/schema';
import { hostPlugins } from '../plugins/PluginRegistry';

describe('LabProvisioner + LabEvaluator', () => {
  it('dispatches nested custom checks only for the active lab and reports failures', async () => {
    let calls = 0;
    hostPlugins.registerCheckHandler('test.sample', async parameters => {
      calls++;
      if (parameters.fail) throw new Error('Probe failed');
      return { passed: true, items: [{ label: 'sample', passed: true }] };
    }, 'sample');
    const base = {
      lab: buildLabRecordFromSpec(WINDOWS_USERS_GROUPS_LAB)
    };
    const rule = { type: 'custom' as const, handler: 'test.sample', capability: 'sample', parameters: {}, label: 'Sample' };
    for (const capabilities of [['sample'], ['other'], [], ['sample']]) {
      const result = await evaluateCheckRule({ type: 'all', rules: [rule] }, { ...base, capabilities });
      expect(result.passed).toBe(capabilities.includes('sample'));
    }
    expect(calls).toBe(2);
    expect(await evaluateCheckRule({ ...rule, parameters: { fail: true } }, { ...base, capabilities: ['sample'] }))
      .toMatchObject({ passed: false, items: [{ detail: 'Probe failed' }] });
  });
  it('isolates custom Check mutations from the authoritative evaluation input', async () => {
    const lab = buildLabRecordFromSpec(WINDOWS_USERS_GROUPS_LAB);
    const originalName = lab.metadata.name;
    const parameters = { note: 'original' };
    hostPlugins.registerCheckHandler('test.mutation', async (input, ctx) => {
      ctx.lab.metadata.name = 'Changed by plugin';
      input.note = 'changed';
      return { passed: true, items: [] };
    }, 'mutation');
    const result = await evaluateCheckRule(
      { type: 'custom', handler: 'test.mutation', capability: 'mutation', parameters, label: 'Isolated' },
      { lab, capabilities: ['mutation'] }
    );
    expect(result.passed).toBe(true);
    expect(lab.metadata.name).toBe(originalName);
    expect(parameters.note).toBe('original');
  });
  it('builds a multi-machine LabRecord supporting 3+ machines and non-server kinds', () => {
    const spec = LabPackageSpecSchema.parse({
      schemaVersion: 1,
      id: 'lab-3-machines',
      title: 'Three-Machine AD Lab',
      domain: 'corp.local',
      topology: {
        segments: [{ id: 'seg-corp', name: 'Corp LAN', cidr: '10.0.10.0/24', gateway: '10.0.10.1' }],
        machines: [
          {
            id: 'dc01',
            displayName: 'DC01',
            kind: 'windows-server',
            osProfileId: 'windows-server-2025',
            nics: [{ name: 'Ethernet', segmentId: 'seg-corp', ip: '10.0.10.10', dns: ['127.0.0.1'] }]
          },
          {
            id: 'ws01',
            displayName: 'WS01',
            kind: 'windows-workstation',
            osProfileId: 'windows-11-workstation',
            nics: [{ name: 'Ethernet', segmentId: 'seg-corp', ip: '10.0.10.20', dns: ['10.0.10.10'] }]
          },
          {
            id: 'kali01',
            displayName: 'KALI01',
            kind: 'linux-host',
            osProfileId: 'kali-linux',
            nics: [{ name: 'eth0', segmentId: 'seg-corp', ip: '10.0.10.50', dns: ['10.0.10.10'] }]
          }
        ]
      },
      credentials: [],
      setup: { steps: [] },
      tasks: [{ id: 't1', title: 'Intro', body: 'Start', check: { type: 'none' } }]
    });

    const lab = buildLabRecordFromSpec(spec);
    expect(Object.keys(lab.blueprint.machines)).toEqual(['dc01', 'ws01', 'kali01']);
    expect(lab.blueprint.machines.ws01.kind).toBe('windows-workstation');
    expect(lab.blueprint.machines.kali01.kind).toBe('linux-host');
    expect(lab.runtimeState.machineNetworks.ws01.interfaces['nic-ws01'].addresses[0].address).toBe('10.0.10.20');
  });

  it('evaluates nicConfig rules accurately with diagnostic details on failure', async () => {
    const lab = buildLabRecordFromSpec(WINDOWS_USERS_GROUPS_LAB);
    const passResult = await evaluateCheckRule(
      {
        type: 'nicConfig',
        machine: 'server-01',
        ip: '192.168.10.10',
        label: 'SERVER01 static IP'
      },
      {
        lab
      }
    );
    expect(passResult.passed).toBe(true);

    const failResult = await evaluateCheckRule(
      {
        type: 'nicConfig',
        machine: 'server-01',
        ip: '192.168.10.99',
        label: 'SERVER01 IP is .99'
      },
      {
        lab
      }
    );
    expect(failResult.passed).toBe(false);
    expect(failResult.items[0].detail).toContain('192.168.10.10');
  });


  it('evaluates feature and window checks against the live machine', async () => {
    const world = new LabWorld({ id: 'validation' });
    const machine = world.createMachine({ id: 'dc', kind: 'windows-server', osProfileId: 'windows-server-2025', computerName: 'DC01' });
    await machine.installRole({ id: 'dns', displayName: 'DNS' });
    machine.setVolatile('ui.openWindows', ['dnsmgmt']);
    const lab = buildLabRecordFromSpec(WINDOWS_USERS_GROUPS_LAB);
    const context = { lab, world };
    const feature = { type: 'featureInstalled', machine: 'dc', featureId: 'dns', label: 'DNS installed' } as const;
    const open = { type: 'windowOpen', machine: 'dc', appId: 'dnsmgmt', label: 'DNS Manager open' } as const;
    expect((await evaluateCheckRule(feature, context)).passed).toBe(true);
    expect((await evaluateCheckRule(open, context)).passed).toBe(true);
  });

  it('fails the domain-join check while the member restart is pending, passes after it', async () => {
    const lab = buildLabRecordFromSpec(WINDOWS_USERS_GROUPS_LAB);
    const state = lab.runtimeState as any;
    state.domains = { 'domain-1': { id: 'domain-1', dnsName: 'contoso.local', namingContextPartitionId: 'nc-1' } };
    state.directoryReplicas = { 'replica-1': { id: 'replica-1', partitionId: 'nc-1', objects: {
      'computer-1': { id: 'computer-1', lifecycle: 'live', objectClasses: ['top', 'person', 'organizationalPerson', 'user', 'computer'],
        distinguishedName: 'CN=WS01,CN=Computers,DC=contoso,DC=local',
        attributes: { name: [{ type: 'string', value: 'WS01' }] } }
    } } };
    state.machines['ws-01'] = { domainMembership: { kind: 'account-provisioned', phase: 'account-enabled',
      secureChannelState: 'not-established', domainId: 'domain-1', domainControllerId: 'dc-1',
      computerObjectId: 'computer-1', computerName: 'WS01', preparedAt: 0 } };
    const world = new LabWorld({ id: 'validation-join' });
    const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
    const rule = { type: 'adObject', domainName: 'contoso.local', objectType: 'computer', name: 'WS01',
      joinedMachine: 'ws-01', label: 'WS01 joined contoso.local' } as const;
    // Account prepared/enabled but secure channel not established: no pass.
    expect((await evaluateCheckRule(rule, { lab, world })).passed).toBe(false);
    // Join completed, restart still pending on the guest: still no pass.
    state.machines['ws-01'].domainMembership.phase = 'joined';
    state.machines['ws-01'].domainMembership.secureChannelState = 'established';
    machine.setExtensionState('os.settings', { pendingReboot: ['domain-membership'] });
    const pending = await evaluateCheckRule(rule, { lab, world });
    expect(pending.passed).toBe(false);
    expect(pending.items[0].detail).toContain('not restarted yet');
    // Restart completed (guest clears the pending reboot): pass.
    machine.setExtensionState('os.settings', { pendingReboot: [] });
    expect((await evaluateCheckRule(rule, { lab, world })).passed).toBe(true);
  });

  it('reports missing domain cleanly for adForest and adDomainController checks', async () => {
    const lab = buildLabRecordFromSpec(WINDOWS_USERS_GROUPS_LAB);
    const result = await evaluateCheckRule(
      {
        type: 'adForest',
        domainName: 'contoso.local',
        label: 'contoso.local forest exists'
      },
      {
        lab
      }
    );
    expect(result.passed).toBe(false);
    expect(result.items[0].detail).toContain('contoso.local');
  });
});
