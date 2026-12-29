import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { evaluateCheckRule } from './LabEvaluator';
import { ADD_SECOND_DC_LAB } from '../../labs/presets/add-second-dc';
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
      lab: buildLabRecordFromSpec(ADD_SECOND_DC_LAB),
      inspectMachine: async () => null,
      getStoredSnapshot: async () => null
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
    const lab = buildLabRecordFromSpec(ADD_SECOND_DC_LAB);
    const originalName = lab.metadata.name;
    const parameters = { note: 'original' };
    hostPlugins.registerCheckHandler('test.mutation', async (input, ctx) => {
      ctx.lab.metadata.name = 'Changed by plugin';
      input.note = 'changed';
      return { passed: true, items: [] };
    }, 'mutation');
    const result = await evaluateCheckRule(
      { type: 'custom', handler: 'test.mutation', capability: 'mutation', parameters, label: 'Isolated' },
      { lab, capabilities: ['mutation'], inspectMachine: async () => null, getStoredSnapshot: async () => null }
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
      setup: { hostActions: [], machineActions: {} },
      tasks: [{ id: 't1', title: 'Intro', body: 'Start', check: { type: 'none' } }]
    });

    const lab = buildLabRecordFromSpec(spec);
    expect(Object.keys(lab.blueprint.machines)).toEqual(['dc01', 'ws01', 'kali01']);
    expect(lab.blueprint.machines.ws01.kind).toBe('windows-workstation');
    expect(lab.blueprint.machines.kali01.kind).toBe('linux-host');
    expect(lab.runtimeState.machineNetworks.ws01.interfaces['nic-ws01'].addresses[0].address).toBe('10.0.10.20');
  });

  it('evaluates nicConfig rules accurately with diagnostic details on failure', async () => {
    const lab = buildLabRecordFromSpec(ADD_SECOND_DC_LAB);
    const passResult = await evaluateCheckRule(
      {
        type: 'nicConfig',
        machine: 'server-02',
        ip: '192.168.10.11',
        dnsIncludes: ['192.168.10.10'],
        label: 'SERVER02 static IP & DNS'
      },
      {
        lab,
        inspectMachine: async () => null,
        getStoredSnapshot: async () => null
      }
    );
    expect(passResult.passed).toBe(true);

    const failResult = await evaluateCheckRule(
      {
        type: 'nicConfig',
        machine: 'server-02',
        ip: '192.168.10.99',
        label: 'SERVER02 IP is .99'
      },
      {
        lab,
        inspectMachine: async () => null,
        getStoredSnapshot: async () => null
      }
    );
    expect(failResult.passed).toBe(false);
    expect(failResult.items[0].detail).toContain('192.168.10.11');
  });

  it('evaluates guest featureInstalled and windowOpen via live inspectMachine', async () => {
    const lab = buildLabRecordFromSpec(ADD_SECOND_DC_LAB);
    const result = await evaluateCheckRule(
      {
        type: 'all',
        rules: [
          { type: 'featureInstalled', machine: 'server-01', featureId: 'AD-Domain-Services', label: 'AD DS installed' },
          { type: 'windowOpen', machine: 'server-01', appId: 'aduc', label: 'ADUC open' }
        ]
      },
      {
        lab,
        inspectMachine: async machineId => ({
          machineId,
          computerName: 'SERVER01',
          installedFeatures: ['AD-Domain-Services', 'RSAT-ADDS-Tools'],
          services: { ntds: 'running' },
          openWindows: [{ appId: 'aduc', title: 'Active Directory Users and Computers' }]
        }),
        getStoredSnapshot: async () => null
      }
    );
    expect(result.passed).toBe(true);
    expect(result.items).toHaveLength(2);
    expect(result.items.every(i => i.passed)).toBe(true);
  });

  it('reports missing domain cleanly for adForest and adDomainController checks', async () => {
    const lab = buildLabRecordFromSpec(ADD_SECOND_DC_LAB);
    const result = await evaluateCheckRule(
      {
        type: 'adForest',
        domainName: 'contoso.local',
        label: 'contoso.local forest exists'
      },
      {
        lab,
        inspectMachine: async () => null,
        getStoredSnapshot: async () => null
      }
    );
    expect(result.passed).toBe(false);
    expect(result.items[0].detail).toContain('contoso.local');
  });
});
