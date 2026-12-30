import { describe, expect, it } from 'vitest';
import { LabPackageSpecSchema } from '../schema';
import { buildLabRecordFromSpec } from '../../engine/provisioning/LabProvisioner';
import { evaluateCheckRule } from '../../engine/validation/LabEvaluator';
import {
  DEFAULT_LAB_PRESET,
  LAB_PRESETS,
  labPresetIdFromUrl,
  resolveLabPreset
} from './index';

describe('lab preset registry', () => {
  it('defaults to the entry-level first-domain lab, not add-second-dc', () => {
    expect(DEFAULT_LAB_PRESET.id).toBe('first-domain');
    expect(resolveLabPreset(null).id).toBe('first-domain');
    expect(resolveLabPreset(undefined).id).toBe('first-domain');
    expect(resolveLabPreset('no-such-lab').id).toBe('first-domain');
  });

  it('resolves registered labs by ?lab=<id>', () => {
    expect(labPresetIdFromUrl('?lab=ad-lab-default')).toBe('ad-lab-default');
    expect(resolveLabPreset('ad-lab-default').title).toContain('Second Domain Controller');
    expect(resolveLabPreset('first-domain').title).toContain('First Domain');
    expect(labPresetIdFromUrl('')).toBeNull();
  });

  it('every preset parses against the schema with unique ids and task ids', () => {
    const ids = new Set<string>();
    for (const spec of LAB_PRESETS) {
      expect(LabPackageSpecSchema.parse(spec)).toBeTruthy();
      expect(ids.has(spec.id)).toBe(false);
      ids.add(spec.id);
      const taskIds = spec.tasks.map(task => task.id);
      expect(new Set(taskIds).size).toBe(taskIds.length);
      const machineIds = new Set(spec.topology.machines.map(machine => machine.id));
      for (const task of spec.tasks) {
        if (task.targetMachine) expect(machineIds.has(task.targetMachine)).toBe(true);
      }
    }
  });

  it('first-domain provisions a server plus a workstation under its own lab id', () => {
    const lab = buildLabRecordFromSpec(DEFAULT_LAB_PRESET);
    expect(lab.metadata.id).toBe('first-domain');
    expect(Object.keys(lab.blueprint.machines).sort()).toEqual(['server-01', 'ws-01']);
    expect(lab.blueprint.machines['ws-01'].kind).toBe('windows-workstation');
  });

  it('first-domain WS01 is a Windows 11 client and SERVER01 stays a server', () => {
    const machines = Object.fromEntries(
      DEFAULT_LAB_PRESET.topology.machines.map(machine => [machine.id, machine])
    );
    expect(machines['ws-01']).toMatchObject({
      displayName: 'WS01',
      kind: 'windows-workstation',
      osProfileId: 'windows-11-workstation',
      roleBadge: 'Workstation'
    });
    expect(machines['server-01']).toMatchObject({
      displayName: 'SERVER01',
      kind: 'windows-server',
      osProfileId: 'windows-server-2025',
      roleBadge: 'Server'
    });
  });

  it('first-domain does not pre-provision the Staff OU, alice, or Staff Policy GPO', async () => {
    // Setup only names the machines; the learner creates every AD object.
    expect(DEFAULT_LAB_PRESET.setup.run).toBeUndefined();
    expect(DEFAULT_LAB_PRESET.setup.steps.map(step => step.action)).toEqual([
      'machine.setIdentity',
      'machine.setIdentity'
    ]);

    const lab = buildLabRecordFromSpec(DEFAULT_LAB_PRESET);
    expect(lab.runtimeState.domains).toEqual({});
    expect(lab.runtimeState.domainControllers).toEqual({});
    expect(lab.runtimeState.directoryReplicas).toEqual({});

    for (const taskId of ['create-ou', 'create-user', 'create-gpo', 'link-gpo']) {
      const task = DEFAULT_LAB_PRESET.tasks.find(candidate => candidate.id === taskId);
      expect(task, taskId).toBeTruthy();
      expect((await evaluateCheckRule(task!.check, { lab })).passed, taskId).toBe(false);
    }
  });

  it('gpo check rule requires the GPO and its OU link in directory state', async () => {
    const lab = buildLabRecordFromSpec(DEFAULT_LAB_PRESET);
    const rule = {
      type: 'gpo' as const,
      domainName: 'contoso.local',
      name: 'Staff Policy',
      linkedToOu: 'Staff',
      label: 'linked'
    };
    const ctx = {
      lab
    };
    expect((await evaluateCheckRule(rule, ctx)).passed).toBe(false);

    const runtime = lab.runtimeState as unknown as Record<string, unknown>;
    runtime.domains = { d1: { id: 'd1', dnsName: 'contoso.local', namingContextPartitionId: 'domain-nc' } };
    runtime.directoryReplicas = {
      r1: {
        partitionId: 'domain-nc',
        objects: {
          gpo1: {
            id: 'gpo1',
            lifecycle: 'live',
            objectClasses: ['top', 'groupPolicyContainer'],
            attributes: { displayName: [{ type: 'string', value: 'Staff Policy' }] },
            distinguishedName: 'CN={x},CN=Policies,CN=System,DC=contoso,DC=local'
          },
          ou1: {
            id: 'ou1',
            lifecycle: 'live',
            objectClasses: ['top', 'organizationalUnit'],
            rdnAttribute: 'OU',
            rdnValue: 'Staff',
            attributes: {},
            distinguishedName: 'OU=Staff,DC=contoso,DC=local'
          }
        },
        linkedValues: {}
      }
    };
    const unlinked = await evaluateCheckRule(rule, ctx);
    expect(unlinked.passed).toBe(false);
    expect(unlinked.items[0].detail).toContain('not linked');

    (runtime.directoryReplicas as Record<string, { linkedValues: unknown }>).r1.linkedValues = {
      l1: { id: 'l1', kind: 'gpo-link', sourceObjectId: 'ou1', targetObjectId: 'gpo1', order: 1 }
    };
    expect((await evaluateCheckRule(rule, ctx)).passed).toBe(true);
  });
});
