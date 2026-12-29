import { describe, expect, it } from 'vitest';
import { LabPackageSpecSchema } from '../schema';
import { buildLabRecordFromSpec } from '../../engine/provisioning/LabProvisioner';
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
});
