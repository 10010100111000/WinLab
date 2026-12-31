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
  it('defaults to Lab 01 (Windows users and groups)', () => {
    expect(DEFAULT_LAB_PRESET.id).toBe('windows-users-groups');
    expect(resolveLabPreset(null).id).toBe('windows-users-groups');
    expect(resolveLabPreset(undefined).id).toBe('windows-users-groups');
    expect(resolveLabPreset('no-such-lab').id).toBe('windows-users-groups');
    expect(resolveLabPreset('windows-users-groups').title).toContain('用户与组');
    expect(labPresetIdFromUrl('?lab=windows-users-groups')).toBe('windows-users-groups');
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

  it('Lab 01 is a single standalone workstation with build-time rendered lesson HTML', () => {
    const lab = buildLabRecordFromSpec(DEFAULT_LAB_PRESET);
    expect(lab.metadata.id).toBe('windows-users-groups');
    expect(Object.keys(lab.blueprint.machines)).toEqual(['ws-01']);
    expect(lab.runtimeState.domains).toEqual({});
  });

  it('every preset task carries its lesson HTML (docHtml key matches the generated section)', () => {
    for (const spec of LAB_PRESETS) {
      for (const task of spec.tasks) {
        expect(task.docHtml, `${spec.id}/${task.id}`).toBeTruthy();
        expect(task.docHtml, `${spec.id}/${task.id}`).toContain('<');
        expect(task.docHtml, `${spec.id}/${task.id}`).not.toContain('教学实施附录');
      }
    }
  });
});
