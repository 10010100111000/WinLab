import { describe, expect, it } from 'vitest';
import { LabPackageSpecSchema } from '../schema';
import { buildLabRecordFromSpec } from '../../engine/provisioning/LabProvisioner';
import {
  LAB_CATALOG,
  labPresetIdFromUrl,
  loadLabPreset,
  resolveLabCatalogEntry
} from './index';

describe('lab preset catalog (lazy)', () => {
  it('defaults to Lab 01 (Windows users and groups)', async () => {
    expect(resolveLabCatalogEntry(null).id).toBe('windows-users-groups');
    expect(resolveLabCatalogEntry(undefined).id).toBe('windows-users-groups');
    expect(resolveLabCatalogEntry('no-such-lab').id).toBe('windows-users-groups');
    const spec = await loadLabPreset('windows-users-groups');
    expect(spec.title).toContain('用户与组');
    expect(labPresetIdFromUrl('?lab=windows-users-groups')).toBe('windows-users-groups');
    expect(labPresetIdFromUrl('')).toBeNull();
  });

  it('catalog ids are unique and every preset loads and parses', async () => {
    const ids = new Set<string>();
    for (const entry of LAB_CATALOG) {
      expect(ids.has(entry.id)).toBe(false);
      ids.add(entry.id);
      const spec = await entry.load();
      expect(spec.id).toBe(entry.id);
      expect(spec.title).toBe(entry.title);
      expect(LabPackageSpecSchema.parse(spec)).toBeTruthy();
      const taskIds = spec.tasks.map(task => task.id);
      expect(new Set(taskIds).size).toBe(taskIds.length);
      const machineIds = new Set(spec.topology.machines.map(machine => machine.id));
      for (const task of spec.tasks) {
        if (task.targetMachine) expect(machineIds.has(task.targetMachine)).toBe(true);
        expect(task.docHtml, `${spec.id}/${task.id}`).toBeTruthy();
        expect(task.docHtml, `${spec.id}/${task.id}`).toContain('<');
        expect(task.docHtml, `${spec.id}/${task.id}`).not.toContain('教学实施附录');
      }
    }
  });

  it('Lab 01 is a single standalone workstation', async () => {
    const lab = buildLabRecordFromSpec(await loadLabPreset(null));
    expect(lab.metadata.id).toBe('windows-users-groups');
    expect(Object.keys(lab.blueprint.machines)).toEqual(['ws-01']);
    expect(lab.runtimeState.domains).toEqual({});
  });
});
