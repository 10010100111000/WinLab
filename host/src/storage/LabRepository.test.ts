import { IDBFactory } from 'fake-indexeddb';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { buildLabRecordFromSpec } from '../engine/provisioning/LabProvisioner';
import { FIRST_DOMAIN_LAB } from '../labs/presets/first-domain';
import { LabRepository } from './LabRepository';

describe('LabRepository reset generation guard', () => {
  const repo = new LabRepository();

  beforeEach(() => {
    vi.stubGlobal('indexedDB', new IDBFactory());
  });

  afterEach(async () => {
    await repo.close();
    vi.unstubAllGlobals();
  });

  it('drops a late pre-reset saveLab so reset directory state stays empty', async () => {
    // Pre-reset progress copy, as read by a writer that only lands after reset.
    const stale = buildLabRecordFromSpec({ ...FIRST_DOMAIN_LAB, title: 'Saved progress' });
    stale.metadata.runtimeRevision = 99;
    expect(await repo.saveLab(stale)).toBe(true);

    const reset = await repo.resetLab(buildLabRecordFromSpec(FIRST_DOMAIN_LAB));
    expect(reset.metadata.generation).toBe(1);
    expect(reset.runtimeState.forests).toEqual({});
    expect(reset.runtimeState.domains).toEqual({});
    expect(reset.runtimeState.directoryReplicas).toEqual({});

    // The stale whole-record write must not resurrect pre-reset state.
    expect(await repo.saveLab(stale)).toBe(false);
    const stored = await repo.getLab(FIRST_DOMAIN_LAB.id);
    expect(stored.metadata.name).toBe(FIRST_DOMAIN_LAB.title);
    expect(stored.metadata.generation).toBe(1);
    expect(stored.metadata.runtimeRevision).toBe(0);
    expect(stored.runtimeState.domains).toEqual({});
    expect(stored.runtimeState.directoryReplicas).toEqual({});
  });

  it('still accepts current-generation writes and advances generation on each reset', async () => {
    await repo.saveLab(buildLabRecordFromSpec(FIRST_DOMAIN_LAB));
    const firstReset = await repo.resetLab(buildLabRecordFromSpec(FIRST_DOMAIN_LAB));
    expect(firstReset.metadata.generation).toBe(1);

    const current = await repo.getLab(FIRST_DOMAIN_LAB.id);
    current.metadata.name = 'Renamed after reset';
    expect(await repo.saveLab(current)).toBe(true);
    expect((await repo.getLab(FIRST_DOMAIN_LAB.id)).metadata.name).toBe('Renamed after reset');

    const secondReset = await repo.resetLab(buildLabRecordFromSpec(FIRST_DOMAIN_LAB));
    expect(secondReset.metadata.generation).toBe(2);
    // A copy from the previous generation is now stale too.
    expect(await repo.saveLab(current)).toBe(false);
    expect((await repo.getLab(FIRST_DOMAIN_LAB.id)).metadata.name).toBe(FIRST_DOMAIN_LAB.title);
  });
});
