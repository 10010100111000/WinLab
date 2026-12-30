import { IDBFactory, IDBObjectStore } from 'fake-indexeddb';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { ADD_SECOND_DC_LAB as spec } from '../../labs/presets/add-second-dc';
import { LabRepository } from '../../storage/LabRepository';
import { buildLabRecordFromSpec, resetLabToSpecBaseline } from './LabProvisioner';
import { hostPlugins } from '../plugins/PluginRegistry';

const repo = new LabRepository();
hostPlugins.registerProvisionHandler('test.draft', async (parameters, lab) => {
  lab.metadata.name = 'Provisioned';
  if (parameters.fail) throw new Error('Provision failed');
}, 'test');
hostPlugins.registerProvisionHandler('test.invalid', (_parameters, lab) => {
  lab.metadata.name = '';
}, 'test');
const old = buildLabRecordFromSpec({ ...spec, title: 'Saved progress' });
const snapshot = {
  machineId: Object.keys(old.blueprint.machines)[0],
  providerId: 'winlab', schemaVersion: 1, revision: 1, capturedAt: 123,
  data: { meta: { oobeDone: true } }
} as const;

beforeEach(async () => {
  vi.stubGlobal('indexedDB', new IDBFactory());
  await repo.saveLab(old);
  await repo.saveSnapshot(spec.id, snapshot);
});

it('commits custom provisioning only after every action succeeds and gates it by capability', async () => {
  const step = { action: 'custom', capability: 'test', parameters: { handler: 'test.draft' } };
  const input = { ...spec, capabilities: ['test'], setup: { ...spec.setup, steps: [step] } };
  const before = await repo.getLab(spec.id);
  for (const failing of [
    { ...input, capabilities: [] },
    { ...input, setup: { ...input.setup, steps: [{ ...step, parameters: { handler: 'test.draft', fail: true } }] } },
    { ...input, setup: { ...input.setup, steps: [{ ...step, parameters: { handler: 'test.invalid' } }] } }
  ]) {
    await expect(resetLabToSpecBaseline(failing, repo)).rejects.toThrow();
    expect(await repo.getLab(spec.id)).toEqual(before);
    expect(await repo.getSnapshot(spec.id, snapshot.machineId)).toEqual(snapshot);
  }
  expect(buildLabRecordFromSpec.bind(null, input)).toThrow('prepareLabRecordFromSpec');
  expect((await resetLabToSpecBaseline(input, repo)).metadata.name).toBe('Provisioned');
  expect(await repo.getSnapshot(spec.id, snapshot.machineId)).toBeNull();
});

afterEach(async () => {
  await repo.close();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it('persists a v4 upgrade and preserves the other lab with matching machine IDs across reset', async () => {
  const other = buildLabRecordFromSpec({ ...spec, id: 'second-lab', title: 'Independent progress' });
  const otherSnapshot = { ...snapshot, revision: 7, data: { meta: { oobeDone: false } } };
  await repo.saveSnapshot(other.metadata.id, otherSnapshot);
  await repo.close();

  // Seed the old format directly so the current writer cannot normalize it before migration.
  const open = indexedDB.open('adlab-host-v1');
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    open.onsuccess = () => resolve(open.result);
    open.onerror = () => reject(open.error);
  });
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction('labs-v2', 'readwrite');
      tx.objectStore('labs-v2').put({ ...other, schemaVersion: 4 });
      tx.oncomplete = () => resolve();
      tx.onabort = () => reject(tx.error);
    });
    expect(await repo.getLab(other.metadata.id)).toEqual(other);
    await resetLabToSpecBaseline(spec, repo);
    await repo.close();
    const raw = db.transaction('labs-v2').objectStore('labs-v2').get(other.metadata.id);
    await new Promise<void>((resolve, reject) => {
      raw.onsuccess = () => resolve();
      raw.onerror = () => reject(raw.error);
    });
    expect(raw.result).toEqual(other);
    expect(await repo.getSnapshot(spec.id, snapshot.machineId)).toBeNull();
    expect(await repo.getSnapshot(other.metadata.id, snapshot.machineId)).toEqual(otherSnapshot);
  } finally {
    db.close();
  }
});

it.each(['construction', 'write abort'])('preserves the saved lab and snapshots after %s failure', async mode => {
  const before = await repo.getLab(spec.id);
  const input = { ...spec };
  if (mode === 'construction') {
    Object.defineProperty(input, 'topology', { get() { throw new Error('Invalid topology'); } });
  } else {
    const put = IDBObjectStore.prototype.put;
    vi.spyOn(IDBObjectStore.prototype, 'put').mockImplementationOnce(function (this: IDBObjectStore, value) {
      const request = put.call(this, value);
      request.onsuccess = () => this.transaction.abort();
      return request;
    });
  }
  await expect(resetLabToSpecBaseline(input, repo)).rejects.toThrow();
  await repo.close();
  expect(await repo.getLab(spec.id)).toEqual(before);
  expect(await repo.getSnapshot(spec.id, snapshot.machineId)).toEqual(snapshot);
});

it('clears only the target lab snapshots and persists its baseline across reopen', async () => {
  await repo.saveSnapshot('other', snapshot);
  await repo.saveSnapshot(spec.id, { ...snapshot, machineId: 'another' });
  await resetLabToSpecBaseline(spec, repo);
  await repo.close();
  expect((await repo.getLab(spec.id))?.metadata.name).toBe(spec.title);
  expect(await repo.getSnapshot(spec.id, snapshot.machineId)).toBeNull();
  expect(await repo.getSnapshot(spec.id, 'another')).toBeNull();
  expect(await repo.getSnapshot('other', snapshot.machineId)).toEqual(snapshot);
});
