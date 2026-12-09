import type { LabRecord, MachineRecord } from '../types';
import { RuntimeProviderSnapshotSchema, type RuntimeProviderSnapshot } from '../runtime/protocol';

const DB_NAME = 'adlab-host-v1';
const DB_VERSION = 1;
const DEFAULT_LAB_ID = 'ad-lab-default';

interface SnapshotRecord {
  key: string;
  labId: string;
  machineId: string;
  snapshot: RuntimeProviderSnapshot;
  updatedAt: number;
}

function createDefaultLab(): LabRecord {
  const machines: MachineRecord[] = [
    {
      id: 'server-01',
      displayName: 'SERVER01',
      osProfileId: 'windows-server-2025',
      osProfileVersion: 'winlab-1',
      powerState: 'stopped',
      ownershipMode: 'legacy-isolated'
    },
    {
      id: 'server-02',
      displayName: 'SERVER02',
      osProfileId: 'windows-server-2025',
      osProfileVersion: 'winlab-1',
      powerState: 'stopped',
      ownershipMode: 'legacy-isolated'
    }
  ];
  return {
    id: DEFAULT_LAB_ID,
    name: 'Active Directory Lab',
    schemaVersion: 1,
    machines,
    activeMachineId: machines[0].id,
    updatedAt: Date.now()
  };
}

export class LabRepository {
  private dbPromise: Promise<IDBDatabase> | null = null;

  private openDb(): Promise<IDBDatabase> {
    if (this.dbPromise) return this.dbPromise;
    this.dbPromise = new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, DB_VERSION);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains('labs')) db.createObjectStore('labs', { keyPath: 'id' });
        if (!db.objectStoreNames.contains('snapshots')) db.createObjectStore('snapshots', { keyPath: 'key' });
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error || new Error('Could not open AD Lab IndexedDB.'));
      request.onblocked = () => reject(new Error('AD Lab IndexedDB upgrade is blocked by another open tab.'));
    });
    return this.dbPromise;
  }

  async loadOrCreateDefault(): Promise<LabRecord> {
    const db = await this.openDb();
    return new Promise((resolve, reject) => {
      const transaction = db.transaction('labs', 'readwrite');
      const store = transaction.objectStore('labs');
      const request = store.get(DEFAULT_LAB_ID);
      let result: LabRecord | null = null;

      request.onsuccess = () => {
        if (request.result) {
          result = request.result as LabRecord;
        } else {
          result = createDefaultLab();
          store.put(result);
        }
      };
      transaction.oncomplete = () => {
        if (result) resolve(result);
        else reject(new Error('Could not initialize the default Lab.'));
      };
      transaction.onerror = () => reject(transaction.error || new Error('Could not read the Lab record.'));
      transaction.onabort = () => reject(transaction.error || new Error('Lab initialization was aborted.'));
    });
  }

  async saveLab(lab: LabRecord): Promise<void> {
    const db = await this.openDb();
    await new Promise<void>((resolve, reject) => {
      const transaction = db.transaction('labs', 'readwrite');
      transaction.objectStore('labs').put({ ...lab, updatedAt: Date.now() });
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error || new Error('Could not save the Lab.'));
      transaction.onabort = () => reject(transaction.error || new Error('Lab save was aborted.'));
    });
  }

  async getSnapshot(labId: string, machineId: string): Promise<RuntimeProviderSnapshot | null> {
    const db = await this.openDb();
    const key = labId + ':' + machineId;
    return new Promise((resolve, reject) => {
      const transaction = db.transaction('snapshots', 'readonly');
      const request = transaction.objectStore('snapshots').get(key);
      request.onsuccess = () => {
        const record = request.result as SnapshotRecord | undefined;
        if (!record) {
          resolve(null);
          return;
        }
        const parsed = RuntimeProviderSnapshotSchema.safeParse(record.snapshot);
        if (!parsed.success) {
          reject(new Error('Stored Runtime Provider Snapshot failed schema validation.'));
          return;
        }
        resolve(parsed.data);
      };
      request.onerror = () => reject(request.error || new Error('Could not read the Machine snapshot.'));
    });
  }

  async saveSnapshot(labId: string, snapshotInput: RuntimeProviderSnapshot): Promise<void> {
    const snapshot = RuntimeProviderSnapshotSchema.parse(snapshotInput);
    const db = await this.openDb();
    const key = labId + ':' + snapshot.machineId;
    await new Promise<void>((resolve, reject) => {
      const transaction = db.transaction('snapshots', 'readwrite');
      const store = transaction.objectStore('snapshots');
      const request = store.get(key);

      request.onsuccess = () => {
        const current = request.result as SnapshotRecord | undefined;
        // A later revision may already have been committed. Never overwrite it with an older message.
        if (current && current.snapshot.revision > snapshot.revision) return;
        if (current && current.snapshot.revision === snapshot.revision) {
          if (JSON.stringify(current.snapshot) !== JSON.stringify(snapshot)) {
            transaction.abort();
            reject(new Error('Conflicting Runtime snapshots use the same revision.'));
          }
          return;
        }
        const record: SnapshotRecord = {
          key,
          labId,
          machineId: snapshot.machineId,
          snapshot,
          updatedAt: Date.now()
        };
        store.put(record);
      };
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error || new Error('Could not persist the Machine snapshot.'));
      transaction.onabort = () => reject(transaction.error || new Error('Machine snapshot transaction was aborted.'));
    });
  }
}
