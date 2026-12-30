import { RuntimeProviderSnapshotSchema, type RuntimeProviderSnapshot } from './snapshot-schema';
import type {
  LabRecord,
  MachineDefinition,
  MachineNetworkConfig,
  MachineRuntimeState,
  NetworkInterfaceDefinition
} from '../types';
import { LabRecordSchema } from './lab-schema';

const DB_NAME = 'adlab-host-v1';
const DB_VERSION = 3;
const DEFAULT_LAB_ID = 'ad-lab-default';

interface SnapshotRecord {
  key: string;
  labId: string;
  machineId: string;
  snapshot: RuntimeProviderSnapshot;
  updatedAt: number;
}

interface MutationResult<T> {
  value: T;
  changed: boolean;
}

function slug(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9._-]/g, '-').slice(0, 80) || 'machine';
}

function emptyDirectoryState() {
  return {
    machineCapabilities: {},
    forests: {},
    domains: {},
    directoryPartitions: {},
    domainControllers: {},
    directoryReplicas: {},
    sysvolReplicas: {},
    directoryRevision: 0,
    directoryEvents: [],
    directoryEventSequence: 0
  };
}

function macFor(index: number): string {
  const value = Math.max(1, index) >>> 0;
  return '02-AD-00-' + [
    (value >>> 16) & 255,
    (value >>> 8) & 255,
    value & 255
  ].map(part => part.toString(16).padStart(2, '0')).join('-').toUpperCase();
}

function machineDefinition(labId: string, id: string, displayName: string, osProfileId: string, osProfileVersion: string): MachineDefinition {
  return {
    id,
    labId,
    displayName,
    kind: 'windows-server',
    osProfileId,
    osProfileVersion,
    hardware: { vcpu: 2, memoryMB: 4096 },
    tags: []
  };
}

function networkConfig(interfaceId: string, address: string, interfaceIndex: number): MachineNetworkConfig {
  return {
    interfaces: {
      [interfaceId]: {
        interfaceId,
        interfaceIndex,
        adminState: 'up',
        addresses: [{ address, prefixLength: 24, origin: 'static' }],
        dhcp: { enabled: false, state: 'disabled' },
        dnsServers: [],
        searchSuffixes: []
      }
    },
    routes: [],
    arpCache: []
  };
}

function buildLab(
  labId: string,
  name: string,
  machines: Array<{
    id: string;
    displayName: string;
    osProfileId: string;
    osProfileVersion: string;
    powerState: 'stopped' | 'running' | 'starting' | 'stopping' | 'error';
    ownershipMode: 'legacy-isolated' | 'canonical';
    providerSnapshotRevision?: number;
  }>
): LabRecord {
  const now = Date.now();
  const machineDefinitions: Record<string, MachineDefinition> = {};
  const machineRuntime: Record<string, MachineRuntimeState> = {};
  const networkInterfaces: Record<string, NetworkInterfaceDefinition> = {};
  const machineNetworks: Record<string, MachineNetworkConfig> = {};
  const networkAttachments: Record<string, {
    id: string;
    labId: string;
    endpoint: { kind: 'machine-nic'; interfaceId: string };
    segmentId: string;
    enabled: boolean;
  }> = {};
  const nodes: Record<string, { x: number; y: number }> = {};

  machines.forEach((machine, index) => {
    const machineId = machine.id;
    const nicId = 'nic-' + slug(machineId);
    const attachmentId = 'attachment-' + slug(machineId);
    const address = '192.168.10.' + String(10 + index);
    machineDefinitions[machineId] = machineDefinition(
      labId,
      machineId,
      machine.displayName,
      machine.osProfileId,
      machine.osProfileVersion
    );
    const bootState = machine.powerState === 'running' ? 'ready'
      : machine.powerState === 'error' ? 'failed'
      : machine.powerState === 'starting' ? 'booting'
      : machine.powerState === 'stopping' ? 'restarting'
      : 'off';
    if (machine.ownershipMode === 'canonical') {
      machineRuntime[machineId] = {
        machineId,
        revision: 0,
        powerState: machine.powerState,
        bootState,
        ownershipMode: 'canonical',
        system: {},
        localSecurity: {},
        installedRoles: {},
        windowsServices: {},
        filesystem: {},
        registry: {},
        eventLog: {},
        extensions: {}
      };
    } else {
      machineRuntime[machineId] = {
        machineId,
        revision: 0,
        powerState: machine.powerState,
        bootState,
        ownershipMode: 'legacy-isolated',
        providerSnapshotRevision: machine.providerSnapshotRevision || 0
      };
    }
    networkInterfaces[nicId] = {
      id: nicId,
      labId,
      machineId,
      name: 'Ethernet',
      macAddress: macFor(index + 1),
      adapterType: 'ethernet',
      enabledByDefault: true
    };
    networkAttachments[attachmentId] = {
      id: attachmentId,
      labId,
      endpoint: { kind: 'machine-nic', interfaceId: nicId },
      segmentId: 'segment-lan-01',
      enabled: true
    };
    machineNetworks[machineId] = networkConfig(nicId, address, 6 + index);
    nodes[machineId] = { x: 120 + (index % 4) * 220, y: 120 + Math.floor(index / 4) * 150 };
  });

  return {
    format: 'ad-lab',
    schemaVersion: 5,
    metadata: {
      id: labId,
      name,
      createdAt: now,
      updatedAt: now,
      blueprintRevision: 1,
      runtimeRevision: 1,
      layoutRevision: 1,
      tags: []
    },
    blueprint: {
      labId,
      machines: machineDefinitions,
      networkInterfaces,
      networkSegments: {
        'segment-lan-01': {
          id: 'segment-lan-01',
          labId,
          name: 'LAN01',
          kind: 'ethernet',
          mtu: 1500,
          description: 'Default shared Lab Ethernet segment'
        }
      },
      subnets: {
        'subnet-lan-01': {
          id: 'subnet-lan-01',
          labId,
          cidr: '192.168.10.0/24',
          addressFamily: 'ipv4',
          description: 'Default Lab IPv4 subnet'
        }
      },
      networkDevices: {},
      networkAttachments,
      networkLinks: {}
    },
    runtimeState: {
      machines: machineRuntime,
      machineNetworks,
      networkDevices: {},
      networkRevision: 0,
      networkEvents: [],
      services: {},
      serviceRevision: 0,
      serviceEvents: [],
      ...emptyDirectoryState(),
      clock: { mode: 'realtime', simulatedNow: now, speed: 1, paused: false }
    },
    layout: {
      nodes,
      viewport: { x: 0, y: 0, zoom: 1 }
    }
  };
}

export function createDefaultLab(): LabRecord {
  return buildLab(DEFAULT_LAB_ID, 'Active Directory Lab', [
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
  ]);
}

function migrateLegacyLab(raw: Record<string, unknown>): LabRecord {
  const legacyMachines = Array.isArray(raw.machines) ? raw.machines as Array<Record<string, unknown>> : [];
  const machines = legacyMachines.map((machine, index) => ({
    id: String(machine.id || 'server-' + String(index + 1).padStart(2, '0')),
    displayName: String(machine.displayName || machine.id || 'SERVER' + String(index + 1).padStart(2, '0')),
    osProfileId: String(machine.osProfileId || 'windows-server-2025'),
    osProfileVersion: String(machine.osProfileVersion || 'winlab-1'),
    powerState: (['stopped', 'running', 'starting', 'stopping', 'error'].includes(String(machine.powerState))
      ? String(machine.powerState) : 'stopped') as 'stopped' | 'running' | 'starting' | 'stopping' | 'error',
    ownershipMode: machine.ownershipMode === 'canonical' ? 'canonical' as const : 'legacy-isolated' as const
  }));
  return buildLab(
    String(raw.id || DEFAULT_LAB_ID),
    String(raw.name || 'Active Directory Lab'),
    machines.length ? machines : createDefaultLab().metadata.id === DEFAULT_LAB_ID
      ? [
          { id: 'server-01', displayName: 'SERVER01', osProfileId: 'windows-server-2025', osProfileVersion: 'winlab-1', powerState: 'stopped', ownershipMode: 'legacy-isolated' },
          { id: 'server-02', displayName: 'SERVER02', osProfileId: 'windows-server-2025', osProfileVersion: 'winlab-1', powerState: 'stopped', ownershipMode: 'legacy-isolated' }
        ]
      : []
  );
}

export function migrateSchema2Lab(raw: unknown): { value: unknown; changed: boolean } {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { value: raw, changed: false };
  const record = raw as Record<string, unknown>;
  if (record.schemaVersion !== 2) return { value: raw, changed: false };
  const runtimeState = record.runtimeState && typeof record.runtimeState === 'object'
    ? record.runtimeState as Record<string, unknown>
    : {};
  return {
    value: {
      ...record,
      schemaVersion: 4,
      runtimeState: {
        ...runtimeState,
        services: {},
        serviceRevision: 0,
        serviceEvents: [],
        ...emptyDirectoryState()
      }
    },
    changed: true
  };
}

export function migrateSchema3Lab(raw: unknown): { value: unknown; changed: boolean } {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { value: raw, changed: false };
  const record = raw as Record<string, unknown>;
  if (record.schemaVersion !== 3) return { value: raw, changed: false };
  const runtimeState = record.runtimeState && typeof record.runtimeState === 'object'
    ? record.runtimeState as Record<string, unknown>
    : {};
  return {
    value: {
      ...record,
      schemaVersion: 4,
      runtimeState: {
        ...runtimeState,
        ...emptyDirectoryState()
      }
    },
    changed: true
  };
}

export function migrateSchema4Lab(raw: unknown): { value: unknown; changed: boolean } {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { value: raw, changed: false };
  const record = raw as Record<string, unknown>;
  if (record.schemaVersion !== 4) return { value: raw, changed: false };
  const runtimeState = record.runtimeState && typeof record.runtimeState === 'object'
    ? record.runtimeState as Record<string, unknown>
    : {};
  const forests = runtimeState.forests && typeof runtimeState.forests === 'object'
    ? runtimeState.forests as Record<string, Record<string, unknown>>
    : {};
  const domains = runtimeState.domains && typeof runtimeState.domains === 'object'
    ? runtimeState.domains as Record<string, Record<string, unknown>>
    : {};
  const migratedDomains: Record<string, Record<string, unknown>> = {};
  for (const [domainId, domain] of Object.entries(domains)) {
    const forest = forests[String(domain.forestId)];
    if (forest && forest.rootDomainId === domainId) {
      migratedDomains[domainId] = { ...domain, kind: 'forest-root' };
      delete migratedDomains[domainId].parentDomainId;
      continue;
    }
    const domainName = typeof domain.dnsName === 'string' ? domain.dnsName.toLowerCase() : '';
    const parent = Object.entries(domains)
      .filter(([candidateId, candidate]) => candidateId !== domainId
        && candidate.forestId === domain.forestId
        && typeof candidate.dnsName === 'string'
        && domainName.endsWith('.' + candidate.dnsName.toLowerCase()))
      .sort((a, b) => String(b[1].dnsName).length - String(a[1].dnsName).length)[0];
    migratedDomains[domainId] = parent
      ? { ...domain, kind: 'child', parentDomainId: parent[0] }
      : { ...domain, kind: 'tree-root' };
    if (!parent) delete migratedDomains[domainId].parentDomainId;
  }
  return {
    value: {
      ...record,
      schemaVersion: 5,
      runtimeState: { ...runtimeState, domains: migratedDomains }
    },
    changed: true
  };
}

export function migrateLabRecord(raw: unknown): { value: unknown; changed: boolean } {
  let value = raw;
  let changed = false;
  for (const migrate of [migrateSchema2Lab, migrateSchema3Lab, migrateSchema4Lab]) {
    const result = migrate(value);
    if (result.changed) {
      value = result.value;
      changed = true;
    }
  }
  return { value, changed };
}

export class LabRepository {
  private dbPromise: Promise<IDBDatabase> | null = null;
  private readonly runtimeProjections = new Map<string, (lab: LabRecord) => void>();

  setRuntimeProjection(labId: string, project: (lab: LabRecord) => void): void {
    this.runtimeProjections.set(labId, project);
  }

  async close(): Promise<void> {
    if (this.dbPromise) {
      const db = await this.dbPromise.catch(() => null);
      db?.close();
    }
    this.dbPromise = null;
  }

  private openDb(): Promise<IDBDatabase> {
    if (this.dbPromise) return this.dbPromise;
    const promise = new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, DB_VERSION);
      request.onupgradeneeded = () => {
        const db = request.result;
        // Keep the v1 "labs" store intact for migration. Lab Packages remain in the metadata.id-keyed labs-v2 store.
        if (!db.objectStoreNames.contains('labs')) db.createObjectStore('labs', { keyPath: 'id' });
        if (!db.objectStoreNames.contains('labs-v2')) db.createObjectStore('labs-v2', { keyPath: 'metadata.id' });
        if (!db.objectStoreNames.contains('snapshots')) db.createObjectStore('snapshots', { keyPath: 'key' });
      };
      request.onsuccess = () => {
        const db = request.result;
        db.onclose = () => {
          if (this.dbPromise === promise) this.dbPromise = null;
        };
        db.onversionchange = () => {
          db.close();
          if (this.dbPromise === promise) this.dbPromise = null;
        };
        resolve(db);
      };
      request.onerror = () => {
        if (this.dbPromise === promise) this.dbPromise = null;
        reject(request.error || new Error('Could not open AD Lab IndexedDB.'));
      };
      request.onblocked = () => {
        if (this.dbPromise === promise) this.dbPromise = null;
        reject(new Error('AD Lab IndexedDB upgrade is blocked by another open tab.'));
      };
    });
    this.dbPromise = promise;
    return promise;
  }

  async loadOrCreateDefault(): Promise<LabRecord> {
    const db = await this.openDb();
    return new Promise((resolve, reject) => {
      const transaction = db.transaction(['labs', 'labs-v2'], 'readwrite');
      const currentStore = transaction.objectStore('labs-v2');
      const legacyStore = transaction.objectStore('labs');
      const request = currentStore.get(DEFAULT_LAB_ID);
      let result: LabRecord | null = null;
      let failure: Error | null = null;

      request.onsuccess = () => {
        try {
          if (request.result) {
            const migrated = migrateLabRecord(request.result);
            result = LabRecordSchema.parse(migrated.value) as LabRecord;
            if (migrated.changed) currentStore.put(result);
            return;
          }

          const legacyRequest = legacyStore.get(DEFAULT_LAB_ID);
          legacyRequest.onsuccess = () => {
            try {
              const raw = legacyRequest.result as Record<string, unknown> | undefined;
              result = raw ? migrateLegacyLab(raw) : createDefaultLab();
              result = LabRecordSchema.parse(result) as LabRecord;
              currentStore.put(result);
            } catch (error) {
              failure = error instanceof Error ? error : new Error(String(error));
              try { transaction.abort(); } catch { /* transaction may already be inactive */ }
            }
          };
          legacyRequest.onerror = () => {
            failure = legacyRequest.error || new Error('Could not read the legacy Lab record.');
            try { transaction.abort(); } catch { /* transaction may already be inactive */ }
          };
        } catch (error) {
          failure = error instanceof Error ? error : new Error(String(error));
          try { transaction.abort(); } catch { /* transaction may already be inactive */ }
        }
      };
      transaction.oncomplete = () => {
        if (result) resolve(result);
        else reject(failure || new Error('Could not initialize the default Lab.'));
      };
      transaction.onerror = () => reject(failure || transaction.error || new Error('Could not read the Lab record.'));
      transaction.onabort = () => reject(failure || transaction.error || new Error('Lab initialization was aborted.'));
    });
  }

  async getLab(labId: string): Promise<LabRecord> {
    const db = await this.openDb();
    return new Promise((resolve, reject) => {
      const transaction = db.transaction('labs-v2', 'readwrite');
      const store = transaction.objectStore('labs-v2');
      const request = store.get(labId);
      let result: LabRecord | null = null;
      let failure: Error | null = null;
      request.onsuccess = () => {
        try {
          const migrated = migrateLabRecord(request.result);
          const parsed = LabRecordSchema.safeParse(migrated.value);
          if (!parsed.success) {
            failure = new Error('Lab Package was not found or failed schema validation.');
            try { transaction.abort(); } catch { /* transaction may already be inactive */ }
            return;
          }
          result = parsed.data as LabRecord;
          if (migrated.changed) store.put(result);
          this.runtimeProjections.get(labId)?.(result);
        } catch (error) {
          failure = error instanceof Error ? error : new Error(String(error));
          try { transaction.abort(); } catch { /* transaction may already be inactive */ }
        }
      };
      request.onerror = () => {
        failure = request.error || new Error('Could not read the Lab Package.');
        try { transaction.abort(); } catch { /* transaction may already be inactive */ }
      };
      transaction.oncomplete = () => result ? resolve(result) : reject(failure || new Error('Could not read the Lab Package.'));
      transaction.onerror = () => reject(failure || transaction.error || new Error('Could not read the Lab Package.'));
      transaction.onabort = () => reject(failure || transaction.error || new Error('Lab Package read was aborted.'));
    });
  }

  /**
   * Whole-record write. Returns false (writing nothing) when the record is a
   * stale pre-reset write: its metadata.generation is lower than the stored
   * record's, meaning a resetLab has committed since this copy was read and
   * letting it land would resurrect the pre-reset directory/runtime state.
   * The generation check and the write happen in one transaction, so a
   * reset committing concurrently is ordered either before (write dropped)
   * or after (reset overwrites) this save, never interleaved with it.
   */
  async saveLab(lab: LabRecord): Promise<boolean> {
    const parsed = LabRecordSchema.parse(lab);
    const db = await this.openDb();
    return new Promise<boolean>((resolve, reject) => {
      const transaction = db.transaction('labs-v2', 'readwrite');
      const store = transaction.objectStore('labs-v2');
      const request = store.get(parsed.metadata.id);
      let written = false;
      request.onsuccess = () => {
        const current = request.result as LabRecord | undefined;
        const currentGeneration = current?.metadata?.generation ?? 0;
        if ((parsed.metadata.generation ?? 0) < currentGeneration) return;
        const next: LabRecord = {
          ...parsed,
          metadata: { ...parsed.metadata, updatedAt: Date.now() }
        } as LabRecord;
        store.put(next);
        written = true;
      };
      request.onerror = () => {
        try { transaction.abort(); } catch { /* transaction may already be inactive */ }
      };
      transaction.oncomplete = () => resolve(written);
      transaction.onerror = () => reject(transaction.error || new Error('Could not save the Lab Package.'));
      transaction.onabort = () => reject(transaction.error || new Error('Lab save was aborted.'));
    });
  }

  async mutateLab<T>(labId: string, mutate: (lab: LabRecord) => MutationResult<T>): Promise<T> {
    const db = await this.openDb();
    return new Promise((resolve, reject) => {
      const transaction = db.transaction('labs-v2', 'readwrite');
      const store = transaction.objectStore('labs-v2');
      const request = store.get(labId);
      let output: T | undefined;
      let failure: Error | null = null;

      request.onsuccess = () => {
        try {
          const migrated = migrateLabRecord(request.result);
          const lab = LabRecordSchema.parse(migrated.value) as LabRecord;
          this.runtimeProjections.get(labId)?.(lab);
          const result = mutate(lab);
          output = result.value;
          if (result.changed || migrated.changed) {
            lab.metadata.updatedAt = Date.now();
            const validated = LabRecordSchema.parse(lab) as LabRecord;
            store.put(validated);
            if (Object.is(result.value, lab)) output = validated as T;
          }
        } catch (error) {
          failure = error instanceof Error ? error : new Error(String(error));
          try { transaction.abort(); } catch { /* transaction may already be inactive */ }
        }
      };
      transaction.oncomplete = () => resolve(output as T);
      transaction.onerror = () => reject(failure || transaction.error || new Error('Lab mutation failed.'));
      transaction.onabort = () => reject(failure || transaction.error || new Error('Lab mutation was aborted.'));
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
          reject(new Error(record.snapshot?.data?.ad != null
            ? 'Stored Machine snapshot contains a standalone AD directory. Hosted migration is not supported; the stored snapshot has been preserved.'
            : 'Stored Runtime Provider Snapshot failed schema validation.'));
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

  async deleteSnapshotsForLab(labId: string): Promise<void> {
    await this.clearLabSnapshots(labId);
  }

  async resetLab(lab: LabRecord): Promise<LabRecord> {
    const baseline = LabRecordSchema.parse(lab);
    baseline.metadata.updatedAt = Date.now();
    await this.clearLabSnapshots(baseline.metadata.id, baseline);
    return baseline;
  }

  private async clearLabSnapshots(labId: string, baseline?: LabRecord): Promise<void> {
    const db = await this.openDb();
    await new Promise<void>((resolve, reject) => {
      const stores = baseline ? ['snapshots', 'labs-v2'] : ['snapshots'];
      const transaction = db.transaction(stores, 'readwrite');
      const store = transaction.objectStore('snapshots');

      const deleteSnapshotsThenCommitBaseline = () => {
        const request = store.openCursor();
        request.onsuccess = () => {
          const cursor = request.result;
          if (!cursor) {
            // Commit the replacement and all deletions together, including on write failure.
            if (baseline) transaction.objectStore('labs-v2').put(baseline);
            return;
          }
          const record = cursor.value as SnapshotRecord;
          if (record && record.labId === labId) {
            cursor.delete();
          }
          cursor.continue();
        };
        request.onerror = () => {
          try { transaction.abort(); } catch { /* transaction may already be inactive */ }
        };
      };

      if (baseline) {
        // Advance the reset epoch past whatever is currently stored, in the
        // same transaction that replaces the record. Any whole-record copy
        // read before this reset carries a lower generation and saveLab
        // will drop it instead of resurrecting pre-reset state.
        const currentRequest = transaction.objectStore('labs-v2').get(labId);
        currentRequest.onsuccess = () => {
          const current = currentRequest.result as LabRecord | undefined;
          baseline.metadata.generation =
            Math.max(current?.metadata?.generation ?? 0, baseline.metadata.generation ?? 0) + 1;
          deleteSnapshotsThenCommitBaseline();
        };
        currentRequest.onerror = () => {
          try { transaction.abort(); } catch { /* transaction may already be inactive */ }
        };
      } else {
        deleteSnapshotsThenCommitBaseline();
      }
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error || new Error('Could not delete Machine snapshots.'));
      transaction.onabort = () => reject(transaction.error || new Error('Delete snapshots transaction was aborted.'));
    });
  }
}
