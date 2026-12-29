export interface PersistenceDriver<T> {
  save(key: string, value: T): Promise<void>;
  load(key: string): Promise<T | null>;
  delete(key: string): Promise<void>;
}

/**
 * Pure in-memory driver for deterministic unit tests and headless runs.
 */
export class InMemoryPersistenceDriver<T> implements PersistenceDriver<T> {
  private readonly store = new Map<string, T>();

  async save(key: string, value: T): Promise<void> {
    this.store.set(key, structuredClone(value));
  }

  async load(key: string): Promise<T | null> {
    const val = this.store.get(key);
    return val === undefined ? null : structuredClone(val);
  }

  async delete(key: string): Promise<void> {
    this.store.delete(key);
  }

  keys(): string[] {
    return [...this.store.keys()];
  }
}

/**
 * Browser IndexedDB driver for single-runtime persistent snapshots.
 * Only stores durable facts (never volatile RAM state).
 */
export class IndexedDbPersistenceDriver<T> implements PersistenceDriver<T> {
  private readonly dbName: string;
  private readonly storeName: string;
  private dbPromise: Promise<IDBDatabase> | null = null;

  constructor(dbName: string = 'winlab-world-v1', storeName: string = 'world_snapshots') {
    this.dbName = dbName;
    this.storeName = storeName;
  }

  async save(key: string, value: T): Promise<void> {
    const db = await this.open();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(this.storeName, 'readwrite');
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('IndexedDB save transaction failed.'));
      tx.onabort = () => reject(tx.error ?? new Error('IndexedDB save transaction aborted.'));
      tx.objectStore(this.storeName).put({ key, value, updatedAt: Date.now() });
    });
  }

  async load(key: string): Promise<T | null> {
    const db = await this.open();
    return new Promise<T | null>((resolve, reject) => {
      const tx = db.transaction(this.storeName, 'readonly');
      const req = tx.objectStore(this.storeName).get(key);
      req.onsuccess = () => {
        const record = req.result as { value: T } | undefined;
        resolve(record ? record.value : null);
      };
      req.onerror = () => reject(req.error ?? new Error('IndexedDB load failed.'));
    });
  }

  async delete(key: string): Promise<void> {
    const db = await this.open();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(this.storeName, 'readwrite');
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('IndexedDB delete transaction failed.'));
      tx.objectStore(this.storeName).delete(key);
    });
  }

  private open(): Promise<IDBDatabase> {
    if (this.dbPromise) return this.dbPromise;
    if (typeof indexedDB === 'undefined') {
      return Promise.reject(new Error('indexedDB is not available in this runtime.'));
    }
    this.dbPromise = new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open(this.dbName, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(this.storeName)) {
          db.createObjectStore(this.storeName, { keyPath: 'key' });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => {
        this.dbPromise = null;
        reject(req.error ?? new Error('Failed to open IndexedDB.'));
      };
    });
    return this.dbPromise;
  }
}

export interface PersistenceQueueOptions {
  /** Debounce window in milliseconds. Use 0 for immediate microtask coalescing. Default: 50ms. */
  readonly debounceMs?: number;
  /** Called whenever a background flush fails. Errors are never silently swallowed. */
  readonly onError?: (error: unknown, key: string) => void;
}

/**
 * Write-behind persistence queue enforcing the RAM-first / DB-async contract:
 * - Business code mutates RAM immediately and schedules persistence.
 * - Rapid mutations to the same key are coalesced.
 * - Writes execute strictly serially (never overlapping transactions).
 * - Errors are surfaced via onError and rejected on flush(); dirty state is retained for retry.
 */
export class PersistenceQueue<T> {
  private readonly driver: PersistenceDriver<T>;
  private readonly debounceMs: number;
  private readonly onError?: (error: unknown, key: string) => void;

  private readonly pending = new Map<string, () => T>();
  private timer: ReturnType<typeof setTimeout> | null = null;
  private inflight: Promise<void> | null = null;
  private writeCount = 0;

  constructor(driver: PersistenceDriver<T>, options: PersistenceQueueOptions = {}) {
    this.driver = driver;
    this.debounceMs = Math.max(0, options.debounceMs ?? 50);
    this.onError = options.onError;
  }

  schedule(key: string, snapshotFactory: () => T): void {
    this.pending.set(key, snapshotFactory);
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    this.timer = setTimeout(() => {
      this.timer = null;
      void this.drain().catch(() => {
        // Error already forwarded to onError in drain()
      });
    }, this.debounceMs);
  }

  hasPending(key?: string): boolean {
    if (key !== undefined) return this.pending.has(key);
    return this.pending.size > 0;
  }

  get totalWrites(): number {
    return this.writeCount;
  }

  /**
   * Immediately flushes all pending writes in strict serial order.
   * Rejects if any write fails.
   */
  async flush(): Promise<void> {
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    await this.drain();
  }

  cancelAll(): void {
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    this.pending.clear();
  }

  private async drain(): Promise<void> {
    if (this.inflight) {
      await this.inflight;
      if (this.pending.size === 0) return;
    }

    const run = async (): Promise<void> => {
      while (this.pending.size > 0) {
        const batch = [...this.pending.entries()];
        this.pending.clear();
        for (const [key, factory] of batch) {
          try {
            const snapshot = factory();
            await this.driver.save(key, snapshot);
            this.writeCount += 1;
          } catch (err) {
            // Re-queue failed key so dirty state is not lost
            if (!this.pending.has(key)) {
              this.pending.set(key, factory);
            }
            this.onError?.(err, key);
            throw err;
          }
        }
      }
    };

    this.inflight = run();
    try {
      await this.inflight;
    } finally {
      this.inflight = null;
    }
  }
}
