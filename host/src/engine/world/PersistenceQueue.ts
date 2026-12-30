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

function isConnectionClosingError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  const name = 'name' in error ? String((error as { name?: unknown }).name) : '';
  const message = 'message' in error ? String((error as { message?: unknown }).message) : '';
  return name === 'InvalidStateError' || /closing|closed/i.test(message);
}

/**
 * Browser IndexedDB driver for single-runtime configuration.
 * Only stores durable facts (never volatile RAM state).
 * Serializes operations and transparently reopens closed/closing connections.
 */
export class IndexedDbPersistenceDriver<T> implements PersistenceDriver<T> {
  private readonly dbName: string;
  private readonly storeName: string;
  private dbPromise: Promise<IDBDatabase> | null = null;
  private opChain: Promise<unknown> = Promise.resolve();

  constructor(dbName: string = 'winlab-world-v1', storeName: string = 'lab_configuration') {
    this.dbName = dbName;
    this.storeName = storeName;
  }

  async save(key: string, value: T): Promise<void> {
    await this.enqueue(() =>
      this.withTransaction('readwrite', tx => new Promise<void>((resolve, reject) => {
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error ?? new Error('IndexedDB save transaction failed.'));
        tx.onabort = () => reject(tx.error ?? new Error('IndexedDB save transaction aborted.'));
        tx.objectStore(this.storeName).put({ key, value, updatedAt: Date.now() });
      }))
    );
  }

  async load(key: string): Promise<T | null> {
    return this.enqueue(() =>
      this.withTransaction('readonly', tx => new Promise<T | null>((resolve, reject) => {
        const req = tx.objectStore(this.storeName).get(key);
        req.onsuccess = () => {
          const record = req.result as { value: T } | undefined;
          resolve(record ? record.value : null);
        };
        req.onerror = () => reject(req.error ?? new Error('IndexedDB load failed.'));
        tx.onabort = () => reject(tx.error ?? new Error('IndexedDB load transaction aborted.'));
      }))
    );
  }

  async delete(key: string): Promise<void> {
    await this.enqueue(() =>
      this.withTransaction('readwrite', tx => new Promise<void>((resolve, reject) => {
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error ?? new Error('IndexedDB delete transaction failed.'));
        tx.onabort = () => reject(tx.error ?? new Error('IndexedDB delete transaction aborted.'));
        tx.objectStore(this.storeName).delete(key);
      }))
    );
  }

  async close(): Promise<void> {
    await this.enqueue(async () => {
      const promise = this.dbPromise;
      this.dbPromise = null;
      if (promise) {
        const db = await promise.catch(() => null);
        db?.close();
      }
    });
  }

  private enqueue<R>(task: () => Promise<R>): Promise<R> {
    const next = this.opChain.then(task, task);
    this.opChain = next.then(() => undefined, () => undefined);
    return next;
  }

  private async withTransaction<R>(
    mode: IDBTransactionMode,
    run: (tx: IDBTransaction) => Promise<R>
  ): Promise<R> {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const db = await this.open();
      let tx: IDBTransaction;
      try {
        tx = db.transaction(this.storeName, mode);
      } catch (err) {
        if (attempt === 0 && isConnectionClosingError(err)) {
          this.dbPromise = null;
          continue;
        }
        throw err;
      }
      try {
        return await run(tx);
      } catch (err) {
        if (attempt === 0 && isConnectionClosingError(err)) {
          this.dbPromise = null;
          continue;
        }
        throw err;
      }
    }
    throw new Error('IndexedDB transaction failed after reopening connection.');
  }

  private open(): Promise<IDBDatabase> {
    if (this.dbPromise) return this.dbPromise;
    if (typeof indexedDB === 'undefined') {
      return Promise.reject(new Error('indexedDB is not available in this runtime.'));
    }
    const promise = new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open(this.dbName, 2);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (this.storeName === 'lab_configuration' && db.objectStoreNames.contains('world_snapshots')) {
          req.transaction!.objectStore('world_snapshots').name = this.storeName;
        }
        if (!db.objectStoreNames.contains(this.storeName)) {
          db.createObjectStore(this.storeName, { keyPath: 'key' });
        } else {
          // Retire the redundant reset copies, preserving each lab's current progress.
          const cursor = req.transaction!.objectStore(this.storeName).openKeyCursor();
          cursor.onsuccess = () => {
            const entry = cursor.result;
            if (!entry) return;
            if (String(entry.key).endsWith(':baseline')) req.transaction!.objectStore(this.storeName).delete(entry.key);
            entry.continue();
          };
        }
      };
      req.onsuccess = () => {
        const db = req.result;
        db.onclose = () => {
          if (this.dbPromise === promise) this.dbPromise = null;
        };
        db.onversionchange = () => {
          db.close();
          if (this.dbPromise === promise) this.dbPromise = null;
        };
        resolve(db);
      };
      req.onerror = () => {
        if (this.dbPromise === promise) this.dbPromise = null;
        reject(req.error ?? new Error('Failed to open IndexedDB.'));
      };
      req.onblocked = () => {
        if (this.dbPromise === promise) this.dbPromise = null;
        reject(new Error('IndexedDB open is blocked.'));
      };
    });
    this.dbPromise = promise;
    return promise;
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

  schedule(key: string, readConfiguration: () => T): void {
    this.pending.set(key, readConfiguration);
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
            const value = factory();
            await this.driver.save(key, value);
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
