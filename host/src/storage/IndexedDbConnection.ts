/** Owns one reusable connection. Only retry before a transaction has begun. */
export class IndexedDbConnection {
  private connection: Promise<IDBDatabase> | undefined;

  constructor(
    private readonly name: string,
    private readonly version: number,
    private readonly upgrade: (database: IDBDatabase) => void,
    private readonly factory?: IDBFactory
  ) {}

  private open(): Promise<IDBDatabase> {
    if (this.connection) return this.connection;
    const factory = this.factory ?? globalThis.indexedDB;
    if (!factory) return Promise.reject(new Error('IndexedDB is unavailable in this environment.'));

    const pending = new Promise<IDBDatabase>((resolve, reject) => {
      const request = factory.open(this.name, this.version);
      const invalidate = () => {
        if (this.connection === pending) this.connection = undefined;
      };
      request.onupgradeneeded = () => this.upgrade(request.result);
      request.onerror = () => {
        invalidate();
        reject(request.error ?? new Error('Could not open IndexedDB: ' + this.name));
      };
      request.onblocked = () => {
        invalidate();
        reject(new Error('IndexedDB upgrade is blocked by another open connection: ' + this.name));
      };
      request.onsuccess = () => {
        const database = request.result;
        if (this.connection !== pending) {
          database.close();
          reject(new Error('IndexedDB connection was closed while opening: ' + this.name));
          return;
        }
        database.onclose = invalidate;
        database.onversionchange = () => {
          invalidate();
          database.close();
        };
        resolve(database);
      };
    });
    this.connection = pending;
    void pending.catch(() => {
      if (this.connection === pending) this.connection = undefined;
    });
    return pending;
  }

  async close(): Promise<void> {
    const pending = this.connection;
    this.connection = undefined;
    const database = await pending?.catch(() => undefined);
    database?.close();
  }

  async transaction(stores: string | string[], mode: IDBTransactionMode): Promise<IDBTransaction> {
    const pending = this.open();
    const database = await pending;
    try {
      return database.transaction(stores, mode);
    } catch (error) {
      if (!(error instanceof DOMException) || error.name !== 'InvalidStateError') throw error;
      if (this.connection === pending) this.connection = undefined;
      const reopened = await this.open();
      return reopened.transaction(stores, mode);
    }
  }
}
