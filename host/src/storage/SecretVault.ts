import type { SecretPurpose, SecretRef } from '../types';
export type { SecretPurpose, SecretRef } from '../types';

export interface SecretVaultRecord extends SecretRef {
  labId: string;
  ownerMachineId?: string;
  iterations: number;
  saltHex: string;
  verifierHex: string;
  createdAt: number;
}

export interface SecretVaultStorage {
  get(id: string): Promise<SecretVaultRecord | null>;
  put(record: SecretVaultRecord): Promise<void>;
  delete(id: string): Promise<void>;
  clearLab?(labId: string): Promise<void>;
}

const DATABASE_NAME = 'ad-lab-secret-v1';
const DATABASE_VERSION = 1;
const STORE_NAME = 'secrets';
const PBKDF2_ITERATIONS = 120_000;

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, value => value.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(value: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})+$/i.test(value)) throw new Error('Invalid hexadecimal Secret Vault value.');
  const bytes = new Uint8Array(value.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) difference |= left[index] ^ right[index];
  return difference === 0;
}

export class IndexedDbSecretVaultStorage implements SecretVaultStorage {
  private database: Promise<IDBDatabase> | null = null;

  constructor(private readonly factory?: IDBFactory) {}

  private open(): Promise<IDBDatabase> {
    if (this.database) return this.database;
    this.database = new Promise((resolve, reject) => {
      const factory = this.factory || globalThis.indexedDB;
      if (!factory) {
        reject(new Error('IndexedDB is unavailable in this environment.'));
        return;
      }
      const request = factory.open(DATABASE_NAME, DATABASE_VERSION);
      request.onupgradeneeded = () => {
        const database = request.result;
        if (!database.objectStoreNames.contains(STORE_NAME)) {
          database.createObjectStore(STORE_NAME, { keyPath: 'id' });
        }
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error || new Error('Secret Vault database could not be opened.'));
      request.onblocked = () => reject(new Error('Secret Vault database upgrade is blocked.'));
    });
    return this.database;
  }

  async get(id: string): Promise<SecretVaultRecord | null> {
    const database = await this.open();
    return new Promise((resolve, reject) => {
      const request = database.transaction(STORE_NAME, 'readonly').objectStore(STORE_NAME).get(id);
      request.onsuccess = () => resolve((request.result as SecretVaultRecord | undefined) || null);
      request.onerror = () => reject(request.error || new Error('Secret Vault record could not be read.'));
    });
  }

  async put(record: SecretVaultRecord): Promise<void> {
    const database = await this.open();
    return new Promise((resolve, reject) => {
      const transaction = database.transaction(STORE_NAME, 'readwrite');
      transaction.objectStore(STORE_NAME).put(record);
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error || new Error('Secret Vault record could not be saved.'));
      transaction.onabort = () => reject(transaction.error || new Error('Secret Vault write was aborted.'));
    });
  }

  async delete(id: string): Promise<void> {
    const database = await this.open();
    return new Promise((resolve, reject) => {
      const transaction = database.transaction(STORE_NAME, 'readwrite');
      transaction.objectStore(STORE_NAME).delete(id);
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error || new Error('Secret Vault record could not be deleted.'));
      transaction.onabort = () => reject(transaction.error || new Error('Secret Vault delete was aborted.'));
    });
  }

  async clearLab(labId: string): Promise<void> {
    const database = await this.open();
    return new Promise((resolve, reject) => {
      const transaction = database.transaction(STORE_NAME, 'readwrite');
      const store = transaction.objectStore(STORE_NAME);
      const req = store.openCursor();
      req.onsuccess = () => {
        const cursor = req.result;
        if (!cursor) return;
        const record = cursor.value as SecretVaultRecord;
        if (record.labId === labId) cursor.delete();
        cursor.continue();
      };
      req.onerror = () => reject(req.error || new Error('Secret Vault clear failed.'));
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error || new Error('Secret Vault clear failed.'));
      transaction.onabort = () => reject(transaction.error || new Error('Secret Vault clear was aborted.'));
    });
  }
}

export class SecretVault {
  constructor(
    private readonly storage: SecretVaultStorage = new IndexedDbSecretVaultStorage(),
    private readonly cryptoProvider: Crypto = globalThis.crypto,
    private readonly now: () => number = () => Date.now()
  ) {}

  async create(labId: string, purpose: SecretPurpose, secret: string, ownerMachineId?: string): Promise<SecretRef> {
    if (!labId.trim()) throw new Error('A Lab ID is required for a Secret Vault entry.');
    if (purpose === 'dsrm-password' && !ownerMachineId) throw new Error('A DSRM Secret must be bound to its owning Machine.');
    const minimumLength = (purpose === 'directory-user-password' || purpose === 'local-user-password') ? 1 : 8;
    if (typeof secret !== 'string' || secret.length < minimumLength || secret.length > 1024) {
      throw new Error('The secret must contain between ' + minimumLength + ' and 1024 characters.');
    }
    const salt = this.cryptoProvider.getRandomValues(new Uint8Array(16));
    const key = await this.cryptoProvider.subtle.importKey(
      'raw',
      new TextEncoder().encode(secret),
      'PBKDF2',
      false,
      ['deriveBits']
    );
    const verifier = new Uint8Array(await this.cryptoProvider.subtle.deriveBits({
      name: 'PBKDF2',
      salt: Uint8Array.from(salt).buffer,
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256'
    }, key, 256));
    const reference: SecretRef = {
      id: this.cryptoProvider.randomUUID(),
      purpose,
      format: 'pbkdf2-sha256'
    };
    await this.storage.put({
      ...reference,
      labId,
      ...(ownerMachineId ? { ownerMachineId } : {}),
      iterations: PBKDF2_ITERATIONS,
      saltHex: bytesToHex(salt),
      verifierHex: bytesToHex(verifier),
      createdAt: this.now()
    });
    return reference;
  }

  async verify(labId: string, reference: SecretRef, secret: string, ownerMachineId?: string): Promise<boolean> {
    const record = await this.storage.get(reference.id);
    if (!record || record.labId !== labId || record.purpose !== reference.purpose || record.format !== reference.format) return false;
    if (record.ownerMachineId && record.ownerMachineId !== ownerMachineId) return false;
    if (record.purpose === 'dsrm-password' && !ownerMachineId) {
      return false;
    }
    const key = await this.cryptoProvider.subtle.importKey(
      'raw',
      new TextEncoder().encode(secret),
      'PBKDF2',
      false,
      ['deriveBits']
    );
    const verifier = new Uint8Array(await this.cryptoProvider.subtle.deriveBits({
      name: 'PBKDF2',
      salt: Uint8Array.from(hexToBytes(record.saltHex)).buffer,
      iterations: record.iterations,
      hash: 'SHA-256'
    }, key, 256));
    return equalBytes(verifier, hexToBytes(record.verifierHex));
  }

  async delete(labId: string, reference: SecretRef, ownerMachineId?: string): Promise<void> {
    const record = await this.storage.get(reference.id);
    if (record && record.labId === labId && record.purpose === reference.purpose
      && (!record.ownerMachineId || record.ownerMachineId === ownerMachineId)) {
      await this.storage.delete(reference.id);
    }
  }

  async clearLab(labId: string): Promise<void> {
    await this.storage.clearLab?.(labId);
  }
}
