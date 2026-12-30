import { IndexedDbConnection } from './IndexedDbConnection';
// Host-only, encrypted storage for long-term Kerberos principal keys.
// Key material is never copied into LabRecord or Runtime snapshots. The
// wrapping CryptoKey is non-extractable and scoped to the Lab / Domain / SID.
import {
  kerberosAesStringToKey,
  kerberosComputerSalt,
  kerberosUserSalt
} from '../engine/protocol/KerberosAesCrypto';
import { ntowfV1 } from '../engine/protocol/NetlogonCrypto';

export function stringToUtf16Le(value: string): Uint8Array {
  const bytes = new Uint8Array(value.length * 2);
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    bytes[index * 2] = code & 0xff;
    bytes[index * 2 + 1] = (code >>> 8) & 0xff;
  }
  return bytes;
}

/** Standard Windows NT Hash: MD4(UTF-16LE(password)) (16 bytes). */
export function computeNtHash(password: string): Uint8Array {
  const utf16 = stringToUtf16Le(password.slice(0, 256));
  try {
    return ntowfV1(utf16);
  } finally {
    utf16.fill(0);
  }
}

export function bytesToHex(bytes: Uint8Array): string {
  return [...bytes].map(byte => byte.toString(16).padStart(2, '0')).join('');
}

export type KerberosPrincipalKind = 'user' | 'computer' | 'krbtgt';

export interface KerberosKeyScope {
  labId: string;
  domainId: string;
  principalSid: string;
  principalName: string;
  realm: string;
  kind: KerberosPrincipalKind;
}

export interface KerberosKeyReference {
  id: string;
  principalSid: string;
  kvno: number;
  etypes: [17, 18];
  salt: string;
  format: 'kerberos-aes-keyset-v1';
}

export interface KerberosAesKeySet {
  kvno: number;
  aes128: Uint8Array;
  aes256: Uint8Array;
  ntHash?: Uint8Array;
}

export interface KerberosKeyVaultRecord {
  id: string;
  scope: KerberosKeyScope;
  reference: KerberosKeyReference;
  createdAt: number;
  key: CryptoKey;
  iv: Uint8Array;
  ciphertext: Uint8Array;
}

export interface KerberosKeyVaultStorage {
  get(id: string): Promise<KerberosKeyVaultRecord | null>;
  add(record: KerberosKeyVaultRecord): Promise<void>;
  list(labId: string, domainId: string, principalSid: string): Promise<KerberosKeyVaultRecord[]>;
  delete(id: string): Promise<void>;
  clearLab?(labId: string): Promise<void>;
}

export class MemoryKerberosKeyVaultStorage implements KerberosKeyVaultStorage {
  readonly records = new Map<string, KerberosKeyVaultRecord>();
  async get(id: string) { const record = this.records.get(id); return record ? structuredClone(record) : null; }
  async add(record: KerberosKeyVaultRecord) {
    if (this.records.has(record.id)) throw new Error('Kerberos Key Vault reference already exists.');
    this.records.set(record.id, structuredClone(record));
  }
  async list(labId: string, domainId: string, principalSid: string) {
    return [...this.records.values()].filter(record => record.scope.labId === labId
      && record.scope.domainId === domainId
      && record.scope.principalSid.toUpperCase() === principalSid.toUpperCase()).map(record => structuredClone(record));
  }
  async delete(id: string) { this.records.delete(id); }
  async clearLab(labId: string) {
    for (const [id, record] of this.records.entries()) {
      if (record.scope.labId === labId) this.records.delete(id);
    }
  }
}

function defaultKerberosKeyStorage(): KerberosKeyVaultStorage {
  return typeof globalThis.indexedDB === 'undefined'
    ? new MemoryKerberosKeyVaultStorage()
    : new IndexedDbKerberosKeyVaultStorage();
}

const DATABASE = 'ad-lab-kerberos-key-vault-v1';
const STORE = 'principal-keysets';
const LEGACY_KEY_MATERIAL_LENGTH = 48;
const KEY_MATERIAL_LENGTH_WITH_NT = 64;

function buffer(value: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(value.length);
  copy.set(value);
  return copy.buffer;
}

function validScope(scope: KerberosKeyScope): boolean {
  return !!scope
    && [scope.labId, scope.domainId, scope.principalSid, scope.principalName, scope.realm]
      .every(value => typeof value === 'string' && value.length > 0 && value.length <= 256)
    && /^S-1-(?:\d+-)*\d+$/i.test(scope.principalSid)
    && ['user', 'computer', 'krbtgt'].includes(scope.kind)
    && (scope.kind !== 'computer' || scope.principalName.endsWith('$'))
    && (scope.kind !== 'krbtgt' || scope.principalName.toLowerCase() === 'krbtgt');
}

function sameScope(left: KerberosKeyScope, right: KerberosKeyScope): boolean {
  return left.labId === right.labId
    && left.domainId === right.domainId
    && left.principalSid.toUpperCase() === right.principalSid.toUpperCase()
    && left.principalName.toLowerCase() === right.principalName.toLowerCase()
    && left.realm.toLowerCase() === right.realm.toLowerCase()
    && left.kind === right.kind;
}

function sameReference(left: KerberosKeyReference, right: KerberosKeyReference): boolean {
  return left.id === right.id
    && left.principalSid.toUpperCase() === right.principalSid.toUpperCase()
    && left.kvno === right.kvno
    && left.etypes[0] === right.etypes[0]
    && left.etypes[1] === right.etypes[1]
    && left.salt === right.salt
    && left.format === right.format;
}

function binding(scope: KerberosKeyScope, reference: KerberosKeyReference): Uint8Array {
  return new TextEncoder().encode(JSON.stringify([
    'winlab.kerberos-keyset.v1',
    scope.labId,
    scope.domainId,
    scope.principalSid.toUpperCase(),
    scope.principalName.toLowerCase(),
    scope.realm.toLowerCase(),
    scope.kind,
    reference.id,
    reference.kvno,
    reference.etypes,
    reference.salt,
    reference.format
  ]));
}

function concat(left: Uint8Array, right: Uint8Array): Uint8Array {
  const result = new Uint8Array(left.length + right.length);
  result.set(left);
  result.set(right, left.length);
  return result;
}

export class IndexedDbKerberosKeyVaultStorage implements KerberosKeyVaultStorage {
  private readonly database: IndexedDbConnection;

  constructor(factory?: IDBFactory) {
    this.database = new IndexedDbConnection(DATABASE, 1, database => {
      if (!database.objectStoreNames.contains(STORE)) {
        database.createObjectStore(STORE, { keyPath: 'id' });
      }
    }, factory);
  }

  async get(id: string): Promise<KerberosKeyVaultRecord | null> {
    const tx = await this.database.transaction(STORE, 'readonly');
    return new Promise((resolve, reject) => {
      const request = tx.objectStore(STORE).get(id);
      request.onsuccess = () => resolve((request.result as KerberosKeyVaultRecord | undefined) || null);
      request.onerror = () => reject(request.error || new Error('Kerberos Key Vault read failed.'));
      tx.onabort = () => reject(tx.error || new Error('Kerberos Key Vault read aborted.'));
    });
  }

  async add(record: KerberosKeyVaultRecord): Promise<void> {
    const tx = await this.database.transaction(STORE, 'readwrite');
    return new Promise((resolve, reject) => {
      tx.objectStore(STORE).add(record);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error || new Error('Kerberos Key Vault write failed.'));
      tx.onabort = () => reject(tx.error || new Error('Kerberos Key Vault write aborted.'));
    });
  }

  async list(labId: string, domainId: string, principalSid: string): Promise<KerberosKeyVaultRecord[]> {
    const tx = await this.database.transaction(STORE, 'readonly');
    return new Promise((resolve, reject) => {
      const request = tx.objectStore(STORE).getAll();
      request.onsuccess = () => resolve((request.result as KerberosKeyVaultRecord[]).filter(record =>
        record.scope.labId === labId
        && record.scope.domainId === domainId
        && record.scope.principalSid.toUpperCase() === principalSid.toUpperCase()));
      request.onerror = () => reject(request.error || new Error('Kerberos Key Vault listing failed.'));
      tx.onabort = () => reject(tx.error || new Error('Kerberos Key Vault listing aborted.'));
    });
  }

  async delete(id: string): Promise<void> {
    const tx = await this.database.transaction(STORE, 'readwrite');
    return new Promise((resolve, reject) => {
      tx.objectStore(STORE).delete(id);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error || new Error('Kerberos Key Vault delete failed.'));
      tx.onabort = () => reject(tx.error || new Error('Kerberos Key Vault delete aborted.'));
    });
  }

  async clearLab(labId: string): Promise<void> {
    const tx = await this.database.transaction(STORE, 'readwrite');
    return new Promise((resolve, reject) => {
      const request = tx.objectStore(STORE).openCursor();
      request.onsuccess = () => {
        const cursor = request.result;
        if (!cursor) return;
        const record = cursor.value as KerberosKeyVaultRecord;
        if (record.scope.labId === labId) cursor.delete();
        cursor.continue();
      };
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error || new Error('Kerberos Key Vault cleanup failed.'));
      tx.onabort = () => reject(tx.error || new Error('Kerberos Key Vault cleanup was aborted.'));
    });
  }
}

export class KerberosKeyVault {
  constructor(
    private readonly storage: KerberosKeyVaultStorage = defaultKerberosKeyStorage(),
    private readonly cryptoProvider: Crypto = globalThis.crypto,
    private readonly now: () => number = () => Date.now()
  ) {}

  private async seal(
    scope: KerberosKeyScope,
    reference: KerberosKeyReference,
    material: Uint8Array
  ): Promise<Pick<KerberosKeyVaultRecord, 'key' | 'iv' | 'ciphertext'>> {
    const key = await this.cryptoProvider.subtle.generateKey(
      { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
    );
    const iv = this.cryptoProvider.getRandomValues(new Uint8Array(12));
    const ciphertext = new Uint8Array(await this.cryptoProvider.subtle.encrypt({
      name: 'AES-GCM',
      iv: buffer(iv),
      additionalData: buffer(binding(scope, reference)),
      tagLength: 128
    }, key, buffer(material)));
    return { key, iv, ciphertext };
  }

  async createPasswordKeySet(
    scope: KerberosKeyScope,
    password: string,
    iterations = 4096,
    referenceId?: string
  ): Promise<KerberosKeyReference> {
    if (!validScope(scope) || typeof password !== 'string' || password.length < 1 || password.length > 1024) {
      throw new Error('Invalid Kerberos principal key binding.');
    }
    const existing = await this.storage.list(scope.labId, scope.domainId, scope.principalSid);
    const kvno = Math.max(0, ...existing.map(record => record.reference.kvno)) + 1;
    if (!Number.isSafeInteger(kvno) || kvno > 0x7fffffff) throw new Error('Kerberos key version exhausted.');
    const salt = scope.kind === 'computer'
      ? kerberosComputerSalt(scope.realm, scope.principalName)
      : kerberosUserSalt(scope.realm, scope.principalName);
    const id = referenceId || this.cryptoProvider.randomUUID();
    if (typeof id !== 'string' || id.length < 1 || id.length > 128 || await this.storage.get(id)) {
      throw new Error('Kerberos Key Vault reference ID is invalid or already in use.');
    }
    const reference: KerberosKeyReference = {
      id,
      principalSid: scope.principalSid,
      kvno,
      etypes: [17, 18],
      salt,
      format: 'kerberos-aes-keyset-v1'
    };
    const aes128 = await kerberosAesStringToKey(password, salt, 16, iterations, this.cryptoProvider);
    let aes256: Uint8Array | null = null;
    let ntHash: Uint8Array | null = null;
    let material: Uint8Array | null = null;
    try {
      aes256 = await kerberosAesStringToKey(password, salt, 32, iterations, this.cryptoProvider);
      ntHash = computeNtHash(password);
      material = concat(concat(aes128, aes256), ntHash);
      const sealed = await this.seal(scope, reference, material);
      await this.storage.add({
        id: reference.id, scope: { ...scope }, reference,
        createdAt: this.now(), ...sealed
      });
      return reference;
    } finally {
      aes128.fill(0);
      aes256?.fill(0);
      ntHash?.fill(0);
      material?.fill(0);
    }
  }

  async referenceById(scope: KerberosKeyScope, id: string): Promise<KerberosKeyReference | null> {
    if (!validScope(scope) || typeof id !== 'string' || !id) return null;
    const record = await this.storage.get(id);
    if (!record || !sameScope(record.scope, scope) || record.reference.id !== id) return null;
    return structuredClone(record.reference);
  }

  async withKeySetById<T>(
    scope: KerberosKeyScope,
    id: string,
    consume: (keys: KerberosAesKeySet) => T | Promise<T>
  ): Promise<T | null> {
    const reference = await this.referenceById(scope, id);
    return reference ? this.withKeySet(scope, reference, consume) : null;
  }

  async currentReference(scope: KerberosKeyScope): Promise<KerberosKeyReference | null> {
    if (!validScope(scope)) return null;
    const records = await this.storage.list(scope.labId, scope.domainId, scope.principalSid);
    const matches = records.filter(record => sameScope(record.scope, scope));
    if (!matches.length) return null;
    matches.sort((left, right) => right.reference.kvno - left.reference.kvno);
    return structuredClone(matches[0].reference);
  }

  // Host-only callback API. The decrypted keys are valid only for the callback
  // duration and are zeroed even when the consumer throws.
  async withKeySet<T>(
    scope: KerberosKeyScope,
    reference: KerberosKeyReference,
    consume: (keys: KerberosAesKeySet) => T | Promise<T>
  ): Promise<T | null> {
    if (!validScope(scope) || !reference || reference.format !== 'kerberos-aes-keyset-v1'
      || reference.principalSid.toUpperCase() !== scope.principalSid.toUpperCase()) return null;
    const record = await this.storage.get(reference.id);
    if (!record || record.id !== reference.id || !sameScope(record.scope, scope)
      || !sameReference(record.reference, reference)) return null;
    const material = new Uint8Array(await this.cryptoProvider.subtle.decrypt({
      name: 'AES-GCM',
      iv: buffer(record.iv),
      additionalData: buffer(binding(scope, reference)),
      tagLength: 128
    }, record.key, buffer(record.ciphertext)));
    try {
      if (material.length !== LEGACY_KEY_MATERIAL_LENGTH && material.length !== KEY_MATERIAL_LENGTH_WITH_NT) {
        throw new Error('Invalid Kerberos keyset material.');
      }
      const keys: KerberosAesKeySet = {
        kvno: reference.kvno,
        aes128: material.slice(0, 16),
        aes256: material.slice(16, 48),
        ...(material.length === KEY_MATERIAL_LENGTH_WITH_NT ? { ntHash: material.slice(48, 64) } : {})
      };
      try {
        return await consume(keys);
      } finally {
        keys.aes128.fill(0);
        keys.aes256.fill(0);
        keys.ntHash?.fill(0);
      }
    } finally {
      material.fill(0);
    }
  }

  async deleteKeySet(scope: KerberosKeyScope, reference: KerberosKeyReference): Promise<boolean> {
    if (!validScope(scope) || !reference || typeof reference.id !== 'string') return false;
    const record = await this.storage.get(reference.id);
    if (!record || !sameScope(record.scope, scope) || !sameReference(record.reference, reference)) return false;
    await this.storage.delete(record.id);
    return true;
  }

  async listReferences(scope: KerberosKeyScope): Promise<KerberosKeyReference[]> {
    if (!validScope(scope)) return [];
    const records = await this.storage.list(scope.labId, scope.domainId, scope.principalSid);
    return records.filter(record => sameScope(record.scope, scope))
      .map(record => structuredClone(record.reference))
      .sort((left, right) => left.kvno - right.kvno);
  }

  async clearLab(labId: string): Promise<void> {
    await this.storage.clearLab?.(labId);
  }
}
