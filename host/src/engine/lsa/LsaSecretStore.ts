import { IndexedDbConnection } from '../../storage/IndexedDbConnection';
import { validLsaSecretName } from './LsaPolicy';
import type { LsaProvider } from './LsaProvider';

/**
 * M3 secret storage contract: exactly one encrypted envelope in the
 * SECURITY logical hive. A non-extractable AES-GCM key is stored separately
 * in IndexedDB and is NOT another copy of the secret. No DPAPI, VSM, PPL,
 * tamper isolation or hostile same-origin script boundary is claimed.
 * Machine trust password material remains in MachineTrustVault (not copied).
 */
export interface LsaSealingKeyStore {
  key(scope: string, provider: Crypto): Promise<CryptoKey>;
}

export class IndexedDbLsaSealingKeyStore implements LsaSealingKeyStore {
  private readonly db: IndexedDbConnection;
  constructor(factory?: IDBFactory) {
    this.db = new IndexedDbConnection('winlab-lsa-sealing-keys-v1', 1, database => {
      if (!database.objectStoreNames.contains('keys')) database.createObjectStore('keys');
    }, factory);
  }
  async key(scope: string, provider: Crypto): Promise<CryptoKey> {
    const read = await this.db.transaction('keys', 'readonly');
    const existing = await new Promise<CryptoKey | undefined>((resolve, reject) => {
      const request = read.objectStore('keys').get(scope);
      request.onsuccess = () => resolve(request.result as CryptoKey | undefined);
      request.onerror = () => reject(request.error ?? new Error('LSA key lookup failed.'));
    });
    if (existing) return existing;
    const created = await provider.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
    const write = await this.db.transaction('keys','readwrite');
    return new Promise<CryptoKey>((resolve,reject) => {
      let key = created;
      const lookup = write.objectStore('keys').get(scope);
      lookup.onsuccess = () => {
        if (lookup.result) { key = lookup.result as CryptoKey; return; }
        write.objectStore('keys').put(created,scope);
      };
      lookup.onerror = () => reject(lookup.error ?? new Error('LSA key lookup failed.'));
      write.oncomplete = () => resolve(key);
      write.onerror = () => reject(write.error ?? new Error('LSA key store failed.'));
      write.onabort = () => reject(write.error ?? new Error('LSA key store aborted.'));
    });
  }
}

const buffer = (bytes: Uint8Array): ArrayBuffer => Uint8Array.from(bytes).buffer;
const context = (scope: string, name: string): ArrayBuffer =>
  buffer(new TextEncoder().encode(JSON.stringify(['winlab-lsa-secret-v1',scope,name])));

export class LsaSecretStore {
  constructor(private readonly lsa: LsaProvider, private readonly labId: string,
    private readonly machineId: string,
    private readonly keys: LsaSealingKeyStore = new IndexedDbLsaSealingKeyStore(),
    private readonly cryptoProvider: Crypto = globalThis.crypto) {
    if (!labId || !machineId) throw new Error('LSA secrets must be scoped to a lab and machine.');
  }
  private get scope(): string { return JSON.stringify([this.labId,this.machineId]); }

  /** Caller retains and must clear its input buffer; the internal copy is
   * zeroed. Secrets are sealed before entering MachineKernel persistence. */
  async putServiceSecret(name: string, plaintext: Uint8Array): Promise<void> {
    validLsaSecretName(name);
    if (!(plaintext instanceof Uint8Array) || !plaintext.length || plaintext.length > 65_536)
      throw new TypeError('Invalid LSA service secret.');
    const copy = Uint8Array.from(plaintext);
    try {
      const key = await this.keys.key(this.scope,this.cryptoProvider);
      const iv = this.cryptoProvider.getRandomValues(new Uint8Array(12));
      const encrypted = new Uint8Array(await this.cryptoProvider.subtle.encrypt({
        name:'AES-GCM', iv:buffer(iv), additionalData:context(this.scope,name), tagLength:128
      }, key, buffer(copy)));
      const envelope = new Uint8Array(iv.length + encrypted.length);
      envelope.set(iv);
      envelope.set(encrypted,iv.length);
      this.lsa.putSealedServiceSecret(name,envelope);
    } finally { copy.fill(0); }
  }

  /** Raw bytes are only passed to a trusted host callback and are wiped once
   * it settles; never return or serialize the plaintext as a guest value. */
  async withServiceSecret<T>(name: string,
    consume: (plaintext: Uint8Array) => T | Promise<T>): Promise<T | null> {
    validLsaSecretName(name);
    const envelope = this.lsa.sealedServiceSecret(name);
    if (!envelope) return null;
    const key = await this.keys.key(this.scope,this.cryptoProvider);
    const iv = envelope.slice(0,12), encrypted = envelope.slice(12);
    try {
      const clear = new Uint8Array(await this.cryptoProvider.subtle.decrypt({
        name:'AES-GCM',iv:buffer(iv),additionalData:context(this.scope,name),tagLength:128
      },key,buffer(encrypted)));
      try { return await consume(clear); }
      finally { clear.fill(0); }
    } finally { envelope.fill(0);encrypted.fill(0);iv.fill(0); }
  }
  deleteServiceSecret(name: string): boolean { return this.lsa.deleteSealedServiceSecret(name); }
}
