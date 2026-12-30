// Machine trust credentials are intentionally separate from user/DSRM
// PBKDF2 password verifiers. NRPC needs shared password-derived material.
// This store protects against accidental disclosure through Lab/Runtime
// serialization, not a hostile same-origin script or a compromised browser.
export interface MachineTrustScope {
  labId: string;
  domainId: string;
  domainControllerId: string;
  machineId: string;
}
export type MachineTrustEndpoint = 'member' | 'dc';
export interface MachineTrustReference {
  id: string;
  pairId: string;
  generation: number;
  endpoint: MachineTrustEndpoint;
  format: 'utf16le-machine-password';
}
export interface MachineTrustPair {
  member: MachineTrustReference;
  dc: MachineTrustReference;
}
interface SealedEndpoint {
  reference: MachineTrustReference;
  key: CryptoKey;
  iv: Uint8Array;
  ciphertext: Uint8Array;
}
export interface MachineTrustRecord {
  pairId: string;
  scope: MachineTrustScope;
  createdAt: number;
  member: SealedEndpoint;
  dc: SealedEndpoint;
}
export interface MachineTrustStorage {
  get(pairId: string): Promise<MachineTrustRecord | null>;
  add(record: MachineTrustRecord): Promise<void>;
  delete(pairId: string): Promise<void>;
  clearLab?(labId: string): Promise<void>;
}

const STORE = 'machine-credential-pairs';
const DATABASE = 'ad-lab-machine-trust-v1';

export class IndexedDbMachineTrustStorage implements MachineTrustStorage {
  private database: Promise<IDBDatabase> | undefined;
  constructor(private readonly factory?: IDBFactory) {}
  private open(): Promise<IDBDatabase> {
    if (!this.database) {
      this.database = new Promise<IDBDatabase>((resolve, reject) => {
        const factory = this.factory || globalThis.indexedDB;
        if (!factory) { reject(new Error('IndexedDB is unavailable.')); return; }
        const request = factory.open(DATABASE, 1);
        request.onupgradeneeded = () => {
          if (!request.result.objectStoreNames.contains(STORE)) request.result.createObjectStore(STORE, { keyPath: 'pairId' });
        };
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error || new Error('Machine Trust database open failed.'));
        request.onblocked = () => reject(new Error('Machine Trust database open blocked.'));
      });
    }
    return this.database;
  }
  async get(pairId: string): Promise<MachineTrustRecord | null> {
    const db = await this.open();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, 'readonly');
      const request = tx.objectStore(STORE).get(pairId);
      request.onsuccess = () => resolve((request.result as MachineTrustRecord | undefined) || null);
      request.onerror = () => reject(request.error || new Error('Machine Trust record read failed.'));
      tx.onabort = () => reject(tx.error || new Error('Machine Trust read aborted.'));
    });
  }
  // Both endpoint envelopes are persisted as one record, in one transaction.
  // add (not put) prevents accidental replacement of an immutable generation.
  async add(record: MachineTrustRecord): Promise<void> {
    const db = await this.open();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, 'readwrite');
      tx.objectStore(STORE).add(record);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error || new Error('Machine Trust write failed.'));
      tx.onabort = () => reject(tx.error || new Error('Machine Trust write aborted.'));
    });
  }
  async delete(pairId: string): Promise<void> {
    const db = await this.open();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, 'readwrite');
      tx.objectStore(STORE).delete(pairId);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error || new Error('Machine Trust delete failed.'));
      tx.onabort = () => reject(tx.error || new Error('Machine Trust delete aborted.'));
    });
  }
  async clearLab(labId: string): Promise<void> {
    const db = await this.open();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, 'readwrite');
      const req = tx.objectStore(STORE).openCursor();
      req.onsuccess = () => {
        const cursor = req.result;
        if (!cursor) return;
        const record = cursor.value as MachineTrustRecord;
        if (record.scope.labId === labId) cursor.delete();
        cursor.continue();
      };
      req.onerror = () => reject(req.error || new Error('Machine Trust clear failed.'));
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error || new Error('Machine Trust clear failed.'));
      tx.onabort = () => reject(tx.error || new Error('Machine Trust clear aborted.'));
    });
  }
}

function validScope(scope: MachineTrustScope): boolean {
  return [scope.labId, scope.domainId, scope.domainControllerId, scope.machineId]
    .every(id => typeof id === 'string' && id.length > 0 && id.length <= 128);
}
function sameScope(a: MachineTrustScope, b: MachineTrustScope): boolean {
  return a.labId === b.labId && a.domainId === b.domainId &&
    a.domainControllerId === b.domainControllerId && a.machineId === b.machineId;
}
function sameReference(a: MachineTrustReference, b: MachineTrustReference): boolean {
  return a.id === b.id && a.pairId === b.pairId && a.generation === b.generation &&
    a.endpoint === b.endpoint && a.format === b.format;
}
function binding(scope: MachineTrustScope, ref: MachineTrustReference): Uint8Array {
  return new TextEncoder().encode(JSON.stringify(['winlab.machine-trust.v1', scope.labId, scope.domainId,
    scope.domainControllerId, scope.machineId, ref.pairId, ref.id, ref.generation, ref.endpoint, ref.format]));
}
const buffer = (value: Uint8Array): ArrayBuffer => Uint8Array.from(value).buffer;
function validMachinePassword(value: Uint8Array): boolean {
  return value instanceof Uint8Array && value.length >= 2 && value.length <= 512 && value.length % 2 === 0;
}
function generatePassword(cryptoProvider: Crypto): Uint8Array {
  const random = cryptoProvider.getRandomValues(new Uint8Array(32));
  // 256 bits of entropy, encoded as 64 hexadecimal UTF-16LE characters.
  // Keeping the UTF-16LE bytes avoids irreversible conversion to a PBKDF2
  // verifier and allows future protocol-defined NTOWF derivation.
  const utf16le = new Uint8Array(128);
  const alphabet = '0123456789abcdef';
  try {
    for (let i = 0; i < random.length; i++) {
      utf16le[i * 4] = alphabet.charCodeAt(random[i] >>> 4);
      utf16le[i * 4 + 2] = alphabet.charCodeAt(random[i] & 15);
    }
    return utf16le;
  } finally { random.fill(0); }
}

export class MachineTrustVault {
  constructor(
    private readonly storage: MachineTrustStorage = new IndexedDbMachineTrustStorage(),
    private readonly cryptoProvider: Crypto = globalThis.crypto,
    private readonly now: () => number = () => Date.now()
  ) {}
  private async seal(scope: MachineTrustScope, reference: MachineTrustReference, material: Uint8Array): Promise<SealedEndpoint> {
    const key = await this.cryptoProvider.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    const iv = this.cryptoProvider.getRandomValues(new Uint8Array(12));
    const ciphertext = new Uint8Array(await this.cryptoProvider.subtle.encrypt({
      name: 'AES-GCM', iv: buffer(iv), additionalData: buffer(binding(scope, reference)), tagLength: 128
    }, key, buffer(material)));
    return { reference, key, iv, ciphertext };
  }
  async createPair(scope: MachineTrustScope, generation = 1): Promise<MachineTrustPair> {
    if (!validScope(scope) || !Number.isSafeInteger(generation) || generation < 1) throw new Error('Invalid machine trust binding.');
    const boundScope = { ...scope };
    const pairId = this.cryptoProvider.randomUUID();
    const reference = (endpoint: MachineTrustEndpoint): MachineTrustReference => ({
      id: this.cryptoProvider.randomUUID(), pairId, generation, endpoint, format: 'utf16le-machine-password'
    });
    const member = reference('member');
    const dc = reference('dc');
    const material = generatePassword(this.cryptoProvider);
    try {
      const memberEnvelope = await this.seal(boundScope, member, material);
      const dcEnvelope = await this.seal(boundScope, dc, material);
      await this.storage.add({ pairId, scope: boundScope, createdAt: this.now(), member: memberEnvelope, dc: dcEnvelope });
      return { member, dc };
    } finally { material.fill(0); }
  }
  // Create a new immutable credential generation from the password accepted
  // by NetrServerPasswordSet2. Keep the old pair until the Lab transaction
  // switches both endpoint references.
  async rotatePair(scope: MachineTrustScope, current: MachineTrustPair, password: Uint8Array): Promise<MachineTrustPair> {
    if (!validScope(scope) || !validMachinePassword(password) ||
      current.member.endpoint !== 'member' || current.dc.endpoint !== 'dc' ||
      current.member.pairId !== current.dc.pairId || current.member.generation !== current.dc.generation ||
      current.member.format !== 'utf16le-machine-password' || current.dc.format !== 'utf16le-machine-password') {
      throw new Error('Invalid machine trust rotation binding.');
    }
    const previous = await this.storage.get(current.member.pairId);
    if (!previous || !sameScope(previous.scope, scope) ||
      !sameReference(previous.member.reference, current.member) || !sameReference(previous.dc.reference, current.dc)) {
      throw new Error('Current machine trust generation is stale.');
    }
    const generation = current.member.generation + 1;
    if (!Number.isSafeInteger(generation) || generation < 1) throw new Error('Machine trust generation exhausted.');
    const pairId = this.cryptoProvider.randomUUID();
    const reference = (endpoint: MachineTrustEndpoint): MachineTrustReference => ({
      id: this.cryptoProvider.randomUUID(), pairId, generation, endpoint, format: 'utf16le-machine-password'
    });
    const member = reference('member'), dc = reference('dc'), material = password.slice();
    try {
      const memberEnvelope = await this.seal({ ...scope }, member, material);
      const dcEnvelope = await this.seal({ ...scope }, dc, material);
      await this.storage.add({ pairId, scope: { ...scope }, createdAt: this.now(), member: memberEnvelope, dc: dcEnvelope });
      return { member, dc };
    } finally { material.fill(0); }
  }
  // Host-only callback API. Never expose a reference, raw password, derived
  // key or callback return containing secret material through Runtime.
  // Future member/DC NRPC engines must resolve their own references from the
  // Lab and pass the respective endpoint, not accept it from an iframe.
  async withPassword<T>(scope: MachineTrustScope, endpoint: MachineTrustEndpoint, ref: MachineTrustReference,
    consume: (material: Uint8Array) => T | Promise<T>): Promise<T | null> {
    if (!validScope(scope) || ref.endpoint !== endpoint || (endpoint !== 'member' && endpoint !== 'dc')) return null;
    const record = await this.storage.get(ref.pairId);
    if (!record || record.pairId !== ref.pairId || !sameScope(record.scope, scope)) return null;
    const envelope = record[endpoint];
    if (!sameReference(envelope.reference, ref)) return null;
    const material = new Uint8Array(await this.cryptoProvider.subtle.decrypt({
      name: 'AES-GCM', iv: buffer(envelope.iv), additionalData: buffer(binding(scope, ref)), tagLength: 128
    }, envelope.key, buffer(envelope.ciphertext)));
    try {
      if (!validMachinePassword(material)) throw new Error('Invalid machine trust material.');
      return await consume(material);
    } finally { material.fill(0); }
  }
  async deletePair(scope: MachineTrustScope, pair: MachineTrustPair): Promise<boolean> {
    if (!validScope(scope) || pair.member.pairId !== pair.dc.pairId) return false;
    const record = await this.storage.get(pair.member.pairId);
    if (!record || !sameScope(record.scope, scope) || !sameReference(record.member.reference, pair.member)
      || !sameReference(record.dc.reference, pair.dc)) return false;
    await this.storage.delete(record.pairId);
    return true;
  }
  async clearLab(labId: string): Promise<void> {
    await this.storage.clearLab?.(labId);
  }
}
