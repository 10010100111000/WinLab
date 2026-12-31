import { defaultDescriptor, type SecurityDescriptor } from './RegistryAccess';
import { validateValue, type RegistryValue } from './RegistryValue';

export interface RegistryKey {
  id: string;
  parentId: string | null;
  name: string;
  lastWriteTime: number;
  security?: SecurityDescriptor;
  values: Array<{ name: string; value: RegistryValue }>;
}
export interface HiveState {
  version: 1;
  nextId: number;
  keys: RegistryKey[];
}
export function emptyHive(): HiveState {
  return { version: 1, nextId: 1, keys: [{ id: '0', parentId: null, name: '', lastWriteTime: 0, values: [] }] };
}
const fold = (name: string) => name.toUpperCase();
function checkName(name: string, key: boolean): void {
  if (typeof name !== 'string' || name.includes('\0') || (key && (!name || name.includes('\\')))) throw new TypeError('Invalid registry name');
}

/** Storage primitive only. Not a guest API: callers must authorize operations before invoking it. */
export class RegistryHive {
  constructor(private readonly state: HiveState, private readonly dirty: () => void, private readonly now: () => number) {}
  private require(id: string): RegistryKey {
    const key = this.state.keys.find(k => k.id === id);
    if (!key) throw new Error('Registry key not found');
    return key;
  }
  find(parentId: string, name: string): string | undefined {
    this.require(parentId);
    return this.state.keys.find(k => k.parentId === parentId && fold(k.name) === fold(name))?.id;
  }
  read(id: string): RegistryKey { return structuredClone(this.require(id)); }
  children(id: string): RegistryKey[] {
    this.require(id);
    return structuredClone(this.state.keys.filter(k => k.parentId === id));
  }
  create(parentId: string, name: string): string {
    checkName(name, true);
    const parent = this.require(parentId);
    const existing = this.find(parentId, name);
    if (existing !== undefined) return existing;
    if (!Number.isSafeInteger(this.state.nextId) || this.state.nextId >= Number.MAX_SAFE_INTEGER) throw new Error('Registry key IDs exhausted');
    const time = this.now();
    const id = String(this.state.nextId++);
    this.state.keys.push({ id, parentId, name, lastWriteTime: time, values: [] });
    parent.lastWriteTime = time;
    this.dirty();
    return id;
  }
  set(id: string, name: string, value: RegistryValue): void {
    checkName(name, false);
    const stored = validateValue(value);
    const key = this.require(id);
    const old = key.values.find(v => fold(v.name) === fold(name));
    if (old) old.value = stored;
    else key.values.push({ name, value: stored });
    key.lastWriteTime = this.now();
    this.dirty();
  }
  query(id: string, name = ''): RegistryValue | undefined {
    return structuredClone(this.require(id).values.find(v => fold(v.name) === fold(name))?.value);
  }
  deleteValue(id: string, name: string): boolean {
    const key = this.require(id);
    const index = key.values.findIndex(v => fold(v.name) === fold(name));
    if (index < 0) return false;
    key.values.splice(index, 1);
    key.lastWriteTime = this.now();
    this.dirty();
    return true;
  }
  setSecurity(id: string, descriptor: SecurityDescriptor): void {
    const key = this.require(id);
    key.security = structuredClone(descriptor);
    key.lastWriteTime = this.now();
    this.dirty();
  }
  security(id: string, defaultSid?: string): SecurityDescriptor {
    return structuredClone(this.require(id).security ?? defaultDescriptor(defaultSid));
  }
  deleteKey(id: string): void {
    const key = this.require(id);
    if (key.parentId === null) throw new Error('Cannot delete hive root');
    if (this.state.keys.some(k => k.parentId === id)) throw new Error('Registry key has subkeys');
    const parent = this.require(key.parentId);
    this.state.keys.splice(this.state.keys.indexOf(key), 1);
    parent.lastWriteTime = this.now();
    this.dirty();
  }
}
