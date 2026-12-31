import { requireHandleAccess } from './RegistryAccess';
export interface RegistryKeyHandle {
  id: number;
  hive: string;
  keyId: string;
  granted: number;
  generation: number;
  path: string;
  principalSid: string;
}
export class RegistryHandleTable {
  private nextId = 1;
  private generation = 1;
  private readonly handles = new Map<number, RegistryKeyHandle>();
  open(hive: string, keyId: string, granted: number, path = '', principalSid = ''): number {
    const id = this.nextId++;
    this.handles.set(id, { id, hive, keyId, granted, generation: this.generation, path, principalSid });
    return id;
  }
  require(handle: number, requested: number): RegistryKeyHandle {
    const entry = this.handles.get(handle);
    if (!entry || entry.generation !== this.generation) throw Object.assign(new Error('Invalid registry handle.'), { code: 'InvalidHandle' });
    requireHandleAccess(entry.granted, requested);
    return entry;
  }
  close(handle: number): void {
    if (!this.handles.delete(handle)) throw Object.assign(new Error('Invalid registry handle.'), { code: 'InvalidHandle' });
  }
  invalidateObject(hive: string, keyId: string): void {
    for (const [id, entry] of this.handles) if (entry.hive === hive && entry.keyId === keyId) this.handles.delete(id);
  }
  invalidateAll(): void { this.handles.clear(); this.generation++; }
}
