import { RegistryHive, emptyHive, type HiveState, type RegistryKey } from './RegistryHive';
import { defaultDescriptor, type SecurityDescriptor } from './RegistryAccess';
import { MACHINE_HIVES, type RegistryState } from './RegistryNamespace';
import type { RegistryValue } from './RegistryValue';
type LegacyEntry = { path: string; values?: Record<string, { name: string; type: string; data: unknown }>; security?: SecurityDescriptor };
type LegacyState = { machine?: Record<string, LegacyEntry>; users?: Record<string, Record<string, LegacyEntry>>;
  audit?: RegistryState['audit']; seeded?: boolean; labSeeded?: boolean; lab16Seeded?: boolean };
type V2State = { version: 2; machine: HiveState; users: Record<string, HiveState>;
  audit?: RegistryState['audit']; seeded?: boolean; labSeeded?: boolean; lab16Seeded?: boolean };
export function emptyRegistryState(): RegistryState {
  return { version: 3, system: emptyHive(), software: emptyHive(), sam: emptyHive(),
    security: emptyHive(), users: {}, audit: [] };
}
/** Copy one subtree of the old single machine blob into a fresh hive
 * container, remapping key IDs. The copied top key becomes the hive root:
 * its values and security descriptor move onto the root. */
function copySubtree(source: HiveState, topId: string, asRoot: boolean): HiveState {
  const out = emptyHive();
  const byId = new Map(source.keys.map(k => [k.id, k]));
  const top = byId.get(topId)!;
  const idMap = new Map<string, string>();
  const queue: RegistryKey[] = [top];
  while (queue.length) {
    const key = queue.shift()!;
    const isTop = key.id === topId;
    let newId: string;
    if (isTop && asRoot) {
      newId = '0';
      out.keys[0].values = structuredClone(key.values);
      if (key.security) out.keys[0].security = structuredClone(key.security);
      out.keys[0].lastWriteTime = key.lastWriteTime;
    } else {
      newId = String(out.nextId++);
      out.keys.push({ id: newId, parentId: idMap.get(key.parentId!) ?? '0', name: key.name,
        lastWriteTime: key.lastWriteTime, values: structuredClone(key.values),
        ...(key.security ? { security: structuredClone(key.security) } : {}) });
    }
    idMap.set(key.id, newId);
    for (const child of source.keys.filter(k => k.parentId === key.id)) queue.push(child);
  }
  return out;
}
function mergeInto(target: HiveState, extra: HiveState): void {
  // Preserve a legacy top-level key that is not a real hive under SOFTWARE
  // instead of dropping its data during migration.
  const offset = target.nextId;
  for (const key of extra.keys) {
    if (key.id === '0') continue;
    target.keys.push({ ...structuredClone(key), id: String(offset + Number(key.id)),
      parentId: key.parentId === '0' ? '0' : String(offset + Number(key.parentId)) });
  }
  target.nextId = offset + extra.nextId;
}
/** Split the version 2 single machine blob into per-hive containers by
 * top-level key. HARDWARE was volatile and is not carried over. */
function splitMachineHive(machine: HiveState): Pick<RegistryState, 'system' | 'software' | 'sam' | 'security'> {
  const out = { system: emptyHive(), software: emptyHive(), sam: emptyHive(), security: emptyHive() };
  for (const top of machine.keys.filter(k => k.parentId === '0')) {
    const name = top.name.toUpperCase();
    if (name === 'HARDWARE') continue;
    const container = MACHINE_HIVES[name];
    if (container) out[container] = copySubtree(machine, top.id, true);
    else mergeInto(out.software, copySubtree(machine, top.id, false));
  }
  return out;
}
/** One-time schema replacement. No runtime fallback or double read. */
export function migrateRegistryState(raw: unknown): RegistryState {
  if (!raw || typeof raw !== 'object') return emptyRegistryState();
  const input = raw as Record<string, unknown>;
  if (input.version === 3) return raw as RegistryState;
  if (input.version === 2) {
    const old = raw as V2State;
    return { version: 3, ...splitMachineHive(old.machine), users: old.users || {},
      audit: structuredClone(old.audit || []), seeded: !!old.seeded,
      labSeeded: !!old.labSeeded, lab16Seeded: !!old.lab16Seeded };
  }
  if (!('machine' in input) || !('users' in input)) throw new Error('Unsupported persisted registry schema');
  const old = raw as LegacyState;
  const migrateHive = (entries: Record<string, LegacyEntry>, sid?: string): HiveState => {
    const state = emptyHive();
    const hive = new RegistryHive(state, () => {}, () => 0);
    for (const entry of Object.values(entries).sort((a,b) => a.path.split('\\').length - b.path.split('\\').length)) {
      const parts = entry.path.split('\\').filter(Boolean);
      let id = '0';
      for (const part of parts) id = hive.create(id, part);
      if (entry.security) hive.setSecurity(id, entry.security);
      else hive.setSecurity(id, defaultDescriptor(sid));
      for (const value of Object.values(entry.values || {})) hive.set(id, value.name, { type: value.type, data: value.data } as RegistryValue);
    }
    return state;
  };
  const out = emptyRegistryState();
  Object.assign(out, splitMachineHive(migrateHive(old.machine || {})));
  for (const [sid, records] of Object.entries(old.users || {}))
    out.users[sid.toUpperCase()] = migrateHive(records, sid.toUpperCase());
  out.audit = structuredClone(old.audit || []);
  out.seeded = !!old.seeded;
  out.labSeeded = !!old.labSeeded;
  out.lab16Seeded = !!old.lab16Seeded;
  return out;
}
