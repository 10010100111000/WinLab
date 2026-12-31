import { RegistryHive, emptyHive, type HiveState } from './RegistryHive';
import { defaultDescriptor, type SecurityDescriptor } from './RegistryAccess';
import type { RegistryState } from './RegistryNamespace';
import type { RegistryValue } from './RegistryValue';
type LegacyEntry = { path: string; values?: Record<string, { name: string; type: string; data: unknown }>; security?: SecurityDescriptor };
type LegacyState = { machine?: Record<string, LegacyEntry>; users?: Record<string, Record<string, LegacyEntry>>;
  audit?: RegistryState['audit']; seeded?: boolean; labSeeded?: boolean; lab16Seeded?: boolean };
export function emptyRegistryState(): RegistryState { return { version: 2, machine: emptyHive(), users: {}, audit: [] }; }
/** One-time replacement of the persisted flat-map schema. No runtime fallback. */
export function migrateRegistryState(raw: unknown): RegistryState {
  if (!raw || typeof raw !== 'object') return emptyRegistryState();
  const input = raw as Record<string, unknown>;
  if (input.version === 2) return raw as RegistryState;
  if (!('machine' in input) || !('users' in input)) throw new Error('Unsupported persisted registry schema');
  const old = raw as LegacyState;
  const out = emptyRegistryState();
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
  out.machine = migrateHive(old.machine || {});
  for (const [sid, records] of Object.entries(old.users || {}))
    out.users[sid.toUpperCase()] = migrateHive(records, sid.toUpperCase());
  out.audit = structuredClone(old.audit || []);
  out.seeded = !!old.seeded;
  out.labSeeded = !!old.labSeeded;
  out.lab16Seeded = !!old.lab16Seeded;
  return out;
}
