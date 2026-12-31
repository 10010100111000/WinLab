import { emptyHive } from './RegistryHive';
import type { RegistryState } from './RegistryNamespace';

/** No pre-release registry migrations: older snapshots are discarded and
 * the current logical hive layout is initialized from scratch. */
export function emptyRegistryState(): RegistryState {
  return { version: 3, system: emptyHive(), software: emptyHive(), sam: emptyHive(),
    security: emptyHive(), users: {}, audit: [] };
}
