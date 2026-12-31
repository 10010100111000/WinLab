import { RegistryHive, emptyHive, type HiveState } from './RegistryHive';
import type { RegistryState } from './RegistryNamespace';
/** One provider owns one logical hive. No transient mirror or double-write. */
export class RegistryProvider {
  constructor(readonly name: string, readonly hive: RegistryHive) {}
  locate(parts: readonly string[]): string | undefined {
    let id = '0';
    for (const part of parts) {
      const child = this.hive.find(id, part);
      if (child === undefined) return undefined;
      id = child;
    }
    return id;
  }
  createPath(parts: readonly string[], authorizeParent: (id: string) => void): string {
    if (!parts.length) return '0';
    let id = '0';
    // Preflight on the existing prefix before mutating.
    let existing = 0;
    for (; existing < parts.length; existing++) {
      const next = this.hive.find(id, parts[existing]);
      if (next === undefined) break;
      id = next;
    }
    if (existing < parts.length) authorizeParent(id);
    for (let i = existing; i < parts.length; i++) id = this.hive.create(id, parts[i]);
    return id;
  }
}
export class RegistryProviders {
  private readonly map = new Map<string, RegistryProvider>();
  constructor(private readonly state: RegistryState, private readonly changed: () => void, private readonly now: () => number) {}
  get(name: string, create = false): RegistryProvider | undefined {
    const found = this.map.get(name);
    if (found) return found;
    let hive: HiveState | undefined;
    if (name === 'system' || name === 'software' || name === 'sam' || name === 'security') hive = this.state[name];
    else if (name.startsWith('user:')) {
      const sid = name.slice(5);
      hive = this.state.users[sid];
      if (!hive && create) { hive = emptyHive(); this.state.users[sid] = hive; this.changed(); }
    }
    if (!hive) return undefined;
    const provider = new RegistryProvider(name, new RegistryHive(hive, this.changed, this.now));
    this.map.set(name, provider);
    return provider;
  }
}
