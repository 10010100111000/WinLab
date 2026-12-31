import type { HiveState } from './RegistryHive';
export interface RegistryState {
  version: 2;
  machine: HiveState;
  users: Record<string, HiveState>;
  audit: Array<{ action: string; path: string; name: string; ok: boolean; principalSid: string | null; at: number }>;
  seeded?: boolean;
  labSeeded?: boolean;
  lab16Seeded?: boolean;
}
export interface ResolvedRegistryPath {
  hive: string;
  parts: string[];
  sid: string | null;
  alias: string;
  classes: boolean;
}
export const HIVE_NAMES = ['HKEY_CLASSES_ROOT', 'HKEY_CURRENT_USER', 'HKEY_LOCAL_MACHINE', 'HKEY_USERS', 'HKEY_CURRENT_CONFIG'];
const SID = /^S-\d-(?:\d+-)+\d+$/i;
export class RegistryNamespace {
  constructor(private readonly state: RegistryState) {}
  resolve(path: string, userSid: string | null, view: number = 64): ResolvedRegistryPath {
    if (typeof path !== 'string' || !path.trim()) throw new TypeError('A registry key path is required.');
    const parts = path.trim().replace(/\//g, '\\').replace(/^\\+|\\+$/g, '').split('\\');
    const root = parts.shift()!.toUpperCase();
    const wow = (names: string[]) => {
      if (view === 32 && names[0]?.toUpperCase() === 'SOFTWARE' && names[1]?.toUpperCase() !== 'WOW6432NODE')
        names.splice(1, 0, 'WOW6432Node');
      return names;
    };
    if (root === 'HKLM' || root === 'HKEY_LOCAL_MACHINE')
      return { hive: 'machine', parts: wow(parts), sid: null, alias: 'HKLM', classes: false };
    if (root === 'HKCU' || root === 'HKEY_CURRENT_USER') {
      if (!userSid || !SID.test(userSid)) throw new Error('Cannot resolve the current interactive user SID for HKCU.');
      return { hive: 'user:' + userSid.toUpperCase(), parts, sid: userSid.toUpperCase(), alias: 'HKCU', classes: false };
    }
    if (root === 'HKU' || root === 'HKEY_USERS') {
      if (!parts.length) return { hive: 'users-root', parts: [], sid: null, alias: 'HKU', classes: false };
      const sid = parts.shift()!;
      if (!SID.test(sid)) throw new TypeError('HKEY_USERS requires a valid user SID.');
      return { hive: 'user:' + sid.toUpperCase(), parts, sid: sid.toUpperCase(), alias: 'HKU', classes: false };
    }
    if (root === 'HKCR' || root === 'HKEY_CLASSES_ROOT')
      return { hive: 'machine', parts: ['SOFTWARE', 'Classes', ...parts], sid: userSid, alias: 'HKCR', classes: true };
    if (root === 'HKCC' || root === 'HKEY_CURRENT_CONFIG')
      return { hive: 'machine', parts: ['SYSTEM', 'CurrentControlSet', 'Hardware Profiles', 'Current', ...parts], sid: null, alias: 'HKCC', classes: false };
    throw new TypeError('Unsupported registry hive: ' + root);
  }
  getHive(name: string): HiveState | undefined {
    if (name === 'machine') return this.state.machine;
    if (name.startsWith('user:')) return this.state.users[name.slice(5)];
    return undefined;
  }
  userHives(): string[] { return Object.keys(this.state.users).sort(); }
}
