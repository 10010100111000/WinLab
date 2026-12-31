import type { HiveState } from './RegistryHive';
export interface RegistryState {
  version: 3;
  system: HiveState;
  software: HiveState;
  sam: HiveState;
  security: HiveState;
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
  top?: string;
}
export const HIVE_NAMES = ['HKEY_CLASSES_ROOT', 'HKEY_CURRENT_USER', 'HKEY_LOCAL_MACHINE', 'HKEY_USERS', 'HKEY_CURRENT_CONFIG'];
/** HKLM top-level keys are separate hive containers, not keys in one blob. */
export const MACHINE_HIVES: Record<string, 'system' | 'software' | 'sam' | 'security'> = {
  SYSTEM: 'system', SOFTWARE: 'software', SAM: 'sam', SECURITY: 'security'
};
export const MACHINE_HIVE_NAMES = ['SAM', 'SECURITY', 'SOFTWARE', 'SYSTEM'];
const SID = /^S-\d-(?:\d+-)+\d+$/i;
export class RegistryNamespace {
  constructor(private readonly state: RegistryState) {}
  resolve(path: string, userSid: string | null, view: number = 64): ResolvedRegistryPath {
    if (typeof path !== 'string' || !path.trim()) throw new TypeError('A registry key path is required.');
    const parts = path.trim().replace(/\//g, '\\').replace(/^\\+|\\+$/g, '').split('\\');
    const root = parts.shift()!.toUpperCase();
    if (root === 'HKLM' || root === 'HKEY_LOCAL_MACHINE') {
      if (!parts.length) return { hive: 'machine-root', parts: [], sid: null, alias: 'HKLM', classes: false };
      const top = parts.shift()!;
      const hive = MACHINE_HIVES[top.toUpperCase()];
      if (!hive) return { hive: 'machine-unknown', parts, sid: null, alias: 'HKLM', classes: false, top };
      if (view === 32 && hive === 'software' && parts[0]?.toUpperCase() !== 'WOW6432NODE')
        parts.unshift('WOW6432Node');
      return { hive, parts, sid: null, alias: 'HKLM', classes: false, top: top.toUpperCase() };
    }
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
      return { hive: 'software', parts: ['Classes', ...parts], sid: userSid, alias: 'HKCR', classes: true, top: 'SOFTWARE' };
    if (root === 'HKCC' || root === 'HKEY_CURRENT_CONFIG')
      return { hive: 'system', parts: ['CurrentControlSet', 'Hardware Profiles', 'Current', ...parts], sid: null, alias: 'HKCC', classes: false, top: 'SYSTEM' };
    throw new TypeError('Unsupported registry hive: ' + root);
  }
  getHive(name: string): HiveState | undefined {
    if (name === 'system' || name === 'software' || name === 'sam' || name === 'security') return this.state[name];
    if (name.startsWith('user:')) return this.state.users[name.slice(5)];
    return undefined;
  }
  userHives(): string[] { return Object.keys(this.state.users).sort(); }
}
