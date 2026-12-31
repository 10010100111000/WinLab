import { emptyHive, type HiveState, type RegistryKey } from '../objects/registry/RegistryHive';
import type { RegistryValue } from '../objects/registry/RegistryValue';
import type { LocalSamGroupRecord, LocalSamState, LocalSamUserRecord } from '../../types';

/**
 * SAM database layout inside the SAM hive container (HKLM\SAM), modelled on
 * the real SAM key structure without faking F/V binary records:
 *   Domains\Account                 MachineSid / NextRid / Version values
 *   Domains\Account\Users\<RID hex> one key per user, fields as values
 *   Domains\Account\Users\Names\<name>  default value = RID hex
 *   Domains\Account\Aliases\<RID hex>   local groups
 *   Domains\Builtin\Aliases\<RID hex>   built-in groups
 * The NT hash lives in the user key (NtHash, REG_BINARY) inside this same
 * container boundary; there is no second credential store for new passwords.
 */
export const SAM_HIVE_VERSION = 1;
const fold = (s: string) => s.toUpperCase();
const ridHex = (sid: string) => Number(sid.split('-').pop()).toString(16).toUpperCase().padStart(8, '0');
const hexBytes = (hex: string) => [...hex.matchAll(/[0-9a-f]{2}/gi)].map(m => parseInt(m[0], 16));
const bytesHex = (bytes: number[]) => bytes.map(b => b.toString(16).padStart(2, '0')).join('');

function children(state: HiveState, parentId: string): RegistryKey[] {
  return state.keys.filter(k => k.parentId === parentId);
}
function child(state: HiveState, parentId: string, name: string): RegistryKey | undefined {
  return children(state, parentId).find(k => fold(k.name) === fold(name));
}
function path(state: HiveState, parts: string[]): RegistryKey | undefined {
  let current = state.keys.find(k => k.id === '0');
  for (const part of parts) {
    if (!current) return undefined;
    current = child(state, current.id, part);
  }
  return current;
}
function value(key: RegistryKey | undefined, name: string): RegistryValue | undefined {
  return key?.values.find(v => fold(v.name) === fold(name))?.value;
}
const str = (key: RegistryKey | undefined, name: string): string | undefined => {
  const v = value(key, name);
  return v && typeof v.data === 'string' ? v.data : undefined;
};
const num = (key: RegistryKey | undefined, name: string): number | undefined => {
  const v = value(key, name);
  if (!v) return undefined;
  return typeof v.data === 'number' ? v.data : Number(v.data);
};
const bool = (key: RegistryKey | undefined, name: string): boolean | undefined => {
  const v = num(key, name);
  return v === undefined ? undefined : v !== 0;
};
const multi = (key: RegistryKey | undefined, name: string): string[] => {
  const v = value(key, name);
  return v && Array.isArray(v.data) ? (v.data as string[]) : [];
};
function loadUser(key: RegistryKey): LocalSamUserRecord | null {
  const name = str(key, 'Name'), sid = str(key, 'Sid'), id = str(key, 'Id');
  if (!name || !sid || !id) return null;
  const ntHash = value(key, 'NtHash');
  const user: LocalSamUserRecord = {
    id, name, sid,
    fullName: str(key, 'FullName'),
    description: str(key, 'Description'),
    enabled: bool(key, 'Enabled') ?? true,
    passwordNeverExpires: bool(key, 'PasswordNeverExpires') ?? false,
    mustChange: bool(key, 'MustChange'),
    cannotChange: bool(key, 'CannotChange'),
    profilePath: str(key, 'ProfilePath'),
    logonScript: str(key, 'LogonScript'),
    homeDirectory: str(key, 'HomeDirectory'),
    passwordLastSet: str(key, 'PasswordLastSet'),
    badPasswordCount: num(key, 'BadPasswordCount'),
    lastBadPasswordAt: num(key, 'LastBadPasswordAt'),
    lockedAt: num(key, 'LockedAt'),
    ntHashHex: ntHash && Array.isArray(ntHash.data) ? bytesHex(ntHash.data as number[]) : undefined,
    ntPasswordHistory: multi(key, 'NtPasswordHistory')
  };
  if (!user.ntPasswordHistory?.length) delete user.ntPasswordHistory;
  return user;
}
function loadGroup(key: RegistryKey): LocalSamGroupRecord | null {
  const name = str(key, 'Name'), sid = str(key, 'Sid'), id = str(key, 'Id');
  if (!name || !sid || !id) return null;
  const memberNames: Record<string, string> = {};
  for (const entry of multi(key, 'MemberNames')) {
    const tab = entry.indexOf('\t');
    if (tab > 0) memberNames[entry.slice(0, tab)] = entry.slice(tab + 1);
  }
  return {
    id, name, sid,
    description: str(key, 'Description') ?? '',
    builtIn: bool(key, 'BuiltIn') ?? false,
    members: multi(key, 'Members'),
    ...(Object.keys(memberNames).length ? { memberNames } : {})
  };
}

/** Load the account database from the SAM hive container, or null when the
 * container holds no SAM database yet (fresh machine / pre-M2 save). */
export function loadSamFromHive(state: HiveState): LocalSamState | null {
  const account = path(state, ['Domains', 'Account']);
  const machineSid = str(account, 'MachineSid');
  if (!account || !machineSid) return null;
  const users: LocalSamState['users'] = {};
  const usersKey = child(state, account.id, 'Users');
  for (const key of usersKey ? children(state, usersKey.id) : []) {
    if (fold(key.name) === 'NAMES') continue;
    const user = loadUser(key);
    if (user) users[user.name.toLowerCase()] = user;
  }
  const groups: LocalSamState['groups'] = {};
  for (const domain of ['Account', 'Builtin']) {
    const aliases = path(state, ['Domains', domain, 'Aliases']);
    for (const key of aliases ? children(state, aliases.id) : []) {
      const group = loadGroup(key);
      if (group) groups[group.name.toLowerCase()] = group;
    }
  }
  return { machineSid, nextRid: num(account, 'NextRid') ?? 1002, users, groups };
}

function setValue(key: RegistryKey, name: string, type: RegistryValue['type'], data: RegistryValue['data']): void {
  const existing = key.values.find(v => fold(v.name) === fold(name));
  if (existing) existing.value = { type, data } as RegistryValue;
  else key.values.push({ name, value: { type, data } as RegistryValue });
}
function setOptional(key: RegistryKey, name: string, data: string | undefined): void {
  if (data !== undefined) setValue(key, name, 'REG_SZ', data);
}
function setBool(key: RegistryKey, name: string, data: boolean | undefined): void {
  if (data !== undefined) setValue(key, name, 'REG_DWORD', data ? 1 : 0);
}

/** Persist a desired SAM account tree through an incremental reconciliation.
 * Stable user/group RID keys keep object IDs, ACLs and lastWriteTime whenever
 * their values and children are unchanged. No complete Domains replacement. */
export function saveSamToHive(state: HiveState, sam: LocalSamState, now: number): void {
  const root = state.keys.find(k => k.id === '0');
  if (!root) throw new Error('SAM hive container has no root key.');
  // Describe the intended logical structure independently of the live keys.
  // This temporary value is never persisted or used as a second authority.
  const desired = emptyHive();
  // The hive root is not SAM-owned data; reconciliation must not wipe it.
  desired.keys[0].values = structuredClone(root.values);
  const create = (parentId: string, name: string): RegistryKey => {
    const key: RegistryKey = { id: String(desired.nextId++), parentId, name, lastWriteTime: now, values: [] };
    desired.keys.push(key);
    return key;
  };
  const domains = create('0', 'Domains');
  const account = create(domains.id, 'Account');
  setValue(account, 'Version', 'REG_DWORD', SAM_HIVE_VERSION);
  setValue(account, 'MachineSid', 'REG_SZ', sam.machineSid);
  setValue(account, 'NextRid', 'REG_DWORD', sam.nextRid);
  const users = create(account.id, 'Users');
  const names = create(users.id, 'Names');
  for (const user of Object.values(sam.users)) {
    const key = create(users.id, ridHex(user.sid));
    setValue(key, 'Id', 'REG_SZ', user.id);
    setValue(key, 'Name', 'REG_SZ', user.name);
    setValue(key, 'Sid', 'REG_SZ', user.sid);
    setOptional(key, 'FullName', user.fullName);
    setOptional(key, 'Description', user.description);
    setBool(key, 'Enabled', user.enabled);
    setBool(key, 'PasswordNeverExpires', user.passwordNeverExpires);
    setBool(key, 'MustChange', user.mustChange);
    setBool(key, 'CannotChange', user.cannotChange);
    setOptional(key, 'ProfilePath', user.profilePath);
    setOptional(key, 'LogonScript', user.logonScript);
    setOptional(key, 'HomeDirectory', user.homeDirectory);
    setOptional(key, 'PasswordLastSet', user.passwordLastSet);
    if (user.badPasswordCount !== undefined) setValue(key, 'BadPasswordCount', 'REG_DWORD', user.badPasswordCount);
    if (user.lastBadPasswordAt !== undefined) setValue(key, 'LastBadPasswordAt', 'REG_QWORD', String(user.lastBadPasswordAt));
    if (user.lockedAt !== undefined) setValue(key, 'LockedAt', 'REG_QWORD', String(user.lockedAt));
    if (user.ntHashHex) setValue(key, 'NtHash', 'REG_BINARY', hexBytes(user.ntHashHex));
    if (user.ntPasswordHistory?.length) setValue(key, 'NtPasswordHistory', 'REG_MULTI_SZ', user.ntPasswordHistory);
    const index = create(names.id, user.name);
    setValue(index, '', 'REG_SZ', ridHex(user.sid));
  }
  const builtin = create(domains.id, 'Builtin');
  const accountAliases = create(account.id, 'Aliases');
  const builtinAliases = create(builtin.id, 'Aliases');
  for (const group of Object.values(sam.groups)) {
    const aliasDomain = group.sid.startsWith('S-1-5-32-') ? builtinAliases :
      group.sid.startsWith(sam.machineSid + '-') ? accountAliases : null;
    if (!aliasDomain) throw new Error('Local SAM group has a SID outside the local or BUILTIN domains: ' + group.sid);
    const key = create(aliasDomain.id, ridHex(group.sid));
    setValue(key, 'Id', 'REG_SZ', group.id);
    setValue(key, 'Name', 'REG_SZ', group.name);
    setValue(key, 'Sid', 'REG_SZ', group.sid);
    setValue(key, 'Description', 'REG_SZ', group.description ?? '');
    setBool(key, 'BuiltIn', group.builtIn);
    setValue(key, 'Members', 'REG_MULTI_SZ', group.members);
    const memberNames = Object.entries(group.memberNames ?? {}).map(([sid, name]) => sid + '\t' + name);
    if (memberNames.length) setValue(key, 'MemberNames', 'REG_MULTI_SZ', memberNames);
  }

  const sameValues = (actual: RegistryKey['values'], expected: RegistryKey['values']): boolean =>
    actual.length === expected.length && expected.every(item => {
      const old = actual.find(other => fold(other.name) === fold(item.name));
      return old !== undefined && JSON.stringify(old.value) === JSON.stringify(item.value);
    });
  const find = (parentId: string, name: string): RegistryKey | undefined =>
    state.keys.find(k => k.parentId === parentId && fold(k.name) === fold(name));
  const removeTree = (key: RegistryKey): void => {
    for (const item of state.keys.filter(k => k.parentId === key.id)) removeTree(item);
    state.keys.splice(state.keys.indexOf(key), 1);
  };
  const sync = (actual: RegistryKey, template: RegistryKey): void => {
    // A case-only rename keeps the same key object but must update its name
    // (e.g. the Users\Names index entry), or the view shows the old casing.
    if (actual.name !== template.name && fold(actual.name) === fold(template.name)) {
      actual.name = template.name;
      actual.lastWriteTime = now;
    }
    if (!sameValues(actual.values, template.values)) {
      actual.values = structuredClone(template.values);
      actual.lastWriteTime = now;
    }
    const wanted = desired.keys.filter(k => k.parentId === template.id);
    for (const item of wanted) {
      let target = find(actual.id, item.name);
      if (!target) {
        if (!Number.isSafeInteger(state.nextId) || state.nextId >= Number.MAX_SAFE_INTEGER)
          throw new Error('SAM registry key IDs exhausted');
        target = { id: String(state.nextId++), parentId: actual.id, name: item.name,
          lastWriteTime: now, values: [] };
        state.keys.push(target);
        actual.lastWriteTime = now;
      }
      sync(target, item);
    }
    const names = new Set(wanted.map(k => fold(k.name)));
    for (const stale of state.keys.filter(k => k.parentId === actual.id && !names.has(fold(k.name)))) {
      removeTree(stale);
      actual.lastWriteTime = now;
    }
  };
  sync(root, desired.keys[0]);
}
