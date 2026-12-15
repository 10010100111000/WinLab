/* Virtual Windows Registry. This is an in-memory model persisted with the
 * per-Machine Runtime snapshot; it never accesses the browser or Host OS registry.
 * WS.registry provides typed, case-insensitive hive/key/value operations.
 * State: registry.machine and registry.users[SID], each a flat key map. */
(function () {
  'use strict';
  const WS = window.WS;
  const TYPES = new Set(['REG_NONE', 'REG_SZ', 'REG_EXPAND_SZ', 'REG_BINARY', 'REG_DWORD',
    'REG_DWORD_BIG_ENDIAN', 'REG_LINK', 'REG_MULTI_SZ', 'REG_QWORD']);
  const clone = value => value == null ? value
    : WS.util && WS.util.deepClone ? WS.util.deepClone(value) : JSON.parse(JSON.stringify(value));
  const norm = value => String(value == null ? '' : value).replace(/\//g, '\\').replace(/^\\+|\\+$/g, '');
  const keyId = value => norm(value).toLowerCase();
  const valueId = value => String(value == null ? '' : value).toLowerCase();
  const SID_PATTERN = /^S-\d-(?:\d+-)+\d+$/i;
  function currentSid() {
    const session = WS.session || {};
    // These fields belong to the Windows interactive logon token only.
    // Directory-management authentication is maintained by WS.directory and
    // must never implicitly select the desktop user's HKCU hive.
    const identity = session.interactiveIdentity || null;
    const candidates = [
      session.interactiveSid, session.interactivePrincipalSid,
      identity && (identity.sid || identity.objectSid || identity.userSid),
      session.user && typeof session.user === 'object'
        ? (session.user.sid || session.user.objectSid || session.user.userSid) : null
    ];
    const direct = candidates.find(value => typeof value === 'string' && SID_PATTERN.test(value));
    if (direct) return direct;
    const rawUser = session.user && typeof session.user === 'object'
      ? (session.user.name || session.user.username || session.user.samAccountName)
      : session.user;
    const name = typeof rawUser === 'string' && rawUser.trim() ? rawUser.trim() : 'Administrator';
    const separator = name.lastIndexOf('\\');
    const qualifier = separator >= 0 ? name.slice(0, separator) : null;
    const localName = separator >= 0 ? name.slice(separator + 1) : name;
    const machineName = WS.sys && typeof WS.sys.name === 'string' ? WS.sys.name : '';
    // Never resolve DOMAIN\\User by the leaf name against the local SAM:
    // a domain user and a local user may share the same sAMAccountName.
    if (qualifier != null && qualifier !== '.' && qualifier.toLowerCase() !== machineName.toLowerCase()) {
      throw new Error('The qualified interactive identity is not a local account. Resolve its domain SID from the Windows logon token before using HKCU.');
    }
    const local = WS.local && typeof WS.local.user === 'function' ? WS.local.user(localName) : null;
    if (local && typeof local.sid === 'string' && SID_PATTERN.test(local.sid)) return local.sid;
    throw new Error('Cannot resolve the current interactive user SID for HKCU. The active Windows session must provide a valid user SID or a resolvable local account.');
  }
  WS.store.init('registry', state => { state.registry = { machine: {}, users: {} }; });
  function ensureState() {
    if (!WS.state.registry || typeof WS.state.registry !== 'object') WS.state.registry = { machine: {}, users: {} };
    if (!WS.state.registry.machine || typeof WS.state.registry.machine !== 'object') WS.state.registry.machine = {};
    if (!WS.state.registry.users || typeof WS.state.registry.users !== 'object') WS.state.registry.users = {};
    return WS.state.registry;
  }
  function resolve(path) {
    if (typeof path !== 'string' || !path.trim()) throw new TypeError('A registry key path is required.');
    const clean = norm(path.trim());
    const parts = clean.split('\\');
    const hive = parts.shift().toUpperCase();
    if (hive === 'HKLM' || hive === 'HKEY_LOCAL_MACHINE') return { store: 'machine', sid: null, path: parts.join('\\') };
    if (hive === 'HKCU' || hive === 'HKEY_CURRENT_USER') return { store: 'user', sid: currentSid(), path: parts.join('\\') };
    if (hive === 'HKU' || hive === 'HKEY_USERS') {
      const sid = parts.shift();
      if (!sid || !/^S-\d-(?:\d+-)+\d+$/i.test(sid)) throw new TypeError('HKEY_USERS requires a valid user SID.');
      return { store: 'user', sid, path: parts.join('\\') };
    }
    if (hive === 'HKCR' || hive === 'HKEY_CLASSES_ROOT') return { store: 'machine', sid: null, path: ['Software', 'Classes', ...parts].join('\\') };
    if (hive === 'HKCC' || hive === 'HKEY_CURRENT_CONFIG') return { store: 'machine', sid: null, path: ['System', 'CurrentControlSet', 'Hardware Profiles', 'Current', ...parts].join('\\') };
    throw new TypeError('Unsupported registry hive: ' + hive);
  }
  function keyMap(ref, create) {
    const state = ensureState();
    const root = ref.store === 'machine' ? state.machine
      : (state.users[ref.sid] || (create ? (state.users[ref.sid] = {}) : null));
    if (!root) return null;
    const id = keyId(ref.path);
    if (!id) return { root, id: '', entry: null };
    let entry = root[id];
    if (!entry && create) {
      entry = root[id] = { path: norm(ref.path), values: {} };
    }
    return { root, id, entry };
  }
  function ensureKeyPath(ref) {
    const parts = ref.path ? ref.path.split('\\') : [];
    if (!parts.length) throw new TypeError('A registry value must belong to a key below its hive.');
    for (let i = 1; i <= parts.length; i++) keyMap({ ...ref, path: parts.slice(0, i).join('\\') }, true);
    return keyMap(ref, true);
  }
  function createKey(path) {
    const ref = resolve(path);
    if (ref.path) ensureKeyPath(ref);
    WS.store.changed('registry');
    return { ok: true, path: norm(path) };
  }
  function setValue(path, name, type, data) {
    if (!TYPES.has(type)) throw new TypeError('Unsupported registry value type: ' + type);
    const ref = resolve(path), map = ensureKeyPath(ref);
    const valueName = String(name == null ? '' : name);
    const stored = clone(data);
    if (type === 'REG_DWORD' || type === 'REG_DWORD_BIG_ENDIAN') {
      if (!Number.isInteger(stored) || stored < 0 || stored > 0xffffffff) throw new TypeError('REG_DWORD data must be an unsigned 32-bit integer.');
    }
    if (type === 'REG_QWORD') {
      if (!(typeof stored === 'number' && Number.isSafeInteger(stored) && stored >= 0)
        && !(typeof stored === 'string' && /^\d+$/.test(stored))) throw new TypeError('REG_QWORD data must be a non-negative safe integer or decimal string.');
    }
    if (type === 'REG_BINARY' && (!Array.isArray(stored) || stored.some(byte => !Number.isInteger(byte) || byte < 0 || byte > 255))) {
      throw new TypeError('REG_BINARY data must be an array of bytes.');
    }
    if (type === 'REG_MULTI_SZ' && (!Array.isArray(stored) || stored.some(item => typeof item !== 'string' || !item))) {
      throw new TypeError('REG_MULTI_SZ data must be an array of non-empty strings.');
    }
    if ((type === 'REG_SZ' || type === 'REG_EXPAND_SZ' || type === 'REG_LINK') && typeof stored !== 'string') {
      throw new TypeError(type + ' data must be a string.');
    }
    map.entry.values[valueId(valueName)] = { name: valueName, type, data: stored };
    WS.store.changed('registry');
    return { ok: true, path: norm(path), name: valueName, type, data: clone(stored) };
  }
  function getValue(path, name = '') {
    const ref = resolve(path), map = keyMap(ref, false);
    if (!map || !map.entry) return null;
    const found = map.entry.values[valueId(name)];
    return found ? clone(found) : null;
  }
  function deleteValue(path, name = '') {
    const ref = resolve(path), map = keyMap(ref, false);
    if (!map || !map.entry) return false;
    const id = valueId(name);
    if (!Object.prototype.hasOwnProperty.call(map.entry.values, id)) return false;
    delete map.entry.values[id];
    WS.store.changed('registry');
    return true;
  }
  function deleteKey(path, recursive = false) {
    const ref = resolve(path), map = keyMap(ref, false);
    if (!map || !map.entry) return false;
    const prefix = map.id.toLowerCase() + '\\';
    const descendants = Object.keys(map.root).filter(id => id.startsWith(prefix));
    if (descendants.length && !recursive) throw new Error('The registry key has subkeys.');
    for (const id of descendants) delete map.root[id];
    delete map.root[map.id];
    WS.store.changed('registry');
    return true;
  }
  function keyExists(path) {
    const ref = resolve(path), map = keyMap(ref, false);
    return !!(map && (map.entry || !ref.path));
  }
  function listValues(path) {
    const ref = resolve(path), map = keyMap(ref, false);
    return map && map.entry ? Object.values(map.entry.values).map(clone).sort((a, b) => a.name.localeCompare(b.name)) : [];
  }
  function listSubKeys(path) {
    const ref = resolve(path), map = keyMap(ref, false);
    if (!map) return [];
    const prefix = map.id ? map.id.toLowerCase() + '\\' : '';
    const names = new Map();
    for (const [id, entry] of Object.entries(map.root)) {
      if (!id.startsWith(prefix)) continue;
      const remainder = id.slice(prefix.length);
      if (!remainder) continue;
      const childId = remainder.split('\\')[0];
      const child = Object.values(map.root).find(item => keyId(item.path) === (prefix + childId));
      if (child) names.set(childId, child.path.split('\\').pop());
    }
    return [...names.values()].sort((a, b) => a.localeCompare(b));
  }
  function snapshotValue(path, name = '') { return getValue(path, name); }
  function restoreValue(path, name, value) {
    if (value == null) return deleteValue(path, name);
    setValue(path, name, value.type, value.data);
    return true;
  }
  function listHives() { return ['HKEY_CLASSES_ROOT', 'HKEY_CURRENT_USER', 'HKEY_LOCAL_MACHINE', 'HKEY_USERS', 'HKEY_CURRENT_CONFIG']; }
  WS.registry = Object.freeze({
    types: Object.freeze([...TYPES]), currentUserSid: currentSid, resolve, createKey, setValue, getValue, deleteValue, deleteKey,
    listValues, listSubKeys, keyExists, snapshotValue, restoreValue, listHives
  });
})();
