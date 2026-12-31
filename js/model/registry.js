/* Virtual Windows Registry. In-memory model persisted with the per-Machine
 * runtime snapshot; never accesses the browser or Host OS registry.
 * WS.registry provides typed, case-insensitive hive/key/value operations.
 * State: registry.machine and registry.users[SID], each a flat key map;
 * every key carries a security descriptor (owner, protected flag, explicit
 * ACEs; inherited ACEs are computed from ancestors). User-facing callers
 * (reg.exe, PowerShell provider, regedit) pass { user: true } so access
 * checks run against the caller's token (QueryValues / SetValue /
 * CreateSubKey / EnumerateSubKeys / ReadControl / WriteDac); internal
 * model synchronisation (SCM mirror, GPO apply, seeding) omits it and
 * acts as the system. WOW64: { view: 32 } redirects HKLM\SOFTWARE to
 * HKLM\SOFTWARE\WOW6432Node, like the real 32-bit registry view. */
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
  const SYSTEM_SID = 'S-1-5-18', ADMINS_SID = 'S-1-5-32-544', USERS_SID = 'S-1-5-32-545';
  const ALL_RIGHTS = ['QueryValues', 'SetValue', 'CreateSubKey', 'EnumerateSubKeys', 'Notify',
    'CreateLink', 'Delete', 'ReadControl', 'WriteDac', 'WriteOwner'];
  const RIGHT_SETS = {
    FullControl: ALL_RIGHTS,
    ReadKey: ['QueryValues', 'EnumerateSubKeys', 'Notify', 'ReadControl'],
    WriteKey: ['SetValue', 'CreateSubKey', 'ReadControl']
  };
  const expandRights = rights => {
    const out = new Set();
    for (const r of rights || []) for (const x of RIGHT_SETS[r] || [r]) out.add(x);
    return out;
  };
  function currentSid() {
    // HKCU follows the calling process token (runas/elevated terminal),
    // not the desktop session that launched it.
    const caller = WS.fs && WS.fs.currentIdentity ? WS.fs.currentIdentity() : null;
    if (caller && typeof caller.principalSid === 'string' && SID_PATTERN.test(caller.principalSid)
      && caller !== WS.session) return caller.principalSid;
    const session = WS.session || {};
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
    if (qualifier != null && qualifier !== '.' && qualifier.toLowerCase() !== machineName.toLowerCase()) {
      throw new Error('The qualified interactive identity is not a local account. Resolve its domain SID from the Windows logon token before using HKCU.');
    }
    const local = WS.sam && typeof WS.sam.user === 'function' ? WS.sam.user(localName) : null;
    if (local && typeof local.sid === 'string' && SID_PATTERN.test(local.sid)) return local.sid;
    throw new Error('Cannot resolve the current interactive user SID for HKCU. The active Windows session must provide a valid user SID or a resolvable local account.');
  }
  function callerToken() {
    const identity = (WS.fs && WS.fs.currentIdentity && WS.fs.currentIdentity()) || WS.session || {};
    const principalSid = identity.principalSid
      || (identity.user && typeof identity.user === 'object' ? identity.user.sid : null)
      || identity.interactiveSid || null;
    const token = identity.uac && identity.uac.currentToken;
    const sids = (token && token.tokenSids) || identity.tokenSids
      || (principalSid ? [principalSid, USERS_SID, 'S-1-1-0', 'S-1-5-11'] : []);
    const denyOnly = ((token && token.denyOnlySids) || []).map(s => String(s).toUpperCase());
    return { principalSid, sids: sids.map(s => String(s).toUpperCase()), denyOnly };
  }
  WS.store.init('registry', state => { state.registry = { machine: {}, users: {}, audit: [] }; });
  // Reads never provision, repair or recreate registry state. Provisioning is
  // invoked explicitly once after SAM is ready during desktop startup.
  function ensureState() {
    return WS.store.machineDomain('registry');
  }
  function initialize() {
    const state = ensureState();
    if (!state.audit) state.audit = [];
    seedDefaults(state);
    seedLab08(state);
    seedLab16(state);
    publish();
  }
  function resolve(path, opts) {
    if (typeof path !== 'string' || !path.trim()) throw new TypeError('A registry key path is required.');
    const clean = norm(path.trim());
    const parts = clean.split('\\');
    const hive = parts.shift().toUpperCase();
    const view = opts && opts.view === 32 ? 32 : 64;
    if (hive === 'HKLM' || hive === 'HKEY_LOCAL_MACHINE') {
      if (view === 32 && /^software$/i.test(parts[0] || '')
        && !/^wow6432node$/i.test(parts[1] || '')) parts.splice(1, 0, 'WOW6432Node');
      return { store: 'machine', sid: null, path: parts.join('\\'), hive: 'HKLM' };
    }
    if (hive === 'HKCU' || hive === 'HKEY_CURRENT_USER') return { store: 'user', sid: currentSid(), path: parts.join('\\'), hive: 'HKCU' };
    if (hive === 'HKU' || hive === 'HKEY_USERS') {
      if (!parts.length) return { store: 'users-root', sid: null, path: '', hive: 'HKU' };
      const sid = parts.shift();
      if (!SID_PATTERN.test(sid)) throw new TypeError('HKEY_USERS requires a valid user SID.');
      return { store: 'user', sid, path: parts.join('\\'), hive: 'HKU' };
    }
    if (hive === 'HKCR' || hive === 'HKEY_CLASSES_ROOT') return { store: 'machine', sid: null, path: ['Software', 'Classes', ...parts].join('\\'), hive: 'HKCR', classes: true };
    if (hive === 'HKCC' || hive === 'HKEY_CURRENT_CONFIG') return { store: 'machine', sid: null, path: ['System', 'CurrentControlSet', 'Hardware Profiles', 'Current', ...parts].join('\\'), hive: 'HKCC' };
    throw new TypeError('Unsupported registry hive: ' + hive);
  }
  function defaultSecurity(ref) {
    if (ref.store === 'user') return {
      owner: ref.sid, protected: false,
      aces: [
        { sid: ref.sid, type: 'allow', rights: ['FullControl'] },
        { sid: SYSTEM_SID, type: 'allow', rights: ['FullControl'] },
        { sid: ADMINS_SID, type: 'allow', rights: ['FullControl'] }
      ]
    };
    return {
      owner: ADMINS_SID, protected: false,
      aces: [
        { sid: SYSTEM_SID, type: 'allow', rights: ['FullControl'] },
        { sid: ADMINS_SID, type: 'allow', rights: ['FullControl'] },
        { sid: USERS_SID, type: 'allow', rights: ['ReadKey'] }
      ]
    };
  }
  function keyMap(ref, create) {
    const state = ensureState();
    if (ref.store === 'users-root') return { root: {}, id: '', entry: null, state };
    const root = ref.store === 'machine' ? state.machine
      : (state.users[ref.sid] || (create ? (state.users[ref.sid] = {}) : null));
    if (!root) return null;
    const id = keyId(ref.path);
    if (!id) return { root, id: '', entry: null, state };
    let entry = root[id];
    if (!entry && create) {
      entry = root[id] = { path: norm(ref.path), values: {}, security: defaultSecurity(ref) };
    }
    return { root, id, entry, state };
  }
  function ensureKeyPath(ref) {
    const parts = ref.path ? ref.path.split('\\') : [];
    if (!parts.length) throw new TypeError('A registry value must belong to a key below its hive.');
    for (let i = 1; i <= parts.length; i++) keyMap({ ...ref, path: parts.slice(0, i).join('\\') }, true);
    return keyMap(ref, true);
  }
  /** Effective ACEs: explicit on the key plus inherited from ancestors
   * (nearest protected ancestor cuts inheritance), like a real DACL. */
  function effectiveSecurity(ref) {
    const parts = ref.path ? ref.path.split('\\') : [];
    let owner = ref.store === 'user' ? ref.sid : ADMINS_SID;
    let protectedFlag = false;
    const chain = [];
    for (let i = 1; i <= parts.length; i++) {
      const map = keyMap({ ...ref, path: parts.slice(0, i).join('\\') }, false);
      if (map && map.entry) chain.push(map.entry);
    }
    const target = chain[chain.length - 1];
    if (target) {
      const descriptor = target.security || defaultSecurity(ref);
      owner = descriptor.owner;
      protectedFlag = !!descriptor.protected;
    }
    // A protected ancestor also stops inheritance from keys above it.
    // The descendant still inherits inheritable ACEs below that boundary.
    const aces = [];
    let inheritanceStart = 0;
    for (let index = 0; index < chain.length; index++) {
      if (chain[index].security?.protected) inheritanceStart = index;
    }
    for (let index = inheritanceStart; index < chain.length; index++) {
      const isTarget = index === chain.length - 1;
      const descriptor = chain[index].security || defaultSecurity(ref);
      for (const ace of descriptor.aces || []) {
        aces.push({ sid: ace.sid, type: ace.type, rights: [...ace.rights], inherited: !isTarget });
      }
    }
    if (!chain.length) {
      const d = defaultSecurity(ref);
      return { owner: d.owner, protected: false, aces: d.aces.map(a => ({ ...a, inherited: true })) };
    }
    return { owner, protected: protectedFlag, aces };
  }
  function accessAllowed(path, right, opts) {
    if (!opts || !opts.user) return true;
    const ref = resolve(path, opts);
    if (ref.store === 'users-root') return right === 'EnumerateSubKeys' || right === 'ReadControl';
    const sec = effectiveSecurity(ref);
    const token = callerToken();
    if (token.principalSid && sec.owner
      && token.principalSid.toUpperCase() === String(sec.owner).toUpperCase()
      && (right === 'ReadControl' || right === 'WriteDac')) return true;
    let allowed = false;
    for (const ace of sec.aces) {
      if (!expandRights(ace.rights).has(right)) continue;
      const sid = String(ace.sid).toUpperCase();
      if (!token.sids.includes(sid)) continue;
      if (ace.type === 'deny') return false;
      if (!token.denyOnly.includes(sid)) allowed = true;
    }
    return allowed;
  }
  function audit(state, action, path, name, ok) {
    const token = callerToken();
    state.audit.push({ action, path: norm(path), name: name || '', ok: !!ok,
      principalSid: token.principalSid || null, at: Date.now() });
    if (state.audit.length > 400) state.audit.splice(0, state.audit.length - 400);
  }
  function requireAccess(path, right, opts, action, name) {
    if (accessAllowed(path, right, opts)) return;
    const state = ensureState();
    audit(state, action || right, path, name, false);
    if (WS.sam && WS.sam.note && /^HKLM\\(SAM|SECURITY)(\\|$)/i.test(norm(path)))
      WS.sam.note('registry-hive-denied', norm(path), false);
    publish();
    const error = new Error('Access is denied.');
    error.code = 'AccessDenied';
    throw error;
  }
  function createKey(path, opts) {
    const ref = resolve(path, opts);
    if (ref.path) {
      const parent = ref.path.includes('\\')
        ? ref.hive + '\\' + ref.path.replace(/\\[^\\]+$/, '') : ref.hive;
      const exists = keyExists(path, opts);
      if (!exists && opts && opts.user && ref.path.includes('\\')) {
        requireAccess(parent, 'CreateSubKey', opts, 'createKey', ref.path.split('\\').pop());
      }
      ensureKeyPath(ref);
    }
    if (opts && opts.user) audit(ensureState(), 'createKey', path, '', true);
    WS.store.changed('registry'); publish();
    return { ok: true, path: norm(path) };
  }
  function setValue(path, name, type, data, opts) {
    if (!TYPES.has(type)) throw new TypeError('Unsupported registry value type: ' + type);
    const ref = resolve(path, opts);
    if (opts && opts.user) {
      if (!keyExists(path, opts)) createKey(path, opts);
      requireAccess(path, 'SetValue', opts, 'setValue', name);
    }
    const valueName = String(name == null ? '' : name);
    const stored = clone(data);
    if (type === 'REG_DWORD' || type === 'REG_DWORD_BIG_ENDIAN') {
      if (!Number.isInteger(stored) || stored < 0 || stored > 0xffffffff) throw new TypeError('REG_DWORD data must be an unsigned 32-bit integer.');
    }
    if (type === 'REG_QWORD') {
      if (!(typeof stored === 'number' && Number.isSafeInteger(stored) && stored >= 0)
        && !(typeof stored === 'string' && /^\d+$/.test(stored) && BigInt(stored) <= 0xffffffffffffffffn)) throw new TypeError('REG_QWORD data must be an unsigned 64-bit integer.');
    }
    if (type === 'REG_BINARY' && (!Array.isArray(stored) || stored.some(byte => !Number.isInteger(byte) || byte < 0 || byte > 255))) {
      throw new TypeError('REG_BINARY data must be an array of bytes.');
    }
    if (type === 'REG_MULTI_SZ' && (!Array.isArray(stored) || stored.some(item => typeof item !== 'string'))) {
      throw new TypeError('REG_MULTI_SZ data must be an array of strings.');
    }
    if ((type === 'REG_SZ' || type === 'REG_EXPAND_SZ' || type === 'REG_LINK') && typeof stored !== 'string') {
      throw new TypeError(type + ' data must be a string.');
    }
    // Validate before creating any keys: an invalid value cannot leave
    // partially created ancestors in the persistent registry.
    const map = ensureKeyPath(ref);
    map.entry.values[valueId(valueName)] = { name: valueName, type, data: stored };
    if (opts && opts.user) audit(ensureState(), 'setValue', path, valueName, true);
    WS.store.changed('registry'); publish();
    return { ok: true, path: norm(path), name: valueName, type, data: clone(stored) };
  }
  function getValue(path, name = '', opts) {
    if (opts && opts.user) requireAccess(path, 'QueryValues', opts, 'queryValue', name);
    const ref = resolve(path, opts), map = keyMap(ref, false);
    let found = null;
    if (ref.classes) {
      try {
        const userRef = { store: 'user', sid: currentSid(), path: ref.path };
        const um = keyMap(userRef, false);
        found = um && um.entry ? um.entry.values[valueId(name)] : null;
      } catch (e) { /* no interactive user: machine classes only */ }
    }
    if (!found) found = map && map.entry ? map.entry.values[valueId(name)] : null;
    return found ? clone(found) : null;
  }
  function deleteValue(path, name = '', opts) {
    if (opts && opts.user) requireAccess(path, 'SetValue', opts, 'deleteValue', name);
    const ref = resolve(path, opts), map = keyMap(ref, false);
    if (!map || !map.entry) return false;
    const id = valueId(name);
    if (!Object.prototype.hasOwnProperty.call(map.entry.values, id)) return false;
    delete map.entry.values[id];
    if (opts && opts.user) audit(ensureState(), 'deleteValue', path, name, true);
    WS.store.changed('registry'); publish();
    return true;
  }
  function deleteKey(path, recursive = false, opts) {
    if (opts && opts.user) requireAccess(path, 'Delete', opts, 'deleteKey', '');
    const ref = resolve(path, opts), map = keyMap(ref, false);
    if (!map || !map.entry) return false;
    const prefix = map.id.toLowerCase() + '\\';
    const descendants = Object.keys(map.root).filter(id => id.startsWith(prefix));
    if (descendants.length && !recursive) throw new Error('The registry key has subkeys.');
    for (const id of descendants) delete map.root[id];
    delete map.root[map.id];
    if (opts && opts.user) audit(ensureState(), 'deleteKey', path, '', true);
    WS.store.changed('registry'); publish();
    return true;
  }
  function keyExists(path, opts) {
    const ref = resolve(path, opts);
    if (ref.store === 'users-root') return true;
    const map = keyMap(ref, false);
    if (map && (map.entry || !ref.path)) return true;
    if (ref.classes) {
      try {
        const user = keyMap({ store: 'user', sid: currentSid(), path: ref.path }, false);
        return !!(user && (user.entry || !ref.path));
      } catch (e) { /* no interactive user: machine classes only */ }
    }
    return false;
  }
  function listValues(path, opts) {
    if (opts && opts.user) requireAccess(path, 'QueryValues', opts, 'queryValues', '');
    const ref = resolve(path, opts), map = keyMap(ref, false);
    const byName = new Map();
    if (map && map.entry) for (const v of Object.values(map.entry.values)) byName.set(valueId(v.name), v);
    if (ref.classes) {
      try {
        const um = keyMap({ store: 'user', sid: currentSid(), path: ref.path }, false);
        if (um && um.entry) for (const v of Object.values(um.entry.values)) byName.set(valueId(v.name), v);
      } catch (e) { /* machine classes only */ }
    }
    return [...byName.values()].map(clone).sort((a, b) => a.name.localeCompare(b.name));
  }
  function listSubKeys(path, opts) {
    if (opts && opts.user) requireAccess(path, 'EnumerateSubKeys', opts, 'enumerate', '');
    const ref = resolve(path, opts);
    if (ref.store === 'users-root') {
      const state = ensureState();
      const sids = new Set(Object.keys(state.users));
      try { sids.add(currentSid()); } catch (e) { /* not logged on */ }
      return [...sids].sort();
    }
    const map = keyMap(ref, false);
    if (!map) return [];
    const collect = root => {
      const prefix = map.id ? map.id.toLowerCase() + '\\' : '';
      const names = new Map();
      for (const [id, entry] of Object.entries(root)) {
        if (!id.startsWith(prefix)) continue;
        const remainder = id.slice(prefix.length);
        if (!remainder) continue;
        const childId = remainder.split('\\')[0];
        const child = Object.values(root).find(item => keyId(item.path) === (prefix + childId));
        if (child) names.set(childId, child.path.split('\\').pop());
      }
      return names;
    };
    const names = collect(map.root);
    if (ref.classes) {
      try {
        const state = ensureState();
        const userRoot = state.users[currentSid()];
        if (userRoot) for (const [k, v] of collect(userRoot)) names.set(k, v);
      } catch (e) { /* machine classes only */ }
    }
    return [...names.values()].sort((a, b) => a.localeCompare(b));
  }
  function getSecurity(path, opts) {
    if (opts && opts.user) requireAccess(path, 'ReadControl', opts, 'readSecurity', '');
    const ref = resolve(path, opts);
    const sec = effectiveSecurity(ref);
    return clone(sec);
  }
  function setSecurity(path, security, opts) {
    if (opts && opts.user) requireAccess(path, 'WriteDac', opts, 'writeSecurity', '');
    const ref = resolve(path, opts);
    const map = ensureKeyPath(ref);
    if (!map.entry.security) map.entry.security = defaultSecurity(ref);
    if (security.owner) map.entry.security.owner = security.owner;
    if (typeof security.protected === 'boolean') map.entry.security.protected = security.protected;
    if (Array.isArray(security.aces)) {
      map.entry.security.aces = security.aces
        .filter(a => !a.inherited)
        .map(a => ({ sid: a.sid, type: a.type === 'deny' ? 'deny' : 'allow', rights: [...a.rights] }));
    }
    if (opts && opts.user) audit(ensureState(), 'writeSecurity', path, '', true);
    WS.store.changed('registry'); publish();
    return getSecurity(path);
  }
  /* .reg export/import: merge semantics, no security descriptors,
   * exactly like reg.exe export/import of a key subtree. */
  function regEscape(s) { return String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"'); }
  function utf16leBytes(s) {
    const bytes = [];
    for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); bytes.push(c & 0xff, c >> 8); }
    bytes.push(0, 0);
    return bytes;
  }
  function hexList(bytes) { return bytes.map(b => b.toString(16).padStart(2, '0')).join(','); }
  function formatRegValue(v) {
    const name = v.name ? '"' + regEscape(v.name) + '"' : '@';
    switch (v.type) {
      case 'REG_SZ': return name + '="' + regEscape(v.data) + '"';
      case 'REG_DWORD': return name + '=dword:' + Number(v.data).toString(16).padStart(8, '0');
      case 'REG_EXPAND_SZ': return name + '=hex(2):' + hexList(utf16leBytes(v.data));
      case 'REG_MULTI_SZ': return name + '=hex(7):' + hexList(utf16leBytes((v.data || []).join('\0') + '\0'));
      case 'REG_QWORD': {
        let n = BigInt(v.data); const bytes = [];
        for (let i = 0; i < 8; i++) { bytes.push(Number(n & 0xffn)); n >>= 8n; }
        return name + '=hex(b):' + hexList(bytes);
      }
      case 'REG_BINARY': return name + '=hex:' + hexList(v.data || []);
      default: return name + '=hex(0):';
    }
  }
  const HIVE_LONG = { HKLM: 'HKEY_LOCAL_MACHINE', HKCU: 'HKEY_CURRENT_USER', HKU: 'HKEY_USERS', HKCR: 'HKEY_CLASSES_ROOT', HKCC: 'HKEY_CURRENT_CONFIG' };
  function exportReg(path, opts) {
    const ref = resolve(path, opts);
    const lines = ['Windows Registry Editor Version 5.00', ''];
    const visit = (displayPath, regPath) => {
      lines.push('[' + displayPath + ']');
      for (const v of listValues(regPath, opts)) lines.push(formatRegValue(v));
      lines.push('');
      for (const child of listSubKeys(regPath, opts)) {
        visit(displayPath + '\\' + child, regPath + '\\' + child);
      }
    };
    const display = HIVE_LONG[ref.hive] + (ref.path ? '\\' + ref.path : '');
    visit(display, ref.hive + (ref.path ? '\\' + ref.path : ''));
    return lines.join('\r\n');
  }
  function parseRegString(s) {
    let out = '';
    for (let i = 0; i < s.length; i++) {
      if (s[i] === '\\' && i + 1 < s.length) { out += s[++i]; } else out += s[i];
    }
    return out;
  }
  function importReg(text, opts) {
    let key = null, count = 0;
    const joined = String(text).replace(/\\\r?\n\s*/g, '');
    for (const rawLine of joined.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith(';') || /^Windows Registry Editor/i.test(line) || /^REGEDIT4/i.test(line)) continue;
      const section = /^\[(.+)\]$/.exec(line);
      if (section) { key = section[1]; createKey(key, opts); continue; }
      if (!key) continue;
      const m = /^(@|"(?:\\.|[^"\\])*")\s*=\s*(.*)$/.exec(line);
      if (!m) continue;
      const name = m[1] === '@' ? '' : parseRegString(m[1].slice(1, -1));
      const rhs = m[2].trim();
      let type, data;
      if (rhs.startsWith('"')) { type = 'REG_SZ'; data = parseRegString(rhs.slice(1, rhs.lastIndexOf('"'))); }
      else if (/^dword:/i.test(rhs)) { type = 'REG_DWORD'; data = parseInt(rhs.slice(6), 16) >>> 0; }
      else {
        const hm = /^hex(?:\(([0-9a-f]+)\))?:(.*)$/i.exec(rhs);
        if (!hm) continue;
        const bytes = hm[2] ? hm[2].split(',').filter(x => x.trim()).map(x => parseInt(x, 16)) : [];
        const kind = (hm[1] || '').toLowerCase();
        const utf16 = () => {
          let s = '';
          for (let i = 0; i + 1 < bytes.length; i += 2) s += String.fromCharCode(bytes[i] | (bytes[i + 1] << 8));
          return s.replace(/\0+$/, '');
        };
        if (kind === '2') { type = 'REG_EXPAND_SZ'; data = utf16(); }
        else if (kind === '7') { type = 'REG_MULTI_SZ'; data = utf16().split('\0').filter(Boolean); }
        else if (kind === 'b') {
          type = 'REG_QWORD'; let n = 0n;
          bytes.forEach((b, i) => { n |= BigInt(b) << BigInt(8 * i); });
          data = n.toString();
        } else { type = 'REG_BINARY'; data = bytes; }
      }
      setValue(key, name, type, data, opts);
      count++;
    }
    return count;
  }
  function snapshotValue(path, name = '') { return getValue(path, name); }
  function restoreValue(path, name, value) {
    if (value == null) return deleteValue(path, name);
    setValue(path, name, value.type, value.data);
    return true;
  }
  function listHives() { return ['HKEY_CLASSES_ROOT', 'HKEY_CURRENT_USER', 'HKEY_LOCAL_MACHINE', 'HKEY_USERS', 'HKEY_CURRENT_CONFIG']; }
  /* Baseline machine keys every Windows install has, so regedit/reg/PS
   * read the same real values instead of an empty tree. */
  let seeding = false;
  function seedDefaults(state) {
    // First installation only. Deleting a value/key persists across reads,
    // desktop remounts and machine restarts.
    if (seeding || state.seeded) return;
    const cv = 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion';
    seeding = true; // before any getValue: it re-enters via ensureState
    try {
      // SAM/SECURITY hives: SYSTEM-only, protected, no inheritance —
      // even an elevated administrator cannot enumerate HKLM\SAM on a
      // running system; account APIs are the authorised interface.
      for (const hive of ['SAM', 'SECURITY']) {
        if (!state.machine[hive.toLowerCase()]) {
          state.machine[hive.toLowerCase()] = {
            path: hive, values: {},
            security: { owner: SYSTEM_SID, protected: true,
              aces: [{ sid: SYSTEM_SID, type: 'allow', rights: ['FullControl'] }] }
          };
        }
      }
      const lsaKey = 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa';
      if (!getValue(lsaKey, 'Authentication Packages'))
        setValue(lsaKey, 'Authentication Packages', 'REG_MULTI_SZ', ['msv1_0']);
      if (!getValue(lsaKey, 'Security Packages'))
        setValue(lsaKey, 'Security Packages', 'REG_MULTI_SZ',
          ['kerberos', 'msv1_0', 'schannel', 'wdigest', 'tspkg', 'pku2u']);
      if (!getValue(lsaKey, 'Notification Packages'))
        setValue(lsaKey, 'Notification Packages', 'REG_MULTI_SZ', []);
      if (!getValue(lsaKey, 'RunAsPPL'))
        setValue(lsaKey, 'RunAsPPL', 'REG_DWORD', 0);
      const m = WS.kvm && WS.kvm.machine ? WS.kvm.machine() : null;
      const ws = !!m && (m.kind === 'windows-workstation' || m.osProfileId === 'windows-11-workstation');
      if (!state.seeded) {
        setValue(cv, 'ProductName', 'REG_SZ', ws ? 'Windows 11 Pro' : 'Windows Server 2025 Datacenter');
        setValue(cv, 'EditionID', 'REG_SZ', ws ? 'Professional' : 'ServerDatacenterEval');
        setValue(cv, 'CurrentBuild', 'REG_SZ', '26100');
        setValue(cv, 'CurrentBuildNumber', 'REG_SZ', '26100');
        setValue(cv, 'DisplayVersion', 'REG_SZ', '24H2');
      }
      // Lab 12: UBR (DWORD) + InstallationType complete the version
      // identity; seeded once, then owned by the update model.
      if (!getValue(cv, 'UBR')) setValue(cv, 'UBR', 'REG_DWORD', 1742);
      if (!getValue(cv, 'InstallationType')) setValue(cv, 'InstallationType', 'REG_SZ', ws ? 'Client' : 'Server');
      if (!state.seeded) {
      createKey('HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run');
      createKey('HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run');
      const ev = 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog';
      setValue(ev, 'Type', 'REG_DWORD', 0x20);
      setValue(ev, 'Start', 'REG_DWORD', 2);
      setValue(ev, 'ImagePath', 'REG_EXPAND_SZ', 'C:\\Windows\\system32\\svchost.exe -k LocalServiceNetworkRestricted -p');
      setValue(ev, 'ObjectName', 'REG_SZ', 'NT AUTHORITY\\LocalService');
      setValue(ev, 'DisplayName', 'REG_SZ', 'Windows Event Log');
      }
      state.seeded = true;
    } finally { seeding = false; }
  }
  /* Lab 08 fixture (windows-registry only): Inventory in both WOW64
   * views, a non-executing StartupExample, per-user Inventory. The
   * HKLM\SOFTWARE\WinLab\Registry key itself is created here so the
   * student adds Policy to an existing key in Task 5. */
  function seedLab08(state) {
    if (state.labSeeded || seeding) return;
    if (!WS.context || WS.context.labId !== 'windows-registry') return;
    const alice = WS.sam && WS.sam.user ? WS.sam.user('alice') : null;
    const bob = WS.sam && WS.sam.user ? WS.sam.user('bob') : null;
    if (!alice || !bob) return; // SAM not ready yet; retry on next access
    seeding = true;
    try {
      createKey('HKLM\\SOFTWARE\\WinLab\\Registry');
      const inv = 'HKLM\\SOFTWARE\\WinLab\\Registry\\Inventory';
      setValue(inv, 'Name', 'REG_SZ', 'WinLab Inventory');
      setValue(inv, 'Count', 'REG_DWORD', 7);
      setValue(inv, 'LogPath', 'REG_EXPAND_SZ', '%TEMP%\\inventory.log');
      setValue(inv, 'InventoryVersion', 'REG_SZ', '64-bit');
      const inv32 = 'HKLM\\SOFTWARE\\WOW6432Node\\WinLab\\Registry\\Inventory';
      setValue(inv32, 'Name', 'REG_SZ', 'WinLab Inventory');
      setValue(inv32, 'Count', 'REG_DWORD', 7);
      setValue(inv32, 'LogPath', 'REG_EXPAND_SZ', '%TEMP%\\inventory.log');
      setValue(inv32, 'InventoryVersion', 'REG_SZ', '32-bit');
      setValue('HKLM\\SOFTWARE\\WinLab\\Registry\\StartupExample', 'ReportViewer', 'REG_SZ',
        '"C:\\Program Files\\WinLab\\viewer.exe" --report');
      setValue('HKU\\' + alice.sid + '\\Software\\WinLab\\Registry\\Inventory', 'Owner', 'REG_SZ', 'alice');
      setValue('HKU\\' + bob.sid + '\\Software\\WinLab\\Registry\\Inventory', 'Owner', 'REG_SZ', 'bob');
      state.labSeeded = true;
      publish();
    } finally { seeding = false; }
  }
  /* Lab 16 fixture (windows-dacl only): HKLM\\SOFTWARE\\WinLab\\DaclDemo
   * so Task 9 can compare a registry descriptor with file/service. */
  function seedLab16(state) {
    if (state.lab16Seeded || seeding) return;
    if (!WS.context || WS.context.labId !== 'windows-dacl') return;
    seeding = true;
    try {
      createKey('HKLM\\SOFTWARE\\WinLab\\DaclDemo');
      setValue('HKLM\\SOFTWARE\\WinLab\\DaclDemo', 'Purpose', 'REG_SZ',
        'DACL object-type comparison');
      state.lab16Seeded = true;
    } finally { seeding = false; }
  }
  /** Publish the Lab 08 checker snapshot (real registry state + audit)
   * to the machine volatile store, like lab.services for Lab 07. */
  function publish() {
    try {
      if (!WS.context || WS.context.labId !== 'windows-registry') return;
      const machine = WS.kvm && WS.kvm.machine();
      if (!machine) return;
      const state = WS.store.machineDomain('registry');
      const values = (path, opts) => {
        const out = {};
        if (keyExists(path, opts)) for (const v of listValues(path, opts)) out[v.name] = { type: v.type, data: v.data };
        return out;
      };
      const userValues = (name, tail) => {
        const user = WS.sam && WS.sam.user ? WS.sam.user(name) : null;
        if (!user) return {};
        return values('HKU\\' + user.sid + '\\' + tail);
      };
      const alice = WS.sam && WS.sam.user ? WS.sam.user('alice') : null;
      const bob = WS.sam && WS.sam.user ? WS.sam.user('bob') : null;
      machine.setVolatile('lab.registry', {
        audit: clone(state.audit || []),
        aliceSid: alice ? alice.sid : null,
        bobSid: bob ? bob.sid : null,
        currentVersion: values('HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'),
        machineKey: values('HKLM\\SOFTWARE\\WinLab\\Registry'),
        inventory64: values('HKLM\\SOFTWARE\\WinLab\\Registry\\Inventory'),
        inventory32: values('HKLM\\SOFTWARE\\WinLab\\Registry\\Inventory', { view: 32 }),
        viewDemo64: values('HKLM\\SOFTWARE\\WinLab\\Registry\\ViewDemo'),
        viewDemo32: values('HKLM\\SOFTWARE\\WinLab\\Registry\\ViewDemo', { view: 32 }),
        startupExample: values('HKLM\\SOFTWARE\\WinLab\\Registry\\StartupExample'),
        run64: values('HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'),
        eventLog: values('HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog'),
        acl: (() => { try { return getSecurity('HKLM\\SOFTWARE\\WinLab\\Registry'); } catch (e) { return null; } })(),
        alice: userValues('alice', 'Software\\WinLab\\Registry'),
        aliceClient: userValues('alice', 'Software\\WinLab\\Registry\\Client'),
        aliceClientExists: alice ? keyExists('HKU\\' + alice.sid + '\\Software\\WinLab\\Registry\\Client') : false,
        aliceInventory: userValues('alice', 'Software\\WinLab\\Registry\\Inventory'),
        bob: userValues('bob', 'Software\\WinLab\\Registry'),
        bobInventory: userValues('bob', 'Software\\WinLab\\Registry\\Inventory')
      });
    } catch (e) { /* checker snapshot is best-effort */ }
  }
  WS.registry = Object.freeze({
    initialize, types: Object.freeze([...TYPES]), currentUserSid: currentSid, resolve, createKey, setValue, getValue,
    deleteValue, deleteKey, listValues, listSubKeys, keyExists, snapshotValue, restoreValue, listHives,
    getSecurity, setSecurity, accessAllowed, exportReg, importReg, publish,
    rights: Object.freeze(ALL_RIGHTS), rightSets: RIGHT_SETS
  });
})();
