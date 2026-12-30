/* State store: one JSON-serialisable object (WS.state) persisted to localStorage.
 * Model modules register initializers that build their slice of the default state,
 * and call WS.store.changed('topic') after mutating it. UI code subscribes with
 * WS.store.on('change:topic', fn) (or win.listen(topic, fn) inside a window). */
(function () {
  'use strict';
  const WS = window.WS;
  const KEY = 'ws2025lab.state.v1';
  const CP_KEY = 'ws2025lab.checkpoints.v1';

  const listeners = {};
  const initializers = []; // [{key, fn}]
  let pendingTopics = new Set();
  let flushTimer = null;
  let saveTimer = null;
  let persistenceOk = true;

  function on(evt, fn) { (listeners[evt] = listeners[evt] || []).push(fn); return () => off(evt, fn); }
  function off(evt, fn) { const l = listeners[evt]; if (!l) return; const i = l.indexOf(fn); if (i >= 0) l.splice(i, 1); }
  function emit(evt, data) {
    const l = listeners[evt];
    if (!l) return;
    for (const fn of l.slice()) {
      try { fn(data); } catch (e) { console.error('listener error for', evt, e); }
    }
  }

  /** Register a default-state builder for a top-level key. fn(state) must set state[key]. */
  function init(key, fn) { initializers.push({ key, fn }); }

  function createDefault() {
    const s = { meta: { version: 1, created: new Date().toISOString(), oobeDone: false, setupDone: false, bootCount: 0 } };
    for (const { key, fn } of initializers) { if (!(isHosted() && WS.kvm.isMachineDomain(key)) && s[key] === undefined) fn(s); }
    return s;
  }

  function desktopPreferences(key) {
    if (WS.kvm?.isMachineDomain?.(key)) throw new Error(key + ' requires its machine adapter.');
    return WS.state?.[key];
  }

  function standaloneDomain(key) {
    return isHosted() ? undefined : WS.state?.[key];
  }

  function pluginMachine(key) {
    if (!WS.kvm.isPluginDomain(key)) throw new Error(key + ' requires its hosted adapter.');
    const machine = WS.kvm.machine();
    if (!machine) throw new Error('No active machine.');
    return machine;
  }

  function machineDomain(key) {
    if (!isHosted()) return standaloneDomain(key);
    return pluginMachine(key).getOrCreatePluginState('os.' + key, () => {
      const state = {};
      initializers.find(entry => entry.key === key)?.fn(state);
      return Object.hasOwn(state, key) ? state[key] : (key === 'domainLogonCache' ? [] : {});
    });
  }

  function setMachineDomain(key, value) {
    if (!isHosted()) WS.state[key] = value;
    else pluginMachine(key).setExtensionState('os.' + key, value);
  }

  // Boot-scoped plugin state belongs to the active MachineKernel and is never serialized.
  function machineRuntime(key, initialize, machine = WS.kvm.machine()) {
    if (!machine) throw new Error('No active machine.');
    const extension = 'os.' + key;
    const current = machine.getVolatile(extension);
    if (current !== undefined) return current;
    const value = initialize();
    machine.setVolatile(extension, value);
    return value;
  }

  /** Fill in any slices missing from a loaded (older) state. */
  function ensure(s) {
    s.meta = s.meta || { version: 1 };
    for (const { key, fn } of initializers) { if (!(isHosted() && WS.kvm.isMachineDomain(key)) && s[key] === undefined) fn(s); }
    return s;
  }

  function isHosted() { return !!(WS.runtime && WS.runtime.hosted); }


  function load(initialState) {
    if (isHosted()) {
      // Hosted Runtime state is supplied by the Host. Never read a shared origin-level key.
      const machine = WS.kvm.machine();
      if (machine && initialState) {
        for (const key of Object.keys(initialState)) {
          if (WS.kvm.isPluginDomain(key) && machine.getExtensionState('os.' + key) === undefined) {
            machine.setExtensionState('os.' + key, initialState[key]);
          }
        }
      }
      WS.state = WS.kvm.bindDesktopState(ensure(WS.kvm.desktopState(initialState)));
      return WS.state;
    }
    let s = null;
    try {
      const raw = localStorage.getItem(KEY);
      if (raw) s = JSON.parse(raw);
    } catch (e) { persistenceOk = false; s = null; }
    WS.state = s ? ensure(s) : createDefault();
    return WS.state;
  }

  function saveNow() {
    clearTimeout(saveTimer);
    if (isHosted()) {
      try {
        const pending = WS.runtime.persistState(WS.state);
        if (pending && typeof pending.then === 'function') {
          return pending.then(() => { persistenceOk = true; return true; }, () => { persistenceOk = false; return false; });
        }
        if (pending === false) persistenceOk = false;
        return pending !== false;
      } catch (e) {
        persistenceOk = false;
        return Promise.reject(e);
      }
    }
    try { localStorage.setItem(KEY, JSON.stringify(WS.state)); persistenceOk = true; }
    catch (e) { persistenceOk = false; }
  }

  /** Mark one or more topics as changed. Listeners fire on the next microtask-ish tick, batched. */
  function changed(...topics) {
    for (const t of topics.flat()) if (t) {
      pendingTopics.add(t);
      if (isHosted() && WS.kvm.isPluginDomain(t)) WS.kvm.machine()?.markPluginStateDirty();
    }
    if (!flushTimer) flushTimer = setTimeout(flush, 0);
    if (isHosted() && WS.runtime.markDirty) WS.runtime.markDirty([...pendingTopics]);
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => {
      const pending = saveNow();
      if (pending && typeof pending.catch === 'function') {
        pending.catch(error => {
          persistenceOk = false;
          if (isHosted() && WS.runtime.reportError) WS.runtime.reportError(error);
        });
      }
    }, 250);
  }
  function flush() {
    flushTimer = null;
    const topics = [...pendingTopics];
    pendingTopics = new Set();
    for (const t of topics) emit('change:' + t, t);
    emit('change', topics);
  }

  function reset() {
    if (isHosted()) throw new Error('Reset Hosted Labs from the AD Lab Host. A Machine-only reset cannot reset shared directory state.');
    try { localStorage.removeItem(KEY); } catch (e) { /* ignore */ }
    WS.state = isHosted() ? WS.kvm.bindDesktopState(createDefault()) : createDefault();
    return saveNow();
  }

  function exportJSON() { return JSON.stringify(WS.state, null, 2); }
  function importJSON(text) {
    if (isHosted()) throw new Error('Import Hosted Labs through the AD Lab Host. Standalone state files cannot replace Hosted Machine state.');
    const s = JSON.parse(text);
    if (!s || typeof s !== 'object' || !s.meta) throw new Error('Not a lab state file.');
    WS.state = isHosted() ? WS.kvm.bindDesktopState(ensure(WS.kvm.desktopState(s))) : ensure(s);
    return saveNow();
  }

  /* ---------- checkpoints (Hyper-V style snapshots of the whole lab) ---------- */
  function listCheckpoints() {
    if (isHosted()) return [];
    try { return JSON.parse(localStorage.getItem(CP_KEY) || '[]'); } catch (e) { return []; }
  }
  function saveCheckpoints(list) {
    if (isHosted()) return false;
    try { localStorage.setItem(CP_KEY, JSON.stringify(list)); return true; } catch (e) { return false; }
  }
  function createCheckpoint(name) {
    if (isHosted()) throw new Error('Checkpoints are managed by the AD Lab Host in Hosted mode.');
    const list = listCheckpoints();
    const cp = { id: WS.util.uid('cp'), name: name || ('Checkpoint ' + WS.util.fmtDateTime(new Date())), created: new Date().toISOString(), state: WS.util.deepClone(WS.state) };
    list.push(cp);
    while (list.length > 8) list.shift();
    if (!saveCheckpoints(list)) throw new Error('Browser storage is full. Delete an older checkpoint first.');
    return cp;
  }
  function applyCheckpoint(id) {
    if (isHosted()) throw new Error('Checkpoint restore is managed by the AD Lab Host in Hosted mode.');
    const cp = listCheckpoints().find(c => c.id === id);
    if (!cp) throw new Error('Checkpoint not found.');
    WS.state = isHosted() ? WS.kvm.bindDesktopState(ensure(WS.kvm.desktopState(WS.util.deepClone(cp.state)))) : ensure(WS.util.deepClone(cp.state));
    saveNow();
  }
  /** Replace the whole lab state (a lab step snapshot); the caller restarts the VM. */
  function applyState(st) {
    WS.state = isHosted() ? WS.kvm.bindDesktopState(ensure(WS.kvm.desktopState(st))) : ensure(WS.util.deepClone(st));
    return saveNow();
  }
  function deleteCheckpoint(id) {
    if (isHosted()) return false;
    saveCheckpoints(listCheckpoints().filter(c => c.id !== id));
    return true;
  }

  WS.store = {
    on, off, emit, init, createDefault, ensure, load, save: saveNow, changed, reset,
    desktopPreferences, standaloneDomain, machineDomain, setMachineDomain, machineRuntime, exportJSON, importJSON, listCheckpoints, createCheckpoint, applyCheckpoint, deleteCheckpoint, applyState,
    get persistenceOk() { return isHosted() && WS.runtime ? WS.runtime.persistenceOk : persistenceOk; }
  };

  /* Session info is runtime-only (not persisted). */
  WS.session = { loggedIn: false, user: null, domain: null, logonTime: null };
})();
