/* Per-desktop preferences and subscriptions. Machine plugins own their data. */
(function () {
  'use strict';
  const WS = window.WS;
  const initializers = new Map();
  const listeners = new Map();
  const pendingTopics = new Set();
  let preferences = {};
  let loaded = false;
  let flushTimer;
  let saveTimer;

  function on(topic, fn) {
    const group = listeners.get(topic) ?? new Set();
    listeners.set(topic, group);
    group.add(fn);
    return () => off(topic, fn);
  }
  function off(topic, fn) { listeners.get(topic)?.delete(fn); }
  function emit(topic, data) {
    for (const fn of [...(listeners.get(topic) ?? [])]) {
      try { fn(data); } catch (error) { WS.runtime.reportError(error); }
    }
  }

  function init(key, fn) { initializers.set(key, fn); }
  function desktopPreferences(key) {
    if (WS.kvm.isMachineDomain(key)) throw new Error(key + ' requires its machine adapter.');
    return preferences[key];
  }

  function machineDomain(key) {
    if (!WS.kvm.isPluginDomain(key)) throw new Error(key + ' requires its machine adapter.');
    return WS.kvm.machine().getOrCreatePluginState('os.' + key, () => {
      const defaults = {};
      initializers.get(key)?.(defaults);
      return Object.hasOwn(defaults, key) ? defaults[key] : (key === 'domainLogonCache' ? [] : {});
    });
  }

  function setMachineDomain(key, value) {
    if (!WS.kvm.isPluginDomain(key)) throw new Error(key + ' requires its machine adapter.');
    WS.kvm.machine().setExtensionState('os.' + key, value);
  }

  function machineRuntime(key, initialize) {
    const machine = WS.kvm.machine();
    const extension = 'os.' + key;
    const current = machine.getVolatile(extension);
    if (current !== undefined) return current;
    const value = initialize();
    machine.setVolatile(extension, value);
    return value;
  }

  function load(initialState) {
    const machine = WS.kvm.machine();
    for (const [key, value] of Object.entries(initialState || {})) {
      if (WS.kvm.isPluginDomain(key) && machine.getExtensionState('os.' + key) === undefined) {
        machine.setExtensionState('os.' + key, value);
      }
    }
    preferences = WS.kvm.desktopState(initialState);
    for (const [key, initialize] of initializers) {
      if (!WS.kvm.isMachineDomain(key) && preferences[key] === undefined) initialize(preferences);
    }
    loaded = true;
  }

  function commitPreferences() {
    clearTimeout(saveTimer);
    if (loaded) WS.kvm.machine().setExtensionState('desktop.state', WS.kvm.desktopState(preferences));
  }

  function save() {
    clearTimeout(saveTimer);
    return loaded ? WS.runtime.persistState(preferences) : Promise.resolve(false);
  }

  function changed(...topics) {
    const changes = topics.flat().filter(Boolean);
    for (const topic of changes) pendingTopics.add(topic);
    if (changes.some(WS.kvm.isPluginDomain)) WS.kvm.machine().markPluginStateDirty();
    if (!flushTimer) flushTimer = setTimeout(() => {
      flushTimer = undefined;
      const batch = [...pendingTopics];
      pendingTopics.clear();
      for (const topic of batch) emit('change:' + topic, topic);
      emit('change', batch);
    }, 0);
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => { void save().catch(WS.runtime.reportError); }, 250);
  }

  WS.store = { on, off, emit, init, load, save, commitPreferences, changed, desktopPreferences, machineDomain, setMachineDomain, machineRuntime,
    get persistenceOk() { return WS.runtime.persistenceOk; }
  };
  WS.session = { loggedIn: false, user: null, domain: null, logonTime: null };
})();
