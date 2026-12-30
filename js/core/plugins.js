/* Guest Microkernel Plugin & Capability Registry (WS.plugins).
 * Provides:
 *  1. Capability gating (only load/expose modules declared by the active lab).
 *  2. PowerShell cmdlet registration without modifying ps-runtime.js.
 *  3. Click-to-Load lazy GUI apps (loads JS/CSS on first launch).
 *  4. UI Extension Point slots (e.g. 'aduc.object.properties', 'fs.item.properties')
 *     so shared UI plugins like a Security/ACL tab can plug into multiple windows.
 */
(function () {
  'use strict';
  const WS = window.WS = window.WS || {};

  let activeCapabilities = new Set();
  const queuedCmdlets = [];
  const queuedNatives = [];
  const slots = new Map();
  const loadedAssets = new Set();

  function normalize(value) {
    return String(value || '').trim().toLowerCase();
  }

  function hasCapability(cap) {
    if (!cap) return true;
    return activeCapabilities.has(normalize(cap));
  }

  function configure(capabilities) {
    activeCapabilities = new Set(capabilities.map(normalize));
    flushQueuedCmdlets();
    flushQueuedNatives();
  }

  function loadStyleOnce(href) {
    if (loadedAssets.has(href)) return Promise.resolve();
    loadedAssets.add(href);
    return new Promise((resolve, reject) => {
      const link = document.createElement('link');
      link.rel = 'stylesheet';
      link.href = href;
      link.onload = () => resolve();
      link.onerror = () => reject(new Error('Failed to load stylesheet: ' + href));
      document.head.appendChild(link);
    });
  }

  function loadScriptOnce(src) {
    if (loadedAssets.has(src)) return Promise.resolve();
    loadedAssets.add(src);
    return new Promise((resolve, reject) => {
      const script = document.createElement('script');
      script.src = src;
      script.onload = () => resolve();
      script.onerror = () => reject(new Error('Failed to load script: ' + src));
      document.body.appendChild(script);
    });
  }

  function registerCmdlet(def) {
    if (!def || !def.name) return;
    if (def.capability && !hasCapability(def.capability)) return;
    if (WS.ps && typeof WS.ps.cmdlet === 'function') {
      WS.ps.cmdlet(def);
    } else {
      queuedCmdlets.push(def);
    }
  }

  function flushQueuedCmdlets() {
    if (!WS.ps || typeof WS.ps.cmdlet !== 'function') return;
    while (queuedCmdlets.length > 0) {
      const def = queuedCmdlets.shift();
      if (!def.capability || hasCapability(def.capability)) {
        WS.ps.cmdlet(def);
      }
    }
  }

  function registerNative(name, run, meta = {}) {
    if (!name || typeof run !== 'function') return;
    if (meta.capability && !hasCapability(meta.capability)) return;
    if (WS.term && typeof WS.term.defineNative === 'function') {
      WS.term.defineNative(name, run, meta);
    } else {
      queuedNatives.push({ name, run, meta });
    }
  }

  function flushQueuedNatives() {
    if (!WS.term || typeof WS.term.defineNative !== 'function') return;
    while (queuedNatives.length > 0) {
      const entry = queuedNatives.shift();
      if (!entry.meta.capability || hasCapability(entry.meta.capability)) {
        WS.term.defineNative(entry.name, entry.run, entry.meta);
      }
    }
  }

  /**
   * Registers a lightweight app stub in WS.apps. Its scripts and styles are fetched
   * lazily only when the user actually launches the app.
   */
  function registerLazyApp(def) {
    if (!def || !def.id || !WS.apps || typeof WS.apps.register !== 'function') return;
    if (def.capability && !hasCapability(def.capability)) return;
    let loadingPromise = null;
    WS.apps.register({
      id: def.id,
      name: def.name || def.id,
      icon: def.icon,
      keywords: def.keywords || [],
      hidden: !!def.hidden,
      launch: async (args) => {
        if (!loadingPromise) {
          loadingPromise = (async () => {
            for (const href of def.styles || []) await loadStyleOnce(href);
            for (const src of def.scripts || []) await loadScriptOnce(src);
          })();
        }
        await loadingPromise;
        if (typeof def.onLoaded === 'function') return def.onLoaded(args || {});
        const registered = WS.apps.get && WS.apps.get(def.id);
        if (registered && registered.launch && registered.launch !== def.launch) {
          return registered.launch(args || {});
        }
      }
    });
  }

  /**
   * Registers a UI contribution into a named extension point slot
   * (e.g. 'aduc.object.properties', 'fs.item.properties').
   */
  function registerSlot(slotId, contribution) {
    if (!slotId || !contribution || !contribution.id) return;
    const list = slots.get(slotId) || [];
    const filtered = list.filter(item => item.id !== contribution.id);
    filtered.push(contribution);
    filtered.sort((a, b) => (a.order || 100) - (b.order || 100));
    slots.set(slotId, filtered);
  }

  function getSlotItems(slotId, context) {
    const list = slots.get(slotId) || [];
    return list.filter(item => {
      if (item.capability && !hasCapability(item.capability)) return false;
      if (typeof item.when === 'function') {
        try { return !!item.when(context); } catch (e) { return false; }
      }
      return true;
    });
  }

  /**
   * Resolves slot contributions into WS.ui.propertySheet tab descriptors.
   */
  function resolveSlotTabs(slotId, context) {
    return getSlotItems(slotId, context)
      .filter(item => typeof item.render === 'function')
      .map(item => ({
        label: item.label || item.id,
        render: () => item.render(context),
        ...(typeof item.apply === 'function' ? { apply: () => item.apply(context) } : {})
      }));
  }

  const machinePlugins = new Map();
  function registerMachinePlugin(id, api) {
    if (machinePlugins.has(id)) throw new Error('Machine plugin already registered: ' + id);
    machinePlugins.set(id, Object.freeze(api));
    return api;
  }

  WS.plugins = {
    configure,
    registerMachinePlugin,
    getMachinePlugin: id => machinePlugins.get(id),
    hasCapability,
    registerCmdlet,
    flushQueuedCmdlets,
    registerNative,
    flushQueuedNatives,
    registerLazyApp,
    registerSlot,
    getSlotItems,
    resolveSlotTabs,
    loadScriptOnce,
    loadStyleOnce
  };
})();
