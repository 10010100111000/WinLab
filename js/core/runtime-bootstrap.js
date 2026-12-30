/* Single-runtime KVM bridge (Zero iframe, zero MessageChannel).
 * Connects the reused Windows desktop shell (window.WS) directly to the live
 * LabWorld and MachineKernel objects in the same JS memory space.
 */
(function () {
  'use strict';
  const WS = (window.WS = window.WS || {});

  let activeMachine;
  let unsubMachineEvents = null;
  let persistenceOk = true;
  let snapshotRevision = 0;

  function getKvmGlobal() {
    return window.__WINLAB_KVM__ || null;
  }

  function isKvmMode() {
    return Boolean(getKvmGlobal());
  }

  function requireActiveMachine() {
    const kvm = getKvmGlobal();
    const machine = activeMachine === undefined ? kvm?.getActiveMachine() : activeMachine;
    if (!machine) {
      throw new Error('No active MachineKernel is attached to the KVM desktop.');
    }
    return machine;
  }

  function buildInitPayload(machine) {
    const kvm = getKvmGlobal();
    if (!kvm || !machine) return null;
    return {
      labId: kvm.labId,
      machineKind: machine.kind,
      machineId: machine.id,
      runtimeId: `kvm-${machine.id}`,
      labCapabilities: [...kvm.getCapabilities()],
      machineDisplayName: machine.identity.computerName || machine.displayName
    };
  }

  function resolveAutoLogonCredential(machine) {
    const kvm = getKvmGlobal();
    if (!kvm || !machine || !Array.isArray(kvm.credentials)) return null;
    const compName = String(machine.identity.computerName || '').toLowerCase();
    const dispName = String(machine.displayName || '').toLowerCase();
    const mId = String(machine.id || '').toLowerCase();
    const cred = kvm.credentials.find(c => {
      const target = String(c.machine || '').toLowerCase();
      return target === compName || target === dispName || target === mId;
    });
    return cred ? { username: cred.username, password: cred.password } : null;
  }

  const pluginDomains = ['fs', 'registry', 'events', 'dhcp', 'security', 'local', 'firewall', 'domainLogonCache', 'smb', 'netuse',
    'certs', 'gp', 'iis', 'personal', 'processes', 'programs', 'storage', 'updates'];
  const domains = new Set(['system', 'features', 'services', 'network', 'ad', 'dns', 'hyperv', 'hvInstall', ...pluginDomains]);
  function desktopState(state) {
    const desktop = structuredClone(Object.fromEntries(Object.keys(state || {})
      .filter(key => !domains.has(key)).map(key => [key, state[key]])));
    if (desktop.meta) delete desktop.meta.bootCount;
    return desktop;
  }

  function readonly(value) {
    if (!value || typeof value !== 'object') return value;
    const copy = Array.isArray(value) ? value.map(readonly)
      : Object.fromEntries(Object.entries(value).map(([key, item]) => [key, readonly(item)]));
    return new Proxy(Object.freeze(copy), {
      set() { throw new TypeError('Machine state is read-only. Use the MachineKernel adapter.'); },
      deleteProperty() { throw new TypeError('Machine state is read-only.'); }
    });
  }

  function bindDesktopState(state) {
    const views = {
      system: () => WS.sys.machineView(),
      features: () => WS.features.machineView(),
      services: () => WS.svc.machineView(),
      network: () => WS.net.machineView()
    };
    for (const key of pluginDomains) views[key] = () => WS.kvm.machine() ? WS.store.machineDomain(key) : {};
    for (const [key, read] of Object.entries(views)) {
      Object.defineProperty(state, key, {
        get: () => readonly(read()),
        set() { throw new TypeError(key + ' is owned by MachineKernel.'); }
      });
    }
    return state;
  }

  function notifyMachine(machine) {
    WS.events?.emit('change:machine', { machineId: machine.id });
    WS.events?.emit('change:sharedNetwork', { machineId: machine.id });
  }

  function attachMachine(machine) {
    if (activeMachine === machine) return;
    const previous = activeMachine;
    const switching = Boolean(WS.state && WS.wm && WS.shell);
    if (previous && WS.wm) previous.setVolatile('ui.openWindows', WS.wm.windows.map(win => win.app));
    if (previous && switching) {
      WS.store.save().catch(reportError);
      previous.setVolatile('ui.desktop', { windows: WS.wm.suspend(), session: WS.session });
      WS.shell.clearOverlay();
      WS.shell.closeFlyouts();
    }

    if (unsubMachineEvents) {
      unsubMachineEvents();
      unsubMachineEvents = null;
    }

    activeMachine = machine || null;

    if (activeMachine) {
      unsubMachineEvents = activeMachine.events.onAny(topic => {
        if (
          topic === 'identity:changed' ||
          topic === 'network:changed' ||
          topic === 'services:changed' ||
          topic === 'roles:changed' ||
          topic === 'power:changed'
        ) {
          notifyMachine(activeMachine);
        }
      });
    }

    if (switching) {
      WS.store.load(activeMachine?.getExtensionState('desktop.state'));
      const desktop = activeMachine?.getVolatile('ui.desktop');
      WS.session = desktop?.session || { loggedIn: false, user: null, domain: null, logonTime: null };
      WS.wm.resume(desktop?.windows);
      if (activeMachine && WS.session.loggedIn) {
        WS.shell.renderDesktop();
        WS.shell.renderTaskbar();
        document.getElementById('taskbar').style.display = '';
      } else if (activeMachine) {
        WS.shell.lock();
      }
    }

    if (activeMachine) notifyMachine(activeMachine);
    if (WS.events && typeof WS.events.emit === 'function') {
      WS.events.emit('kvm:machine-switched', { machineId: activeMachine ? activeMachine.id : null });
    }
  }

  // Existing desktop tools use an envelope. The selected local client owns routing.
  async function requestEngine(request) {
    const { engine, ...operation } = request;
    const client = getKvmGlobal()?.activeGuestClient?.();
    if (!client) throw Object.assign(new Error('The active desktop client is unavailable.'), { code: 'RuntimeNotReady' });
    const machine = requireActiveMachine();
    if (machine !== getKvmGlobal()?.getActiveMachine()) {
      throw Object.assign(new Error('The active desktop machine has changed.'), { code: 'InvalidReference' });
    }
    if (!Object.prototype.hasOwnProperty.call(client, engine)) {
      throw Object.assign(new Error('Unknown desktop client: ' + engine), { code: 'NotSupported' });
    }
    return client[engine](operation);
  }

  /**
   * Persists durable desktop state slice into activeMachine.extensions['desktop.state']
   * and triggers PersistenceQueue. Never duplicates AD directory state (`ad`).
   */
  async function persistState(state) {
    const kvm = getKvmGlobal();
    const machine = requireActiveMachine();
    if (!state || typeof state !== 'object') {
      return false;
    }
    try {
      const durable = desktopState(state);
      machine.setExtensionState('desktop.state', durable);
      snapshotRevision += 1;
      await kvm?.flushPersistence();
      persistenceOk = true;
      return true;
    } catch (err) {
      persistenceOk = false;
      reportError(err);
      throw err;
    }
  }

  function reportError(error) {
    const kvm = getKvmGlobal();
    if (kvm && typeof kvm.reportError === 'function') {
      kvm.reportError(error);
    }
  }

  async function callMachine(operation, args) {
    const machine = requireActiveMachine();
    const kvm = getKvmGlobal();
    const params = args || {};

    switch (operation) {
      case 'machine.get-state':
        return {
          machineId: machine.id,
          computerName: machine.identity.computerName,
          workgroup: machine.identity.workgroup,
          domain: machine.identity.domain,
          installedRoles: machine.listRoles(),
          nics: machine.net.listNics(),
          services: machine.services.list()
        };

      case 'machine.rename':
        return machine.setComputerName(String(params.computerName || ''));

      case 'machine.set-workgroup':
        return machine.setWorkgroup(String(params.workgroup || ''));

      case 'machine.install-roles': {
        const roles = Array.isArray(params.roles) ? params.roles : [];
        if (!kvm) throw new Error('KVM registry unavailable.');
        for (const roleId of roles) {
          const plugin = kvm.registry.getRolePlugin(String(roleId), kvm.getCapabilities());
          if (!plugin) {
            throw new Error(`Role "${roleId}" is not registered or not enabled for this lab.`);
          }
          await machine.installRole(plugin);
        }
        return { installedRoles: machine.listRoles() };
      }

      case 'machine.uninstall-roles': {
        const roles = Array.isArray(params.roles) ? params.roles : [];
        for (const roleId of roles) {
          await machine.uninstallRole(String(roleId));
        }
        return { installedRoles: machine.listRoles() };
      }

      case 'machine.set-service-state': {
        const name = String(params.serviceName || '');
        const status = String(params.status || '').toLowerCase();
        if (status === 'running') return machine.services.start(name);
        if (status === 'stopped') return machine.services.stop(name);
        throw new Error(`Unsupported target service status "${status}".`);
      }

      case 'machine.configure-nic': {
        const nicId = params.interfaceId || (machine.net.listNics()[0] && machine.net.listNics()[0].id);
        if (!nicId) throw new Error('No NIC found on active machine.');
        return machine.net.configureNic(String(nicId), {
          enabled: params.enabled,
          dhcp: params.dhcp,
          ip: params.ip,
          prefixLength: params.prefixLength,
          gateway: params.gateway,
          dnsServers: params.dnsServers,
          searchSuffixes: params.searchSuffixes
        });
      }

      default:
        throw new Error(`NotSupported: Unknown machine operation "${operation}".`);
    }
  }

  WS.kvm = {
    isActive: isKvmMode,
    machine: () => activeMachine === undefined ? getKvmGlobal()?.getActiveMachine() ?? null : activeMachine,
    attachMachine,
    desktopState,
    bindDesktopState,
    isMachineDomain: key => domains.has(key),
    isPluginDomain: key => pluginDomains.includes(key),
    callMachine
  };

  function trackWindows() {
    WS.wm?.on?.(() => {
      const machine = WS.kvm.machine();
      if (machine) machine.setVolatile('ui.openWindows', WS.wm.windows.map(win => win.app));
    });
  }

  // Direct in-memory runtime facade (zero iframe, zero MessageChannel)
  WS.runtime = {
    get hosted() {
      return isKvmMode();
    },
    set hosted(_val) {
      // Derived from window.__WINLAB_KVM__
    },
    status: isKvmMode() ? 'ready' : 'standalone',
    get initPayload() {
      return buildInitPayload(WS.kvm.machine());
    },
    get persistenceOk() {
      return persistenceOk;
    },
    get snapshotRevision() {
      return snapshotRevision;
    },
    get autoLogon() {
      return resolveAutoLogonCredential(WS.kvm.machine());
    },
    isHosted: isKvmMode,
    activeMachine: () => WS.kvm.machine(),
    requestEngine,
    callMachine,
    persistState,
    reportError,
    publishLifecycle() {
      // Power lifecycle is owned directly by MachineKernel in the same memory space
    },
    publishMachineFacts() {
      // MachineKernel is the single source of truth; nothing to duplicate
    },
    async publishMachineFactsAndWait() {
      const kvm = getKvmGlobal();
      await kvm?.flushPersistence();
    },
    async start() {
      const kvm = getKvmGlobal();
      if (!kvm) {
        return { labCapabilities: null, machineState: null, providerSnapshot: null };
      }
      this.status = 'ready';
      trackWindows();
      const machine = kvm.getActiveMachine();
      if (machine) attachMachine(machine);
      const desktopState = machine ? machine.getExtensionState('desktop.state') : null;
      return {
        labCapabilities: [...kvm.getCapabilities()],
        machineState: machine ? await callMachine('machine.get-state', {}) : null,
        providerSnapshot: desktopState ? { data: desktopState } : null
      };
    },
    markDirty() {
      // PersistenceQueue is driven directly by persistState and MachineKernel 'persisted:dirty'
    },
    flush() {
      return getKvmGlobal()?.flushPersistence() ?? Promise.resolve();
    }
  };
})();
