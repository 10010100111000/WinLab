/* Single-runtime KVM bridge (Zero iframe, zero MessageChannel).
 * Connects the reused Windows desktop shell (window.WS) directly to the live
 * LabWorld and MachineKernel objects in the same JS memory space.
 */
(function () {
  'use strict';
  const WS = (window.WS = window.WS || {});

  let activeMachine = null;
  let unsubMachineEvents = null;

  function getKvmGlobal() {
    return window.__WINLAB_KVM__ || null;
  }

  function isKvmMode() {
    return Boolean(getKvmGlobal());
  }

  function requireActiveMachine() {
    const kvm = getKvmGlobal();
    const machine = activeMachine || (kvm ? kvm.getActiveMachine() : null);
    if (!machine) {
      throw new Error('No active MachineKernel is attached to the KVM desktop.');
    }
    return machine;
  }

  function syncViewFromMachine(machine) {
    if (!machine || !WS.state) return;

    // 1. Identity view (authoritative source: machine.identity)
    if (WS.state.system) {
      WS.state.system.computerName = machine.identity.computerName;
      WS.state.system.workgroup = machine.identity.workgroup;
      WS.state.system.domain = machine.identity.domain;
    }

    // 2. Installed roles view (authoritative source: machine.listRoles())
    if (WS.state.features) {
      const installed = new Set(machine.listRoles().map(r => r.toLowerCase()));
      for (const roleId of installed) {
        WS.state.features[roleId] = 'Installed';
      }
    }

    // 3. Services view (authoritative source: machine.services.list())
    if (WS.state.services && WS.state.services.state) {
      for (const svc of machine.services.list()) {
        WS.state.services.state[svc.name] = {
          startup: svc.startupType === 'auto' ? 'Automatic' : svc.startupType === 'disabled' ? 'Disabled' : 'Manual',
          status: svc.status === 'running' ? 'Running' : 'Stopped',
          logon: 'LocalSystem',
          logonIdentity: null
        };
      }
    }

    // 4. Network view (authoritative source: machine.net.listNics())
    if (WS.state.network && Array.isArray(WS.state.network.nics)) {
      const nics = machine.net.listNics();
      WS.state.network.nics = nics.map((nic, idx) => ({
        id: nic.id,
        index: idx + 1,
        name: nic.name,
        mac: nic.macAddress,
        enabled: nic.enabled,
        dhcp: nic.dhcp,
        ip: nic.ip || '',
        prefix: nic.prefixLength,
        gateway: nic.gateway || '',
        dns: [...nic.dnsServers],
        searchSuffixes: [...nic.searchSuffixes]
      }));
    }

    if (WS.events && typeof WS.events.emit === 'function') {
      WS.events.emit('change:machine', { machineId: machine.id });
      WS.events.emit('change:sharedNetwork', { machineId: machine.id });
    }
  }

  function attachMachine(machine) {
    if (activeMachine && activeMachine !== machine && WS.wm && typeof WS.wm.list === 'function') {
      // Save outgoing machine's open window IDs in volatile RAM
      try {
        const openIds = WS.wm.list().map(w => w.appId || w.id).filter(Boolean);
        activeMachine.setVolatile('ui.openWindows', openIds);
      } catch {
        // Ignore if window manager is not yet initialized
      }
    }

    if (unsubMachineEvents) {
      unsubMachineEvents();
      unsubMachineEvents = null;
    }

    activeMachine = machine || null;

    if (activeMachine) {
      syncViewFromMachine(activeMachine);
      unsubMachineEvents = activeMachine.events.onAny(topic => {
        if (
          topic === 'identity:changed' ||
          topic === 'network:changed' ||
          topic === 'services:changed' ||
          topic === 'roles:changed' ||
          topic === 'power:changed'
        ) {
          syncViewFromMachine(activeMachine);
        }
      });
    }

    if (WS.events && typeof WS.events.emit === 'function') {
      WS.events.emit('kvm:machine-switched', { machineId: activeMachine ? activeMachine.id : null });
    }
  }

  /**
   * Direct in-memory machine operations (zero IPC, never swallows errors).
   */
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

      case 'machine.rename': {
        const id = machine.setComputerName(String(params.computerName || ''));
        return id;
      }

      case 'machine.set-workgroup': {
        const id = machine.setWorkgroup(String(params.workgroup || ''));
        return id;
      }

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
    world: () => (getKvmGlobal() ? getKvmGlobal().world : null),
    machine: () => activeMachine || (getKvmGlobal() ? getKvmGlobal().getActiveMachine() : null),
    attachMachine,
    syncViewFromMachine,
    callMachine
  };

  // Thin runtime facade directly backed by in-memory LabWorld (zero iframe/MessageChannel)
  WS.runtime = {
    hosted: isKvmMode(),
    status: isKvmMode() ? 'ready' : 'standalone',
    isHosted: isKvmMode,
    activeMachine: () => WS.kvm.machine(),
    callMachine,
    async start() {
      const kvm = getKvmGlobal();
      if (!kvm) {
        return { labCapabilities: null, machineState: null, providerSnapshot: null };
      }
      this.hosted = true;
      this.status = 'ready';
      const machine = kvm.getActiveMachine();
      if (machine) attachMachine(machine);
      return {
        labCapabilities: [...kvm.getCapabilities()],
        machineState: machine ? await callMachine('machine.get-state', {}) : null,
        providerSnapshot: null
      };
    },
    markDirty() {
      // No-op: MachineKernel emits 'persisted:dirty' directly to PersistenceQueue
    },
    flush() {
      const world = WS.kvm.world();
      return world ? world.persistence.flush() : Promise.resolve();
    }
  };
})();
