/* Guest runtime bound to the MachineKernel supplied when this desktop is mounted. */
(function () {
  'use strict';
  const WS = window.WS;
  const { machine, labId, capabilities, client, signal, credentials, flush, reportError } = WS.context;

  let persistenceOk = true;
  const pluginDomains = new Set(['fs', 'registry', 'events', 'dhcp', 'security', 'firewall', 'smb', 'netuse',
    'certs', 'gp', 'iis', 'personal', 'processes', 'programs', 'storage', 'updates', 'scheduledTasks',
    'smbConfig', 'smbClientConfig', 'winlabHttp']);
  const machineDomains = new Set(['system', 'features', 'services', 'network', 'ad', 'dns', 'hyperv', 'hvInstall', 'local', ...pluginDomains]);

  const desktopKeys = new Set(['eventvwr', 'servermanager', 'taskmgr']);
  function desktopState(state) {
    return structuredClone(Object.fromEntries(Object.entries(state || {}).filter(([key]) => desktopKeys.has(key))));
  }

  async function requestEngine({ engine, ...operation }) {
    if (signal.aborted) throw Object.assign(new Error('The machine desktop is closed.'), { code: 'RuntimeNotReady' });
    if (!Object.hasOwn(client, engine)) throw Object.assign(new Error('Unknown desktop client: ' + engine), { code: 'NotSupported' });
    return client[engine](operation);
  }

  async function persistState(state) {
    try {
      machine.setExtensionState('desktop.state', desktopState(state));
      await flush();
      persistenceOk = true;
      return true;
    } catch (error) {
      persistenceOk = false;
      reportError(error);
      throw error;
    }
  }

  function autoLogon() {
    const names = [machine.id, machine.identity.computerName, machine.displayName].map(name => name.toLowerCase());
    const credential = credentials.find(item => names.includes(item.machine.toLowerCase()));
    return credential ? { username: credential.username, password: credential.password } : null;
  }

  WS.kvm = {
    machine: () => machine,
    desktopState,
    isMachineDomain: key => machineDomains.has(key),
    isPluginDomain: key => pluginDomains.has(key)
  };

  WS.runtime = {
    status: 'ready',
    get initPayload() {
      return { labId, machineKind: machine.kind, machineId: machine.id, runtimeId: `kvm-${machine.id}`,
        labCapabilities: capabilities.slice(), machineDisplayName: machine.identity.computerName };
    },
    get autoLogon() { return autoLogon(); },
    get persistenceOk() { return persistenceOk; },
    requestEngine, persistState, reportError, flush,
    publishMachineFactsAndWait: flush,
    start() {
      WS.wm.on(() => {
        machine.setVolatile('ui.openWindows', WS.wm.windows.map(win => win.app));
        // window open/close creates/ends processes; republish the snapshot
        if (WS.proc && WS.proc.list) { try { WS.proc.list(); } catch (e) { /* best effort */ } }
      });
      const unsubscribe = machine.events.onAny(topic => {
        if (['identity:changed', 'network:changed', 'services:changed', 'roles:changed', 'power:changed'].includes(topic)) {
          WS.store.emit('change:machine', { machineId: machine.id });
          WS.store.emit('change:sharedNetwork', { machineId: machine.id });
        }
      });
      signal.addEventListener('abort', unsubscribe, { once: true });
      return { labCapabilities: capabilities.slice(), desktopState: machine.getExtensionState('desktop.state') };
    }
  };
})();
