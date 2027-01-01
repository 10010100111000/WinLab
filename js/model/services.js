/* Guest views over the machine SCM. Service definitions and boot
 * policy belong to Windows service plugins and the provisioner. */
(function () {
  'use strict';
  const WS = window.WS;
  const BUILTIN = WS.catalog.services;
  const byName = {};
  for (const s of BUILTIN) byName[s.name.toLowerCase()] = s;

  const cat = name => byName[String(name).toLowerCase()] || null;

  /** Image paths as sc qc, the Services General tab and Task Manager show them. */
  const SVCHOST = k => `C:\\Windows\\system32\\svchost.exe -k ${k} -p`;
  const PATHS = {
    Spooler: 'C:\\Windows\\System32\\spoolsv.exe', NTDS: 'C:\\Windows\\System32\\lsass.exe', Kdc: 'C:\\Windows\\System32\\lsass.exe',
    Netlogon: 'C:\\Windows\\system32\\lsass.exe', SamSs: 'C:\\Windows\\system32\\lsass.exe', KeyIso: 'C:\\Windows\\system32\\lsass.exe', VaultSvc: 'C:\\Windows\\system32\\lsass.exe',
    DNS: 'C:\\Windows\\system32\\dns.exe', DHCPServer: SVCHOST('DHCPServer'), ADWS: 'C:\\Windows\\ADWS\\Microsoft.ActiveDirectory.WebServices.exe', DFSR: 'C:\\Windows\\system32\\DFSRs.exe',
    W3SVC: SVCHOST('iissvcs'), WAS: SVCHOST('iissvcs'), WinDefend: '"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\MsMpEng.exe"',
    msiserver: 'C:\\Windows\\system32\\msiexec.exe /V', TrustedInstaller: 'C:\\Windows\\servicing\\TrustedInstaller.exe', VSS: 'C:\\Windows\\system32\\vssvc.exe',
    sshd: 'C:\\Windows\\System32\\OpenSSH\\sshd.exe', 'ssh-agent': 'C:\\Windows\\System32\\OpenSSH\\ssh-agent.exe', vmms: 'C:\\Windows\\system32\\vmms.exe',
    vmcompute: 'C:\\Windows\\system32\\vmcompute.exe', IsmServ: 'C:\\Windows\\System32\\ismserv.exe', Dfs: 'C:\\Windows\\system32\\dfssvc.exe', CertSvc: 'C:\\Windows\\system32\\certsrv.exe',
    ClusSvc: 'C:\\Windows\\Cluster\\clussvc.exe', sppsvc: 'C:\\Windows\\system32\\sppsvc.exe', edgeupdate: '"C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe" /svc',
    WsusService: '"C:\\Program Files\\Update Services\\Services\\WsusService.exe"', wbengine: '"C:\\Windows\\system32\\wbengine.exe"', MSDTC: 'C:\\Windows\\System32\\msdtc.exe',
    SrmSvc: SVCHOST('netsvcs'), TermService: SVCHOST('NetworkService'), RpcSs: SVCHOST('rpcss'), RpcEptMapper: SVCHOST('RPCSS'), DcomLaunch: SVCHOST('DcomLaunch'), PlugPlay: SVCHOST('DcomLaunch'), Power: SVCHOST('DcomLaunch'),
    LanmanServer: SVCHOST('smbsvcs'), LanmanWorkstation: SVCHOST('NetworkService'), Dnscache: SVCHOST('NetworkService'), Dhcp: SVCHOST('LocalServiceNetworkRestricted'),
    mpssvc: SVCHOST('LocalServiceNoNetworkFirewall'), BFE: SVCHOST('LocalServiceNoNetworkFirewall'), EventLog: SVCHOST('LocalServiceNetworkRestricted'),
    W32Time: SVCHOST('LocalService'), Winmgmt: SVCHOST('netsvcs'), WinRM: SVCHOST('NetworkService'), wuauserv: SVCHOST('netsvcs')
  };
  const pathOf = name => { const c = cat(name); return (c && c.path) || PATHS[c ? c.name : name] || SVCHOST('netsvcs'); };

  const manager = () => WS.kvm?.machine()?.services;
  const startupName = service => service.startupType === 'auto' && service.delayedAutoStart
    ? 'AutomaticDelayedStart'
    : ({ auto: 'Automatic', disabled: 'Disabled', manual: 'Manual' })[service.startupType] || 'Manual';
  const startupLabel = service => startupName(service) === 'AutomaticDelayedStart'
    ? 'Automatic (Delayed Start)' : startupName(service);
  function kernelView(service) {
    return { name: service.name, display: service.displayName, description: service.description,
      startup: startupLabel(service), startType: startupName(service),
      status: service.status === 'running' ? 'Running' : 'Stopped',
      logon: service.logonAccount || cat(service.name)?.logon || 'Local System',
      path: service.binaryPath || pathOf(service.name),
      serviceType: service.serviceType || (/svchost/i.test(pathOf(service.name)) ? 'share' : 'own'),
      canStop: service.status === 'running' && !service.unstoppable,
      dependsOn: service.dependsOn, dependents: service.dependents };
  }

  function syncRegistry(view) {
    if (!WS.registry) return;
    const key = 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\' + view.name;
    const start = view.startType === 'Disabled' ? 4 : view.startType === 'Manual' ? 3 : 2;
    try {
      WS.registry.setValue(key, 'Type', 'REG_DWORD', view.serviceType === 'share' ? 0x20 : 0x10, { system: true });
      WS.registry.setValue(key, 'Start', 'REG_DWORD', start, { system: true });
      WS.registry.setValue(key, 'DelayedAutoStart', 'REG_DWORD', view.startType === 'AutomaticDelayedStart' ? 1 : 0, { system: true });
      WS.registry.setValue(key, 'ImagePath', 'REG_EXPAND_SZ', view.path, { system: true });
      WS.registry.setValue(key, 'DisplayName', 'REG_SZ', view.display, { system: true });
      WS.registry.setValue(key, 'Description', 'REG_SZ', view.description || '', { system: true });
      WS.registry.setValue(key, 'ObjectName', 'REG_SZ',
        view.logon === 'Local System' ? 'LocalSystem'
          : view.logon.includes('\\') ? view.logon
          : 'NT AUTHORITY\\' + view.logon.replace(/ /g, ''), { system: true });
      if (view.dependsOn && view.dependsOn.length)
        WS.registry.setValue(key, 'DependOnService', 'REG_MULTI_SZ', view.dependsOn, { system: true });
      else WS.registry.deleteValue(key, 'DependOnService', { system: true });
    } catch (error) { WS.runtime.reportError(error); }
  }
  function publish() {
    try {
      const machine = WS.kvm && WS.kvm.machine();
      if (!machine || !manager()) return;
      const registry = {};
      for (const name of ['WinLabDemo', 'WinLabReport', 'EventLog']) {
        const key = 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\' + name;
        const values = {};
        if (WS.registry) for (const v of WS.registry.listValues(key, { system: true })) values[v.name] = v.data;
        registry[name] = values;
      }
      const security = {};
      for (const name of ['WinLabDemo', 'WinLabReport']) {
        try { security[name] = manager().getSecurityDescriptor(name).sddl; }
        catch (e) { /* service may not be installed outside its lab */ }
      }
      let fileAcl = null;
      try {
        const sec = WS.fs.getSecurity('C:\\WinLab\\Service\\WinLabDemo.exe');
        fileAcl = { owner: sec.owner, aces: (sec.aces || []).map(a => ({ sid: a.sid, type: a.type, rights: a.rights })) };
      } catch (e) { /* fixture file may not exist outside Lab 07 */ }
      const sidOf = n => { const u = WS.sam && WS.sam.user ? WS.sam.user(n) : null; return u ? u.sid : null; };
      const pids = {};
      for (const name of ['WinLabDemo', 'WinLabReport', 'WinLabHostA', 'WinLabHostB', 'EventLog'])
        pids[name] = WS.proc && WS.proc.pidOfService ? WS.proc.pidOfService(name) : 0;
      machine.setVolatile('lab.services', {
        audit: manager().auditEntries ? manager().auditEntries() : [],
        registry, fileAcl, pids, security,
        aliceSid: sidOf('alice'), labadminSid: sidOf('labadmin')
      });
    } catch (e) { /* checker snapshot is best-effort */ }
  }
  function initialize() {
    for (const service of manager().list()) syncRegistry(kernelView(service));
    publish();
  }
  /** Caller token for service-object access checks: the identity that
   * owns the current terminal/GUI action (filtered vs elevated vs
   * runas are distinct), falling back to the desktop session. */
  function callerToken() {
    const identity = (WS.fs && WS.fs.currentIdentity && WS.fs.currentIdentity()) || WS.session;
    if (!identity?.loggedIn) return undefined;
    const token = WS.sec.accessToken(identity);
    return { principalSid: token?.principalSid, tokenSids: token?.tokenSids ?? [],
      denyOnlySids: token?.denyOnlySids ?? [], groups: token?.groups,
      integrityRid: token?.integrityRid };
  }
  const serviceIdentities = new Map();
  async function changeKernelService(name, action, opts = {}) {
    let identity = null;
    const key = name.toLowerCase();
    // Lab 22: a dedicated-account service start is a Service (type 5)
    // logon; a denied logon right fails the start with 1069.
    if (action === 'start' && !opts.system) {
      // Access check before the service-logon step and before any
      // state error: no SERVICE_START means 5, whatever else is true.
      try { manager().authorizeAccess(name, 'start', callerToken(), 'start'); }
      catch (error) { publish(); return { ok: false, code: error.code, error: error.message, detail: error.message }; }
    }
    if (action === 'start' && WS.sec && WS.sec.serviceLogonStart) {
      const current = manager().get(name);
      if (current && current.status !== 'running' && current.startupType !== 'disabled') {
        const logon = await WS.sec.serviceLogonStart({ name: current.name });
        if (!logon.ok) return { ok: false, code: logon.code, error: logon.error, detail: logon.error };
        identity = logon.identity || null;
      }
    }
    try {
      const service = await manager()[action](name, { ...opts, caller: opts.system ? undefined : callerToken() });
      syncRegistry(kernelView(service)); publish();
      const status = kernelView(service).status;
      if (identity) serviceIdentities.set(key, identity);
      if (action === 'stop') {
        serviceIdentities.delete(key);
        WS.sec?.serviceLogonStop?.({ name: service.name });
      }
      if (WS.sec && WS.sec.publishLogonTypesLab) WS.sec.publishLogonTypesLab();
      WS.store.changed('services');
      for (const hook of statusHooks) hook(service.name, status);
      return { ok: true, changed: true };
    } catch (error) {
      publish();
      return { ok: false, code: error.code, error: error.message, detail: error.message };
    }
  }

  function list(pattern) {
    const re = pattern ? WS.util.wildcardToRegex(pattern) : null;
    const out = manager().list().map(kernelView).filter(service => !re || re.test(service.name) || re.test(service.display));
    return out;
  }

  function find(name) {
    const query = String(name).toLowerCase();
    return list().find(service => service.name.toLowerCase() === query || service.display.toLowerCase() === query) || null;
  }

  const notFound = name => ({ ok: false, code: 'NoServiceFoundForGivenName', error: `Cannot find any service with service name '${name}'.` });
  const statusHooks = [];
  const unsupported = () => ({ ok: false, code: 'NotSupported', error: 'This service operation is unavailable in MachineKernel.' });

  function start(name) {
    return changeKernelService(name, 'start');
  }

  /** stop(name, {force}) - without force, running dependents make it fail (as Stop-Service does). */
  function stop(name, opts = {}) {
    return changeKernelService(name, 'stop', opts);
  }

  function restart(name, opts) {
    return changeKernelService(name, 'restart', opts);
  }

  /** type: Automatic | AutomaticDelayedStart | Manual | Disabled, or a services.msc label. */
  function setStartup(name, type, opts = {}) {
    try {
      const startup = { Automatic: 'auto', AutomaticDelayedStart: 'auto', Manual: 'manual', Disabled: 'disabled' }[type];
      if (!startup) return { ok: false, error: 'Invalid service startup type.' };
      const service = manager().setStartupType(name, startup, {
        delayedAutoStart: type === 'AutomaticDelayedStart',
        caller: opts.system ? undefined : callerToken()
      });
      syncRegistry(kernelView(service)); publish();
      WS.store.changed('services');
      return { ok: true };
    } catch (error) { publish(); return { ok: false, code: error.code, error: error.message, detail: error.message }; }
  }

  /** Service-object security descriptor via the host SCM: the same
   *  descriptor sc.exe, services.msc and PowerShell read. sdshow
   *  needs READ_CONTROL, sdset needs WRITE_DAC (D:) / WRITE_OWNER
   *  (O:/G:); denials and malformed SDDL come back as real errors. */
  function sdshow(name) {
    if (!manager().has(name)) return null;
    try {
      const r = manager().getSecurityDescriptor(name, callerToken());
      return { ok: true, sddl: r.sddl, descriptor: r.descriptor };
    } catch (error) {
      return { ok: false, code: error.code, error: error.message };
    }
  }
  function sdset(name, sddl) {
    if (!manager().has(name)) return null;
    try {
      const r = manager().setSecurityDescriptor(name, sddl, callerToken());
      publish();
      WS.store.changed('services');
      return { ok: true, sddl: r.sddl, descriptor: r.descriptor };
    } catch (error) {
      publish();
      return { ok: false, code: error.code, error: error.message };
    }
  }
  /** Named query with the service-object access check (sc query/qc,
   *  Get-Service): queryStatus needs SERVICE_QUERY_STATUS,
   *  queryConfig needs SERVICE_QUERY_CONFIG. */
  function query(name, right) {
    if (!manager().has(name)) return null;
    try {
      const service = manager()[right](name, callerToken());
      return { ok: true, service: kernelView(service) };
    } catch (error) {
      publish();
      return { ok: false, code: error.code, error: error.message };
    }
  }
  const queryStatus = name => query(name, 'queryStatus');
  const queryConfig = name => query(name, 'queryConfig');
  const accessCheck = (name, right) =>
    manager().has(name) && manager().accessCheck(name, right, callerToken());

  WS.svc = {
    list, find, pathOf, crash: unsupported, define: unsupported, configureLogonAccount: unsupported,
    logonToken: name => serviceIdentities.get(name.toLowerCase()) ?? null,
    impersonateServiceClient: unsupported,
    withClientImpersonation: async () => unsupported(),
    checkClientLocalAccess: unsupported,
    authorizeProcessAsUser: unsupported,
    timeScale: 1,
    /** How many times a service terminated unexpectedly since the last boot. */
    failures: () => 0,
    get: name => { const service = manager().get(name); return service ? kernelView(service) : null; },
    sdshow, sdset, queryStatus, queryConfig, accessCheck, initialize,
    isRunning: name => { return manager()?.get(name)?.status === 'running'; },
    start, stop, restart, setStartup, dependents: name => (manager().get(name)?.dependents || []).map(key => WS.svc.get(key)).filter(Boolean),
    /** on('status', (name, status) => ...) fires when a service starts or stops outside a boot (boot uses WS.sys.on('boot')). */
    on(event, fn) { if (event === 'status') statusHooks.push(fn); },
    /** Used by models when a role (e.g. AD DS) brings its services up outside a feature install. */
    reset(name) {
      return manager()?.has(name) ? changeKernelService(name, 'start', { system: true }) : notFound(name);
    }
  };
})();
