/* Services model: WS.svc, built from WS.catalog.services. Used by services.msc, Get-Service,
 * Start-/Stop-/Restart-/Set-Service, sc.exe and net start/stop.
 * State: services.state[<service name>] = { startup, status }  (startup uses the services.msc wording:
 *   'Automatic', 'Automatic (Delayed Start)', 'Manual', 'Manual (Trigger Start)', 'Disabled', ...;
 *   status: 'Running' | 'Stopped').
 * A service whose catalog entry names a feature only exists while that feature is installed;
 * '#dc' services exist only on a domain controller. */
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
  const startupName = type => ({ auto: 'Automatic', disabled: 'Disabled', manual: 'Manual' })[type] || 'Manual';
  function kernelView(service) {
    return { name: service.name, display: service.displayName, description: service.description,
      startup: startupName(service.startupType), startType: startupName(service.startupType),
      status: service.status === 'running' ? 'Running' : 'Stopped', logon: cat(service.name)?.logon || 'LocalSystem',
      path: pathOf(service.name), canStop: service.status === 'running' && !service.unstoppable,
      dependsOn: service.dependsOn, dependents: service.dependents };
  }
  async function changeKernelService(name, action, opts) {
    try {
      const service = await manager()[action](name, opts);
      const status = kernelView(service).status;
      WS.store.changed('services');
      for (const hook of statusHooks) hook(service.name, status);
      return { ok: true, changed: true };
    } catch (error) {
      return { ok: false, code: error.code, error: error.message };
    }
  }

  function list(pattern) {
    const re = pattern ? WS.util.wildcardToRegex(pattern) : null;
    return manager().list().map(kernelView).filter(service => !re || re.test(service.name) || re.test(service.display));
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
  function setStartup(name, type) {
    try {
      const startup = { Automatic: 'auto', AutomaticDelayedStart: 'auto', Manual: 'manual', Disabled: 'disabled' }[type];
      if (!startup) return { ok: false, error: 'Invalid service startup type.' };
      manager().setStartupType(name, startup);
      WS.store.changed('services');
      return { ok: true };
    } catch (error) { return { ok: false, code: error.code, error: error.message }; }
  }

  WS.svc = {
    list, find, pathOf, crash: unsupported, define: unsupported, configureLogonAccount: unsupported,
    logonToken: () => null,
    impersonateServiceClient: unsupported,
    withClientImpersonation: async () => unsupported(),
    checkClientLocalAccess: unsupported,
    authorizeProcessAsUser: unsupported,
    timeScale: 1,
    /** How many times a service terminated unexpectedly since the last boot. */
    failures: () => 0,
    get: name => { const service = manager().get(name); return service ? kernelView(service) : null; },
    isRunning: name => { return manager()?.get(name)?.status === 'running'; },
    start, stop, restart, setStartup, dependents: name => (manager().get(name)?.dependents || []).map(key => WS.svc.get(key)).filter(Boolean),
    /** on('status', (name, status) => ...) fires when a service starts or stops outside a boot (boot uses WS.sys.on('boot')). */
    on(event, fn) { if (event === 'status') statusHooks.push(fn); },
    /** Used by models when a role (e.g. AD DS) brings its services up outside a feature install. */
    reset(name) {
      return manager()?.has(name) ? changeKernelService(name, 'start') : notFound(name);
    }
  };
})();
