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
      securityDescriptor: service.securityDescriptor || [],
      canStop: service.status === 'running' && !service.unstoppable,
      dependsOn: service.dependsOn, dependents: service.dependents };
  }

  /* Lab 07 fixture services, registered into the kernel SCM (the one
   * authority services.msc / Get-Service / sc.exe / Win32_Service all
   * read). EventLog is the shared-process system service the lesson
   * observes; WinLabDemo/WinLabReport are own-process teaching
   * services; WinLabHostA/B share one svchost -k group. */
  const LAB_SERVICES = [
    { name: 'EventLog', displayName: 'Windows Event Log', defaultStartupType: 'auto',
      logonAccount: 'Local Service', binaryPath: 'C:\\Windows\\system32\\svchost.exe -k LocalServiceNetworkRestricted -p',
      serviceType: 'share', initialStatus: 'running',
      description: 'This service manages events and event logs. It supports logging events, querying events, subscribing to events, archiving event logs, and managing event metadata.' },
    { name: 'WinLabDemo', displayName: 'WinLab 教学服务', defaultStartupType: 'manual',
      logonAccount: 'Local Service', binaryPath: 'C:\\WinLab\\Service\\WinLabDemo.exe',
      serviceType: 'own', initialStatus: 'stopped',
      description: 'WinLab teaching service used to observe the service lifecycle.' },
    { name: 'WinLabReport', displayName: 'WinLab 报告服务', defaultStartupType: 'manual',
      logonAccount: 'Network Service', binaryPath: 'C:\\WinLab\\Service\\WinLabReport.exe',
      serviceType: 'own', initialStatus: 'running', dependsOn: ['EventLog'],
      description: 'WinLab reporting service used for the independent investigation.' },
    { name: 'WinLabHostA', displayName: 'WinLab 共享宿主服务 A', defaultStartupType: 'manual',
      logonAccount: 'Local Service', binaryPath: 'C:\\Windows\\system32\\svchost.exe -k WinLabShared -p',
      serviceType: 'share', initialStatus: 'running',
      description: 'Teaching service sharing a svchost process with WinLabHostB.' },
    { name: 'WinLabHostB', displayName: 'WinLab 共享宿主服务 B', defaultStartupType: 'manual',
      logonAccount: 'Local Service', binaryPath: 'C:\\Windows\\system32\\svchost.exe -k WinLabShared -p',
      serviceType: 'share', initialStatus: 'running',
      description: 'Teaching service sharing a svchost process with WinLabHostA.' }
  ];
  const CORE_SERVICES = [
    { name: 'seclogon', displayName: 'Secondary Logon', defaultStartupType: 'manual',
      logonAccount: 'Local System', binaryPath: 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p',
      serviceType: 'share', initialStatus: 'stopped',
      description: 'Enables starting processes under alternate credentials.' },
    { name: 'Winmgmt', displayName: 'Windows Management Instrumentation', defaultStartupType: 'auto',
      logonAccount: 'Local System', binaryPath: 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p',
      serviceType: 'share', initialStatus: 'running',
      description: 'Provides a common interface and object model to access management information about operating system, devices, applications and services.' }
  ];
  const LOGON_TYPES_SERVICES = [
    { name: 'WinLabReport', displayName: 'WinLab 报告服务', defaultStartupType: 'manual',
      logonAccount: 'WS01\\svcreport', binaryPath: 'C:\\WinLab\\Service\\WinLabReport.exe',
      serviceType: 'own', initialStatus: 'stopped',
      description: 'WinLab Lab 22 dedicated-account service (Service logon, type 5).' }
  ];
  const IMPERSONATION_SERVICES = [
    { name: 'WinLabDocService', displayName: 'WinLab Document Service', defaultStartupType: 'manual',
      logonAccount: 'WS01\\DocService', binaryPath: 'C:\\WinLab-Impersonation\\WinLabDocService.exe',
      serviceType: 'own', initialStatus: 'running',
      description: 'WinLab Lab 24 teaching document service (fixed report requests only).' }
  ];
  let labSeededFor = null;
  let coreSeededFor = null;
  function syncRegistry(view) {
    if (!WS.registry) return;
    const key = 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\' + view.name;
    const start = view.startType === 'Disabled' ? 4 : view.startType === 'Manual' ? 3 : 2;
    try {
      WS.registry.setValue(key, 'Type', 'REG_DWORD', view.serviceType === 'share' ? 0x20 : 0x10);
      WS.registry.setValue(key, 'Start', 'REG_DWORD', start);
      WS.registry.setValue(key, 'DelayedAutoStart', 'REG_DWORD', view.startType === 'AutomaticDelayedStart' ? 1 : 0);
      WS.registry.setValue(key, 'ImagePath', 'REG_EXPAND_SZ', view.path);
      WS.registry.setValue(key, 'DisplayName', 'REG_SZ', view.display);
      WS.registry.setValue(key, 'Description', 'REG_SZ', view.description || '');
      WS.registry.setValue(key, 'ObjectName', 'REG_SZ',
        view.logon === 'Local System' ? 'LocalSystem'
          : view.logon.includes('\\') ? view.logon
          : 'NT AUTHORITY\\' + view.logon.replace(/ /g, ''));
      if (view.dependsOn && view.dependsOn.length)
        WS.registry.setValue(key, 'DependOnService', 'REG_MULTI_SZ', view.dependsOn);
      else WS.registry.deleteValue(key, 'DependOnService');
    } catch (e) { /* registry mirror is best-effort during boot */ }
  }
  function publish() {
    try {
      const machine = WS.kvm && WS.kvm.machine();
      if (!machine || !manager()) return;
      const registry = {};
      for (const name of ['WinLabDemo', 'WinLabReport', 'EventLog']) {
        const key = 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\' + name;
        const values = {};
        if (WS.registry) for (const v of WS.registry.listValues(key)) values[v.name] = v.data;
        registry[name] = values;
      }
      let fileAcl = null;
      try {
        const sec = WS.fs.getSecurity('C:\\WinLab\\Service\\WinLabReport.exe');
        fileAcl = { owner: sec.owner, aces: (sec.aces || []).map(a => ({ sid: a.sid, type: a.type, rights: a.rights })) };
      } catch (e) { /* fixture file may not exist outside Lab 07 */ }
      machine.setVolatile('lab.services', {
        audit: manager().auditEntries ? manager().auditEntries() : [],
        registry, fileAcl
      });
    } catch (e) { /* checker snapshot is best-effort */ }
  }
  function ensureLabServices() {
    const machine = WS.kvm && WS.kvm.machine();
    if (!machine || !manager()) return;
    const defs = [];
    if (coreSeededFor !== machine) { coreSeededFor = machine; defs.push(...CORE_SERVICES); }
    if (WS.context && (WS.context.labId === 'windows-services' || WS.context.labId === 'windows-security-descriptor' || WS.context.labId === 'windows-dacl') && labSeededFor !== machine) {
      labSeededFor = machine; defs.push(...LAB_SERVICES);
    }
    if (WS.context && WS.context.labId === 'windows-logon-types' && labSeededFor !== machine) {
      labSeededFor = machine; defs.push(...LOGON_TYPES_SERVICES);
      if (WS.sec && WS.sec.ensureLogonTypesLab) WS.sec.ensureLogonTypesLab();
    }
    if (WS.context && WS.context.labId === 'windows-impersonation' && labSeededFor !== machine) {
      labSeededFor = machine; defs.push(...IMPERSONATION_SERVICES);
      if (WS.sec && WS.sec.ensureImpersonationLab) WS.sec.ensureImpersonationLab();
    }
    if (!defs.length) return;
    for (const def of defs) {
      if (!manager().has(def.name)) {
        const { initialStatus, ...plugin } = def;
        manager().register(plugin);
      }
    }
    for (const def of defs) {
      const view = manager().get(def.name);
      syncRegistry(kernelView(view));
      if (def.initialStatus === 'running' && view.status !== 'running' && view.startupType !== 'disabled') {
        manager().start(def.name).then(() => { WS.store.changed('services'); publish(); }).catch(() => {});
      }
    }
    publish();
  }
  /** Caller token for service-object access checks: the identity that
   * owns the current terminal/GUI action (filtered vs elevated vs
   * runas are distinct), falling back to the desktop session. */
  function callerToken() {
    const identity = (WS.fs && WS.fs.currentIdentity && WS.fs.currentIdentity()) || WS.session;
    if (!identity || !identity.principalSid) return undefined;
    const token = identity.uac && identity.uac.currentToken;
    return {
      tokenSids: (token && token.tokenSids) || identity.tokenSids || [identity.principalSid],
      denyOnlySids: (token && token.denyOnlySids) || []
    };
  }
  async function changeKernelService(name, action, opts = {}) {
    ensureLabServices();
    // Lab 22: a dedicated-account service start is a Service (type 5)
    // logon; a denied logon right fails the start with 1069.
    if (WS.context && WS.context.labId === 'windows-logon-types'
      && action === 'start' && WS.sec && WS.sec.serviceLogonStart) {
      const current = manager().get(name);
      if (current && current.status !== 'running') {
        const logon = await WS.sec.serviceLogonStart({ name });
        if (!logon.ok) return { ok: false, code: logon.code, error: logon.error, detail: logon.error };
      }
    }
    try {
      const service = await manager()[action](name, { ...opts, caller: opts.system ? undefined : callerToken() });
      syncRegistry(kernelView(service)); publish();
      const status = kernelView(service).status;
      if (WS.context && WS.context.labId === 'windows-logon-types'
        && action === 'stop' && WS.sec && WS.sec.serviceLogonStop)
        WS.sec.serviceLogonStop({ name: service.name });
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
    ensureLabServices();
    const re = pattern ? WS.util.wildcardToRegex(pattern) : null;
    const out = manager().list().map(kernelView).filter(service => !re || re.test(service.name) || re.test(service.display));
    publish();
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
    ensureLabServices();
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

  /** sc.exe sdshow SDDL for the service-object DACL. Rights letters
   * follow the service-object SDDL table (RP/WP/CC/DC/LC/SW/LO/CR). */
  function sdshow(name) {
    ensureLabServices();
    const service = manager().get(name);
    if (!service) return null;
    if (manager().accessCheck && !manager().accessCheck(name, 'readSecurity', callerToken()))
      return { ok: false, code: 5, error: 'Access is denied.' };
    const letters = { queryStatus: 'LC', queryConfig: 'CC', start: 'RP', stop: 'WP', changeConfig: 'DC', readSecurity: 'RC' };
    const aliases = { 'S-1-5-18': 'SY', 'S-1-5-32-544': 'BA', 'S-1-5-32-545': 'BU', 'S-1-5-11': 'AU' };
    const aces = (service.securityDescriptor || []).map(ace =>
      `(${ace.type === 'deny' ? 'D' : 'A'};;${ace.rights.map(r => letters[r] || '').join('')};;;${aliases[ace.sid] || ace.sid})`).join('');
    return { ok: true, sddl: `D:${aces}` };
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
    get: name => { ensureLabServices(); const service = manager().get(name); return service ? kernelView(service) : null; },
    sdshow, ensureLabServices,
    isRunning: name => { return manager()?.get(name)?.status === 'running'; },
    start, stop, restart, setStartup, dependents: name => (manager().get(name)?.dependents || []).map(key => WS.svc.get(key)).filter(Boolean),
    /** on('status', (name, status) => ...) fires when a service starts or stops outside a boot (boot uses WS.sys.on('boot')). */
    on(event, fn) { if (event === 'status') statusHooks.push(fn); },
    /** Used by models when a role (e.g. AD DS) brings its services up outside a feature install. */
    reset(name) {
      ensureLabServices(); return manager()?.has(name) ? changeKernelService(name, 'start', { system: true }) : notFound(name);
    }
  };
})();
