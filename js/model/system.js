/* System model: computer identity, domain role, time zone, Remote Desktop, restart handling.
 * Other model modules hook into boot/shutdown with WS.sys.on('boot' | 'shutdown', fn).
 * State: state.system. */
(function () {
  'use strict';
  const WS = window.WS;
  const U = WS.util;

  /* Windows time zone display names -> IANA ids (subset; add more as needed). */
  const TIME_ZONES = [
    ['Dateline Standard Time', '(UTC-12:00) International Date Line West', 'Etc/GMT+12'],
    ['Hawaiian Standard Time', '(UTC-10:00) Hawaii', 'Pacific/Honolulu'],
    ['Alaskan Standard Time', '(UTC-09:00) Alaska', 'America/Anchorage'],
    ['Pacific Standard Time', '(UTC-08:00) Pacific Time (US & Canada)', 'America/Los_Angeles'],
    ['US Mountain Standard Time', '(UTC-07:00) Arizona', 'America/Phoenix'],
    ['Mountain Standard Time', '(UTC-07:00) Mountain Time (US & Canada)', 'America/Denver'],
    ['Central Standard Time', '(UTC-06:00) Central Time (US & Canada)', 'America/Chicago'],
    ['Eastern Standard Time', '(UTC-05:00) Eastern Time (US & Canada)', 'America/New_York'],
    ['Atlantic Standard Time', '(UTC-04:00) Atlantic Time (Canada)', 'America/Halifax'],
    ['E. South America Standard Time', '(UTC-03:00) Brasilia', 'America/Sao_Paulo'],
    ['UTC', '(UTC) Coordinated Universal Time', 'Etc/UTC'],
    ['GMT Standard Time', '(UTC+00:00) Dublin, Edinburgh, Lisbon, London', 'Europe/London'],
    ['W. Europe Standard Time', '(UTC+01:00) Amsterdam, Berlin, Bern, Rome, Stockholm, Vienna', 'Europe/Berlin'],
    ['Romance Standard Time', '(UTC+01:00) Brussels, Copenhagen, Madrid, Paris', 'Europe/Paris'],
    ['South Africa Standard Time', '(UTC+02:00) Harare, Pretoria', 'Africa/Johannesburg'],
    ['FLE Standard Time', '(UTC+02:00) Helsinki, Kyiv, Riga, Sofia, Tallinn, Vilnius', 'Europe/Helsinki'],
    ['Russian Standard Time', '(UTC+03:00) Moscow, St. Petersburg', 'Europe/Moscow'],
    ['Arabian Standard Time', '(UTC+04:00) Abu Dhabi, Muscat', 'Asia/Dubai'],
    ['India Standard Time', '(UTC+05:30) Chennai, Kolkata, Mumbai, New Delhi', 'Asia/Kolkata'],
    ['SE Asia Standard Time', '(UTC+07:00) Bangkok, Hanoi, Jakarta', 'Asia/Bangkok'],
    ['China Standard Time', '(UTC+08:00) Beijing, Chongqing, Hong Kong, Urumqi', 'Asia/Shanghai'],
    ['Singapore Standard Time', '(UTC+08:00) Kuala Lumpur, Singapore', 'Asia/Singapore'],
    ['Tokyo Standard Time', '(UTC+09:00) Osaka, Sapporo, Tokyo', 'Asia/Tokyo'],
    ['AUS Eastern Standard Time', '(UTC+10:00) Canberra, Melbourne, Sydney', 'Australia/Sydney'],
    ['New Zealand Standard Time', '(UTC+12:00) Auckland, Wellington', 'Pacific/Auckland']
  ].map(([id, display, iana]) => ({ id, display, iana }));

  const defaults = (computerName, installDate) => ({
      computerName,
      pendingComputerName: null,
      workgroup: 'WORKGROUP',
      domain: null,              // FQDN once the server is a domain controller, e.g. 'contoso.local'
      domainRole: 'StandaloneServer', // StandaloneServer | PrimaryDomainController
      edition: (WS.kvm?.machine()?.kind === 'windows-workstation' || WS.kvm?.machine()?.osProfileId === 'windows-11-workstation') ? 'Windows 11 Pro' : 'Windows Server 2025 Datacenter Evaluation',
      version: '10.0.26100',
      build: '26100.1742',
      timeZone: '(UTC-08:00) Pacific Time (US & Canada)',
      timeZoneId: 'Pacific Standard Time',
      rdpEnabled: false,
      rdpNla: true,
      remoteMgmt: true,
      installDate,
      pendingReboot: []
  });

  const machine = () => WS.kvm?.machine();
  function machineView() {
    const m = machine();
    if (!m) return { computerName: '', workgroup: '', domain: null, pendingReboot: [] };
    const options = m.getExtensionState('os.settings') || {};
    return { ...defaults(), ...structuredClone(options), ...m.identity,
      domainRole: options.dcPromotion?.dnsName === m.identity.domain ? 'PrimaryDomainController'
        : m.identity.domain ? 'MemberServer' : 'StandaloneServer' };
  }

  const view = () => (machineView());

  function update(patch) {
    {
      const m = machine();
      if (!m) throw new Error('No active machine.');
      m.setExtensionState('os.settings', { ...m.getExtensionState('os.settings'), ...patch });
    }
    WS.store.changed('system');
  }

  const hooks = { boot: [], shutdown: [] };
  function runHooks(kind, arg) {
    for (const fn of hooks[kind]) { try { fn(arg); } catch (e) { console.error(kind + ' hook failed', e); } }
  }
  function requireReboot(tag) {
    const p = view().pendingReboot;
    if (!p.includes(tag)) update({ pendingReboot: [...p, tag] });
  }


  /* ---- Lab 12: one system-information model. winver, Settings About,
   * msinfo32, systeminfo, Get-ComputerInfo, CIM classes and the
   * CurrentVersion registry key are projections of this state, never
   * per-tool fixed text. Product/edition follow the machine profile;
   * build/UBR split from the same build string updates raise. */
  const queryAudit = [];
  function isWorkstation() {
    const m = machine();
    return !!m && (m.kind === 'windows-workstation' || m.osProfileId === 'windows-11-workstation');
  }
  function info() {
    const s = view();
    const ws = isWorkstation();
    const [buildNumber, ubr] = String(s.build || '26100.1742').split('.');
    const reg = name => {
      try { const v = WS.registry && WS.registry.getValue('HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', name, { system: true }); return v ? v.data : null; }
      catch (e) { return null; }
    };
    return {
      computerName: s.computerName, workgroup: s.workgroup, domain: s.domain || null,
      partOfDomain: !!s.domain,
      domainRole: WS.sys.isDC() ? 'PrimaryDomainController' : (s.domain ? (ws ? 'MemberWorkstation' : 'MemberServer') : (ws ? 'StandaloneWorkstation' : 'StandaloneServer')),
      caption: ws ? 'Microsoft Windows 11 Pro' : 'Microsoft Windows Server 2025 Datacenter Evaluation',
      productName: reg('ProductName') || (ws ? 'Windows 11 Pro' : 'Windows Server 2025 Datacenter'),
      editionId: reg('EditionID') || (ws ? 'Professional' : 'ServerDatacenterEval'),
      displayVersion: reg('DisplayVersion') || '24H2',
      installationType: reg('InstallationType') || (ws ? 'Client' : 'Server'),
      version: '10.0.' + buildNumber, buildNumber, ubr: Number(reg('UBR') ?? ubr ?? 0),
      fullBuild: buildNumber + '.' + Number(reg('UBR') ?? ubr ?? 0),
      osArchitecture: '64-bit', productType: WS.sys.isDC() ? 2 : (ws ? 1 : 3),
      manufacturer: 'Microsoft Corporation', model: 'Virtual Machine',
      processorName: 'Intel(R) Xeon(R) CPU E5-2673 v4 @ 2.30GHz',
      processorCaption: 'Intel64 Family 6 Model 79 Stepping 1',
      cores: 4, logicalProcessors: 4, maxClockSpeed: 2295,
      totalPhysicalMemory: 4294430720, totalVisibleMemoryKB: 4193780,
      biosManufacturer: 'Microsoft Corporation', biosVersion: 'Hyper-V UEFI Release v4.1',
      hypervisorPresent: true,
      installDate: s.installDate || null, lastBoot: s.lastBoot || null,
      timeZone: s.timeZone, timeZoneId: s.timeZoneId,
      registeredOwner: 'Windows User', productId: '00454-40000-00001-AA000'
    };
  }
  /** Record a system-information query (tool + target + caller) and
   * publish the Lab 12 checker snapshot: real info state, registry
   * CurrentVersion values, hotfix/package projections, report files. */
  function recordQuery(action, detail, identity, ok = true) {
    const id = identity || WS.session || {};
    queryAudit.push({ action, detail: detail || null, ok: !!ok,
      principalName: id.principalName || id.user || null,
      principalSid: id.principalSid || null,
      elevated: !!(id.isElevated || id.elevated || (id.uac && id.uac.currentToken && id.uac.currentToken.isElevated)), at: new Date().toISOString() });
    if (queryAudit.length > 400) queryAudit.splice(0, queryAudit.length - 400);
    // Generic tool-query evidence for every lab checker (observation
    // tasks), not just Lab 12's snapshot below.
    try { const m = machine(); if (m) m.setVolatile('lab.query', { audit: queryAudit.slice() }); }
    catch (e) { /* checker snapshot is best-effort */ }
    publishInfo();
  }
  function publishInfo() {
    try {
      if (!WS.context || WS.context.labId !== 'windows-system-info') return;
      const m = machine(); if (!m) return;
      const cv = {};
      try {
        for (const v of WS.registry.listValues('HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', { system: true }))
          cv[v.name] = { type: v.type, data: v.data };
      } catch (e) { /* registry not ready */ }
      const read = path => { try { return WS.fs.readFile(path); } catch (e) { return null; } };
      const alice = WS.sam && WS.sam.user ? WS.sam.user('alice') : null;
      const labadmin = WS.sam && WS.sam.user ? WS.sam.user('labadmin') : null;
      m.setVolatile('lab.systeminfo', {
        info: info(), audit: queryAudit.slice(), currentVersion: cv,
        aliceSid: alice ? alice.sid : null, labadminSid: labadmin ? labadmin.sid : null,
        hotfixes: WS.wu ? WS.wu.hotfixes().map(x => ({ kb: x.kb, kind: x.kind, by: x.by,
          installedOn: x.installedOn ? new Date(x.installedOn).toISOString() : null })) : [],
        packages: WS.wu && WS.wu.packages ? WS.wu.packages() : [],
        reportCsv: read('C:\\Users\\labadmin\\winlab-system.csv') || read('C:\\Users\\alice\\winlab-system.csv')
          || read('C:\\Users\\bob\\winlab-system.csv'),
        reviewCsv: read('C:\\Users\\labadmin\\winlab-review.csv') || read('C:\\Users\\alice\\winlab-review.csv')
          || read('C:\\Users\\bob\\winlab-review.csv'),
        disk: (() => { try { const v = WS.storage.volume('C'); return v ? { size: v.size, free: v.free, label: v.label } : null; } catch (e) { return null; } })()
      });
    } catch (e) { /* checker snapshot is best-effort */ }
  }

  WS.sys = {
    machineView, view, update, info, recordQuery, publishInfo, isWorkstation,
    timeZones: TIME_ZONES,
    get name() { return view().computerName; },
    isDC: () => view().domainRole === 'PrimaryDomainController',
    /** Full DNS name: DC01.contoso.local, or just DC01 in a workgroup. */
    fqdn() { const s = view(); return s.domain ? `${s.computerName}.${s.domain}` : s.computerName; },
    /** NetBIOS domain name (CONTOSO) or the workgroup. */
    netbiosDomain() { const s = view(); return s.domain ? (((s.dcPromotion?.netbiosName))) || s.domain.split('.')[0].toUpperCase() : s.workgroup; },
    restartPending: () => view().pendingReboot.length > 0,
    requireReboot,
    on(kind, fn) { hooks[kind].push(fn); },

    rename(newName) {
      const err = U.validateComputerName(newName);
      if (err) return { ok: false, error: err };
      {
        try { machine().setComputerName(newName.toUpperCase()); }
        catch (error) { return { ok: false, code: error.code, error: error.message }; }
      }
      requireReboot('rename');
      WS.store.changed('system');
      return { ok: true, restartRequired: true };
    },
    setWorkgroup(name) {
      name = String(name || '').trim().toUpperCase();
      if (!name) return { ok: false, error: 'The workgroup name cannot be blank.' };
      if (name.length > 15 || /[\\/:*?"<>|,]/.test(name)) return { ok: false, error: `The new workgroup name "${name}" is not valid.` };
      if (WS.sys.isDC()) return { ok: false, error: 'The domain membership of a domain controller cannot be changed.' };
      {
        try { machine().setWorkgroup(name); }
        catch (error) { return { ok: false, code: error.code, error: error.message }; }
      }
      requireReboot('rename');
      WS.store.changed('system');
      return { ok: true, restartRequired: true };
    },
    setDomainMembership(domainDnsName) {
      const domain = String(domainDnsName || '').trim().toLowerCase();
      if (!domain || domain.length > 253 || !domain.includes('.') || /[^a-z0-9.-]/i.test(domain)) {
        return { ok: false, error: 'A valid DNS domain name is required.' };
      }
      if (WS.sys.isDC()) return { ok: false, error: 'A Domain Controller cannot be joined as a member computer.' };
      machine().setDomain(domain);
      requireReboot('domain-membership');
      WS.store.changed('system');
      return { ok: true, restartRequired: true };
    },
    leaveDomainMembership(workgroupName = 'WORKGROUP') {
      if (WS.sys.isDC()) return { ok: false, error: 'A Domain Controller cannot leave its own Domain.' };
      const workgroup = String(workgroupName || 'WORKGROUP').trim().toUpperCase();
      { machine().setDomain(null); machine().setWorkgroup(workgroup); }
      requireReboot('domain-membership');
      WS.store.changed('system');
      return { ok: true, restartRequired: true };
    },
    setTimeZone(idOrDisplay) {
      const tz = TIME_ZONES.find(t => t.id.toLowerCase() === String(idOrDisplay).toLowerCase() || t.display === idOrDisplay);
      if (!tz) return { ok: false, error: `The time zone '${idOrDisplay}' was not found.` };
      update({ timeZoneId: tz.id, timeZone: tz.display });
      WS.store.changed('system');
      return { ok: true };
    },
    timeZone() { return TIME_ZONES.find(t => t.id === view().timeZoneId) || TIME_ZONES[3]; },
    /** The wall-clock time in the server's time zone, as a Date whose local fields (getHours()...) read that time.
     * The taskbar clock, lock screen, calendar and Settings use it; event and file timestamps still use the browser's zone. */
    instant() { return machine().clock.now(); },
    now(d = WS.sys.instant()) {
      try {
        const parts = Object.fromEntries(new Intl.DateTimeFormat('en-US', { timeZone: WS.sys.timeZone().iana, hourCycle: 'h23', year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric' })
          .formatToParts(d).filter(p => p.type !== 'literal').map(p => [p.type, +p.value]));
        return new Date(parts.year, parts.month - 1, parts.day, parts.hour % 24, parts.minute, parts.second, d.getMilliseconds());
      } catch (e) { return d; }
    },
    /** The VM lost power without shutting down (VMConnect's Turn Off or Reset): the next boot logs 41/6008 and asks why. */
    powerLoss(kind) {
      update({ powerLoss: { kind, time: WS.sys.instant().toISOString() } });
      WS.store.save();
    },
    /** Enable/disable Remote Desktop: also flips the firewall rule group and the TermService service. */
    setRemoteDesktop(enabled, nla) {
      update({ rdpEnabled: !!enabled, ...(nla == null ? {} : { rdpNla: !!nla }) });
      if (WS.remote) WS.remote.updateConfig({ rdp: {
        ...WS.remote.config().rdp, enabled: !!enabled,
        ...(nla == null ? {} : { nla: !!nla }) } });
      if (WS.fw) WS.fw.setGroupEnabled('Remote Desktop', !!enabled);
      if (WS.svc) {
        if (enabled) { WS.svc.setStartup('TermService', 'Manual'); WS.svc.start('TermService'); WS.svc.start('UmRdpService'); }
      }
      WS.store.changed('system');
      return { ok: true };
    },
    /**
     * Evaluate an already-authenticated identity at the Remote Desktop logon boundary.
     * This is an authorization decision only; the lab does not implement an RDP transport.
     */
    authorizeRemoteDesktopLogon(identity) {
      if (!identity || typeof identity.principalSid !== 'string' || !identity.principalSid) {
        return { ok: false, code: 'InvalidIdentity', reason: 'An authenticated principal SID is required.' };
      }
      if (!view().rdpEnabled) {
        return { ok: false, code: 'RemoteDesktopDisabled', reason: 'Remote Desktop is disabled on this computer.' };
      }
      if (!WS.svc || !WS.svc.isRunning('TermService')) {
        return { ok: false, code: 'RemoteDesktopServiceUnavailable', reason: 'The Remote Desktop Services service is not running.' };
      }
      if (!WS.sec || !WS.sec.authorizeLogonType) {
        return { ok: false, code: 'LogonAuthorizationUnavailable' };
      }
      const decision = WS.sec.authorizeLogonType(identity, 'RemoteInteractive');
      if (!decision.ok) {
        return {
          ok: false, code: 'RemoteInteractiveLogonDenied', reason: decision.reason,
          userRight: decision.userRight, logonType: decision.logonType,
          logonTypeName: decision.logonTypeName, tokenSids: decision.tokenSids
        };
      }
      return {
        ok: true, logonType: decision.logonType, logonTypeName: decision.logonTypeName,
        principalSid: identity.principalSid, tokenSids: decision.tokenSids
      };
    },

    /** Called by the shell during boot: applies changes that were waiting on a restart, then runs boot hooks. */
    onBoot() {
      const sys = view();
      update({ pendingReboot: [], lastBoot: WS.sys.instant().toISOString(), installDate: sys.installDate || WS.sys.instant().toISOString() });
      runHooks('boot', { renamedFrom: null });
      WS.store.changed('system');
    },
    /** Called by the shell before it shuts down or restarts. */
    /** reason: { title, code, planned, comment } from the Shutdown Event Tracker (none: "No title for this reason could be found"). */
    onShutdown(restart, reason) {
      runHooks('shutdown', { restart: !!restart, user: WS.session && WS.session.user, reason: reason || null });
    }
  };
})();
