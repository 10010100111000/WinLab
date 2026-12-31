/* Machine-owned local policy editor and client-side application of directory policy results. */
(function () {
  'use strict';
  const WS = window.WS, CAT = WS.gpoCatalog;

  WS.store.init('gp', s => {
    s.gp = { local: { name: 'Local Group Policy', computer: {}, user: {}, registry: { computer: [], user: [] }, computerVersion: 0, userVersion: 0, modified: null }, applied: { computer: null, user: null, users: {} }, prefs: {}, computerBaseline: null };
    // Lab 14 snapshot: SeTimeZonePrivilege defined without Users (see
    // security.js seed); secpol shows the same list the policy holds.
    if (WS.context && WS.context.labId === 'windows-privileges')
      s.gp.local.computer.SeTimeZonePrivilege = ['Administrators', 'LOCAL SERVICE'];
  });

  const WK = {
    'S-1-1-0': 'Everyone',
    'S-1-5-6': 'NT AUTHORITY\\SERVICE',
    'S-1-5-9': 'NT AUTHORITY\\ENTERPRISE DOMAIN CONTROLLERS',
    'S-1-5-11': 'NT AUTHORITY\\Authenticated Users',
    'S-1-5-18': 'NT AUTHORITY\\SYSTEM',
    'S-1-5-19': 'NT AUTHORITY\\LOCAL SERVICE',
    'S-1-5-20': 'NT AUTHORITY\\NETWORK SERVICE',
    'S-1-3-0': 'CREATOR OWNER'
  };
  const ACCOUNT_MAP = { PasswordHistorySize: 'history', MaximumPasswordAge: 'maxAgeDays', MinimumPasswordAge: 'minAgeDays', MinimumPasswordLength: 'minLength', PasswordComplexity: 'complexity', ClearTextPassword: 'reversible', LockoutBadCount: 'lockoutThreshold', LockoutDuration: 'lockoutMinutes', ResetLockoutCount: 'lockoutWindowMinutes' };

  const ieq = (a, b) => String(a == null ? '' : a).toLowerCase() === String(b == null ? '' : b).toLowerCase();
  const now = () => new Date().toISOString();
  const fail = (code, error, extra) => Object.assign({ ok: false, code, error }, extra);

  const REG_PATH = {
    LegalNoticeText: ['Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System', 7], LegalNoticeCaption: ['Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System', 1],
    DontDisplayLastUserName: ['Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System', 4], DisableCAD: ['Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System', 4],
    InactivityTimeoutSecs: ['Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System', 4], ShutdownWithoutLogon: ['Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System', 4],
    EnableLUA: ['Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System', 4], FilterAdministratorToken: ['Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System', 4],
    ConsentPromptBehaviorAdmin: ['Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System', 4], ConsentPromptBehaviorUser: ['Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System', 4], PromptOnSecureDesktop: ['Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System', 4], NoConnectedUser: ['Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System', 4],
    NoLMHash: ['System\\CurrentControlSet\\Control\\Lsa', 4], LmCompatibilityLevel: ['System\\CurrentControlSet\\Control\\Lsa', 4], RestrictAnonymous: ['System\\CurrentControlSet\\Control\\Lsa', 4],
    RestrictAnonymousSAM: ['System\\CurrentControlSet\\Control\\Lsa', 4], EveryoneIncludesAnonymous: ['System\\CurrentControlSet\\Control\\Lsa', 4], LimitBlankPasswordUse: ['System\\CurrentControlSet\\Control\\Lsa', 4],
    SCENoApplyLegacyAuditPolicy: ['System\\CurrentControlSet\\Control\\Lsa', 4], CrashOnAuditFail: ['System\\CurrentControlSet\\Control\\Lsa', 4], SubmitControl: ['System\\CurrentControlSet\\Control\\Lsa', 4],
    RequireSecuritySignature: ['System\\CurrentControlSet\\Services\\LanManServer\\Parameters', 4], EnableSecuritySignature: ['System\\CurrentControlSet\\Services\\LanManServer\\Parameters', 4],
    RequireSecuritySignatureClient: ['System\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters\\RequireSecuritySignature', 4, true],
    RequireSignOrSeal: ['System\\CurrentControlSet\\Services\\Netlogon\\Parameters', 4], DisablePasswordChange: ['System\\CurrentControlSet\\Services\\Netlogon\\Parameters', 4],
    MaximumMachinePasswordAge: ['System\\CurrentControlSet\\Services\\Netlogon\\Parameters\\MaximumPasswordAge', 4, true], RefusePasswordChange: ['System\\CurrentControlSet\\Services\\Netlogon\\Parameters', 4],
    LDAPServerIntegrity: ['System\\CurrentControlSet\\Services\\NTDS\\Parameters', 4], AddPrinterDrivers: ['System\\CurrentControlSet\\Control\\Print\\Providers\\LanMan Print Services\\Servers', 4],
    CachedLogonsCount: ['Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon', 1], PasswordExpiryWarning: ['Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon', 4]
  };

  function resolvePrincipal(value) {
    const query = String(value || '').trim();
    const name = query.replace(/^[^\\]+\\/, '');
    const entry = Object.entries(WK).find(([sid, account]) => ieq(sid, query) || ieq(account, query) || ieq(account.replace(/^.*\\/, ''), query));
    if (entry) return { sid: entry[0] };
    const local = WS.sam.user(name) || WS.sam.group(name);
    return local?.sid ? { sid: local.sid } : null;
  }

  const local = () => WS.store.machineDomain('gp').local;
  const isLocal = g => g === local();
  function definition(side, key) {
    if (side === 'computer' && /^svc:/i.test(key)) {
      const svc = WS.svc.get(key.slice(4));
      return svc ? { key: 'svc:' + svc.name, side, kind: 'service', name: svc.display, service: svc.name, group: 'security', node: 'c.sec.svc', inf: ['Service General Setting', svc.name] } : null;
    }
    return CAT.get(side, key);
  }
  const SVC_MODES = ['Automatic', 'Manual', 'Disabled'];
  function normalize(def, v) {
    switch (def.kind) {
      case 'num': {
        const n = Math.floor(Number(v));
        if (!Number.isFinite(n)) return { error: `${def.name} must be a number.` };
        return { value: n };
      }
      case 'bool': return { value: typeof v === 'string' ? /^(1|true|enabled|yes)$/i.test(v) : !!v };
      case 'audit': {
        // GptTmpl.inf serializes Event Audit values as decimal strings ("0".."3"),
        // while the local editor supplies numbers and older imports may use labels.
        const text = String(v == null ? '' : v).trim();
        const numeric = /^\d+$/.test(text) ? Number(text) : null;
        const value = typeof v === 'number' || numeric !== null
          ? Number(v) & 3
          : (/success/i.test(text) ? 1 : 0) | (/failure/i.test(text) ? 2 : 0);
        return { value };
      }
      case 'accounts': return { value: (Array.isArray(v) ? v : String(v).split(/[,;]/)).map(x => String(x).trim()).filter(Boolean) };
      case 'text': case 'multitext': return { value: String(v) };
      case 'select': {
        const c = def.choices.find(c => String(c.value) === String(v) || ieq(c.label, v));
        return c ? { value: c.value } : { error: `"${v}" is not a valid value for ${def.name}.` };
      }
      case 'service': {
        const m = SVC_MODES.find(x => ieq(x, v));
        return m ? { value: m } : { error: 'Select a service startup mode: Automatic, Manual or Disabled.' };
      }
      case 'policy': {
        const p = typeof v === 'string' ? { state: v } : { ...v };
        const state = ieq(p.state, 'enabled') ? 'Enabled' : ieq(p.state, 'disabled') ? 'Disabled' : null;
        if (!state) return { error: 'Specify Enabled or Disabled.' };
        const options = {};
        if (state === 'Enabled') for (const op of def.options) {
          let val = p.options && op.id in p.options ? p.options[op.id] : op.dflt;
          if (op.type === 'number') {
            val = Math.floor(Number(val));
            if (!Number.isFinite(val) || (op.min != null && val < op.min) || (op.max != null && val > op.max)) return { error: `The value of "${op.label.replace(/:$/, '')}" must be between ${op.min} and ${op.max}.` };
          } else if (op.type === 'check') val = !!val;
          else if (op.type === 'list') val = (Array.isArray(val) ? val : String(val || '').split(/\r?\n/)).map(x => String(x).trim()).filter(Boolean);
          else if (op.type === 'select') { const c = op.choices.find(c => String(c.value) === String(val) || ieq(c.label, val)); if (!c) return { error: `"${val}" is not a valid choice for "${op.label.replace(/:$/, '')}".` }; val = c.value; }
          else val = val == null ? '' : String(val);
          options[op.id] = val;
        }
        return { value: { state, options, comment: p.comment || '' } };
      }
    }
    return { value: v };
  }
  function rangeError(g, side, def, v) {
    if (def.kind !== 'num') return null;
    let max = def.max;
    if (def.key === 'MinimumPasswordLength' && g[side].RelaxMinimumPasswordLengthLimits === true) max = 128;
    if (v < def.min || v > max) return `The value for ${def.name} must be between ${def.min} and ${max}.`;
    return null;
  }
  /** setSetting(gpo, 'computer'|'user', key, value) - value null removes it (Not Defined / Not Configured). */
  function setSetting(x, side, key, value, o = {}) {
    const g = local();
    if (x !== 'local' && x !== g) return fail('NotSupported', 'Use the directory policy client for domain GPOs.');
    const def = definition(side, key);
    if (!def) return fail('Invalid', `The setting "${key}" does not exist in the ${side === 'user' ? 'User' : 'Computer'} Configuration.`);
    if (value === null || value === undefined) {
      if (!(def.key in g[side])) return { ok: true, changed: false };
      delete g[side][def.key];
    } else {
      const n = normalize(def, value);
      if (n.error) return fail('Invalid', n.error);
      const re = rangeError(g, side, def, n.value); if (re) return fail('Invalid', re);
      if (JSON.stringify(g[side][def.key]) === JSON.stringify(n.value)) return { ok: true, changed: false };
      g[side][def.key] = n.value;
    }
    if (!o.quiet) {
      g[side === 'user' ? 'userVersion' : 'computerVersion']++;
      g.modified = now();
      applyLocalPolicy(side);
    }
    return { ok: true, changed: true };
  }
  function display(def, v, g, side) {
    if (def.lockout && g) {
      const t = g[side || 'computer'].LockoutBadCount;
      if (t === 0 && v === undefined) return 'Not Applicable';
    }
    if (v === undefined || v === null) return def.kind === 'policy' ? 'Not configured' : 'Not Defined';
    switch (def.kind) {
      case 'num': return `${v} ${def.unit}`;
      case 'bool': return v ? 'Enabled' : 'Disabled';
      case 'audit': return v === 3 ? 'Success, Failure' : v === 1 ? 'Success' : v === 2 ? 'Failure' : 'No auditing';
      case 'accounts': return v.join(',');
      case 'select': { const c = def.choices.find(c => c.value === v); return c ? c.label : String(v); }
      case 'multitext': return String(v).replace(/\r?\n/g, ' ');
      case 'policy': return v.state;
      default: return String(v);
    }
  }

  function clonePolicyState(value) {
    return value == null ? value : JSON.parse(JSON.stringify(value));
  }
  function captureHostedComputerBaseline() {
    const logs = {};
    for (const name of ['Application', 'Security', 'System']) {
      const props = WS.evt && WS.evt.logProps ? WS.evt.logProps(name) : null;
      if (props) logs[name] = { maxKB: props.maxKB, retention: props.retention, retainDays: props.retainDays, enabled: props.enabled };
    }
    const services = {};
    for (const name of ['TermService', 'UmRdpService']) {
      const item = WS.svc && WS.svc.get(name);
      if (item) services[name] = { startup: item.startup, status: item.status };
    }
    return {
      securityPolicy: clonePolicyState(WS.store.machineDomain('security') && WS.store.machineDomain('security').policy),
      userRights: clonePolicyState(WS.store.machineDomain('security') && WS.store.machineDomain('security').userRights || {}),
      auditPolicy: clonePolicyState(WS.store.machineDomain('events') && WS.store.machineDomain('events').auditPolicy || {}),
      logs, services,
      system: { rdpEnabled: !!WS.sys.view().rdpEnabled, rdpNla: !!WS.sys.view().rdpNla },
      firewallProfiles: clonePolicyState(WS.store.machineDomain('firewall') && WS.store.machineDomain('firewall').profiles),
      remoteDesktopRules: clonePolicyState((WS.store.machineDomain('firewall') && WS.store.machineDomain('firewall').rules || []).filter(rule =>
        String(rule.group || '').toLowerCase() === 'remote desktop'))
    };
  }
  function restoreHostedComputerBaseline() {
    const gp = WS.store.machineDomain('gp');
    if (!gp.computerBaseline) gp.computerBaseline = captureHostedComputerBaseline();
    const baseline = gp.computerBaseline;
    if (WS.store.machineDomain('security')) {
      if (baseline.securityPolicy) WS.store.machineDomain('security').policy = clonePolicyState(baseline.securityPolicy);
      WS.store.machineDomain('security').userRights = clonePolicyState(baseline.userRights || {});
      WS.store.changed('security');
    }
    if (WS.store.machineDomain('events')) {
      WS.store.machineDomain('events').auditPolicy = clonePolicyState(baseline.auditPolicy || {});
      WS.store.changed('events');
    }
    for (const [name, props] of Object.entries(baseline.logs || {})) {
      if (WS.evt && WS.evt.setLogProps) WS.evt.setLogProps(name, props);
    }
    for (const [name, service] of Object.entries(baseline.services || {})) {
      if (!WS.svc) continue;
      if (service.startup) WS.svc.setStartup(name, service.startup);
      if (service.status === 'Running') WS.svc.start(name); else WS.svc.stop(name);
    }
    if (WS.sys && WS.sys.setRemoteDesktop) WS.sys.setRemoteDesktop(baseline.system.rdpEnabled, baseline.system.rdpNla);
    if (baseline.firewallProfiles && WS.store.machineDomain('firewall')) {
      WS.store.machineDomain('firewall').profiles = clonePolicyState(baseline.firewallProfiles);
      const savedRules = new Map((baseline.remoteDesktopRules || []).map(rule => [rule.name, rule]));
      WS.store.machineDomain('firewall').rules = (WS.store.machineDomain('firewall').rules || []).map(rule =>
        savedRules.has(rule.name) ? clonePolicyState(savedRules.get(rule.name)) : rule);
      WS.store.changed('firewall');
    }
  }

  const REGISTRY_POLICY_TYPES = {
    1: 'REG_SZ', 2: 'REG_EXPAND_SZ', 3: 'REG_BINARY', 4: 'REG_DWORD',
    5: 'REG_DWORD_BIG_ENDIAN', 7: 'REG_MULTI_SZ', 11: 'REG_QWORD'
  };
  function applyHostedRegistryPolicy(side, previousEntries, previousDeletedEntries, nextEntries, nextDeletedEntries, previousUserSid, userSid) {
    if (!WS.registry) throw new Error('The virtual Windows Registry engine is not loaded.');
    const gp = WS.store.machineDomain('gp');
    gp.hostedRegistryBaseline = gp.hostedRegistryBaseline || { computer: {}, user: {} };
    const baseline = gp.hostedRegistryBaseline[side] || (gp.hostedRegistryBaseline[side] = {});
    const hiveFor = sid => side === 'computer' ? 'HKLM' : sid ? 'HKU\\' + sid : 'HKCU';
    const pathOf = (entry, sid) => hiveFor(sid) + '\\' + entry.key;
    const idOf = (entry, sid) => (side === 'user' ? String(sid || 'HKCU').toLowerCase() + '\\u0000' : '')
      + String(entry.key).toLowerCase() + '\\u0000' + String(entry.valueName).toLowerCase();
    const previousManaged = [...previousEntries, ...previousDeletedEntries];
    const nextDeleted = [];
    const nextDeletedIds = new Set();
    const addDeleted = entry => {
      const normalized = { key: entry.key, valueName: entry.valueName };
      const id = idOf(normalized, userSid);
      if (!nextDeletedIds.has(id)) {
        nextDeletedIds.add(id);
        nextDeleted.push(normalized);
      }
    };

    // Restore the old resultant set before taking a new baseline. This is
    // essential when a value changes from Set to Delete, or the user SID changes.
    for (const entry of previousManaged) {
      const id = idOf(entry, previousUserSid);
      if (Object.prototype.hasOwnProperty.call(baseline, id)) {
        WS.registry.restoreValue(pathOf(entry, previousUserSid), entry.valueName, baseline[id], { system: true });
      }
    }

    // Expand delete-all directives against the virtual key after restoring the
    // previous policy. Keep the expanded names so a later refresh can restore them.
    for (const directive of nextDeletedEntries) {
      if (directive.deleteAll === true || directive.valueName === '*') {
        const keyPath = pathOf(directive, userSid);
        for (const value of WS.registry.listValues(keyPath, { system: true })) addDeleted({ key: directive.key, valueName: value.name });
      } else {
        addDeleted(directive);
      }
    }

    const nextManaged = [...nextEntries, ...nextDeleted];
    const nextIds = new Set(nextManaged.map(entry => idOf(entry, userSid)));

    // Capture original values before either deletion or policy writes. A null
    // baseline means the value did not exist and must remain absent on revoke.
    for (const entry of nextManaged) {
      const id = idOf(entry, userSid);
      if (!Object.prototype.hasOwnProperty.call(baseline, id)) {
        baseline[id] = WS.registry.snapshotValue(pathOf(entry, userSid), entry.valueName, { system: true });
      }
    }

    for (const entry of nextDeleted) {
      WS.registry.deleteValue(pathOf(entry, userSid), entry.valueName, { system: true });
    }
    for (const entry of nextEntries) {
      const type = REGISTRY_POLICY_TYPES[entry.type];
      if (!type) throw new TypeError('The resultant Registry.pol contains an unsupported registry type.');
      WS.registry.setValue(pathOf(entry, userSid), entry.valueName, type, entry.data, { system: true });
    }

    const previousIds = new Set(previousManaged.map(entry => idOf(entry, previousUserSid)));
    for (const id of previousIds) if (!nextIds.has(id)) delete baseline[id];
    WS.store.changed('registry', 'gp');
    return nextDeleted;
  }

  function ensureHostedUserRecords(applied = WS.store.machineDomain('gp').applied) {
    applied.users = applied.users || {};
    // Migrate the previous single-user Hosted snapshot without losing its
    // rollback baseline or its applied RSOP details.
    const legacy = applied.user;
    if (legacy && typeof legacy.userSid === 'string' && legacy.userSid
      && !Object.prototype.hasOwnProperty.call(applied.users, legacy.userSid)) {
      applied.users[legacy.userSid] = legacy;
    }
    return applied.users;
  }

  function applyResultantPolicy(side, result, userSid = null) {

    if (!['computer', 'user'].includes(side) || !result || result.category !== side
      || typeof result.targetObjectId !== 'string' || !Array.isArray(result.resultantPolicy)
      || !Array.isArray(result.resultantSecurityTemplate)
      || !Array.isArray(result.appliedGpos) || !Array.isArray(result.ignoredGpos)) {
      throw new TypeError('The Host returned an invalid resultant Group Policy document.');
    }
    const equal = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();
    const registry = result.resultantPolicy.map(entry => ({
      key: entry.key, value: entry.valueName, valueName: entry.valueName, type: entry.type, data: entry.data,
      winningGpoId: entry.winningGpoId, winningGpoName: entry.winningGpoName
    }));
    const settings = {};
    for (const def of CAT.settings.filter(item => item.side === side && item.kind === 'policy' && item.reg)) {
      let spec;
      try { spec = CAT.splitReg(def.reg); } catch (_) { continue; }
      const value = result.resultantPolicy.find(entry =>
        equal(entry.key, spec.key) && equal(entry.valueName, spec.value));
      if (!value) continue;
      const raw = value.data;
      let policyValue;
      if (def.on != null && equal(raw, def.on)) {
        policyValue = { state: 'Enabled', options: {} };
      } else if (def.off != null && equal(raw, def.off)) {
        policyValue = { state: 'Disabled', options: {} };
      } else {
        const optionDefs = (def.options || []).filter(option => option.reg === true || (typeof option.reg === 'string' && equal(option.reg, spec.value)));
        const options = {};
        if (optionDefs.length === 1) options[optionDefs[0].id] = raw;
        policyValue = { state: 'Enabled', options };
      }
      // Match rsopSide()/snapshot() shape: effective() and policyOption()
      // deliberately read the nested .value member.
      settings[def.key] = {
        value: policyValue,
        gpo: value.winningGpoId,
        gpoName: value.winningGpoName
      };
    }
    for (const def of CAT.settings.filter(item => item.side === side && item.inf && item.kind !== 'policy')) {
      const [section, name] = def.inf;
      let entry;
      let rawValue;
      if (section === 'Registry Values') {
        // GptTmpl.inf stores registry settings as MACHINE\\<key>\\<value>=<REG_TYPE>,<data>.
        // The catalog's Registry Values name is a setting key, so resolve it through
        // the same registry path table used by the SYSVOL writer.
        const registryPath = REG_PATH[def.key];
        if (!registryPath) continue;
        const fullKey = registryPath[2] ? registryPath[0] : registryPath[0] + '\\' + def.key;
        const expectedName = 'MACHINE\\' + fullKey;
        entry = result.resultantSecurityTemplate.find(item =>
          equal(item.section, section) && equal(item.name, expectedName));
        if (!entry) continue;
        const separator = entry.value.indexOf(',');
        if (separator < 1) continue;
        const registryType = Number(entry.value.slice(0, separator));
        const registryData = entry.value.slice(separator + 1);
        if (![1, 2, 3, 4, 7].includes(registryType)) continue;
        rawValue = registryType === 4 ? Number(registryData) : registryData;
        if (registryType === 4 && !Number.isSafeInteger(rawValue)) continue;
      } else {
        entry = result.resultantSecurityTemplate.find(item =>
          equal(item.section, section) && equal(item.name, name));
        if (!entry) continue;
        rawValue = entry.value;
        if ((def.kind === 'text' || def.kind === 'multitext') && rawValue.length >= 2
          && rawValue.startsWith('"') && rawValue.endsWith('"')) {
          rawValue = rawValue.slice(1, -1).replace(/""/g, '"');
        }
      }
      const normalized = normalize(def, rawValue);
      if (normalized.error) continue;
      settings[def.key] = {
        value: normalized.value,
        gpo: entry.winningGpoId,
        gpoName: entry.winningGpoName
      };
    }
    const applied = result.appliedGpos.map(item => ({
      id: item.gpoObjectId, name: item.displayName,
      som: item.scopeDistinguishedName || item.scopeObjectId || '',
      scopeObjectId: item.scopeObjectId || null,
      linkOrder: item.linkOrder ?? null,
      applicationOrder: item.applicationOrder ?? null,
      enforced: !!item.enforced
    }));
    const filtered = result.ignoredGpos.map(item => ({
      id: item.gpoObjectId, name: item.displayName || item.gpoObjectId,
      som: item.scopeDistinguishedName || item.scopeObjectId || '',
      scopeObjectId: item.scopeObjectId || null,
      reason: item.reason
    }));
    const deletedValues = Array.isArray(result.deletedValues) ? result.deletedValues : [];
    const signature = JSON.stringify({
      targetObjectId: result.targetObjectId, applied, filtered, settings, registry, deletedValues
    });
    const appliedState = WS.store.machineDomain('gp').applied;
    ensureHostedUserRecords(appliedState);
    const userKey = side === 'user' ? String(userSid || '') : null;
    if (side === 'user' && !userKey) {
      throw new Error('User Group Policy cannot be applied without an authenticated target user SID.');
    }
    const current = side === 'user' ? (appliedState.users[userKey] || null) : appliedState[side];
    const previousRegistry = current && Array.isArray(current.registry) ? current.registry : [];
    const previousDeletedRegistry = current && Array.isArray(current.registryDeleted) ? current.registryDeleted : [];
    const previousUserSid = current && current.userSid || null;
    const changedNow = !current || current.sig !== signature;
    if (side === 'computer' && changedNow) {
      restoreHostedComputerBaseline();
      applyComputer({ settings }, true);
    }
    const deletedRegistry = changedNow
      ? applyHostedRegistryPolicy(side, previousRegistry, previousDeletedRegistry, registry,
        Array.isArray(result.deletedValues) ? result.deletedValues : [], previousUserSid, userSid)
      : previousDeletedRegistry;
    const appliedRecord = {
      time: now(), sig: signature, dn: null, name: result.targetObjectId,
      targetObjectId: result.targetObjectId, applied, filtered, settings, registry,
      registryDeleted: deletedRegistry, userSid, groups: []
    };
    if (side === 'user') {
      appliedState.users[userKey] = appliedRecord;
      appliedState.user = appliedRecord;
    } else {
      appliedState.computer = appliedRecord;
    }
    WS.store.changed('gp', 'gpresult');
    return {
      ok: true, changed: changedNow, side, targetObjectId: result.targetObjectId,
      applied: applied.length, filtered: filtered.length,
      configuredSettings: Object.keys(settings).length,
      registryValues: registry.length
    };
  }
  function activateUserPolicy(userSid = null) {
    const applied = WS.store.machineDomain('gp').applied;
    const users = ensureHostedUserRecords(applied);
    const key = typeof userSid === 'string' && userSid ? userSid : null;
    applied.user = key ? (users[key] || null) : null;
    WS.store.changed('gpresult');
    return applied.user;
  }

  function applyComputer(rs, preserveUnspecified = false) {
    const S = k => (rs.settings[k] ? rs.settings[k].value : undefined);
    if (!WS.sys.isDC() && !WS.sys.view().domain) {
      const p = WS.store.machineDomain('security').policy;
      for (const [k, f] of Object.entries(ACCOUNT_MAP)) if (S(k) !== undefined) p[f] = S(k);
      WS.store.changed('security');
    }
    const userRights = preserveUnspecified
      ? clonePolicyState(WS.store.machineDomain('security').userRights || {}) : {};
    for (const [key, setting] of Object.entries(rs.settings)) {
      const definition = CAT.get('computer', key);
      if (definition && definition.inf && definition.inf[0] === 'Privilege Rights'
        && Array.isArray(setting.value)) {
        // Privilege Rights stores account names in the editor model but the
        // applied LSA policy is SID-based. Resolve names at processing time so
        // nested group membership is evaluated against the token's actual SIDs.
        userRights[key] = setting.value.map(value => {
          const raw = String(value || '').replace(/^\*/, '');
          const resolved = resolvePrincipal(raw);
          return resolved ? '*' + resolved.sid : String(value);
        });
      }
    }
    WS.store.machineDomain('security').userRights = userRights;
    WS.store.changed('security');
    const previousAuditPolicy = clonePolicyState(WS.store.machineDomain('events').auditPolicy || {});
    const auditPolicy = preserveUnspecified
      ? clonePolicyState(WS.store.machineDomain('events').auditPolicy || {}) : {};
    for (const [key, setting] of Object.entries(rs.settings)) {
      const definition = CAT.get('computer', key);
      if (definition && definition.kind === 'audit' && definition.inf?.[0] === 'Event Audit') {
        auditPolicy[key] = Number(setting.value) & 3;
      }
    }
    WS.store.machineDomain('events').auditPolicy = auditPolicy;
    WS.store.changed('events');
    if (JSON.stringify(previousAuditPolicy) !== JSON.stringify(auditPolicy)
      && Object.prototype.hasOwnProperty.call(auditPolicy, 'AuditPolicyChange')) {
      WS.evt.audit(4719, 'Audit Policy Change', 'The system audit policy was changed.', [
        ['Audit Policy', Object.entries(auditPolicy).map(([name, value]) => [name, value])]
      ]);
    }
    // event logs
    for (const log of ['Application', 'Security', 'System']) {
      const props = {};
      if (S('MaxSize_' + log) !== undefined) props.maxKB = Math.max(64, Math.ceil(S('MaxSize_' + log) / 64) * 64);
      if (S('Retention_' + log) !== undefined) props.retention = { 0: 'overwrite', 1: 'overwrite', 2: 'manual' }[S('Retention_' + log)];
      const ms = S('EventLogMaxSize_' + log);
      if (ms && ms.state === 'Enabled') props.maxKB = Math.min(4194240, Math.max(64, Math.ceil(ms.options.MaxSize / 64) * 64));
      const rt = S('EventLogRetention_' + log);
      if (rt) props.retention = rt.state === 'Enabled' ? 'manual' : 'overwrite';
      if (Object.keys(props).length) WS.evt.setLogProps(log, props);
    }
    // system services (startup type only, as the Security CSE does)
    for (const [k, v] of Object.entries(rs.settings)) if (/^svc:/.test(k)) { const svc = WS.svc.get(k.slice(4)); if (svc && svc.startup.split(' ')[0] !== v.value) WS.svc.setStartup(svc.name, v.value); }
    // Remote Desktop
    const rdp = S('fDenyTSConnections'), nla = S('UserAuthentication');
    if (rdp || nla) {
      const on = rdp ? rdp.state === 'Enabled' : WS.sys.view().rdpEnabled;
      const n = nla ? nla.state === 'Enabled' : WS.sys.view().rdpNla;
      if (on !== WS.sys.view().rdpEnabled || n !== WS.sys.view().rdpNla) WS.sys.setRemoteDesktop(on, n);
    }
    // Windows Defender Firewall profiles
    for (const [prof, names] of [['DomainProfile', ['Domain']], ['StandardProfile', ['Private', 'Public']]]) {
      const v = S('EnableFirewall_' + prof);
      if (v && WS.fw) for (const n of names) if (WS.fw.profile(n).enabled !== (v.state === 'Enabled')) WS.fw.setProfile(n, { enabled: v.state === 'Enabled' });
    }
    if (Object.keys(rs.settings).some(k => { const d = CAT.get('computer', k) || definition('computer', k); return d && d.group === 'security'; })) {
      WS.evt.write('Application', { id: 1704, source: 'SceCli', message: 'Security policy in the Group policy objects has been applied successfully.' });
    }
  }

  function applyLocalPolicy(side) {
    const policy = local();
    const applied = WS.store.machineDomain('gp').applied;
    const settings = Object.fromEntries(Object.entries(policy[side]).map(([key, value]) => [
      key, { value, gpo: 'local', gpoName: policy.name }
    ]));
    const sid = WS.session?.principalSid;
    if (!WS.sys.view().domain) {
      const entry = { id: 'local', name: policy.name, som: 'Local', local: true };
      const hasSettings = Object.keys(settings).length > 0;
      const record = {
        time: now(), name: side === 'computer' ? WS.sys.name : WS.session?.user,
        applied: hasSettings ? [entry] : [],
        filtered: hasSettings ? [] : [{ ...entry, reason: 'Not Applied (Empty)' }],
        settings, registry: [], groups: []
      };
      if (side === 'computer') {
        // Local policy edits one setting at a time; unspecified user
        // rights (including lab-seeded assignments) must survive.
        applyComputer(record, true);
        applied.computer = record;
      } else if (sid) {
        ensureHostedUserRecords(applied)[sid] = record;
        applied.user = record;
      }
      WS.store.changed('gp', 'gpresult');
      return { ok: true, applied: record.applied.length };
    }
    WS.store.changed('gp');
    return { ok: false, reason: 'domain-policy-processing-required' };
  }

  /** The last processing results in the shape rsop() returns (what Group Policy Results and gpresult report), or nulls. */
  function loggedRsop() {
    {
      const ap = WS.store.machineDomain('gp').applied;
      const userSid = WS.session?.principalSid;
      const expand = (snap, side) => snap ? {
        ...snap, side, target: null,
        applied: snap.applied.map(entry => ({ ...entry, somPath: entry.som })),
        filtered: snap.filtered.map(entry => ({ ...entry, somPath: entry.som }))
      } : null;
      return { computer: expand(ap.computer, 'computer'), user: expand(userSid ? ap.users?.[userSid] : null, 'user') };
    }
  }
  /** The value the last policy processing applied for a setting (undefined if none). */
  function effective(side, key) {
    const a = WS.store.machineDomain('gp').applied[side];
    const e = a && a.settings[key];
    return e ? e.value : undefined;
  }
  const policyEnabled = (side, key) => { const v = effective(side, key); return !!(v && v.state === 'Enabled'); };
  /** Shortcut for the shell and the tools: the applied (or null) value of a policy option, e.g. option('user', 'DisableCMD', 'DisableCMD'). */
  const policyOption = (side, key, opt) => { const v = effective(side, key); return v && v.state === 'Enabled' ? v.options[opt] : null; };

  /* background refresh: every 5 minutes on a DC (or the GPO's interval); 90 minutes elsewhere */
  setInterval(() => {
    if (policyEnabled('computer', 'DisableBkGndGroupPolicy')) return;
    const a = WS.store.machineDomain('gp').applied.computer;
    const dcMin = policyOption('computer', 'GroupPolicyRefreshTimeDC', 'GroupPolicyRefreshTimeDC');
    const minutes = WS.sys.isDC() ? (dcMin != null ? dcMin : 5) : (policyOption('computer', 'GroupPolicyRefreshTime', 'GroupPolicyRefreshTime') || 90);
    if (a && Date.now() - new Date(a.time).getTime() < Math.max(1, minutes) * 60000) return;
    {
      if (WS.directory?.refreshPolicies) WS.directory.refreshPolicies({ target: WS.session?.loggedIn ? 'both' : 'computer' })
        .catch(error => console.error('Hosted Group Policy background refresh failed', error));
      return;
    }
  }, 60000);
  WS.sys.on('boot', () => {
    {
      if (WS.directory?.refreshPolicies) WS.directory.refreshPolicies({ target: 'computer' })
        .catch(error => console.error('Hosted computer Group Policy processing failed at boot', error));
      return;
    }
  });

  WS.gpo = { local, isLocal, definition, setSetting, display, loggedRsop,
    applyLocalPolicy, applyResultantPolicy, activateUserPolicy, effective, policyEnabled, policyOption };
})();
