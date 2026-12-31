/* Environment model: WS.env. Persistent User/Machine variables live in
 * the registry (HKCU\Environment and HKLM\...\Session Manager\Environment);
 * each process/session holds its own copied environment block. Building a
 * logon environment applies Machine then User (User wins, except Path,
 * which is Machine + ';' + User), expanding REG_EXPAND_SZ references.
 * Changing persistent config never mutates an existing session block;
 * child shells receive a copy of the parent block. */
(function () {
  'use strict';
  const WS = window.WS;
  const MACHINE_KEY = 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment';
  const clone = v => JSON.parse(JSON.stringify(v));
  const keyOf = (env, name) => Object.keys(env).find(k => k.toLowerCase() === String(name).toLowerCase());
  const audit = [];
  let seeded = false, publishing = false;

  function identityUser(identity) {
    const id = identity || WS.session || {};
    return id.principalName || id.user || 'Administrator';
  }
  function identitySid(identity) {
    const id = identity || WS.session || {};
    if (id.principalSid) return id.principalSid;
    const u = WS.sam && WS.sam.user ? WS.sam.user(identityUser(identity)) : null;
    return u ? u.sid : null;
  }
  function userKey(identity) {
    const sid = identitySid(identity);
    return sid ? 'HKU\\' + sid + '\\Environment' : 'HKCU\\Environment';
  }
  function ensureSeed() {
    if (seeded || !WS.registry) return;
    try {
      const machineDefaults = [
        ['ComSpec', 'REG_EXPAND_SZ', '%SystemRoot%\\system32\\cmd.exe'],
        ['DriverData', 'REG_SZ', 'C:\\Windows\\System32\\Drivers\\DriverData'],
        ['OS', 'REG_SZ', 'Windows_NT'],
        ['Path', 'REG_EXPAND_SZ', '%SystemRoot%\\system32;%SystemRoot%;%SystemRoot%\\System32\\Wbem;%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\;%SystemRoot%\\System32\\OpenSSH\\'],
        ['PATHEXT', 'REG_SZ', '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC'],
        ['PROCESSOR_ARCHITECTURE', 'REG_SZ', 'AMD64'],
        ['PROCESSOR_IDENTIFIER', 'REG_SZ', 'Intel64 Family 6 Model 154 Stepping 3, GenuineIntel'],
        ['PROCESSOR_LEVEL', 'REG_SZ', '6'],
        ['PROCESSOR_REVISION', 'REG_SZ', '9a03'],
        ['ProgramData', 'REG_SZ', 'C:\\ProgramData'],
        ['ProgramFiles', 'REG_EXPAND_SZ', '%SystemDrive%\\Program Files'],
        ['ProgramFiles(x86)', 'REG_EXPAND_SZ', '%SystemDrive%\\Program Files (x86)'],
        ['ProgramW6432', 'REG_EXPAND_SZ', '%SystemDrive%\\Program Files'],
        ['PSModulePath', 'REG_EXPAND_SZ', '%ProgramFiles%\\WindowsPowerShell\\Modules;%SystemRoot%\\system32\\WindowsPowerShell\\v1.0\\Modules'],
        ['SystemDrive', 'REG_SZ', 'C:'],
        ['SystemRoot', 'REG_SZ', 'C:\\Windows'],
        ['TEMP', 'REG_EXPAND_SZ', '%SystemRoot%\\TEMP'],
        ['TMP', 'REG_EXPAND_SZ', '%SystemRoot%\\TEMP'],
        ['windir', 'REG_EXPAND_SZ', '%SystemRoot%'],
        ['NUMBER_OF_PROCESSORS', 'REG_SZ', '4']
      ];
      for (const [name, type, data] of machineDefaults)
        if (!WS.registry.getValue(MACHINE_KEY, name, { system: true })) WS.registry.setValue(MACHINE_KEY, name, type, data, { system: true });
      // Default per-user variables (real profile defaults).
      if (WS.sam && WS.sam.user) {
        for (const name of ['labadmin', 'alice', 'bob']) {
          const u = WS.sam.user(name);
          if (!u) continue;
          const uk = 'HKU\\' + u.sid + '\\Environment';
          if (!WS.registry.getValue(uk, 'TEMP', { system: true }))
            WS.registry.setValue(uk, 'TEMP', 'REG_EXPAND_SZ', '%USERPROFILE%\\AppData\\Local\\Temp', { system: true });
          if (!WS.registry.getValue(uk, 'TMP', { system: true }))
            WS.registry.setValue(uk, 'TMP', 'REG_EXPAND_SZ', '%USERPROFILE%\\AppData\\Local\\Temp', { system: true });
          if (!WS.registry.getValue(uk, 'Path', { system: true }))
            WS.registry.setValue(uk, 'Path', 'REG_EXPAND_SZ', '%USERPROFILE%\\AppData\\Local\\Microsoft\\WindowsApps', { system: true });
        }
      }
      // Lab 10 fixture: alice user variables + teaching key. Audit tag and
      // AuditA-first order are instance state read by the checker.
      if (WS.context && WS.context.labId === 'windows-environment') {
        const alice = WS.sam && WS.sam.user ? WS.sam.user('alice') : null;
        if (!alice) return; // SAM not ready; retry on next access
        {
          const uk = 'HKU\\' + alice.sid + '\\Environment';
          const curPath = WS.registry.getValue(uk, 'Path', { system: true });
          if (!curPath || !String(curPath.data).includes('WinLab-Env'))
            WS.registry.setValue(uk, 'Path', 'REG_EXPAND_SZ',
              (curPath ? String(curPath.data).replace(/;$/, '') + ';' : '%USERPROFILE%\\AppData\\Local\\Microsoft\\WindowsApps;')
              + 'C:\\WinLab-Env\\AuditA;C:\\WinLab-Env\\AuditB', { system: true });
          if (!WS.registry.getValue(uk, 'TEMP', { system: true }))
            WS.registry.setValue(uk, 'TEMP', 'REG_EXPAND_SZ', '%USERPROFILE%\\AppData\\Local\\Temp', { system: true });
          if (!WS.registry.getValue(uk, 'TMP', { system: true }))
            WS.registry.setValue(uk, 'TMP', 'REG_EXPAND_SZ', '%USERPROFILE%\\AppData\\Local\\Temp', { system: true });
          if (!WS.registry.getValue(uk, 'WINLAB_AUDIT_TAG', { system: true }))
            WS.registry.setValue(uk, 'WINLAB_AUDIT_TAG', 'REG_SZ', 'Audit-2026', { system: true });
          WS.registry.setValue('HKU\\' + alice.sid + '\\Software\\WinLab\\Env',
            'ReportDirectory', 'REG_EXPAND_SZ', '%USERPROFILE%\\Reports', { system: true });
        }
      }
      seeded = true;
    } catch (e) { seeded = false; }
  }
  function persistent(scope, identity) {
    ensureSeed();
    if (!WS.registry) return {};
    const path = scope === 'Machine' ? MACHINE_KEY : userKey(identity);
    const out = {};
    try {
      for (const v of WS.registry.listValues(path, { system: true })) out[v.name] = { type: v.type, data: v.data };
    } catch (e) { /* key absent */ }
    return out;
  }
  function expand(str, env) {
    return String(str).replace(/%([^%]+)%/g, (m, k) => {
      const key = keyOf(env, k);
      return key ? env[key] : m;
    });
  }
  function build(identity) {
    ensureSeed();
    const user = identityUser(identity);
    const env = {};
    const set = (name, value) => {
      const old = keyOf(env, name);
      if (old && old !== name) delete env[old];
      env[name] = String(value);
    };
    // Dynamic logon variables first so REG_EXPAND_SZ can reference them.
    set('ALLUSERSPROFILE', 'C:\\ProgramData');
    set('APPDATA', 'C:\\Users\\' + user + '\\AppData\\Roaming');
    set('CommonProgramFiles', 'C:\\Program Files\\Common Files');
    set('CommonProgramFiles(x86)', 'C:\\Program Files (x86)\\Common Files');
    set('CommonProgramW6432', 'C:\\Program Files\\Common Files');
    set('COMPUTERNAME', WS.sys.name);
    set('HOMEDRIVE', 'C:');
    set('HOMEPATH', '\\Users\\' + user);
    set('LOCALAPPDATA', 'C:\\Users\\' + user + '\\AppData\\Local');
    set('LOGONSERVER', '\\\\' + WS.sys.name);
    set('OneDrive', 'C:\\Users\\' + user + '\\OneDrive');
    set('PUBLIC', 'C:\\Users\\Public');
    set('SESSIONNAME', 'Console');
    set('SystemDrive', 'C:');
    set('SystemRoot', 'C:\\Windows');
    set('USERDOMAIN', WS.sys.isDC() ? WS.sys.netbiosDomain() : WS.sys.name);
    const domain = WS.sys.view().domain;
    if (domain) set('USERDNSDOMAIN', domain.toUpperCase());
    set('USERNAME', user);
    set('USERPROFILE', 'C:\\Users\\' + user);
    const apply = (values, isUser) => {
      for (const [name, v] of Object.entries(values)) {
        const raw = String(v.data == null ? '' : v.data);
        const value = v.type === 'REG_EXPAND_SZ' ? expand(raw, env) : raw;
        if (isUser && name.toLowerCase() === 'path') {
          const oldKey = keyOf(env, 'Path');
          const old = oldKey ? env[oldKey] : '';
          set('Path', old ? old.replace(/;$/, '') + ';' + value : value);
        } else set(name, value);
      }
    };
    apply(persistent('Machine', identity), false);
    apply(persistent('User', identity), true);
    // Dynamic identity values are not persistent config.
    set('COMPUTERNAME', WS.sys.name);
    set('USERNAME', user);
    set('USERPROFILE', 'C:\\Users\\' + user);
    publish();
    return env;
  }
  function getPersistent(name, scope, identity) {
    const values = persistent(scope, identity);
    const key = keyOf(values, name);
    return key ? String(values[key].data) : null;
  }
  function setPersistent(name, value, scope, identity, opts = {}) {
    ensureSeed();
    const path = scope === 'Machine' ? MACHINE_KEY : userKey(identity);
    const userOpts = opts.system ? { system: true } : { user: true };
    let ok = true, error = null;
    const write = () => {
      if (value == null) WS.registry.deleteValue(path, name, userOpts);
      else {
        const type = /%[^%]+%/.test(String(value)) || name.toLowerCase() === 'path'
          ? 'REG_EXPAND_SZ' : 'REG_SZ';
        WS.registry.setValue(path, name, type, String(value), userOpts);
      }
    };
    try {
      // Registry access checks follow the calling process token: a GUI
      // launched as alice writes alice's hive with alice's token.
      // withIdentity is async; capture the synchronous write error here.
      let writeError = null;
      const guarded = () => { try { write(); } catch (e) { writeError = e; } };
      if (identity && WS.fs.withIdentity) WS.fs.withIdentity(identity, guarded);
      else guarded();
      if (writeError) throw writeError;
    } catch (e) { ok = false; error = e; }
    record({ action: value == null ? 'delete-persistent' : 'set-persistent', scope, name, value, ok,
      source: opts.source || 'api', identity });
    publish();
    if (!ok) throw error;
    return true;
  }
  function record(entry) {
    const identity = entry.identity || WS.session || {};
    audit.push({
      time: new Date().toISOString(), action: entry.action, scope: entry.scope || 'Process',
      name: entry.name || null, value: entry.value == null ? null : String(entry.value),
      ok: entry.ok !== false, source: entry.source || null,
      principalSid: identity.principalSid || identitySid(identity),
      principalName: identity.principalName || identity.user || null,
      pid: entry.pid || null, parentPid: entry.parentPid || null,
      detail: entry.detail || null
    });
    if (audit.length > 400) audit.splice(0, audit.length - 400);
    publish();
  }
  function publish() {
    if (publishing) return;
    publishing = true;
    try {
      if (!WS.context || WS.context.labId !== 'windows-environment') return;
      const machine = WS.kvm && WS.kvm.machine();
      if (!machine) return;
      ensureSeed();
      const sidOf = n => { const u = WS.sam && WS.sam.user ? WS.sam.user(n) : null; return u ? u.sid : null; };
      const aliceId = { user: 'alice', principalName: 'alice', principalSid: sidOf('alice') };
      const bobId = { user: 'bob', principalName: 'bob', principalSid: sidOf('bob') };
      const secOf = p => {
        try { const s = WS.fs.getSecurity(p); return { owner: s.owner, aces: (s.aces || []).map(a => ({ sid: a.sid, type: a.type, rights: a.rights })) }; }
        catch (e) { return null; }
      };
      const fileText = p => { try { return WS.fs.readFile(p); } catch (e) { return null; } };
      machine.setVolatile('lab.environment', {
        audit: clone(audit),
        aliceSid: sidOf('alice'), bobSid: sidOf('bob'), labadminSid: sidOf('labadmin'),
        aliceUser: persistent('User', aliceId), bobUser: persistent('User', bobId),
        machine: persistent('Machine', aliceId),
        aliceBuilt: build(aliceId),
        reportDirectory: (() => {
          try { return WS.registry.getValue('HKU\\' + sidOf('alice') + '\\Software\\WinLab\\Env', 'ReportDirectory', { system: true }); }
          catch (e) { return null; }
        })(),
        files: {
          toolsA: fileText('C:\\WinLab-Env\\ToolsA\\winlab-report.cmd'),
          toolsB: fileText('C:\\WinLab-Env\\ToolsB\\winlab-report.cmd'),
          auditA: fileText('C:\\WinLab-Env\\AuditA\\winlab-check.cmd'),
          auditB: fileText('C:\\WinLab-Env\\AuditB\\winlab-check.cmd'),
          reportFiles: !!WS.fs.stat('C:\\WinLab-Env\\Report Files'),
          work: !!WS.fs.stat('C:\\WinLab-Env\\Work')
        },
        acl: {
          toolsA: secOf('C:\\WinLab-Env\\ToolsA'), auditA: secOf('C:\\WinLab-Env\\AuditA'),
          auditB: secOf('C:\\WinLab-Env\\AuditB'), system32: secOf('C:\\Windows\\System32')
        }
      });
    } catch (e) { /* checker snapshot best-effort */ }
    publishing = false;
  }
  WS.env = Object.freeze({
    build, persistent, getPersistent, setPersistent, expand, record, publish,
    machineKey: MACHINE_KEY, audit: () => clone(audit)
  });
})();
