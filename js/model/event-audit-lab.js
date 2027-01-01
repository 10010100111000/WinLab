/* Event Viewer / audit-policy engine (Lab 31 windows-event-viewer,
 * Lab 32 windows-audit-policy). One shared event store (WS.evt) backs
 * Event Viewer, Get-WinEvent, wevtutil and eventcreate; one GUID-keyed
 * advanced audit policy backs auditpol and the audit generation in
 * events.js / fs.js (Logon subcategory gates 4624/4625, File System
 * subcategory + object SACL gates 4656/4663). This module adds the
 * missing tools (eventcreate, wevtutil, auditpol /category|/backup|
 * /restore), completes Get-WinEvent (-FilterXPath, -Path, EndTime,
 * channel access control), emits 4719 on audit-policy change through
 * auditpol, seeds the two labs, and publishes operation evidence as
 * lab.eventViewer / lab.auditPolicy for the host checkers. Evidence
 * records what actually ran, as whom, and which event records it
 * produced (or that the policy in force produced none); seeded
 * history is listed separately and never counts as student work.
 * Load after js/term/ps-cmdlets-core.js (needs WS.term.defineNative
 * and WS.ps.cmdlet). */
(function () {
  'use strict';
  const WS = window.WS;
  const LABS = ['windows-event-viewer', 'windows-audit-policy',
    'windows-logon-audit', 'windows-process-audit',
    'windows-powershell-logging'];
  const LAB33 = 'windows-logon-audit';
  const LAB34 = 'windows-process-audit';
  const LAB35 = 'windows-powershell-logging';
  const labId = () => (WS.context && WS.context.labId) || null;
  const isLab = () => LABS.includes(labId());
  const lc = s => String(s == null ? '' : s).toLowerCase();
  const same = (a, b) => lc(a) === lc(b) && !!a;

  /* ---- correct/complete the subcategory table (GUID-keyed) ----
   * events.js shipped Audit Policy Change as 0CCE922D (that is not
   * its GUID; Lab 32 uses {0CCE922F-...}) and lacked Special Logon,
   * which Lab 32 Task 2 names. Fix in place so auditpol, secpol and
   * the generation gates share one table; migrate any mode stored
   * under the old GUID. */
  const GUID = {
    logon: '0CCE9215-69AE-11D9-BED3-505054503030',
    logoff: '0CCE9216-69AE-11D9-BED3-505054503030',
    specialLogon: '0CCE921B-69AE-11D9-BED3-505054503030',
    fileSystem: '0CCE921D-69AE-11D9-BED3-505054503030',
    auditPolicyChange: '0CCE922F-69AE-11D9-BED3-505054503030',
    otherLogonLogoff: '0CCE921C-69AE-11D9-BED3-505054503030',
    credentialValidation: '0CCE923F-69AE-11D9-BED3-505054503030',
    processCreation: '0CCE922B-69AE-11D9-BED3-505054503030',
    processTermination: '0CCE922C-69AE-11D9-BED3-505054503030'
  };
  (function fixSubcategories() {
    const subs = WS.evt.AUDIT_SUBCATEGORIES;
    const fix = (name, guid) => {
      const sub = subs.find(s => s.name === name);
      if (sub && sub.guid !== guid) {
        try {
          const ev = WS.store.machineDomain('events');
          const cfg = ev.auditSubcategories || {};
          if (Object.prototype.hasOwnProperty.call(cfg, sub.guid)
            && !Object.prototype.hasOwnProperty.call(cfg, guid)) {
            cfg[guid] = cfg[sub.guid]; delete cfg[sub.guid];
            ev.auditSubcategories = cfg;
          }
        } catch (e) { /* state not loaded yet; GUID fix still applies */ }
        sub.guid = guid;
      }
    };
    fix('Audit Policy Change', GUID.auditPolicyChange);
    fix('Authentication Policy Change', '0CCE9230-69AE-11D9-BED3-505054503030');
    if (!subs.some(s => s.name === 'Special Logon')) {
      const i = subs.findIndex(s => s.name === 'Logoff');
      subs.splice(i + 1, 0, { guid: GUID.specialLogon, name: 'Special Logon',
        category: 'Logon/Logoff', legacy: 'AuditLogonEvents' });
    }
  })();
  const modeOf = key => WS.evt.auditSubcategoryMode(key);
  const settingText = mode => mode === 3 ? 'Success and Failure'
    : mode === 1 ? 'Success' : mode === 2 ? 'Failure' : 'No Auditing';

  /* ---- identity / channel access ---- */
  function tokenFacts(identity) {
    const id = identity || WS.session || {};
    let token = null;
    try { token = WS.sec && WS.sec.accessToken ? WS.sec.accessToken(id) : null; } catch (e) { /* no token */ }
    const sids = (token && token.tokenSids) || id.tokenSids || [];
    const denyOnly = (token && token.denyOnlySids) || [];
    return {
      principalName: id.principalName || id.user || null,
      principalSid: id.principalSid || (token && token.principalSid) || null,
      isElevated: !!(token ? token.isElevated
        : id.uac && id.uac.currentToken && id.uac.currentToken.isElevated),
      tokenSids: sids, denyOnlySids: denyOnly
    };
  }
  const enabledSid = (facts, sid) => facts.tokenSids.some(s => same(s, sid))
    && !facts.denyOnlySids.some(s => same(s, sid));
  /** Security channel ACL: elevated Administrators / Event Log Readers
   *  (S-1-5-32-573) / SYSTEM. A filtered admin token does not read it. */
  function canReadLog(identity, log) {
    if (!same(log, 'Security')) return true;
    const f = tokenFacts(identity);
    return same(f.principalSid, 'S-1-5-18')
      || (f.isElevated && enabledSid(f, 'S-1-5-32-544'))
      || enabledSid(f, 'S-1-5-32-573');
  }
  const isElevatedAdmin = identity => {
    const f = tokenFacts(identity);
    return same(f.principalSid, 'S-1-5-18')
      || (f.isElevated && enabledSid(f, 'S-1-5-32-544'));
  };

  /* ---- evidence ---- */
  const audit = [];
  let seq = 0, seeding = false, fixtureActor = false, publishing = false, syncingPolicy = false;
  const generatedDuring = []; // records written by the current operation
  function record(action, detail, ok, identity, extra) {
    if (!isLab() || seeding) return null;
    const facts = tokenFacts(identity);
    const entry = { id: ++seq, action, detail: detail || null, ok: !!ok,
      at: WS.sys.instant().toISOString(), ...facts,
      elevated: facts.isElevated, ...(extra || {}) };
    audit.push(entry);
    if (audit.length > 900) audit.splice(0, audit.length - 900);
    if (labId() === LAB34 || labId() === LAB35) persistAudit();
    publish();
    return entry;
  }
  const plainEvent = log => e => ({ log, record: e.record, id: e.id, level: e.level,
    source: e.source, time: e.time, message: e.message, task: e.task,
    user: e.user, computer: e.computer, data: e.data || null,
    processId: e.processId == null ? null : e.processId });
  function fixtureDescriptor(path) {
    try {
      const read = () => WS.fs.getSecurity(path, null, { audit: true, quiet: true });
      const sec = WS.sec.systemIdentity && WS.fs.withIdentitySync
        ? WS.fs.withIdentitySync(WS.sec.systemIdentity(), read) : read();
      return { owner: sec.owner, protected: !!sec.protected,
        aces: sec.aces || [], sacl: sec.sacl || [] };
    } catch (e) { return null; }
  }
  function snapshot() {
    const events = {};
    for (const log of ['Application', 'System', 'Security', 'Setup', 'Windows PowerShell'])
      events[log] = (WS.evt.list(log) || []).map(plainEvent(log)).reverse();
    let seededRecords = [];
    try { seededRecords = WS.store.machineDomain('events').eventAuditSeededRecords || []; }
    catch (e) { /* not loaded */ }
    return {
      labId: labId(), audit: audit.slice(-900), events,
      policies: WS.evt.AUDIT_SUBCATEGORIES.map(s => ({ guid: s.guid, name: s.name,
        category: s.category, mode: modeOf(s.guid) })),
      logProps: WS.evt.logNames().map(n => WS.evt.logProps(n)).filter(Boolean)
        .map(p => ({ name: p.name, enabled: p.enabled, entries: p.entries,
          maxKB: p.maxKB, retention: p.retention, logMode: p.logMode, path: p.path })),
      customViews: WS.evt.customViews(),
      users: WS.sam && WS.sam.users ? WS.sam.users().map(u => ({ name: u.name, sid: u.sid })) : [],
      files: labId() === 'windows-audit-policy' ? {
        report: fixtureDescriptor('C:\\WinLab\\Audit\\report.txt'),
        scratch: fixtureDescriptor('C:\\WinLab\\Audit\\scratch.txt'),
        investigation: fixtureDescriptor('C:\\WinLab\\Audit\\investigation.txt')
      } : {},
      seededRecords
    };
  }
  function publish() {
    if (!isLab() || publishing) return;
    publishing = true;
    try {
      ensureSeed();
      wrapAppsLaunch();
      hookPowerShell();
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine();
      if (!m) return;
      if (labId() === LAB34) {
        if (!seeding && stateFor(LAB34).original)
          sampleProcessPolicy(fixtureActor ? 'fixture' : 'student');
        m.setVolatile('lab.processAudit', processAuditSnapshot());
      } else if (labId() === LAB35) {
        if (!seeding && stateFor(LAB35).original)
          samplePsPolicy(fixtureActor ? 'fixture' : 'student');
        m.setVolatile('lab.psLogging', psLoggingSnapshot());
      } else if (labId() !== LAB33) {
        const snap = snapshot();
        m.setVolatile('lab.eventViewer', snap);
        m.setVolatile('lab.auditPolicy', snap);
      }
    } catch (e) { /* checker snapshot best-effort */ }
    finally { publishing = false; }
  }

  /* ---- seeding (once per machine state, SERVER01 only) ---- */
  function ensureSeed() {
    if (!isLab() || seeding || !WS.sys || WS.sys.name !== 'SERVER01') return;
    if (labId() === LAB34 || labId() === LAB35) { ensureSeed34_35(); return; }
    if (labId() === LAB33) return; // lab-fixtures seeds Lab 33
    let ev;
    try { ev = WS.store.machineDomain('events'); } catch (e) { return; }
    if (ev.eventAuditLabSeeded === labId()) return;
    seeding = true;
    try {
      const seeded = [];
      const at = minutesAgo => new Date(WS.sys.instant().getTime() - minutesAgo * 60000).toISOString();
      if (labId() === 'windows-event-viewer') {
        WS.evt.setAuditSubcategory(GUID.logon, 3);
        const seed = (log, id, source, level, message, minutesAgo) => {
          const e = origWrite(log, { id, source, level, message, time: at(minutesAgo) });
          if (e) seeded.push(e.record);
        };
        // Same Id 100 from another provider, a misleading message that
        // mentions the Lab 31 marker, an Error-level record, a Service
        // Control Manager record, and a marker outside the 2h window.
        seed('Application', 100, 'WinLab-Inventory', 'Information',
          'Inventory scan completed for SERVER01.', 30);
        seed('Application', 100, 'WinLab-Inventory', 'Information',
          'Inventory note copied from ticket: WinLab Lab31 marker was mentioned by the operator.', 25);
        seed('Application', 101, 'WinLab-Inventory', 'Error',
          'Inventory scan failed to read one asset record.', 20);
        seed('System', 7036, 'Service Control Manager', 'Information',
          'The WinLab Report service entered the running state.', 15);
        seed('Application', 100, 'WinLab-L31', 'Information',
          'WinLab Lab31 historical marker', 180);
      } else {
        // Initial effective policy: logon success+failure audited,
        // file-system and audit-policy-change auditing off, so the
        // student turns each on deliberately (Tasks 3/5/7).
        WS.evt.setAuditSubcategory(GUID.logon, 3);
        WS.evt.setAuditSubcategory(GUID.fileSystem, 0);
        WS.evt.setAuditSubcategory(GUID.auditPolicyChange, 0);
        const users = WS.sam && WS.sam.users ? WS.sam.users() : [];
        const alice = users.find(u => lc(u.name) === 'alice');
        const admin = users.find(u => lc(u.name) === 'labadmin');
        if (!alice || !admin) return; // SAM not resolved yet; retry later
        const ace = (sid, rights) => ({ sid, type: 'allow', rights,
          oi: false, ci: false, inherited: false });
        const reportAces = [ace('S-1-5-32-544', 'F'), ace('S-1-5-18', 'F'),
          ace(alice.sid, 'RD,RC')];
        WS.fs.withIdentitySync(WS.sec.systemIdentity(), () => {
          WS.fs.mkdir('C:\\WinLab', null, { existOk: true });
          WS.fs.mkdir('C:\\WinLab\\Audit', null, { existOk: true });
          const files = {
            'report.txt': 'WinLab Lab 32 audit report.\r\nAlice may read this file; she may not write it.\r\n',
            'scratch.txt': 'Scratch file for administrator edits.\r\n',
            'investigation.txt': 'WinLab Lab 32 investigation report.\r\nAlice read this file; check why no audit event was recorded.\r\n'
          };
          for (const [name, text] of Object.entries(files)) {
            const path = 'C:\\WinLab\\Audit\\' + name;
            if (!WS.fs.exists(path)) WS.fs.writeFile(path, text);
          }
          // report/investigation: Alice read-only, no audit ACE yet.
          // The investigation file stays without one until Task 9.
          for (const name of ['report.txt', 'investigation.txt'])
            WS.fs.setSecurity('C:\\WinLab\\Audit\\' + name, null,
              { owner: admin.sid, protected: true, aces: reportAces,
                saclProtected: true, sacl: [] });
          WS.fs.setSecurity('C:\\WinLab\\Audit\\scratch.txt', null,
            { owner: admin.sid, protected: true,
              aces: [ace('S-1-5-32-544', 'F'), ace('S-1-5-18', 'F')],
              saclProtected: true, sacl: [] });
          WS.fs.setSecurity('C:\\WinLab\\Audit', null,
            { owner: admin.sid, protected: true,
              aces: [{ sid: 'S-1-5-32-544', type: 'allow', rights: 'F', oi: true, ci: true, inherited: false },
                { sid: 'S-1-5-18', type: 'allow', rights: 'F', oi: true, ci: true, inherited: false },
                { sid: 'S-1-5-32-545', type: 'allow', rights: 'RX', oi: true, ci: true, inherited: false }],
              saclProtected: true, sacl: [] });
        });
      }
      ev.eventAuditLabSeeded = labId();
      ev.eventAuditSeededRecords = seeded;
      WS.store.changed('events');
    } catch (e) { /* retry on next publish */ } finally { seeding = false; }
  }

  /* ================================================================
   * Lab 34 (process audit) / Lab 35 (PowerShell logging) shared state.
   * The registry policy keys are the student-visible authority; the
   * local GPO effective values are synced into them when gpedit or
   * gpupdate changes them, and direct registry edits are sampled as
   * student changes. Every distinct effective policy is appended to
   * a timeline (actor fixture/student/system) so the host checkers
   * can verify that each 4688/4103/4104 was produced under the
   * policy in force at its timestamp. Original policy is sampled
   * before any fixture activity and restored by the fixture, so
   * Task 10 compares against the true pre-lab state (including
   * "not configured", which is distinct from explicitly disabled).
   * ================================================================ */
  const PS_OPERATIONAL = 'Microsoft-Windows-PowerShell/Operational';
  const PS_CLASSIC = 'Windows PowerShell';
  const REG_AUDIT = 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit';
  const REG_PS = 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell';
  const invocations = [];
  const scriptBlocks = [];
  const transcripts = [];
  const sessionRegistry = new Map();
  let invSeq = 0, blockSeq = 0, auditLoaded = false;

  function labState() {
    const ev = WS.store.machineDomain('events');
    if (!ev.eventAuditLabState) ev.eventAuditLabState = {};
    return ev.eventAuditLabState;
  }
  function stateFor(id) {
    const all = labState();
    if (!all[id]) all[id] = { original: null, timeline: [], seeded: false };
    return all[id];
  }
  function loadPersistedAudit() {
    if (auditLoaded || !isLab()) return;
    auditLoaded = true;
    try {
      const st = stateFor(labId());
      if (Array.isArray(st.audit) && st.audit.length && !audit.length) {
        audit.push(...st.audit);
        seq = Math.max(seq, ...st.audit.map(a => a.id || 0));
      }
      if (labId() === LAB35) {
        if (Array.isArray(st.invocations)) invocations.push(...st.invocations);
        if (Array.isArray(st.scriptBlocks)) scriptBlocks.push(...st.scriptBlocks);
        if (Array.isArray(st.transcripts)) transcripts.push(...st.transcripts);
        invSeq = invocations.length; blockSeq = scriptBlocks.length;
      }
    } catch (e) { /* state not ready */ }
  }
  function persistAudit() {
    try {
      const st = stateFor(labId());
      st.audit = audit.slice(-900);
      if (labId() === LAB35) {
        st.invocations = invocations.slice(-600);
        st.scriptBlocks = scriptBlocks.slice(-300);
        st.transcripts = transcripts.slice(-20);
      }
      WS.store.changed('events');
    } catch (e) { /* best-effort */ }
  }

  const regGet = (path, name) => {
    try {
      const v = WS.registry.getValue(path, name, { system: true });
      return v ? v.data : undefined;
    } catch (e) { return undefined; }
  };
  const regSet = (path, name, type, data) => {
    try { WS.registry.createKey(path, { system: true }); } catch (e) { /* exists */ }
    WS.registry.setValue(path, name, type, data, { system: true });
  };
  const regDel = (path, name) => {
    try { WS.registry.deleteValue(path, name, { system: true }); } catch (e) { /* absent */ }
  };
  const regList = path => {
    try { return WS.registry.listValues(path, { system: true }) || []; }
    catch (e) { return []; }
  };

  function readProcessPolicy() {
    const cmd = regGet(REG_AUDIT, 'ProcessCreationIncludeCmdLine_Enabled');
    return {
      processCreation: modeOf(GUID.processCreation),
      processTermination: modeOf(GUID.processTermination),
      includeCmdLine: cmd === undefined ? null : Number(cmd) === 1
    };
  }
  function readPsPolicy() {
    const mod = regGet(REG_PS + '\\ModuleLogging', 'EnableModuleLogging');
    const sb = regGet(REG_PS + '\\ScriptBlockLogging', 'EnableScriptBlockLogging');
    const tr = regGet(REG_PS + '\\Transcription', 'EnableTranscripting');
    let moduleNames = [];
    if (mod !== undefined) {
      moduleNames = regList(REG_PS + '\\ModuleLogging\\ModuleNames')
        .map(v => String(v.name || v.data || '').trim()).filter(Boolean);
      const flat = regGet(REG_PS + '\\ModuleLogging', 'ModuleNames');
      if (!moduleNames.length && flat !== undefined)
        moduleNames = String(flat).split(/[;,\r\n]+/).map(x => x.trim()).filter(Boolean);
    }
    return {
      moduleLogging: mod === undefined ? null
        : { enabled: Number(mod) === 1, moduleNames },
      scriptBlockLogging: sb === undefined ? null : {
        enabled: Number(sb) === 1,
        invocationLogging: Number(regGet(REG_PS + '\\ScriptBlockLogging',
          'EnableScriptBlockInvocationLogging') || 0) === 1
      },
      transcription: tr === undefined ? null : {
        enabled: Number(tr) === 1,
        outputDirectory: String(regGet(REG_PS + '\\Transcription',
          'OutputDirectory') || ''),
        invocationHeader: Number(regGet(REG_PS + '\\Transcription',
          'EnableInvocationHeader') || 0) === 1
      }
    };
  }
  const policyJson = p => JSON.stringify(p);
  function sampleProcessPolicy(actor, force) {
    if (labId() !== LAB34) return;
    const st = stateFor(LAB34);
    const policy = readProcessPolicy();
    const last = st.timeline[st.timeline.length - 1];
    if (!force && last && policyJson({ processCreation: last.processCreation,
      processTermination: last.processTermination,
      includeCmdLine: last.includeCmdLine }) === policyJson(policy)) return;
    st.timeline.push({ at: WS.sys.instant().toISOString(),
      seq: st.timeline.length + 1, actor, ...policy });
    persistAudit();
  }
  function samplePsPolicy(actor, force) {
    if (labId() !== LAB35) return;
    const st = stateFor(LAB35);
    const policy = readPsPolicy();
    const last = st.timeline[st.timeline.length - 1];
    if (!force && last && policyJson(last.policy) === policyJson(policy)) return;
    st.timeline.push({ at: WS.sys.instant().toISOString(),
      seq: st.timeline.length + 1, actor, policy });
    persistAudit();
  }

  /* GPO effective -> registry. Only the four Lab 34/35 policies;
   * Not Configured removes the registry value (back to unconfigured),
   * Disabled writes 0, Enabled writes 1 plus its options. */
  let lastGpoSync = '';
  function syncGpoToRegistry(actor) {
    if (labId() !== LAB34 && labId() !== LAB35) return;
    if (!WS.gpo || !WS.gpo.effective) return;
    const eff = key => WS.gpo.effective('computer', key);
    const keys = ['ProcessCreationIncludeCmdLine_Enabled', 'EnableModuleLogging',
      'EnableScriptBlockLogging', 'EnableTranscripting'];
    const current = policyJson(keys.map(k => eff(k) || null));
    if (current === lastGpoSync && actor !== 'force') return;
    lastGpoSync = current;
    syncingPolicy = true;
    try {
      const apply = (key, write) => {
        const v = eff(key);
        if (v === undefined || v === null) write(null, {});
        else write(v.state === 'Enabled', v.options || {});
      };
      apply('ProcessCreationIncludeCmdLine_Enabled', on => {
        if (on === null) regDel(REG_AUDIT, 'ProcessCreationIncludeCmdLine_Enabled');
        else regSet(REG_AUDIT, 'ProcessCreationIncludeCmdLine_Enabled',
          'REG_DWORD', on ? 1 : 0);
      });
      apply('EnableModuleLogging', (on, options) => {
        const key = REG_PS + '\\ModuleLogging';
        if (on === null) {
          regDel(key, 'EnableModuleLogging');
          for (const v of regList(key + '\\ModuleNames'))
            regDel(key + '\\ModuleNames', v.name);
        } else {
          regSet(key, 'EnableModuleLogging', 'REG_DWORD', on ? 1 : 0);
          for (const v of regList(key + '\\ModuleNames'))
            regDel(key + '\\ModuleNames', v.name);
          for (const name of (options.ModuleNames || []))
            regSet(key + '\\ModuleNames', name, 'REG_SZ', name);
        }
      });
      apply('EnableScriptBlockLogging', (on, options) => {
        const key = REG_PS + '\\ScriptBlockLogging';
        if (on === null) {
          regDel(key, 'EnableScriptBlockLogging');
          regDel(key, 'EnableScriptBlockInvocationLogging');
        } else {
          regSet(key, 'EnableScriptBlockLogging', 'REG_DWORD', on ? 1 : 0);
          regSet(key, 'EnableScriptBlockInvocationLogging', 'REG_DWORD',
            options.EnableScriptBlockInvocationLogging ? 1 : 0);
        }
      });
      apply('EnableTranscripting', (on, options) => {
        const key = REG_PS + '\\Transcription';
        if (on === null) {
          regDel(key, 'EnableTranscripting');
          regDel(key, 'OutputDirectory');
          regDel(key, 'EnableInvocationHeader');
        } else {
          regSet(key, 'EnableTranscripting', 'REG_DWORD', on ? 1 : 0);
          regSet(key, 'OutputDirectory', 'REG_SZ',
            String(options.OutputDirectory || ''));
          regSet(key, 'EnableInvocationHeader', 'REG_DWORD',
            options.EnableInvocationHeader ? 1 : 0);
        }
      });
    } catch (e) { /* registry not ready; retry on next sync */ }
    finally { syncingPolicy = false; }
    if (labId() === LAB34) sampleProcessPolicy(actor === 'force' ? 'student' : actor);
    if (labId() === LAB35) samplePsPolicy(actor === 'force' ? 'student' : actor);
  }
  function restorePsPolicy(original) {
    syncingPolicy = true;
    try {
      const m = original.moduleLogging, s = original.scriptBlockLogging,
        t = original.transcription;
      if (!m) {
        regDel(REG_PS + '\\ModuleLogging', 'EnableModuleLogging');
        for (const v of regList(REG_PS + '\\ModuleLogging\\ModuleNames'))
          regDel(REG_PS + '\\ModuleLogging\\ModuleNames', v.name);
      } else {
        regSet(REG_PS + '\\ModuleLogging', 'EnableModuleLogging',
          'REG_DWORD', m.enabled ? 1 : 0);
        for (const v of regList(REG_PS + '\\ModuleLogging\\ModuleNames'))
          regDel(REG_PS + '\\ModuleLogging\\ModuleNames', v.name);
        for (const name of m.moduleNames)
          regSet(REG_PS + '\\ModuleLogging\\ModuleNames', name, 'REG_SZ', name);
      }
      if (!s) {
        regDel(REG_PS + '\\ScriptBlockLogging', 'EnableScriptBlockLogging');
        regDel(REG_PS + '\\ScriptBlockLogging', 'EnableScriptBlockInvocationLogging');
      } else {
        regSet(REG_PS + '\\ScriptBlockLogging', 'EnableScriptBlockLogging',
          'REG_DWORD', s.enabled ? 1 : 0);
        regSet(REG_PS + '\\ScriptBlockLogging',
          'EnableScriptBlockInvocationLogging', 'REG_DWORD',
          s.invocationLogging ? 1 : 0);
      }
      if (!t) {
        regDel(REG_PS + '\\Transcription', 'EnableTranscripting');
        regDel(REG_PS + '\\Transcription', 'OutputDirectory');
        regDel(REG_PS + '\\Transcription', 'EnableInvocationHeader');
      } else {
        regSet(REG_PS + '\\Transcription', 'EnableTranscripting',
          'REG_DWORD', t.enabled ? 1 : 0);
        regSet(REG_PS + '\\Transcription', 'OutputDirectory', 'REG_SZ',
          t.outputDirectory || '');
        regSet(REG_PS + '\\Transcription', 'EnableInvocationHeader',
          'REG_DWORD', t.invocationHeader ? 1 : 0);
      }
    } finally { syncingPolicy = false; }
  }

  const readFileSystem = path => {
    try {
      const read = () => WS.fs.readFile(path);
      return WS.sec.systemIdentity && WS.fs.withIdentitySync
        ? WS.fs.withIdentitySync(WS.sec.systemIdentity(), read) : read();
    } catch (e) { return null; }
  };
  function plainProcesses() {
    let live = [];
    try { live = WS.proc.list() || []; } catch (e) { /* not ready */ }
    const plain = p => ({
      pid: p.pid, ppid: p.ppid == null ? null : p.ppid, image: p.image,
      path: p.path || null, cmdLine: p.cmdLine || null, user: p.user || null,
      started: p.started ? new Date(p.started).toISOString() : null,
      exited: p.exited || null, exitCode: p.exitCode == null ? null : p.exitCode,
      fixture: !!p.fixture,
      token: p.token ? {
        principalSid: p.token.principalSid || null,
        principalName: p.token.principalName || null,
        integrityLevel: p.token.integrityLevel || null,
        integritySid: p.token.integritySid || null,
        isElevated: !!p.token.isElevated,
        elevationType: p.token.elevationType || null,
        authenticationId: p.token.authenticationId || null
      } : null
    });
    let history = [];
    try {
      const snap = WS.kvm.machine().getVolatile('lab.processes');
      if (snap && Array.isArray(snap.history)) history = snap.history;
    } catch (e) { /* no snapshot yet */ }
    return { processes: live.map(plain), history: history.slice(-200) };
  }
  function processAuditSnapshot() {
    loadPersistedAudit();
    const st = stateFor(LAB34);
    const events = (WS.evt.list('Security') || [])
      .filter(e => [4688, 4689, 4624, 4634].includes(e.id))
      .map(plainEvent('Security'));
    const { processes, history } = plainProcesses();
    return {
      audit: audit.slice(-900),
      policy: { ...readProcessPolicy(), original: st.original },
      policyTimeline: st.timeline.slice(),
      events, processes, history,
      files: {
        'C:\\WinLab\\audit-before.csv': readFileSystem('C:\\WinLab\\audit-before.csv'),
        'C:\\WinLab\\L34\\evidence.txt': readFileSystem('C:\\WinLab\\L34\\evidence.txt')
      },
      securityLogCleared: (WS.evt.list('Security') || []).some(e => e.id === 1102)
        || audit.some(a => a.action === 'log-clear' && a.log === 'Security')
    };
  }
  function psLoggingSnapshot() {
    loadPersistedAudit();
    const st = stateFor(LAB35);
    const pick = (log, ids) => (WS.evt.list(log) || [])
      .filter(e => ids.includes(e.id)).map(plainEvent(log));
    const events = [
      ...pick(PS_OPERATIONAL, [4103, 4104, 4105, 4106]),
      ...pick(PS_CLASSIC, [400, 403]),
      ...pick('Security', [4688])
    ].sort((a, b) => a.time.localeCompare(b.time) || a.record - b.record);
    const channels = [PS_OPERATIONAL, PS_CLASSIC].map(name => {
      const p = WS.evt.logProps(name) || {};
      return { logName: name, isEnabled: !!p.enabled,
        recordCount: p.entries || 0,
        maximumSizeInBytes: (p.maxKB || 0) * 1024,
        isClassic: !!p.classic };
    });
    const { processes, history } = plainProcesses();
    const sessionHistory = [...sessionRegistry.values()]
      .map(s => ({ processId: s.processId, principalName: s.principalName,
        entries: s.entries.slice() }));
    const alicePath = psReadLinePath('alice');
    const aliceEntries = readFileSystem(alicePath);
    return {
      audit: audit.slice(-900),
      policy: { ...readPsPolicy(), original: st.original },
      policyTimeline: st.timeline.slice(),
      channels, events,
      invocations: invocations.slice(-600),
      scriptBlocks: scriptBlocks.slice(-300),
      transcripts: transcripts.map(t => ({ ...t })),
      activeTranscript: transcripts.some(t => !t.stopped),
      processes, history, sessionHistory,
      psReadLine: { available: true, historySavePath: alicePath,
        entries: aliceEntries ? aliceEntries.split(/\r?\n/).filter(Boolean) : [] },
      files: {
        'C:\\WinLab\\L35\\evidence.txt': readFileSystem('C:\\WinLab\\L35\\evidence.txt')
      }
    };
  }
  const psReadLinePath = user =>
    `C:\\Users\\${user}\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt`;

  /* ---- Lab 34 / 35 fixtures: real activity, then restore ---- */
  function fixtureIdentity(name, variant) {
    try { return WS.sec.samLogonIdentity(name, variant); }
    catch (e) { return null; }
  }
  function spawnFixture(image, cmdLine, identity) {
    return WS.proc.spawn({ image, cmdLine, identity, fixture: true,
      parentPid: null });
  }
  function ensureSeed34_35() {
    const id = labId();
    const st = stateFor(id);
    if (st.seeded || seeding) return;
    const users = WS.sam && WS.sam.users ? WS.sam.users() : [];
    if (!users.some(u => lc(u.name) === 'alice')
      || !users.some(u => lc(u.name) === 'labadmin')) return; // SAM not ready
    seeding = true;
    (async () => {
      try {
        loadPersistedAudit();
        syncGpoToRegistry('system');
        if (id === LAB34) await seedProcessAudit(st);
        else await seedPsLogging(st);
        st.seeded = true;
        persistAudit();
      } catch (e) { /* retry on next publish; original stays sampled */ }
      finally { seeding = false; fixtureActor = false; publish(); }
    })();
  }
  function mkdirSystem(path) {
    WS.fs.withIdentitySync(WS.sec.systemIdentity(), () => {
      WS.fs.mkdir(path, null, { existOk: true });
    });
  }
  function writeSystem(path, text) {
    WS.fs.withIdentitySync(WS.sec.systemIdentity(), () => {
      if (!WS.fs.exists(path)) WS.fs.writeFile(path, text);
    });
  }
  async function seedProcessAudit(st) {
    if (!st.original) {
      st.original = readProcessPolicy();
      sampleProcessPolicy('system', true);
    }
    mkdirSystem('C:\\WinLab');
    mkdirSystem('C:\\WinLab\\L34');
    const alice = fixtureIdentity('alice');
    const elevated = fixtureIdentity('labadmin', 'Elevated');
    fixtureActor = true;
    WS.evt.setAuditSubcategory(GUID.processCreation, 1);
    WS.evt.setAuditSubcategory(GUID.processTermination, 1);
    syncingPolicy = true;
    regSet(REG_AUDIT, 'ProcessCreationIncludeCmdLine_Enabled', 'REG_DWORD', 1);
    syncingPolicy = false;
    sampleProcessPolicy('fixture');
    const run = (identity, marker) => {
      const child = spawnFixture('cmd.exe',
        `cmd.exe /d /c "echo ${marker}"`, identity);
      if (child) WS.proc.exitSpawn(child.pid);
    };
    run(alice, 'Report-A');
    run(elevated, 'Report-B');
    syncingPolicy = true;
    regSet(REG_AUDIT, 'ProcessCreationIncludeCmdLine_Enabled', 'REG_DWORD', 0);
    syncingPolicy = false;
    sampleProcessPolicy('fixture');
    run(alice, 'Report-C');
    // Restore the pre-lab policy exactly (unconfigured stays unconfigured).
    WS.evt.setAuditSubcategory(GUID.processCreation,
      st.original.processCreation);
    WS.evt.setAuditSubcategory(GUID.processTermination,
      st.original.processTermination);
    syncingPolicy = true;
    if (st.original.includeCmdLine === null)
      regDel(REG_AUDIT, 'ProcessCreationIncludeCmdLine_Enabled');
    else regSet(REG_AUDIT, 'ProcessCreationIncludeCmdLine_Enabled',
      'REG_DWORD', st.original.includeCmdLine ? 1 : 0);
    syncingPolicy = false;
    sampleProcessPolicy('fixture');
    fixtureActor = false;
  }
  async function seedPsLogging(st) {
    if (!st.original) {
      st.original = readPsPolicy();
      samplePsPolicy('system', true);
    }
    mkdirSystem('C:\\WinLab');
    mkdirSystem('C:\\WinLab\\L35');
    mkdirSystem('C:\\WinLab\\L35\\Output');
    const filler = Array.from({ length: 24 }, (_, i) =>
      `# WinLab long report line ${i + 1}: inventory section padding for script-block segmentation.`).join('\r\n');
    writeSystem('C:\\WinLab\\L35\\long-report.ps1',
      `# Long report script (WinLab-L35-LONG)\r\n${filler}\r\nWrite-Output 'WinLab-L35-LONG'\r\n`);
    writeSystem('C:\\WinLab\\L35\\report.ps1',
      "# Report script\r\nGet-Date\r\nWrite-Output 'WinLab-L35-B'\r\n");
    writeSystem('C:\\WinLab\\L35\\report-c.ps1',
      "# Report C script\r\nWrite-Output 'WinLab-L35-C'\r\n");
    const alice = fixtureIdentity('alice');
    const priorProcess = readProcessPolicy();
    fixtureActor = true;
    WS.evt.setAuditSubcategory(GUID.processCreation, 1);
    syncingPolicy = true;
    regSet(REG_AUDIT, 'ProcessCreationIncludeCmdLine_Enabled', 'REG_DWORD', 1);
    regSet(REG_PS + '\\ModuleLogging', 'EnableModuleLogging', 'REG_DWORD', 1);
    regSet(REG_PS + '\\ModuleLogging\\ModuleNames',
      'Microsoft.PowerShell.Utility', 'REG_SZ', 'Microsoft.PowerShell.Utility');
    regSet(REG_PS + '\\ScriptBlockLogging', 'EnableScriptBlockLogging',
      'REG_DWORD', 1);
    regSet(REG_PS + '\\ScriptBlockLogging',
      'EnableScriptBlockInvocationLogging', 'REG_DWORD', 0);
    syncingPolicy = false;
    samplePsPolicy('fixture');
    const host = async (cmdLine, run) => {
      const child = spawnFixture('powershell.exe', cmdLine, alice);
      const session = new WS.ps.Session({
        console: new WS.term.TextConsole({ inputs: [] }),
        cwd: 'C:\\WinLab\\L35', identity: alice });
      if (child) session.pid = child.pid;
      try { await run(session); }
      finally { if (child) WS.proc.exitSpawn(child.pid); }
    };
    await host('powershell.exe', async session => {
      await session.execute("Write-Output 'WinLab-L35-A'");
      await session.execute('Get-Date');
    });
    await host('powershell.exe -File C:\\WinLab\\L35\\report.ps1',
      async session => {
        await WS.fs.withIdentity(alice, () =>
          session.runScript('C:\\WinLab\\L35\\report.ps1', [], session.scope));
      });
    syncingPolicy = true;
    regSet(REG_PS + '\\ScriptBlockLogging', 'EnableScriptBlockLogging',
      'REG_DWORD', 0);
    syncingPolicy = false;
    samplePsPolicy('fixture');
    await host('powershell.exe -File C:\\WinLab\\L35\\report-c.ps1',
      async session => {
        await WS.fs.withIdentity(alice, () =>
          session.runScript('C:\\WinLab\\L35\\report-c.ps1', [], session.scope));
      });
    restorePsPolicy(st.original);
    samplePsPolicy('fixture');
    WS.evt.setAuditSubcategory(GUID.processCreation,
      priorProcess.processCreation);
    syncingPolicy = true;
    if (priorProcess.includeCmdLine === null)
      regDel(REG_AUDIT, 'ProcessCreationIncludeCmdLine_Enabled');
    else regSet(REG_AUDIT, 'ProcessCreationIncludeCmdLine_Enabled',
      'REG_DWORD', priorProcess.includeCmdLine ? 1 : 0);
    syncingPolicy = false;
    fixtureActor = false;
  }

  /* ---- PowerShell engine hooks (Lab 35) ---- */
  const sessionPid = session => session.pid || 4724;
  const sessionUser = session => {
    const id = session.identity || WS.session || {};
    return id.principalName || id.user || 'Administrator';
  };
  function paramText(value) {
    if (value == null) return '';
    if (Array.isArray(value)) return value.map(paramText).join(', ');
    if (typeof value === 'object') {
      if (value.__type === 'System.Security.SecureString')
        return 'System.Security.SecureString';
      try { return WS.ps.toStr(value); } catch (e) { return String(value); }
    }
    return String(value);
  }
  function onInvocation(session, def, params) {
    if (labId() !== LAB35 || !def || !def.name) return;
    const parameters = {};
    for (const [k, v] of Object.entries(params || {})) {
      if (['ErrorAction', 'WarningAction', 'Verbose', 'Debug', 'WhatIf',
        'Confirm', 'OutVariable', 'OutBuffer', 'PipelineVariable'].includes(k))
        continue;
      parameters[k] = paramText(v);
    }
    const inv = { id: ++invSeq, at: WS.sys.instant().toISOString(),
      command: def.name, module: def.module || '',
      principalName: sessionUser(session), processId: sessionPid(session),
      parameters, fixture: !!(fixtureActor || seeding) };
    invocations.push(inv);
    const policy = readPsPolicy();
    const m = policy.moduleLogging;
    if (m && m.enabled && m.moduleNames.some(n => n === '*'
      || lc(n) === lc(def.module))) {
      const payload = [`CommandInvocation(${def.name}): "${def.name}"`,
        ...Object.entries(parameters).map(([name, value]) =>
          `ParameterBinding(${def.name}): name="${name}"; value="${value}"`)].join('\n');
      const context = ['Severity = Informational', 'Host Name = ConsoleHost',
        `Host ID = ${session.__hostId || ''}`,
        `Runspace ID = ${session.__runspaceId || ''}`,
        `User = ${WS.sys.name}\\${inv.principalName}`,
        `Process ID = ${inv.processId}`].join('\n');
      origWrite(PS_OPERATIONAL, { id: 4103,
        source: 'Microsoft-Windows-PowerShell', level: 'Information',
        task: 'Executing Pipeline',
        message: `CommandInvocation(${def.name}): "${def.name}"\n${payload}`,
        data: { ContextInfo: context, Payload: payload },
        processId: inv.processId,
        user: `${WS.sys.name}\\${inv.principalName}` });
    }
    persistAudit();
  }
  function newGuid() {
    const hex = n => Array.from({ length: n },
      () => '0123456789abcdef'[Math.floor(Math.random() * 16)]).join('');
    return `${hex(8)}-${hex(4)}-4${hex(3)}-a${hex(3)}-${hex(12)}`;
  }
  function onScriptBlock(session, text, path) {
    if (labId() !== LAB35 || !text || !String(text).trim()) return null;
    const block = { scriptBlockId: newGuid(),
      at: WS.sys.instant().toISOString(), processId: sessionPid(session),
      principalName: sessionUser(session), text: String(text),
      path: path || '', fixture: !!(fixtureActor || seeding) };
    scriptBlocks.push(block);
    const policy = readPsPolicy();
    if (policy.scriptBlockLogging && policy.scriptBlockLogging.enabled) {
      const size = 500;
      const parts = [];
      for (let i = 0; i < block.text.length; i += size)
        parts.push(block.text.slice(i, i + size));
      if (!parts.length) parts.push('');
      parts.forEach((part, i) => {
        origWrite(PS_OPERATIONAL, { id: 4104,
          source: 'Microsoft-Windows-PowerShell', level: 'Information',
          task: 'Creating Scriptblock text',
          message: `Creating Scriptblock text (${i + 1} of ${parts.length}):\n${part}\n\nScriptBlock ID: ${block.scriptBlockId}\nPath: ${block.path}`,
          data: { MessageNumber: String(i + 1),
            MessageTotal: String(parts.length), ScriptBlockText: part,
            ScriptBlockId: block.scriptBlockId, Path: block.path },
          processId: block.processId,
          user: `${WS.sys.name}\\${block.principalName}` });
      });
    }
    persistAudit();
    // Invocation markers (4105/4106) are gated by the same sampled
    // policy: ScriptBlockLogging enabled AND its invocation-logging
    // option on. The caller writes 4105 before executing and 4106
    // when execution completes (finally, so a throwing block still
    // completes its pair).
    return { block, invocationLogging: !!(policy.scriptBlockLogging
      && policy.scriptBlockLogging.enabled
      && policy.scriptBlockLogging.invocationLogging) };
  }
  function writeScriptBlockInvocation(session, block, phase) {
    if (!session.__runspaceId) session.__runspaceId = newGuid();
    const start = phase === 'start';
    origWrite(PS_OPERATIONAL, { id: start ? 4105 : 4106,
      source: 'Microsoft-Windows-PowerShell', level: 'Verbose',
      task: start ? 'Starting Command' : 'Stopping Command',
      message: `${start ? 'Started' : 'Completed'} invocation of ScriptBlock ID: ${block.scriptBlockId}\nRunspace ID: ${session.__runspaceId}`,
      data: { ScriptBlockId: block.scriptBlockId,
        RunspaceId: session.__runspaceId },
      processId: block.processId,
      user: `${WS.sys.name}\\${block.principalName}` });
  }
  function classicEngineEvent(session, id) {
    if (labId() !== LAB35) return;
    const user = sessionUser(session);
    origWrite(PS_CLASSIC, { id, source: 'PowerShell', level: 'Information',
      message: id === 400
        ? 'Engine state is changed from None to Available.\n\nDetails:\n\tNewEngineState=Available\n\tPreviousEngineState=None'
        : 'Engine state is changed from Available to Stopped.\n\nDetails:\n\tNewEngineState=Stopped\n\tPreviousEngineState=Available',
      data: {}, processId: sessionPid(session),
      user: `${WS.sys.name}\\${user}` });
  }
  function psReadLineAppend(session, src) {
    if (labId() !== LAB35 || fixtureActor || seeding || !src.trim()) return;
    const user = sessionUser(session);
    const path = psReadLinePath(user);
    try {
      WS.fs.withIdentitySync(WS.sec.systemIdentity(), () => {
        WS.fs.mkdir(path.replace(/\\[^\\]*$/, ''), null, { existOk: true });
        WS.fs.writeFile(path, src.replace(/\r?\n/g, ' ') + '\r\n', null,
          { append: true });
      });
    } catch (e) { /* history file best-effort */ }
  }
  function transcriptAppend(session, text) {
    const t = session.__transcript;
    if (!t || !t.fact || t.fact.stopped) return;
    t.fact.content += text;
    try {
      WS.fs.withIdentitySync(WS.sec.systemIdentity(), () => {
        WS.fs.writeFile(t.fact.path, t.fact.content);
      });
    } catch (e) { /* file write best-effort; fact keeps content */ }
  }
  function startTranscript(session, path, opts) {
    const user = sessionUser(session);
    const now = WS.sys.instant();
    const header = [
      '**********************',
      'Windows PowerShell transcript start',
      `Start time: ${now.toISOString()}`,
      `Username: ${WS.sys.name}\\${user}`,
      `RunAs User: ${WS.sys.name}\\${user}`,
      'Configuration Name: ',
      `Machine: ${WS.sys.name} (Microsoft Windows NT 10.0.26100.0)`,
      'Host Application: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      `Process ID: ${sessionPid(session)}`,
      'PSVersion: 5.1.26100.1742',
      'PSEdition: Desktop',
      '**********************', ''
    ].join('\r\n');
    const existing = opts.append ? (readFileSystem(path) || '') : '';
    const fact = { path, principalName: user,
      processId: sessionPid(session), started: now.toISOString(),
      stopped: null, content: existing + header };
    transcripts.push(fact);
    session.__transcript = { fact };
    transcriptAppend(session, '');
    persistAudit();
    return fact;
  }
  let psHooked = false;
  function hookPowerShell() {
    if (psHooked || !WS.ps || !WS.ps.Session) return;
    psHooked = true;
    const P = WS.ps.Session.prototype;
    const origMakeCtx = P.makeCtx;
    P.makeCtx = function (def, params, o) {
      const ctx = origMakeCtx.call(this, def, params, o);
      try { onInvocation(this, def, params); } catch (e) { /* evidence */ }
      return ctx;
    };
    const origExecuteAs = P.executeAs;
    P.executeAs = async function (src, o = {}) {
      if (!this.__hostId) { this.__hostId = newGuid(); this.__runspaceId = newGuid(); }
      if (labId() === LAB35 && !this.__engineStarted) {
        this.__engineStarted = true;
        classicEngineEvent(this, 400);
      }
      const invocation = onScriptBlock(this, src, '');
      psReadLineAppend(this, src);
      if (this.__transcript && !this.__transcript.fact.stopped)
        transcriptAppend(this, `PS ${this.cwd}> ${src}\r\n`);
      else if (labId() === LAB35 && !fixtureActor && !seeding
        && !this.__autoTranscriptTried) {
        this.__autoTranscriptTried = true;
        const policy = readPsPolicy();
        if (policy.transcription && policy.transcription.enabled
          && policy.transcription.outputDirectory) {
          try {
            mkdirSystem(policy.transcription.outputDirectory);
            startTranscript(this,
              policy.transcription.outputDirectory.replace(/\\$/, '')
              + `\\PowerShell_transcript.${WS.sys.name}.${sessionPid(this)}.txt`,
              {});
          } catch (e) { /* auto-transcription best-effort */ }
        }
      }
      if (invocation && invocation.invocationLogging)
        writeScriptBlockInvocation(this, invocation.block, 'start');
      let result;
      try {
        result = await origExecuteAs.call(this, src, o);
      } finally {
        if (invocation && invocation.invocationLogging)
          writeScriptBlockInvocation(this, invocation.block, 'complete');
      }
      if (labId() === LAB35) {
        sessionRegistry.set(sessionPid(this), {
          processId: sessionPid(this), principalName: sessionUser(this),
          entries: (this.history || []).map(h => h.CommandLine) });
        publish();
      }
      return result;
    };
    const origRunScript = P.runScript;
    P.runScript = async function (path, args, scope) {
      let text = '';
      try { text = WS.fs.readFile(path); } catch (e) { /* orig reports */ }
      const invocation = onScriptBlock(this, text, path);
      if (invocation && invocation.invocationLogging)
        writeScriptBlockInvocation(this, invocation.block, 'start');
      try {
        return await origRunScript.call(this, path, args, scope);
      } finally {
        if (invocation && invocation.invocationLogging)
          writeScriptBlockInvocation(this, invocation.block, 'complete');
      }
    };
    const origWriteLine = P.write;
    P.write = function (text, style) {
      if (this.__transcript && !this.__transcript.fact.stopped)
        transcriptAppend(this, String(text == null ? '' : text));
      return origWriteLine.call(this, text, style);
    };
    const origExit = P.exit;
    P.exit = function (code) {
      if (this.__engineStarted && !this.__engineStopped) {
        this.__engineStopped = true;
        classicEngineEvent(this, 403);
      }
      return origExit.call(this, code);
    };
  }

  /* ---- wrappers: real operations become evidence ---- */
  const origWrite = WS.evt.write.bind(WS.evt);
  WS.evt.write = function (log, e) {
    const entry = origWrite(log, e);
    if (entry && !seeding && isLab()) {
      generatedDuring.push(entry.record);
      if (generatedDuring.length > 2000) generatedDuring.splice(0, 1000);
      record('event-written', log, true, null,
        { log, eventId: entry.id, source: entry.source, record: entry.record, level: entry.level });
    }
    return entry;
  };
  const origAudit = WS.evt.audit.bind(WS.evt);
  WS.evt.audit = function (id, task, text, fields, outcome, data, opts) {
    const before = { logon: modeOf(GUID.logon), fileSystem: modeOf(GUID.fileSystem) };
    const entry = origAudit(id, task, text, fields, outcome, data, opts);
    // evt.audit writes through the internal write(), bypassing the
    // WS.evt.write wrapper above, so register the record here too:
    // wrapFileOp binds an operation to the events it generated via
    // generatedDuring (Lab 32 file-read -> 4656/4663 evidence).
    if (entry && !seeding && isLab()) {
      generatedDuring.push(entry.record);
      if (generatedDuring.length > 2000) generatedDuring.splice(0, 1000);
    }
    if (!seeding) {
      const d = data || {};
      record('audit-attempt', String(id), !!entry, null, {
        eventId: Number(id), outcome: outcome || (Number(id) === 4625 ? 'failure' : 'success'),
        record: entry ? entry.record : null, policy: before,
        targetUserName: d.TargetUserName || null, subjectUserName: d.SubjectUserName || null,
        objectName: d.ObjectName || null, accessMask: d.AccessMask || null,
        logonType: d.LogonType || null, targetLogonId: d.TargetLogonId || null
      });
    }
    return entry;
  };
  const origClear = WS.evt.clear.bind(WS.evt);
  WS.evt.clear = function (log) {
    record('log-clear', log, true, null, { log });
    return origClear(log);
  };
  const origSaveView = WS.evt.saveCustomView.bind(WS.evt);
  WS.evt.saveCustomView = function (v) {
    const r = origSaveView(v);
    if (r && r.ok) record('custom-view-save', r.view.name, true, null,
      { name: r.view.name, filter: r.view.filter });
    return r;
  };
  const origRemoveView = WS.evt.removeCustomView.bind(WS.evt);
  WS.evt.removeCustomView = function (id) {
    const view = WS.evt.customViews().find(v => v.id === id);
    const r = origRemoveView(id);
    if (r && r.ok) record('custom-view-remove', view ? view.name : id, true, null,
      { name: view ? view.name : null });
    return r;
  };

  const isAuditFixture = path => /^C:\\WinLab\\Audit\\/i.test(String(path || ''))
    || /^C:\\WinLab\\Evidence\\/i.test(String(path || ''));
  function wrapFileOp(name, action) {
    const orig = WS.fs[name].bind(WS.fs);
    WS.fs[name] = function (path, cwd, opts) {
      if (!isLab() || seeding || !isAuditFixture(path)) return orig(path, cwd, opts);
      const identity = WS.fs.currentIdentity ? WS.fs.currentIdentity() : WS.session;
      const mark = generatedDuring.length;
      const policy = modeOf(GUID.fileSystem);
      try {
        const out = orig(path, cwd, opts);
        record(action, String(path), true, identity,
          { path: String(path), policy, events: generatedDuring.slice(mark) });
        return out;
      } catch (e) {
        record(action, String(path), false, identity,
          { path: String(path), policy, events: generatedDuring.slice(mark),
            code: e && e.code || null });
        throw e;
      }
    };
  }
  wrapFileOp('readFile', 'file-read');
  wrapFileOp('writeFile', 'file-write');
  const origSetSecurity = WS.fs.setSecurity.bind(WS.fs);
  WS.fs.setSecurity = function (path, cwd, next) {
    const out = origSetSecurity(path, cwd, next);
    if (isLab() && !seeding && isAuditFixture(path))
      record('security-edit', String(path), true,
        WS.fs.currentIdentity ? WS.fs.currentIdentity() : WS.session,
        { path: String(path),
          sacl: next && next.sacl ? next.sacl.map(a => ({ sid: a.sid, type: a.type, rights: a.rights })) : null });
    return out;
  };
  const origGetSecurity = WS.fs.getSecurity.bind(WS.fs);
  WS.fs.getSecurity = function (path, cwd, opts) {
    try {
      const out = origGetSecurity(path, cwd, opts);
      if (isLab() && !seeding && isAuditFixture(path) && opts && opts.audit && !opts.quiet)
        record('get-acl-audit', String(path), true,
          WS.fs.currentIdentity ? WS.fs.currentIdentity() : WS.session, { path: String(path) });
      return out;
    } catch (e) {
      if (isLab() && !seeding && isAuditFixture(path) && opts && opts.audit && !opts.quiet)
        record('get-acl-audit', String(path), false,
          WS.fs.currentIdentity ? WS.fs.currentIdentity() : WS.session, { path: String(path) });
      throw e;
    }
  };
  if (WS.term && WS.term.natives && WS.term.natives.runas) {
    const nat = WS.term.natives.runas, origRun = nat.run;
    nat.run = async function (argv, io) {
      const userArg = argv.find(a => lc(a).startsWith('/user:'));
      const target = userArg ? userArg.slice(6).split('\\').pop() : null;
      const code = await origRun(argv, io);
      record('runas', target, code === 0,
        (io.session && io.session.identity) || WS.session, { targetUserName: target });
      return code;
    };
  }
  let launchWrapped = false;
  function wrapAppsLaunch() {
    if (launchWrapped || !WS.apps || typeof WS.apps.launch !== 'function') return;
    launchWrapped = true;
    const orig = WS.apps.launch.bind(WS.apps);
    WS.apps.launch = function (appId, opts) {
      if (['eventvwr', 'secpol'].includes(lc(appId)))
        record(lc(appId) === 'eventvwr' ? 'eventvwr-open' : 'secpol-open',
          String(appId), true, (opts && opts.identity) || WS.session, {});
      return orig(appId, opts);
    };
  }

  /* ---- Lab 33/34/35 evidence mirrors and policy-change hooks ---- */
  if (WS.sys && WS.sys.recordQuery) {
    const origRecordQuery = WS.sys.recordQuery.bind(WS.sys);
    const MIRROR = ['whoami', 'hostname', 'reg-query', 'gpupdate',
      'get-command', 'get-module'];
    WS.sys.recordQuery = function (action, detail, identity, ok = true) {
      const result = origRecordQuery(action, detail, identity, ok);
      if (isLab() && MIRROR.includes(action)) {
        if (action === 'gpupdate') syncGpoToRegistry('student');
        record(action, detail, ok, identity, {});
      }
      return result;
    };
  }
  if (WS.gpo && WS.gpo.setSetting) {
    const origSetSetting = WS.gpo.setSetting.bind(WS.gpo);
    WS.gpo.setSetting = function (x, side, key, value, o) {
      const result = origSetSetting(x, side, key, value, o);
      if ((labId() === LAB34 || labId() === LAB35)
        && ['ProcessCreationIncludeCmdLine_Enabled', 'EnableModuleLogging',
          'EnableScriptBlockLogging', 'EnableTranscripting'].includes(key)) {
        lastGpoSync = '';
        syncGpoToRegistry(fixtureActor ? 'fixture' : 'student');
        publish();
      }
      return result;
    };
  }
  if (WS.registry) {
    const policyPath = path => /Policies\\(System\\Audit|Microsoft\\Windows\\PowerShell)/i
      .test(String(path || ''));
    for (const name of ['setValue', 'deleteValue', 'deleteKey', 'createKey']) {
      if (!WS.registry[name]) continue;
      const orig = WS.registry[name];
      try {
        WS.registry[name] = function (...args) {
          const result = orig.apply(WS.registry, args);
          if ((labId() === LAB34 || labId() === LAB35) && !syncingPolicy
            && policyPath(args[0])) {
            const actor = fixtureActor ? 'fixture' : 'student';
            if (labId() === LAB34) sampleProcessPolicy(actor);
            else samplePsPolicy(actor);
            publish();
          }
          return result;
        };
      } catch (e) { /* frozen registry API: publish sampling still applies */ }
    }
  }
  if (WS.ps && WS.ps.cmdlets) {
    const wrapCmdlet = (name, fn) => {
      const def = WS.ps.cmdlets[name];
      if (!def || def.__eventAuditWrapped) return;
      def.__eventAuditWrapped = true;
      const orig = def.process;
      def.process = function (ctx, p) { return fn(orig, this, ctx, p); };
    };
    wrapCmdlet('start-process', async (orig, self, ctx, p) => {
      const before = new Set((WS.proc.list() || []).map(x => x.pid));
      let error = null;
      try { await orig.call(self, ctx, p); } catch (e) { error = e; }
      const started = (WS.proc.list() || [])
        .filter(x => !before.has(x.pid)).pop();
      const outId = (ctx.outputs || []).map(o => o && o.Id)
        .find(id => Number.isFinite(id));
      record('start-process',
        [p.FilePath, ...(p.ArgumentList || [])].join(' '), !error,
        ctx.session.identity || WS.session,
        { pid: outId != null ? outId : started ? started.pid : null });
      if (error) throw error;
    });
    wrapCmdlet('get-history', (orig, self, ctx, p) => {
      const result = orig.call(self, ctx, p);
      record('get-history', p.Id ? p.Id.join(',') : null, true,
        ctx.session.identity || WS.session,
        { processId: sessionPid(ctx.session) });
      return result;
    });
    wrapCmdlet('get-module', (orig, self, ctx, p) => {
      const result = orig.call(self, ctx, p);
      const names = p.Name || [];
      if (names.some(n => /^psreadline$/i.test(n))
        && !(ctx.outputs || []).length) {
        ctx.out(WS.ps.psobj('System.Management.Automation.PSModuleInfo', {
          Name: 'PSReadLine', Version: '2.0.0', ModuleType: 'Script',
          Path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\Modules\\PSReadLine\\PSReadLine.psm1'
        }, { str: 'PSReadLine' }));
      }
      record('get-module', names.join(','), true,
        ctx.session.identity || WS.session,
        { processId: sessionPid(ctx.session) });
      return result;
    });
  }
  if (WS.ps && WS.ps.cmdlet && WS.ps.psobj) {
    const PS = WS.ps;
    if (!PS.cmdlets['start-transcript']) {
      PS.cmdlet({ name: 'Start-Transcript', module: 'Microsoft.PowerShell.Host',
        synopsis: 'Creates a record of all or part of a Windows PowerShell session to a text file.',
        params: { Path: { type: 'string', pos: 0 },
          LiteralPath: { type: 'string' }, OutputDirectory: { type: 'string' },
          Append: { type: 'switch' }, Force: { type: 'switch' },
          NoClobber: { type: 'switch' },
          IncludeInvocationHeader: { type: 'switch' },
          UseMinimalHeader: { type: 'switch' } },
        process(ctx, p) {
          const identity = ctx.session.identity || WS.session;
          const user = sessionUser(ctx.session);
          let path = p.Path || p.LiteralPath;
          if (!path) {
            const dir = p.OutputDirectory
              || `C:\\Users\\${user}\\Documents`;
            path = dir.replace(/\\$/, '')
              + `\\PowerShell_transcript.${WS.sys.name}.${sessionPid(ctx.session)}.txt`;
          }
          path = ctx.session.resolvePath(path);
          if (ctx.session.__transcript
            && !ctx.session.__transcript.fact.stopped) {
            record('start-transcript', path, false, identity,
              { processId: sessionPid(ctx.session) });
            ctx.error({ message: 'Transcription has already been started. Use the Stop-Transcript cmdlet to stop transcription.',
              category: 'InvalidOperation', target: path,
              exception: 'InvalidOperationException',
              id: 'TranscriptAlreadyStarted,Microsoft.PowerShell.Commands.StartTranscriptCommand' });
            return;
          }
          if (p.NoClobber && WS.fs.exists(path)) {
            record('start-transcript', path, false, identity,
              { processId: sessionPid(ctx.session) });
            ctx.error({ message: `File ${path} already exists and NoClobber was specified.`,
              category: 'ResourceExists', target: path,
              exception: 'IOException',
              id: 'NoClobber,Microsoft.PowerShell.Commands.StartTranscriptCommand' });
            return;
          }
          try {
            mkdirSystem(path.replace(/\\[^\\]*$/, ''));
            startTranscript(ctx.session, path, { append: !!p.Append });
          } catch (e) {
            record('start-transcript', path, false, identity,
              { processId: sessionPid(ctx.session) });
            ctx.error({ message: e.message || String(e),
              category: 'WriteError', target: path,
              exception: 'IOException',
              id: 'StartTranscriptFailed,Microsoft.PowerShell.Commands.StartTranscriptCommand' });
            return;
          }
          record('start-transcript', path, true, identity,
            { processId: sessionPid(ctx.session) });
          ctx.host(`Transcript started, output file is ${path}\n`);
          publish();
        } });
      PS.cmdlet({ name: 'Stop-Transcript', module: 'Microsoft.PowerShell.Host',
        synopsis: 'Stops a transcript.',
        params: {},
        process(ctx) {
          const identity = ctx.session.identity || WS.session;
          const t = ctx.session.__transcript;
          if (!t || t.fact.stopped) {
            record('stop-transcript', null, false, identity,
              { processId: sessionPid(ctx.session) });
            ctx.error({ message: 'An error occurred stopping transcription: The host is not currently transcribing.',
              category: 'InvalidOperation', target: '',
              exception: 'InvalidOperationException',
              id: 'TranscriptNotStarted,Microsoft.PowerShell.Commands.StopTranscriptCommand' });
            return;
          }
          t.fact.stopped = WS.sys.instant().toISOString();
          transcriptAppend(ctx.session,
            `**********************\r\nWindows PowerShell transcript end\r\nEnd time: ${t.fact.stopped}\r\n**********************\r\n`);
          record('stop-transcript', t.fact.path, true, identity,
            { processId: sessionPid(ctx.session) });
          ctx.host(`Transcript stopped, output file is ${t.fact.path}\n`);
          persistAudit();
          publish();
        } });
      PS.cmdlet({ name: 'Get-PSReadLineOption', module: 'PSReadLine',
        synopsis: 'Gets the current PSReadLine options.',
        params: {},
        process(ctx) {
          const user = sessionUser(ctx.session);
          record('get-psreadlineoption', psReadLinePath(user), true,
            ctx.session.identity || WS.session,
            { processId: sessionPid(ctx.session) });
          ctx.out(PS.psobj('Microsoft.PowerShell.PSConsoleReadLineOptions', {
            EditMode: 'Windows', HistorySavePath: psReadLinePath(user),
            HistorySaveStyle: 'SaveIncrementally', MaximumHistoryCount: 4096,
            BellStyle: 'Audible', CompletionQueryItems: 100,
            HistorySearchCursorMovesToEnd: false, ShowToolTips: true
          }, { str: 'Microsoft.PowerShell.PSConsoleReadLineOptions' }));
        } });
      PS.cmdlet({ name: 'Get-MpComputerStatus', module: 'Defender',
        synopsis: 'Retrieves the status of antimalware software on the computer.',
        params: {},
        process(ctx) {
          const running = !!(WS.svc && WS.svc.isRunning
            && WS.svc.isRunning('WinDefend'));
          record('get-mpcomputerstatus', running ? 'WinDefend running'
            : 'WinDefend not running', true,
            ctx.session.identity || WS.session,
            { processId: sessionPid(ctx.session) });
          ctx.out(PS.psobj('Microsoft.Management.Infrastructure.CimInstance#MSFT_MpComputerStatus', {
            AMServiceEnabled: running, AntivirusEnabled: running,
            RealTimeProtectionEnabled: running,
            BehaviorMonitorEnabled: running, IoavProtectionEnabled: running,
            NISEnabled: running, OnAccessProtectionEnabled: running,
            AntivirusSignatureVersion: '1.403.0.0',
            AMEngineVersion: '1.1.24090.11', ComputerID: WS.sys.name,
            FullScanAge: 4294967295, QuickScanAge: 0
          }, { str: 'MSFT_MpComputerStatus' }));
        } });
    }
  }

  /* ---- XPath subset (wevtutil /q, Get-WinEvent -FilterXPath) ----
   * Supported: *[System[cond and/or cond] and EventData[Data[@Name='K']='V']]
   * with Provider[@Name='X'], EventID=n, Level=n,
   * TimeCreated[@SystemTime>='ISO'] (also <=, >, <), Keywords bit test
   * is NOT supported. Anything else is an explicit error, never a
   * silently ignored filter (Lab 31 developer appendix). */
  function parseXPath(xpath) {
    const src = String(xpath || '').trim();
    const fail = () => { throw new Error('Unsupported XPath query: ' + src); };
    const tokens = [];
    let i = 0;
    while (i < src.length) {
      const ch = src[i];
      if (/\s/.test(ch)) { i++; continue; }
      if ('[]()*@'.includes(ch)) { tokens.push({ t: ch }); i++; continue; }
      if (ch === "'" || ch === '"') {
        const end = src.indexOf(ch, i + 1);
        if (end < 0) fail();
        tokens.push({ t: 'str', v: src.slice(i + 1, end) });
        i = end + 1; continue;
      }
      const op = src.slice(i).match(/^(>=|<=|!=|=|>|<)/);
      if (op) { tokens.push({ t: 'op', v: op[1] }); i += op[1].length; continue; }
      const word = src.slice(i).match(/^[A-Za-z_][A-Za-z0-9_.-]*/);
      if (word) { tokens.push({ t: 'word', v: word[0] }); i += word[0].length; continue; }
      const num = src.slice(i).match(/^\d+/);
      if (num) { tokens.push({ t: 'num', v: Number(num[0]) }); i += num[0].length; continue; }
      fail();
    }
    let pos = 0;
    const peek = () => tokens[pos];
    const next = () => tokens[pos++];
    const expect = t => { const tok = next(); if (!tok || tok.t !== t) fail(); return tok; };
    const isWord = (tok, w) => tok && tok.t === 'word' && lc(tok.v) === w;
    function parseOr(ctx) {
      let left = parseAnd(ctx);
      while (isWord(peek(), 'or')) {
        next();
        const right = parseAnd(ctx);
        const l = left;
        left = e => l(e) || right(e);
      }
      return left;
    }
    function parseAnd(ctx) {
      let left = parseUnary(ctx);
      while (isWord(peek(), 'and')) {
        next();
        const right = parseUnary(ctx);
        const l = left;
        left = e => l(e) && right(e);
      }
      return left;
    }
    function parseUnary(ctx) {
      const tok = peek();
      if (!tok) fail();
      if (tok.t === '(') {
        next();
        const inner = parseOr(ctx);
        expect(')');
        return inner;
      }
      if (isWord(tok, 'system') || isWord(tok, 'eventdata')) {
        const groupCtx = lc(tok.v);
        next(); expect('[');
        const inner = parseOr(groupCtx);
        expect(']');
        return inner;
      }
      return parsePredicate(ctx);
    }
    function compare(actual, op, expected) {
      switch (op) {
        case '=': return actual === expected;
        case '!=': return actual !== expected;
        case '>': return actual > expected;
        case '<': return actual < expected;
        case '>=': return actual >= expected;
        case '<=': return actual <= expected;
        default: return fail();
      }
    }
    function parsePredicate(ctx) {
      const nameTok = next();
      if (!nameTok || nameTok.t !== 'word') fail();
      const name = nameTok.v;
      if (same(name, 'Provider')) {
        expect('['); expect('@');
        const attr = next();
        if (!isWord(attr, 'name')) fail();
        const op = next(); if (!op || op.t !== 'op') fail();
        const val = next(); if (!val || val.t !== 'str') fail();
        expect(']');
        return e => compare(lc(e.source), op.v, lc(val.v));
      }
      if (same(name, 'TimeCreated')) {
        expect('['); expect('@');
        const attr = next();
        if (!isWord(attr, 'systemtime')) fail();
        const op = next(); if (!op || op.t !== 'op') fail();
        const val = next(); if (!val || val.t !== 'str') fail();
        expect(']');
        const t = new Date(val.v).getTime();
        if (!Number.isFinite(t)) fail();
        return e => compare(new Date(e.time).getTime(), op.v, t);
      }
      if (same(name, 'Data')) {
        expect('['); expect('@');
        const attr = next();
        if (!isWord(attr, 'name')) fail();
        const eq = next(); if (!eq || eq.t !== 'op' || eq.v !== '=') fail();
        const keyTok = next(); if (!keyTok || keyTok.t !== 'str') fail();
        expect(']');
        const key = keyTok.v;
        if (peek() && peek().t === 'op') {
          const op = next();
          const val = next();
          if (!val || (val.t !== 'str' && val.t !== 'num')) fail();
          return e => e.data != null && e.data[key] != null
            && compare(String(e.data[key]), op.v, String(val.v));
        }
        return e => e.data != null && e.data[key] != null && e.data[key] !== '';
      }
      const op = next();
      if (!op || op.t !== 'op') fail();
      const val = next();
      if (!val || (val.t !== 'str' && val.t !== 'num' && val.t !== 'word')) fail();
      if (same(name, 'EventID'))
        return e => compare(e.id, op.v, Number(val.v));
      if (same(name, 'Level'))
        return e => compare(WS.evt.levelValue(e), op.v, Number(val.v));
      if (same(name, 'EventRecordID'))
        return e => compare(e.record, op.v, Number(val.v));
      if (same(name, 'Channel'))
        return e => compare(lc(e.log || ''), op.v, lc(val.v));
      if (same(name, 'Computer'))
        return e => compare(lc(e.computer || ''), op.v, lc(val.v));
      fail();
    }
    expect('*'); expect('[');
    const pred = parseOr(null);
    expect(']');
    if (pos !== tokens.length) fail();
    return pred;
  }

  /* ---- shared query engine ---- */
  const resolveLog = name => WS.evt.logNames().find(l => same(l, name)) || null;
  function queryEvents(identity, filter) {
    // filter: {logs, ids, provider, level, start, end, xpath, oldest, max}
    const out = [], denied = [], missing = [];
    for (const name of filter.logs) {
      const log = resolveLog(name);
      if (!log) { missing.push(name); continue; }
      if (!canReadLog(identity, log)) { denied.push(log); continue; }
      for (const e of WS.evt.list(log)) {
        if (filter.ids && !filter.ids.includes(e.id)) continue;
        if (filter.provider && !filter.provider.some(p => same(p, e.source))) continue;
        if (filter.level && !filter.level.includes(WS.evt.levelValue(e))) continue;
        if (filter.start && new Date(e.time) < filter.start) continue;
        if (filter.end && new Date(e.time) > filter.end) continue;
        if (filter.xpathPred && !filter.xpathPred({ ...e, log })) continue;
        out.push({ ...e, log });
      }
    }
    out.sort((a, b) => b.time.localeCompare(a.time) || b.record - a.record);
    if (filter.oldest) out.reverse();
    return { events: filter.max ? out.slice(0, filter.max) : out, denied, missing };
  }
  const escXml = v => String(v == null ? '' : v)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
  function eventXml(e, log) {
    const level = WS.evt.levelValue(e);
    const keywords = e.level === 'Audit Failure' ? '0x8010000000000000'
      : e.level === 'Audit Success' ? '0x8020000000000000' : '0x8000000000000000';
    const data = e.data || {};
    const rows = Object.entries(data)
      .map(([k, v]) => `<Data Name="${escXml(k)}">${escXml(v)}</Data>`).join('');
    const userId = data.SubjectUserSid || '-';
    return `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">`
      + `<System><Provider Name="${escXml(e.source)}" /><EventID>${e.id}</EventID>`
      + `<Version>0</Version><Level>${level}</Level><Task>0</Task>`
      + `<Keywords>${keywords}</Keywords>`
      + `<TimeCreated SystemTime="${escXml(e.time)}" /><EventRecordID>${e.record}</EventRecordID>`
      + `<Correlation /><Execution ProcessID="${e.processId == null ? 4 : e.processId}" ThreadID="0" />`
      + `<Channel>${escXml(log)}</Channel><Computer>${escXml(e.computer)}</Computer>`
      + `<Security UserID="${escXml(userId)}" /></System>`
      + `<EventData>${rows}</EventData></Event>`;
  }
  function eventText(e, log) {
    return [
      `Log Name:      ${log}`,
      `Source:        ${e.source}`,
      `Date:          ${e.time}`,
      `Event ID:      ${e.id}`,
      `Task Category: ${e.task || 'None'}`,
      `Level:         ${e.level.startsWith('Audit') ? 'Information' : e.level}`,
      `Keywords:      ${WS.evt.keyword(e)}`,
      `User:          ${e.user}`,
      `Computer:      ${e.computer}`,
      'Description:',
      e.message, ''
    ].join('\r\n');
  }

  /* ---- 4719: audit policy change (independent of the Audit Policy
   * Change subcategory switch, per Microsoft documentation) ---- */
  function emit4719(identity, sub, modeBefore, modeAfter) {
    const f = tokenFacts(identity);
    const changes = [];
    if ((modeBefore & 1) !== (modeAfter & 1))
      changes.push((modeAfter & 1) ? 'Success added' : 'Success removed');
    if ((modeBefore & 2) !== (modeAfter & 2))
      changes.push((modeAfter & 2) ? 'Failure added' : 'Failure removed');
    const data = {
      SubjectUserSid: f.principalSid || '-', SubjectUserName: f.principalName || '-',
      SubjectDomainName: WS.sys.name, SubjectLogonId: '-',
      CategoryId: '{' + sub.guid + '}', SubcategoryId: '{' + sub.guid + '}',
      SubcategoryGuid: '{' + sub.guid + '}', SubcategoryName: sub.name,
      AuditPolicyChanges: changes.join(', ') || 'No change'
    };
    return origWrite('Security', { id: 4719,
      source: 'Microsoft-Windows-Security-Auditing', task: 'Audit Policy Change',
      level: 'Audit Success',
      message: 'The system audit policy was changed.\n\nSubject:\n'
        + `\tSecurity ID:\t\t${data.SubjectUserSid}\n\tAccount Name:\t\t${data.SubjectUserName}\n`
        + `\tAccount Domain:\t\t${data.SubjectDomainName}\n\nAudit Policy Change:\n`
        + `\tCategory:\t\t${sub.category}\n\tSubcategory:\t\t${sub.name}\n`
        + `\tSubcategory GUID:\t\t{${sub.guid}}\n\tChanges:\t\t${data.AuditPolicyChanges}`,
      data });
  }
  function setSubcategoryWith4719(identity, sub, mode) {
    const before = modeOf(sub.guid);
    WS.evt.setAuditSubcategory(sub.guid, mode);
    const after = modeOf(sub.guid);
    let ev4719 = null;
    if (before !== after) {
      ev4719 = emit4719(identity, sub, before, after);
      if (ev4719) generatedDuring.push(ev4719.record);
    }
    return { before, after, record4719: ev4719 ? ev4719.record : null };
  }

  /* ---- natives ---- */
  const defineNative = WS.term && WS.term.defineNative;
  if (defineNative) {
    const identityOf = io => (io.session && io.session.identity) || WS.session;

    /* eventcreate: classic application/system marker events only.
     * It cannot forge Security audit events. */
    defineNative('eventcreate', (argv, io) => {
      const identity = identityOf(io);
      const opt = {};
      for (let i = 0; i < argv.length; i++) {
        const a = argv[i];
        if (/^\/[A-Za-z]+$/.test(a)) opt[a.slice(1).toUpperCase()] = argv[++i];
        else { io.writeLine('ERROR: Invalid argument/option - \'' + a + '\'.'); return 1; }
      }
      const fail = (msg, extra) => {
        io.writeLine(msg);
        record('eventcreate', opt.SO || null, false, identity, extra || {});
        return 1;
      };
      if (opt.S || opt.U || opt.P)
        return fail('ERROR: Remote event creation (/S /U /P) is not supported in WinLab.');
      const types = { ERROR: 'Error', WARNING: 'Warning', INFORMATION: 'Information',
        SUCCESSAUDIT: 'Audit Success', FAILUREAUDIT: 'Audit Failure' };
      const level = types[String(opt.T || '').toUpperCase()];
      const id = Number(opt.ID);
      const logName = String(opt.L || 'APPLICATION').toUpperCase();
      if (!level || !opt.D)
        return fail('ERROR: Invalid syntax. /T type and /D description are required.');
      if (!Number.isInteger(id) || id < 1 || id > 1000)
        return fail('ERROR: The event id must be in the range of 1 to 1000.');
      if (logName === 'SECURITY')
        return fail('ERROR: The specified log name is not valid for eventcreate. '
          + 'Security audit events cannot be created with this tool.',
          { log: 'Security', eventId: id, denied: true });
      const log = resolveLog(logName === 'APPLICATION' ? 'Application'
        : logName === 'SYSTEM' ? 'System' : opt.L);
      if (!log) return fail('ERROR: The specified log name is not valid.');
      if (!isElevatedAdmin(identity))
        return fail('ERROR: Access is denied. Registering/using a classic event source requires an elevated administrator.',
          { log, eventId: id, denied: true });
      const source = opt.SO || 'EventCreate';
      const entry = WS.evt.write(log, { id, source, level, message: opt.D,
        user: `${WS.sys.name}\\${tokenFacts(identity).principalName || 'Administrator'}` });
      if (!entry) return fail('ERROR: The event log is not enabled.');
      io.writeLine(`SUCCESS: An event of type '${opt.T.toUpperCase()}' was created in the '${log}' log with '${source}' as the source.`);
      record('eventcreate', source, true, identity,
        { log, source, eventId: id, record: entry.record, message: opt.D });
      return 0;
    });

    /* wevtutil: el / gl / qe / epl over the same store. */
    defineNative('wevtutil', (argv, io) => {
      const identity = identityOf(io);
      const verb = lc(argv[0] || '');
      const args = argv.slice(1);
      const opt = name => {
        const a = args.find(x => lc(x).startsWith('/' + name + ':'));
        return a ? a.slice(name.length + 2) : null;
      };
      const positional = args.filter(a => !a.startsWith('/'));
      if (verb === 'el') {
        for (const name of WS.evt.logNames()) io.writeLine(name);
        record('wevtutil-el', null, true, identity, {});
        if (WS.sys.recordQuery) WS.sys.recordQuery('wevtutil', 'el', identity, true);
        return 0;
      }
      if (verb === 'gl') {
        const log = resolveLog(positional[0] || '');
        if (!log) { io.writeLine('Failed to get log information. The specified channel could not be found.'); return 1; }
        const p = WS.evt.logProps(log);
        io.writeLine(`name: ${p.name}`);
        io.writeLine(`enabled: ${p.enabled}`);
        io.writeLine(`type: ${p.type}`);
        io.writeLine(`owningPublisher: `);
        io.writeLine(`isolation: ${log === 'Security' ? 'Custom' : 'Application'}`);
        io.writeLine(`channelAccess: O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x1;;;S-1-5-32-573)`);
        io.writeLine(`logging:`);
        io.writeLine(`  logFileName: ${p.path}`);
        io.writeLine(`  retention: ${p.retention === 'archive'}`);
        io.writeLine(`  autoBackup: ${p.retention === 'archive'}`);
        io.writeLine(`  maxSize: ${p.maxKB * 1024}`);
        record('wevtutil-gl', log, true, identity, { log });
        if (WS.sys.recordQuery) WS.sys.recordQuery('wevtutil',
          'gl ' + log, identity, true);
        return 0;
      }
      if (verb === 'qe' || verb === 'epl') {
        const log = resolveLog(positional[0] || '');
        if (!log) { io.writeLine('The specified channel could not be found.'); return 1; }
        if (!canReadLog(identity, log)) {
          io.writeLine('Access is denied.');
          record('wevtutil-' + verb, log, false, identity, { log, denied: true });
          return 1;
        }
        let pred = null;
        const q = opt('q');
        if (q) {
          try { pred = parseXPath(q); }
          catch (e) {
            io.writeLine('Failed to query events. ' + e.message);
            record('wevtutil-' + verb, log, false, identity, { log, xpath: q, unsupported: true });
            return 1;
          }
        }
        const count = opt('c') ? Number(opt('c')) : null;
        const reverse = !/^false$/i.test(opt('rd') || 'true');
        const { events } = queryEvents(identity, { logs: [log], xpathPred: pred,
          oldest: !reverse, max: verb === 'qe' ? count : null });
        if (verb === 'qe') {
          const format = lc(opt('f') || 'xml');
          if (!['text', 'xml'].includes(format)) {
            io.writeLine('Invalid format. Use /f:text or /f:xml.'); return 1;
          }
          for (const e of events)
            io.writeLine(format === 'text' ? eventText(e, log) : eventXml(e, log));
          record('wevtutil-qe', log + (q ? ' ' + q : ''), true, identity,
            { log, xpath: q, format, count: events.length, records: events.map(e => e.record) });
          if (WS.sys.recordQuery) WS.sys.recordQuery('wevtutil',
            'qe ' + log + (q ? ' ' + q : ''), identity, true);
          return 0;
        }
        const file = positional[1];
        if (!file) { io.writeLine('ERROR: epl requires a target file.'); return 1; }
        if (WS.fs.exists(file) && !args.some(a => lc(a) === '/ow')) {
          io.writeLine('The file already exists. Use /ow to overwrite.');
          record('wevtutil-epl', log, false, identity, { log, file, exists: true });
          return 1;
        }
        try {
          // Labelled WinLab simulator .evtx format (see events.js
          // serialize), the same one Event Viewer Save As writes;
          // not native EVTX binary. wevtutil epl is silent on success.
          WS.fs.writeFile(file, WS.evt.serialize(log, events.slice().reverse()));
        } catch (e) {
          io.writeLine('Failed to export log. ' + (e.message || e));
          record('wevtutil-epl', log, false, identity, { log, file });
          return 1;
        }
        record('wevtutil-epl', log, true, identity,
          { log, file, xpath: q, count: events.length, records: events.map(e => e.record) });
        return 0;
      }
      io.writeLine('NotSupported: wevtutil ' + verb
        + ' is not modelled in WinLab. Supported: el, gl, qe, epl.');
      return 1;
    });

    /* auditpol: /list /get /set /backup /restore over the GUID-keyed
     * subcategory policy. Replaces the natives.js version (which only
     * handled a single /subcategory) and preserves its recorder calls
     * for the Lab 17/18/23 checkers. */
    defineNative('auditpol', (argv, io) => {
      const identity = identityOf(io);
      const elevated = isElevatedAdmin(identity);
      const args = argv.slice();
      const verb = lc(args.shift() || '').replace(/^\//, '');
      const opt = name => {
        const i = args.findIndex(a => lc(a).startsWith('/' + name + ':') || lc(a) === '/' + name);
        if (i < 0) return null;
        const a = args[i];
        return a.includes(':') ? a.slice(a.indexOf(':') + 1) : (args[i + 1] || '');
      };
      const legacyRecord = (action, ok, detail) => {
        if (WS.sec && WS.sec.recordLogonSession) WS.sec.recordLogonSession(action, detail, ok, identity, {});
        if (WS.fs && WS.fs.recordSacl) WS.fs.recordSacl(action, detail, ok, {}, identity);
        if (WS.fs && WS.fs.recordInherit) WS.fs.recordInherit(action, detail, ok, {}, identity);
        if (WS.fs && WS.fs.recordSd) WS.fs.recordSd(action, detail, ok, {}, identity);
      };
      const printPolicy = subs => {
        io.writeLine('System audit policy');
        io.writeLine('Category/Subcategory                      Setting');
        let category = null;
        for (const sub of subs) {
          if (sub.category !== category) { category = sub.category; io.writeLine(category); }
          io.writeLine('  ' + sub.name.padEnd(40) + settingText(modeOf(sub.guid)));
        }
      };
      if (verb === 'list') {
        const verbose = args.some(a => lc(a) === '/v');
        io.writeLine('Category/Subcategory');
        let category = null;
        for (const sub of WS.evt.AUDIT_SUBCATEGORIES) {
          if (sub.category !== category) { category = sub.category; io.writeLine(category); }
          io.writeLine('  ' + sub.name + (verbose ? '\n    {' + sub.guid + '}' : ''));
        }
        legacyRecord('auditpol-list', true, 'subcategory:*');
        record('auditpol-list', null, true, identity, { verbose });
        return 0;
      }
      if (verb === 'get') {
        // Reading the effective audit policy needs the same elevated
        // token as /set on Windows (SeSecurityPrivilege); /list only
        // enumerates subcategory names/GUIDs and stays ungated.
        if (!elevated) {
          io.writeLine('Error 0x00000522 occurred:');
          io.writeLine('A required privilege is not held by the client.');
          legacyRecord('auditpol-get', false, opt('subcategory') || opt('category') || '');
          record('auditpol-get', opt('subcategory') || opt('category'), false, identity, { denied: true });
          return 1;
        }
        const cat = opt('category'), key = opt('subcategory');
        let subs = null;
        if (cat === '*') subs = WS.evt.AUDIT_SUBCATEGORIES;
        else if (cat) subs = WS.evt.AUDIT_SUBCATEGORIES.filter(s => same(s.category, cat));
        else if (key) { const sub = WS.evt.subcategoryOf(key); subs = sub ? [sub] : null; }
        if (!subs || !subs.length) {
          io.writeLine('Error: The category/subcategory specified is not valid.');
          legacyRecord('auditpol-get', false, key || cat || '');
          record('auditpol-get', key || cat, false, identity, {});
          return 1;
        }
        printPolicy(subs);
        legacyRecord('auditpol-get', true, subs.map(s => s.name).join(','));
        record('auditpol-get',
          subs.map(s => `${s.name} {${s.guid}}`).join(','), true, identity,
          { subcategories: subs.map(s => s.name),
            modes: Object.fromEntries(subs.map(s => [s.name, modeOf(s.guid)])) });
        return 0;
      }
      if (verb === 'set') {
        const key = opt('subcategory');
        const sub = key && WS.evt.subcategoryOf(key);
        if (!sub) {
          io.writeLine('Error: The subcategory specified is not valid.');
          legacyRecord('auditpol-set', false, key || '');
          record('auditpol-set', key, false, identity, {});
          return 1;
        }
        if (!elevated) {
          io.writeLine('Error 0x00000522 occurred:');
          io.writeLine('A required privilege is not held by the client.');
          legacyRecord('auditpol-set', false, sub.name);
          record('auditpol-set', sub.name, false, identity,
            { subcategory: sub.name, guid: sub.guid, denied: true });
          return 1;
        }
        let mode = modeOf(sub.guid);
        const apply = (name, bit) => {
          const v = opt(name);
          if (v == null) return true;
          if (/^enable$/i.test(v)) mode |= bit;
          else if (/^disable$/i.test(v)) mode &= ~bit;
          else return false;
          return true;
        };
        if (!apply('success', 1) || !apply('failure', 2)) {
          io.writeLine('The parameter is incorrect.');
          legacyRecord('auditpol-set', false, sub.name);
          record('auditpol-set', sub.name, false, identity, { subcategory: sub.name });
          return 1;
        }
        const r = setSubcategoryWith4719(identity, sub, mode);
        io.writeLine('The command was successfully executed.');
        legacyRecord('auditpol-set', true, sub.name);
        record('auditpol-set',
          `${sub.name} {${sub.guid}} success:${(mode & 1) ? 'enable' : 'disable'} failure:${(mode & 2) ? 'enable' : 'disable'}`,
          true, identity,
          { subcategory: sub.name, guid: sub.guid, modeBefore: r.before,
            modeAfter: r.after, record4719: r.record4719 });
        if (WS.fs && WS.fs.publishSaclLab) WS.fs.publishSaclLab();
        if (labId() === LAB34) sampleProcessPolicy('student');
        publish();
        return 0;
      }
      if (verb === 'backup' || verb === 'restore') {
        const file = opt('file');
        if (!file) { io.writeLine('Error: /file is required.'); return 1; }
        if (!elevated) {
          io.writeLine('Error 0x00000522 occurred:');
          io.writeLine('A required privilege is not held by the client.');
          record('auditpol-' + verb, file, false, identity, { file, denied: true });
          return 1;
        }
        if (verb === 'backup') {
          const rows = ['Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value'];
          for (const sub of WS.evt.AUDIT_SUBCATEGORIES) {
            const mode = modeOf(sub.guid);
            rows.push([WS.sys.name, 'System', sub.name, '{' + sub.guid + '}',
              settingText(mode), '', String(mode)].join(','));
          }
          try { WS.fs.writeFile(file, rows.join('\r\n') + '\r\n'); }
          catch (e) {
            io.writeLine('Error: ' + (e.message || e));
            record('auditpol-backup', file, false, identity, { file });
            return 1;
          }
          io.writeLine('The command was successfully executed.');
          record('auditpol-backup', file, true, identity,
            { file, modes: Object.fromEntries(WS.evt.AUDIT_SUBCATEGORIES.map(s => [s.name, modeOf(s.guid)])) });
          return 0;
        }
        let text;
        try { text = WS.fs.readFile(file); }
        catch (e) {
          io.writeLine('Error: ' + (e.message || e));
          record('auditpol-restore', file, false, identity, { file });
          return 1;
        }
        const changed = [];
        for (const line of String(text).split(/\r?\n/).slice(1)) {
          if (!line.trim()) continue;
          const cols = line.split(',');
          const guid = (cols[3] || '').replace(/[{}]/g, '');
          const sub = WS.evt.subcategoryOf(guid);
          const mode = Number(cols[6]);
          if (!sub || ![0, 1, 2, 3].includes(mode)) continue;
          const r = setSubcategoryWith4719(identity, sub, mode);
          if (r.before !== r.after) changed.push(sub.name);
        }
        io.writeLine('The command was successfully executed.');
        record('auditpol-restore', file, true, identity,
          { file, changed,
            modes: Object.fromEntries(WS.evt.AUDIT_SUBCATEGORIES.map(s => [s.name, modeOf(s.guid)])) });
        if (WS.fs && WS.fs.publishSaclLab) WS.fs.publishSaclLab();
        if (labId() === LAB34) sampleProcessPolicy('student');
        publish();
        return 0;
      }
      io.writeLine('NotSupported: auditpol /' + verb
        + ' is not modelled in WinLab. Supported: /list, /get, /set, /backup, /restore.');
      return 1;
    });
  }

  /* ---- Get-WinEvent (replaces ps-cmdlets-core registration) ----
   * Adds -FilterXPath, -Path (simulator .evtx), FilterHashtable
   * EndTime, channel access control (Security denied for ordinary
   * users, distinct from NoMatchingEventsFound), and structured
   * evidence. Recorder calls for earlier labs are preserved. */
  if (WS.ps && WS.ps.cmdlet && WS.ps.psobj) {
    const PS = WS.ps;
    const toArray = v => Array.isArray(v) ? v : v == null ? [] : [v];
    const toStr = v => PS.toStr ? PS.toStr(v) : String(v);
    const wild = (pat, value) => {
      const re = new RegExp('^' + String(pat).replace(/[.+^${}()|[\]\\]/g, '\\$&')
        .replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 'i');
      return re.test(String(value));
    };
    const winEventObj = (e, log, identity) => PS.psobj(
      'System.Diagnostics.Eventing.Reader.EventLogRecord', {
        Message: e.message, Id: e.id, Version: 0, Qualifiers: null,
        Level: WS.evt.levelValue(e), Task: 0, Opcode: 0,
        Keywords: e.level.startsWith('Audit') ? -9214364837600034816 : -9223372036854775808,
        RecordId: e.record, ProviderName: e.source, ProviderId: null,
        LogName: log, ProcessId: e.processId == null ? 4 : e.processId, ThreadId: 0, MachineName: e.computer,
        UserId: (e.data && e.data.SubjectUserSid) || null,
        TimeCreated: new Date(e.time),
        LevelDisplayName: e.level.startsWith('Audit') ? 'Information' : e.level,
        OpcodeDisplayName: 'Info', TaskDisplayName: e.task,
        KeywordsDisplayNames: e.level.startsWith('Audit') ? [e.level] : ['Classic']
      }, { str: 'System.Diagnostics.Eventing.Reader.EventLogRecord',
        methods: { ToXml: () => {
          record('inspect-event-xml', String(e.id), true, identity,
            { eventId: e.id, record: e.record, log });
          return eventXml(e, log);
        } } });
    const legacyRecorders = (ctx, logs, ids, out, xpath) => {
      const identity = ctx.session.identity || WS.session;
      if (WS.remote) WS.remote.record('get-winevent', logs.join(','),
        out.length > 0, identity, { eventIds: ids || [], count: out.length });
      if (WS.sys.recordQuery) WS.sys.recordQuery('get-winevent',
        (logs.join(',') || '') + '|' + (ids ? ids.join(',') : '')
        + (xpath ? '|' + xpath : ''), identity, out.length > 0);
      for (const rec of ['recordSd', 'recordSacl', 'recordInherit'])
        if (WS.fs && WS.fs[rec]) WS.fs[rec]('get-winevent',
          (ids ? ids.join(',') : 'all'), out.length > 0, {}, identity);
      for (const rec of ['recordLsa', 'recordImpersonation', 'recordLogonSession', 'recordLogonType'])
        if (WS.sec && WS.sec[rec]) WS.sec[rec]('get-winevent',
          (ids ? ids.join(',') : 'all'), out.length > 0, identity,
          { eventIds: out.map(e => e.Id), eventRecords: out.map(e => e.RecordId) });
      if (WS.smbLab) WS.smbLab.record('get-winevent', (ids ? ids.join(',') : 'all'),
        out.length > 0, identity,
        { eventIds: out.map(e => e.Id), eventRecords: out.map(e => e.RecordId) });
      if (WS.rpcLab) WS.rpcLab.record('get-winevent', (ids ? ids.join(',') : 'all'),
        out.length > 0, identity,
        { eventIds: out.map(e => e.Id), eventRecords: out.map(e => e.RecordId) });
    };
    PS.cmdlet({ name: 'Get-WinEvent', module: 'Microsoft.PowerShell.Diagnostics',
      version: '3.0.0.0',
      synopsis: 'Gets events from event logs and event tracing log files on local and remote computers.',
      params: { LogName: { type: 'string[]', pos: 0 }, MaxEvents: { type: 'long' },
        FilterHashtable: { type: 'hashtable' }, FilterXPath: {}, Path: { type: 'string[]' },
        ListLog: { type: 'string[]' }, Oldest: { type: 'switch' },
        ProviderName: { type: 'string[]' } },
      process(ctx, p) {
        const identity = ctx.session.identity || WS.session;
        if (p.ListLog) {
          let found = 0;
          for (const pat of p.ListLog) {
            const hits = WS.evt.logNames().filter(l => wild(pat, l)).map(WS.evt.logProps);
            if (!hits.length && !/[*?]/.test(pat))
              ctx.error({ message: `There is not an event log on the localhost computer that matches "${pat}".`,
                category: 'ObjectNotFound', target: pat, exception: 'Exception',
                id: 'NoMatchingLogsFound,Microsoft.PowerShell.Commands.GetWinEventCommand' });
            for (const l of hits) {
              found++;
              ctx.out(PS.psobj('System.Diagnostics.Eventing.Reader.EventLogConfiguration', {
                FileSize: l.sizeBytes, IsLogFull: false,
                LastAccessTime: new Date(l.modified), LastWriteTime: new Date(l.modified),
                OldestRecordNumber: l.entries ? WS.evt.list(l.name).slice(-1)[0].record : 0,
                RecordCount: l.entries, LogName: l.name, LogType: l.type,
                LogIsolation: l.name === 'Security' ? 'Custom' : 'Application',
                IsEnabled: l.enabled, IsClassicLog: l.classic,
                SecurityDescriptor: 'O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x1;;;S-1-5-32-573)',
                LogFilePath: l.path, MaximumSizeInBytes: l.maxKB * 1024,
                LogMode: l.logMode, OwningProviderName: '', ProviderNames: []
              }, { str: l.name }));
            }
          }
          record('get-winevent', p.ListLog.join(','), found > 0, identity,
            { listLog: true, logs: p.ListLog, count: found });
          if (WS.sys.recordQuery) WS.sys.recordQuery('get-winevent',
            p.ListLog.join(','), identity, found > 0);
          return;
        }
        if (p.Path) {
          const out = [];
          for (const path of p.Path) {
            let parsed = null;
            try { parsed = WS.evt.parseFile(WS.fs.readFile(path)); } catch (e) { /* below */ }
            if (!parsed) {
              ctx.error({ message: `The event log file '${path}' could not be read or is not a WinLab .evtx export.`,
                category: 'ObjectNotFound', target: path, exception: 'Exception',
                id: 'NoMatchingLogsFound,Microsoft.PowerShell.Commands.GetWinEventCommand' });
              record('get-winevent', path, false, identity, { path, count: 0 });
              continue;
            }
            const entries = parsed.events.slice()
              .sort((a, b) => b.time.localeCompare(a.time) || b.record - a.record);
            if (p.Oldest) entries.reverse();
            const sliced = p.MaxEvents ? entries.slice(0, p.MaxEvents) : entries;
            for (const e of sliced) out.push(winEventObj(e, parsed.log, identity));
            record('get-winevent', path, true, identity,
              { path, logs: [parsed.log], count: sliced.length,
                records: sliced.map(e => e.record) });
          }
          legacyRecorders(ctx, ['(file)'], null, out);
          ctx.outMany(out);
          return;
        }
        let logs = p.LogName || [], ids = null, level = null, start = null,
          end = null, provider = p.ProviderName || null;
        if (p.FilterHashtable) {
          const f = p.FilterHashtable;
          const supported = ['LogName', 'Id', 'Level', 'StartTime', 'EndTime', 'ProviderName'];
          const keys = typeof f.keys === 'function' ? [...f.keys()] : Object.keys(f);
          const bad = keys.filter(k => !supported.some(s => same(s, k)));
          if (bad.length) {
            ctx.error({ message: `The FilterHashtable key '${bad[0]}' is not supported in WinLab. Supported: ${supported.join(', ')}.`,
              category: 'InvalidArgument', target: bad[0], exception: 'Exception',
              id: 'InvalidFilterHashtable,Microsoft.PowerShell.Commands.GetWinEventCommand' });
            record('get-winevent', logs.join(','), false, identity,
              { logs, unsupportedKey: bad[0], count: 0 });
            return;
          }
          const get = k => typeof f.get === 'function' ? f.get(k) : f[k];
          const has = k => typeof f.has === 'function' ? f.has(k) : k in f;
          if (has('LogName')) logs = toArray(get('LogName')).map(toStr);
          if (has('Id')) ids = toArray(get('Id')).map(Number);
          if (has('Level')) level = toArray(get('Level')).map(Number);
          if (has('StartTime')) start = new Date(get('StartTime'));
          if (has('EndTime')) end = new Date(get('EndTime'));
          if (has('ProviderName')) provider = toArray(get('ProviderName')).map(toStr);
        }
        let xpathPred = null;
        if (p.FilterXPath) {
          try { xpathPred = parseXPath(p.FilterXPath); }
          catch (e) {
            ctx.error({ message: e.message, category: 'InvalidArgument',
              target: p.FilterXPath, exception: 'Exception',
              id: 'InvalidXPath,Microsoft.PowerShell.Commands.GetWinEventCommand' });
            record('get-winevent', logs.join(','), false, identity,
              { logs, xpath: p.FilterXPath, unsupported: true, count: 0 });
            return;
          }
        }
        if (!logs.length) logs = WS.evt.logNames();
        const { events, denied, missing } = queryEvents(identity,
          { logs, ids, provider, level, start, end, xpathPred,
            oldest: !!p.Oldest, max: p.MaxEvents || null });
        for (const name of missing)
          ctx.error({ message: `There is not an event log on the localhost computer that matches "${name}".`,
            category: 'ObjectNotFound', target: name, exception: 'Exception',
            id: 'NoMatchingLogsFound,Microsoft.PowerShell.Commands.GetWinEventCommand' });
        for (const name of denied)
          ctx.error({ message: `Attempted to perform an unauthorized operation. Access to the '${name}' log is denied for the current token.`,
            category: 'PermissionDenied', target: name, exception: 'UnauthorizedAccessException',
            id: 'UnauthorizedAccess,Microsoft.PowerShell.Commands.GetWinEventCommand' });
        const out = events.map(e => winEventObj(e, e.log, identity));
        const xpathIds = p.FilterXPath
          ? [...String(p.FilterXPath).matchAll(/EventID\s*=\s*(\d+)/g)]
            .map(m => Number(m[1])) : [];
        record('get-winevent',
          logs.join(',') + (p.FilterXPath ? ' ' + p.FilterXPath : ''),
          out.length > 0, identity, {
          logs, ids,
          provider: labId() === LAB34
            ? (provider && provider.length ? provider[0] : null) : provider,
          level,
          startTime: start ? true : null,
          startTimeIso: start ? start.toISOString() : null,
          endTime: end ? end.toISOString() : null,
          xpath: p.FilterXPath || null, oldest: !!p.Oldest,
          maxEvents: p.MaxEvents || null, count: out.length,
          records: out.map(e => e.RecordId), denied,
          eventIds: ids && ids.length ? ids.slice()
            : xpathIds.length ? xpathIds : out.map(e => e.Id),
          processId: sessionPid(ctx.session)
        });
        legacyRecorders(ctx, logs, ids, out, p.FilterXPath || null);
        if (!out.length && !denied.length && !missing.length)
          ctx.error({ message: 'No events were found that match the specified selection criteria.',
            category: 'ObjectNotFound', target: '', exception: 'Exception',
            id: 'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand' });
        ctx.outMany(out);
      } });
  }

  /* Get-FileHash evidence for the export tasks (wraps the existing
   * cmdlet; hashing itself is unchanged). */
  if (WS.ps && WS.ps.cmdlets && WS.ps.cmdlets['get-filehash']) {
    const def = WS.ps.cmdlets['get-filehash'], origProcess = def.process;
    def.process = function (ctx, p) {
      const out = origProcess.call(this, ctx, p);
      const paths = [].concat(p.Path || p.LiteralPath || []);
      for (const path of paths)
        record('get-filehash', String(path), true,
          ctx.session.identity || WS.session,
          { path: String(path), algorithm: p.Algorithm || 'SHA256' });
      return out;
    };
  }

  if (WS.store && WS.store.on) {
    WS.store.on('change:events', publish);
    WS.store.on('change:fs', publish);
    WS.store.on('change:registry', publish);
    WS.store.on('change:processes', publish);
  }
  WS.eventAuditLab = { publish, canReadLog, parseXPath, GUID,
    readProcessPolicy, readPsPolicy, syncGpoToRegistry };
  publish();
})();
