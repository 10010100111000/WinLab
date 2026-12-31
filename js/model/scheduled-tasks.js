/* Task Scheduler model: WS.tasks. One task-definition state behind
 * taskschd.msc, schtasks.exe, the ScheduledTasks PowerShell cmdlets and
 * the Schedule.Service COM object, so a change in one shows in the
 * others. A definition carries principal (SID + logon type + run
 * level), triggers, actions, settings and a task-object DACL that is
 * separate from any file ACL; running creates an instance and a real
 * process (WS.proc) whose token is built from the principal, and the
 * action executes through the real cmd/PowerShell engines, so output
 * files are produced by the process, not echoed by the scheduler.
 * History goes to Microsoft-Windows-TaskScheduler/Operational
 * (100/102 task start/finish, 200/201 action start/finish, 203 action
 * failed to start, 111 terminated) only while that log is enabled.
 * Password logon (Lab 22) runs through the LSA Batch (type 4) logon
 * with a stored-credential reference; S4U is not implemented and
 * registration with it fails explicitly instead of faking a logon. */
(function () {
  'use strict';
  const WS = window.WS;
  const ADMIN_SID = 'S-1-5-32-544', SYSTEM_SID = 'S-1-5-18', USERS_SID = 'S-1-5-32-545';
  const LOG = 'Microsoft-Windows-TaskScheduler/Operational';
  const clone = v => structuredClone(v);

  WS.store.init('scheduledTasks', s => {
    s.scheduledTasks = { tasks: {}, audit: [], seeded: false, seq: 0 };
  });
  const state = () => WS.store.machineDomain('scheduledTasks');
  const running = new Map(); // full path lower -> { instanceId, pid, session, queued }
  let ensuring = false;

  /* ---------------- identity / DACL ---------------- */
  function caller() {
    return (WS.fs && WS.fs.currentIdentity && WS.fs.currentIdentity()) || WS.session || null;
  }
  function tokenOf(identity) {
    const cur = identity && identity.uac && identity.uac.currentToken;
    const sids = (cur && cur.tokenSids) || (identity && identity.tokenSids)
      || (identity && identity.principalSid ? [identity.principalSid] : []);
    const denyOnly = new Set(((cur && cur.denyOnlySids) || []).map(s => s.toLowerCase()));
    return {
      all: new Set(sids.map(s => String(s).toLowerCase())),
      enabled: new Set(sids.map(s => String(s).toLowerCase()).filter(s => !denyOnly.has(s)))
    };
  }
  const isAdminEnabled = identity => tokenOf(identity).enabled.has(ADMIN_SID.toLowerCase());
  function allowed(task, right, identity) {
    const id = identity || caller();
    if (!id || !id.principalSid) return true; // boot/system context
    if (id.principalSid === SYSTEM_SID) return true;
    const token = tokenOf(id);
    for (const ace of task.security.aces || []) {
      if (ace.type === 'deny' && ace.rights.includes(right) && token.all.has(ace.sid.toLowerCase())) return false;
    }
    if (token.enabled.has(ADMIN_SID.toLowerCase())) return true;
    for (const ace of task.security.aces || []) {
      if (ace.type === 'allow' && ace.rights.includes(right) && token.enabled.has(ace.sid.toLowerCase())) return true;
    }
    return false;
  }
  function audit(action, task, ok, code, detail) {
    const id = caller();
    state().audit.push({
      time: new Date().toISOString(), action,
      task: task ? task.path + task.name : null, ok: !!ok, code: code || null,
      detail: detail || null,
      principalSid: id ? id.principalSid || null : null,
      principalName: id ? id.principalName || id.user || null : null
    });
    if (state().audit.length > 300) state().audit.splice(0, state().audit.length - 300);
  }
  const fail = (code, error) => ({ ok: false, code, error });

  /* ---------------- paths / lookup ---------------- */
  function normalizePath(path) {
    let p = String(path || '\\').replace(/\//g, '\\');
    if (!p.startsWith('\\')) p = '\\' + p;
    if (!p.endsWith('\\')) p += '\\';
    return p;
  }
  function splitFull(full) {
    const s = String(full || '').replace(/\//g, '\\');
    const i = s.lastIndexOf('\\');
    if (i < 0) return { path: '\\', name: s };
    return { path: normalizePath(s.slice(0, i + 1)), name: s.slice(i + 1) };
  }
  const keyOf = (path, name) => (normalizePath(path) + name).toLowerCase();
  function find(path, name) {
    ensure();
    if (name == null) { const s = splitFull(path); path = s.path; name = s.name; }
    return state().tasks[keyOf(path, name)] || null;
  }
  function folders() {
    ensure();
    const set = new Set(['\\']);
    for (const t of Object.values(state().tasks)) {
      const parts = t.path.split('\\').filter(Boolean);
      let cur = '\\';
      for (const part of parts) { cur += part + '\\'; set.add(cur); }
    }
    return [...set].sort();
  }

  /* ---------------- derived state ---------------- */
  function nextRun(task, from = new Date()) {
    if (!task.settings.enabled) return null;
    let best = null;
    for (const tr of task.triggers || []) {
      if (!tr.enabled || tr.type !== 'Daily' || !tr.at) continue;
      const [hh, mm] = tr.at.split(':').map(Number);
      const d = new Date(from); d.setHours(hh, mm || 0, 0, 0);
      if (d <= from) d.setDate(d.getDate() + 1);
      if (!best || d < best) best = d;
    }
    return best;
  }
  function taskState(task) {
    if (running.has(keyOf(task.path, task.name))) return 'Running';
    return task.settings.enabled ? 'Ready' : 'Disabled';
  }
  function view(task) {
    const next = nextRun(task);
    return {
      ...clone(task),
      state: taskState(task),
      nextRunTime: next ? next.toISOString() : null,
      lastRunTime: task.runtime.lastRunTime,
      lastTaskResult: task.runtime.lastTaskResult,
      numberOfMissedRuns: task.runtime.numberOfMissedRuns || 0
    };
  }
  function list(path) {
    ensure();
    const id = caller();
    return Object.values(state().tasks)
      .filter(t => !path || normalizePath(path) === t.path)
      .filter(t => allowed(t, 'Read', id))
      .sort((a, b) => (a.path + a.name).localeCompare(b.path + b.name))
      .map(view);
  }
  function get(path, name) {
    const task = find(path, name);
    if (!task) return null;
    if (!allowed(task, 'Read')) { audit('query', task, false, 'AccessDenied'); publish(); return null; }
    return view(task);
  }

  /* ---------------- events / publish ---------------- */
  function event(id, task, message, level) {
    if (!WS.evt) return;
    WS.evt.write(LOG, {
      id, level: level || 'Information', source: 'Microsoft-Windows-TaskScheduler',
      message, task: 'None', user: 'SYSTEM'
    });
  }
  function publish() {
    try {
      if (!WS.context || WS.context.labId !== 'windows-scheduled-tasks') return;
      const machine = WS.kvm && WS.kvm.machine();
      if (!machine) return;
      const readLines = p => {
        try { return WS.fs.readFile(p).split(/\r?\n/).filter(x => x.length); } catch (e) { return []; }
      };
      const secOf = p => {
        try {
          const s = WS.fs.getSecurity(p);
          return { owner: s.owner, aces: (s.aces || []).map(a => ({ sid: a.sid, type: a.type, rights: a.rights })) };
        } catch (e) { return null; }
      };
      const userSid = n => (WS.sam && WS.sam.user && WS.sam.user(n) ? WS.sam.user(n).sid : null);
      machine.setVolatile('lab.tasks', {
        tasks: Object.values(state().tasks).map(view),
        audit: clone(state().audit),
        labadminSid: userSid('labadmin'), aliceSid: userSid('alice'), bobSid: userSid('bob'),
        scheduleService: WS.svc && WS.svc.get('Schedule') ? WS.svc.get('Schedule').status : null,
        historyEnabled: WS.evt && WS.evt.logProps(LOG) ? WS.evt.logProps(LOG).enabled : false,
        events: WS.evt ? WS.evt.list(LOG).slice().reverse().map(e => ({ id: e.id, time: e.time, message: e.message })) : [],
        files: {
          dailyLog: readLines('C:\\WinLab-Tasks\\Daily\\report.log'),
          practiceLog: readLines('C:\\WinLab-Tasks\\Daily\\practice.log'),
          identity: (() => { try { return WS.fs.readFile('C:\\WinLab-Tasks\\Daily\\identity.txt'); } catch (e) { return ''; } })(),
          maintenanceLog: readLines('C:\\WinLab-Tasks\\Maintenance\\report.log'),
          inventoryLog: readLines('C:\\WinLab-Tasks\\Inventory\\inventory.log'),
          bobTest: !!(WS.fs.stat && WS.fs.stat('C:\\WinLab-Tasks\\Maintenance\\bob-test.txt'))
        },
        dirAcl: {
          daily: secOf('C:\\WinLab-Tasks\\Daily'),
          maintenance: secOf('C:\\WinLab-Tasks\\Maintenance'),
          inventory: secOf('C:\\WinLab-Tasks\\Inventory')
        }
      });
    } catch (e) { /* checker snapshot is best-effort */ }
  }
  function changed() { WS.store.changed('scheduledTasks'); publish();
    if (WS.sec && WS.sec.publishLogonTypesLab) WS.sec.publishLogonTypesLab(); }

  /* ---------------- principal identity ---------------- */
  function principalIdentity(task) {
    const p = task.principal;
    if (p.logonType === 'ServiceAccount' || p.sid === SYSTEM_SID
      || /^(nt authority\\)?(system|local ?system)$/i.test(p.userId)) {
      return {
        loggedIn: true, user: 'SYSTEM', principalName: 'SYSTEM', principalSid: SYSTEM_SID,
        accountAuthority: 'wellknown',
        tokenSids: [SYSTEM_SID, 'S-1-1-0', 'S-1-5-11', 'S-1-5-6'],
        logonType: 5, logonTypeName: 'Service',
        uac: { currentToken: {
          tokenType: 'Default', elevationType: 'Default',
          tokenSids: [SYSTEM_SID, 'S-1-1-0', 'S-1-5-11', 'S-1-5-6'],
          denyOnlySids: [], integrityLevel: 'System', isElevated: true,
          privileges: WS.sec && WS.sec.tokenPrivileges ? WS.sec.tokenPrivileges([SYSTEM_SID, ADMIN_SID]) : []
        }, linkedToken: null }
      };
    }
    const name = p.userId.replace(/^.*\\/, '');
    const account = WS.sam && WS.sam.user ? WS.sam.user(name) : null;
    const sid = p.sid || (account && account.sid);
    const groupSids = WS.sam && WS.sam.groups
      ? WS.sam.groups().filter(g => (g.memberSids || []).some(m => sid && m.toLowerCase() === sid.toLowerCase())).map(g => g.sid)
      : [];
    const identity = {
      loggedIn: true, user: name, principalName: name, principalSid: sid,
      accountAuthority: 'local',
      tokenSids: [...new Set([sid, ...groupSids, USERS_SID].filter(Boolean))],
      logonType: 2, logonTypeName: 'Interactive'
    };
    identity.uac = WS.sec && WS.sec.createUacTokenPair ? WS.sec.createUacTokenPair(identity) : null;
    // RunLevel Highest selects the linked full token for an admin; for a
    // standard user there is no linked token and nothing is gained.
    if (p.runLevel === 'Highest' && identity.uac && identity.uac.linkedToken)
      identity.uac = { ...identity.uac, currentToken: identity.uac.linkedToken };
    return identity;
  }

  /* ---------------- execution ---------------- */
  function finishInstance(task, instance, result, reason) {
    const key = keyOf(task.path, task.name);
    const live = running.get(key);
    if (!live || live.instanceId !== instance.id) return; // already stopped
    running.delete(key);
    instance.ended = new Date().toISOString();
    instance.result = result;
    instance.state = reason || (result === 0 ? 'Completed' : 'Failed');
    task.runtime.lastRunTime = instance.started;
    task.runtime.lastTaskResult = result;
    if (instance.pid && WS.proc && WS.proc.exitSpawn) WS.proc.exitSpawn(instance.pid);
    const full = task.path + task.name;
    event(201, task, `Task Scheduler successfully completed "${full}" task, instance "${instance.id}", action "${instance.action}" with return code ${result}.`);
    event(102, task, `Task Scheduler successfully finished "${instance.id}" instance of the "${full}" task for user "${task.principal.userId}".`);
    changed();
    if (live.queued) run(task.path, task.name, { system: true });
  }
  async function executeAction(task, instance, identity) {
    const action = task.actions[0] || {};
    const exe = String(action.execute || '');
    const base = exe.replace(/^.*\\/, '').toLowerCase();
    const args = String(action.arguments || '');
    const cwd = action.workingDirectory || 'C:\\Windows\\System32';
    const sessionId = ['ServiceAccount', 'Password'].includes(task.principal.logonType) ? 0 : 1;
    const proc = WS.proc && WS.proc.spawn ? WS.proc.spawn({
      image: base || 'cmd.exe', path: exe, cmdLine: (exe + ' ' + args).trim(),
      identity, user: identity.principalName || identity.user, session: sessionId,
      parentPid: null
    }) : null;
    instance.pid = proc ? proc.pid : null;
    const live = running.get(keyOf(task.path, task.name));
    if (live) live.pid = instance.pid;
    changed();
    if (base === 'cmd.exe' || base === 'cmd') {
      const m = args.match(/\/c\s+(.*)$/i);
      const inner = m ? m[1].replace(/^"|"$/g, '') : '';
      const session = new WS.term.CmdSession({ identity, cwd });
      if (live) live.session = session;
      await session.execute(inner);
      return session.lastExit || 0;
    }
    if (base === 'powershell.exe' || base === 'powershell') {
      const m = args.match(/-Command\s+(.*)$/i);
      const inner = m ? m[1].replace(/^"|"$/g, '') : '';
      const session = new WS.ps.Session({ identity, cwd });
      if (live) live.session = session;
      await session.execute(inner);
      return session.exitCode || (session.lastSuccess === false ? 1 : 0);
    }
    // A real program the simulator cannot execute: say so in the result
    // instead of pretending it ran.
    return 1;
  }
  function run(path, name, opts = {}) {
    ensure();
    const task = find(path, name);
    if (!task) return fail('NotFound', 'The system cannot find the file specified.');
    if (!opts.system && !allowed(task, 'Run')) {
      audit('run', task, false, 'AccessDenied'); publish();
      return fail('AccessDenied', 'Access is denied.');
    }
    if (!task.settings.enabled) {
      audit('run', task, false, 'Disabled'); publish();
      return fail('Disabled', 'The task is disabled.');
    }
    if (!opts.system && !task.settings.allowDemandStart) {
      audit('run', task, false, 'DemandStartNotAllowed'); publish();
      return fail('DemandStartNotAllowed', 'The task does not allow demand start.');
    }
    const key = keyOf(task.path, task.name);
    if (running.has(key)) {
      const policy = task.settings.multipleInstances || 'IgnoreNew';
      if (policy === 'IgnoreNew') {
        audit('run', task, true, 'IgnoreNew'); publish();
        return { ok: true, ignored: true };
      }
      if (policy === 'Queue') {
        running.get(key).queued = true;
        audit('run', task, true, 'Queued'); publish();
        return { ok: true, queued: true };
      }
      if (policy === 'StopExisting') stop(task.path, task.name, { system: true });
    }
    const identity = principalIdentity(task);
    const instance = {
      id: '{' + (++state().seq) + '-winlab-task-instance}',
      started: new Date().toISOString(), ended: null, result: null, pid: null,
      state: 'Running', action: (task.actions[0] || {}).execute || '',
      arguments: (task.actions[0] || {}).arguments || '',
      principalSid: identity.principalSid, principalName: identity.principalName,
      runLevel: task.principal.runLevel,
      integrityLevel: identity.uac && identity.uac.currentToken
        ? identity.uac.currentToken.integrityLevel : null,
      denyOnlySids: identity.uac && identity.uac.currentToken
        ? (identity.uac.currentToken.denyOnlySids || []).slice() : []
    };
    task.runtime.instances.push(instance);
    if (task.runtime.instances.length > 50) task.runtime.instances.splice(0, task.runtime.instances.length - 50);
    running.set(key, { instanceId: instance.id, pid: null, session: null, queued: false });
    audit('run', task, true, opts.system ? 'Scheduled' : null);
    const full = task.path + task.name;
    event(100, task, `Task Scheduler started "${instance.id}" instance of the "${full}" task for user "${task.principal.userId}".`);
    changed();
    // Interactive logon needs that user's interactive session.
    if (task.principal.logonType === 'Interactive') {
      const desktop = WS.session && WS.session.user;
      const want = task.principal.userId.replace(/^.*\\/, '');
      const callerIsPrincipal = caller() && caller().principalSid
        && identity.principalSid
        && caller().principalSid.toLowerCase() === identity.principalSid.toLowerCase();
      if (!callerIsPrincipal && (!desktop || desktop.toLowerCase() !== want.toLowerCase())) {
        running.delete(key);
        instance.ended = new Date().toISOString();
        instance.result = 0x80070569;
        instance.state = 'Failed';
        task.runtime.lastRunTime = instance.started;
        task.runtime.lastTaskResult = instance.result;
        event(101, task, `Task Scheduler failed to start "${full}" task for user "${task.principal.userId}". Additional Data: Error Value: 2147943785.`, 'Error');
        changed();
        return { ok: true, instanceId: instance.id };
      }
    }
    const exe = String((task.actions[0] || {}).execute || '');
    if (!exe || !(WS.fs.exists && WS.fs.exists(exe))) {
      running.delete(key);
      instance.ended = new Date().toISOString();
      instance.result = 0x80070002;
      instance.state = 'Failed';
      task.runtime.lastRunTime = instance.started;
      task.runtime.lastTaskResult = instance.result;
      event(203, task, `Task Scheduler failed to launch action "${exe}" in instance "${instance.id}" of task "${full}". Additional Data: Error Value: 2147942402.`, 'Error');
      event(101, task, `Task Scheduler failed to start "${full}" task for user "${task.principal.userId}". Additional Data: Error Value: 2147942402.`, 'Error');
      changed();
      return { ok: true, instanceId: instance.id };
    }
    event(200, task, `Task Scheduler launched action "${exe}" in instance "${instance.id}" of task "${full}".`);
    const launch = async () => {
      let runIdentity = identity;
      if (task.principal.logonType === 'Password') {
        const logon = await WS.sec.batchLogon(task);
        if (!logon.ok) {
          instance.logonType = 4;
          finishInstance(task, instance, 0x80070569, 'Failed');
          event(101, task, `Task Scheduler failed to start "${full}" task for user "${task.principal.userId}". Additional Data: Error Value: 2147943785.`, 'Error');
          return;
        }
        runIdentity = logon.identity;
        instance.principalSid = runIdentity.principalSid;
        instance.principalName = runIdentity.principalName;
        instance.logonType = 4;
        instance.authenticationId = runIdentity.authenticationId;
        try {
          return await executeAction(task, instance, runIdentity);
        } finally {
          if (WS.sec.endLogonContext) WS.sec.endLogonContext(logon.context);
        }
      }
      return executeAction(task, instance, runIdentity);
    };
    launch()
      .then(result => { if (result != null) finishInstance(task, instance, result); })
      .catch(() => finishInstance(task, instance, 1));
    return { ok: true, instanceId: instance.id };
  }
  function stop(path, name, opts = {}) {
    ensure();
    const task = find(path, name);
    if (!task) return fail('NotFound', 'The system cannot find the file specified.');
    if (!opts.system && !allowed(task, 'Run') && !allowed(task, 'Write')) {
      audit('stop', task, false, 'AccessDenied'); publish();
      return fail('AccessDenied', 'Access is denied.');
    }
    const key = keyOf(task.path, task.name);
    const live = running.get(key);
    if (!live) return fail('NotRunning', 'The task is not running.');
    const instance = task.runtime.instances.find(i => i.id === live.instanceId);
    running.delete(key);
    if (live.session) live.session.cancelled = true;
    if (instance) {
      instance.ended = new Date().toISOString();
      instance.result = 267014; // 0x41306: task terminated
      instance.state = 'Terminated';
      task.runtime.lastRunTime = instance.started;
      task.runtime.lastTaskResult = instance.result;
      if (instance.pid && WS.proc && WS.proc.exitSpawn) WS.proc.exitSpawn(instance.pid);
    }
    audit('stop', task, true);
    event(111, task, `Task Scheduler terminated "${live.instanceId}" instance of the "${task.path + task.name}" task.`);
    changed();
    return { ok: true };
  }

  /* ---------------- register / update / delete ---------------- */
  function normalizeDef(def, existing) {
    const p = def.principal || {};
    const userId = p.userId || (existing && existing.principal.userId) || '';
    const name = userId.replace(/^.*\\/, '');
    const account = WS.sam && WS.sam.user ? WS.sam.user(name) : null;
    const isSystem = /^(nt authority\\)?(system|local ?system)$/i.test(userId);
    return {
      name: def.name || (existing && existing.name),
      path: normalizePath(def.path || (existing && existing.path) || '\\'),
      author: def.author || (existing && existing.author) || '',
      description: def.description != null ? def.description : (existing ? existing.description : ''),
      principal: {
        userId: isSystem ? 'NT AUTHORITY\\SYSTEM' : userId,
        sid: isSystem ? SYSTEM_SID : (p.sid || (account && account.sid) || (existing && existing.principal.sid) || null),
        logonType: p.logonType || (isSystem ? 'ServiceAccount' : 'Interactive'),
        runLevel: p.runLevel || 'Limited',
        credentialRef: p.credentialRef || (existing && existing.principal.credentialRef) || null
      },
      triggers: (def.triggers || (existing && existing.triggers) || []).map(t => ({
        type: t.type || 'Daily', at: t.at || null, enabled: t.enabled !== false
      })),
      actions: (def.actions || (existing && existing.actions) || []).map(a => ({
        execute: a.execute || '', arguments: a.arguments || '', workingDirectory: a.workingDirectory || ''
      })),
      settings: {
        enabled: def.settings && def.settings.enabled != null ? !!def.settings.enabled
          : (existing ? existing.settings.enabled : true),
        allowDemandStart: def.settings && def.settings.allowDemandStart != null
          ? !!def.settings.allowDemandStart : (existing ? existing.settings.allowDemandStart : true),
        multipleInstances: (def.settings && def.settings.multipleInstances)
          || (existing && existing.settings.multipleInstances) || 'IgnoreNew'
      },
      security: def.security || (existing && existing.security) || null,
      registration: existing ? existing.registration
        : { date: new Date().toISOString(), author: def.author || '' },
      runtime: existing ? existing.runtime
        : { lastRunTime: null, lastTaskResult: 267011, numberOfMissedRuns: 0, instances: [] }
    };
  }
  function defaultSecurity(principalSid) {
    const aces = [
      { sid: ADMIN_SID, type: 'allow', rights: ['Read', 'Run', 'Write', 'Delete'] },
      { sid: SYSTEM_SID, type: 'allow', rights: ['Read', 'Run', 'Write', 'Delete'] },
      { sid: USERS_SID, type: 'allow', rights: ['Read'] }
    ];
    if (principalSid && ![ADMIN_SID, SYSTEM_SID, USERS_SID].includes(principalSid))
      aces.push({ sid: principalSid, type: 'allow', rights: ['Read', 'Run', 'Write', 'Delete'] });
    return { owner: ADMIN_SID, aces };
  }
  function register(def, opts = {}) {
    ensure();
    const existing = find(def.path || '\\', def.name);
    if (existing && !opts.force) {
      audit('register', existing, false, 'AlreadyExists'); publish();
      return fail('AlreadyExists', `The task "${existing.path + existing.name}" already exists.`);
    }
    const task = normalizeDef(def, existing);
    if (!task.name) return fail('InvalidArgument', 'A task name is required.');
    if (task.principal.logonType === 'S4U'
      || (task.principal.logonType === 'Password' && !task.principal.credentialRef)) {
      audit('register', task, false, 'NotSupported'); publish();
      return fail('NotSupported', task.principal.logonType === 'S4U'
        ? 'LogonType S4U is not supported in WinLab.'
        : 'LogonType Password requires a stored credential.');
    }
    const id = caller();
    const ownTask = id && task.principal.sid && id.principalSid
      && task.principal.sid.toLowerCase() === id.principalSid.toLowerCase();
    if (existing && !allowed(existing, 'Write')) {
      audit('register', existing, false, 'AccessDenied'); publish();
      return fail('AccessDenied', 'Access is denied.');
    }
    if (!existing && !ownTask && !isAdminEnabled(id) && id && id.principalSid !== SYSTEM_SID) {
      audit('register', task, false, 'AccessDenied'); publish();
      return fail('AccessDenied', 'Access is denied.');
    }
    if (!task.security) task.security = defaultSecurity(task.principal.sid);
    if (!task.author) task.author = id ? (WS.sys.name + '\\' + (id.principalName || id.user || '')) : '';
    state().tasks[keyOf(task.path, task.name)] = task;
    audit(existing ? 'update' : 'register', task, true, null, JSON.stringify({
      triggerEnabled: task.triggers.map(t => t.enabled),
      enabled: task.settings.enabled,
      execute: task.actions[0] && task.actions[0].execute,
      runLevel: task.principal.runLevel
    }));
    event(106, task, `Task Scheduler registered the "${task.path + task.name}" task for user "${task.principal.userId}".`);
    changed();
    return { ok: true, task: view(task) };
  }
  function update(path, name, patch) {
    const task = find(path, name);
    if (!task) return fail('NotFound', 'The system cannot find the file specified.');
    return register({ ...clone(task), ...patch, name: task.name, path: task.path }, { force: true });
  }
  function setEnabled(path, name, enabled) {
    const task = find(path, name);
    if (!task) return fail('NotFound', 'The system cannot find the file specified.');
    if (!allowed(task, 'Write')) {
      audit(enabled ? 'enable' : 'disable', task, false, 'AccessDenied'); publish();
      return fail('AccessDenied', 'Access is denied.');
    }
    task.settings.enabled = !!enabled;
    audit(enabled ? 'enable' : 'disable', task, true);
    changed();
    return { ok: true, task: view(task) };
  }
  function remove(path, name) {
    ensure();
    const task = find(path, name);
    if (!task) return fail('NotFound', 'The system cannot find the file specified.');
    if (!allowed(task, 'Delete') && !allowed(task, 'Write')) {
      audit('delete', task, false, 'AccessDenied'); publish();
      return fail('AccessDenied', 'Access is denied.');
    }
    if (running.has(keyOf(task.path, task.name))) stop(task.path, task.name, { system: true });
    delete state().tasks[keyOf(task.path, task.name)];
    audit('delete', task, true);
    changed();
    return { ok: true };
  }

  /* ---------------- XML / SDDL ---------------- */
  const xmlEsc = s => String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  function toXml(task) {
    const t = view(task);
    const triggers = t.triggers.map(tr =>
      `    <CalendarTrigger>\n      <StartBoundary>${new Date().toISOString().slice(0, 10)}T${tr.at || '09:00'}:00</StartBoundary>\n      <Enabled>${tr.enabled}</Enabled>\n      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>\n    </CalendarTrigger>`).join('\n');
    const actions = t.actions.map(a =>
      `    <Exec>\n      <Command>${xmlEsc(a.execute)}</Command>\n      <Arguments>${xmlEsc(a.arguments)}</Arguments>\n      <WorkingDirectory>${xmlEsc(a.workingDirectory)}</WorkingDirectory>\n    </Exec>`).join('\n');
    return `<?xml version="1.0" encoding="UTF-16"?>\n<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n  <RegistrationInfo>\n    <Date>${xmlEsc(t.registration.date)}</Date>\n    <Author>${xmlEsc(t.author)}</Author>\n    <URI>${xmlEsc(t.path + t.name)}</URI>\n  </RegistrationInfo>\n  <Triggers>\n${triggers}\n  </Triggers>\n  <Principals>\n    <Principal id="Author">\n      <UserId>${xmlEsc(t.principal.sid || t.principal.userId)}</UserId>\n      <LogonType>${xmlEsc(t.principal.logonType)}</LogonType>\n      <RunLevel>${t.principal.runLevel === 'Highest' ? 'HighestAvailable' : 'LeastPrivilege'}</RunLevel>\n    </Principal>\n  </Principals>\n  <Settings>\n    <MultipleInstancesPolicy>${xmlEsc(t.settings.multipleInstances)}</MultipleInstancesPolicy>\n    <AllowStartOnDemand>${t.settings.allowDemandStart}</AllowStartOnDemand>\n    <Enabled>${t.settings.enabled}</Enabled>\n  </Settings>\n  <Actions Context="Author">\n${actions}\n  </Actions>\n</Task>`;
  }
  function sddl(task) {
    const alias = { [ADMIN_SID]: 'BA', [SYSTEM_SID]: 'SY', [USERS_SID]: 'BU' };
    const rights = { Read: 'GR', Run: 'GX', Write: 'GW', Delete: 'SD' };
    const aces = (task.security.aces || []).map(ace =>
      `(${ace.type === 'deny' ? 'D' : 'A'};;${ace.rights.map(r => rights[r] || '').join('')};;;${alias[ace.sid] || ace.sid})`).join('');
    return `O:${alias[task.security.owner] || task.security.owner}G:SYD:${aces}`;
  }

  /* The Schedule service itself lives in the kernel SCM like every
   * other service, so sc.exe query Schedule / Get-Service / services.msc
   * agree with the scheduler. Registered on first use (every Windows
   * install has it), started Automatic as Local System. */
  function ensureService() {
    try {
      const machine = WS.kvm && WS.kvm.machine();
      const manager = machine && machine.services;
      if (!manager) return;
      if (!manager.has('Schedule')) {
        manager.register({
          name: 'Schedule', displayName: 'Task Scheduler', defaultStartupType: 'auto',
          logonAccount: 'Local System',
          binaryPath: 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p',
          serviceType: 'share',
          description: 'Enables a user to configure and schedule automated tasks on this computer.'
        });
      }
      const view = manager.get('Schedule');
      if (view && view.status !== 'running' && view.startupType !== 'disabled')
        manager.start('Schedule').then(() => publish()).catch(() => {});
    } catch (e) { /* SCM may not be ready during early boot */ }
  }

  /* ---------------- Lab 09 fixture ---------------- */
  function ensure() {
    ensureService();
    if (ensuring) return;
    const st = state();
    if (WS.context && WS.context.labId === 'windows-logon-types') {
      if (st.logonTypesSeeded) return;
      const batch = WS.sam && WS.sam.user ? WS.sam.user('batchstudent') : null;
      if (!batch) return;
      ensuring = true;
      try {
        if (WS.sec && WS.sec.ensureLogonTypesLab) WS.sec.ensureLogonTypesLab();
        const task = normalizeDef({
          name: 'BatchReport', path: '\\WinLab\\', author: 'WS01\\labadmin',
          description: 'Lab 22 batch logon report (Password principal).',
          principal: { userId: 'WS01\\batchstudent', sid: batch.sid,
            logonType: 'Password', runLevel: 'Limited', credentialRef: 'task:BatchReport' },
          triggers: [{ type: 'Daily', at: '06:00', enabled: true }],
          actions: [{ execute: 'C:\\Windows\\System32\\cmd.exe',
            arguments: '/d /c "echo %DATE% %TIME% batchstudent >> C:\\WinLab-Logon\\batch.log"',
            workingDirectory: 'C:\\WinLab-Logon' }],
          settings: { enabled: true, allowDemandStart: true, multipleInstances: 'IgnoreNew' }
        });
        task.security = defaultSecurity(batch.sid);
        // Teaching task: the filtered desktop token may start it;
        // the batch logon itself is still rights-checked as batchstudent.
        task.security.aces.push({ sid: USERS_SID, type: 'allow', rights: ['Read', 'Run'] });
        st.tasks[keyOf(task.path, task.name)] = task;
        st.logonTypesSeeded = true;
        changed();
        if (WS.sec && WS.sec.publishLogonTypesLab) WS.sec.publishLogonTypesLab();
      } catch (e) { /* retry on next access */ } finally { ensuring = false; }
      return;
    }
    if (!WS.context || WS.context.labId !== 'windows-scheduled-tasks' || st.seeded) return;
    const labadmin = WS.sam && WS.sam.user ? WS.sam.user('labadmin') : null;
    const alice = WS.sam && WS.sam.user ? WS.sam.user('alice') : null;
    const bob = WS.sam && WS.sam.user ? WS.sam.user('bob') : null;
    if (!labadmin || !alice || !bob) return; // SAM not ready yet; retry on next access
    ensuring = true;
    try {
      const system = {
        loggedIn: true, user: 'SYSTEM', principalName: 'SYSTEM', principalSid: SYSTEM_SID,
        accountAuthority: 'wellknown', tokenSids: [SYSTEM_SID, 'S-1-1-0', 'S-1-5-11', 'S-1-5-6'],
        uac: { currentToken: { tokenSids: [SYSTEM_SID, 'S-1-1-0', 'S-1-5-11', 'S-1-5-6'], denyOnlySids: [], integrityLevel: 'System', isElevated: true } }
      };
      const ace = (sid, rights) => ({ sid, type: 'allow', rights, oi: true, ci: true, inherited: false });
      const seedDir = (path, owner, aces) => {
        WS.fs.mkdir(path, null, { existOk: true });
        WS.fs.setSecurity(path, null, { owner, protected: true, aces });
      };
      WS.fs.withIdentity(system, () => {
        WS.fs.mkdir('C:\\WinLab-Tasks', null, { existOk: true });
        WS.fs.setSecurity('C:\\WinLab-Tasks', null, {
          owner: ADMIN_SID, protected: true,
          aces: [ace(ADMIN_SID, 'F'), ace(SYSTEM_SID, 'F'), ace(USERS_SID, 'RX')]
        });
        seedDir('C:\\WinLab-Tasks\\Daily', labadmin.sid,
          [ace(labadmin.sid, 'M'), ace(ADMIN_SID, 'F'), ace(SYSTEM_SID, 'F'), ace(USERS_SID, 'RX')]);
        seedDir('C:\\WinLab-Tasks\\Maintenance', ADMIN_SID,
          [ace(ADMIN_SID, 'F'), ace(SYSTEM_SID, 'F'), ace(USERS_SID, 'RX')]);
        seedDir('C:\\WinLab-Tasks\\Inventory', ADMIN_SID,
          [ace(ADMIN_SID, 'F'), ace(SYSTEM_SID, 'F'), ace(alice.sid, 'M'), ace(USERS_SID, 'RX')]);
      });
      const cmd = 'C:\\Windows\\System32\\cmd.exe';
      const mk = (name, principal, at, dir, log, security) => normalizeDef({
        name, path: '\\WinLab\\', author: 'WS01\\labadmin',
        principal, triggers: [{ type: 'Daily', at, enabled: true }],
        actions: [{ execute: cmd, arguments: `/d /c "echo %DATE% %TIME% >> ${dir}\\${log}"`, workingDirectory: dir }],
        settings: { enabled: true, allowDemandStart: true, multipleInstances: 'IgnoreNew' },
        security
      });
      const daily = mk('DailyReport',
        { userId: 'WS01\\labadmin', sid: labadmin.sid, logonType: 'Interactive', runLevel: 'Limited' },
        '09:00', 'C:\\WinLab-Tasks\\Daily', 'report.log', null);
      daily.security = defaultSecurity(labadmin.sid);
      const maintenance = mk('MaintenanceReport',
        { userId: 'NT AUTHORITY\\SYSTEM', sid: SYSTEM_SID, logonType: 'ServiceAccount', runLevel: 'Highest' },
        '03:00', 'C:\\WinLab-Tasks\\Maintenance', 'report.log', null);
      maintenance.security = {
        owner: ADMIN_SID,
        aces: [
          { sid: ADMIN_SID, type: 'allow', rights: ['Read', 'Run', 'Write', 'Delete'] },
          { sid: SYSTEM_SID, type: 'allow', rights: ['Read', 'Run', 'Write', 'Delete'] },
          { sid: USERS_SID, type: 'allow', rights: ['Read'] }
        ]
      };
      const inventory = mk('InventoryCheck',
        { userId: 'NT AUTHORITY\\SYSTEM', sid: SYSTEM_SID, logonType: 'ServiceAccount', runLevel: 'Highest' },
        '07:15', 'C:\\WinLab-Tasks\\Inventory', 'inventory.log', null);
      inventory.security = clone(maintenance.security);
      for (const t of [daily, maintenance, inventory]) st.tasks[keyOf(t.path, t.name)] = t;
      if (WS.evt && WS.evt.setLogProps) WS.evt.setLogProps(LOG, { enabled: true });
      st.seeded = true;
      changed();
    } catch (e) {
      // fs/SAM may not be ready during early boot; retry on next access
    } finally { ensuring = false; }
  }
  // Daily triggers fire on the simulated clock (minute granularity).
  let lastTickMinute = '';
  setInterval(() => {
    try {
      ensure();
      const now = new Date();
      const stamp = now.toISOString().slice(0, 16);
      if (stamp === lastTickMinute) return;
      lastTickMinute = stamp;
      const hhmm = String(now.getHours()).padStart(2, '0') + ':' + String(now.getMinutes()).padStart(2, '0');
      for (const task of Object.values(state().tasks)) {
        if (!task.settings.enabled) continue;
        if ((task.triggers || []).some(tr => tr.enabled && tr.type === 'Daily' && tr.at === hhmm)) {
          event(107, task, `Task Scheduler launched "${task.path + task.name}" task instance due to a time trigger.`);
          run(task.path, task.name, { system: true });
        }
      }
    } catch (e) { /* scheduler tick is best-effort */ }
  }, 15000);

  WS.tasks = Object.freeze({
    list, get, find: (path, name) => { const t = find(path, name); return t ? view(t) : null; },
    folders, run, stop, register, update, setEnabled, remove,
    toXml: (path, name) => { const t = find(path, name); return t ? toXml(t) : null; },
    sddl: (path, name) => { const t = find(path, name); return t ? sddl(t) : null; },
    allowed: (path, name, right) => { const t = find(path, name); return t ? allowed(t, right) : false; },
    normalizePath, splitFull, publish, ensure
  });
})();
