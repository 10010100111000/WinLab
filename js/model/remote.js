/* Cross-machine remote access: RDP (Lab 29) and WinRM/PowerShell
 * Remoting (Lab 30).
 *
 * The host protocol handler owns the network path (resolution, TCP,
 * firewall, service/listener, certificate name) and delivers the
 * request to the target machine's guest through the MachineKernel
 * 'remote:request' event. This module is the target endpoint: it
 * authenticates against the local SAM, checks logon rights /
 * endpoint authorization, creates a real logon token (type 10 RDP,
 * type 3 WinRM) and executes under that identity. The client side
 * (mstsc, Invoke-Command) only sends requests; output is produced
 * on the target. Passwords pass only to the auth engine and are
 * never recorded in audit, snapshots or events.
 */
(function () {
  'use strict';
  const WS = window.WS;
  const LABS = ['windows-rdp', 'windows-winrm'];
  const isRemoteLab = () => !!(WS.context && LABS.includes(WS.context.labId));
  const machine = () => WS.kvm && WS.kvm.machine && WS.kvm.machine();
  const same = (a, b) => !!a && !!b && String(a).toLowerCase() === String(b).toLowerCase();

  /* ---------------- configuration (shared host/guest state) ---------------- */
  const DEFAULT_CONFIG = () => ({
    rdp: { enabled: false, nla: true, redirectionAllowed: true, securityLayer: 2 },
    winrm: {
      listeners: [
        { transport: 'HTTPS', port: 5986, address: '*', hostname: WS.sys.name,
          thumbprint: 'A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4', enabled: true },
        { transport: 'HTTP', port: 5985, address: '*', hostname: '',
          thumbprint: '', enabled: false }
      ],
      endpoints: [
        { name: 'microsoft.powershell', allowGroups: ['S-1-5-32-544', 'S-1-5-32-580'],
          allowUsers: [], runAsUser: '' },
        { name: 'WinLab.ReadOnly', allowGroups: ['S-1-5-32-544'],
          allowUsers: ['alice'], runAsUser: '' }
      ],
      auth: { Negotiate: true, Kerberos: true, NTLM: true, Basic: false, CredSSP: false },
      trustedHosts: '',
      allowUnencrypted: false
    }
  });
  function config() {
    const m = machine();
    const stored = m ? m.getExtensionState('remote.config') : null;
    const base = DEFAULT_CONFIG();
    if (!stored) return base;
    return {
      rdp: { ...base.rdp, ...(stored.rdp || {}) },
      winrm: { ...base.winrm, ...(stored.winrm || {}) }
    };
  }
  function saveConfig(next) {
    const m = machine();
    if (m) m.setExtensionState('remote.config', next);
    publish();
    return next;
  }
  function updateConfig(patch) {
    const cur = config();
    if (patch.rdp) cur.rdp = { ...cur.rdp, ...patch.rdp };
    if (patch.winrm) cur.winrm = { ...cur.winrm, ...patch.winrm };
    return saveConfig(cur);
  }

  /* ---------------- audit + checker snapshot ---------------- */
  const auditLog = [];
  const executions = [];
  let seq = 0;
  function record(action, detail, ok, identity, extra = {}) {
    if (!isRemoteLab()) return;
    const facts = WS.sec && WS.sec.tokenFacts
      ? WS.sec.tokenFacts(identity || WS.session) : {};
    auditLog.push({ id: ++seq, action, detail: detail || null, ok: !!ok,
      at: new Date().toISOString(), machine: WS.sys.name,
      principalName: facts.principalName || null,
      principalSid: facts.principalSid || null, ...extra });
    if (auditLog.length > 800) auditLog.splice(0, auditLog.length - 800);
    publish();
  }

  const rdpSessions = new Map();   // id -> session (identity kept guest-side)
  const winrmSessions = new Map(); // id -> session (PS Session kept guest-side)
  let rdpSeq = 0, winrmSeq = 0;

  function publicRdp(s) {
    return { id: s.id, userName: s.userName, userSid: s.userSid,
      sessionId: s.sessionId, sessionName: s.sessionName, state: s.state,
      locked: !!s.locked, logonType: 10, authenticationId: s.authenticationId,
      targetLogonId: s.targetLogonId, logonSid: s.logonSid,
      tokenSids: s.tokenSids, integrityLevel: s.integrityLevel,
      isElevated: s.isElevated, sourceMachine: s.sourceMachine,
      sourceIp: s.sourceIp, nla: s.nla, redirection: s.redirection,
      processes: s.processes.map(p => ({ ...p })),
      logonTime: s.logonTime, eventRecord: s.eventRecord };
  }
  function publicWinrm(s) {
    return { id: s.id, userName: s.userName, userSid: s.userSid,
      endpoint: s.endpoint, state: s.state, hostPid: s.hostPid,
      runspaceId: s.runspaceId, authenticationId: s.authenticationId,
      targetLogonId: s.targetLogonId, tokenSids: s.tokenSids,
      integrityLevel: s.integrityLevel, isElevated: s.isElevated,
      sourceMachine: s.sourceMachine, sourceIp: s.sourceIp,
      variables: [...s.ps.globals.keys()].filter(k =>
        !['true', 'false', 'null', '?', 'home', 'host', 'pid', 'psversiontable',
          'erroractionpreference', 'confirmpreference', 'warningpreference',
          'verbosepreference', 'debugpreference', 'ofs', 'psedition',
          'pscompatibleversions', 'buildversion', 'clrversion', 'wsmanstackversion',
          'psremotingprotocolversion', 'serializationversion', 'profile',
          'pshome', 'shellid'].includes(k)),
      created: s.created };
  }
  function relevantEvents() {
    if (!WS.evt) return [];
    const out = [];
    const pick = (log, ids) => {
      try {
        for (const e of WS.evt.list(log)) {
          if (ids && !ids.includes(e.id)) continue;
          out.push({ log, record: e.record, id: e.id, time: e.time,
            source: e.source, data: e.data || null });
        }
      } catch (err) { /* log may not exist yet */ }
    };
    pick('Security', [4624, 4625, 4634, 4647, 4778, 4779]);
    pick('Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational');
    pick('Microsoft-Windows-TerminalServices-LocalSessionManager/Operational');
    pick('Microsoft-Windows-WinRM/Operational');
    pick('Microsoft-Windows-PowerShell/Operational', [4103, 4104]);
    pick('Windows PowerShell', [400, 403, 600]);
    return out.slice(-300);
  }
  function publish() {
    if (!isRemoteLab()) return;
    try {
      const m = machine(); if (!m) return;
      const users = WS.sam && WS.sam.users ? WS.sam.users()
        .map(u => ({ name: u.name, sid: u.sid, enabled: u.enabled })) : [];
      const groups = WS.sam && WS.sam.groups ? WS.sam.groups()
        .map(g => ({ name: g.name, sid: g.sid, memberSids: [...(g.memberSids || [])],
          members: [...(g.members || [])] })) : [];
      const services = {};
      for (const name of ['TermService', 'WinRM']) {
        const s = WS.svc && WS.svc.get ? WS.svc.get(name) : null;
        services[name] = s ? { name: s.name, status: s.status, startType: s.startType,
          logon: s.logon, processId: WS.proc && WS.proc.pidOfService
            ? WS.proc.pidOfService(name) : 0 } : null;
      }
      const ports = m.ports && m.ports.list ? m.ports.list()
        .map(b => ({ protocol: b.protocol, port: b.port, address: b.address,
          serviceName: b.serviceName })) : [];
      const fw = WS.fw && WS.fw.rules ? WS.fw.rules()
        .filter(r => /Remote Desktop|Windows Remote Management|File and Printer Sharing/.test(r.group || ''))
        .map(r => ({ name: r.name, displayName: r.displayName, group: r.group,
          direction: r.direction, protocol: r.protocol, localPort: r.localPort,
          profile: r.profile, action: r.action, enabled: r.enabled,
          remoteAddress: r.remoteAddress })) : [];
      const rights = WS.sec && WS.sec.effectiveUserRights
        ? WS.sec.effectiveUserRights() : {};
      m.setVolatile('lab.remote', {
        audit: auditLog.slice(), executions: executions.slice(-200),
        config: config(), users, groups, services, ports, firewall: fw,
        rights: {
          SeRemoteInteractiveLogonRight: rights.SeRemoteInteractiveLogonRight || [],
          SeDenyRemoteInteractiveLogonRight: rights.SeDenyRemoteInteractiveLogonRight || [],
          SeNetworkLogonRight: rights.SeNetworkLogonRight || [],
          SeDenyNetworkLogonRight: rights.SeDenyNetworkLogonRight || []
        },
        system: { computerName: WS.sys.name,
          rdpEnabled: !!(WS.sys.view && WS.sys.view().rdpEnabled),
          rdpNla: !WS.sys.view || WS.sys.view().rdpNla !== false },
        rdpSessions: [...rdpSessions.values()].map(publicRdp),
        winrmSessions: [...winrmSessions.values()].map(publicWinrm),
        events: relevantEvents(),
        auditPolicy: WS.evt && WS.evt.auditSubcategoryMode ? {
          logon: WS.evt.auditSubcategoryMode('Logon'),
          logoff: WS.evt.auditSubcategoryMode('Logoff') } : null
      });
    } catch (err) { /* checker snapshot is best-effort */ }
  }

  /* ---------------- events written from real transitions ---------------- */
  function tsEvent(channel, id, message, data) {
    if (!WS.evt) return null;
    const log = channel === 'rcm'
      ? 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'
      : 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational';
    return WS.evt.write(log, { id,
      source: channel === 'rcm'
        ? 'Microsoft-Windows-TerminalServices-RemoteConnectionManager'
        : 'Microsoft-Windows-TerminalServices-LocalSessionManager',
      level: 'Information', task: 'None', message, data });
  }
  function winrmEvent(id, message, data) {
    if (!WS.evt) return null;
    return WS.evt.write('Microsoft-Windows-WinRM/Operational', { id,
      source: 'Microsoft-Windows-WinRM', level: 'Information',
      task: 'None', message, data });
  }
  function securitySessionEvent(id, session, sourceIp) {
    // 4778/4779 (session reconnect/disconnect). Written only when the
    // Logon audit subcategory records success, mirroring 4624 gating.
    if (!WS.evt || !WS.evt.audit) return null;
    const mode = WS.evt.auditSubcategoryMode
      ? WS.evt.auditSubcategoryMode('Logon') : 3;
    if (mode != null && (mode & 1) === 0) return null;
    const data = { TargetUserName: session.userName,
      TargetDomainName: WS.sys.name, TargetLogonId: session.targetLogonId,
      SessionName: session.sessionName, ClientName: session.sourceMachine || '-',
      ClientAddress: sourceIp || session.sourceIp || '-' };
    return WS.evt.write('Security', { id,
      source: 'Microsoft-Windows-Security-Auditing', level: 'Audit Success',
      task: id === 4778 ? 'Session reconnected' : 'Session disconnected',
      message: (id === 4778
        ? 'A session was reconnected to a Window Station.'
        : 'A session was disconnected from a Window Station.')
        + `\n\nAccount:\n\tAccount Name:\t\t${session.userName}`
        + `\n\tAccount Domain:\t\t${WS.sys.name}`
        + `\n\tLogon ID:\t\t${session.targetLogonId}`
        + `\n\nSession:\n\tSession Name:\t\t${session.sessionName}`
        + `\n\nClient Information:\n\tClient Name:\t\t${data.ClientName}`
        + `\n\tClient Address:\t\t${data.ClientAddress}`,
      data });
  }

  /* ---------------- script execution on the target ---------------- */
  function serializeValue(v) {
    if (v == null || typeof v === 'string' || typeof v === 'number'
      || typeof v === 'boolean') return v;
    if (v instanceof Date) return { __date: v.toISOString() };
    if (Array.isArray(v)) return v.map(serializeValue);
    if (WS.ps && v instanceof WS.ps.PSHashtable)
      return { __hash: v.entries().map(([k, val]) => [k, serializeValue(val)]) };
    if (typeof v === 'object') {
      const props = {};
      for (const k of Object.keys(v)) {
        if (k.startsWith('__')) continue;
        try { props[k] = serializeValue(v[k]); } catch (err) { props[k] = null; }
      }
      return { __type: v.__type || 'System.Management.Automation.PSCustomObject', props };
    }
    return String(v);
  }
  const psLiteral = v => v == null ? '$null'
    : typeof v === 'string' ? "'" + v.replace(/'/g, "''") + "'"
    : typeof v === 'boolean' ? (v ? '$true' : '$false')
    : Array.isArray(v) ? '@(' + v.map(psLiteral).join(',') + ')'
    : String(v);

  async function runScript(session, script, opts = {}) {
    const ps = session.ps;
    const errorsBefore = ps.errors.length;
    for (const [name, value] of Object.entries(opts.using || {}))
      ps.globals.set('using:' + name.toLowerCase(), { name: 'using:' + name, value });
    let src = String(script || '');
    if (opts.argumentList && opts.argumentList.length)
      src = '& { ' + src + ' } ' + opts.argumentList.map(psLiteral).join(' ');
    const capture = [];
    const written = [];
    const prevConsole = ps.console;
    ps.console = { cols: () => 160, write: t => written.push(t),
      setProgress: () => {}, readLine: async () => null, disposed: false };
    ps.errorSink = [];
    try {
      await WS.fs.withIdentity(session.identity, () => ps.executeAs(src, { capture }));
    } finally {
      ps.console = prevConsole;
    }
    const errors = ps.errorSink.splice(0).map(e => ({
      message: e.message || String(e), id: e.id || null,
      category: e.category || null }));
    ps.errors.length = errorsBefore;
    return { output: capture.map(serializeValue),
      text: written.join(''), errors,
      hostPid: session.hostPid, runspaceId: session.runspaceId };
  }

  function spawnHost(session, image, cmdLine) {
    if (!WS.proc || !WS.proc.spawn) return 0;
    const proc = WS.proc.spawn({ image, cmdLine, identity: session.identity,
      user: session.userName, session: session.sessionId ?? 0, kind: 'app' });
    return proc ? proc.pid : 0;
  }

  async function networkLogon(req, endpointName) {
    const logon = await WS.sec.logonTypeLogon({
      username: req.username, password: req.password, typeName: 'Network',
      caller: WS.session, packageName: 'NTLM', logonProcess: 'NtLmSsp',
      processName: 'C:\\Windows\\System32\\svchost.exe',
      ipAddress: req.sourceIp || '-', workstation: req.sourceMachine || '-',
      sessionId: 0, desktop: false,
      source: 'WinRM ' + (endpointName || 'microsoft.powershell'),
      related: { endpoint: endpointName || 'microsoft.powershell' } });
    return logon;
  }
  function endpointAllows(endpoint, identity) {
    const sids = (identity.uac && identity.uac.currentToken
      && identity.uac.currentToken.tokenSids) || identity.tokenSids || [];
    if ((endpoint.allowGroups || []).some(g => sids.includes(g))) return true;
    if ((endpoint.allowUsers || []).some(u => same(u, identity.principalName))) return true;
    return false;
  }
  async function openWinrmSession(req, endpointName) {
    const cfg = config();
    const endpoint = (cfg.winrm.endpoints || [])
      .find(e => same(e.name, endpointName || 'microsoft.powershell'));
    if (!endpoint) return { ok: false, code: 'EndpointNotFound', stage: 'endpoint',
      message: `The WinRM client cannot process the request. The destination computer `
        + `does not have a session configuration named ${endpointName}.` };
    const logon = await networkLogon(req, endpoint.name);
    if (!logon.ok) {
      record('winrm-auth', endpoint.name, false, WS.session,
        { targetName: String(req.username || '').replace(/^.*\\/, ''),
          code: logon.code, stage: 'authentication' });
      winrmEvent(91, `WSMan operation CreateShell failed for user `
        + `${String(req.username || '')}: authentication failed.`,
        { User: String(req.username || ''), Endpoint: endpoint.name });
      return { ok: false, code: logon.code || 'INVALID_CREDENTIALS',
        stage: 'authentication',
        message: 'Access is denied. The user name or password is incorrect, '
          + 'or the logon type is not granted.' };
    }
    if (!endpointAllows(endpoint, logon.identity)) {
      WS.sec.endLogonContext(logon.context);
      record('winrm-endpoint', endpoint.name, false, logon.identity,
        { code: 'EndpointAccessDenied', stage: 'endpoint' });
      winrmEvent(91, `WSMan operation CreateShell failed: user `
        + `${logon.identity.principalName} is not authorized for endpoint ${endpoint.name}.`,
        { User: logon.identity.principalName, Endpoint: endpoint.name });
      return { ok: false, code: 'EndpointAccessDenied', stage: 'endpoint',
        message: `Access is denied. ${WS.sys.name}\\${logon.identity.principalName} `
          + `is not authorized to use the ${endpoint.name} endpoint.` };
    }
    const session = { id: 'winrm-' + (++winrmSeq), state: 'Opened',
      userName: logon.identity.principalName, userSid: logon.identity.principalSid,
      endpoint: endpoint.name, identity: logon.identity, context: logon.context,
      authenticationId: logon.identity.authenticationId,
      targetLogonId: logon.context.targetLogonId,
      tokenSids: logon.context.tokenSids,
      integrityLevel: logon.context.integrityLevel,
      isElevated: logon.context.isElevated,
      sourceMachine: req.sourceMachine, sourceIp: req.sourceIp,
      runspaceId: WS.util.guid(), created: new Date().toISOString(),
      sessionId: 0, hostPid: 0, ps: null };
    session.hostPid = spawnHost(session, 'wsmprovhost.exe',
      'C:\\Windows\\System32\\wsmprovhost.exe -Embedding');
    session.ps = new WS.ps.Session({ identity: logon.identity,
      cwd: 'C:\\Users\\' + logon.identity.principalName });
    session.ps.pid = session.hostPid || undefined;
    winrmSessions.set(session.id, session);
    record('winrm-session', endpoint.name, true, logon.identity,
      { sessionId: session.id, hostPid: session.hostPid,
        targetLogonId: session.targetLogonId });
    winrmEvent(6, `WSMan operation CreateShell completed for user `
      + `${session.userName} on endpoint ${endpoint.name}.`,
      { User: session.userName, Endpoint: endpoint.name,
        HostPid: String(session.hostPid) });
    publish();
    return { ok: true, session };
  }
  function closeWinrmSession(session) {
    session.state = 'Closed';
    if (session.hostPid && WS.proc && WS.proc.exitSpawn)
      WS.proc.exitSpawn(session.hostPid);
    WS.sec.endLogonContext(session.context);
    winrmSessions.delete(session.id);
    publish();
  }

  /* ---------------- RDP endpoint ---------------- */
  async function rdpConnect(req) {
    const username = String(req.username || '').replace(/^.*\\/, '');
    const cfg = config();
    // One session per user (default RDS policy): reconnecting or
    // signing in again reuses the existing session instead of
    // accumulating parallel logon sessions for the same account.
    const existing = [...rdpSessions.values()].find(s =>
      same(s.userName, username));
    if (existing) {
      // Reconnect re-authenticates but reuses the logon session.
      const auth = await WS.runtime.requestEngine({ engine: 'auth',
        operation: 'local.authenticate',
        arguments: { username, password: req.password || '' } })
        .catch(e => ({ ok: false, error: { code: e.code } }));
      if (!auth.ok || auth.result.principal.sid !== existing.userSid) {
        record('rdp-connect', username, false, WS.session,
          { code: 'INVALID_CREDENTIALS', stage: 'authentication' });
        tsEvent('rcm', 1149, `Remote Desktop Services: User authentication failed. `
          + `User: ${username} Source Network Address: ${req.sourceIp || '-'}`,
          { User: username, SourceAddress: req.sourceIp || '-' });
        return { ok: false, code: 'INVALID_CREDENTIALS', stage: 'authentication',
          message: 'The user name or password is incorrect.' };
      }
      const wasAway = existing.state === 'Disconnected' || existing.locked;
      existing.state = 'Active'; existing.locked = false;
      existing.sourceMachine = req.sourceMachine; existing.sourceIp = req.sourceIp;
      if (req.redirection) existing.redirection = req.redirection;
      tsEvent('rcm', 1149, `Remote Desktop Services: User authentication succeeded. `
        + `User: ${existing.userName} Source Network Address: ${req.sourceIp || '-'}`,
        { User: existing.userName, SourceAddress: req.sourceIp || '-' });
      if (wasAway) {
        securitySessionEvent(4778, existing, req.sourceIp);
        tsEvent('lsm', 25, `Remote Desktop Services: Session reconnection succeeded. `
          + `User: ${WS.sys.name}\\${existing.userName} Session ID: ${existing.sessionId}`,
          { User: existing.userName, SessionId: String(existing.sessionId) });
        record('rdp-reconnect', username, true, existing.identity,
          { sessionId: existing.sessionId, targetLogonId: existing.targetLogonId });
      }
      record('rdp-connect', username, true, existing.identity,
        { sessionId: existing.sessionId, targetLogonId: existing.targetLogonId,
          logonType: 10, reconnected: wasAway });
      publish();
      return { ok: true, reconnected: true, session: publicRdp(existing),
        nla: cfg.rdp.nla !== false };
    }
    const logon = await WS.sec.logonTypeLogon({
      username, password: req.password, typeName: 'RemoteInteractive',
      caller: WS.session, packageName: 'Negotiate', logonProcess: 'User32',
      processName: 'C:\\Windows\\System32\\winlogon.exe',
      ipAddress: req.sourceIp || '-', workstation: req.sourceMachine || '-',
      desktop: true, source: 'Remote Desktop from ' + (req.sourceMachine || '-'),
      related: { computer: WS.sys.name } });
    if (!logon.ok) {
      record('rdp-connect', username, false, WS.session,
        { code: logon.code, stage: logon.code === 'LogonTypeDenied'
          || logon.code === 'LogonTypeNotAllowed' ? 'logon-right' : 'authentication',
          userRight: logon.userRight || null });
      tsEvent('rcm', 1149, `Remote Desktop Services: User authentication `
        + `${logon.code === 'LogonTypeDenied' || logon.code === 'LogonTypeNotAllowed'
          ? 'succeeded but the logon type is not granted' : 'failed'}. `
        + `User: ${username} Source Network Address: ${req.sourceIp || '-'}`,
        { User: username, SourceAddress: req.sourceIp || '-', Code: logon.code || '' });
      return { ok: false, code: logon.code, stage: 'authentication',
        userRight: logon.userRight,
        message: logon.code === 'LogonTypeDenied' || logon.code === 'LogonTypeNotAllowed'
          ? 'The requested logon type is not granted (0xC000015B). '
            + 'The account does not have the RemoteInteractive logon right on '
            + WS.sys.name + '.'
          : 'The user name or password is incorrect.' };
    }
    const session = { id: 'rdp-' + (++rdpSeq), state: 'Active', locked: false,
      userName: logon.identity.principalName, userSid: logon.identity.principalSid,
      sessionId: logon.context.sessionId,
      sessionName: 'rdp-tcp#' + logon.context.sessionId,
      identity: logon.identity, context: logon.context,
      authenticationId: logon.identity.authenticationId,
      targetLogonId: logon.context.targetLogonId,
      logonSid: logon.context.logonSid, tokenSids: logon.context.tokenSids,
      integrityLevel: logon.context.integrityLevel,
      isElevated: logon.context.isElevated,
      sourceMachine: req.sourceMachine, sourceIp: req.sourceIp,
      nla: cfg.rdp.nla !== false,
      redirection: req.redirection || { clipboard: true, drives: [] },
      processes: [], logonTime: new Date().toISOString(),
      eventRecord: logon.context.eventRecord, ps: null, hostPid: 0 };
    session.hostPid = spawnHost(session, 'explorer.exe',
      'C:\\Windows\\explorer.exe');
    session.processes.push({ pid: session.hostPid, image: 'explorer.exe',
      userName: session.userName, sessionId: session.sessionId });
    session.ps = new WS.ps.Session({ identity: logon.identity,
      cwd: 'C:\\Users\\' + session.userName });
    session.ps.pid = session.hostPid || undefined;
    rdpSessions.set(session.id, session);
    tsEvent('rcm', 1149, `Remote Desktop Services: User authentication succeeded. `
      + `User: ${session.userName} Source Network Address: ${req.sourceIp || '-'}`,
      { User: session.userName, SourceAddress: req.sourceIp || '-' });
    tsEvent('lsm', 21, `Remote Desktop Services: Session logon succeeded. `
      + `User: ${WS.sys.name}\\${session.userName} Session ID: ${session.sessionId}`,
      { User: session.userName, SessionId: String(session.sessionId) });
    tsEvent('lsm', 22, `Remote Desktop Services: Shell start notification received. `
      + `User: ${WS.sys.name}\\${session.userName} Session ID: ${session.sessionId}`,
      { User: session.userName, SessionId: String(session.sessionId) });
    record('rdp-connect', session.userName, true, logon.identity,
      { sessionId: session.sessionId, targetLogonId: session.targetLogonId,
        logonType: 10 });
    publish();
    return { ok: true, reconnected: false, session: publicRdp(session),
      nla: session.nla };
  }
  function rdpSessionOf(req) {
    if (req.sessionId) return rdpSessions.get(req.sessionId) || null;
    const username = String(req.username || '').replace(/^.*\\/, '');
    return [...rdpSessions.values()].find(s => same(s.userName, username)) || null;
  }

  /* ---------------- request dispatch (target side) ---------------- */
  async function handleRequest(req) {
    const kind = req.kind;
    if (kind === 'rdp-connect') return rdpConnect(req);
    if (kind === 'rdp-disconnect' || kind === 'rdp-lock' || kind === 'rdp-logoff'
      || kind === 'rdp-exec' || kind === 'rdp-notepad'
      || kind === 'rdp-redirect-copy') {
      const s = rdpSessionOf(req);
      if (!s) return { ok: false, code: 'NoSession',
        message: 'No Remote Desktop session to operate on.' };
      if (kind === 'rdp-disconnect') {
        if (s.state !== 'Active') return { ok: false, code: 'NotActive',
          message: 'The session is not active.' };
        s.state = 'Disconnected';
        securitySessionEvent(4779, s, req.sourceIp);
        tsEvent('lsm', 24, `Remote Desktop Services: Session has been disconnected. `
          + `User: ${WS.sys.name}\\${s.userName} Session ID: ${s.sessionId}`,
          { User: s.userName, SessionId: String(s.sessionId) });
        record('rdp-disconnect', s.userName, true, s.identity,
          { sessionId: s.sessionId,
            processes: s.processes.map(p => p.pid) });
        publish();
        return { ok: true, session: publicRdp(s) };
      }
      if (kind === 'rdp-lock') {
        s.locked = true;
        record('rdp-lock', s.userName, true, s.identity, { sessionId: s.sessionId });
        publish();
        return { ok: true, session: publicRdp(s) };
      }
      if (kind === 'rdp-logoff') {
        for (const p of s.processes)
          if (WS.proc && WS.proc.exitSpawn) WS.proc.exitSpawn(p.pid);
        const ended = { ...publicRdp(s), state: 'LoggedOff', processes: [] };
        WS.sec.endLogonContext(s.context);
        rdpSessions.delete(s.id);
        tsEvent('lsm', 23, `Remote Desktop Services: Session logoff succeeded. `
          + `User: ${WS.sys.name}\\${s.userName} Session ID: ${s.sessionId}`,
          { User: s.userName, SessionId: String(s.sessionId) });
        record('rdp-logoff', s.userName, true, s.identity,
          { sessionId: s.sessionId });
        publish();
        return { ok: true, session: ended };
      }
      if (s.state !== 'Active' || s.locked)
        return { ok: false, code: 'SessionNotActive',
          message: 'The Remote Desktop session is disconnected or locked.' };
      if (kind === 'rdp-notepad') {
        const pid = spawnHost(s, 'notepad.exe', 'C:\\Windows\\System32\\notepad.exe');
        s.processes.push({ pid, image: 'notepad.exe', userName: s.userName,
          sessionId: s.sessionId, text: String(req.text || '') });
        record('rdp-notepad', s.userName, true, s.identity,
          { sessionId: s.sessionId, pid });
        publish();
        return { ok: true, pid, session: publicRdp(s) };
      }
      if (kind === 'rdp-redirect-copy') {
        // Drive redirection: the client supplies the file over the
        // virtual channel; the write happens on the target under the
        // session token, only when the client requested the drive and
        // server policy allows redirection.
        const cfg = config();
        const drives = (s.redirection && s.redirection.drives) || [];
        // Server policy: fDisableCdm=1 under the Terminal Services
        // policy key disables client drive redirection (GPO-backed).
        let policyDisabled = cfg.rdp.redirectionAllowed === false;
        try {
          const v = WS.registry && WS.registry.getValue(
            'HKLM\\Software\\Policies\\Microsoft\\Windows NT\\Terminal Services',
            'fDisableCdm', { system: true });
          if (v && Number(v.data) === 1) policyDisabled = true;
        } catch (err) { /* policy key absent = allowed */ }
        if (policyDisabled || !drives.includes(req.drive)) {
          record('rdp-redirect-copy', String(req.file || ''), false, s.identity,
            { code: 'RedirectionDenied', sessionId: s.sessionId });
          publish();
          return { ok: false, code: 'RedirectionDenied',
            message: policyDisabled
              ? 'Drive redirection is disabled by policy on ' + WS.sys.name + '.'
              : `Drive ${req.drive}: was not redirected for this session.` };
        }
        const dest = 'C:\\Users\\' + s.userName + '\\' + String(req.file || 'hello.txt');
        try {
          await WS.fs.withIdentity(s.identity,
            () => WS.fs.writeFile(dest, String(req.content || '')));
        } catch (err) {
          record('rdp-redirect-copy', String(req.file || ''), false, s.identity,
            { code: 'AccessDenied', sessionId: s.sessionId });
          publish();
          return { ok: false, code: 'AccessDenied',
            message: 'Access to ' + dest + ' is denied for ' + s.userName + '.' };
        }
        record('rdp-redirect-copy', String(req.file || ''), true, s.identity,
          { sessionId: s.sessionId, dest });
        publish();
        return { ok: true, dest, session: publicRdp(s) };
      }
      // rdp-exec: run in the session's PowerShell under its token.
      const started = Date.now();
      const r = await runScript({ ps: s.ps, identity: s.identity,
        hostPid: s.hostPid, runspaceId: null }, req.script, {});
      executions.push({ id: ++seq, kind: 'rdp', userName: s.userName,
        userSid: s.userSid, sessionId: s.sessionId, hostPid: s.hostPid,
        script: String(req.script || '').slice(0, 200),
        ok: r.errors.length === 0, at: new Date(started).toISOString() });
      record('rdp-exec', String(req.script || '').slice(0, 120),
        r.errors.length === 0, s.identity, { sessionId: s.sessionId });
      publish();
      return { ok: true, ...r, session: publicRdp(s) };
    }
    if (kind === 'winrm-identify') {
      if (req.username) {
        const logon = await networkLogon(req, 'microsoft.powershell');
        if (!logon.ok) {
          record('winrm-identify', 'authenticated', false, WS.session,
            { code: logon.code, stage: 'authentication' });
          return { ok: false, code: logon.code, stage: 'authentication',
            message: 'Access is denied. The user name or password is incorrect.' };
        }
        WS.sec.endLogonContext(logon.context);
        record('winrm-identify', 'authenticated', true, logon.identity, {});
      } else {
        record('winrm-identify', 'anonymous', true, WS.session, {});
      }
      publish();
      return { ok: true, productVendor: 'Microsoft Corporation',
        productVersion: 'OS: 10.0.26100 SP: 0.0 Stack: 3.0',
        protocolVersion: 'http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd',
        authenticated: !!req.username };
    }
    if (kind === 'winrm-invoke' || kind === 'winrm-session-create') {
      const opened = await openWinrmSession(req, req.configurationName);
      if (!opened.ok) return opened;
      const s = opened.session;
      if (kind === 'winrm-session-create')
        return { ok: true, session: publicWinrm(s) };
      const r = await runScript(s, req.script,
        { using: req.using, argumentList: req.argumentList });
      executions.push({ id: ++seq, kind: 'winrm-invoke', userName: s.userName,
        userSid: s.userSid, endpoint: s.endpoint, hostPid: s.hostPid,
        script: String(req.script || '').slice(0, 200),
        ok: r.errors.length === 0, at: new Date().toISOString() });
      record('winrm-invoke', String(req.script || '').slice(0, 120),
        r.errors.length === 0, s.identity,
        { endpoint: s.endpoint, hostPid: s.hostPid });
      const info = publicWinrm(s);
      closeWinrmSession(s);
      publish();
      return { ok: true, ...r, session: info };
    }
    if (kind === 'winrm-session-invoke' || kind === 'winrm-session-remove') {
      const s = winrmSessions.get(req.sessionId);
      if (!s) return { ok: false, code: 'SessionClosed', stage: 'session',
        message: 'The session is closed or does not exist on the target.' };
      if (kind === 'winrm-session-remove') {
        const info = publicWinrm(s);
        record('winrm-session-remove', s.endpoint, true, s.identity,
          { sessionId: s.id });
        closeWinrmSession(s);
        publish();
        return { ok: true, session: info };
      }
      const r = await runScript(s, req.script,
        { using: req.using, argumentList: req.argumentList });
      executions.push({ id: ++seq, kind: 'winrm-session', userName: s.userName,
        userSid: s.userSid, endpoint: s.endpoint, hostPid: s.hostPid,
        script: String(req.script || '').slice(0, 200),
        ok: r.errors.length === 0, at: new Date().toISOString() });
      record('winrm-session-invoke', String(req.script || '').slice(0, 120),
        r.errors.length === 0, s.identity,
        { endpoint: s.endpoint, hostPid: s.hostPid, sessionId: s.id });
      publish();
      return { ok: true, ...r, session: publicWinrm(s) };
    }
    if (kind === 'smb-list') {
      // Second-hop / share access: authenticate only when explicit
      // credentials are supplied; a bare network logon context carries
      // no reusable credential for the next hop.
      const share = WS.smb && WS.smb.get ? WS.smb.get(req.share || 'Public') : null;
      if (!share) return { ok: false, code: 'NetName', stage: 'share',
        message: 'The network name cannot be found.' };
      if (!req.username) {
        record('smb-list', share.name, false, WS.session,
          { code: 'NoCredentials', stage: 'second-hop' });
        return { ok: false, code: 'NoCredentials', stage: 'second-hop',
          message: 'Access is denied. The remote session does not carry '
            + 'reusable credentials for ' + WS.sys.name + ' (second hop).' };
      }
      const logon = await networkLogon(req, 'SMB');
      if (!logon.ok) {
        record('smb-list', share.name, false, WS.session,
          { code: logon.code, stage: 'authentication' });
        return { ok: false, code: logon.code, stage: 'authentication',
          message: 'Access is denied. The user name or password is incorrect.' };
      }
      let entries = [];
      try {
        entries = WS.fs.withIdentitySync(logon.identity,
          () => WS.fs.list(share.path, null, { quiet: true }).map(e => e.name));
      } catch (err) {
        WS.sec.endLogonContext(logon.context);
        record('smb-list', share.name, false, logon.identity,
          { code: 'AccessDenied', stage: 'share-acl' });
        return { ok: false, code: 'AccessDenied', stage: 'share-acl',
          message: 'Access to the share is denied for this account.' };
      }
      record('smb-list', share.name, true, logon.identity, { entries });
      WS.sec.endLogonContext(logon.context);
      publish();
      return { ok: true, share: share.name, entries,
        userName: logon.identity.principalName };
    }
    return { ok: false, code: 'NotSupported',
      message: `Remote request kind ${kind} is not supported.` };
  }

  /* ---------------- client side ---------------- */
  async function requestEngine(operation, args) {
    const response = await WS.runtime.requestEngine(
      { engine: 'protocol', operation, arguments: args });
    if (!response || !response.ok) {
      const err = (response && response.error) || {};
      return { ok: false, code: err.code || 'EngineError',
        message: err.message || 'Remote request failed.' };
    }
    return response.result;
  }
  const client = {
    resolve: name => requestEngine('remote.resolve', { target: name }),
    tcp: (name, port) => requestEngine('remote.tcp', { target: name, port }),
    request: args => requestEngine('remote.request', args)
  };

  /* ---------------- wiring ---------------- */
  let wired = false;
  function initialize() {
    if (wired) return;
    wired = true;
    const m = machine();
    if (m && m.events && m.events.on) {
      m.events.on('remote:request', ({ request, respond }) => {
        handleRequest(request || {})
          .then(respond)
          .catch(err => respond({ ok: false, code: 'EngineError',
            message: err && err.message ? err.message : String(err) }));
      });
    }
    if (WS.store && WS.store.on) {
      WS.store.on('change:firewall', publish);
      WS.store.on('change:system', publish);
      WS.store.on('change:services', publish);
    }
    publish();
  }

  WS.remote = { config, updateConfig, saveConfig, record, publish,
    initialize, client, isRemoteLab,
    rdpSessions: () => [...rdpSessions.values()].map(publicRdp),
    winrmSessions: () => [...winrmSessions.values()].map(publicWinrm) };
})();
