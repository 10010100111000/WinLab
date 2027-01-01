/* SMB share/NTFS two-layer access (Lab 27) and RPC endpoint/binding
 * model (Lab 28). Loopback adaptation, as in Lab 22: this machine is
 * the server (SERVER01 in the lesson); the client side is the SMB
 * session / RPC caller identity, the server side is the share DACL,
 * the NTFS DACL, the service database and the RPC interface registry
 * on this machine. No result is precomputed: share checks run the
 * host SRM over the stored share DACL with the session token, NTFS
 * checks run in js/model/fs.js under that same identity, and RPC
 * calls walk resolve -> endpoint mapper -> connect -> bind -> authn
 * -> authz -> dispatch against the registry below. */
(function () {
  'use strict';
  const WS = window.WS;
  const labId = () => WS.context && WS.context.labId;
  const isShareLab = () => labId() === 'windows-share-ntfs';
  const isRpcLab = () => labId() === 'windows-rpc';
  const now = () => new Date().toISOString();
  const same = (a, b) => String(a || '').toLowerCase() === String(b || '').toLowerCase();

  /* ================= Lab 27: share vs NTFS ================= */
  const shareAudit = [];
  const shareAccesses = [];
  let shareSeq = 0;
  function recordShare(action, detail, ok, identity, extra = {}) {
    if (!isShareLab()) return;
    const id = identity || WS.session || {};
    shareAudit.push({ id: ++shareSeq, action, detail: detail || null, ok: !!ok, at: now(),
      principalName: id.principalName || id.user || null,
      principalSid: id.principalSid || null, ...extra });
    if (shareAudit.length > 800) shareAudit.splice(0, shareAudit.length - 800);
    publishShareLab();
  }
  function shareEvents() {
    try {
      return (WS.evt.list('Security') || [])
        .filter(e => [5140, 5145, 4656, 4663].includes(e.id))
        .map(e => ({ id: e.id, record: e.record, level: e.level, data: e.data || {} }));
    } catch (e) { return []; }
  }
  function rawSecurity(path) {
    try {
      const sec = WS.fs.getSecurity(path, null, { quiet: true });
      return { owner: sec.owner, protected: !!sec.protected,
        aces: (sec.aces || []).map(a => ({ sid: a.sid, type: a.type, rights: a.rights,
          oi: !!a.oi, ci: !!a.ci, inherited: !!a.inherited })),
        sacl: (sec.sacl || []).map(a => ({ sid: a.sid, type: a.type, rights: a.rights })) };
    } catch (e) { return null; }
  }
  const FIXTURE_PATHS = {
    reports: 'C:\\WinLab\\ShareLab\\Reports',
    notice: 'C:\\WinLab\\ShareLab\\Reports\\notice.txt',
    draft: 'C:\\WinLab\\ShareLab\\Reports\\draft.txt',
    deleteDemo: 'C:\\WinLab\\ShareLab\\Reports\\DeleteDemo',
    deleteByFile: 'C:\\WinLab\\ShareLab\\Reports\\DeleteDemo\\ByFile\\delete-by-file.txt',
    deleteByFileDir: 'C:\\WinLab\\ShareLab\\Reports\\DeleteDemo\\ByFile',
    deleteByParent: 'C:\\WinLab\\ShareLab\\Reports\\DeleteDemo\\ByParent\\delete-by-parent.txt',
    deleteByParentDir: 'C:\\WinLab\\ShareLab\\Reports\\DeleteDemo\\ByParent',
    caseA: 'C:\\WinLab\\ShareLab\\CaseA',
    caseB: 'C:\\WinLab\\ShareLab\\CaseB',
    caseBFile: 'C:\\WinLab\\ShareLab\\CaseB\\target.txt',
    caseC: 'C:\\WinLab\\ShareLab\\CaseC',
    caseCFile: 'C:\\WinLab\\ShareLab\\CaseC\\restricted.txt'
  };
  function publishShareLab() {
    try {
      if (!isShareLab()) return;
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine();
      if (!m) return;
      const ntfs = {};
      const present = {};
      for (const [key, path] of Object.entries(FIXTURE_PATHS)) {
        present[key] = !!(WS.fs.exists && WS.fs.exists(path));
        ntfs[key] = present[key] ? rawSecurity(path) : null;
      }
      m.setVolatile('lab.shareNtfs', {
        audit: shareAudit.slice(-600),
        accesses: shareAccesses.slice(-600),
        shares: WS.smb.shares().map(s => ({ name: s.name, path: s.path,
          description: s.description, special: !!s.special,
          access: (s.access || []).map(a => ({ ...a })) })),
        ntfs, present,
        users: WS.sam.users().map(u => ({ name: u.name, sid: u.sid, enabled: u.enabled !== false })),
        groups: WS.sam.groups().map(g => ({ name: g.name, sid: g.sid,
          memberSids: g.memberSids || [], members: g.members || [] })),
        sessions: WS.sec.smbConnections(),
        openFiles: WS.fs.listOpenHandles ? WS.fs.listOpenHandles() : [],
        events: shareEvents(),
        auditPolicy: {
          fileShare: WS.evt.auditSubcategoryMode ? WS.evt.auditSubcategoryMode('File Share') : null,
          detailedFileShare: WS.evt.auditSubcategoryMode ? WS.evt.auditSubcategoryMode('Detailed File Share') : null,
          fileSystem: WS.evt.auditSubcategoryMode ? WS.evt.auditSubcategoryMode('File System') : null
        },
        computerName: WS.sys.name
      });
    } catch (e) { /* checker snapshot best-effort */ }
  }
  /** 5140 (File Share) / 5145 (Detailed File Share) from a real SMB
   *  file access, gated by the audit subcategories in events.js. */
  function emitShareAudit(access) {
    if (!WS.evt || !WS.evt.audit || !access.share) return;
    const share = WS.smb.get(access.share);
    const relative = share && share.path
      ? access.path.replace(new RegExp('^\\\\\\\\[^\\\\]+\\\\' + access.share.replace('$', '\\$') + '\\\\?', 'i'), '')
      : access.path;
    const outcome = access.ok ? 'success' : 'failure';
    const mask = access.right === 'read' ? '0x1' : access.right === 'delete' ? '0x10000' : '0x2';
    const subject = {
      SubjectUserSid: access.identitySid || '-',
      SubjectUserName: access.identityName || '-',
      SubjectDomainName: WS.sys.name,
      SubjectLogonId: access.logonId || '-'
    };
    WS.evt.audit(5140, 'File Share',
      'A network share object was accessed.', [
        ['Share Information', [['Share Name', '\\\\*\\' + access.share],
          ['Share Path', share ? share.path : '-']]],
        ['Access Request Information', [['Access Mask', mask]]]
      ], outcome, { ...subject, ShareName: '\\\\*\\' + access.share,
        ShareLocalPath: share ? share.path : '-', AccessMask: mask });
    WS.evt.audit(5145, 'Detailed File Share',
      'A network share object was checked to see whether client can be granted desired access.', [
        ['Share Information', [['Share Name', '\\\\*\\' + access.share],
          ['Share Path', share ? share.path : '-'],
          ['Relative Target Name', relative || '-']]],
        ['Access Request Information', [['Access Mask', mask]]]
      ], outcome, { ...subject, ShareName: '\\\\*\\' + access.share,
        ShareLocalPath: share ? share.path : '-',
        RelativeTargetName: relative || '-', AccessMask: mask });
  }
  const smbLab = {
    onSmbConnect(r) {
      if (!isShareLab()) return;
      recordShare('smb-connect', r.share, r.ok, r.caller,
        { targetName: r.username, code: r.code || null, reused: !!r.reused,
          sessionId: r.connection && r.connection.sessionId || null,
          shareRight: r.connection && r.connection.shareRight || null });
      publishShareLab();
    },
    onSmbClose(r) {
      if (!isShareLab()) return;
      recordShare('smb-close', r.share, r.closed > 0, r.caller, { closed: r.closed });
      publishShareLab();
    },
    onFileAccess(access) {
      if (!isShareLab()) return;
      const session = access.share && WS.sec.smbSessionIdentity
        ? WS.sec.smbSessionIdentity(access.share) : null;
      const auth = session && session.identity && session.identity.authenticationId;
      const entry = { id: ++shareSeq, at: now(), ...access,
        logonId: auth ? '0x' + (((BigInt(auth.highPart >>> 0) << 32n)
          | BigInt(auth.lowPart >>> 0)).toString(16)) : null };
      shareAccesses.push(entry);
      if (shareAccesses.length > 800) shareAccesses.splice(0, shareAccesses.length - 800);
      emitShareAudit(entry);
      publishShareLab();
    },
    onQuery(action, detail, ok, identity) {
      if (!isShareLab()) return;
      recordShare(action, detail, ok, identity);
    },
    record: recordShare,
    publish: publishShareLab,
    /** Restore the lesson baseline share DACLs (NTFS is restored by
     *  re-applying the fixture descriptors through the same engine
     *  the GUI uses). Temporary group membership is the student's to
     *  remove in lusrmgr; this only resets the teaching shares. */
    restoreBaseline(identity) {
      const host = WS.sys.name;
      const setShare = (name, editorsRight) => {
        if (!WS.smb.get(name)) return;
        WS.smb.setAccess(name, [
          { account: host + '\\ReportReaders', right: 'Read', type: 'Allow' },
          { account: host + '\\ReportEditors', right: editorsRight, type: 'Allow' },
          { account: 'BUILTIN\\Administrators', right: 'Full', type: 'Allow' }]);
      };
      setShare('Reports', 'Change'); setShare('CaseA', 'Read');
      setShare('CaseB', 'Change'); setShare('CaseC', 'Change');
      recordShare('restore-baseline', 'shares', true, identity || WS.session);
      publishShareLab();
      return { ok: true };
    },
    state: () => ({ audit: shareAudit, accesses: shareAccesses,
      sessions: WS.sec.smbConnections(),
      openFiles: WS.fs.listOpenHandles ? WS.fs.listOpenHandles() : [] })
  };
  WS.smbLab = smbLab;
  if (WS.store && WS.store.on) {
    WS.store.on('change:smb', publishShareLab);
    WS.store.on('change:fs', publishShareLab);
    WS.store.on('change:sam', publishShareLab);
  }

  /* ================= Lab 28: RPC ================= */
  const AUTH_LEVELS = ['None', 'Connect', 'Call', 'Packet', 'PacketIntegrity', 'PacketPrivacy'];
  const authRank = level => {
    const i = AUTH_LEVELS.findIndex(x => same(x.replace(/\s/g, ''), String(level || 'None').replace(/\s/g, '')));
    return i < 0 ? 0 : i;
  };
  // Interface registry of the server side. svcctl and the endpoint
  // mapper carry their real interface UUIDs; WinLabReport is the
  // lesson's fictional teaching interface, labelled as such.
  const INTERFACES = [
    { name: 'Endpoint Mapper (epm)', uuid: 'e1af8308-5d1f-11c9-91a4-08002b14a0fa',
      version: '3.0', transports: [{ protocol: 'ncacn_ip_tcp', endpoint: '135', fixed: true }],
      operations: { Map: { authz: 'authenticated', minAuth: 'None' } } },
    { name: 'Service Control Manager (svcctl)', uuid: '367abb81-9844-35f1-ad32-98f038001003',
      version: '2.0',
      transports: [{ protocol: 'ncacn_np', endpoint: '\\pipe\\svcctl' },
        { protocol: 'ncacn_ip_tcp', endpoint: '49664' }],
      operations: {
        QueryServiceStatus: { authz: 'administrators', minAuth: 'PacketIntegrity' },
        EnumServicesStatus: { authz: 'administrators', minAuth: 'PacketIntegrity' }
      } },
    { name: 'WinLabReport (WinLab teaching interface)', uuid: '9f1e0001-1234-4567-89ab-0123456789ab',
      version: '1.0',
      transports: [{ protocol: 'ncacn_ip_tcp', endpoint: '51042' },
        { protocol: 'ncacn_np', endpoint: '\\pipe\\winlab-report' }],
      operations: {
        QueryReportStatus: { authz: 'authenticated', minAuth: 'Connect' },
        QueryServiceDiagnostics: { authz: 'administrators', minAuth: 'PacketIntegrity' }
      } },
    { name: 'WMI/DCOM (IWbemLevel1Login)', uuid: 'f309ad18-d86a-11d0-a075-00c04fb68820',
      version: '0.0',
      transports: [{ protocol: 'ncacn_ip_tcp', endpoint: '49665' }],
      operations: { Win32_OperatingSystem: { authz: 'administrators', minAuth: 'PacketIntegrity' } } }
  ];
  // Teaching network state: mapper reachable vs dynamic endpoint
  // blocked, plus the Task 9 single-fault scenarios.
  const netState = { endpointBlocked: false, nameBroken: false, scenario: null };
  const rpcAudit = [];
  const rpcCalls = [];
  const cimSessions = new Map();
  let rpcSeq = 0, cimSeq = 0;
  function recordRpc(action, detail, ok, identity, extra = {}) {
    if (!isRpcLab()) return;
    const id = identity || WS.session || {};
    rpcAudit.push({ id: ++rpcSeq, action, detail: detail || null, ok: !!ok, at: now(),
      principalName: id.principalName || id.user || null,
      principalSid: id.principalSid || null, ...extra });
    if (rpcAudit.length > 800) rpcAudit.splice(0, rpcAudit.length - 800);
    publishRpcLab();
  }
  function listeningPorts() {
    const pidOf = name => WS.proc && WS.proc.pidOfService ? WS.proc.pidOfService(name) : 0;
    const running = name => WS.svc && WS.svc.isRunning && WS.svc.isRunning(name);
    const rows = [];
    if (running('RpcEptMapper')) rows.push({ localAddress: '0.0.0.0', localPort: 135,
      state: 'Listen', owningProcess: pidOf('RpcEptMapper'), service: 'RpcEptMapper' });
    if (running('LanmanServer')) rows.push({ localAddress: '0.0.0.0', localPort: 445,
      state: 'Listen', owningProcess: pidOf('LanmanServer'), service: 'LanmanServer' });
    for (const iface of INTERFACES) {
      for (const t of iface.transports) {
        if (t.protocol !== 'ncacn_ip_tcp' || t.fixed) continue;
        const owner = iface.name.includes('svcctl') ? 'RpcSs'
          : iface.name.includes('WinLabReport') ? 'WinLabReport' : 'Winmgmt';
        if (owner === 'WinLabReport' && !running('WinLabReport')) continue;
        rows.push({ localAddress: '0.0.0.0', localPort: Number(t.endpoint),
          state: 'Listen', owningProcess: pidOf(owner), service: owner, interface: iface.name });
      }
    }
    if (running('WinRM')) rows.push({ localAddress: '0.0.0.0', localPort: 5985,
      state: 'Listen', owningProcess: pidOf('WinRM'), service: 'WinRM' });
    return rows;
  }
  function publishRpcLab() {
    try {
      if (!isRpcLab()) return;
      const m = WS.kvm && WS.kvm.machine && WS.kvm.machine();
      if (!m) return;
      let events = [];
      try {
        events = (WS.evt.list('Security') || []).filter(e => [4624, 4625].includes(e.id))
          .map(e => ({ id: e.id, record: e.record, level: e.level, data: e.data || {} }));
      } catch (e) { /* no events yet */ }
      m.setVolatile('lab.rpc', {
        audit: rpcAudit.slice(-600),
        calls: rpcCalls.slice(-600),
        interfaces: INTERFACES.map(i => ({ name: i.name, uuid: i.uuid, version: i.version,
          transports: i.transports, operations: Object.keys(i.operations) })),
        netState: { ...netState },
        listening: listeningPorts(),
        services: ['RpcSs', 'RpcEptMapper', 'DcomLaunch', 'WinLabReport', 'Winmgmt', 'WinRM', 'LanmanServer']
          .map(name => { const s = WS.svc && WS.svc.get ? WS.svc.get(name) : null;
            return s ? { name: s.name, display: s.display, status: s.status, logon: s.logon } : { name, status: 'Missing' }; }),
        cimSessions: [...cimSessions.values()].map(s => ({ id: s.id, computer: s.computer,
          protocol: s.protocol, state: s.state })),
        users: WS.sam.users().map(u => ({ name: u.name, sid: u.sid, enabled: u.enabled !== false })),
        groups: WS.sam.groups().map(g => ({ name: g.name, sid: g.sid, memberSids: g.memberSids || [] })),
        events,
        computerName: WS.sys.name
      });
    } catch (e) { /* checker snapshot best-effort */ }
  }
  function isAdminIdentity(identity) {
    // Server-side operation authorization checks Administrators
    // membership of the authenticated identity. UAC remote token
    // filtering for local accounts is not modelled in this lab, so a
    // deny-only Administrators SID in a filtered client token still
    // counts as membership here (documented residual).
    const token = WS.sec.accessToken(identity);
    if (!token) return false;
    return (token.tokenSids || []).some(x => x.toLowerCase() === 's-1-5-32-544');
  }
  /** One RPC call through every stage. opts: { target, uuid, version,
   *  protocol, operation, authLevel, identity, args, fixedEndpoint }.
   *  Returns { ok, code, stage, endpoint, result, trace }. */
  function rpcCall(opts = {}) {
    const identity = opts.identity || WS.session;
    const target = String(opts.target || WS.sys.name);
    const protocol = opts.protocol || 'ncacn_ip_tcp';
    const trace = { id: ++rpcSeq, at: now(), target, uuid: opts.uuid || null,
      version: opts.version || null, protocol, operation: opts.operation || null,
      caller: identity && (identity.principalName || identity.user) || null,
      callerSid: identity && identity.principalSid || null,
      authLevel: opts.authLevel || 'PacketIntegrity',
      stages: {}, ok: false, code: null, endpoint: null, scenario: netState.scenario };
    const fail = (stage, code, message) => {
      trace.stages[stage] = 'failed';
      trace.code = code; trace.failedStage = stage;
      rpcCalls.push(trace); publishRpcLab();
      return { ok: false, code, stage, message, trace };
    };
    // 1. Name resolution: only this server exists in the loopback lab.
    const localNames = [WS.sys.name, 'localhost', '127.0.0.1',
      ...(WS.net && WS.net.adapter && WS.net.adapter() ? [WS.net.adapter().ip] : [])]
      .filter(Boolean).map(x => String(x).toLowerCase());
    if (netState.nameBroken || !localNames.includes(target.toLowerCase())) {
      trace.stages.resolve = 'failed';
      return fail('resolve', 1722, 'The RPC server is unavailable.');
    }
    trace.stages.resolve = 'ok';
    const iface = INTERFACES.find(i => same(i.uuid, opts.uuid));
    // 2. Endpoint mapper (TCP dynamic endpoints only; named pipes and
    //    fixed endpoints do not consult it).
    const transport = iface && iface.transports.find(t => t.protocol === protocol);
    if (protocol === 'ncacn_ip_tcp' && !opts.fixedEndpoint
      && !(transport && transport.fixed)) {
      if (!WS.svc.isRunning('RpcEptMapper')) return fail('mapper', 1722, 'The RPC server is unavailable.');
      if (!iface || !transport) {
        trace.stages.mapper = 'not-registered';
        return fail('mapper', 1753, 'There are no more endpoints available from the endpoint mapper.');
      }
      trace.stages.mapper = 'ok';
      trace.endpoint = transport.endpoint;
    } else if (transport) {
      trace.stages.mapper = 'skipped';
      trace.endpoint = transport.endpoint;
    }
    // 3. Connect to the endpoint (firewall/teaching block applies to
    //    dynamic TCP endpoints, not to 135 or named pipes).
    if (protocol === 'ncacn_ip_tcp' && netState.endpointBlocked
      && !(transport && transport.fixed)) {
      return fail('connect', 1722, 'The RPC server is unavailable.');
    }
    if (protocol === 'ncacn_np' && !WS.svc.isRunning('LanmanServer')) {
      return fail('connect', 1722, 'The RPC server is unavailable.');
    }
    trace.stages.connect = 'ok';
    // 4. Bind: interface UUID + version + transport must be registered.
    if (!iface || !transport) return fail('bind', 1753, 'The interface is unknown.');
    if (opts.version && !same(opts.version, iface.version)) {
      trace.stages.bind = 'version-rejected';
      return fail('bind', 1753,
        `Interface version ${opts.version} is not supported; the server registered ${iface.version}.`);
    }
    trace.stages.bind = 'ok';
    trace.interfaceName = iface.name;
    const op = iface.operations[opts.operation];
    if (!op) return fail('bind', 1753, 'The interface is unknown.');
    // 5. Authentication level.
    if (!identity || !identity.principalSid) return fail('authn', 5, 'Access is denied.');
    if (authRank(trace.authLevel) < authRank(op.minAuth)) {
      trace.stages.authn = 'level-too-low';
      return fail('authn', 5,
        `Authentication level ${trace.authLevel} is below the required ${op.minAuth}.`);
    }
    trace.stages.authn = 'ok';
    // 6. Operation authorization (distinct from authentication).
    if (op.authz === 'administrators' && !isAdminIdentity(identity)) {
      trace.stages.authz = 'denied';
      return fail('authz', 5, 'Access is denied.');
    }
    trace.stages.authz = 'ok';
    // 7. Dispatch against real server state.
    let result = null;
    if (opts.operation === 'QueryServiceStatus') {
      const s = WS.svc.get((opts.args && opts.args.service) || '');
      if (!s) return fail('dispatch', 1060, 'The specified service does not exist as an installed service.');
      result = { name: s.name, display: s.display, status: s.status,
        pid: s.status === 'Running' && WS.proc.pidOfService ? WS.proc.pidOfService(s.name) : 0 };
    } else if (opts.operation === 'EnumServicesStatus') {
      result = { services: WS.svc.list().map(s => ({ name: s.name, display: s.display, status: s.status })) };
    } else if (opts.operation === 'QueryReportStatus') {
      const s = WS.svc.get('WinLabReport');
      result = { service: 'WinLabReport', status: s ? s.status : 'Missing',
        report: 'WinLab teaching report status (simulated telemetry)' };
    } else if (opts.operation === 'QueryServiceDiagnostics') {
      const s = WS.svc.get('WinLabReport');
      result = { service: 'WinLabReport', status: s ? s.status : 'Missing',
        pid: s && s.status === 'Running' && WS.proc.pidOfService ? WS.proc.pidOfService('WinLabReport') : 0,
        logon: s ? s.logon : null };
    } else if (opts.operation === 'Win32_OperatingSystem') {
      const inf = WS.sys.info();
      result = { CSName: WS.sys.name, Caption: inf.caption, Version: inf.version,
        BuildNumber: inf.buildNumber };
    } else if (opts.operation === 'Map') {
      result = { endpoints: INTERFACES.map(i => ({ name: i.name, uuid: i.uuid,
        version: i.version, transports: i.transports })) };
    }
    trace.stages.dispatch = 'ok';
    trace.ok = true;
    rpcCalls.push(trace);
    publishRpcLab();
    return { ok: true, code: 0, endpoint: trace.endpoint, result, trace };
  }
  const rpcLab = {
    interfaces: INTERFACES, authLevels: AUTH_LEVELS, netState,
    /** Authenticate a caller for teaching-interface calls: a real
     *  Network logon against SAM, so the token groups are the ones
     *  captured at logon. Passwords are never recorded. */
    async authenticate(username, password, caller) {
      const r = await WS.sec.logonTypeLogon({ username, password,
        typeName: 'Network', caller: caller || WS.session, packageName: 'NTLM',
        logonProcess: 'NtLmSsp', processName: 'C:\\Windows\\System32\\svchost.exe',
        ipAddress: '127.0.0.1', workstation: WS.sys.name, sessionId: 0, desktop: false,
        source: 'RPC teaching interface authentication' });
      recordRpc('rpc-authenticate', username, r.ok, caller || WS.session,
        { code: r.ok ? 0 : r.code });
      return r.ok ? { ok: true, identity: r.identity } : { ok: false, code: r.code, error: r.error };
    },
    call: rpcCall, record: recordRpc, publish: publishRpcLab,
    listeningPorts,
    state: () => ({ audit: rpcAudit, calls: rpcCalls, netState: { ...netState },
      listening: listeningPorts(), interfaces: INTERFACES }),
    setNetState(patch, identity) {
      Object.assign(netState, patch);
      recordRpc('net-state', JSON.stringify(patch), true, identity);
      publishRpcLab();
      return { ...netState };
    },
    /** Task 9: apply exactly one fault; the student investigates. */
    setScenario(name, identity) {
      netState.endpointBlocked = name === 'endpoint-blocked';
      netState.nameBroken = name === 'name-resolution';
      netState.scenario = name || null;
      recordRpc('scenario', name || 'none', true, identity);
      publishRpcLab();
      return { ...netState };
    },
    cim: {
      sessions: () => [...cimSessions.values()].map(x => ({ ...x })),
      newSession({ computer, protocol, identity }) {
        const proto = /wsman/i.test(protocol || '') ? 'Wsman' : 'Dcom';
        if (proto === 'Wsman') {
          // WS-Man is independent of DCOM/RPC: it needs WinRM + 5985.
          const ok = WS.svc.isRunning('WinRM')
            && same(computer || WS.sys.name, WS.sys.name) && !netState.nameBroken;
          recordRpc('cim-session-new', `${computer}:${proto}`, ok, identity);
          if (!ok) return { ok: false, code: 1722,
            message: 'The WinRM client cannot process the request.' };
        } else {
          const r = rpcCall({ target: computer, uuid: 'f309ad18-d86a-11d0-a075-00c04fb68820',
            version: '0.0', operation: 'Win32_OperatingSystem', identity });
          recordRpc('cim-session-new', `${computer}:${proto}`, r.ok, identity,
            { callId: r.trace.id });
          if (!r.ok) return { ok: false, code: r.code, message: r.message, stage: r.stage };
        }
        const session = { id: ++cimSeq, computer: computer || WS.sys.name,
          protocol: proto, state: 'Connected' };
        cimSessions.set(session.id, session);
        publishRpcLab();
        return { ok: true, session };
      },
      query(sessionId, identity) {
        const session = cimSessions.get(Number(sessionId));
        if (!session || session.state !== 'Connected') {
          recordRpc('cim-query', String(sessionId), false, identity, { code: 'SessionClosed' });
          return { ok: false, code: 'SessionClosed',
            message: 'The CIM session is not connected.' };
        }
        if (session.protocol === 'Dcom') {
          const r = rpcCall({ target: session.computer,
            uuid: 'f309ad18-d86a-11d0-a075-00c04fb68820', version: '0.0',
            operation: 'Win32_OperatingSystem', identity });
          recordRpc('cim-query', session.computer, r.ok, identity, { callId: r.trace.id });
          return r.ok ? { ok: true, result: r.result } : { ok: false, code: r.code, message: r.message };
        }
        const inf = WS.sys.info();
        recordRpc('cim-query', session.computer, true, identity);
        return { ok: true, result: { CSName: WS.sys.name, Caption: inf.caption, Version: inf.version } };
      },
      removeSession(sessionId, identity) {
        const session = cimSessions.get(Number(sessionId));
        if (session) session.state = 'Disconnected';
        recordRpc('cim-session-remove', String(sessionId), !!session, identity);
        publishRpcLab();
        return { ok: !!session };
      }
    }
  };
  WS.rpcLab = rpcLab;
  if (WS.store && WS.store.on) WS.store.on('change:services', publishRpcLab);
})();
