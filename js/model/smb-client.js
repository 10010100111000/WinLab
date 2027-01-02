/* Workgroup SMB client (Lab 26): name resolution stays client-side
 * (hosts/DNS), then NEGOTIATE -> SESSION_SETUP -> TREE_CONNECT ->
 * CREATE/READ/WRITE/CLOSE are delivered by the host engine over
 * TCP/445. Credentials are kept in memory only, per logon context;
 * mappings in os.netuse carry the owning context so different logon
 * contexts do not see each other's drive letters. */
(function () {
  'use strict';
  const WS = window.WS;

  // serverAddress -> { username, password } per client context, memory only
  const credentialCache = new Map();
  // `${context}|${serverAddress}` -> sessionId (one session per server+context)
  const sessions = new Map();

  function clientContext(identity) {
    const id = identity || WS.session || {};
    const sid = id.principalSid || id.sid || id.user || 'unknown';
    const logon = id.authenticationId || id.logonId || '';
    return `${sid}|${logon}|${id.elevated ? 'elevated' : 'filtered'}`;
  }

  async function engine(args) {
    const response = await WS.runtime.requestEngine({
      engine: 'protocol',
      operation: 'smb.workgroup',
      target: { machineId: WS.kvm.machine().id },
      arguments: args
    });
    if (!response?.ok) {
      return { ok: false, stage: 'tcp', code: 53, error: response?.error?.message || 'The network path was not found.' };
    }
    return response.result;
  }

  async function view(scope) {
    const response = await WS.runtime.requestEngine({
      engine: 'protocol',
      operation: 'smb.workgroup.view',
      target: { machineId: WS.kvm.machine().id },
      arguments: { scope }
    });
    return response?.ok ? response.result : { connections: [], sessions: [], openFiles: [], stages: [] };
  }

  const localConnections = () =>
    WS.kvm.machine()?.getVolatile?.('lab.smbClient')?.connections || [];

  /**
   * Connect to \\server\share. Returns { ok, connection } or
   * { ok:false, stage, code, error, needCredential? }.
   * o: { username, password, identity }
   */
  async function connectShare(server, share, o = {}) {
    const context = clientContext(o.identity);
    const resolved = await WS.net.resolve(server).catch(() => null);
    if (!resolved?.ok || !resolved.ip) {
      return { ok: false, stage: 'name-resolution', code: 53, error: 'The network path was not found.' };
    }
    const serverAddress = resolved.ip;
    const existing = localConnections().filter(c =>
      c.serverAddress === serverAddress && c.clientContext === context);
    const wantedUser = o.username ? o.username.split('\\').pop().toLowerCase() : null;
    if (wantedUser && existing.length
      && !existing.some(c => c.userName.split('\\').pop().toLowerCase() === wantedUser)) {
      return {
        ok: false, stage: 'session-setup', code: 1219,
        error: 'Multiple connections to a server or shared resource by the same user, using more than one user name, are not allowed. Disconnect all previous connections to the server or shared resource and try again.'
      };
    }
    const already = existing.find(c => c.shareName.toLowerCase() === String(share).toLowerCase());
    if (already && !o.forceReconnect) return { ok: true, connection: already, reused: true };

    const base = { serverName: server, serverAddress, clientContext: context };
    const negotiate = await engine({ ...base, command: 'negotiate' });
    if (!negotiate.ok) return negotiate;

    const sessionKey = `${context}|${serverAddress}`;
    let sessionId = sessions.get(sessionKey);
    let userName = existing[0]?.userName;
    // An explicit different user must authenticate as that user.
    // Reusing the cached session here would silently connect under
    // the previous identity (wrong password accepted, no server
    // 4625/4776). With no tree connection left this is a fresh
    // session setup; with trees left the 1219 check above fired.
    const cachedCred = credentialCache.get(sessionKey);
    if (sessionId && wantedUser && cachedCred?.username
      && cachedCred.username.split('\\').pop().toLowerCase() !== wantedUser) {
      sessions.delete(sessionKey);
      credentialCache.delete(sessionKey);
      sessionId = null;
      userName = undefined;
    }
    if (!sessionId || o.forceReconnect) {
      const cached = credentialCache.get(sessionKey);
      const username = o.username || cached?.username;
      const password = o.password ?? cached?.password;
      if (!username || password == null) {
        return { ok: false, stage: 'session-setup', code: 1326, needCredential: true, error: 'The user name or password is incorrect.' };
      }
      const setup = await engine({ ...base, command: 'session-setup', username, password });
      if (!setup.ok) return setup;
      sessionId = setup.sessionId;
      userName = setup.userName;
      sessions.set(sessionKey, sessionId);
      credentialCache.set(sessionKey, { username, password });
    }
    const tree = await engine({ ...base, command: 'tree-connect', share, sessionId });
    if (!tree.ok) return tree;
    const connection = localConnections().find(c =>
      c.serverAddress === serverAddress && c.clientContext === context
      && c.shareName.toLowerCase() === String(share).toLowerCase());
    return { ok: true, connection: connection || { ...tree, serverName: server, serverAddress, shareName: share, userName } };
  }

  async function withConnection(server, share, o, fn) {
    const connected = await connectShare(server, share, o);
    if (!connected.ok) return connected;
    const c = connected.connection;
    return fn({
      serverName: server, serverAddress: c.serverAddress,
      clientContext: clientContext(o.identity), sessionId: c.sessionId, share
    });
  }

  const readFile = (server, share, path, o = {}) =>
    withConnection(server, share, o, base => engine({ ...base, command: 'read', path, access: 'read' }));
  const listDir = (server, share, path, o = {}) =>
    withConnection(server, share, o, base => engine({ ...base, command: 'read', path: path || '', access: 'read' }));
  const writeFile = (server, share, path, content, o = {}) =>
    withConnection(server, share, o, base => engine({ ...base, command: 'write', path, access: 'write', content }));
  const openFile = (server, share, path, o = {}) =>
    withConnection(server, share, o, base => engine({ ...base, command: 'create', path, access: o.access || 'read' }));

  async function closeFile(server, fileId, o = {}) {
    const resolved = await WS.net.resolve(server).catch(() => null);
    if (!resolved?.ip) return { ok: false, stage: 'name-resolution', code: 53, error: 'The network path was not found.' };
    return engine({
      serverName: server, serverAddress: resolved.ip,
      clientContext: clientContext(o.identity), command: 'close', fileId
    });
  }

  async function listShares(server, o = {}) {
    // net view: authenticate (IPC$ session) then enumerate non-special shares
    const connected = await connectShare(server, 'IPC$', o);
    if (!connected.ok && connected.code !== 5) return connected;
    const c = connected.connection;
    const base = c
      ? { serverName: server, serverAddress: c.serverAddress, clientContext: clientContext(o.identity), sessionId: c.sessionId }
      : null;
    if (!base) return connected;
    return engine({ ...base, command: 'list-shares' });
  }

  async function disconnect(server, share, o = {}) {
    const context = clientContext(o.identity);
    const resolved = await WS.net.resolve(server).catch(() => null);
    const serverAddress = resolved?.ip;
    const existing = localConnections().filter(c =>
      c.clientContext === context && (!serverAddress || c.serverAddress === serverAddress));
    if (!existing.length) return { ok: false, code: 2250, error: 'The network connection could not be found.' };
    const sessionKey = `${context}|${serverAddress}`;
    const result = await engine({
      serverName: server, serverAddress, clientContext: context,
      command: share ? 'tree-disconnect' : 'session-close',
      share, sessionId: sessions.get(sessionKey) || existing[0].sessionId
    });
    // Deleting the last tree connection to a server tears the
    // session down: cached credentials must not authenticate the
    // next connection (possibly as a different user) by themselves.
    const remaining = localConnections().filter(c =>
      c.clientContext === context && c.serverAddress === serverAddress);
    if (!share || !remaining.length) {
      sessions.delete(sessionKey);
      credentialCache.delete(sessionKey);
    }
    return result;
  }

  function serverConfig() {
    const cfg = WS.store.machineDomain('smbConfig') || {};
    return {
      EnableSMB1Protocol: !!cfg.enableSMB1Protocol,
      EnableSMB2Protocol: cfg.enableSMB2Protocol !== false,
      RequireSecuritySignature: cfg.requireSecuritySignature !== false,
      EncryptData: !!cfg.encryptData
    };
  }
  function setServerConfig(patch) {
    const domain = WS.store.machineDomain('smbConfig');
    Object.assign(domain, patch);
    WS.store.changed('smbConfig');
  }
  function clientConfig() {
    const cfg = WS.store.machineDomain('smbClientConfig') || {};
    return { RequireSecuritySignature: !!cfg.requireSecuritySignature };
  }
  function setClientConfig(patch) {
    const domain = WS.store.machineDomain('smbClientConfig');
    Object.assign(domain, patch);
    WS.store.changed('smbClientConfig');
  }

  WS.store.init('smbConfig', s => { s.smbConfig = {}; });
  WS.store.init('smbClientConfig', s => { s.smbClientConfig = {}; });

  WS.smbClient = {
    clientContext, connectShare, readFile, listDir, writeFile, openFile,
    closeFile, listShares, disconnect, view, localConnections,
    serverConfig, setServerConfig, clientConfig, setClientConfig
  };
})();
