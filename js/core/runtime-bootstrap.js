/* Hosted Runtime bootstrap.
 * Standalone WinLab remains unchanged. Hosted mode waits for a trusted Host handshake
 * before loading Machine state, then exchanges versioned messages over MessageChannel.
 */
(function () {
  'use strict';
  const WS = window.WS = window.WS || {};
  const params = new URLSearchParams(window.location.search);
  const hosted = params.get('hosted') === '1';
  const PROTOCOL_VERSION = 1;
  const SNAPSHOT_SCHEMA_VERSION = 1;
  const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
  const config = window.WS_RUNTIME_CONFIG || {};
  const handshakeTimeoutMs = config.handshakeTimeoutMs || 15000;
  const requestTimeoutMs = config.requestTimeoutMs || 15000;

  if (!hosted) {
    WS.runtime = { hosted: false };
    return;
  }

  const labId = params.get('labId') || '';
  const machineId = params.get('machineId') || '';
  const runtimeId = params.get('runtimeId') || '';
  const testHosted = window.location.protocol === 'file:' && params.get('testHosted') === '1';
  const hostOrigins = new Set();
  (Array.isArray(config.hostOrigins) ? config.hostOrigins : []).forEach(value => {
    try {
      const url = new URL(value);
      const localHttp = url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname);
      if (url.origin === value && (url.protocol === 'https:' || localHttp)) hostOrigins.add(url.origin);
    } catch (e) { /* invalid deployment origin: fail closed */ }
  });
  const hostOriginPatterns = (Array.isArray(config.hostOriginPatterns) ? config.hostOriginPatterns : [])
    .map(value => { try { return new RegExp(value); } catch (e) { return null; } }).filter(Boolean);
  const trustedHostOrigin = origin => hostOrigins.has(origin) || hostOriginPatterns.some(re => re.test(origin));
  if (testHosted) hostOrigins.add('null');

  let port = null;
  let initPayload = null;
  let startPromise = null;
  let resolveStart = null;
  let rejectStart = null;
  let connectTimer = null;
  let outSequence = 0;
  let inSequence = 0;
  let snapshotRevision = 0;
  let lastPersistedRevision = 0;
  let lastSnapshotJson = null;
  let lastSnapshotPromise = null;
  let machineFactsRevision = 0;
  let attached = false;
  let disposed = false;
  let runtimeStatus = 'unmounted';
  const pendingSnapshots = new Map();
  const pendingRequests = new Map();

  const makeId = prefix => prefix + '-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 10);
  const isObject = value => !!value && typeof value === 'object' && !Array.isArray(value);
  const fail = (code, message, retryable = false) => {
    const error = new Error(message);
    error.code = code;
    error.retryable = retryable;
    return error;
  };
  const cloneJson = value => JSON.parse(JSON.stringify(value));

  function validSnapshot(snapshot) {
    return isObject(snapshot)
      && snapshot.machineId === machineId
      && snapshot.providerId === 'winlab'
      && snapshot.schemaVersion === SNAPSHOT_SCHEMA_VERSION
      && Number.isInteger(snapshot.revision)
      && snapshot.revision >= 0
      && typeof snapshot.capturedAt === 'number'
      && isObject(snapshot.data)
      && isObject(snapshot.data.meta)
      && snapshot.data.ad == null;
  }

  function validateInit(payload) {
    if (!isObject(payload)) throw fail('InvalidMessage', 'Runtime init payload must be an object.');
    if (payload.protocolVersion !== PROTOCOL_VERSION) throw fail('ProtocolVersionMismatch', 'The Host uses an unsupported Runtime protocol version.');
    if (payload.labId !== labId || payload.machineId !== machineId || payload.runtimeId !== runtimeId) {
      throw fail('InvalidMessage', 'Runtime init identifiers do not match this iframe.');
    }
    if (!isObject(payload.osProfile) || payload.osProfile.provider !== 'winlab') {
      throw fail('InvalidMessage', 'The selected OS profile is not supported by this Runtime.');
    }
    if (payload.ownershipMode !== 'legacy-isolated') {
      throw fail('CommandNotSupported', 'This WinLab Runtime currently supports only legacy-isolated Machine state.');
    }
    if (!['stopped', 'running'].includes(payload.machinePowerState)) {
      throw fail('InvalidMessage', 'Invalid Machine Power State.');
    }
    if (!['first-boot', 'locked', 'powered-off'].includes(payload.startupMode)) {
      throw fail('CommandNotSupported', 'This startup mode is not implemented by the current WinLab Runtime.');
    }
    if (payload.startupMode === 'locked' && payload.machinePowerState !== 'running') {
      throw fail('InvalidState', 'A locked startup requires a running Machine.');
    }
    if (payload.startupMode === 'powered-off' && payload.machinePowerState !== 'stopped') {
      throw fail('InvalidState', 'A powered-off startup requires a stopped Machine.');
    }
    if (payload.startupMode === 'first-boot' && payload.machinePowerState !== 'stopped') {
      throw fail('InvalidState', 'First Boot requires a stopped Machine.');
    }
    if (payload.providerSnapshot?.data?.ad != null) {
      throw fail('LegacyDirectoryNotSupported', 'This Machine snapshot contains a standalone directory. Hosted directory migration is not supported.');
    }
    if (payload.providerSnapshot != null && !validSnapshot(payload.providerSnapshot)) {
      throw fail('SnapshotInvalid', 'The Provider Snapshot is invalid or belongs to another Machine.');
    }
    if (payload.providerSnapshot && payload.providerSnapshot.revision < 0) {
      throw fail('SnapshotInvalid', 'The Provider Snapshot revision is invalid.');
    }
    if (!Array.isArray(payload.capabilities)) throw fail('InvalidMessage', 'Runtime capabilities must be an array.');
    if (payload.labCapabilities !== undefined && (!Array.isArray(payload.labCapabilities) ||
        !payload.labCapabilities.every(id => typeof id === 'string' && id.trim()))) {
      throw fail('InvalidMessage', 'Invalid Lab capability list.');
    }
    return payload;
  }

  function envelope(type, payload, requestId, correlationId) {
    const message = {
      protocolVersion: PROTOCOL_VERSION,
      messageId: makeId('msg'),
      labId,
      machineId,
      runtimeId,
      sequence: ++outSequence,
      type,
      payload: payload == null ? {} : payload
    };
    if (requestId) message.requestId = requestId;
    if (correlationId) message.correlationId = correlationId;
    return message;
  }

  function send(type, payload, requestId, correlationId) {
    if (!port || disposed) throw fail('RuntimeUnavailable', 'The Host MessagePort is not available.', true);
    port.postMessage(envelope(type, payload, requestId, correlationId));
  }

  function sendError(error, requestId) {
    try {
      send('runtime.error', {
        code: error && error.code || 'RuntimeError',
        message: error && error.message || String(error),
        retryable: !!(error && error.retryable),
        requestId: requestId || undefined
      }, requestId);
    } catch (e) { /* channel may already be closed */ }
  }

  function clearPending(error) {
    for (const [revision, pending] of pendingSnapshots) {
      clearTimeout(pending.timer);
      pending.reject(error);
      pendingSnapshots.delete(revision);
    }
    for (const [requestId, pending] of pendingRequests) {
      clearTimeout(pending.timer);
      pending.reject(error);
      pendingRequests.delete(requestId);
    }
  }

  function handlePersisted(payload) {
    if (!isObject(payload) || !Number.isInteger(payload.revision)) return;
    const pending = pendingSnapshots.get(payload.revision);
    if (!pending) return;
    clearTimeout(pending.timer);
    pendingSnapshots.delete(payload.revision);
    if (payload.ok === false) {
      pending.reject(fail('PersistenceFailed',
        payload.error && payload.error.message || 'The Host rejected the Runtime snapshot.', true));
      return;
    }
    lastPersistedRevision = Math.max(lastPersistedRevision, payload.revision);
    pending.resolve(payload.revision);
  }

  function handleEngineResponse(message) {
    const pending = message.requestId && pendingRequests.get(message.requestId);
    if (!pending) return;
    clearTimeout(pending.timer);
    pendingRequests.delete(message.requestId);
    if (message.payload && message.payload.ok === false) {
      pending.reject(fail(message.payload.error && message.payload.error.code || 'EngineUnavailable',
        message.payload.error && message.payload.error.message || 'The shared Engine request failed.',
        !!(message.payload.error && message.payload.error.retryable)));
    } else {
      pending.resolve(pending.includeEnvelope ? message.payload
        : message.payload && Object.prototype.hasOwnProperty.call(message.payload, 'result')
          ? message.payload.result : message.payload);
    }
  }

  async function handleControl(message) {
    const payload = message.payload || {};
    const operation = payload.operation;
    try {
      if (!attached || !WS.store || !WS.shell) throw fail('RuntimeNotReady', 'The Windows Runtime is not ready.', true);
      switch (operation) {
        case 'flush': {
          const saved = await WS.store.save();
          if (saved === false) throw fail('PersistenceFailed', 'The Host did not persist the latest Machine state.', true);
          break;
        }
        case 'lock':
          WS.shell.lockSession ? WS.shell.lockSession() : WS.shell.lock();
          break;
        case 'ctrl-alt-del':
          // Logged in: CAD locks (security screen). Locked/signed out: CAD
          // dismisses the lock screen to the sign-in prompt.
          if (WS.session && WS.session.loggedIn) {
            WS.shell.lockSession ? WS.shell.lockSession() : WS.shell.lock();
          } else if (WS.shell.unlock) WS.shell.unlock();
          else WS.shell.lock();
          break;
        case 'boot':
          await WS.shell.boot();
          break;
        case 'shutdown':
          await WS.shell.shutdown();
          break;
        case 'restart':
          await WS.shell.restart();
          break;
        case 'dispose': {
          const saved = await WS.store.save();
          if (saved === false) throw fail('PersistenceFailed', 'The Host did not persist the Machine before Runtime disposal.', true);
          send('runtime.ack', { ok: true, operation }, message.requestId);
          // The Host owns the MessagePort and closes it after receiving this acknowledgement.
          disposed = true;
          runtimeStatus = 'unmounted';
          clearPending(fail('RuntimeUnavailable', 'The Runtime was disposed.', true));
          if (port) {
            port.onmessage = null;
            port.onmessageerror = null;
          }
          return;
        }
        default:
          throw fail('CommandNotSupported', 'Unsupported Runtime control operation: ' + String(operation));
      }
      send('runtime.ack', { ok: true, operation }, message.requestId);
    } catch (error) {
      sendError(error, message.requestId);
    }
  }

  async function handleRestore(message) {
    try {
      const snapshot = message.payload && message.payload.providerSnapshot;
      if (!validSnapshot(snapshot)) throw fail('SnapshotInvalid', 'The restore snapshot is invalid.');
      if (!attached || !WS.store) throw fail('RuntimeNotReady', 'Runtime state cannot be restored before initialization.');
      if (snapshot.revision < snapshotRevision) throw fail('RevisionConflict', 'The restore snapshot is older than the current Runtime state.');
      snapshotRevision = snapshot.revision;
      const persisted = await WS.store.applyState(snapshot.data);
      if (persisted === false) throw fail('PersistenceFailed', 'The Host did not persist the restored Runtime state.', true);
      send('runtime.ack', { ok: true, operation: 'restore', revision: snapshotRevision }, message.requestId);
    } catch (error) {
      sendError(error, message.requestId);
    }
  }

  function handleInspect(message) {
    try {
      if (!attached || !WS.state) throw fail('RuntimeNotReady', 'The Windows Runtime is not ready.', true);
      const sys = WS.state.system || {};
      const installedFeatures = [];
      if (WS.features && typeof WS.features.installedIds === 'function') {
        installedFeatures.push(...WS.features.installedIds());
      } else if (isObject(WS.state.features)) {
        for (const [id, st] of Object.entries(WS.state.features)) {
          if (st === 'Installed' || st === true || (isObject(st) && st.state === 'Installed')) {
            installedFeatures.push(id);
          }
        }
      }
      const services = {};
      if (isObject(WS.state.services)) {
        for (const [name, svc] of Object.entries(WS.state.services)) {
          if (isObject(svc) && svc.status) services[name] = String(svc.status).toLowerCase();
        }
      }
      const openWindows = [];
      if (WS.wm && typeof WS.wm.list === 'function') {
        for (const win of WS.wm.list()) {
          if (win && !win.closed) {
            openWindows.push({
              appId: String(win.app || win.appId || win.id || ''),
              title: String(win.title || '')
            });
          }
        }
      }
      send('runtime.inspect.result', {
        machineId,
        computerName: String(sys.computerName || ''),
        pendingComputerName: sys.pendingRename ? String(sys.pendingRename) : undefined,
        domain: sys.domain ? String(sys.domain) : undefined,
        workgroup: sys.workgroup ? String(sys.workgroup) : undefined,
        installedFeatures,
        services,
        openWindows
      }, message.requestId);
    } catch (error) {
      sendError(error, message.requestId);
    }
  }

  function handlePortMessage(message) {
    if (disposed) return;
    if (!isObject(message) || message.protocolVersion !== PROTOCOL_VERSION
      || message.labId !== labId || message.machineId !== machineId || message.runtimeId !== runtimeId
      || !Number.isInteger(message.sequence) || message.sequence <= inSequence
      || typeof message.type !== 'string' || typeof message.messageId !== 'string') {
      sendError(fail('InvalidMessage', 'A Host message failed protocol validation.'), message && message.requestId);
      return;
    }
    inSequence = message.sequence;
    switch (message.type) {
      case 'runtime.init':
        if (initPayload) { sendError(fail('InvalidState', 'Runtime has already been initialized.'), message.requestId); return; }
        try {
          initPayload = validateInit(message.payload);
          if (initPayload.locale && WS.i18n && typeof WS.i18n.setLang === 'function') {
            WS.i18n.setLang(initPayload.locale);
          }
          snapshotRevision = initPayload.providerSnapshot ? initPayload.providerSnapshot.revision : 0;
          if (resolveStart) resolveStart(initPayload);
        } catch (error) {
          if (rejectStart) rejectStart(error);
          sendError(error, message.requestId);
        }
        break;
      case 'runtime.state.persisted':
        handlePersisted(message.payload);
        break;
      case 'runtime.machine-facts.persisted':
      case 'runtime.engine.response':
        handleEngineResponse(message);
        break;
      case 'runtime.control':
        handleControl(message);
        break;
      case 'runtime.inspect':
        handleInspect(message);
        break;
      case 'runtime.state.restore':
        handleRestore(message);
        break;
      case 'runtime.config.update': {
        const cfg = isObject(message.payload) ? message.payload : {};
        if ((cfg.locale === 'en' || cfg.locale === 'zh') && WS.i18n && typeof WS.i18n.setLang === 'function') {
          WS.i18n.setLang(cfg.locale);
        }
        send('runtime.ack', { ok: true, operation: 'config.update' }, message.requestId);
        break;
      }
      case 'runtime.machine.sync': {
        const projection = isObject(message.payload) ? message.payload.machineState : null;
        if (isObject(projection)) {
          applyMachineProjection(projection, { notify: attached });
        }
        break;
      }
      default:
        sendError(fail('InvalidMessage', 'Unknown Host message type: ' + message.type), message.requestId);
    }
  }

  function onWindowMessage(event) {
    if (event.source !== window.parent) return;
    const message = event.data;
    if (!isObject(message) || message.type !== 'runtime.connect' || message.protocolVersion !== PROTOCOL_VERSION) return;
    if (message.labId !== labId || message.machineId !== machineId || message.runtimeId !== runtimeId) return;
    const transferredPort = event.ports && event.ports[0];
    if (!transferredPort || port) return;

    window.removeEventListener('message', onWindowMessage);
    clearTimeout(connectTimer);
    port = transferredPort;
    port.onmessage = event => handlePortMessage(event.data);
    port.onmessageerror = () => sendError(fail('InvalidMessage', 'A MessagePort payload could not be decoded.'));
    if (port.start) port.start();
    runtimeStatus = 'awaiting-init';
    send('runtime.ack', { ok: true, phase: 'connected' }, message.requestId);
  }

  function start() {
    if (!hosted) return Promise.resolve(null);
    if (startPromise) return startPromise;
    if (window.parent === window) return Promise.reject(fail('InvalidState', 'Hosted Runtime must be embedded by the AD Lab Host.'));
    if (![labId, machineId, runtimeId].every(value => ID_RE.test(value))) {
      return Promise.reject(fail('InvalidMessage', 'Hosted Runtime requires valid labId, machineId and runtimeId values.'));
    }
    startPromise = new Promise((resolve, reject) => {
      resolveStart = resolve;
      rejectStart = reject;
      runtimeStatus = 'awaiting-init';
      connectTimer = setTimeout(() => {
        window.removeEventListener('message', onWindowMessage);
        reject(fail('RequestTimeout', 'Timed out waiting for the AD Lab Host handshake.', true));
      }, handshakeTimeoutMs);
      window.addEventListener('message', onWindowMessage);
      // This message contains only opaque IDs and the protocol version; the Host must verify source and origin.
      window.parent.postMessage({
        type: 'runtime.hello',
        protocolVersion: PROTOCOL_VERSION,
        providerId: 'winlab',
        labId,
        machineId,
        runtimeId
      }, '*');
    });
    return startPromise;
  }

  function attachStore(state) {
    if (!initPayload || !port) return Promise.reject(fail('RuntimeNotReady', 'Runtime initialization has not completed.'));
    if (attached) return Promise.reject(fail('InvalidState', 'Runtime state has already been attached.'));
    if (!isObject(state) || !isObject(state.meta)) return Promise.reject(fail('SnapshotInvalid', 'WinLab produced an invalid initial state.'));
    attached = true;
    runtimeStatus = 'ready';
    WS.store?.on?.('change:local', publishMachineFacts);
    send('runtime.initialized', {
      ownershipMode: initPayload.ownershipMode,
      startupMode: initPayload.startupMode,
      machinePowerState: initPayload.machinePowerState,
      providerSnapshotRevision: snapshotRevision,
      capabilities: ['provider-snapshot:v1', 'machine-state:legacy-isolated']
    });
    return persistState(state).then(result => {
      publishMachineFacts();
      return result;
    });
  }

  function collectMachineFacts() {
    const roleIds = ['AD-Domain-Services', 'DNS', 'DHCP', 'Web-Server', 'File-Services', 'Hyper-V'];
    const installedRoles = roleIds.filter(id => WS.features && WS.features.isInstalled(id));
    // Report direct domain principals only. Built-in SIDs survive local group renames.
    const groups = WS.state?.local?.groups;
    const localGroupMembership = Array.isArray(groups) ? Object.fromEntries(
      ['S-1-5-32-544', 'S-1-5-32-555'].map(sid => {
        const members = groups.find(group => group.sid === sid)?.domainMembers || [];
        return [sid, members.map(member => ({ sid: member.sid.toUpperCase(), name: member.name }))];
      })
    ) : undefined;
    const windowsServices = {};
    const serviceIds = ['NTDS', 'DNS', 'Netlogon', 'Kdc', 'ADWS', 'LanmanServer', 'W3SVC'];
    for (const id of serviceIds) {
      if (!WS.svc || !WS.svc.get || !WS.svc.get(id)) continue;
      windowsServices[id] = WS.svc.isRunning(id) ? 'running' : 'stopped';
    }
    return {
      providerId: 'winlab',
      schemaVersion: 1,
      revision: ++machineFactsRevision,
      capturedAt: Date.now(),
      installedRoles,
      ...(localGroupMembership ? { localGroupMembership } : {}),
      windowsServices
    };
  }

  function publishMachineFacts() {
    if (!hosted || !attached || !port || disposed) return false;
    try {
      send('runtime.machine-facts', collectMachineFacts());
      return true;
    } catch (error) {
      return false;
    }
  }

  async function publishMachineFactsAndWait() {
    if (!attached || disposed || !port) throw fail('RuntimeNotReady', 'The Runtime is not ready.', true);
    const facts = collectMachineFacts();
    const result = await requestReply('runtime.machine-facts', facts);
    if (!result || !Number.isSafeInteger(result.revision) || result.revision < facts.revision) {
      throw fail('PersistenceFailed', 'The Host did not acknowledge the current Machine Capability facts.', true);
    }
    return result.revision;
  }

  function persistState(state) {
    if (!hosted) return Promise.resolve(false);
    if (!attached || !port || disposed) return Promise.reject(fail('RuntimeNotReady', 'Cannot persist before the Runtime is ready.', true));
    let data;
    try { data = cloneJson(state); }
    catch (error) { return Promise.reject(fail('SnapshotInvalid', 'WinLab state is not JSON serializable.')); }
    if (data.ad != null) return Promise.reject(fail('LegacyDirectoryNotSupported', 'A Hosted Machine snapshot cannot contain a standalone directory.'));
    // No state change, no new revision: re-saving identical state (flush,
    // dispose, a no-op change notification) must not bump rev or re-dirty.
    const dataJson = JSON.stringify(data);
    if (dataJson === lastSnapshotJson && lastSnapshotPromise) return lastSnapshotPromise;
    const revision = ++snapshotRevision;
    const snapshot = {
      machineId,
      providerId: 'winlab',
      schemaVersion: SNAPSHOT_SCHEMA_VERSION,
      revision,
      capturedAt: Date.now(),
      data
    };
    lastSnapshotJson = dataJson;
    lastSnapshotPromise = new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pendingSnapshots.delete(revision);
        if (lastSnapshotJson === dataJson) { lastSnapshotJson = null; lastSnapshotPromise = null; }
        reject(fail('PersistenceFailed', 'The Host did not acknowledge Runtime snapshot revision ' + revision + '.', true));
      }, requestTimeoutMs);
      pendingSnapshots.set(revision, {
        resolve,
        reject: error => {
          if (lastSnapshotJson === dataJson) { lastSnapshotJson = null; lastSnapshotPromise = null; }
          reject(error);
        },
        timer
      });
      try {
        send('runtime.state.snapshot', { providerSnapshot: snapshot });
      } catch (error) {
        clearTimeout(timer);
        pendingSnapshots.delete(revision);
        if (lastSnapshotJson === dataJson) { lastSnapshotJson = null; lastSnapshotPromise = null; }
        reject(error);
      }
    });
    return lastSnapshotPromise;
  }

  function markDirty(topics) {
    if (!attached || disposed) return;
    // Carry the revision this dirty notice precedes so the Host can drop a
    // stale notice that arrives after that snapshot already persisted.
    try { send('runtime.state.dirty', { topics: Array.isArray(topics) ? topics : [], revision: snapshotRevision }); }
    catch (e) { /* next explicit Save / Flush will report the connection failure */ }
  }

  function publishLifecycle(event) {
    if (!attached || disposed) return;
    send('runtime.lifecycle', event || {});
  }

  function publishSnapshot(reason) {
    if (!WS.state) return Promise.reject(fail('RuntimeNotReady', 'WinLab state is not available.'));
    return persistState(WS.state).then(revision => ({ revision, reason: reason || 'manual' }));
  }

  let applyingProjection = false;

  function applyMachineProjection(projection, options = {}) {
    if (!isObject(projection) || !WS.state) return false;
    applyingProjection = true;
    try {
      const sys = WS.state.system;
      if (isObject(sys)) {
        if (typeof projection.computerName === 'string' && projection.computerName) {
          sys.computerName = projection.computerName;
          if (sys.pendingComputerName && sys.pendingComputerName.toUpperCase() === projection.computerName.toUpperCase()) {
            sys.pendingComputerName = null;
          }
        }
        if (typeof projection.workgroup === 'string' && projection.workgroup) {
          sys.workgroup = projection.workgroup;
        }
        if (projection.domainRole === 'PrimaryDomainController' || projection.domainRole === 'MemberServer' || projection.domainRole === 'StandaloneServer') {
          sys.domainRole = projection.domainRole;
        }
        sys.domain = typeof projection.domain === 'string' && projection.domain ? projection.domain : null;
        if (sys.domain) {
          sys.hostedPromotion = {
            ...(isObject(sys.hostedPromotion) ? sys.hostedPromotion : {}),
            dnsName: sys.domain,
            domainDnsName: sys.domain,
            netbiosName: typeof projection.netbiosName === 'string' && projection.netbiosName
              ? projection.netbiosName
              : sys.domain.split('.')[0].toUpperCase(),
            domainId: projection.domainId || undefined,
            domainControllerId: projection.domainControllerId || undefined
          };
        } else if (!(isObject(sys.hostedPromotion) && sys.hostedPromotion.status === 'pending')) {
          // The projection only reports a domain once the DC is active, so a
          // null domain mid-promotion is expected, not a demotion. The pending
          // promotion record is Guest workflow state owned by WS.ad; only a
          // completed/absent record is cleared when Host reports no domain.
          delete sys.hostedPromotion;
        }
      }

      if (WS.state.features && isObject(WS.state.features.installed) && Array.isArray(projection.installedRoles)) {
        const installed = WS.state.features.installed;
        const hostRoles = new Set(projection.installedRoles.filter(r => typeof r === 'string' && r));
        for (const roleId of hostRoles) {
          installed[roleId] = true;
          if (WS.state.features.pending) delete WS.state.features.pending[roleId];
        }
        const managedRoles = ['AD-Domain-Services', 'DNS', 'DHCP', 'Web-Server'];
        for (const roleId of managedRoles) {
          if (!hostRoles.has(roleId) && installed[roleId] && !(WS.state.features.pending && WS.state.features.pending[roleId])) {
            delete installed[roleId];
          }
        }
      }

      if (WS.state.services && isObject(WS.state.services.state) && isObject(projection.windowsServices)) {
        const svcState = WS.state.services.state;
        for (const [svcName, status] of Object.entries(projection.windowsServices)) {
          if (status !== 'running' && status !== 'stopped' && status !== 'failed') continue;
          const mappedStatus = status === 'running' ? 'Running' : 'Stopped';
          if (isObject(svcState[svcName])) {
            svcState[svcName].status = mappedStatus;
          } else {
            svcState[svcName] = { startup: 'Automatic', status: mappedStatus, logon: 'Local System', logonIdentity: null };
          }
        }
      }

      if (WS.state.network && Array.isArray(projection.nics) && projection.nics.length > 0) {
        const existing = Array.isArray(WS.state.network.adapters) ? WS.state.network.adapters : [];
        WS.state.network.adapters = projection.nics.map((nic, idx) => {
          const prev = existing[idx] || existing[0] || {};
          return {
            description: 'Microsoft Hyper-V Network Adapter',
            linkSpeed: '10 Gbps',
            registerDns: true,
            ipv6: true,
            ...prev,
            interfaceId: nic.interfaceId || prev.interfaceId,
            name: nic.name || prev.name || 'Ethernet',
            ifIndex: Number.isInteger(nic.interfaceIndex) ? nic.interfaceIndex : (idx + 1),
            mac: nic.macAddress || prev.mac || '02-AD-00-00-00-01',
            enabled: nic.enabled !== false,
            connected: nic.enabled !== false,
            dhcp: Boolean(nic.dhcp),
            ip: nic.ip || null,
            prefix: Number.isInteger(nic.prefixLength) ? nic.prefixLength : 24,
            gateway: nic.gateway || null,
            dnsDhcp: Boolean(nic.dhcp) && (!Array.isArray(nic.dnsServers) || nic.dnsServers.length === 0),
            dnsServers: Array.isArray(nic.dnsServers) ? nic.dnsServers.slice() : [],
            dnsSuffix: Array.isArray(nic.searchSuffixes) && nic.searchSuffixes[0] ? nic.searchSuffixes[0] : ''
          };
        });
      }

      if (options.notify && WS.store && typeof WS.store.changed === 'function') {
        WS.store.changed('system', 'network', 'features', 'services');
      }
      return true;
    } finally {
      applyingProjection = false;
    }
  }

  function requestEngine(request, options = {}) {
    if (!attached || disposed) return Promise.reject(fail('RuntimeNotReady', 'The Runtime is not ready.', true));
    if (!isObject(request) || !['network', 'directory', 'protocol', 'auth', 'security', 'machine'].includes(request.engine)
      || typeof request.operation !== 'string' || !/^[a-z][a-z0-9.-]{0,63}$/.test(request.operation)
      || (request.arguments != null && !isObject(request.arguments))) {
      return Promise.reject(fail('InvalidMessage', 'The shared Engine request is not a valid operation envelope.'));
    }
    return requestReply('runtime.engine.request', request, options);
  }

  function callMachine(operation, args = {}) {
    return requestEngine({
      engine: 'machine',
      operation,
      arguments: isObject(args) ? args : {}
    });
  }

  function requestReply(type, payload, options = {}) {
    const requestId = makeId('req');
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pendingRequests.delete(requestId);
        reject(fail('RequestTimeout', 'The Host request timed out.', true));
      }, requestTimeoutMs);
      pendingRequests.set(requestId, { resolve, reject, timer, includeEnvelope: options.includeEnvelope === true });
      try { send(type, payload, requestId); }
      catch (error) {
        clearTimeout(timer);
        pendingRequests.delete(requestId);
        reject(error);
      }
    });
  }

  function disposePort() {
    disposed = true;
    runtimeStatus = 'unmounted';
    clearPending(fail('RuntimeUnavailable', 'The Runtime was disposed.', true));
    if (port) {
      port.onmessage = null;
      port.onmessageerror = null;
      try { port.close(); } catch (e) { /* ignore */ }
      port = null;
    }
  }

  async function dispose() {
    if (disposed) return;
    if (attached) await persistState(WS.state);
    disposePort();
  }

  WS.runtime = {
    hosted: true,
    start,
    attachStore,
    persistState,
    publishSnapshot,
    publishLifecycle,
    markDirty,
    requestEngine,
    callMachine,
    applyMachineProjection,
    publishMachineFacts,
    publishMachineFactsAndWait,
    dispose,
    reportError: sendError,
    get applyingProjection() { return applyingProjection; },
    get status() { return runtimeStatus; },
    get persistenceOk() { return pendingSnapshots.size === 0 && lastPersistedRevision >= snapshotRevision; },
    get lastPersistedRevision() { return lastPersistedRevision; },
    get snapshotRevision() { return snapshotRevision; },
    get initPayload() { return initPayload; },
    get autoLogon() {
      const value = initPayload && initPayload.autoLogon;
      return value && typeof value.username === 'string' && typeof value.password === 'string'
        ? value : null;
    }
  };
})();
