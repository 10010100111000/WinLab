/* Hosted Directory client. Host is authoritative; this adapter never reads,
 * writes or persists WS.state.ad. Standalone retains the existing WS.ad API.
 * Directory reads carry the exact revision of the returned data. Callers must
 * supply that revision when mutating. No automatic write replay on conflicts. */
(function () {
  'use strict';
  const WS = window.WS;
  const listeners = new Set();
  let authEpoch = 0, authPending = false;
  const hosted = () => !!(WS.runtime && WS.runtime.hosted);
  const error = (code, message) => Object.assign(new Error(message), { code });
  const available = () => hosted() && WS.runtime.status === 'ready';
  function notify() {
    for (const listener of listeners) {
      try { listener(); } catch (_) { /* view observers cannot fail an operation */ }
    }
  }
  async function request(engine, operation, args = {}) {
    if (!available()) throw error('RuntimeNotReady', 'The Host Directory connection is unavailable.');
    if (authPending && (engine === 'directory' || operation === 'session.get')) {
      throw error('AuthenticationInProgress', 'Wait for the current authentication operation to finish.');
    }
    const epoch = authEpoch;
    const identity = WS.runtime.initPayload;
    if (!identity || !identity.machineId) throw error('RuntimeNotReady', 'The Runtime is not bound to a Machine.');
    const response = await WS.runtime.requestEngine({
      engine, operation, target: { machineId: identity.machineId }, arguments: args
    }, { includeEnvelope: true });
    if (!response) throw error('InvalidMessage', 'The Host did not return a response.');
    if (response.ok !== true) {
      const failure = response.error || {};
      throw error(
        typeof failure.code === 'string' ? failure.code : 'InvalidMessage',
        typeof failure.message === 'string' ? failure.message : 'The Host rejected the request.'
      );
    }
    if (!Object.prototype.hasOwnProperty.call(response, 'result')) {
      throw error('InvalidMessage', 'Invalid Host Directory response.');
    }
    if (engine === 'directory' && (!Number.isSafeInteger(response.directoryRevision) || response.directoryRevision < 0)) {
      throw error('InvalidMessage', 'The Host did not provide a valid Directory Revision.');
    }
    if (engine === 'directory' && epoch !== authEpoch) {
      throw error('AuthenticationChanged', 'The directory identity changed during the request.');
    }
    return response;
  }
  const read = (operation, args) => request('directory', operation, args);
  async function auth(operation, args) {
    if (operation === 'session.get') return (await request('auth', operation, args)).result;
    if (authPending) throw error('AuthenticationInProgress', 'A credential or session operation is already in progress.');
    authPending = true;
    ++authEpoch;
    notify();
    try { return (await request('auth', operation, args)).result; }
    finally {
      authPending = false;
      ++authEpoch;
      notify();
    }
  }
  async function signIn(username, password) {
    if (authPending) throw error('AuthenticationInProgress', 'A credential or session operation is already in progress.');
    authPending = true;
    ++authEpoch;
    notify();
    try {
      let membership = null;
      try {
        membership = (await request('protocol', 'domain.join.status', {})).result;
      } catch (cause) {
        // A Domain Controller is not a member Machine. Its own interactive
        // Directory sign-in uses the local Host authentication service;
        // only member Machines use DC Locator and remote LDAP Bind.
        if (!cause || cause.code !== 'DOMAIN_JOIN_NOT_SUPPORTED') throw cause;
      }
      if (membership && membership.joined === true && typeof membership.domainDnsName === 'string') {
        const located = (await request('protocol', 'dc.validate', {
          domainDnsName: membership.domainDnsName
        })).result;
        const serverAddress = located && located.selected && located.selected.address;
        if (typeof serverAddress !== 'string') {
          throw error('DOMAIN_CONTROLLER_UNAVAILABLE', 'The Domain Controller could not be located and validated.');
        }
        const bind = (await request('protocol', 'ldap.bind', {
          serverAddress, identity: username, password
        })).result;
        if (!bind || bind.authenticated !== true || bind.resultCode !== 0) {
          throw error(bind && bind.resultCode === 49 ? 'INVALID_CREDENTIALS' : 'LDAP_BIND_FAILED',
            bind && bind.diagnosticMessage ? bind.diagnosticMessage : 'The LDAP Bind was rejected.');
        }
        return {
          authenticated: true,
          principalSid: bind.principalSid,
          principalName: bind.principalName,
          domainDnsName: bind.domainDnsName,
          expiresAt: bind.expiresAt,
          authenticationType: 'ldap-simple-bind',
          serverAddress,
          serverMachineId: bind.serverMachineId
        };
      }
      return (await request('auth', 'authenticate', { username, password })).result;
    } finally {
      authPending = false;
      ++authEpoch;
      notify();
    }
  }
  function revisionArgs(args, expectedRevision) {
    if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 0) {
      throw error('DIRECTORY_REVISION_REQUIRED', 'Reload the Directory view before modifying it.');
    }
    return { ...args, expectedRevision };
  }
  async function mutate(operation, args, expectedRevision) {
    const response = await read(operation, revisionArgs(args, expectedRevision));
    notify();
    return response;
  }
  async function searchAll(args = {}) {
    const { pageSize = 200, ...search } = args;
    if ('offset' in search) throw error('InvalidMessage', 'searchAll does not accept an offset.');
    const epoch = authEpoch;
    let offset = 0, revision, total;
    const objects = [];
    const ids = new Set();
    for (;;) {
      const response = await read('object.search', { ...search, pageSize, offset });
      if (epoch !== authEpoch) throw error('AuthenticationChanged', 'The directory identity changed during pagination.');
      if (revision !== undefined && response.directoryRevision !== revision) {
        throw error('DIRECTORY_REVISION_CONFLICT', 'The Directory changed during pagination. Refresh the query.');
      }
      revision = response.directoryRevision;
      const page = response.result;
      if (!page || !Array.isArray(page.objects) || page.offset !== offset || !Number.isSafeInteger(page.total)
        || page.total < 0 || (total !== undefined && total !== page.total)) {
        throw error('InvalidMessage', 'Invalid or inconsistent Directory search page.');
      }
      total = page.total;
      for (const object of page.objects) {
        if (!object || typeof object.id !== 'string' || ids.has(object.id)) throw error('InvalidMessage', 'Duplicate or invalid Directory object.');
        ids.add(object.id);
        objects.push(object);
      }
      if (page.nextOffset === null) {
        if (objects.length !== total) throw error('InvalidMessage', 'The Directory search was incomplete.');
        return { objects, total, directoryRevision: revision };
      }
      if (!Number.isSafeInteger(page.nextOffset) || page.nextOffset !== offset + page.objects.length
        || page.nextOffset <= offset || page.nextOffset >= total || page.nextOffset > 1000000) {
        throw error('InvalidMessage', 'Invalid Directory pagination cursor.');
      }
      offset = page.nextOffset;
    }
  }
  const attribute = (object, name) => {
    const key = Object.keys(object.attributes || {}).find(key => key.toLowerCase() === name.toLowerCase());
    return key ? object.attributes[key].map(item => item.value) : [];
  };
  const structuralClass = object => {
    const classes = object.objectClasses || [];
    return ['computer', 'user', 'group', 'organizationalUnit', 'domainDNS', 'builtinDomain', 'container', 'foreignSecurityPrincipal']
      .find(name => classes.includes(name)) || classes[classes.length - 1] || 'unknown';
  };
  async function findIdentityWithRevision(identity, type, partitionId) {
    const value = String(identity || '').trim();
    const base = partitionId ? { partitionId } : {};
    const typeMatches = object => !type || structuralClass(object) === type;
    if (!value) return null;
    if (value.includes('=') || /^S-1-/i.test(value) || /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value)
      || value.startsWith('directory-object-')) {
      const lookup = value.includes('=') ? { distinguishedName: value } : /^S-1-/i.test(value) ? { objectSid: value }
        : value.startsWith('directory-object-') ? { objectId: value } : { objectGuid: value };
      try {
        const response = await read('object.get', { ...base, ...lookup });
        return typeMatches(response.result) ? { object: response.result, directoryRevision: response.directoryRevision } : null;
      } catch (cause) {
        if (cause.code === 'DIRECTORY_NOT_FOUND') return null;
        throw cause;
      }
    }
    let name = value;
    if (value.includes('\\')) {
      const parts = value.split('\\');
      if (parts.length !== 2 || !parts[0] || !parts[1]) throw error('DIRECTORY_INVALID_IDENTITY', 'Invalid qualified account name.');
      const domain = (await read('domain.get')).result;
      if (![domain.dnsName, domain.netbiosName].some(v => String(v).toLowerCase() === parts[0].toLowerCase())) return null;
      name = parts[1];
    }
    const attributeName = name.includes('@') ? 'userPrincipalName' : 'sAMAccountName';
    const query = await searchAll({ ...base, scope: 'subtree', filter: {
      op: 'eq', attribute: attributeName, value: { type: 'string', value: name }
    } });
    const matches = query.objects.filter(typeMatches);
    if (matches.length > 1) throw error('DIRECTORY_IDENTITY_AMBIGUOUS', 'More than one Directory object matches the identity.');
    return matches.length ? { object: matches[0], directoryRevision: query.directoryRevision } : null;
  }
  async function findIdentity(identity, type, partitionId) {
    return (await findIdentityWithRevision(identity, type, partitionId))?.object || null;
  }
  // Capture before loading input for a mutation. A change of identity during
  // a confirmation dialog must not cause that write to run as another user.
  function captureIdentityGuard() {
    const epoch = authEpoch;
    return () => {
      if (authPending || epoch !== authEpoch) throw error('AuthenticationChanged', 'The directory identity changed. Repeat the operation after signing in.');
    };
  }
  async function refreshHostedPolicies(options = {}) {
    if (!hosted()) throw error('NotSupported', 'Hosted policy refresh is available only in Hosted mode.');
    if (!WS.gpo || typeof WS.gpo.applyHostedResultantPolicy !== 'function') {
      throw error('RuntimeNotReady', 'The Group Policy client-side policy adapter is not loaded.');
    }
    const requested = options.target || 'both';
    if (!['computer', 'user', 'both'].includes(requested)) {
      throw error('InvalidMessage', 'Policy refresh target must be computer, user or both.');
    }
    const guard = captureIdentityGuard();
    const results = { computer: null, user: null };
    const domain = await read('domain.get').then(response => response.result).catch(cause => {
      if (cause && cause.code === 'DIRECTORY_NOT_FOUND') return null;
      throw cause;
    });
    if (!domain) return { ok: true, computer: null, user: null, reason: 'domain-unavailable' };

    if (requested !== 'user') {
      const membership = await request('protocol', 'domain.join.status', {}).then(response => response.result).catch(cause => {
        if (cause && cause.code === 'DOMAIN_JOIN_NOT_SUPPORTED') return { joined: false };
        throw cause;
      });
      let computer = membership && membership.joined && membership.computerObjectId
        ? await read('object.get', { objectId: membership.computerObjectId }).then(response => response.result)
        : null;
      if (!computer) {
        const machineName = WS.sys && WS.sys.name;
        if (machineName) {
          const query = await searchAll({
            partitionId: domain.namingContextPartitionId,
            scope: 'subtree',
            filter: { op: 'eq', attribute: 'sAMAccountName', value: { type: 'string', value: machineName + '
  WS.protocol = Object.assign(WS.protocol || {}, {
    kerberos: {
      exchangeAs(serverAddress, requestPayload, transport = 'udp') {
        return request('protocol', 'kerberos.as', { serverAddress, requestPayload, transport }).then(response => response.result);
      },
      exchangeTgs(serverAddress, requestPayload, transport = 'udp') {
        return request('protocol', 'kerberos.tgs', { serverAddress, requestPayload, transport }).then(response => response.result);
      },
      kinit(principal, password) {
        return request('protocol', 'kerberos.cache.kinit', { principal, password }).then(response => response.result);
      },
      listCache() {
        return request('protocol', 'kerberos.cache.list', {}).then(response => response.result);
      },
      getServiceTicket(servicePrincipalName) {
        return request('protocol', 'kerberos.cache.get', { servicePrincipalName }).then(response => response.result);
      },
      purgeCache() {
        return request('protocol', 'kerberos.cache.purge', {}).then(response => response.result);
      }
    },
    ldap: {
      rootDse(serverAddress, attributes = []) {
        return request('protocol', 'ldap.rootdse', { serverAddress, attributes }).then(response => response.result);
      },
      bind(serverAddress, identity, password) {
        return request('protocol', 'ldap.bind', { serverAddress, identity, password }).then(response => response.result);
      },
      search(args) {
        return request('protocol', 'ldap.search', args || {}).then(response => response.result);
      },
      unbind() {
        return request('protocol', 'ldap.unbind', {}).then(response => response.result);
      }
    },
    smb: {
      syncService(installed, status, servicePrincipalNames = []) {
        return request('protocol', 'smb.service.sync', {
          installed, status, servicePrincipalNames
        }).then(response => response.result);
      },
      exchange(serverAddress, requestPayload, sourcePort) {
        return request('protocol', 'smb.exchange', {
          serverAddress, requestPayload, ...(sourcePort !== undefined ? { sourcePort } : {})
        }).then(response => response.result);
      },
      sessionSetup(serverAddress, host) {
        return request('protocol', 'smb.session.setup', { serverAddress, host })
          .then(response => response.result);
      }
    }
  });

  WS.directory = {
    hosted, available, read, mutate, searchAll, findIdentity, findIdentityWithRevision, captureIdentityGuard, attribute, structuralClass,
    subscribe(listener) { listeners.add(listener); return () => listeners.delete(listener); },
    domain: () => read('domain.get'),
    forest: () => read('forest.get'),
    controllers: args => read('dc.list', args),
    discoverControllers: async args => (await request('protocol', 'dc.locate', args)).result,
    locateController: async args => (await request('protocol', 'dc.validate', args)).result,
    joinPreflight: async args => (await request('protocol', 'domain.join.preflight', args)).result,
    prepareJoin: async args => {
      const result = (await request('protocol', 'domain.join.prepare', args)).result;
      notify();
      return result;
    },
    enableJoinAccount: async args => {
      const result = (await request('protocol', 'domain.join.enable', args)).result;
      notify();
      return result;
    },
    joinDomain: async args => {
      const result = (await request('protocol', 'domain.join', args)).result;
      notify();
      return result;
    },
    joinStatus: async () => (await request('protocol', 'domain.join.status', {})).result,
    partitions: args => read('partition.list', args),
    preflight: args => read('forest.preflight', args),
    bootstrap: args => read('forest.bootstrap', args),
    activate: domainControllerId => read('dc.activate', { domainControllerId }),
    registerDns: (domainControllerId, expectedRevision) => mutate('dc.dns.register', { domainControllerId }, expectedRevision),
    session: () => auth('session.get'),
    signIn,
    signOut: () => auth('logout'),
    initializeAdministrator: (password, expectedRevision) => auth('password.set', revisionArgs({ password }, expectedRevision)),
    resetPassword: (userObjectId, password, expectedRevision) => auth('password.reset', revisionArgs({ userObjectId, password }, expectedRevision)),
    changePassword: (oldPassword, password, expectedRevision) => auth('password.change', revisionArgs({ oldPassword, password }, expectedRevision)),
    get: args => read('object.get', args),
    gpos: args => read('gpo.list', args || {}),
    effectiveGpos: (targetObjectId, category, domainControllerId) =>
      read('gpo.effective', { targetObjectId, category, ...(domainControllerId ? { domainControllerId } : {}) }),
    processGpo: (targetObjectId, category, domainControllerId) =>
      read('gpo.process', { targetObjectId, category, ...(domainControllerId ? { domainControllerId } : {}) }),
    refreshPolicies: refreshHostedPolicies,
    setGpoBlockInheritance: (scopeObjectId, blockInheritance, expectedRevision) =>
      mutate('gpo.scope.options.update', { scopeObjectId, blockInheritance }, expectedRevision),
    readGpoPolicy: (gpoObjectId, category) => read('gpo.gpt.read', { gpoObjectId, category }),
    createGpo: (args, expectedRevision) => mutate('gpo.create', args, expectedRevision),
    copyGpo: (args, expectedRevision) => mutate('gpo.copy', args, expectedRevision),
    updateGpoPolicy: (args, expectedRevision) => mutate('gpo.gpt.update', args, expectedRevision),
    updateGpoStatus: (args, expectedRevision) => mutate('gpo.status.update', args, expectedRevision),
    deleteGpo: (gpoObjectId, expectedRevision) => mutate('gpo.delete', { gpoObjectId }, expectedRevision),
    mutateGpoLink: (args, expectedRevision) => mutate('gpo.link.mutate', args, expectedRevision),
    create: (args, expectedRevision) => mutate('object.create', args, expectedRevision),
    update: (objectId, attributes, expectedRevision) => mutate('object.update', { objectId, attributes }, expectedRevision),
    rename: (objectId, rdnValue, expectedRevision) => mutate('object.rename', { objectId, rdnValue }, expectedRevision),
    move: (objectId, newParentId, expectedRevision) => mutate('object.move', { objectId, newParentId }, expectedRevision),
    remove: (objectId, expectedRevision) => mutate('object.delete', { objectId }, expectedRevision),
    members: (groupId, recursive = false) => read('group.members.list', { groupId, recursive }),
    memberOf: (objectId, recursive = false) => read('object.memberOf.list', { objectId, recursive }),
    addMember: (groupId, memberId, expectedRevision) => mutate('group.member.add', { groupId, memberId }, expectedRevision),
    removeMember: (groupId, memberId, expectedRevision) => mutate('group.member.remove', { groupId, memberId }, expectedRevision),
    securityDescriptor: objectId => read('security-descriptor.get', { objectId }),
    effectiveSecurity: objectId => read('security-descriptor.effective.get', { objectId }),
    checkAccess: (objectId, requestedAccessMask, objectTypeGuid) => read('security-descriptor.access-check', {
      objectId, requestedAccessMask, ...(objectTypeGuid ? { objectTypeGuid } : {})
    }),
    addAce: (objectId, section, ace, index, expectedRevision) => mutate('security-descriptor.ace.add', {
      objectId, section, ace, ...(index !== undefined ? { index } : {})
    }, expectedRevision),
    removeAce: (objectId, section, index, expectedRevision) => mutate('security-descriptor.ace.remove', { objectId, section, index }, expectedRevision),
    setSecurityControlFlags: (objectId, controlFlags, expectedRevision) => mutate('security-descriptor.control-flags.set', { objectId, controlFlags }, expectedRevision),
    takeOwnership: (objectId, expectedRevision) => mutate('security-descriptor.owner.take', { objectId }, expectedRevision)
  };
})();
 } }
          });
          computer = query.objects.find(object => structuralClass(object) === 'computer') || null;
        }
      }
      guard();
      if (computer) {
        const response = await read('gpo.process', {
          targetObjectId: computer.id, category: 'computer'
        });
        guard();
        results.computer = WS.gpo.applyHostedResultantPolicy('computer', response.result);
      } else {
        results.computer = { ok: false, skipped: true, reason: 'computer-account-not-found' };
      }
    }

    if (requested !== 'computer') {
      const session = await auth('session.get');
      guard();
      if (session && session.authenticated && typeof session.principalSid === 'string') {
        const user = await findIdentityWithRevision(session.principalSid, 'user', domain.namingContextPartitionId);
        guard();
        if (!user) {
          results.user = { ok: false, skipped: true, reason: 'directory-user-not-found' };
        } else {
          const response = await read('gpo.process', {
            targetObjectId: user.object.id, category: 'user'
          });
          guard();
          results.user = WS.gpo.applyHostedResultantPolicy('user', response.result);
        }
      } else {
        results.user = { ok: false, skipped: true, reason: 'user-not-authenticated' };
      }
    }
    notify();
    return { ok: true, ...results };
  }

  WS.protocol = Object.assign(WS.protocol || {}, {
    kerberos: {
      exchangeAs(serverAddress, requestPayload, transport = 'udp') {
        return request('protocol', 'kerberos.as', { serverAddress, requestPayload, transport }).then(response => response.result);
      },
      exchangeTgs(serverAddress, requestPayload, transport = 'udp') {
        return request('protocol', 'kerberos.tgs', { serverAddress, requestPayload, transport }).then(response => response.result);
      },
      kinit(principal, password) {
        return request('protocol', 'kerberos.cache.kinit', { principal, password }).then(response => response.result);
      },
      listCache() {
        return request('protocol', 'kerberos.cache.list', {}).then(response => response.result);
      },
      getServiceTicket(servicePrincipalName) {
        return request('protocol', 'kerberos.cache.get', { servicePrincipalName }).then(response => response.result);
      },
      purgeCache() {
        return request('protocol', 'kerberos.cache.purge', {}).then(response => response.result);
      }
    },
    ldap: {
      rootDse(serverAddress, attributes = []) {
        return request('protocol', 'ldap.rootdse', { serverAddress, attributes }).then(response => response.result);
      },
      bind(serverAddress, identity, password) {
        return request('protocol', 'ldap.bind', { serverAddress, identity, password }).then(response => response.result);
      },
      search(args) {
        return request('protocol', 'ldap.search', args || {}).then(response => response.result);
      },
      unbind() {
        return request('protocol', 'ldap.unbind', {}).then(response => response.result);
      }
    },
    smb: {
      syncService(installed, status, servicePrincipalNames = []) {
        return request('protocol', 'smb.service.sync', {
          installed, status, servicePrincipalNames
        }).then(response => response.result);
      },
      exchange(serverAddress, requestPayload, sourcePort) {
        return request('protocol', 'smb.exchange', {
          serverAddress, requestPayload, ...(sourcePort !== undefined ? { sourcePort } : {})
        }).then(response => response.result);
      },
      sessionSetup(serverAddress, host) {
        return request('protocol', 'smb.session.setup', { serverAddress, host })
          .then(response => response.result);
      }
    }
  });

  WS.directory = {
    hosted, available, read, mutate, searchAll, findIdentity, findIdentityWithRevision, captureIdentityGuard, attribute, structuralClass,
    subscribe(listener) { listeners.add(listener); return () => listeners.delete(listener); },
    domain: () => read('domain.get'),
    forest: () => read('forest.get'),
    controllers: args => read('dc.list', args),
    discoverControllers: async args => (await request('protocol', 'dc.locate', args)).result,
    locateController: async args => (await request('protocol', 'dc.validate', args)).result,
    joinPreflight: async args => (await request('protocol', 'domain.join.preflight', args)).result,
    prepareJoin: async args => {
      const result = (await request('protocol', 'domain.join.prepare', args)).result;
      notify();
      return result;
    },
    enableJoinAccount: async args => {
      const result = (await request('protocol', 'domain.join.enable', args)).result;
      notify();
      return result;
    },
    joinDomain: async args => {
      const result = (await request('protocol', 'domain.join', args)).result;
      notify();
      return result;
    },
    joinStatus: async () => (await request('protocol', 'domain.join.status', {})).result,
    partitions: args => read('partition.list', args),
    preflight: args => read('forest.preflight', args),
    bootstrap: args => read('forest.bootstrap', args),
    activate: domainControllerId => read('dc.activate', { domainControllerId }),
    registerDns: (domainControllerId, expectedRevision) => mutate('dc.dns.register', { domainControllerId }, expectedRevision),
    session: () => auth('session.get'),
    signIn,
    signOut: () => auth('logout'),
    initializeAdministrator: (password, expectedRevision) => auth('password.set', revisionArgs({ password }, expectedRevision)),
    resetPassword: (userObjectId, password, expectedRevision) => auth('password.reset', revisionArgs({ userObjectId, password }, expectedRevision)),
    changePassword: (oldPassword, password, expectedRevision) => auth('password.change', revisionArgs({ oldPassword, password }, expectedRevision)),
    get: args => read('object.get', args),
    gpos: args => read('gpo.list', args || {}),
    effectiveGpos: (targetObjectId, category, domainControllerId) =>
      read('gpo.effective', { targetObjectId, category, ...(domainControllerId ? { domainControllerId } : {}) }),
    processGpo: (targetObjectId, category, domainControllerId) =>
      read('gpo.process', { targetObjectId, category, ...(domainControllerId ? { domainControllerId } : {}) }),
    setGpoBlockInheritance: (scopeObjectId, blockInheritance, expectedRevision) =>
      mutate('gpo.scope.options.update', { scopeObjectId, blockInheritance }, expectedRevision),
    readGpoPolicy: (gpoObjectId, category) => read('gpo.gpt.read', { gpoObjectId, category }),
    createGpo: (args, expectedRevision) => mutate('gpo.create', args, expectedRevision),
    copyGpo: (args, expectedRevision) => mutate('gpo.copy', args, expectedRevision),
    updateGpoPolicy: (args, expectedRevision) => mutate('gpo.gpt.update', args, expectedRevision),
    updateGpoStatus: (args, expectedRevision) => mutate('gpo.status.update', args, expectedRevision),
    deleteGpo: (gpoObjectId, expectedRevision) => mutate('gpo.delete', { gpoObjectId }, expectedRevision),
    mutateGpoLink: (args, expectedRevision) => mutate('gpo.link.mutate', args, expectedRevision),
    create: (args, expectedRevision) => mutate('object.create', args, expectedRevision),
    update: (objectId, attributes, expectedRevision) => mutate('object.update', { objectId, attributes }, expectedRevision),
    rename: (objectId, rdnValue, expectedRevision) => mutate('object.rename', { objectId, rdnValue }, expectedRevision),
    move: (objectId, newParentId, expectedRevision) => mutate('object.move', { objectId, newParentId }, expectedRevision),
    remove: (objectId, expectedRevision) => mutate('object.delete', { objectId }, expectedRevision),
    members: (groupId, recursive = false) => read('group.members.list', { groupId, recursive }),
    memberOf: (objectId, recursive = false) => read('object.memberOf.list', { objectId, recursive }),
    addMember: (groupId, memberId, expectedRevision) => mutate('group.member.add', { groupId, memberId }, expectedRevision),
    removeMember: (groupId, memberId, expectedRevision) => mutate('group.member.remove', { groupId, memberId }, expectedRevision),
    securityDescriptor: objectId => read('security-descriptor.get', { objectId }),
    effectiveSecurity: objectId => read('security-descriptor.effective.get', { objectId }),
    checkAccess: (objectId, requestedAccessMask, objectTypeGuid) => read('security-descriptor.access-check', {
      objectId, requestedAccessMask, ...(objectTypeGuid ? { objectTypeGuid } : {})
    }),
    addAce: (objectId, section, ace, index, expectedRevision) => mutate('security-descriptor.ace.add', {
      objectId, section, ace, ...(index !== undefined ? { index } : {})
    }, expectedRevision),
    removeAce: (objectId, section, index, expectedRevision) => mutate('security-descriptor.ace.remove', { objectId, section, index }, expectedRevision),
    setSecurityControlFlags: (objectId, controlFlags, expectedRevision) => mutate('security-descriptor.control-flags.set', { objectId, controlFlags }, expectedRevision),
    takeOwnership: (objectId, expectedRevision) => mutate('security-descriptor.owner.take', { objectId }, expectedRevision)
  };
})();
