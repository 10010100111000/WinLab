import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const source = fs.readFileSync(new URL('../js/model/directory-client.js', import.meta.url), 'utf8');
const gpCmdletSource = fs.readFileSync(new URL('../js/term/ps-cmdlets-gp.js', import.meta.url), 'utf8');

function createClient(handler, ready = true, extras = {}) {
  const requests = [];
  const WS = {
    ...extras,
    runtime: {
      status: ready ? 'ready' : 'closed', initPayload: { machineId: 'server-01' },
      async requestEngine(request, options) {
        requests.push(JSON.parse(JSON.stringify({ request, options })));
        return handler(request);
      }
    }
  };
  Object.defineProperty(WS, 'state', { get() { throw new Error('The Hosted adapter must not access local directory state.'); } });
  vm.runInNewContext(source, { window: { WS } });
  return { client: WS.directory, protocol: WS.protocol, requests };
}
const page = (offset, total, ids, nextOffset, revision = 7) => ({
  ok: true, directoryRevision: revision,
  result: { offset, total, nextOffset, objects: ids.map(id => ({ id })) }
});

test('domain topology and child-domain preflight use read-only Host directory operations', async () => {
  const { client, requests } = createClient(({ operation }) => ({
    ok: true, directoryRevision: 4,
    result: operation === 'domain.list' ? [] : { mode: 'preflight-only', provisioningSupported: false }
  }));
  await client.domains({ forestId: 'forest-1' });
  await client.childDomainPreflight({
    parentDomainId: 'domain-1', sourceDcId: 'dc-1',
    domainDnsName: 'cn.example.test', netbiosName: 'CN'
  });
  assert.deepEqual(requests.map(item => item.request.operation), ['domain.list', 'domain.child.preflight']);
  assert.equal(requests[0].request.arguments.forestId, 'forest-1');
  assert.equal(requests[1].request.arguments.parentDomainId, 'domain-1');
});

test('read pagination binds every page to the original directory revision', async () => {
  const { client, requests } = createClient(({ arguments: args }) =>
    args.offset === 0 ? page(0, 3, ['a', 'b'], 2) : page(2, 3, ['c'], null));
  const result = await client.searchAll({ partitionId: 'domain-1', pageSize: 2 });
  assert.equal(result.directoryRevision, 7);
  assert.deepEqual(Array.from(result.objects, object => object.id), ['a', 'b', 'c']);
  assert.equal(requests.length, 2);
  assert.equal(requests[1].request.arguments.offset, 2);
  assert.equal(requests[0].options.includeEnvelope, true);
  assert.equal(requests[0].request.target.machineId, 'server-01');
});

test('revision changes and duplicate objects abort a paged query', async () => {
  for (const next of [page(1, 2, ['b'], null, 8), page(1, 2, ['a'], null)]) {
    const { client } = createClient(({ arguments: args }) => args.offset === 0 ? page(0, 2, ['a'], 1) : next);
    await assert.rejects(client.searchAll({ pageSize: 1 }));
  }
});

test('domainPasswordPolicy uses the authenticated runtime policy operation', async () => {
  const { client, requests } = createClient(() => ({
    ok: true, result: { minimumPasswordLength: 12, passwordComplexityEnabled: true }
  }));
  const result = await client.domainPasswordPolicy();
  assert.equal(result.minimumPasswordLength, 12);
  assert.equal(requests[0].request.operation, 'account.password-policy.get');
});

test('joined member sign-in obtains a Kerberos TGT and creates a Host logon session', async () => {
  const { client, requests } = createClient(({ engine, operation }) => {
    if (engine === 'protocol' && operation === 'domain.join.status') {
      return { ok: true, result: { joined: true, domainDnsName: 'corp.example.test' } };
    }
    if (engine === 'auth' && operation === 'kerberos.authenticate') {
      return { ok: true, result: {
        authenticated: true, principalSid: 'S-1-5-21-1-2-3-500',
        principalName: 'Administrator', domainDnsName: 'corp.example.test',
        domainNetbiosName: 'CORP', tokenSids: ['S-1-5-21-1-2-3-500', 'S-1-1-0'],
        expiresAt: 1800000000000, authenticationType: 'kerberos'
      } };
    }
    throw new Error('Unexpected request: ' + engine + '/' + operation);
  });
  const result = await client.signIn('Administrator', 'fixture-password');
  assert.equal(result.authenticated, true);
  assert.equal(result.authenticationType, 'kerberos');
  assert.equal(result.domainNetbiosName, 'CORP');
  assert.deepEqual(requests.map(item => item.request.operation), [
    'domain.join.status', 'kerberos.authenticate'
  ]);
  assert.equal(requests[1].request.arguments.password, 'fixture-password');
});

test('LDAP SACL audit results become Security Event 4662 in the Runtime', async () => {
  const auditCalls = [];
  const { protocol, requests } = createClient(({ engine, operation }) => {
    assert.equal(engine, 'protocol');
    assert.equal(operation, 'ldap.search');
    return { ok: true, result: {
      resultCode: 0, diagnosticMessage: '', entries: [], total: 1, nextCookie: null,
      auditEvents: [{
        objectId: 'user-01',
        eventId: 'directory-event-01',
        distinguishedName: 'CN=alice,DC=corp,DC=example',
        principalSid: 'S-1-5-21-1-2-3-1100',
        requestedAccessMask: 0x14,
        attributeNames: ['sAMAccountName']
      }]
    } };
  }, true, {
    evt: { audit(...args) { auditCalls.push(args); } }
  });
  const result = await protocol.ldap.search({ baseDn: 'CN=alice,DC=corp,DC=example' });
  assert.equal(result.resultCode, 0);
  assert.equal(requests[0].request.operation, 'ldap.search');
  assert.equal(auditCalls.length, 1);
  assert.equal(auditCalls[0][0], 4662);
  assert.equal(auditCalls[0][1], 'Directory Service Access');
  assert.match(auditCalls[0][2], /operation was performed/i);
  assert.deepEqual(JSON.parse(JSON.stringify(auditCalls[0][3][0][1])), [
    ['Object Name', 'CN=alice,DC=corp,DC=example'],
    ['Object ID', 'user-01']
  ]);
  assert.deepEqual(JSON.parse(JSON.stringify(auditCalls[0][3][1][1])), [
    ['Access Mask', '0x00000014'],
    ['Properties', 'sAMAccountName']
  ]);
  assert.deepEqual(JSON.parse(JSON.stringify(auditCalls[0][3][2][1])), [
    ['Security ID', 'S-1-5-21-1-2-3-1100']
  ]);
});

test('writes require the exact caller-supplied revision and never replay conflicts', async () => {
  const { client, requests } = createClient(() => {
    throw Object.assign(new Error('Conflict'), { code: 'DIRECTORY_REVISION_CONFLICT' });
  });
  await assert.rejects(client.update('a', {}), { code: 'DIRECTORY_REVISION_REQUIRED' });
  assert.equal(requests.length, 0);
  await assert.rejects(client.update('a', {}, 7), { code: 'DIRECTORY_REVISION_CONFLICT' });
  assert.equal(requests.length, 1);
  assert.equal(requests[0].request.arguments.expectedRevision, 7);
});

test('authentication transitions invalidate an outstanding directory read', async () => {
  let finishRead;
  const { client } = createClient(({ engine, operation }) => engine === 'auth'
    ? { ok: true, result: { authenticated: true } }
    : engine === 'protocol' && operation === 'domain.join.status'
      ? { ok: true, result: { joined: false } }
      : new Promise(resolve => { finishRead = resolve; }));
  const outstanding = client.searchAll();
  await client.signIn('Administrator', 'fixture-password');
  finishRead(page(0, 1, ['a'], null));
  await assert.rejects(outstanding, { code: 'AuthenticationChanged' });
});

test('lockout policy reads preserve an active identity guard and do not notify observers', async () => {
  const policy = { threshold: 5, durationMs: 900000, observationWindowMs: 900000 };
  const { client, requests } = createClient(() => ({ ok: true, result: policy }));
  let notifications = 0;
  client.subscribe(() => { notifications += 1; });
  const guard = client.captureIdentityGuard();
  assert.deepEqual(await client.accountLockoutPolicy(), policy);
  guard();
  assert.equal(notifications, 0);
  assert.equal(requests[0].request.engine, 'auth');
  assert.equal(requests[0].request.operation, 'account.policy.get');
});

test('lockout policy reads cannot cross an authentication transition', async () => {
  let finishPolicy, finishAuth;
  const { client } = createClient(({ operation }) => {
    if (operation === 'account.policy.get') return new Promise(resolve => { finishPolicy = resolve; });
    if (operation === 'domain.join.status') return { ok: true, result: { joined: false } };
    return new Promise(resolve => { finishAuth = resolve; });
  });
  const policy = client.accountLockoutPolicy();
  const signIn = client.signIn('Administrator', 'fixture-password');
  await assert.rejects(client.accountLockoutPolicy(), { code: 'AuthenticationInProgress' });
  finishPolicy({ ok: true, result: {} });
  await assert.rejects(policy, { code: 'AuthenticationChanged' });
  finishAuth({ ok: true, result: { authenticated: true } });
  await signIn;
});

test('effective GPO lookup uses the target identity and policy category', async () => {
  const { client, requests } = createClient(() => ({
    ok: true, directoryRevision: 12,
    result: { targetObjectId: 'computer-1', category: 'computer', appliedGpos: [], ignoredGpos: [] }
  }));
  const result = await client.effectiveGpos('computer-1', 'computer');
  assert.equal(result.result.targetObjectId, 'computer-1');
  assert.deepEqual(requests[0].request.arguments, {
    targetObjectId: 'computer-1', category: 'computer'
  });
  assert.equal(requests[0].request.operation, 'gpo.effective');
});

test('Block Inheritance mutation sends the expected Directory revision', async () => {
  const { client, requests } = createClient(() => ({
    ok: true, directoryRevision: 13,
    result: { scopeObjectId: 'ou-1', gPOptions: 1, blockInheritance: true, changed: true }
  }));
  const result = await client.setGpoBlockInheritance('ou-1', true, 12);
  assert.equal(result.result.blockInheritance, true);
  assert.deepEqual(requests[0].request.arguments, {
    scopeObjectId: 'ou-1', blockInheritance: true, expectedRevision: 12
  });
  assert.equal(requests[0].request.operation, 'gpo.scope.options.update');
  await assert.rejects(client.setGpoBlockInheritance('ou-1', false), {
    code: 'DIRECTORY_REVISION_REQUIRED'
  });
  assert.equal(requests.length, 1);
});

test('GPO copy sends source identity, new name and exact revision', async () => {
  const { client, requests } = createClient(() => ({ ok: true, directoryRevision: 10, result: { sourceGpoObjectId: 'source', object: { id: 'copy' }, copiedLinkCount: 0 } }));
  const result = await client.copyGpo({ sourceGpoObjectId: 'source', displayName: 'Copied Baseline' }, 9);
  assert.equal(result.result.object.id, 'copy');
  assert.deepEqual(requests[0].request.arguments, { sourceGpoObjectId: 'source', displayName: 'Copied Baseline', expectedRevision: 9 });
  assert.equal(requests[0].request.operation, 'gpo.copy');
  await assert.rejects(client.copyGpo({ sourceGpoObjectId: 'source', displayName: 'No Revision' }), { code: 'DIRECTORY_REVISION_REQUIRED' });
  assert.equal(requests.length, 1);
});

test('GPO status updates use the dedicated Host operation and exact directory revision', async () => {
  const { client, requests } = createClient(() => ({
    ok: true, directoryRevision: 9,
    result: { gpoObjectId: 'gpo-1', flags: 3, userDisabled: true, computerDisabled: true, changed: true }
  }));
  const result = await client.updateGpoStatus({
    gpoObjectId: 'gpo-1', userDisabled: true, computerDisabled: true
  }, 8);
  assert.equal(result.result.flags, 3);
  assert.deepEqual(requests[0].request.arguments, {
    gpoObjectId: 'gpo-1', userDisabled: true, computerDisabled: true, expectedRevision: 8
  });
  assert.equal(requests[0].request.operation, 'gpo.status.update');
  await assert.rejects(client.updateGpoStatus({
    gpoObjectId: 'gpo-1', userDisabled: false, computerDisabled: false
  }), { code: 'DIRECTORY_REVISION_REQUIRED' });
  assert.equal(requests.length, 1);
});

test('An unavailable machine client does not send directory requests', async () => {
  const { client, requests } = createClient(() => { throw new Error('Unexpected Host call'); }, false);
  assert.equal(client.available(), false);
  await assert.rejects(client.domain(), { code: 'RuntimeNotReady' });
  assert.equal(requests.length, 0);
});

test('identity resolution preserves the source revision and rejects cross-identity confirmations', async () => {
  const object = { id: 'directory-object-alice', objectClasses: ['top', 'user'] };
  const { client } = createClient(({ engine, operation }) => engine === 'auth'
    ? { ok: true, result: { authenticated: true } }
    : operation === 'object.get'
      ? { ok: true, directoryRevision: 11, result: object }
      : { ...page(0, 1, [], null, 12), result: { offset: 0, total: 1, nextOffset: null, objects: [object] } });
  const direct = await client.findIdentityWithRevision(object.id, 'user', 'domain-1');
  assert.equal(direct.object.id, object.id);
  assert.equal(direct.directoryRevision, 11);
  const bySam = await client.findIdentityWithRevision('alice', 'user', 'domain-1');
  assert.equal(bySam.directoryRevision, 12);
  assert.equal((await client.findIdentity('alice', 'user', 'domain-1')).id, object.id);
  const guard = client.captureIdentityGuard();
  guard();
  await client.signIn('Administrator', 'fixture-password');
  assert.throws(guard, { code: 'AuthenticationChanged' });
  client.captureIdentityGuard()();
});


test('security descriptor requests retain the selected ACE index and read revision', async () => {
  const { client, requests } = createClient(() => ({ ok: true, directoryRevision: 7, result: {} }));
  const ace = { aceType: 'allow', trusteeSid: 'S-1-5-11', accessMask: 32, inheritanceFlags: [], propagationFlags: [], inherited: false };
  await client.effectiveSecurity('object-1');
  await client.checkAccess('object-1', 32, 'bf967950-0de6-11d0-a285-00aa003049e2');
  await client.addAce('object-1', 'dacl', ace, 0, 7);
  await client.removeAce('object-1', 'dacl', 0, 7);
  await client.setSecurityControlFlags('object-1', ['DACL_PRESENT', 'SACL_PRESENT', 'DACL_PROTECTED'], 7);
  assert.deepEqual(requests.map(r => r.request.operation), [
    'security-descriptor.effective.get', 'security-descriptor.access-check',
    'security-descriptor.ace.add', 'security-descriptor.ace.remove', 'security-descriptor.control-flags.set'
  ]);
  assert.equal(requests[2].request.arguments.index, 0);
  assert.equal(requests[3].request.arguments.index, 0);
  for (const request of requests.slice(2)) assert.equal(request.request.arguments.expectedRevision, 7);
  await assert.rejects(client.removeAce('object-1', 'dacl', 0), { code: 'DIRECTORY_REVISION_REQUIRED' });
  assert.equal(requests.length, 5);
});


test('ownership requests derive the new Owner from the authenticated Host context', async () => {
  const { client, requests } = createClient(() => ({ ok: true, directoryRevision: 8, result: {} }));
  await client.takeOwnership('training-group', 7);
  assert.deepEqual(requests[0].request.arguments, { objectId: 'training-group', expectedRevision: 7 });
  assert.equal(requests[0].request.operation, 'security-descriptor.owner.take');
  await assert.rejects(client.takeOwnership('training-group'), { code: 'DIRECTORY_REVISION_REQUIRED' });
  assert.equal(requests.length, 1);
});


test('DC discovery goes through the protocol Engine without an authenticated directory session', async () => {
  const { client, requests } = createClient(() => ({ ok: true, result: { phase: 'dns-discovery', verified: false, candidates: [] } }));
  const result = await client.discoverControllers({ domainDnsName: 'corp.example.test', siteName: 'training' });
  assert.equal(result.phase, 'dns-discovery');
  assert.equal(result.verified, false);
  assert.deepEqual(requests[0].request, {
    engine: 'protocol', operation: 'dc.locate', target: { machineId: 'server-01' },
    arguments: { domainDnsName: 'corp.example.test', siteName: 'training' }
  });
  assert.equal(requests.length, 1);
});

test('validated DC Locator uses a separate protocol operation with the calling Machine identity', async () => {
  const { client, requests } = createClient(() => ({ ok: true, result: { phase: 'ldap-ping', verified: true, authenticated: false, trustEstablished: false } }));
  const args = { domainDnsName: 'corp.example.test', expectedDomainGuid: '00112233-4455-6677-8899-aabbccddeeff' };
  const result = await client.locateController(args);
  assert.equal(result.authenticated, false);
  assert.equal(result.trustEstablished, false);
  assert.deepEqual(requests[0].request, { engine: 'protocol', operation: 'dc.validate', target: { machineId: 'server-01' }, arguments: args });
});

test('domain account preparation uses the caller-bound protocol API without creating a session', async () => {
  const { client, requests } = createClient(() => ({ ok: true, result: { kind: 'account-provisioned', joined: false, trustEstablished: false } }));
  const args = { domainDnsName: 'corp.example.test', expectedDomainGuid: '00112233-4455-6677-8899-aabbccddeeff',
    expectedRevision: 2, username: 'Administrator', password: 'Fixture-Only!2026' };
  await client.joinPreflight({ domainDnsName: args.domainDnsName });
  const prepared = await client.prepareJoin(args);
  await client.joinStatus();
  assert.equal(prepared.joined, false);
  assert.deepEqual(requests.map(r => r.request.operation), ['domain.join.preflight', 'domain.join.prepare', 'domain.join.status']);
  for (const { request } of requests) {
    assert.equal(request.engine, 'protocol');
    assert.deepEqual(request.target, { machineId: 'server-01' });
  }
  assert.deepEqual(requests[1].request.arguments, args);
});


test('Hosted LDAP client routes Bind, Search and Unbind through the Protocol Engine', async () => {
  const { protocol, requests } = createClient(({ operation }) => ({
    ok: true,
    result: operation === 'ldap.rootdse'
      ? { resultCode: 0, entries: [{ dn: '', attributes: { supportedLDAPVersion: ['3'] } }], total: 1, nextCookie: null }
      : operation === 'ldap.bind'
        ? { authenticated: true, resultCode: 0 }
        : operation === 'ldap.search'
          ? { resultCode: 0, entries: [], total: 0, nextCookie: null }
          : { unbound: true }
  }));
  const rootDse = await protocol.ldap.rootDse('192.168.10.10', ['supportedLDAPVersion']);
  const bind = await protocol.ldap.bind('192.168.10.10', 'Administrator', 'fixture-password');
  const search = await protocol.ldap.search({
    baseDn: 'DC=corp,DC=example,DC=test',
    scope: 'subtree',
    filter: { op: 'present', attribute: 'objectClass' },
    attributes: ['cn', 'sAMAccountName'],
    pageSize: 100
  });
  const unbind = await protocol.ldap.unbind();
  assert.equal(rootDse.entries[0].attributes.supportedLDAPVersion[0], '3');
  assert.equal(bind.authenticated, true);
  assert.equal(search.resultCode, 0);
  assert.equal(unbind.unbound, true);
  assert.deepEqual(requests.map(item => item.request.operation), ['ldap.rootdse', 'ldap.bind', 'ldap.search', 'ldap.unbind']);
  assert.deepEqual(requests.map(item => item.request.target), [
    { machineId: 'server-01' }, { machineId: 'server-01' }, { machineId: 'server-01' }, { machineId: 'server-01' }
  ]);
  assert.deepEqual(requests[0].request.arguments, { serverAddress: '192.168.10.10', attributes: ['supportedLDAPVersion'] });
  assert.deepEqual(requests[1].request.arguments, {
    serverAddress: '192.168.10.10', identity: 'Administrator', password: 'fixture-password'
  });
});


test('Hosted Kerberos ticket-cache operations use the calling Machine Runtime API', async () => {
  const { protocol, requests } = createClient(({ operation }) => ({
    ok: true,
    result: operation === 'kerberos.cache.kinit'
      ? { principalName: 'alice', principalSid: 'S-1-5-21-1-2-3-1104', realm: 'corp.example.test', tickets: [{ kind: 'TGT' }] }
      : operation === 'kerberos.cache.get'
        ? { principalName: 'alice', realm: 'corp.example.test', tickets: [{ kind: 'TGT' }, { kind: 'Service' }] }
        : operation === 'kerberos.cache.purge'
          ? { purged: 2 }
          : { principalName: 'alice', realm: 'corp.example.test', tickets: [{ kind: 'TGT' }] }
  }));
  const initialized = await protocol.kerberos.kinit('alice', 'fixture-password');
  const listed = await protocol.kerberos.listCache();
  const service = await protocol.kerberos.getServiceTicket('HOST/member.corp.example.test');
  const purged = await protocol.kerberos.purgeCache();

  assert.equal(initialized.principalName, 'alice');
  assert.equal(listed.tickets.length, 1);
  assert.equal(service.tickets.length, 2);
  assert.equal(purged.purged, 2);
  assert.deepEqual(requests.map(item => item.request.operation), [
    'kerberos.cache.kinit', 'kerberos.cache.list', 'kerberos.cache.get', 'kerberos.cache.purge'
  ]);
  assert.deepEqual(requests.map(item => item.request.target), Array(4).fill({ machineId: 'server-01' }));
  assert.deepEqual(requests[0].request.arguments, { principal: 'alice', password: 'fixture-password' });
  assert.deepEqual(requests[2].request.arguments, { servicePrincipalName: 'HOST/member.corp.example.test' });
});

test('Hosted policy refresh resolves the logged-on user and joined computer, then applies both resultant sets', async () => {
  const applied = [];
  const extras = {
    sys: { name: 'MEMBER01' },
    gpo: { applyResultantPolicy(side, result) {
      applied.push({ side, result });
      return { ok: true, side, applied: result.appliedGpos.length, configuredSettings: result.resultantPolicy.length };
    } }
  };
  const { client, requests } = createClient(({ engine, operation, arguments: args }) => {
    if (engine === 'directory' && operation === 'domain.get') {
      return { ok: true, directoryRevision: 30, result: { namingContextPartitionId: 'domain-1' } };
    }
    if (engine === 'protocol' && operation === 'domain.join.status') {
      return { ok: true, result: { joined: true, computerObjectId: 'computer-1' } };
    }
    if (engine === 'directory' && operation === 'object.get') {
      return { ok: true, directoryRevision: 31, result: {
        id: args.objectId || 'user-1', objectClasses: [args.objectId ? 'computer' : 'user']
      } };
    }
    if (engine === 'auth' && operation === 'session.get') {
      return { ok: true, result: { authenticated: true, principalSid: 'S-1-5-21-1-2-3-1104' } };
    }
    if (engine === 'directory' && operation === 'gpo.process') {
      return { ok: true, directoryRevision: 32, result: {
        targetObjectId: args.targetObjectId, category: args.category,
        appliedGpos: [{ gpoObjectId: 'gpo-' + args.category, displayName: 'Baseline', applicationOrder: 1, enforced: false, registryPolicyEntryCount: 1 }],
        ignoredGpos: [], resultantPolicy: [{ key: 'Software\\Policies\\Example', valueName: 'Enabled', type: 4, data: 1,
          winningGpoId: 'gpo-' + args.category, winningGpoName: 'Baseline', applicationOrder: 1 }],
        deletedValues: [], unsupportedDirectives: []
      } };
    }
    throw new Error('Unexpected request: ' + engine + '/' + operation);
  }, true, extras);
  const result = await client.refreshPolicies();
  assert.equal(result.ok, true);
  assert.equal(result.computer.ok, true);
  assert.equal(result.user.ok, true);
  assert.deepEqual(applied.map(item => item.side), ['computer', 'user']);
  assert.deepEqual(applied.map(item => item.result.targetObjectId), ['computer-1', 'user-1']);
  assert.deepEqual(requests.filter(item => item.request.operation === 'gpo.process').map(item => item.request.arguments), [
    { targetObjectId: 'computer-1', category: 'computer' },
    { targetObjectId: 'user-1', category: 'user' }
  ]);
});

test('Hosted GPO processing requests the resultant policy for the selected target identity', async () => {
  const result = {
    targetObjectId: 'user-object-7',
    targetDomainControllerId: 'dc-1',
    category: 'user',
    appliedGpos: [{ gpoObjectId: 'gpo-1', displayName: 'User Baseline', applicationOrder: 1, enforced: false, registryPolicyEntryCount: 1 }],
    ignoredGpos: [],
    resultantPolicy: [{ key: 'Software\\Policies\\Example', valueName: 'Enabled', type: 4, data: 1, winningGpoId: 'gpo-1', winningGpoName: 'User Baseline', applicationOrder: 1 }],
    deletedValues: [],
    unsupportedDirectives: []
  };
  const { client, requests } = createClient(() => ({ ok: true, directoryRevision: 23, result }));
  const response = await client.processGpo('user-object-7', 'user', 'dc-1');
  assert.equal(response.directoryRevision, 23);
  assert.equal(response.result.resultantPolicy[0].winningGpoId, 'gpo-1');
  assert.deepEqual(requests[0].request, {
    engine: 'directory',
    operation: 'gpo.process',
    target: { machineId: 'server-01' },
    arguments: { targetObjectId: 'user-object-7', category: 'user', domainControllerId: 'dc-1' }
  });
});

test('Hosted GPO policy reads use the authenticated Directory API and preserve the GPO/category identifiers', async () => {
  const { client, requests } = createClient(() => ({
    ok: true, directoryRevision: 19,
    result: { category: 'computer', exists: true, contentBase64: 'UFJlZwEAAAA=', gpcVersion: 65536 }
  }));
  const response = await client.readGpoPolicy('gpo-object-1', 'computer');
  assert.equal(response.directoryRevision, 19);
  assert.equal(response.result.exists, true);
  assert.deepEqual(requests[0].request, {
    engine: 'directory',
    operation: 'gpo.gpt.read',
    target: { machineId: 'server-01' },
    arguments: { gpoObjectId: 'gpo-object-1', category: 'computer' }
  });
});


test('Hosted Invoke-GPUpdate delegates synchronously to Host policy processing', async () => {
  const commands = [];
  const calls = [];
  const WS = {
    runtime: { hosted: true },
    sys: { name: 'MEMBER01' },
    directory: { async refreshPolicies(args) {
      calls.push(args);
      return { ok: true, computer: { ok: true, applied: 2 }, user: { ok: true, applied: 1 } };
    } },
    ps: {
      cmdlet(definition) { commands.push(definition); return definition; },
      psobj(type, properties) { return { type, ...properties }; },
      toStr(value) { return String(value); },
      helpers: { wild: () => false, hasWild: () => false }
    },
    gpo: {}
  };
  vm.runInNewContext(gpCmdletSource, { window: { WS } });
  const command = commands.find(item => item.name === 'Invoke-GPUpdate');
  assert.ok(command);
  const output = [];
  await command.process({
    name: 'Invoke-GPUpdate',
    out(value) { output.push(value); },
    throw(record) { throw Object.assign(new Error(record.message), record); }
  }, { Computer: 'localhost', Target: 'User', Force: true });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].target, 'user');
  assert.equal(output.length, 1);
  assert.equal(output[0].User.applied, 1);
});

test('Hosted Invoke-GPUpdate rejects unsupported scheduled and remote execution modes', async () => {
  const commands = [];
  const WS = {
    runtime: { hosted: true }, sys: { name: 'MEMBER01' },
    directory: { async refreshPolicies() { throw new Error('must not run'); } },
    ps: {
      cmdlet(definition) { commands.push(definition); return definition; },
      psobj(type, properties) { return { type, ...properties }; },
      toStr(value) { return String(value); },
      helpers: { wild: () => false, hasWild: () => false }
    },
    gpo: {}
  };
  vm.runInNewContext(gpCmdletSource, { window: { WS } });
  const command = commands.find(item => item.name === 'Invoke-GPUpdate');
  const ctx = { name: 'Invoke-GPUpdate', out() {}, throw(record) { throw Object.assign(new Error(record.message), record); } };
  await assert.rejects(command.process(ctx, { AsJob: true }), { category: 'NotImplemented' });
  await assert.rejects(command.process(ctx, { Computer: 'OTHER01' }), { category: 'OperationTimeout' });
});

test('ADUC reads a consistent domain and subtree when another machine advances the revision', async () => {
  let revision = 1;
  const { client, requests } = createClient(({ operation }) => {
    if (operation === 'domain.get') return { ok: true, directoryRevision: revision, result: { namingContextPartitionId: 'dc' } };
    revision = 2;
    return page(0, 1, ['alice'], null, revision);
  });
  const view = await client.readDomainView();
  assert.equal(view.directoryRevision, 2);
  assert.equal(view.objects[0].id, 'alice');
  assert.deepEqual(requests.map(r => r.request.operation), ['domain.get', 'object.search', 'domain.get', 'object.search']);
});

test('user creation sets the password before enabling and publishes one completed change', async () => {
  const { client, requests } = createClient(({ operation }) => {
    if (operation === 'object.create') return { ok: true, directoryRevision: 8, result: { id: 'alice' } };
    if (operation === 'password.reset') return { ok: true, result: { configured: true, userObjectId: 'alice' } };
    if (operation === 'object.get') return { ok: true, directoryRevision: 9, result: {
      id: 'alice', attributes: { userAccountControl: [{ type: 'integer', value: 514 }] }
    } };
    return { ok: true, directoryRevision: 10, result: { id: 'alice' } };
  });
  let changes = 0;
  client.subscribe(() => changes++);
  const result = await client.createUser({ partitionId: 'dc', rdnValue: 'alice' }, 7, { password: 'Fixture!2026', enabled: true });
  assert.equal(result.directoryRevision, 10);
  assert.equal(changes, 1);
  const calls = requests.map(r => r.request);
  assert.deepEqual(calls.map(r => r.operation), ['object.create', 'password.reset', 'object.get', 'object.update']);
  assert.deepEqual(calls.map(r => r.arguments.expectedRevision), [7, 8, undefined, 9]);
  assert.equal(calls[0].arguments.attributes.userAccountControl[0].value, 514);
  assert.equal(calls[3].arguments.attributes.userAccountControl[0].value, 512);
  assert.deepEqual(calls.filter(r => r.arguments.password).map(r => r.engine), ['auth']);
});

test('a rejected password leaves the new account disabled without replaying create', async () => {
  const { client, requests } = createClient(({ operation }) => operation === 'object.create'
    ? { ok: true, directoryRevision: 8, result: { id: 'alice' } }
    : { ok: false, error: { code: 'PASSWORD_POLICY_VIOLATION', message: 'Password too short.' } });
  await assert.rejects(client.createUser({ rdnValue: 'alice' }, 7, { password: 'x', enabled: true }),
    { code: 'PASSWORD_POLICY_VIOLATION', createdObjectId: 'alice' });
  assert.deepEqual(requests.map(r => r.request.operation), ['object.create', 'password.reset']);
});
