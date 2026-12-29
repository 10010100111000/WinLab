import { beforeEach, describe, expect, it } from 'vitest';
import type { LabRecord } from '../../types';
import { createDefaultLab } from '../../storage/LabRepository';
import { LabRecordSchema } from '../../storage/lab-schema';
import { SecretVault, type SecretVaultRecord, type SecretVaultStorage } from '../../storage/SecretVault';
import { NetworkEngine } from '../network/NetworkEngine';
import { DirectoryEngine } from '../directory/DirectoryEngine';
import { DirectoryAuthenticationEngine } from '../directory/DirectoryAuthenticationEngine';
import { LdapServiceEngine } from './LdapServiceEngine';

class MemorySecretStorage implements SecretVaultStorage {
  readonly records = new Map<string, SecretVaultRecord>();
  async get(id: string) { return this.records.get(id) || null; }
  async put(record: SecretVaultRecord) { this.records.set(record.id, structuredClone(record)); }
  async delete(id: string) { this.records.delete(id); }
}

class MemoryRepository {
  lab: LabRecord;
  constructor() {
    this.lab = createDefaultLab();
    for (const machineId of ['server-01', 'server-02']) {
      this.lab.runtimeState.machines[machineId].powerState = 'running';
      this.lab.runtimeState.machines[machineId].bootState = 'ready';
      this.lab.runtimeState.machineCapabilities[machineId] = {
        machineId,
        runtimeId: 'runtime-' + machineId,
        providerId: 'winlab',
        revision: 1,
        capturedAt: 1_800_000_000_000,
        installedRoles: machineId === 'server-01' ? ['AD-Domain-Services'] : [],
        windowsServices: machineId === 'server-01' ? { NTDS: 'running' } : {}
      };
    }
  }
  async getLab(labId: string) {
    if (labId !== this.lab.metadata.id) throw new Error('Lab not found');
    return structuredClone(this.lab);
  }
  async mutateLab<T>(labId: string, mutate: (lab: LabRecord) => { value: T; changed: boolean }): Promise<T> {
    if (labId !== this.lab.metadata.id) throw new Error('Lab not found');
    const draft = structuredClone(this.lab);
    const result = mutate(draft);
    if (result.changed) this.lab = LabRecordSchema.parse(draft);
    return result.value;
  }
}

describe('LDAP Service Engine', () => {
  const labId = 'ad-lab-default';
  const dcMachineId = 'server-01';
  const dcRuntimeId = 'runtime-server-01';
  const clientMachineId = 'server-02';
  const clientRuntimeId = 'runtime-server-02';
  const fixedNow = 1_800_000_000_000;
  let repository: MemoryRepository;
  let secretStorage: MemorySecretStorage;
  let vault: SecretVault;
  let directory: DirectoryEngine;
  let authentication: DirectoryAuthenticationEngine;
  let network: NetworkEngine;
  let ldap: LdapServiceEngine;

  beforeEach(async () => {
    repository = new MemoryRepository();
    secretStorage = new MemorySecretStorage();
    vault = new SecretVault(secretStorage, globalThis.crypto, () => fixedNow);
    directory = new DirectoryEngine(repository as any, vault, () => fixedNow);
    authentication = new DirectoryAuthenticationEngine(repository as any, vault, () => fixedNow);
    network = new NetworkEngine(repository as any, () => fixedNow);
    ldap = new LdapServiceEngine(repository as any, network, directory, authentication, () => fixedNow);

    const boot = await directory.execute(labId, dcMachineId, dcRuntimeId, 'forest.bootstrap', {
      domainDnsName: 'corp.example.test',
      netbiosName: 'CORP',
      dsrmPassword: 'DSRM-Lab-Pass!2026'
    });
    expect(boot.ok).toBe(true);
    const dc = Object.values(repository.lab.runtimeState.domainControllers)[0];
    const activated = await directory.execute(labId, dcMachineId, dcRuntimeId, 'dc.activate', {
      domainControllerId: dc.id
    });
    expect(activated.ok).toBe(true);
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.domainControllerId === dc.id && item.partitionId === domain.namingContextPartitionId)!;
    const administrator = Object.values(replica.objects).find(item => item.objectSid === domain.domainSid + '-500')!;
    const password = await authentication.setPassword(
      labId, dcMachineId, dcRuntimeId, administrator.id, 'LDAP-Admin-Password!2026',
      repository.lab.runtimeState.directoryRevision
    );
    expect(password.ok).toBe(true);

    const users = Object.values(replica.objects).find(item => item.rdnValue === 'Users' && item.objectClasses.includes('container'))!;
    for (const name of ['ldap-alice', 'ldap-bob']) {
      const created = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.create', {
        partitionId: domain.namingContextPartitionId,
        parentObjectId: users.id,
        objectClass: 'user',
        rdnValue: name,
        attributes: { sAMAccountName: [{ type: 'string', value: name }] },
        expectedRevision: repository.lab.runtimeState.directoryRevision
      });
      expect(created.ok).toBe(true);
    }
  });

  it('serves an anonymous RootDSE base search through the active DC network endpoint', async () => {
    const result = await ldap.searchRootDse(labId, clientMachineId, clientRuntimeId, {
      serverAddress: '192.168.10.10',
      attributes: [
        'defaultNamingContext', 'rootDomainNamingContext', 'configurationNamingContext',
        'schemaNamingContext', 'namingContexts', 'supportedLDAPVersion', 'supportedControl',
        'supportedCapabilities', 'dnsHostName', 'dsServiceName', 'serverName', 'isGlobalCatalogReady'
      ]
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.result).toMatchObject({ resultCode: 0, total: 1, nextCookie: null });
    expect(result.result.entries).toHaveLength(1);
    const entry = result.result.entries[0];
    expect(entry.dn).toBe('');
    expect(entry.attributes.defaultNamingContext).toEqual(['DC=corp,DC=example,DC=test']);
    expect(entry.attributes.rootDomainNamingContext).toEqual(['DC=corp,DC=example,DC=test']);
    expect(entry.attributes.supportedLDAPVersion).toEqual(['3']);
    expect(entry.attributes.supportedControl).toContain('1.2.840.113556.1.4.319');
    expect(entry.attributes.supportedCapabilities).toContain('1.2.840.113556.1.4.800');
    expect(entry.attributes.namingContexts).toHaveLength(3);
    expect(entry.attributes.dnsHostName[0]).toContain('.corp.example.test');
    expect(entry.attributes.dsServiceName[0]).toContain('CN=NTDS Settings,');
    expect(entry.attributes.serverName[0]).toContain('CN=SERVER01,');
    expect(entry.attributes.isGlobalCatalogReady).toEqual(['TRUE']);
  });

  it('binds a member Runtime to a remote DC and executes ACL-projected paged Search over the Network Engine', async () => {
    const bound = await ldap.bind(labId, clientMachineId, clientRuntimeId, {
      serverAddress: '192.168.10.10',
      identity: 'CORP\\Administrator',
      password: 'LDAP-Admin-Password!2026'
    });
    expect(bound.ok).toBe(true);
    if (!bound.ok) return;
    expect(bound.result.response).toMatchObject({
      authenticated: true, resultCode: 0, serverMachineId: dcMachineId,
      principalName: 'Administrator', domainDnsName: 'corp.example.test'
    });
    expect(bound.result.connection).toMatchObject({
      callerMachineId: clientMachineId,
      domainControllerMachineId: dcMachineId,
      domainControllerRuntimeId: dcRuntimeId,
      serverAddress: '192.168.10.10'
    });
    // Network events persist delivery metadata only; Simple Bind PDU bytes
    // (including the supplied password) are never written to Lab state.
    expect(JSON.stringify(repository.lab.runtimeState.networkEvents)).not.toContain('LDAP-Admin-Password!2026');
    expect(JSON.stringify(repository.lab.runtimeState.directoryEvents)).not.toContain('LDAP-Admin-Password!2026');
    const connection = bound.result.connection!;
    const context = await authentication.getValidatedContext(
      connection.sessionId, labId, clientMachineId, clientRuntimeId
    );
    expect(context).not.toBeNull();
    if (!context) return;

    const searchArgs = {
      baseDn: 'DC=corp,DC=example,DC=test',
      scope: 'subtree' as const,
      filter: { op: 'present' as const, attribute: 'objectClass' },
      attributes: ['cn', 'sAMAccountName', 'objectGUID', 'objectSid'],
      pageSize: 1
    };
    const first = await ldap.search(
      labId, clientMachineId, clientRuntimeId, connection, context, searchArgs
    );
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    expect(first.result.resultCode).toBe(0);
    expect(first.result.entries).toHaveLength(1);
    expect(first.result.total).toBeGreaterThan(1);
    expect(first.result.nextCookie).toBeTruthy();

    const second = await ldap.search(
      labId, clientMachineId, clientRuntimeId, connection, context,
      { ...searchArgs, cookie: first.result.nextCookie! }
    );
    expect(second.ok).toBe(true);
    if (!second.ok) return;
    expect(second.result.resultCode).toBe(0);
    expect(second.result.entries).toHaveLength(1);
    expect(second.result.nextCookie).toBeTruthy();

    const replay = await ldap.search(
      labId, clientMachineId, clientRuntimeId, connection, context,
      { ...searchArgs, cookie: first.result.nextCookie! }
    );
    expect(replay).toMatchObject({ ok: true, result: { resultCode: 2, entries: [] } });

    const mismatchedQuery = await ldap.search(
      labId, clientMachineId, clientRuntimeId, connection, context,
      { ...searchArgs, filter: { op: 'present', attribute: 'sAMAccountName' }, cookie: second.result.nextCookie! }
    );
    expect(mismatchedQuery).toMatchObject({ ok: true, result: { resultCode: 2, entries: [], nextCookie: null } });

    const freshPage = await ldap.search(
      labId, clientMachineId, clientRuntimeId, connection, context, searchArgs
    );
    expect(freshPage.ok && freshPage.result.nextCookie).toBeTruthy();
    const secondBind = await ldap.bind(labId, clientMachineId, clientRuntimeId, {
      serverAddress: '192.168.10.10',
      identity: 'Administrator@corp.example.test',
      password: 'LDAP-Admin-Password!2026'
    });
    expect(secondBind.ok && secondBind.result.connection).toBeTruthy();
    if (secondBind.ok && secondBind.result.connection && freshPage.ok && freshPage.result.nextCookie) {
      const secondConnection = secondBind.result.connection;
      const secondContext = await authentication.getValidatedContext(
        secondConnection.sessionId, labId, clientMachineId, clientRuntimeId
      );
      expect(secondContext).not.toBeNull();
      if (secondContext) {
        const crossSession = await ldap.search(
          labId, clientMachineId, clientRuntimeId, secondConnection, secondContext,
          { ...searchArgs, cookie: freshPage.result.nextCookie }
        );
        expect(crossSession).toMatchObject({ ok: true, result: { resultCode: 2, entries: [] } });
      }
      await ldap.unbind(labId, clientMachineId, clientRuntimeId, secondConnection);
    }

    const unbound = await ldap.unbind(labId, clientMachineId, clientRuntimeId, connection);
    expect(unbound).toMatchObject({ ok: true, result: { unbound: true } });
    expect(await authentication.getValidatedContext(connection.sessionId, labId, clientMachineId, clientRuntimeId)).toBeNull();
  });

  it('searches direct member and memberOf linked attributes through LDAP with Directory ACL projection', async () => {
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const users = Object.values(replica.objects).find(item => item.rdnValue === 'Users' && item.objectClasses.includes('container'))!;
    const alice = Object.values(replica.objects).find(item => item.rdnValue === 'ldap-alice')!;
    const group = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'group',
      rdnValue: 'LDAP-Readers',
      attributes: { sAMAccountName: [{ type: 'string', value: 'LDAP-Readers' }] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(group.ok).toBe(true);
    if (!group.ok) return;
    const groupObject = group.result as { id: string; distinguishedName: string };
    const linked = await directory.execute(labId, dcMachineId, dcRuntimeId, 'group.member.add', {
      groupId: groupObject.id,
      memberId: alice.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(linked.ok).toBe(true);

    const bound = await ldap.bind(labId, clientMachineId, clientRuntimeId, {
      serverAddress: '192.168.10.10',
      identity: 'CORP\\Administrator',
      password: 'LDAP-Admin-Password!2026'
    });
    expect(bound.ok).toBe(true);
    if (!bound.ok || !bound.result.connection) return;
    const connection = bound.result.connection;
    const context = await authentication.getValidatedContext(connection.sessionId, labId, clientMachineId, clientRuntimeId);
    expect(context).not.toBeNull();
    if (!context) return;

    const aliceReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(replica => replica.domainControllerId === context.domainControllerId
        && !!replica.objects[alice.id]);
    const aliceDescriptor = aliceReplica?.securityDescriptors[
      aliceReplica.objects[alice.id].securityDescriptorId!
    ];
    expect(aliceDescriptor).toBeTruthy();
    aliceDescriptor!.sacl.push({
      aceType: 'audit',
      trusteeSid: 'S-1-5-11',
      accessMask: 0x10,
      auditFlags: ['success'],
      objectTypeGuid: '3e0abfd0-126a-11d0-a060-00aa006c33ed',
      inheritanceFlags: [],
      propagationFlags: [],
      inherited: false
    });
    const members = await ldap.search(labId, clientMachineId, clientRuntimeId, connection, context, {
      baseDn: groupObject.distinguishedName,
      scope: 'base',
      filter: { op: 'eq', attribute: 'member', value: alice.distinguishedName },
      attributes: ['cn', 'member'],
      pageSize: 10
    });
    expect(members).toMatchObject({
      ok: true,
      result: { resultCode: 0, total: 1, entries: [{
        dn: groupObject.distinguishedName,
        attributes: { member: [alice.distinguishedName] }
      }] }
    });

    const memberOf = await ldap.search(labId, clientMachineId, clientRuntimeId, connection, context, {
      baseDn: alice.distinguishedName,
      scope: 'base',
      filter: { op: 'eq', attribute: 'memberOf', value: groupObject.distinguishedName },
      attributes: ['cn', 'memberOf'],
      pageSize: 10
    });
    expect(memberOf).toMatchObject({
      ok: true,
      result: { resultCode: 0, total: 1, entries: [{
        dn: alice.distinguishedName,
        attributes: { memberOf: [groupObject.distinguishedName] }
      }] }
    });
    const auditedSearch = await ldap.search(labId, clientMachineId, clientRuntimeId, connection, context, {
      baseDn: alice.distinguishedName,
      scope: 'base',
      filter: { op: 'present', attribute: 'objectClass' },
      attributes: ['sAMAccountName'],
      pageSize: 10
    });
    expect(auditedSearch).toMatchObject({
      ok: true,
      result: { resultCode: 0, total: 1, auditEvents: [{ objectId: alice.id }] }
    });
    expect(repository.lab.runtimeState.directoryEvents.some(event =>
      event.type === 'directory.object.access.audited'
      && event.actorSid === context.principalSid
      && event.payload.objectId === alice.id
      && event.payload.outcome === 'success'
    )).toBe(true);

    const currentAliceDescriptor = () => {
      const currentReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
        .find(replica => replica.domainControllerId === context.domainControllerId
          && !!replica.objects[alice.id]);
      const currentObject = currentReplica?.objects[alice.id];
      return currentReplica && currentObject?.securityDescriptorId
        ? currentReplica.securityDescriptors[currentObject.securityDescriptorId] : undefined;
    };
    const failureNotMatched = await directory.execute(
      labId, clientMachineId, clientRuntimeId, 'security-descriptor.audit-check',
      { objectId: alice.id, requestedAccessMask: 0x10, outcome: 'failure', attributeNames: ['sAMAccountName'] },
      'corr-sacl-failure-not-enabled', context
    );
    expect(failureNotMatched).toMatchObject({ ok: true, result: { matched: false } });

    currentAliceDescriptor()!.sacl[0].auditFlags = ['failure'];
    const successNotMatched = await directory.execute(
      labId, clientMachineId, clientRuntimeId, 'security-descriptor.audit-check',
      { objectId: alice.id, requestedAccessMask: 0x10, outcome: 'success', attributeNames: ['sAMAccountName'] },
      'corr-sacl-success-not-enabled', context
    );
    expect(successNotMatched).toMatchObject({ ok: true, result: { matched: false } });
    const failureMatched = await directory.execute(
      labId, clientMachineId, clientRuntimeId, 'security-descriptor.audit-check',
      { objectId: alice.id, requestedAccessMask: 0x10, outcome: 'failure', attributeNames: ['sAMAccountName'] },
      'corr-sacl-failure-enabled', context
    );
    expect(failureMatched).toMatchObject({ ok: true, result: { matched: true } });

    currentAliceDescriptor()!.sacl[0].auditFlags = ['success'];
    currentAliceDescriptor()!.sacl[0].objectTypeGuid = 'bf967950-0de6-11d0-a285-00aa003049e2';
    const wrongObjectType = await directory.execute(
      labId, clientMachineId, clientRuntimeId, 'security-descriptor.audit-check',
      { objectId: alice.id, requestedAccessMask: 0x10, outcome: 'success', attributeNames: ['sAMAccountName'] },
      'corr-sacl-object-type-mismatch', context
    );
    expect(wrongObjectType).toMatchObject({ ok: true, result: { matched: false } });
    await ldap.unbind(labId, clientMachineId, clientRuntimeId, connection);
  });

  it('returns LDAP invalidCredentials for a bad password and rejects a stopped DC endpoint', async () => {
    const invalid = await ldap.bind(labId, clientMachineId, clientRuntimeId, {
      serverAddress: '192.168.10.10',
      identity: 'Administrator',
      password: 'Wrong-Password!2026'
    });
    expect(invalid).toMatchObject({ ok: true, result: { response: { authenticated: false, resultCode: 49 } } });

    await repository.mutateLab(labId, lab => {
      lab.runtimeState.machines[dcMachineId].powerState = 'stopped';
      lab.runtimeState.machines[dcMachineId].bootState = 'off';
      const dc = Object.values(lab.runtimeState.domainControllers)[0];
      dc.ntdsServiceState = 'stopped';
      lab.runtimeState.machineCapabilities[dcMachineId].windowsServices.NTDS = 'stopped';
      return { value: true, changed: true };
    });
    const unavailable = await ldap.bind(labId, clientMachineId, clientRuntimeId, {
      serverAddress: '192.168.10.10',
      identity: 'Administrator',
      password: 'LDAP-Admin-Password!2026'
    });
    expect(unavailable).toMatchObject({ ok: false, error: { code: 'LDAP_SERVER_UNAVAILABLE' } });
  });

  describe('SASL/GSSAPI Kerberos bind, signing and writes', () => {
    const apReq = btoa('fake-ap-req');
    let saslLdap: LdapServiceEngine;
    let adminSid: string;

    beforeEach(async () => {
      const domain = Object.values(repository.lab.runtimeState.domains)[0];
      adminSid = domain.domainSid + '-500';
      await repository.mutateLab(labId, lab => {
        lab.runtimeState.machineCapabilities[dcMachineId].windowsServices.Kdc = 'running';
        return { value: true, changed: true };
      });
      saslLdap = new LdapServiceEngine(repository as any, network, directory, authentication,
        () => fixedNow, {
          kerberosAp: {
            authenticate: async (_labId, serviceMachineId, spn, payload) => {
              if (serviceMachineId !== dcMachineId || !spn.startsWith('LDAP/')
                || new TextDecoder().decode(payload) !== 'fake-ap-req') {
                return { ok: false as const, error: { code: 'KRB_AP_VERIFICATION_FAILED', message: 'bad ticket' } };
              }
              return {
                ok: true as const,
                result: {
                  authenticated: true as const,
                  serviceMachineId, servicePrincipalName: spn,
                  clientName: 'Administrator', clientSid: adminSid,
                  realm: 'CORP.EXAMPLE.TEST', groupSids: [], extraSids: [],
                  ticketEncryptionType: 18, sessionKeyType: 18, ticketFlags: '',
                  authTime: '', startTime: '', endTime: '',
                  authenticatorTime: '', authenticatorMicroseconds: 0,
                  authenticatorSequenceNumber: 1, gssContextFlags: 0,
                  mutualAuthentication: false
                }
              };
            }
          }
        });
    });

    it('binds with a verified Kerberos ticket and writes through directory ACLs', async () => {
      const bound = await saslLdap.bindSasl(labId, dcMachineId, dcRuntimeId, {
        serverAddress: '192.168.10.10', mechanism: 'GSSAPI', apReq, securityLayer: 'sign'
      });
      expect(bound.ok).toBe(true);
      if (!bound.ok || !bound.result.connection) return;
      expect(bound.result.response).toMatchObject({
        authenticated: true, resultCode: 0, principalName: 'Administrator'
      });
      expect(bound.result.connection).toMatchObject({
        authenticationType: 'kerberos', securityLayer: 'sign'
      });
      const connection = bound.result.connection;
      const context = await authentication.getValidatedContext(
        connection.sessionId, labId, dcMachineId, dcRuntimeId
      );
      expect(context?.authenticationType).toBe('kerberos');
      if (!context) return;

      const dn = 'CN=ldap-carol,CN=Users,DC=corp,DC=example,DC=test';
      const added = await saslLdap.write(labId, dcMachineId, dcRuntimeId, connection, context, {
        operation: 'add', dn,
        attributes: [
          { type: 'objectClass', values: ['user'] },
          { type: 'sAMAccountName', values: ['ldap-carol'] },
          { type: 'description', values: ['created over LDAP'] }
        ]
      });
      expect(added).toMatchObject({ ok: true, result: { resultCode: 0, dn } });

      const modified = await saslLdap.write(labId, dcMachineId, dcRuntimeId, connection, context, {
        operation: 'modify', dn,
        changes: [{ operation: 'replace', attribute: { type: 'description', values: ['modified'] } }]
      });
      expect(modified).toMatchObject({ ok: true, result: { resultCode: 0 } });
      const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
        .find(item => Object.values(item.objects).some(o => o.distinguishedName === dn))!;
      const carol = Object.values(replica.objects).find(o => o.distinguishedName === dn)!;
      expect(carol.attributes.description?.[0]).toMatchObject({ type: 'string', value: 'modified' });

      const deleted = await saslLdap.write(labId, dcMachineId, dcRuntimeId, connection, context, {
        operation: 'delete', dn
      });
      expect(deleted).toMatchObject({ ok: true, result: { resultCode: 0 } });
      await saslLdap.unbind(labId, dcMachineId, dcRuntimeId, connection);
    });

    it('rejects an invalid ticket and an unsigned security layer', async () => {
      const badTicket = await saslLdap.bindSasl(labId, dcMachineId, dcRuntimeId, {
        serverAddress: '192.168.10.10', mechanism: 'GSSAPI',
        apReq: btoa('forged'), securityLayer: 'sign'
      });
      expect(badTicket).toMatchObject({
        ok: true, result: { response: { authenticated: false, resultCode: 49 } }
      });
      expect(badTicket.ok && badTicket.result.connection).toBeFalsy();

      const unsigned = await saslLdap.bindSasl(labId, dcMachineId, dcRuntimeId, {
        serverAddress: '192.168.10.10', mechanism: 'GSSAPI', apReq, securityLayer: 'none'
      });
      expect(unsigned).toMatchObject({
        ok: true, result: { response: { authenticated: false, resultCode: 53 } }
      });
      expect(unsigned.ok && unsigned.result.connection).toBeFalsy();
    });

    it('denies writes for a principal without directory write permission', async () => {
      const domain = Object.values(repository.lab.runtimeState.domains)[0];
      const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
        .find(item => item.partitionId === domain.namingContextPartitionId)!;
      const alice = Object.values(replica.objects).find(item => item.rdnValue === 'ldap-alice')!;
      const adminBound = await ldap.bind(labId, dcMachineId, dcRuntimeId, {
        serverAddress: '192.168.10.10',
        identity: 'CORP\\Administrator',
        password: 'LDAP-Admin-Password!2026'
      });
      expect(adminBound.ok && adminBound.result.connection).toBeTruthy();
      if (!adminBound.ok || !adminBound.result.connection) return;
      const set = await authentication.resetPassword(
        labId, dcMachineId, dcRuntimeId, adminBound.result.connection.sessionId,
        alice.id, 'Alice-Password!2026',
        repository.lab.runtimeState.directoryRevision
      );
      expect(set.ok).toBe(true);
      await ldap.unbind(labId, dcMachineId, dcRuntimeId, adminBound.result.connection);

      const bound = await ldap.bind(labId, clientMachineId, clientRuntimeId, {
        serverAddress: '192.168.10.10',
        identity: 'CORP\\ldap-alice',
        password: 'Alice-Password!2026'
      });
      expect(bound.ok).toBe(true);
      if (!bound.ok || !bound.result.connection) return;
      const connection = bound.result.connection;
      const context = await authentication.getValidatedContext(
        connection.sessionId, labId, clientMachineId, clientRuntimeId
      );
      expect(context).not.toBeNull();
      if (!context) return;

      const denied = await ldap.write(labId, clientMachineId, clientRuntimeId, connection, context, {
        operation: 'add',
        dn: 'CN=ldap-mallory,CN=Users,DC=corp,DC=example,DC=test',
        attributes: [
          { type: 'objectClass', values: ['user'] },
          { type: 'sAMAccountName', values: ['ldap-mallory'] }
        ]
      });
      expect(denied.ok).toBe(true);
      if (!denied.ok) return;
      expect(denied.result.resultCode).toBe(50);
      const after = Object.values(repository.lab.runtimeState.directoryReplicas)
        .some(item => Object.values(item.objects)
          .some(o => o.rdnValue === 'ldap-mallory' && o.lifecycle === 'live'));
      expect(after).toBe(false);
      await ldap.unbind(labId, clientMachineId, clientRuntimeId, connection);
    });
  });
});
