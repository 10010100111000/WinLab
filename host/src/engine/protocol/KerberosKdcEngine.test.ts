import { desktopTokenAccess } from '../security/DesktopTokenAccess';
import { InteractiveLogonPolicy } from '../security/InteractiveLogonPolicy';
import mainSource from '../../../../js/main.js?raw';
import shellSource from '../../../../js/shell/shell.js?raw';
import securitySource from '../../../../js/model/security.js?raw';
import nativesSource from '../../../../js/term/natives.js?raw';
import clientSource from '../../../../js/model/directory-client.js?raw';
import registrySource from '../../../../js/model/registry.js?raw';
import { RegistryEngine } from '../objects/registry/RegistryEngine';
import * as registryFile from '../objects/registry/RegistryRegFile';
import { handleAuthEngineRequest } from '../security/AuthRequestDispatcher';
import { LsassSessionEngine } from '../security/LsassSessionEngine';
import { MachineKernel } from '../machine/MachineKernel';
import { MachineSamEngine } from '../machine/MachineSamEngine';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { DirectoryObjectRecord, DomainState, LabRecord } from '../../types';
import { createDefaultLab } from '../../storage/LabRepository';
import { LabRecordSchema } from '../../storage/lab-schema';
import { SecretVault, type SecretVaultRecord, type SecretVaultStorage } from '../../storage/SecretVault';
import { KerberosKeyVault, MemoryKerberosKeyVaultStorage, type KerberosKeyScope } from '../../storage/KerberosKeyVault';
import { MachineTrustVault, type MachineTrustPair, type MachineTrustRecord, type MachineTrustScope, type MachineTrustStorage } from '../../storage/MachineTrustVault';
import { decodeSingleDerElement } from './KerberosDer';
import { DirectoryEngine } from '../directory/DirectoryEngine';
import { DirectoryAuthenticationEngine } from '../directory/DirectoryAuthenticationEngine';
import { NetworkEngine } from '../network/NetworkEngine';
import { KerberosKdcEngine } from './KerberosKdcEngine';
import { KerberosApEngine } from './KerberosApEngine';
import { HttpServiceEngine } from './HttpServiceEngine';
import { decodeHttpResponse } from './HttpWire';
import { KerberosAsClient, type KerberosTgt } from './KerberosAsClient';
import { KerberosTgsClient } from './KerberosTgsClient';
import { KerberosTicketCacheService } from './KerberosTicketCacheService';
import { KerberosTicketCache } from '../../storage/KerberosTicketCache';
import { kerberosAesChecksum, kerberosAesDecrypt, kerberosAesEncrypt, kerberosAesStringToKey, kerberosComputerSalt } from './KerberosAesCrypto';
import { decodeEncTgsRepPart, decodeTgsRep, encodeApReq, encodeAuthenticator, encodeKdcReqBody, encodePaForUser, encodeTgsReq, paForUserChecksumInput } from './KerberosTgsWire';
import { decodePac, decodePacAuthorizationData, decodePacClientInfo, decodePacLogonInfo, decodePacRequestorSid, fileTimeFromDate, PAC_BUFFER_TYPE, verifyPacSignatures, verifyPacTgtSignatures } from './KerberosPac';
import {
  decodeAsRep,
  decodeEncAsRepPart,
  decodeEncTicketPart,
  decodeKrbError,
  decodeMethodData,
  encodeAsReq,
  encodeEncTicketPart,
  encodeEncTicketPartForPacChecksum,
  encodeEncryptedData,
  encodePaEncTsEnc,
  kerberosFlags,
  type KerberosPaData
} from './KerberosWire';

class MemorySecretStorage implements SecretVaultStorage {
  readonly records = new Map<string, SecretVaultRecord>();
  async get(id: string) { return this.records.get(id) || null; }
  async put(record: SecretVaultRecord) { this.records.set(record.id, structuredClone(record)); }
  async delete(id: string) { this.records.delete(id); }
}

class MemoryMachineTrustStorage implements MachineTrustStorage {
  readonly records = new Map<string, MachineTrustRecord>();
  async get(pairId: string) { return this.records.get(pairId) || null; }
  async add(record: MachineTrustRecord) {
    if (this.records.has(record.pairId)) throw new Error('Duplicate machine trust pair.');
    this.records.set(record.pairId, record);
  }
  async delete(pairId: string) { this.records.delete(pairId); }
}

function encodeUtf16Le(value: string): Uint8Array {
  const result = new Uint8Array(value.length * 2);
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    result[index * 2] = code & 0xff;
    result[index * 2 + 1] = code >>> 8;
  }
  return result;
}

function encodeGssAuthenticator(
  crealm: string,
  cname: { nameType: number; nameString: string[] },
  cusec: number,
  ctime: Date,
  sequenceNumber: number
): Uint8Array {
  const checksum = new Uint8Array(24);
  const view = new DataView(checksum.buffer);
  view.setUint32(0, 16, true);
  // GSS_C_REPLAY_FLAG | GSS_C_SEQUENCE_FLAG; no delegation, mutual
  // authentication, channel bindings, or per-message protection requested.
  view.setUint32(20, 0x0c, true);
  try {
    return encodeAuthenticator({
      crealm, cname, cusec, ctime,
      checksum: { type: 0x8003, value: checksum },
      sequenceNumber
    });
  } finally {
    checksum.fill(0);
  }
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
        windowsServices: machineId === 'server-01'
          ? { NTDS: 'running', Kdc: 'running', Netlogon: 'running' } : {}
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

describe('Kerberos KDC AS Exchange', () => {
  const labId = 'ad-lab-default';
  const dcMachineId = 'server-01';
  const dcRuntimeId = 'runtime-server-01';
  const clientMachineId = 'server-02';
  const clientRuntimeId = 'runtime-server-02';
  const fixedNow = 1_800_000_000_000;
  const realm = 'CORP.EXAMPLE.TEST';
  const adminPassword = 'KDC-Admin-Password!2026';
  let repository: MemoryRepository;
  let secretStorage: MemorySecretStorage;
  let secretVault: SecretVault;
  let keyVault: KerberosKeyVault;
  let machineTrustVault: MachineTrustVault;
  let directory: DirectoryEngine;
  let authentication: DirectoryAuthenticationEngine;
  let network: NetworkEngine;
  let kdc: KerberosKdcEngine;
  let admin: DirectoryObjectRecord;
  let samEngine: MachineSamEngine;
  let domain: DomainState;

  beforeEach(async () => {
    repository = new MemoryRepository();
    secretStorage = new MemorySecretStorage();
    secretVault = new SecretVault(secretStorage, globalThis.crypto, () => fixedNow);
    keyVault = new KerberosKeyVault(new MemoryKerberosKeyVaultStorage(), globalThis.crypto, () => fixedNow);
    machineTrustVault = new MachineTrustVault(new MemoryMachineTrustStorage(), globalThis.crypto, () => fixedNow);
    directory = new DirectoryEngine(repository as any, secretVault, () => fixedNow);
    authentication = new DirectoryAuthenticationEngine(repository as any, secretVault, () => fixedNow, undefined, keyVault);
    network = new NetworkEngine(repository as any, () => fixedNow);
    kdc = new KerberosKdcEngine(repository as any, network, keyVault, () => fixedNow, globalThis.crypto, machineTrustVault);
    // SAM authority lives in each machine's SAM hive container (M2); seed
    // both machines and hand the engine to the auth dispatcher, mirroring
    // LabServices production assembly.
    const kernels = new Map<string, MachineKernel>();
    const kernelFor = (id: string) => {
      if (!kernels.has(id)) kernels.set(id, new MachineKernel({
        id, kind: 'windows-server', osProfileId: 'windows-server-2025', computerName: id.toUpperCase()
      }));
      return kernels.get(id)!;
    };
    samEngine = new MachineSamEngine(repository as any, secretVault, new LsassSessionEngine(), {
      now: () => fixedNow, policy: () => ({}), machine: kernelFor
    });
    await samEngine.ensureDefaultSam(labId, dcMachineId);
    await samEngine.ensureDefaultSam(labId, clientMachineId);

    const bootstrap = await directory.execute(labId, dcMachineId, dcRuntimeId, 'forest.bootstrap', {
      domainDnsName: 'corp.example.test', netbiosName: 'CORP', dsrmPassword: 'DSRM-Lab-Pass!2026'
    });
    expect(bootstrap.ok).toBe(true);
    const dc = Object.values(repository.lab.runtimeState.domainControllers)[0];
    const activated = await directory.execute(labId, dcMachineId, dcRuntimeId, 'dc.activate', {
      domainControllerId: dc.id
    });
    expect(activated.ok).toBe(true);
    domain = Object.values(repository.lab.runtimeState.domains)[0];
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    admin = Object.values(replica.objects).find(item => item.objectSid === domain.domainSid + '-500')!;
    const password = await authentication.setPassword(
      labId, dcMachineId, dcRuntimeId, admin.id, adminPassword,
      repository.lab.runtimeState.directoryRevision
    );
    expect(password.ok).toBe(true);
    const currentReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    admin = currentReplica.objects[admin.id];
  });

  function desktop(machineId = dcMachineId, policy = new InteractiveLogonPolicy()) {
    const runtimeId = 'runtime-' + machineId;
    const scope = { labId, machineId, runtimeId };
    const cache = new KerberosTicketCache();
    const locate = vi.fn(async () => ({ ok: true, result: {
      selected: { domainGuid: domain.domainGuid, address: '192.168.10.10' }
    } }));
    const service = new KerberosTicketCacheService(repository as any, { locate } as any, kdc, cache, () => fixedNow);
    const lsass = new LsassSessionEngine(Date.now, policy);
    let sessionId: string | null = null;
    const requestEngine = async (req: Parameters<typeof handleAuthEngineRequest>[1]) => {
      if (req.operation === 'domain.join.status') {
        return repository.lab.runtimeState.machines[machineId].domainMembership
          ? { ok: true, result: { joined: true, domainDnsName: domain.dnsName } }
          : { ok: false, error: { code: 'DOMAIN_JOIN_NOT_SUPPORTED' } };
      }
      if (req.operation === 'interactive.logon') {
        expect(req.arguments.username).toBe('.\\Local');
        return { ok: false, error: { code: 'LOCAL_SAM_UNAVAILABLE_ON_DC', message: 'Local SAM is unavailable on a DC.' } };
      }
      if (req.engine === 'directory' && req.operation === 'object.get') {
        const context = sessionId
          ? await authentication.getValidatedContext(sessionId, labId, machineId, runtimeId)
          : null;
        expect(context).not.toBeNull();
        return directory.execute(labId, machineId, runtimeId, req.operation, req.arguments,
          crypto.randomUUID(), context ?? undefined);
      }
      let response: unknown;
      await handleAuthEngineRequest({
        identity: scope, repository, authenticationEngine: authentication,
        kerberosTicketCacheService: service, lsassSessionEngine: lsass, machineSamEngine: samEngine,
        getAuthSessionId: () => sessionId, setAuthSessionId: (id: string | null) => { sessionId = id; },
        getLdapConnection: () => null, clearLdapConnection: async () => {},
        sendResponse: (value: unknown) => { response = value; },
        registerDomainLsassSession: (labId: string, machineId: string, principalSid: string, username: string,
          logonServer: string, domain: string, sids: string[], authPackage: 'Kerberos' | 'Negotiate') =>
          lsass.registerLogonSession({ labId, machineId, username, domain, principalSid, logonServer,
            authPackage, tokenSids: sids, logonType: 'Interactive' })
      } as any, req);
      return response;
    };
    const WS: any = { runtime: { hosted: true, status: 'ready', initPayload: scope, requestEngine } };
    new Function('window', clientSource)({ WS });
    return { WS, service, locate, lsass, tickets: () => cache.list(scope, fixedNow),
      interactive: () => lsass.listSessions(labId, machineId).filter(item => item.logonType === 'Interactive') };
  }

  it('rolls back the provisional directory session and TGT on denied DC logon', async () => {
    const d = desktop(dcMachineId, new InteractiveLogonPolicy(() => ({
      SeDenyInteractiveLogonRight: ['*S-1-5-32-544']
    })));
    await expect(d.WS.directory.signIn('Administrator', adminPassword))
      .rejects.toMatchObject({ code: 'LOGON_TYPE_NOT_GRANTED' });
    expect(d.interactive()).toHaveLength(0);
    expect(d.tickets().tickets).toHaveLength(0);
    expect(await d.WS.directory.session()).toMatchObject({ authenticated: false });
  });

  it('logs on to the local DC and unlocks with the same Kerberos session and TGT', async () => {
    const d = desktop();
    const acquire = vi.spyOn(d.service, 'acquireTgt');
    const login = await d.WS.directory.signIn('CORP\\Administrator', adminPassword);
    expect(d.tickets()).toMatchObject({ principalName: 'Administrator', realm, principalSid: admin.objectSid,
      tickets: [{ kind: 'TGT', serverName: 'krbtgt/' + realm }] });
    expect(d.interactive()).toMatchObject([{ authPackage: 'Kerberos', logonId: login.logonId, principalSid: admin.objectSid }]);
    expect(await d.WS.directory.signIn('Administrator', adminPassword, login.logonId)).toMatchObject({ logonId: login.logonId });
    expect(acquire).toHaveBeenCalledTimes(1);
    expect(d.interactive()).toHaveLength(1);
    expect(d.locate).not.toHaveBeenCalled();
  });

  it('boots a promoted DC desktop into a real Administrator token and directory session', async () => {
    const d = desktop();
    const { WS } = d;
    Object.assign(WS.runtime, {
      start: async () => ({}),
      reportError: vi.fn()
    });
    const inputs: Record<string, any> = {};
    let submit!: () => Promise<void>;
    Object.assign(WS, {
      kvm: { machine: () => ({ identity: { domain: domain.dnsName, computerName: 'SERVER01' } }) },
      icons: {}, ui: { bindContextMenu: vi.fn(), contextMenu: vi.fn() },
      store: { init: vi.fn(), load: vi.fn(), on: vi.fn(), desktopPreferences: () => ({ noAutoStart: true }), machineDomain: () => ({ drives: {} }) },
      features: { on: vi.fn() },
      sam: { available: () => false },
      util: { clear: vi.fn() },
      sys: { isDC: () => true, name: 'SERVER01', netbiosDomain: () => domain.netbiosName,
        view: () => ({ domain: domain.dnsName, computerName: 'SERVER01' }) },
      session: {},
      proc: { onLogon: vi.fn(), explorerRunning: () => false },
      gpo: { effective: () => undefined, policyEnabled: () => false },
      h(tag: string, props: any) {
        if (tag === 'button' && props?.title === 'Submit') submit = props.onClick;
        if (tag === 'input') return inputs[props.type] = { addEventListener: vi.fn(), focus: vi.fn(), style: {} };
        return { style: {}, addEventListener: vi.fn() };
      }
    });
    WS.directory.refreshPolicies = async () => {};
    const node = { append: vi.fn(), appendChild: vi.fn(), style: {}, addEventListener: vi.fn(), classList: { add: vi.fn(), remove: vi.fn(), toggle: vi.fn() }, querySelector: () => node, querySelectorAll: () => [] };
    const doc = { addEventListener: vi.fn(), getElementById: () => node, createElement: () => node };
    const win = { WS, crypto: globalThis.crypto };
    // Mirror KvmDesktopBridge: mount a real RegistryEngine on the desktop
    // context and load the guest registry adapter before main.js boots.
    const desktopMachine = new MachineKernel({
      id: dcMachineId, kind: 'windows-server', osProfileId: 'windows-server-2025', computerName: 'SERVER01'
    });
    WS.context = { labId, registryEngine: new RegistryEngine(desktopMachine),
      accessTokens: desktopTokenAccess(d.lsass, labId, desktopMachine), registryFile };
    new Function('window', registrySource)(win);
    // security.js initializeFixtures delegates to the lab-fixtures plugin,
    // which this fixture does not load; stub its surface.
    WS.labFixtures = { initialize: vi.fn(), bindLogonScope: vi.fn(), onLogon: vi.fn() };
    new Function('window', securitySource)(win);
    new Function('window', 'document', 'getComputedStyle', 'setTimeout', shellSource)(win, doc, () => ({}), vi.fn());
    new Function('window', nativesSource)(win);
    new Function('window', 'document', mainSource)(win, doc);
    await WS.startDesktop();

    // No auto-logon: boot stops at the sign-in screen until the user
    // interactively enters credentials.
    expect(WS.runtime.reportError).not.toHaveBeenCalled();
    expect(WS.session.loggedIn).not.toBe(true);
    expect(d.interactive()).toHaveLength(0);
    inputs.text.value = 'CORP\\Administrator';
    inputs.password.value = adminPassword;
    await submit();
    expect(WS.runtime.reportError).not.toHaveBeenCalled();
    expect(WS.session.authenticationId).toEqual({
      lowPart: Number(BigInt(d.interactive()[0].logonId)), highPart: 0
    });
    expect(WS.session).toMatchObject({
      accountAuthority: 'domain', domain: domain.dnsName, domainNetbiosName: domain.netbiosName,
      principalName: 'Administrator', principalSid: admin.objectSid, logonId: d.interactive()[0]?.logonId,
      uac: { currentToken: { integrityLevel: 'High' } },
      tokenSids: expect.arrayContaining([domain.domainSid + '-512', 'S-1-5-32-544'])
    });
    expect(d.interactive()).toMatchObject([{ principalSid: admin.objectSid, authPackage: 'Kerberos' }]);
    expect(await WS.directory.session()).toMatchObject({ authenticated: true, principalSid: admin.objectSid });

    const lines: string[] = [];
    const io = { writeLine: (line: string) => lines.push(line) };
    expect(await WS.term.natives.whoami.run([], io)).toBe(0);
    expect(lines).toEqual(['corp\\administrator']);
    lines.length = 0;
    expect(await WS.term.natives.whoami.run(['/groups'], io)).toBe(0);
    expect(lines.join('\n')).toContain('CORP\\Domain Admins');
    expect(lines.join('\n')).toContain('BUILTIN\\Administrators');
    expect(lines.join('\n')).toContain('High Mandatory Level');
    // Real whoami filters the logon SID group from GROUP INFORMATION
    // (/groups and /all) while the token keeps it; /logonid shows it.
    expect(lines.join('\n')).not.toContain('LogonSessionId_');
    expect(lines.join('\n')).not.toMatch(/S-1-5-5-\d+-\d+/);
    expect(WS.session.uac.currentToken.groups.some((g: any) => /^S-1-5-5-\d+-\d+$/.test(g.sid))).toBe(true);
    lines.length = 0;
    expect(await WS.term.natives.whoami.run(['/all'], io)).toBe(0);
    expect(lines.join('\n')).not.toContain('LogonSessionId_');
    expect(lines.join('\n')).not.toMatch(/S-1-5-5-\d+-\d+/);
    lines.length = 0;
    expect(await WS.term.natives.whoami.run(['/logonid'], io)).toBe(0);
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/^S-1-5-5-\d+-\d+$/);
  });

  it('supports DC kinit and purges its TGT on a failed desktop logon', async () => {
    const d = desktop();
    expect(await d.service.acquireTgt(labId, dcMachineId, dcRuntimeId,
      { principal: 'Administrator', password: adminPassword })).toMatchObject({ ok: true });
    expect(d.tickets().tickets).toHaveLength(1);
    await expect(d.WS.directory.signIn('Administrator', 'incorrect')).rejects.toThrow();
    expect(d.tickets().tickets).toHaveLength(0);
    expect(d.interactive()).toHaveLength(0);
  });

  it('acquires ldap and cifs service tickets on demand after a real logon, without klist get', async () => {
    const d = desktop();
    await d.WS.directory.signIn('CORP\\Administrator', adminPassword);
    expect(d.tickets().tickets.map(ticket => ticket.serverName)).toEqual(['krbtgt/' + realm]);
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const dcAccount = Object.values(replica.objects).find(item =>
      item.objectClasses.includes('computer')
      && item.attributes.servicePrincipalName?.some(value =>
        value.type === 'string' && value.value.toLowerCase().startsWith('ldap/')))!;
    const fqdn = dcAccount.attributes.dNSHostName!.find(value => value.type === 'string')!.value as string;
    // gpupdate/SYSVOL path: SPNEGO token creation must run TGS on demand
    // instead of demanding a manually cached service ticket.
    const ldapToken = await d.service.createSpnegoToken(
      labId, dcMachineId, dcRuntimeId, { servicePrincipalName: 'ldap/' + fqdn });
    if (!ldapToken.ok) throw new Error(ldapToken.error.code + ': ' + ldapToken.error.message);
    expect(ldapToken.result.servicePrincipalName.toLowerCase()).toBe('ldap/' + fqdn.toLowerCase());
    // klist get path for the same DC computer-account SPNs.
    const cifs = await d.service.getServiceTicket(
      labId, dcMachineId, dcRuntimeId, { servicePrincipalName: 'cifs/' + fqdn });
    if (!cifs.ok) throw new Error(cifs.error.code + ': ' + cifs.error.message);
    expect(d.tickets().tickets.map(ticket => ticket.serverName.toLowerCase())).toEqual(expect.arrayContaining([
      'krbtgt/' + realm.toLowerCase(), 'ldap/' + fqdn.toLowerCase(), 'cifs/' + fqdn.toLowerCase()
    ]));
  });

  it('uses the destination domain even when it is not the forest root', async () => {
    const state = repository.lab.runtimeState;
    const forest = state.forests[domain.forestId];
    const childReplica = Object.values(state.directoryReplicas).find(r => r.partitionId === domain.namingContextPartitionId)!;
    const parent = { ...domain, id: 'parent', dnsName: 'example.test', netbiosName: 'EXAMPLE',
      domainGuid: crypto.randomUUID(), domainSid: 'S-1-5-21-1-2-3', rootObjectId: 'parentRoot', namingContextPartitionId: 'parentNC' };
    state.domains.parent = parent;
    state.directoryPartitions.parentNC = { id: 'parentNC', forestId: forest.id, kind: 'domain',
      namingContextDn: 'DC=example,DC=test', rootObjectId: parent.rootObjectId, domainId: parent.id };
    const root = { ...childReplica.objects[domain.rootObjectId], id: parent.rootObjectId, partitionId: 'parentNC',
      objectSid: parent.domainSid, objectGuid: parent.domainGuid, distinguishedName: 'DC=example,DC=test', rdnValue: 'example' };
    state.directoryReplicas.parent = { ...childReplica, id: 'parent', partitionId: 'parentNC',
      objects: { parentRoot: root }, linkedValues: {}, objectReplicationMetadata: {}, attributeReplicationMetadata: {} };
    state.domains[domain.id].parentDomainId = parent.id;
    forest.rootDomainId = 'parent';
    state.domains[domain.id].kind = 'child';
    const d = desktop();
    await d.WS.directory.signIn('Administrator@corp.example.test', adminPassword);
    expect(d.tickets()).toMatchObject({ realm, principalSid: admin.objectSid });
  });

  it('selects the second DC by its own address and writable replica', async () => {
    const state = repository.lab.runtimeState;
    const dc = Object.values(state.domainControllers)[0];
    const replica = Object.values(state.directoryReplicas).find(r => r.partitionId === domain.namingContextPartitionId)!;
    state.domainControllers.second = { ...dc, id: 'second', machineId: clientMachineId };
    state.directoryReplicas.second = { ...structuredClone(replica), id: 'second', domainControllerId: 'second' };
    Object.assign(state.machineCapabilities[clientMachineId], {
      installedRoles: ['AD-Domain-Services'], windowsServices: { NTDS: 'running', Kdc: 'running' }
    });
    const d = desktop(clientMachineId);
    await d.WS.directory.signIn('Administrator', adminPassword);
    expect(d.tickets()).toMatchObject({ realm, principalSid: admin.objectSid });
    expect(d.locate).not.toHaveBeenCalled();
  });

  it('keeps the engine logon ID in the shell and clears the TGT before a local logon attempt', async () => {
    const d = desktop();
    const { WS } = d;
    const inputs: Record<string, any> = {};
    let submit!: () => Promise<void>;
    Object.assign(WS, {
      kvm: {}, icons: {}, ui: { bindContextMenu: vi.fn(), contextMenu: vi.fn() }, store: { on: vi.fn(), desktopPreferences: () => ({ noAutoStart: true }) }, util: { clear: vi.fn(), sleep: async () => {} },
      sys: { isDC: () => true, name: 'SERVER01', netbiosDomain: () => 'CORP',
        view: () => ({ domain: domain.dnsName, computerName: 'SERVER01' }) },
      session: {}, proc: { onLogon: vi.fn(), explorerRunning: () => false },
      gpo: { effective: (_: string, key: string) => key === 'DontDisplayLastUserName', policyEnabled: () => false },
      sec: { LOGON_TYPES: { Interactive: 2 }, authorizeLogonType: () => ({ ok: true }), createLogonSessionId: () => 42 },
      h(tag: string, props: any) {
        if (tag === 'button' && props.title === 'Submit') submit = props.onClick;
        if (tag === 'input') return inputs[props.type] = { addEventListener: vi.fn(), focus: vi.fn() };
        return {};
      }
    });
    WS.directory.refreshPolicies = async () => {};
    const doc = { addEventListener: vi.fn(), getElementById: () => ({ appendChild: vi.fn(), style: {} }) };
    new Function('window', 'document', 'getComputedStyle', 'setTimeout', shellSource)({ WS }, doc, () => ({}), vi.fn());
    WS.shell.login();
    inputs.text.value = 'CORP\\Administrator';
    inputs.password.value = adminPassword;
    await submit();
    expect(WS.session.logonId).toBe(d.interactive()[0].logonId);
    expect(d.tickets().tickets).toHaveLength(1);
    const acquire = vi.spyOn(d.service, 'acquireTgt');
    await WS.directory.signOut();
    WS.shell.login();
    inputs.text.value = '.\\Local';
    inputs.password.value = 'local-password';
    await submit();
    expect(d.interactive()).toHaveLength(0);
    expect(acquire).not.toHaveBeenCalled();
    expect(d.tickets().tickets).toHaveLength(0);
  });

  function asRequest(padata: KerberosPaData[] = [], nonce = 0x12345678, till = new Date(fixedNow + 10 * 60 * 60 * 1000)) {
    return encodeAsReq({
      padata,
      kdcOptions: new Uint8Array(4),
      cname: { nameType: 1, nameString: ['Administrator'] },
      realm,
      sname: { nameType: 2, nameString: ['krbtgt', realm] },
      till,
      nonce,
      etypes: [18, 17]
    });
  }

  async function makeTgsRequest(
    tgt: KerberosTgt,
    servicePrincipalName: string,
    time = new Date(fixedNow + 1000),
    microseconds = 123456,
    options: { tamperChecksum?: boolean; extraPadata?: KerberosPaData[] } = {}
  ): Promise<Uint8Array> {
    const components = servicePrincipalName.split('/');
    const body = {
      kdcOptions: new Uint8Array(4),
      cname: { nameType: 1, nameString: [tgt.clientName] },
      realm: tgt.realm.toUpperCase(),
      sname: { nameType: 2, nameString: components },
      till: new Date(fixedNow + 10 * 60 * 60 * 1000),
      nonce: 0x31415926,
      etypes: [18, 17]
    };
    const checksum = await kerberosAesChecksum(
      tgt.sessionKey.value, 6, encodeKdcReqBody(body)
    );
    if (options.tamperChecksum) checksum[0] ^= 0x80;
    const authenticator = encodeAuthenticator({
      crealm: tgt.realm.toUpperCase(),
      cname: { nameType: 1, nameString: [tgt.clientName] },
      checksum: { type: tgt.sessionKey.etype === 18 ? 16 : 15, value: checksum },
      cusec: microseconds,
      ctime: time
    });
    try {
      const encryptedAuthenticator = await kerberosAesEncrypt(tgt.sessionKey.value, 7, authenticator);
      const apReq = encodeApReq({
        apOptions: new Uint8Array(4),
        ticket: tgt.ticket,
        authenticator: { etype: tgt.sessionKey.etype, cipher: encryptedAuthenticator }
      });
      return encodeTgsReq({
        padata: [{ type: 1, value: apReq }, ...(options.extraPadata || [])],
        body
      });
    } finally {
      checksum.fill(0);
      authenticator.fill(0);
    }
  }

  async function createUserWithPassword(name: string, password: string): Promise<DirectoryObjectRecord> {
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const users = Object.values(replica.objects)
      .find(item => item.rdnValue === 'Users' && item.objectClasses.includes('container'))!;
    const created = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'user',
      rdnValue: name,
      attributes: { sAMAccountName: [{ type: 'string', value: name }] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    if (!created.ok) throw new Error(JSON.stringify(created));
    const user = created.result as DirectoryObjectRecord;
    const adminLogin = await authentication.authenticate(
      labId, dcMachineId, dcRuntimeId, 'Administrator', adminPassword
    );
    if (!adminLogin.ok) throw new Error(JSON.stringify(adminLogin));
    const provisioned = await authentication.resetPassword(
      labId, dcMachineId, dcRuntimeId, adminLogin.session.sessionId,
      user.id, password, repository.lab.runtimeState.directoryRevision
    );
    if (!provisioned.ok) throw new Error(JSON.stringify(provisioned));
    const updatedReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    return updatedReplica.objects[user.id];
  }

  async function timestampPadata(password: string, time = new Date(fixedNow), microseconds = 123456): Promise<KerberosPaData> {
    const key = await kerberosAesStringToKey(password, 'CORP.EXAMPLE.TESTAdministrator', 32);
    const plaintext = encodePaEncTsEnc(time, microseconds);
    try {
      const cipher = await kerberosAesEncrypt(key, 1, plaintext);
      return { type: 2, value: encodeEncryptedData({ etype: 18, cipher }) };
    } finally {
      key.fill(0);
      plaintext.fill(0);
    }
  }

  it('returns PREAUTH_REQUIRED with ETYPE-INFO2 over the real Host UDP network path', async () => {
    const result = await kdc.exchangeAs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'udp', asRequest()
    );
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.result).toMatchObject({
      transport: 'udp', serverAddress: '192.168.10.10', serverMachineId: dcMachineId
    });
    const error = decodeKrbError(result.result.response);
    expect(error.errorCode).toBe(25);
    const methodData = decodeMethodData(error.eData!);
    expect(methodData).toHaveLength(1);
    expect(methodData[0].type).toBe(19);
  });

  it('issues a TGT after PA-ENC-TIMESTAMP and returns a standard AS-REP', async () => {
    const scope: KerberosKeyScope = {
      labId, domainId: domain.id, principalSid: admin.objectSid!,
      principalName: 'Administrator', realm: domain.dnsName, kind: 'user'
    };
    const reference = await keyVault.referenceById(scope, admin.credentialRef!.id);
    expect(reference).not.toBeNull();
    expect(reference?.salt).toBe('CORP.EXAMPLE.TESTAdministrator');
    const storedKey = await keyVault.withKeySet(scope, reference!, keys => keys.aes256.slice());
    const derivedKey = await kerberosAesStringToKey(adminPassword, 'CORP.EXAMPLE.TESTAdministrator', 32);
    expect(storedKey).toEqual(derivedKey);
    storedKey?.fill(0);
    derivedKey.fill(0);
    const groupReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const usersContainer = Object.values(groupReplica.objects)
      .find(item => item.rdnValue === 'Users' && item.objectClasses.includes('container'))!;
    const createGroup = async (name: string, groupType = -2147483646) => {
      const created = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.create', {
        partitionId: domain.namingContextPartitionId, parentObjectId: usersContainer.id,
        objectClass: 'group', rdnValue: name,
        attributes: {
          sAMAccountName: [{ type: 'string', value: name }],
          groupType: [{ type: 'integer', value: groupType }]
        },
        expectedRevision: repository.lab.runtimeState.directoryRevision
      });
      if (!created.ok) throw new Error(JSON.stringify(created));
      return created.result as DirectoryObjectRecord;
    };
    const addGroupMember = (group: DirectoryObjectRecord, member: DirectoryObjectRecord) =>
      directory.execute(labId, dcMachineId, dcRuntimeId, 'group.member.add', {
        groupId: group.id, memberId: member.id,
        expectedRevision: repository.lab.runtimeState.directoryRevision
      });
    const directGroup = await createGroup('PAC-Direct');
    const nestedGroup = await createGroup('PAC-Nested');
    const primaryGroup = await createGroup('PAC-Primary');
    const distributionGroup = await createGroup('PAC-Distribution', 2);
    expect((await addGroupMember(directGroup, admin)).ok).toBe(true);
    expect((await addGroupMember(nestedGroup, directGroup)).ok).toBe(true);
    expect((await addGroupMember(distributionGroup, admin)).ok).toBe(true);
    const primaryChanged = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.primary-group.set', {
      objectId: admin.id, groupId: primaryGroup.id,
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(primaryChanged.ok).toBe(true);
    const groupRid = (object: DirectoryObjectRecord) => Number(object.objectSid!.slice(domain.domainSid.length + 1));

    const padata = await timestampPadata(adminPassword);
    const result = await kdc.exchangeAs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', asRequest([padata])
    );
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const tag = decodeSingleDerElement(result.result.response).tag;
    if (tag !== 0x6b) {
      const error = decodeKrbError(result.result.response);
      throw new Error('KDC returned Kerberos error ' + error.errorCode + ': ' + (error.text || ''));
    }
    expect(result.result.responsePayloadLength).toBeLessThan(4280);
    const asRep = decodeAsRep(result.result.response);
    expect(asRep).toMatchObject({
      crealm: realm,
      cname: { nameType: 1, nameString: ['Administrator'] },
      ticket: { realm, sname: { nameString: ['krbtgt', realm] } },
      encryptedPart: { etype: 18 }
    });
    const clientScope: KerberosKeyScope = {
      labId, domainId: domain.id, principalSid: admin.objectSid!,
      principalName: 'Administrator', realm: domain.dnsName, kind: 'user'
    };
    const clientReference = await keyVault.referenceById(clientScope, admin.credentialRef!.id);
    expect(clientReference).not.toBeNull();
    const replyPlaintext = await keyVault.withKeySet(clientScope, clientReference!, keys =>
      kerberosAesDecrypt(keys.aes256, 3, asRep.encryptedPart.cipher)
    );
    expect(replyPlaintext).not.toBeNull();
    if (!replyPlaintext) return;
    const replyPart = decodeEncAsRepPart(replyPlaintext);
    expect(replyPart).toMatchObject({
      nonce: 0x12345678, srealm: realm, sname: { nameString: ['krbtgt', realm] },
      key: { etype: 18 }
    });

    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const krbtgtObject = Object.values(replica.objects).find(object => object.objectSid === domain.domainSid + '-502')!;
    const krbtgtScope: KerberosKeyScope = {
      labId, domainId: domain.id, principalSid: krbtgtObject.objectSid!,
      principalName: 'krbtgt', realm: domain.dnsName, kind: 'krbtgt'
    };
    const krbtgtReference = await keyVault.currentReference(krbtgtScope);
    expect(krbtgtReference).not.toBeNull();
    const ticketPlaintext = await keyVault.withKeySet(krbtgtScope, krbtgtReference!, keys =>
      kerberosAesDecrypt(keys.aes256, 2, asRep.ticket.encryptedPart.cipher)
    );
    expect(ticketPlaintext).not.toBeNull();
    if (!ticketPlaintext) return;
    const ticketPart = decodeEncTicketPart(ticketPlaintext);
    expect(ticketPart).toMatchObject({
      crealm: realm, cname: { nameString: ['Administrator'] }, key: { etype: 18 },
      flags: Uint8Array.of(0x00, 0x68, 0x00, 0x00)
    });
    expect(ticketPart.key.value).toEqual(replyPart.key.value);
    const tgtPac = decodePacAuthorizationData(ticketPart.authorizationData || []);
    expect(tgtPac).not.toBeNull();
    if (!tgtPac) throw new Error('The AS-issued TGT is missing its PAC.');
    const tgtPacBuffers = decodePac(tgtPac);
    expect(tgtPacBuffers.map(buffer => buffer.type)).toEqual([
      PAC_BUFFER_TYPE.LOGON_INFO,
      PAC_BUFFER_TYPE.SERVER_CHECKSUM,
      PAC_BUFFER_TYPE.KDC_CHECKSUM,
      PAC_BUFFER_TYPE.CLIENT_INFO,
      PAC_BUFFER_TYPE.REQUESTOR_SID
    ]);
    const tgtClientInfo = decodePacClientInfo(
      tgtPacBuffers.find(buffer => buffer.type === PAC_BUFFER_TYPE.CLIENT_INFO)!.data
    );
    const tgtLogonInfo = decodePacLogonInfo(
      tgtPacBuffers.find(buffer => buffer.type === PAC_BUFFER_TYPE.LOGON_INFO)!.data
    );
    const pacGroupRids = tgtLogonInfo.groupIds.map(group => group.relativeId);
    expect(tgtLogonInfo.primaryGroupId).toBe(groupRid(primaryGroup));
    expect(pacGroupRids).toEqual(expect.arrayContaining([
      groupRid(directGroup), groupRid(nestedGroup), groupRid(primaryGroup)
    ]));
    expect(pacGroupRids).not.toContain(groupRid(distributionGroup));
    const tgtRequestorSid = decodePacRequestorSid(
      tgtPacBuffers.find(buffer => buffer.type === PAC_BUFFER_TYPE.REQUESTOR_SID)!.data
    );
    expect(tgtClientInfo.accountName).toBe('Administrator');
    expect(tgtClientInfo.clientId).toBe(fileTimeFromDate(ticketPart.authtime));
    expect(tgtRequestorSid).toBe(admin.objectSid);
    const tgtPacSignatureValid = await keyVault.withKeySet(krbtgtScope, krbtgtReference!, keys =>
      verifyPacTgtSignatures(tgtPac, keys.aes256)
    );
    expect(tgtPacSignatureValid).toBe(true);
    tgtPac.fill(0);
    for (const buffer of tgtPacBuffers) buffer.data.fill(0);
    replyPlaintext.fill(0);
    ticketPlaintext.fill(0);
    expect(JSON.stringify(repository.lab.runtimeState.networkEvents)).not.toContain(adminPassword);
    expect(JSON.stringify(repository.lab.runtimeState.directoryEvents)).not.toContain(adminPassword);
  });

  it('rejects invalid pre-authentication and replayed timestamps while maintaining account lockout attributes', async () => {
    const readLockoutState = () => {
      const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
        .find(item => item.partitionId === domain.namingContextPartitionId)!;
      const current = replica.objects[admin.id];
      const read = (name: string) => {
        const value = current.attributes[name]?.find(item => item.type === 'integer');
        return value?.type === 'integer' ? value.value : 0;
      };
      return { badPwdCount: read('badPwdCount'), badPasswordTime: read('badPasswordTime'), lockoutTime: read('lockoutTime') };
    };

    const wrong = await timestampPadata('Incorrect-KDC-Password!2026');
    const invalid = await kdc.exchangeAs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'udp', asRequest([wrong])
    );
    expect(invalid.ok).toBe(true);
    if (invalid.ok) expect(decodeKrbError(invalid.result.response).errorCode).toBe(24);
    expect(readLockoutState()).toEqual({
      badPwdCount: 1, badPasswordTime: fixedNow, lockoutTime: 0
    });

    const valid = await timestampPadata(adminPassword, new Date(fixedNow), 654321);
    const request = asRequest([valid], 0x22334455);
    const first = await kdc.exchangeAs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', request
    );
    expect(first.ok).toBe(true);
    if (first.ok) expect(decodeSingleDerElement(first.result.response).tag).toBe(0x6b);
    expect(readLockoutState()).toEqual({ badPwdCount: 0, badPasswordTime: 0, lockoutTime: 0 });

    const replay = await kdc.exchangeAs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'udp', asRequest([valid], 0x22334456 + 1)
    );
    expect(replay.ok).toBe(true);
    if (replay.ok) expect(decodeKrbError(replay.result.response).errorCode).toBe(34);
    // A replayed authenticator is not another password failure.
    expect(readLockoutState()).toEqual({ badPwdCount: 0, badPasswordTime: 0, lockoutTime: 0 });
  });

  it('rejects clock skew, disabled principals and stopped KDC services', async () => {
    const skewed = await timestampPadata(adminPassword, new Date(fixedNow - 6 * 60 * 1000), 1);
    const skew = await kdc.exchangeAs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'udp', asRequest([skewed])
    );
    expect(skew.ok).toBe(true);
    if (skew.ok) expect(decodeKrbError(skew.result.response).errorCode).toBe(37);

    const disabled = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.update', {
      objectId: admin.id,
      attributes: { userAccountControl: [{ type: 'integer', value: 514 }] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(disabled.ok).toBe(true);
    const valid = await timestampPadata(adminPassword, new Date(fixedNow + 1000), 2);
    const revoked = await kdc.exchangeAs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'udp', asRequest([valid], 0x22334456)
    );
    expect(revoked.ok).toBe(true);
    if (revoked.ok) expect(decodeKrbError(revoked.result.response).errorCode).toBe(18);

    repository.lab.runtimeState.machineCapabilities[dcMachineId].windowsServices.Kdc = 'stopped';
    const unavailable = await kdc.exchangeAs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'udp', asRequest()
    );
    expect(unavailable.ok).toBe(false);
    if (!unavailable.ok) expect(unavailable.error.code).toBe('KDC_SERVER_UNAVAILABLE');

    repository.lab.runtimeState.machineCapabilities[dcMachineId].windowsServices.Kdc = 'running';
    repository.lab.runtimeState.machineCapabilities[dcMachineId].capturedAt = fixedNow - 6 * 60 * 1000;
    const stale = await kdc.exchangeAs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'udp', asRequest()
    );
    expect(stale.ok).toBe(false);
    if (!stale.ok) expect(stale.error.code).toBe('KDC_SERVER_UNAVAILABLE');
    repository.lab.runtimeState.machineCapabilities[dcMachineId].capturedAt = fixedNow;

    const unsupportedOptions = new Uint8Array(4);
    unsupportedOptions[3] = 0x10; // KDCOptions renewable-ok is not implemented in v0.1.
    const invalidOptions = await kdc.exchangeAs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp',
      encodeAsReq({
        padata: [], kdcOptions: unsupportedOptions,
        cname: { nameType: 1, nameString: ['Administrator'] },
        realm, sname: { nameType: 2, nameString: ['krbtgt', realm] },
        till: new Date(fixedNow + 60 * 60 * 1000), nonce: 0x12345679, etypes: [18, 17]
      })
    );
    expect(invalidOptions.ok).toBe(true);
    if (invalidOptions.ok) expect(decodeKrbError(invalidOptions.result.response).errorCode).toBe(13);

    const pacRequested = await kdc.exchangeAs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp',
      asRequest([{ type: 128, value: Uint8Array.of(0x30, 0x00) }], 0x12345680)
    );
    expect(pacRequested.ok).toBe(true);
    if (pacRequested.ok) expect(decodeKrbError(pacRequested.result.response).errorCode).toBe(16);
  });

  it('returns RESPONSE_TOO_BIG over UDP and accepts the identical request over TCP', async () => {
    const padata = await timestampPadata(adminPassword, new Date(fixedNow), 456789);
    const request = asRequest([padata], 0x22334458);
    const result = await kdc.exchangeAs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'udp', request
    );
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(decodeKrbError(result.result.response).errorCode).toBe(52);
    const retry = await kdc.exchangeAs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', request
    );
    expect(retry.ok).toBe(true);
    if (retry.ok) expect(decodeSingleDerElement(retry.result.response).tag).toBe(0x6b);
  });

  it('completes a password-based AS exchange from ETYPE-INFO2 through UDP-to-TCP retry', async () => {
    const client = new KerberosAsClient(kdc, () => fixedNow);
    const tgt = await client.requestTgt({
      labId,
      callerMachineId: clientMachineId,
      runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10',
      realm,
      principal: 'Administrator',
      password: adminPassword
    });
    expect(tgt.ok).toBe(true);
    if (!tgt.ok) throw new Error(tgt.error.code + ': ' + tgt.error.message);
    expect(tgt.result).toMatchObject({
      realm,
      clientName: 'Administrator',
      sessionKey: { etype: 18 },
      ticket: { realm, sname: { nameString: ['krbtgt', realm] } }
    });
    expect(tgt.result.endTime.getTime()).toBeGreaterThan(fixedNow);
    expect(JSON.stringify(repository.lab.runtimeState.networkEvents)).not.toContain(adminPassword);

    const wrongPasswordClient = new KerberosAsClient(kdc, () => fixedNow + 1000);
    const rejected = await wrongPasswordClient.requestTgt({
      labId,
      callerMachineId: clientMachineId,
      runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10',
      realm,
      principal: 'Administrator',
      password: 'Wrong-KDC-Password!2026'
    });
    expect(rejected.ok).toBe(false);
    if (!rejected.ok) expect(rejected.error.kerberosErrorCode).toBe(24);
  });

  it('issues and verifies a service ticket through TGS-REQ / TGS-REP', async () => {
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const users = Object.values(replica.objects)
      .find(item => item.rdnValue === 'Users' && item.objectClasses.includes('container'))!;
    const spn = 'HTTP/web.corp.example.test';
    const created = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'user',
      rdnValue: 'svc-http',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'svc-http' }],
        servicePrincipalName: [{ type: 'string', value: spn }]
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(created.ok).toBe(true);
    if (!created.ok) throw new Error(JSON.stringify(created));
    const serviceObject = created.result as DirectoryObjectRecord;
    const adminLogin = await authentication.authenticate(
      labId, dcMachineId, dcRuntimeId, 'Administrator', adminPassword
    );
    expect(adminLogin.ok).toBe(true);
    if (!adminLogin.ok) throw new Error(JSON.stringify(adminLogin));
    const servicePassword = 'HTTP-Service-Password!2026';
    const provisioned = await authentication.resetPassword(
      labId, dcMachineId, dcRuntimeId, adminLogin.session.sessionId,
      serviceObject.id, servicePassword, repository.lab.runtimeState.directoryRevision
    );
    expect(provisioned.ok).toBe(true);
    if (!provisioned.ok) throw new Error(JSON.stringify(provisioned));

    const client = new KerberosAsClient(kdc, () => fixedNow);
    const tgt = await client.requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: 'Administrator', password: adminPassword
    });
    expect(tgt.ok).toBe(true);
    if (!tgt.ok) throw new Error(tgt.error.code + ': ' + tgt.error.message);

    const tgsClient = new KerberosTgsClient(kdc, () => fixedNow + 1000);
    const serviceTicket = await tgsClient.requestServiceTicket({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', tgt: tgt.result, servicePrincipalName: spn
    });
    if (!serviceTicket.ok) {
      throw new Error(serviceTicket.error.code + ': ' + serviceTicket.error.message
        + (serviceTicket.error.kerberosErrorCode !== undefined ? ' (KRB ' + serviceTicket.error.kerberosErrorCode + ')' : ''));
    }
    expect(serviceTicket.ok).toBe(true);
    expect(serviceTicket.result).toMatchObject({
      realm, clientName: 'Administrator', servicePrincipalName: spn,
      sessionKey: { etype: 18 },
      ticket: { realm, sname: { nameType: 2, nameString: ['HTTP', 'web.corp.example.test'] } }
    });
    expect(serviceTicket.result.endTime.getTime()).toBeLessThanOrEqual(tgt.result.endTime.getTime());

    const currentReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const serviceAccount = currentReplica.objects[serviceObject.id];
    const serviceScope: KerberosKeyScope = {
      labId, domainId: domain.id, principalSid: serviceAccount.objectSid!,
      principalName: 'svc-http', realm: domain.dnsName, kind: 'user'
    };
    const serviceReference = await keyVault.referenceById(serviceScope, serviceAccount.credentialRef!.id);
    expect(serviceReference?.kvno).toBe(serviceTicket.result.ticket.encryptedPart.kvno);
    const ticketPlaintext = await keyVault.withKeySet(serviceScope, serviceReference!, keys =>
      kerberosAesDecrypt(keys.aes256, 2, serviceTicket.result.ticket.encryptedPart.cipher)
    );
    expect(ticketPlaintext).not.toBeNull();
    const ticketPart = decodeEncTicketPart(ticketPlaintext!);
    expect(ticketPart.cname).toEqual({ nameType: 1, nameString: ['Administrator'] });
    expect(ticketPart.crealm).toBe(realm);
    expect(ticketPart.key.etype).toBe(serviceTicket.result.sessionKey.etype);
    expect(ticketPart.key.value).toEqual(serviceTicket.result.sessionKey.value);
    expect(ticketPart.endtime.getTime()).toBe(serviceTicket.result.endTime.getTime());
    const servicePac = decodePacAuthorizationData(ticketPart.authorizationData || []);
    expect(servicePac).not.toBeNull();
    if (!servicePac) throw new Error('The TGS-issued service ticket is missing its PAC.');
    const servicePacBuffers = decodePac(servicePac);
    expect(servicePacBuffers.map(buffer => buffer.type)).toEqual([
      PAC_BUFFER_TYPE.LOGON_INFO,
      PAC_BUFFER_TYPE.SERVER_CHECKSUM,
      PAC_BUFFER_TYPE.KDC_CHECKSUM,
      PAC_BUFFER_TYPE.CLIENT_INFO,
      PAC_BUFFER_TYPE.TICKET_CHECKSUM,
      PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM
    ]);
    expect(servicePacBuffers.some(buffer => buffer.type === PAC_BUFFER_TYPE.REQUESTOR_SID)).toBe(false);
    expect(servicePacBuffers.some(buffer => buffer.type === PAC_BUFFER_TYPE.ATTRIBUTES_INFO)).toBe(false);
    const krbtgtObject = Object.values(currentReplica.objects)
      .find(object => object.objectSid === domain.domainSid + '-502')!;
    const krbtgtScope: KerberosKeyScope = {
      labId, domainId: domain.id, principalSid: krbtgtObject.objectSid!,
      principalName: 'krbtgt', realm: domain.dnsName, kind: 'krbtgt'
    };
    const krbtgtReference = await keyVault.currentReference(krbtgtScope);
    expect(krbtgtReference).not.toBeNull();
    const ticketChecksumInput = encodeEncTicketPartForPacChecksum(ticketPart);
    const servicePacSignatureValid = await keyVault.withKeySet(serviceScope, serviceReference!, serviceKeys =>
      keyVault.withKeySet(krbtgtScope, krbtgtReference!, krbtgtKeys =>
        verifyPacSignatures(servicePac, {
          serviceKey: serviceKeys.aes256,
          krbtgtKey: krbtgtKeys.aes256
        }, ticketChecksumInput)
      )
    );
    expect(servicePacSignatureValid).toBe(true);

    // Exercise the service-side AP exchange with the exact TGS-issued ticket.
    // AP-REQ Authenticator encryption uses RFC 4120 key usage 11 (not the
    // TGS-REQ usage 7 used by the KDC's PA-TGS-REQ path).
    const apAuthenticatorPlaintext = encodeGssAuthenticator(
      realm, { nameType: 1, nameString: ['Administrator'] },
      654321, new Date(fixedNow + 2000), 0x10203040
    );
    const apAuthenticatorCipher = await kerberosAesEncrypt(
      serviceTicket.result.sessionKey.value, 11, apAuthenticatorPlaintext
    );
    const apRequestPayload = encodeApReq({
      apOptions: new Uint8Array(4),
      ticket: serviceTicket.result.ticket,
      authenticator: { etype: serviceTicket.result.sessionKey.etype, cipher: apAuthenticatorCipher }
    });
    const apEngine = new KerberosApEngine(repository as any, keyVault, () => fixedNow + 2500);
    const authenticated = await apEngine.authenticate(labId, dcMachineId, spn, apRequestPayload);
    expect(authenticated.ok).toBe(true);
    if (!authenticated.ok) throw new Error(authenticated.error.code + ': ' + authenticated.error.message);
    expect(authenticated.result).toMatchObject({
      authenticated: true,
      serviceMachineId: dcMachineId,
      servicePrincipalName: spn.toLowerCase(),
      clientName: 'administrator',
      clientSid: admin.objectSid,
      realm: domain.dnsName,
      mutualAuthentication: false,
      authenticatorMicroseconds: 654321,
      authenticatorSequenceNumber: 0x10203040,
      gssContextFlags: 0x0c
    });
    expect(authenticated.result.groupSids).toContain(domain.domainSid + '-513');
    expect(JSON.stringify(authenticated.result)).not.toContain('"sessionKey":');
    expect(JSON.stringify(authenticated.result)).not.toContain('"cipher":');

    const replayedApRequest = await apEngine.authenticate(labId, dcMachineId, spn, apRequestPayload);
    expect(replayedApRequest.ok).toBe(false);
    if (!replayedApRequest.ok) expect(replayedApRequest.error.kerberosErrorCode).toBe(34);

    const wrongService = await apEngine.authenticate(
      labId, dcMachineId, 'HTTP/other.corp.example.test', apRequestPayload
    );
    expect(wrongService.ok).toBe(false);
    if (!wrongService.ok) expect(wrongService.error.kerberosErrorCode).toBe(35);

    const skewedAuthenticatorPlaintext = encodeGssAuthenticator(
      realm, { nameType: 1, nameString: ['Administrator'] },
      123456, new Date(fixedNow + 10 * 60 * 1000), 0x10203041
    );
    const skewedAuthenticatorCipher = await kerberosAesEncrypt(
      serviceTicket.result.sessionKey.value, 11, skewedAuthenticatorPlaintext
    );
    const skewedApRequest = encodeApReq({
      apOptions: new Uint8Array(4),
      ticket: serviceTicket.result.ticket,
      authenticator: { etype: serviceTicket.result.sessionKey.etype, cipher: skewedAuthenticatorCipher }
    });
    const skewed = await apEngine.authenticate(labId, dcMachineId, spn, skewedApRequest);
    expect(skewed.ok).toBe(false);
    if (!skewed.ok) expect(skewed.error.kerberosErrorCode).toBe(37);

    const tamperedApRequest = apRequestPayload.slice();
    tamperedApRequest[tamperedApRequest.length - 1] ^= 0x01;
    const tamperedAuthenticator = await apEngine.authenticate(labId, dcMachineId, spn, tamperedApRequest);
    expect(tamperedAuthenticator.ok).toBe(false);
    if (!tamperedAuthenticator.ok) expect(tamperedAuthenticator.error.kerberosErrorCode).toBe(41);
    tamperedApRequest.fill(0);

    apEngine.dispose();

    // Exercise the actual Host HTTP endpoint: TCP PDU -> HTTP/1.1 ->
    // SPNEGO NegTokenInit -> Kerberos GSS AP-REQ -> PAC-authenticated identity.
    const ticketCache = new KerberosTicketCache();
    const cacheScope = { labId, machineId: clientMachineId, runtimeId: clientRuntimeId };
    ticketCache.storeTgt(cacheScope, admin.objectSid!, '192.168.10.10', tgt.result, fixedNow + 2000);
    expect(ticketCache.storeServiceTicket(
      cacheScope, admin.objectSid!, serviceTicket.result, fixedNow + 2000
    )).toBe(true);
    const ticketCacheService = new KerberosTicketCacheService(
      repository as any,
      { locate: async () => ({ ok: false, error: { code: 'unused', message: 'not used by the cached-token path' } }) } as any,
      kdc, ticketCache, () => fixedNow + 3000
    );
    const httpService = new HttpServiceEngine(
      repository as any, network,
      new KerberosApEngine(repository as any, keyVault, () => fixedNow + 3500),
      ticketCacheService,
      () => fixedNow + 3500
    );
    const httpSync = await httpService.syncService(labId, dcMachineId, {
      installed: true,
      status: 'running',
      servicePrincipalNames: [spn]
    });
    expect(httpSync.ok).toBe(true);
    if (!httpSync.ok) throw new Error(httpSync.error.code + ': ' + httpSync.error.message);

    // The Host obtains the cached service ticket, builds the GSS AP-REQ,
    // wraps it in SPNEGO, and sends the HTTP request without exposing a key.
    const httpExchange = await httpService.requestWithCachedTicket(
      labId, clientMachineId, clientRuntimeId,
      { serverAddress: '192.168.10.10', host: 'web.corp.example.test' }
    );
    expect(httpExchange.ok).toBe(true);
    if (!httpExchange.ok) throw new Error(httpExchange.error.code + ': ' + httpExchange.error.message);
    const httpResponse = decodeHttpResponse(httpExchange.result.responsePayload);
    expect(httpResponse.status).toBe(200);
    const whoAmI = JSON.parse(new TextDecoder().decode(httpResponse.body));
    expect(whoAmI).toMatchObject({
      authenticated: true,
      principalName: 'administrator',
      principalSid: admin.objectSid,
      realm: domain.dnsName,
      servicePrincipalName: spn.toLowerCase()
    });
    expect(whoAmI.groupSids).toContain(domain.domainSid + '-513');

    // Reuse one generated Authorization token to prove that the service's
    // replay cache rejects a duplicate AP-REQ rather than only a duplicate HTTP call.
    const replayToken = await ticketCacheService.createSpnegoToken(
      labId, clientMachineId, clientRuntimeId, { servicePrincipalName: spn }
    );
    expect(replayToken.ok).toBe(true);
    if (!replayToken.ok) throw new Error(replayToken.error.code + ': ' + replayToken.error.message);
    const replayHttpRequestPayload = new TextEncoder().encode(
      'GET /__winlab/whoami HTTP/1.1\r\n'
      + 'Host: web.corp.example.test\r\n'
      + 'Authorization: ' + replayToken.result.authorization + '\r\n'
      + 'Connection: close\r\n\r\n'
    );
    const firstReplayDelivery = await httpService.request(labId, clientMachineId, {
      serverAddress: '192.168.10.10', requestPayload: replayHttpRequestPayload
    });
    expect(firstReplayDelivery.ok).toBe(true);
    if (firstReplayDelivery.ok) {
      expect(decodeHttpResponse(firstReplayDelivery.result.responsePayload).status).toBe(200);
    }
    const replayedHttpExchange = await httpService.request(labId, clientMachineId, {
      serverAddress: '192.168.10.10', requestPayload: replayHttpRequestPayload
    });
    expect(replayedHttpExchange.ok).toBe(true);
    if (replayedHttpExchange.ok) {
      expect(decodeHttpResponse(replayedHttpExchange.result.responsePayload).status).toBe(401);
    }

    const unauthenticatedRequest = new TextEncoder().encode(
      'GET /__winlab/whoami HTTP/1.1\r\n'
      + 'Host: web.corp.example.test\r\n'
      + 'Connection: close\r\n\r\n'
    );
    const challenge = await httpService.request(labId, clientMachineId, {
      serverAddress: '192.168.10.10',
      requestPayload: unauthenticatedRequest
    });
    expect(challenge.ok).toBe(true);
    if (challenge.ok) {
      const challengeResponse = decodeHttpResponse(challenge.result.responsePayload);
      expect(challengeResponse.status).toBe(401);
      expect(challengeResponse.headers['www-authenticate']).toBe('Negotiate');
    }

    const wrongHostRequest = new TextEncoder().encode(
      'GET /__winlab/whoami HTTP/1.1\r\n'
      + 'Host: other.corp.example.test\r\n'
      + 'Connection: close\r\n\r\n'
    );
    const wrongHost = await httpService.request(labId, clientMachineId, {
      serverAddress: '192.168.10.10',
      requestPayload: wrongHostRequest
    });
    expect(wrongHost.ok).toBe(true);
    if (wrongHost.ok) expect(decodeHttpResponse(wrongHost.result.responsePayload).status).toBe(421);

    const httpEvents = JSON.stringify(repository.lab.runtimeState.serviceEvents);
    expect(httpEvents).toContain('protocol.http.request.completed');
    expect(httpEvents).not.toContain(replayToken.result.authorization);
    expect(JSON.stringify(repository.lab.runtimeState.networkEvents)).toContain('"destinationPort":80');
    ticketCacheService.dispose();
    replayHttpRequestPayload.fill(0);
    unauthenticatedRequest.fill(0);
    wrongHostRequest.fill(0);
    apAuthenticatorPlaintext.fill(0);
    apAuthenticatorCipher.fill(0);
    apRequestPayload.fill(0);
    skewedAuthenticatorPlaintext.fill(0);
    skewedAuthenticatorCipher.fill(0);
    skewedApRequest.fill(0);
    const tamperedServicePac = servicePac.slice();
    const clientInfoBuffer = servicePacBuffers.find(buffer => buffer.type === PAC_BUFFER_TYPE.CLIENT_INFO)!;
    const clientInfoOffset = (() => {
      const view = new DataView(tamperedServicePac.buffer, tamperedServicePac.byteOffset, tamperedServicePac.byteLength);
      for (let index = 0; index < view.getUint32(0, true); index += 1) {
        const entry = 8 + index * 16;
        if (view.getUint32(entry, true) === PAC_BUFFER_TYPE.CLIENT_INFO) {
          return Number(view.getBigUint64(entry + 8, true));
        }
      }
      return -1;
    })();
    expect(clientInfoOffset).toBeGreaterThan(0);
    tamperedServicePac[clientInfoOffset + 10] ^= 0x01;
    const tamperedValid = await keyVault.withKeySet(serviceScope, serviceReference!, serviceKeys =>
      keyVault.withKeySet(krbtgtScope, krbtgtReference!, krbtgtKeys =>
        verifyPacSignatures(tamperedServicePac, {
          serviceKey: serviceKeys.aes256,
          krbtgtKey: krbtgtKeys.aes256
        }, ticketChecksumInput)
      )
    );
    expect(tamperedValid).toBe(false);
    ticketChecksumInput.fill(0);
    tamperedServicePac.fill(0);
    servicePac.fill(0);
    for (const buffer of servicePacBuffers) buffer.data.fill(0);
    ticketPlaintext!.fill(0);
    const networkEvents = JSON.stringify(repository.lab.runtimeState.networkEvents);
    expect(networkEvents).toContain('network.tcp.pdu.delivered');
    expect(networkEvents).toContain('"destinationPort":88');

    const replayPayload = await makeTgsRequest(
      tgt.result, spn, new Date(fixedNow + 3000), 333333
    );
    const firstDelivery = await kdc.exchangeTgs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', replayPayload
    );
    expect(firstDelivery.ok).toBe(true);
    if (!firstDelivery.ok) throw new Error(firstDelivery.error.code + ': ' + firstDelivery.error.message);
    const retransmission = await kdc.exchangeTgs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', replayPayload
    );
    expect(retransmission.ok).toBe(true);
    if (!retransmission.ok) throw new Error(retransmission.error.code + ': ' + retransmission.error.message);
    expect(retransmission.result.response).toEqual(firstDelivery.result.response);
    replayPayload.fill(0);

    ticketPart.key.value.fill(0);
    serviceTicket.result.sessionKey.value.fill(0);
    tgt.result.sessionKey.value.fill(0);
    expect(JSON.stringify(repository.lab.runtimeState.networkEvents)).not.toContain(adminPassword);
    expect(JSON.stringify(repository.lab.runtimeState.directoryEvents)).not.toContain(servicePassword);
  });

  it('rejects unknown and duplicate service principal names', async () => {
    const client = new KerberosAsClient(kdc, () => fixedNow);
    const tgt = await client.requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: 'Administrator', password: adminPassword
    });
    expect(tgt.ok).toBe(true);
    if (!tgt.ok) throw new Error(tgt.error.code + ': ' + tgt.error.message);
    const common = {
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', tgt: tgt.result
    };
    const unknown = await new KerberosTgsClient(kdc, () => fixedNow + 2000).requestServiceTicket({
      ...common, servicePrincipalName: 'HTTP/missing.corp.example.test'
    });
    expect(unknown.ok).toBe(false);
    if (!unknown.ok) expect(unknown.error.kerberosErrorCode).toBe(69);

    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const users = Object.values(replica.objects)
      .find(item => item.rdnValue === 'Users' && item.objectClasses.includes('container'))!;
    const duplicateSpn = 'HTTP/duplicate.corp.example.test';
    for (const name of ['svc-duplicate-one', 'svc-duplicate-two']) {
      const created = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.create', {
        partitionId: domain.namingContextPartitionId,
        parentObjectId: users.id,
        objectClass: 'user',
        rdnValue: name,
        attributes: {
          sAMAccountName: [{ type: 'string', value: name }],
          servicePrincipalName: [{ type: 'string', value: duplicateSpn }]
        },
        expectedRevision: repository.lab.runtimeState.directoryRevision
      });
      expect(created.ok).toBe(true);
    }
    const duplicate = await new KerberosTgsClient(kdc, () => fixedNow + 3000).requestServiceTicket({
      ...common, servicePrincipalName: duplicateSpn
    });
    expect(duplicate.ok).toBe(false);
    if (!duplicate.ok) expect(duplicate.error.kerberosErrorCode).toBe(8);
    tgt.result.sessionKey.value.fill(0);
  });

  it('keeps simultaneous TGS requests from different accounts isolated when authenticator times collide', async () => {
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const users = Object.values(replica.objects)
      .find(item => item.rdnValue === 'Users' && item.objectClasses.includes('container'))!;
    const spn = 'HTTP/shared.corp.example.test';
    const serviceCreated = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'user',
      rdnValue: 'svc-shared',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'svc-shared' }],
        servicePrincipalName: [{ type: 'string', value: spn }]
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(serviceCreated.ok).toBe(true);
    if (!serviceCreated.ok) throw new Error(JSON.stringify(serviceCreated));
    const adminLogin = await authentication.authenticate(
      labId, dcMachineId, dcRuntimeId, 'Administrator', adminPassword
    );
    expect(adminLogin.ok).toBe(true);
    if (!adminLogin.ok) throw new Error(JSON.stringify(adminLogin));
    const servicePassword = 'Shared-Service-Password!2026';
    const serviceProvisioned = await authentication.resetPassword(
      labId, dcMachineId, dcRuntimeId, adminLogin.session.sessionId,
      (serviceCreated.result as DirectoryObjectRecord).id, servicePassword,
      repository.lab.runtimeState.directoryRevision
    );
    expect(serviceProvisioned.ok).toBe(true);

    const alice = await createUserWithPassword('alice', 'Ticket-Alpha-Password!2026');
    const bob = await createUserWithPassword('bob', 'Ticket-Beta-Password!2026');
    const aliceTgt = await new KerberosAsClient(kdc, () => fixedNow).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: 'alice', password: 'Ticket-Alpha-Password!2026'
    });
    const bobTgt = await new KerberosAsClient(kdc, () => fixedNow).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: 'bob', password: 'Ticket-Beta-Password!2026'
    });
    expect(aliceTgt.ok).toBe(true);
    expect(bobTgt.ok).toBe(true);
    if (!aliceTgt.ok || !bobTgt.ok) throw new Error('Could not obtain both account TGTs.');

    const collisionTime = new Date(fixedNow + 5000);
    const aliceRequest = await makeTgsRequest(aliceTgt.result, spn, collisionTime, 424242);
    const bobRequest = await makeTgsRequest(bobTgt.result, spn, collisionTime, 424242);
    const aliceResponse = await kdc.exchangeTgs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', aliceRequest
    );
    const bobResponse = await kdc.exchangeTgs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', bobRequest
    );
    expect(aliceResponse.ok).toBe(true);
    expect(bobResponse.ok).toBe(true);
    if (!aliceResponse.ok || !bobResponse.ok) {
      throw new Error(JSON.stringify({ alice: aliceResponse, bob: bobResponse }));
    }
    expect(decodeTgsRep(aliceResponse.result.response).cname.nameString).toEqual(['alice']);
    expect(decodeTgsRep(bobResponse.result.response).cname.nameString).toEqual(['bob']);
    expect(bobResponse.result.response).not.toEqual(aliceResponse.result.response);

    aliceRequest.fill(0);
    bobRequest.fill(0);
    aliceTgt.result.sessionKey.value.fill(0);
    bobTgt.result.sessionKey.value.fill(0);
    expect(alice.objectSid).not.toBe(bob.objectSid);
  });

  it('rejects an old TGT when its account name is reassigned to a different SID', async () => {
    const oldAccount = await createUserWithPassword('alice', 'Ticket-Old-Password!2026');
    const oldTgt = await new KerberosAsClient(kdc, () => fixedNow).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: 'alice', password: 'Ticket-Old-Password!2026'
    });
    expect(oldTgt.ok).toBe(true);
    if (!oldTgt.ok) throw new Error(oldTgt.error.code + ': ' + oldTgt.error.message);

    const renamed = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.update', {
      objectId: oldAccount.id,
      attributes: { sAMAccountName: [{ type: 'string', value: 'alice-retired' }] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(renamed.ok).toBe(true);
    const replacement = await createUserWithPassword('alice-replacement', 'Alice-New-Password!2026');
    const replacementUpdated = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.update', {
      objectId: replacement.id,
      attributes: { sAMAccountName: [{ type: 'string', value: 'alice' }] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(replacementUpdated.ok).toBe(true);
    const currentReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const newAccount = currentReplica.objects[replacement.id];
    expect(newAccount.objectSid).not.toBe(oldAccount.objectSid);

    const reusedName = await new KerberosTgsClient(kdc, () => fixedNow + 1000).requestServiceTicket({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', tgt: oldTgt.result,
      servicePrincipalName: 'HTTP/not-registered.corp.example.test'
    });
    expect(reusedName.ok).toBe(false);
    if (!reusedName.ok) expect(reusedName.error.kerberosErrorCode).toBe(31);
    oldTgt.result.sessionKey.value.fill(0);
  });

  it('rejects TGS clock skew, future and invalid TGTs, disabled clients and modified replays', async () => {
    const spn = 'HTTP/tgs-validation.corp.example.test';
    const service = await createUserWithPassword('svc-tgs-validation', 'TGS-Validation-Service!2026');
    const serviceUpdated = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.update', {
      objectId: service.id,
      attributes: { servicePrincipalName: [{ type: 'string', value: spn }] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(serviceUpdated.ok).toBe(true);

    const tgt = await new KerberosAsClient(kdc, () => fixedNow).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: 'Administrator', password: adminPassword
    });
    if (!tgt.ok) throw new Error(tgt.error.code + ': ' + tgt.error.message);

    const skewedRequest = await makeTgsRequest(
      tgt.result, spn, new Date(fixedNow - 6 * 60 * 1000), 101010
    );
    const skewed = await kdc.exchangeTgs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', skewedRequest
    );
    expect(skewed.ok).toBe(true);
    if (skewed.ok) expect(decodeKrbError(skewed.result.response).errorCode).toBe(37);
    skewedRequest.fill(0);

    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const krbtgtObject = Object.values(replica.objects)
      .find(object => object.objectSid === domain.domainSid + '-502')!;
    const krbtgtScope: KerberosKeyScope = {
      labId, domainId: domain.id, principalSid: krbtgtObject.objectSid!,
      principalName: 'krbtgt', realm: domain.dnsName, kind: 'krbtgt'
    };
    const krbtgtReference = await keyVault.currentReference(krbtgtScope);
    expect(krbtgtReference).not.toBeNull();

    const originalPlaintext = await keyVault.withKeySet(krbtgtScope, krbtgtReference!, keys =>
      kerberosAesDecrypt(keys.aes256, 2, tgt.result.ticket.encryptedPart.cipher)
    );
    expect(originalPlaintext).not.toBeNull();
    if (!originalPlaintext) throw new Error('Could not decrypt the TGT test fixture.');
    const futurePart = decodeEncTicketPart(originalPlaintext);
    futurePart.starttime = new Date(fixedNow + 10 * 60 * 1000);
    const futurePlaintext = encodeEncTicketPart(futurePart);
    const futureCipher = await keyVault.withKeySet(krbtgtScope, krbtgtReference!, keys =>
      kerberosAesEncrypt(keys.aes256, 2, futurePlaintext)
    );
    expect(futureCipher).not.toBeNull();
    if (!futureCipher) throw new Error('Could not encrypt the future TGT test fixture.');
    futurePlaintext.fill(0);
    futurePart.key.value.fill(0);
    originalPlaintext.fill(0);
    const futureTgt = {
      ...tgt.result,
      ticket: {
        ...tgt.result.ticket,
        encryptedPart: { ...tgt.result.ticket.encryptedPart, cipher: futureCipher }
      }
    };
    const futureRequest = await makeTgsRequest(futureTgt, spn, new Date(fixedNow + 1000), 202020);
    const future = await kdc.exchangeTgs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', futureRequest
    );
    expect(future.ok).toBe(true);
    if (future.ok) expect(decodeKrbError(future.result.response).errorCode).toBe(33);
    futureRequest.fill(0);
    futureTgt.ticket.encryptedPart.cipher.fill(0);

    const invalidPlaintext = await keyVault.withKeySet(krbtgtScope, krbtgtReference!, keys =>
      kerberosAesDecrypt(keys.aes256, 2, tgt.result.ticket.encryptedPart.cipher)
    );
    expect(invalidPlaintext).not.toBeNull();
    if (!invalidPlaintext) throw new Error('Could not decrypt the invalid TGT test fixture.');
    const invalidPart = decodeEncTicketPart(invalidPlaintext);
    invalidPart.flags[0] |= 0x01; // TGT invalid flag, bit position 7.
    const invalidTicketPlaintext = encodeEncTicketPart(invalidPart);
    const invalidCipher = await keyVault.withKeySet(krbtgtScope, krbtgtReference!, keys =>
      kerberosAesEncrypt(keys.aes256, 2, invalidTicketPlaintext)
    );
    expect(invalidCipher).not.toBeNull();
    if (!invalidCipher) throw new Error('Could not encrypt the invalid TGT test fixture.');
    invalidTicketPlaintext.fill(0);
    invalidPart.key.value.fill(0);
    invalidPlaintext.fill(0);
    const invalidTgt = {
      ...tgt.result,
      ticket: {
        ...tgt.result.ticket,
        encryptedPart: { ...tgt.result.ticket.encryptedPart, cipher: invalidCipher }
      }
    };
    const invalidRequest = await makeTgsRequest(invalidTgt, spn, new Date(fixedNow + 2000), 303030);
    const invalid = await kdc.exchangeTgs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', invalidRequest
    );
    expect(invalid.ok).toBe(true);
    if (invalid.ok) expect(decodeKrbError(invalid.result.response).errorCode).toBe(18);
    invalidRequest.fill(0);
    invalidTgt.ticket.encryptedPart.cipher.fill(0);

    const replayTime = new Date(fixedNow + 4000);
    const originalReplay = await makeTgsRequest(tgt.result, spn, replayTime, 404040);
    const acceptedReplay = await kdc.exchangeTgs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', originalReplay
    );
    expect(acceptedReplay.ok).toBe(true);
    if (!acceptedReplay.ok) throw new Error(acceptedReplay.error.code + ': ' + acceptedReplay.error.message);
    expect(decodeSingleDerElement(acceptedReplay.result.response).tag).toBe(0x6d);
    const modifiedReplay = await makeTgsRequest(
      tgt.result, 'HTTP/other-service.corp.example.test', replayTime, 404040
    );
    const replayed = await kdc.exchangeTgs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', modifiedReplay
    );
    expect(replayed.ok).toBe(true);
    if (replayed.ok) expect(decodeKrbError(replayed.result.response).errorCode).toBe(34);
    originalReplay.fill(0);
    modifiedReplay.fill(0);

    const disabled = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.update', {
      objectId: admin.id,
      attributes: { userAccountControl: [{ type: 'integer', value: 514 }] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(disabled.ok).toBe(true);
    const disabledRequest = await makeTgsRequest(tgt.result, spn, new Date(fixedNow + 5000), 505050);
    const disabledResult = await kdc.exchangeTgs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', disabledRequest
    );
    expect(disabledResult.ok).toBe(true);
    if (disabledResult.ok) expect(decodeKrbError(disabledResult.result.response).errorCode).toBe(18);
    disabledRequest.fill(0);
    tgt.result.sessionKey.value.fill(0);
  });

  it('rejects tampered TGS Authenticator checksums and unsupported PA-DATA', async () => {
    const client = new KerberosAsClient(kdc, () => fixedNow);
    const tgt = await client.requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: 'Administrator', password: adminPassword
    });
    expect(tgt.ok).toBe(true);
    if (!tgt.ok) throw new Error(tgt.error.code + ': ' + tgt.error.message);

    const tampered = await makeTgsRequest(
      tgt.result, 'HTTP/unknown.corp.example.test', new Date(fixedNow + 1000), 111111,
      { tamperChecksum: true }
    );
    const badChecksum = await kdc.exchangeTgs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', tampered
    );
    expect(badChecksum.ok).toBe(true);
    if (badChecksum.ok) expect(decodeKrbError(badChecksum.result.response).errorCode).toBe(31);

    const unsupported = await makeTgsRequest(
      tgt.result, 'HTTP/unknown.corp.example.test', new Date(fixedNow + 2000), 222222,
      { extraPadata: [{ type: 128, value: Uint8Array.of(1) }] }
    );
    const unsupportedResult = await kdc.exchangeTgs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', unsupported
    );
    expect(unsupportedResult.ok).toBe(true);
    if (unsupportedResult.ok) expect(decodeKrbError(unsupportedResult.result.response).errorCode).toBe(16);

    tampered.fill(0);
    unsupported.fill(0);
    tgt.result.sessionKey.value.fill(0);
  });

  it('rejects unknown TGT key versions and expired encrypted TGTs', async () => {
    const client = new KerberosAsClient(kdc, () => fixedNow);
    const tgt = await client.requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: 'Administrator', password: adminPassword
    });
    expect(tgt.ok).toBe(true);
    if (!tgt.ok) throw new Error(tgt.error.code + ': ' + tgt.error.message);
    const tgsClient = new KerberosTgsClient(kdc, () => fixedNow + 3000);
    const common = {
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', servicePrincipalName: 'HTTP/unknown.corp.example.test'
    };

    const wrongKvnoTgt = structuredClone(tgt.result);
    wrongKvnoTgt.ticket.encryptedPart.kvno = (wrongKvnoTgt.ticket.encryptedPart.kvno || 0) + 1;
    const wrongKvno = await tgsClient.requestServiceTicket({ ...common, tgt: wrongKvnoTgt });
    expect(wrongKvno.ok).toBe(false);
    if (!wrongKvno.ok) expect(wrongKvno.error.kerberosErrorCode).toBe(31);

    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const krbtgtObject = Object.values(replica.objects)
      .find(object => object.objectSid === domain.domainSid + '-502')!;
    const krbtgtScope: KerberosKeyScope = {
      labId, domainId: domain.id, principalSid: krbtgtObject.objectSid!,
      principalName: 'krbtgt', realm: domain.dnsName, kind: 'krbtgt'
    };
    const krbtgtReference = await keyVault.currentReference(krbtgtScope);
    const decrypted = await keyVault.withKeySet(krbtgtScope, krbtgtReference!, keys =>
      kerberosAesDecrypt(keys.aes256, 2, tgt.result.ticket.encryptedPart.cipher)
    );
    expect(decrypted).not.toBeNull();
    const expiredPart = decodeEncTicketPart(decrypted!);
    decrypted!.fill(0);
    expiredPart.authtime = new Date(fixedNow - 60 * 60 * 1000);
    expiredPart.starttime = new Date(fixedNow - 60 * 60 * 1000);
    expiredPart.endtime = new Date(fixedNow - 1000);
    const expiredPlaintext = encodeEncTicketPart(expiredPart);
    const expiredCipher = await keyVault.withKeySet(krbtgtScope, krbtgtReference!, keys =>
      kerberosAesEncrypt(keys.aes256, 2, expiredPlaintext)
    );
    expect(expiredCipher).not.toBeNull();
    if (!expiredCipher) throw new Error('Could not encrypt the expired TGT test fixture.');
    expiredPlaintext.fill(0);
    expiredPart.key.value.fill(0);
    const expiredTgt = {
      ...tgt.result,
      ticket: {
        ...tgt.result.ticket,
        encryptedPart: { ...tgt.result.ticket.encryptedPart, cipher: expiredCipher }
      }
    };
    const expired = await new KerberosTgsClient(kdc, () => fixedNow + 4000)
      .requestServiceTicket({ ...common, tgt: expiredTgt });
    expect(expired.ok).toBe(false);
    if (!expired.ok) expect(expired.error.kerberosErrorCode).toBe(32);
    tgt.result.sessionKey.value.fill(0);
    wrongKvnoTgt.sessionKey.value.fill(0);
  });

  it('provisions and rotates Computer Account Kerberos keys from the machine-trust password', async () => {
    const machineName = repository.lab.blueprint.machines[clientMachineId].displayName.toUpperCase();
    const machineFqdn = machineName.toLowerCase() + '.' + domain.dnsName.toLowerCase();
    const serviceSpn = 'HOST/' + machineFqdn;
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const computers = Object.values(replica.objects)
      .find(item => item.rdnValue === 'Computers' && item.objectClasses.includes('container'));
    const users = computers || Object.values(replica.objects)
      .find(item => item.rdnValue === 'Users' && item.objectClasses.includes('container'))!;
    const created = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'computer',
      rdnValue: machineName,
      attributes: {
        sAMAccountName: [{ type: 'string', value: machineName + '$' }],
        dNSHostName: [{ type: 'string', value: machineFqdn }],
        servicePrincipalName: [
          { type: 'string', value: 'HOST/' + machineName },
          { type: 'string', value: serviceSpn },
          { type: 'string', value: 'RestrictedKrbHost/' + machineName },
          { type: 'string', value: 'RestrictedKrbHost/' + machineFqdn }
        ],
        userAccountControl: [{ type: 'integer', value: 4096 }]
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(created.ok).toBe(true);
    if (!created.ok) throw new Error(JSON.stringify(created));
    const computer = created.result as DirectoryObjectRecord;
    const dc = Object.values(repository.lab.runtimeState.domainControllers)[0];
    const trustScope: MachineTrustScope = {
      labId, domainId: domain.id, domainControllerId: dc.id, machineId: clientMachineId
    };
    const pair: MachineTrustPair = await machineTrustVault.createPair(trustScope);
    const currentReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    currentReplica.objects[computer.id].machineTrustRef = pair.dc;
    currentReplica.attributeReplicationMetadata[computer.id + ':unicodepwd'] = {
      objectId: computer.id,
      attributeName: 'unicodePwd',
      version: 1,
      originatingChangeTime: fixedNow,
      originatingInvocationId: currentReplica.invocationId,
      originatingUsn: computer.usnChanged,
      localUsn: computer.usnChanged
    };
    repository.lab.runtimeState.machines[clientMachineId].domainMembership = {
      kind: 'account-provisioned',
      phase: 'account-enabled',
      secureChannelState: 'not-established',
      domainId: domain.id,
      domainControllerId: dc.id,
      computerObjectId: computer.id,
      preparedAt: fixedNow,
      machineTrustRef: pair.member
    };

    const tgt = await new KerberosAsClient(kdc, () => fixedNow).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: 'Administrator', password: adminPassword
    });
    if (!tgt.ok) throw new Error(tgt.error.code + ': ' + tgt.error.message);
    expect(tgt.ok).toBe(true);

    const computerScope: KerberosKeyScope = {
      labId, domainId: domain.id, principalSid: currentReplica.objects[computer.id].objectSid!,
      principalName: machineName + '$', realm: domain.dnsName, kind: 'computer'
    };
    const blockedBeforeJoin = await new KerberosTgsClient(kdc, () => fixedNow + 500).requestServiceTicket({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', tgt: tgt.result, servicePrincipalName: serviceSpn
    });
    expect(blockedBeforeJoin.ok).toBe(false);
    if (!blockedBeforeJoin.ok) expect(blockedBeforeJoin.error.kerberosErrorCode).toBe(29);
    expect(await keyVault.referenceById(computerScope, pair.dc.id)).toBeNull();

    const firstMachinePassword = await machineTrustVault.withPassword(
      trustScope, 'member', pair.member,
      material => new TextDecoder('utf-16le', { fatal: true }).decode(material)
    );
    expect(firstMachinePassword).not.toBeNull();
    if (!firstMachinePassword) throw new Error('The member-side machine-trust password is unavailable.');
    const beforeJoinTgt = await new KerberosAsClient(kdc, () => fixedNow + 700).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: machineName + '$', password: firstMachinePassword
    });
    expect(beforeJoinTgt.ok).toBe(false);

    repository.lab.runtimeState.machines[clientMachineId].domainMembership!.phase = 'joined';
    repository.lab.runtimeState.machines[clientMachineId].domainMembership!.secureChannelState = 'established';
    const member = desktop(clientMachineId);
    await member.WS.directory.signIn('Administrator', adminPassword);
    expect(member.locate).toHaveBeenCalledOnce();
    expect(member.tickets()).toMatchObject({ principalSid: admin.objectSid, realm });
    expect(member.interactive()).toMatchObject([{ authPackage: 'Kerberos' }]);
    const computerTgt = await new KerberosAsClient(kdc, () => fixedNow + 800).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: machineName + '$', password: firstMachinePassword
    });
    expect(computerTgt.ok).toBe(true);
    if (!computerTgt.ok) throw new Error(computerTgt.error.code + ': ' + computerTgt.error.message);

    const computerServiceTicket = await new KerberosTgsClient(kdc, () => fixedNow + 900).requestServiceTicket({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', tgt: computerTgt.result, servicePrincipalName: serviceSpn
    });
    expect(computerServiceTicket.ok).toBe(true);
    if (!computerServiceTicket.ok) {
      throw new Error(computerServiceTicket.error.code + ': ' + computerServiceTicket.error.message);
    }

    // A computer-account SPN may only be accepted by the Machine that owns
    // the joined computer object and its current machine-trust generation.
    const computerApAuthenticatorPlaintext = encodeGssAuthenticator(
      realm, { nameType: 1, nameString: [machineName + '$'] },
      333444, new Date(fixedNow + 1000), 0x10203042
    );
    const computerApAuthenticatorCipher = await kerberosAesEncrypt(
      computerServiceTicket.result.sessionKey.value, 11, computerApAuthenticatorPlaintext
    );
    const computerApRequest = encodeApReq({
      apOptions: new Uint8Array(4),
      ticket: computerServiceTicket.result.ticket,
      authenticator: {
        etype: computerServiceTicket.result.sessionKey.etype,
        cipher: computerApAuthenticatorCipher
      }
    });
    const computerApEngine = new KerberosApEngine(repository as any, keyVault, () => fixedNow + 1200);
    const computerAuthenticated = await computerApEngine.authenticate(
      labId, clientMachineId, serviceSpn, computerApRequest
    );
    expect(computerAuthenticated.ok).toBe(true);
    if (!computerAuthenticated.ok) {
      throw new Error(computerAuthenticated.error.code + ': ' + computerAuthenticated.error.message);
    }
    expect(computerAuthenticated.result).toMatchObject({
      authenticated: true,
      serviceMachineId: clientMachineId,
      servicePrincipalName: serviceSpn.toLowerCase(),
      clientName: (machineName + '$').toLowerCase(),
      clientSid: computer.objectSid,
      realm: domain.dnsName
    });
    computerApEngine.dispose();
    computerApAuthenticatorPlaintext.fill(0);
    computerApAuthenticatorCipher.fill(0);
    computerApRequest.fill(0);

    const firstComputerKeyReference = await keyVault.referenceById(computerScope, pair.dc.id);
    expect(firstComputerKeyReference).not.toBeNull();
    const computerServicePlaintext = await keyVault.withKeySet(
      computerScope, firstComputerKeyReference!,
      keys => kerberosAesDecrypt(keys.aes256, 2, computerServiceTicket.result.ticket.encryptedPart.cipher)
    );
    expect(computerServicePlaintext).not.toBeNull();
    if (!computerServicePlaintext) throw new Error('The Computer Account service ticket could not be decrypted.');
    const computerServicePart = decodeEncTicketPart(computerServicePlaintext);
    expect(computerServicePart.cname.nameString).toEqual([machineName + '$']);
    const computerServicePac = decodePacAuthorizationData(computerServicePart.authorizationData || []);
    expect(computerServicePac).not.toBeNull();
    if (!computerServicePac) throw new Error('The Computer Account service ticket has no PAC.');
    const computerServicePacBuffers = decodePac(computerServicePac);
    expect(computerServicePacBuffers.some(buffer => buffer.type === PAC_BUFFER_TYPE.REQUESTOR_SID)).toBe(false);
    computerServicePac.fill(0);
    for (const buffer of computerServicePacBuffers) buffer.data.fill(0);
    computerServicePart.key.value.fill(0);
    computerServicePlaintext.fill(0);
    computerServiceTicket.result.sessionKey.value.fill(0);
    computerTgt.result.sessionKey.value.fill(0);

    const firstTicket = await new KerberosTgsClient(kdc, () => fixedNow + 1000).requestServiceTicket({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', tgt: tgt.result, servicePrincipalName: serviceSpn
    });
    expect(firstTicket.ok).toBe(true);
    if (!firstTicket.ok) throw new Error(firstTicket.error.code + ': ' + firstTicket.error.message);
    const firstReference = await keyVault.referenceById(computerScope, pair.dc.id);
    expect(firstReference).not.toBeNull();
    expect(firstReference?.kvno).toBe(1);
    expect(firstReference?.salt).toBe(kerberosComputerSalt(domain.dnsName, machineName + '$'));
    expect(firstTicket.result.ticket.encryptedPart.kvno).toBe(firstReference?.kvno);
    const firstKey = await keyVault.withKeySet(computerScope, firstReference!, keys => keys.aes256.slice());
    expect(firstKey).not.toBeNull();

    const krbtgtObject = Object.values(currentReplica.objects)
      .find(object => object.objectSid === domain.domainSid + '-502')!;
    const krbtgtScope: KerberosKeyScope = {
      labId, domainId: domain.id, principalSid: krbtgtObject.objectSid!,
      principalName: 'krbtgt', realm: domain.dnsName, kind: 'krbtgt'
    };
    const krbtgtReference = await keyVault.currentReference(krbtgtScope);
    expect(krbtgtReference).not.toBeNull();
    const firstPlaintext = await keyVault.withKeySet(computerScope, firstReference!, keys =>
      kerberosAesDecrypt(keys.aes256, 2, firstTicket.result.ticket.encryptedPart.cipher)
    );
    expect(firstPlaintext).not.toBeNull();
    if (!firstPlaintext) throw new Error('The Computer Account service ticket could not be decrypted.');
    const firstPart = decodeEncTicketPart(firstPlaintext);
    expect(firstPart.cname.nameString).toEqual(['Administrator']);
    const firstPac = decodePacAuthorizationData(firstPart.authorizationData || []);
    expect(firstPac).not.toBeNull();
    if (!firstPac) throw new Error('The Computer Account service ticket has no PAC.');
    const firstChecksum = encodeEncTicketPartForPacChecksum(firstPart);
    const firstPacValid = await keyVault.withKeySet(computerScope, firstReference!, serviceKeys =>
      keyVault.withKeySet(krbtgtScope, krbtgtReference!, krbtgtKeys =>
        verifyPacSignatures(firstPac, {
          serviceKey: serviceKeys.aes256,
          krbtgtKey: krbtgtKeys.aes256
        }, firstChecksum)
      )
    );
    expect(firstPacValid).toBe(true);
    firstChecksum.fill(0);
    firstPac.fill(0);
    firstPart.key.value.fill(0);
    firstPlaintext.fill(0);

    const nextPassword = encodeUtf16Le('Next-Machine-Trust-Password!2026');
    const nextPair = await machineTrustVault.rotatePair(trustScope, pair, nextPassword);
    nextPassword.fill(0);
    // Network delivery commits replace the in-memory Lab snapshot. Re-resolve
    // the writable replica instead of mutating the stale pre-delivery object.
    const rotatedReplica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    rotatedReplica.objects[computer.id].machineTrustRef = nextPair.dc;
    repository.lab.runtimeState.machines[clientMachineId].domainMembership!.machineTrustRef = nextPair.member;

    const oldPasswordTgt = await new KerberosAsClient(kdc, () => fixedNow + 2500).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: machineName + '$', password: firstMachinePassword
    });
    expect(oldPasswordTgt.ok).toBe(false);

    const nextMachinePassword = await machineTrustVault.withPassword(
      trustScope, 'member', nextPair.member,
      material => new TextDecoder('utf-16le', { fatal: true }).decode(material)
    );
    expect(nextMachinePassword).not.toBeNull();
    if (!nextMachinePassword) throw new Error('The rotated member-side machine-trust password is unavailable.');
    const rotatedComputerTgt = await new KerberosAsClient(kdc, () => fixedNow + 2600).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: machineName + '$', password: nextMachinePassword
    });
    expect(rotatedComputerTgt.ok).toBe(true);
    if (!rotatedComputerTgt.ok) {
      throw new Error(rotatedComputerTgt.error.code + ': ' + rotatedComputerTgt.error.message);
    }

    const rotatedTicket = await new KerberosTgsClient(kdc, () => fixedNow + 3000).requestServiceTicket({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', tgt: tgt.result, servicePrincipalName: serviceSpn
    });
    if (!rotatedTicket.ok) {
      throw new Error('Computer Account ticket after machine-password rotation failed: '
        + rotatedTicket.error.code + ': ' + rotatedTicket.error.message);
    }
    expect(rotatedTicket.ok).toBe(true);
    const nextReference = await keyVault.referenceById(computerScope, nextPair.dc.id);
    expect(nextReference).not.toBeNull();
    expect(nextReference?.kvno).toBe(2);
    expect(rotatedTicket.result.ticket.encryptedPart.kvno).toBe(nextReference?.kvno);
    const nextKey = await keyVault.withKeySet(computerScope, nextReference!, keys => keys.aes256.slice());
    expect(nextKey).not.toBeNull();
    expect(nextKey).not.toEqual(firstKey);
    const rotatedPlaintext = await keyVault.withKeySet(computerScope, nextReference!, keys =>
      kerberosAesDecrypt(keys.aes256, 2, rotatedTicket.result.ticket.encryptedPart.cipher)
    );
    expect(rotatedPlaintext).not.toBeNull();
    if (!rotatedPlaintext) throw new Error('The rotated Computer Account key could not decrypt its service ticket.');
    const rotatedPart = decodeEncTicketPart(rotatedPlaintext);
    expect(rotatedPart.cname.nameString).toEqual(['Administrator']);
    rotatedPart.key.value.fill(0);
    rotatedPlaintext.fill(0);
    expect(await keyVault.referenceById(computerScope, pair.dc.id)).not.toBeNull();

    // A still-valid service ticket encrypted with the previous machine key
    // remains acceptable after rotation while the old key generation is kept.
    const oldServiceApAuthenticator = encodeGssAuthenticator(
      realm, { nameType: 1, nameString: ['Administrator'] },
      555555, new Date(fixedNow + 4000), 0x10203043
    );
    const oldServiceApCipher = await kerberosAesEncrypt(
      firstTicket.result.sessionKey.value, 11, oldServiceApAuthenticator
    );
    const oldServiceApRequest = encodeApReq({
      apOptions: new Uint8Array(4),
      ticket: firstTicket.result.ticket,
      authenticator: { etype: firstTicket.result.sessionKey.etype, cipher: oldServiceApCipher }
    });
    const oldServiceApEngine = new KerberosApEngine(repository as any, keyVault, () => fixedNow + 4500);
    const oldServiceAuthenticated = await oldServiceApEngine.authenticate(
      labId, clientMachineId, serviceSpn, oldServiceApRequest
    );
    expect(oldServiceAuthenticated.ok).toBe(true);
    if (!oldServiceAuthenticated.ok) {
      throw new Error(oldServiceAuthenticated.error.code + ': ' + oldServiceAuthenticated.error.message);
    }
    expect(oldServiceAuthenticated.result).toMatchObject({
      clientSid: admin.objectSid,
      serviceMachineId: clientMachineId,
      servicePrincipalName: serviceSpn.toLowerCase()
    });
    oldServiceApEngine.dispose();
    oldServiceApAuthenticator.fill(0);
    oldServiceApCipher.fill(0);
    oldServiceApRequest.fill(0);
    firstTicket.result.sessionKey.value.fill(0);

    const rotatedComputerTicket = await new KerberosTgsClient(kdc, () => fixedNow + 3500).requestServiceTicket({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', tgt: rotatedComputerTgt.result, servicePrincipalName: serviceSpn
    });
    expect(rotatedComputerTicket.ok).toBe(true);
    if (!rotatedComputerTicket.ok) {
      throw new Error(rotatedComputerTicket.error.code + ': ' + rotatedComputerTicket.error.message);
    }
    const rotatedComputerPlaintext = await keyVault.withKeySet(computerScope, nextReference!, keys =>
      kerberosAesDecrypt(keys.aes256, 2, rotatedComputerTicket.result.ticket.encryptedPart.cipher)
    );
    expect(rotatedComputerPlaintext).not.toBeNull();
    if (!rotatedComputerPlaintext) throw new Error('The rotated Computer Account ticket could not be decrypted.');
    const rotatedComputerPart = decodeEncTicketPart(rotatedComputerPlaintext);
    expect(rotatedComputerPart.cname.nameString).toEqual([machineName + '$']);
    rotatedComputerPart.key.value.fill(0);
    rotatedComputerPlaintext.fill(0);
    rotatedComputerTicket.result.sessionKey.value.fill(0);
    rotatedComputerTgt.result.sessionKey.value.fill(0);

    firstKey?.fill(0);
    nextKey?.fill(0);
    tgt.result.sessionKey.value.fill(0);
  });

  it('supports Kerberos TCP framing for AS-REQ and AS-REP', async () => {
    const padata = await timestampPadata(adminPassword, new Date(fixedNow + 2000), 3);
    const result = await kdc.exchangeAs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', asRequest([padata], 0x22334457)
    );
    expect(result.ok).toBe(true);
    if (result.ok) expect(decodeSingleDerElement(result.result.response).tag).toBe(0x6b);
  });

  it('issues an AS-REP without PA-ENC-TIMESTAMP for DONT_REQ_PREAUTH accounts and omits the pre-authent flag', async () => {
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const users = Object.values(replica.objects)
      .find(item => item.rdnValue === 'Users' && item.objectClasses.includes('container'))!;
    const created = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'user',
      rdnValue: 'svc-asrep',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'svc-asrep' }],
        // NORMAL_ACCOUNT (0x0200) | DONT_REQ_PREAUTH (0x00400000)
        userAccountControl: [{ type: 'integer', value: 0x00400200 }]
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    expect(created.ok).toBe(true);
    if (!created.ok) throw new Error(JSON.stringify(created));
    const asrepUser = created.result as DirectoryObjectRecord;
    const adminLogin = await authentication.authenticate(
      labId, dcMachineId, dcRuntimeId, 'Administrator', adminPassword
    );
    if (!adminLogin.ok) throw new Error(JSON.stringify(adminLogin));
    const userPassword = 'AsRep-Roast-Password!2026';
    const reset = await authentication.resetPassword(
      labId, dcMachineId, dcRuntimeId, adminLogin.session.sessionId,
      asrepUser.id, userPassword, repository.lab.runtimeState.directoryRevision
    );
    expect(reset.ok).toBe(true);

    // AS-REQ with no PA-DATA succeeds without KDC_ERR_PREAUTH_REQUIRED
    const noPreauthReq = encodeAsReq({
      padata: [],
      kdcOptions: kerberosFlags(1),
      cname: { nameType: 1, nameString: ['svc-asrep'] },
      realm,
      sname: { nameType: 2, nameString: ['krbtgt', realm] },
      till: new Date(fixedNow + 60 * 60 * 1000),
      nonce: 0x44556677,
      etypes: [18, 17]
    });
    const response = await kdc.exchangeAs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', noPreauthReq
    );
    expect(response.ok).toBe(true);
    if (!response.ok) throw new Error(response.error.message);
    expect(decodeSingleDerElement(response.result.response).tag).toBe(0x6b);
    const asRep = decodeAsRep(response.result.response);
    expect(asRep.cname.nameString).toEqual(['svc-asrep']);
    const userKey = await kerberosAesStringToKey(userPassword, realm + 'svc-asrep', 32);
    const encPartPlaintext = await kerberosAesDecrypt(userKey, 3, asRep.encryptedPart.cipher);
    const encAsRep = decodeEncAsRepPart(encPartPlaintext);
    // Bit 10 (pre-authent) must NOT be set; bit 1 (forwardable) and bit 9 (initial) ARE set
    expect((encAsRep.flags[1] & (1 << (7 - (10 % 8)))) === 0).toBe(true);
    expect((encAsRep.flags[0] & (1 << (7 - 1))) !== 0).toBe(true);
    userKey.fill(0);
    encPartPlaintext.fill(0);
    encAsRep.key.value.fill(0);
  });

  it('supports Unconstrained Delegation (OK_AS_DELEGATE and Forwarded TGT) while honoring NOT_DELEGATED', async () => {
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const users = Object.values(replica.objects)
      .find(item => item.rdnValue === 'Users' && item.objectClasses.includes('container'))!;
    const adminLogin = await authentication.authenticate(
      labId, dcMachineId, dcRuntimeId, 'Administrator', adminPassword
    );
    if (!adminLogin.ok) throw new Error(JSON.stringify(adminLogin));

    const unconstrainedSpn = 'HTTP/unconstrained.corp.example.test';
    const createdSvc = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'user',
      rdnValue: 'svc-unconstrained',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'svc-unconstrained' }],
        servicePrincipalName: [{ type: 'string', value: unconstrainedSpn }],
        // NORMAL_ACCOUNT (0x0200) | TRUSTED_FOR_DELEGATION (0x00080000)
        userAccountControl: [{ type: 'integer', value: 0x00080200 }]
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    if (!createdSvc.ok) throw new Error(JSON.stringify(createdSvc));
    await authentication.resetPassword(
      labId, dcMachineId, dcRuntimeId, adminLogin.session.sessionId,
      (createdSvc.result as DirectoryObjectRecord).id, 'Unconstrained-Svc!2026',
      repository.lab.runtimeState.directoryRevision
    );

    // 1. Administrator requests service ticket to unconstrained-delegation service -> OK_AS_DELEGATE (bit 13) set
    const tgt = await new KerberosAsClient(kdc, () => fixedNow).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: 'Administrator', password: adminPassword
    });
    if (!tgt.ok) throw new Error(tgt.error.message);
    const svcTicket = await new KerberosTgsClient(kdc, () => fixedNow + 1000).requestServiceTicket({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', tgt: tgt.result, servicePrincipalName: unconstrainedSpn
    });
    expect(svcTicket.ok).toBe(true);
    if (!svcTicket.ok) throw new Error(svcTicket.error.message);
    // Bit 13 (ok-as-delegate): byte 1, bit (7 - 5) = 2 => 0x04
    expect((svcTicket.result.flags[1] & (1 << (7 - (13 % 8)))) !== 0).toBe(true);

    // 2. Administrator requests a FORWARDED TGT (kdcOptions bit 2) for krbtgt/<REALM>
    const fwdBody = {
      kdcOptions: kerberosFlags(1, 2),
      cname: { nameType: 1, nameString: ['Administrator'] },
      realm,
      sname: { nameType: 2, nameString: ['krbtgt', realm] },
      till: new Date(fixedNow + 60 * 60 * 1000),
      nonce: 0x55667788,
      etypes: [18, 17]
    };
    const fwdCksum = await kerberosAesChecksum(tgt.result.sessionKey.value, 6, encodeKdcReqBody(fwdBody));
    const fwdAuth = encodeAuthenticator({
      crealm: realm,
      cname: { nameType: 1, nameString: ['Administrator'] },
      checksum: { type: 16, value: fwdCksum },
      cusec: 101,
      ctime: new Date(fixedNow + 2000)
    });
    const fwdAuthCipher = await kerberosAesEncrypt(tgt.result.sessionKey.value, 7, fwdAuth);
    const fwdReq = encodeTgsReq({
      padata: [{ type: 1, value: encodeApReq({ apOptions: new Uint8Array(4), ticket: tgt.result.ticket, authenticator: { etype: 18, cipher: fwdAuthCipher } }) }],
      body: fwdBody
    });
    const fwdRes = await kdc.exchangeTgs(labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', fwdReq);
    expect(fwdRes.ok).toBe(true);
    if (!fwdRes.ok) throw new Error(fwdRes.error.message);
    expect(decodeSingleDerElement(fwdRes.result.response).tag).toBe(0x6d);
    const fwdRep = decodeTgsRep(fwdRes.result.response);
    const fwdEncPart = decodeEncTgsRepPart(await kerberosAesDecrypt(tgt.result.sessionKey.value, 8, fwdRep.encryptedPart.cipher));
    // Bit 2 (forwarded) must be set
    expect((fwdEncPart.flags[0] & (1 << (7 - 2))) !== 0).toBe(true);

    // 3. Account with UAC_NOT_DELEGATED (0x00100000) does NOT get OK_AS_DELEGATE or a forwardable TGT
    const createdSensitive = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'user',
      rdnValue: 'sensitive-admin',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'sensitive-admin' }],
        userAccountControl: [{ type: 'integer', value: 0x00100200 }]
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    if (!createdSensitive.ok) throw new Error(JSON.stringify(createdSensitive));
    const resetSensitive = await authentication.resetPassword(
      labId, dcMachineId, dcRuntimeId, adminLogin.session.sessionId,
      (createdSensitive.result as DirectoryObjectRecord).id, 'Protected-User!2026',
      repository.lab.runtimeState.directoryRevision
    );
    expect(resetSensitive.ok).toBe(true);
    const sensitiveTgt = await new KerberosAsClient(kdc, () => fixedNow + 3000).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: 'sensitive-admin', password: 'Protected-User!2026'
    });
    if (!sensitiveTgt.ok) throw new Error(sensitiveTgt.error.message);
    // Forwardable bit 1 must be unset for NOT_DELEGATED account
    expect((sensitiveTgt.result.flags[0] & (1 << (7 - 1))) === 0).toBe(true);
    const sensitiveSvcTicket = await new KerberosTgsClient(kdc, () => fixedNow + 4000).requestServiceTicket({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', tgt: sensitiveTgt.result, servicePrincipalName: unconstrainedSpn
    });
    expect(sensitiveSvcTicket.ok).toBe(true);
    if (sensitiveSvcTicket.ok) {
      expect((sensitiveSvcTicket.result.flags[1] & (1 << (7 - (13 % 8)))) === 0).toBe(true);
      sensitiveSvcTicket.result.sessionKey.value.fill(0);
    }
    tgt.result.sessionKey.value.fill(0);
    svcTicket.result.sessionKey.value.fill(0);
    fwdEncPart.key.value.fill(0);
    sensitiveTgt.result.sessionKey.value.fill(0);
  });

  it('supports S4U2Self and S4U2Proxy constrained delegation and enforces protocol transition and msDS-AllowedToDelegateTo', async () => {
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const users = Object.values(replica.objects)
      .find(item => item.rdnValue === 'Users' && item.objectClasses.includes('container'))!;
    const adminLogin = await authentication.authenticate(
      labId, dcMachineId, dcRuntimeId, 'Administrator', adminPassword
    );
    if (!adminLogin.ok) throw new Error(JSON.stringify(adminLogin));

    const webSpn = 'HTTP/webapp.corp.example.test';
    const targetSpn = 'cifs/files.corp.example.test';
    const otherSpn = 'ldap/other.corp.example.test';

    // Target backend service (cifs/files.corp.example.test)
    const createdBackend = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'user',
      rdnValue: 'svc-files',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'svc-files' }],
        servicePrincipalName: [{ type: 'string', value: targetSpn }]
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    if (!createdBackend.ok) throw new Error(JSON.stringify(createdBackend));
    const backendObj = createdBackend.result as DirectoryObjectRecord;
    await authentication.resetPassword(
      labId, dcMachineId, dcRuntimeId, adminLogin.session.sessionId,
      backendObj.id, 'Backend-Files!2026', repository.lab.runtimeState.directoryRevision
    );

    // Another backend service NOT in msDS-AllowedToDelegateTo
    const createdOther = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'user',
      rdnValue: 'svc-other',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'svc-other' }],
        servicePrincipalName: [{ type: 'string', value: otherSpn }]
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    if (!createdOther.ok) throw new Error(JSON.stringify(createdOther));
    await authentication.resetPassword(
      labId, dcMachineId, dcRuntimeId, adminLogin.session.sessionId,
      (createdOther.result as DirectoryObjectRecord).id, 'Other-Service!2026',
      repository.lab.runtimeState.directoryRevision
    );

    // Middle-tier service with Protocol Transition (UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x01000000)
    // and msDS-AllowedToDelegateTo = [targetSpn]
    const createdWeb = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'user',
      rdnValue: 'svc-webapp',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'svc-webapp' }],
        servicePrincipalName: [{ type: 'string', value: webSpn }],
        userAccountControl: [{ type: 'integer', value: 0x01000200 }],
        'msDS-AllowedToDelegateTo': [{ type: 'string', value: targetSpn }]
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    if (!createdWeb.ok) throw new Error(JSON.stringify(createdWeb));
    await authentication.resetPassword(
      labId, dcMachineId, dcRuntimeId, adminLogin.session.sessionId,
      (createdWeb.result as DirectoryObjectRecord).id, 'WebApp-Service!2026',
      repository.lab.runtimeState.directoryRevision
    );

    // Step 1: svc-webapp obtains its own forwardable TGT
    const webTgt = await new KerberosAsClient(kdc, () => fixedNow).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: 'svc-webapp', password: 'WebApp-Service!2026'
    });
    if (!webTgt.ok) throw new Error(webTgt.error.message);

    // Step 2: S4U2Self — svc-webapp requests a forwardable service ticket for Administrator to itself
    const impUser = { nameType: 1, nameString: ['Administrator'] };
    const s4uCksum = await kerberosAesChecksum(
      webTgt.result.sessionKey.value, 17, paForUserChecksumInput(impUser, realm, 'Kerberos')
    );
    const paForUserBytes = encodePaForUser({
      userName: impUser,
      userRealm: realm,
      cksum: { type: 16, value: s4uCksum },
      authPackage: 'Kerberos'
    });
    const s4uSelfBody = {
      kdcOptions: kerberosFlags(1),
      cname: { nameType: 1, nameString: ['svc-webapp'] },
      realm,
      sname: { nameType: 2, nameString: webSpn.split('/') },
      till: new Date(fixedNow + 60 * 60 * 1000),
      nonce: 0x66778899,
      etypes: [18, 17]
    };
    const s4uSelfBodyCksum = await kerberosAesChecksum(webTgt.result.sessionKey.value, 6, encodeKdcReqBody(s4uSelfBody));
    const s4uSelfAuth = encodeAuthenticator({
      crealm: realm,
      cname: { nameType: 1, nameString: ['svc-webapp'] },
      checksum: { type: 16, value: s4uSelfBodyCksum },
      cusec: 201,
      ctime: new Date(fixedNow + 1000)
    });
    const s4uSelfAuthCipher = await kerberosAesEncrypt(webTgt.result.sessionKey.value, 7, s4uSelfAuth);
    const s4uSelfReq = encodeTgsReq({
      padata: [
        { type: 1, value: encodeApReq({ apOptions: new Uint8Array(4), ticket: webTgt.result.ticket, authenticator: { etype: 18, cipher: s4uSelfAuthCipher } }) },
        { type: 129, value: paForUserBytes }
      ],
      body: s4uSelfBody
    });
    const s4uSelfRes = await kdc.exchangeTgs(labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', s4uSelfReq);
    expect(s4uSelfRes.ok).toBe(true);
    if (!s4uSelfRes.ok) throw new Error(s4uSelfRes.error.message);
    expect(decodeSingleDerElement(s4uSelfRes.result.response).tag).toBe(0x6d);
    const s4uSelfRep = decodeTgsRep(s4uSelfRes.result.response);
    expect(s4uSelfRep.cname.nameString).toEqual(['Administrator']);
    const s4uSelfEnc = decodeEncTgsRepPart(await kerberosAesDecrypt(webTgt.result.sessionKey.value, 8, s4uSelfRep.encryptedPart.cipher));
    // Must be forwardable (bit 1) because UAC_TRUSTED_TO_AUTH_FOR_DELEGATION is set
    expect((s4uSelfEnc.flags[0] & (1 << (7 - 1))) !== 0).toBe(true);

    // Step 3: S4U2Proxy — svc-webapp presents the S4U2Self evidence ticket to get a ticket to cifs/files.corp.example.test
    const s4uProxyBody = {
      kdcOptions: kerberosFlags(1, 14),
      cname: { nameType: 1, nameString: ['svc-webapp'] },
      realm,
      sname: { nameType: 2, nameString: targetSpn.split('/') },
      till: new Date(fixedNow + 60 * 60 * 1000),
      nonce: 0x778899aa,
      etypes: [18, 17],
      additionalTickets: [s4uSelfRep.ticket]
    };
    const s4uProxyBodyCksum = await kerberosAesChecksum(webTgt.result.sessionKey.value, 6, encodeKdcReqBody(s4uProxyBody));
    const s4uProxyAuth = encodeAuthenticator({
      crealm: realm,
      cname: { nameType: 1, nameString: ['svc-webapp'] },
      checksum: { type: 16, value: s4uProxyBodyCksum },
      cusec: 202,
      ctime: new Date(fixedNow + 2000)
    });
    const s4uProxyAuthCipher = await kerberosAesEncrypt(webTgt.result.sessionKey.value, 7, s4uProxyAuth);
    const s4uProxyReq = encodeTgsReq({
      padata: [
        { type: 1, value: encodeApReq({ apOptions: new Uint8Array(4), ticket: webTgt.result.ticket, authenticator: { etype: 18, cipher: s4uProxyAuthCipher } }) }
      ],
      body: s4uProxyBody
    });
    const s4uProxyRes = await kdc.exchangeTgs(labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', s4uProxyReq);
    expect(s4uProxyRes.ok).toBe(true);
    if (!s4uProxyRes.ok) throw new Error(s4uProxyRes.error.message);
    expect(decodeSingleDerElement(s4uProxyRes.result.response).tag).toBe(0x6d);
    const s4uProxyRep = decodeTgsRep(s4uProxyRes.result.response);
    expect(s4uProxyRep.cname.nameString).toEqual(['Administrator']);
    expect(s4uProxyRep.ticket.sname.nameString).toEqual(targetSpn.split('/'));

    // Decrypt the S4U2Proxy ticket with svc-files's key and verify PAC is for Administrator
    const backendKey = await kerberosAesStringToKey('Backend-Files!2026', realm + 'svc-files', 32);
    const proxyTicketPlain = await kerberosAesDecrypt(backendKey, 2, s4uProxyRep.ticket.encryptedPart.cipher);
    const proxyTicketPart = decodeEncTicketPart(proxyTicketPlain);
    expect(proxyTicketPart.cname.nameString).toEqual(['Administrator']);
    const proxyPac = decodePacAuthorizationData(proxyTicketPart.authorizationData || []);
    expect(proxyPac).not.toBeNull();
    const proxyLogon = decodePacLogonInfo(decodePac(proxyPac!).find(b => b.type === PAC_BUFFER_TYPE.LOGON_INFO)!.data);
    expect(proxyLogon.accountName).toBe('Administrator');

    // Step 4: S4U2Proxy to an unauthorized SPN (not in msDS-AllowedToDelegateTo) -> KDC_ERR_BADOPTION (13)
    const deniedProxyBody = {
      ...s4uProxyBody,
      sname: { nameType: 2, nameString: otherSpn.split('/') },
      nonce: 0x778899ab
    };
    const deniedCksum = await kerberosAesChecksum(webTgt.result.sessionKey.value, 6, encodeKdcReqBody(deniedProxyBody));
    const deniedAuth = encodeAuthenticator({
      crealm: realm,
      cname: { nameType: 1, nameString: ['svc-webapp'] },
      checksum: { type: 16, value: deniedCksum },
      cusec: 203,
      ctime: new Date(fixedNow + 3000)
    });
    const deniedAuthCipher = await kerberosAesEncrypt(webTgt.result.sessionKey.value, 7, deniedAuth);
    const deniedReq = encodeTgsReq({
      padata: [
        { type: 1, value: encodeApReq({ apOptions: new Uint8Array(4), ticket: webTgt.result.ticket, authenticator: { etype: 18, cipher: deniedAuthCipher } }) }
      ],
      body: deniedProxyBody
    });
    const deniedRes = await kdc.exchangeTgs(labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', deniedReq);
    expect(deniedRes.ok).toBe(true);
    if (deniedRes.ok) {
      expect(decodeSingleDerElement(deniedRes.result.response).tag).toBe(0x7e);
      expect(decodeKrbError(deniedRes.result.response).errorCode).toBe(13);
    }

    webTgt.result.sessionKey.value.fill(0);
    s4uSelfEnc.key.value.fill(0);
    backendKey.fill(0);
    proxyTicketPlain.fill(0);
    proxyTicketPart.key.value.fill(0);
  });

  it('supports RBCD via msDS-AllowedToActOnBehalfOfOtherIdentity with ACL enforcement and NOT_DELEGATED protection', async () => {
    const domain = Object.values(repository.lab.runtimeState.domains)[0];
    const replica = Object.values(repository.lab.runtimeState.directoryReplicas)
      .find(item => item.partitionId === domain.namingContextPartitionId)!;
    const users = Object.values(replica.objects)
      .find(item => item.rdnValue === 'Users' && item.objectClasses.includes('container'))!;
    const adminLogin = await authentication.authenticate(
      labId, dcMachineId, dcRuntimeId, 'Administrator', adminPassword
    );
    if (!adminLogin.ok) throw new Error(JSON.stringify(adminLogin));

    const frontSpn = 'HTTP/frontend.corp.example.test';
    const targetSpn = 'cifs/rbcd-target.corp.example.test';

    // 1. Frontend service WITHOUT msDS-AllowedToDelegateTo and WITHOUT TRUSTED_TO_AUTH_FOR_DELEGATION
    const createdFront = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'user',
      rdnValue: 'svc-front',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'svc-front' }],
        servicePrincipalName: [{ type: 'string', value: frontSpn }]
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    if (!createdFront.ok) throw new Error(JSON.stringify(createdFront));
    const frontObj = createdFront.result as DirectoryObjectRecord;
    const resetFront = await authentication.resetPassword(
      labId, dcMachineId, dcRuntimeId, adminLogin.session.sessionId,
      frontObj.id, 'Front-Service!2026', repository.lab.runtimeState.directoryRevision
    );
    expect(resetFront.ok).toBe(true);

    // 2. Target account (initially NO RBCD configured)
    const createdTarget = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'user',
      rdnValue: 'svc-rbcd-target',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'svc-rbcd-target' }],
        servicePrincipalName: [{ type: 'string', value: targetSpn }]
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    if (!createdTarget.ok) throw new Error(JSON.stringify(createdTarget));
    const targetObj = createdTarget.result as DirectoryObjectRecord;
    const resetTarget = await authentication.resetPassword(
      labId, dcMachineId, dcRuntimeId, adminLogin.session.sessionId,
      targetObj.id, 'Rbcd-Target!2026', repository.lab.runtimeState.directoryRevision
    );
    expect(resetTarget.ok).toBe(true);

    // 3. Ordinary non-DA operator user to test ACL on msDS-AllowedToActOnBehalfOfOtherIdentity
    const createdOp = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'user',
      rdnValue: 'rbcd-operator',
      attributes: { sAMAccountName: [{ type: 'string', value: 'rbcd-operator' }] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    if (!createdOp.ok) throw new Error(JSON.stringify(createdOp));
    const opObj = createdOp.result as DirectoryObjectRecord;
    const resetOp = await authentication.resetPassword(
      labId, dcMachineId, dcRuntimeId, adminLogin.session.sessionId,
      opObj.id, 'Operator-Pass!2026', repository.lab.runtimeState.directoryRevision
    );
    expect(resetOp.ok).toBe(true);
    const opLogin = await authentication.authenticate(
      labId, dcMachineId, dcRuntimeId, 'rbcd-operator', 'Operator-Pass!2026'
    );
    if (!opLogin.ok) throw new Error(JSON.stringify(opLogin));

    const frontSddl = `O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;${frontObj.objectSid})`;
    const otherSddl = `O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;${opObj.objectSid})`;

    const adminAuthContext = authentication.getContext(adminLogin.session.sessionId, labId, dcMachineId, dcRuntimeId)!;
    const opAuthContext = authentication.getContext(opLogin.session.sessionId, labId, dcMachineId, dcRuntimeId)!;

    // 4. Without write permission on targetObj, non-DA operator CANNOT write msDS-AllowedToActOnBehalfOfOtherIdentity
    const deniedWrite = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.update', {
      objectId: targetObj.id,
      attributes: { 'msDS-AllowedToActOnBehalfOfOtherIdentity': [{ type: 'string', value: frontSddl }] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, undefined, opAuthContext);
    expect(deniedWrite.ok).toBe(false);
    if (!deniedWrite.ok) expect(deniedWrite.error.code).toBe('DIRECTORY_NOT_AUTHORIZED');

    // 5. Frontend gets TGT + non-forwardable S4U2Self evidence ticket for Administrator
    const frontTgt = await new KerberosAsClient(kdc, () => fixedNow).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: 'svc-front', password: 'Front-Service!2026'
    });
    if (!frontTgt.ok) throw new Error(frontTgt.error.message);

    const requestS4uSelf = async (userName: string, offsetMs: number, nonce: number) => {
      const impUser = { nameType: 1, nameString: [userName] };
      const s4uCksum = await kerberosAesChecksum(
        frontTgt.result.sessionKey.value, 17, paForUserChecksumInput(impUser, realm, 'Kerberos')
      );
      const paForUserBytes = encodePaForUser({
        userName: impUser, userRealm: realm,
        cksum: { type: 16, value: s4uCksum }, authPackage: 'Kerberos'
      });
      const body = {
        kdcOptions: kerberosFlags(1),
        cname: { nameType: 1, nameString: ['svc-front'] },
        realm,
        sname: { nameType: 2, nameString: frontSpn.split('/') },
        till: new Date(fixedNow + 60 * 60 * 1000),
        nonce,
        etypes: [18, 17]
      };
      const bodyCksum = await kerberosAesChecksum(frontTgt.result.sessionKey.value, 6, encodeKdcReqBody(body));
      const auth = encodeAuthenticator({
        crealm: realm, cname: { nameType: 1, nameString: ['svc-front'] },
        checksum: { type: 16, value: bodyCksum }, cusec: offsetMs, ctime: new Date(fixedNow + offsetMs)
      });
      const authCipher = await kerberosAesEncrypt(frontTgt.result.sessionKey.value, 7, auth);
      const req = encodeTgsReq({
        padata: [
          { type: 1, value: encodeApReq({ apOptions: new Uint8Array(4), ticket: frontTgt.result.ticket, authenticator: { etype: 18, cipher: authCipher } }) },
          { type: 129, value: paForUserBytes }
        ],
        body
      });
      const res = await kdc.exchangeTgs(labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', req);
      if (!res.ok) throw new Error(res.error.message);
      return decodeTgsRep(res.result.response);
    };

    const requestS4uProxy = async (evidenceTicket: ReturnType<typeof decodeTgsRep>['ticket'], offsetMs: number, nonce: number) => {
      const body = {
        kdcOptions: kerberosFlags(1, 14),
        cname: { nameType: 1, nameString: ['svc-front'] },
        realm,
        sname: { nameType: 2, nameString: targetSpn.split('/') },
        till: new Date(fixedNow + 60 * 60 * 1000),
        nonce,
        etypes: [18, 17],
        additionalTickets: [evidenceTicket]
      };
      const bodyCksum = await kerberosAesChecksum(frontTgt.result.sessionKey.value, 6, encodeKdcReqBody(body));
      const auth = encodeAuthenticator({
        crealm: realm, cname: { nameType: 1, nameString: ['svc-front'] },
        checksum: { type: 16, value: bodyCksum }, cusec: offsetMs, ctime: new Date(fixedNow + offsetMs)
      });
      const authCipher = await kerberosAesEncrypt(frontTgt.result.sessionKey.value, 7, auth);
      const req = encodeTgsReq({
        padata: [
          { type: 1, value: encodeApReq({ apOptions: new Uint8Array(4), ticket: frontTgt.result.ticket, authenticator: { etype: 18, cipher: authCipher } }) }
        ],
        body
      });
      return kdc.exchangeTgs(labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', req);
    };

    const adminEvidence = await requestS4uSelf('Administrator', 1000, 0x88112201);

    // 6. Without RBCD configured -> S4U2Proxy fails with KDC_ERR_BADOPTION (13)
    const noRbcdRes = await requestS4uProxy(adminEvidence.ticket, 2000, 0x88112202);
    expect(noRbcdRes.ok).toBe(true);
    if (noRbcdRes.ok) {
      expect(decodeSingleDerElement(noRbcdRes.result.response).tag).toBe(0x7e);
      expect(decodeKrbError(noRbcdRes.result.response).errorCode).toBe(13);
    }

    // 7. Grant Write Property (0x20) on targetObj to non-DA operator -> operator can now write RBCD!
    const grantWrite = await directory.execute(labId, dcMachineId, dcRuntimeId, 'security-descriptor.ace.add', {
      objectId: targetObj.id,
      section: 'dacl',
      ace: {
        aceType: 'allow',
        trusteeSid: opObj.objectSid!,
        accessMask: 0x00000020,
        inheritanceFlags: [],
        propagationFlags: [],
        inherited: false
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, undefined, adminAuthContext);
    expect(grantWrite.ok).toBe(true);

    // 8. Operator sets RBCD pointing to a DIFFERENT principal SID -> S4U2Proxy fails with KDC_ERR_BADOPTION (13)
    const writeOtherRbcd = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.update', {
      objectId: targetObj.id,
      attributes: { 'msDS-AllowedToActOnBehalfOfOtherIdentity': [{ type: 'string', value: otherSddl }] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, undefined, opAuthContext);
    expect(writeOtherRbcd.ok).toBe(true);

    const wrongPrincipalRes = await requestS4uProxy(adminEvidence.ticket, 3000, 0x88112203);
    expect(wrongPrincipalRes.ok).toBe(true);
    if (wrongPrincipalRes.ok) {
      expect(decodeSingleDerElement(wrongPrincipalRes.result.response).tag).toBe(0x7e);
      expect(decodeKrbError(wrongPrincipalRes.result.response).errorCode).toBe(13);
    }

    // 9. Operator sets RBCD pointing to svc-front -> S4U2Proxy SUCCEEDS even without TRUSTED_TO_AUTH_FOR_DELEGATION!
    const writeFrontRbcd = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.update', {
      objectId: targetObj.id,
      attributes: { 'msDS-AllowedToActOnBehalfOfOtherIdentity': [{ type: 'string', value: frontSddl }] },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    }, undefined, opAuthContext);
    expect(writeFrontRbcd.ok).toBe(true);

    const rbcdSuccessRes = await requestS4uProxy(adminEvidence.ticket, 4000, 0x88112204);
    expect(rbcdSuccessRes.ok).toBe(true);
    if (!rbcdSuccessRes.ok) throw new Error(rbcdSuccessRes.error.message);
    expect(decodeSingleDerElement(rbcdSuccessRes.result.response).tag).toBe(0x6d);
    const rbcdRep = decodeTgsRep(rbcdSuccessRes.result.response);
    expect(rbcdRep.cname.nameString).toEqual(['Administrator']);
    const targetKey = await kerberosAesStringToKey('Rbcd-Target!2026', realm + 'svc-rbcd-target', 32);
    const rbcdTicketPlain = await kerberosAesDecrypt(targetKey, 2, rbcdRep.ticket.encryptedPart.cipher);
    const rbcdTicketPart = decodeEncTicketPart(rbcdTicketPlain);
    expect(rbcdTicketPart.cname.nameString).toEqual(['Administrator']);
    const rbcdPac = decodePacAuthorizationData(rbcdTicketPart.authorizationData || []);
    expect(rbcdPac).not.toBeNull();
    expect(decodePacLogonInfo(decodePac(rbcdPac!).find(b => b.type === PAC_BUFFER_TYPE.LOGON_INFO)!.data).accountName).toBe('Administrator');

    // 10. Sensitive user (UAC_NOT_DELEGATED) is STILL blocked under RBCD
    const createdSens = await directory.execute(labId, dcMachineId, dcRuntimeId, 'object.create', {
      partitionId: domain.namingContextPartitionId,
      parentObjectId: users.id,
      objectClass: 'user',
      rdnValue: 'rbcd-sensitive',
      attributes: {
        sAMAccountName: [{ type: 'string', value: 'rbcd-sensitive' }],
        userAccountControl: [{ type: 'integer', value: 0x00100200 }]
      },
      expectedRevision: repository.lab.runtimeState.directoryRevision
    });
    if (!createdSens.ok) throw new Error(JSON.stringify(createdSens));
    const sensEvidence = await requestS4uSelf('rbcd-sensitive', 5000, 0x88112205);
    const sensProxyRes = await requestS4uProxy(sensEvidence.ticket, 6000, 0x88112206);
    expect(sensProxyRes.ok).toBe(true);
    if (sensProxyRes.ok) {
      expect(decodeSingleDerElement(sensProxyRes.result.response).tag).toBe(0x7e);
      expect(decodeKrbError(sensProxyRes.result.response).errorCode).toBe(13);
    }

    frontTgt.result.sessionKey.value.fill(0);
    targetKey.fill(0);
    rbcdTicketPlain.fill(0);
    rbcdTicketPart.key.value.fill(0);
  });
});
