import { beforeEach, describe, expect, it } from 'vitest';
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
import { KerberosAsClient, type KerberosTgt } from './KerberosAsClient';
import { KerberosTgsClient } from './KerberosTgsClient';
import { kerberosAesChecksum, kerberosAesDecrypt, kerberosAesEncrypt, kerberosAesStringToKey, kerberosComputerSalt } from './KerberosAesCrypto';
import { decodeTgsRep, encodeApReq, encodeAuthenticator, encodeKdcReqBody, encodeTgsReq } from './KerberosTgsWire';
import { decodePac, decodePacAuthorizationData, decodePacClientInfo, decodePacRequestorSid, fileTimeFromDate, PAC_BUFFER_TYPE, verifyPacSignatures, verifyPacTgtSignatures } from './KerberosPac';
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

  it('rejects invalid pre-authentication and replayed timestamps', async () => {
    const wrong = await timestampPadata('Incorrect-KDC-Password!2026');
    const invalid = await kdc.exchangeAs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'udp', asRequest([wrong])
    );
    expect(invalid.ok).toBe(true);
    if (invalid.ok) expect(decodeKrbError(invalid.result.response).errorCode).toBe(24);

    const valid = await timestampPadata(adminPassword, new Date(fixedNow), 654321);
    const request = asRequest([valid], 0x22334455);
    const first = await kdc.exchangeAs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', request
    );
    expect(first.ok).toBe(true);
    if (first.ok) expect(decodeSingleDerElement(first.result.response).tag).toBe(0x6b);
    const replay = await kdc.exchangeAs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'udp', asRequest([valid], 0x22334456 + 1)
    );
    expect(replay.ok).toBe(true);
    if (replay.ok) expect(decodeKrbError(replay.result.response).errorCode).toBe(34);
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

    const alice = await createUserWithPassword('alice', 'Alice-Kerberos-Password!2026');
    const bob = await createUserWithPassword('bob', 'Bob-Kerberos-Password!2026');
    const aliceTgt = await new KerberosAsClient(kdc, () => fixedNow).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: 'alice', password: 'Alice-Kerberos-Password!2026'
    });
    const bobTgt = await new KerberosAsClient(kdc, () => fixedNow).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: 'bob', password: 'Bob-Kerberos-Password!2026'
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
    const oldAccount = await createUserWithPassword('alice', 'Alice-Old-Password!2026');
    const oldTgt = await new KerberosAsClient(kdc, () => fixedNow).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: 'alice', password: 'Alice-Old-Password!2026'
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
      serverAddress: '192.168.10.10', realm, principal: machineName + '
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
      serverAddress: '192.168.10.10', realm, principal: machineName + '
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
    expect(rotatedComputerPart.cname.nameString).toEqual([machineName + '
  });

  it('supports Kerberos TCP framing for AS-REQ and AS-REP', async () => {
    const padata = await timestampPadata(adminPassword, new Date(fixedNow + 2000), 3);
    const result = await kdc.exchangeAs(
      labId, clientMachineId, clientRuntimeId, '192.168.10.10', 'tcp', asRequest([padata], 0x22334457)
    );
    expect(result.ok).toBe(true);
    if (result.ok) expect(decodeSingleDerElement(result.result.response).tag).toBe(0x6b);
  });
});
, password: firstMachinePassword
    });
    expect(beforeJoinTgt.ok).toBe(false);

    repository.lab.runtimeState.machines[clientMachineId].domainMembership!.phase = 'joined';
    repository.lab.runtimeState.machines[clientMachineId].domainMembership!.secureChannelState = 'established';
    const computerTgt = await new KerberosAsClient(kdc, () => fixedNow + 800).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: machineName + '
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
});
, password: firstMachinePassword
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
    const firstComputerKeyReference = await keyVault.referenceById(computerScope, pair.dc.id);
    expect(firstComputerKeyReference).not.toBeNull();
    const computerServicePlaintext = await keyVault.withKeySet(
      computerScope, firstComputerKeyReference!,
      keys => kerberosAesDecrypt(keys.aes256, 2, computerServiceTicket.result.ticket.encryptedPart.cipher)
    );
    expect(computerServicePlaintext).not.toBeNull();
    if (!computerServicePlaintext) throw new Error('The Computer Account service ticket could not be decrypted.');
    const computerServicePart = decodeEncTicketPart(computerServicePlaintext);
    expect(computerServicePart.cname.nameString).toEqual([machineName + '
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
});
]);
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
});
, password: firstMachinePassword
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
      serverAddress: '192.168.10.10', realm, principal: machineName + '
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
});
, password: firstMachinePassword
    });
    expect(beforeJoinTgt.ok).toBe(false);

    repository.lab.runtimeState.machines[clientMachineId].domainMembership!.phase = 'joined';
    repository.lab.runtimeState.machines[clientMachineId].domainMembership!.secureChannelState = 'established';
    const computerTgt = await new KerberosAsClient(kdc, () => fixedNow + 800).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: machineName + '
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
});
, password: firstMachinePassword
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
    const firstComputerKeyReference = await keyVault.referenceById(computerScope, pair.dc.id);
    expect(firstComputerKeyReference).not.toBeNull();
    const computerServicePlaintext = await keyVault.withKeySet(
      computerScope, firstComputerKeyReference!,
      keys => kerberosAesDecrypt(keys.aes256, 2, computerServiceTicket.result.ticket.encryptedPart.cipher)
    );
    expect(computerServicePlaintext).not.toBeNull();
    if (!computerServicePlaintext) throw new Error('The Computer Account service ticket could not be decrypted.');
    const computerServicePart = decodeEncTicketPart(computerServicePlaintext);
    expect(computerServicePart.cname.nameString).toEqual([machineName + '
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
});
]);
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
});
, password: nextMachinePassword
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
});
, password: firstMachinePassword
    });
    expect(beforeJoinTgt.ok).toBe(false);

    repository.lab.runtimeState.machines[clientMachineId].domainMembership!.phase = 'joined';
    repository.lab.runtimeState.machines[clientMachineId].domainMembership!.secureChannelState = 'established';
    const computerTgt = await new KerberosAsClient(kdc, () => fixedNow + 800).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: machineName + '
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
});
, password: firstMachinePassword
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
    const firstComputerKeyReference = await keyVault.referenceById(computerScope, pair.dc.id);
    expect(firstComputerKeyReference).not.toBeNull();
    const computerServicePlaintext = await keyVault.withKeySet(
      computerScope, firstComputerKeyReference!,
      keys => kerberosAesDecrypt(keys.aes256, 2, computerServiceTicket.result.ticket.encryptedPart.cipher)
    );
    expect(computerServicePlaintext).not.toBeNull();
    if (!computerServicePlaintext) throw new Error('The Computer Account service ticket could not be decrypted.');
    const computerServicePart = decodeEncTicketPart(computerServicePlaintext);
    expect(computerServicePart.cname.nameString).toEqual([machineName + '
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
});
]);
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
});
]);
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
});
, password: firstMachinePassword
    });
    expect(beforeJoinTgt.ok).toBe(false);

    repository.lab.runtimeState.machines[clientMachineId].domainMembership!.phase = 'joined';
    repository.lab.runtimeState.machines[clientMachineId].domainMembership!.secureChannelState = 'established';
    const computerTgt = await new KerberosAsClient(kdc, () => fixedNow + 800).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: machineName + '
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
});
, password: firstMachinePassword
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
    const firstComputerKeyReference = await keyVault.referenceById(computerScope, pair.dc.id);
    expect(firstComputerKeyReference).not.toBeNull();
    const computerServicePlaintext = await keyVault.withKeySet(
      computerScope, firstComputerKeyReference!,
      keys => kerberosAesDecrypt(keys.aes256, 2, computerServiceTicket.result.ticket.encryptedPart.cipher)
    );
    expect(computerServicePlaintext).not.toBeNull();
    if (!computerServicePlaintext) throw new Error('The Computer Account service ticket could not be decrypted.');
    const computerServicePart = decodeEncTicketPart(computerServicePlaintext);
    expect(computerServicePart.cname.nameString).toEqual([machineName + '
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
});
]);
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
});
, password: firstMachinePassword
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
      serverAddress: '192.168.10.10', realm, principal: machineName + '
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
});
, password: firstMachinePassword
    });
    expect(beforeJoinTgt.ok).toBe(false);

    repository.lab.runtimeState.machines[clientMachineId].domainMembership!.phase = 'joined';
    repository.lab.runtimeState.machines[clientMachineId].domainMembership!.secureChannelState = 'established';
    const computerTgt = await new KerberosAsClient(kdc, () => fixedNow + 800).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: machineName + '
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
});
, password: firstMachinePassword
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
    const firstComputerKeyReference = await keyVault.referenceById(computerScope, pair.dc.id);
    expect(firstComputerKeyReference).not.toBeNull();
    const computerServicePlaintext = await keyVault.withKeySet(
      computerScope, firstComputerKeyReference!,
      keys => kerberosAesDecrypt(keys.aes256, 2, computerServiceTicket.result.ticket.encryptedPart.cipher)
    );
    expect(computerServicePlaintext).not.toBeNull();
    if (!computerServicePlaintext) throw new Error('The Computer Account service ticket could not be decrypted.');
    const computerServicePart = decodeEncTicketPart(computerServicePlaintext);
    expect(computerServicePart.cname.nameString).toEqual([machineName + '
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
});
]);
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
});
, password: nextMachinePassword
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
});
, password: firstMachinePassword
    });
    expect(beforeJoinTgt.ok).toBe(false);

    repository.lab.runtimeState.machines[clientMachineId].domainMembership!.phase = 'joined';
    repository.lab.runtimeState.machines[clientMachineId].domainMembership!.secureChannelState = 'established';
    const computerTgt = await new KerberosAsClient(kdc, () => fixedNow + 800).requestTgt({
      labId, callerMachineId: clientMachineId, runtimeId: clientRuntimeId,
      serverAddress: '192.168.10.10', realm, principal: machineName + '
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
});
, password: firstMachinePassword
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
    const firstComputerKeyReference = await keyVault.referenceById(computerScope, pair.dc.id);
    expect(firstComputerKeyReference).not.toBeNull();
    const computerServicePlaintext = await keyVault.withKeySet(
      computerScope, firstComputerKeyReference!,
      keys => kerberosAesDecrypt(keys.aes256, 2, computerServiceTicket.result.ticket.encryptedPart.cipher)
    );
    expect(computerServicePlaintext).not.toBeNull();
    if (!computerServicePlaintext) throw new Error('The Computer Account service ticket could not be decrypted.');
    const computerServicePart = decodeEncTicketPart(computerServicePlaintext);
    expect(computerServicePart.cname.nameString).toEqual([machineName + '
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
});
]);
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
});
