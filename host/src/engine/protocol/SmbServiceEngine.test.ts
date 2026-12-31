import { TokenAccess, isEnabledGroup, type AccessToken } from '../security/TokenManager';
import { LsassSessionEngine } from '../security/LsassSessionEngine';
import { describe, expect, it } from 'vitest';
import type { LabRecord } from '../../types';
import { createDefaultLab } from '../../storage/LabRepository';
import { LabRecordSchema } from '../../storage/lab-schema';
import { NetworkEngine } from '../network/NetworkEngine';
import { encodeSpnegoInitialToken } from './KerberosGssWire';
import { encodeApReq } from './KerberosTgsWire';
import { decodeSmb2Header, encodeSmb2NegotiateRequest, encodeSmb2SessionSetupRequest, SMB2_STATUS } from './Smb2Wire';
import { SmbServiceEngine } from './SmbServiceEngine';

class MemoryRepository {
  lab: LabRecord;
  constructor() {
    this.lab = createDefaultLab();
    for (const machine of Object.values(this.lab.runtimeState.machines)) {
      machine.powerState = 'running';
      machine.bootState = 'ready';
    }
  }
  async getLab(labId: string) {
    if (labId !== this.lab.metadata.id) throw new Error('Lab not found.');
    return structuredClone(this.lab);
  }
  async mutateLab<T>(labId: string, mutate: (lab: LabRecord) => { value: T; changed: boolean }): Promise<T> {
    if (labId !== this.lab.metadata.id) throw new Error('Lab not found.');
    const draft = structuredClone(this.lab);
    const result = mutate(draft);
    if (result.changed) this.lab = LabRecordSchema.parse(draft);
    return result.value;
  }
}

const LAB_ID = 'ad-lab-default';
const SERVER_ID = 'server-01';
const CLIENT_ID = 'server-02';
const SERVER_ADDRESS = '192.168.10.10';
const HOST = 'files.corp.example.test';
const SPN = 'CIFS/' + HOST;
const CLIENT_SID = 'S-1-5-21-111-222-333-1101';
const GROUP_SID = 'S-1-5-21-111-222-333-512';

function makeApReq(serviceHost = HOST): Uint8Array {
  return encodeApReq({
    apOptions: new Uint8Array(4),
    ticket: {
      realm: 'CORP.EXAMPLE.TEST',
      sname: { nameType: 2, nameString: ['cifs', serviceHost] },
      encryptedPart: { etype: 18, kvno: 1, cipher: Uint8Array.of(1, 2, 3, 4) }
    },
    authenticator: { etype: 18, cipher: Uint8Array.of(5, 6, 7, 8) }
  });
}

function base64(value: Uint8Array): string {
  let binary = '';
  for (const byte of value) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function createEngine(repository: MemoryRepository, apAuthenticate?: (labId: string, machineId: string, spn: string, apReq: Uint8Array) => Promise<any>, apHost = HOST, directoryEngine?: any) {
  const network = new NetworkEngine(repository as any);
  let receivedApReq: Uint8Array | null = null;
  const ap = {
    authenticate: async (labId: string, machineId: string, spn: string, payload: Uint8Array) => {
      receivedApReq = payload.slice();
      if (apAuthenticate) return apAuthenticate(labId, machineId, spn, payload);
      return {
        ok: true,
        result: {
          authenticated: true,
          serviceMachineId: SERVER_ID,
          servicePrincipalName: spn.toLowerCase(),
          clientName: 'alice',
          clientSid: CLIENT_SID,
          realm: 'corp.example.test',
          groupSids: [GROUP_SID],
          extraSids: [],
          ticketEncryptionType: 18,
          sessionKeyType: 18,
          ticketFlags: '0x40000000',
          authTime: '2026-12-14T00:00:00.000Z',
          startTime: '2026-12-14T00:00:00.000Z',
          endTime: '2026-12-14T10:00:00.000Z',
          authenticatorTime: '2026-12-14T00:00:01.000Z',
          authenticatorMicroseconds: 123456,
          mutualAuthentication: false
        }
      };
    }
  };
  const apReq = makeApReq(apHost);
  const spnego = encodeSpnegoInitialToken(apReq);
  const ticketCache = {
    createSpnegoToken: async (_labId: string, _machineId: string, _runtimeId: string, request: any) => {
      expect(request.servicePrincipalName).toBe(SPN);
      return { ok: true, result: { authorization: 'Negotiate ' + base64(spnego) } };
    }
  };
  let now = Date.parse('2026-12-14T00:00:02.000Z');
  const lsass = new LsassSessionEngine(() => now);
  const engine = new SmbServiceEngine(repository as any, network, ap as any, ticketCache as any,
    lsass, () => now, undefined, directoryEngine);
  return { engine, lsass, receivedApReq: () => receivedApReq, apReq, spnego, setNow: (value: number) => { now = value; } };
}

describe('Host SMB2.1 Kerberos Session Setup service', () => {
  it('negotiates SMB 2.1 and authenticates a Kerberos session across Machines', async () => {
    const repository = new MemoryRepository();
    const { engine, receivedApReq, apReq, spnego } = createEngine(repository);
    const installed = await engine.syncService(LAB_ID, SERVER_ID, {
      installed: true, status: 'running', servicePrincipalNames: [SPN, SPN.toLowerCase()]
    });
    expect(installed).toMatchObject({
      ok: true,
      result: {
        installed: true,
        serviceInstanceId: 'smb-server-01',
        status: 'running',
        servicePrincipalNames: [SPN],
        supportedDialects: [0x0210, 0x0202]
      }
    });

    const result = await engine.sessionSetupWithCachedTicket(
      LAB_ID, CLIENT_ID, 'runtime-client-02',
      { serverAddress: SERVER_ADDRESS, host: HOST }
    );
    expect(result.ok).toBe(true);
    if (!result.ok) throw new Error(result.error.code + ': ' + result.error.message);
    expect(result.result).toMatchObject({
      serverAddress: SERVER_ADDRESS,
      serverMachineId: SERVER_ID,
      serviceInstanceId: 'smb-server-01',
      dialect: 0x0210,
      authenticated: true
    });
    expect(result.result.sessionId).toMatch(/^[0-9a-f]{16}$/);
    expect(receivedApReq()).toEqual(apReq);
    const authEvent = repository.lab.runtimeState.serviceEvents.find(event =>
      event.type === 'protocol.smb.session.authenticated');
    expect(authEvent?.payload).toMatchObject({
      principalSid: CLIENT_SID,
      servicePrincipalName: SPN.toLowerCase(),
      groupCount: 1
    });
    expect(repository.lab.runtimeState.services['smb-server-01']).toMatchObject({
      serviceType: 'smb',
      status: 'running',
      runtimeData: { negotiateCount: 1, sessionSetupCount: 1 }
    });
    expect(repository.lab.runtimeState.serviceEvents.map(event => event.type)).toContain('protocol.smb.negotiate.completed');
    expect(repository.lab.runtimeState.serviceEvents.map(event => event.type)).toContain('protocol.smb.session.authenticated');
    expect(JSON.stringify(repository.lab.runtimeState.serviceEvents)).not.toContain('authenticator');
    spnego.fill(0);
    apReq.fill(0);
  });

  it('rejects a CIFS SPN that is not configured on the receiving SMB service', async () => {
    const repository = new MemoryRepository();
    let apCalls = 0;
    const { engine } = createEngine(repository, async () => {
      apCalls += 1;
      return { ok: false, error: { code: 'SHOULD_NOT_BE_CALLED', message: 'Unexpected AP verification.' } };
    }, 'other.corp.example.test');
    await engine.syncService(LAB_ID, SERVER_ID, {
      installed: true, status: 'running', servicePrincipalNames: [SPN]
    });
    const result = await engine.sessionSetupWithCachedTicket(
      LAB_ID, CLIENT_ID, 'runtime-client-02',
      { serverAddress: SERVER_ADDRESS, host: HOST }
    );
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('SMB_SESSION_SETUP_FAILED');
    expect(apCalls).toBe(0);
  });

  it('returns STATUS_NOT_SUPPORTED when no supported SMB2 dialect overlaps', async () => {
    const repository = new MemoryRepository();
    const { engine } = createEngine(repository);
    await engine.syncService(LAB_ID, SERVER_ID, {
      installed: true, status: 'running', servicePrincipalNames: [SPN]
    });
    const { encodeSmb2NegotiateRequest } = await import('./Smb2Wire');
    const requestPayload = encodeSmb2NegotiateRequest({
      messageId: 77n,
      clientGuid: Uint8Array.from({ length: 16 }, (_, index) => index),
      dialects: [0x0300, 0x0302, 0x0311]
    });
    const result = await engine.request(LAB_ID, CLIENT_ID, {
      serverAddress: SERVER_ADDRESS, requestPayload
    });
    expect(result.ok).toBe(true);
    if (!result.ok) throw new Error(result.error.code + ': ' + result.error.message);
    expect(result.result.status).toBe(SMB2_STATUS.NOT_SUPPORTED);
    expect(decodeSmb2Header(result.result.responsePayload, 'server').status).toBe(SMB2_STATUS.NOT_SUPPORTED);
  });

  it('requires NEGOTIATE before SESSION_SETUP and clears state when the service stops', async () => {
    const repository = new MemoryRepository();
    const { engine, spnego } = createEngine(repository);
    await engine.syncService(LAB_ID, SERVER_ID, {
      installed: true, status: 'running', servicePrincipalNames: [SPN]
    });
    const sourcePort = 50001;
    const negotiatePayload = encodeSmb2NegotiateRequest({
      messageId: 4n, clientGuid: Uint8Array.from({ length: 16 }, (_, index) => index + 1)
    });
    const negotiated = await engine.request(LAB_ID, CLIENT_ID, {
      serverAddress: SERVER_ADDRESS, sourcePort, requestPayload: negotiatePayload
    });
    expect(negotiated.ok).toBe(true);
    if (!negotiated.ok) throw new Error(negotiated.error.code + ': ' + negotiated.error.message);
    expect(negotiated.result.status).toBe(SMB2_STATUS.SUCCESS);

    const requestPayload = encodeSmb2SessionSetupRequest({ messageId: 5n, securityBuffer: spnego });
    const wrongFlow = await engine.request(LAB_ID, CLIENT_ID, {
      serverAddress: SERVER_ADDRESS, sourcePort: sourcePort + 1, requestPayload
    });
    expect(wrongFlow.ok).toBe(true);
    if (!wrongFlow.ok) throw new Error(wrongFlow.error.code + ': ' + wrongFlow.error.message);
    expect(wrongFlow.result.status).toBe(SMB2_STATUS.INVALID_PARAMETER);

    const acceptedFlow = await engine.request(LAB_ID, CLIENT_ID, {
      serverAddress: SERVER_ADDRESS, sourcePort, requestPayload
    });
    expect(acceptedFlow.ok).toBe(true);
    if (!acceptedFlow.ok) throw new Error(acceptedFlow.error.code + ': ' + acceptedFlow.error.message);
    expect(acceptedFlow.result.status).toBe(SMB2_STATUS.SUCCESS);
    expect(acceptedFlow.result.authenticated).toBe(true);

    const stopped = await engine.syncService(LAB_ID, SERVER_ID, {
      installed: true, status: 'stopped', servicePrincipalNames: [SPN]
    });
    expect(stopped).toMatchObject({ ok: true, result: { status: 'stopped' } });
    const unavailable = await engine.request(LAB_ID, CLIENT_ID, {
      serverAddress: SERVER_ADDRESS, sourcePort, requestPayload
    });
    expect(unavailable.ok).toBe(false);
    if (!unavailable.ok) expect(unavailable.error.code).toBe('SMB_SERVICE_STOPPED');

    const restarted = await engine.syncService(LAB_ID, SERVER_ID, {
      installed: true, status: 'running', servicePrincipalNames: [SPN]
    });
    expect(restarted).toMatchObject({ ok: true, result: { status: 'running' } });
    const staleNegotiation = await engine.request(LAB_ID, CLIENT_ID, {
      serverAddress: SERVER_ADDRESS, sourcePort, requestPayload
    });
    expect(staleNegotiation.ok).toBe(true);
    if (!staleNegotiation.ok) throw new Error(staleNegotiation.error.code + ': ' + staleNegotiation.error.message);
    expect(staleNegotiation.result.status).toBe(SMB2_STATUS.INVALID_PARAMETER);
    spnego.fill(0);
    requestPayload.fill(0);
  });

  it('keeps authenticated user and group identities isolated per session and expires them with the service ticket', async () => {
    const repository = new MemoryRepository();
    let authenticationCount = 0;
    const { engine, lsass, spnego, setNow } = createEngine(repository, async () => {
      authenticationCount += 1;
      const first = authenticationCount === 1;
      return {
        ok: true,
        result: {
          authenticated: true,
          serviceMachineId: SERVER_ID,
          servicePrincipalName: SPN.toLowerCase(),
          clientName: first ? 'alice' : 'bob',
          clientSid: first ? CLIENT_SID : 'S-1-5-21-111-222-333-1102',
          realm: 'corp.example.test',
          groupSids: first ? [GROUP_SID] : ['S-1-5-21-111-222-333-513'],
          extraSids: [],
          ticketEncryptionType: 18,
          sessionKeyType: 18,
          ticketFlags: '0x40000000',
          authTime: '2026-12-14T00:00:00.000Z',
          startTime: '2026-12-14T00:00:00.000Z',
          endTime: first ? '2026-12-14T00:01:00.000Z' : '2026-12-14T00:02:00.000Z',
          authenticatorTime: '2026-12-14T00:00:01.000Z',
          authenticatorMicroseconds: 123456,
          mutualAuthentication: false
        }
      };
    });
    await engine.syncService(LAB_ID, SERVER_ID, {
      installed: true, status: 'running', servicePrincipalNames: [SPN]
    });

    for (const sourcePort of [50101, 50102]) {
      const negotiate = await engine.request(LAB_ID, CLIENT_ID, {
        serverAddress: SERVER_ADDRESS,
        sourcePort,
        requestPayload: encodeSmb2NegotiateRequest({
          messageId: BigInt(sourcePort),
          clientGuid: Uint8Array.from({ length: 16 }, (_, index) => index + 1)
        })
      });
      expect(negotiate.ok).toBe(true);
      const setup = await engine.request(LAB_ID, CLIENT_ID, {
        serverAddress: SERVER_ADDRESS,
        sourcePort,
        requestPayload: encodeSmb2SessionSetupRequest({
          messageId: BigInt(sourcePort + 1),
          securityBuffer: spnego
        })
      });
      expect(setup.ok).toBe(true);
      if (!setup.ok) throw new Error(setup.error.code + ': ' + setup.error.message);
      expect(setup.result.authenticated).toBe(true);
    }

    const scope = { labId: LAB_ID, machineId: SERVER_ID };
    const readToken = (logonId: string): AccessToken => {
      const session = lsass.getSession(LAB_ID, SERVER_ID, logonId)!;
      const handle = lsass.tokens.openTrusted(scope, session.tokenId, TokenAccess.TOKEN_QUERY);
      try { return lsass.tokens.query(scope, handle); }
      finally { lsass.tokens.close(scope, handle); }
    };
    const sessions = [...(engine as any).sessions.values()];
    expect(sessions).toHaveLength(2);
    expect(new Set(sessions.map((session: any) => session.sessionId.toString())).size).toBe(2);
    expect(sessions.map((session: any) => ({
      clientMachineId: session.clientMachineId,
      serverMachineId: session.serverMachineId,
      clientSid: readToken(session.logonId).userSid,
      groupSids: readToken(session.logonId).groups.filter(group =>
        group.sid.startsWith('S-1-5-21-') && isEnabledGroup(group)).map(group => group.sid)
    }))).toEqual([
      {
        clientMachineId: CLIENT_ID,
        serverMachineId: SERVER_ID,
        clientSid: CLIENT_SID,
        groupSids: [GROUP_SID]
      },
      {
        clientMachineId: CLIENT_ID,
        serverMachineId: SERVER_ID,
        clientSid: 'S-1-5-21-111-222-333-1102',
        groupSids: ['S-1-5-21-111-222-333-513']
      }
    ]);

    const triggerPrune = async (messageId: bigint) => engine.request(LAB_ID, CLIENT_ID, {
      serverAddress: SERVER_ADDRESS,
      sourcePort: 50200,
      requestPayload: encodeSmb2NegotiateRequest({
        messageId,
        clientGuid: new Uint8Array(16)
      })
    });
    setNow(Date.parse('2026-12-14T00:01:00.000Z'));
    await triggerPrune(90n);
    expect([...(engine as any).sessions.values()].map((session: any) => readToken(session.logonId).userSid))
      .toEqual(['S-1-5-21-111-222-333-1102']);

    setNow(Date.parse('2026-12-14T00:02:00.000Z'));
    await triggerPrune(91n);
    expect((engine as any).sessions.size).toBe(0);
    expect(lsass.listSessions(LAB_ID, SERVER_ID).filter(session => session.logonType === 'Network')).toEqual([]);
    spnego.fill(0);
  });

  it('enforces the joined server computer GPO SeNetworkLogonRight against the Kerberos PAC token', async () => {
    const repository = new MemoryRepository();
    const policyEngine = {
      execute: async (_labId: string, _machineId: string, _runtimeId: string, operation: string, args: any) => {
        expect(operation).toBe('gpo.process');
        expect(args).toMatchObject({ targetObjectId: 'computer-01', category: 'computer', domainControllerId: 'dc-01' });
        return { ok: true, result: { resultantSecurityTemplate: [
          { section: 'Privilege Rights', name: 'SeNetworkLogonRight', value: '*S-1-5-32-544' },
          { section: 'Privilege Rights', name: 'SeDenyNetworkLogonRight', value: '*S-1-5-32-546' }
        ] } };
      }
    };
    const { engine } = createEngine(repository, undefined, HOST, policyEngine);
    const lab: any = {
      metadata: { id: LAB_ID },
      runtimeState: {
        machines: {
          [SERVER_ID]: { domainMembership: {
            phase: 'joined', secureChannelState: 'established', domainId: 'domain-01',
            domainControllerId: 'dc-01', computerObjectId: 'computer-01'
          } }
        },
        domains: { 'domain-01': { namingContextPartitionId: 'partition-01' } },
        directoryReplicas: {
          'replica-01': {
            domainControllerId: 'dc-01', partitionId: 'partition-01',
            objects: { 'computer-01': { id: 'computer-01', lifecycle: 'live', objectClasses: ['computer'] } }
          }
        },
        machineCapabilities: { [SERVER_ID]: { runtimeId: 'runtime-server' } }
      }
    };
    const service: any = { hostMachineId: SERVER_ID };
    const identity: any = {
      clientSid: CLIENT_SID, groupSids: [GROUP_SID], extraSids: [], realm: 'CORP.EXAMPLE.TEST'
    };
    const denied = await (engine as any).evaluateNetworkLogonRight(lab, service, identity);
    expect(denied).toEqual({ allowed: false, reason: 'not-allowed' });
    identity.groupSids = ['S-1-5-32-544', GROUP_SID];
    const allowed = await (engine as any).evaluateNetworkLogonRight(lab, service, identity);
    expect(allowed).toEqual({ allowed: true, reason: 'allowed' });
    identity.groupSids = ['S-1-5-32-544', 'S-1-5-32-546'];
    const denyOverridesAllow = await (engine as any).evaluateNetworkLogonRight(lab, service, identity);
    expect(denyOverridesAllow).toEqual({ allowed: false, reason: 'denied' });
  });
});
