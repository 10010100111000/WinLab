import { describe, expect, it } from 'vitest';
import type { LabRecord } from '../../types';
import { createDefaultLab } from '../../storage/LabRepository';
import { LabRecordSchema } from '../../storage/lab-schema';
import { NetworkEngine } from '../network/NetworkEngine';
import { encodeSpnegoInitialToken } from './KerberosGssWire';
import { decodeHttpResponse } from './HttpWire';
import { HttpServiceEngine } from './HttpServiceEngine';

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
const HOST = 'web.corp.example.test';
const SPN = 'HTTP/' + HOST;
const CORRELATION = 'http-test-correlation';

function httpRequest(authorization?: string, host = HOST): Uint8Array {
  return new TextEncoder().encode(
    'GET /__winlab/whoami HTTP/1.1\r\n'
    + 'Host: ' + host + '\r\n'
    + (authorization ? 'Authorization: ' + authorization + '\r\n' : '')
    + 'Connection: close\r\n\r\n'
  );
}

function base64(value: Uint8Array): string {
  let binary = '';
  for (const byte of value) binary += String.fromCharCode(byte);
  return btoa(binary);
}

describe('Host HTTP Negotiate service', () => {
  it('registers a bound HTTP service and returns a network-delivered Negotiate challenge', async () => {
    const repository = new MemoryRepository();
    const network = new NetworkEngine(repository as any);
    const ap = { authenticate: async () => { throw new Error('AP-REQ must not be called without Authorization.'); } };
    const ticketCache = { createSpnegoToken: async () => ({ ok: false, error: { code: 'NO_TICKET', message: 'No ticket.' } }) };
    const engine = new HttpServiceEngine(repository as any, network, ap as any, ticketCache as any);

    const installed = await engine.syncService(LAB_ID, SERVER_ID, {
      installed: true, status: 'running', servicePrincipalNames: [SPN, SPN.toLowerCase()]
    }, CORRELATION);
    expect(installed).toMatchObject({
      ok: true,
      result: {
        installed: true, serviceInstanceId: 'http-server-01',
        status: 'running', servicePrincipalNames: [SPN.toLowerCase()]
      }
    });

    const requestPayload = httpRequest();
    const result = await engine.request(LAB_ID, CLIENT_ID, {
      serverAddress: SERVER_ADDRESS, requestPayload
    }, CORRELATION);
    expect(result.ok).toBe(true);
    if (!result.ok) throw new Error(result.error.code + ': ' + result.error.message);
    expect(result.result).toMatchObject({
      serverAddress: SERVER_ADDRESS,
      serverMachineId: SERVER_ID,
      status: 401,
      authenticated: false
    });
    const response = decodeHttpResponse(result.result.responsePayload);
    expect(response.status).toBe(401);
    expect(response.headers['www-authenticate']).toBe('Negotiate');
    expect(repository.lab.runtimeState.networkEvents.map(event => event.type))
      .toContain('network.tcp.pdu.delivered');
    expect(repository.lab.runtimeState.serviceEvents.map(event => event.type))
      .toContain('protocol.http.request.completed');
  });

  it('validates the configured Host SPN before attempting Kerberos authentication', async () => {
    const repository = new MemoryRepository();
    const network = new NetworkEngine(repository as any);
    let apCalls = 0;
    const ap = { authenticate: async () => { apCalls += 1; throw new Error('Unexpected AP verification.'); } };
    const ticketCache = { createSpnegoToken: async () => ({ ok: false, error: { code: 'NO_TICKET', message: 'No ticket.' } }) };
    const engine = new HttpServiceEngine(repository as any, network, ap as any, ticketCache as any);
    await engine.syncService(LAB_ID, SERVER_ID, {
      installed: true, status: 'running', servicePrincipalNames: [SPN]
    });

    const result = await engine.request(LAB_ID, CLIENT_ID, {
      serverAddress: SERVER_ADDRESS, requestPayload: httpRequest(undefined, 'other.corp.example.test')
    });
    expect(result.ok).toBe(true);
    if (!result.ok) throw new Error(result.error.code + ': ' + result.error.message);
    expect(result.result.status).toBe(421);
    expect(decodeHttpResponse(result.result.responsePayload).status).toBe(421);
    expect(apCalls).toBe(0);
  });

  it('passes only the SPNEGO Kerberos AP-REQ to the Host verifier and returns the authenticated PAC identity', async () => {
    const repository = new MemoryRepository();
    const network = new NetworkEngine(repository as any);
    const apReq = Uint8Array.of(0x6e, 0x00);
    let receivedApReq: Uint8Array | null = null;
    const ap = {
      authenticate: async (labId: string, machineId: string, spn: string, payload: Uint8Array) => {
        receivedApReq = payload.slice();
        expect(labId).toBe(LAB_ID);
        expect(machineId).toBe(SERVER_ID);
        expect(spn).toBe(SPN.toLowerCase());
        return {
          ok: true,
          result: {
            authenticated: true,
            serviceMachineId: SERVER_ID,
            servicePrincipalName: SPN.toLowerCase(),
            clientName: 'alice',
            clientSid: 'S-1-5-21-111-222-333-1101',
            realm: 'corp.example.test',
            groupSids: ['S-1-5-21-111-222-333-513'],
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
    const ticketCache = { createSpnegoToken: async () => ({ ok: false, error: { code: 'NO_TICKET', message: 'No ticket.' } }) };
    const engine = new HttpServiceEngine(repository as any, network, ap as any, ticketCache as any);
    await engine.syncService(LAB_ID, SERVER_ID, {
      installed: true, status: 'running', servicePrincipalNames: [SPN]
    });

    const spnego = encodeSpnegoInitialToken(apReq);
    const result = await engine.request(LAB_ID, CLIENT_ID, {
      serverAddress: SERVER_ADDRESS,
      requestPayload: httpRequest('Negotiate ' + base64(spnego))
    });
    expect(result.ok).toBe(true);
    if (!result.ok) throw new Error(result.error.code + ': ' + result.error.message);
    expect(result.result).toMatchObject({
      status: 200, authenticated: true,
      principalSid: 'S-1-5-21-111-222-333-1101',
      servicePrincipalName: SPN.toLowerCase()
    });
    const body = JSON.parse(new TextDecoder().decode(decodeHttpResponse(result.result.responsePayload).body));
    expect(body).toMatchObject({
      authenticated: true,
      principalName: 'alice',
      principalSid: 'S-1-5-21-111-222-333-1101',
      groupSids: ['S-1-5-21-111-222-333-513']
    });
    expect(receivedApReq).toEqual(apReq);
    expect(JSON.stringify(result.result)).not.toContain('sessionKey');
    spnego.fill(0);
    apReq.fill(0);
  });

  it('removes the Host listener when the IIS role is uninstalled', async () => {
    const repository = new MemoryRepository();
    const network = new NetworkEngine(repository as any);
    const ap = { authenticate: async () => ({ ok: false, error: { code: 'DENIED', message: 'Denied.' } }) };
    const ticketCache = { createSpnegoToken: async () => ({ ok: false, error: { code: 'NO_TICKET', message: 'No ticket.' } }) };
    const engine = new HttpServiceEngine(repository as any, network, ap as any, ticketCache as any);
    await engine.syncService(LAB_ID, SERVER_ID, {
      installed: true, status: 'running', servicePrincipalNames: [SPN]
    });
    const removed = await engine.syncService(LAB_ID, SERVER_ID, {
      installed: false, status: 'stopped', servicePrincipalNames: []
    });
    expect(removed).toMatchObject({ ok: true, result: { installed: false, serviceInstanceId: null } });
    expect(Object.values(repository.lab.runtimeState.services).some(service =>
      service.hostMachineId === SERVER_ID && service.serviceType === 'http')).toBe(false);
  });
});
