import { describe, expect, it } from 'vitest';
import { KerberosTicketCache, type KerberosTicketCacheScope } from './KerberosTicketCache';
import type { KerberosTgt } from '../engine/protocol/KerberosAsClient';
import type { KerberosServiceTicket } from '../engine/protocol/KerberosTgsClient';

const scope: KerberosTicketCacheScope = {
  labId: 'lab-cache',
  machineId: 'member-01',
  runtimeId: 'runtime-member-01'
};
const sid = 'S-1-5-21-111-222-333-1104';
const now = Date.parse('2026-12-13T00:00:00.000Z');

function makeTgt(clientName = 'alice', endTime = now + 60 * 60 * 1000): KerberosTgt {
  return {
    realm: 'CORP.EXAMPLE.TEST',
    clientName,
    ticket: {
      realm: 'CORP.EXAMPLE.TEST',
      sname: { nameType: 2, nameString: ['krbtgt', 'CORP.EXAMPLE.TEST'] },
      encryptedPart: { etype: 18, kvno: 3, cipher: Uint8Array.of(1, 2, 3, 4) }
    },
    sessionKey: { etype: 18, value: new Uint8Array(32).fill(7) },
    flags: Uint8Array.of(0, 0x68, 0, 0),
    authTime: new Date(now),
    startTime: new Date(now),
    endTime: new Date(endTime),
    renewTill: new Date(now + 24 * 60 * 60 * 1000)
  };
}

function makeServiceTicket(spn = 'HOST/member-01.corp.example.test', clientName = 'alice'): KerberosServiceTicket {
  return {
    realm: 'CORP.EXAMPLE.TEST',
    clientName,
    servicePrincipalName: spn,
    ticket: {
      realm: 'CORP.EXAMPLE.TEST',
      sname: { nameType: 2, nameString: spn.split('/') },
      encryptedPart: { etype: 18, kvno: 5, cipher: Uint8Array.of(5, 6, 7, 8) }
    },
    sessionKey: { etype: 18, value: new Uint8Array(32).fill(9) },
    flags: Uint8Array.of(0, 0x40, 0, 0),
    authTime: new Date(now),
    startTime: new Date(now),
    endTime: new Date(now + 30 * 60 * 1000)
  };
}

describe('Kerberos Ticket Cache', () => {
  it('stores a TGT and service ticket but exposes only non-secret metadata', () => {
    const cache = new KerberosTicketCache();
    cache.storeTgt(scope, sid, '192.0.2.10', makeTgt(), now);
    expect(cache.storeServiceTicket(scope, sid, makeServiceTicket(), now)).toBe(true);

    const view = cache.list(scope, now);
    expect(view).toMatchObject({
      principalName: 'alice',
      principalSid: sid,
      realm: 'CORP.EXAMPLE.TEST'
    });
    expect(view.tickets).toHaveLength(2);
    expect(view.tickets[0]).toMatchObject({
      kind: 'TGT',
      serverName: 'krbtgt/CORP.EXAMPLE.TEST',
      encryptionType: 18,
      keyVersion: 3,
      ticketFlags: '0x00680000'
    });
    expect(view.tickets[1]).toMatchObject({
      kind: 'Service',
      serverName: 'HOST/member-01.corp.example.test',
      encryptionType: 18,
      keyVersion: 5
    });
    const serialized = JSON.stringify(view);
    expect(serialized).not.toContain('"sessionKey":');
    expect(serialized).not.toContain('"value":');
    expect(serialized).not.toContain('cipher');
    expect(serialized).not.toContain('ticket.encryptedPart');
    expect(serialized).not.toContain('00000000000000000000000000000000');

    const cached = cache.getTgt(scope, now);
    expect(cached?.serverAddress).toBe('192.0.2.10');
    expect(cached?.tgt.sessionKey.value).toEqual(new Uint8Array(32).fill(7));
    cached?.tgt.sessionKey.value.fill(0);
  });

  it('isolates cache reads and purges by Lab, Machine and Runtime identity', () => {
    const cache = new KerberosTicketCache();
    cache.storeTgt(scope, sid, '192.0.2.10', makeTgt(), now);
    const otherRuntime = { ...scope, runtimeId: 'runtime-member-02' };
    const otherMachine = { ...scope, machineId: 'member-02', runtimeId: 'runtime-member-02' };

    expect(cache.list(otherRuntime, now).tickets).toEqual([]);
    expect(cache.list(otherMachine, now).tickets).toEqual([]);
    expect(cache.purge(otherRuntime)).toBe(0);
    expect(cache.getTgt(otherMachine, now)).toBeNull();
    expect(cache.list(scope, now).tickets).toHaveLength(1);
  });

  it('replaces the prior principal context and removes its service tickets', () => {
    const cache = new KerberosTicketCache();
    cache.storeTgt(scope, sid, '192.0.2.10', makeTgt(), now);
    cache.storeServiceTicket(scope, sid, makeServiceTicket(), now);
    const nextSid = 'S-1-5-21-111-222-333-1105';
    cache.storeTgt(scope, nextSid, '192.0.2.10', makeTgt('bob'), now);

    expect(cache.list(scope, now)).toMatchObject({
      principalName: 'bob',
      principalSid: nextSid,
      tickets: [{ kind: 'TGT', clientName: 'bob' }]
    });
  });

  it('removes expired tickets and purges the whole context when its TGT expires', () => {
    const cache = new KerberosTicketCache();
    cache.storeTgt(scope, sid, '192.0.2.10', makeTgt('alice', now + 1000), now);
    cache.storeServiceTicket(scope, sid, makeServiceTicket(), now);
    expect(cache.list(scope, now + 1001)).toEqual({
      principalName: null, principalSid: null, realm: null, tickets: []
    });
    expect(cache.getTgt(scope, now + 1001)).toBeNull();
  });

  it('purges all credentials on request and reports the number of tickets removed', () => {
    const cache = new KerberosTicketCache();
    cache.storeTgt(scope, sid, '192.0.2.10', makeTgt(), now);
    cache.storeServiceTicket(scope, sid, makeServiceTicket(), now);
    expect(cache.purge(scope)).toBe(2);
    expect(cache.list(scope, now).tickets).toEqual([]);
    expect(cache.clearAll()).toBe(0);
  });

  it('rejects a service ticket from another principal or realm', () => {
    const cache = new KerberosTicketCache();
    cache.storeTgt(scope, sid, '192.0.2.10', makeTgt(), now);
    expect(cache.storeServiceTicket(scope, 'S-1-5-21-111-222-333-1105', makeServiceTicket(), now)).toBe(false);
    expect(cache.storeServiceTicket(scope, sid, {
      ...makeServiceTicket(),
      clientName: 'bob'
    }, now)).toBe(false);
    expect(cache.list(scope, now).tickets).toHaveLength(1);
  });
});
