import type { KerberosTgt } from '../engine/protocol/KerberosAsClient';
import type { KerberosServiceTicket } from '../engine/protocol/KerberosTgsClient';
import type { KerberosTicket } from '../engine/protocol/KerberosWire';

export interface KerberosTicketCacheScope {
  labId: string;
  machineId: string;
  runtimeId: string;
}

export interface KerberosTicketCacheEntry {
  kind: 'TGT' | 'Service';
  clientName: string;
  clientSid: string;
  realm: string;
  serverName: string;
  encryptionType: number;
  sessionKeyType: number;
  keyVersion?: number;
  ticketFlags: string;
  authTime: string;
  startTime: string;
  endTime: string;
  renewTill?: string;
}

export interface KerberosTicketCacheSnapshot {
  principalName: string | null;
  principalSid: string | null;
  realm: string | null;
  tickets: KerberosTicketCacheEntry[];
}

export interface CachedKerberosTgt {
  principalSid: string;
  serverAddress: string;
  tgt: KerberosTgt;
}

interface StoredServiceTicket {
  servicePrincipalName: string;
  ticket: KerberosServiceTicket;
}

interface CacheState {
  scope: KerberosTicketCacheScope;
  principalSid: string;
  serverAddress: string;
  tgt: KerberosTgt;
  serviceTickets: Map<string, StoredServiceTicket>;
}

function cloneTicket(ticket: KerberosTicket): KerberosTicket {
  return {
    realm: ticket.realm,
    sname: { nameType: ticket.sname.nameType, nameString: [...ticket.sname.nameString] },
    encryptedPart: {
      etype: ticket.encryptedPart.etype,
      ...(ticket.encryptedPart.kvno !== undefined ? { kvno: ticket.encryptedPart.kvno } : {}),
      cipher: ticket.encryptedPart.cipher.slice()
    }
  };
}

function cloneTgt(tgt: KerberosTgt): KerberosTgt {
  return {
    realm: tgt.realm,
    clientName: tgt.clientName,
    ticket: cloneTicket(tgt.ticket),
    sessionKey: { etype: tgt.sessionKey.etype, value: tgt.sessionKey.value.slice() },
    flags: tgt.flags.slice(),
    authTime: new Date(tgt.authTime),
    startTime: new Date(tgt.startTime),
    endTime: new Date(tgt.endTime),
    ...(tgt.renewTill ? { renewTill: new Date(tgt.renewTill) } : {})
  };
}

function cloneServiceTicket(ticket: KerberosServiceTicket): KerberosServiceTicket {
  return {
    realm: ticket.realm,
    clientName: ticket.clientName,
    servicePrincipalName: ticket.servicePrincipalName,
    ticket: cloneTicket(ticket.ticket),
    sessionKey: { etype: ticket.sessionKey.etype, value: ticket.sessionKey.value.slice() },
    flags: ticket.flags.slice(),
    authTime: new Date(ticket.authTime),
    startTime: new Date(ticket.startTime),
    endTime: new Date(ticket.endTime),
    ...(ticket.renewTill ? { renewTill: new Date(ticket.renewTill) } : {})
  };
}

function zeroTicket(ticket: KerberosTicket): void {
  ticket.encryptedPart.cipher.fill(0);
}

function zeroTgt(tgt: KerberosTgt): void {
  tgt.sessionKey.value.fill(0);
  tgt.flags.fill(0);
  zeroTicket(tgt.ticket);
}

function zeroServiceTicket(ticket: KerberosServiceTicket): void {
  ticket.sessionKey.value.fill(0);
  ticket.flags.fill(0);
  zeroTicket(ticket.ticket);
}

function flagsHex(flags: Uint8Array): string {
  return '0x' + [...flags].map(value => value.toString(16).padStart(2, '0')).join('');
}

function iso(value: Date): string {
  return value.toISOString();
}

function sameScope(left: KerberosTicketCacheScope, right: KerberosTicketCacheScope): boolean {
  return left.labId === right.labId
    && left.machineId === right.machineId
    && left.runtimeId === right.runtimeId;
}

/**
 * Volatile Host-owned ticket cache. It is intentionally not connected to Lab
 * persistence, IndexedDB, provider snapshots or Runtime messages. One Runtime
 * credential context has one active principal; acquiring a TGT for another
 * principal replaces and zeroes the previous context.
 */
export class KerberosTicketCache {
  private state: CacheState | null = null;

  storeTgt(
    scope: KerberosTicketCacheScope,
    principalSid: string,
    serverAddress: string,
    tgt: KerberosTgt,
    now = Date.now()
  ): KerberosTicketCacheSnapshot {
    if (!scope.labId || !scope.machineId || !scope.runtimeId
      || !/^S-1-(?:[0-9]+-)*[0-9]+$/i.test(principalSid)
      || !serverAddress || !tgt.sessionKey.value.length
      || tgt.endTime.getTime() <= now) {
      throw new Error('Kerberos TGT cache entry is invalid.');
    }
    this.clearState();
    this.state = {
      scope: { ...scope },
      principalSid,
      serverAddress,
      tgt: cloneTgt(tgt),
      serviceTickets: new Map()
    };
    return this.list(scope, now);
  }

  getTgt(scope: KerberosTicketCacheScope, now = Date.now()): CachedKerberosTgt | null {
    const state = this.state;
    if (!state || !sameScope(state.scope, scope)) return null;
    if (state.tgt.endTime.getTime() <= now) {
      this.clearState();
      return null;
    }
    return {
      principalSid: state.principalSid,
      serverAddress: state.serverAddress,
      tgt: cloneTgt(state.tgt)
    };
  }

  storeServiceTicket(
    scope: KerberosTicketCacheScope,
    principalSid: string,
    ticket: KerberosServiceTicket,
    now = Date.now()
  ): boolean {
    const state = this.state;
    if (!state || !sameScope(state.scope, scope)
      || state.principalSid.toUpperCase() !== principalSid.toUpperCase()
      || ticket.realm.toUpperCase() !== state.tgt.realm.toUpperCase()
      || ticket.clientName.toLowerCase() !== state.tgt.clientName.toLowerCase()
      || ticket.endTime.getTime() <= now) return false;
    const key = ticket.servicePrincipalName.toLowerCase();
    const existing = state.serviceTickets.get(key);
    if (existing) zeroServiceTicket(existing.ticket);
    state.serviceTickets.set(key, {
      servicePrincipalName: ticket.servicePrincipalName,
      ticket: cloneServiceTicket(ticket)
    });
    return true;
  }

  getServiceTicket(
    scope: KerberosTicketCacheScope,
    servicePrincipalName: string,
    now = Date.now()
  ): KerberosServiceTicket | null {
    const state = this.state;
    if (!state || !sameScope(state.scope, scope)) return null;
    if (state.tgt.endTime.getTime() <= now) {
      this.clearState();
      return null;
    }
    const key = typeof servicePrincipalName === 'string' ? servicePrincipalName.trim().toLowerCase() : '';
    if (!key) return null;
    const entry = state.serviceTickets.get(key);
    if (!entry) return null;
    if (entry.ticket.endTime.getTime() <= now) {
      zeroServiceTicket(entry.ticket);
      state.serviceTickets.delete(key);
      return null;
    }
    return cloneServiceTicket(entry.ticket);
  }

  list(scope: KerberosTicketCacheScope, now = Date.now()): KerberosTicketCacheSnapshot {
    const state = this.state;
    if (!state || !sameScope(state.scope, scope)) {
      return { principalName: null, principalSid: null, realm: null, tickets: [] };
    }
    if (state.tgt.endTime.getTime() <= now) {
      this.clearState();
      return { principalName: null, principalSid: null, realm: null, tickets: [] };
    }
    for (const [key, value] of state.serviceTickets) {
      if (value.ticket.endTime.getTime() <= now) {
        zeroServiceTicket(value.ticket);
        state.serviceTickets.delete(key);
      }
    }
    const tgt = state.tgt;
    const tickets: KerberosTicketCacheEntry[] = [{
      kind: 'TGT',
      clientName: tgt.clientName,
      clientSid: state.principalSid,
      realm: tgt.realm,
      serverName: tgt.ticket.sname.nameString.join('/'),
      encryptionType: tgt.ticket.encryptedPart.etype,
      sessionKeyType: tgt.sessionKey.etype,
      ...(tgt.ticket.encryptedPart.kvno !== undefined ? { keyVersion: tgt.ticket.encryptedPart.kvno } : {}),
      ticketFlags: flagsHex(tgt.flags),
      authTime: iso(tgt.authTime),
      startTime: iso(tgt.startTime),
      endTime: iso(tgt.endTime),
      ...(tgt.renewTill ? { renewTill: iso(tgt.renewTill) } : {})
    }];
    for (const value of state.serviceTickets.values()) {
      const ticket = value.ticket;
      tickets.push({
        kind: 'Service',
        clientName: ticket.clientName,
        clientSid: state.principalSid,
        realm: ticket.realm,
        serverName: ticket.ticket.sname.nameString.join('/'),
        encryptionType: ticket.ticket.encryptedPart.etype,
        sessionKeyType: ticket.sessionKey.etype,
        ...(ticket.ticket.encryptedPart.kvno !== undefined ? { keyVersion: ticket.ticket.encryptedPart.kvno } : {}),
        ticketFlags: flagsHex(ticket.flags),
        authTime: iso(ticket.authTime),
        startTime: iso(ticket.startTime),
        endTime: iso(ticket.endTime),
        ...(ticket.renewTill ? { renewTill: iso(ticket.renewTill) } : {})
      });
    }
    return {
      principalName: tgt.clientName,
      principalSid: state.principalSid,
      realm: tgt.realm,
      tickets
    };
  }

  purge(scope: KerberosTicketCacheScope): number {
    if (!this.state || !sameScope(this.state.scope, scope)) return 0;
    const count = 1 + this.state.serviceTickets.size;
    this.clearState();
    return count;
  }

  clearAll(): number {
    const count = this.state ? 1 + this.state.serviceTickets.size : 0;
    this.clearState();
    return count;
  }

  private clearState(): void {
    if (!this.state) return;
    zeroTgt(this.state.tgt);
    for (const value of this.state.serviceTickets.values()) zeroServiceTicket(value.ticket);
    this.state.serviceTickets.clear();
    this.state = null;
  }
}
