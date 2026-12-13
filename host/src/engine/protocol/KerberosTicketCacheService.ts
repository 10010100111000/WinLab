import { z } from 'zod';
import type { LabRecord } from '../../types';
import type { LabRepository } from '../../storage/LabRepository';
import { KerberosTicketCache, type KerberosTicketCacheScope } from '../../storage/KerberosTicketCache';
import { KerberosAsClient } from './KerberosAsClient';
import { KerberosTgsClient } from './KerberosTgsClient';
import type { KerberosKdcEngine } from './KerberosKdcEngine';
import type { CldapDcLocator } from './CldapEngine';

type TicketError = { code: string; message: string; kerberosErrorCode?: number };
type Result<T> = { ok: true; result: T } | { ok: false; error: TicketError };
const fail = (code: string, message: string, kerberosErrorCode?: number): Result<never> => ({
  ok: false,
  error: { code, message, ...(kerberosErrorCode !== undefined ? { kerberosErrorCode } : {}) }
});

const KinitRequestSchema = z.object({
  principal: z.string().trim().min(1).max(256).refine(value => !/[\\/@]/.test(value),
    'Use the account sAMAccountName without a domain prefix.'),
  password: z.string().min(1).max(1024)
}).strict();

const ServiceTicketRequestSchema = z.object({
  servicePrincipalName: z.string().trim().min(3).max(512).refine(value => {
    const parts = value.split('/');
    return parts.length === 2 && parts.every(part => part.length > 0 && part.length <= 256);
  }, 'A service principal name in service/host form is required.')
}).strict();

function stringAttribute(object: { attributes: Record<string, Array<{ type: string; value: unknown }>> }, name: string): string | null {
  const key = Object.keys(object.attributes || {}).find(value => value.toLowerCase() === name.toLowerCase());
  const value = key ? object.attributes[key]?.find(item => item.type === 'string')?.value : null;
  return typeof value === 'string' ? value : null;
}

function integerAttribute(object: { attributes: Record<string, Array<{ type: string; value: unknown }>> }, name: string): number | null {
  const key = Object.keys(object.attributes || {}).find(value => value.toLowerCase() === name.toLowerCase());
  const value = key ? object.attributes[key]?.find(item => item.type === 'integer')?.value : null;
  return typeof value === 'number' && Number.isSafeInteger(value) ? value : null;
}

function clearTgt(tgt: { sessionKey: { value: Uint8Array }; flags: Uint8Array; ticket: { encryptedPart: { cipher: Uint8Array } } }): void {
  tgt.sessionKey.value.fill(0);
  tgt.flags.fill(0);
  tgt.ticket.encryptedPart.cipher.fill(0);
}

function clearServiceTicket(ticket: { sessionKey: { value: Uint8Array }; flags: Uint8Array; ticket: { encryptedPart: { cipher: Uint8Array } } }): void {
  ticket.sessionKey.value.fill(0);
  ticket.flags.fill(0);
  ticket.ticket.encryptedPart.cipher.fill(0);
}

/**
 * Coordinates the bounded AS/TGS client drivers with the volatile per-Runtime
 * cache. Passwords and session keys never enter Runtime snapshots or Lab state.
 */
export class KerberosTicketCacheService {
  constructor(
    private readonly repository: LabRepository,
    private readonly locator: Pick<CldapDcLocator, 'locate'>,
    private readonly kdc: KerberosKdcEngine,
    private readonly cache: KerberosTicketCache = new KerberosTicketCache(),
    private readonly now: () => number = () => Date.now(),
    private readonly cryptoProvider: Crypto = globalThis.crypto
  ) {}

  async acquireTgt(
    labId: string,
    machineId: string,
    runtimeId: string,
    request: unknown,
    correlationId: string = this.cryptoProvider.randomUUID()
  ): Promise<Result<unknown>> {
    const parsed = KinitRequestSchema.safeParse(request);
    if (!parsed.success) return fail('KRB_CACHE_INVALID_REQUEST', 'A simple account name and password are required.');
    let lab: LabRecord;
    try { lab = await this.repository.getLab(labId); }
    catch { return fail('KRB_CACHE_LAB_UNAVAILABLE', 'The Lab state could not be read.'); }

    const machine = lab.runtimeState.machines[machineId];
    const facts = lab.runtimeState.machineCapabilities[machineId];
    const membership = machine?.domainMembership;
    if (!machine || machine.powerState !== 'running' || machine.bootState !== 'ready'
      || !facts || facts.runtimeId !== runtimeId) {
      return fail('KRB_CACHE_RUNTIME_NOT_READY', 'The calling Machine Runtime is not active.');
    }
    if (!membership || membership.phase !== 'joined' || membership.secureChannelState !== 'established') {
      return fail('KRB_CACHE_DOMAIN_MEMBERSHIP_REQUIRED',
        'A joined Machine with an established Secure Channel is required to initialize a Kerberos credential cache.');
    }
    const domain = lab.runtimeState.domains[membership.domainId];
    const dc = lab.runtimeState.domainControllers[membership.domainControllerId];
    if (!domain || !dc || dc.domainId !== domain.id || !domain.domainGuid) {
      return fail('KRB_CACHE_DOMAIN_UNAVAILABLE', 'The joined Domain or its Domain Controller is unavailable.');
    }

    const replicas = Object.values(lab.runtimeState.directoryReplicas).filter(replica =>
      replica.domainControllerId === dc.id
      && replica.partitionId === domain.namingContextPartitionId
      && replica.mode === 'writable');
    if (replicas.length !== 1) {
      return fail('KRB_CACHE_DIRECTORY_UNAVAILABLE', 'The writable Domain naming context is missing or ambiguous.');
    }
    const matches = Object.values(replicas[0].objects).filter(object =>
      object.lifecycle === 'live'
      && object.objectClasses.includes('user')
      && !object.objectClasses.includes('computer')
      && stringAttribute(object, 'sAMAccountName')?.toLowerCase() === parsed.data.principal.toLowerCase());
    if (matches.length !== 1 || !matches[0].objectSid) {
      return fail('KRB_CACHE_PRINCIPAL_NOT_FOUND', 'The requested user account does not exist uniquely in the joined Domain.');
    }
    const account = matches[0];
    const principalSid = account.objectSid;
    if (!principalSid) return fail('KRB_CACHE_PRINCIPAL_NOT_FOUND', 'The requested user account has no SID.');
    if ((integerAttribute(account, 'userAccountControl') ?? 512) & 0x0002) {
      return fail('KRB_CACHE_PRINCIPAL_DISABLED', 'The requested user account is disabled.');
    }

    const located = await this.locator.locate(labId, machineId, {
      domainDnsName: domain.dnsName,
      expectedDomainGuid: domain.domainGuid,
      service: 'kdc'
    }, correlationId);
    if (!located.ok) return fail(located.error.code, located.error.message);
    if (located.result.selected.domainGuid.toLowerCase() !== domain.domainGuid.toLowerCase()) {
      return fail('KRB_CACHE_KDC_IDENTITY_MISMATCH', 'The selected KDC does not belong to the joined Domain.');
    }

    const scope: KerberosTicketCacheScope = { labId, machineId, runtimeId };
    const client = new KerberosAsClient(this.kdc, this.now, this.cryptoProvider);
    const acquired = await client.requestTgt({
      labId,
      callerMachineId: machineId,
      runtimeId,
      serverAddress: located.result.selected.address,
      realm: domain.dnsName,
      principal: parsed.data.principal,
      password: parsed.data.password
    });
    if (!acquired.ok) {
      return fail(acquired.error.code, acquired.error.message, acquired.error.kerberosErrorCode);
    }
    try {
      return {
        ok: true,
        result: this.cache.storeTgt(scope, principalSid, located.result.selected.address, acquired.result, this.now())
      };
    } catch {
      return fail('KRB_CACHE_STORE_FAILED', 'The validated TGT could not be stored in the Host credential cache.');
    } finally {
      clearTgt(acquired.result);
    }
  }

  async getServiceTicket(
    labId: string,
    machineId: string,
    runtimeId: string,
    request: unknown
  ): Promise<Result<unknown>> {
    const parsed = ServiceTicketRequestSchema.safeParse(request);
    if (!parsed.success) return fail('KRB_CACHE_INVALID_REQUEST', 'A service principal name in service/host form is required.');
    const scope: KerberosTicketCacheScope = { labId, machineId, runtimeId };
    const cached = this.cache.getTgt(scope, this.now());
    if (!cached) {
      return fail('KRB_CACHE_TGT_REQUIRED', 'No valid Ticket-Granting Ticket is cached. Run kinit first.');
    }
    const client = new KerberosTgsClient(this.kdc, this.now, this.cryptoProvider);
    const acquired = await client.requestServiceTicket({
      labId,
      callerMachineId: machineId,
      runtimeId,
      serverAddress: cached.serverAddress,
      tgt: cached.tgt,
      servicePrincipalName: parsed.data.servicePrincipalName
    });
    clearTgt(cached.tgt);
    if (!acquired.ok) {
      return fail(acquired.error.code, acquired.error.message, acquired.error.kerberosErrorCode);
    }
    try {
      if (!this.cache.storeServiceTicket(scope, cached.principalSid, acquired.result, this.now())) {
        return fail('KRB_CACHE_IDENTITY_CHANGED', 'The Kerberos cache identity changed before the service ticket could be stored.');
      }
      return { ok: true, result: this.cache.list(scope, this.now()) };
    } finally {
      clearServiceTicket(acquired.result);
    }
  }

  list(labId: string, machineId: string, runtimeId: string, request: unknown): Result<unknown> {
    if (!request || typeof request !== 'object' || Array.isArray(request) || Object.keys(request).length !== 0) {
      return fail('KRB_CACHE_INVALID_REQUEST', 'Cache listing does not accept arguments.');
    }
    return {
      ok: true,
      result: this.cache.list({ labId, machineId, runtimeId }, this.now())
    };
  }

  purge(labId: string, machineId: string, runtimeId: string, request: unknown): Result<unknown> {
    if (!request || typeof request !== 'object' || Array.isArray(request) || Object.keys(request).length !== 0) {
      return fail('KRB_CACHE_INVALID_REQUEST', 'Cache purge does not accept arguments.');
    }
    return {
      ok: true,
      result: { purged: this.cache.purge({ labId, machineId, runtimeId }) }
    };
  }

  dispose(): void {
    this.cache.clearAll();
  }
}
