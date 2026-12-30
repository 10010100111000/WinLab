import { localKerberosController } from '../directory/session-validation';
import { z } from 'zod';
import type { LabRecord } from '../../types';
import type { LabRepository } from '../../storage/LabRepository';
import { KerberosTicketCache, type KerberosTicketCacheScope } from '../../storage/KerberosTicketCache';
import { KerberosAsClient } from './KerberosAsClient';
import { KerberosTgsClient } from './KerberosTgsClient';
import { kerberosAesEncrypt } from './KerberosAesCrypto';
import { encodeApReq, encodeAuthenticator } from './KerberosTgsWire';
import { encodeKerberosGssApReq, encodeSpnegoInitialToken } from './KerberosGssWire';
import type { KerberosKdcEngine } from './KerberosKdcEngine';
import type { CldapDcLocator } from './CldapEngine';

type TicketError = { code: string; message: string; kerberosErrorCode?: number };
type Result<T> = { ok: true; result: T } | { ok: false; error: TicketError };
const fail = (code: string, message: string, kerberosErrorCode?: number): Result<never> => ({
  ok: false,
  error: { code, message, ...(kerberosErrorCode !== undefined ? { kerberosErrorCode } : {}) }
});

function validKinitPrincipal(value: string): boolean {
  if (!value || /\s/.test(value)) return false;
  const slash = value.indexOf('\\');
  const at = value.indexOf('@');
  if (slash >= 0) return at < 0 && slash > 0 && slash < value.length - 1
    && value.indexOf('\\', slash + 1) < 0;
  if (at >= 0) return at > 0 && at < value.length - 1 && value.indexOf('@', at + 1) < 0;
  return true;
}

const KinitRequestSchema = z.object({
  principal: z.string().trim().min(1).max(256).refine(validKinitPrincipal,
    'Use an sAMAccountName, DOMAIN\\user, or UPN in the joined Domain.'),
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

function base64Encode(value: Uint8Array): string {
  let binary = '';
  for (const byte of value) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function randomMicroseconds(cryptoProvider: Crypto): number {
  return cryptoProvider.getRandomValues(new Uint32Array(1))[0] % 1_000_000;
}

function randomSequenceNumber(cryptoProvider: Crypto): number {
  return cryptoProvider.getRandomValues(new Uint32Array(1))[0];
}

export interface KerberosSpnegoClientToken {
  authorization: string;
  servicePrincipalName: string;
  clientName: string;
  endTime: string;
}

export interface KerberosRpcApRequest {
  apReqToken: Uint8Array;
  ticketSessionKey: Uint8Array;
  authenticator: { ctime: Date; cusec: number; sequenceNumber: number };
  servicePrincipalName: string;
  clientName: string;
  endTime: string;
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
    const local = localKerberosController(lab, machineId);
    if (local === null) return fail('KDC_SERVER_UNAVAILABLE', 'The destination is not an active AD DS KDC endpoint.');
    if (!local && (!membership || membership.phase !== 'joined' || membership.secureChannelState !== 'established')) {
      return fail('KRB_CACHE_DOMAIN_MEMBERSHIP_REQUIRED',
        'A joined Machine with an established Secure Channel is required to initialize a Kerberos credential cache.');
    }
    const domain = lab.runtimeState.domains[local?.domainId ?? membership?.domainId ?? ''];
    const dc = local ?? lab.runtimeState.domainControllers[membership?.domainControllerId ?? ''];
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
    const suppliedPrincipal = parsed.data.principal.trim();
    const slashSeparator = suppliedPrincipal.indexOf('\\');
    const upnSeparator = suppliedPrincipal.lastIndexOf('@');
    const isQualifiedSam = slashSeparator > 0;
    const isUpn = !isQualifiedSam && upnSeparator > 0;
    let accountLookup = suppliedPrincipal.toLowerCase();
    if (isQualifiedSam) {
      const prefix = suppliedPrincipal.slice(0, slashSeparator).toLowerCase();
      if (prefix !== domain.netbiosName.toLowerCase() && prefix !== domain.dnsName.toLowerCase()) {
        return fail('KRB_CACHE_PRINCIPAL_NOT_FOUND', 'The supplied account prefix does not match the joined Domain.');
      }
      accountLookup = suppliedPrincipal.slice(slashSeparator + 1).toLowerCase();
    }
    if (isUpn && suppliedPrincipal.slice(upnSeparator + 1).toLowerCase() !== domain.dnsName.toLowerCase()) {
      return fail('KRB_CACHE_PRINCIPAL_NOT_FOUND', 'The supplied UPN does not belong to the joined Domain.');
    }
    const matches = Object.values(replicas[0].objects).filter(object =>
      object.lifecycle === 'live'
      && object.objectClasses.includes('user')
      && !object.objectClasses.includes('computer')
      && (stringAttribute(object, 'sAMAccountName')?.toLowerCase() === accountLookup
        || (isUpn && stringAttribute(object, 'userPrincipalName')?.toLowerCase() === suppliedPrincipal.toLowerCase())));
    if (matches.length !== 1 || !matches[0].objectSid) {
      return fail('KRB_CACHE_PRINCIPAL_NOT_FOUND', 'The requested user account does not exist uniquely in the joined Domain.');
    }
    const account = matches[0];
    const principalSid = account.objectSid;
    const kdcPrincipal = stringAttribute(account, 'sAMAccountName');
    if (!kdcPrincipal) return fail('KRB_CACHE_PRINCIPAL_NOT_FOUND', 'The requested user account has no Kerberos account name.');
    if (!principalSid) return fail('KRB_CACHE_PRINCIPAL_NOT_FOUND', 'The requested user account has no SID.');
    if ((integerAttribute(account, 'userAccountControl') ?? 512) & 0x0002) {
      return fail('KRB_CACHE_PRINCIPAL_DISABLED', 'The requested user account is disabled.');
    }

    let serverAddress: string;
    if (local) {
      const address = Object.values(lab.runtimeState.machineNetworks[machineId]?.interfaces ?? {})
        .filter(nic => nic.adminState === 'up')
        .flatMap(nic => nic.addresses).find(item => item.origin === 'static');
      if (!address) return fail('KDC_SERVER_UNAVAILABLE', 'The local KDC has no active static address.');
      serverAddress = address.address;
    } else {
      const located = await this.locator.locate(labId, machineId, {
        domainDnsName: domain.dnsName,
        expectedDomainGuid: domain.domainGuid,
        service: 'kdc'
      }, correlationId);
      if (!located.ok) return fail(located.error.code, located.error.message);
      if (located.result.selected.domainGuid.toLowerCase() !== domain.domainGuid.toLowerCase()) {
        return fail('KRB_CACHE_KDC_IDENTITY_MISMATCH', 'The selected KDC does not belong to the joined Domain.');
      }
      serverAddress = located.result.selected.address;
    }

    const scope: KerberosTicketCacheScope = { labId, machineId, runtimeId };
    const client = new KerberosAsClient(this.kdc, this.now, this.cryptoProvider);
    const acquired = await client.requestTgt({
      labId,
      callerMachineId: machineId,
      runtimeId,
      serverAddress,
      realm: domain.dnsName,
      principal: kdcPrincipal,
      password: parsed.data.password
    });
    if (!acquired.ok) {
      return fail(acquired.error.code, acquired.error.message, acquired.error.kerberosErrorCode);
    }
    try {
      return {
        ok: true,
        result: this.cache.storeTgt(scope, principalSid, serverAddress, acquired.result, this.now())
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

  /**
   * SSPI-style on-demand service ticket acquisition: Windows does not require
   * a manual `klist get` before gpupdate/SMB/LDAP can authenticate. When the
   * logon TGT is cached but the service ticket is not, run the real TGS
   * exchange against the KDC and cache the result, exactly as the Kerberos
   * SSP does on first use of an SPN. Without a TGT this fails closed with
   * the TGT-required error instead of fabricating a ticket.
   */
  private async ensureServiceTicket(
    labId: string,
    machineId: string,
    runtimeId: string,
    servicePrincipalName: string
  ): Promise<Result<NonNullable<ReturnType<KerberosTicketCache['getServiceTicket']>>>> {
    const scope: KerberosTicketCacheScope = { labId, machineId, runtimeId };
    const cached = this.cache.getServiceTicket(scope, servicePrincipalName, this.now());
    if (cached) return { ok: true, result: cached };
    const acquired = await this.getServiceTicket(labId, machineId, runtimeId, { servicePrincipalName });
    if (!acquired.ok) return acquired;
    const ticket = this.cache.getServiceTicket(scope, servicePrincipalName, this.now());
    if (!ticket) {
      return fail('KRB_CACHE_SERVICE_TICKET_REQUIRED',
        'No valid service ticket is cached for this SPN. Run klist get first.');
    }
    return { ok: true, result: ticket };
  }

  /**
   * Create the one-use Kerberos GSS AP-REQ used by connection-oriented RPC.
   * This differs from the HTTP Negotiate profile: RPC requires mutual
   * authentication and negotiates GSS integrity/confidentiality at bind time.
   */
  async createRpcApRequest(
    labId: string,
    machineId: string,
    runtimeId: string,
    request: unknown
  ): Promise<Result<KerberosRpcApRequest>> {
    const parsed = ServiceTicketRequestSchema.safeParse(request);
    if (!parsed.success) {
      return fail('KRB_CACHE_INVALID_REQUEST', 'A service principal name in service/host form is required.');
    }

    const servicePrincipalName = parsed.data.servicePrincipalName;
    const ensured = await this.ensureServiceTicket(labId, machineId, runtimeId, servicePrincipalName);
    if (!ensured.ok) return ensured;
    const ticket = ensured.result;

    const now = this.now();
    const expectedKeyLength = ticket.sessionKey.etype === 17 ? 16
      : ticket.sessionKey.etype === 18 ? 32 : 0;
    if (ticket.servicePrincipalName.toLowerCase() !== servicePrincipalName.toLowerCase()
      || ticket.endTime.getTime() <= now
      || ticket.startTime.getTime() > now + 5 * 60 * 1000
      || expectedKeyLength === 0
      || ticket.sessionKey.value.length !== expectedKeyLength) {
      clearServiceTicket(ticket);
      return fail('KRB_CACHE_SERVICE_TICKET_INVALID',
        'The cached service ticket is not valid for Kerberos RPC AP-REQ construction.');
    }

    const checksum = new Uint8Array(24);
    const checksumView = new DataView(checksum.buffer, checksum.byteOffset, checksum.byteLength);
    checksumView.setUint32(0, 16, true);
    // RFC 4121 GSS_C_MUTUAL_FLAG | REPLAY_FLAG | SEQUENCE_FLAG |
    // CONF_FLAG | INTEG_FLAG. Delegation and channel bindings are not requested.
    checksumView.setUint32(20, 0x3e, true);
    const ctime = new Date(Math.floor(now / 1000) * 1000);
    const cusec = randomMicroseconds(this.cryptoProvider);
    const sequenceNumber = randomSequenceNumber(this.cryptoProvider);
    let authenticatorPlaintext: Uint8Array | null = null;
    let authenticatorCiphertext: Uint8Array | null = null;
    let apReq: Uint8Array | null = null;
    let apReqToken: Uint8Array | null = null;
    let sessionKeyCopy: Uint8Array | null = null;
    let returned = false;
    try {
      authenticatorPlaintext = encodeAuthenticator({
        crealm: ticket.realm.toUpperCase(),
        cname: { nameType: 1, nameString: [ticket.clientName] },
        checksum: { type: 0x8003, value: checksum },
        cusec,
        ctime,
        sequenceNumber
      });
      authenticatorCiphertext = await kerberosAesEncrypt(
        ticket.sessionKey.value, 11, authenticatorPlaintext, this.cryptoProvider
      );
      apReq = encodeApReq({
        apOptions: Uint8Array.of(0x20, 0, 0, 0),
        ticket: ticket.ticket,
        authenticator: {
          etype: ticket.sessionKey.etype,
          cipher: authenticatorCiphertext
        }
      });
      apReqToken = encodeKerberosGssApReq(apReq);
      sessionKeyCopy = Uint8Array.from(ticket.sessionKey.value);
      const result: KerberosRpcApRequest = {
        apReqToken,
        ticketSessionKey: sessionKeyCopy,
        authenticator: { ctime, cusec, sequenceNumber },
        servicePrincipalName: ticket.servicePrincipalName,
        clientName: ticket.clientName,
        endTime: ticket.endTime.toISOString()
      };
      returned = true;
      return { ok: true, result };
    } catch (cause) {
      return fail('KRB_CACHE_RPC_APREQ_FAILED',
        cause instanceof Error ? cause.message : 'The Host could not construct a Kerberos RPC AP-REQ.');
    } finally {
      checksum.fill(0);
      authenticatorPlaintext?.fill(0);
      authenticatorCiphertext?.fill(0);
      apReq?.fill(0);
      if (!returned) {
        apReqToken?.fill(0);
        sessionKeyCopy?.fill(0);
      }
      clearServiceTicket(ticket);
    }
  }

  async createSpnegoToken(
    labId: string,
    machineId: string,
    runtimeId: string,
    request: unknown
  ): Promise<Result<KerberosSpnegoClientToken>> {
    const parsed = ServiceTicketRequestSchema.safeParse(request);
    if (!parsed.success) return fail('KRB_CACHE_INVALID_REQUEST', 'A service principal name in service/host form is required.');
    const servicePrincipalName = parsed.data.servicePrincipalName;
    const ensured = await this.ensureServiceTicket(labId, machineId, runtimeId, servicePrincipalName);
    if (!ensured.ok) return ensured;
    const ticket = ensured.result;
    if (ticket.servicePrincipalName.toLowerCase() !== servicePrincipalName.toLowerCase()
      || ticket.endTime.getTime() <= this.now()
      || ticket.startTime.getTime() > this.now() + 5 * 60 * 1000
      || ![17, 18].includes(ticket.sessionKey.etype)
      || (ticket.sessionKey.etype === 17 && ticket.sessionKey.value.length !== 16)
      || (ticket.sessionKey.etype === 18 && ticket.sessionKey.value.length !== 32)) {
      clearServiceTicket(ticket);
      return fail('KRB_CACHE_SERVICE_TICKET_INVALID', 'The cached service ticket is not valid for GSS AP-REQ construction.');
    }

    const checksum = new Uint8Array(24);
    const checksumView = new DataView(checksum.buffer);
    checksumView.setUint32(0, 16, true);
    // RFC 4121 GSS_C_REPLAY_FLAG | GSS_C_SEQUENCE_FLAG. This HTTP profile
    // uses no channel bindings, delegation, mutual auth or GSS Wrap/MIC.
    checksumView.setUint32(20, 0x0c, true);
    const requestTime = new Date(Math.floor(this.now() / 1000) * 1000);
    const sequenceNumber = randomSequenceNumber(this.cryptoProvider);
    let authenticatorPlaintext: Uint8Array | null = null;
    let authenticatorCipher: Uint8Array | null = null;
    let apReq: Uint8Array | null = null;
    let spnegoToken: Uint8Array | null = null;
    try {
      authenticatorPlaintext = encodeAuthenticator({
        crealm: ticket.realm.toUpperCase(),
        cname: { nameType: 1, nameString: [ticket.clientName] },
        checksum: { type: 0x8003, value: checksum },
        cusec: randomMicroseconds(this.cryptoProvider),
        ctime: requestTime,
        sequenceNumber
      });
      authenticatorCipher = await kerberosAesEncrypt(
        ticket.sessionKey.value, 11, authenticatorPlaintext, this.cryptoProvider
      );
      if (!authenticatorCipher) {
        return fail('KRB_CACHE_GSS_TOKEN_FAILED', 'The cached service session key could not encrypt a GSS Authenticator.');
      }
      apReq = encodeApReq({
        apOptions: new Uint8Array(4),
        ticket: ticket.ticket,
        authenticator: { etype: ticket.sessionKey.etype, cipher: authenticatorCipher }
      });
      spnegoToken = encodeSpnegoInitialToken(apReq);
      return {
        ok: true,
        result: {
          authorization: 'Negotiate ' + base64Encode(spnegoToken),
          servicePrincipalName: ticket.servicePrincipalName,
          clientName: ticket.clientName,
          endTime: ticket.endTime.toISOString()
        }
      };
    } catch {
      return fail('KRB_CACHE_GSS_TOKEN_FAILED', 'The Host could not construct a Kerberos SPNEGO AP-REQ token.');
    } finally {
      checksum.fill(0);
      authenticatorPlaintext?.fill(0);
      authenticatorCipher?.fill(0);
      apReq?.fill(0);
      spnegoToken?.fill(0);
      clearServiceTicket(ticket);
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
