import { controllerCifsKeyId, controllerCifsMachine } from './ControllerCifsAccount';
import type { DirectoryObjectRecord, LabRecord } from '../../types';
import type { LabRepository } from '../../storage/LabRepository';
import { KerberosKeyVault, type KerberosKeyReference, type KerberosKeyScope } from '../../storage/KerberosKeyVault';
import { kerberosAesDecrypt, kerberosAesEncrypt } from './KerberosAesCrypto';
import {
  decodePac,
  decodePacAuthorizationData,
  decodePacClientInfo,
  decodePacLogonInfo,
  fileTimeFromDate,
  PAC_BUFFER_TYPE,
  verifyPacForTicket,
  type PacBuffer
} from './KerberosPac';
import {
  decodeEncTicketPart,
  encodeEncTicketPartForPacChecksum
} from './KerberosWire';
import {
  decodeApReq,
  decodeAuthenticator,
  encodeApRep,
  encodeEncApRepPart
} from './KerberosTgsWire';
import { KerberosGssRpcContext } from './KerberosGssRpcContext';

export interface KerberosApAuthentication {
  authenticated: true;
  serviceMachineId: string;
  servicePrincipalName: string;
  clientName: string;
  clientSid: string;
  realm: string;
  groupSids: string[];
  extraSids: string[];
  authorizationGroups?: { sid: string; attributes: number }[];
  primaryGroupSid?: string;
  ticketEncryptionType: number;
  sessionKeyType: number;
  ticketFlags: string;
  authTime: string;
  startTime: string;
  endTime: string;
  authenticatorTime: string;
  authenticatorMicroseconds: number;
  authenticatorSequenceNumber: number;
  gssContextFlags: number;
  mutualAuthentication: boolean;
}

export interface KerberosApError {
  code: string;
  message: string;
  kerberosErrorCode?: number;
}

export type KerberosApResult<T> =
  | { ok: true; result: T }
  | { ok: false; error: KerberosApError };

export interface KerberosApRpcOptions {
  associationId: string;
  contextId: number;
}

export interface KerberosApRpcAccept {
  authentication: KerberosApAuthentication;
  apRep: Uint8Array;
  context: KerberosGssRpcContext;
  expiresAt: number;
}

const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;
const MAX_REPLAY_ENTRIES = 2048;
const MAX_KRBTGT_KEY_GENERATIONS = 16;
const AP_ERROR = {
  badOption: 13,
  badIntegrity: 31,
  ticketExpired: 32,
  ticketNotYetValid: 33,
  repeat: 34,
  notUs: 35,
  badMatch: 36,
  clockSkew: 37,
  modified: 41,
  noKey: 44
} as const;

const replayCaches = new WeakMap<object, Map<string, number>>();

function fail(code: string, message: string, kerberosErrorCode?: number): KerberosApResult<never> {
  return { ok: false, error: { code, message, ...(kerberosErrorCode !== undefined ? { kerberosErrorCode } : {}) } };
}

function stringAttributeValues(object: DirectoryObjectRecord, name: string): string[] {
  const key = Object.keys(object.attributes || {}).find(value => value.toLowerCase() === name.toLowerCase());
  if (!key) return [];
  return object.attributes[key].filter(value => value.type === 'string')
    .map(value => String(value.value));
}

function stringAttribute(object: DirectoryObjectRecord, name: string): string | null {
  return stringAttributeValues(object, name)[0] || null;
}

function servicePrincipalScope(
  labId: string,
  domainId: string,
  realm: string,
  object: DirectoryObjectRecord
): KerberosKeyScope | null {
  if (!object.objectSid) return null;
  const principalName = stringAttribute(object, 'sAMAccountName');
  if (!principalName) return null;
  const kind = object.objectClasses.includes('computer') ? 'computer' : 'user';
  if (kind === 'computer' && !principalName.endsWith('$')) return null;
  return { labId, domainId, principalSid: object.objectSid, principalName, realm, kind };
}

function krbtgtScope(
  labId: string,
  domainId: string,
  realm: string,
  object: DirectoryObjectRecord
): KerberosKeyScope | null {
  if (!object.objectSid) return null;
  return { labId, domainId, principalSid: object.objectSid, principalName: 'krbtgt', realm, kind: 'krbtgt' };
}

function keyForEtype(keys: { aes128: Uint8Array; aes256: Uint8Array }, etype: number): Uint8Array {
  if (etype === 17) return keys.aes128;
  if (etype === 18) return keys.aes256;
  throw new Error('Only Kerberos AES128 and AES256 are supported.');
}

function normalizeSpn(value: string): string | null {
  if (typeof value !== 'string' || value.length > 512) return null;
  const trimmed = value.trim();
  const parts = trimmed.split('/');
  if (parts.length !== 2 || parts.some(part => !part || part.length > 256 || /\\s/.test(part))) return null;
  return parts.join('/').toLowerCase();
}

function samePrincipal(left: { nameType: number; nameString: string[] }, right: { nameType: number; nameString: string[] }): boolean {
  return left.nameType === right.nameType
    && left.nameString.length === right.nameString.length
    && left.nameString.every((value, index) => value.toLowerCase() === right.nameString[index].toLowerCase());
}

function flagsHex(flags: Uint8Array): string {
  return '0x' + [...flags].map(value => value.toString(16).padStart(2, '0')).join('');
}

function gssAuthenticatorFlags(
  checksum: { type: number; value: Uint8Array } | undefined,
  allowedFlags = 0x0c
): number | null {
  if (!checksum || checksum.type !== 0x8003 || checksum.value.length !== 24) return null;
  const view = new DataView(checksum.value.buffer, checksum.value.byteOffset, checksum.value.byteLength);
  if (view.getUint32(0, true) !== 16) return null;
  // This HTTP service profile uses GSS_C_NO_CHANNEL_BINDINGS. Non-zero
  // channel bindings require an independently verified transport binding.
  for (let index = 4; index < 20; index += 1) if (checksum.value[index] !== 0) return null;
  const flags = view.getUint32(20, true);
  // Each caller selects a bounded context profile: HTTP uses replay/sequence
  // detection only, while RPC requires mutual authentication and Wrap privacy.
  if ((flags & ~allowedFlags) !== 0) return null;
  return flags;
}

function isInvalidTicket(flags: Uint8Array): boolean {
  return (flags[0] & (0x80 >>> 7)) !== 0;
}

/**
 * Host-owned RFC 4120 AP-REQ verifier for a protocol service handler.
 *
 * The handler supplies its configured SPN and its own Machine identity. The
 * client cannot choose an arbitrary service account or claim an identity.
 * Ticket keys, session keys and PAC bytes never leave this Host operation.
 */
export class KerberosApEngine {
  private readonly replay: Map<string, number>;

  constructor(
    private readonly repository: LabRepository,
    private readonly keyVault: KerberosKeyVault,
    private readonly now: () => number = () => Date.now(),
    private readonly cryptoProvider: Crypto = globalThis.crypto
  ) {
    const owner = repository as object;
    this.replay = replayCaches.get(owner) || new Map<string, number>();
    replayCaches.set(owner, this.replay);
  }

  async authenticate(
    labId: string,
    serviceMachineId: string,
    expectedServicePrincipalName: string,
    requestPayload: Uint8Array
  ): Promise<KerberosApResult<KerberosApAuthentication>> {
    const result = await this.authenticateInternal(labId, serviceMachineId, expectedServicePrincipalName, requestPayload);
    if (!result.ok) return result;
    if ('context' in result.result) {
      result.result.context.dispose();
      return fail('KRB_AP_PROFILE_MISMATCH', 'The HTTP AP verifier returned an RPC security context.');
    }
    return { ok: true, result: result.result as KerberosApAuthentication };
  }

  async authenticateRpc(
    labId: string,
    serviceMachineId: string,
    expectedServicePrincipalName: string,
    requestPayload: Uint8Array,
    options: KerberosApRpcOptions
  ): Promise<KerberosApResult<KerberosApRpcAccept>> {
    const result = await this.authenticateInternal(
      labId, serviceMachineId, expectedServicePrincipalName, requestPayload, options
    );
    if (!result.ok) return result;
    if (!('context' in result.result)) {
      return fail('KRB_AP_PROFILE_MISMATCH', 'The RPC AP verifier did not establish a mutual Kerberos context.');
    }
    return { ok: true, result: result.result as KerberosApRpcAccept };
  }

  private async authenticateInternal(
    labId: string,
    serviceMachineId: string,
    expectedServicePrincipalName: string,
    requestPayload: Uint8Array,
    rpcOptions?: KerberosApRpcOptions
  ): Promise<KerberosApResult<KerberosApAuthentication | KerberosApRpcAccept>> {
    const expectedSpn = normalizeSpn(expectedServicePrincipalName);
    if (!expectedSpn || !(requestPayload instanceof Uint8Array)
      || requestPayload.length < 1 || requestPayload.length > 65536
      || (rpcOptions !== undefined && (!rpcOptions.associationId || !Number.isInteger(rpcOptions.contextId)
        || rpcOptions.contextId < 0 || rpcOptions.contextId > 0xffffffff))) {
      return fail('KRB_AP_INVALID_REQUEST', 'The service SPN or AP-REQ payload is invalid.');
    }

    let apReq: ReturnType<typeof decodeApReq>;
    try { apReq = decodeApReq(requestPayload); }
    catch { return fail('KRB_AP_MALFORMED', 'The service received a malformed AP-REQ.', AP_ERROR.badIntegrity); }
    if (rpcOptions) {
      if (apReq.apOptions[0] !== 0x20 || apReq.apOptions.slice(1).some(value => value !== 0)) {
        return fail('KRB_AP_UNSUPPORTED_OPTIONS',
          'The RPC AP-REQ must set only the mutual-required APOptions bit.', AP_ERROR.badOption);
      }
    } else if (apReq.apOptions.some(value => value !== 0)) {
      return fail('KRB_AP_UNSUPPORTED_OPTIONS', 'This HTTP AP-REQ profile requires zero APOptions.', AP_ERROR.badOption);
    }
    if (apReq.authenticator.etype !== 17 && apReq.authenticator.etype !== 18) {
      return fail('KRB_AP_UNSUPPORTED_ETYPE', 'The AP-REQ Authenticator must use AES128 or AES256.', AP_ERROR.badIntegrity);
    }

    let lab: LabRecord;
    try { lab = await this.repository.getLab(labId); }
    catch { return fail('KRB_AP_LAB_UNAVAILABLE', 'The Lab state could not be read.'); }

    const serviceMachine = lab.runtimeState.machines[serviceMachineId];
    if (!serviceMachine || serviceMachine.powerState !== 'running' || serviceMachine.bootState !== 'ready') {
      return fail('KRB_AP_SERVICE_UNAVAILABLE', 'The service Machine is not running and ready.');
    }

    const realm = apReq.ticket.realm.toLowerCase();
    const domains = Object.values(lab.runtimeState.domains).filter(domain => domain.dnsName.toLowerCase() === realm);
    if (domains.length !== 1) {
      return fail('KRB_AP_REALM_UNKNOWN', 'The AP-REQ ticket realm is not hosted by a unique Domain.', AP_ERROR.notUs);
    }
    const domain = domains[0];
    if (apReq.ticket.sname.nameType !== 2
      || apReq.ticket.sname.nameString.length !== 2
      || apReq.ticket.sname.nameString.join('/').toLowerCase() !== expectedSpn) {
      return fail('KRB_AP_WRONG_SERVICE', 'The service ticket is not addressed to this service SPN.', AP_ERROR.notUs);
    }

    const replicas = Object.values(lab.runtimeState.directoryReplicas).filter(replica =>
      replica.partitionId === domain.namingContextPartitionId && replica.mode === 'writable');
    if (replicas.length !== 1) {
      return fail('KRB_AP_DIRECTORY_UNAVAILABLE', 'The writable Domain naming context is missing or ambiguous.');
    }
    const replica = replicas[0];
    const serviceMatches = Object.values(replica.objects).filter(object =>
      object.lifecycle === 'live'
      && object.objectClasses.includes('user')
      && stringAttributeValues(object, 'servicePrincipalName').some(value => value.toLowerCase() === expectedSpn));
    if (serviceMatches.length !== 1 || !serviceMatches[0].objectSid) {
      return fail('KRB_AP_SERVICE_PRINCIPAL_UNKNOWN', 'The service SPN does not resolve to one live Directory account.');
    }
    const serviceAccount = serviceMatches[0];
    const serviceAccountSid = serviceAccount.objectSid;
    if (!serviceAccountSid) return fail('KRB_AP_SERVICE_PRINCIPAL_UNKNOWN', 'The service account has no objectSid.');
    const serviceScope = servicePrincipalScope(labId, domain.id, domain.dnsName, serviceAccount);
    if (!serviceScope) return fail('KRB_AP_SERVICE_KEY_UNAVAILABLE', 'The service account has no valid Kerberos key scope.');

    const serviceReferences = (await this.keyVault.listReferences(serviceScope)).slice(-MAX_KRBTGT_KEY_GENERATIONS);
    let currentServiceReferenceId: string | null = null;
    const cifsController = controllerCifsMachine(lab, domain, serviceAccount, expectedSpn);
    if (cifsController) {
      if (cifsController !== serviceMachineId) {
        return fail('KRB_AP_WRONG_SERVICE_HOST', 'The CIFS ticket belongs to another domain controller.', AP_ERROR.notUs);
      }
      currentServiceReferenceId = controllerCifsKeyId(domain, serviceAccount);
    } else if (serviceScope.kind === 'computer') {
      const owners = Object.entries(lab.runtimeState.machines).filter(([, machine]) => {
        const membership = machine.domainMembership;
        return !!membership && membership.computerObjectId === serviceAccount.id && membership.domainId === domain.id;
      });
      if (owners.length !== 1 || owners[0][0] !== serviceMachineId) {
        return fail('KRB_AP_WRONG_SERVICE_HOST', 'A Computer Account service ticket must be accepted by its joined Machine.', AP_ERROR.notUs);
      }
      const membership = owners[0][1].domainMembership;
      const memberReference = membership?.machineTrustRef;
      const dcReference = serviceAccount.machineTrustRef;
      if (!membership || membership.phase !== 'joined' || membership.secureChannelState !== 'established'
        || !membership.domainControllerId
        || !memberReference || memberReference.endpoint !== 'member'
        || !dcReference || dcReference.endpoint !== 'dc'
        || memberReference.pairId !== dcReference.pairId
        || memberReference.generation !== dcReference.generation
        || memberReference.id === dcReference.id
        || memberReference.format !== 'utf16le-machine-password'
        || dcReference.format !== 'utf16le-machine-password') {
        return fail('KRB_AP_SERVICE_KEY_UNAVAILABLE', 'The service Computer Account Secure Channel or machine-trust generation is invalid.');
      }
      const dc = lab.runtimeState.domainControllers[membership.domainControllerId];
      if (!dc || dc.domainId !== domain.id) {
        return fail('KRB_AP_SERVICE_KEY_UNAVAILABLE', 'The service Computer Account has no matching Domain Controller binding.');
      }
      currentServiceReferenceId = dcReference.id;
    } else {
      const credential = serviceAccount.credentialRef;
      if (credential?.purpose !== 'directory-user-password') {
        return fail('KRB_AP_SERVICE_KEY_UNAVAILABLE', 'The service user account has no Directory password key binding.');
      }
      currentServiceReferenceId = credential.id;
    }
    if (!serviceReferences.some(reference => reference.id === currentServiceReferenceId)) {
      return fail('KRB_AP_SERVICE_KEY_UNAVAILABLE', 'The current service account key generation is not present in the Host Key Vault.', AP_ERROR.noKey);
    }
    const serviceReference = serviceReferences.find(reference =>
      reference.kvno === apReq.ticket.encryptedPart.kvno);
    if (!serviceReference || (cifsController && serviceReference.id !== currentServiceReferenceId)
      || serviceReference.kvno !== apReq.ticket.encryptedPart.kvno
      || !serviceReference.etypes.includes(apReq.ticket.encryptedPart.etype as 17 | 18)) {
      return fail('KRB_AP_SERVICE_KEY_UNAVAILABLE', 'The service ticket key version is not available for this SPN.', AP_ERROR.noKey);
    }

    const krbtgtObject = Object.values(replica.objects).find(object =>
      object.lifecycle === 'live'
      && object.objectSid === domain.domainSid + '-502'
      && object.objectClasses.includes('user')
      && !object.objectClasses.includes('computer'));
    const krbtgtKeyScope = krbtgtObject
      ? krbtgtScope(labId, domain.id, domain.dnsName, krbtgtObject)
      : null;
    if (!krbtgtKeyScope) {
      return fail('KRB_AP_KDC_KEY_UNAVAILABLE', 'The Domain krbtgt key scope is unavailable.');
    }
    const krbtgtReferences = (await this.keyVault.listReferences(krbtgtKeyScope))
      .slice(-MAX_KRBTGT_KEY_GENERATIONS).reverse();
    if (!krbtgtReferences.length) {
      return fail('KRB_AP_KDC_KEY_UNAVAILABLE', 'No krbtgt key generation is available.');
    }

    const ticketEtype = apReq.ticket.encryptedPart.etype;
    if (ticketEtype !== 17 && ticketEtype !== 18) {
      return fail('KRB_AP_UNSUPPORTED_ETYPE', 'The service ticket must use AES128 or AES256.', AP_ERROR.badIntegrity);
    }

    let ticketPlaintext: Uint8Array | null = null;
    let ticketPart: ReturnType<typeof decodeEncTicketPart> | null = null;
    let authenticatorPlaintext: Uint8Array | null = null;
    let authenticator: ReturnType<typeof decodeAuthenticator> | null = null;
    let pac: Uint8Array | null = null;
    let pacBuffers: PacBuffer[] = [];
    let ticketChecksumInput: Uint8Array | null = null;
    let acceptorSubkey: Uint8Array | null = null;
    let apRepPlaintext: Uint8Array | null = null;
    let apRepCiphertext: Uint8Array | null = null;
    try {
      try {
        ticketPlaintext = await this.keyVault.withKeySet(serviceScope, serviceReference, keys =>
          kerberosAesDecrypt(keyForEtype(keys, ticketEtype), 2,
            apReq.ticket.encryptedPart.cipher, this.cryptoProvider)
        );
      } catch {
        return fail('KRB_AP_TICKET_MODIFIED', 'The service ticket could not be decrypted with the configured service key.', AP_ERROR.modified);
      }
      if (!ticketPlaintext) {
        return fail('KRB_AP_TICKET_MODIFIED', 'The service ticket could not be decrypted with the configured service key.', AP_ERROR.modified);
      }
      try { ticketPart = decodeEncTicketPart(ticketPlaintext); }
      catch { return fail('KRB_AP_TICKET_MALFORMED', 'The decrypted service ticket is malformed.', AP_ERROR.modified); }
      if (!ticketPart) return fail('KRB_AP_TICKET_MALFORMED', 'The decrypted service ticket is unavailable.', AP_ERROR.modified);

      const now = this.now();
      if (isInvalidTicket(ticketPart.flags)) {
        return fail('KRB_AP_TICKET_INVALID', 'The service ticket is marked invalid.', AP_ERROR.ticketNotYetValid);
      }
      if (ticketPart.starttime.getTime() > now + MAX_CLOCK_SKEW_MS) {
        return fail('KRB_AP_TICKET_NOT_YET_VALID', 'The service ticket is not yet valid.', AP_ERROR.ticketNotYetValid);
      }
      if (ticketPart.endtime.getTime() <= now) {
        return fail('KRB_AP_TICKET_EXPIRED', 'The service ticket has expired.', AP_ERROR.ticketExpired);
      }
      if (ticketPart.authtime.getTime() > now + MAX_CLOCK_SKEW_MS) {
        return fail('KRB_AP_TICKET_INVALID_TIME', 'The service ticket authentication time is in the future.', AP_ERROR.badIntegrity);
      }
      if (ticketPart.crealm.toLowerCase() !== realm
        || ticketPart.cname.nameType !== 1 || ticketPart.cname.nameString.length !== 1
        || !ticketPart.cname.nameString[0]) {
        return fail('KRB_AP_TICKET_CLIENT_INVALID', 'The service ticket client identity is invalid.', AP_ERROR.badIntegrity);
      }
      if ((ticketPart.key.etype !== 17 && ticketPart.key.etype !== 18)
        || (ticketPart.key.etype === 17 && ticketPart.key.value.length !== 16)
        || (ticketPart.key.etype === 18 && ticketPart.key.value.length !== 32)) {
        return fail('KRB_AP_TICKET_SESSION_KEY_INVALID', 'The service ticket session key is invalid.', AP_ERROR.badIntegrity);
      }
      if (apReq.authenticator.etype !== ticketPart.key.etype || apReq.authenticator.kvno !== undefined) {
        return fail('KRB_AP_AUTHENTICATOR_KEY_MISMATCH', 'The AP-REQ Authenticator encryption type does not match the service ticket session key.', AP_ERROR.badIntegrity);
      }

      try {
        authenticatorPlaintext = await kerberosAesDecrypt(ticketPart.key.value, 11,
          apReq.authenticator.cipher, this.cryptoProvider);
        authenticator = decodeAuthenticator(authenticatorPlaintext);
      } catch {
        return fail('KRB_AP_AUTHENTICATOR_MODIFIED', 'The AP-REQ Authenticator could not be decrypted or decoded.', AP_ERROR.modified);
      }
      if (!authenticator) return fail('KRB_AP_AUTHENTICATOR_MALFORMED', 'The AP-REQ Authenticator is unavailable.', AP_ERROR.modified);

      const gssFlags = gssAuthenticatorFlags(authenticator.checksum, rpcOptions ? 0x3e : 0x0c);
      if (gssFlags === null || authenticator.sequenceNumber === undefined || authenticator.subkey
        || (rpcOptions !== undefined && gssFlags !== 0x3e)) {
        return fail('KRB_AP_GSS_AUTHENTICATOR_UNSUPPORTED',
          'The AP-REQ must contain the supported RFC 4121 GSS checksum and sequence number, without a subkey or unsupported context flags.',
          AP_ERROR.badIntegrity);
      }
      if (authenticator.crealm.toLowerCase() !== ticketPart.crealm.toLowerCase()
        || !samePrincipal(authenticator.cname, ticketPart.cname)) {
        return fail('KRB_AP_AUTHENTICATOR_IDENTITY_MISMATCH', 'The AP-REQ Authenticator identity does not match the service ticket.', AP_ERROR.badMatch);
      }
      if (Math.abs(now - authenticator.ctime.getTime()) > MAX_CLOCK_SKEW_MS) {
        return fail('KRB_AP_AUTHENTICATOR_CLOCK_SKEW', 'The AP-REQ Authenticator differs from the service clock by more than five minutes.', AP_ERROR.clockSkew);
      }

      const clientName = ticketPart.cname.nameString[0].toLowerCase();

      pac = decodePacAuthorizationData(ticketPart.authorizationData || []);
      if (!pac) {
        return fail('KRB_AP_PAC_MISSING', 'The service ticket does not contain AD-WIN2K-PAC authorization data.', AP_ERROR.badIntegrity);
      }
      pacBuffers = decodePac(pac);
      const logonInfoBuffer = pacBuffers.find(buffer => buffer.type === PAC_BUFFER_TYPE.LOGON_INFO);
      const clientInfoBuffer = pacBuffers.find(buffer => buffer.type === PAC_BUFFER_TYPE.CLIENT_INFO);
      if (!logonInfoBuffer || !clientInfoBuffer) {
        return fail('KRB_AP_PAC_IDENTITY_MISSING', 'The service-ticket PAC is missing logon or client identity data.', AP_ERROR.badIntegrity);
      }
      const pacLogon = decodePacLogonInfo(logonInfoBuffer.data);
      const pacClient = decodePacClientInfo(clientInfoBuffer.data);
      const userRid = pacLogon.userId;
      const clientSid = pacLogon.domainSid + '-' + userRid;
      if (!Number.isSafeInteger(userRid) || userRid < 1
        || pacLogon.domainSid.toUpperCase() !== domain.domainSid.toUpperCase()
        || pacLogon.accountName.toLowerCase() !== clientName
        || pacClient.accountName.toLowerCase() !== clientName
        || pacClient.clientId !== fileTimeFromDate(ticketPart.authtime)
        || pacLogon.logonTime.getTime() !== ticketPart.authtime.getTime()
        || pacLogon.domainNetbiosName.toLowerCase() !== domain.netbiosName.toLowerCase()
        || (pacLogon.userAccountControl & 0x0002) !== 0
        || !pacLogon.groupIds.some(group => group.relativeId === pacLogon.primaryGroupId)) {
        return fail('KRB_AP_PAC_IDENTITY_MISMATCH', 'The service-ticket PAC identity or logon authorization data does not match the Directory client.', AP_ERROR.badIntegrity);
      }

      ticketChecksumInput = encodeEncTicketPartForPacChecksum(ticketPart);
      let pacValid = false;
      for (const krbtgtReference of krbtgtReferences) {
        const verified = await this.keyVault.withKeySet(krbtgtKeyScope, krbtgtReference, krbtgtKeys =>
          this.keyVault.withKeySet(serviceScope, serviceReference!, serviceKeys =>
            verifyPacForTicket(pac!, clientSid, {
              serviceKey: keyForEtype(serviceKeys, ticketEtype),
              krbtgtKey: krbtgtKeys.aes256
            }, ticketChecksumInput!)
          )
        );
        if (verified === true) { pacValid = true; break; }
      }
      if (!pacValid) {
        return fail('KRB_AP_PAC_SIGNATURE_INVALID', 'The service-ticket PAC signatures or requestor identity are invalid.', AP_ERROR.badIntegrity);
      }

      const replayKey = [
        labId, domain.id, serviceAccountSid, clientSid,
        authenticator.ctime.getTime(), authenticator.cusec, authenticator.sequenceNumber
      ].join(':');
      for (const [key, expiresAt] of this.replay) {
        if (expiresAt <= now) this.replay.delete(key);
      }
      if (this.replay.has(replayKey)) {
        return fail('KRB_AP_AUTHENTICATOR_REPLAY', 'The AP-REQ Authenticator timestamp has already been used by this service.', AP_ERROR.repeat);
      }
      if (this.replay.size >= MAX_REPLAY_ENTRIES) {
        // Never evict a still-valid replay marker: doing so would turn cache
        // pressure into an authentication replay bypass.
        return fail('KRB_AP_REPLAY_CACHE_FULL', 'The Host replay cache is full; service authentication is temporarily unavailable.');
      }
      // Retain the marker until the Authenticator timestamp is outside the
      // accepted skew window, including when the client clock is in the future.
      this.replay.set(replayKey, authenticator.ctime.getTime() + MAX_CLOCK_SKEW_MS + 1);

      const groupSids = groupSidsFromPac(domain.domainSid, pacLogon);
      const authentication: KerberosApAuthentication = {
        authenticated: true,
        serviceMachineId,
        servicePrincipalName: expectedSpn,
        clientName,
        clientSid,
        realm: domain.dnsName,
        groupSids,
        primaryGroupSid: domain.domainSid + '-' + pacLogon.primaryGroupId,
        authorizationGroups: [
          ...pacLogon.groupIds.map(group => ({ sid: domain.domainSid + '-' + group.relativeId, attributes: group.attributes })),
          ...pacLogon.resourceGroupIds.map(group => ({
            sid: (pacLogon.resourceGroupDomainSid || domain.domainSid) + '-' + group.relativeId,
            attributes: (group.attributes | 0x20000000) >>> 0
          })),
          ...pacLogon.extraSids
        ],
        extraSids: pacLogon.extraSids.map(value => value.sid).sort(),
        ticketEncryptionType: ticketEtype,
        sessionKeyType: ticketPart.key.etype,
        ticketFlags: flagsHex(ticketPart.flags),
        authTime: ticketPart.authtime.toISOString(),
        startTime: ticketPart.starttime.toISOString(),
        endTime: ticketPart.endtime.toISOString(),
        authenticatorTime: authenticator.ctime.toISOString(),
        authenticatorMicroseconds: authenticator.cusec,
        authenticatorSequenceNumber: authenticator.sequenceNumber,
        gssContextFlags: gssFlags,
        mutualAuthentication: rpcOptions !== undefined
      };
      if (!rpcOptions) return { ok: true, result: authentication };

      const acceptorSequence = this.cryptoProvider.getRandomValues(new Uint32Array(1))[0];
      acceptorSubkey = this.cryptoProvider.getRandomValues(new Uint8Array(ticketPart.key.value.length));
      apRepPlaintext = encodeEncApRepPart({
        ctime: authenticator.ctime,
        cusec: authenticator.cusec,
        subkey: { etype: ticketPart.key.etype, value: acceptorSubkey },
        sequenceNumber: acceptorSequence
      });
      apRepCiphertext = await kerberosAesEncrypt(ticketPart.key.value, 12, apRepPlaintext, this.cryptoProvider);
      const apRep = encodeApRep({ encryptedPart: { etype: ticketPart.key.etype, cipher: apRepCiphertext } });
      const context = new KerberosGssRpcContext({
        baseKey: acceptorSubkey,
        associationId: rpcOptions.associationId,
        contextId: rpcOptions.contextId,
        role: 'server',
        sendSequence: acceptorSequence,
        receiveSequence: authenticator.sequenceNumber,
        acceptorSubkey: true,
        authenticationService: 0x10,
        cryptoProvider: this.cryptoProvider
      });
      return { ok: true, result: { authentication, apRep, context, expiresAt: ticketPart.endtime.getTime() } };
    } catch {
      return fail('KRB_AP_VERIFICATION_FAILED', 'The Host could not verify the AP-REQ and its authorization data.', AP_ERROR.badIntegrity);
    } finally {
      ticketPlaintext?.fill(0);
      ticketPart?.key.value.fill(0);
      authenticatorPlaintext?.fill(0);
      authenticator?.checksum?.value.fill(0);
      authenticator?.subkey?.value.fill(0);
      pac?.fill(0);
      for (const buffer of pacBuffers) buffer.data.fill(0);
      ticketChecksumInput?.fill(0);
      acceptorSubkey?.fill(0);
      apRepPlaintext?.fill(0);
      apRepCiphertext?.fill(0);
    }
  }

  dispose(): void {
    this.replay.clear();
  }
}

function groupSidsFromPac(domainSid: string, logonInfo: ReturnType<typeof decodePacLogonInfo>): string[] {
  const values = new Set<string>();
  for (const group of logonInfo.groupIds) values.add(domainSid + '-' + group.relativeId);
  const resourceDomainSid = logonInfo.resourceGroupDomainSid || domainSid;
  for (const group of logonInfo.resourceGroupIds) values.add(resourceDomainSid + '-' + group.relativeId);
  for (const sid of logonInfo.extraSids) values.add(sid.sid);
  return [...values].sort((left, right) => left.localeCompare(right));
}
