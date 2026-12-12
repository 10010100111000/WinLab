import type { LabRecord, DirectoryObjectRecord, DirectoryReplicaState, DomainState, DomainControllerState } from '../../types';
import type { LabRepository } from '../../storage/LabRepository';
import { buildTokenSids } from '../directory/DirectoryAuthenticationEngine';
import type { NetworkEngine, HostUdpDeliveryPath } from '../network/NetworkEngine';
import { KerberosKeyVault, type KerberosKeyReference, type KerberosKeyScope } from '../../storage/KerberosKeyVault';
import { MachineTrustVault, type MachineTrustScope } from '../../storage/MachineTrustVault';
import {
  kerberosAesDecrypt,
  kerberosAesEncrypt,
  kerberosAesVerifyChecksum
} from './KerberosAesCrypto';
import {
  decodePac,
  decodePacAuthorizationData,
  decodePacClientInfo,
  decodePacRequestorSid,
  encodePacAuthorizationData,
  encodePacClientInfo,
  encodePacLogonInfo,
  encodePacRequestorSid,
  fileTimeFromDate,
  PAC_BUFFER_TYPE,
  signPac,
  signPacTgt,
  verifyPacTgtSignatures,
  type PacBuffer,
  type PacLogonInfo
} from './KerberosPac';
import {
  decodeAsReq,
  decodeEncTicketPart,
  encodeEncTicketPartForPacChecksum,
  decodeEncryptedData,
  decodePaEncTsEnc,
  encodeAsRep,
  encodeEncAsRepPart,
  encodeEncTicketPart,
  encodeEtypeInfo2PaData,
  encodeKrbError,
  encodeMethodData,
  kerberosFlags,
  type KerberosAsReq,
  type KerberosEncTicketPart,
  type KerberosPrincipalName
} from './KerberosWire';
import {
  decodeApReq,
  decodeAuthenticator,
  decodeTgsReq,
  encodeEncTgsRepPart,
  encodeTgsRep,
  encodeKdcReqBody,
  type KerberosTgsReq
} from './KerberosTgsWire';

export type KerberosTransport = 'udp' | 'tcp';
export interface KerberosExchangeResult {
  transport: KerberosTransport;
  serverAddress: string;
  serverMachineId: string;
  response: Uint8Array;
  responsePayloadLength: number;
}

type KdcError = { code: string; message: string; details?: Record<string, unknown> };
type Result<T> = { ok: true; result: T } | { ok: false; error: KdcError };
type KdcTarget = { domain: DomainState; dc: DomainControllerState; replica: DirectoryReplicaState };

const MAX_UDP_PAYLOAD = 512;
const MAX_TCP_PDU = 4280;
const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;
const MAX_TICKET_LIFETIME_MS = 10 * 60 * 60 * 1000;
const MAX_RENEWABLE_LIFETIME_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_REPLAY_ENTRIES = 2048;
const SUPPORTED_ETYPES = [18, 17] as const;
interface KerberosReplayRecord {
  expiresAt: number;
  sourceMachineId: string;
  sourceAddress: string;
  requestDigest: string;
  response: Uint8Array;
}
const replayCaches = new WeakMap<object, Map<string, KerberosReplayRecord>>();
const tgsReplayCaches = new WeakMap<object, Map<string, KerberosReplayRecord>>();
const KDC_ERROR = {
  clientPrincipalUnknown: 6,
  servicePrincipalUnknown: 7,
  neverValid: 11,
  badOption: 13,
  etypeNotSupported: 14,
  clientRevoked: 18,
  preauthFailed: 24,
  preauthRequired: 25,
  principalNotUnique: 8,
  padataTypeNotSupported: 16,
  mustUseUserToUser: 69,
  serviceUnavailable: 29,
  repeat: 34,
  badIntegrity: 31,
  ticketExpired: 32,
  ticketNotYetValid: 33,
  clockSkew: 37,
  responseTooBig: 52,
  wrongRealm: 68
} as const;

function fail(code: string, message: string, details?: Record<string, unknown>): Result<never> {
  return { ok: false, error: { code, message, ...(details ? { details } : {}) } };
}

function stringAttribute(object: DirectoryObjectRecord, name: string): string | null {
  const value = object.attributes[name]?.find(item => item.type === 'string');
  return value?.type === 'string' ? value.value : null;
}

function integerAttribute(object: DirectoryObjectRecord, name: string): number | null {
  const value = object.attributes[name]?.find(item => item.type === 'integer');
  return value?.type === 'integer' ? value.value : null;
}

function stringAttributeValues(object: DirectoryObjectRecord, name: string): string[] {
  return (object.attributes[name] || []).filter((item): item is Extract<typeof item, { type: 'string' }> =>
    item.type === 'string').map(item => item.value);
}

function getKdcTarget(lab: LabRecord, path: HostUdpDeliveryPath, now: number): KdcTarget | null {
  const state = lab.runtimeState;
  const machine = state.machines[path.destinationMachineId];
  const facts = state.machineCapabilities[path.destinationMachineId];
  const nic = state.machineNetworks[path.destinationMachineId]?.interfaces[path.destinationInterfaceId];
  const controllers = Object.values(state.domainControllers).filter(dc => dc.machineId === path.destinationMachineId);
  if (controllers.length !== 1) return null;
  const dc = controllers[0];
  if (machine?.powerState !== 'running' || machine.bootState !== 'ready'
    || nic?.adminState !== 'up' || !nic.addresses.some(address => address.address === path.destinationAddress)
    || dc.promotionState !== 'active' || dc.ntdsServiceState !== 'running'
    || !facts || facts.machineId !== path.destinationMachineId
    || !Number.isFinite(facts.capturedAt) || Math.abs(now - facts.capturedAt) > 5 * 60_000
    || !facts.installedRoles.includes('AD-Domain-Services')
    || facts.windowsServices.NTDS !== 'running' || facts.windowsServices.Kdc !== 'running') return null;
  const domain = state.domains[dc.domainId];
  const forest = domain && state.forests[domain.forestId];
  const root = forest && state.domains[forest.rootDomainId];
  if (!domain || !forest || !root || root.id !== domain.id
    || Object.keys(state.domains).length !== 1 || Object.keys(state.domainControllers).length !== 1) return null;
  const replicas = Object.values(state.directoryReplicas).filter(replica =>
    replica.domainControllerId === dc.id && replica.partitionId === domain.namingContextPartitionId
      && replica.mode === 'writable');
  if (replicas.length !== 1) return null;
  return { domain, dc, replica: replicas[0] };
}

function bitSet(value: Uint8Array, position: number): boolean {
  return position >= 0 && position < value.length * 8
    && (value[Math.floor(position / 8)] & (1 << (7 - (position % 8)))) !== 0;
}

function encodeTcpFrame(message: Uint8Array): Uint8Array {
  requireKdc(message.length > 0 && message.length <= MAX_TCP_PDU - 4, 'Kerberos TCP message exceeds the supported PDU size.');
  const result = new Uint8Array(4 + message.length);
  new DataView(result.buffer).setUint32(0, message.length, false);
  result.set(message, 4);
  return result;
}

function decodeTcpFrame(frame: Uint8Array): Uint8Array {
  requireKdc(frame.length >= 5 && frame.length <= MAX_TCP_PDU, 'Kerberos TCP frame is outside the supported size.');
  const length = new DataView(frame.buffer, frame.byteOffset, frame.byteLength).getUint32(0, false);
  requireKdc(length > 0 && length === frame.length - 4, 'Kerberos TCP frame length prefix does not match its payload.');
  return frame.slice(4);
}

function requireKdc(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function sameReversePath(request: HostUdpDeliveryPath, response: HostUdpDeliveryPath): boolean {
  return response.sourceMachineId === request.destinationMachineId
    && response.sourceAddress === request.destinationAddress
    && response.sourcePort === request.destinationPort
    && response.destinationMachineId === request.sourceMachineId
    && response.destinationAddress === request.sourceAddress
    && response.destinationPort === request.sourcePort;
}

function randomSourcePort(cryptoProvider: Crypto): number {
  return 49152 + (cryptoProvider.getRandomValues(new Uint16Array(1))[0] % 16384);
}

function toHex(value: Uint8Array): string {
  return [...value].map(byte => byte.toString(16).padStart(2, '0')).join('');
}

function randomPassword(cryptoProvider: Crypto): string {
  const bytes = cryptoProvider.getRandomValues(new Uint8Array(32));
  try { return toHex(bytes); }
  finally { bytes.fill(0); }
}

function getKrbtgtObject(target: KdcTarget): DirectoryObjectRecord | null {
  const sid = target.domain.domainSid + '-502';
  return Object.values(target.replica.objects).find(object => object.lifecycle === 'live'
    && object.objectSid === sid && object.objectClasses.includes('user') && !object.objectClasses.includes('computer')) || null;
}

function principalScope(labId: string, domain: DomainState, user: DirectoryObjectRecord): KerberosKeyScope | null {
  if (!user.objectSid) return null;
  const principalName = stringAttribute(user, 'sAMAccountName');
  if (!principalName) return null;
  return {
    labId, domainId: domain.id, principalSid: user.objectSid,
    principalName, realm: domain.dnsName, kind: 'user'
  };
}

function servicePrincipalScope(labId: string, domain: DomainState, object: DirectoryObjectRecord): KerberosKeyScope | null {
  if (!object.objectSid) return null;
  const principalName = stringAttribute(object, 'sAMAccountName');
  if (!principalName) return null;
  const kind = object.objectClasses.includes('computer') ? 'computer' : 'user';
  if (kind === 'computer' && principalName.charCodeAt(principalName.length - 1) !== 36) return null;
  return {
    labId, domainId: domain.id, principalSid: object.objectSid,
    principalName, realm: domain.dnsName, kind
  };
}

function krbtgtScope(labId: string, domain: DomainState, object: DirectoryObjectRecord): KerberosKeyScope | null {
  if (!object.objectSid) return null;
  return {
    labId, domainId: domain.id, principalSid: object.objectSid,
    principalName: 'krbtgt', realm: domain.dnsName, kind: 'krbtgt'
  };
}

const MAX_FILETIME = 0x7fffffffffffffffn;
const PAC_GROUP_ATTRIBUTES = 0x00000007;
const PAC_AUTHENTICATION_AUTHORITY_ASSERTED_IDENTITY = 'S-1-18-1';

function pacLogonInfo(
  lab: LabRecord,
  domain: DomainState,
  dc: DomainControllerState,
  user: DirectoryObjectRecord,
  now: Date
): PacLogonInfo {
  requireKdc(!!user.objectSid, 'PAC principal has no objectSid.');
  const domainPrefix = domain.domainSid + '-';
  const groupRids = new Set<number>();
  for (const sid of buildTokenSids(lab, user, domain.domainSid)) {
    if (!sid.startsWith(domainPrefix) || sid.toUpperCase() === user.objectSid!.toUpperCase()) continue;
    const rid = Number(sid.slice(domainPrefix.length));
    if (Number.isSafeInteger(rid) && rid >= 0 && rid <= 0xffffffff) groupRids.add(rid);
  }
  const primaryGroupId = integerAttribute(user, 'primaryGroupID') ?? 513;
  groupRids.add(primaryGroupId);
  const userRid = Number(user.objectSid.split('-').pop());
  requireKdc(Number.isSafeInteger(userRid) && userRid >= 0 && userRid <= 0xffffffff,
    'PAC principal SID does not contain a valid RID.');
  const username = stringAttribute(user, 'sAMAccountName') || user.rdnValue;
  const machineName = lab.blueprint.machines[dc.machineId]?.displayName || '';
  const logonCount = Math.max(0, Math.min(0xffff, integerAttribute(user, 'logonCount') ?? 0));
  return {
    logonTime: fileTimeFromDate(now),
    logoffTime: MAX_FILETIME,
    kickOffTime: MAX_FILETIME,
    passwordLastSet: 0n,
    passwordCanChange: 0n,
    passwordMustChange: MAX_FILETIME,
    effectiveName: username,
    // This KDC profile issues network-service tickets, not interactive logons.
    fullName: '',
    logonScript: '',
    profilePath: '',
    homeDirectory: '',
    homeDirectoryDrive: '',
    logonCount,
    badPasswordCount: 0,
    userId: userRid,
    primaryGroupId,
    groupIds: [...groupRids].sort((left, right) => left - right)
      .map(relativeId => ({ relativeId, attributes: PAC_GROUP_ATTRIBUTES })),
    userFlags: 0x20,
    userSessionKey: new Uint8Array(16),
    logonServer: machineName.toUpperCase(),
    logonDomainName: domain.netbiosName,
    logonDomainId: domain.domainSid,
    reserved1: [0, 0],
    userAccountControl: integerAttribute(user, 'userAccountControl') ?? 512,
    subAuthStatus: 0,
    lastSuccessfulILogon: MAX_FILETIME,
    lastFailedILogon: MAX_FILETIME,
    failedILogonCount: 0,
    reserved3: 0,
    extraSids: [{ sid: PAC_AUTHENTICATION_AUTHORITY_ASSERTED_IDENTITY, attributes: PAC_GROUP_ATTRIBUTES }],
    resourceGroupIds: []
  };
}

function pacBaseBuffers(
  lab: LabRecord,
  domain: DomainState,
  dc: DomainControllerState,
  user: DirectoryObjectRecord,
  now: Date
): PacBuffer[] {
  const username = stringAttribute(user, 'sAMAccountName') || user.rdnValue;
  return [
    { type: PAC_BUFFER_TYPE.LOGON_INFO, data: encodePacLogonInfo(pacLogonInfo(lab, domain, dc, user, now)) },
    { type: PAC_BUFFER_TYPE.CLIENT_INFO, data: encodePacClientInfo(fileTimeFromDate(now), username) },
    { type: PAC_BUFFER_TYPE.REQUESTOR_SID, data: encodePacRequestorSid(user.objectSid!) }
  ];
}

function keyForEtype(keys: { aes128: Uint8Array; aes256: Uint8Array }, etype: number): Uint8Array {
  if (etype === 18) return keys.aes256;
  if (etype === 17) return keys.aes128;
  throw new Error('PAC signing requires AES128 or AES256.');
}

function principalName(value: string): KerberosPrincipalName {
  return { nameType: 2, nameString: ['krbtgt', value.toUpperCase()] };
}

export class KerberosKdcEngine {
  private readonly replay: Map<string, KerberosReplayRecord>;
  private readonly tgsReplay: Map<string, KerberosReplayRecord>;

  constructor(
    private readonly repository: LabRepository,
    private readonly network: Pick<NetworkEngine, 'deliverUdp' | 'deliverTcpPdu'>,
    private readonly keyVault: KerberosKeyVault,
    private readonly now: () => number = () => Date.now(),
    private readonly cryptoProvider: Crypto = globalThis.crypto,
    private readonly machineTrustVault: MachineTrustVault = new MachineTrustVault()
  ) {
    const owner = repository as object;
    this.replay = replayCaches.get(owner) || new Map<string, KerberosReplayRecord>();
    replayCaches.set(owner, this.replay);
    this.tgsReplay = tgsReplayCaches.get(owner) || new Map<string, KerberosReplayRecord>();
    tgsReplayCaches.set(owner, this.tgsReplay);
  }

  private async computerServiceKeyReference(
    labId: string,
    lab: LabRecord,
    domain: DomainState,
    account: DirectoryObjectRecord,
    keyScope: KerberosKeyScope
  ): Promise<KerberosKeyReference | null> {
    const owners = Object.entries(lab.runtimeState.machines).filter(([, machine]) =>
      machine.domainMembership?.computerObjectId === account.id
      && machine.domainMembership.domainId === domain.id
    );
    if (owners.length !== 1) return null;
    const [machineId] = owners[0];
    const membership = lab.runtimeState.machines[machineId].domainMembership;
    const memberReference = membership?.machineTrustRef;
    const dcReference = account.machineTrustRef;
    if (!membership || membership.phase !== 'joined' || membership.secureChannelState !== 'established'
      || !membership.domainControllerId
      || !memberReference || memberReference.endpoint !== 'member'
      || !dcReference || dcReference.endpoint !== 'dc'
      || memberReference.pairId !== dcReference.pairId
      || memberReference.generation !== dcReference.generation
      || memberReference.id === dcReference.id
      || memberReference.format !== 'utf16le-machine-password'
      || dcReference.format !== 'utf16le-machine-password') return null;
    const dc = lab.runtimeState.domainControllers[membership.domainControllerId];
    if (!dc || dc.domainId !== domain.id) return null;

    const existing = await this.keyVault.referenceById(keyScope, dcReference.id);
    if (existing) return existing;

    const trustScope: MachineTrustScope = {
      labId,
      domainId: domain.id,
      domainControllerId: membership.domainControllerId,
      machineId
    };
    let password: string | null = null;
    try {
      password = await this.machineTrustVault.withPassword(
        trustScope,
        'dc',
        dcReference,
        material => new TextDecoder('utf-16le', { fatal: true }).decode(material)
      );
      if (!password) return null;
      return await this.keyVault.createPasswordKeySet(
        keyScope, password, 4096, dcReference.id
      );
    } catch {
      return null;
    } finally {
      password = null;
    }
  }

  async exchangeAs(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    serverAddress: string,
    transport: KerberosTransport,
    requestPayload: Uint8Array,
    correlationId: string = this.cryptoProvider.randomUUID()
  ): Promise<Result<KerberosExchangeResult>> {
    if (transport !== 'udp' && transport !== 'tcp') return fail('KDC_INVALID_TRANSPORT', 'Kerberos supports UDP or TCP transport.');
    if (!(requestPayload instanceof Uint8Array) || requestPayload.length < 1
      || requestPayload.length > MAX_TCP_PDU - (transport === 'tcp' ? 4 : 0)) {
      return fail('KDC_INVALID_REQUEST', 'Kerberos request payload is empty or exceeds the supported size.');
    }
    let lab: LabRecord;
    try { lab = await this.repository.getLab(labId); }
    catch { return fail('KDC_SERVER_UNAVAILABLE', 'The Lab state could not be read.'); }
    const caller = lab.runtimeState.machines[callerMachineId];
    const callerFacts = lab.runtimeState.machineCapabilities[callerMachineId];
    if (!caller || caller.powerState !== 'running' || caller.bootState !== 'ready'
      || !callerFacts || callerFacts.runtimeId !== runtimeId) {
      return fail('KDC_CALLER_NOT_READY', 'The calling Machine Runtime is not active.');
    }
    const wireRequest = transport === 'tcp' ? encodeTcpFrame(requestPayload) : requestPayload;
    if ((transport === 'udp' && wireRequest.length > MAX_UDP_PAYLOAD)
      || (transport === 'tcp' && wireRequest.length > MAX_TCP_PDU)) {
      return fail('KDC_REQUEST_TOO_BIG', 'Kerberos request exceeds the selected transport limit.');
    }
    const sourcePort = randomSourcePort(this.cryptoProvider);
    const delivery = transport === 'udp'
      ? await this.network.deliverUdp(labId, {
          sourceMachineId: callerMachineId, sourcePort, destinationAddress: serverAddress,
          destinationPort: 88, payload: wireRequest, correlationId
        })
      : await this.network.deliverTcpPdu(labId, {
          sourceMachineId: callerMachineId, sourcePort, destinationAddress: serverAddress,
          destinationPort: 88, payload: wireRequest, correlationId
        });
    if (!delivery.ok) return fail('KDC_TRANSPORT_FAILURE', delivery.error.message, { causeCode: delivery.error.code });
    const path = delivery.result;
    if (path.sourceMachineId !== callerMachineId || path.destinationAddress !== serverAddress
      || path.destinationPort !== 88 || path.payloadLength !== wireRequest.length) {
      return fail('KDC_ENDPOINT_CHANGED', 'Kerberos request reached an unexpected network endpoint.');
    }
    let message: Uint8Array;
    try { message = transport === 'tcp' ? decodeTcpFrame(wireRequest) : wireRequest; }
    catch (cause) { return fail('KDC_PROTOCOL_ERROR', cause instanceof Error ? cause.message : 'Invalid Kerberos transport frame.'); }

    let targetLab: LabRecord;
    try { targetLab = await this.repository.getLab(labId); }
    catch { return fail('KDC_SERVER_UNAVAILABLE', 'The destination Domain Controller state could not be read.'); }
    const target = getKdcTarget(targetLab, path, this.now());
    if (!target) return fail('KDC_SERVER_UNAVAILABLE', 'The destination is not an active AD DS KDC endpoint.');

    let response: Uint8Array;
    try { response = await this.dispatchAs(labId, targetLab, target, message, path); }
    catch (cause) {
      return fail('KDC_PROTOCOL_ERROR', cause instanceof Error ? cause.message : 'Kerberos AS processing failed.');
    }
    if (transport === 'udp' && response.length > MAX_UDP_PAYLOAD) {
      response = this.error(target.domain, KDC_ERROR.responseTooBig, 'Response too large for UDP; retry over TCP.');
    }
    if (transport === 'tcp' && response.length > MAX_TCP_PDU - 4) {
      return fail('KDC_RESPONSE_TOO_BIG', 'Kerberos response exceeds the supported TCP PDU size.');
    }
    const wireResponse = transport === 'tcp' ? encodeTcpFrame(response) : response;
    const reverse = transport === 'udp'
      ? await this.network.deliverUdp(labId, {
          sourceMachineId: path.destinationMachineId, sourcePort: 88, destinationAddress: path.sourceAddress,
          destinationPort: path.sourcePort, payload: wireResponse, correlationId
        })
      : await this.network.deliverTcpPdu(labId, {
          sourceMachineId: path.destinationMachineId, sourcePort: 88, destinationAddress: path.sourceAddress,
          destinationPort: path.sourcePort, payload: wireResponse, correlationId
        });
    if (!reverse.ok) return fail('KDC_RESPONSE_UNREACHABLE', reverse.error.message, { causeCode: reverse.error.code });
    if (!sameReversePath(path, reverse.result) || reverse.result.payloadLength !== wireResponse.length) {
      return fail('KDC_RESPONSE_ENDPOINT_CHANGED', 'Kerberos response did not return to the original client endpoint.');
    }
    return { ok: true, result: {
      transport, serverAddress, serverMachineId: path.destinationMachineId,
      response, responsePayloadLength: response.length
    } };
  }

  async exchangeTgs(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    serverAddress: string,
    transport: KerberosTransport,
    requestPayload: Uint8Array,
    correlationId: string = this.cryptoProvider.randomUUID()
  ): Promise<Result<KerberosExchangeResult>> {
    if (transport !== 'udp' && transport !== 'tcp') return fail('KDC_INVALID_TRANSPORT', 'Kerberos supports UDP or TCP transport.');
    if (!(requestPayload instanceof Uint8Array) || requestPayload.length < 1
      || requestPayload.length > MAX_TCP_PDU - (transport === 'tcp' ? 4 : 0)) {
      return fail('KDC_INVALID_REQUEST', 'Kerberos TGS request payload is empty or exceeds the supported size.');
    }
    let lab: LabRecord;
    try { lab = await this.repository.getLab(labId); }
    catch { return fail('KDC_SERVER_UNAVAILABLE', 'The Lab state could not be read.'); }
    const caller = lab.runtimeState.machines[callerMachineId];
    const callerFacts = lab.runtimeState.machineCapabilities[callerMachineId];
    if (!caller || caller.powerState !== 'running' || caller.bootState !== 'ready'
      || !callerFacts || callerFacts.runtimeId !== runtimeId) {
      return fail('KDC_CALLER_NOT_READY', 'The calling Machine Runtime is not active.');
    }
    const wireRequest = transport === 'tcp' ? encodeTcpFrame(requestPayload) : requestPayload;
    if ((transport === 'udp' && wireRequest.length > MAX_UDP_PAYLOAD)
      || (transport === 'tcp' && wireRequest.length > MAX_TCP_PDU)) {
      return fail('KDC_REQUEST_TOO_BIG', 'Kerberos TGS request exceeds the selected transport limit.');
    }
    const sourcePort = randomSourcePort(this.cryptoProvider);
    const delivery = transport === 'udp'
      ? await this.network.deliverUdp(labId, {
          sourceMachineId: callerMachineId, sourcePort, destinationAddress: serverAddress,
          destinationPort: 88, payload: wireRequest, correlationId
        })
      : await this.network.deliverTcpPdu(labId, {
          sourceMachineId: callerMachineId, sourcePort, destinationAddress: serverAddress,
          destinationPort: 88, payload: wireRequest, correlationId
        });
    if (!delivery.ok) return fail('KDC_TRANSPORT_FAILURE', delivery.error.message, { causeCode: delivery.error.code });
    const path = delivery.result;
    if (path.sourceMachineId !== callerMachineId || path.destinationAddress !== serverAddress
      || path.destinationPort !== 88 || path.payloadLength !== wireRequest.length) {
      return fail('KDC_ENDPOINT_CHANGED', 'Kerberos TGS request reached an unexpected network endpoint.');
    }
    let message: Uint8Array;
    try { message = transport === 'tcp' ? decodeTcpFrame(wireRequest) : wireRequest; }
    catch (cause) { return fail('KDC_PROTOCOL_ERROR', cause instanceof Error ? cause.message : 'Invalid Kerberos TCP frame.'); }

    let targetLab: LabRecord;
    try { targetLab = await this.repository.getLab(labId); }
    catch { return fail('KDC_SERVER_UNAVAILABLE', 'The destination Domain Controller state could not be read.'); }
    const target = getKdcTarget(targetLab, path, this.now());
    if (!target) return fail('KDC_SERVER_UNAVAILABLE', 'The destination is not an active AD DS KDC endpoint.');

    let response: Uint8Array;
    try { response = await this.dispatchTgs(labId, targetLab, target, message, path); }
    catch (cause) {
      return fail('KDC_PROTOCOL_ERROR', cause instanceof Error ? cause.message : 'Kerberos TGS processing failed.');
    }
    if (transport === 'udp' && response.length > MAX_UDP_PAYLOAD) {
      response = this.error(target.domain, KDC_ERROR.responseTooBig, 'Response too large for UDP; retry over TCP.');
    }
    if (transport === 'tcp' && response.length > MAX_TCP_PDU - 4) {
      return fail('KDC_RESPONSE_TOO_BIG', 'Kerberos TGS response exceeds the supported TCP PDU size.');
    }
    const wireResponse = transport === 'tcp' ? encodeTcpFrame(response) : response;
    const reverse = transport === 'udp'
      ? await this.network.deliverUdp(labId, {
          sourceMachineId: path.destinationMachineId, sourcePort: 88, destinationAddress: path.sourceAddress,
          destinationPort: path.sourcePort, payload: wireResponse, correlationId
        })
      : await this.network.deliverTcpPdu(labId, {
          sourceMachineId: path.destinationMachineId, sourcePort: 88, destinationAddress: path.sourceAddress,
          destinationPort: path.sourcePort, payload: wireResponse, correlationId
        });
    if (!reverse.ok) return fail('KDC_RESPONSE_UNREACHABLE', reverse.error.message, { causeCode: reverse.error.code });
    if (!sameReversePath(path, reverse.result) || reverse.result.payloadLength !== wireResponse.length) {
      return fail('KDC_RESPONSE_ENDPOINT_CHANGED', 'Kerberos TGS response did not return to the original client endpoint.');
    }
    return { ok: true, result: {
      transport, serverAddress, serverMachineId: path.destinationMachineId,
      response, responsePayloadLength: response.length
    } };
  }

  private async dispatchTgs(
    labId: string,
    lab: LabRecord,
    target: KdcTarget,
    payload: Uint8Array,
    path: HostUdpDeliveryPath
  ): Promise<Uint8Array> {
    let request: KerberosTgsReq;
    try { request = decodeTgsReq(payload); }
    catch { throw new Error('The KDC received a malformed TGS-REQ DER message.'); }

    const realm = target.domain.dnsName.toUpperCase();
    const body = request.body;
    if (body.realm.toUpperCase() !== realm) {
      return this.error(target.domain, KDC_ERROR.wrongRealm, 'The requested TGS realm is not hosted by this KDC.');
    }
    if (body.sname.nameType !== 2 || body.sname.nameString.length !== 2
      || body.sname.nameString.some(value => !value || value.length > 256)) {
      return this.error(target.domain, KDC_ERROR.servicePrincipalUnknown, 'The requested service principal name is invalid.');
    }
    const supportedOptions = new Set([1, 8, 15, 27]);
    for (let position = 0; position < 32; position += 1) {
      if (bitSet(body.kdcOptions, position) && !supportedOptions.has(position)) {
        return this.error(target.domain, KDC_ERROR.badOption, 'The requested TGS KDC option is not supported.');
      }
    }
    if (request.padata.some(value => value.type !== 1)) {
      return this.error(target.domain, KDC_ERROR.padataTypeNotSupported,
        'Only PA-TGS-REQ is supported until the remaining Kerberos PA-DATA types are implemented.');
    }
    const paTgsReq = request.padata.filter(value => value.type === 1);
    if (paTgsReq.length !== 1) {
      return this.error(target.domain, KDC_ERROR.badIntegrity, 'TGS-REQ must contain exactly one PA-TGS-REQ.');
    }
    let apReq;
    try { apReq = decodeApReq(paTgsReq[0].value); }
    catch { return this.error(target.domain, KDC_ERROR.badIntegrity, 'PA-TGS-REQ does not contain a valid AP-REQ.'); }
    if (apReq.apOptions.some(value => value !== 0)) {
      return this.error(target.domain, KDC_ERROR.badOption, 'AP-REQ options are not supported by this KDC profile.');
    }

    const tgt = apReq.ticket;
    if (tgt.realm.toUpperCase() !== realm || tgt.sname.nameType !== 2
      || tgt.sname.nameString.length !== 2
      || tgt.sname.nameString[0].toLowerCase() !== 'krbtgt'
      || tgt.sname.nameString[1].toUpperCase() !== realm) {
      return this.error(target.domain, KDC_ERROR.badIntegrity, 'The presented ticket is not a TGT for this realm.');
    }
    const krbtgtObject = getKrbtgtObject(target);
    const krbtgtKeyScope = krbtgtObject && krbtgtScope(labId, target.domain, krbtgtObject);
    if (!krbtgtKeyScope) {
      return this.error(target.domain, KDC_ERROR.serviceUnavailable, 'The Domain krbtgt key scope is unavailable.');
    }
    const krbtgtReferences = await this.keyVault.listReferences(krbtgtKeyScope);
    const krbtgtReference = tgt.encryptedPart.kvno === undefined
      ? null
      : krbtgtReferences.find(reference => reference.kvno === tgt.encryptedPart.kvno);
    const ticketEtype = tgt.encryptedPart.etype;
    if (!krbtgtReference || (ticketEtype !== 17 && ticketEtype !== 18)
      || !krbtgtReference.etypes.includes(ticketEtype)) {
      return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGT key version or encryption type is unavailable.');
    }

    let tgtPlaintext: Uint8Array | null = null;
    let ticketPart: ReturnType<typeof decodeEncTicketPart> | null = null;
    try {
      const decrypted = await this.keyVault.withKeySet(krbtgtKeyScope, krbtgtReference, keys =>
        kerberosAesDecrypt(ticketEtype === 18 ? keys.aes256 : keys.aes128, 2,
          tgt.encryptedPart.cipher, this.cryptoProvider)
      );
      if (!decrypted) return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGT could not be decrypted.');
      tgtPlaintext = decrypted;
      try { ticketPart = decodeEncTicketPart(decrypted); }
      catch { return this.error(target.domain, KDC_ERROR.badIntegrity, 'The decrypted TGT EncTicketPart is malformed.'); }
    } catch {
      return this.error(target.domain, KDC_ERROR.badIntegrity, 'TGT integrity verification failed.');
    } finally {
      tgtPlaintext?.fill(0);
    }
    if (!ticketPart) return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGT EncTicketPart is unavailable.');

    let authenticator: ReturnType<typeof decodeAuthenticator> | null = null;
    try {
      const now = Math.floor(this.now() / 1000) * 1000;
      const tgtFlags = ticketPart.flags;
      if (bitSet(tgtFlags, 7)) {
        return this.error(target.domain, KDC_ERROR.clientRevoked, 'The presented TGT is marked invalid.');
      }
      if (ticketPart.starttime.getTime() > now + MAX_CLOCK_SKEW_MS) {
        return this.error(target.domain, KDC_ERROR.ticketNotYetValid, 'The presented TGT is not yet valid.');
      }
      if (ticketPart.endtime.getTime() <= now
        || (ticketPart.renewTill && ticketPart.renewTill.getTime() <= now)) {
        return this.error(target.domain, KDC_ERROR.ticketExpired, 'The presented TGT has expired.');
      }
      if (ticketPart.crealm.toUpperCase() !== realm
        || ticketPart.cname.nameType !== 1 || ticketPart.cname.nameString.length !== 1) {
        return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGT client identity is invalid.');
      }
      if (body.cname && (body.cname.nameType !== ticketPart.cname.nameType
        || body.cname.nameString.map(value => value.toLowerCase()).join('/') !==
          ticketPart.cname.nameString.map(value => value.toLowerCase()).join('/'))) {
        return this.error(target.domain, KDC_ERROR.badIntegrity, 'KDC-REQ-BODY cname does not match the TGT client.');
      }

      const clientName = ticketPart.cname.nameString[0].toLowerCase();
      const clientMatches = Object.values(target.replica.objects).filter(object =>
        object.lifecycle === 'live' && object.objectClasses.includes('user')
        && !object.objectClasses.includes('computer')
        && stringAttribute(object, 'sAMAccountName')?.toLowerCase() === clientName);
      if (clientMatches.length !== 1) {
        return this.error(target.domain, KDC_ERROR.clientPrincipalUnknown, 'The TGT client principal no longer resolves uniquely.');
      }
      const client = clientMatches[0];
      if ((integerAttribute(client, 'userAccountControl') ?? 512) & 0x0002) {
        return this.error(target.domain, KDC_ERROR.clientRevoked, 'The TGT client account is disabled.');
      }

      // A valid krbtgt-encrypted ticket is not enough: bind its PAC identity to
      // the current Directory object so a renamed/deleted account cannot be
      // silently replaced by a newly-created account with the same sAMAccountName.
      let tgtPac: Uint8Array | null = null;
      let tgtPacBuffers: PacBuffer[] = [];
      try {
        tgtPac = decodePacAuthorizationData(ticketPart.authorizationData || []);
        if (!tgtPac) {
          return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGT has no AD-WIN2K-PAC authorization data.');
        }
        tgtPacBuffers = decodePac(tgtPac);
        const logonInfo = tgtPacBuffers.find(buffer => buffer.type === PAC_BUFFER_TYPE.LOGON_INFO);
        const clientInfoBuffer = tgtPacBuffers.find(buffer => buffer.type === PAC_BUFFER_TYPE.CLIENT_INFO);
        const requestorSidBuffer = tgtPacBuffers.find(buffer => buffer.type === PAC_BUFFER_TYPE.REQUESTOR_SID);
        if (!logonInfo || logonInfo.data.length < 20 || logonInfo.data[0] !== 1 || logonInfo.data[1] !== 0x10
          || !clientInfoBuffer || !requestorSidBuffer || !client.objectSid) {
          return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGT PAC is missing required logon, client or requestor identity data.');
        }
        const pacClient = decodePacClientInfo(clientInfoBuffer.data);
        const requestorSid = decodePacRequestorSid(requestorSidBuffer.data);
        if (requestorSid.toUpperCase() !== client.objectSid.toUpperCase()
          || pacClient.accountName.toLowerCase() !== clientName
          || pacClient.clientId !== fileTimeFromDate(ticketPart.authtime)) {
          return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGT PAC identity does not match the current Directory principal.');
        }
        const pacSignatureValid = await this.keyVault.withKeySet(krbtgtKeyScope, krbtgtReference, keys =>
          verifyPacTgtSignatures(tgtPac!, keyForEtype(keys, ticketEtype))
        );
        if (!pacSignatureValid) {
          return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGT PAC server and KDC signatures are invalid.');
        }
      } catch {
        return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGT PAC could not be decoded or verified.');
      } finally {
        tgtPac?.fill(0);
        for (const buffer of tgtPacBuffers) buffer.data.fill(0);
      }

      if (ticketPart.key.etype !== 17 && ticketPart.key.etype !== 18) {
        return this.error(target.domain, KDC_ERROR.etypeNotSupported, 'The TGT session key uses an unsupported encryption type.');
      }
      if ((ticketPart.key.etype === 17 && ticketPart.key.value.length !== 16)
        || (ticketPart.key.etype === 18 && ticketPart.key.value.length !== 32)) {
        return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGT session key length is invalid.');
      }
      if (apReq.authenticator.etype !== ticketPart.key.etype || apReq.authenticator.kvno !== undefined) {
        return this.error(target.domain, KDC_ERROR.badIntegrity, 'The AP-REQ Authenticator encryption type is inconsistent with the TGT session key.');
      }

      let authenticatorPlaintext: Uint8Array | null = null;
      try {
        authenticatorPlaintext = await kerberosAesDecrypt(ticketPart.key.value, 7,
          apReq.authenticator.cipher, this.cryptoProvider);
        authenticator = decodeAuthenticator(authenticatorPlaintext);
      } catch {
        return this.error(target.domain, KDC_ERROR.badIntegrity, 'The AP-REQ Authenticator could not be authenticated.');
      } finally {
        authenticatorPlaintext?.fill(0);
      }
      if (!authenticator) {
        return this.error(target.domain, KDC_ERROR.badIntegrity, 'The AP-REQ Authenticator is unavailable.');
      }
      if (authenticator.crealm.toUpperCase() !== ticketPart.crealm.toUpperCase()
        || authenticator.cname.nameType !== ticketPart.cname.nameType
        || authenticator.cname.nameString.map(value => value.toLowerCase()).join('/') !==
          ticketPart.cname.nameString.map(value => value.toLowerCase()).join('/')) {
        return this.error(target.domain, KDC_ERROR.badIntegrity, 'Authenticator client identity does not match the TGT.');
      }
      const expectedChecksumType = ticketPart.key.etype === 18 ? 16 : 15;
      if (!authenticator.checksum || authenticator.checksum.type !== expectedChecksumType
        || authenticator.checksum.value.length !== 12) {
        return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGS Authenticator must include the matching AES keyed checksum.');
      }
      const requestBody = encodeKdcReqBody(body);
      if (!await kerberosAesVerifyChecksum(ticketPart.key.value, 6, requestBody,
        authenticator.checksum.value, this.cryptoProvider)) {
        return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGS Authenticator checksum does not match KDC-REQ-BODY.');
      }
      if (Math.abs(now - authenticator.ctime.getTime()) > MAX_CLOCK_SKEW_MS) {
        return this.error(target.domain, KDC_ERROR.clockSkew, 'TGS Authenticator time differs from the KDC by more than five minutes.');
      }

      const replayKey = [labId, target.domain.id, client.objectSid,
        authenticator.ctime.getTime(), authenticator.cusec].join(':');
      for (const [key, record] of this.tgsReplay) if (record.expiresAt <= now) this.tgsReplay.delete(key);
      const requestDigest = toHex(payload);
      const existingReplay = this.tgsReplay.get(replayKey);
      if (existingReplay) {
        if (existingReplay.sourceMachineId === path.sourceMachineId
          && existingReplay.sourceAddress === path.sourceAddress
          && existingReplay.requestDigest === requestDigest) {
          return existingReplay.response.slice();
        }
        return this.error(target.domain, KDC_ERROR.repeat, 'The TGS Authenticator timestamp has already been used.');
      }

      const requestedSpn = body.sname.nameString.join('/').toLowerCase();
      const serviceMatches = Object.values(target.replica.objects).filter(object =>
        object.lifecycle === 'live' && object.objectClasses.includes('user')
        && stringAttributeValues(object, 'servicePrincipalName')
          .some(value => value.toLowerCase() === requestedSpn));
      if (serviceMatches.length === 0) {
        return this.error(target.domain, KDC_ERROR.mustUseUserToUser,
          'No Directory account registers the requested servicePrincipalName; user-to-user authentication is required.');
      }
      if (serviceMatches.length > 1) {
        return this.error(target.domain, KDC_ERROR.principalNotUnique, 'The requested servicePrincipalName is registered on multiple Directory accounts.');
      }
      const serviceAccount = serviceMatches[0];
      if ((integerAttribute(serviceAccount, 'userAccountControl') ?? 512) & 0x0002) {
        return this.error(target.domain, KDC_ERROR.serviceUnavailable, 'The service account is disabled.');
      }
      const serviceScope = servicePrincipalScope(labId, target.domain, serviceAccount);
      if (!serviceScope) {
        return this.error(target.domain, KDC_ERROR.serviceUnavailable, 'The service account has no valid Kerberos principal binding.');
      }
      let serviceReference: KerberosKeyReference | null = null;
      if (serviceAccount.objectClasses.includes('computer')) {
        serviceReference = await this.computerServiceKeyReference(
          labId, lab, target.domain, serviceAccount, serviceScope
        );
      } else {
        const serviceCredential = serviceAccount.credentialRef;
        if (!serviceCredential || serviceCredential.purpose !== 'directory-user-password') {
          return this.error(target.domain, KDC_ERROR.serviceUnavailable, 'The service account has no Kerberos AES key binding.');
        }
        serviceReference = await this.keyVault.referenceById(serviceScope, serviceCredential.id);
      }
      if (!serviceReference) {
        return this.error(target.domain, KDC_ERROR.serviceUnavailable, 'The service account Kerberos key reference is unavailable.');
      }
      const offered = body.etypes.filter((etype, index) =>
        SUPPORTED_ETYPES.includes(etype as 17 | 18) && serviceReference.etypes.includes(etype as 17 | 18)
          && body.etypes.indexOf(etype) === index);
      if (!offered.length) {
        return this.error(target.domain, KDC_ERROR.etypeNotSupported, 'No supported AES encryption type is shared with the service account.');
      }
      const serviceEtype = offered.includes(18) ? 18 : 17;

      const nowDate = new Date(now);
      if (body.till.getTime() <= now) {
        return this.error(target.domain, KDC_ERROR.neverValid, 'The requested service ticket lifetime has already expired.');
      }
      if (body.from && body.from.getTime() > now + MAX_CLOCK_SKEW_MS) {
        return this.error(target.domain, KDC_ERROR.badOption, 'Postdated service tickets are not supported.');
      }
      const starttime = nowDate;
      const endtime = new Date(Math.min(body.till.getTime(), ticketPart.endtime.getTime(), now + MAX_TICKET_LIFETIME_MS));
      if (endtime.getTime() <= starttime.getTime()) {
        return this.error(target.domain, KDC_ERROR.ticketExpired, 'The TGT expires before a service ticket can be issued.');
      }
      let renewTill: Date | undefined;
      const wantsRenewable = bitSet(body.kdcOptions, 8) || bitSet(body.kdcOptions, 27);
      if (wantsRenewable) {
        if (!bitSet(tgtFlags, 8) || !ticketPart.renewTill) {
          return this.error(target.domain, KDC_ERROR.badOption, 'The TGT does not permit a renewable service ticket.');
        }
        const requestedRenew = body.rtime?.getTime() ?? ticketPart.renewTill.getTime();
        renewTill = new Date(Math.min(requestedRenew, ticketPart.renewTill.getTime()));
        if (renewTill.getTime() < endtime.getTime()) {
          return this.error(target.domain, KDC_ERROR.badOption, 'Renewable service-ticket lifetime cannot end before the ticket.');
        }
      }
      const flagPositions: number[] = [];
      if (bitSet(tgtFlags, 1) && bitSet(body.kdcOptions, 1)) flagPositions.push(1);
      if (bitSet(tgtFlags, 10)) flagPositions.push(10);
      if (bitSet(tgtFlags, 12)) flagPositions.push(12);
      if (renewTill) flagPositions.push(8);
      const flags = kerberosFlags(...flagPositions);
      const sessionKey = this.cryptoProvider.getRandomValues(new Uint8Array(serviceEtype === 18 ? 32 : 16));
      let ticketPlaintext: Uint8Array | null = null;
      let replyPlaintext: Uint8Array | null = null;
      let ticketChecksumInput: Uint8Array | null = null;
      let servicePac: Uint8Array | null = null;
      let serviceAuthorizationData: ReturnType<typeof encodePacAuthorizationData> | null = null;
      try {
        const ticketPartBase: KerberosEncTicketPart = {
          flags,
          key: { etype: serviceEtype, value: sessionKey },
          crealm: ticketPart.crealm,
          cname: { nameType: ticketPart.cname.nameType, nameString: [...ticketPart.cname.nameString] },
          authtime: ticketPart.authtime,
          starttime,
          endtime,
          ...(renewTill ? { renewTill } : {})
        };
        ticketChecksumInput = encodeEncTicketPartForPacChecksum({
          ...ticketPartBase,
          authorizationData: encodePacAuthorizationData(Uint8Array.of(0))
        });
        const serviceSignatureTypes = new Set<number>([
          PAC_BUFFER_TYPE.SERVER_CHECKSUM,
          PAC_BUFFER_TYPE.KDC_CHECKSUM,
          PAC_BUFFER_TYPE.TICKET_CHECKSUM,
          PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM
        ]);
        const baseBuffers = decodePac(ticketPart.authorizationData
          ? (decodePacAuthorizationData(ticketPart.authorizationData) || new Uint8Array())
          : new Uint8Array()).filter(buffer => !serviceSignatureTypes.has(buffer.type));
        try {
          servicePac = await this.keyVault.withKeySet(serviceScope, serviceReference, serviceKeys =>
            this.keyVault.withKeySet(krbtgtKeyScope, krbtgtReference, krbtgtKeys =>
              signPac(baseBuffers, {
                serviceKey: keyForEtype(serviceKeys, serviceEtype),
                krbtgtKey: krbtgtKeys.aes256
              }, ticketChecksumInput!)
            )
          );
        } finally {
          for (const buffer of baseBuffers) buffer.data.fill(0);
        }
        if (!servicePac) return this.error(target.domain, KDC_ERROR.serviceUnavailable, 'The KDC could not sign the service-ticket PAC.');
        serviceAuthorizationData = encodePacAuthorizationData(servicePac);
        servicePac.fill(0);
        ticketPlaintext = encodeEncTicketPart({ ...ticketPartBase, authorizationData: serviceAuthorizationData });
        for (const element of serviceAuthorizationData) element.data.fill(0);
        const ticketCipher = await this.keyVault.withKeySet(serviceScope, serviceReference, keys =>
          kerberosAesEncrypt(serviceEtype === 18 ? keys.aes256 : keys.aes128, 2,
            ticketPlaintext!, this.cryptoProvider)
        );
        if (!ticketCipher) return this.error(target.domain, KDC_ERROR.serviceUnavailable, 'The service account key could not be decrypted.');
        const replyKey = authenticator.subkey || ticketPart.key;
        const replyUsage = authenticator.subkey ? 9 : 8;
        replyPlaintext = encodeEncTgsRepPart({
          key: { etype: serviceEtype, value: sessionKey },
          nonce: body.nonce,
          flags,
          authtime: ticketPart.authtime,
          starttime,
          endtime,
          ...(renewTill ? { renewTill } : {}),
          srealm: realm,
          sname: { nameType: body.sname.nameType, nameString: [...body.sname.nameString] }
        });
        const replyCipher = await kerberosAesEncrypt(replyKey.value, replyUsage, replyPlaintext, this.cryptoProvider);
        const response = encodeTgsRep({
          crealm: ticketPart.crealm,
          cname: { nameType: ticketPart.cname.nameType, nameString: [...ticketPart.cname.nameString] },
          ticket: {
            realm,
            sname: { nameType: body.sname.nameType, nameString: [...body.sname.nameString] },
            encryptedPart: { etype: serviceEtype, kvno: serviceReference.kvno, cipher: ticketCipher }
          },
          encryptedPart: { etype: replyKey.etype, cipher: replyCipher },
          padata: []
        });
        if (this.tgsReplay.size >= MAX_REPLAY_ENTRIES) {
          let oldestKey: string | null = null;
          let oldestExpiry = Number.POSITIVE_INFINITY;
          for (const [key, record] of this.tgsReplay) {
            if (record.expiresAt < oldestExpiry) {
              oldestKey = key;
              oldestExpiry = record.expiresAt;
            }
          }
          if (oldestKey) this.tgsReplay.delete(oldestKey);
        }
        this.tgsReplay.set(replayKey, {
          expiresAt: now + MAX_CLOCK_SKEW_MS,
          sourceMachineId: path.sourceMachineId,
          sourceAddress: path.sourceAddress,
          requestDigest,
          response: response.slice()
        });
        return response;
      } finally {
        sessionKey.fill(0);
        ticketChecksumInput?.fill(0);
        servicePac?.fill(0);
        if (serviceAuthorizationData) for (const element of serviceAuthorizationData) element.data.fill(0);
        ticketPlaintext?.fill(0);
        replyPlaintext?.fill(0);
      }
    } finally {
      authenticator?.subkey?.value.fill(0);
      ticketPart.key.value.fill(0);
    }
  }

  private error(domain: DomainState, errorCode: number, text: string, eData?: Uint8Array): Uint8Array {
    const now = new Date(Math.floor(this.now() / 1000) * 1000);
    return encodeKrbError({
      stime: now, susec: 0, errorCode, realm: domain.dnsName.toUpperCase(),
      sname: principalName(domain.dnsName), text, ...(eData ? { eData } : {})
    });
  }

  private async getKrbtgtKey(
    labId: string,
    domain: DomainState,
    target: KdcTarget
  ): Promise<{ scope: KerberosKeyScope; reference: KerberosKeyReference } | null> {
    const object = getKrbtgtObject(target);
    const scope = object && krbtgtScope(labId, domain, object);
    if (!scope) return null;
    let reference = await this.keyVault.currentReference(scope);
    if (!reference) {
      const secret = randomPassword(this.cryptoProvider);
      reference = await this.keyVault.createPasswordKeySet(scope, secret, 4096);
    }
    return { scope, reference };
  }

  private async dispatchAs(
    labId: string,
    lab: LabRecord,
    target: KdcTarget,
    payload: Uint8Array,
    path: HostUdpDeliveryPath
  ): Promise<Uint8Array> {
    let request: KerberosAsReq;
    try { request = decodeAsReq(payload); }
    catch { throw new Error('The KDC received a malformed AS-REQ DER message.'); }
    const realm = target.domain.dnsName.toUpperCase();
    if (request.padata.some(item => item.type !== 2)) {
      return this.error(target.domain, KDC_ERROR.padataTypeNotSupported,
        'Only PA-ENC-TIMESTAMP is supported until the remaining Kerberos PA-DATA types are implemented.');
    }
    if (request.kdcOptions.length !== 4) {
      return this.error(target.domain, KDC_ERROR.badOption, 'Only 32-bit KDCOptions are supported.');
    }
    const supportedOptions = new Set([1, 8]);
    for (let position = 0; position < 32; position += 1) {
      if (bitSet(request.kdcOptions, position) && !supportedOptions.has(position)) {
        return this.error(target.domain, KDC_ERROR.badOption, 'The requested KDC option is not supported.');
      }
    }
    if (request.realm.toUpperCase() !== realm) {
      return this.error(target.domain, KDC_ERROR.wrongRealm, 'The requested realm is not hosted by this KDC.');
    }
    if (request.cname.nameType !== 1 || request.cname.nameString.length !== 1) {
      return this.error(target.domain, KDC_ERROR.clientPrincipalUnknown, 'The requested client principal is not supported.');
    }
    if (request.sname && (request.sname.nameType !== 2 || request.sname.nameString.length !== 2
      || request.sname.nameString[0].toLowerCase() !== 'krbtgt'
      || request.sname.nameString[1].toUpperCase() !== realm)) {
      return this.error(target.domain, KDC_ERROR.servicePrincipalUnknown, 'Only the local krbtgt service is supported by AS exchange.');
    }
    const clientName = request.cname.nameString[0].toLowerCase();
    const matches = Object.values(target.replica.objects).filter(object => object.lifecycle === 'live'
      && object.objectClasses.includes('user') && !object.objectClasses.includes('computer')
      && stringAttribute(object, 'sAMAccountName')?.toLowerCase() === clientName);
    if (matches.length !== 1) {
      return this.error(target.domain, KDC_ERROR.clientPrincipalUnknown, 'The requested client principal does not exist.');
    }
    const user = matches[0];
    if ((integerAttribute(user, 'userAccountControl') ?? 512) & 0x0002) {
      return this.error(target.domain, KDC_ERROR.clientRevoked, 'The client account is disabled.');
    }
    const credential = user.credentialRef;
    const clientScope = principalScope(labId, target.domain, user);
    if (!credential || credential.purpose !== 'directory-user-password' || !clientScope) {
      return this.error(target.domain, KDC_ERROR.preauthFailed, 'The client account has no usable Kerberos key.');
    }
    const clientReference = await this.keyVault.referenceById(clientScope, credential.id);
    if (!clientReference) {
      return this.error(target.domain, KDC_ERROR.preauthFailed, 'The client Kerberos key reference is unavailable.');
    }
    const offered = request.etypes.filter((etype, index) => SUPPORTED_ETYPES.includes(etype as 17 | 18)
      && request.etypes.indexOf(etype) === index);
    if (!offered.length) return this.error(target.domain, KDC_ERROR.etypeNotSupported, 'No supported AES encryption type was offered.');

    const timestamps = request.padata.filter(value => value.type === 2);
    if (!timestamps.length) {
      const hints = offered.map(etype => ({
        etype, salt: clientReference.salt, s2kparams: Uint8Array.of(0, 0, 0x10, 0x00)
      }));
      const methodData = encodeMethodData([encodeEtypeInfo2PaData(hints)]);
      return this.error(target.domain, KDC_ERROR.preauthRequired, 'Additional pre-authentication is required.', methodData);
    }
    if (timestamps.length !== 1) {
      return this.error(target.domain, KDC_ERROR.preauthFailed, 'Exactly one PA-ENC-TIMESTAMP is required.');
    }
    let encryptedTimestamp;
    try { encryptedTimestamp = decodeEncryptedData(timestamps[0].value); }
    catch { return this.error(target.domain, KDC_ERROR.preauthFailed, 'PA-ENC-TIMESTAMP is malformed.'); }
    const etype = encryptedTimestamp.etype;
    if (!offered.includes(etype) || (etype !== 17 && etype !== 18)) {
      return this.error(target.domain, KDC_ERROR.etypeNotSupported, 'PA-ENC-TIMESTAMP uses an encryption type not offered by the client.');
    }

    let timestampPlaintext: Uint8Array | null = null;
    let timestamp: { timestamp: Date; microseconds?: number };
    try {
      const decrypted = await this.keyVault.withKeySet(clientScope, clientReference, keys =>
        kerberosAesDecrypt(etype === 18 ? keys.aes256 : keys.aes128, 1, encryptedTimestamp.cipher, this.cryptoProvider)
      );
      if (!decrypted) return this.error(target.domain, KDC_ERROR.preauthFailed, 'The client Kerberos key could not be read.');
      timestampPlaintext = decrypted;
      timestamp = decodePaEncTsEnc(decrypted);
    } catch {
      return this.error(target.domain, KDC_ERROR.preauthFailed, 'PA-ENC-TIMESTAMP could not be authenticated.');
    } finally {
      // The decrypted ASN.1 timestamp contains no key, but clear the transient
      // buffer after parsing so no pre-authentication plaintext is retained.
      timestampPlaintext?.fill(0);
    }

    const now = Math.floor(this.now() / 1000) * 1000;
    if (Math.abs(now - timestamp.timestamp.getTime()) > MAX_CLOCK_SKEW_MS) {
      return this.error(target.domain, KDC_ERROR.clockSkew, 'Client and KDC clocks differ by more than five minutes.');
    }
    const replayKey = [labId, target.domain.id, user.objectSid, timestamp.timestamp.getTime(), timestamp.microseconds ?? 0].join(':');
    for (const [key, record] of this.replay) if (record.expiresAt <= now) this.replay.delete(key);
    const requestDigest = toHex(payload);
    const existingReplay = this.replay.get(replayKey);
    if (existingReplay) {
      // A byte-identical retransmission from the same Machine and address is
      // the required UDP-to-TCP retry after KRB_ERR_RESPONSE_TOO_BIG. Any
      // modified request or different source is a replay and is rejected.
      if (existingReplay.sourceMachineId === path.sourceMachineId
        && existingReplay.sourceAddress === path.sourceAddress
        && existingReplay.requestDigest === requestDigest) {
        return existingReplay.response.slice();
      }
      return this.error(target.domain, KDC_ERROR.repeat, 'The pre-authentication timestamp has already been used.');
    }

    const krbtgt = await this.getKrbtgtKey(labId, target.domain, target);
    if (!krbtgt) return this.error(target.domain, KDC_ERROR.preauthFailed, 'The Domain krbtgt AES key is unavailable.');
    const krbtgtObject = getKrbtgtObject(target);
    if (!krbtgtObject) return this.error(target.domain, KDC_ERROR.preauthFailed, 'The Domain krbtgt account is unavailable.');

    const nowDate = new Date(now);
    if (request.till.getTime() <= now) {
      return this.error(target.domain, KDC_ERROR.neverValid, 'The requested ticket lifetime has already expired.');
    }
    if (request.from && request.from.getTime() > now + MAX_CLOCK_SKEW_MS) {
      return this.error(target.domain, KDC_ERROR.badOption, 'Postdated initial tickets are not supported.');
    }
    const starttime = request.from && request.from.getTime() > now ? request.from : nowDate;
    const endtime = new Date(Math.min(request.till.getTime(), now + MAX_TICKET_LIFETIME_MS));
    if (endtime.getTime() <= starttime.getTime()) {
      return this.error(target.domain, KDC_ERROR.neverValid, 'The requested ticket lifetime is shorter than its start time.');
    }
    let renewTill: Date | undefined;
    if (bitSet(request.kdcOptions, 8)) {
      const requestedRenew = request.rtime?.getTime() ?? now + MAX_RENEWABLE_LIFETIME_MS;
      if (requestedRenew <= now) {
        return this.error(target.domain, KDC_ERROR.badOption, 'The requested renewable lifetime has already expired.');
      }
      renewTill = new Date(Math.min(requestedRenew, now + MAX_RENEWABLE_LIFETIME_MS));
      if (renewTill.getTime() < endtime.getTime()) {
        return this.error(target.domain, KDC_ERROR.badOption, 'Renewable lifetime cannot end before the initial ticket.');
      }
    }
    const flagPositions = [9, 10, 12];
    if (bitSet(request.kdcOptions, 1)) flagPositions.push(1);
    if (renewTill) flagPositions.push(8);
    const flags = kerberosFlags(...flagPositions);
    const sessionKey = this.cryptoProvider.getRandomValues(new Uint8Array(etype === 18 ? 32 : 16));
    let ticketPlaintext: Uint8Array | null = null;
    let replyPlaintext: Uint8Array | null = null;
    try {
      const ticketPartBase: KerberosEncTicketPart = {
        flags,
        key: { etype, value: sessionKey },
        crealm: realm,
        cname: { nameType: request.cname.nameType, nameString: [...request.cname.nameString] },
        authtime: nowDate,
        starttime,
        endtime,
        ...(renewTill ? { renewTill } : {})
      };
      const pac = await this.keyVault.withKeySet(krbtgt.scope, krbtgt.reference, keys =>
        signPacTgt(pacBaseBuffers(lab, target.domain, target.dc, user, nowDate),
          keyForEtype(keys, etype))
      );
      if (!pac) return this.error(target.domain, KDC_ERROR.preauthFailed, 'The KDC could not sign the TGT PAC.');
      const authorizationData = encodePacAuthorizationData(pac);
      pac.fill(0);
      ticketPlaintext = encodeEncTicketPart({ ...ticketPartBase, authorizationData });
      for (const element of authorizationData) element.data.fill(0);
      const ticketCipher = await this.keyVault.withKeySet(krbtgt.scope, krbtgt.reference, keys =>
        kerberosAesEncrypt(etype === 18 ? keys.aes256 : keys.aes128, 2, ticketPlaintext!, this.cryptoProvider)
      );
      if (!ticketCipher) return this.error(target.domain, KDC_ERROR.preauthFailed, 'The Domain krbtgt key could not be decrypted.');
      replyPlaintext = encodeEncAsRepPart({
        key: { etype, value: sessionKey },
        nonce: request.nonce,
        flags,
        authtime: nowDate,
        starttime,
        endtime,
        ...(renewTill ? { renewTill } : {}),
        srealm: realm,
        sname: principalName(realm)
      });
      const replyCipher = await this.keyVault.withKeySet(clientScope, clientReference, keys =>
        kerberosAesEncrypt(etype === 18 ? keys.aes256 : keys.aes128, 3, replyPlaintext!, this.cryptoProvider)
      );
      if (!replyCipher) return this.error(target.domain, KDC_ERROR.preauthFailed, 'The client Kerberos key could not be decrypted.');
      const response = encodeAsRep({
        crealm: realm,
        cname: { nameType: request.cname.nameType, nameString: [...request.cname.nameString] },
        ticket: {
          realm,
          sname: principalName(realm),
          encryptedPart: { etype, kvno: krbtgt.reference.kvno, cipher: ticketCipher }
        },
        encryptedPart: { etype, kvno: clientReference.kvno, cipher: replyCipher }
      });
      if (this.replay.size >= MAX_REPLAY_ENTRIES) {
        let oldestKey: string | null = null;
        let oldestExpiry = Number.POSITIVE_INFINITY;
        for (const [key, record] of this.replay) {
          if (record.expiresAt < oldestExpiry) {
            oldestKey = key;
            oldestExpiry = record.expiresAt;
          }
        }
        if (oldestKey) this.replay.delete(oldestKey);
      }
      this.replay.set(replayKey, {
        expiresAt: now + MAX_CLOCK_SKEW_MS,
        sourceMachineId: path.sourceMachineId,
        sourceAddress: path.sourceAddress,
        requestDigest,
        response: response.slice()
      });
      return response;
    } finally {
      sessionKey.fill(0);
      ticketPlaintext?.fill(0);
      replyPlaintext?.fill(0);
    }
  }
}
)) return null;
  return {
    labId, domainId: domain.id, principalSid: object.objectSid,
    principalName, realm: domain.dnsName, kind
  };
}

function krbtgtScope(labId: string, domain: DomainState, object: DirectoryObjectRecord): KerberosKeyScope | null {
  if (!object.objectSid) return null;
  return {
    labId, domainId: domain.id, principalSid: object.objectSid,
    principalName: 'krbtgt', realm: domain.dnsName, kind: 'krbtgt'
  };
}

const MAX_FILETIME = 0x7fffffffffffffffn;
const PAC_GROUP_ATTRIBUTES = 0x00000007;
const PAC_AUTHENTICATION_AUTHORITY_ASSERTED_IDENTITY = 'S-1-18-1';

function pacLogonInfo(
  lab: LabRecord,
  domain: DomainState,
  dc: DomainControllerState,
  user: DirectoryObjectRecord,
  now: Date
): PacLogonInfo {
  requireKdc(!!user.objectSid, 'PAC principal has no objectSid.');
  const domainPrefix = domain.domainSid + '-';
  const groupRids = new Set<number>();
  for (const sid of buildTokenSids(lab, user, domain.domainSid)) {
    if (!sid.startsWith(domainPrefix) || sid.toUpperCase() === user.objectSid!.toUpperCase()) continue;
    const rid = Number(sid.slice(domainPrefix.length));
    if (Number.isSafeInteger(rid) && rid >= 0 && rid <= 0xffffffff) groupRids.add(rid);
  }
  const primaryGroupId = integerAttribute(user, 'primaryGroupID') ?? 513;
  groupRids.add(primaryGroupId);
  const userRid = Number(user.objectSid.split('-').pop());
  requireKdc(Number.isSafeInteger(userRid) && userRid >= 0 && userRid <= 0xffffffff,
    'PAC principal SID does not contain a valid RID.');
  const username = stringAttribute(user, 'sAMAccountName') || user.rdnValue;
  const machineName = lab.blueprint.machines[dc.machineId]?.displayName || '';
  const logonCount = Math.max(0, Math.min(0xffff, integerAttribute(user, 'logonCount') ?? 0));
  return {
    logonTime: fileTimeFromDate(now),
    logoffTime: MAX_FILETIME,
    kickOffTime: MAX_FILETIME,
    passwordLastSet: 0n,
    passwordCanChange: 0n,
    passwordMustChange: MAX_FILETIME,
    effectiveName: username,
    // This KDC profile issues network-service tickets, not interactive logons.
    fullName: '',
    logonScript: '',
    profilePath: '',
    homeDirectory: '',
    homeDirectoryDrive: '',
    logonCount,
    badPasswordCount: 0,
    userId: userRid,
    primaryGroupId,
    groupIds: [...groupRids].sort((left, right) => left - right)
      .map(relativeId => ({ relativeId, attributes: PAC_GROUP_ATTRIBUTES })),
    userFlags: 0x20,
    userSessionKey: new Uint8Array(16),
    logonServer: machineName.toUpperCase(),
    logonDomainName: domain.netbiosName,
    logonDomainId: domain.domainSid,
    reserved1: [0, 0],
    userAccountControl: integerAttribute(user, 'userAccountControl') ?? 512,
    subAuthStatus: 0,
    lastSuccessfulILogon: MAX_FILETIME,
    lastFailedILogon: MAX_FILETIME,
    failedILogonCount: 0,
    reserved3: 0,
    extraSids: [{ sid: PAC_AUTHENTICATION_AUTHORITY_ASSERTED_IDENTITY, attributes: PAC_GROUP_ATTRIBUTES }],
    resourceGroupIds: []
  };
}

function pacBaseBuffers(
  lab: LabRecord,
  domain: DomainState,
  dc: DomainControllerState,
  user: DirectoryObjectRecord,
  now: Date
): PacBuffer[] {
  const username = stringAttribute(user, 'sAMAccountName') || user.rdnValue;
  return [
    { type: PAC_BUFFER_TYPE.LOGON_INFO, data: encodePacLogonInfo(pacLogonInfo(lab, domain, dc, user, now)) },
    { type: PAC_BUFFER_TYPE.CLIENT_INFO, data: encodePacClientInfo(fileTimeFromDate(now), username) },
    { type: PAC_BUFFER_TYPE.REQUESTOR_SID, data: encodePacRequestorSid(user.objectSid!) }
  ];
}

function keyForEtype(keys: { aes128: Uint8Array; aes256: Uint8Array }, etype: number): Uint8Array {
  if (etype === 18) return keys.aes256;
  if (etype === 17) return keys.aes128;
  throw new Error('PAC signing requires AES128 or AES256.');
}

function principalName(value: string): KerberosPrincipalName {
  return { nameType: 2, nameString: ['krbtgt', value.toUpperCase()] };
}

export class KerberosKdcEngine {
  private readonly replay: Map<string, KerberosReplayRecord>;
  private readonly tgsReplay: Map<string, KerberosReplayRecord>;

  constructor(
    private readonly repository: LabRepository,
    private readonly network: Pick<NetworkEngine, 'deliverUdp' | 'deliverTcpPdu'>,
    private readonly keyVault: KerberosKeyVault,
    private readonly now: () => number = () => Date.now(),
    private readonly cryptoProvider: Crypto = globalThis.crypto
  ) {
    const owner = repository as object;
    this.replay = replayCaches.get(owner) || new Map<string, KerberosReplayRecord>();
    replayCaches.set(owner, this.replay);
    this.tgsReplay = tgsReplayCaches.get(owner) || new Map<string, KerberosReplayRecord>();
    tgsReplayCaches.set(owner, this.tgsReplay);
  }

  async exchangeAs(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    serverAddress: string,
    transport: KerberosTransport,
    requestPayload: Uint8Array,
    correlationId: string = this.cryptoProvider.randomUUID()
  ): Promise<Result<KerberosExchangeResult>> {
    if (transport !== 'udp' && transport !== 'tcp') return fail('KDC_INVALID_TRANSPORT', 'Kerberos supports UDP or TCP transport.');
    if (!(requestPayload instanceof Uint8Array) || requestPayload.length < 1
      || requestPayload.length > MAX_TCP_PDU - (transport === 'tcp' ? 4 : 0)) {
      return fail('KDC_INVALID_REQUEST', 'Kerberos request payload is empty or exceeds the supported size.');
    }
    let lab: LabRecord;
    try { lab = await this.repository.getLab(labId); }
    catch { return fail('KDC_SERVER_UNAVAILABLE', 'The Lab state could not be read.'); }
    const caller = lab.runtimeState.machines[callerMachineId];
    const callerFacts = lab.runtimeState.machineCapabilities[callerMachineId];
    if (!caller || caller.powerState !== 'running' || caller.bootState !== 'ready'
      || !callerFacts || callerFacts.runtimeId !== runtimeId) {
      return fail('KDC_CALLER_NOT_READY', 'The calling Machine Runtime is not active.');
    }
    const wireRequest = transport === 'tcp' ? encodeTcpFrame(requestPayload) : requestPayload;
    if ((transport === 'udp' && wireRequest.length > MAX_UDP_PAYLOAD)
      || (transport === 'tcp' && wireRequest.length > MAX_TCP_PDU)) {
      return fail('KDC_REQUEST_TOO_BIG', 'Kerberos request exceeds the selected transport limit.');
    }
    const sourcePort = randomSourcePort(this.cryptoProvider);
    const delivery = transport === 'udp'
      ? await this.network.deliverUdp(labId, {
          sourceMachineId: callerMachineId, sourcePort, destinationAddress: serverAddress,
          destinationPort: 88, payload: wireRequest, correlationId
        })
      : await this.network.deliverTcpPdu(labId, {
          sourceMachineId: callerMachineId, sourcePort, destinationAddress: serverAddress,
          destinationPort: 88, payload: wireRequest, correlationId
        });
    if (!delivery.ok) return fail('KDC_TRANSPORT_FAILURE', delivery.error.message, { causeCode: delivery.error.code });
    const path = delivery.result;
    if (path.sourceMachineId !== callerMachineId || path.destinationAddress !== serverAddress
      || path.destinationPort !== 88 || path.payloadLength !== wireRequest.length) {
      return fail('KDC_ENDPOINT_CHANGED', 'Kerberos request reached an unexpected network endpoint.');
    }
    let message: Uint8Array;
    try { message = transport === 'tcp' ? decodeTcpFrame(wireRequest) : wireRequest; }
    catch (cause) { return fail('KDC_PROTOCOL_ERROR', cause instanceof Error ? cause.message : 'Invalid Kerberos transport frame.'); }

    let targetLab: LabRecord;
    try { targetLab = await this.repository.getLab(labId); }
    catch { return fail('KDC_SERVER_UNAVAILABLE', 'The destination Domain Controller state could not be read.'); }
    const target = getKdcTarget(targetLab, path, this.now());
    if (!target) return fail('KDC_SERVER_UNAVAILABLE', 'The destination is not an active AD DS KDC endpoint.');

    let response: Uint8Array;
    try { response = await this.dispatchAs(labId, targetLab, target, message, path); }
    catch (cause) {
      return fail('KDC_PROTOCOL_ERROR', cause instanceof Error ? cause.message : 'Kerberos AS processing failed.');
    }
    if (transport === 'udp' && response.length > MAX_UDP_PAYLOAD) {
      response = this.error(target.domain, KDC_ERROR.responseTooBig, 'Response too large for UDP; retry over TCP.');
    }
    if (transport === 'tcp' && response.length > MAX_TCP_PDU - 4) {
      return fail('KDC_RESPONSE_TOO_BIG', 'Kerberos response exceeds the supported TCP PDU size.');
    }
    const wireResponse = transport === 'tcp' ? encodeTcpFrame(response) : response;
    const reverse = transport === 'udp'
      ? await this.network.deliverUdp(labId, {
          sourceMachineId: path.destinationMachineId, sourcePort: 88, destinationAddress: path.sourceAddress,
          destinationPort: path.sourcePort, payload: wireResponse, correlationId
        })
      : await this.network.deliverTcpPdu(labId, {
          sourceMachineId: path.destinationMachineId, sourcePort: 88, destinationAddress: path.sourceAddress,
          destinationPort: path.sourcePort, payload: wireResponse, correlationId
        });
    if (!reverse.ok) return fail('KDC_RESPONSE_UNREACHABLE', reverse.error.message, { causeCode: reverse.error.code });
    if (!sameReversePath(path, reverse.result) || reverse.result.payloadLength !== wireResponse.length) {
      return fail('KDC_RESPONSE_ENDPOINT_CHANGED', 'Kerberos response did not return to the original client endpoint.');
    }
    return { ok: true, result: {
      transport, serverAddress, serverMachineId: path.destinationMachineId,
      response, responsePayloadLength: response.length
    } };
  }

  async exchangeTgs(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    serverAddress: string,
    transport: KerberosTransport,
    requestPayload: Uint8Array,
    correlationId: string = this.cryptoProvider.randomUUID()
  ): Promise<Result<KerberosExchangeResult>> {
    if (transport !== 'udp' && transport !== 'tcp') return fail('KDC_INVALID_TRANSPORT', 'Kerberos supports UDP or TCP transport.');
    if (!(requestPayload instanceof Uint8Array) || requestPayload.length < 1
      || requestPayload.length > MAX_TCP_PDU - (transport === 'tcp' ? 4 : 0)) {
      return fail('KDC_INVALID_REQUEST', 'Kerberos TGS request payload is empty or exceeds the supported size.');
    }
    let lab: LabRecord;
    try { lab = await this.repository.getLab(labId); }
    catch { return fail('KDC_SERVER_UNAVAILABLE', 'The Lab state could not be read.'); }
    const caller = lab.runtimeState.machines[callerMachineId];
    const callerFacts = lab.runtimeState.machineCapabilities[callerMachineId];
    if (!caller || caller.powerState !== 'running' || caller.bootState !== 'ready'
      || !callerFacts || callerFacts.runtimeId !== runtimeId) {
      return fail('KDC_CALLER_NOT_READY', 'The calling Machine Runtime is not active.');
    }
    const wireRequest = transport === 'tcp' ? encodeTcpFrame(requestPayload) : requestPayload;
    if ((transport === 'udp' && wireRequest.length > MAX_UDP_PAYLOAD)
      || (transport === 'tcp' && wireRequest.length > MAX_TCP_PDU)) {
      return fail('KDC_REQUEST_TOO_BIG', 'Kerberos TGS request exceeds the selected transport limit.');
    }
    const sourcePort = randomSourcePort(this.cryptoProvider);
    const delivery = transport === 'udp'
      ? await this.network.deliverUdp(labId, {
          sourceMachineId: callerMachineId, sourcePort, destinationAddress: serverAddress,
          destinationPort: 88, payload: wireRequest, correlationId
        })
      : await this.network.deliverTcpPdu(labId, {
          sourceMachineId: callerMachineId, sourcePort, destinationAddress: serverAddress,
          destinationPort: 88, payload: wireRequest, correlationId
        });
    if (!delivery.ok) return fail('KDC_TRANSPORT_FAILURE', delivery.error.message, { causeCode: delivery.error.code });
    const path = delivery.result;
    if (path.sourceMachineId !== callerMachineId || path.destinationAddress !== serverAddress
      || path.destinationPort !== 88 || path.payloadLength !== wireRequest.length) {
      return fail('KDC_ENDPOINT_CHANGED', 'Kerberos TGS request reached an unexpected network endpoint.');
    }
    let message: Uint8Array;
    try { message = transport === 'tcp' ? decodeTcpFrame(wireRequest) : wireRequest; }
    catch (cause) { return fail('KDC_PROTOCOL_ERROR', cause instanceof Error ? cause.message : 'Invalid Kerberos TCP frame.'); }

    let targetLab: LabRecord;
    try { targetLab = await this.repository.getLab(labId); }
    catch { return fail('KDC_SERVER_UNAVAILABLE', 'The destination Domain Controller state could not be read.'); }
    const target = getKdcTarget(targetLab, path, this.now());
    if (!target) return fail('KDC_SERVER_UNAVAILABLE', 'The destination is not an active AD DS KDC endpoint.');

    let response: Uint8Array;
    try { response = await this.dispatchTgs(labId, targetLab, target, message, path); }
    catch (cause) {
      return fail('KDC_PROTOCOL_ERROR', cause instanceof Error ? cause.message : 'Kerberos TGS processing failed.');
    }
    if (transport === 'udp' && response.length > MAX_UDP_PAYLOAD) {
      response = this.error(target.domain, KDC_ERROR.responseTooBig, 'Response too large for UDP; retry over TCP.');
    }
    if (transport === 'tcp' && response.length > MAX_TCP_PDU - 4) {
      return fail('KDC_RESPONSE_TOO_BIG', 'Kerberos TGS response exceeds the supported TCP PDU size.');
    }
    const wireResponse = transport === 'tcp' ? encodeTcpFrame(response) : response;
    const reverse = transport === 'udp'
      ? await this.network.deliverUdp(labId, {
          sourceMachineId: path.destinationMachineId, sourcePort: 88, destinationAddress: path.sourceAddress,
          destinationPort: path.sourcePort, payload: wireResponse, correlationId
        })
      : await this.network.deliverTcpPdu(labId, {
          sourceMachineId: path.destinationMachineId, sourcePort: 88, destinationAddress: path.sourceAddress,
          destinationPort: path.sourcePort, payload: wireResponse, correlationId
        });
    if (!reverse.ok) return fail('KDC_RESPONSE_UNREACHABLE', reverse.error.message, { causeCode: reverse.error.code });
    if (!sameReversePath(path, reverse.result) || reverse.result.payloadLength !== wireResponse.length) {
      return fail('KDC_RESPONSE_ENDPOINT_CHANGED', 'Kerberos TGS response did not return to the original client endpoint.');
    }
    return { ok: true, result: {
      transport, serverAddress, serverMachineId: path.destinationMachineId,
      response, responsePayloadLength: response.length
    } };
  }

  private async dispatchTgs(
    labId: string,
    lab: LabRecord,
    target: KdcTarget,
    payload: Uint8Array,
    path: HostUdpDeliveryPath
  ): Promise<Uint8Array> {
    let request: KerberosTgsReq;
    try { request = decodeTgsReq(payload); }
    catch { throw new Error('The KDC received a malformed TGS-REQ DER message.'); }

    const realm = target.domain.dnsName.toUpperCase();
    const body = request.body;
    if (body.realm.toUpperCase() !== realm) {
      return this.error(target.domain, KDC_ERROR.wrongRealm, 'The requested TGS realm is not hosted by this KDC.');
    }
    if (body.sname.nameType !== 2 || body.sname.nameString.length !== 2
      || body.sname.nameString.some(value => !value || value.length > 256)) {
      return this.error(target.domain, KDC_ERROR.servicePrincipalUnknown, 'The requested service principal name is invalid.');
    }
    const supportedOptions = new Set([1, 8, 15, 27]);
    for (let position = 0; position < 32; position += 1) {
      if (bitSet(body.kdcOptions, position) && !supportedOptions.has(position)) {
        return this.error(target.domain, KDC_ERROR.badOption, 'The requested TGS KDC option is not supported.');
      }
    }
    if (request.padata.some(value => value.type !== 1)) {
      return this.error(target.domain, KDC_ERROR.padataTypeNotSupported,
        'Only PA-TGS-REQ is supported until the remaining Kerberos PA-DATA types are implemented.');
    }
    const paTgsReq = request.padata.filter(value => value.type === 1);
    if (paTgsReq.length !== 1) {
      return this.error(target.domain, KDC_ERROR.badIntegrity, 'TGS-REQ must contain exactly one PA-TGS-REQ.');
    }
    let apReq;
    try { apReq = decodeApReq(paTgsReq[0].value); }
    catch { return this.error(target.domain, KDC_ERROR.badIntegrity, 'PA-TGS-REQ does not contain a valid AP-REQ.'); }
    if (apReq.apOptions.some(value => value !== 0)) {
      return this.error(target.domain, KDC_ERROR.badOption, 'AP-REQ options are not supported by this KDC profile.');
    }

    const tgt = apReq.ticket;
    if (tgt.realm.toUpperCase() !== realm || tgt.sname.nameType !== 2
      || tgt.sname.nameString.length !== 2
      || tgt.sname.nameString[0].toLowerCase() !== 'krbtgt'
      || tgt.sname.nameString[1].toUpperCase() !== realm) {
      return this.error(target.domain, KDC_ERROR.badIntegrity, 'The presented ticket is not a TGT for this realm.');
    }
    const krbtgtObject = getKrbtgtObject(target);
    const krbtgtKeyScope = krbtgtObject && krbtgtScope(labId, target.domain, krbtgtObject);
    if (!krbtgtKeyScope) {
      return this.error(target.domain, KDC_ERROR.serviceUnavailable, 'The Domain krbtgt key scope is unavailable.');
    }
    const krbtgtReferences = await this.keyVault.listReferences(krbtgtKeyScope);
    const krbtgtReference = tgt.encryptedPart.kvno === undefined
      ? null
      : krbtgtReferences.find(reference => reference.kvno === tgt.encryptedPart.kvno);
    const ticketEtype = tgt.encryptedPart.etype;
    if (!krbtgtReference || (ticketEtype !== 17 && ticketEtype !== 18)
      || !krbtgtReference.etypes.includes(ticketEtype)) {
      return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGT key version or encryption type is unavailable.');
    }

    let tgtPlaintext: Uint8Array | null = null;
    let ticketPart: ReturnType<typeof decodeEncTicketPart> | null = null;
    try {
      const decrypted = await this.keyVault.withKeySet(krbtgtKeyScope, krbtgtReference, keys =>
        kerberosAesDecrypt(ticketEtype === 18 ? keys.aes256 : keys.aes128, 2,
          tgt.encryptedPart.cipher, this.cryptoProvider)
      );
      if (!decrypted) return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGT could not be decrypted.');
      tgtPlaintext = decrypted;
      try { ticketPart = decodeEncTicketPart(decrypted); }
      catch { return this.error(target.domain, KDC_ERROR.badIntegrity, 'The decrypted TGT EncTicketPart is malformed.'); }
    } catch {
      return this.error(target.domain, KDC_ERROR.badIntegrity, 'TGT integrity verification failed.');
    } finally {
      tgtPlaintext?.fill(0);
    }
    if (!ticketPart) return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGT EncTicketPart is unavailable.');

    let authenticator: ReturnType<typeof decodeAuthenticator> | null = null;
    try {
      const now = Math.floor(this.now() / 1000) * 1000;
      const tgtFlags = ticketPart.flags;
      if (bitSet(tgtFlags, 7)) {
        return this.error(target.domain, KDC_ERROR.clientRevoked, 'The presented TGT is marked invalid.');
      }
      if (ticketPart.starttime.getTime() > now + MAX_CLOCK_SKEW_MS) {
        return this.error(target.domain, KDC_ERROR.ticketNotYetValid, 'The presented TGT is not yet valid.');
      }
      if (ticketPart.endtime.getTime() <= now
        || (ticketPart.renewTill && ticketPart.renewTill.getTime() <= now)) {
        return this.error(target.domain, KDC_ERROR.ticketExpired, 'The presented TGT has expired.');
      }
      if (ticketPart.crealm.toUpperCase() !== realm
        || ticketPart.cname.nameType !== 1 || ticketPart.cname.nameString.length !== 1) {
        return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGT client identity is invalid.');
      }
      if (body.cname && (body.cname.nameType !== ticketPart.cname.nameType
        || body.cname.nameString.map(value => value.toLowerCase()).join('/') !==
          ticketPart.cname.nameString.map(value => value.toLowerCase()).join('/'))) {
        return this.error(target.domain, KDC_ERROR.badIntegrity, 'KDC-REQ-BODY cname does not match the TGT client.');
      }

      const clientName = ticketPart.cname.nameString[0].toLowerCase();
      const clientMatches = Object.values(target.replica.objects).filter(object =>
        object.lifecycle === 'live' && object.objectClasses.includes('user')
        && !object.objectClasses.includes('computer')
        && stringAttribute(object, 'sAMAccountName')?.toLowerCase() === clientName);
      if (clientMatches.length !== 1) {
        return this.error(target.domain, KDC_ERROR.clientPrincipalUnknown, 'The TGT client principal no longer resolves uniquely.');
      }
      const client = clientMatches[0];
      if ((integerAttribute(client, 'userAccountControl') ?? 512) & 0x0002) {
        return this.error(target.domain, KDC_ERROR.clientRevoked, 'The TGT client account is disabled.');
      }

      // A valid krbtgt-encrypted ticket is not enough: bind its PAC identity to
      // the current Directory object so a renamed/deleted account cannot be
      // silently replaced by a newly-created account with the same sAMAccountName.
      let tgtPac: Uint8Array | null = null;
      let tgtPacBuffers: PacBuffer[] = [];
      try {
        tgtPac = decodePacAuthorizationData(ticketPart.authorizationData || []);
        if (!tgtPac) {
          return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGT has no AD-WIN2K-PAC authorization data.');
        }
        tgtPacBuffers = decodePac(tgtPac);
        const logonInfo = tgtPacBuffers.find(buffer => buffer.type === PAC_BUFFER_TYPE.LOGON_INFO);
        const clientInfoBuffer = tgtPacBuffers.find(buffer => buffer.type === PAC_BUFFER_TYPE.CLIENT_INFO);
        const requestorSidBuffer = tgtPacBuffers.find(buffer => buffer.type === PAC_BUFFER_TYPE.REQUESTOR_SID);
        if (!logonInfo || logonInfo.data.length < 20 || logonInfo.data[0] !== 1 || logonInfo.data[1] !== 0x10
          || !clientInfoBuffer || !requestorSidBuffer || !client.objectSid) {
          return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGT PAC is missing required logon, client or requestor identity data.');
        }
        const pacClient = decodePacClientInfo(clientInfoBuffer.data);
        const requestorSid = decodePacRequestorSid(requestorSidBuffer.data);
        if (requestorSid.toUpperCase() !== client.objectSid.toUpperCase()
          || pacClient.accountName.toLowerCase() !== clientName
          || pacClient.clientId !== fileTimeFromDate(ticketPart.authtime)) {
          return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGT PAC identity does not match the current Directory principal.');
        }
        const pacSignatureValid = await this.keyVault.withKeySet(krbtgtKeyScope, krbtgtReference, keys =>
          verifyPacTgtSignatures(tgtPac!, keyForEtype(keys, ticketEtype))
        );
        if (!pacSignatureValid) {
          return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGT PAC server and KDC signatures are invalid.');
        }
      } catch {
        return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGT PAC could not be decoded or verified.');
      } finally {
        tgtPac?.fill(0);
        for (const buffer of tgtPacBuffers) buffer.data.fill(0);
      }

      if (ticketPart.key.etype !== 17 && ticketPart.key.etype !== 18) {
        return this.error(target.domain, KDC_ERROR.etypeNotSupported, 'The TGT session key uses an unsupported encryption type.');
      }
      if ((ticketPart.key.etype === 17 && ticketPart.key.value.length !== 16)
        || (ticketPart.key.etype === 18 && ticketPart.key.value.length !== 32)) {
        return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGT session key length is invalid.');
      }
      if (apReq.authenticator.etype !== ticketPart.key.etype || apReq.authenticator.kvno !== undefined) {
        return this.error(target.domain, KDC_ERROR.badIntegrity, 'The AP-REQ Authenticator encryption type is inconsistent with the TGT session key.');
      }

      let authenticatorPlaintext: Uint8Array | null = null;
      try {
        authenticatorPlaintext = await kerberosAesDecrypt(ticketPart.key.value, 7,
          apReq.authenticator.cipher, this.cryptoProvider);
        authenticator = decodeAuthenticator(authenticatorPlaintext);
      } catch {
        return this.error(target.domain, KDC_ERROR.badIntegrity, 'The AP-REQ Authenticator could not be authenticated.');
      } finally {
        authenticatorPlaintext?.fill(0);
      }
      if (!authenticator) {
        return this.error(target.domain, KDC_ERROR.badIntegrity, 'The AP-REQ Authenticator is unavailable.');
      }
      if (authenticator.crealm.toUpperCase() !== ticketPart.crealm.toUpperCase()
        || authenticator.cname.nameType !== ticketPart.cname.nameType
        || authenticator.cname.nameString.map(value => value.toLowerCase()).join('/') !==
          ticketPart.cname.nameString.map(value => value.toLowerCase()).join('/')) {
        return this.error(target.domain, KDC_ERROR.badIntegrity, 'Authenticator client identity does not match the TGT.');
      }
      const expectedChecksumType = ticketPart.key.etype === 18 ? 16 : 15;
      if (!authenticator.checksum || authenticator.checksum.type !== expectedChecksumType
        || authenticator.checksum.value.length !== 12) {
        return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGS Authenticator must include the matching AES keyed checksum.');
      }
      const requestBody = encodeKdcReqBody(body);
      if (!await kerberosAesVerifyChecksum(ticketPart.key.value, 6, requestBody,
        authenticator.checksum.value, this.cryptoProvider)) {
        return this.error(target.domain, KDC_ERROR.badIntegrity, 'The TGS Authenticator checksum does not match KDC-REQ-BODY.');
      }
      if (Math.abs(now - authenticator.ctime.getTime()) > MAX_CLOCK_SKEW_MS) {
        return this.error(target.domain, KDC_ERROR.clockSkew, 'TGS Authenticator time differs from the KDC by more than five minutes.');
      }

      const replayKey = [labId, target.domain.id, client.objectSid,
        authenticator.ctime.getTime(), authenticator.cusec].join(':');
      for (const [key, record] of this.tgsReplay) if (record.expiresAt <= now) this.tgsReplay.delete(key);
      const requestDigest = toHex(payload);
      const existingReplay = this.tgsReplay.get(replayKey);
      if (existingReplay) {
        if (existingReplay.sourceMachineId === path.sourceMachineId
          && existingReplay.sourceAddress === path.sourceAddress
          && existingReplay.requestDigest === requestDigest) {
          return existingReplay.response.slice();
        }
        return this.error(target.domain, KDC_ERROR.repeat, 'The TGS Authenticator timestamp has already been used.');
      }

      const requestedSpn = body.sname.nameString.join('/').toLowerCase();
      const serviceMatches = Object.values(target.replica.objects).filter(object =>
        object.lifecycle === 'live' && object.objectClasses.includes('user')
        && stringAttributeValues(object, 'servicePrincipalName')
          .some(value => value.toLowerCase() === requestedSpn));
      if (serviceMatches.length === 0) {
        return this.error(target.domain, KDC_ERROR.mustUseUserToUser,
          'No Directory account registers the requested servicePrincipalName; user-to-user authentication is required.');
      }
      if (serviceMatches.length > 1) {
        return this.error(target.domain, KDC_ERROR.principalNotUnique, 'The requested servicePrincipalName is registered on multiple Directory accounts.');
      }
      const serviceAccount = serviceMatches[0];
      if (serviceAccount.objectClasses.includes('computer')) {
        return this.error(target.domain, KDC_ERROR.serviceUnavailable, 'Computer-account service keys are not yet provisioned in the Kerberos Key Vault.');
      }
      if ((integerAttribute(serviceAccount, 'userAccountControl') ?? 512) & 0x0002) {
        return this.error(target.domain, KDC_ERROR.serviceUnavailable, 'The service account is disabled.');
      }
      const serviceCredential = serviceAccount.credentialRef;
      const serviceScope = servicePrincipalScope(labId, target.domain, serviceAccount);
      if (!serviceCredential || serviceCredential.purpose !== 'directory-user-password' || !serviceScope) {
        return this.error(target.domain, KDC_ERROR.serviceUnavailable, 'The service account has no Kerberos AES key binding.');
      }
      const serviceReference = await this.keyVault.referenceById(serviceScope, serviceCredential.id);
      if (!serviceReference) {
        return this.error(target.domain, KDC_ERROR.serviceUnavailable, 'The service account Kerberos key reference is unavailable.');
      }
      const offered = body.etypes.filter((etype, index) =>
        SUPPORTED_ETYPES.includes(etype as 17 | 18) && serviceReference.etypes.includes(etype as 17 | 18)
          && body.etypes.indexOf(etype) === index);
      if (!offered.length) {
        return this.error(target.domain, KDC_ERROR.etypeNotSupported, 'No supported AES encryption type is shared with the service account.');
      }
      const serviceEtype = offered.includes(18) ? 18 : 17;

      const nowDate = new Date(now);
      if (body.till.getTime() <= now) {
        return this.error(target.domain, KDC_ERROR.neverValid, 'The requested service ticket lifetime has already expired.');
      }
      if (body.from && body.from.getTime() > now + MAX_CLOCK_SKEW_MS) {
        return this.error(target.domain, KDC_ERROR.badOption, 'Postdated service tickets are not supported.');
      }
      const starttime = nowDate;
      const endtime = new Date(Math.min(body.till.getTime(), ticketPart.endtime.getTime(), now + MAX_TICKET_LIFETIME_MS));
      if (endtime.getTime() <= starttime.getTime()) {
        return this.error(target.domain, KDC_ERROR.ticketExpired, 'The TGT expires before a service ticket can be issued.');
      }
      let renewTill: Date | undefined;
      const wantsRenewable = bitSet(body.kdcOptions, 8) || bitSet(body.kdcOptions, 27);
      if (wantsRenewable) {
        if (!bitSet(tgtFlags, 8) || !ticketPart.renewTill) {
          return this.error(target.domain, KDC_ERROR.badOption, 'The TGT does not permit a renewable service ticket.');
        }
        const requestedRenew = body.rtime?.getTime() ?? ticketPart.renewTill.getTime();
        renewTill = new Date(Math.min(requestedRenew, ticketPart.renewTill.getTime()));
        if (renewTill.getTime() < endtime.getTime()) {
          return this.error(target.domain, KDC_ERROR.badOption, 'Renewable service-ticket lifetime cannot end before the ticket.');
        }
      }
      const flagPositions: number[] = [];
      if (bitSet(tgtFlags, 1) && bitSet(body.kdcOptions, 1)) flagPositions.push(1);
      if (bitSet(tgtFlags, 10)) flagPositions.push(10);
      if (bitSet(tgtFlags, 12)) flagPositions.push(12);
      if (renewTill) flagPositions.push(8);
      const flags = kerberosFlags(...flagPositions);
      const sessionKey = this.cryptoProvider.getRandomValues(new Uint8Array(serviceEtype === 18 ? 32 : 16));
      let ticketPlaintext: Uint8Array | null = null;
      let replyPlaintext: Uint8Array | null = null;
      let ticketChecksumInput: Uint8Array | null = null;
      let servicePac: Uint8Array | null = null;
      let serviceAuthorizationData: ReturnType<typeof encodePacAuthorizationData> | null = null;
      try {
        const ticketPartBase: KerberosEncTicketPart = {
          flags,
          key: { etype: serviceEtype, value: sessionKey },
          crealm: ticketPart.crealm,
          cname: { nameType: ticketPart.cname.nameType, nameString: [...ticketPart.cname.nameString] },
          authtime: ticketPart.authtime,
          starttime,
          endtime,
          ...(renewTill ? { renewTill } : {})
        };
        ticketChecksumInput = encodeEncTicketPartForPacChecksum({
          ...ticketPartBase,
          authorizationData: encodePacAuthorizationData(Uint8Array.of(0))
        });
        const serviceSignatureTypes = new Set<number>([
          PAC_BUFFER_TYPE.SERVER_CHECKSUM,
          PAC_BUFFER_TYPE.KDC_CHECKSUM,
          PAC_BUFFER_TYPE.TICKET_CHECKSUM,
          PAC_BUFFER_TYPE.EXTENDED_KDC_CHECKSUM
        ]);
        const baseBuffers = decodePac(ticketPart.authorizationData
          ? (decodePacAuthorizationData(ticketPart.authorizationData) || new Uint8Array())
          : new Uint8Array()).filter(buffer => !serviceSignatureTypes.has(buffer.type));
        try {
          servicePac = await this.keyVault.withKeySet(serviceScope, serviceReference, serviceKeys =>
            this.keyVault.withKeySet(krbtgtKeyScope, krbtgtReference, krbtgtKeys =>
              signPac(baseBuffers, {
                serviceKey: keyForEtype(serviceKeys, serviceEtype),
                krbtgtKey: krbtgtKeys.aes256
              }, ticketChecksumInput!)
            )
          );
        } finally {
          for (const buffer of baseBuffers) buffer.data.fill(0);
        }
        if (!servicePac) return this.error(target.domain, KDC_ERROR.serviceUnavailable, 'The KDC could not sign the service-ticket PAC.');
        serviceAuthorizationData = encodePacAuthorizationData(servicePac);
        servicePac.fill(0);
        ticketPlaintext = encodeEncTicketPart({ ...ticketPartBase, authorizationData: serviceAuthorizationData });
        for (const element of serviceAuthorizationData) element.data.fill(0);
        const ticketCipher = await this.keyVault.withKeySet(serviceScope, serviceReference, keys =>
          kerberosAesEncrypt(serviceEtype === 18 ? keys.aes256 : keys.aes128, 2,
            ticketPlaintext!, this.cryptoProvider)
        );
        if (!ticketCipher) return this.error(target.domain, KDC_ERROR.serviceUnavailable, 'The service account key could not be decrypted.');
        const replyKey = authenticator.subkey || ticketPart.key;
        const replyUsage = authenticator.subkey ? 9 : 8;
        replyPlaintext = encodeEncTgsRepPart({
          key: { etype: serviceEtype, value: sessionKey },
          nonce: body.nonce,
          flags,
          authtime: ticketPart.authtime,
          starttime,
          endtime,
          ...(renewTill ? { renewTill } : {}),
          srealm: realm,
          sname: { nameType: body.sname.nameType, nameString: [...body.sname.nameString] }
        });
        const replyCipher = await kerberosAesEncrypt(replyKey.value, replyUsage, replyPlaintext, this.cryptoProvider);
        const response = encodeTgsRep({
          crealm: ticketPart.crealm,
          cname: { nameType: ticketPart.cname.nameType, nameString: [...ticketPart.cname.nameString] },
          ticket: {
            realm,
            sname: { nameType: body.sname.nameType, nameString: [...body.sname.nameString] },
            encryptedPart: { etype: serviceEtype, kvno: serviceReference.kvno, cipher: ticketCipher }
          },
          encryptedPart: { etype: replyKey.etype, cipher: replyCipher },
          padata: []
        });
        if (this.tgsReplay.size >= MAX_REPLAY_ENTRIES) {
          let oldestKey: string | null = null;
          let oldestExpiry = Number.POSITIVE_INFINITY;
          for (const [key, record] of this.tgsReplay) {
            if (record.expiresAt < oldestExpiry) {
              oldestKey = key;
              oldestExpiry = record.expiresAt;
            }
          }
          if (oldestKey) this.tgsReplay.delete(oldestKey);
        }
        this.tgsReplay.set(replayKey, {
          expiresAt: now + MAX_CLOCK_SKEW_MS,
          sourceMachineId: path.sourceMachineId,
          sourceAddress: path.sourceAddress,
          requestDigest,
          response: response.slice()
        });
        return response;
      } finally {
        sessionKey.fill(0);
        ticketChecksumInput?.fill(0);
        servicePac?.fill(0);
        if (serviceAuthorizationData) for (const element of serviceAuthorizationData) element.data.fill(0);
        ticketPlaintext?.fill(0);
        replyPlaintext?.fill(0);
      }
    } finally {
      authenticator?.subkey?.value.fill(0);
      ticketPart.key.value.fill(0);
    }
  }

  private error(domain: DomainState, errorCode: number, text: string, eData?: Uint8Array): Uint8Array {
    const now = new Date(Math.floor(this.now() / 1000) * 1000);
    return encodeKrbError({
      stime: now, susec: 0, errorCode, realm: domain.dnsName.toUpperCase(),
      sname: principalName(domain.dnsName), text, ...(eData ? { eData } : {})
    });
  }

  private async getKrbtgtKey(
    labId: string,
    domain: DomainState,
    target: KdcTarget
  ): Promise<{ scope: KerberosKeyScope; reference: KerberosKeyReference } | null> {
    const object = getKrbtgtObject(target);
    const scope = object && krbtgtScope(labId, domain, object);
    if (!scope) return null;
    let reference = await this.keyVault.currentReference(scope);
    if (!reference) {
      const secret = randomPassword(this.cryptoProvider);
      reference = await this.keyVault.createPasswordKeySet(scope, secret, 4096);
    }
    return { scope, reference };
  }

  private async dispatchAs(
    labId: string,
    lab: LabRecord,
    target: KdcTarget,
    payload: Uint8Array,
    path: HostUdpDeliveryPath
  ): Promise<Uint8Array> {
    let request: KerberosAsReq;
    try { request = decodeAsReq(payload); }
    catch { throw new Error('The KDC received a malformed AS-REQ DER message.'); }
    const realm = target.domain.dnsName.toUpperCase();
    if (request.padata.some(item => item.type !== 2)) {
      return this.error(target.domain, KDC_ERROR.padataTypeNotSupported,
        'Only PA-ENC-TIMESTAMP is supported until the remaining Kerberos PA-DATA types are implemented.');
    }
    if (request.kdcOptions.length !== 4) {
      return this.error(target.domain, KDC_ERROR.badOption, 'Only 32-bit KDCOptions are supported.');
    }
    const supportedOptions = new Set([1, 8]);
    for (let position = 0; position < 32; position += 1) {
      if (bitSet(request.kdcOptions, position) && !supportedOptions.has(position)) {
        return this.error(target.domain, KDC_ERROR.badOption, 'The requested KDC option is not supported.');
      }
    }
    if (request.realm.toUpperCase() !== realm) {
      return this.error(target.domain, KDC_ERROR.wrongRealm, 'The requested realm is not hosted by this KDC.');
    }
    if (request.cname.nameType !== 1 || request.cname.nameString.length !== 1) {
      return this.error(target.domain, KDC_ERROR.clientPrincipalUnknown, 'The requested client principal is not supported.');
    }
    if (request.sname && (request.sname.nameType !== 2 || request.sname.nameString.length !== 2
      || request.sname.nameString[0].toLowerCase() !== 'krbtgt'
      || request.sname.nameString[1].toUpperCase() !== realm)) {
      return this.error(target.domain, KDC_ERROR.servicePrincipalUnknown, 'Only the local krbtgt service is supported by AS exchange.');
    }
    const clientName = request.cname.nameString[0].toLowerCase();
    const matches = Object.values(target.replica.objects).filter(object => object.lifecycle === 'live'
      && object.objectClasses.includes('user') && !object.objectClasses.includes('computer')
      && stringAttribute(object, 'sAMAccountName')?.toLowerCase() === clientName);
    if (matches.length !== 1) {
      return this.error(target.domain, KDC_ERROR.clientPrincipalUnknown, 'The requested client principal does not exist.');
    }
    const user = matches[0];
    if ((integerAttribute(user, 'userAccountControl') ?? 512) & 0x0002) {
      return this.error(target.domain, KDC_ERROR.clientRevoked, 'The client account is disabled.');
    }
    const credential = user.credentialRef;
    const clientScope = principalScope(labId, target.domain, user);
    if (!credential || credential.purpose !== 'directory-user-password' || !clientScope) {
      return this.error(target.domain, KDC_ERROR.preauthFailed, 'The client account has no usable Kerberos key.');
    }
    const clientReference = await this.keyVault.referenceById(clientScope, credential.id);
    if (!clientReference) {
      return this.error(target.domain, KDC_ERROR.preauthFailed, 'The client Kerberos key reference is unavailable.');
    }
    const offered = request.etypes.filter((etype, index) => SUPPORTED_ETYPES.includes(etype as 17 | 18)
      && request.etypes.indexOf(etype) === index);
    if (!offered.length) return this.error(target.domain, KDC_ERROR.etypeNotSupported, 'No supported AES encryption type was offered.');

    const timestamps = request.padata.filter(value => value.type === 2);
    if (!timestamps.length) {
      const hints = offered.map(etype => ({
        etype, salt: clientReference.salt, s2kparams: Uint8Array.of(0, 0, 0x10, 0x00)
      }));
      const methodData = encodeMethodData([encodeEtypeInfo2PaData(hints)]);
      return this.error(target.domain, KDC_ERROR.preauthRequired, 'Additional pre-authentication is required.', methodData);
    }
    if (timestamps.length !== 1) {
      return this.error(target.domain, KDC_ERROR.preauthFailed, 'Exactly one PA-ENC-TIMESTAMP is required.');
    }
    let encryptedTimestamp;
    try { encryptedTimestamp = decodeEncryptedData(timestamps[0].value); }
    catch { return this.error(target.domain, KDC_ERROR.preauthFailed, 'PA-ENC-TIMESTAMP is malformed.'); }
    const etype = encryptedTimestamp.etype;
    if (!offered.includes(etype) || (etype !== 17 && etype !== 18)) {
      return this.error(target.domain, KDC_ERROR.etypeNotSupported, 'PA-ENC-TIMESTAMP uses an encryption type not offered by the client.');
    }

    let timestampPlaintext: Uint8Array | null = null;
    let timestamp: { timestamp: Date; microseconds?: number };
    try {
      const decrypted = await this.keyVault.withKeySet(clientScope, clientReference, keys =>
        kerberosAesDecrypt(etype === 18 ? keys.aes256 : keys.aes128, 1, encryptedTimestamp.cipher, this.cryptoProvider)
      );
      if (!decrypted) return this.error(target.domain, KDC_ERROR.preauthFailed, 'The client Kerberos key could not be read.');
      timestampPlaintext = decrypted;
      timestamp = decodePaEncTsEnc(decrypted);
    } catch {
      return this.error(target.domain, KDC_ERROR.preauthFailed, 'PA-ENC-TIMESTAMP could not be authenticated.');
    } finally {
      // The decrypted ASN.1 timestamp contains no key, but clear the transient
      // buffer after parsing so no pre-authentication plaintext is retained.
      timestampPlaintext?.fill(0);
    }

    const now = Math.floor(this.now() / 1000) * 1000;
    if (Math.abs(now - timestamp.timestamp.getTime()) > MAX_CLOCK_SKEW_MS) {
      return this.error(target.domain, KDC_ERROR.clockSkew, 'Client and KDC clocks differ by more than five minutes.');
    }
    const replayKey = [labId, target.domain.id, user.objectSid, timestamp.timestamp.getTime(), timestamp.microseconds ?? 0].join(':');
    for (const [key, record] of this.replay) if (record.expiresAt <= now) this.replay.delete(key);
    const requestDigest = toHex(payload);
    const existingReplay = this.replay.get(replayKey);
    if (existingReplay) {
      // A byte-identical retransmission from the same Machine and address is
      // the required UDP-to-TCP retry after KRB_ERR_RESPONSE_TOO_BIG. Any
      // modified request or different source is a replay and is rejected.
      if (existingReplay.sourceMachineId === path.sourceMachineId
        && existingReplay.sourceAddress === path.sourceAddress
        && existingReplay.requestDigest === requestDigest) {
        return existingReplay.response.slice();
      }
      return this.error(target.domain, KDC_ERROR.repeat, 'The pre-authentication timestamp has already been used.');
    }

    const krbtgt = await this.getKrbtgtKey(labId, target.domain, target);
    if (!krbtgt) return this.error(target.domain, KDC_ERROR.preauthFailed, 'The Domain krbtgt AES key is unavailable.');
    const krbtgtObject = getKrbtgtObject(target);
    if (!krbtgtObject) return this.error(target.domain, KDC_ERROR.preauthFailed, 'The Domain krbtgt account is unavailable.');

    const nowDate = new Date(now);
    if (request.till.getTime() <= now) {
      return this.error(target.domain, KDC_ERROR.neverValid, 'The requested ticket lifetime has already expired.');
    }
    if (request.from && request.from.getTime() > now + MAX_CLOCK_SKEW_MS) {
      return this.error(target.domain, KDC_ERROR.badOption, 'Postdated initial tickets are not supported.');
    }
    const starttime = request.from && request.from.getTime() > now ? request.from : nowDate;
    const endtime = new Date(Math.min(request.till.getTime(), now + MAX_TICKET_LIFETIME_MS));
    if (endtime.getTime() <= starttime.getTime()) {
      return this.error(target.domain, KDC_ERROR.neverValid, 'The requested ticket lifetime is shorter than its start time.');
    }
    let renewTill: Date | undefined;
    if (bitSet(request.kdcOptions, 8)) {
      const requestedRenew = request.rtime?.getTime() ?? now + MAX_RENEWABLE_LIFETIME_MS;
      if (requestedRenew <= now) {
        return this.error(target.domain, KDC_ERROR.badOption, 'The requested renewable lifetime has already expired.');
      }
      renewTill = new Date(Math.min(requestedRenew, now + MAX_RENEWABLE_LIFETIME_MS));
      if (renewTill.getTime() < endtime.getTime()) {
        return this.error(target.domain, KDC_ERROR.badOption, 'Renewable lifetime cannot end before the initial ticket.');
      }
    }
    const flagPositions = [9, 10, 12];
    if (bitSet(request.kdcOptions, 1)) flagPositions.push(1);
    if (renewTill) flagPositions.push(8);
    const flags = kerberosFlags(...flagPositions);
    const sessionKey = this.cryptoProvider.getRandomValues(new Uint8Array(etype === 18 ? 32 : 16));
    let ticketPlaintext: Uint8Array | null = null;
    let replyPlaintext: Uint8Array | null = null;
    try {
      const ticketPartBase: KerberosEncTicketPart = {
        flags,
        key: { etype, value: sessionKey },
        crealm: realm,
        cname: { nameType: request.cname.nameType, nameString: [...request.cname.nameString] },
        authtime: nowDate,
        starttime,
        endtime,
        ...(renewTill ? { renewTill } : {})
      };
      const pac = await this.keyVault.withKeySet(krbtgt.scope, krbtgt.reference, keys =>
        signPacTgt(pacBaseBuffers(lab, target.domain, target.dc, user, nowDate),
          keyForEtype(keys, etype))
      );
      if (!pac) return this.error(target.domain, KDC_ERROR.preauthFailed, 'The KDC could not sign the TGT PAC.');
      const authorizationData = encodePacAuthorizationData(pac);
      pac.fill(0);
      ticketPlaintext = encodeEncTicketPart({ ...ticketPartBase, authorizationData });
      for (const element of authorizationData) element.data.fill(0);
      const ticketCipher = await this.keyVault.withKeySet(krbtgt.scope, krbtgt.reference, keys =>
        kerberosAesEncrypt(etype === 18 ? keys.aes256 : keys.aes128, 2, ticketPlaintext!, this.cryptoProvider)
      );
      if (!ticketCipher) return this.error(target.domain, KDC_ERROR.preauthFailed, 'The Domain krbtgt key could not be decrypted.');
      replyPlaintext = encodeEncAsRepPart({
        key: { etype, value: sessionKey },
        nonce: request.nonce,
        flags,
        authtime: nowDate,
        starttime,
        endtime,
        ...(renewTill ? { renewTill } : {}),
        srealm: realm,
        sname: principalName(realm)
      });
      const replyCipher = await this.keyVault.withKeySet(clientScope, clientReference, keys =>
        kerberosAesEncrypt(etype === 18 ? keys.aes256 : keys.aes128, 3, replyPlaintext!, this.cryptoProvider)
      );
      if (!replyCipher) return this.error(target.domain, KDC_ERROR.preauthFailed, 'The client Kerberos key could not be decrypted.');
      const response = encodeAsRep({
        crealm: realm,
        cname: { nameType: request.cname.nameType, nameString: [...request.cname.nameString] },
        ticket: {
          realm,
          sname: principalName(realm),
          encryptedPart: { etype, kvno: krbtgt.reference.kvno, cipher: ticketCipher }
        },
        encryptedPart: { etype, kvno: clientReference.kvno, cipher: replyCipher }
      });
      if (this.replay.size >= MAX_REPLAY_ENTRIES) {
        let oldestKey: string | null = null;
        let oldestExpiry = Number.POSITIVE_INFINITY;
        for (const [key, record] of this.replay) {
          if (record.expiresAt < oldestExpiry) {
            oldestKey = key;
            oldestExpiry = record.expiresAt;
          }
        }
        if (oldestKey) this.replay.delete(oldestKey);
      }
      this.replay.set(replayKey, {
        expiresAt: now + MAX_CLOCK_SKEW_MS,
        sourceMachineId: path.sourceMachineId,
        sourceAddress: path.sourceAddress,
        requestDigest,
        response: response.slice()
      });
      return response;
    } finally {
      sessionKey.fill(0);
      ticketPlaintext?.fill(0);
      replyPlaintext?.fill(0);
    }
  }
}
