import type { LabRepository } from '../../storage/LabRepository';
import type { LabRecord, DirectoryObjectRecord } from '../../types';
import type { MachineTrustReference, MachineTrustVault, MachineTrustScope, MachineTrustPair } from '../../storage/MachineTrustVault';
import { rotateDomainJoinMachineTrust } from '../directory/DirectoryEngine';
import { NetlogonSecurityContexts, type NetlogonGrantBinding } from './NetlogonSecurityContexts';
import { NetlogonAuthenticatorChain } from './NetlogonAuthenticator';
import { encodeGetCapabilitiesRequest, decodeGetCapabilitiesResponse, decodeGetCapabilitiesRequest, encodeGetCapabilitiesResponse } from './NetlogonCapabilitiesWire';
import { RpcEngine, RpcEndpointRegistry, type RpcCallContext, type RpcEndpoint, type RpcClientAssociation } from './RpcEngine';
import { randomClientChallenge } from './NetlogonCrypto';
import { NetlogonChallengeServer, prepareNetlogonAuthenticate3, NETLOGON_NEG_SUPPORTS_AES,
  NETLOGON_NEG_SUPPORTS_SECURE_RPC, NETLOGON_NEG_SUPPORTS_PASSWORD_SET2, WORKSTATION_SECURE_CHANNEL,
  NetlogonSessionMaterial, type NetlogonAccount, type NetlogonPeer } from './NetlogonNegotiation';
import type { NetlogonBindNames } from './NetlogonBindWire';
import { encryptNetlogonPassword } from './NetlogonSsp';
import { NETLOGON_INTERFACE, NETLOGON_OPNUM, NTSTATUS, decodeReqChallenge, encodeReqChallengeResponse,
  decodeAuthenticate3, encodeAuthenticate3Response, encodeReqChallenge, decodeReqChallengeResponse,
  encodeAuthenticate3, decodeAuthenticate3Response, decodePasswordSet2Request, encodePasswordSet2Response,
  createClearNewPassword, encodePasswordSet2Request, decodePasswordSet2Response } from './NetlogonWire';

type Reader = Pick<LabRepository, 'getLab'|'mutateLab'|'getSnapshot'>;
type Vault = Pick<MachineTrustVault, 'withPassword'|'rotatePair'|'deletePair'>;
export interface NetlogonBinding {
  labId: string;
  domainControllerId: string;
  machineId: string;
  interfaceId: string;
  address: string;
  port: number;
}
type PeerResolver = (ctx: RpcCallContext) => Promise<NetlogonPeer | null>;
type AccountResolver = (peer: NetlogonPeer) => Promise<NetlogonAccount | null>;
type PasswordSet2Handler = (peer:NetlogonPeer,account:NetlogonAccount,password:Uint8Array,
  ctx:RpcCallContext,binding:NetlogonGrantBinding)=>Promise<number>;

function ready(lab: LabRecord, machineId: string): boolean {
  const machine = lab.runtimeState.machines[machineId];
  const facts = lab.runtimeState.machineCapabilities[machineId];
  return !!machine && machine.powerState === 'running' && machine.bootState === 'ready' &&
    !!facts?.runtimeId && facts.machineId === machineId;
}
function dcAvailable(lab: LabRecord, binding: NetlogonBinding): boolean {
  const dc = lab.runtimeState.domainControllers[binding.domainControllerId];
  const facts = lab.runtimeState.machineCapabilities[binding.machineId];
  const nic = lab.runtimeState.machineNetworks[binding.machineId]?.interfaces[binding.interfaceId];
  return lab.metadata.id === binding.labId && !!dc && dc.machineId === binding.machineId &&
    !!lab.runtimeState.domains[dc.domainId] && dc.promotionState === 'active' && dc.ntdsServiceState === 'running' &&
    ready(lab, binding.machineId) && facts.installedRoles.includes('AD-Domain-Services') &&
    facts.windowsServices.NTDS === 'running' && facts.windowsServices.Netlogon === 'running' &&
    nic?.adminState === 'up' && nic.addresses.some(a => a.address === binding.address);
}
function attr(object: DirectoryObjectRecord, name: string) {
  return Object.entries(object.attributes).find(([key]) => key.toLowerCase() === name.toLowerCase())?.[1];
}
function stringAttr(object: DirectoryObjectRecord, name: string): string | undefined {
  const values = attr(object, name);
  const first = values?.[0]; return values?.length === 1 && first?.type === 'string' ? first.value : undefined;
}
function intAttr(object: DirectoryObjectRecord, name: string): number | undefined {
  const values = attr(object, name);
  const first = values?.[0]; return values?.length === 1 && first?.type === 'integer' ? first.value : undefined;
}
function matchingRefs(member: MachineTrustReference | undefined, dc: MachineTrustReference | undefined): boolean {
  return !!member && !!dc && member.endpoint === 'member' && dc.endpoint === 'dc' &&
    member.format === 'utf16le-machine-password' && dc.format === member.format &&
    member.pairId === dc.pairId && member.id !== dc.id && member.generation === dc.generation &&
    Number.isSafeInteger(member.generation) && member.generation >= 1;
}

// A secure RPC association is bound to the exact member trust credential
// generation used during Authenticate3. Identity equality alone is not enough:
// after PasswordSet2, the previous session key must no longer authorize calls.
export function netlogonGrantMatchesAccount(
  binding:Pick<NetlogonGrantBinding,'memberTrustReferenceId'|'dcTrustReferenceId'|'machineTrustPairId'|'machineTrustGeneration'>,
  account:NetlogonAccount|null
):boolean{
  if(!account?.enabled)return false;
  const member=account.memberReference,dc=account.reference;
  return member.endpoint==='member'&&dc.endpoint==='dc'&&
    member.id===binding.memberTrustReferenceId&&dc.id===binding.dcTrustReferenceId&&
    member.pairId===binding.machineTrustPairId&&dc.pairId===binding.machineTrustPairId&&
    member.generation===binding.machineTrustGeneration&&dc.generation===binding.machineTrustGeneration&&
    member.format==='utf16le-machine-password'&&dc.format===member.format;
}

export function sameNetlogonAccountGeneration(
  established: NetlogonAccount | null, current: NetlogonAccount | null
): boolean {
  if (!established || !current || !established.enabled || !current.enabled) return false;
  const left=established.reference,right=current.reference;
  return established.scope.labId===current.scope.labId &&
    established.scope.domainId===current.scope.domainId &&
    established.scope.domainControllerId===current.scope.domainControllerId &&
    established.scope.machineId===current.scope.machineId &&
    established.runtimeId===current.runtimeId && established.dcRuntimeId===current.dcRuntimeId &&
    established.computerObjectId===current.computerObjectId &&
    established.accountRid===current.accountRid &&
    established.accountName.toLowerCase()===current.accountName.toLowerCase() &&
    established.objectSid===current.objectSid &&
    established.netbiosDomainName?.toLowerCase()===current.netbiosDomainName?.toLowerCase() &&
    established.dnsDomainName?.toLowerCase()===current.dnsDomainName?.toLowerCase() &&
    established.dnsHostName?.toLowerCase()===current.dnsHostName?.toLowerCase() &&
    established.memberReference.endpoint==='member' && current.memberReference.endpoint==='member' &&
    established.memberReference.id===current.memberReference.id &&
    established.memberReference.pairId===current.memberReference.pairId &&
    established.memberReference.generation===current.memberReference.generation &&
    established.memberReference.format===current.memberReference.format &&
    left.endpoint==='dc' && right.endpoint==='dc' &&
    left.id===right.id && left.pairId===right.pairId &&
    left.generation===right.generation && left.format===right.format;
}

// Resolve on the destination DC's writable domain replica, never search a
// different lab/replica or accept a client-supplied reference/SID/account ID.
export function resolveDirectoryNetlogonAccount(lab: LabRecord, peer: NetlogonPeer): NetlogonAccount | null {
  const state = lab.runtimeState;
  const dc = state.domainControllers[peer.domainControllerId];
  const domain = state.domains[peer.domainId];
  const membership = state.machines[peer.machineId]?.domainMembership;
  const peerDc = Object.values(state.domainControllers).find(item =>
    item.machineId === peer.machineId && item.domainId === peer.domainId);
  const name = peer.computerName;
  if (lab.metadata.id !== peer.labId || !dc || !domain || dc.domainId !== domain.id ||
    !ready(lab, peer.machineId) || !ready(lab, dc.machineId) || dc.machineId === peer.machineId ||
    state.machineCapabilities[peer.machineId].runtimeId !== peer.runtimeId ||
    state.machineCapabilities[dc.machineId].runtimeId !== peer.dcRuntimeId ||
    dc.promotionState !== 'active' || dc.ntdsServiceState !== 'running' ||
    (peerDc && (peerDc.promotionState !== 'active' || peerDc.ntdsServiceState !== 'running')) ||
    !membership || membership.domainId !== domain.id || membership.domainControllerId !== dc.id ||
    (membership.computerName && membership.computerName.toLowerCase() !== peer.computerName.toLowerCase()) ||
    !name || !/^[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?$/i.test(name)) return null;
  const dcFacts = state.machineCapabilities[dc.machineId];
  const peerFacts = state.machineCapabilities[peer.machineId];
  if (!dcFacts.installedRoles.includes('AD-Domain-Services') || dcFacts.windowsServices.NTDS !== 'running' ||
    dcFacts.windowsServices.Netlogon !== 'running') return null;
  if (peerDc && (!peerFacts.installedRoles.includes('AD-Domain-Services')
    || peerFacts.windowsServices.NTDS !== 'running' || peerFacts.windowsServices.Netlogon !== 'running')) return null;
  const replicas = Object.values(state.directoryReplicas).filter(replica =>
    replica.partitionId === domain.namingContextPartitionId && replica.domainControllerId === dc.id && replica.mode === 'writable');
  if (replicas.length !== 1) return null;
  const replica = replicas[0], account = replica.objects[membership.computerObjectId];
  if (!account || account.lifecycle !== 'live' || !account.objectClasses.includes('computer') ||
    account.partitionId !== replica.partitionId || account.credentialRef ||
    !matchingRefs(membership.machineTrustRef, account.machineTrustRef)) return null;
  const sam = stringAttr(account, 'sAMAccountName'), dns = stringAttr(account, 'dNSHostName');
  const uac = intAttr(account, 'userAccountControl');
  const expectedTrustFlag = peerDc ? 0x2000 : 0x1000;
  const disallowedTrustFlag = peerDc ? 0x1000 : 0x2000;
  const expectedPrimaryGroup = peerDc ? 516 : 515;
  if (!sam || !dns || sam.toLowerCase() !== name.toLowerCase() + String.fromCharCode(36) ||
    dns.toLowerCase() !== name.toLowerCase() + '.' + domain.dnsName.toLowerCase() ||
    uac === undefined || (uac & expectedTrustFlag) === 0 || (uac & disallowedTrustFlag) !== 0
    || (uac & 0x800) !== 0 || intAttr(account, 'primaryGroupID') !== expectedPrimaryGroup ||
    !account.objectSid?.startsWith(domain.domainSid + '-')) return null;
  const tail = account.objectSid.slice(domain.domainSid.length + 1);
  const rid = Number(tail);
  if (!/^[1-9][0-9]*$/.test(tail) || !Number.isSafeInteger(rid) || rid > 0xffffffff) return null;
  const matches = Object.values(replica.objects).filter(o => o.lifecycle === 'live' &&
    stringAttr(o, 'sAMAccountName')?.toLowerCase() === sam.toLowerCase());
  if (matches.length !== 1 || matches[0].id !== account.id) return null;
  return { scope: { labId: peer.labId, domainId: domain.id, domainControllerId: dc.id, machineId: peer.machineId },
    runtimeId: peer.runtimeId, dcRuntimeId: peer.dcRuntimeId, computerObjectId: account.id,
    computerName: name.toUpperCase(), accountName: sam, accountRid: rid,
    netbiosDomainName: domain.netbiosName, dnsDomainName: domain.dnsName.toLowerCase(), dnsHostName: dns.toLowerCase(),
    // No production account is enabled by the current preparation milestone.
    enabled: (uac & 2) === 0, objectSid:account.objectSid,
    memberReference:membership.machineTrustRef!,reference: account.machineTrustRef! };
}

function primaryMatches(value: string | null, serverNames: readonly string[]): boolean {
  if (value === null) return true; // explicitly supported unique-pointer subset
  const normalized = value.replace(/^\\\\/, '').toLowerCase();
  return serverNames.some(name => name.toLowerCase() === normalized);
}

// The initial association permits only the two session-key bootstrap calls.
// A new association must perform NL_AUTH_MESSAGE with a staged session key;
// it is then restricted to protected opnum 21 for capability confirmation.
export function createNetlogonRpcEndpoint(
  endpoint: Omit<RpcEndpoint, 'interfaces' | 'onClose' | 'security'>, serverNames: readonly string[],
  vault: Vault, resolvePeer: PeerResolver, resolveAccount: AccountResolver,
  now: () => number = () => Date.now(), securityContexts = new NetlogonSecurityContexts(now),
  passwordSet2Handler?:PasswordSet2Handler
): RpcEndpoint {
  const supportedFlags=NETLOGON_NEG_SUPPORTS_AES|NETLOGON_NEG_SUPPORTS_SECURE_RPC|
    (passwordSet2Handler?NETLOGON_NEG_SUPPORTS_PASSWORD_SET2:0);
  const server = new NetlogonChallengeServer(vault, resolveAccount, now, globalThis.crypto, supportedFlags);
  const zeroAuthenticator = () => ({ credential: new Uint8Array(8), timestamp: 0 });
  return {
    ...endpoint,
    onClose: id => { server.discardAssociation(id); securityContexts.close(id); },
    security: {
      supportsHeaderSigning: true,
      protectedOpnums: [NETLOGON_OPNUM.GET_CAPABILITIES,NETLOGON_OPNUM.PASSWORD_SET2],
      unprotectedOpnums: [NETLOGON_OPNUM.REQ_CHALLENGE, NETLOGON_OPNUM.AUTHENTICATE3],
      accept: (ctx, authContextId, token) => securityContexts.accept(ctx, authContextId, token),
      validate: ctx => securityContexts.validate(ctx),
      validateAfterHandler: (ctx,opnum) => securityContexts.validateAfterHandler(ctx,opnum),
      afterResponse: (ctx,opnum) => securityContexts.afterResponse(ctx,opnum),
      close: id => securityContexts.close(id)
    },
    interfaces: [{
      syntax: NETLOGON_INTERFACE,
      operations: new Map([
        [NETLOGON_OPNUM.REQ_CHALLENGE, async (stub: Uint8Array, ctx: RpcCallContext) => {
          const p = decodeReqChallenge(stub);
          const peer = await resolvePeer(ctx);
          const fail = (status: number) => encodeReqChallengeResponse({ serverChallenge: new Uint8Array(8), status });
          if (!peer) return fail(NTSTATUS.STATUS_NO_TRUST_SAM_ACCOUNT);
          if (!primaryMatches(p.primaryName, serverNames)) return fail(NTSTATUS.STATUS_INVALID_PARAMETER);
          const response = await server.netrServerReqChallenge({ ...peer, associationId: ctx.associationId }, p.computerName, p.clientChallenge);
          return response.ok ? encodeReqChallengeResponse({ serverChallenge: response.result, status: 0 }) : fail(NTSTATUS[response.status]);
        }],
        [NETLOGON_OPNUM.AUTHENTICATE3, async (stub: Uint8Array, ctx: RpcCallContext) => {
          const p = decodeAuthenticate3(stub);
          const peer = await resolvePeer(ctx);
          const fail = (status: number) => encodeAuthenticate3Response({
            serverCredential: new Uint8Array(8), negotiateFlags: 0, accountRid: 0, status
          });
          if (!peer) return fail(NTSTATUS.STATUS_NO_TRUST_SAM_ACCOUNT);
          const bound = { ...peer, associationId: ctx.associationId };
          if (!primaryMatches(p.primaryName, serverNames)) { server.discard(bound); return fail(NTSTATUS.STATUS_INVALID_PARAMETER); }
          const result = await server.netrServerAuthenticate3(bound, p);
          if (!result.ok) return fail(NTSTATUS[result.status]);
          const { response, material, requestedFlags } = result.result;
          if ((response.negotiateFlags & NETLOGON_NEG_SUPPORTS_SECURE_RPC) !== 0) {
            const account = await resolveAccount(bound);
            if (!account?.enabled || !account.netbiosDomainName || !account.dnsDomainName) {
              material.dispose(); return fail(NTSTATUS.STATUS_ACCESS_DENIED);
            }
            const grant: NetlogonGrantBinding = {
              labId: bound.labId, memberMachineId: bound.machineId,
              dcMachineId: endpoint.machineId, dcAddress: endpoint.address, port: endpoint.port,
              memberTrustReferenceId:account.memberReference.id,dcTrustReferenceId:account.reference.id,
              machineTrustPairId:account.reference.pairId,machineTrustGeneration:account.reference.generation,
              netbiosDomainName: account.netbiosDomainName,
              netbiosComputerName: account.computerName,
              dnsDomainName: account.dnsDomainName,
              ...(account.dnsHostName ? { dnsHostName: account.dnsHostName } : {})
            };
            const valid = async () => sameNetlogonAccountGeneration(account, await resolveAccount(bound));
            if (!securityContexts.stage(grant, material, valid, requestedFlags, response.negotiateFlags)) {
              return fail(NTSTATUS.STATUS_ACCESS_DENIED);
            }
          } else {
            material.dispose();
          }
          return encodeAuthenticate3Response({ ...response, status: 0 });
        }],
        [NETLOGON_OPNUM.PASSWORD_SET2, async (stub:Uint8Array,ctx:RpcCallContext)=>{
          const request=decodePasswordSet2Request(stub);
          const fail=(status:number)=>encodePasswordSet2Response({returnAuthenticator:zeroAuthenticator(),status});
          const peer=await resolvePeer(ctx);
          if(!peer)return fail(NTSTATUS.STATUS_NO_TRUST_SAM_ACCOUNT);
          const result=await securityContexts.setMachinePassword(ctx,request,
            ()=>primaryMatches(request.primaryName,serverNames),async(password,binding)=>{
              const fresh=await resolveAccount(peer);
              if(!fresh||!netlogonGrantMatchesAccount(binding,fresh))return NTSTATUS.STATUS_ACCESS_DENIED;
              return passwordSet2Handler?passwordSet2Handler(peer,fresh,password,ctx,binding):NTSTATUS.STATUS_NOT_IMPLEMENTED;
            });
          return result.ok?encodePasswordSet2Response({returnAuthenticator:result.result.returnAuthenticator,status:result.result.status}):fail(result.status);
        }],
        [NETLOGON_OPNUM.GET_CAPABILITIES, async (stub: Uint8Array, ctx: RpcCallContext) => {
          const request = decodeGetCapabilitiesRequest(stub);
          const fail = (status: number) => encodeGetCapabilitiesResponse({
            returnAuthenticator: zeroAuthenticator(), capabilities: 0, status
          });
          if (request.queryLevel !== 1 && request.queryLevel !== 2) return fail(NTSTATUS.STATUS_INVALID_LEVEL);
          const result = await securityContexts.getCapabilities(ctx, request.computerName,
            request.queryLevel, request.authenticator);
          return result.ok
            ? encodeGetCapabilitiesResponse({ returnAuthenticator: result.result.returnAuthenticator,
              capabilities: result.result.capabilities, status: NTSTATUS.STATUS_SUCCESS })
            : fail(result.status);
        }]
      ])
    }]
  };
}

// Explicit dynamic endpoint binding, supplied by the Host service owner.
// Endpoint mapper, service auto-start and real TCP listening are deferred.
export async function registerDirectoryNetlogonEndpoint(registry: RpcEndpointRegistry, repository: Reader,
  vault: Vault, binding: NetlogonBinding, now: () => number = () => Date.now(),
  passwordSet2Handler?:PasswordSet2Handler): Promise<() => void> {
  const pinned = { ...binding };
  if (!Number.isInteger(pinned.port) || pinned.port < 49152 || pinned.port > 65535) throw new Error('Expected dynamic Netlogon RPC port.');
  const initial = await repository.getLab(pinned.labId);
  if (!dcAvailable(initial, pinned)) throw new Error('Netlogon endpoint is unavailable.');
  const dc = initial.runtimeState.domainControllers[pinned.domainControllerId];
  const domain = initial.runtimeState.domains[dc.domainId];
  const dcRuntimeId = initial.runtimeState.machineCapabilities[dc.machineId].runtimeId;
  const dcName = initial.blueprint.machines[dc.machineId].displayName;
  const active = (lab: LabRecord) => dcAvailable(lab, pinned) &&
    lab.runtimeState.machineCapabilities[pinned.machineId].runtimeId === dcRuntimeId;

  const applyPasswordSet2:PasswordSet2Handler=passwordSet2Handler??(async(peer,account,password,ctx,binding)=>{
    const lab=await repository.getLab(peer.labId);
    const membership=lab.runtimeState.machines[peer.machineId]?.domainMembership;
    if(!membership?.machineTrustRef||!netlogonGrantMatchesAccount(binding,account)||
      membership.machineTrustRef.id!==binding.memberTrustReferenceId||
      membership.machineTrustRef.pairId!==binding.machineTrustPairId||
      membership.machineTrustRef.generation!==binding.machineTrustGeneration)
      return NTSTATUS.STATUS_ACCESS_DENIED;
    const scope:MachineTrustScope={labId:peer.labId,domainId:membership.domainId,
      domainControllerId:membership.domainControllerId,machineId:peer.machineId};
    const currentPair:MachineTrustPair={member:membership.machineTrustRef,dc:account.reference};
    let nextPair:MachineTrustPair;
    try{nextPair=await vault.rotatePair(scope,currentPair,password);}
    catch{return NTSTATUS.STATUS_ACCESS_DENIED;}
    let result;
    try{
      result=await repository.mutateLab(peer.labId,current=>{
        const rotated=rotateDomainJoinMachineTrust(current,peer.machineId,currentPair,nextPair,
          account.objectSid??'S-1-5-18',ctx.correlationId,now());
        return {changed:rotated.ok,value:rotated};
      });
    }catch{
      await vault.deletePair(scope,nextPair).catch(()=>{});
      return NTSTATUS.STATUS_ACCESS_DENIED;
    }
    if(!result.ok){
      await vault.deletePair(scope,nextPair).catch(()=>{});
      return NTSTATUS.STATUS_ACCESS_DENIED;
    }
    await vault.deletePair(scope,currentPair).catch(()=>{});
    return NTSTATUS.STATUS_SUCCESS;
  });
  const available = async (ctx: RpcCallContext) => ctx.labId === pinned.labId &&
    ctx.path.destinationMachineId === pinned.machineId && ctx.path.destinationInterfaceId === pinned.interfaceId &&
    ctx.path.destinationAddress === pinned.address && ctx.path.destinationPort === pinned.port &&
    active(await repository.getLab(pinned.labId));
  const resolvePeer = async (ctx: RpcCallContext): Promise<NetlogonPeer | null> => {
    const lab = await repository.getLab(pinned.labId);
    const machineId = ctx.path.sourceMachineId;
    const member = lab.runtimeState.machineNetworks[machineId]?.interfaces[ctx.path.sourceInterfaceId];
    if (ctx.labId !== pinned.labId || !active(lab) || ctx.path.destinationMachineId !== pinned.machineId ||
      ctx.path.destinationInterfaceId !== pinned.interfaceId || ctx.path.destinationAddress !== pinned.address ||
      ctx.path.destinationPort !== pinned.port || machineId === pinned.machineId || !ready(lab, machineId) ||
      member?.adminState !== 'up' || !member.addresses.some(a => a.address === ctx.path.sourceAddress)) return null;
    const snapshot = await repository.getSnapshot(pinned.labId, machineId).catch(() => null);
    if (!snapshot || snapshot.machineId !== machineId) return null;
    const system = snapshot.data.system;
    const rawName = system && typeof system === 'object' && !Array.isArray(system)
      ? (system as Record<string, unknown>).computerName : undefined;
    if (typeof rawName !== 'string' || !/^[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?$/i.test(rawName.trim())
      || /^\d+$/.test(rawName.trim())) return null;
    return { labId: pinned.labId, domainId: dc.domainId, domainControllerId: dc.id, machineId,
      runtimeId: lab.runtimeState.machineCapabilities[machineId].runtimeId, dcRuntimeId,
      computerName: rawName.trim().toUpperCase(), associationId: ctx.associationId };
  };
  return registry.register(createNetlogonRpcEndpoint({
    labId: pinned.labId, machineId: pinned.machineId, address: pinned.address, port: pinned.port, available
  }, [dcName, dcName + '.' + domain.dnsName], vault, resolvePeer, async peer => {
    const lab = await repository.getLab(pinned.labId);
    return active(lab) ? resolveDirectoryNetlogonAccount(lab, peer) : null;
  }, now,undefined,applyPasswordSet2));
}

type ProbeResult = { ok: true; result: { phase: 'nrpc-mutual-authentication'; mutualAuthentication: true;
  accountRid: number; negotiateFlags: number; secureChannel: 'not-established'; joined: false } } |
  { ok: false; error: { code: string; message: string; status?: number } };
const failure = (code: string, message: string, status?: number): ProbeResult => ({ ok: false, error: { code, message, ...(status === undefined ? {} : { status }) } });

// Host-only one-shot client driver. Callers must derive identity and the
// member reference from their own canonical Machine state, never UI input.
export async function negotiateNetlogonRpc(rpc: RpcEngine, vault: Vault, scope: MachineTrustScope,
  reference: MachineTrustReference, endpoint: { address: string; port: number; primaryName: string },
  computerName: string, accountRid: number, correlationId: string = crypto.randomUUID(),
  now: () => number = () => Date.now()): Promise<ProbeResult> {
  const bound = await rpc.connect(scope.labId, scope.machineId, endpoint.address, endpoint.port, NETLOGON_INTERFACE, correlationId);
  if (!bound.ok) return bound;
  const connection = bound.result;
  let attempt: Awaited<ReturnType<typeof prepareNetlogonAuthenticate3>> | undefined;
  const clientChallenge = randomClientChallenge();
  try {
    const challenge = await connection.call(NETLOGON_OPNUM.REQ_CHALLENGE,
      encodeReqChallenge({ primaryName: endpoint.primaryName, computerName, clientChallenge }), correlationId);
    if (!challenge.ok) return challenge;
    const response = decodeReqChallengeResponse(challenge.result);
    if (response.status !== 0) return failure('NRPC_CHALLENGE_REJECTED', 'Netlogon rejected challenge.', response.status);
    attempt = await prepareNetlogonAuthenticate3(vault, scope, reference, computerName, accountRid, clientChallenge, response.serverChallenge, now);
    if (!attempt.ok) return failure('NRPC_CLIENT_CREDENTIAL_FAILURE', 'Member credential preparation failed.', NTSTATUS[attempt.status]);
    const auth = await connection.call(NETLOGON_OPNUM.AUTHENTICATE3,
      encodeAuthenticate3({ ...attempt.result.request, primaryName: endpoint.primaryName }), correlationId);
    if (!auth.ok) return auth;
    const authenticated = decodeAuthenticate3Response(auth.result);
    if (authenticated.status !== 0) return failure('NRPC_AUTHENTICATION_REJECTED', 'Netlogon rejected authentication.', authenticated.status);
    const verified = attempt.result.attempt.finish(authenticated);
    if (!verified.ok) return failure('NRPC_SERVER_VERIFICATION_FAILED', 'Server credential verification failed.', NTSTATUS[verified.status]);
    verified.result.dispose();
    return { ok: true, result: { phase: 'nrpc-mutual-authentication', mutualAuthentication: true,
      accountRid: authenticated.accountRid, negotiateFlags: authenticated.negotiateFlags, secureChannel: 'not-established', joined: false } };
  } catch { return failure('NRPC_PROTOCOL_ERROR', 'Netlogon negotiation could not complete.'); }
  finally { clientChallenge.fill(0); if (attempt?.ok) attempt.result.attempt.dispose(); connection.close(); }
}


export interface NetlogonSecureChannelResult {
  association: RpcClientAssociation;
  authenticator: NetlogonAuthenticatorChain;
  negotiatedFlags: number;
  requestedFlags: number;
  accountRid: number;
}
export class NetlogonStatusError extends Error {
  constructor(readonly status:number,method:string){super(method+' failed: 0x'+status.toString(16));this.name='NetlogonStatusError';}
}
export class NetlogonSecureChannel {
  private closed = false;
  constructor(readonly state: NetlogonSecureChannelResult, private readonly computerName: string,
    private readonly passwordMaterial:NetlogonSessionMaterial) {}
  async getCapabilities(queryLevel: 1 | 2, correlationId: string = crypto.randomUUID()): Promise<number> {
    if (this.closed) throw new Error('Netlogon Secure Channel is closed.');
    const id = this.state.association.associationId;
    const authenticator = await this.state.authenticator.createRequest(id);
    const stub = encodeGetCapabilitiesRequest({
      computerName: this.computerName, authenticator,
      returnAuthenticator: { credential: new Uint8Array(8), timestamp: 0 }, queryLevel
    });
    const response = await this.state.association.call(NETLOGON_OPNUM.GET_CAPABILITIES, stub, correlationId);
    if (!response.ok) { this.close(); throw new Error(response.error.message); }
    const decoded = decodeGetCapabilitiesResponse(response.result);
    if (decoded.status !== NTSTATUS.STATUS_SUCCESS) {
      this.close(); throw new Error('NetrLogonGetCapabilities failed: 0x' + decoded.status.toString(16));
    }
    try { await this.state.authenticator.verifyResponse(id, decoded.returnAuthenticator); }
    catch { this.close(); throw new Error('Netlogon return authenticator verification failed.'); }
    return decoded.capabilities;
  }
  async setMachinePassword(password:Uint8Array,primaryName:string|null,
    correlationId:string=crypto.randomUUID()):Promise<void>{
    if(this.closed)throw new Error('Netlogon Secure Channel is closed.');
    if((this.state.negotiatedFlags&NETLOGON_NEG_SUPPORTS_PASSWORD_SET2)===0)
      throw new NetlogonStatusError(NTSTATUS.STATUS_NOT_IMPLEMENTED,'NetrServerPasswordSet2');
    let clear:Uint8Array|undefined,encrypted:Uint8Array|undefined;
    const id=this.state.association.associationId;
    try{
      clear=createClearNewPassword(password);
      encrypted=await this.passwordMaterial.withMaterial(key=>encryptNetlogonPassword(key,clear!));
      const authenticator=await this.state.authenticator.createRequest(id);
      const stub=encodePasswordSet2Request({primaryName,accountName:this.computerName+'$',
        secureChannelType:WORKSTATION_SECURE_CHANNEL,computerName:this.computerName,authenticator,clearNewPassword:encrypted});
      const response=await this.state.association.call(NETLOGON_OPNUM.PASSWORD_SET2,stub,correlationId);
      if(!response.ok){this.close();throw new Error(response.error.message);}
      const decoded=decodePasswordSet2Response(response.result);
      try{await this.state.authenticator.verifyResponse(id,decoded.returnAuthenticator);}
      catch{this.close();throw new Error('Netlogon password-set return authenticator verification failed.');}
      if(decoded.status!==NTSTATUS.STATUS_SUCCESS){
        const error=new NetlogonStatusError(decoded.status,'NetrServerPasswordSet2');
        if(decoded.status===NTSTATUS.STATUS_ACCESS_DENIED)this.close();
        throw error;
      }
      // The Host transaction updates both member and DC references. Retire
      // this channel so subsequent calls must bind with the new secret.
      this.close();
    }catch(error){
      if(!(error instanceof NetlogonStatusError)&&!this.closed)this.close();
      throw error;
    }finally{clear?.fill(0);encrypted?.fill(0);}
  }
  close(): void {
    if (this.closed) return;
    this.closed = true; this.passwordMaterial.dispose(); this.state.authenticator.dispose(); this.state.association.close();
  }
}

export type SecureChannelResult =
  | { ok: true; result: NetlogonSecureChannel }
  | { ok: false; error: { code: string; message: string; status?: number } };
const secureFailure = (code: string, message: string, status?: number): SecureChannelResult =>
  ({ ok: false, error: { code, message, ...(status === undefined ? {} : { status }) } });

// Full bounded client sequence: unprotected challenge/authenticate, mutual
// credential verification, authenticated Privacy Bind, then QueryLevel 1
// and 2 with NETLOGON_AUTHENTICATOR verification. The channel is Host-only.
export async function establishNetlogonSecureChannel(
  rpc: RpcEngine, vault: Vault, scope: MachineTrustScope, reference: MachineTrustReference,
  endpoint: { address: string; port: number; primaryName: string },
  names: NetlogonBindNames, computerName: string, accountRid: number,
  correlationId: string = crypto.randomUUID(), now: () => number = () => Date.now(),
  onEstablished?: () => Promise<void>
): Promise<SecureChannelResult> {
  const requestedFlags = NETLOGON_NEG_SUPPORTS_AES | NETLOGON_NEG_SUPPORTS_SECURE_RPC | NETLOGON_NEG_SUPPORTS_PASSWORD_SET2;
  const bound = await rpc.connect(scope.labId, scope.machineId, endpoint.address, endpoint.port, NETLOGON_INTERFACE, correlationId);
  if (!bound.ok) return bound;
  const bootstrap = bound.result;
  const clientChallenge = randomClientChallenge();
  let attempt: Awaited<ReturnType<typeof prepareNetlogonAuthenticate3>> | undefined;
  let clientMaterial: NetlogonSessionMaterial | undefined;
  let authenticatorMaterial: NetlogonSessionMaterial | undefined;
  let passwordMaterial:NetlogonSessionMaterial|undefined;
  let association: RpcClientAssociation | undefined;
  let chain: NetlogonAuthenticatorChain | undefined;
  try {
    const challenge = await bootstrap.call(NETLOGON_OPNUM.REQ_CHALLENGE,
      encodeReqChallenge({ primaryName: endpoint.primaryName, computerName, clientChallenge }), correlationId);
    if (!challenge.ok) return secureFailure('NRPC_CHALLENGE_TRANSPORT', challenge.error.message, challenge.error.status);
    const serverChallenge = decodeReqChallengeResponse(challenge.result);
    if (serverChallenge.status !== NTSTATUS.STATUS_SUCCESS) {
      return secureFailure('NRPC_CHALLENGE_REJECTED', 'Netlogon rejected the client challenge.', serverChallenge.status);
    }
    attempt = await prepareNetlogonAuthenticate3(vault, scope, reference, computerName, accountRid,
      clientChallenge, serverChallenge.serverChallenge, now, globalThis.crypto, requestedFlags);
    if (!attempt.ok) return secureFailure('NRPC_CLIENT_CREDENTIAL_FAILURE', 'Member credential preparation failed.');
    const authenticate = await bootstrap.call(NETLOGON_OPNUM.AUTHENTICATE3,
      encodeAuthenticate3({ ...attempt.result.request, primaryName: endpoint.primaryName }), correlationId);
    if (!authenticate.ok) return secureFailure('NRPC_AUTHENTICATE_TRANSPORT', authenticate.error.message, authenticate.error.status);
    const serverResponse = decodeAuthenticate3Response(authenticate.result);
    if (serverResponse.status !== NTSTATUS.STATUS_SUCCESS) {
      return secureFailure('NRPC_AUTHENTICATION_REJECTED', 'Netlogon rejected machine-account authentication.', serverResponse.status);
    }
    const verified = attempt.result.attempt.finish(serverResponse);
    if (!verified.ok) return secureFailure('NRPC_SERVER_VERIFICATION_FAILED', 'Server credential or negotiated flags did not match.');
    const authenticatedMaterial = verified.result;
    clientMaterial = authenticatedMaterial;
    const required = NETLOGON_NEG_SUPPORTS_AES | NETLOGON_NEG_SUPPORTS_SECURE_RPC;
    if ((serverResponse.negotiateFlags & required) !== required) {
      return secureFailure('NRPC_SECURE_RPC_DOWNGRADE', 'The DC did not negotiate AES and Secure RPC.');
    }
    passwordMaterial = await authenticatedMaterial.withMaterial((key, seed) => new NetlogonSessionMaterial(key, seed));
    authenticatorMaterial = await authenticatedMaterial.withMaterial((key, seed) => new NetlogonSessionMaterial(key, seed));
    const protectedBind = await rpc.connectProtected(scope.labId, scope.machineId, endpoint.address, endpoint.port,
      NETLOGON_INTERFACE, names, authenticatedMaterial,
      [NETLOGON_OPNUM.GET_CAPABILITIES,NETLOGON_OPNUM.PASSWORD_SET2], correlationId);
    clientMaterial = undefined; // connectProtected consumes it on every path
    if (!protectedBind.ok) return secureFailure('NRPC_SECURE_BIND_FAILED', protectedBind.error.message, protectedBind.error.status);
    const establishedAssociation = protectedBind.result;
    association = establishedAssociation;
    const materialForAuthenticator = authenticatorMaterial;
    if (!materialForAuthenticator) throw new Error('Missing client authenticator material.');
    const establishedChain = await NetlogonAuthenticatorChain.fromNegotiatedMaterial(
      materialForAuthenticator, establishedAssociation.associationId, 'client', now);
    chain = establishedChain;
    materialForAuthenticator.dispose(); authenticatorMaterial = undefined;
    if(!passwordMaterial)throw new Error('Missing client password-set material.');
    const channel = new NetlogonSecureChannel({
      association: establishedAssociation, authenticator: establishedChain, negotiatedFlags: serverResponse.negotiateFlags,
      requestedFlags, accountRid
    }, computerName,passwordMaterial);
    passwordMaterial=undefined;
    association = undefined; chain = undefined;
    const serverCapabilities = await channel.getCapabilities(1, correlationId);
    if (serverCapabilities !== serverResponse.negotiateFlags) {
      channel.close(); return secureFailure('NRPC_CAPABILITIES_MISMATCH', 'QueryLevel 1 does not match the negotiated flags.');
    }
    const requestedCapabilities = await channel.getCapabilities(2, correlationId);
    if (requestedCapabilities !== requestedFlags) {
      channel.close(); return secureFailure('NRPC_REQUESTED_FLAGS_MISMATCH', 'QueryLevel 2 does not match the client requested flags.');
    }
    if(onEstablished){
      try{await onEstablished();}
      catch{
        channel.close();
        return secureFailure('NRPC_MEMBERSHIP_COMMIT_FAILED','The verified secure channel could not be committed to Machine Membership.');
      }
    }
    return { ok: true, result: channel };
  } catch {
    chain?.dispose(); association?.close();
    return secureFailure('NRPC_SECURE_CHANNEL_FAILURE', 'Netlogon secure-channel establishment failed.');
  } finally {
    bootstrap.close(); clientChallenge.fill(0);
    if (attempt?.ok) attempt.result.attempt.dispose();
    clientMaterial?.dispose(); authenticatorMaterial?.dispose();passwordMaterial?.dispose();
  }
} ||
    dns.toLowerCase() !== name.toLowerCase() + '.' + domain.dnsName.toLowerCase() ||
    uac === undefined || (uac & expectedTrustFlag) === 0 || (uac & disallowedTrustFlag) !== 0
    || (uac & 0x800) !== 0 || intAttr(account, 'primaryGroupID') !== expectedPrimaryGroup ||
    !account.objectSid?.startsWith(domain.domainSid + '-')) return null;
  const tail = account.objectSid.slice(domain.domainSid.length + 1);
  const rid = Number(tail);
  if (!/^[1-9][0-9]*$/.test(tail) || !Number.isSafeInteger(rid) || rid > 0xffffffff) return null;
  const matches = Object.values(replica.objects).filter(o => o.lifecycle === 'live' &&
    stringAttr(o, 'sAMAccountName')?.toLowerCase() === sam.toLowerCase());
  if (matches.length !== 1 || matches[0].id !== account.id) return null;
  return { scope: { labId: peer.labId, domainId: domain.id, domainControllerId: dc.id, machineId: peer.machineId },
    runtimeId: peer.runtimeId, dcRuntimeId: peer.dcRuntimeId, computerObjectId: account.id,
    computerName: name.toUpperCase(), accountName: sam, accountRid: rid,
    netbiosDomainName: domain.netbiosName, dnsDomainName: domain.dnsName.toLowerCase(), dnsHostName: dns.toLowerCase(),
    // No production account is enabled by the current preparation milestone.
    enabled: (uac & 2) === 0, objectSid:account.objectSid,
    memberReference:membership.machineTrustRef!,reference: account.machineTrustRef! };
}

function primaryMatches(value: string | null, serverNames: readonly string[]): boolean {
  if (value === null) return true; // explicitly supported unique-pointer subset
  const normalized = value.replace(/^\\\\/, '').toLowerCase();
  return serverNames.some(name => name.toLowerCase() === normalized);
}

// The initial association permits only the two session-key bootstrap calls.
// A new association must perform NL_AUTH_MESSAGE with a staged session key;
// it is then restricted to protected opnum 21 for capability confirmation.
export function createNetlogonRpcEndpoint(
  endpoint: Omit<RpcEndpoint, 'interfaces' | 'onClose' | 'security'>, serverNames: readonly string[],
  vault: Vault, resolvePeer: PeerResolver, resolveAccount: AccountResolver,
  now: () => number = () => Date.now(), securityContexts = new NetlogonSecurityContexts(now),
  passwordSet2Handler?:PasswordSet2Handler
): RpcEndpoint {
  const supportedFlags=NETLOGON_NEG_SUPPORTS_AES|NETLOGON_NEG_SUPPORTS_SECURE_RPC|
    (passwordSet2Handler?NETLOGON_NEG_SUPPORTS_PASSWORD_SET2:0);
  const server = new NetlogonChallengeServer(vault, resolveAccount, now, globalThis.crypto, supportedFlags);
  const zeroAuthenticator = () => ({ credential: new Uint8Array(8), timestamp: 0 });
  return {
    ...endpoint,
    onClose: id => { server.discardAssociation(id); securityContexts.close(id); },
    security: {
      supportsHeaderSigning: true,
      protectedOpnums: [NETLOGON_OPNUM.GET_CAPABILITIES,NETLOGON_OPNUM.PASSWORD_SET2],
      unprotectedOpnums: [NETLOGON_OPNUM.REQ_CHALLENGE, NETLOGON_OPNUM.AUTHENTICATE3],
      accept: (ctx, authContextId, token) => securityContexts.accept(ctx, authContextId, token),
      validate: ctx => securityContexts.validate(ctx),
      validateAfterHandler: (ctx,opnum) => securityContexts.validateAfterHandler(ctx,opnum),
      afterResponse: (ctx,opnum) => securityContexts.afterResponse(ctx,opnum),
      close: id => securityContexts.close(id)
    },
    interfaces: [{
      syntax: NETLOGON_INTERFACE,
      operations: new Map([
        [NETLOGON_OPNUM.REQ_CHALLENGE, async (stub: Uint8Array, ctx: RpcCallContext) => {
          const p = decodeReqChallenge(stub);
          const peer = await resolvePeer(ctx);
          const fail = (status: number) => encodeReqChallengeResponse({ serverChallenge: new Uint8Array(8), status });
          if (!peer) return fail(NTSTATUS.STATUS_NO_TRUST_SAM_ACCOUNT);
          if (!primaryMatches(p.primaryName, serverNames)) return fail(NTSTATUS.STATUS_INVALID_PARAMETER);
          const response = await server.netrServerReqChallenge({ ...peer, associationId: ctx.associationId }, p.computerName, p.clientChallenge);
          return response.ok ? encodeReqChallengeResponse({ serverChallenge: response.result, status: 0 }) : fail(NTSTATUS[response.status]);
        }],
        [NETLOGON_OPNUM.AUTHENTICATE3, async (stub: Uint8Array, ctx: RpcCallContext) => {
          const p = decodeAuthenticate3(stub);
          const peer = await resolvePeer(ctx);
          const fail = (status: number) => encodeAuthenticate3Response({
            serverCredential: new Uint8Array(8), negotiateFlags: 0, accountRid: 0, status
          });
          if (!peer) return fail(NTSTATUS.STATUS_NO_TRUST_SAM_ACCOUNT);
          const bound = { ...peer, associationId: ctx.associationId };
          if (!primaryMatches(p.primaryName, serverNames)) { server.discard(bound); return fail(NTSTATUS.STATUS_INVALID_PARAMETER); }
          const result = await server.netrServerAuthenticate3(bound, p);
          if (!result.ok) return fail(NTSTATUS[result.status]);
          const { response, material, requestedFlags } = result.result;
          if ((response.negotiateFlags & NETLOGON_NEG_SUPPORTS_SECURE_RPC) !== 0) {
            const account = await resolveAccount(bound);
            if (!account?.enabled || !account.netbiosDomainName || !account.dnsDomainName) {
              material.dispose(); return fail(NTSTATUS.STATUS_ACCESS_DENIED);
            }
            const grant: NetlogonGrantBinding = {
              labId: bound.labId, memberMachineId: bound.machineId,
              dcMachineId: endpoint.machineId, dcAddress: endpoint.address, port: endpoint.port,
              memberTrustReferenceId:account.memberReference.id,dcTrustReferenceId:account.reference.id,
              machineTrustPairId:account.reference.pairId,machineTrustGeneration:account.reference.generation,
              netbiosDomainName: account.netbiosDomainName,
              netbiosComputerName: account.computerName,
              dnsDomainName: account.dnsDomainName,
              ...(account.dnsHostName ? { dnsHostName: account.dnsHostName } : {})
            };
            const valid = async () => sameNetlogonAccountGeneration(account, await resolveAccount(bound));
            if (!securityContexts.stage(grant, material, valid, requestedFlags, response.negotiateFlags)) {
              return fail(NTSTATUS.STATUS_ACCESS_DENIED);
            }
          } else {
            material.dispose();
          }
          return encodeAuthenticate3Response({ ...response, status: 0 });
        }],
        [NETLOGON_OPNUM.PASSWORD_SET2, async (stub:Uint8Array,ctx:RpcCallContext)=>{
          const request=decodePasswordSet2Request(stub);
          const fail=(status:number)=>encodePasswordSet2Response({returnAuthenticator:zeroAuthenticator(),status});
          const peer=await resolvePeer(ctx);
          if(!peer)return fail(NTSTATUS.STATUS_NO_TRUST_SAM_ACCOUNT);
          const result=await securityContexts.setMachinePassword(ctx,request,
            ()=>primaryMatches(request.primaryName,serverNames),async(password,binding)=>{
              const fresh=await resolveAccount(peer);
              if(!fresh||!netlogonGrantMatchesAccount(binding,fresh))return NTSTATUS.STATUS_ACCESS_DENIED;
              return passwordSet2Handler?passwordSet2Handler(peer,fresh,password,ctx,binding):NTSTATUS.STATUS_NOT_IMPLEMENTED;
            });
          return result.ok?encodePasswordSet2Response({returnAuthenticator:result.result.returnAuthenticator,status:result.result.status}):fail(result.status);
        }],
        [NETLOGON_OPNUM.GET_CAPABILITIES, async (stub: Uint8Array, ctx: RpcCallContext) => {
          const request = decodeGetCapabilitiesRequest(stub);
          const fail = (status: number) => encodeGetCapabilitiesResponse({
            returnAuthenticator: zeroAuthenticator(), capabilities: 0, status
          });
          if (request.queryLevel !== 1 && request.queryLevel !== 2) return fail(NTSTATUS.STATUS_INVALID_LEVEL);
          const result = await securityContexts.getCapabilities(ctx, request.computerName,
            request.queryLevel, request.authenticator);
          return result.ok
            ? encodeGetCapabilitiesResponse({ returnAuthenticator: result.result.returnAuthenticator,
              capabilities: result.result.capabilities, status: NTSTATUS.STATUS_SUCCESS })
            : fail(result.status);
        }]
      ])
    }]
  };
}

// Explicit dynamic endpoint binding, supplied by the Host service owner.
// Endpoint mapper, service auto-start and real TCP listening are deferred.
export async function registerDirectoryNetlogonEndpoint(registry: RpcEndpointRegistry, repository: Reader,
  vault: Vault, binding: NetlogonBinding, now: () => number = () => Date.now(),
  passwordSet2Handler?:PasswordSet2Handler): Promise<() => void> {
  const pinned = { ...binding };
  if (!Number.isInteger(pinned.port) || pinned.port < 49152 || pinned.port > 65535) throw new Error('Expected dynamic Netlogon RPC port.');
  const initial = await repository.getLab(pinned.labId);
  if (!dcAvailable(initial, pinned)) throw new Error('Netlogon endpoint is unavailable.');
  const dc = initial.runtimeState.domainControllers[pinned.domainControllerId];
  const domain = initial.runtimeState.domains[dc.domainId];
  const dcRuntimeId = initial.runtimeState.machineCapabilities[dc.machineId].runtimeId;
  const dcName = initial.blueprint.machines[dc.machineId].displayName;
  const active = (lab: LabRecord) => dcAvailable(lab, pinned) &&
    lab.runtimeState.machineCapabilities[pinned.machineId].runtimeId === dcRuntimeId;

  const applyPasswordSet2:PasswordSet2Handler=passwordSet2Handler??(async(peer,account,password,ctx,binding)=>{
    const lab=await repository.getLab(peer.labId);
    const membership=lab.runtimeState.machines[peer.machineId]?.domainMembership;
    if(!membership?.machineTrustRef||!netlogonGrantMatchesAccount(binding,account)||
      membership.machineTrustRef.id!==binding.memberTrustReferenceId||
      membership.machineTrustRef.pairId!==binding.machineTrustPairId||
      membership.machineTrustRef.generation!==binding.machineTrustGeneration)
      return NTSTATUS.STATUS_ACCESS_DENIED;
    const scope:MachineTrustScope={labId:peer.labId,domainId:membership.domainId,
      domainControllerId:membership.domainControllerId,machineId:peer.machineId};
    const currentPair:MachineTrustPair={member:membership.machineTrustRef,dc:account.reference};
    let nextPair:MachineTrustPair;
    try{nextPair=await vault.rotatePair(scope,currentPair,password);}
    catch{return NTSTATUS.STATUS_ACCESS_DENIED;}
    let result;
    try{
      result=await repository.mutateLab(peer.labId,current=>{
        const rotated=rotateDomainJoinMachineTrust(current,peer.machineId,currentPair,nextPair,
          account.objectSid??'S-1-5-18',ctx.correlationId,now());
        return {changed:rotated.ok,value:rotated};
      });
    }catch{
      await vault.deletePair(scope,nextPair).catch(()=>{});
      return NTSTATUS.STATUS_ACCESS_DENIED;
    }
    if(!result.ok){
      await vault.deletePair(scope,nextPair).catch(()=>{});
      return NTSTATUS.STATUS_ACCESS_DENIED;
    }
    await vault.deletePair(scope,currentPair).catch(()=>{});
    return NTSTATUS.STATUS_SUCCESS;
  });
  const available = async (ctx: RpcCallContext) => ctx.labId === pinned.labId &&
    ctx.path.destinationMachineId === pinned.machineId && ctx.path.destinationInterfaceId === pinned.interfaceId &&
    ctx.path.destinationAddress === pinned.address && ctx.path.destinationPort === pinned.port &&
    active(await repository.getLab(pinned.labId));
  const resolvePeer = async (ctx: RpcCallContext): Promise<NetlogonPeer | null> => {
    const lab = await repository.getLab(pinned.labId);
    const machineId = ctx.path.sourceMachineId;
    const member = lab.runtimeState.machineNetworks[machineId]?.interfaces[ctx.path.sourceInterfaceId];
    if (ctx.labId !== pinned.labId || !active(lab) || ctx.path.destinationMachineId !== pinned.machineId ||
      ctx.path.destinationInterfaceId !== pinned.interfaceId || ctx.path.destinationAddress !== pinned.address ||
      ctx.path.destinationPort !== pinned.port || machineId === pinned.machineId || !ready(lab, machineId) ||
      member?.adminState !== 'up' || !member.addresses.some(a => a.address === ctx.path.sourceAddress)) return null;
    const snapshot = await repository.getSnapshot(pinned.labId, machineId).catch(() => null);
    if (!snapshot || snapshot.machineId !== machineId) return null;
    const system = snapshot.data.system;
    const rawName = system && typeof system === 'object' && !Array.isArray(system)
      ? (system as Record<string, unknown>).computerName : undefined;
    if (typeof rawName !== 'string' || !/^[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?$/i.test(rawName.trim())
      || /^\d+$/.test(rawName.trim())) return null;
    return { labId: pinned.labId, domainId: dc.domainId, domainControllerId: dc.id, machineId,
      runtimeId: lab.runtimeState.machineCapabilities[machineId].runtimeId, dcRuntimeId,
      computerName: rawName.trim().toUpperCase(), associationId: ctx.associationId };
  };
  return registry.register(createNetlogonRpcEndpoint({
    labId: pinned.labId, machineId: pinned.machineId, address: pinned.address, port: pinned.port, available
  }, [dcName, dcName + '.' + domain.dnsName], vault, resolvePeer, async peer => {
    const lab = await repository.getLab(pinned.labId);
    return active(lab) ? resolveDirectoryNetlogonAccount(lab, peer) : null;
  }, now,undefined,applyPasswordSet2));
}

type ProbeResult = { ok: true; result: { phase: 'nrpc-mutual-authentication'; mutualAuthentication: true;
  accountRid: number; negotiateFlags: number; secureChannel: 'not-established'; joined: false } } |
  { ok: false; error: { code: string; message: string; status?: number } };
const failure = (code: string, message: string, status?: number): ProbeResult => ({ ok: false, error: { code, message, ...(status === undefined ? {} : { status }) } });

// Host-only one-shot client driver. Callers must derive identity and the
// member reference from their own canonical Machine state, never UI input.
export async function negotiateNetlogonRpc(rpc: RpcEngine, vault: Vault, scope: MachineTrustScope,
  reference: MachineTrustReference, endpoint: { address: string; port: number; primaryName: string },
  computerName: string, accountRid: number, correlationId: string = crypto.randomUUID(),
  now: () => number = () => Date.now()): Promise<ProbeResult> {
  const bound = await rpc.connect(scope.labId, scope.machineId, endpoint.address, endpoint.port, NETLOGON_INTERFACE, correlationId);
  if (!bound.ok) return bound;
  const connection = bound.result;
  let attempt: Awaited<ReturnType<typeof prepareNetlogonAuthenticate3>> | undefined;
  const clientChallenge = randomClientChallenge();
  try {
    const challenge = await connection.call(NETLOGON_OPNUM.REQ_CHALLENGE,
      encodeReqChallenge({ primaryName: endpoint.primaryName, computerName, clientChallenge }), correlationId);
    if (!challenge.ok) return challenge;
    const response = decodeReqChallengeResponse(challenge.result);
    if (response.status !== 0) return failure('NRPC_CHALLENGE_REJECTED', 'Netlogon rejected challenge.', response.status);
    attempt = await prepareNetlogonAuthenticate3(vault, scope, reference, computerName, accountRid, clientChallenge, response.serverChallenge, now);
    if (!attempt.ok) return failure('NRPC_CLIENT_CREDENTIAL_FAILURE', 'Member credential preparation failed.', NTSTATUS[attempt.status]);
    const auth = await connection.call(NETLOGON_OPNUM.AUTHENTICATE3,
      encodeAuthenticate3({ ...attempt.result.request, primaryName: endpoint.primaryName }), correlationId);
    if (!auth.ok) return auth;
    const authenticated = decodeAuthenticate3Response(auth.result);
    if (authenticated.status !== 0) return failure('NRPC_AUTHENTICATION_REJECTED', 'Netlogon rejected authentication.', authenticated.status);
    const verified = attempt.result.attempt.finish(authenticated);
    if (!verified.ok) return failure('NRPC_SERVER_VERIFICATION_FAILED', 'Server credential verification failed.', NTSTATUS[verified.status]);
    verified.result.dispose();
    return { ok: true, result: { phase: 'nrpc-mutual-authentication', mutualAuthentication: true,
      accountRid: authenticated.accountRid, negotiateFlags: authenticated.negotiateFlags, secureChannel: 'not-established', joined: false } };
  } catch { return failure('NRPC_PROTOCOL_ERROR', 'Netlogon negotiation could not complete.'); }
  finally { clientChallenge.fill(0); if (attempt?.ok) attempt.result.attempt.dispose(); connection.close(); }
}


export interface NetlogonSecureChannelResult {
  association: RpcClientAssociation;
  authenticator: NetlogonAuthenticatorChain;
  negotiatedFlags: number;
  requestedFlags: number;
  accountRid: number;
}
export class NetlogonStatusError extends Error {
  constructor(readonly status:number,method:string){super(method+' failed: 0x'+status.toString(16));this.name='NetlogonStatusError';}
}
export class NetlogonSecureChannel {
  private closed = false;
  constructor(readonly state: NetlogonSecureChannelResult, private readonly computerName: string,
    private readonly passwordMaterial:NetlogonSessionMaterial) {}
  async getCapabilities(queryLevel: 1 | 2, correlationId: string = crypto.randomUUID()): Promise<number> {
    if (this.closed) throw new Error('Netlogon Secure Channel is closed.');
    const id = this.state.association.associationId;
    const authenticator = await this.state.authenticator.createRequest(id);
    const stub = encodeGetCapabilitiesRequest({
      computerName: this.computerName, authenticator,
      returnAuthenticator: { credential: new Uint8Array(8), timestamp: 0 }, queryLevel
    });
    const response = await this.state.association.call(NETLOGON_OPNUM.GET_CAPABILITIES, stub, correlationId);
    if (!response.ok) { this.close(); throw new Error(response.error.message); }
    const decoded = decodeGetCapabilitiesResponse(response.result);
    if (decoded.status !== NTSTATUS.STATUS_SUCCESS) {
      this.close(); throw new Error('NetrLogonGetCapabilities failed: 0x' + decoded.status.toString(16));
    }
    try { await this.state.authenticator.verifyResponse(id, decoded.returnAuthenticator); }
    catch { this.close(); throw new Error('Netlogon return authenticator verification failed.'); }
    return decoded.capabilities;
  }
  async setMachinePassword(password:Uint8Array,primaryName:string|null,
    correlationId:string=crypto.randomUUID()):Promise<void>{
    if(this.closed)throw new Error('Netlogon Secure Channel is closed.');
    if((this.state.negotiatedFlags&NETLOGON_NEG_SUPPORTS_PASSWORD_SET2)===0)
      throw new NetlogonStatusError(NTSTATUS.STATUS_NOT_IMPLEMENTED,'NetrServerPasswordSet2');
    let clear:Uint8Array|undefined,encrypted:Uint8Array|undefined;
    const id=this.state.association.associationId;
    try{
      clear=createClearNewPassword(password);
      encrypted=await this.passwordMaterial.withMaterial(key=>encryptNetlogonPassword(key,clear!));
      const authenticator=await this.state.authenticator.createRequest(id);
      const stub=encodePasswordSet2Request({primaryName,accountName:this.computerName+'$',
        secureChannelType:WORKSTATION_SECURE_CHANNEL,computerName:this.computerName,authenticator,clearNewPassword:encrypted});
      const response=await this.state.association.call(NETLOGON_OPNUM.PASSWORD_SET2,stub,correlationId);
      if(!response.ok){this.close();throw new Error(response.error.message);}
      const decoded=decodePasswordSet2Response(response.result);
      try{await this.state.authenticator.verifyResponse(id,decoded.returnAuthenticator);}
      catch{this.close();throw new Error('Netlogon password-set return authenticator verification failed.');}
      if(decoded.status!==NTSTATUS.STATUS_SUCCESS){
        const error=new NetlogonStatusError(decoded.status,'NetrServerPasswordSet2');
        if(decoded.status===NTSTATUS.STATUS_ACCESS_DENIED)this.close();
        throw error;
      }
      // The Host transaction updates both member and DC references. Retire
      // this channel so subsequent calls must bind with the new secret.
      this.close();
    }catch(error){
      if(!(error instanceof NetlogonStatusError)&&!this.closed)this.close();
      throw error;
    }finally{clear?.fill(0);encrypted?.fill(0);}
  }
  close(): void {
    if (this.closed) return;
    this.closed = true; this.passwordMaterial.dispose(); this.state.authenticator.dispose(); this.state.association.close();
  }
}

export type SecureChannelResult =
  | { ok: true; result: NetlogonSecureChannel }
  | { ok: false; error: { code: string; message: string; status?: number } };
const secureFailure = (code: string, message: string, status?: number): SecureChannelResult =>
  ({ ok: false, error: { code, message, ...(status === undefined ? {} : { status }) } });

// Full bounded client sequence: unprotected challenge/authenticate, mutual
// credential verification, authenticated Privacy Bind, then QueryLevel 1
// and 2 with NETLOGON_AUTHENTICATOR verification. The channel is Host-only.
export async function establishNetlogonSecureChannel(
  rpc: RpcEngine, vault: Vault, scope: MachineTrustScope, reference: MachineTrustReference,
  endpoint: { address: string; port: number; primaryName: string },
  names: NetlogonBindNames, computerName: string, accountRid: number,
  correlationId: string = crypto.randomUUID(), now: () => number = () => Date.now(),
  onEstablished?: () => Promise<void>
): Promise<SecureChannelResult> {
  const requestedFlags = NETLOGON_NEG_SUPPORTS_AES | NETLOGON_NEG_SUPPORTS_SECURE_RPC | NETLOGON_NEG_SUPPORTS_PASSWORD_SET2;
  const bound = await rpc.connect(scope.labId, scope.machineId, endpoint.address, endpoint.port, NETLOGON_INTERFACE, correlationId);
  if (!bound.ok) return bound;
  const bootstrap = bound.result;
  const clientChallenge = randomClientChallenge();
  let attempt: Awaited<ReturnType<typeof prepareNetlogonAuthenticate3>> | undefined;
  let clientMaterial: NetlogonSessionMaterial | undefined;
  let authenticatorMaterial: NetlogonSessionMaterial | undefined;
  let passwordMaterial:NetlogonSessionMaterial|undefined;
  let association: RpcClientAssociation | undefined;
  let chain: NetlogonAuthenticatorChain | undefined;
  try {
    const challenge = await bootstrap.call(NETLOGON_OPNUM.REQ_CHALLENGE,
      encodeReqChallenge({ primaryName: endpoint.primaryName, computerName, clientChallenge }), correlationId);
    if (!challenge.ok) return secureFailure('NRPC_CHALLENGE_TRANSPORT', challenge.error.message, challenge.error.status);
    const serverChallenge = decodeReqChallengeResponse(challenge.result);
    if (serverChallenge.status !== NTSTATUS.STATUS_SUCCESS) {
      return secureFailure('NRPC_CHALLENGE_REJECTED', 'Netlogon rejected the client challenge.', serverChallenge.status);
    }
    attempt = await prepareNetlogonAuthenticate3(vault, scope, reference, computerName, accountRid,
      clientChallenge, serverChallenge.serverChallenge, now, globalThis.crypto, requestedFlags);
    if (!attempt.ok) return secureFailure('NRPC_CLIENT_CREDENTIAL_FAILURE', 'Member credential preparation failed.');
    const authenticate = await bootstrap.call(NETLOGON_OPNUM.AUTHENTICATE3,
      encodeAuthenticate3({ ...attempt.result.request, primaryName: endpoint.primaryName }), correlationId);
    if (!authenticate.ok) return secureFailure('NRPC_AUTHENTICATE_TRANSPORT', authenticate.error.message, authenticate.error.status);
    const serverResponse = decodeAuthenticate3Response(authenticate.result);
    if (serverResponse.status !== NTSTATUS.STATUS_SUCCESS) {
      return secureFailure('NRPC_AUTHENTICATION_REJECTED', 'Netlogon rejected machine-account authentication.', serverResponse.status);
    }
    const verified = attempt.result.attempt.finish(serverResponse);
    if (!verified.ok) return secureFailure('NRPC_SERVER_VERIFICATION_FAILED', 'Server credential or negotiated flags did not match.');
    const authenticatedMaterial = verified.result;
    clientMaterial = authenticatedMaterial;
    const required = NETLOGON_NEG_SUPPORTS_AES | NETLOGON_NEG_SUPPORTS_SECURE_RPC;
    if ((serverResponse.negotiateFlags & required) !== required) {
      return secureFailure('NRPC_SECURE_RPC_DOWNGRADE', 'The DC did not negotiate AES and Secure RPC.');
    }
    passwordMaterial = await authenticatedMaterial.withMaterial((key, seed) => new NetlogonSessionMaterial(key, seed));
    authenticatorMaterial = await authenticatedMaterial.withMaterial((key, seed) => new NetlogonSessionMaterial(key, seed));
    const protectedBind = await rpc.connectProtected(scope.labId, scope.machineId, endpoint.address, endpoint.port,
      NETLOGON_INTERFACE, names, authenticatedMaterial,
      [NETLOGON_OPNUM.GET_CAPABILITIES,NETLOGON_OPNUM.PASSWORD_SET2], correlationId);
    clientMaterial = undefined; // connectProtected consumes it on every path
    if (!protectedBind.ok) return secureFailure('NRPC_SECURE_BIND_FAILED', protectedBind.error.message, protectedBind.error.status);
    const establishedAssociation = protectedBind.result;
    association = establishedAssociation;
    const materialForAuthenticator = authenticatorMaterial;
    if (!materialForAuthenticator) throw new Error('Missing client authenticator material.');
    const establishedChain = await NetlogonAuthenticatorChain.fromNegotiatedMaterial(
      materialForAuthenticator, establishedAssociation.associationId, 'client', now);
    chain = establishedChain;
    materialForAuthenticator.dispose(); authenticatorMaterial = undefined;
    if(!passwordMaterial)throw new Error('Missing client password-set material.');
    const channel = new NetlogonSecureChannel({
      association: establishedAssociation, authenticator: establishedChain, negotiatedFlags: serverResponse.negotiateFlags,
      requestedFlags, accountRid
    }, computerName,passwordMaterial);
    passwordMaterial=undefined;
    association = undefined; chain = undefined;
    const serverCapabilities = await channel.getCapabilities(1, correlationId);
    if (serverCapabilities !== serverResponse.negotiateFlags) {
      channel.close(); return secureFailure('NRPC_CAPABILITIES_MISMATCH', 'QueryLevel 1 does not match the negotiated flags.');
    }
    const requestedCapabilities = await channel.getCapabilities(2, correlationId);
    if (requestedCapabilities !== requestedFlags) {
      channel.close(); return secureFailure('NRPC_REQUESTED_FLAGS_MISMATCH', 'QueryLevel 2 does not match the client requested flags.');
    }
    if(onEstablished){
      try{await onEstablished();}
      catch{
        channel.close();
        return secureFailure('NRPC_MEMBERSHIP_COMMIT_FAILED','The verified secure channel could not be committed to Machine Membership.');
      }
    }
    return { ok: true, result: channel };
  } catch {
    chain?.dispose(); association?.close();
    return secureFailure('NRPC_SECURE_CHANNEL_FAILURE', 'Netlogon secure-channel establishment failed.');
  } finally {
    bootstrap.close(); clientChallenge.fill(0);
    if (attempt?.ok) attempt.result.attempt.dispose();
    clientMaterial?.dispose(); authenticatorMaterial?.dispose();passwordMaterial?.dispose();
  }
}