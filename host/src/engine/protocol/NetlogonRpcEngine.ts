import type { LabRepository } from '../../storage/LabRepository';
import type { LabRecord, DirectoryObjectRecord } from '../../types';
import type { MachineTrustReference, MachineTrustVault, MachineTrustScope } from '../../storage/MachineTrustVault';
import { RpcEngine, RpcEndpointRegistry, type RpcCallContext, type RpcEndpoint } from './RpcEngine';
import { randomClientChallenge } from './NetlogonCrypto';
import { NetlogonChallengeServer, prepareNetlogonAuthenticate3, type NetlogonAccount, type NetlogonPeer } from './NetlogonNegotiation';
import { NETLOGON_INTERFACE, NETLOGON_OPNUM, NTSTATUS, decodeReqChallenge, encodeReqChallengeResponse,
  decodeAuthenticate3, encodeAuthenticate3Response, encodeReqChallenge, decodeReqChallengeResponse,
  encodeAuthenticate3, decodeAuthenticate3Response } from './NetlogonWire';

type Reader = Pick<LabRepository, 'getLab'>;
type Vault = Pick<MachineTrustVault, 'withPassword'>;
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

// Resolve on the destination DC's writable domain replica, never search a
// different lab/replica or accept a client-supplied reference/SID/account ID.
export function resolveDirectoryNetlogonAccount(lab: LabRecord, peer: NetlogonPeer): NetlogonAccount | null {
  const state = lab.runtimeState;
  const dc = state.domainControllers[peer.domainControllerId];
  const domain = state.domains[peer.domainId];
  const membership = state.machines[peer.machineId]?.domainMembership;
  const name = lab.blueprint.machines[peer.machineId]?.displayName;
  if (lab.metadata.id !== peer.labId || !dc || !domain || dc.domainId !== domain.id ||
    !ready(lab, peer.machineId) || !ready(lab, dc.machineId) || dc.machineId === peer.machineId ||
    state.machineCapabilities[peer.machineId].runtimeId !== peer.runtimeId ||
    state.machineCapabilities[dc.machineId].runtimeId !== peer.dcRuntimeId ||
    dc.promotionState !== 'active' || dc.ntdsServiceState !== 'running' ||
    !membership || membership.domainId !== domain.id || membership.domainControllerId !== dc.id ||
    !name || !/^[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?$/i.test(name)) return null;
  const dcFacts = state.machineCapabilities[dc.machineId];
  if (!dcFacts.installedRoles.includes('AD-Domain-Services') || dcFacts.windowsServices.NTDS !== 'running' ||
    dcFacts.windowsServices.Netlogon !== 'running') return null;
  const replicas = Object.values(state.directoryReplicas).filter(replica =>
    replica.partitionId === domain.namingContextPartitionId && replica.domainControllerId === dc.id && replica.mode === 'writable');
  if (replicas.length !== 1) return null;
  const replica = replicas[0], account = replica.objects[membership.computerObjectId];
  if (!account || account.lifecycle !== 'live' || !account.objectClasses.includes('computer') ||
    account.partitionId !== replica.partitionId || account.credentialRef ||
    !matchingRefs(membership.machineTrustRef, account.machineTrustRef)) return null;
  const sam = stringAttr(account, 'sAMAccountName'), dns = stringAttr(account, 'dNSHostName');
  const uac = intAttr(account, 'userAccountControl');
  if (sam?.toLowerCase() !== name.toLowerCase() + '$' || dns?.toLowerCase() !== name.toLowerCase() + '.' + domain.dnsName.toLowerCase() ||
    uac === undefined || (uac & 0x1000) === 0 || (uac & 0x2800) !== 0 || intAttr(account, 'primaryGroupID') !== 515 ||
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
    // No production account is enabled by the current preparation milestone.
    enabled: (uac & 2) === 0, reference: account.machineTrustRef! };
}

function primaryMatches(value: string | null, serverNames: readonly string[]): boolean {
  if (value === null) return true; // explicitly supported unique-pointer subset
  const normalized = value.replace(/^\\\\/, '').toLowerCase();
  return serverNames.some(name => name.toLowerCase() === normalized);
}

// Shared dispatcher for the canonical adapter and fixture-only positive tests.
// Neither handler exports session keys or changes account/membership state.
// The resulting key is disposed until RPC message protection is implemented.
export function createNetlogonRpcEndpoint(
  endpoint: Omit<RpcEndpoint, 'interfaces' | 'onClose'>, serverNames: readonly string[],
  vault: Vault, resolvePeer: PeerResolver, resolveAccount: AccountResolver, now: () => number = () => Date.now()
): RpcEndpoint {
  const server = new NetlogonChallengeServer(vault, resolveAccount, now);
  return { ...endpoint, onClose: id => server.discardAssociation(id), interfaces: [{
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
        const fail = (status: number) => encodeAuthenticate3Response({ serverCredential: new Uint8Array(8), negotiateFlags: 0, accountRid: 0, status });
        if (!peer) return fail(NTSTATUS.STATUS_NO_TRUST_SAM_ACCOUNT);
        const bound = { ...peer, associationId: ctx.associationId };
        if (!primaryMatches(p.primaryName, serverNames)) { server.discard(bound); return fail(NTSTATUS.STATUS_INVALID_PARAMETER); }
        const result = await server.netrServerAuthenticate3(bound, p);
        if (!result.ok) return fail(NTSTATUS[result.status]);
        try { return encodeAuthenticate3Response({ ...result.result.response, status: 0 }); }
        finally { result.result.material.dispose(); }
      }]
    ])
  }] };
}

// Explicit dynamic endpoint binding, supplied by the Host service owner.
// Endpoint mapper, service auto-start and real TCP listening are deferred.
export async function registerDirectoryNetlogonEndpoint(registry: RpcEndpointRegistry, repository: Reader,
  vault: Vault, binding: NetlogonBinding, now: () => number = () => Date.now()): Promise<() => void> {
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
    return { labId: pinned.labId, domainId: dc.domainId, domainControllerId: dc.id, machineId,
      runtimeId: lab.runtimeState.machineCapabilities[machineId].runtimeId, dcRuntimeId, associationId: ctx.associationId };
  };
  return registry.register(createNetlogonRpcEndpoint({
    labId: pinned.labId, machineId: pinned.machineId, address: pinned.address, port: pinned.port, available
  }, [dcName, dcName + '.' + domain.dnsName], vault, resolvePeer, async peer => {
    const lab = await repository.getLab(pinned.labId);
    return active(lab) ? resolveDirectoryNetlogonAccount(lab, peer) : null;
  }, now));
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
