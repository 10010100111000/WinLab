import { z } from 'zod';
import type { LabRecord, DomainState, DomainControllerState, DirectoryReplicaState, DirectoryObjectRecord,
  DomainMembershipPreparation } from '../../types';
import type { LabRepository } from '../../storage/LabRepository';
import { MachineTrustVault, type MachineTrustPair, type MachineTrustScope } from '../../storage/MachineTrustVault';
import type { CldapDcLocator, DcValidation } from '../protocol/CldapEngine';
import type { RpcEngine } from '../protocol/RpcEngine';
import { establishNetlogonSecureChannel } from '../protocol/NetlogonRpcEngine';
import { DC_FLAGS, DOMAIN_GUID_PATTERN } from '../protocol/CldapWire';
import { resolveJoinPrincipal, type DirectoryAuthenticationEngine, type JoinCredentialProof } from './DirectoryAuthenticationEngine';
import { checkDirectoryObjectAccess } from './DirectoryCore';
import { stageDomainJoinAccount, enableDomainJoinMachineAccount,
  markDomainJoinSecureChannelEstablished, disableDomainJoinMachineAccount } from './DirectoryMachineTrustService';
import { DirectoryAccessMask } from './access-check';
import { DIRECTORY_ATTRIBUTE_CATALOG, DIRECTORY_CLASS_CATALOG } from './schema-catalog';

type JoinError = { code: string; message: string; details?: Record<string, unknown> };
type Result<T> = { ok: true; result: T } | { ok: false; error: JoinError };
const fail = (code: string, message: string): Result<never> => ({ ok: false, error: { code, message } });
const requestSchema = z.object({
  domainDnsName: z.string().min(1).max(253),
  siteName: z.string().min(1).max(63).optional()
}).strict();
const prepareSchema = requestSchema.extend({
  expectedDomainGuid: z.string().regex(DOMAIN_GUID_PATTERN),
  expectedRevision: z.number().int().nonnegative(),
  username: z.string().trim().min(1).max(2048),
  password: z.string().min(1).max(1024)
}).strict();
const secureChannelSchema = requestSchema.extend({
  expectedDomainGuid: z.string().regex(DOMAIN_GUID_PATTERN).optional()
}).strict();
const leaveSchema = prepareSchema;
type Target = { domain: DomainState; dc: DomainControllerState; replica: DirectoryReplicaState; parent: DirectoryObjectRecord };
type PendingTarget = { domain:DomainState; dc:DomainControllerState; replica:DirectoryReplicaState;
  account:DirectoryObjectRecord; membership:DomainMembershipPreparation };
const mask = DC_FLAGS.DS | DC_FLAGS.LDAP | DC_FLAGS.WRITABLE | DC_FLAGS.KDC;

function validateCaller(lab: LabRecord, machineId: string, runtimeId: string): Result<null> {
  const state = lab.runtimeState;
  const machine = state.machines[machineId];
  const definition = lab.blueprint.machines[machineId];
  if (!machine || !definition || definition.kind === 'linux-host' || machine.powerState !== 'running'
    || machine.bootState !== 'ready' || state.machineCapabilities[machineId]?.runtimeId !== runtimeId) {
    return fail('DOMAIN_JOIN_CALLER_NOT_READY', 'A running Windows Machine with a current Runtime is required.');
  }
  if (Object.values(state.domainControllers).some(d => d.machineId === machineId)) {
    return fail('DOMAIN_JOIN_NOT_SUPPORTED', 'Domain Controller promotion is not member Machine join.');
  }
  return { ok: true, result: null };
}

function checkCaller(lab: LabRecord, machineId: string, runtimeId: string, machineName: unknown): Result<string> {
  const valid = validateCaller(lab, machineId, runtimeId);
  if (!valid.ok) return valid;
  if (typeof machineName !== 'string' || !machineName.trim()) {
    return fail('DOMAIN_JOIN_MACHINE_IDENTITY_UNAVAILABLE', 'The current Windows computer name is unavailable from its Runtime snapshot.');
  }
  const normalized = machineName.trim().toUpperCase();
  if (!/^[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?$/i.test(normalized) || /^\d+$/.test(normalized)) {
    return fail('DOMAIN_JOIN_INVALID_MACHINE_NAME', 'The Runtime computer name must be a valid 1 to 15 character Windows name.');
  }
  return { ok: true, result: normalized };
}

async function resolveCaller(repository: Pick<LabRepository, 'getSnapshot'>, labId: string,
  lab: LabRecord, machineId: string, runtimeId: string,
  liveComputerName?: (machineId: string) => string | undefined): Promise<Result<string>> {
  const valid = validateCaller(lab, machineId, runtimeId);
  if (!valid.ok) return valid;
  if (liveComputerName) return checkCaller(lab, machineId, runtimeId, liveComputerName(machineId));
  let snapshot: Awaited<ReturnType<LabRepository['getSnapshot']>>;
  try {
    snapshot = await repository.getSnapshot(labId, machineId);
  } catch {
    return fail('DOMAIN_JOIN_MACHINE_IDENTITY_UNAVAILABLE', 'The current Windows Runtime snapshot could not be read.');
  }
  if (!snapshot || snapshot.machineId !== machineId) {
    return fail('DOMAIN_JOIN_MACHINE_IDENTITY_UNAVAILABLE', 'A persisted Windows Runtime snapshot is required for Domain Join.');
  }
  const system = snapshot.data.system;
  const machineName = system && typeof system === 'object' && !Array.isArray(system)
    ? (system as Record<string, unknown>).computerName : undefined;
  return checkCaller(lab, machineId, runtimeId, machineName);
}
// The selection is Host-private and freshly produced by CLDAP, never a
// Runtime-supplied DC ID or caller-chosen principal SID.
function inspectTarget(lab: LabRecord, machineId: string, runtimeId: string, selected: DcValidation['selected'],
  machineName: string): Result<Target> {
  const caller = checkCaller(lab, machineId, runtimeId, machineName);
  if (!caller.ok) return caller;
  const state = lab.runtimeState;
  const existingMembership = state.machines[machineId].domainMembership;
  if (existingMembership) {
    return existingMembership.phase === 'joined' && existingMembership.secureChannelState === 'established'
      ? fail('DOMAIN_JOIN_ALREADY_JOINED', 'Machine is already joined to the domain. Restart the machine to complete the domain join if a restart is pending.')
      : fail('DOMAIN_JOIN_ALREADY_PREPARED', 'Machine already has a pending domain account. Restart the machine to complete the domain join.');
  }
  if ((selected.flags & mask) !== mask) return fail('DOMAIN_JOIN_DC_CAPABILITY', 'The selected DC must advertise DS, LDAP, writable and KDC capabilities.');
  const domains = Object.values(state.domains).filter(d =>
    d.domainGuid.toLowerCase() === selected.domainGuid.toLowerCase() && d.dnsName.toLowerCase() === selected.dnsDomainName.toLowerCase());
  const domain = domains[0];
  // CLDAP returned one concrete DC. Match that DC's machine identity and
  // advertised endpoint rather than requiring a single DC in the entire Lab.
  const controllers = Object.values(state.domainControllers).filter(d => {
    if (d.domainId !== domain?.id || d.promotionState !== 'active' || d.ntdsServiceState !== 'running') return false;
    const definition = lab.blueprint.machines[d.machineId];
    const advertisedHost = definition && (definition.displayName + '.' + domain.dnsName).toLowerCase();
    const advertisedAddress = Object.values(state.machineNetworks[d.machineId]?.interfaces || {}).some(nic =>
      nic.adminState === 'up' && nic.addresses.some(address => address.address === selected.address));
    return advertisedHost === selected.dnsHostName.toLowerCase() && advertisedAddress;
  });
  const dc = controllers[0];
  if (domains.length !== 1 || controllers.length !== 1 || !domain || !dc || dc.machineId === machineId) {
    return fail('DOMAIN_JOIN_DC_UNAVAILABLE', 'Selected Domain and DC no longer match an active writable Domain Controller.');
  }
  const facts = state.machineCapabilities[dc.machineId];
  const dcMachine = state.machines[dc.machineId];
  const endpoint = Object.values(state.machineNetworks[dc.machineId]?.interfaces || {}).some(nic =>
    nic.adminState === 'up' && nic.addresses.some(a => a.address === selected.address));
  const forest = state.forests[domain.forestId];
  const config = forest && Object.values(state.directoryReplicas).find(r => r.domainControllerId === dc.id && r.partitionId === forest.configurationPartitionId);
  const server = config?.objects[dc.serverObjectId];
  if (dcMachine?.powerState !== 'running' || dcMachine.bootState !== 'ready' || !endpoint
    || !facts?.installedRoles.includes('AD-Domain-Services') || facts.windowsServices.NTDS !== 'running'
    || facts.windowsServices.Netlogon !== 'running' || facts.windowsServices.Kdc !== 'running'
    || !server || server.lifecycle !== 'live' || server.rdnValue.toLowerCase() !== lab.blueprint.machines[dc.machineId]?.displayName.toLowerCase()
    || (server.rdnValue.toLowerCase() + '.' + domain.dnsName.toLowerCase()) !== selected.dnsHostName.toLowerCase()) {
    return fail('DOMAIN_JOIN_DC_UNAVAILABLE', 'Selected DC identity, endpoint or service state changed.');
  }
  const replica = Object.values(state.directoryReplicas).find(r =>
    r.domainControllerId === dc.id && r.partitionId === domain.namingContextPartitionId && r.mode === 'writable');
  const parent = replica && Object.values(replica.objects).find(o =>
    o.lifecycle === 'live' && o.parentId === domain.rootObjectId && o.rdnValue.toLowerCase() === 'computers' && o.objectClasses.includes('container'));
  if (!replica || !parent) return fail('DOMAIN_JOIN_DIRECTORY_UNAVAILABLE', 'Writable Domain NC or Computers container is missing.');
  const sam = caller.result.toLowerCase() + '$';
  const fqdn = caller.result.toLowerCase() + '.' + domain.dnsName.toLowerCase();
  const spns = new Set([caller.result.toLowerCase(), fqdn].flatMap(n => ['host/' + n, 'restrictedkrbhost/' + n]));
  const matches = Object.values(replica.objects).filter(object => object.lifecycle === 'live' &&
    ((object.parentId === parent.id && object.rdnValue.toLowerCase() === caller.result.toLowerCase()) ||
    object.attributes.sAMAccountName?.some(v => v.type === 'string' && v.value.toLowerCase() === sam) ||
    object.attributes.dNSHostName?.some(v => v.type === 'string' && v.value.toLowerCase() === fqdn) ||
    object.attributes.servicePrincipalName?.some(v => v.type === 'string' && spns.has(v.value.toLowerCase()))));
  if (matches.length > 1) return fail('DOMAIN_JOIN_ACCOUNT_EXISTS', 'Multiple Computer identities match this machine.');
  if (matches.length === 1) {
    const account = matches[0];
    const accountSam = account.attributes.sAMAccountName?.find(v => v.type === 'string');
    const accountDns = account.attributes.dNSHostName?.find(v => v.type === 'string');
    const accountUac = account.attributes.userAccountControl?.find(v => v.type === 'integer');
    if (!account.objectClasses.includes('computer') || account.parentId !== parent.id ||
      account.rdnValue.toLowerCase() !== caller.result.toLowerCase() ||
      accountSam?.value.toLowerCase() !== sam || accountDns?.value.toLowerCase() !== fqdn ||
      accountUac?.type !== 'integer' || (accountUac.value & 0x1000) === 0 || (accountUac.value & 2) === 0 ||
      account.machineTrustRef || account.credentialRef ||
      !replica.attributeReplicationMetadata[account.id + ':unicodepwd']) {
      return fail('DOMAIN_JOIN_ACCOUNT_EXISTS', 'A matching Computer object exists but is not a reusable disabled domain member account.');
    }
  }
  return { ok: true, result: { domain, dc, replica, parent } };
}
function authorized(target: Target, proof: JoinCredentialProof): boolean {
  return proof.tokenSids.includes(target.domain.domainSid + '-512')
    && checkDirectoryObjectAccess(target.replica, target.parent, proof,
      DirectoryAccessMask.CreateChild, DIRECTORY_CLASS_CATALOG.computer.schemaIdGuid).granted;
}
function inspectPendingTarget(lab:LabRecord,machineId:string,runtimeId:string,
  selected:DcValidation['selected'],machineName:string):Result<PendingTarget>{
  const caller=checkCaller(lab,machineId,runtimeId,machineName);
  if(!caller.ok)return caller;
  const state=lab.runtimeState,membership=state.machines[machineId].domainMembership;
  if(!membership)return fail('DOMAIN_JOIN_NOT_PREPARED','Prepare the Computer account before enabling it.');
  if(membership.computerName&&membership.computerName.toLowerCase()!==caller.result.toLowerCase())
    return fail('DOMAIN_JOIN_MACHINE_IDENTITY_CHANGED','The prepared Computer account belongs to a different Windows computer name.');
  if((selected.flags&mask)!==mask)return fail('DOMAIN_JOIN_DC_CAPABILITY','The selected DC must advertise DS, LDAP, writable and KDC capabilities.');
  const domain=state.domains[membership.domainId],dc=state.domainControllers[membership.domainControllerId];
  if(!domain||!dc||dc.domainId!==domain.id||domain.domainGuid.toLowerCase()!==selected.domainGuid.toLowerCase()||
    domain.dnsName.toLowerCase()!==selected.dnsDomainName.toLowerCase())
    return fail('DOMAIN_JOIN_DC_UNAVAILABLE','The selected DC does not match the prepared Domain membership.');
  // A prepared join is pinned to the authenticated DC that owns the Computer
  // account. Other active DCs must not make this transaction invalid.
  // CLDAP must still resolve the same concrete DC, not merely the same Domain.
  if(dc.promotionState!=='active'||dc.ntdsServiceState!=='running')
    return fail('DOMAIN_JOIN_DC_UNAVAILABLE','The prepared Domain Controller is no longer active.');
  const selectedHost=(lab.blueprint.machines[dc.machineId]?.displayName+'.'+domain.dnsName).toLowerCase();
  if(selectedHost!==selected.dnsHostName.toLowerCase())
    return fail('DOMAIN_JOIN_DC_UNAVAILABLE','CLDAP selected a different DC from the prepared Computer account.');
  const facts=state.machineCapabilities[dc.machineId],dcMachine=state.machines[dc.machineId];
  const endpoint=Object.values(state.machineNetworks[dc.machineId]?.interfaces||{}).some(nic=>
    nic.adminState==='up'&&nic.addresses.some(address=>address.address===selected.address));
  const forest=state.forests[domain.forestId];
  const config=forest&&Object.values(state.directoryReplicas).find(replica=>
    replica.domainControllerId===dc.id&&replica.partitionId===forest.configurationPartitionId);
  const server=config?.objects[dc.serverObjectId];
  const dcName=lab.blueprint.machines[dc.machineId]?.displayName;
  if(dcMachine?.powerState!=='running'||dcMachine.bootState!=='ready'||!endpoint||
    !facts?.installedRoles.includes('AD-Domain-Services')||facts.windowsServices.NTDS!=='running'||
    facts.windowsServices.Netlogon!=='running'||facts.windowsServices.Kdc!=='running'||
    !server||server.lifecycle!=='live'||!dcName||
    server.rdnValue.toLowerCase()!==dcName.toLowerCase()||
    (dcName+'.'+domain.dnsName).toLowerCase()!==selected.dnsHostName.toLowerCase())
    return fail('DOMAIN_JOIN_DC_UNAVAILABLE','The prepared DC identity, endpoint or service state changed.');
  const replicas=Object.values(state.directoryReplicas).filter(replica=>
    replica.domainControllerId===dc.id&&replica.partitionId===domain.namingContextPartitionId&&replica.mode==='writable');
  if(replicas.length!==1)return fail('DOMAIN_JOIN_DIRECTORY_UNAVAILABLE','The writable Domain NC is missing or ambiguous.');
  const replica=replicas[0],account=replica.objects[membership.computerObjectId];
  const name=caller.result.toLowerCase(),sam=name+'$',fqdn=name+'.'+domain.dnsName.toLowerCase();
  const samValue=account?.attributes.sAMAccountName?.find(value=>value.type==='string');
  const dnsValue=account?.attributes.dNSHostName?.find(value=>value.type==='string');
  const uac=account?.attributes.userAccountControl?.find(value=>value.type==='integer');
  const primary=account?.attributes.primaryGroupID?.find(value=>value.type==='integer');
  const memberRef=membership.machineTrustRef,dcRef=account?.machineTrustRef;
  const phase=membership.phase??'account-provisioned';
  const expectedUac=phase==='account-provisioned'?4098:4096;
  if(!account||account.lifecycle!=='live'||!account.objectClasses.includes('computer')||
    account.rdnValue.toLowerCase()!==name||account.partitionId!==replica.partitionId||
    !account.objectSid?.startsWith(domain.domainSid+'-')||account.credentialRef||
    !memberRef||memberRef.endpoint!=='member'||!dcRef||dcRef.endpoint!=='dc'||
    memberRef.pairId!==dcRef.pairId||memberRef.generation!==dcRef.generation||memberRef.id===dcRef.id||
    samValue?.value.toLowerCase()!==sam||dnsValue?.value.toLowerCase()!==fqdn||
    uac?.type!=='integer'||uac.value!==expectedUac||primary?.type!=='integer'||primary.value!==515)
    return fail('DOMAIN_JOIN_DIRECTORY_UNAVAILABLE','The prepared Computer account no longer matches its membership state.');
  const expectedSpns=new Set([name,fqdn].flatMap(value=>['host/'+value,'restrictedkrbhost/'+value]));
  const collisions=Object.values(replica.objects).filter(object=>object.lifecycle==='live'&&
    (object.attributes.sAMAccountName?.some(value=>value.type==='string'&&value.value.toLowerCase()===sam)||
     object.attributes.dNSHostName?.some(value=>value.type==='string'&&value.value.toLowerCase()===fqdn)||
     object.attributes.servicePrincipalName?.some(value=>value.type==='string'&&expectedSpns.has(value.value.toLowerCase()))));
  if(collisions.length!==1||collisions[0].id!==account.id)
    return fail('DOMAIN_JOIN_ACCOUNT_EXISTS','The prepared Computer identity is no longer unique.');
  return {ok:true,result:{domain,dc,replica,account,membership}};
}
function authorizedToEnable(target:PendingTarget,proof:JoinCredentialProof):boolean{
  const definition=DIRECTORY_ATTRIBUTE_CATALOG.userAccountControl;
  const objectTypePath=[DIRECTORY_CLASS_CATALOG.computer.schemaIdGuid,
    definition.attributeSecurityGuid,definition.schemaIdGuid].filter((value):value is string=>!!value);
  return proof.tokenSids.includes(target.domain.domainSid+'-512')&&
    checkDirectoryObjectAccess(target.replica,target.account,proof,DirectoryAccessMask.WriteProperty,undefined,objectTypePath).granted;
}

function publicMembership(lab: LabRecord, machineId: string) {
  const pending = lab.runtimeState.machines[machineId].domainMembership;
  const phase=pending?.phase??'account-provisioned';
  const secureChannelState=pending?.secureChannelState??'not-established';
  return pending ? { kind: pending.kind, phase, secureChannelState,
    accountEnabled:phase!=='account-provisioned',
    domainId: pending.domainId, domainControllerId: pending.domainControllerId,
    computerObjectId: pending.computerObjectId, ...(pending.computerName ? { computerName: pending.computerName } : {}),
    preparedAt: pending.preparedAt,
    credentialState: pending.machineTrustRef ? 'paired' as const : 'legacy-verifier' as const,
    domainDnsName: lab.runtimeState.domains[pending.domainId].dnsName,
    domainNetbiosName: lab.runtimeState.domains[pending.domainId].netbiosName,
    domainGuid: lab.runtimeState.domains[pending.domainId].domainGuid,
    joined: phase==='joined', trustEstablished: phase==='joined', secureChannel: secureChannelState }
    : { kind: 'workgroup' as const, joined: false as const, trustEstablished: false as const, secureChannel:'not-established' as const };
}
export class DomainJoinEngine {
  constructor(
    private readonly repository: LabRepository, private readonly locator: Pick<CldapDcLocator, 'locate'>,
    private readonly authentication: Pick<DirectoryAuthenticationEngine, 'verifyJoinCredentials'>,
    private readonly vault: MachineTrustVault = new MachineTrustVault(), private readonly now: () => number = () => Date.now(),
    private readonly liveComputerName?: (machineId: string) => string | undefined
  ) {}
  async status(labId: string, machineId: string, runtimeId: string, request: unknown): Promise<Result<unknown>> {
    if (!z.object({}).strict().safeParse(request).success) return fail('DOMAIN_JOIN_INVALID_REQUEST', 'Status accepts no arguments.');
    const lab = await this.repository.getLab(labId);
    const caller = await resolveCaller(this.repository, labId, lab, machineId, runtimeId, this.liveComputerName);
    if (!caller.ok) return caller;
    const membership = publicMembership(lab, machineId);
    const domain = 'domainId' in membership ? lab.runtimeState.domains[membership.domainId] : null;
    return { ok: true, result: {
      ...membership,
      ...(domain ? { domainGuid: domain.domainGuid } : {}),
      directoryRevision: lab.runtimeState.directoryRevision
    } };
  }
  async preflight(labId: string, machineId: string, runtimeId: string, request: unknown, correlationId: string = crypto.randomUUID()): Promise<Result<unknown>> {
    const parsed = requestSchema.safeParse(request);
    if (!parsed.success) return fail('DOMAIN_JOIN_INVALID_REQUEST', 'Domain DNS name and optional site are required.');
    const callerLab = await this.repository.getLab(labId);
    const caller = await resolveCaller(this.repository, labId, callerLab, machineId, runtimeId, this.liveComputerName);
    if (!caller.ok) return caller;
    const located = await this.locator.locate(labId, machineId, { ...parsed.data, service: 'dc' }, correlationId);
    if (!located.ok) return located;
    const lab = await this.repository.getLab(labId);
    const currentCaller = await resolveCaller(this.repository, labId, lab, machineId, runtimeId, this.liveComputerName);
    if (!currentCaller.ok) return currentCaller;
    if (currentCaller.result !== caller.result) return fail('DOMAIN_JOIN_MACHINE_IDENTITY_CHANGED', 'The Windows computer name changed during Domain discovery.');
    const target = inspectTarget(lab, machineId, runtimeId, located.result.selected, currentCaller.result);
    if (!target.ok) return target;
    return { ok: true, result: {
      readyForPreparation: true, readyForJoin: false, trustEstablished: false, machineName: currentCaller.result,
      domainDnsName: target.result.domain.dnsName, domainGuid: target.result.domain.domainGuid,
      directoryRevision: lab.runtimeState.directoryRevision, selected: located.result.selected,
      pendingRequirements: ['authenticated-ldap-or-rpc', 'machine-shared-secret', 'netlogon-secure-channel']
    } };
  }
  async enableAccount(labId:string,machineId:string,runtimeId:string,request:unknown,
    correlationId:string=crypto.randomUUID()):Promise<Result<unknown>>{
    const parsed=prepareSchema.safeParse(request);
    if(!parsed.success)return fail('DOMAIN_JOIN_INVALID_REQUEST','Domain, expected GUID, revision and credentials are required.');
    const {username,password,expectedRevision,expectedDomainGuid,...dnsRequest}=parsed.data;
    const callerLab=await this.repository.getLab(labId);
    const caller=await resolveCaller(this.repository,labId,callerLab,machineId,runtimeId,this.liveComputerName);
    if(!caller.ok)return caller;
    const located=await this.locator.locate(labId,machineId,{...dnsRequest,expectedDomainGuid,service:'dc'},correlationId);
    if(!located.ok)return located;
    const selected=located.result.selected;
    const initial=await this.repository.getLab(labId);
    const currentCaller=await resolveCaller(this.repository,labId,initial,machineId,runtimeId, this.liveComputerName);
    if(!currentCaller.ok)return currentCaller;
    if(currentCaller.result!==caller.result)return fail('DOMAIN_JOIN_MACHINE_IDENTITY_CHANGED','The Windows computer name changed during Domain discovery.');
    if(initial.runtimeState.directoryRevision!==expectedRevision)
      return fail('DIRECTORY_REVISION_CONFLICT','Refresh the Domain Join status before enabling the account.');
    const target=inspectPendingTarget(initial,machineId,runtimeId,selected,currentCaller.result);
    if(!target.ok)return target;
    if(target.result.membership.phase&&target.result.membership.phase!=='account-provisioned')
      return fail('DOMAIN_JOIN_ACCOUNT_ALREADY_ENABLED','The prepared Computer account is already enabled.');
    let proof:JoinCredentialProof|null;
    try{proof=await this.authentication.verifyJoinCredentials(initial,target.result.domain.id,target.result.dc.id,username,password);}
    catch{return fail('DOMAIN_JOIN_CREDENTIAL_FAILURE','Credential verifier could not be read.');}
    if(!proof)return fail('INVALID_CREDENTIALS','The user name or password is incorrect.');
    const verifiedProof=proof;
    if(!authorizedToEnable(target.result,verifiedProof))
      return fail('DIRECTORY_NOT_AUTHORIZED','Account enablement requires Domain Admins membership and effective Write Property permission on userAccountControl.');
    let result:Result<unknown>;
    try{
      result=await this.repository.mutateLab<Result<unknown>>(labId,current=>{
        const reject=(value:Result<never>)=>({changed:false,value});
        if(current.runtimeState.directoryRevision!==expectedRevision||
          current.runtimeState.networkRevision!==initial.runtimeState.networkRevision)
          return reject(fail('DIRECTORY_REVISION_CONFLICT','Directory or network changed before account enablement commit.'));
        const fresh=inspectPendingTarget(current,machineId,runtimeId,selected,currentCaller.result);
        if(!fresh.ok)return reject(fresh);
        if(fresh.result.account.id!==target.result.account.id||
          (fresh.result.membership.phase??'account-provisioned')!=='account-provisioned')
          return reject(fail('DIRECTORY_REVISION_CONFLICT','The prepared Computer account changed before enablement.'));
        const freshPrincipal=resolveJoinPrincipal(current,fresh.result.domain.id,fresh.result.dc.id,username)?.proof;
        if(!freshPrincipal||freshPrincipal.principalObjectId!==verifiedProof.principalObjectId||
          freshPrincipal.principalSid!==verifiedProof.principalSid||
          freshPrincipal.credentialRefId!==verifiedProof.credentialRefId||
          freshPrincipal.controlVersion!==verifiedProof.controlVersion||
          !authorizedToEnable(fresh.result,freshPrincipal))
          return reject(fail('DIRECTORY_NOT_AUTHORIZED','Credentials or Write Property authorization changed before commit.'));
        const enabled=enableDomainJoinMachineAccount(current,machineId,fresh.result.membership.machineTrustRef!,
          freshPrincipal.principalSid,correlationId,this.now());
        if(!enabled.ok)return reject(fail(enabled.error.code,enabled.error.message));
        return {changed:true,value:{ok:true,result:{
          ...publicMembership(current,machineId),directoryRevision:enabled.directoryRevision
        }}};
      });
    }catch{result=fail('DIRECTORY_PERSISTENCE_FAILED','The Computer account enablement could not be committed.');}
    return result;
  }

  async establishSecureChannel(rpc:RpcEngine,port:number,labId:string,machineId:string,runtimeId:string,
    request:unknown,correlationId:string=crypto.randomUUID()):Promise<Result<unknown>>{
    const parsed=secureChannelSchema.safeParse(request);
    if(!parsed.success)return fail('DOMAIN_JOIN_INVALID_REQUEST','Domain DNS name, optional site and optional expected GUID are required.');
    if(!Number.isInteger(port)||port<49152||port>65535)
      return fail('DOMAIN_JOIN_INVALID_REQUEST','A dynamic Netlogon RPC endpoint port is required.');
    const callerLab=await this.repository.getLab(labId);
    const caller=await resolveCaller(this.repository,labId,callerLab,machineId,runtimeId,this.liveComputerName);
    if(!caller.ok)return caller;
    const located=await this.locator.locate(labId,machineId,{...parsed.data,service:'dc'},correlationId);
    if(!located.ok)return located;
    const selected=located.result.selected;
    if(parsed.data.expectedDomainGuid&&selected.domainGuid.toLowerCase()!==parsed.data.expectedDomainGuid.toLowerCase())
      return fail('DOMAIN_JOIN_DC_UNAVAILABLE','The located DC Domain GUID does not match the requested Domain.');
    const lab=await this.repository.getLab(labId);
    const currentCaller=await resolveCaller(this.repository,labId,lab,machineId,runtimeId, this.liveComputerName);
    if(!currentCaller.ok)return currentCaller;
    if(currentCaller.result!==caller.result)return fail('DOMAIN_JOIN_MACHINE_IDENTITY_CHANGED','The Windows computer name changed during Domain discovery.');
    const target=inspectPendingTarget(lab,machineId,runtimeId,selected,currentCaller.result);
    if(!target.ok)return target;
    const {domain,dc,account,membership}=target.result;
    if((membership.phase??'account-provisioned')==='account-provisioned')
      return fail('DOMAIN_JOIN_ACCOUNT_DISABLED','Enable the prepared Computer account before establishing its secure channel.');
    const sid=account.objectSid;
    const ridText=sid?.startsWith(domain.domainSid+'-')?sid.slice(domain.domainSid.length+1):'';
    const accountRid=Number(ridText);
    if(!/^[1-9][0-9]*$/.test(ridText)||!Number.isSafeInteger(accountRid)||accountRid>0xffffffff)
      return fail('DOMAIN_JOIN_DIRECTORY_UNAVAILABLE','The Computer account SID does not contain a valid RID.');
    const dcName=lab.blueprint.machines[dc.machineId]?.displayName;
    const dnsHostName=account.attributes.dNSHostName?.find(value=>value.type==='string')?.value;
    if(!dcName||!dnsHostName)return fail('DOMAIN_JOIN_DIRECTORY_UNAVAILABLE','The DC or Computer DNS identity is missing.');
    const scope:MachineTrustScope={labId,domainId:domain.id,domainControllerId:dc.id,machineId};
    const reference=membership.machineTrustRef!;
    const established=await establishNetlogonSecureChannel(rpc,this.vault,scope,reference,{
      address:selected.address,port,primaryName:'\\\\'+dcName
    },{
      netbiosDomainName:domain.netbiosName,netbiosComputerName:currentCaller.result,
      dnsDomainName:domain.dnsName,dnsHostName
    },currentCaller.result,accountRid,correlationId,this.now,async()=>{
      const committed=await this.repository.mutateLab<Result<{computerObjectId:string}>>(labId,current=>{
        const previousRevision=current.runtimeState.directoryRevision;
        const fresh=inspectPendingTarget(current,machineId,runtimeId,selected,currentCaller.result);
        if(!fresh.ok)return {changed:false,value:fail(fresh.error.code,fresh.error.message)};
        if(fresh.result.account.id!==account.id||fresh.result.dc.id!==dc.id||
          fresh.result.membership.machineTrustRef?.id!==reference.id||
          fresh.result.membership.machineTrustRef?.pairId!==reference.pairId||
          fresh.result.membership.machineTrustRef?.generation!==reference.generation||
          !['account-enabled','joined'].includes(fresh.result.membership.phase??'account-provisioned'))
          return {changed:false,value:fail('DIRECTORY_REVISION_CONFLICT','The Computer account or machine-trust generation changed during secure-channel establishment.')};
        const marked=markDomainJoinSecureChannelEstablished(current,machineId,reference,correlationId,this.now());
        if(!marked.ok)return {changed:false,value:fail(marked.error.code,marked.error.message)};
        return {changed:marked.directoryRevision!==previousRevision,value:{ok:true,result:marked.result}};
      });
      if(!committed.ok)throw new Error(JSON.stringify(committed));
    });
    if(!established.ok)return fail(established.error.code,established.error.message);
    established.result.close();
    const current=await this.repository.getLab(labId);
    return {ok:true,result:publicMembership(current,machineId)};
  }

  async join(rpc:RpcEngine,port:number,labId:string,machineId:string,runtimeId:string,
    request:unknown,correlationId:string=crypto.randomUUID()):Promise<Result<unknown>>{
    const parsed=prepareSchema.safeParse(request);
    if(!parsed.success)return fail('DOMAIN_JOIN_INVALID_REQUEST','Domain, expected GUID, revision and credentials are required.');
    const lab=await this.repository.getLab(labId);
    const caller=await resolveCaller(this.repository,labId,lab,machineId,runtimeId,this.liveComputerName);
    if(!caller.ok)return caller;
    const membership=lab.runtimeState.machines[machineId].domainMembership;
    if(!membership)return fail('DOMAIN_JOIN_NOT_PREPARED','Prepare the Computer account before joining the Domain.');
    const domain=lab.runtimeState.domains[membership.domainId];
    if(!domain||domain.dnsName.toLowerCase()!==parsed.data.domainDnsName.toLowerCase()||
      domain.domainGuid.toLowerCase()!==parsed.data.expectedDomainGuid.toLowerCase())
      return fail('DOMAIN_JOIN_DC_UNAVAILABLE','The requested Domain identity does not match the prepared machine membership.');
    const phase=membership.phase??'account-provisioned';
    if(phase==='joined'&&membership.secureChannelState==='established')
      return {ok:true,result:publicMembership(lab,machineId)};
    if(lab.runtimeState.directoryRevision!==parsed.data.expectedRevision)
      return fail('DIRECTORY_REVISION_CONFLICT','Refresh the Domain Join status before continuing.');
    if(phase==='account-provisioned'){
      const enabled=await this.enableAccount(labId,machineId,runtimeId,parsed.data,correlationId);
      if(!enabled.ok)return enabled;
    }
    return this.establishSecureChannel(rpc,port,labId,machineId,runtimeId,
      {domainDnsName:parsed.data.domainDnsName,
        ...(parsed.data.siteName?{siteName:parsed.data.siteName}:{}),
        expectedDomainGuid:parsed.data.expectedDomainGuid},correlationId);
  }

  async leave(labId: string, machineId: string, runtimeId: string, request: unknown,
    correlationId: string = crypto.randomUUID()): Promise<Result<unknown>> {
    const parsed = leaveSchema.safeParse(request);
    if (!parsed.success) return fail('DOMAIN_LEAVE_INVALID_REQUEST', 'Domain, expected GUID, revision and domain credentials are required.');
    const { username, password, expectedRevision, expectedDomainGuid, ...dnsRequest } = parsed.data;
    const beforeLocate = await this.repository.getLab(labId);
    const caller = await resolveCaller(this.repository, labId, beforeLocate, machineId, runtimeId, this.liveComputerName);
    if (!caller.ok) return caller;
    const membership = beforeLocate.runtimeState.machines[machineId].domainMembership;
    if (!membership || membership.phase !== 'joined' || membership.secureChannelState !== 'established') {
      return fail('DOMAIN_LEAVE_NOT_JOINED', 'The Machine must have an established Domain secure channel before leaving.');
    }
    const located = await this.locator.locate(labId, machineId,
      { ...dnsRequest, expectedDomainGuid, service: 'dc' }, correlationId);
    if (!located.ok) return located;
    const selected = located.result.selected;
    // CLDAP/DC discovery may update the caller's network observations. Capture
    // the transaction revision only after discovery, then reject stale Directory state.
    const initial = await this.repository.getLab(labId);
    const currentCaller = await resolveCaller(this.repository, labId, initial, machineId, runtimeId, this.liveComputerName);
    if (!currentCaller.ok) return currentCaller;
    const currentMembership = initial.runtimeState.machines[machineId].domainMembership;
    if (!currentMembership || currentMembership.phase !== 'joined' || currentMembership.secureChannelState !== 'established') {
      return fail('DOMAIN_LEAVE_NOT_JOINED', 'The Machine secure channel is no longer established.');
    }
    if (initial.runtimeState.directoryRevision !== expectedRevision) {
      return fail('DIRECTORY_REVISION_CONFLICT', 'Refresh the Domain membership state before leaving.');
    }
    const freshCaller = await resolveCaller(this.repository, labId, initial, machineId, runtimeId, this.liveComputerName);
    if (!freshCaller.ok) return freshCaller;
    if (freshCaller.result !== currentCaller.result) return fail('DOMAIN_JOIN_MACHINE_IDENTITY_CHANGED', 'The Windows computer name changed during Domain discovery.');
    const target = inspectPendingTarget(initial, machineId, runtimeId, selected, freshCaller.result);
    if (!target.ok) return target;
    if (target.result.membership.phase !== 'joined' || target.result.membership.secureChannelState !== 'established') {
      return fail('DOMAIN_LEAVE_NOT_JOINED', 'The Machine secure channel is not established.');
    }
    const memberReference = target.result.membership.machineTrustRef;
    const dcReference = target.result.account.machineTrustRef;
    if (!memberReference || !dcReference) {
      return fail('DOMAIN_LEAVE_TRUST_UNAVAILABLE', 'The paired member/DC machine trust references are unavailable.');
    }
    let proof: JoinCredentialProof | null;
    try {
      proof = await this.authentication.verifyJoinCredentials(initial, target.result.domain.id, target.result.dc.id, username, password);
    } catch {
      return fail('DOMAIN_LEAVE_CREDENTIAL_FAILURE', 'The Domain credential verifier could not be read.');
    }
    if (!proof) return fail('INVALID_CREDENTIALS', 'The user name or password is incorrect.');
    if (!authorizedToEnable(target.result, proof)) {
      return fail('DIRECTORY_NOT_AUTHORIZED', 'Domain Leave requires Domain Admins membership and effective Write Property permission on the Computer account userAccountControl.');
    }
    const scope: MachineTrustScope = { labId, domainId: target.result.domain.id,
      domainControllerId: target.result.dc.id, machineId };
    const pair: MachineTrustPair = { member: memberReference, dc: dcReference };
    let committed: Result<unknown>;
    try {
      committed = await this.repository.mutateLab<Result<unknown>>(labId, current => {
        const reject = (value: Result<never>) => ({ changed: false, value });
        if (current.runtimeState.directoryRevision !== expectedRevision ||
          current.runtimeState.networkRevision !== initial.runtimeState.networkRevision) {
          return reject(fail('DIRECTORY_REVISION_CONFLICT', 'Directory or network changed before Domain Leave commit.'));
        }
        const fresh = inspectPendingTarget(current, machineId, runtimeId, selected, freshCaller.result);
        if (!fresh.ok) return reject(fresh);
        if (fresh.result.account.id !== target.result.account.id ||
          fresh.result.membership.phase !== 'joined' || fresh.result.membership.secureChannelState !== 'established' ||
          fresh.result.membership.machineTrustRef?.id !== memberReference.id ||
          fresh.result.account.machineTrustRef?.id !== dcReference.id) {
          return reject(fail('DIRECTORY_REVISION_CONFLICT', 'The Computer account or machine-trust generation changed before Domain Leave commit.'));
        }
        const freshPrincipal = resolveJoinPrincipal(current, fresh.result.domain.id, fresh.result.dc.id, username)?.proof;
        if (!freshPrincipal || freshPrincipal.principalObjectId !== proof!.principalObjectId ||
          freshPrincipal.principalSid !== proof!.principalSid ||
          freshPrincipal.credentialRefId !== proof!.credentialRefId ||
          freshPrincipal.controlVersion !== proof!.controlVersion ||
          !authorizedToEnable(fresh.result, freshPrincipal)) {
          return reject(fail('DIRECTORY_NOT_AUTHORIZED', 'Credentials or Computer account authorization changed before Domain Leave commit.'));
        }
        const detached = disableDomainJoinMachineAccount(current, machineId, memberReference, dcReference,
          freshPrincipal.principalSid, correlationId, this.now());
        if (!detached.ok) return reject(fail(detached.error.code, detached.error.message));
        return { changed: true, value: { ok: true, result: {
          ...publicMembership(current, machineId),
          computerObjectId: detached.result.computerObjectId,
          computerAccountRetained: detached.result.accountRetained,
          computerAccountUserAccountControl: detached.result.userAccountControl,
          directoryRevision: detached.directoryRevision
        } } };
      });
    } catch {
      committed = fail('DIRECTORY_PERSISTENCE_FAILED', 'Domain Leave could not be committed.');
    }
    if (!committed.ok) return committed;
    const removed = await this.vault.deletePair(scope, pair).catch(() => false);
    if (!removed) return fail('DOMAIN_LEAVE_SECRET_CLEANUP_FAILED', 'The Machine has left the Domain, but the encrypted machine-trust record could not be removed.');
    return committed;
  }

  async prepare(labId: string, machineId: string, runtimeId: string, request: unknown, correlationId: string = crypto.randomUUID()): Promise<Result<unknown>> {
    const parsed = prepareSchema.safeParse(request);
    if (!parsed.success) return fail('DOMAIN_JOIN_INVALID_REQUEST', 'Domain, expected GUID, revision and credentials are required.');
    const { username, password, expectedRevision, expectedDomainGuid, ...dnsRequest } = parsed.data;
    const callerLab = await this.repository.getLab(labId);
    const caller = await resolveCaller(this.repository, labId, callerLab, machineId, runtimeId, this.liveComputerName);
    if (!caller.ok) return caller;
    const located = await this.locator.locate(labId, machineId, { ...dnsRequest, expectedDomainGuid, service: 'dc' }, correlationId);
    if (!located.ok) return located;
    const selected = located.result.selected;
    const initial = await this.repository.getLab(labId);
    const currentCaller = await resolveCaller(this.repository, labId, initial, machineId, runtimeId, this.liveComputerName);
    if (!currentCaller.ok) return currentCaller;
    if (currentCaller.result !== caller.result) return fail('DOMAIN_JOIN_MACHINE_IDENTITY_CHANGED', 'The Windows computer name changed during Domain discovery.');
    if (initial.runtimeState.directoryRevision !== expectedRevision) return fail('DIRECTORY_REVISION_CONFLICT', 'Refresh join preflight.');
    const target = inspectTarget(initial, machineId, runtimeId, selected, currentCaller.result);
    if (!target.ok) return target;
    let proof: JoinCredentialProof | null;
    try { proof = await this.authentication.verifyJoinCredentials(initial, target.result.domain.id, target.result.dc.id, username, password); }
    catch { return fail('DOMAIN_JOIN_CREDENTIAL_FAILURE', 'Credential verifier could not be read.'); }
    if (!proof) return fail('INVALID_CREDENTIALS', 'The user name or password is incorrect.');
    const verifiedProof = proof;
    if (!authorized(target.result, verifiedProof)) return fail('DIRECTORY_NOT_AUTHORIZED', 'Preparation requires Domain Admins membership and effective Create Child permission on Computers.');
    // Generate independent member/DC envelopes for one machine password.
    // The account stays disabled. Neither secret reference is exposed.
    const scope: MachineTrustScope = { labId, domainId: target.result.domain.id,
      domainControllerId: target.result.dc.id, machineId };
    let reference: MachineTrustPair;
    try { reference = await this.vault.createPair(scope); }
    catch { return fail('DOMAIN_JOIN_SECRET_FAILED', 'Machine trust credential pair could not be stored.'); }
    let result: Result<unknown>;
    try {
      result = await this.repository.mutateLab<Result<unknown>>(labId, current => {
        const reject = (value: Result<never>) => ({ changed: false, value });
        if (current.runtimeState.directoryRevision !== expectedRevision || current.runtimeState.networkRevision !== initial.runtimeState.networkRevision) {
          return reject(fail('DIRECTORY_REVISION_CONFLICT', 'Directory or network changed before join preparation commit.'));
        }
        const fresh = inspectTarget(current, machineId, runtimeId, selected, currentCaller.result);
        if (!fresh.ok) return reject(fresh);
        const freshPrincipal = resolveJoinPrincipal(current, fresh.result.domain.id, fresh.result.dc.id, username)?.proof;
        if (!freshPrincipal || freshPrincipal.principalObjectId !== verifiedProof.principalObjectId
          || freshPrincipal.principalSid !== verifiedProof.principalSid || freshPrincipal.credentialRefId !== verifiedProof.credentialRefId
          || freshPrincipal.controlVersion !== verifiedProof.controlVersion || !authorized(fresh.result, freshPrincipal)) {
          return reject(fail('DIRECTORY_NOT_AUTHORIZED', 'Credentials or authorization changed before commit.'));
        }
        const { dc, domain, replica, parent } = fresh.result;
        const staged = stageDomainJoinAccount(current, machineId, currentCaller.result, dc, domain, replica, parent, reference,
          freshPrincipal.principalSid, correlationId, this.now());
        if (!staged.ok) return reject(staged);
        return { changed: true, value: { ok: true, result: {
          ...publicMembership(current, machineId), directoryRevision: staged.directoryRevision
        } } };
      });
    } catch { result = fail('DIRECTORY_PERSISTENCE_FAILED', 'Machine account preparation could not be committed.'); }
    if (!result.ok) await this.vault.deletePair(scope, reference).catch(() => {});
    return result;
  }
}
