import type { MachineKernel } from '../machine/MachineKernel';
import type { LabRecord } from '../../types';
import type { LsassSessionEngine } from './LsassSessionEngine';
import { interactiveGroups } from './InteractiveLogonPolicy';
import { ensureRegistryState } from '../objects/registry/RegistryEngine';
import { loadSamFromHive } from '../sam/SamHive';
import { LsaProvider } from '../lsa/LsaProvider';
import { LsaAuthenticationEngine } from '../lsa/AuthenticationEngine';
import { LogonSessionManager } from '../lsa/LogonSessionManager';

const invalid = { ok: false, error: { code:'CACHED_LOGON_UNAVAILABLE',
  message:'No valid cached domain credentials are available.',retryable:false } } as const;

/** Offline domain password verification uses the SECURITY hive cache only.
 * LSASS is still the single volatile session/credential authority. */
export async function cachedInteractiveLogon(machine:MachineKernel,lab:LabRecord,
  lsass:LsassSessionEngine,args:Record<string,unknown>) {
  const {username,password,resumeLogonId}=args;
  if(typeof username!=='string'||typeof password!=='string'||!password||
    (resumeLogonId!==undefined&&typeof resumeLogonId!=='string'))return invalid;
  const state=lab.runtimeState;
  const runtime=state.machines[machine.id];
  const membership=runtime?.domainMembership;
  const sam=loadSamFromHive(ensureRegistryState(machine).sam);
  if(!sam||membership?.phase!=='joined'||Object.values(state.domainControllers)
    .some(dc=>dc.machineId===machine.id&&dc.promotionState==='active'))return invalid;
  const domain=state.domains[membership.domainId]?.dnsName.toLowerCase();
  if(!domain||machine.identity.domain?.toLowerCase()!==domain)return invalid;
  const lsa=new LsaProvider(machine);
  // Host enforces the SECURITY-owned cache-count policy even when the
  // desktop trim path was skipped; zero means no cached logon at all.
  try { if (lsa.trimCachedDomainLogons(lsa.cachedLogonPolicyLimit())===0) return invalid; }
  catch { return invalid; }
  const auth=new LsaAuthenticationEngine(lsa);
  // A malformed persisted verifier is not a success and must never fall back
  // to the obsolete os.domainLogonCache extension.
  let principal;
  try {principal=await auth.verifyCachedDomainLogon(domain,username,password);}
  catch {return invalid;}
  if(!principal)return invalid;
  const tokenSids=interactiveGroups(principal.principalSid,principal.tokenSids,Object.values(sam.groups));
  const decision=new LogonSessionManager(lsass).cachedInteractive({
    labId:lab.metadata.id,machine,principalSid:principal.principalSid,
    principalName:principal.principalName,domain,tokenSids,resumeLogonId
  });
  if(!decision.ok)return {ok:false,error:{code:decision.code,message:decision.message,retryable:false}};
  return {ok:true,result:{principalSid:principal.principalSid,
    principalName:principal.principalName,domain,tokenSids,logonId:decision.session.logonId}};
}
