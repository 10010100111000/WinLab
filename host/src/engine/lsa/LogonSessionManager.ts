import type { LsassLogonSession, LsassSessionEngine } from '../security/LsassSessionEngine';
import type { MachineKernel } from '../machine/MachineKernel';

/** M3 session entry point. LSASS remains the only volatile LUID/session table.
 * This facade does NOT persist sessions in SECURITY or create new tokens. */
export class LogonSessionManager {
  constructor(private readonly lsass: LsassSessionEngine) {}

  cachedInteractive(input: {
    labId: string;
    machine: MachineKernel;
    principalSid: string;
    principalName: string;
    domain: string;
    tokenSids: string[];
    resumeLogonId?: string;
  }): {ok:true;session:LsassLogonSession} | {ok:false;code:string;message:string} {
    const {labId,machine,principalSid,principalName,domain,tokenSids,resumeLogonId} = input;
    const policy = this.lsass.interactivePolicy.evaluate(machine.id,tokenSids);
    if (!policy.ok) return {ok:false,code:policy.code,message:policy.message};
    const current = resumeLogonId
      ? this.lsass.getCurrentInteractiveSession(labId,machine.id) : null;
    if (resumeLogonId && (!current || current.logonId !== resumeLogonId ||
        current.principalSid.toUpperCase() !== principalSid.toUpperCase()))
      return {ok:false,code:'CACHED_LOGON_UNAVAILABLE',message:'Cached logon session cannot be resumed.'};
    const session = current ?? this.lsass.registerLogonSession({
      labId,machineId:machine.id,machineName:machine.identity.computerName,
      username:principalName,domain,principalSid,tokenSids,logonType:'CachedInteractive',
      authPackage:'Negotiate',logonServer:machine.identity.computerName,isAdmin:policy.isAdmin
    });
    return {ok:true,session};
  }
}
