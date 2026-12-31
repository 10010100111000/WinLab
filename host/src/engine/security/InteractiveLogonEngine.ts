import type { DirectoryAuthenticationEngine } from '../directory/DirectoryAuthenticationEngine';
import { interactiveGroups } from './InteractiveLogonPolicy';
import type { MachineId } from '../../types';
import type { MachineStateEngine } from '../machine/MachineStateEngine';
import type { MachineSamEngine } from '../machine/MachineSamEngine';
import type { KerberosTicketCacheService } from '../protocol/KerberosTicketCacheService';
import type { LsassLogonSession, LsassSessionEngine } from './LsassSessionEngine';

export interface InteractiveLogonRequest {
  username: string;
  password: string;
  resumeLogonId?: string;
}

export interface InteractiveLogonPrincipal {
  name: string;
  domain: string;
  sid: string;
  tokenSids: string[];
  isAdmin: boolean;
  authority: 'local' | 'domain';
}

export type InteractiveLogonResult =
  | {
      ok: true;
      authority: 'local' | 'domain';
      authPackage: 'NTLM' | 'Kerberos';
      session: LsassLogonSession;
      principal: InteractiveLogonPrincipal;
      tgt?: unknown;
    }
  | {
      ok: false;
      code: string;
      message: string;
      kerberosErrorCode?: number;
    };

function parseLogonTarget(
  rawUsername: string,
  computerName: string,
  isDomainJoinedOrDc: boolean
): { authority: 'local' | 'domain'; localUsername: string; qualifiedPrincipal: string } {
  const trimmed = rawUsername.trim();
  const slash = trimmed.indexOf('\\');
  const at = trimmed.lastIndexOf('@');

  if (slash > 0) {
    const prefix = trimmed.slice(0, slash).trim();
    const account = trimmed.slice(slash + 1).trim();
    if (prefix === '.' || prefix.toLowerCase() === computerName.toLowerCase()) {
      return { authority: 'local', localUsername: account, qualifiedPrincipal: trimmed };
    }
    return { authority: 'domain', localUsername: account, qualifiedPrincipal: trimmed };
  }

  if (at > 0 && at < trimmed.length - 1) {
    return { authority: 'domain', localUsername: trimmed.slice(0, at).trim(), qualifiedPrincipal: trimmed };
  }

  if (isDomainJoinedOrDc) {
    return { authority: 'domain', localUsername: trimmed, qualifiedPrincipal: trimmed };
  }
  return { authority: 'local', localUsername: trimmed, qualifiedPrincipal: trimmed };
}

/**
 * Unified interactive logon coordinator.
 * Strictly obeys client-side boundaries:
 * - Local SAM logons (.\user, HOST\user, or standalone bare user) go to MachineSamEngine.
 * - Domain logons (DOMAIN\user, user@realm, or joined-machine bare user) go through
 *   real DNS -> CLDAP DC Locator -> Kerberos AS-REQ via KerberosTicketCacheService,
 *   never peeking into global LabRecord domain tables to fake success.
 */
export class InteractiveLogonEngine {
  constructor(
    private readonly machineStateEngine: Pick<MachineStateEngine, 'getProjection'>,
    private readonly machineSamEngine: Pick<MachineSamEngine, 'authenticateLocal' | 'getProjection'>,
    private readonly kerberosTicketCacheService: Pick<KerberosTicketCacheService, 'acquireTgt' | 'purge'>,
    private readonly lsassSessionEngine: LsassSessionEngine,
    private readonly directory: Pick<DirectoryAuthenticationEngine, 'authenticateKerberos' | 'revoke'>
  ) {}

  async logon(
    labId: string,
    machineId: MachineId,
    runtimeId: string,
    request: InteractiveLogonRequest,
    correlationId?: string
  ): Promise<InteractiveLogonResult> {
    const username = typeof request.username === 'string' ? request.username.trim() : '';
    const password = typeof request.password === 'string' ? request.password : '';
    if (!username) {
      return { ok: false, code: 'INVALID_CREDENTIALS', message: 'A user name is required.' };
    }

    const machine = await this.machineStateEngine.getProjection(labId, machineId);
    const isDomainJoinedOrDc =
      machine.domainRole === 'PrimaryDomainController' || machine.domainRole === 'MemberServer';
    const target = parseLogonTarget(username, machine.computerName, isDomainJoinedOrDc);

    if (target.authority === 'local') {
      const localResult = await this.machineSamEngine.authenticateLocal(
        labId,
        machineId,
        target.localUsername,
        password,
        request.resumeLogonId
      );
      if (!localResult.ok) {
        return { ok: false, code: localResult.code, message: localResult.message };
      }
      return {
        ok: true,
        authority: 'local',
        authPackage: 'NTLM',
        session: localResult.session,
        principal: {
          ...localResult.principal,
          authority: 'local'
        }
      };
    }

    // Domain interactive logon path: must be joined or a DC, then go through real DNS/CLDAP/KDC
    if (!isDomainJoinedOrDc) {
      return {
        ok: false,
        code: 'NO_LOGON_SERVERS',
        message: 'There are currently no logon servers available to service the logon request.'
      };
    }

    const tgtResult = await this.kerberosTicketCacheService.acquireTgt(
      labId,
      machineId,
      runtimeId,
      { principal: target.qualifiedPrincipal, password },
      correlationId
    );
    if (!tgtResult.ok) {
      return {
        ok: false,
        code: tgtResult.error.code,
        message: tgtResult.error.message,
        ...(tgtResult.error.kerberosErrorCode !== undefined
          ? { kerberosErrorCode: tgtResult.error.kerberosErrorCode }
          : {})
      };
    }

    const tgt = tgtResult.result as { principalSid?: string; kdcHost?: string };
    const principalSid = tgt.principalSid;
    const controller = machine.domainRole === 'PrimaryDomainController';
    const purge = () => this.kerberosTicketCacheService.purge(labId, machineId, runtimeId, {});
    if (!principalSid) {
      purge();
      return { ok: false, code: 'KRB_CACHE_INVALID_RESULT', message: 'Missing verified principal SID.' };
    }
    let primaryGroupSid: string | undefined;
    let tokenSids: string[];
    let resolvedName: string, resolvedRealm: string, domainLabel: string;
    try {
      // Ticket inventory identifies the principal but carries no group list.
      // This endpoint does not retain a directory session after the lookup.
      const auth = await this.directory.authenticateKerberos(labId, machineId, runtimeId, principalSid);
      if (!auth.ok) {
        purge();
        return { ok: false, code: auth.code, message: auth.message };
      }
      this.directory.revoke(auth.session.sessionId, labId, machineId, runtimeId);
      resolvedName = auth.session.principalName;
      primaryGroupSid = auth.session.primaryGroupSid;
      resolvedRealm = auth.session.domainDnsName.toUpperCase();
      domainLabel = auth.session.domainNetbiosName;
      const aliases = controller ? null : (await this.machineSamEngine.getProjection(labId, machineId)).groups;
      tokenSids = interactiveGroups(principalSid, auth.session.tokenSids, aliases);
    } catch (error) {
      purge();
      throw error;
    }
    const decision = this.lsassSessionEngine.interactivePolicy.evaluate(machineId, tokenSids, controller);
    if (!decision.ok) {
      purge();
      return decision;
    }
    const { isAdmin } = decision;
    const locked = request.resumeLogonId ? this.lsassSessionEngine.getCurrentInteractiveSession(labId, machineId) : null;
    if (request.resumeLogonId && (!locked || locked.logonId !== request.resumeLogonId ||
        locked.principalSid !== principalSid || (locked.authPackage !== 'Kerberos' && locked.logonType !== 'CachedInteractive'))) {
      purge();
      return { ok: false, code: 'INVALID_CREDENTIALS', message: 'The locked account does not match.' };
    }
    const session = locked ?? this.lsassSessionEngine.registerLogonSession({
      labId,
      machineId,
      machineName: machine.computerName,
      username: resolvedName,
      domain: domainLabel,
      principalSid,
      tokenSids,
      logonType: 'Interactive',
      authPackage: 'Kerberos',
      logonServer: (tgt.kdcHost || resolvedRealm).toUpperCase(),
      primaryGroupSid
    });

    return {
      ok: true,
      authority: 'domain',
      authPackage: 'Kerberos',
      session,
      principal: {
        name: resolvedName,
        domain: domainLabel,
        sid: principalSid,
        tokenSids,
        isAdmin,
        authority: 'domain'
      },
      tgt: tgtResult.result
    };
  }
}
