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
    private readonly kerberosTicketCacheService: Pick<KerberosTicketCacheService, 'acquireTgt'>,
    private readonly lsassSessionEngine: LsassSessionEngine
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

    const tgt = tgtResult.result as {
      clientName?: string;
      realm?: string;
      principalSid?: string;
      groupSids?: string[];
      kdcHost?: string;
    };
    const resolvedName = tgt.clientName || target.localUsername;
    const resolvedRealm = (tgt.realm || machine.domain || '').toUpperCase();
    const domainLabel = (machine.netbiosName || resolvedRealm.split('.')[0] || resolvedRealm).toUpperCase();
    const principalSid = tgt.principalSid || '';

    // Merge local SAM group memberships (e.g. if a domain user or group is in local Administrators)
    const sam = await this.machineSamEngine.getProjection(labId, machineId).catch(() => null);
    const domainSids = new Set<string>([
      ...(principalSid ? [principalSid] : []),
      ...(Array.isArray(tgt.groupSids) ? tgt.groupSids : []),
      'S-1-5-11'
    ]);
    if (sam) {
      for (const group of sam.groups) {
        if (group.members.some(m => domainSids.has(m))) {
          domainSids.add(group.sid);
        }
      }
    }
    const tokenSids = [...domainSids];
    const isAdmin =
      tokenSids.includes('S-1-5-32-544') ||
      tokenSids.some(sid => sid.endsWith('-500') || sid.endsWith('-512') || sid.endsWith('-519')) ||
      resolvedName.toLowerCase() === 'administrator';

    const session = this.lsassSessionEngine.registerLogonSession({
      labId,
      machineId,
      machineName: machine.computerName,
      username: resolvedName,
      domain: domainLabel,
      principalSid: principalSid || `S-1-5-21-0-0-0-0`,
      logonType: 'Interactive',
      authPackage: 'Kerberos',
      logonServer: (tgt.kdcHost || resolvedRealm).toUpperCase(),
      isAdmin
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
