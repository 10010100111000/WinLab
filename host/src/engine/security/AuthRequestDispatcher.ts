import { interactiveGroups } from './InteractiveLogonPolicy';
import type { LabRepository } from '../../storage/LabRepository';
import type { DirectoryAuthenticationEngine, DirectoryAuthSession } from '../directory/DirectoryAuthenticationEngine';
import type { KerberosTicketCacheService } from '../protocol/KerberosTicketCacheService';
import { LocalSamError, type MachineSamEngine } from '../machine/MachineSamEngine';
import type { LocalSamGroupRecord } from '../../types';
import type { InteractiveLogonEngine } from './InteractiveLogonEngine';
import type { LsassAuthPackage, LsassLogonSession, LsassSessionEngine } from './LsassSessionEngine';

import type { LdapBoundConnection } from '../protocol/LdapServiceEngine';

export interface AuthEngineRequest {
  engine: 'network' | 'directory' | 'protocol' | 'auth' | 'security' | 'machine';
  operation: string;
  target?: { domainName?: string; domainId?: string; serviceInstanceId?: string; server?: string; machineId?: string };
  arguments: Record<string, unknown>;
}

export interface AuthDispatcherContext {
  readonly identity: { labId: string; machineId: string; runtimeId: string };
  readonly requestCorrelationId?: string;
  readonly repository: LabRepository;
  readonly authenticationEngine: DirectoryAuthenticationEngine;
  readonly kerberosTicketCacheService: KerberosTicketCacheService;
  readonly lsassSessionEngine: LsassSessionEngine;
  readonly machineSamEngine: MachineSamEngine;
  readonly interactiveLogonEngine: InteractiveLogonEngine;
  sendResponse(payload: unknown): void;
  getAuthSessionId(): string | null;
  setAuthSessionId(id: string | null): void;
  getLdapConnection(): LdapBoundConnection | null;
  clearLdapConnection(): Promise<void>;
  registerDomainLsassSession(
    labId: string,
    machineId: string,
    principalSid: string,
    principalName: string,
    domainDnsName: string,
    domainNetbiosName: string | undefined,
    tokenSids: string[],
    authPackage: LsassAuthPackage,
    primaryGroupSid?: string
  ): LsassLogonSession;
}

// A successful directory bind is provisional until the destination
// machine has applied its interactive logon rights.
async function finishDomainLogon(ctx: AuthDispatcherContext, session: DirectoryAuthSession,
  authPackage: 'Kerberos' | 'Negotiate', locked?: LsassLogonSession | null): Promise<true> {
  const { labId, machineId, runtimeId } = ctx.identity;
  let committed = false;
  try {
    const { runtimeState } = await ctx.repository.getLab(labId);
    const controller = Object.values(runtimeState.domainControllers).some(dc =>
      dc.machineId === machineId && dc.promotionState === 'active');
    // Local alias groups come from the SAM hive container (the authority),
    // never from the read-time localSam projection on the lab record.
    let aliases: LocalSamGroupRecord[] | null = null;
    if (!controller) {
      try {
        aliases = (await ctx.machineSamEngine.getProjection(labId, machineId)).groups;
      } catch (error) {
        if (!(error instanceof LocalSamError) || error.code !== 'SamNotInitialized') throw error;
        ctx.sendResponse({ ok: false, error: { code: 'SamNotInitialized', message: 'Local SAM is not initialized.', retryable: false } });
        return true;
      }
    }
    const tokenSids = interactiveGroups(session.principalSid, session.tokenSids, aliases);
    const decision = ctx.lsassSessionEngine.interactivePolicy.evaluate(machineId, tokenSids, controller);
    if (!decision.ok) {
      ctx.sendResponse({ ok: false, error: { code: decision.code, message: decision.message, retryable: false } });
      return true;
    }
    await ctx.clearLdapConnection();
    const previous = ctx.getAuthSessionId();
    const active = locked ?? ctx.registerDomainLsassSession(labId, machineId, session.principalSid,
      session.principalName, session.domainDnsName, session.domainNetbiosName, tokenSids, authPackage, session.primaryGroupSid);
    if (previous && previous !== session.sessionId) ctx.authenticationEngine.revoke(previous, labId, machineId, runtimeId);
    ctx.setAuthSessionId(session.sessionId);
    committed = true;
    ctx.sendResponse({ ok: true, result: {
      authenticated: true, principalSid: session.principalSid, principalName: session.principalName,
      domainDnsName: session.domainDnsName, domainNetbiosName: session.domainNetbiosName,
      tokenSids, expiresAt: session.expiresAt, authenticationType: session.authenticationType, logonId: active.logonId
    } });
    return true;
  } finally {
    if (!committed) {
      ctx.authenticationEngine.revoke(session.sessionId, labId, machineId, runtimeId);
      if (authPackage === 'Kerberos') ctx.kerberosTicketCacheService.purge(labId, machineId, runtimeId, {});
    }
  }
}

export async function handleAuthEngineRequest(
  ctx: AuthDispatcherContext,
  req: AuthEngineRequest
): Promise<boolean> {
  const { requestCorrelationId } = ctx;
    if (req.engine === 'auth') {
      if (req.operation === 'interactive.logon') {
        const username = req.arguments.username;
        const password = req.arguments.password;
        const resumeLogonId = req.arguments.resumeLogonId;
        if ((resumeLogonId !== undefined && typeof resumeLogonId !== 'string') || typeof username !== 'string' || typeof password !== 'string') {
          ctx.sendResponse({
            ok: false,
            error: { code: 'InvalidMessage', message: 'username and password are required for interactive logon.', retryable: false }
          });
          return true;
        }
        const result = await ctx.interactiveLogonEngine.logon(
          ctx.identity.labId,
          ctx.identity.machineId,
          ctx.identity.runtimeId,
          { username, password, resumeLogonId },
          requestCorrelationId
        );
        ctx.sendResponse(result.ok
          ? {
              ok: true,
              result: {
                authority: result.authority,
                authPackage: result.authPackage,
                principal: result.principal,
                logonId: result.session.logonId,
                ...(result.tgt ? { tgt: result.tgt } : {})
              }
            }
          : {
              ok: false,
              error: {
                code: result.code,
                message: result.message,
                ...(result.kerberosErrorCode !== undefined ? { kerberosErrorCode: result.kerberosErrorCode } : {}),
                retryable: false
              }
            });
        return true;
      }
      if (req.operation === 'local.authenticate' || req.operation === 'local.logon') {
        const username = req.arguments.username;
        const password = req.arguments.password;
        if (typeof username !== 'string' || typeof password !== 'string') {
          ctx.sendResponse({
            ok: false,
            error: { code: 'InvalidMessage', message: 'username and password are required for local authentication.', retryable: false }
          });
          return true;
        }
        const { labId, machineId } = ctx.identity;
        const result = await ctx.machineSamEngine.verifyPrincipal(labId, machineId, username, password);
        if (!result.ok) {
          ctx.sendResponse({ ok: false, error: { code: result.code, message: result.message, retryable: false } });
          return true;
        }
        const { principal } = result;
        if (req.operation === 'local.authenticate') {
          ctx.sendResponse({ ok: true, result: { principal } });
          return true;
        }
        const type = req.arguments.logonType;
        if (type !== 'Interactive' && type !== 'Network' && type !== 'NetworkCleartext'
          && type !== 'Service' && type !== 'Batch' && type !== 'RemoteInteractive') {
          ctx.sendResponse({ ok: false, error: { code: 'InvalidLogonType', message: 'Unsupported secondary logon type.' } });
          return true;
        }
        const decision = ctx.lsassSessionEngine.interactivePolicy.evaluateSecondary(machineId, principal.tokenSids, type);
        if (!decision.ok) {
          ctx.sendResponse({ ok: false, error: decision });
          return true;
        }
        const session = ctx.lsassSessionEngine.registerLogonSession({
          labId, machineId, username: principal.name, principalSid: principal.sid,
          domain: principal.domain, tokenSids: decision.tokenSids, logonType: type, authPackage: 'NTLM',
          logonServer: principal.domain, desktop: false, replaceExisting: false,
          ...(type === 'Interactive' ? { sessionId: 1 } : {})
        });
        const tokenTicket = ctx.lsassSessionEngine.issueTokenTicket(session);
        ctx.sendResponse({ ok: true, result: { principal, logonId: session.logonId, tokenTicket } });
        return true;
      }
      if (req.operation === 'password.prepare-forest-administrator') {
        const { labId, machineId, runtimeId } = ctx.identity;
        const { password, expectedRevision } = req.arguments;
        const session = ctx.lsassSessionEngine.getCurrentInteractiveSession(labId, machineId);
        if (typeof password !== 'string' || password.length > 1024 || typeof expectedRevision !== 'number'
          || !Number.isSafeInteger(expectedRevision) || !session || session.authPackage !== 'NTLM'
          || !await ctx.machineSamEngine.verifyPromotionAdministrator(labId, machineId, session.principalSid, password)) {
          ctx.sendResponse({
            ok: false, error: { code: 'DIRECTORY_NOT_AUTHORIZED', message: 'The current local Administrator credential is required.', retryable: false }
          });
          return true;
        }
        const result = await ctx.authenticationEngine.prepareForestAdministrator(labId, machineId, runtimeId,
          password, expectedRevision, requestCorrelationId);
        ctx.sendResponse(result.ok
          ? { ok: true, result: { configured: true, userObjectId: result.result.userObjectId } }
          : { ok: false, error: { code: result.code, message: result.message, retryable: false } });
        return true;
      }
      if (req.operation === 'password.set') {
        const userObjectId = req.arguments.userObjectId;
        const password = req.arguments.password;
        const expectedRevision = req.arguments.expectedRevision;
        if ((userObjectId !== undefined && typeof userObjectId !== 'string') || typeof password !== 'string'
          || typeof expectedRevision !== 'number' || !Number.isInteger(expectedRevision)) {
          ctx.sendResponse({
            ok: false,
            error: { code: 'InvalidMessage', message: 'password and expectedRevision are required; userObjectId is optional for initial Administrator setup.', retryable: false }
          });
          return true;
        }
        const result = await ctx.authenticationEngine.setPassword(
          ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId,
          typeof userObjectId === 'string' ? userObjectId : undefined, password, expectedRevision, requestCorrelationId
        );
        ctx.sendResponse(result.ok
          ? { ok: true, result: { configured: true, userObjectId: result.result.userObjectId } }
          : { ok: false, error: { code: result.code, message: result.message, retryable: false } });
        return true;
      }
      if (req.operation === 'password.reset' || req.operation === 'password.change') {
        const args = req.arguments;
        const reset = req.operation === 'password.reset';
        if (!ctx.getAuthSessionId()) {
          ctx.sendResponse({
            ok: false, error: { code: 'AuthenticationRequired', message: 'Sign in before managing credentials.', retryable: false }
          });
          return true;
        }
        if (typeof args.password !== 'string' || typeof args.expectedRevision !== 'number'
          || !Number.isInteger(args.expectedRevision) || args.expectedRevision < 0
          || (reset ? typeof args.userObjectId !== 'string' : typeof args.oldPassword !== 'string')) {
          ctx.sendResponse({
            ok: false, error: { code: 'InvalidMessage', message: 'Invalid password management arguments.', retryable: false }
          });
          return true;
        }
        const sessionId = ctx.getAuthSessionId()!;
        const result = reset
          ? await ctx.authenticationEngine.resetPassword(
              ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId, sessionId,
              args.userObjectId as string, args.password, args.expectedRevision, requestCorrelationId)
          : await ctx.authenticationEngine.changePassword(
              ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId, sessionId,
              args.oldPassword as string, args.password, args.expectedRevision, requestCorrelationId);
        const context = await ctx.authenticationEngine.getValidatedContext(
          sessionId, ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId);
        if (!context && ctx.getAuthSessionId() === sessionId) ctx.setAuthSessionId(null);
        if (!context && ctx.getLdapConnection()?.sessionId === sessionId) await ctx.clearLdapConnection();
        ctx.sendResponse(result.ok
          ? { ok: true, result: { configured: true, userObjectId: result.result.userObjectId, reauthenticationRequired: !context } }
          : { ok: false, error: { code: result.code, message: result.message, retryable: false } });
        return true;
      }
      if (req.operation === 'account.unlock') {
        const args = req.arguments;
        if (!ctx.getAuthSessionId()) {
          ctx.sendResponse({
            ok: false, error: { code: 'AuthenticationRequired', message: 'Sign in before unlocking a Domain account.', retryable: false }
          });
          return true;
        }
        if (typeof args.userObjectId !== 'string' || typeof args.expectedRevision !== 'number'
          || !Number.isInteger(args.expectedRevision) || args.expectedRevision < 0) {
          ctx.sendResponse({
            ok: false, error: { code: 'InvalidMessage', message: 'userObjectId and expectedRevision are required.', retryable: false }
          });
          return true;
        }
        const result = await ctx.authenticationEngine.unlockAccount(
          ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId,
          ctx.getAuthSessionId()!, args.userObjectId, args.expectedRevision
        );
        ctx.sendResponse(result.ok
          ? { ok: true, result: { unlocked: true, userObjectId: result.result.userObjectId } }
          : { ok: false, error: { code: result.code, message: result.message, retryable: false } });
        return true;
      }
      if (req.operation === 'account.policy.get') {
        if (!ctx.getAuthSessionId()) {
          ctx.sendResponse({
            ok: false, error: { code: 'AuthenticationRequired', message: 'Sign in before reading Domain account policy.', retryable: false }
          });
          return true;
        }
        const result = await ctx.authenticationEngine.getAccountLockoutPolicy(ctx.getAuthSessionId()!, ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId
        );
        ctx.sendResponse(result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: { code: result.code, message: result.message, retryable: false } });
        return true;
      }
      if (req.operation === 'account.password-policy.get') {
        if (!ctx.getAuthSessionId()) {
          ctx.sendResponse({
            ok: false, error: { code: 'AuthenticationRequired', message: 'Sign in before reading Domain password policy.', retryable: false }
          });
          return true;
        }
        const result = await ctx.authenticationEngine.getDomainPasswordPolicy(ctx.getAuthSessionId()!, ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId
        );
        ctx.sendResponse(result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: { code: result.code, message: result.message, retryable: false } });
        return true;
      }
      if (req.operation === 'kerberos.authenticate') {
        const args = req.arguments;
        if (req.target?.serviceInstanceId || req.target?.domainId
          || typeof args.username !== 'string' || typeof args.password !== 'string') {
          ctx.sendResponse({
            ok: false, error: { code: 'InvalidCredentials', message: 'Username and password are required.', retryable: false }
          });
          return true;
        }
        const identity = ctx.identity;
        const { labId, machineId, runtimeId } = identity;
        const locked = args.resumeLogonId
          ? ctx.lsassSessionEngine.getCurrentInteractiveSession(labId, machineId) : null;
        if (args.resumeLogonId && (!locked || locked.logonId !== args.resumeLogonId ||
            (locked.authPackage !== 'Kerberos' && locked.logonType !== 'CachedInteractive'))) {
          ctx.sendResponse({ ok: false, error: { code: 'INVALID_CREDENTIALS', message: 'Invalid locked session.', retryable: false } });
          return true;
        }
        const cached = locked && ctx.kerberosTicketCacheService.list(labId, machineId, runtimeId, {});
        let principalSid: string | undefined;
        if (locked && cached?.ok && (cached.result as { principalSid?: string }).principalSid === locked.principalSid) {
          // Verify the password against the same authority without replacing the locked session's TGT.
          const { runtimeState } = await ctx.repository.getLab(labId);
          const dcId = Object.values(runtimeState.domainControllers).find(dc => dc.machineId === machineId)?.id
            ?? runtimeState.machines[machineId]?.domainMembership?.domainControllerId;
          const verified = await ctx.authenticationEngine.authenticate(labId, machineId, runtimeId, args.username, args.password, dcId);
          if (!verified.ok) {
            ctx.kerberosTicketCacheService.purge(labId, machineId, runtimeId, {});
            ctx.sendResponse({ ok: false, error: { code: verified.code, message: verified.message, retryable: false } });
            return true;
          }
          ctx.authenticationEngine.revoke(verified.session.sessionId, labId, machineId, runtimeId);
          principalSid = verified.session.principalSid;
        } else {
          ctx.kerberosTicketCacheService.purge(identity.labId, identity.machineId, identity.runtimeId, {});
          const ticket = await ctx.kerberosTicketCacheService.acquireTgt(
            identity.labId, identity.machineId, identity.runtimeId,
            { principal: args.username, password: args.password }, requestCorrelationId
          );
          if (!ticket.ok) {
            const accountLocked = ticket.error.kerberosErrorCode === 18;
            const code = ticket.error.code === 'KRB_CACHE_PRINCIPAL_DISABLED' ? 'ACCOUNT_DISABLED'
              : accountLocked ? 'ACCOUNT_LOCKED' : ticket.error.code;
            ctx.sendResponse({
              ok: false, error: { code, message: accountLocked ? 'The account is locked.' : ticket.error.message, retryable: false }
            });
            return true;
          }
          principalSid = (ticket.result as { principalSid?: string }).principalSid;
        }
        if (locked && locked.principalSid !== principalSid) {
          ctx.kerberosTicketCacheService.purge(labId, machineId, runtimeId, {});
          ctx.sendResponse({ ok: false, error: { code: 'INVALID_CREDENTIALS', message: 'The locked account does not match.', retryable: false } });
          return true;
        }
        if (!principalSid) {
          ctx.kerberosTicketCacheService.purge(identity.labId, identity.machineId, identity.runtimeId, {});
          ctx.sendResponse({
            ok: false, error: { code: 'KRB_CACHE_INVALID_RESULT', message: 'The KDC did not return a verified principal identity.', retryable: false }
          });
          return true;
        }
        const result = await ctx.authenticationEngine.authenticateKerberos(
          identity.labId, identity.machineId, identity.runtimeId, principalSid
        );
        if (!result.ok) {
          ctx.kerberosTicketCacheService.purge(identity.labId, identity.machineId, identity.runtimeId, {});
          ctx.sendResponse({
            ok: false, error: { code: result.code, message: result.message, retryable: false }
          });
          return true;
        }
        return finishDomainLogon(ctx, result.session, 'Kerberos', locked);
      }
      if (req.operation === 'authenticate') {
        const username = req.arguments.username;
        const password = req.arguments.password;
        if (typeof username !== 'string' || typeof password !== 'string') {
          ctx.sendResponse({
            ok: false,
            error: { code: 'InvalidCredentials', message: 'Username and password are required.', retryable: false }
          });
          return true;
        }
        const result = await ctx.authenticationEngine.authenticate(
          ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId, username, password
        );
        if (!result.ok) {
          ctx.sendResponse({
            ok: false,
            error: { code: result.code, message: result.message, retryable: false }
          });
          return true;
        }
        return finishDomainLogon(ctx, result.session, 'Negotiate');
      }
      if (req.operation === 'logout') {
        await ctx.clearLdapConnection();
        if (ctx.getAuthSessionId()) {
          ctx.authenticationEngine.revoke(
            ctx.getAuthSessionId()!, ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId
          );
          ctx.setAuthSessionId(null);
        }
        const activeInteractive = ctx.lsassSessionEngine.getCurrentInteractiveSession(
          ctx.identity.labId, ctx.identity.machineId
        );
        if (activeInteractive) {
          ctx.lsassSessionEngine.logoffSession(ctx.identity.labId, ctx.identity.machineId, activeInteractive.logonId);
        }
        ctx.kerberosTicketCacheService.purge(ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId, {});
        ctx.sendResponse({ ok: true, result: { authenticated: false } });
        return true;
      }
      if (req.operation === 'session.get') {
        const sessionId = ctx.getAuthSessionId() || ctx.getLdapConnection()?.sessionId || null;
        const validated = sessionId
          ? await ctx.authenticationEngine.getValidatedContext(
              sessionId, ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId)
          : null;
        const isCurrent = !!sessionId && (ctx.getAuthSessionId() === sessionId || ctx.getLdapConnection()?.sessionId === sessionId);
        const context = isCurrent ? validated : null;
        if (!context && ctx.getAuthSessionId() === sessionId) ctx.setAuthSessionId(null);
        if (!context && ctx.getLdapConnection()?.sessionId === sessionId) await ctx.clearLdapConnection();
        const activeInteractive = ctx.lsassSessionEngine.getCurrentInteractiveSession(
          ctx.identity.labId, ctx.identity.machineId
        );
        ctx.sendResponse({
          ok: true,
          result: context ? {
            authenticated: true,
            principalSid: context.principalSid,
            tokenSids: [...context.tokenSids],
            expiresAt: context.expiresAt,
            authenticationType: context.authenticationType,
            ...(activeInteractive?.principalSid === context.principalSid ? { logonId: activeInteractive.logonId } : {})
          } : { authenticated: false }
        });
        return true;
      }
      ctx.sendResponse({
        ok: false,
        error: { code: 'NotSupported', message: 'The requested Authentication Engine operation is not supported.', retryable: false }
      });
      return true;
    }
  return false;
}
