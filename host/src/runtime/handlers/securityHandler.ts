import type { LsassAuthPackage, LsassLogonType } from "../../engine/security/LsassSessionEngine";
import type { RuntimeEngineRequest, RuntimeHandlerContext } from "./RuntimeHandlerContext";

export async function handleSecurityEngineRequest(
  ctx: RuntimeHandlerContext,
  req: RuntimeEngineRequest
): Promise<boolean> {
    if (req.engine === 'security') {
      const identity = ctx.identity;
      const args = req.arguments;
      if (req.operation === 'lsass.sessions.list') {
        ctx.lsassSessionEngine.ensureBootSessions(identity.labId, identity.machineId, ctx.mountedMachineDisplayName || identity.machineId);
        const sessions = ctx.lsassSessionEngine.listSessions(identity.labId, identity.machineId);
        const protection = ctx.lsassSessionEngine.getMachineProtection(identity.labId, identity.machineId);
        ctx.sendResponse({ ok: true, result: { sessions, protection } });
        return true;
      }
      if (req.operation === 'lsass.session.current') {
        ctx.lsassSessionEngine.ensureBootSessions(identity.labId, identity.machineId, ctx.mountedMachineDisplayName || identity.machineId);
        const session = ctx.lsassSessionEngine.getCurrentInteractiveSession(identity.labId, identity.machineId);
        ctx.sendResponse({ ok: true, result: { session } });
        return true;
      }
      if (req.operation === 'lsass.session.register') {
        const username = typeof args.username === 'string' && args.username.trim() ? args.username.trim() : '';
        const domain = typeof args.domain === 'string' && args.domain.trim() ? args.domain.trim() : (ctx.mountedMachineDisplayName || identity.machineId);
        const principalSid = typeof args.principalSid === 'string' && args.principalSid.trim() ? args.principalSid.trim() : '';
        if (!username || !principalSid) {
          ctx.sendResponse({
            ok: false,
            error: { code: 'InvalidArguments', message: 'username and principalSid are required.', retryable: false }
          });
          return true;
        }
        const logonType = (typeof args.logonType === 'string' ? args.logonType : 'Interactive') as LsassLogonType;
        const authPackage = (typeof args.authPackage === 'string' ? args.authPackage : 'NTLM') as LsassAuthPackage;
        const logonServer = typeof args.logonServer === 'string' && args.logonServer.trim()
          ? args.logonServer.trim()
          : (ctx.mountedMachineDisplayName || identity.machineId);
        const keyVaultScope = await ctx.resolveDomainKeyVaultScope(identity.labId, domain, principalSid, username);
        const session = ctx.lsassSessionEngine.registerLogonSession({
          labId: identity.labId,
          machineId: identity.machineId,
          machineName: ctx.mountedMachineDisplayName || identity.machineId,
          username,
          domain,
          principalSid,
          logonType,
          authPackage,
          logonServer,
          isAdmin: args.isAdmin === true,
          ...(keyVaultScope ? { keyVaultScope } : {}),
          ...(typeof args.localPassword === 'string' && args.localPassword.length > 0 ? { localPassword: args.localPassword } : {})
        });
        ctx.sendResponse({ ok: true, result: { session } });
        return true;
      }
      if (req.operation === 'lsass.privilege.enable') {
        const privilegeName = typeof args.privilege === 'string' ? args.privilege : '';
        const current = ctx.lsassSessionEngine.getCurrentInteractiveSession(identity.labId, identity.machineId);
        const logonId = typeof args.logonId === 'string' && args.logonId ? args.logonId : (current?.logonId || '');
        const outcome = ctx.lsassSessionEngine.enablePrivilege(identity.labId, identity.machineId, logonId, privilegeName);
        ctx.sendResponse(outcome.ok
          ? { ok: true, result: { logonId, privilege: privilegeName, enabled: true } }
          : { ok: false, error: { code: outcome.errorCode || 'PRIVILEGE_ERROR', message: outcome.message || 'Privilege enable failed.', retryable: false } });
        return true;
      }
      if (req.operation === 'lsass.credentials.read') {
        const current = ctx.lsassSessionEngine.getCurrentInteractiveSession(identity.labId, identity.machineId);
        const logonId = typeof args.logonId === 'string' && args.logonId ? args.logonId : (current?.logonId || '');
        const outcome = await ctx.lsassSessionEngine.readSessionCredentials(
          identity.labId, identity.machineId, logonId, ctx.kerberosKeyVault
        );
        ctx.sendResponse(outcome.ok
          ? { ok: true, result: { entries: outcome.entries || [] } }
          : { ok: false, error: { code: outcome.errorCode || 'ACCESS_DENIED', message: outcome.message || 'LSASS access denied.', retryable: false } });
        return true;
      }
      ctx.sendResponse({
        ok: false,
        error: { code: 'NotSupported', message: 'The requested Security Engine operation is not supported.', retryable: false }
      });
      return true;
    }
  return false;
}
