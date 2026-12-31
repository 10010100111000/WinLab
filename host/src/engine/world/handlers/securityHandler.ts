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
      if (req.operation === 'lsass.cached-logon') {
        ctx.sendResponse(await ctx.cachedInteractiveLogon(args));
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
