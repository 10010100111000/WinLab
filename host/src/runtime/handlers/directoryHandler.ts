import type { RuntimeEngineRequest, RuntimeHandlerContext } from "./RuntimeHandlerContext";

export async function handleDirectoryEngineRequest(
  ctx: RuntimeHandlerContext,
  req: RuntimeEngineRequest
): Promise<boolean> {
  const { requestCorrelationId } = ctx;
    if (req.engine === 'directory') {
      const sessionId = ctx.getAuthSessionId() || ctx.getLdapConnection()?.sessionId || null;
      const validated = sessionId
        ? await ctx.authenticationEngine.getValidatedContext(
            sessionId, ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId)
        : null;
      const isCurrent = !!sessionId && (ctx.getAuthSessionId() === sessionId || ctx.getLdapConnection()?.sessionId === sessionId);
      const authContext = isCurrent ? validated : null;
      if (!authContext && ctx.getAuthSessionId() === sessionId) ctx.setAuthSessionId(null);
      if (!authContext && ctx.getLdapConnection()?.sessionId === sessionId) await ctx.clearLdapConnection();
      // Only the bootstrap and topology metadata operations are available
      // without a domain session. Directory records and ACLs require a token.
      const publicBootstrapOperations = new Set([
        'forest.preflight', 'forest.bootstrap', 'forest.get', 'domain.get', 'domain.list',
        'domain.child.preflight', 'partition.list', 'dc.list',
        'replica.list', 'dc.activate', 'dc.dns.register', 'schema.class.list', 'schema.class.get',
        'schema.attribute.list', 'schema.attribute.get'
      ]);
      if (!publicBootstrapOperations.has(req.operation) && !authContext) {
        ctx.sendResponse({
          ok: false,
          error: { code: 'AuthenticationRequired', message: 'Sign in with a Domain account before reading or modifying Directory objects.', retryable: false }
        });
        return true;
      }
      try {
        const result = await ctx.directoryEngine.execute(
          ctx.identity.labId,
          ctx.identity.machineId,
          ctx.identity.runtimeId,
          req.operation,
          req.arguments,
          requestCorrelationId,
          authContext || undefined
        );
        ctx.sendResponse(result.ok
          ? { ok: true, result: ctx.stripHostOnlyDirectoryFields(result.result), directoryRevision: result.directoryRevision }
          : { ok: false, error: result.error });
      } catch (cause) {
        ctx.sendResponse({
          ok: false,
          error: {
            code: 'DirectoryEngineUnavailable',
            message: cause instanceof Error ? cause.message : 'The Directory Engine failed.',
            retryable: true
          }
        });
      }
      return true;
    }
  return false;
}
