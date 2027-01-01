import { KerberosAsExchangeRequestSchema } from "../../protocol/schemas";
import { DRSUAPI_DS_BIND_GUID_W2K3 } from "../../protocol/DrsuapiWire";

import { NETLOGON_RPC_PORT } from '../../protocol/NetlogonRpcEngine';

function parseUnsigned64(value: unknown): bigint {
  if (value === undefined || value === null) return 0n;
  if (typeof value === 'bigint' && value >= 0n && value <= 0xffffffffffffffffn) return value;
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return BigInt(value);
  if (typeof value === 'string' && /^\d+$/.test(value)) {
    const parsed = BigInt(value);
    if (parsed <= 0xffffffffffffffffn) return parsed;
  }
  throw new Error('A DRSUAPI USN or hyper value must be an unsigned 64-bit integer.');
}
import type { RuntimeEngineRequest, RuntimeHandlerContext } from "./RuntimeHandlerContext";
import { handleRemoteEngineRequest } from "./remoteHandler";

export async function handleProtocolEngineRequest(
  ctx: RuntimeHandlerContext,
  req: RuntimeEngineRequest
): Promise<boolean> {
  const { requestCorrelationId } = ctx;
    if (await handleRemoteEngineRequest(ctx, req)) return true;
    if (req.engine === 'network') {
      const result = await ctx.networkEngine.execute(
        ctx.identity.labId,
        ctx.identity.machineId,
        {
          ...req,
          target: { machineId: ctx.identity.machineId }
        },
        requestCorrelationId
      );
      ctx.sendResponse(result.ok
        ? { ok: true, result: result.result, networkRevision: result.networkRevision }
        : { ok: false, error: result.error, networkRevision: result.networkRevision });
      return true;
    }

    if (req.engine === 'protocol' && (req.operation === 'dhcp.lease.request' || req.operation === 'dhcp.lease.release')) {
      if (!ctx.dhcpServiceEngine) {
        ctx.sendResponse({ ok: false, error: { code: 'NotSupported', message: 'DHCP Service Engine is unavailable.', retryable: false } });
        return true;
      }
      const interfaceId = typeof req.arguments.interfaceId === 'string' ? req.arguments.interfaceId : undefined;
      if (req.operation === 'dhcp.lease.request') {
        const result = await ctx.dhcpServiceEngine.requestLease(ctx.identity.machineId, interfaceId);
        ctx.sendResponse(result.ok
          ? { ok: true, result }
          : { ok: false, error: { code: result.code, message: result.message, retryable: true } });
      } else {
        const released = await ctx.dhcpServiceEngine.releaseLease(ctx.identity.machineId, interfaceId);
        ctx.sendResponse({ ok: true, result: { released } });
      }
      return true;
    }

    if (req.engine === 'protocol' && ['domain.join.preflight', 'domain.join.prepare', 'domain.join.enable', 'domain.join.status', 'domain.join', 'domain.leave'].includes(req.operation)) {
      if (req.target?.serviceInstanceId || req.target?.domainId) {
        ctx.sendResponse({ ok: false, error: { code: 'InvalidReference', message: 'Join preparation uses the calling Machine and selected network DC.', retryable: false } });
        return true;
      }
      try {
        const args = [ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId, req.arguments] as const;
        let result;
        if (req.operation === 'domain.join.preflight') {
          result = await ctx.domainJoinEngine.preflight(...args, requestCorrelationId);
        } else if (req.operation === 'domain.join.prepare') {
          result = await ctx.domainJoinEngine.prepare(...args, requestCorrelationId);
        } else if (req.operation === 'domain.join.enable') {
          result = await ctx.domainJoinEngine.enableAccount(...args, requestCorrelationId);
        } else if (req.operation === 'domain.join') {
          await ctx.ensureNetlogonEndpoints();
          result = await ctx.domainJoinEngine.join(ctx.rpcEngine, NETLOGON_RPC_PORT, ...args, requestCorrelationId);
        } else if (req.operation === 'domain.leave') {
          result = await ctx.domainJoinEngine.leave(...args, requestCorrelationId);
        } else {
          result = await ctx.domainJoinEngine.status(...args);
        }
        ctx.sendResponse(result.ok ? { ok: true, result: result.result } : { ok: false, error: result.error });
      } catch {
        ctx.sendResponse({ ok: false, error: { code: 'DOMAIN_JOIN_FAILED', message: 'The Host could not complete Domain Join.', retryable: true } });
      }
      return true;
    }

    if (req.engine === 'protocol' && req.operation === 'dc.validate') {
      if (req.target?.serviceInstanceId || req.target?.domainId) {
        ctx.sendResponse({ ok: false, error: { code: 'InvalidReference', message: 'DC validation uses the calling Machine and network, not a selected Domain or Service Instance.', retryable: false } });
        return true;
      }
      try {
        const result = await ctx.cldapLocator.locate(ctx.identity.labId, ctx.identity.machineId, req.arguments, requestCorrelationId);
        ctx.sendResponse(result.ok ? { ok: true, result: result.result } : { ok: false, error: result.error });
      } catch {
        ctx.sendResponse({ ok: false, error: { code: 'DC_LOCATOR_VALIDATION_FAILURE', message: 'The Host could not complete LDAP Ping validation.', retryable: true } });
      }
      return true;
    }

    if (req.engine === 'protocol'
      && ['kerberos.cache.kinit', 'kerberos.cache.list', 'kerberos.cache.get', 'kerberos.cache.purge'].includes(req.operation)) {
      if (req.target?.serviceInstanceId || req.target?.domainId) {
        ctx.sendResponse({
          ok: false, error: { code: 'InvalidReference', message: 'Kerberos ticket caches are scoped to the calling Machine Runtime.', retryable: false }
        });
        return true;
      }
      try {
        const identity = ctx.identity;
        const result = req.operation === 'kerberos.cache.kinit'
          ? await ctx.kerberosTicketCacheService.acquireTgt(
              identity.labId, identity.machineId, identity.runtimeId, req.arguments, requestCorrelationId
            )
          : req.operation === 'kerberos.cache.get'
            ? await ctx.kerberosTicketCacheService.getServiceTicket(
                identity.labId, identity.machineId, identity.runtimeId, req.arguments
              )
            : req.operation === 'kerberos.cache.list'
              ? ctx.kerberosTicketCacheService.list(
                  identity.labId, identity.machineId, identity.runtimeId, req.arguments
                )
              : ctx.kerberosTicketCacheService.purge(
                  identity.labId, identity.machineId, identity.runtimeId, req.arguments
                );
        ctx.sendResponse(result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: { ...result.error, retryable: false } });
      } catch {
        ctx.sendResponse({
          ok: false, error: { code: 'KRB_CACHE_OPERATION_FAILED', message: 'The Host Kerberos ticket-cache operation failed.', retryable: true }
        });
      }
      return true;
    }

    if (req.engine === 'protocol'
      && ['drsuapi.bind', 'drsuapi.unbind', 'drsuapi.getncchanges'].includes(req.operation)) {
      if (req.target?.serviceInstanceId || req.target?.domainId) {
        ctx.sendResponse({
          ok: false,
          error: { code: 'InvalidReference', message: 'DRSUAPI uses a selected network DC address and LDAP SPN, not a Service Instance or Domain ID.', retryable: false }
        });
        return true;
      }
      try {
        const identity = ctx.identity;
        let result;
        if (req.operation === 'drsuapi.bind') {
          const args = req.arguments;
          if (typeof args.serverAddress !== 'string' || typeof args.servicePrincipalName !== 'string') {
            ctx.sendResponse({
              ok: false,
              error: { code: 'DRSUAPI_INVALID_ARGUMENT', message: 'serverAddress and servicePrincipalName are required.', retryable: false }
            });
            return true;
          }
          await ctx.ensureDrsuapiEndpoints();
          result = await ctx.drsuapiClientService.bind(
            identity.labId, identity.machineId, identity.runtimeId,
            { serverAddress: args.serverAddress, servicePrincipalName: args.servicePrincipalName },
            requestCorrelationId
          );
        } else if (req.operation === 'drsuapi.unbind') {
          const connectionId = req.arguments.connectionId;
          if (typeof connectionId !== 'string' || !connectionId) {
            ctx.sendResponse({
              ok: false,
              error: { code: 'DRSUAPI_INVALID_ARGUMENT', message: 'connectionId is required.', retryable: false }
            });
            return true;
          }
          result = await ctx.drsuapiClientService.unbind(
            identity.labId, identity.machineId, identity.runtimeId, connectionId, requestCorrelationId
          );
        } else {
          const args = req.arguments;
          const connectionId = args.connectionId;
          const namingContext = args.namingContext;
          if (typeof connectionId !== 'string' || !connectionId || !namingContext || typeof namingContext !== 'object'
            || typeof (namingContext as Record<string, unknown>).guid !== 'string'
            || typeof (namingContext as Record<string, unknown>).sid !== 'string'
            || typeof (namingContext as Record<string, unknown>).dn !== 'string') {
            ctx.sendResponse({
              ok: false,
              error: { code: 'DRSUAPI_INVALID_ARGUMENT', message: 'connectionId and namingContext {guid, sid, dn} are required.', retryable: false }
            });
            return true;
          }
          const nc = namingContext as { guid: string; sid: string; dn: string };
          const high = args.highWatermark && typeof args.highWatermark === 'object'
            ? args.highWatermark as Record<string, unknown> : {};
          const getChanges = await ctx.drsuapiClientService.getNCChanges(
            identity.labId, identity.machineId, identity.runtimeId, connectionId,
            {
              destinationDsaGuid: typeof args.destinationDsaGuid === 'string' ? args.destinationDsaGuid : DRSUAPI_DS_BIND_GUID_W2K3,
              sourceDsaInvocationId: typeof args.sourceDsaInvocationId === 'string'
                ? args.sourceDsaInvocationId : '00000000-0000-0000-0000-000000000000',
              namingContext: nc,
              highWatermark: {
                usnHighObjUpdate: parseUnsigned64(high.tmpHighestUsn),
                usnReserved: parseUnsigned64(high.reservedUsn),
                usnHighPropUpdate: parseUnsigned64(high.highestUsn)
              },
              replicaFlags: typeof args.replicaFlags === 'number' ? args.replicaFlags : 0,
              maxObjectCount: typeof args.maxObjectCount === 'number' ? args.maxObjectCount : 100,
              maxNdrSize: typeof args.maxNdrSize === 'number' ? args.maxNdrSize : 1024 * 1024,
              extendedOp: typeof args.extendedOp === 'number' ? args.extendedOp : 0,
              fsmoInfo: parseUnsigned64(args.fsmoInfo),
              moreFlags: typeof args.moreFlags === 'number' ? args.moreFlags : 0
            },
            requestCorrelationId
          );
          result = getChanges.ok ? {
            ok: true as const,
            result: {
              ...getChanges.result,
              oldHighWatermark: {
                tmpHighestUsn: getChanges.result.usnvecFrom.usnHighObjUpdate.toString(),
                reservedUsn: getChanges.result.usnvecFrom.usnReserved.toString(),
                highestUsn: getChanges.result.usnvecFrom.usnHighPropUpdate.toString()
              },
              newHighWatermark: {
                tmpHighestUsn: getChanges.result.usnvecTo.usnHighObjUpdate.toString(),
                reservedUsn: getChanges.result.usnvecTo.usnReserved.toString(),
                highestUsn: getChanges.result.usnvecTo.usnHighPropUpdate.toString()
              }
            }
          } : getChanges;
        }
        ctx.sendResponse(result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: { ...result.error, retryable: false } });
      } catch (cause) {
        ctx.sendResponse({
          ok: false,
          error: {
            code: 'DRSUAPI_OPERATION_FAILED',
            message: cause instanceof Error ? cause.message : 'The Host could not complete the DRSUAPI operation.',
            retryable: true
          }
        });
      }
      return true;
    }

    if (req.engine === 'protocol'
      && ['kerberos.as', 'kerberos.tgs'].includes(req.operation)) {
      if (req.target?.serviceInstanceId || req.target?.domainId) {
        ctx.sendResponse({
          ok: false, error: { code: 'InvalidReference', message: 'Kerberos selects its KDC through the delivered network endpoint, not a Service Instance or Domain ID.', retryable: false }
        });
        return true;
      }
      const args = KerberosAsExchangeRequestSchema.safeParse(req.arguments);
      if (!args.success) {
        ctx.sendResponse({
          ok: false, error: { code: 'KDC_INVALID_REQUEST', message: 'Kerberos AS exchange arguments failed validation.', retryable: false }
        });
        return true;
      }
      try {
        const result = req.operation === 'kerberos.tgs'
          ? await ctx.kerberosKdcEngine.exchangeTgs(
              ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId,
              args.data.serverAddress, args.data.transport, args.data.requestPayload, requestCorrelationId
            )
          : await ctx.kerberosKdcEngine.exchangeAs(
              ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId,
              args.data.serverAddress, args.data.transport, args.data.requestPayload, requestCorrelationId
            );
        ctx.sendResponse(result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: { ...result.error, retryable: false } });
      } catch {
        ctx.sendResponse({
          ok: false, error: { code: 'KDC_SERVER_UNAVAILABLE', message: 'The Host Kerberos KDC could not complete the Kerberos exchange.', retryable: true }
        });
      }
      return true;
    }

    if (req.engine === 'protocol' && req.operation === 'dc.locate') {
      if (req.target?.serviceInstanceId || req.target?.domainId) {
        ctx.sendResponse({
          ok: false, error: { code: 'InvalidReference', message: 'DC discovery uses the calling Machine DNS configuration, not a selected Domain or Service Instance.', retryable: false }
        });
        return true;
      }
      try {
        const result = await ctx.dcLocatorEngine.discover(ctx.identity.labId, ctx.identity.machineId,
          req.arguments, requestCorrelationId);
        ctx.sendResponse(result.ok
          ? { ok: true, result: result.result } : { ok: false, error: result.error });
      } catch {
        ctx.sendResponse({
          ok: false, error: { code: 'DC_LOCATOR_DNS_FAILURE', message: 'The Host could not complete DC discovery.', retryable: true }
        });
      }
      return true;
    }

    if (req.engine === 'protocol' && req.operation === 'smb.service.sync') {
      if ((req.target?.machineId && req.target.machineId !== ctx.identity.machineId)
        || req.target?.serviceInstanceId || req.target?.domainId) {
        ctx.sendResponse({
          ok: false,
          error: { code: 'InvalidReference', message: 'SMB service synchronization can only configure the calling Machine.', retryable: false }
        });
        return true;
      }
      try {
        const result = await ctx.smbServiceEngine.syncService(
          ctx.identity.labId, ctx.identity.machineId, req.arguments, requestCorrelationId
        );
        ctx.sendResponse(result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: result.error });
      } catch (cause) {
        ctx.sendResponse({
          ok: false,
          error: {
            code: 'SMB_SERVICE_UNAVAILABLE',
            message: cause instanceof Error ? cause.message : 'The SMB service configuration failed.',
            retryable: true
          }
        });
      }
      return true;
    }

    if (req.engine === 'protocol' && req.operation === 'smb.exchange') {
      if ((req.target?.machineId && req.target.machineId !== ctx.identity.machineId)
        || req.target?.serviceInstanceId || req.target?.domainId) {
        ctx.sendResponse({
          ok: false,
          error: { code: 'InvalidReference', message: 'SMB selects the server through the delivered network endpoint; only the calling Machine may appear as a request context.', retryable: false }
        });
        return true;
      }
      try {
        const result = await ctx.smbServiceEngine.request(
          ctx.identity.labId, ctx.identity.machineId, req.arguments, requestCorrelationId
        );
        ctx.sendResponse(result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: result.error });
      } catch (cause) {
        ctx.sendResponse({
          ok: false,
          error: {
            code: 'SMB_SERVICE_UNAVAILABLE',
            message: cause instanceof Error ? cause.message : 'The Host SMB exchange failed.',
            retryable: true
          }
        });
      }
      return true;
    }

    if (req.engine === 'protocol' && ['smb.session.setup', 'smb.shares'].includes(req.operation)) {
      if ((req.target?.machineId && req.target.machineId !== ctx.identity.machineId)
        || req.target?.serviceInstanceId || req.target?.domainId) {
        ctx.sendResponse({
          ok: false,
          error: { code: 'InvalidReference', message: 'SMB Session Setup selects the server through the network endpoint; only the calling Machine may appear as a request context.', retryable: false }
        });
        return true;
      }
      try {
        const result = req.operation === 'smb.shares' ? await ctx.smbServiceEngine.accessShares(
          ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId, req.arguments, requestCorrelationId
        ) : await ctx.smbServiceEngine.sessionSetupWithCachedTicket(
          ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId,
          req.arguments, requestCorrelationId
        );
        ctx.sendResponse(result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: result.error });
      } catch (cause) {
        ctx.sendResponse({
          ok: false,
          error: {
            code: 'SMB_SERVICE_UNAVAILABLE',
            message: cause instanceof Error ? cause.message : 'The SMB Kerberos Session Setup failed.',
            retryable: true
          }
        });
      }
      return true;
    }

    if (req.engine === 'protocol' && req.operation === 'smb.workgroup') {
      if ((req.target?.machineId && req.target.machineId !== ctx.identity.machineId)
        || req.target?.serviceInstanceId || req.target?.domainId) {
        ctx.sendResponse({
          ok: false,
          error: { code: 'InvalidReference', message: 'Workgroup SMB selects the server through the resolved network address; only the calling Machine may appear as a request context.', retryable: false }
        });
        return true;
      }
      if (!ctx.workgroupSmbEngine) {
        ctx.sendResponse({ ok: false, error: { code: 'NotSupported', message: 'Workgroup SMB engine is unavailable.', retryable: false } });
        return true;
      }
      try {
        const args = req.arguments as { serverName?: unknown; serverAddress?: unknown; command?: unknown };
        if (typeof args.serverName !== 'string' || typeof args.serverAddress !== 'string'
          || typeof args.command !== 'string') {
          ctx.sendResponse({ ok: false, error: { code: 'SMB_INVALID_ARGUMENT', message: 'serverName, serverAddress and command are required.', retryable: false } });
          return true;
        }
        const result = await ctx.workgroupSmbEngine.request(
          ctx.identity.machineId,
          req.arguments as unknown as Parameters<typeof ctx.workgroupSmbEngine.request>[1]
        );
        ctx.sendResponse({ ok: true, result });
      } catch (cause) {
        ctx.sendResponse({
          ok: false,
          error: {
            code: 'SMB_SERVICE_UNAVAILABLE',
            message: cause instanceof Error ? cause.message : 'The workgroup SMB request failed.',
            retryable: true
          }
        });
      }
      return true;
    }

    if (req.engine === 'protocol' && req.operation === 'smb.workgroup.view') {
      if (!ctx.workgroupSmbEngine) {
        ctx.sendResponse({ ok: false, error: { code: 'NotSupported', message: 'Workgroup SMB engine is unavailable.', retryable: false } });
        return true;
      }
      const scope = req.arguments.scope === 'server' ? 'server' : 'client';
      const result = scope === 'server'
        ? ctx.workgroupSmbEngine.serverView(ctx.identity.machineId)
        : ctx.workgroupSmbEngine.clientView(ctx.identity.machineId);
      ctx.sendResponse({ ok: true, result });
      return true;
    }

    if (req.engine === 'protocol' && req.operation === 'http.fetch') {
      const args = req.arguments as { serverAddress?: unknown; port?: unknown; method?: unknown; path?: unknown };
      if (typeof args.serverAddress !== 'string' || typeof args.port !== 'number' || !ctx.httpFetch) {
        ctx.sendResponse({ ok: false, error: { code: 'HTTP_INVALID_REQUEST', message: 'serverAddress and port are required.', retryable: false } });
        return true;
      }
      const result = await ctx.httpFetch({
        serverAddress: args.serverAddress, port: args.port,
        method: typeof args.method === 'string' ? args.method : 'GET',
        path: typeof args.path === 'string' ? args.path : '/'
      });
      ctx.sendResponse({ ok: true, result });
      return true;
    }

    if (req.engine === 'protocol' && req.operation === 'http.service.sync') {
      if ((req.target?.machineId && req.target.machineId !== ctx.identity.machineId)
        || req.target?.serviceInstanceId || req.target?.domainId) {
        ctx.sendResponse({
          ok: false,
          error: { code: 'InvalidReference', message: 'HTTP service synchronization can only configure the calling Machine.', retryable: false }
        });
        return true;
      }
      try {
        const result = await ctx.httpServiceEngine.syncService(
          ctx.identity.labId, ctx.identity.machineId, req.arguments, requestCorrelationId
        );
        ctx.sendResponse(result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: result.error });
      } catch (cause) {
        ctx.sendResponse({
          ok: false,
          error: {
            code: 'HTTP_SERVICE_UNAVAILABLE',
            message: cause instanceof Error ? cause.message : 'The HTTP service configuration failed.',
            retryable: true
          }
        });
      }
      return true;
    }

    if (req.engine === 'protocol' && req.operation === 'http.whoami') {
      if (req.target?.machineId || req.target?.serviceInstanceId || req.target?.domainId) {
        ctx.sendResponse({
          ok: false,
          error: { code: 'InvalidReference', message: 'HTTP whoami selects the server through the network endpoint and the client ticket cache, not a target Machine or Service Instance.', retryable: false }
        });
        return true;
      }
      try {
        const result = await ctx.httpServiceEngine.requestWithCachedTicket(
          ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId,
          req.arguments, requestCorrelationId
        );
        ctx.sendResponse(result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: result.error });
      } catch (cause) {
        ctx.sendResponse({
          ok: false,
          error: {
            code: 'HTTP_SERVICE_UNAVAILABLE',
            message: cause instanceof Error ? cause.message : 'The Host HTTP whoami request failed.',
            retryable: true
          }
        });
      }
      return true;
    }

    if (req.engine === 'protocol' && req.operation === 'http.request') {
      if (req.target?.machineId || req.target?.serviceInstanceId || req.target?.domainId) {
        ctx.sendResponse({
          ok: false,
          error: { code: 'InvalidReference', message: 'HTTP selects the server through the delivered network endpoint, not a target Machine or Service Instance.', retryable: false }
        });
        return true;
      }
      try {
        const result = await ctx.httpServiceEngine.request(
          ctx.identity.labId, ctx.identity.machineId, req.arguments, requestCorrelationId
        );
        ctx.sendResponse(result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: result.error });
      } catch (cause) {
        ctx.sendResponse({
          ok: false,
          error: {
            code: 'HTTP_SERVICE_UNAVAILABLE',
            message: cause instanceof Error ? cause.message : 'The Host HTTP request failed.',
            retryable: true
          }
        });
      }
      return true;
    }

    if (req.engine === 'protocol' && req.operation === 'dns.resolve') {
      if (req.target?.serviceInstanceId || req.target?.domainId) {
        ctx.sendResponse({
          ok: false,
          error: { code: 'InvalidReference', message: 'DNS client queries cannot select a Service Instance or Domain identity.', retryable: false }
        });
        return true;
      }
      try {
        const result = await ctx.dnsServiceEngine.resolveDns(
          ctx.identity.labId,
          ctx.identity.machineId,
          req.arguments,
          requestCorrelationId
        );
        ctx.sendResponse(result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: result.error });
      } catch (cause) {
        ctx.sendResponse({
          ok: false,
          error: {
            code: 'DNS_SERVER_UNAVAILABLE',
            message: cause instanceof Error ? cause.message : 'The Protocol Service Engine failed.',
            retryable: true
          }
        });
      }
      return true;
    }

    if (req.engine === 'protocol' && (
      req.operation === 'service.list'
      || req.operation.startsWith('dns.service.')
      || req.operation.startsWith('dns.zone.')
      || req.operation.startsWith('dns.record.')
      || req.operation.startsWith('dns.forwarder.')
      || req.operation.startsWith('dns.conditional-forwarder.')
    )) {
      if (req.target?.domainId) {
        ctx.sendResponse({
          ok: false,
          error: { code: 'InvalidReference', message: 'DNS administration cannot target a Directory Domain.', retryable: false }
        });
        return true;
      }
      try {
        const result = await ctx.dnsServiceEngine.manageDns(
          ctx.identity.labId,
          ctx.identity.machineId,
          req.operation,
          req.target?.serviceInstanceId,
          req.arguments,
          requestCorrelationId
        );
        ctx.sendResponse(result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: result.error });
      } catch (cause) {
        ctx.sendResponse({
          ok: false,
          error: {
            code: 'DNS_SERVER_UNAVAILABLE',
            message: cause instanceof Error ? cause.message : 'The DNS administration request failed.',
            retryable: true
          }
        });
      }
      return true;
    }

    if (req.engine === 'protocol' && ['ldap.bind', 'ldap.search', 'ldap.unbind', 'ldap.rootdse'].includes(req.operation)) {
      if (req.target?.serviceInstanceId || req.target?.domainId) {
        ctx.sendResponse({
          ok: false,
          error: { code: 'InvalidReference', message: 'LDAP client operations select the server through the network endpoint, not a Service Instance or Domain ID.', retryable: false }
        });
        return true;
      }
      try {
        if (req.operation === 'ldap.rootdse') {
          const result = await ctx.ldapServiceEngine.searchRootDse(
            ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId,
            req.arguments, requestCorrelationId
          );
          ctx.sendResponse(result.ok
            ? { ok: true, result: result.result }
            : { ok: false, error: result.error });
          return true;
        }
        if (req.operation === 'ldap.bind') {
          await ctx.clearLdapConnection();
          const result = await ctx.ldapServiceEngine.bind(
            ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId,
            req.arguments, requestCorrelationId
          );
          if (!result.ok) {
            ctx.sendResponse({ ok: false, error: result.error });
            return true;
          }
          if (result.result.connection && ctx.getAuthSessionId()) {
            ctx.authenticationEngine.revoke(
              ctx.getAuthSessionId()!, ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId
            );
            ctx.setAuthSessionId(null);
          }
          ctx.setLdapConnection(result.result.connection || null);
          ctx.sendResponse({ ok: true, result: result.result.response });
          return true;
        }
        if (req.operation === 'ldap.unbind') {
          const connection = ctx.getLdapConnection();
          await ctx.clearLdapConnection();
          ctx.sendResponse({
            ok: true, result: { unbound: !!connection }
          });
          return true;
        }
        const connection = ctx.getLdapConnection();
        if (!connection) {
          ctx.sendResponse({
            ok: false, error: { code: 'AuthenticationRequired', message: 'Complete an LDAP Bind before issuing a Search request.', retryable: false }
          });
          return true;
        }
        const authContext = await ctx.authenticationEngine.getValidatedContext(
          connection.sessionId, ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId
        );
        if (!authContext) {
          await ctx.clearLdapConnection();
          ctx.sendResponse({
            ok: false, error: { code: 'AuthenticationRequired', message: 'The LDAP Bind session has expired or its Domain Controller is unavailable.', retryable: false }
          });
          return true;
        }
        const result = await ctx.ldapServiceEngine.search(
          ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId,
          connection, authContext, req.arguments, requestCorrelationId
        );
        if (!result.ok && result.error.code === 'LDAP_SESSION_INVALID') await ctx.clearLdapConnection();
        ctx.sendResponse(result.ok
          ? { ok: true, result: result.result }
          : { ok: false, error: result.error });
      } catch (cause) {
        ctx.sendResponse({
          ok: false,
          error: {
            code: 'LDAP_SERVICE_UNAVAILABLE',
            message: cause instanceof Error ? cause.message : 'The LDAP Protocol Service failed.',
            retryable: true
          }
        });
      }
      return true;
    }
  return false;
}
