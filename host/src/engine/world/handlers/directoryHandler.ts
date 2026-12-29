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
        const execute = (args: Record<string, unknown>) => ctx.directoryEngine.execute(
          ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId,
          req.operation, args, requestCorrelationId, authContext || undefined
        );
        const remote: { result?: Awaited<ReturnType<typeof execute>> } = {};
        // The authenticated DC, rather than an arbitrary target supplied by the guest,
        // owns remote directory operations. Use the LDAP endpoint for their delivery.
        if (authContext && authContext.domainControllerMachineId
          && authContext.domainControllerMachineId !== ctx.identity.machineId) {
          if (typeof req.arguments.domainControllerId === 'string'
            && req.arguments.domainControllerId !== authContext.domainControllerId) {
            ctx.sendResponse({ ok: false, error: { code: 'InvalidReference',
              message: 'Bind to the requested Domain Controller before issuing directory operations.' } });
            return true;
          }
          const lab = await ctx.repository.getLab(ctx.identity.labId);
          const server = authContext.domainControllerMachineId;
          const connection = ctx.getLdapConnection();
          const addresses = Object.values(lab.runtimeState.machineNetworks[server]?.interfaces ?? {})
            .filter(nic => nic.adminState === 'up')
            .flatMap(nic => nic.addresses.map(item => item.address));
          const address = connection?.sessionId === authContext.sessionId ? connection.serverAddress : addresses[0];
          if (!address) {
            ctx.sendResponse({ ok: false, error: { code: 'LDAP_SERVER_UNAVAILABLE', message: 'The Domain Controller has no enabled network address.' } });
            return true;
          }
          const random = crypto.getRandomValues(new Uint16Array(1))[0];
          const request = new TextEncoder().encode(JSON.stringify({ operation: req.operation, arguments: req.arguments }));
          for (let offset = 0; offset + 4280 < request.length; offset += 4280) {
            const part = await ctx.networkEngine.deliverTcpPdu(ctx.identity.labId, {
              sourceMachineId: ctx.identity.machineId, sourcePort: 49152 + random % 16384,
              destinationAddress: address, destinationPort: 389, payload: request.subarray(offset, offset + 4280),
              correlationId: requestCorrelationId
            });
            if (!part.ok || part.result.destinationMachineId !== server) {
              ctx.sendResponse({ ok: false, error: { code: 'LDAP_SERVER_UNAVAILABLE',
                message: part.ok ? 'LDAP request fragment reached the wrong server.' : part.error.message } });
              return true;
            }
          }
          const finalOffset = Math.floor((request.length - 1) / 4280) * 4280;
          const delivery = await ctx.networkEngine.deliverTcpPdu(ctx.identity.labId, {
            sourceMachineId: ctx.identity.machineId, sourcePort: 49152 + random % 16384,
            destinationAddress: address, destinationPort: 389,
            payload: request.subarray(finalOffset),
            correlationId: requestCorrelationId
          }, false, async packet => {
            if (packet.dstMachineId !== server) throw new Error('LDAP endpoint does not match the authenticated Domain Controller.');
            const argumentsValue = req.operation === 'gpo.process'
              ? { ...req.arguments, domainControllerId: authContext.domainControllerId }
              : req.arguments;
            if (req.operation === 'gpo.process' || req.operation === 'gpo.gpt.read') {
              const domain = lab.runtimeState.domains[authContext.domainId];
              const configuration = Object.values(lab.runtimeState.services)
                .find(service => service.serviceType === 'smb' && service.hostMachineId === server);
              const controllers = lab.runtimeState.domainControllers[authContext.domainControllerId];
              const serverObject = controllers && Object.values(lab.runtimeState.directoryReplicas)
                .find(replica => replica.domainControllerId === controllers.id && replica.objects[controllers.serverObjectId])
                ?.objects[controllers.serverObjectId];
              const serverHost = serverObject?.attributes.dNSHostName?.find(value => value.type === 'string')?.value;
              const cifs = configuration?.serviceType === 'smb'
                ? configuration.configuration.servicePrincipalNames.find(name => name.toLowerCase().endsWith('.' + domain?.dnsName.toLowerCase()))
                : undefined;
              const host = cifs?.slice('cifs/'.length) || serverHost || lab.blueprint.machines[server]?.displayName;
              if (!domain || !host) throw new Error('SYSVOL server has no domain identity.');
              const fqdn = host.includes('.') ? host : host + '.' + domain.dnsName;
              const sysvol = await ctx.smbServiceEngine.accessShares(
                ctx.identity.labId, ctx.identity.machineId, ctx.identity.runtimeId,
                { host: fqdn, serverAddress: address, share: 'SYSVOL' }, requestCorrelationId
              );
              if (!sysvol.ok) throw new Error(sysvol.error.message);
            }
            remote.result = await execute(argumentsValue);
          });
          if (!delivery.ok || delivery.result.destinationMachineId !== server) {
            ctx.sendResponse({ ok: false, error: { code: 'LDAP_SERVER_UNAVAILABLE',
              message: delivery.ok ? 'LDAP endpoint does not match the authenticated Domain Controller.' : delivery.error.message } });
            return true;
          }
          if (!remote.result) {
            ctx.sendResponse({ ok: false, error: { code: 'LDAP_SERVER_UNAVAILABLE', message: 'LDAP endpoint did not process the request.' } });
            return true;
          }
          const reply = new TextEncoder().encode(JSON.stringify(remote.result.ok
            ? { ok: true, result: ctx.stripHostOnlyDirectoryFields(remote.result.result), directoryRevision: remote.result.directoryRevision }
            : { ok: false, error: remote.result.error }));
          for (let offset = 0; offset < reply.length; offset += 4280) {
            const reverse = await ctx.networkEngine.deliverTcpPdu(ctx.identity.labId, {
              sourceMachineId: server, sourcePort: 389, destinationAddress: delivery.result.sourceAddress,
              destinationPort: delivery.result.sourcePort, payload: reply.subarray(offset, offset + 4280),
              correlationId: requestCorrelationId
            }, true);
            if (!reverse.ok || reverse.result.destinationMachineId !== ctx.identity.machineId) {
              ctx.sendResponse({ ok: false, error: { code: 'LDAP_RESPONSE_UNREACHABLE',
                message: reverse.ok ? 'LDAP response did not return to the calling machine.' : reverse.error.message } });
              return true;
            }
          }
        }
        const result = remote.result ?? await execute(req.arguments);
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
