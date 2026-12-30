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
        // A member obtains directory metadata from the same DC as its domain
        // operations. Forest creation and other local bootstrap steps stay local.
        const lab = await ctx.repository.getLab(ctx.identity.labId);
        const member = lab.runtimeState.machines[ctx.identity.machineId]?.domainMembership;
        const metadata = ['forest.get', 'domain.get', 'domain.list', 'partition.list', 'dc.list', 'replica.list',
          'schema.class.list', 'schema.class.get', 'schema.attribute.list', 'schema.attribute.get'].includes(req.operation);
        const dcId = authContext?.domainControllerId ?? (metadata && member?.phase === 'joined' ? member.domainControllerId : undefined);
        const server = dcId && lab.runtimeState.domainControllers[dcId]?.machineId;
        if (dcId && !server) {
          ctx.sendResponse({ ok: false, error: { code: 'LDAP_SERVER_UNAVAILABLE', message: 'The domain controller is unavailable.' } });
          return true;
        }
        if (server && server !== ctx.identity.machineId) {
          if (typeof req.arguments.domainControllerId === 'string'
            && req.arguments.domainControllerId !== dcId) {
            ctx.sendResponse({ ok: false, error: { code: 'InvalidReference',
              message: 'Bind to the requested Domain Controller before issuing directory operations.' } });
            return true;
          }
          const connection = ctx.getLdapConnection();
          const addresses = Object.values(lab.runtimeState.machineNetworks[server]?.interfaces ?? {})
            .filter(nic => nic.adminState === 'up')
            .flatMap(nic => nic.addresses.map(item => item.address));
          const address = connection && connection.sessionId === authContext?.sessionId ? connection.serverAddress : addresses[0];
          if (!address) {
            ctx.sendResponse({ ok: false, error: { code: 'LDAP_SERVER_UNAVAILABLE', message: 'The Domain Controller has no enabled network address.' } });
            return true;
          }
          const random = crypto.getRandomValues(new Uint16Array(1))[0];
          const request = new TextEncoder().encode(JSON.stringify({ operation: req.operation, arguments: req.arguments }));
          const received = new Uint8Array(request.length);
          let delivery;
          for (let offset = 0; offset < request.length; offset += 4280) {
            const fragment = request.subarray(offset, offset + 4280);
            delivery = await ctx.networkEngine.deliverTcpPdu(ctx.identity.labId, {
              sourceMachineId: ctx.identity.machineId, sourcePort: 49152 + random % 16384,
              destinationAddress: address, destinationPort: 389, payload: fragment,
              correlationId: requestCorrelationId
            }, false, async packet => {
              if (packet.dstMachineId !== server || !(packet.payload instanceof Uint8Array)) {
                throw new Error('LDAP message reached an unexpected endpoint.');
              }
              received.set(packet.payload, offset);
              if (offset + fragment.length !== request.length) return;
              const message = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(received)) as {
                operation: string;
                arguments: Record<string, unknown>;
              };
              if (message.operation !== req.operation) throw new Error('LDAP operation changed during delivery.');
              const argumentsValue = message.operation === 'gpo.process'
                ? { ...message.arguments, domainControllerId: dcId }
                : message.arguments;
              if (req.operation === 'gpo.process' || req.operation === 'gpo.gpt.read') {
                if (!authContext) throw new Error('SYSVOL access requires a domain session.');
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
            }, 'NTDS');
            if (!delivery.ok || delivery.result.destinationMachineId !== server) {
              ctx.sendResponse({ ok: false, error: { code: 'LDAP_SERVER_UNAVAILABLE',
                message: delivery.ok ? 'LDAP endpoint does not match the selected Domain Controller.' : delivery.error.message } });
              return true;
            }
          }
          if (!delivery?.ok || !remote.result) {
            ctx.sendResponse({ ok: false, error: { code: 'LDAP_SERVER_UNAVAILABLE', message: 'LDAP endpoint did not process the request.' } });
            return true;
          }
          const reply = new TextEncoder().encode(JSON.stringify(remote.result.ok
            ? { ok: true, result: ctx.stripHostOnlyDirectoryFields(remote.result.result), directoryRevision: remote.result.directoryRevision }
            : { ok: false, error: remote.result.error }));
          const responseBytes = new Uint8Array(reply.length);
          for (let offset = 0; offset < reply.length; offset += 4280) {
            const fragment = reply.subarray(offset, offset + 4280);
            const reverse = await ctx.networkEngine.deliverTcpPdu(ctx.identity.labId, {
              sourceMachineId: server, sourcePort: 389, destinationAddress: delivery.result.sourceAddress,
              destinationPort: delivery.result.sourcePort, payload: fragment,
              correlationId: requestCorrelationId
            }, true, packet => {
              if (packet.dstMachineId !== ctx.identity.machineId || !(packet.payload instanceof Uint8Array)) {
                throw new Error('LDAP response reached an unexpected endpoint.');
              }
              responseBytes.set(packet.payload, offset);
            });
            if (!reverse.ok || reverse.result.destinationMachineId !== ctx.identity.machineId) {
              ctx.sendResponse({ ok: false, error: { code: 'LDAP_RESPONSE_UNREACHABLE',
                message: reverse.ok ? 'LDAP response did not return to the calling machine.' : reverse.error.message } });
              return true;
            }
          }
          const response = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(responseBytes)) as Parameters<typeof ctx.sendResponse>[0];
          ctx.sendResponse(response);
          return true;
        }
        const result = await execute(req.arguments);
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
