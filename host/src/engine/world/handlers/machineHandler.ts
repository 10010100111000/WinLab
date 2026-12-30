import { handleMachineSamRequest } from './machineSamHandler';
import type { RuntimeEngineRequest, RuntimeHandlerContext } from './RuntimeHandlerContext';
import type { MachineServiceStatus } from '../../machine/MachineStateEngine';
import { hostPlugins } from '../../plugins/PluginRegistry';

function stringArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];
}

function asServiceStatus(value: unknown): MachineServiceStatus | null {
  const normalized = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (normalized === 'running' || normalized === 'stopped' || normalized === 'failed') {
    return normalized;
  }
  return null;
}

export async function handleMachineEngineRequest(
  ctx: RuntimeHandlerContext,
  request: RuntimeEngineRequest
): Promise<boolean> {
  if (request.engine !== 'machine') return false;
  if (request.operation.startsWith('machine.sam.')) return handleMachineSamRequest(ctx, request);

  const { labId, machineId } = ctx.identity;
  const args = request.arguments;

  try {
    switch (request.operation) {
      case 'machine.get-state': {
        const projection = await ctx.machineStateEngine.getProjection(labId, machineId);
        ctx.sendResponse({ ok: true, result: projection });
        return true;
      }
      case 'machine.rename': {
        const computerName = typeof args.computerName === 'string' ? args.computerName : '';
        ctx.machine?.setComputerName(computerName);
        const projection = await ctx.machineStateEngine.renameComputer(labId, machineId, computerName);
        ctx.sendResponse({ ok: true, result: projection });
        return true;
      }
      case 'machine.set-workgroup': {
        const workgroup = typeof args.workgroup === 'string' ? args.workgroup : '';
        ctx.machine?.setWorkgroup(workgroup);
        const projection = await ctx.machineStateEngine.setWorkgroup(labId, machineId, workgroup);
        ctx.sendResponse({ ok: true, result: projection });
        return true;
      }
      case 'machine.install-roles': {
        const roles = stringArray(args.roles);
        if (ctx.machine) {
          const osFeatures = new Set(
            (ctx.machine.getExtensionState<string[]>('os.features') ?? []).map(x => x.toLowerCase())
          );
          let osChanged = false;
          for (const roleId of roles) {
            const plugin = hostPlugins.getRolePlugin(roleId);
            if (plugin) {
              if (!ctx.machine.hasRole(plugin.id)) {
                await ctx.machine.installRole(plugin);
              }
            } else {
              const key = roleId.trim().toLowerCase();
              if (key && !osFeatures.has(key)) {
                osFeatures.add(key);
                osChanged = true;
              }
            }
          }
          if (osChanged) {
            ctx.machine.setExtensionState('os.features', [...osFeatures].sort());
          }
        }
        const projection = await ctx.machineStateEngine.installRoles(labId, machineId, roles);
        ctx.sendResponse({ ok: true, result: projection });
        return true;
      }
      case 'machine.uninstall-roles': {
        const roles = stringArray(args.roles);
        if (ctx.machine) {
          const osFeatures = new Set(
            (ctx.machine.getExtensionState<string[]>('os.features') ?? []).map(x => x.toLowerCase())
          );
          let osChanged = false;
          for (const roleId of roles) {
            const plugin = hostPlugins.getRolePlugin(roleId);
            if (plugin && ctx.machine.hasRole(plugin.id)) {
              await ctx.machine.uninstallRole(plugin.id);
            } else {
              const key = roleId.trim().toLowerCase();
              if (osFeatures.delete(key)) osChanged = true;
              if (ctx.machine.hasRole(key)) await ctx.machine.uninstallRole(key);
            }
          }
          if (osChanged) {
            ctx.machine.setExtensionState('os.features', [...osFeatures].sort());
          }
        }
        const projection = await ctx.machineStateEngine.uninstallRoles(labId, machineId, roles);
        ctx.sendResponse({ ok: true, result: projection });
        return true;
      }
      case 'machine.set-service-state': {
        const serviceName = typeof args.serviceName === 'string' ? args.serviceName : '';
        const status = asServiceStatus(args.status);
        if (!status) {
          ctx.sendResponse({
            ok: false,
            error: { code: 'InvalidArgument', message: 'Service status must be running, stopped, or failed.', retryable: false }
          });
          return true;
        }
        if (ctx.machine) {
          if (status === 'running') await ctx.machine.services.start(serviceName);
          else if (status === 'stopped') await ctx.machine.services.stop(serviceName);
        }
        const projection = await ctx.machineStateEngine.setServiceState(labId, machineId, serviceName, status);
        ctx.sendResponse({ ok: true, result: projection });
        return true;
      }
      case 'machine.configure-nic': {
        const nicPatch = {
          interfaceId: typeof args.interfaceId === 'string' ? args.interfaceId : undefined,
          dhcp: typeof args.dhcp === 'boolean' ? args.dhcp : undefined,
          ip: args.ip === null || typeof args.ip === 'string' ? args.ip : undefined,
          prefixLength: typeof args.prefixLength === 'number' ? args.prefixLength : undefined,
          gateway: args.gateway === null || typeof args.gateway === 'string' ? args.gateway : undefined,
          dnsServers: Array.isArray(args.dnsServers) ? stringArray(args.dnsServers) : undefined,
          searchSuffixes: Array.isArray(args.searchSuffixes) ? stringArray(args.searchSuffixes) : undefined,
          enabled: typeof args.enabled === 'boolean' ? args.enabled : undefined
        };
        if (ctx.machine) {
          const targetNic = nicPatch.interfaceId
            ? ctx.machine.net.listNics().find(n => n.id === nicPatch.interfaceId)
            : ctx.machine.net.listNics()[0];
          if (targetNic) {
            ctx.machine.net.configureNic(targetNic.id, {
              dhcp: nicPatch.dhcp,
              ip: nicPatch.ip,
              prefixLength: nicPatch.prefixLength,
              gateway: nicPatch.gateway,
              dnsServers: nicPatch.dnsServers,
              searchSuffixes: nicPatch.searchSuffixes,
              enabled: nicPatch.enabled
            });
          }
        }
        const projection = await ctx.machineStateEngine.configureNic(labId, machineId, nicPatch);
        ctx.sendResponse({ ok: true, result: projection });
        return true;
      }
      default:
        return false;
    }
  } catch (error) {
    ctx.sendResponse({
      ok: false,
      error: {
        code: 'MachineEngineError',
        message: error instanceof Error ? error.message : String(error),
        retryable: false
      }
    });
    return true;
  }
}
