import type { RuntimeEngineRequest, RuntimeHandlerContext } from './RuntimeHandlerContext';
import type { MachineServiceStatus } from '../../engine/machine/MachineStateEngine';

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
        const projection = await ctx.machineStateEngine.renameComputer(labId, machineId, computerName);
        ctx.sendResponse({ ok: true, result: projection });
        return true;
      }
      case 'machine.set-workgroup': {
        const workgroup = typeof args.workgroup === 'string' ? args.workgroup : '';
        const projection = await ctx.machineStateEngine.setWorkgroup(labId, machineId, workgroup);
        ctx.sendResponse({ ok: true, result: projection });
        return true;
      }
      case 'machine.install-roles': {
        const roles = stringArray(args.roles);
        const projection = await ctx.machineStateEngine.installRoles(labId, machineId, roles);
        ctx.sendResponse({ ok: true, result: projection });
        return true;
      }
      case 'machine.uninstall-roles': {
        const roles = stringArray(args.roles);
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
        const projection = await ctx.machineStateEngine.setServiceState(labId, machineId, serviceName, status);
        ctx.sendResponse({ ok: true, result: projection });
        return true;
      }
      case 'machine.configure-nic': {
        const projection = await ctx.machineStateEngine.configureNic(labId, machineId, {
          interfaceId: typeof args.interfaceId === 'string' ? args.interfaceId : undefined,
          dhcp: typeof args.dhcp === 'boolean' ? args.dhcp : undefined,
          ip: args.ip === null || typeof args.ip === 'string' ? args.ip : undefined,
          prefixLength: typeof args.prefixLength === 'number' ? args.prefixLength : undefined,
          gateway: args.gateway === null || typeof args.gateway === 'string' ? args.gateway : undefined,
          dnsServers: Array.isArray(args.dnsServers) ? stringArray(args.dnsServers) : undefined,
          searchSuffixes: Array.isArray(args.searchSuffixes) ? stringArray(args.searchSuffixes) : undefined,
          enabled: typeof args.enabled === 'boolean' ? args.enabled : undefined
        });
        ctx.sendResponse({ ok: true, result: projection });
        return true;
      }
      case 'machine.sam.list': {
        const sam = await ctx.machineSamEngine.getProjection(labId, machineId);
        ctx.sendResponse({ ok: true, result: sam });
        return true;
      }
      case 'machine.sam.user.create': {
        const sam = await ctx.machineSamEngine.createUser(labId, machineId, {
          name: typeof args.name === 'string' ? args.name : '',
          password: typeof args.password === 'string' ? args.password : undefined,
          fullName: typeof args.fullName === 'string' ? args.fullName : undefined,
          description: typeof args.description === 'string' ? args.description : undefined,
          enabled: typeof args.enabled === 'boolean' ? args.enabled : undefined,
          passwordNeverExpires: typeof args.passwordNeverExpires === 'boolean' ? args.passwordNeverExpires : undefined
        });
        ctx.sendResponse({ ok: true, result: sam });
        return true;
      }
      case 'machine.sam.user.set-password': {
        const username = typeof args.username === 'string' ? args.username : '';
        const password = typeof args.password === 'string' ? args.password : '';
        const sam = await ctx.machineSamEngine.setUserPassword(labId, machineId, username, password);
        ctx.sendResponse({ ok: true, result: sam });
        return true;
      }
      case 'machine.sam.user.set-enabled': {
        const username = typeof args.username === 'string' ? args.username : '';
        const enabled = Boolean(args.enabled);
        const sam = await ctx.machineSamEngine.setUserEnabled(labId, machineId, username, enabled);
        ctx.sendResponse({ ok: true, result: sam });
        return true;
      }
      case 'machine.sam.user.delete': {
        const username = typeof args.username === 'string' ? args.username : '';
        const sam = await ctx.machineSamEngine.deleteUser(labId, machineId, username);
        ctx.sendResponse({ ok: true, result: sam });
        return true;
      }
      case 'machine.sam.group.add-member': {
        const group = typeof args.group === 'string' ? args.group : '';
        const member = typeof args.member === 'string' ? args.member : '';
        const sam = await ctx.machineSamEngine.addGroupMember(labId, machineId, group, member);
        ctx.sendResponse({ ok: true, result: sam });
        return true;
      }
      case 'machine.sam.group.remove-member': {
        const group = typeof args.group === 'string' ? args.group : '';
        const member = typeof args.member === 'string' ? args.member : '';
        const sam = await ctx.machineSamEngine.removeGroupMember(labId, machineId, group, member);
        ctx.sendResponse({ ok: true, result: sam });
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
