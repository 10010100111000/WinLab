import type { MachineKernel } from '../../machine/MachineKernel';
import type { RuntimeEngineRequest, RuntimeHandlerContext } from './RuntimeHandlerContext';

/**
 * Cross-machine remote access (Lab 29 RDP / Lab 30 WinRM).
 *
 * The host owns the network path: name resolution against the lab
 * topology, TCP reachability through the VirtualNetwork (port
 * bindings + firewall hooks), the target service/listener state and
 * the HTTPS certificate-name check. Authentication, logon rights,
 * endpoint authorization and script execution happen on the target
 * machine's guest, which creates a real logon token from the target
 * SAM (type 10 for RDP, type 3 for WinRM) and runs the request under
 * that identity. No fixed output is fabricated here.
 */

interface RemoteConfig {
  rdp?: { enabled?: boolean; nla?: boolean; redirectionAllowed?: boolean };
  winrm?: {
    listeners?: Array<{ transport?: string; port?: number; hostname?: string;
      thumbprint?: string; enabled?: boolean }>;
  };
}

interface OsFirewallRule {
  name?: string; direction?: string; protocol?: string;
  localPort?: string | number; profile?: string; action?: string; enabled?: boolean;
  program?: string; service?: string;
}

const fail = (ctx: RuntimeHandlerContext, code: string, message: string, extra = {}) => {
  ctx.sendResponse({ ok: true, result: { ok: false, code, message, ...extra } });
  return true;
};

function machineIp(machine: MachineKernel): string | null {
  const nic = machine.net.listNics().find(n => n.enabled && n.ip);
  return nic?.ip ?? null;
}

function resolveTarget(ctx: RuntimeHandlerContext, name: string): MachineKernel | null {
  const world = ctx.world;
  if (!world) return null;
  const wanted = name.trim().toLowerCase().replace(/\.$/, '');
  if (!wanted) return null;
  return world.listMachines().find(m =>
    m.id.toLowerCase() === wanted
    || m.identity.computerName.toLowerCase() === wanted
    || machineIp(m) === wanted) ?? null;
}

/** Inbound firewall decision for a remote-service port, read from the
 * target's own os.firewall state (the same rules wf.msc edits). The
 * VirtualNetwork hook alone defaults to allow, which would hide a
 * disabled RDP/WinRM rule, so the remote path checks explicitly:
 * a matching enabled Block wins, then a matching enabled Allow is
 * required when the firewall state exists. */
function firewallAllows(target: MachineKernel, port: number): boolean {
  const fw = target.getExtensionState<{ networkCategory?: string; rules?: OsFirewallRule[] }>('os.firewall');
  if (!fw?.rules?.length) return true;
  const category = (fw.networkCategory || 'Public').toLowerCase();
  const profile = category.startsWith('domain') ? 'domain'
    : category.startsWith('private') ? 'private' : 'public';
  const portMatches = (spec: string | number | undefined) => {
    if (spec === undefined || spec === null || String(spec).toLowerCase() === 'any') return true;
    return String(spec).split(',').some(part => {
      const [a, b] = part.trim().split('-').map(Number);
      return Number.isFinite(a) && port >= a && port <= (Number.isFinite(b) ? b : a);
    });
  };
  let allowed = false;
  for (const rule of fw.rules) {
    if (!rule.enabled) continue;
    if ((rule.direction || '').toLowerCase() !== 'inbound') continue;
    const proto = (rule.protocol || 'Any').toLowerCase();
    if (proto !== 'any' && proto !== 'tcp') continue;
    const ruleProfile = (rule.profile || 'Any').toLowerCase();
    if (ruleProfile !== 'any' && ruleProfile !== 'all'
      && !ruleProfile.split(/[,\\s]+/).includes(profile)) continue;
    if (!portMatches(rule.localPort)) continue;
    // A program/service-scoped rule (e.g. MsMpEng Any/Any) only
    // matches traffic for that program/service, never TermService
    // or WinRM by virtue of an Any port.
    const serviceForPort = port === 3389 ? 'termservice' : 'winrm';
    const ruleService = (rule.service || 'Any').toLowerCase();
    const ruleProgram = (rule.program || 'Any').toLowerCase();
    if (ruleService !== 'any' && ruleService !== serviceForPort) continue;
    if (ruleService === 'any' && ruleProgram !== 'any'
      && !ruleProgram.endsWith('svchost.exe')) continue;
    if ((rule.action || '').toLowerCase() === 'block') return false;
    if ((rule.action || '').toLowerCase() === 'allow') allowed = true;
  }
  return allowed;
}

async function tcpProbe(ctx: RuntimeHandlerContext, target: MachineKernel, port: number) {
  const ip = machineIp(target);
  if (!ip) return { ok: false, code: 'HOST_UNREACHABLE', message: 'Target has no IPv4 address.', ip };
  if (target.powerState !== 'running')
    return { ok: false, code: 'MACHINE_OFF', message: `Target machine is ${target.powerState}.`, ip };
  const result = await ctx.networkEngine.execute(ctx.identity.labId, ctx.identity.machineId, {
    engine: 'network', operation: 'tcp.probe',
    target: { machineId: ctx.identity.machineId },
    arguments: { destination: ip, port }
  }, ctx.requestCorrelationId);
  const probe = result.ok ? (result.result as { tcpTestSucceeded?: boolean; code?: string; message?: string }) : null;
  if (!probe?.tcpTestSucceeded)
    return { ok: false, code: probe?.code || 'PORT_CLOSED',
      message: probe?.message || `TCP connect to (${ip} : ${port}) failed.`, ip };
  if ([3389, 5985, 5986].includes(port) && !firewallAllows(target, port))
    return { ok: false, code: 'FIREWALL_BLOCKED',
      message: `TCP connect to (${ip} : ${port}) failed: blocked by the target inbound firewall (no enabled allow rule).`, ip };
  return { ok: true, code: undefined as string | undefined, message: undefined as string | undefined, ip };
}

function dispatch(ctx: RuntimeHandlerContext, target: MachineKernel, request: Record<string, unknown>) {
  return new Promise<Record<string, unknown>>(resolve => {
    let settled = false;
    const respond = (result: unknown) => {
      if (settled) return;
      settled = true;
      resolve((result && typeof result === 'object')
        ? result as Record<string, unknown>
        : { ok: false, code: 'InvalidMessage', message: 'Remote endpoint returned no result.' });
    };
    if (target.events.listenerCount('remote:request') === 0) {
      respond({ ok: false, code: 'EndpointUnavailable',
        message: `${target.identity.computerName} remote endpoint is not running (desktop not started).` });
      return;
    }
    target.events.emit('remote:request', { machineId: target.id, request, respond });
    setTimeout(() => respond({ ok: false, code: 'Timeout',
      message: `Remote request to ${target.identity.computerName} timed out.` }), 20000);
  });
}

export async function handleRemoteEngineRequest(
  ctx: RuntimeHandlerContext,
  req: RuntimeEngineRequest
): Promise<boolean> {
  if (req.engine !== 'protocol' || !req.operation.startsWith('remote.')) return false;
  const args = req.arguments || {};
  const targetName = String(args.target ?? args.computerName ?? '');
  const target = resolveTarget(ctx, targetName);
  const caller = ctx.world?.getMachine(ctx.identity.machineId);

  if (req.operation === 'remote.resolve') {
    if (!target) return fail(ctx, 'NameResolutionFailed',
      `Name resolution of ${targetName} failed: no such computer in the lab network.`);
    ctx.sendResponse({ ok: true, result: { ok: true, machineId: target.id,
      computerName: target.identity.computerName, ip: machineIp(target),
      self: target.id === ctx.identity.machineId } });
    return true;
  }
  if (!target) return fail(ctx, 'NameResolutionFailed',
    `Name resolution of ${targetName} failed: no such computer in the lab network.`);

  if (req.operation === 'remote.tcp') {
    const port = Number(args.port) || 0;
    const probe = await tcpProbe(ctx, target, port);
    ctx.sendResponse({ ok: true, result: { ok: probe.ok, tcpTestSucceeded: probe.ok,
      computerName: target.identity.computerName, remoteAddress: probe.ip, remotePort: port,
      sourceAddress: caller ? machineIp(caller) : null,
      code: probe.code, message: probe.message } });
    return true;
  }

  if (req.operation !== 'remote.request') return false;
  const kind = String(args.kind || '');
  const config = target.getExtensionState<RemoteConfig>('remote.config') || {};
  const useSsl = args.useSsl !== false;
  const port = kind.startsWith('rdp') ? 3389
    : kind.startsWith('smb') ? 445
    : useSsl ? 5986 : 5985;

  // Session-scoped follow-ups (exec/disconnect/logoff/invoke/remove)
  // ride the already-established session; only new connections pass
  // the full network/service/listener gate.
  const isNewConnection = ['rdp-connect', 'winrm-identify', 'winrm-invoke',
    'winrm-session-create', 'smb-list'].includes(kind);
  if (isNewConnection) {
    const probe = await tcpProbe(ctx, target, port);
    if (!probe.ok) return fail(ctx, probe.code || 'TcpFailed', probe.message || 'TCP connect failed.',
      { stage: 'tcp', remoteAddress: probe.ip, remotePort: port });
    if (kind.startsWith('rdp')) {
      if (config.rdp && config.rdp.enabled === false)
        return fail(ctx, 'RemoteDesktopDisabled',
          'Remote Desktop is disabled on the target computer.', { stage: 'service' });
      const svc = target.services.get('TermService');
      if (svc && svc.status !== 'running')
        return fail(ctx, 'ServiceNotRunning',
          'The Remote Desktop Services service (TermService) is not running on the target.',
          { stage: 'service' });
    }
    if (kind.startsWith('winrm')) {
      const svc = target.services.get('WinRM');
      if (svc && svc.status !== 'running')
        return fail(ctx, 'ServiceNotRunning',
          'The WinRM service is not running on the target.', { stage: 'service' });
      const listeners = config.winrm?.listeners || [];
      const listener = listeners.find(l => (l.port ?? (useSsl ? 5986 : 5985)) === port);
      if (listeners.length && (!listener || listener.enabled === false))
        return fail(ctx, 'NoListener',
          `No WinRM ${useSsl ? 'HTTPS' : 'HTTP'} listener is enabled on port ${port}.`,
          { stage: 'listener' });
      if (useSsl && listener?.hostname
        && listener.hostname.toLowerCase() !== targetName.trim().toLowerCase())
        return fail(ctx, 'CertificateNameMismatch',
          `The server certificate is issued for ${listener.hostname}, not for ${targetName}. `
          + 'Connect using the certificate name; do not skip certificate validation.',
          { stage: 'certificate', certificateName: listener.hostname,
            thumbprint: listener.thumbprint });
    }
  }

  const result = await dispatch(ctx, target, {
    ...args,
    sourceMachine: caller?.identity.computerName || ctx.identity.machineId,
    sourceIp: caller ? machineIp(caller) : null,
    targetMachine: target.identity.computerName,
    targetIp: machineIp(target),
    remotePort: port
  });
  ctx.sendResponse({ ok: true, result });
  return true;
}
