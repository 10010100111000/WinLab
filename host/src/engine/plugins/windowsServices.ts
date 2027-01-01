import type { HostPluginRegistry, RegisteredServicePlugin } from './PluginRegistry';
import type { MachineKernel } from '../machine/MachineKernel';
import type { LabMachineSpec } from '../../labs/schema';

const windows: RegisteredServicePlugin[] = [
    { name: 'EventLog', displayName: 'Windows Event Log', defaultStartupType: 'auto',
      logonAccount: 'Local Service', binaryPath: 'C:\\Windows\\system32\\svchost.exe -k LocalServiceNetworkRestricted -p',
      serviceType: 'share',
      description: 'This service manages events and event logs. It supports logging events, querying events, subscribing to events, archiving event logs, and managing event metadata.' },
    { name: 'seclogon', displayName: 'Secondary Logon', defaultStartupType: 'manual',
      logonAccount: 'Local System', binaryPath: 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p',
      serviceType: 'share',
      description: 'Enables starting processes under alternate credentials.' },
    { name: 'Winmgmt', displayName: 'Windows Management Instrumentation', defaultStartupType: 'auto',
      logonAccount: 'Local System', binaryPath: 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p',
      serviceType: 'share',
      description: 'Provides a common interface and object model to access management information about operating system, devices, applications and services.' },
    { name: 'RpcSs', displayName: 'Remote Procedure Call (RPC)', defaultStartupType: 'auto',
      logonAccount: 'Network Service', binaryPath: 'C:\\Windows\\system32\\svchost.exe -k rpcss -p',
      serviceType: 'share', unstoppable: true,
      description: 'The RPCSS service is the Service Control Manager for COM and DCOM servers.' },
    { name: 'RpcEptMapper', displayName: 'RPC Endpoint Mapper', defaultStartupType: 'auto',
      logonAccount: 'Network Service', binaryPath: 'C:\\Windows\\system32\\svchost.exe -k RPCSS -p',
      serviceType: 'share', unstoppable: true,
      description: 'Resolves RPC interface identifiers to transport endpoints.' },
    { name: 'DcomLaunch', displayName: 'DCOM Server Process Launcher', defaultStartupType: 'auto',
      logonAccount: 'Local System', binaryPath: 'C:\\Windows\\system32\\svchost.exe -k DcomLaunch -p',
      serviceType: 'share', unstoppable: true,
      description: 'The DCOMLAUNCH service launches COM and DCOM servers in response to object activation requests.' },
    { name: 'LanmanServer', displayName: 'Server', defaultStartupType: 'auto',
      logonAccount: 'Local System', binaryPath: 'C:\\Windows\\system32\\svchost.exe -k smbsvcs -p',
      serviceType: 'share',
      description: 'Supports file, print, and named-pipe sharing over the network for this computer.' },
    { name: 'LanmanWorkstation', displayName: 'Workstation', defaultStartupType: 'auto',
      logonAccount: 'Network Service', binaryPath: 'C:\\Windows\\system32\\svchost.exe -k NetworkService -p',
      serviceType: 'share',
      description: 'Creates and maintains client network connections to remote servers using the SMB protocol.' },
    { name: 'WinRM', displayName: 'Windows Remote Management (WS-Management)', defaultStartupType: 'manual',
      logonAccount: 'Network Service', binaryPath: 'C:\\Windows\\system32\\svchost.exe -k NetworkService -p',
      serviceType: 'share',
      description: 'Windows Remote Management (WinRM) service implements the WS-Management protocol for remote management.' },
    { name: 'Schedule', displayName: 'Task Scheduler', defaultStartupType: 'auto',
      logonAccount: 'Local System', binaryPath: 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p',
      serviceType: 'share',
      description: 'Enables a user to configure and schedule automated tasks on this computer.' },
    { name: 'LanmanWorkstation', displayName: 'Workstation', defaultStartupType: 'auto',
      logonAccount: 'Local System', binaryPath: 'C:\\Windows\\System32\\svchost.exe -k NetworkService -p',
      serviceType: 'share', dependsOn: ['EventLog'],
      description: 'Creates and maintains client network connections to remote servers using the SMB protocol. If this service is stopped, these connections will be unavailable.' }
];

const optional: RegisteredServicePlugin[] = [
    { name: 'WinLabDemo', displayName: 'WinLab 教学服务', defaultStartupType: 'manual',
      logonAccount: 'Local Service', binaryPath: 'C:\\WinLab\\Service\\WinLabDemo.exe',
      serviceType: 'own',
      description: 'WinLab teaching service used to observe the service lifecycle.' },
    { name: 'WinLabReport', displayName: 'WinLab 报告服务', defaultStartupType: 'manual',
      logonAccount: 'Network Service', binaryPath: 'C:\\WinLab\\Service\\WinLabReport.exe',
      serviceType: 'own', dependsOn: ['EventLog'],
      description: 'WinLab reporting service used for the independent investigation.' },
    { name: 'WinLabHostA', displayName: 'WinLab 共享宿主服务 A', defaultStartupType: 'manual',
      logonAccount: 'Local Service', binaryPath: 'C:\\Windows\\system32\\svchost.exe -k WinLabShared -p',
      serviceType: 'share',
      description: 'Teaching service sharing a svchost process with WinLabHostB.' },
    { name: 'WinLabHostB', displayName: 'WinLab 共享宿主服务 B', defaultStartupType: 'manual',
      logonAccount: 'Local Service', binaryPath: 'C:\\Windows\\system32\\svchost.exe -k WinLabShared -p',
      serviceType: 'share',
      description: 'Teaching service sharing a svchost process with WinLabHostA.' },
    { name: 'WinLabDocService', displayName: 'WinLab Document Service', defaultStartupType: 'manual',
      logonAccount: 'WS01\\DocService', binaryPath: 'C:\\WinLab-Impersonation\\WinLabDocService.exe',
      serviceType: 'own',
      description: 'WinLab Lab 24 teaching document service (fixed report requests only).' },
    { name: 'WinLabHttp', displayName: 'WinLab HTTP Teaching Service', defaultStartupType: 'manual',
      logonAccount: 'Local Service', binaryPath: 'C:\\WinLab\\Service\\WinLabHttp.exe',
      serviceType: 'own',
      description: 'WinLab Lab 25 teaching HTTP service. Its listen address and port come from the os.winlabHttp machine state set by the lab fixture / teaching controller.',
      ports: (ctx) => {
        const cfg = ctx.extensionState?.<{ port?: number; bindAddress?: string; statusCode?: number; body?: string }>('os.winlabHttp');
        const port = cfg?.port ?? 8080;
        const address = cfg?.bindAddress ?? '0.0.0.0';
        return [{
          protocol: 'tcp' as const,
          port,
          address,
          handler: (packet) => {
            const payload = (packet.payload ?? {}) as { probe?: boolean; method?: string; path?: string };
            if (payload.probe) return { probe: true, service: 'WinLabHttp' };
            const live = ctx.extensionState?.<{ statusCode?: number; body?: string }>('os.winlabHttp');
            return {
              statusCode: live?.statusCode ?? cfg?.statusCode ?? 200,
              body: live?.body ?? cfg?.body ?? 'WinLab HTTP teaching service\n',
              machineId: ctx.machineId,
              method: payload.method ?? 'GET',
              path: payload.path ?? '/'
            };
          }
        }];
      } },
    // Lab 29/30 remote services: installed only when a preset requests
    // them via initialServices; running binds the real listener ports
    // so TCP probes and Get-NetTCPConnection read the same state.
    { name: 'TermService', displayName: 'Remote Desktop Services', defaultStartupType: 'manual',
      logonAccount: 'Network Service',
      binaryPath: 'C:\\Windows\\system32\\svchost.exe -k NetworkService -p',
      serviceType: 'share',
      description: 'Allows users to connect interactively to a remote computer.',
      ports: [{ protocol: 'tcp', port: 3389, description: 'Remote Desktop listener',
        handler: () => ({ service: 'TermService', protocol: 'rdp' }) }] },
    { name: 'WinRM', displayName: 'Windows Remote Management (WS-Management)',
      defaultStartupType: 'auto', logonAccount: 'Network Service',
      binaryPath: 'C:\\Windows\\system32\\svchost.exe -k NetworkService -p',
      serviceType: 'share',
      description: 'Windows Remote Management (WinRM) service implements the WS-Management protocol for remote management.',
      ports: [
        { protocol: 'tcp', port: 5985, description: 'WinRM HTTP listener',
          handler: () => ({ service: 'WinRM', protocol: 'wsman-http' }) },
        { protocol: 'tcp', port: 5986, description: 'WinRM HTTPS listener',
          handler: () => ({ service: 'WinRM', protocol: 'wsman-https' }) }
      ] },
    { name: 'LanmanServer', displayName: 'Server', defaultStartupType: 'auto',
      logonAccount: 'Local System',
      binaryPath: 'C:\\Windows\\system32\\svchost.exe -k smbsvcs -p',
      serviceType: 'share',
      description: 'Supports file, print, and named-pipe sharing over the network.',
      ports: [{ protocol: 'tcp', port: 445, description: 'SMB listener',
        handler: () => ({ service: 'LanmanServer', protocol: 'smb' }) }] }
];

export function registerWindowsServices(registry: HostPluginRegistry) {
  for (const plugin of [...windows, ...optional]) {
    if (!registry.getServicePlugin(plugin.name)) registry.registerServicePlugin(plugin);
  }
}

// Restore definitions before boot so SCM can apply saved startup overrides.
export function installWindowsServices(machine: MachineKernel, registry: HostPluginRegistry,
  spec: LabMachineSpec) {
  if (!spec.kind.startsWith('windows-')) return;
  const requested = Object.keys(spec.initialServices ?? {});
  for (const name of new Set([...windows.map(service => service.name), ...requested])) {
    if (machine.services.has(name)) continue;
    const plugin = registry.getServicePlugin(name);
    if (!plugin || plugin.roleId) {
      if (requested.includes(name)) throw new Error(`Missing installed service: ${name}`);
      continue;
    }
    const logonAccount = spec.serviceAccounts?.[name];
    machine.services.register(logonAccount ? { ...plugin, logonAccount } : plugin);
  }
}
