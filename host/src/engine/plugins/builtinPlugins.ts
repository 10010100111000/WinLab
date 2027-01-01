import { registerWindowsServices } from './windowsServices';
import { AGDLP_CHECK, checkAgdlp } from '../validation/AgdlpCheck';
import { LOCAL_SAM_CHECK, checkLocalSam } from '../validation/LocalSamCheck';
import { SID_LAB_CHECK, checkSidLab } from '../validation/SidLabCheck';
import { FILESYSTEM_LAB_CHECK, checkFilesystemLab } from '../validation/FilesystemLabCheck';
import { ACCESS_LAB_CHECK, checkAccessLab } from '../validation/AccessLabCheck';
import { PROCESS_LAB_CHECK, checkProcessLab } from '../validation/ProcessLabCheck';
import { UAC_LAB_CHECK, checkUacLab } from '../validation/UacLabCheck';
import { SERVICE_LAB_CHECK, checkServiceLab } from '../validation/ServiceLabCheck';
import { REGISTRY_LAB_CHECK, checkRegistryLab } from '../validation/RegistryLabCheck';
import { SCHEDULED_TASK_LAB_CHECK, checkScheduledTaskLab } from '../validation/ScheduledTaskLabCheck';
import { ENVIRONMENT_LAB_CHECK, checkEnvironmentLab } from '../validation/EnvironmentLabCheck';
import { SYSTEM_INFO_LAB_CHECK, checkSystemInfoLab } from '../validation/SystemInfoLabCheck';
import { TOKEN_LAB_CHECK, checkTokenLab } from '../validation/TokenLabCheck';
import { PRIVILEGE_LAB_CHECK, checkPrivilegeLab } from '../validation/PrivilegeLabCheck';
import { SECURITY_DESCRIPTOR_LAB_CHECK, checkSecurityDescriptorLab } from '../validation/SecurityDescriptorLabCheck';
import { DACL_LAB_CHECK, checkDaclLab } from '../validation/DaclLabCheck';
import { SACL_LAB_CHECK, checkSaclLab } from '../validation/SaclLabCheck';
import { INHERIT_LAB_CHECK, checkInheritLab } from '../validation/InheritLabCheck';
import { MIC_LAB_CHECK, checkMicLab } from '../validation/MicLabCheck';
import { SAM_LAB_CHECK, checkSamLab } from '../validation/SamLabCheck';
import { LSA_LAB_CHECK, checkLsaLab } from '../validation/LsaLabCheck';
import { LOGON_TYPES_LAB_CHECK, checkLogonTypesLab } from '../validation/LogonTypesLabCheck';
import { LOGON_SESSION_LAB_CHECK, checkLogonSessionLab } from '../validation/LogonSessionLabCheck';
import { IMPERSONATION_LAB_CHECK, checkImpersonationLab } from '../validation/ImpersonationLabCheck';
import { NETWORK_LAB_CHECK, checkNetworkLab } from '../validation/NetworkLabCheck';
import { SMB_LAB_CHECK, checkSmbLab } from '../validation/SmbLabCheck';
import { SHARE_NTFS_LAB_CHECK, checkShareNtfsLab } from '../validation/ShareNtfsLabCheck';
import { RPC_LAB_CHECK, checkRpcLab } from '../validation/RpcLabCheck';
import { RDP_LAB_CHECK, checkRdpLab } from '../validation/RdpLabCheck';
import { WINRM_LAB_CHECK, checkWinrmLab } from '../validation/WinrmLabCheck';
import { NETLOGON_RPC_PORT } from '../protocol/NetlogonRpcEngine';
import type { MachineKernel } from '../machine/MachineKernel';
import { ipInCidr, ipv4ToUint32, isValidIpv4 } from '../machine/MachineNetworkStack';
import type { NetworkHookPlugin } from '../machine/MachineNetworkStack';
import type { ServiceStartupType } from '../machine/ServiceManager';
import type {
  HostPluginRegistry,
  NetworkPluginDefinition,
  RegisteredRolePlugin,
  UnifiedProvisionContext,
  UnifiedProvisionStep
} from './PluginRegistry';

export interface FirewallRule {
  readonly id: string;
  readonly direction: 'inbound' | 'outbound';
  readonly protocol: 'tcp' | 'udp' | 'any';
  readonly port: number | 'any';
  readonly action: 'allow' | 'block';
  readonly enabled: boolean;
}

const UNSUPPORTED_ROLES = new Set(['hyper-v', 'hyper-v-tools', 'hyper-v-powershell', 'rsat-hyper-v-tools']);

interface OsFirewallProfile {
  readonly enabled?: boolean;
  readonly inbound?: string;
  readonly outbound?: string;
  readonly blockAll?: boolean;
}

interface OsFirewallRule {
  readonly name?: string;
  readonly display?: string;
  readonly displayName?: string;
  readonly direction?: string;
  readonly protocol?: string;
  readonly localPort?: string | number;
  readonly remotePort?: string | number;
  readonly localAddress?: string;
  readonly remoteAddress?: string;
  readonly program?: string;
  readonly service?: string;
  readonly icmpType?: string;
  readonly profile?: string;
  readonly action?: string;
  readonly enabled?: boolean;
}

interface OsFirewallState {
  readonly networkCategory?: string;
  readonly profiles?: Record<string, OsFirewallProfile>;
  readonly rules?: readonly OsFirewallRule[];
}

function osPortMatches(spec: string | number | undefined, port: number): boolean {
  if (spec === undefined || spec === null || spec === '' || String(spec).toLowerCase() === 'any') return true;
  return String(spec).split(',').some(part => {
    const trimmed = part.trim();
    if (!trimmed) return false;
    const [startStr, endStr] = trimmed.split('-');
    const start = Number(startStr);
    const end = endStr !== undefined ? Number(endStr) : start;
    return Number.isFinite(start) && Number.isFinite(end) && port >= start && port <= end;
  });
}

function osScopeMatches(
  machine: MachineKernel,
  scope: string | undefined,
  ip: string
): boolean {
  if (!scope || scope.toLowerCase() === 'any') return true;
  const nics = machine.net.listNics().filter(n => n.enabled && n.ip);
  return scope.split(',').some(raw => {
    const entry = raw.trim();
    const lower = entry.toLowerCase();
    if (lower === 'any') return true;
    if (lower === 'localsubnet') {
      return nics.some(n => n.ip && ipInCidr(ip, n.ip, n.prefixLength));
    }
    if (lower === 'defaultgateway') return nics.some(n => n.gateway === ip);
    if (lower === 'dns') return nics.some(n => n.dnsServers.includes(ip));
    if (['intranet', 'dhcp', 'wins'].includes(lower)) {
      return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);
    }
    if (lower === 'internet') {
      return !/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(ip);
    }
    const subnet = entry.match(/^([\d.]+)\/(\d+)$/);
    if (subnet && isValidIpv4(subnet[1])) return ipInCidr(ip, subnet[1], Number(subnet[2]));
    const range = entry.match(/^([\d.]+)-([\d.]+)$/);
    if (range && isValidIpv4(range[1]) && isValidIpv4(range[2])) {
      const value = ipv4ToUint32(ip);
      return value >= ipv4ToUint32(range[1]) && value <= ipv4ToUint32(range[2]);
    }
    return entry === ip;
  });
}

/**
 * Windows Defender Firewall decision for one packet, mirroring the
 * guest model (WS.fw.allows): a matching Block rule wins, then
 * "block all inbound", then a matching Allow rule, then the active
 * profile's default action. Direction, profile, protocol, port,
 * address scope and ICMP type all participate. A program rule with
 * no port only matches that program's traffic, which the packet
 * path cannot attribute, so it never opens a port by itself; a
 * program rule that also names a port matches that port.
 * Machines whose desktop has not seeded os.firewall yet keep the
 * pre-desktop behaviour (no policy store, nothing blocked).
 */
function evaluateFirewall(
  machine: MachineKernel,
  direction: 'inbound' | 'outbound',
  packet: { protocol: string; srcIp: string; dstIp: string; srcPort: number; dstPort: number; payload?: unknown }
): { allowed: boolean; ruleId?: string; reason?: string } {
  const { protocol } = packet;
  const port = direction === 'inbound' ? packet.dstPort : packet.dstPort;
  const rules = machine.getExtensionState<FirewallRule[]>('firewall.rules') ?? [];
  for (const rule of rules) {
    if (!rule.enabled || rule.direction !== direction) continue;
    const protoMatch = rule.protocol === 'any' || rule.protocol === protocol;
    const portMatch = rule.port === 'any' || rule.port === port;
    if (protoMatch && portMatch) {
      return rule.action === 'allow'
        ? { allowed: true, ruleId: rule.id }
        : {
            allowed: false,
            ruleId: rule.id,
            reason: `Blocked by Windows Firewall ${direction} rule "${rule.id}" (${protocol}/${port}).`
          };
    }
  }

  const osFw = machine.getExtensionState<OsFirewallState>('os.firewall');
  if (!osFw?.rules) return { allowed: true };
  const activeCat = (osFw.networkCategory || 'Public').toLowerCase();
  const activeProfileName = activeCat.startsWith('domain')
    ? 'Domain'
    : activeCat.startsWith('private')
      ? 'Private'
      : 'Public';
  const profile = osFw.profiles?.[activeProfileName];
  if (profile?.enabled === false) return { allowed: true };

  const icmpType = (packet.payload as { icmpType?: number } | undefined)?.icmpType;
  let matchedAllow: OsFirewallRule | undefined;
  for (const rule of osFw.rules) {
    if (!rule.enabled) continue;
    if ((rule.direction || '').toLowerCase() !== direction) continue;
    const ruleProf = (rule.profile || 'Any').toLowerCase();
    if (ruleProf !== 'any' && ruleProf !== 'all'
      && !ruleProf.split(/[,\s]+/).includes(activeProfileName.toLowerCase())) continue;
    const ruleProto = (rule.protocol || 'Any').toLowerCase();
    const protoOk = ruleProto === 'any'
      || ruleProto === protocol.toLowerCase()
      || (protocol === 'icmp' && ruleProto === 'icmpv4');
    if (!protoOk) continue;
    if (rule.icmpType != null && icmpType != null
      && String(rule.icmpType).split(':')[0] !== String(icmpType)) continue;
    const rulePort = direction === 'inbound' ? rule.localPort : rule.remotePort;
    if (!osPortMatches(rulePort, port)) continue;
    const program = (rule.program || 'Any').trim();
    if (program && program.toLowerCase() !== 'any'
      && (rulePort === undefined || String(rulePort).toLowerCase() === 'any')) continue;
    const remoteIp = direction === 'inbound' ? packet.srcIp : packet.dstIp;
    const localIp = direction === 'inbound' ? packet.dstIp : packet.srcIp;
    if (!osScopeMatches(machine, rule.remoteAddress, remoteIp)) continue;
    if (!osScopeMatches(machine, rule.localAddress, localIp)) continue;
    const action = (rule.action || '').toLowerCase();
    if (action === 'block') {
      const ruleId = rule.name || rule.displayName || rule.display || 'unnamed-rule';
      return {
        allowed: false,
        ruleId,
        reason: `Blocked by Windows Firewall ${direction} rule "${rule.displayName || rule.display || ruleId}" (${protocol}/${port}).`
      };
    }
    if (action === 'allow' && !matchedAllow) matchedAllow = rule;
  }
  if (direction === 'inbound' && profile?.blockAll) {
    return { allowed: false, reason: 'Blocked by Windows Firewall: block all inbound connections.' };
  }
  if (matchedAllow) return { allowed: true, ruleId: matchedAllow.name || matchedAllow.displayName };
  const defaultAction = direction === 'inbound' ? profile?.inbound : profile?.outbound;
  if ((defaultAction || '').toLowerCase() === 'block') {
    return {
      allowed: false,
      reason: `Blocked by Windows Firewall ${activeProfileName} profile default ${direction} action (${protocol}/${port}).`
    };
  }
  return { allowed: true };
}

function createWindowsFirewallHook(machine: MachineKernel): NetworkHookPlugin {
  return {
    id: 'windows-firewall',
    priority: 50,
    onInbound(packet) {
      return evaluateFirewall(machine, 'inbound', packet);
    },
    onOutbound(packet) {
      return evaluateFirewall(machine, 'outbound', packet);
    }
  };
}

export const BUILTIN_WINDOWS_FIREWALL_PLUGIN: NetworkPluginDefinition = {
  id: 'windows-firewall',
  displayName: 'Windows Defender Firewall',
  description: 'Evaluates persisted firewall.rules on inbound and outbound packets.',
  createHook: createWindowsFirewallHook
};

// Workgroup machines can install AD DS binaries without starting directory services.
const AD_DS_PROMOTION_SERVICES = ['NTDS', 'Kdc', 'ADWS', 'Netlogon'] as const;

export function createBuiltinRolePlugins(): RegisteredRolePlugin[] {
  return [
    {
      id: 'dns',
      aliases: ['DNS', 'DNS-Server'],
      displayName: 'DNS Server',
      description: 'Authoritative DNS Server listening on UDP/TCP 53.',
      services: [
        {
          name: 'DNS',
          displayName: 'DNS Server',
          defaultStartupType: 'auto',
          ports: [
            {
              protocol: 'udp',
              port: 53,
              description: 'DNS UDP listener',
              handler: pkt => ({ service: 'DNS', protocol: 'udp', query: pkt.payload })
            },
            {
              protocol: 'tcp',
              port: 53,
              description: 'DNS TCP listener',
              handler: pkt => ({ service: 'DNS', protocol: 'tcp', query: pkt.payload })
            }
          ]
        }
      ]
    },
    {
      id: 'ad-ds',
      aliases: ['AD-Domain-Services', 'ADDS'],
      displayName: 'Active Directory Domain Services',
      description: 'AD DS role providing NTDS (LDAP 389/636), Kerberos KDC (88), and Netlogon.',
      onInstall(machine) {
        if (machine.identity.domain) return;
        for (const name of AD_DS_PROMOTION_SERVICES) {
          if (machine.services.get(name)?.startupType === 'auto') machine.services.setStartupType(name, 'manual');
        }
      },
      services: [
        {
          name: 'NTDS',
          displayName: 'Active Directory Domain Services',
          defaultStartupType: 'auto',
          ports: [
            {
              protocol: 'tcp',
              port: 389,
              description: 'LDAP listener',
              handler: pkt => ({ service: 'NTDS', protocol: 'ldap', request: pkt.payload })
            },
            {
              protocol: 'udp',
              port: 389,
              description: 'CLDAP listener',
              handler: pkt => ({ service: 'NTDS', protocol: 'cldap', request: pkt.payload })
            },
            {
              protocol: 'tcp',
              port: 636,
              description: 'LDAPS listener',
              handler: pkt => ({ service: 'NTDS', protocol: 'ldaps', request: pkt.payload })
            }
          ]
        },
        {
          name: 'Kdc',
          displayName: 'Kerberos Key Distribution Center',
          defaultStartupType: 'auto',
          dependsOn: ['NTDS'],
          ports: [
            {
              protocol: 'tcp',
              port: 88,
              description: 'Kerberos KDC TCP listener',
              handler: pkt => ({ service: 'Kdc', protocol: 'tcp', request: pkt.payload })
            },
            {
              protocol: 'udp',
              port: 88,
              description: 'Kerberos KDC UDP listener',
              handler: pkt => ({ service: 'Kdc', protocol: 'udp', request: pkt.payload })
            }
          ]
        },
        {
          name: 'ADWS',
          displayName: 'Active Directory Web Services',
          defaultStartupType: 'auto',
          dependsOn: ['NTDS']
        },
        {
          name: 'Netlogon',
          displayName: 'Netlogon',
          defaultStartupType: 'auto',
          dependsOn: ['NTDS'],
          ports: [{
            protocol: 'tcp',
            port: NETLOGON_RPC_PORT,
            handler: packet => ({ service: 'Netlogon', request: packet.payload })
          }]
        }
      ]
    },
    {
      id: 'file-server',
      aliases: ['FS-FileServer', 'File-Services'],
      displayName: 'File and Storage Services',
      description: 'SMB file sharing server listening on TCP 445.',
      services: [
        {
          name: 'LanmanServer',
          displayName: 'Server',
          defaultStartupType: 'auto',
          ports: [
            {
              protocol: 'tcp',
              port: 445,
              description: 'SMB2/3 listener',
              handler: pkt => ({ service: 'LanmanServer', protocol: 'smb', request: pkt.payload })
            }
          ]
        }
      ]
    },
    {
      id: 'iis',
      aliases: ['Web-Server', 'IIS'],
      displayName: 'Web Server (IIS)',
      description: 'Internet Information Services HTTP listener on TCP 80.',
      services: [
        {
          name: 'W3SVC',
          displayName: 'World Wide Web Publishing Service',
          defaultStartupType: 'auto',
          ports: [
            {
              protocol: 'tcp',
              port: 80,
              description: 'HTTP listener',
              handler: pkt => ({ service: 'W3SVC', protocol: 'http', request: pkt.payload })
            }
          ]
        }
      ]
    },
    {
      id: 'dhcp',
      aliases: ['DHCP', 'DHCP-Server'],
      displayName: 'DHCP Server',
      description: 'Dynamic Host Configuration Protocol server on UDP 67.',
      services: [
        {
          name: 'DHCPServer',
          displayName: 'DHCP Server',
          defaultStartupType: 'auto',
          ports: [
            {
              protocol: 'udp',
              port: 67,
              description: 'DHCP server listener',
              handler: pkt => ({ service: 'DHCPServer', protocol: 'dhcp', request: pkt.payload })
            }
          ]
        }
      ]
    }
  ];
}

function handleSetIdentity(step: UnifiedProvisionStep, ctx: UnifiedProvisionContext): void {
  const machine = ctx.requireMachine(step.machineId);
  const params = step.parameters;
  if (typeof params.computerName === 'string' && params.computerName.trim()) {
    machine.setComputerName(params.computerName);
  }
  if (typeof params.domain === 'string' && params.domain.trim()) {
    machine.setDomain(params.domain);
  } else if (typeof params.workgroup === 'string' && params.workgroup.trim()) {
    machine.setWorkgroup(params.workgroup);
  }
  const existingOsMeta = machine.getExtensionState<Record<string, unknown>>('os.identity') ?? {};
  const nextOsMeta: Record<string, unknown> = { ...existingOsMeta };
  if (typeof params.adminPassword === 'string' && params.adminPassword.length > 0) {
    nextOsMeta.adminPasswordConfigured = true;
  }
  if (params.skipOobe !== undefined) {
    nextOsMeta.oobeDone = params.skipOobe !== false;
  }
  machine.setExtensionState('os.identity', nextOsMeta);
}

async function handleInstallRoles(step: UnifiedProvisionStep, ctx: UnifiedProvisionContext): Promise<void> {
  const machine = ctx.requireMachine(step.machineId);
  const rawRoles = step.parameters.roles;
  if (!Array.isArray(rawRoles) || rawRoles.length === 0) {
    throw new Error('machine.installRoles requires a non-empty roles array.');
  }
  for (const raw of rawRoles) {
    const roleId = String(raw).trim();
    if (!roleId) continue;
    if (UNSUPPORTED_ROLES.has(roleId.toLowerCase())) {
      throw new Error(`NotSupported: Role "${roleId}" is intentionally unsupported in WinLab.`);
    }
    const plugin = ctx.registry.getRolePlugin(roleId, ctx.capabilities);
    if (!plugin) {
      throw new Error(
        `Role plugin "${roleId}" is not registered or not enabled for lab capabilities [${ctx.capabilities.join(', ')}].`
      );
    }
    await machine.installRole(plugin);
  }
}

function handleConfigureNic(step: UnifiedProvisionStep, ctx: UnifiedProvisionContext): void {
  const machine = ctx.requireMachine(step.machineId);
  const params = step.parameters;
  const targetNicId =
    typeof params.interfaceId === 'string' && params.interfaceId.trim()
      ? params.interfaceId.trim()
      : machine.net.listNics()[0]?.id;
  if (!targetNicId) {
    throw new Error(`No NIC available on machine "${machine.id}" for network.configureNic.`);
  }
  machine.net.configureNic(targetNicId, {
    ip: typeof params.ip === 'string' || params.ip === null ? params.ip : undefined,
    prefixLength: typeof params.prefixLength === 'number' ? params.prefixLength : undefined,
    gateway: typeof params.gateway === 'string' || params.gateway === null ? params.gateway : undefined,
    dhcp: typeof params.dhcp === 'boolean' ? params.dhcp : undefined,
    enabled: typeof params.enabled === 'boolean' ? params.enabled : undefined,
    dnsServers: Array.isArray(params.dns)
      ? params.dns.map(String)
      : Array.isArray(params.dnsServers)
        ? params.dnsServers.map(String)
        : undefined
  });
}

function handleAddRoute(step: UnifiedProvisionStep, ctx: UnifiedProvisionContext): void {
  const machine = ctx.requireMachine(step.machineId);
  const params = step.parameters;
  const interfaceId =
    typeof params.interfaceId === 'string' && params.interfaceId.trim()
      ? params.interfaceId.trim()
      : machine.net.listNics()[0]?.id;
  if (!interfaceId) {
    throw new Error(`No NIC available on machine "${machine.id}" for network.addRoute.`);
  }
  const destination = String(params.destination ?? '');
  const prefixLength = Number(params.prefixLength ?? 0);
  const gateway = params.gateway === null || params.gateway === undefined ? null : String(params.gateway);
  const metric = typeof params.metric === 'number' ? params.metric : 10;
  const id =
    typeof params.id === 'string' && params.id.trim()
      ? params.id.trim()
      : `route-${destination}-${prefixLength}`;

  machine.net.addRoute({ id, destination, prefixLength, gateway, interfaceId, metric });
}

function handleSetServiceStartupType(step: UnifiedProvisionStep, ctx: UnifiedProvisionContext): void {
  const machine = ctx.requireMachine(step.machineId);
  const serviceName = String(step.parameters.serviceName ?? '').trim();
  const startupType = String(step.parameters.startupType ?? '').trim() as ServiceStartupType;
  if (!serviceName) {
    throw new Error('service.setStartupType requires serviceName.');
  }
  if (!['auto', 'manual', 'disabled'].includes(startupType)) {
    throw new Error(`Invalid startupType "${startupType}". Expected auto | manual | disabled.`);
  }
  machine.services.setStartupType(serviceName, startupType);
}

function handleSetExtension(step: UnifiedProvisionStep, ctx: UnifiedProvisionContext): void {
  const machine = ctx.requireMachine(step.machineId);
  const key = String(step.parameters.key ?? '').trim();
  if (!key) {
    throw new Error('machine.setExtension requires a non-empty key.');
  }
  machine.setExtensionState(key, step.parameters.value);
}

function handleUiOpenApps(step: UnifiedProvisionStep, ctx: UnifiedProvisionContext): void {
  const machine = ctx.requireMachine(step.machineId);
  const apps = Array.isArray(step.parameters.apps) ? step.parameters.apps.map(String) : [];
  // Stored in volatile RAM only so KVM UI can open initial apps without polluting DB
  machine.setVolatile('ui.initialApps', apps);
}

/**
 * Registers WinLab's built-in core Network, Role/Service, and ProvisionAction plugins
 * into the given HostPluginRegistry.
 */
export function registerBuiltinPlugins(registry: HostPluginRegistry): void {
  registerWindowsServices(registry);
  if (!registry.getNetworkPlugin(BUILTIN_WINDOWS_FIREWALL_PLUGIN.id)) {
    registry.registerNetworkPlugin(BUILTIN_WINDOWS_FIREWALL_PLUGIN);
  }

  for (const role of createBuiltinRolePlugins()) {
    if (!registry.getRolePlugin(role.id)) {
      registry.registerRolePlugin(role);
    }
    for (const svc of role.services ?? []) {
      if (!registry.getServicePlugin(svc.name)) {
        registry.registerServicePlugin({ ...svc, roleId: role.id, capabilityId: role.capabilityId });
      }
    }
  }

  if (!registry.getCheckHandler(AGDLP_CHECK)) registry.registerCheckHandler(AGDLP_CHECK, checkAgdlp, 'ad');
  if (!registry.getCheckHandler(LOCAL_SAM_CHECK)) registry.registerCheckHandler(LOCAL_SAM_CHECK, checkLocalSam, 'local-sam');
  if (!registry.getCheckHandler(SID_LAB_CHECK)) registry.registerCheckHandler(SID_LAB_CHECK, checkSidLab, 'local-sam');
  if (!registry.getCheckHandler(FILESYSTEM_LAB_CHECK)) registry.registerCheckHandler(FILESYSTEM_LAB_CHECK, checkFilesystemLab, 'filesystem');
  if (!registry.getCheckHandler(ACCESS_LAB_CHECK)) registry.registerCheckHandler(ACCESS_LAB_CHECK, checkAccessLab, 'filesystem');
  if (!registry.getCheckHandler(PROCESS_LAB_CHECK)) registry.registerCheckHandler(PROCESS_LAB_CHECK, checkProcessLab, 'local-sam');
  if (!registry.getCheckHandler(UAC_LAB_CHECK)) registry.registerCheckHandler(UAC_LAB_CHECK, checkUacLab, 'local-sam');
  if (!registry.getCheckHandler(SERVICE_LAB_CHECK)) registry.registerCheckHandler(SERVICE_LAB_CHECK, checkServiceLab, 'local-sam');
  if (!registry.getCheckHandler(REGISTRY_LAB_CHECK)) registry.registerCheckHandler(REGISTRY_LAB_CHECK, checkRegistryLab, 'local-sam');
  if (!registry.getCheckHandler(SCHEDULED_TASK_LAB_CHECK)) registry.registerCheckHandler(SCHEDULED_TASK_LAB_CHECK, checkScheduledTaskLab, 'local-sam');
  if (!registry.getCheckHandler(ENVIRONMENT_LAB_CHECK)) registry.registerCheckHandler(ENVIRONMENT_LAB_CHECK, checkEnvironmentLab, 'local-sam');
  if (!registry.getCheckHandler(SYSTEM_INFO_LAB_CHECK)) registry.registerCheckHandler(SYSTEM_INFO_LAB_CHECK, checkSystemInfoLab, 'local-sam');
  if (!registry.getCheckHandler(TOKEN_LAB_CHECK)) registry.registerCheckHandler(TOKEN_LAB_CHECK, checkTokenLab, 'local-sam');
  if (!registry.getCheckHandler(PRIVILEGE_LAB_CHECK)) registry.registerCheckHandler(PRIVILEGE_LAB_CHECK, checkPrivilegeLab, 'local-sam');
  if (!registry.getCheckHandler(SECURITY_DESCRIPTOR_LAB_CHECK)) registry.registerCheckHandler(SECURITY_DESCRIPTOR_LAB_CHECK, checkSecurityDescriptorLab, 'local-sam');
  if (!registry.getCheckHandler(DACL_LAB_CHECK)) registry.registerCheckHandler(DACL_LAB_CHECK, checkDaclLab, 'local-sam');
  if (!registry.getCheckHandler(SACL_LAB_CHECK)) registry.registerCheckHandler(SACL_LAB_CHECK, checkSaclLab, 'local-sam');
  if (!registry.getCheckHandler(INHERIT_LAB_CHECK)) registry.registerCheckHandler(INHERIT_LAB_CHECK, checkInheritLab, 'local-sam');
  if (!registry.getCheckHandler(MIC_LAB_CHECK)) registry.registerCheckHandler(MIC_LAB_CHECK, checkMicLab, 'local-sam');
  if (!registry.getCheckHandler(SAM_LAB_CHECK)) registry.registerCheckHandler(SAM_LAB_CHECK, checkSamLab, 'local-sam');
  if (!registry.getCheckHandler(LSA_LAB_CHECK)) registry.registerCheckHandler(LSA_LAB_CHECK, checkLsaLab, 'local-sam');
  if (!registry.getCheckHandler(LOGON_TYPES_LAB_CHECK)) registry.registerCheckHandler(LOGON_TYPES_LAB_CHECK, checkLogonTypesLab, 'local-sam');
  if (!registry.getCheckHandler(LOGON_SESSION_LAB_CHECK)) registry.registerCheckHandler(LOGON_SESSION_LAB_CHECK, checkLogonSessionLab, 'local-sam');
  if (!registry.getCheckHandler(IMPERSONATION_LAB_CHECK)) registry.registerCheckHandler(IMPERSONATION_LAB_CHECK, checkImpersonationLab, 'local-sam');
  if (!registry.getCheckHandler(NETWORK_LAB_CHECK)) registry.registerCheckHandler(NETWORK_LAB_CHECK, checkNetworkLab, 'local-sam');
  if (!registry.getCheckHandler(SMB_LAB_CHECK)) registry.registerCheckHandler(SMB_LAB_CHECK, checkSmbLab, 'local-sam');
  if (!registry.getCheckHandler(SHARE_NTFS_LAB_CHECK)) registry.registerCheckHandler(SHARE_NTFS_LAB_CHECK, checkShareNtfsLab, 'local-sam');
  if (!registry.getCheckHandler(RPC_LAB_CHECK)) registry.registerCheckHandler(RPC_LAB_CHECK, checkRpcLab, 'local-sam');
  if (!registry.getCheckHandler(RDP_LAB_CHECK)) registry.registerCheckHandler(RDP_LAB_CHECK, checkRdpLab, 'local-sam');
  if (!registry.getCheckHandler(WINRM_LAB_CHECK)) registry.registerCheckHandler(WINRM_LAB_CHECK, checkWinrmLab, 'local-sam');

  const builtinActions: Array<[string, (step: UnifiedProvisionStep, ctx: UnifiedProvisionContext) => Promise<void> | void]> = [
    ['machine.setIdentity', handleSetIdentity],
    ['machine.installRoles', handleInstallRoles],
    ['network.configureNic', handleConfigureNic],
    ['network.addRoute', handleAddRoute],
    ['service.setStartupType', handleSetServiceStartupType],
    ['machine.setExtension', handleSetExtension],
    ['ui.openApps', handleUiOpenApps]
  ];

  for (const [actionType, handler] of builtinActions) {
    if (!registry.getWorldProvisionAction(actionType)) {
      registry.registerWorldProvisionAction(actionType, handler);
    }
  }
}
