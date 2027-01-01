import type { LabRecord, LocalSamState, MachineCapabilitySnapshot } from '../../types';
import type { MachineKernel } from '../machine/MachineKernel';
import type { LabWorld } from './LabWorld';
import { ensureRegistryState } from '../objects/registry/RegistryEngine';
import { loadSamFromHive } from '../sam/SamHive';

const powerStates = {
  stopped: { powerState: 'stopped', bootState: 'off' },
  booting: { powerState: 'starting', bootState: 'booting' },
  running: { powerState: 'running', bootState: 'ready' },
  stopping: { powerState: 'stopping', bootState: 'restarting' }
} as const;

/** Project live kernel facts into the record consumed by legacy protocol engines. */
export function projectLiveMachineFacts(world: LabWorld, lab: LabRecord): void {
  const now = Date.now();
  for (const machine of world.listMachines()) {
    const runtime = lab.runtimeState.machines[machine.id];
    const definition = lab.blueprint.machines[machine.id];
    if (!runtime || !definition) continue;

    Object.assign(runtime, powerStates[machine.powerState], { workgroup: machine.identity.workgroup });
    // SAM authority is the machine's SAM hive container; project a
    // credential-free copy for legacy LabRecord consumers (checkers, auth
    // dispatch). The projection is overwritten on every read and is never
    // written back as authority.
    const sam = loadSamFromHive(ensureRegistryState(machine).sam);
    if (sam) runtime.localSam = projectSam(sam);
    else delete runtime.localSam;
    definition.displayName = machine.identity.computerName;

    const previous = lab.runtimeState.machineCapabilities[machine.id];
    const windowsServices: MachineCapabilitySnapshot['windowsServices'] = {};
    for (const service of machine.services.list()) {
      windowsServices[service.name] = service.status === 'running' || service.status === 'failed'
        ? service.status : 'stopped';
    }
    const installedRoles = machine.listRoleNames();
    const sameCapabilities = previous?.runtimeId === `kvm-${machine.id}`
      && JSON.stringify(previous.installedRoles) === JSON.stringify(installedRoles)
      && JSON.stringify(previous.windowsServices) === JSON.stringify(windowsServices);
    lab.runtimeState.machineCapabilities[machine.id] = {
      ...previous,
      machineId: machine.id,
      runtimeId: `kvm-${machine.id}`,
      providerId: 'winlab',
      revision: (previous?.revision ?? 0) + (sameCapabilities ? 0 : 1),
      capturedAt: now,
      installedRoles,
      windowsServices
    };
    projectNics(machine, lab);
  }
}

function projectNics(machine: MachineKernel, lab: LabRecord): void {
  const network = lab.runtimeState.machineNetworks[machine.id];
  if (!network) return;
  // Existing records and Kernel snapshots use different NIC IDs. Both
  // enumerate the provisioned NICs in topology order.
  const interfaces = Object.values(network.interfaces).sort((a, b) => a.interfaceIndex - b.interfaceIndex);
  for (const [index, nic] of machine.net.listNics().entries()) {
    const entry = network.interfaces[nic.id] ?? interfaces[index];
    if (!entry) continue;
    entry.adminState = nic.enabled ? 'up' : 'down';
    entry.dnsServers = [...nic.dnsServers];
    entry.searchSuffixes = [...nic.searchSuffixes];
    const primary = entry.addresses[0];
    if (!nic.dhcp) {
      entry.addresses = nic.ip
        ? [{ address: nic.ip, prefixLength: nic.prefixLength, origin: 'static' },
          ...entry.addresses.slice(1).filter(address => address.address !== nic.ip)]
        : [];
      entry.dhcp = { enabled: false, state: 'disabled' };
    } else {
      // The kernel NIC is the lease authority: project its DHCP/APIPA
      // address so blueprint consumers (ipconfig, DNS delivery) agree.
      entry.addresses = nic.ip
        ? [{ address: nic.ip, prefixLength: nic.prefixLength,
            origin: nic.ip.startsWith('169.254.') ? 'link-local' : 'dhcp' }]
        : [];
      entry.dhcp = { enabled: true, state: nic.ip && !nic.ip.startsWith('169.254.') ? 'bound' : 'discovering' };
    }
    const routeId = 'kernel-gateway-' + entry.interfaceId;
    network.routes = network.routes.filter(route => route.id !== routeId);
    if (nic.gateway && !network.routes.some(route => route.destination === '0.0.0.0/0'
      && route.interface.kind === 'machine-nic' && route.interface.interfaceId === entry.interfaceId)) {
      network.routes.push({ id: routeId, destination: '0.0.0.0/0', nextHop: nic.gateway,
        metric: 0, origin: 'static', interface: { kind: 'machine-nic', interfaceId: entry.interfaceId } });
    }
  }
}

function projectSam(sam: LocalSamState): LocalSamState {
  const users: LocalSamState['users'] = {};
  for (const [key, user] of Object.entries(sam.users)) {
    const { ntHashHex: _hash, ntPasswordHistory: _ntHistory, ...rest } = user;
    users[key] = rest;
  }
  return { machineSid: sam.machineSid, nextRid: sam.nextRid, users,
    groups: structuredClone(sam.groups) };
}
