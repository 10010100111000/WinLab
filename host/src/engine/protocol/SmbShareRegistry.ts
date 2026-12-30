import type { DomainControllerState, LabRuntimeState, SmbServiceInstanceState, SmbShare } from '../../types';

type ShareState = Pick<LabRuntimeState, 'machines' | 'domainControllers'>;

export function registerControllerShares(state: LabRuntimeState, dc: DomainControllerState): void {
  const machine = state.machines[dc.machineId];
  const domain = state.domains[dc.domainId];
  const root = 'C:\\Windows\\SYSVOL\\sysvol';
  const shares = (machine.smbShares ?? []).filter(share =>
    !['SYSVOL', 'NETLOGON'].includes(share.name.toUpperCase()));
  machine.smbShares = [
    ...shares,
    { name: 'SYSVOL', path: root, type: 'disk', domainControllerId: dc.id },
    { name: 'NETLOGON', path: root + '\\' + domain.dnsName + '\\SCRIPTS', type: 'disk', domainControllerId: dc.id }
  ];
}

// Share lifetime follows the DC record, independently of NTDS, SMB and power state.
export function registeredShares(state: ShareState, machineId: string): SmbShare[] {
  return (state.machines[machineId]?.smbShares ?? []).filter(share => {
    if (!share.domainControllerId) return true;
    const owner = state.domainControllers[share.domainControllerId];
    return owner?.machineId === machineId && owner.promotionState !== 'failed';
  });
}

export function smbServiceRunning(state: LabRuntimeState, service: SmbServiceInstanceState): boolean {
  const machine = state.machines[service.hostMachineId];
  const server = state.machineCapabilities[service.hostMachineId]?.windowsServices.LanmanServer;
  return machine?.powerState === 'running' && machine.bootState === 'ready'
    && service.status === 'running' && (server === undefined || server === 'running');
}

// Network delivery and access checks remain the responsibility of the SMB engine.
export function reachableShares(state: LabRuntimeState, machineId: string, userShares?: readonly SmbShare[]): SmbShare[] {
  const services = Object.values(state.services).filter((item): item is SmbServiceInstanceState =>
    item.hostMachineId === machineId && item.serviceType === 'smb');
  if (services.length !== 1 || !smbServiceRunning(state, services[0])) return [];
  const base = registeredShares(state, machineId);
  if (!userShares?.length) return base;
  const seen = new Set(base.map(s => s.name.toUpperCase()));
  const merged = [...base];
  for (const share of userShares) {
    if (!seen.has(share.name.toUpperCase())) {
      merged.push(share);
      seen.add(share.name.toUpperCase());
    }
  }
  return merged;
}
