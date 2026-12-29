import type { LabRecord, MachineRuntimeState } from '../types';
import type { RuntimeLifecycleEvent } from './protocol';

function reconcileHostedServices(lab: LabRecord, machineId: string, powerState: MachineRuntimeState['powerState']) {
  if (powerState !== 'stopped' && powerState !== 'error' && powerState !== 'running') return;
  const facts = lab.runtimeState.machineCapabilities[machineId];
  const serviceNames: Record<string, string> = { dns: 'DNS', smb: 'LanmanServer', http: 'W3SVC' };
  for (const service of Object.values(lab.runtimeState.services)) {
    if (service.hostMachineId !== machineId) continue;
    if (powerState !== 'running' && service.status === 'running') {
      service.status = 'stopped';
      service.resumeOnBoot = true;
    } else if (powerState === 'running' && service.resumeOnBoot) {
      service.status = facts?.windowsServices[serviceNames[service.serviceType]] === 'running' ? 'running' : 'stopped';
      delete service.resumeOnBoot;
    } else continue;
    service.revision += 1;
    lab.runtimeState.serviceRevision += 1;
  }
  for (const controller of Object.values(lab.runtimeState.domainControllers)) {
    if (controller.machineId !== machineId) continue;
    if (powerState !== 'running' && controller.ntdsServiceState === 'running') {
      controller.ntdsServiceState = 'stopped';
      controller.resumeNtdsOnBoot = true;
    } else if (powerState === 'running' && controller.resumeNtdsOnBoot) {
      controller.ntdsServiceState = facts?.windowsServices.NTDS === 'running' ? 'running' : 'stopped';
      delete controller.resumeNtdsOnBoot;
    } else continue;
    lab.runtimeState.directoryRevision += 1;
  }
}

/** Apply a Machine transition within the repository's existing transaction. */
export function applyMachineLifecycle(lab: LabRecord, machineId: string, event: Pick<RuntimeLifecycleEvent, 'machinePowerState' | 'bootState'>): boolean {
  const machine = lab.runtimeState.machines[machineId];
  if (!machine) return false;
  const transitioning = event.machinePowerState === 'starting' || event.machinePowerState === 'stopping';
  const powerState = machine.powerState === 'running' && transitioning ? 'running' : event.machinePowerState;
  lab.runtimeState.machines[machineId] = {
    ...machine, powerState, bootState: event.bootState || machine.bootState, revision: machine.revision + 1
  };
  reconcileHostedServices(lab, machineId, event.machinePowerState);
  lab.metadata.runtimeRevision += 1;
  return true;
}
