import { useEffect, useRef, useState } from 'react';
import type { MachineKernel } from '../../engine/machine/MachineKernel';
import type { HostPluginRegistry } from '../../engine/plugins/PluginRegistry';
import type { LabWorld } from '../../engine/world/LabWorld';
import type { LabServices } from '../../engine/world/LabServices';
import type { LabCredentialSpec } from '../../labs/schema';
import { mountMachineDesktop } from '../../kvm/KvmDesktopBridge';

export interface KvmDesktopHostProps {
  world: LabWorld;
  registry: HostPluginRegistry;
  labServices: LabServices;
  credentials: readonly LabCredentialSpec[];
  activeMachine: MachineKernel | null;
  onPowerOn: (machineId: string) => void;
  onError: (message: string) => void;
}

function MachineDesktop({ machine, visible, world, registry, labServices, credentials, onError }:
  Omit<KvmDesktopHostProps, 'activeMachine' | 'onPowerOn'> & { machine: MachineKernel; visible: boolean }) {
  const host = useRef<HTMLDivElement>(null);
  const [requested, setRequested] = useState(visible);
  const [powerState, setPowerState] = useState(machine.powerState);
  const [bootGeneration, setBootGeneration] = useState(0);

  useEffect(() => machine.events.on('power:changed', ({ to: current }) => {
    setPowerState(current);
    if (current === 'running') {
      setBootGeneration(n => n + 1);
    }
  }), [machine]);
  useEffect(() => { if (visible) setRequested(true); }, [visible]);
  useEffect(() => {
    if (!requested || powerState !== 'running' || !host.current) return;
    return mountMachineDesktop(host.current, { world, machine, registry, labServices, credentials, reportError: onError });
  }, [requested, powerState, bootGeneration, world, machine, registry, labServices, credentials, onError]);

  return <div ref={host} hidden={!visible || powerState !== 'running'}
    className="kvm-screen-host" style={{ position: 'absolute', inset: 0 }} />;
}

export function KvmDesktopHost({ activeMachine, onPowerOn, ...desktop }: KvmDesktopHostProps) {
  const powerState = activeMachine?.powerState;
  return (
    <div className="runtime-container winlab-desktop-root">
      {desktop.world.listMachines().map(machine => <MachineDesktop key={machine.id} {...desktop}
        machine={machine} visible={activeMachine === machine} />)}
      {!activeMachine && <div className="loading-screen">请选择一台机器。</div>}
      {activeMachine && powerState !== 'running' && (
        <div className="loading-screen kvm-power-overlay">
          <div className="loading-mark">{activeMachine.identity.computerName}</div>
          <div>{powerState === 'booting' ? '正在启动机器…' : powerState === 'stopping' ? '正在关闭机器…' : '机器当前已关机'}</div>
          {powerState === 'stopped' && (
            <button type="button" className="btn-primary" onClick={() => onPowerOn(activeMachine.id)}>
              启动 {activeMachine.identity.computerName}
            </button>
          )}
        </div>
      )}
    </div>
  );
}
