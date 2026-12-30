import { useEffect, useRef, useState } from 'react';
import type { MachineKernel } from '../../engine/machine/MachineKernel';
import type { HostPluginRegistry } from '../../engine/plugins/PluginRegistry';
import type { LabWorld } from '../../engine/world/LabWorld';
import type { LabServices } from '../../engine/world/LabServices';
import type { LabCredentialSpec } from '../../labs/schema';
import { mountMachineDesktop, type DesktopStartupPhase } from '../../kvm/KvmDesktopBridge';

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
  const [powerState, setPowerState] = useState(machine.powerState);
  const [bootGeneration, setBootGeneration] = useState(0);
  const [startupPhase, setStartupPhase] = useState<DesktopStartupPhase>('loading');

  useEffect(() => machine.events.on('power:changed', ({ to: current }) => {
    setPowerState(current);
    if (current === 'booting') setStartupPhase('loading');
    if (current === 'running') {
      setBootGeneration(n => n + 1);
    }
  }), [machine]);
  useEffect(() => {
    if (powerState !== 'running' || !host.current) return;
    setStartupPhase('loading');
    return mountMachineDesktop(host.current, {
      world, machine, registry, labServices, credentials, reportError: onError, onStartupPhase: setStartupPhase
    });
  }, [powerState, bootGeneration, world, machine, registry, labServices, credentials, onError]);

  const shown = visible && powerState === 'running';
  return <>
    <div ref={host} inert={!shown} aria-hidden={!shown}
      className="kvm-screen-host" style={{ position: 'absolute', inset: 0, visibility: shown ? 'visible' : 'hidden' }} />
    {shown && (startupPhase === 'loading' || startupPhase === 'starting') && (
      <div className="loading-screen kvm-power-overlay" role="status">
        <div className="loading-mark">{machine.identity.computerName}</div>
        <div>{startupPhase === 'loading' ? '正在加载桌面…' : '正在初始化桌面和登录会话…'}</div>
      </div>
    )}
  </>;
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
