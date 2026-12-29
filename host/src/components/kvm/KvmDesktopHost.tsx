import { useEffect, useRef, useState } from 'react';
import type { MachineKernel } from '../../engine/machine/MachineKernel';
import type { HostPluginRegistry } from '../../engine/plugins/PluginRegistry';
import type { LabWorld } from '../../engine/world/LabWorld';
import type { WorldEngineDispatcher } from '../../engine/world/WorldEngineDispatcher';
import type { LabCredentialSpec } from '../../labs/schema';
import {
  attachMachineToDesktop,
  bindWorldToKvmGlobal,
  mountSameSpaceDesktop
} from '../../kvm/KvmDesktopBridge';

export interface KvmDesktopHostProps {
  world: LabWorld;
  registry: HostPluginRegistry;
  dispatcher: WorldEngineDispatcher;
  credentials: readonly LabCredentialSpec[];
  activeMachine: MachineKernel | null;
  powerState: MachineKernel['powerState'] | null;
  onPowerOn: (machineId: string) => void;
  onError?: (message: string) => void;
}

/**
 * Single-runtime KVM viewport that hosts the reused Windows desktop shell
 * directly in the same JS memory space (no iframe, no MessageChannel).
 */
export function KvmDesktopHost({
  world,
  registry,
  dispatcher,
  credentials,
  activeMachine,
  powerState,
  onPowerOn,
  onError
}: KvmDesktopHostProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const [desktopReady, setDesktopReady] = useState(false);

  // Keep global KVM pointer synced with latest LabWorld & dispatcher
  useEffect(() => {
    bindWorldToKvmGlobal(world, registry, dispatcher, credentials, onError);
  }, [world, registry, dispatcher, credentials, onError]);

  // Mount desktop shell once when a running machine is active
  useEffect(() => {
    if (!hostRef.current || !activeMachine || powerState !== 'running') return;
    let cancelled = false;
    mountSameSpaceDesktop(hostRef.current, world, registry, dispatcher, credentials, onError)
      .then(() => {
        if (!cancelled) {
          setDesktopReady(true);
          attachMachineToDesktop(activeMachine);
        }
      })
      .catch(err => {
        if (!cancelled) {
          onError?.(err instanceof Error ? err.message : String(err));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [world, registry, dispatcher, credentials, activeMachine, powerState, onError]);

  // Instant in-memory KVM switch whenever activeMachine changes
  useEffect(() => {
    if (!desktopReady) return;
    attachMachineToDesktop(powerState === 'running' ? activeMachine : null);
  }, [desktopReady, activeMachine, powerState]);

  const isRunning = activeMachine !== null && powerState === 'running';

  return (
    <div className="runtime-container winlab-desktop-root">
      <div
        ref={hostRef}
        className="kvm-screen-host"
        style={{ display: isRunning ? 'block' : 'none', position: 'relative', width: '100%', height: '100%' }}
      />
      {!activeMachine && <div className="loading-screen">请选择一台机器。</div>}
      {activeMachine && !isRunning && (
        <div className="loading-screen kvm-power-overlay">
          <div className="loading-mark">{activeMachine.identity.computerName}</div>
          <div>
            {powerState === 'booting'
              ? '正在启动服务器…'
              : powerState === 'stopping'
                ? '正在关闭服务器…'
                : '服务器当前已关机'}
          </div>
          {powerState === 'stopped' && (
            <button
              type="button"
              className="btn-primary"
              onClick={() => onPowerOn(activeMachine.id)}
            >
              启动 {activeMachine.identity.computerName}
            </button>
          )}
        </div>
      )}
    </div>
  );
}
