import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { LabRepository } from './storage/LabRepository';
import { WinLabRuntimeAdapter, type RuntimeAdapterStatus } from './runtime/WinLabRuntimeAdapter';
import type { LabRecord, MachineRecord } from './types';
import type { RuntimeLifecycleEvent, RuntimeProviderSnapshot } from './runtime/protocol';

const RUNTIME_URL = import.meta.env.VITE_WINLAB_RUNTIME_URL || 'http://localhost:4173/index.html';

function powerLabel(state: MachineRecord['powerState']): string {
  const labels: Record<MachineRecord['powerState'], string> = {
    stopped: '已关机',
    starting: '正在启动',
    running: '运行中',
    stopping: '正在关机',
    error: '异常'
  };
  return labels[state];
}

function isTransitioning(state: MachineRecord['powerState']): boolean {
  return state === 'starting' || state === 'stopping';
}

function statusLabel(status: RuntimeAdapterStatus | 'loading' | 'switching'): string {
  const labels: Record<string, string> = {
    loading: '载入 Lab',
    mounting: '启动 Runtime',
    'awaiting-init': '等待初始化',
    ready: '已连接',
    dirty: '有未保存更改',
    flushing: '正在保存',
    failed: 'Runtime 错误',
    unmounted: '未挂载',
    switching: '正在切换'
  };
  return labels[status] || status;
}

export default function App() {
  const repository = useMemo(() => new LabRepository(), []);
  const runtimeContainer = useRef<HTMLDivElement | null>(null);
  const adapterRef = useRef<WinLabRuntimeAdapter | null>(null);
  const machineTransitionRef = useRef(false);

  const [lab, setLab] = useState<LabRecord | null>(null);
  const [activeMachineId, setActiveMachineId] = useState('');
  const [runtimeStatus, setRuntimeStatus] = useState<RuntimeAdapterStatus | 'loading' | 'switching'>('loading');
  const [runtimeError, setRuntimeError] = useState('');
  const [savedRevision, setSavedRevision] = useState(0);
  const [switching, setSwitching] = useState(false);

  const activeMachine = lab?.machines.find(machine => machine.id === activeMachineId) || null;

  useEffect(() => {
    let cancelled = false;
    repository.loadOrCreateDefault()
      .then(async record => {
        if (cancelled) return;
        machineTransitionRef.current = false;
        // A browser reload can interrupt a boot or shutdown transition. Recover transitional
        // Machine states as powered off; the last acknowledged Provider Snapshot remains intact.
        const recovered: LabRecord = {
          ...record,
          machines: record.machines.map(machine => isTransitioning(machine.powerState) || machine.powerState === 'error'
            ? { ...machine, powerState: 'stopped' }
            : machine)
        };
        if (recovered.machines.some((machine, index) => machine.powerState !== record.machines[index].powerState)) {
          await repository.saveLab(recovered);
        }
        setLab(recovered);
        setActiveMachineId(recovered.activeMachineId || recovered.machines[0]?.id || '');
      })
      .catch(error => {
        if (!cancelled) {
          setRuntimeStatus('failed');
          setRuntimeError(error instanceof Error ? error.message : String(error));
        }
      });
    return () => { cancelled = true; };
  }, [repository]);

  const updateMachinePower = useCallback((machineId: string, event: RuntimeLifecycleEvent) => {
    machineTransitionRef.current = isTransitioning(event.machinePowerState);
    setLab(current => {
      if (!current) return current;
      const next: LabRecord = {
        ...current,
        machines: current.machines.map(machine => machine.id === machineId
          ? { ...machine, powerState: event.machinePowerState }
          : machine),
        updatedAt: Date.now()
      };
      void repository.saveLab(next).catch(error => {
        setRuntimeError(error instanceof Error ? error.message : String(error));
      });
      return next;
    });
  }, [repository]);

  useEffect(() => {
    if (!lab || !activeMachine || !runtimeContainer.current) return;
    let cancelled = false;
    setRuntimeError('');
    setSavedRevision(0);

    const adapter = new WinLabRuntimeAdapter(RUNTIME_URL, repository, {
      onStatus: status => {
        if (!cancelled) setRuntimeStatus(status);
      },
      onLifecycle: event => updateMachinePower(activeMachine.id, event),
      onSnapshot: (snapshot: RuntimeProviderSnapshot) => {
        if (!cancelled) setSavedRevision(snapshot.revision);
      },
      onError: error => {
        machineTransitionRef.current = false;
        if (!cancelled) {
          setRuntimeError(error.message);
          setLab(current => {
            if (!current) return current;
            const next: LabRecord = {
              ...current,
              machines: current.machines.map(machine => machine.id === activeMachine.id
                ? { ...machine, powerState: 'error' }
                : machine),
              updatedAt: Date.now()
            };
            void repository.saveLab(next).catch(saveError => {
              setRuntimeError(saveError instanceof Error ? saveError.message : String(saveError));
            });
            return next;
          });
        }
      }
    });
    adapterRef.current = adapter;

    void (async () => {
      try {
        const snapshot = await repository.getSnapshot(lab.id, activeMachine.id);
        if (cancelled || !runtimeContainer.current) return;

        const startupMode = activeMachine.powerState === 'running'
          ? 'locked'
          : snapshot ? 'powered-off' : 'first-boot';

        await adapter.mount(runtimeContainer.current, {
          labId: lab.id,
          machine: activeMachine,
          startupMode,
          providerSnapshot: snapshot
        });
      } catch (error) {
        if (!cancelled) {
          setRuntimeStatus('failed');
          setRuntimeError(error instanceof Error ? error.message : String(error));
        }
      }
    })();

    return () => {
      cancelled = true;
      if (adapterRef.current === adapter) adapterRef.current = null;
      void adapter.unmount().catch(error => {
        setRuntimeError(error instanceof Error ? error.message : String(error));
      });
    };
  }, [lab?.id, activeMachineId, repository, updateMachinePower]);

  const selectMachine = async (machineId: string) => {
    if (!lab || machineId === activeMachineId || switching || machineTransitionRef.current) return;
    const currentMachine = lab.machines.find(machine => machine.id === activeMachineId);
    if (currentMachine && isTransitioning(currentMachine.powerState)) return;
    setSwitching(true);
    setRuntimeStatus('switching');
    setRuntimeError('');

    const currentAdapter = adapterRef.current;
    try {
      if (currentAdapter) {
        if (currentMachine?.powerState === 'running'
          && ['ready', 'dirty'].includes(currentAdapter.currentStatus)) {
          await currentAdapter.lock();
        }
        await currentAdapter.unmount();
        adapterRef.current = null;
      }

      const nextLab: LabRecord = {
        ...lab,
        activeMachineId: machineId,
        updatedAt: Date.now()
      };
      await repository.saveLab(nextLab);
      setLab(nextLab);
      setActiveMachineId(machineId);
    } catch (error) {
      setRuntimeStatus('failed');
      setRuntimeError(error instanceof Error ? error.message : String(error));
    } finally {
      setSwitching(false);
    }
  };

  const saveCurrentMachine = async () => {
    if (!adapterRef.current) return;
    setRuntimeError('');
    try {
      await adapterRef.current.flush();
    } catch (error) {
      setRuntimeError(error instanceof Error ? error.message : String(error));
    }
  };

  const lockCurrentMachine = async () => {
    if (!adapterRef.current) return;
    try {
      await adapterRef.current.lock();
    } catch (error) {
      setRuntimeError(error instanceof Error ? error.message : String(error));
    }
  };

  if (!lab) {
    return (
      <div className="loading-screen">
        <div className="loading-mark">AD</div>
        <div>{runtimeError || '正在准备实验环境…'}</div>
      </div>
    );
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark">AD</div>
          <div>
            <div className="brand-name">AD Lab</div>
            <div className="brand-subtitle">Windows Server Runtime</div>
          </div>
        </div>

        <div className="machine-switcher" aria-label="机器切换">
          {lab.machines.map(machine => (
            <button
              className={'machine-tab' + (machine.id === activeMachineId ? ' active' : '')}
              key={machine.id}
              onClick={() => void selectMachine(machine.id)}
              disabled={switching || (!!activeMachine && isTransitioning(activeMachine.powerState))}
              type="button"
            >
              <span className={'power-dot ' + machine.powerState} />
              <span className="machine-name">{machine.displayName}</span>
              <span className="machine-power">{powerLabel(machine.powerState)}</span>
            </button>
          ))}
        </div>

        <div className="topbar-right">
          <span className={'runtime-status ' + runtimeStatus}>{statusLabel(runtimeStatus)}</span>
          <button className="tool-button" onClick={() => void saveCurrentMachine()} disabled={!adapterRef.current || switching || (!!activeMachine && isTransitioning(activeMachine.powerState))} type="button">
            保存
          </button>
          <button className="tool-button secondary" onClick={() => void lockCurrentMachine()} disabled={!adapterRef.current || switching || activeMachine?.powerState !== 'running'} type="button">
            锁定
          </button>
        </div>
      </header>

      <main className="workspace">
        <div className="runtime-container" ref={runtimeContainer}>
          {!activeMachine && <div className="empty-state">请选择一台机器。</div>}
        </div>

        <aside className="floating-panel">
          <div className="panel-grip" />
          <div className="panel-heading">
            <span className="panel-icon">▣</span>
            <span>机器状态</span>
          </div>
          <div className="panel-machine">{activeMachine?.displayName || '—'}</div>
          <div className="panel-row">
            <span>电源</span>
            <strong>{activeMachine ? powerLabel(activeMachine.powerState) : '—'}</strong>
          </div>
          <div className="panel-row">
            <span>Runtime</span>
            <strong>{statusLabel(runtimeStatus)}</strong>
          </div>
          <div className="panel-row">
            <span>已保存版本</span>
            <strong className="revision">{savedRevision || '—'}</strong>
          </div>
          <div className="panel-divider" />
          <div className="panel-footnote">机器切换会先保存当前状态。每台机器使用独立的 Runtime Snapshot。</div>
          {runtimeError && <div className="panel-error">{runtimeError}</div>}
        </aside>
      </main>
    </div>
  );
}
