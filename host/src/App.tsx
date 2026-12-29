import { t, hostLang } from './i18n';
import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { LabRepository } from './storage/LabRepository';
import { WinLabRuntimeAdapter, type RuntimeAdapterStatus } from './runtime/WinLabRuntimeAdapter';
import { createLabEngineBundle } from './runtime/LabEngineBundle';
import {
  getMachineRecord,
  getMachineRecords,
  type LabRecord,
  type MachineRecord,
  type MachineRuntimeState
} from './types';
import type { RuntimeLifecycleEvent, RuntimeProviderSnapshot } from './runtime/protocol';
import { applyMachineLifecycle } from './runtime/MachineLifecycle';
import {
  createFreshLabProgress,
  createFreshProgress,
  type LabMode,
  type LabProgressState
} from './labs/labPresentation';
import { LAB_PRESETS, labPresetIdFromUrl, resolveLabPreset } from './labs/presets';
import {
  evaluateCheckRule,
  type CheckEvaluationResult
} from './engine/validation/LabEvaluator';
import { resetLabToSpecBaseline } from './engine/provisioning/LabProvisioner';
import { hostPlugins } from './engine/plugins/PluginRegistry';
import { LsassSessionEngine } from './engine/security/LsassSessionEngine';
import { LabTitleBar } from './components/lab/LabTitleBar';
import { VmTabs, type MachineMenuAction } from './components/lab/VmTabs';
import { TaskPanel, type TaskPanelView } from './components/lab/TaskPanel';
import { CredentialsModal } from './components/lab/CredentialsModal';
import { ResetModal } from './components/lab/ResetModal';
import { ExternalArrowIcon, TopologyIcon } from './components/lab/icons';

const BloodHoundModal = lazy(() => import('./components/bloodhound/BloodHoundModal'));

const RUNTIME_URL = new URL(import.meta.env.VITE_WINLAB_RUNTIME_URL || 'http://localhost:4173/index.html', window.location.href).href;
const PROGRESS_STORAGE_KEY = 'winlab.taskProgress.v1';

function isTransitioning(state: MachineRecord['powerState']): boolean {
  return state === 'starting' || state === 'stopping';
}

function statusLabel(status: RuntimeAdapterStatus | 'loading' | 'switching'): string {
  const zh: Record<string, string> = {
    loading: '载入实验', mounting: '启动 Runtime', 'awaiting-init': '等待初始化',
    ready: '已连接', dirty: '有未保存更改', flushing: '正在保存',
    failed: 'Runtime 错误', unmounted: '未挂载', switching: '正在切换'
  };
  const en: Record<string, string> = {
    loading: 'Loading lab', mounting: 'Starting runtime', 'awaiting-init': 'Awaiting init',
    ready: 'Connected', dirty: 'Unsaved changes', flushing: 'Saving',
    failed: 'Runtime error', unmounted: 'Unmounted', switching: 'Switching'
  };
  const labels = hostLang() === 'zh' ? zh : en;
  return labels[status] || status;
}

function loadSavedProgress(labId: string): LabProgressState {
  try {
    const raw = localStorage.getItem(`${PROGRESS_STORAGE_KEY}:${labId}`);
    if (!raw) return createFreshLabProgress();
    const parsed = JSON.parse(raw) as Partial<LabProgressState>;
    return {
      guided: {
        idx: typeof parsed.guided?.idx === 'number' ? parsed.guided.idx : 0,
        done: Array.isArray(parsed.guided?.done) ? parsed.guided.done : []
      },
      challenge: {
        idx: typeof parsed.challenge?.idx === 'number' ? parsed.challenge.idx : 0,
        done: Array.isArray(parsed.challenge?.done) ? parsed.challenge.done : []
      }
    };
  } catch {
    return createFreshLabProgress();
  }
}

export default function App() {
  const repository = useMemo(() => new LabRepository(), []);
  const lsassSessionEngine = useMemo(() => new LsassSessionEngine(), []);
  const engineBundle = useMemo(
    () => createLabEngineBundle(repository, lsassSessionEngine),
    [repository, lsassSessionEngine]
  );
  const runtimeContainer = useRef<HTMLDivElement | null>(null);
  const vmSectionRef = useRef<HTMLElement | null>(null);
  const mainSplitRef = useRef<HTMLElement | null>(null);
  const adapterRef = useRef<WinLabRuntimeAdapter | null>(null);
  const runtimePoolRef = useRef<Map<string, {
    adapter: WinLabRuntimeAdapter;
    hostEl: HTMLDivElement;
    status: RuntimeAdapterStatus;
    savedRevision: number;
  }>>(new Map());
  const activeMachineIdRef = useRef('');
  const machineTransitionRef = useRef(false);
  const checkTimerRef = useRef<number | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  // Lab selection: ?lab=<id> picks a preset from the registry;
  // missing/unknown ids fall back to the default first-domain lab.
  const spec = useMemo(
    () => resolveLabPreset(labPresetIdFromUrl(window.location.search)),
    []
  );

  const [lab, setLab] = useState<LabRecord | null>(null);
  const [activeMachineId, setActiveMachineId] = useState('');
  const [runtimeStatus, setRuntimeStatus] = useState<RuntimeAdapterStatus | 'loading' | 'switching'>('loading');
  const [runtimeError, setRuntimeError] = useState('');
  const [savedRevision, setSavedRevision] = useState(0);
  const [switching, setSwitching] = useState(false);
  const [resetGeneration, setResetGeneration] = useState(0);

  // Ported Lab UI/UX state
  const [mode, setMode] = useState<LabMode>('guided');
  const [taskView, setTaskView] = useState<TaskPanelView>('task');
  const [hintOpen, setHintOpen] = useState(false);
  const [checking, setChecking] = useState(false);
  const [checkResult, setCheckResult] = useState<CheckEvaluationResult | null>(null);
  const [panelCollapsed, setPanelCollapsed] = useState(false);
  const [draggingDivider, setDraggingDivider] = useState(false);
  const [credOpen, setCredOpen] = useState(false);
  const [resetOpen, setResetOpen] = useState(false);
  const [topoOpen, setTopoOpen] = useState(false);
  const [toastMsg, setToastMsg] = useState('');
  const [progress, setProgress] = useState<LabProgressState>(() => loadSavedProgress(spec.id));

  const machines = useMemo(() => (lab ? getMachineRecords(lab) : []), [lab]);
  const activeMachine = lab ? getMachineRecord(lab, activeMachineId) : null;
  const currentProgress = progress[mode];

  const showToast = useCallback((message: string) => {
    setToastMsg(message);
    if (toastTimerRef.current !== null) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => {
      setToastMsg('');
      toastTimerRef.current = null;
    }, 2600);
  }, []);

  const cancelCheck = useCallback(() => {
    if (checkTimerRef.current !== null) {
      window.clearTimeout(checkTimerRef.current);
      checkTimerRef.current = null;
    }
    setChecking(false);
  }, []);

  useEffect(() => {
    document.title = spec.title;
  }, [spec.title]);

  useEffect(() => {
    try {
      localStorage.setItem(`${PROGRESS_STORAGE_KEY}:${spec.id}`, JSON.stringify(progress));
    } catch {
      // Ignore storage quota errors
    }
  }, [spec.id, progress]);

  // Escape closes modals / topology overlay
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return;
      if (topoOpen) {
        setTopoOpen(false);
        return;
      }
      if (credOpen) setCredOpen(false);
      if (resetOpen) setResetOpen(false);
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [topoOpen, credOpen, resetOpen]);

  useEffect(() => {
    return () => {
      if (checkTimerRef.current !== null) window.clearTimeout(checkTimerRef.current);
      if (toastTimerRef.current !== null) window.clearTimeout(toastTimerRef.current);
    };
  }, []);

  // Load or initialize LabRecord
  useEffect(() => {
    let cancelled = false;
    // Each preset owns its LabRecord (metadata.id === spec.id), so labs
    // never share machines or directory state. The legacy default lab
    // keeps its migration path; other presets load or provision fresh.
    const loadRecord = spec.id === 'ad-lab-default'
      ? repository.loadOrCreateDefault()
      : repository.getLab(spec.id).catch(() => resetLabToSpecBaseline(spec, repository));
    loadRecord
      .then(async record => {
        if (cancelled) return;
        machineTransitionRef.current = false;
        const recoveredMachines = { ...record.runtimeState.machines };
        let didRecover = false;
        for (const [machineId, runtime] of Object.entries(recoveredMachines)) {
          if (isTransitioning(runtime.powerState) || runtime.powerState === 'error') {
            recoveredMachines[machineId] = {
              ...runtime,
              powerState: 'stopped',
              bootState: 'off',
              revision: runtime.revision + 1
            } as MachineRuntimeState;
            didRecover = true;
          }
        }
        const recovered: LabRecord = didRecover
          ? {
              ...record,
              runtimeState: { ...record.runtimeState, machines: recoveredMachines },
              metadata: { ...record.metadata, runtimeRevision: record.metadata.runtimeRevision + 1 }
            }
          : record;
        if (didRecover) await repository.saveLab(recovered);
        setLab(recovered);
        setActiveMachineId(getMachineRecords(recovered)[0]?.id || '');
      })
      .catch(error => {
        if (!cancelled) {
          setRuntimeStatus('failed');
          setRuntimeError(error instanceof Error ? error.message : String(error));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [repository]);

  const updateMachinePower = useCallback(
    (machineId: string, event: RuntimeLifecycleEvent) => {
      machineTransitionRef.current = isTransitioning(event.machinePowerState);
      const labId = lab?.metadata.id;
      if (!labId) return;

      void repository
        .mutateLab(labId, current => {
          const changed = applyMachineLifecycle(current, machineId, event);
          return { value: current, changed };
        })
        .then(updated => {
          setLab(updated);
          setRuntimeError('');
        })
        .catch(error => {
          setRuntimeError(error instanceof Error ? error.message : String(error));
        });
    },
    [repository, lab?.metadata.id]
  );

  const markMachineError = useCallback(
    (machineId: string, error: Error) => {
      machineTransitionRef.current = false;
      setRuntimeError(error.message);
      const labId = lab?.metadata.id;
      if (!labId) return;

      void repository
        .mutateLab(labId, current => {
          const changed = applyMachineLifecycle(current, machineId, { machinePowerState: 'error', bootState: 'failed' });
          return { value: current, changed };
        })
        .then(setLab)
        .catch(saveError => {
          setRuntimeError(saveError instanceof Error ? saveError.message : String(saveError));
        });
    },
    [repository, lab?.metadata.id]
  );

  useEffect(() => {
    activeMachineIdRef.current = activeMachineId;
  }, [activeMachineId]);

  // Teardown all pooled runtimes on unmount
  useEffect(() => {
    return () => {
      const pool = runtimePoolRef.current;
      for (const entry of pool.values()) {
        void entry.adapter.unmount({ force: true }).catch(() => {});
        entry.hostEl.remove();
      }
      pool.clear();
      adapterRef.current = null;
    };
  }, []);

  // Keep-Alive Pool: mount active machine on first visit, reuse on subsequent switches
  useEffect(() => {
    if (!lab || !activeMachine || !runtimeContainer.current) return;
    const pool = runtimePoolRef.current;

    // Toggle visibility of all pooled machine containers
    for (const [id, entry] of pool.entries()) {
      entry.hostEl.style.display = id === activeMachine.id ? 'block' : 'none';
    }

    const existing = pool.get(activeMachine.id);
    if (existing) {
      adapterRef.current = existing.adapter;
      setRuntimeStatus(existing.status);
      setSavedRevision(existing.savedRevision);
      setRuntimeError('');
      return;
    }

    let cancelled = false;
    setRuntimeError('');
    setSavedRevision(0);
    setRuntimeStatus('mounting');

    const hostEl = document.createElement('div');
    hostEl.style.cssText = 'width:100%;height:100%;display:block';
    runtimeContainer.current.appendChild(hostEl);

    const machineId = activeMachine.id;
    // Pooled adapters outlive this effect run: switching machines cleans the
    // effect up, so callbacks must not capture `cancelled` or the status bar
    // freezes on whatever it showed at switch-back (e.g. stuck "dirty").
    const adapter = new WinLabRuntimeAdapter(RUNTIME_URL, repository, {
      onStatus: status => {
        const entry = pool.get(machineId);
        if (entry) entry.status = status;
        if (activeMachineIdRef.current === machineId) setRuntimeStatus(status);
      },
      onLifecycle: event => updateMachinePower(machineId, event),
      onSnapshot: (snapshot: RuntimeProviderSnapshot) => {
        const entry = pool.get(machineId);
        if (entry) entry.savedRevision = snapshot.revision;
        if (activeMachineIdRef.current === machineId) setSavedRevision(snapshot.revision);
      },
      onError: error => {
        markMachineError(machineId, error);
      }
    }, lsassSessionEngine, engineBundle);

    const poolEntry = { adapter, hostEl, status: 'mounting' as RuntimeAdapterStatus, savedRevision: 0 };
    pool.set(machineId, poolEntry);
    adapterRef.current = adapter;

    void (async () => {
      try {
        const snapshot = await repository.getSnapshot(lab.metadata.id, machineId);
        if (cancelled || !runtimeContainer.current) return;

        const startupMode =
          activeMachine.powerState === 'running'
            ? 'locked'
            : snapshot
              ? 'powered-off'
              : 'first-boot';

        await hostPlugins.loadCapabilities(spec.capabilities);
        if (cancelled || !runtimeContainer.current) return;

        const machineProvisionSteps = !snapshot
          ? spec.setup.steps
              .filter(step => step.machineId === machineId)
              .map(step => ({ action: step.action, ...step.parameters }))
          : undefined;
        const machineSpec = spec.topology.machines.find(m => m.id === machineId);
        const allowAutoLogon = machineSpec?.autoLogon !== false;
        const presetCred = allowAutoLogon
          ? spec.credentials.find(c => c.machine.toLowerCase() === activeMachine.displayName.toLowerCase())
          : undefined;

        await adapter.mount(hostEl, {
          labId: lab.metadata.id,
          machine: activeMachine,
          startupMode,
          providerSnapshot: snapshot,
          provisionSteps: machineProvisionSteps,
          labCapabilities: spec.capabilities,
          autoLogon: presetCred ? { username: presetCred.username, password: presetCred.password } : undefined,
          locale: hostLang()
        });
      } catch (error) {
        if (!cancelled) {
          poolEntry.status = 'failed';
          if (activeMachineIdRef.current === machineId) {
            setRuntimeStatus('failed');
            setRuntimeError(error instanceof Error ? error.message : String(error));
          }
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [lab?.metadata.id, activeMachineId, resetGeneration, repository, engineBundle, lsassSessionEngine, updateMachinePower, markMachineError]);

  const selectMachine = async (machineId: string) => {
    if (!lab || machineId === activeMachineId || switching || machineTransitionRef.current) return;
    const currentMachine = getMachineRecord(lab, activeMachineId);
    if (currentMachine && isTransitioning(currentMachine.powerState)) return;
    setSwitching(true);
    setRuntimeError('');

    // Flush outgoing machine in the background if dirty, without blocking tab switch
    const currentAdapter = adapterRef.current;
    if (currentAdapter && currentAdapter.currentStatus === 'dirty') {
      void currentAdapter.flush().catch(() => {});
    }

    setActiveMachineId(machineId);
    setSwitching(false);
  };

  const handleMachineAction = async (machine: MachineRecord, action: MachineMenuAction) => {
    if (action === 'save') {
      if (!adapterRef.current || machine.id !== activeMachineId) return;
      setRuntimeError('');
      try {
        await adapterRef.current.flush();
        showToast(hostLang() === 'zh' ? `已为 ${machine.displayName} 创建快照。` : `Saved snapshot for ${machine.displayName}.`);
      } catch (error) {
        setRuntimeError(error instanceof Error ? error.message : String(error));
      }
      return;
    }

    if (action === 'lock') {
      if (!adapterRef.current || machine.id !== activeMachineId) return;
      try {
        await adapterRef.current.lock();
        showToast(hostLang() === 'zh' ? `${machine.displayName} 已锁屏。` : `${machine.displayName} locked.`);
      } catch (error) {
        setRuntimeError(error instanceof Error ? error.message : String(error));
      }
      return;
    }

    if (action === 'restart') {
      if (!adapterRef.current || machine.id !== activeMachineId) {
        showToast(hostLang() === 'zh' ? `先切换到 ${machine.displayName} 才能重启它。` : `Switch to ${machine.displayName} first to restart it.`);
        return;
      }
      try {
        await adapterRef.current.restart();
        showToast(hostLang() === 'zh' ? `正在重启 ${machine.displayName}…` : `Restarting ${machine.displayName}…`);
      } catch (error) {
        setRuntimeError(error instanceof Error ? error.message : String(error));
      }
      return;
    }

    if (action === 'stop') {
      if (!adapterRef.current || machine.id !== activeMachineId) {
        showToast(hostLang() === 'zh' ? `先切换到 ${machine.displayName} 才能停止它。` : `Switch to ${machine.displayName} first to stop it.`);
        return;
      }
      try {
        await adapterRef.current.shutdown();
        showToast(hostLang() === 'zh' ? `正在关闭 ${machine.displayName}…` : `Shutting down ${machine.displayName}…`);
      } catch (error) {
        setRuntimeError(error instanceof Error ? error.message : String(error));
      }
      return;
    }

    showToast(hostLang() === 'zh' ? `${machine.displayName} 的操作已就绪。` : `${action} on ${machine.displayName} is ready.`);
  };

  const handleSendCtrlAltDel = async () => {
    if (!activeMachine) return;
    if (adapterRef.current && activeMachine.powerState === 'running') {
      try {
        await adapterRef.current.sendCtrlAltDel();
        showToast(hostLang() === 'zh' ? `已向 ${activeMachine.displayName} 发送 Ctrl+Alt+Del。` : `Ctrl+Alt+Del sent to ${activeMachine.displayName}.`);
        return;
      } catch {
        // Fall through to toast
      }
    }
    showToast(hostLang() === 'zh' ? `已向 ${activeMachine.displayName} 发送 Ctrl+Alt+Del。` : `Ctrl+Alt+Del sent to ${activeMachine.displayName}.`);
  };

  const handleToggleFullscreen = () => {
    if (document.fullscreenElement) {
      void document.exitFullscreen();
      return;
    }
    const el = vmSectionRef.current;
    if (el?.requestFullscreen) {
      void el.requestFullscreen().catch(() => showToast("Fullscreen isn't available here."));
    } else {
      showToast(t("Fullscreen isn't available here."));
    }
  };

  const handleCopyCredential = (value: string) => {
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(value).then(
        () => showToast(hostLang() === 'zh' ? `已复制：${value}` : `Copied: ${value}`),
        () => showToast(hostLang() === 'zh' ? `已复制：${value}` : `Copied: ${value}`)
      );
    } else {
      showToast(hostLang() === 'zh' ? `已复制：${value}` : `Copied: ${value}`);
    }
  };

  // TaskPanel actions
  const handleGoToTask = (idx: number) => {
    cancelCheck();
    setCheckResult(null);
    setProgress(prev => ({
      ...prev,
      [mode]: { ...prev[mode], idx }
    }));
    setTaskView('task');
    setHintOpen(false);
  };

  const handlePrimaryCheck = async () => {
    if (checking || !lab) return;
    const task = spec.tasks[currentProgress.idx];
    if (!task) return;

    setChecking(true);
    setCheckResult(null);

    try {
      const latestLab = (await repository.getLab(lab.metadata.id)) ?? lab;
      const result = await evaluateCheckRule(task.check, {
        capabilities: spec.capabilities,
        lab: latestLab,
        inspectMachine: async machineId => {
          if (machineId === activeMachineId && adapterRef.current) {
            return adapterRef.current.inspect();
          }
          return null;
        },
        getStoredSnapshot: async machineId => repository.getSnapshot(latestLab.metadata.id, machineId)
      });

      setChecking(false);
      if (!result.passed) {
        setCheckResult(result);
        return;
      }

      setCheckResult(null);
      setHintOpen(false);
      setProgress(prev => {
        const current = prev[mode];
        const done = current.done.includes(current.idx)
          ? current.done
          : [...current.done, current.idx];
        const isLast = current.idx >= spec.tasks.length - 1;
        if (isLast) {
          setTaskView('complete');
          return { ...prev, [mode]: { ...current, done } };
        }
        setTaskView('task');
        return { ...prev, [mode]: { idx: current.idx + 1, done } };
      });
    } catch (error) {
      setChecking(false);
      setCheckResult({
        passed: false,
        items: [
          {
            label: 'Verification failed',
            passed: false,
            detail: error instanceof Error ? error.message : String(error)
          }
        ]
      });
    }
  };

  const handleSwitchMode = () => {
    cancelCheck();
    setCheckResult(null);
    setHintOpen(false);
    setTaskView('task');
    if (mode === 'guided') {
      setMode('challenge');
      setProgress(prev => ({ ...prev, challenge: createFreshProgress() }));
    } else {
      setMode('guided');
    }
  };

  const handleResetConfirm = async () => {
    setResetOpen(false);
    cancelCheck();

    try {
      const pool = runtimePoolRef.current;
      await Promise.allSettled(
        [...pool.values()].map(async entry => {
          await entry.adapter.unmount({ force: true });
          entry.hostEl.remove();
        })
      );
      pool.clear();
      adapterRef.current = null;
      const freshLab = await resetLabToSpecBaseline(spec, repository);
      lsassSessionEngine.clearLab(spec.id);
      setCheckResult(null);
      setMode('guided');
      setTaskView('task');
      setHintOpen(false);
      setProgress(createFreshLabProgress());
      setLab(freshLab);
      setActiveMachineId(getMachineRecords(freshLab)[0]?.id || '');
      setResetGeneration(g => g + 1);
      showToast(t('Lab reset to baseline.'));
    } catch (error) {
      if (!adapterRef.current) setResetGeneration(g => g + 1);
      showToast(t('Lab reset failed. ') + (error instanceof Error ? error.message : String(error)));
    }
  };

  // Divider pointer drag
  const handleDividerPointerDown = (event: React.PointerEvent<HTMLDivElement>) => {
    const divider = event.currentTarget;
    divider.setPointerCapture(event.pointerId);
    setDraggingDivider(true);
    event.preventDefault();
  };

  const handleDividerPointerMove = (event: React.PointerEvent<HTMLDivElement>) => {
    if (!draggingDivider || !mainSplitRef.current) return;
    const rect = mainSplitRef.current.getBoundingClientRect();
    const pct = Math.max(38, Math.min(84, ((event.clientX - rect.left) / rect.width) * 100));
    document.documentElement.style.setProperty('--vm-width', `${pct}%`);
  };

  const handleDividerPointerUp = () => {
    if (draggingDivider) setDraggingDivider(false);
  };

  if (!lab) {
    return (
      <div className="loading-screen">
        <div className="loading-mark">AD</div>
        <div>{runtimeError || (hostLang() === 'zh' ? '正在准备实验环境…' : 'Preparing the lab environment…')}</div>
      </div>
    );
  }

  const activeIndex = machines.findIndex(m => m.id === activeMachineId);
  const disableMachineSwitch =
    switching || (!!activeMachine && isTransitioning(activeMachine.powerState));

  const dynamicCredentials = machines.map(machine => {
    const preset = spec.credentials.find(
      c => c.machine.toLowerCase() === machine.displayName.toLowerCase()
    );
    return (
      preset ?? {
        machine: machine.displayName,
        username: 'Administrator',
        password: 'Set on first boot'
      }
    );
  });

  return (
    <div
      className={`app-shell${panelCollapsed ? ' panel-collapsed' : ''}${draggingDivider ? ' dragging-divider' : ''}`}
    >
      {/* TopBarPlaceholder — preserves .brand-name for global nav later */}
      <div className="topbar-placeholder">
        <span className="brand-name">{lab.metadata.name}</span>
      </div>

      {/* LabTitleBar */}
      <LabTitleBar
        title={spec.title}
        labs={LAB_PRESETS.map(preset => ({ id: preset.id, title: preset.title }))}
        currentLabId={spec.id}
        onSelectLab={labId => {
          if (labId === spec.id) return;
          const url = new URL(window.location.href);
          url.searchParams.set('lab', labId);
          window.location.assign(url.toString());
        }}
        onOpenCredentials={() => setCredOpen(true)}
        onOpenReset={() => setResetOpen(true)}
      />

      {/* Main split: (VmTabs + VmDisplay) | divider | TaskPanel */}
      <main className="main" ref={mainSplitRef}>
        <section className="vm-section" ref={vmSectionRef} aria-label={t('Lab machines')}>
          <VmTabs
            machines={machines}
            activeMachineId={activeMachineId}
            disabled={disableMachineSwitch}
            canSaveActive={!!adapterRef.current && !disableMachineSwitch}
            canLockActive={!!adapterRef.current && !switching && activeMachine?.powerState === 'running'}
            onSelectMachine={machineId => void selectMachine(machineId)}
            onMachineAction={(machine, action) => void handleMachineAction(machine, action)}
            onSendCtrlAltDel={() => void handleSendCtrlAltDel()}
            onToggleFullscreen={handleToggleFullscreen}
          />

          <div className="vm-display">
            <div className="runtime-container" ref={runtimeContainer}>
              {!activeMachine && <div className="loading-screen">请选择一台机器。</div>}
            </div>
            {runtimeError && (
              <div className="runtime-error-banner" role="alert">
                <span>{runtimeError}</span>
                <button type="button" className="btn-ghost" onClick={() => setRuntimeError('')}>
                  Dismiss
                </button>
              </div>
            )}
          </div>

          <div className="vm-status">
            <div className="vm-status-meta">
              <span>{activeMachine?.displayName || '—'}</span>
              <span>·</span>
              <span>
                VM {activeIndex >= 0 ? activeIndex + 1 : 0} of {machines.length}
              </span>
              <span className={`runtime-status ${runtimeStatus}`}>
                {statusLabel(runtimeStatus)}
              </span>
              {savedRevision > 0 && <span>rev {savedRevision}</span>}
            </div>

            <button
              className="topo-btn"
              type="button"
              aria-haspopup="dialog"
              onClick={() => setTopoOpen(true)}
            >
              <TopologyIcon />
              {t('AD Topology')}
              <ExternalArrowIcon />
            </button>
          </div>
        </section>

        <div
          className={`divider${draggingDivider ? ' dragging' : ''}`}
          role="separator"
          aria-orientation="vertical"
          aria-label={t('Resize panels')}
          onPointerDown={handleDividerPointerDown}
          onPointerMove={handleDividerPointerMove}
          onPointerUp={handleDividerPointerUp}
          onPointerCancel={handleDividerPointerUp}
        />

        <TaskPanel
          tasks={spec.tasks}
          mode={mode}
          progress={currentProgress}
          view={taskView}
          hintOpen={hintOpen}
          checking={checking}
          checkResult={checkResult}
          collapsed={panelCollapsed}
          onSetCollapsed={setPanelCollapsed}
          onGoToTask={handleGoToTask}
          onSetView={view => {
            setCheckResult(null);
            setTaskView(view);
          }}
          onPrimaryCheck={() => void handlePrimaryCheck()}
          onToggleHint={() => {
            setTaskView('task');
            setHintOpen(open => !open);
          }}
          onSwitchMode={handleSwitchMode}
          onRunAgain={() => void handleResetConfirm()}
        />
      </main>

      {topoOpen && (
        <Suspense
          fallback={
            <div className="topo-overlay">
              <div className="loading-screen">{t('Loading BloodHound Graph…')}</div>
            </div>
          }
        >
          <BloodHoundModal
            open={topoOpen}
            lab={lab}
            machines={machines}
            activeMachineId={activeMachineId}
            lsassSessions={lsassSessionEngine.listSessions(lab.metadata.id)}
            onClose={() => setTopoOpen(false)}
            onSelectMachine={machineId => void selectMachine(machineId)}
          />
        </Suspense>
      )}

      <CredentialsModal
        open={credOpen}
        credentials={dynamicCredentials}
        onClose={() => setCredOpen(false)}
        onCopy={handleCopyCredential}
      />

      <ResetModal
        open={resetOpen}
        onCancel={() => setResetOpen(false)}
        onConfirm={() => void handleResetConfirm()}
      />

      <div className={`toast${toastMsg ? ' show' : ''}`} role="status">
        {toastMsg}
      </div>
    </div>
  );
}
