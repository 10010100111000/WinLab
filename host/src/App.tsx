import { t, hostLang } from './i18n';
import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { LabRecord, MachineRecord } from './types';
import type { MachineKernel } from './engine/machine/MachineKernel';
import { hostPlugins } from './engine/plugins/PluginRegistry';
import { registerBuiltinPlugins } from './engine/plugins/builtinPlugins';
import { UnifiedProvisioner } from './engine/provisioning/UnifiedProvisioner';
import { LabRepository } from './storage/LabRepository';
import { buildLabRecordFromSpec } from './engine/provisioning/LabProvisioner';
import type { WorldConfiguration } from './engine/world/LabWorld';
import { LabServices } from './engine/world/LabServices';
import { IndexedDbPersistenceDriver } from './engine/world/PersistenceQueue';
import {
  evaluateWorldCheckRule,
  type CheckEvaluationResult
} from './engine/validation/LabEvaluator';
import {
  createFreshLabProgress,
  createFreshProgress,
  type LabMode,
  type LabProgressState
} from './labs/labPresentation';
import { LAB_CATALOG, labPresetIdFromUrl, loadLabPreset, resolveLabCatalogEntry } from './labs/presets';
import type { LabPackageSpec } from './labs/schema';
import { LabTitleBar } from './components/lab/LabTitleBar';
import { VmTabs, type MachineMenuAction } from './components/lab/VmTabs';
import { TaskPanel, type TaskPanelView } from './components/lab/TaskPanel';
import { CredentialsModal } from './components/lab/CredentialsModal';
import { ResetModal } from './components/lab/ResetModal';
import { KvmDesktopHost } from './components/kvm/KvmDesktopHost';
import type { DesktopControls } from './kvm/KvmDesktopBridge';
import { ExternalArrowIcon, TopologyIcon } from './components/lab/icons';

const BloodHoundModal = lazy(() => import('./components/bloodhound/BloodHoundModal'));

const PROGRESS_STORAGE_KEY = 'winlab.taskProgress.v1';

// Ensure core builtin plugins are registered once in the unified registry
registerBuiltinPlugins(hostPlugins);

function mapPowerState(state: MachineKernel['powerState']): MachineRecord['powerState'] {
  if (state === 'booting') return 'starting';
  return state;
}

function toMachineRecord(worldId: string, machine: MachineKernel): MachineRecord {
  const powerState = mapPowerState(machine.powerState);
  return {
    id: machine.id,
    labId: worldId,
    displayName: machine.identity.computerName || machine.displayName,
    kind: machine.kind,
    osProfileId: machine.osProfileId,
    osProfileVersion: 'winlab-1',
    hardware: { vcpu: 2, memoryMB: machine.kind === 'linux-host' ? 2048 : 4096 },
    tags: machine.listRoles(),
    revision: 0,
    powerState,
    bootState: powerState === 'running' ? 'ready' : powerState === 'starting' ? 'booting' : 'off',
    ownershipMode: 'canonical',
  };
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
  const entry = useMemo(
    () => resolveLabCatalogEntry(labPresetIdFromUrl(window.location.search)),
    []
  );
  const [spec, setSpec] = useState<LabPackageSpec | null>(null);
  const [loadError, setLoadError] = useState('');
  useEffect(() => {
    let cancelled = false;
    loadLabPreset(entry.id)
      .then(loaded => { if (!cancelled) setSpec(loaded); })
      .catch(error => { if (!cancelled) setLoadError(error instanceof Error ? error.message : String(error)); });
    return () => { cancelled = true; };
  }, [entry.id]);
  if (!spec) {
    return (
      <div style={{ padding: 24, fontFamily: 'system-ui, sans-serif' }}>
        <h1 style={{ fontSize: 18 }}>{entry.title}</h1>
        <p>{loadError || '正在加载实验…'}</p>
      </div>
    );
  }
  return <LabApp spec={spec} />;
}

function LabApp({ spec }: { spec: LabPackageSpec }) {
  const persistenceDriver = useMemo(
    () => new IndexedDbPersistenceDriver<WorldConfiguration>('winlab-world-v1'),
    []
  );
  const repository = useMemo(() => new LabRepository(), []);
  const provisioner = useMemo(() => new UnifiedProvisioner(hostPlugins), []);

  const vmSectionRef = useRef<HTMLElement | null>(null);
  const mainSplitRef = useRef<HTMLElement | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  const [labServices, setLabServices] = useState<LabServices | null>(null);
  const world = labServices?.world;
  const [worldTick, setWorldTick] = useState(0);
  const [activeMachineId, setActiveMachineId] = useState('');
  const [runtimeError, setRuntimeError] = useState('');
  const [resetting, setResetting] = useState(false);
  const [confirmingErrorReset, setConfirmingErrorReset] = useState(false);

  // Lab UI/UX state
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

  const showToast = useCallback((message: string) => {
    setToastMsg(message);
    if (toastTimerRef.current !== null) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => {
      setToastMsg('');
      toastTimerRef.current = null;
    }, 2600);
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
      if (toastTimerRef.current !== null) window.clearTimeout(toastTimerRef.current);
    };
  }, []);

  const openLab = useCallback(async (reset: boolean, cancelled: () => boolean) => {
    const options = {
      persistenceDriver,
      persistenceOptions: {
        onError: (err: unknown) => setRuntimeError(err instanceof Error ? err.message : String(err))
      }
    };
    const next = reset
      ? (await provisioner.provision(spec, options)).world
      : await provisioner.open(spec, options);
    if (cancelled()) return next.dispose();
    const services = new LabServices(next, repository, spec);
    try {
      await services.ensureReady();
    } catch (error) {
      await next.dispose();
      throw error;
    }
    if (cancelled()) return next.dispose();
    setRuntimeError('');
    setLabServices(services);
    setActiveMachineId(next.activeMachineId ?? '');
  }, [spec, persistenceDriver, provisioner, repository]);

  useEffect(() => {
    let cancelled = false;
    void openLab(false, () => cancelled).catch(error => {
      if (!cancelled) setRuntimeError(error instanceof Error ? error.message : String(error));
    });
    return () => { cancelled = true; };
  }, [openLab]);

  useEffect(() => {
    if (!world) return;
    const subscriptions = new Map<string, () => void>();
    const refresh = () => setWorldTick(n => n + 1);
    const subscribeMachine = (machine: MachineKernel) => {
      subscriptions.get(machine.id)?.();
      subscriptions.set(machine.id, machine.events.onAny(topic => {
        if (topic === 'power:changed' || topic === 'identity:changed' || topic === 'roles:changed') refresh();
      }));
    };
    const off = [
      world.on('active-machine:changed', ({ activeMachineId: id }) => setActiveMachineId(id ?? '')),
      world.on('machine:added', ({ machineId }) => {
        subscribeMachine(world.requireMachine(machineId));
        refresh();
      }),
      world.on('machine:removed', ({ machineId }) => {
        subscriptions.get(machineId)?.();
        subscriptions.delete(machineId);
        refresh();
      })
    ];
    for (const machine of world.listMachines()) subscribeMachine(machine);
    setActiveMachineId(world.activeMachineId ?? '');
    refresh();
    return () => {
      for (const unsubscribe of off) unsubscribe();
      for (const unsubscribe of subscriptions.values()) unsubscribe();
    };
  }, [world]);

  const machines: MachineRecord[] = useMemo(() => {
    if (!world) return [];
    void worldTick;
    return world.listMachines().map(m => toMachineRecord(world.id, m));
  }, [world, worldTick]);

  const activeKernel: MachineKernel | null = useMemo(() => {
    if (!world || !activeMachineId) return null;
    void worldTick;
    return world.getMachine(activeMachineId) ?? null;
  }, [world, activeMachineId, worldTick]);

  const activeMachineRecord = machines.find(m => m.id === activeMachineId) ?? null;
  const currentProgress = progress[mode];

  const [bloodHoundLab, setBloodHoundLab] = useState<LabRecord | null>(null);
  useEffect(() => {
    if (!topoOpen || !labServices || !world) return;
    let disposed = false;
    setBloodHoundLab(null);
    const refresh = async () => {
      try {
        const lab = await labServices.repository.getLab(world.id);
        if (!disposed) setBloodHoundLab(lab);
      } catch (error) {
        if (!disposed) setRuntimeError(error instanceof Error ? error.message : String(error));
      }
    };
    void refresh();
    const timer = setInterval(refresh, 1000);
    return () => { disposed = true; clearInterval(timer); };
  }, [topoOpen, labServices, world]);

  const selectMachine = useCallback((machineId: string) => {
    if (!world) return;
    try {
      world.setActiveMachine(machineId);
    } catch (err) {
      setRuntimeError(err instanceof Error ? err.message : String(err));
    }
  }, [world]);

  const handlePowerOn = useCallback(
    async (machineId: string) => {
      if (!world) return;
      try {
        await world.requireMachine(machineId).boot();
      } catch (err) {
        setRuntimeError(err instanceof Error ? err.message : String(err));
      }
    },
    [world]
  );

  const handleMachineAction = useCallback(
    async (machine: MachineRecord, action: MachineMenuAction) => {
      if (!world) return;
      const kernel = world.requireMachine(machine.id);
      try {
        if (action === 'restart') {
          await kernel.reboot();
          showToast(`${machine.displayName} restarted.`);
        } else if (action === 'stop') {
          await kernel.shutdown();
          showToast(`${machine.displayName} shut down.`);
        } else if (action === 'lock') {
          kernel.getVolatile<DesktopControls>('ui.desktopControls')?.lockScreen();
        }
      } catch (err) {
        setRuntimeError(err instanceof Error ? err.message : String(err));
      }
    },
    [world, showToast]
  );

  const handlePrimaryCheck = async () => {
    if (!world || checking) return;
    const task = spec.tasks[currentProgress.idx];
    if (!task) return;

    setChecking(true);
    setCheckResult(null);
    try {
      const lab = await repository.getLab(world.id);
      const result = await evaluateWorldCheckRule(task.check, world, lab);
      setCheckResult(result);
      if (result.passed) {
        setProgress(prev => {
          const branch = prev[mode];
          const done = branch.done.includes(currentProgress.idx)
            ? branch.done
            : [...branch.done, currentProgress.idx];
          const nextIdx =
            currentProgress.idx + 1 < spec.tasks.length
              ? currentProgress.idx + 1
              : currentProgress.idx;
          return {
            ...prev,
            [mode]: { idx: nextIdx, done }
          };
        });
        setHintOpen(false);
        showToast(t('Task verified!'));
        const doneCount = new Set([...currentProgress.done, currentProgress.idx]).size;
        if (doneCount >= spec.tasks.length) setTaskView('complete');
      }
    } catch (err) {
      setCheckResult({
        passed: false,
        items: [{ label: task.title, passed: false, detail: err instanceof Error ? err.message : String(err) }]
      });
    } finally {
      setChecking(false);
    }
  };

  const handleGoToTask = (idx: number) => {
    setCheckResult(null);
    setHintOpen(false);
    setTaskView('task');
    setProgress(prev => ({
      ...prev,
      [mode]: { ...prev[mode], idx }
    }));
    const targetMachine = spec.tasks[idx]?.targetMachine;
    if (targetMachine && world?.getMachine(targetMachine)) {
      void selectMachine(targetMachine);
    }
  };

  const handleSwitchMode = () => {
    setCheckResult(null);
    setHintOpen(false);
    setTaskView('task');
    setMode(prev => (prev === 'guided' ? 'challenge' : 'guided'));
  };

  const handleCopyCredential = (value: string) => {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      void navigator.clipboard.writeText(value).then(
        () => showToast(t('Copied to clipboard.')),
        () => showToast(value)
      );
    } else {
      showToast(value);
    }
  };

  const handleResetConfirm = async () => {
    if (resetting) return;
    setResetOpen(false);
    setResetting(true);
    try {
      await repository.resetLab(buildLabRecordFromSpec(spec));
      await world?.dispose();
      setLabServices(null);
      setActiveMachineId('');
      await LabServices.clearVaultsForLab(spec.id, labServices);
      await openLab(true, () => false);
      setCheckResult(null);
      setMode('guided');
      setTaskView('task');
      setHintOpen(false);
      setProgress(createFreshLabProgress());
      showToast(t('Lab reset to baseline.'));
    } catch (error) {
      setRuntimeError(error instanceof Error ? error.message : String(error));
      showToast(t('Lab reset failed. ') + (error instanceof Error ? error.message : String(error)));
    } finally {
      setResetting(false);
    }
  };

  const handleToggleFullscreen = () => {
    const target = vmSectionRef.current;
    if (!target) return;
    if (document.fullscreenElement) {
      void document.exitFullscreen();
    } else {
      void target.requestFullscreen();
    }
  };

  const handleDividerPointerDown = (event: React.PointerEvent<HTMLDivElement>) => {
    event.currentTarget.setPointerCapture(event.pointerId);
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

  if (!world) {
    return (
      <div className="loading-screen">
        <div className="loading-mark">AD</div>
        {runtimeError && !resetting && !confirmingErrorReset && (
          <button type="button" onClick={() => setConfirmingErrorReset(true)}>{t('Reset lab')}</button>
        )}
        {runtimeError && !resetting && confirmingErrorReset && (
          <>
            <span>{hostLang() === 'zh' ? '清除当前实验进度并重新开始？' : 'Clear current lab progress and start over?'}</span>
            <button type="button" onClick={() => { setConfirmingErrorReset(false); void handleResetConfirm(); }}>
              {hostLang() === 'zh' ? '确认重置' : 'Confirm reset'}
            </button>
            <button type="button" onClick={() => setConfirmingErrorReset(false)}>
              {hostLang() === 'zh' ? '取消' : 'Cancel'}
            </button>
          </>
        )}
        <div>{runtimeError || (hostLang() === 'zh' ? '正在准备单运行时实验环境…' : 'Preparing single-runtime lab…')}</div>
      </div>
    );
  }

  const activeIndex = machines.findIndex(m => m.id === activeMachineId);

  // Every preset credential for the lab (a machine can have several:
  // Lab 02 lists labadmin plus ordinary alice/bob), with a fallback row
  // only for machines the preset gives no credential for.
  const dynamicCredentials = [
    ...spec.credentials,
    ...machines
      .filter(machine => !spec.credentials.some(
        c => c.machine.toLowerCase() === machine.displayName.toLowerCase()
      ))
      .map(machine => ({
        machine: machine.displayName,
        username: 'Administrator',
        password: 'Set on first boot'
      }))
  ];

  // Unused import guard for createFreshProgress kept cleanly removed if not needed
  void createFreshProgress;

  return (
    <div
      className={`app-shell${panelCollapsed ? ' panel-collapsed' : ''}${draggingDivider ? ' dragging-divider' : ''}`}
    >
      <div className="topbar-placeholder">
        <span className="brand-name">{world.name}</span>
      </div>

      <LabTitleBar
        title={spec.title}
        labs={LAB_CATALOG.map(entry => ({ id: entry.id, title: entry.title }))}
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

      <main className="main" ref={mainSplitRef}>
        <section className="vm-section" ref={vmSectionRef} aria-label={t('Lab machines')}>
          <VmTabs
            machines={machines}
            activeMachineId={activeMachineId}
            canLockActive={activeKernel?.powerState === 'running'}
            onSelectMachine={machineId => void selectMachine(machineId)}
            onMachineAction={(machine, action) => void handleMachineAction(machine, action)}
            onSendCtrlAltDel={() => activeKernel?.getVolatile<DesktopControls>('ui.desktopControls')?.sendCtrlAltDel()}
            onToggleFullscreen={handleToggleFullscreen}
          />

          <div className="vm-display" onContextMenu={e => e.preventDefault()}>
            {labServices && !resetting ? (
              <KvmDesktopHost
                world={world}
                registry={hostPlugins}
                labServices={labServices}
                credentials={spec.credentials}
                activeMachine={activeKernel}
                onPowerOn={id => void handlePowerOn(id)}
                onError={setRuntimeError}
              />
            ) : (
              <div className="loading-screen">{resetting ? '正在重置实验…' : '正在初始化机器…'}</div>
            )}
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
              <span>{activeMachineRecord?.displayName || '—'}</span>
              <span>·</span>
              <span>
                VM {activeIndex >= 0 ? activeIndex + 1 : 0} of {machines.length}
              </span>
              <span className={`runtime-status ${activeKernel?.powerState === 'running' ? 'ready' : 'unmounted'}`}>
                {activeKernel?.powerState === 'running'
                  ? hostLang() === 'zh' ? 'KVM 同空间直连' : 'KVM Direct'
                  : activeKernel?.powerState || 'stopped'}
              </span>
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
          introHtml={spec.introHtml}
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

      {topoOpen && bloodHoundLab && labServices && world && (
        <Suspense
          fallback={
            <div className="topo-overlay">
              <div className="loading-screen">{t('Loading BloodHound Graph…')}</div>
            </div>
          }
        >
          <BloodHoundModal
            open={topoOpen}
            lab={bloodHoundLab}
            machines={machines}
            activeMachineId={activeMachineId}
            lsassSessions={labServices.lsassSessionEngine.listSessions(world.id)}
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
