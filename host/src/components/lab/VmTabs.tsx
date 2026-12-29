import { t } from '../../i18n';
import { useEffect, useRef, useState } from 'react';
import type { MachineRecord } from '../../types';
import { ChevronDownIcon, FullscreenIcon, KeyboardIcon } from './icons';

export type MachineMenuAction = 'save' | 'lock' | 'restart' | 'clipboard' | 'stop';

interface VmTabsProps {
  machines: MachineRecord[];
  activeMachineId: string;
  disabled: boolean;
  canSaveActive: boolean;
  canLockActive: boolean;
  onSelectMachine: (machineId: string) => void;
  onMachineAction: (machine: MachineRecord, action: MachineMenuAction) => void;
  onSendCtrlAltDel: () => void;
  onToggleFullscreen: () => void;
}

function powerStateText(state: MachineRecord['powerState']): string {
  switch (state) {
    case 'running':
      return t('running');
    case 'starting':
      return t('starting');
    case 'stopping':
      return t('stopping');
    case 'error':
      return t('error');
    case 'stopped':
    default:
      return t('stopped');
  }
}

export function VmTabs({
  machines,
  activeMachineId,
  disabled,
  canSaveActive,
  canLockActive,
  onSelectMachine,
  onMachineAction,
  onSendCtrlAltDel,
  onToggleFullscreen
}: VmTabsProps) {
  const toolbarRef = useRef<HTMLDivElement | null>(null);
  const [menuState, setMenuState] = useState<{ machineId: string; left: number } | null>(null);

  const menuMachine = menuState ? machines.find(m => m.id === menuState.machineId) ?? null : null;
  const compactTabs = machines.length >= 4;

  useEffect(() => {
    if (!menuState) return;
    const handlePointerDown = (event: MouseEvent) => {
      if (toolbarRef.current && !toolbarRef.current.contains(event.target as Node)) {
        setMenuState(null);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setMenuState(null);
    };
    const handleResize = () => setMenuState(null);
    document.addEventListener('click', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    window.addEventListener('resize', handleResize);
    return () => {
      document.removeEventListener('click', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
      window.removeEventListener('resize', handleResize);
    };
  }, [menuState]);

  const toggleMenu = (machine: MachineRecord, tabEl: HTMLElement) => {
    if (menuState?.machineId === machine.id) {
      setMenuState(null);
      return;
    }
    const toolbar = toolbarRef.current;
    if (!toolbar) return;
    const toolbarRect = toolbar.getBoundingClientRect();
    const tabRect = tabEl.getBoundingClientRect();
    const menuWidth = 210;
    const maxLeft = Math.max(8, toolbarRect.width - menuWidth - 8);
    let left = tabRect.left - toolbarRect.left;
    if (left > maxLeft) left = tabRect.right - toolbarRect.left - menuWidth;
    setMenuState({
      machineId: machine.id,
      left: Math.max(8, Math.min(left, maxLeft))
    });
  };

  return (
    <div className="vm-toolbar" ref={toolbarRef}>
      <div className="machine-tabs" role="tablist" aria-label={t('Machines')}>
        {machines.map(machine => {
          const isActive = machine.id === activeMachineId;
          return (
            <button
              key={machine.id}
              type="button"
              role="tab"
              aria-selected={isActive}
              className={`machine-tab${isActive ? ' active' : ''}${compactTabs ? ' compact' : ''}`}
              disabled={disabled}
              onClick={() => {
                setMenuState(null);
                onSelectMachine(machine.id);
              }}
            >
              <span className={`run-dot ${machine.powerState}`} aria-hidden="true" />
              <span className="m-name">{machine.displayName}</span>
              <span className="m-state">{powerStateText(machine.powerState)}</span>
              <span
                className="chev"
                role="button"
                tabIndex={-1}
                aria-label={`Machine actions for ${machine.displayName}`}
                onClick={event => {
                  event.stopPropagation();
                  const tabBtn = event.currentTarget.closest('.machine-tab') as HTMLElement | null;
                  if (tabBtn) toggleMenu(machine, tabBtn);
                }}
              >
                <ChevronDownIcon />
              </span>
            </button>
          );
        })}
      </div>

      <div className="vm-controls">
        <button
          className="vm-ctl-btn"
          type="button"
          aria-label={t('Send Ctrl+Alt+Del')}
          onClick={onSendCtrlAltDel}
        >
          <KeyboardIcon />
          <span className="cad-text">Ctrl+Alt+Del</span>
        </button>
        <button
          className="vm-ctl-btn icon-only"
          type="button"
          aria-label={t('Fullscreen machine')}
          onClick={onToggleFullscreen}
        >
          <FullscreenIcon />
        </button>
      </div>

      {menuMachine && menuState && (
        <div
          className="menu machine-menu"
          role="menu"
          style={{ left: `${menuState.left}px` }}
        >
          <div className="menu-head">
            <b>{menuMachine.displayName}</b>
            <span>{powerStateText(menuMachine.powerState)}</span>
          </div>
          <button
            type="button"
            disabled={menuMachine.id !== activeMachineId || !canSaveActive}
            onClick={() => {
              setMenuState(null);
              onMachineAction(menuMachine, 'save');
            }}
          >
            {t('Take snapshot')}
          </button>
          <button
            type="button"
            disabled={menuMachine.id !== activeMachineId || !canLockActive}
            onClick={() => {
              setMenuState(null);
              onMachineAction(menuMachine, 'lock');
            }}
          >
            {t('Lock screen')}
          </button>
          <button
            type="button"
            onClick={() => {
              setMenuState(null);
              onMachineAction(menuMachine, 'restart');
            }}
          >
            {t('Restart')}
          </button>
          <button
            type="button"
            onClick={() => {
              setMenuState(null);
              onMachineAction(menuMachine, 'clipboard');
            }}
          >
            {t('Clipboard')}
          </button>
          <button
            type="button"
            onClick={() => {
              setMenuState(null);
              onMachineAction(menuMachine, 'stop');
            }}
          >
            {t('Stop')}
          </button>
        </div>
      )}
    </div>
  );
}
