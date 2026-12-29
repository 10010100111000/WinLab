import { t, hostLang, toggleHostLang } from '../../i18n';
import { useEffect, useRef, useState } from 'react';
import { KeyIcon, ResetIcon } from './icons';

export interface LabTitleOption {
  id: string;
  title: string;
}

interface LabTitleBarProps {
  title: string;
  labs: LabTitleOption[];
  currentLabId: string;
  onSelectLab: (labId: string) => void;
  onOpenCredentials: () => void;
  onOpenReset: () => void;
}

/**
 * Lab title doubles as the lab switcher: clicking it opens a dropdown
 * of registered presets; selecting one navigates to ?lab=<id>.
 * No extra buttons in the title bar.
 */
export function LabTitleBar({
  title,
  labs,
  currentLabId,
  onSelectLab,
  onOpenCredentials,
  onOpenReset
}: LabTitleBarProps) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (event: PointerEvent) => {
      if (rootRef.current && !rootRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setOpen(false);
    };
    document.addEventListener('pointerdown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('pointerdown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [open]);

  return (
    <header className="titlebar">
      <div className="lab-switcher" ref={rootRef}>
        <button
          type="button"
          className="lab-title-btn"
          aria-haspopup="menu"
          aria-expanded={open}
          onClick={() => setOpen(value => !value)}
        >
          <h1>{t(title)}</h1>
          <svg
            className="lab-title-chev"
            width="15"
            height="15"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2.4"
            strokeLinecap="round"
            aria-hidden="true"
          >
            <path d="m6 9 6 6 6-6" />
          </svg>
        </button>
        {open && (
          <div className="lab-menu" role="menu" aria-label={t('Switch lab')}>
            {labs.map(lab => (
              <button
                key={lab.id}
                type="button"
                role="menuitem"
                className={`lab-menu-item${lab.id === currentLabId ? ' current' : ''}`}
                onClick={() => {
                  setOpen(false);
                  onSelectLab(lab.id);
                }}
              >
                <span>{t(lab.title)}</span>
                {lab.id === currentLabId && <span aria-hidden="true">✓</span>}
              </button>
            ))}
          </div>
        )}
      </div>
      <div className="title-actions">
        <button className="outline-btn" type="button" onClick={toggleHostLang} title={hostLang() === 'zh' ? 'Switch to English' : '切换到中文'}>{hostLang() === 'zh' ? 'EN' : '中文'}</button>
        <button className="outline-btn" type="button" onClick={onOpenCredentials}>
          <KeyIcon />
          {t('Credentials')}
        </button>
        <button className="outline-btn" type="button" onClick={onOpenReset}>
          <ResetIcon />
          {t('Reset')}
        </button>
      </div>
    </header>
  );
}
