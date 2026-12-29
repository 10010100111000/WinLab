import { KeyIcon, ResetIcon } from './icons';

interface LabTitleBarProps {
  title: string;
  onOpenCredentials: () => void;
  onOpenReset: () => void;
}

export function LabTitleBar({ title, onOpenCredentials, onOpenReset }: LabTitleBarProps) {
  return (
    <header className="titlebar">
      <h1>{title}</h1>
      <div className="title-actions">
        <button className="outline-btn" type="button" onClick={onOpenCredentials}>
          <KeyIcon />
          Credentials
        </button>
        <button className="outline-btn" type="button" onClick={onOpenReset}>
          <ResetIcon />
          Reset
        </button>
      </div>
    </header>
  );
}
