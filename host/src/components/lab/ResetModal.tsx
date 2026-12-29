import { t } from '../../i18n';
import { WarnIcon } from './icons';

interface ResetModalProps {
  open: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}

export function ResetModal({ open, onCancel, onConfirm }: ResetModalProps) {
  if (!open) return null;

  return (
    <div
      className="modal-scrim"
      onClick={event => {
        if (event.target === event.currentTarget) onCancel();
      }}
    >
      <div className="modal narrow" role="dialog" aria-modal="true" aria-label={t('Reset lab')}>
        <div className="warn-icon">
          <WarnIcon />
        </div>
        <div className="modal-head">
          <h2>{t('Reset this lab?')}</h2>
        </div>
        <p className="lead">{t('The machines will be restored to their starting state and your progress in this lab will start over from the first task.')}</p>
        <div className="modal-actions">
          <button className="btn-ghost" type="button" onClick={onCancel}>
            {t('Cancel')}
          </button>
          <button className="btn-danger" type="button" onClick={onConfirm}>
            {t('Reset lab')}
          </button>
        </div>
      </div>
    </div>
  );
}
