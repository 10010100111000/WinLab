import { t } from '../../i18n';
import type { LabCredential } from '../../labs/labPresentation';
import { CloseIcon, CopyIcon } from './icons';

interface CredentialsModalProps {
  open: boolean;
  credentials: LabCredential[];
  onClose: () => void;
  onCopy: (value: string) => void;
}

export function CredentialsModal({ open, credentials, onClose, onCopy }: CredentialsModalProps) {
  if (!open) return null;

  return (
    <div
      className="modal-scrim"
      onClick={event => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div className="modal" role="dialog" aria-modal="true" aria-label={t('Credentials')}>
        <div className="modal-head">
          <h2>{t('Credentials')}</h2>
          <button className="icon-btn" type="button" aria-label={t('Close')} onClick={onClose}>
            <CloseIcon />
          </button>
        </div>
        <p className="lead">{t('Use these accounts to sign in to the machines in this lab.')}</p>
        <table className="cred-table">
          <thead>
            <tr>
              <th>{t('Machine')}</th>
              <th>{t('Username')}</th>
              <th>{t('Password')}</th>
            </tr>
          </thead>
          <tbody>
            {credentials.map(item => (
              <tr key={`${item.machine}-${item.username}`}>
                <td>{item.machine}</td>
                <td className="mono">
                  {item.username}
                  <button
                    type="button"
                    className="copy-btn"
                    aria-label={`Copy ${item.username}`}
                    onClick={() => onCopy(item.username)}
                  >
                    <CopyIcon />
                  </button>
                </td>
                <td className="mono">
                  {item.password}
                  <button
                    type="button"
                    className="copy-btn"
                    aria-label={`Copy ${item.password}`}
                    onClick={() => onCopy(item.password)}
                  >
                    <CopyIcon />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
