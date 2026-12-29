import type { DirectoryLinkedValue } from '../../types';
import type { DirectoryEngineError, DirectoryEngineErrorCode } from './DirectoryResult';

/** Plan link ordering without modifying the replica; caller checks permissions first. */
export function prepareGpoLinkChange(
  allLinks: Readonly<Record<string, DirectoryLinkedValue>>, scopeId: string, gpoId: string,
  action: 'link' | 'unlink' | 'update', order?: number
): { ok: true; links: DirectoryLinkedValue[]; existing?: DirectoryLinkedValue; requestedOrder: number }
  | { ok: false; error: DirectoryEngineError } {
  const reject = (code: DirectoryEngineErrorCode, message: string): { ok: false; error: DirectoryEngineError } => ({ ok: false, error: { code, message } });
  const links = Object.values(allLinks).filter(link => link.kind === 'gpo-link' && link.sourceObjectId === scopeId)
    .sort((a, b) => (a.order || 1) - (b.order || 1));
  const existing = links.find(link => link.targetObjectId === gpoId);
  if (action === 'link' && existing) return reject('DIRECTORY_OBJECT_EXISTS', 'The GPO is already linked to this scope.');
  if (action !== 'link' && !existing) return reject('DIRECTORY_NOT_FOUND', 'The requested GPO link does not exist.');
  if (action === 'link' && links.length >= 4096) return reject('DIRECTORY_NOT_SUPPORTED', 'The target scope has reached the supported GPO link limit.');
  const requestedOrder = order ?? (action === 'link' ? links.length + 1 : existing?.order || 1);
  const maximumOrder = action === 'link' ? links.length + 1 : links.length;
  if (requestedOrder < 1 || requestedOrder > maximumOrder) return reject('DIRECTORY_SCHEMA_VIOLATION', 'The requested GPO link order is outside the valid range.');
  return { ok: true, links, existing, requestedOrder };
}
