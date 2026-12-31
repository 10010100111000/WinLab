import type { LocalSamState } from '../../types';

/** Shared local user/group RID sequence; never recycle deleted identities. */
export function allocateRid(sam: LocalSamState): number {
  const rid = sam.nextRid;
  if (!Number.isSafeInteger(rid) || rid < 1002 || rid >= 0xffffffff) {
    throw new RangeError('Local SAM RID sequence exhausted or invalid.');
  }
  sam.nextRid = rid + 1;
  return rid;
}
