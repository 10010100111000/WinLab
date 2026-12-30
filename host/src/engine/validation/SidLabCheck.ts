import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

export const SID_LAB_CHECK = 'machine.sidLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum(['renamed-anna', 'acl-anna', 'acl-alice', 'recreated-alice', 'users-group-grant'])
});

interface FsAce { sid: string; type: string; rights: string; inherited?: boolean }
interface FsNode {
  type: string; name: string;
  children?: Record<string, FsNode>;
  security?: { owner?: string; protected?: boolean; aces?: FsAce[] };
}

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
const USERS_SID = 'S-1-5-32-545';
const EVERYONE_SID = 'S-1-1-0';

/**
 * Lab 02 (SID) checkpoints. Reads the real local SAM (runtimeState) and the
 * real NTFS DACL stored on the C:\WinLab-SID folder node (os.fs plugin
 * state). Rename keeps the SID, delete+recreate changes it, and the DACL
 * keeps pointing at whichever SID was granted — the check verifies exactly
 * those facts, never output text.
 */
export const checkSidLab: CustomCheckHandler = async (input, { lab, world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const result = (label: string, passed: boolean, detail?: string) =>
    ({ passed, items: [{ label, passed, detail: passed ? undefined : detail }] });

  const sam = lab.runtimeState.machines[machineId]?.localSam;
  if (!sam) return result('Local SAM available', false, `Machine "${machineId}" has no local SAM state.`);
  const user = (name: string) => Object.values(sam.users).find(u => same(u.name, name));

  const fs = world?.getMachine(machineId)?.getExtensionState<{ drives?: Record<string, FsNode> }>('os.fs');
  const folder = fs?.drives?.C?.children?.['winlab-sid'];
  const aces: FsAce[] = folder?.security?.aces ?? [];
  const allowFor = (sid: string) => aces.some(ace => ace.type === 'allow' && same(ace.sid, sid));
  const folderMissing = () => result('C:\\WinLab-SID exists with a DACL', false,
    'Create C:\\WinLab-SID and set its ACL with icacls (Task 6).');

  switch (mode) {
    case 'renamed-anna': {
      const anna = user('anna');
      if (!anna) return result('alice renamed to anna', false, 'Rename alice to anna (lusrmgr or Rename-LocalUser).');
      if (user('alice')) return result('alice renamed to anna', false, 'alice still exists; rename the account instead of creating a new one.');
      return result(`anna exists with SID ${anna.sid} (rename keeps the SID)`, anna.enabled,
        'anna is disabled; the renamed account should stay enabled.');
    }
    case 'acl-anna': {
      const anna = user('anna');
      if (!anna) return result('anna exists', false, 'Rename alice to anna first (Task 5).');
      if (!folder?.security) return folderMissing();
      if (!allowFor(anna.sid)) return result('DACL grants anna', false,
        `No allow ACE for anna's SID ${anna.sid} on C:\\WinLab-SID.`);
      if (allowFor(USERS_SID) || allowFor(EVERYONE_SID)) return result('DACL does not grant Users/Everyone', false,
        'Remove the inherited Users/Everyone access (icacls /inheritance:r) so only the granted SIDs can read.');
      return result(`C:\\WinLab-SID DACL grants anna (${anna.sid}) and not Users/Everyone`, true);
    }
    case 'acl-alice': {
      const alice = user('alice');
      if (!alice) return result('anna renamed back to alice', false, 'Rename anna back to alice (Rename-LocalUser).');
      if (user('anna')) return result('anna renamed back to alice', false, 'anna still exists; rename the account back.');
      if (!folder?.security) return folderMissing();
      return result(`DACL ACE still matches alice's SID ${alice.sid} after renaming back`, allowFor(alice.sid),
        'The ACE no longer matches alice; renaming must not change the SID or the ACL.');
    }
    case 'recreated-alice': {
      const alice = user('alice');
      if (!alice) return result('alice recreated', false, 'Delete alice and create a new alice (Remove-LocalUser / New-LocalUser).');
      if (!folder?.security) return folderMissing();
      if (allowFor(alice.sid)) return result('New alice has a different SID', false,
        'The DACL already grants the current alice SID; delete and recreate the account so it gets a new SID.');
      const stale = aces.find(ace => ace.type === 'allow'
        && /^S-1-5-21-/i.test(ace.sid) && !same(ace.sid, alice.sid)
        && !Object.values(sam.users).some(u => same(u.sid, ace.sid)));
      return result(`DACL keeps the old SID (${stale?.sid ?? '?'}) while new alice is ${alice.sid}`, !!stale,
        'No stale ACE from the deleted account remains on C:\\WinLab-SID.');
    }
    case 'users-group-grant': {
      if (!folder?.security) return folderMissing();
      return result('DACL grants BUILTIN\\Users (S-1-5-32-545) read access', allowFor(USERS_SID),
        'Grant the Users group SID on C:\\WinLab-SID with icacls.');
    }
  }
};
