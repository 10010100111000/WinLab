import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import { readConfiguredUacPolicy } from '../security/UacPolicy';
import {
  answerLine, containsAll, fileOps, findFrom, fsFileText, fsState, sameText,
  type FsAce
} from './labAudit';

export const UAC_LAB_CHECK = 'machine.uacLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'filtered-denied', 'elevated-write', 'dual-token', 'integrity-label',
    'credential-elevation', 'runas-verb', 'uac-policy', 'review-investigation'
  ])
});

interface ProcToken {
  principalSid?: string | null; denyOnlySids?: string[];
  integrityLevel?: string; isElevated?: boolean;
}
interface ProcRecord {
  pid: number; ppid?: number | null; image: string; fixture?: boolean;
  token?: ProcToken | null;
}
interface ElevationEntry {
  user?: string; prompt?: string; result?: string; at?: number;
}
interface UacSnapshot {
  policy?: Record<string, number> | null;
  elevationAudit?: ElevationEntry[];
  protectedDir?: boolean; elevatedFile?: boolean; normalFile?: boolean;
  integrityFile?: boolean; integrityLabel?: string | null;
  integrityAces?: FsAce[];
}

const ADMINS_SID = 'S-1-5-32-544';
const USERS_SID = 'S-1-5-32-545';
const PROTECTED = 'C:\\WinLab\\Protected';
const ANSWERS = 'C:\\Users\\labadmin\\lab06-answers.txt';
const INVESTIGATION = 'C:\\Users\\labadmin\\lab06-investigation.txt';

/**
 * Lab 06 (UAC) checkpoints. Tokens come from the real process
 * snapshot, elevation decisions from the host AppInfo audit, policy
 * from the registry authority, and the experiential parts (filtered
 * write denied, elevated write by a High token, Medium append
 * blocked by No Write Up) from the file-operation audit with the
 * acting token's integrity/elevation captured. Elevation audit
 * entries are segmented by prompt type and order so an earlier
 * task's approval cannot satisfy a later task: Task 5 is the
 * credentials cancel+approve as bob, Task 6 is a consent
 * cancel+approve as labadmin after that.
 */
export const checkUacLab: CustomCheckHandler = async (input, { lab, world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const procs = machine?.getVolatile<{ processes?: ProcRecord[] }>('lab.processes')?.processes;
  const uac = machine?.getVolatile<UacSnapshot>('lab.uac');
  if (!procs || !uac) {
    item('WS01 desktop is running', false, 'Log on to WS01 first.');
    return done();
  }
  const sam = lab.runtimeState.machines[machineId]?.localSam;
  const sidOf = (name: string) => sam
    ? Object.values(sam.users).find(u => sameText(u.name, name))?.sid : undefined;
  const adminSid = sidOf('labadmin');
  const bobSid = sidOf('bob');
  const shells = procs.filter(p => !p.fixture
    && ['cmd.exe', 'powershell.exe'].includes(p.image.toLowerCase()));
  const filtered = shells.filter(p => sameText(p.token?.principalSid, adminSid)
    && p.token?.integrityLevel === 'Medium'
    && (p.token?.denyOnlySids ?? []).some(s => sameText(s, ADMINS_SID)));
  const elevated = shells.filter(p => sameText(p.token?.principalSid, adminSid)
    && p.token?.integrityLevel === 'High' && p.token?.isElevated);
  const bobShells = shells.filter(p => sameText(p.token?.principalSid, bobSid) && !p.token?.isElevated);
  const ops = fileOps(world, machineId);
  const elevations = uac.elevationAudit ?? [];
  const elevationAt = (from: number, user: string, prompt: string, result: string) =>
    findFrom(elevations, from, entry => sameText(entry.user, user)
      && sameText(entry.prompt, prompt) && sameText(entry.result, result));

  switch (mode) {
    case 'filtered-denied': {
      item('labadmin ordinary shell has Medium filtered token (Administrators deny-only)',
        filtered.length > 0, 'Open an ordinary CMD/PowerShell as labadmin.');
      item('C:\\WinLab\\Protected exists and was listed/read from the filtered shell',
        !!uac.protectedDir && ops.some(entry => entry.ok
          && sameText(entry.principalName, 'labadmin') && !entry.isElevated
          && ((entry.action === 'list' && sameText(entry.detail, PROTECTED))
            || (entry.action === 'read' && (entry.detail ?? '').toLowerCase()
              .startsWith(PROTECTED.toLowerCase())))),
        'dir C:\\WinLab\\Protected in the ordinary window should succeed.');
      item('Writing normal.txt from the filtered token was actually denied',
        ops.some(entry => (entry.action === 'write' || entry.action === 'append')
          && !entry.ok && sameText(entry.detail, `${PROTECTED}\\normal.txt`)
          && sameText(entry.principalName, 'labadmin') && !entry.isElevated
          && entry.integrityLevel === 'Medium'),
        'echo normal > C:\\WinLab\\Protected\\normal.txt in the ordinary window must be denied.');
      item('normal.txt was not created', !uac.normalFile,
        'The filtered-token write must fail with Access is denied.');
      return done();
    }
    case 'elevated-write': {
      item('Elevated labadmin shell has High full token', elevated.length > 0,
        'Run CMD/PowerShell as administrator and consent.');
      item('Ordinary shell still filtered (elevation is per-process)', filtered.length > 0);
      const credentialsAt = elevations.find(entry => entry.result === 'approved-credentials')?.at;
      item('elevated.txt was written by a High elevated labadmin token in this task',
        !!uac.elevatedFile && ops.some(entry =>
          (entry.action === 'write' || entry.action === 'append') && entry.ok
          && sameText(entry.detail, `${PROTECTED}\\elevated.txt`)
          && sameText(entry.principalName, 'labadmin')
          && !!entry.isElevated && entry.integrityLevel === 'High'
          && (credentialsAt == null || !entry.at
            || new Date(entry.at).getTime() < credentialsAt)),
        'In the consent-elevated window: echo elevated > C:\\WinLab\\Protected\\elevated.txt');
      return done();
    }
    case 'dual-token': {
      item('Same user SID in filtered and elevated shells',
        filtered.length > 0 && elevated.length > 0
          && sameText(filtered[0].token?.principalSid, elevated[0].token?.principalSid)
          && filtered[0].pid !== elevated[0].pid);
      item('Filtered token Medium, elevated token High',
        filtered.length > 0 && elevated.length > 0);
      const childOf = (parents: ProcRecord[], level: string) => shells.some(p =>
        parents.some(parent => p.ppid === parent.pid)
        && sameText(p.token?.principalSid, adminSid)
        && p.token?.integrityLevel === level);
      item('A child started from the filtered shell inherits Medium',
        childOf(filtered, 'Medium'),
        'In the ordinary window start powershell and check whoami /groups (Medium). '
        + 'The simulated Task Manager has no Elevated column; use whoami.');
      item('A child started from the elevated shell inherits High',
        childOf(elevated, 'High'),
        'In the elevated window start powershell and check whoami /groups (High).');
      return done();
    }
    case 'integrity-label': {
      item('C:\\WinLab\\integrity.txt exists with High mandatory label',
        !!uac.integrityFile && uac.integrityLabel === 'High',
        'icacls C:\\WinLab\\integrity.txt /setintegritylevel H (elevated).');
      item('DACL grants Users Modify, so only MIC can block the Medium append',
        (uac.integrityAces ?? []).some(ace => ace.type === 'allow'
          && sameText(ace.sid, USERS_SID) && ace.rights === 'M'),
        'icacls C:\\WinLab\\integrity.txt /grant *S-1-5-32-545:(M) before setting the label.');
      const path = 'C:\\WinLab\\integrity.txt';
      item('Medium shell read integrity.txt successfully',
        ops.some(entry => entry.action === 'read' && entry.ok
          && sameText(entry.detail, path) && entry.integrityLevel === 'Medium'),
        'type C:\\WinLab\\integrity.txt in the ordinary window should succeed.');
      item('Medium append was actually denied despite the Modify DACL (No Write Up)',
        ops.some(entry => (entry.action === 'append' || entry.action === 'write')
          && !entry.ok && sameText(entry.detail, path)
          && entry.integrityLevel === 'Medium'),
        'echo test >> C:\\WinLab\\integrity.txt in the ordinary window must fail.');
      item('High shell appended to integrity.txt successfully',
        ops.some(entry => (entry.action === 'append' || entry.action === 'write')
          && entry.ok && sameText(entry.detail, path)
          && entry.integrityLevel === 'High' && !!entry.isElevated),
        'Append to integrity.txt in the elevated window; it should succeed.');
      return done();
    }
    case 'credential-elevation': {
      const cancelled = elevationAt(0, 'bob', 'credentials', 'cancelled');
      const approved = cancelled >= 0
        ? elevationAt(cancelled + 1, 'bob', 'credentials', 'approved-credentials') : -1;
      item('bob cancelled a credential prompt, then approved with labadmin credentials',
        cancelled >= 0 && approved > cancelled,
        'As bob, Run as administrator: cancel the first prompt, then repeat and '
        + 'enter labadmin credentials.');
      item('Elevated shell runs as labadmin, not bob', elevated.length > 0);
      item('Bob ordinary shell token unchanged (not elevated)', bobShells.length > 0,
        'Keep bob ordinary CMD open.');
      return done();
    }
    case 'runas-verb': {
      const credentialsApproved = elevationAt(0, 'bob', 'credentials', 'approved-credentials');
      const consentApprovals = elevations
        .map((entry, index) => ({ entry, index }))
        .filter(({ entry }) => sameText(entry.user, 'labadmin')
          && sameText(entry.prompt, 'consent') && entry.result === 'approved-consent')
        .map(({ index }) => index);
      // This task's consent pair must be new: after the Task 5
      // credential approval, or at least not the first consent
      // approval (which belongs to Task 2).
      let segmented = false;
      for (let i = 0; i < elevations.length && !segmented; i++) {
        const cancel = elevations[i];
        if (!sameText(cancel.user, 'labadmin') || !sameText(cancel.prompt, 'consent')
          || cancel.result !== 'cancelled') continue;
        const approve = elevationAt(i + 1, 'labadmin', 'consent', 'approved-consent');
        if (approve < 0) continue;
        if ((credentialsApproved >= 0 && i > credentialsApproved)
          || consentApprovals.length >= 2) segmented = true;
      }
      item('labadmin cancelled a consent prompt, then approved a new one in this task',
        segmented,
        'Back as labadmin: Start-Process cmd -Verb RunAs, cancel; repeat and consent. '
        + 'The Task 2 approval and Task 5 credential approval do not count here.');
      item('Elevated shell present after approval', elevated.length > 0);
      item('Ordinary Medium shell still present for comparison', filtered.length > 0,
        'Start-Process cmd without -Verb RunAs stays Medium; keep both windows.');
      return done();
    }
    case 'uac-policy': {
      const p = machine ? readConfiguredUacPolicy(machine) : (uac.policy ?? {});
      item('EnableLUA = 1 (Admin Approval Mode on)', p.EnableLUA === 1);
      item('ConsentPromptBehaviorAdmin = 5 (default)', p.ConsentPromptBehaviorAdmin === 5);
      item('ConsentPromptBehaviorUser = 3 (credentials)', p.ConsentPromptBehaviorUser === 3);
      item('PromptOnSecureDesktop = 1', p.PromptOnSecureDesktop === 1);
      item('FilterAdministratorToken = 0 (built-in Administrator exempt)',
        p.FilterAdministratorToken === 0);
      const line = answerLine(fsFileText(fsState(world, machineId), ANSWERS), 'T7');
      item('Answers record all five policy values as queried',
        containsAll(line, [
          'enablelua=1', 'consentpromptbehavioradmin=5',
          'consentpromptbehavioruser=3', 'promptonsecuredesktop=1',
          'filteradministratortoken=0'
        ]),
        'Query the registry key (Get-ItemProperty ...\\Policies\\System) and write '
        + `e.g. "T7 EnableLUA=1 ConsentPromptBehaviorAdmin=5 ConsentPromptBehaviorUser=3 `
        + `PromptOnSecureDesktop=1 FilterAdministratorToken=0" into ${ANSWERS}.`);
      return done();
    }
    case 'review-investigation': {
      item('labadmin ordinary (Medium filtered) window present', filtered.length > 0,
        'Rebuild the three windows for this task: labadmin ordinary, labadmin '
        + 'elevated, and bob ordinary (runas /user:WS01\\bob cmd).');
      item('labadmin elevated (High) window present', elevated.length > 0);
      item('bob ordinary window present', bobShells.length > 0,
        'Start bob with runas /user:WS01\\bob cmd; do not sign labadmin out.');
      item('Consent and credential elevations both recorded',
        elevations.some(entry => entry.result === 'approved-consent')
          && elevations.some(entry => entry.result === 'approved-credentials'));
      item('Protected elevated.txt present, normal.txt absent',
        !!uac.elevatedFile && !uac.normalFile);
      item('integrity.txt High label intact', uac.integrityLabel === 'High');
      const record = fsFileText(fsState(world, machineId), INVESTIGATION);
      item(`Evidence table exists at ${INVESTIGATION}`,
        record != null && record.trim().length > 0,
        `Write the three-window evidence table to ${INVESTIGATION}.`);
      item('Evidence table cites both SIDs, Medium/High and deny-only',
        containsAll(record, [adminSid ?? 'labadmin-sid', bobSid ?? 'bob-sid', 'medium', 'high'])
          && /(deny only|deny-only|仅拒绝|仅用于拒绝)/i.test(record ?? ''),
        'For each window record user SID, Administrators attribute and integrity level.');
      item('Record answers why group membership is not process permission',
        /(过滤|filtered|deny only|deny-only|仅拒绝)/i.test(record ?? '')
          && /(完整性|integrity|high)/i.test(record ?? '')
          && /(dacl|访问控制|对象)/i.test(record ?? ''),
        'Answer both questions: Administrators membership vs the filtered token, '
        + 'and High integrity vs object DACL.');
      return done();
    }
  }
};
