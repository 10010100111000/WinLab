import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

export const PROCESS_LAB_CHECK = 'machine.processLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'two-cmd-instances', 'enumerate-cmd', 'cmdline-path', 'parent-child',
    'bob-token', 'integrity-levels', 'handle-sharing', 'terminate-denied',
    'review-investigation'
  ])
});

interface ProcToken {
  principalSid?: string | null; principalName?: string | null;
  tokenSids?: string[]; denyOnlySids?: string[];
  integrityLevel?: string; isElevated?: boolean; sessionId?: number | null;
}
interface ProcRecord {
  pid: number; ppid?: number | null; image: string; path?: string | null;
  cmdLine?: string | null; title?: string | null; user?: string;
  session?: number; started?: string | null; fixture?: boolean;
  token?: ProcToken | null;
}
interface AuditRecord {
  type: string; pid?: number; allowed?: boolean; fixture?: boolean;
  callerUser?: string; targetUser?: string; path?: string; share?: string;
}
interface ProcessSnapshot {
  processes?: ProcRecord[]; history?: ProcRecord[]; audit?: AuditRecord[];
}

const ADMINS_SID = 'S-1-5-32-544';
const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();
const cmdWithTitle = (list: ProcRecord[], title: string) => list.filter(p =>
  same(p.image, 'cmd.exe') && !p.fixture
  && ((p.cmdLine || '').toLowerCase().includes('title ' + title.toLowerCase())
    || same(p.title, title)));

/**
 * Lab 05 (Windows processes) checkpoints. Reads the real process model
 * snapshot published by js/model/processes.js into volatile machine
 * state: live processes with complete primary tokens, exited-process
 * history and the terminate/handle access audit. Task Manager,
 * tasklist, Get-Process and Win32_Process all read that same model, so
 * a passing check means the learner really created the processes,
 * tokens and access decisions the lesson describes. No PID is
 * hard-coded; instances are matched by image + command line + token.
 */
export const checkProcessLab: CustomCheckHandler = async (input, { lab, world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snapshot = machine?.getVolatile<ProcessSnapshot>('lab.processes');
  if (!snapshot || !Array.isArray(snapshot.processes)) {
    item('WS01 process model is initialized', false,
      'Open the WS01 desktop and log on first; the process list is published by the running machine.');
    return done();
  }
  const live = snapshot.processes;
  const history = snapshot.history ?? [];
  const audit = snapshot.audit ?? [];
  const sam = lab.runtimeState.machines[machineId]?.localSam;
  const sidOf = (name: string) => sam
    ? Object.values(sam.users).find(u => same(u.name, name))?.sid : undefined;

  const winLabB = cmdWithTitle(live, 'WinLab-B');
  const bobCmd = live.filter(p => same(p.image, 'cmd.exe') && !p.fixture
    && same(p.token?.principalSid, sidOf('bob')));

  switch (mode) {
    case 'two-cmd-instances': {
      const a = [...cmdWithTitle(live, 'WinLab-A'), ...cmdWithTitle(history, 'WinLab-A')];
      item('WinLab-A cmd.exe instance was created', a.length > 0,
        'Start cmd.exe /d /k title WinLab-A (Win+R or Start-Process).');
      item('WinLab-B cmd.exe instance is still running', winLabB.length > 0,
        'Start cmd.exe /d /k title WinLab-B and keep it open; closing WinLab-A must not end it.');
      if (a.length && winLabB.length) {
        item('The two instances have different PIDs', a[0].pid !== winLabB[0].pid);
        item('Both instances run C:\\Windows\\System32\\cmd.exe',
          [...a, ...winLabB].every(p => same(p.path, 'C:\\Windows\\System32\\cmd.exe')));
      }
      return done();
    }
    case 'enumerate-cmd': {
      item('WinLab-B is enumerable as a cmd.exe process', winLabB.length > 0,
        'Keep the WinLab-B CMD open and find it with tasklist /fi and Get-Process -Name cmd.');
      if (winLabB.length) {
        item('WinLab-B has a session ID and start time',
          winLabB[0].session != null && !!winLabB[0].started);
        item('WinLab-B carries a primary token with a principal SID',
          !!winLabB[0].token?.principalSid);
      }
      return done();
    }
    case 'cmdline-path': {
      item('WinLab-B command line records its title argument',
        winLabB.some(p => (p.cmdLine || '').toLowerCase().includes('/k title winlab-b')),
        'The instance must be started as cmd.exe /d /k title WinLab-B so Win32_Process CommandLine shows it.');
      item('WinLab-B executable path is System32 cmd.exe',
        winLabB.some(p => same(p.path, 'C:\\Windows\\System32\\cmd.exe')));
      return done();
    }
    case 'parent-child': {
      const child = [...live, ...history].filter(p => same(p.image, 'powershell.exe')
        && winLabB.some(b => p.ppid === b.pid));
      item('A powershell.exe child was created by the WinLab-B CMD', child.length > 0,
        'In the WinLab-B window run powershell.exe -NoProfile -NoExit, check $PID and ParentProcessId, then exit the child.');
      item('Parent WinLab-B CMD is still running after the child exits', winLabB.length > 0);
      if (child.length && winLabB.length && child[0].started && winLabB[0].started) {
        item('Parent started before the child',
          new Date(winLabB[0].started).getTime() <= new Date(child[0].started).getTime());
      }
      return done();
    }
    case 'bob-token': {
      item('A cmd.exe process runs with bob\'s token', bobCmd.length > 0,
        'Use runas /user:%COMPUTERNAME%\\bob "cmd.exe /d /k title WinLab-Bob" and keep it open.');
      if (bobCmd.length) {
        item('Bob process token SID matches the SAM account SID',
          same(bobCmd[0].token?.principalSid, sidOf('bob')));
        item('Bob process is in the interactive session', bobCmd[0].session === 1);
        item('Bob token is not elevated', bobCmd[0].token?.isElevated === false);
      }
      return done();
    }
    case 'integrity-levels': {
      const adminSid = sidOf('labadmin');
      const cmds = live.filter(p => same(p.image, 'cmd.exe') && !p.fixture
        && same(p.token?.principalSid, adminSid));
      const medium = cmds.filter(p => p.token?.integrityLevel === 'Medium'
        && (p.token?.denyOnlySids ?? []).some(s => same(s, ADMINS_SID)));
      const high = cmds.filter(p => p.token?.integrityLevel === 'High' && p.token?.isElevated);
      item('Ordinary labadmin CMD has a Medium filtered token (Administrators deny-only)',
        medium.length > 0, 'Open an ordinary CMD as labadmin and keep it open.');
      item('Elevated labadmin CMD has a High full token', high.length > 0,
        'Open CMD with Run as administrator / Start-Process cmd -Verb RunAs and keep it open.');
      if (medium.length && high.length) {
        item('Same user SID, different tokens',
          same(medium[0].token?.principalSid, high[0].token?.principalSid)
          && medium[0].pid !== high[0].pid);
        item('Both in the interactive session',
          medium[0].session === 1 && high[0].session === 1);
      }
      return done();
    }
    case 'handle-sharing': {
      const opened = audit.filter(a => a.type === 'file-handle-open'
        && (a.path || '').toLowerCase().endsWith('winlab-handle.txt')
        && same(a.share, 'None'));
      const closed = audit.filter(a => a.type === 'file-handle-close'
        && (a.path || '').toLowerCase().endsWith('winlab-handle.txt'));
      item('winlab-handle.txt was opened with FileShare.None', opened.length > 0,
        'Open it with [System.IO.File]::Open($path, \'Open\', \'Read\', \'None\') and observe the sharing failure elsewhere.');
      item('The handle was disposed (sharing lock released)', closed.length > 0,
        'Run $f.Dispose(), then read the file successfully and delete it.');
      return done();
    }
    case 'terminate-denied': {
      const denied = audit.filter(a => a.type === 'terminate-access' && a.allowed === false
        && !a.fixture && same(a.targetUser, 'bob'));
      item('A terminate request against bob\'s process was denied by the access check',
        denied.length > 0,
        'As alice (runas) run Stop-Process -Id <bob PID> -ErrorAction Stop; it must fail with Access is denied. Check before bob exits.');
      item('Bob\'s process is still running after the denied request', bobCmd.length > 0,
        'Keep the WinLab-Bob CMD open until after the check, then let bob exit normally.');
      return done();
    }
    case 'review-investigation': {
      const fixture = live.filter(p => p.fixture);
      item('Three pre-started review processes are running', fixture.length >= 3,
        'Reset the lab if a review process was ended; the investigation must not terminate them.');
      const cmdlines = new Set(fixture.map(p => (p.cmdLine || '').toLowerCase()));
      item('Review processes have distinct command lines', cmdlines.size >= 3);
      item('One review process runs under bob, the others under alice',
        fixture.some(p => same(p.token?.principalSid, sidOf('bob')))
        && fixture.filter(p => same(p.token?.principalSid, sidOf('alice'))).length >= 2);
      item('Every review process has PID, parent, path, session and token SID',
        fixture.every(p => p.pid > 0 && p.ppid != null && !!p.path
          && p.session != null && !!p.token?.principalSid));
      return done();
    }
  }
};
