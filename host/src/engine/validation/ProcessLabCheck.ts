import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, fileOps, findFrom, fsFileText, fsState, sameText
} from './labAudit';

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
const ANSWERS = 'C:\\Users\\labadmin\\lab05-answers.txt';
const INVESTIGATION = 'C:\\Users\\labadmin\\lab05-investigation.txt';
/** Started as `cmd.exe /d /k title WinLab-X`: the command line itself
 *  must carry the title, so typing `title WinLab-A` in an ordinary
 *  CMD (which only sets the window title) does not pass. */
const cmdStartedWithTitle = (list: ProcRecord[], title: string) => list.filter(p =>
  sameText(p.image, 'cmd.exe') && !p.fixture
  && (p.cmdLine || '').toLowerCase().includes('title ' + title.toLowerCase()));

/**
 * Lab 05 (processes) checkpoints. Reads the real process snapshot
 * (live + exited history + terminate/handle audit), the
 * file-operation audit for the sharing experiment, and submission
 * files for enumeration/signature/investigation evidence, compared
 * against the live processes. Closed instances must be in history
 * only: "close WinLab-A" is not proven while it is still running.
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
    ? Object.values(sam.users).find(u => sameText(u.name, name))?.sid : undefined;
  const answers = fsFileText(fsState(world, machineId), ANSWERS);

  const winLabB = cmdStartedWithTitle(live, 'WinLab-B');
  const bobCmd = live.filter(p => sameText(p.image, 'cmd.exe') && !p.fixture
    && sameText(p.token?.principalSid, sidOf('bob')));

  switch (mode) {
    case 'two-cmd-instances': {
      const aLive = cmdStartedWithTitle(live, 'WinLab-A');
      const aHistory = cmdStartedWithTitle(history, 'WinLab-A');
      item('WinLab-A cmd.exe instance was created and has been closed',
        aHistory.length > 0 && aLive.length === 0,
        'Start cmd.exe /d /k title WinLab-A, then close it (exit) and confirm '
        + 'its PID disappears while WinLab-B stays.');
      item('WinLab-B cmd.exe instance is still running', winLabB.length > 0,
        'Start cmd.exe /d /k title WinLab-B and keep it open.');
      if (aHistory.length && winLabB.length) {
        item('The two instances had different PIDs', aHistory[0].pid !== winLabB[0].pid);
        item('Both instances run C:\\Windows\\System32\\cmd.exe',
          [...aHistory, ...winLabB].every(p => sameText(p.path, 'C:\\Windows\\System32\\cmd.exe')));
      }
      return done();
    }
    case 'enumerate-cmd': {
      item('WinLab-B is enumerable as a cmd.exe process', winLabB.length > 0,
        'Keep the WinLab-B CMD open and find it with tasklist /fi and Get-Process -Name cmd.');
      if (winLabB.length) {
        const b = winLabB[0];
        item('WinLab-B has a session ID and start time', b.session != null && !!b.started);
        item('WinLab-B carries a primary token with a principal SID', !!b.token?.principalSid);
        const line = answerLine(answers, 'T2');
        item('Answers record the enumerated WinLab-B PID and session',
          containsAll(line, [String(b.pid), String(b.session ?? 1)]),
          `Write e.g. "T2 pid=${b.pid} session=${b.session ?? 1}" into ${ANSWERS} `
          + 'from your tasklist / Get-Process output.');
      }
      return done();
    }
    case 'cmdline-path': {
      item('WinLab-B command line records its title argument',
        winLabB.some(p => (p.cmdLine || '').toLowerCase().includes('/k title winlab-b')),
        'The instance must be started as cmd.exe /d /k title WinLab-B so Win32_Process CommandLine shows it.');
      item('WinLab-B executable path is System32 cmd.exe',
        winLabB.some(p => sameText(p.path, 'C:\\Windows\\System32\\cmd.exe')));
      const line = answerLine(answers, 'T3');
      item('Answers record the CIM command line and the signature status',
        containsAll(line, ['title winlab-b', 'system32\\cmd.exe'])
          && /(valid|有效)/i.test(line ?? ''),
        'Query Win32_Process via Get-CimInstance and Get-AuthenticodeSignature, then write '
        + `e.g. "T3 C:\\Windows\\System32\\cmd.exe /k title WinLab-B signature Valid" into ${ANSWERS}. `
        + 'The simulated file-properties dialog has no Digital Signatures tab; use the cmdlet.');
      return done();
    }
    case 'parent-child': {
      const childLive = live.filter(p => sameText(p.image, 'powershell.exe')
        && winLabB.some(b => p.ppid === b.pid));
      const childHistory = history.filter(p => sameText(p.image, 'powershell.exe')
        && winLabB.some(b => p.ppid === b.pid));
      item('A powershell.exe child of WinLab-B was created and has exited',
        childHistory.length > 0 && childLive.length === 0,
        'In the WinLab-B window run powershell.exe -NoProfile -NoExit, check $PID '
        + 'and ParentProcessId, then exit the child before checking.');
      item('Parent WinLab-B CMD is still running after the child exits', winLabB.length > 0);
      if (childHistory.length && winLabB.length && childHistory[0].started && winLabB[0].started) {
        item('Parent started before the child',
          new Date(winLabB[0].started).getTime() <= new Date(childHistory[0].started).getTime());
      }
      return done();
    }
    case 'bob-token': {
      const titled = bobCmd.filter(p =>
        (p.cmdLine || '').toLowerCase().includes('title winlab-bob')
        || sameText(p.title, 'WinLab-Bob'));
      item('A WinLab-Bob cmd.exe process runs with bob\'s token', titled.length > 0,
        'Use runas /user:%COMPUTERNAME%\\bob "cmd.exe /d /k title WinLab-Bob" and keep it open.');
      if (titled.length) {
        item('Bob process token SID matches the SAM account SID',
          sameText(titled[0].token?.principalSid, sidOf('bob')));
        item('Bob process is in the interactive session', titled[0].session === 1);
        item('Bob token is not elevated', titled[0].token?.isElevated === false);
      }
      return done();
    }
    case 'integrity-levels': {
      const adminSid = sidOf('labadmin');
      const mediumB = winLabB.filter(p => sameText(p.token?.principalSid, adminSid)
        && p.token?.integrityLevel === 'Medium'
        && (p.token?.denyOnlySids ?? []).some(s => sameText(s, ADMINS_SID)));
      const high = live.filter(p => sameText(p.image, 'cmd.exe') && !p.fixture
        && sameText(p.token?.principalSid, adminSid)
        && p.token?.integrityLevel === 'High' && p.token?.isElevated);
      item('WinLab-B itself is the Medium filtered token (Administrators deny-only)',
        mediumB.length > 0,
        'WinLab-B must be the ordinary labadmin CMD; compare whoami /groups in it (S-1-16-8192).');
      item('Elevated labadmin CMD has a High full token', high.length > 0,
        'Open CMD with Run as administrator / Start-Process cmd -Verb RunAs and keep it open.');
      if (mediumB.length && high.length) {
        item('Same user SID, different tokens',
          sameText(mediumB[0].token?.principalSid, high[0].token?.principalSid)
            && mediumB[0].pid !== high[0].pid);
        item('Both in the interactive session',
          mediumB[0].session === 1 && high[0].session === 1);
      }
      return done();
    }
    case 'handle-sharing': {
      const ops = fileOps(world, machineId);
      const isHandleFile = (path?: string | null) =>
        (path || '').toLowerCase().endsWith('winlab-handle.txt');
      const openedAt = audit.findIndex(a => a.type === 'file-handle-open'
        && isHandleFile(a.path) && sameText(a.share, 'None'));
      const closedAt = openedAt >= 0
        ? findFrom(audit, openedAt + 1, a => a.type === 'file-handle-close' && isHandleFile(a.path))
        : -1;
      item('winlab-handle.txt was opened with FileShare.None', openedAt >= 0,
        'Open it with [System.IO.File]::Open($path, \'Open\', \'Read\', \'None\').');
      item('The handle was disposed (sharing lock released)', closedAt >= 0,
        'Run $f.Dispose() after observing the sharing failure.');
      const sharingDenied = findFrom(ops, 0, entry => entry.action === 'read'
        && !entry.ok && !!entry.sharing && isHandleFile(entry.detail));
      item('Another open actually failed with a sharing violation while the handle was held',
        sharingDenied >= 0,
        'While the FileShare.None handle is open, Get-Content the file in another '
        + 'window; it must fail because the file is in use, not because of the DACL.');
      const readAfter = sharingDenied >= 0 ? findFrom(ops, sharingDenied + 1, entry =>
        (entry.action === 'read' || entry.action === 'read-path') && entry.ok
        && isHandleFile(entry.detail)) : -1;
      item('Reading succeeded after Dispose', readAfter >= 0,
        'After $f.Dispose(), Get-Content the file successfully.');
      item('The test file was deleted at the end',
        readAfter >= 0 && findFrom(ops, readAfter + 1, entry =>
          entry.action === 'delete' && entry.ok && isHandleFile(entry.detail)) >= 0,
        'Finish with Remove-Item on winlab-handle.txt.');
      return done();
    }
    case 'terminate-denied': {
      const denied = audit.filter(a => a.type === 'terminate-access' && a.allowed === false
        && !a.fixture && sameText(a.targetUser, 'bob') && sameText(a.callerUser, 'alice'));
      item('alice\'s terminate request against bob\'s process was denied',
        denied.length > 0,
        'As alice (runas) run Stop-Process -Id <WinLab-Bob PID> -ErrorAction Stop; '
        + 'it must fail with Access is denied. A denial for any other caller does not pass.');
      item('Bob\'s process is still running after the denied request', bobCmd.length > 0,
        'Keep the WinLab-Bob CMD open until after the check, then let bob exit normally.');
      return done();
    }
    case 'review-investigation': {
      const fixture = live.filter(p => p.fixture);
      item('Three pre-started review processes are still running', fixture.length >= 3,
        'Reset the lab if a review process was ended; the investigation must not terminate them.');
      const cmdlines = new Set(fixture.map(p => (p.cmdLine || '').toLowerCase()));
      item('Review processes have distinct command lines', cmdlines.size >= 3);
      item('Every review process has PID, parent, path, session and token SID',
        fixture.every(p => p.pid > 0 && p.ppid != null && !!p.path
          && p.session != null && !!p.token?.principalSid));
      const record = fsFileText(fsState(world, machineId), INVESTIGATION);
      item(`Investigation evidence table exists at ${INVESTIGATION}`,
        record != null && record.trim().length > 0,
        `Write one line per review process to ${INVESTIGATION}: PID, image, path, `
        + 'command line, parent PID, account, session.');
      const nameOf = (p: ProcRecord) => p.token?.principalName
        ?? (sameText(p.token?.principalSid, sidOf('bob')) ? 'bob'
          : sameText(p.token?.principalSid, sidOf('alice')) ? 'alice' : p.user ?? '');
      const lines = (record ?? '').split(/\r?\n/);
      const covered = fixture.filter(p => lines.some(line =>
        containsAll(line, [String(p.pid), nameOf(p)])
        && (p.cmdLine ?? '').split(/\s+/).some(token =>
          token.length > 4 && line.toLowerCase().includes(token.toLowerCase()))));
      item('Evidence table covers every review process (PID, command line, account on one line)',
        fixture.length >= 3 && covered.length >= 3,
        'Each review process needs its own line with its real PID, a distinctive '
        + 'command-line token and its running account, from tasklist/Get-Process/CIM.');
      return done();
    }
  }
};
