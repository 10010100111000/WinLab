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
    item('WS01 进程模型已初始化', false,
      '先打开 WS01 桌面并登录；进程列表由运行中的机器发布。');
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
      item('WinLab-A cmd.exe 实例已创建并已关闭',
        aHistory.length > 0 && aLive.length === 0,
        '启动 cmd.exe /d /k title WinLab-A，然后关闭它（exit）并确认'
        + '其 PID 消失而 WinLab-B 仍在。');
      item('WinLab-B cmd.exe 实例仍在运行', winLabB.length > 0,
        '启动 cmd.exe /d /k title WinLab-B 并保持打开。');
      if (aHistory.length && winLabB.length) {
        item('两个实例的 PID 不同', aHistory[0].pid !== winLabB[0].pid);
        item('两个实例都运行 C:\\Windows\\System32\\cmd.exe',
          [...aHistory, ...winLabB].every(p => sameText(p.path, 'C:\\Windows\\System32\\cmd.exe')));
      }
      return done();
    }
    case 'enumerate-cmd': {
      item('WinLab-B 可作为 cmd.exe 进程枚举', winLabB.length > 0,
        '保持 WinLab-B CMD 打开，用 tasklist /fi 与 Get-Process -Name cmd 找到它。');
      if (winLabB.length) {
        const b = winLabB[0];
        item('WinLab-B 有会话 ID 与启动时间', b.session != null && !!b.started);
        item('WinLab-B 携带带主体 SID 的主令牌', !!b.token?.principalSid);
        const line = answerLine(answers, 'T2');
        item('提交文件记录了枚举到的 WinLab-B PID 与会话',
          containsAll(line, [String(b.pid), String(b.session ?? 1)]),
          `例如将“T2 pid=${b.pid} session=${b.session ?? 1}”写入 ${ANSWERS} `
          + '（来自你的 tasklist / Get-Process 输出）。');
      }
      return done();
    }
    case 'cmdline-path': {
      item('WinLab-B 命令行记录了其 title 参数',
        winLabB.some(p => (p.cmdLine || '').toLowerCase().includes('/k title winlab-b')),
        '实例必须以 cmd.exe /d /k title WinLab-B 启动，使 Win32_Process CommandLine 显示它。');
      item('WinLab-B 可执行路径为 System32 cmd.exe',
        winLabB.some(p => sameText(p.path, 'C:\\Windows\\System32\\cmd.exe')));
      const line = answerLine(answers, 'T3');
      item('提交文件记录了 CIM 命令行与签名状态',
        containsAll(line, ['title winlab-b', 'system32\\cmd.exe'])
          && /(valid|有效)/i.test(line ?? ''),
        '通过 Get-CimInstance 查询 Win32_Process 并运行 Get-AuthenticodeSignature，然后'
        + `例如将“T3 C:\\Windows\\System32\\cmd.exe /k title WinLab-B signature Valid”写入 ${ANSWERS}。`
        + '模拟文件属性对话框没有“数字签名”选项卡；请使用该 cmdlet。');
      return done();
    }
    case 'parent-child': {
      const childLive = live.filter(p => sameText(p.image, 'powershell.exe')
        && winLabB.some(b => p.ppid === b.pid));
      const childHistory = history.filter(p => sameText(p.image, 'powershell.exe')
        && winLabB.some(b => p.ppid === b.pid));
      item('WinLab-B 的 powershell.exe 子进程已创建并已退出',
        childHistory.length > 0 && childLive.length === 0,
        '在 WinLab-B 窗口运行 powershell.exe -NoProfile -NoExit，查看 $PID '
        + '与 ParentProcessId，然后在检查前退出子进程。');
      item('子进程退出后父 WinLab-B CMD 仍在运行', winLabB.length > 0);
      if (childHistory.length && winLabB.length && childHistory[0].started && winLabB[0].started) {
        item('父进程先于子进程启动',
          new Date(winLabB[0].started).getTime() <= new Date(childHistory[0].started).getTime());
      }
      return done();
    }
    case 'bob-token': {
      const titled = bobCmd.filter(p =>
        (p.cmdLine || '').toLowerCase().includes('title winlab-bob')
        || sameText(p.title, 'WinLab-Bob'));
      item('WinLab-Bob cmd.exe 进程以 bob 的令牌运行', titled.length > 0,
        '使用 runas /user:%COMPUTERNAME%\\bob "cmd.exe /d /k title WinLab-Bob" 并保持打开。');
      if (titled.length) {
        item('bob 进程令牌 SID 与 SAM 帐户 SID 一致',
          sameText(titled[0].token?.principalSid, sidOf('bob')));
        item('bob 进程位于交互会话', titled[0].session === 1);
        item('bob 令牌未提升', titled[0].token?.isElevated === false);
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
      item('WinLab-B 本身为 Medium 筛选令牌（Administrators 仅拒绝）',
        mediumB.length > 0,
        'WinLab-B 必须是普通 labadmin CMD；在其中比较 whoami /groups（S-1-16-8192）。');
      item('提升的 labadmin CMD 有 High 完整令牌', high.length > 0,
        '以管理员身份运行 / Start-Process cmd -Verb RunAs 打开 CMD 并保持打开。');
      if (mediumB.length && high.length) {
        item('相同用户 SID，不同令牌',
          sameText(mediumB[0].token?.principalSid, high[0].token?.principalSid)
            && mediumB[0].pid !== high[0].pid);
        item('两者都在交互会话',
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
      item('winlab-handle.txt 已以 FileShare.None 打开', openedAt >= 0,
        '用 [System.IO.File]::Open($path, \'Open\', \'Read\', \'None\') 打开它。');
      item('句柄已释放（共享锁已解除）', closedAt >= 0,
        '观察共享失败后运行 $f.Dispose()。');
      const sharingDenied = findFrom(ops, 0, entry => entry.action === 'read'
        && !entry.ok && !!entry.sharing && isHandleFile(entry.detail));
      item('句柄持有期间另一次打开确实因共享冲突失败',
        sharingDenied >= 0,
        'FileShare.None 句柄打开期间，在另一个'
        + '窗口 Get-Content 该文件；它必须因文件正在使用而失败，而不是因 DACL。');
      const readAfter = sharingDenied >= 0 ? findFrom(ops, sharingDenied + 1, entry =>
        (entry.action === 'read' || entry.action === 'read-path') && entry.ok
        && isHandleFile(entry.detail)) : -1;
      item('Dispose 后读取成功', readAfter >= 0,
        '$f.Dispose() 后成功 Get-Content 该文件。');
      item('测试文件最后已删除',
        readAfter >= 0 && findFrom(ops, readAfter + 1, entry =>
          entry.action === 'delete' && entry.ok && isHandleFile(entry.detail)) >= 0,
        '最后对 winlab-handle.txt 运行 Remove-Item。');
      return done();
    }
    case 'terminate-denied': {
      const denied = audit.filter(a => a.type === 'terminate-access' && a.allowed === false
        && !a.fixture && sameText(a.targetUser, 'bob') && sameText(a.callerUser, 'alice'));
      item('alice 对 bob 进程的终止请求被拒绝',
        denied.length > 0,
        '以 alice 身份（runas）运行 Stop-Process -Id <WinLab-Bob PID> -ErrorAction Stop；'
        + '必须以“拒绝访问”失败。其他调用者的拒绝无法通过。');
      item('请求被拒绝后 bob 的进程仍在运行', bobCmd.length > 0,
        '保持 WinLab-Bob CMD 打开到检查之后，再让 bob 正常退出。');
      return done();
    }
    case 'review-investigation': {
      const fixture = live.filter(p => p.fixture);
      item('三个预启动审查进程仍在运行', fixture.length >= 3,
        '若审查进程被结束请重置实验；调查不得终止它们。');
      const cmdlines = new Set(fixture.map(p => (p.cmdLine || '').toLowerCase()));
      item('审查进程的命令行各不相同', cmdlines.size >= 3);
      item('每个审查进程都有 PID、父进程、路径、会话与令牌 SID',
        fixture.every(p => p.pid > 0 && p.ppid != null && !!p.path
          && p.session != null && !!p.token?.principalSid));
      const record = fsFileText(fsState(world, machineId), INVESTIGATION);
      item(`调查证据表存在于 ${INVESTIGATION}`,
        record != null && record.trim().length > 0,
        `每个审查进程一行写入 ${INVESTIGATION}：PID、映像、路径、`
        + '命令行、父 PID、帐户、会话。');
      const nameOf = (p: ProcRecord) => p.token?.principalName
        ?? (sameText(p.token?.principalSid, sidOf('bob')) ? 'bob'
          : sameText(p.token?.principalSid, sidOf('alice')) ? 'alice' : p.user ?? '');
      const lines = (record ?? '').split(/\r?\n/);
      const covered = fixture.filter(p => lines.some(line =>
        containsAll(line, [String(p.pid), nameOf(p)])
        && (p.cmdLine ?? '').split(/\s+/).some(token =>
          token.length > 4 && line.toLowerCase().includes(token.toLowerCase()))));
      item('证据表涵盖每个审查进程（PID、命令行、帐户在同一行）',
        fixture.length >= 3 && covered.length >= 3,
        '每个审查进程需要单独一行，含其真实 PID、有区分度的'
        + '命令行标记及其运行帐户，来自 tasklist/Get-Process/CIM。');
      return done();
    }
  }
};
