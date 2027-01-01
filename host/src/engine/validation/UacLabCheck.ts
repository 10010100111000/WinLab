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
    item('WS01 桌面正在运行', false, '先登录 WS01。');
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
      item('labadmin 普通 shell 为 Medium 筛选令牌（Administrators 仅拒绝）',
        filtered.length > 0, '以 labadmin 打开普通 CMD/PowerShell。');
      item('C:\\WinLab\\Protected 存在且已从筛选 shell 列出/读取',
        !!uac.protectedDir && ops.some(entry => entry.ok
          && sameText(entry.principalName, 'labadmin') && !entry.isElevated
          && ((entry.action === 'list' && sameText(entry.detail, PROTECTED))
            || (entry.action === 'read' && (entry.detail ?? '').toLowerCase()
              .startsWith(PROTECTED.toLowerCase())))),
        '在普通窗口 dir C:\\WinLab\\Protected 应成功。');
      item('从筛选令牌写入 normal.txt 确实被拒绝',
        ops.some(entry => (entry.action === 'write' || entry.action === 'append')
          && !entry.ok && sameText(entry.detail, `${PROTECTED}\\normal.txt`)
          && sameText(entry.principalName, 'labadmin') && !entry.isElevated
          && entry.integrityLevel === 'Medium'),
        '在普通窗口 echo normal > C:\\WinLab\\Protected\\normal.txt 必须被拒绝。');
      item('normal.txt 未被创建', !uac.normalFile,
        '筛选令牌写入必须以“拒绝访问”失败。');
      return done();
    }
    case 'elevated-write': {
      item('提升的 labadmin shell 为 High 完整令牌', elevated.length > 0,
        '以管理员身份运行 CMD/PowerShell 并同意。');
      item('普通 shell 仍被筛选（提升按进程）', filtered.length > 0);
      const credentialsAt = elevations.find(entry => entry.result === 'approved-credentials')?.at;
      item('elevated.txt 在本任务中由 High 提升 labadmin 令牌写入',
        !!uac.elevatedFile && ops.some(entry =>
          (entry.action === 'write' || entry.action === 'append') && entry.ok
          && sameText(entry.detail, `${PROTECTED}\\elevated.txt`)
          && sameText(entry.principalName, 'labadmin')
          && !!entry.isElevated && entry.integrityLevel === 'High'
          && (credentialsAt == null || !entry.at
            || new Date(entry.at).getTime() < credentialsAt)),
        '在同意提升的窗口：echo elevated > C:\\WinLab\\Protected\\elevated.txt');
      return done();
    }
    case 'dual-token': {
      item('筛选与提升 shell 中用户 SID 相同',
        filtered.length > 0 && elevated.length > 0
          && sameText(filtered[0].token?.principalSid, elevated[0].token?.principalSid)
          && filtered[0].pid !== elevated[0].pid);
      item('筛选令牌 Medium，提升令牌 High',
        filtered.length > 0 && elevated.length > 0);
      const childOf = (parents: ProcRecord[], level: string) => shells.some(p =>
        parents.some(parent => p.ppid === parent.pid)
        && sameText(p.token?.principalSid, adminSid)
        && p.token?.integrityLevel === level);
      item('从筛选 shell 启动的子进程继承 Medium',
        childOf(filtered, 'Medium'),
        '在普通窗口启动 powershell 并查看 whoami /groups（Medium）。'
        + '模拟任务管理器没有“提升”列；请使用 whoami。');
      item('从提升 shell 启动的子进程继承 High',
        childOf(elevated, 'High'),
        '在提升窗口启动 powershell 并查看 whoami /groups（High）。');
      return done();
    }
    case 'integrity-label': {
      item('C:\\WinLab\\integrity.txt 存在且带 High 强制标签',
        !!uac.integrityFile && uac.integrityLabel === 'High',
        'icacls C:\\WinLab\\integrity.txt /setintegritylevel H（提升窗口）。');
      item('DACL 授予 Users“修改”，因此只有 MIC 能阻止 Medium 追加',
        (uac.integrityAces ?? []).some(ace => ace.type === 'allow'
          && sameText(ace.sid, USERS_SID) && ace.rights === 'M'),
        '设置标签前 icacls C:\\WinLab\\integrity.txt /grant *S-1-5-32-545:(M)。');
      const path = 'C:\\WinLab\\integrity.txt';
      item('Medium shell 成功读取 integrity.txt',
        ops.some(entry => entry.action === 'read' && entry.ok
          && sameText(entry.detail, path) && entry.integrityLevel === 'Medium'),
        '在普通窗口 type C:\\WinLab\\integrity.txt 应成功。');
      item('尽管 DACL 为“修改”，Medium 追加确实被拒绝（No Write Up）',
        ops.some(entry => (entry.action === 'append' || entry.action === 'write')
          && !entry.ok && sameText(entry.detail, path)
          && entry.integrityLevel === 'Medium'),
        '在普通窗口 echo test >> C:\\WinLab\\integrity.txt 必须失败。');
      item('High shell 成功向 integrity.txt 追加',
        ops.some(entry => (entry.action === 'append' || entry.action === 'write')
          && entry.ok && sameText(entry.detail, path)
          && entry.integrityLevel === 'High' && !!entry.isElevated),
        '在提升窗口向 integrity.txt 追加；应成功。');
      return done();
    }
    case 'credential-elevation': {
      const cancelled = elevationAt(0, 'bob', 'credentials', 'cancelled');
      const approved = cancelled >= 0
        ? elevationAt(cancelled + 1, 'bob', 'credentials', 'approved-credentials') : -1;
      item('bob 取消了凭据提示，然后以 labadmin 凭据批准',
        cancelled >= 0 && approved > cancelled,
        '以 bob 身份以管理员身份运行：取消第一个提示，然后重复并'
        + '输入 labadmin 凭据。');
      item('提升 shell 以 labadmin 运行，不是 bob', elevated.length > 0);
      item('bob 普通 shell 令牌未变（未提升）', bobShells.length > 0,
        '保持 bob 普通 CMD 打开。');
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
      item('labadmin 在本任务中取消了同意提示，然后批准了新的提示',
        segmented,
        '回到 labadmin：Start-Process cmd -Verb RunAs，取消；重复并同意。'
        + 'Task 2 的批准与 Task 5 的凭据批准在此不计。');
      item('批准后提升 shell 存在', elevated.length > 0);
      item('普通 Medium shell 仍存在以供比较', filtered.length > 0,
        '不带 -Verb RunAs 的 Start-Process cmd 保持 Medium；保留两个窗口。');
      return done();
    }
    case 'uac-policy': {
      const p = machine ? readConfiguredUacPolicy(machine) : (uac.policy ?? {});
      item('EnableLUA = 1（管理员批准模式开启）', p.EnableLUA === 1);
      item('ConsentPromptBehaviorAdmin = 5（默认）', p.ConsentPromptBehaviorAdmin === 5);
      item('ConsentPromptBehaviorUser = 3（凭据）', p.ConsentPromptBehaviorUser === 3);
      item('PromptOnSecureDesktop = 1', p.PromptOnSecureDesktop === 1);
      item('FilterAdministratorToken = 0（内置 Administrator 豁免）',
        p.FilterAdministratorToken === 0);
      const line = answerLine(fsFileText(fsState(world, machineId), ANSWERS), 'T7');
      item('提交文件记录了查询到的全部五个策略值',
        containsAll(line, [
          'enablelua=1', 'consentpromptbehavioradmin=5',
          'consentpromptbehavioruser=3', 'promptonsecuredesktop=1',
          'filteradministratortoken=0'
        ]),
        '查询注册表项（Get-ItemProperty ...\\Policies\\System），例如将'
        + `“T7 EnableLUA=1 ConsentPromptBehaviorAdmin=5 ConsentPromptBehaviorUser=3 `
        + `PromptOnSecureDesktop=1 FilterAdministratorToken=0”写入 ${ANSWERS}。`);
      return done();
    }
    case 'review-investigation': {
      item('labadmin 普通（Medium 筛选）窗口存在', filtered.length > 0,
        '为本任务重建三个窗口：labadmin 普通、labadmin '
        + '提升，以及 bob 普通（runas /user:WS01\\bob cmd）。');
      item('labadmin 提升（High）窗口存在', elevated.length > 0);
      item('bob 普通窗口存在', bobShells.length > 0,
        '用 runas /user:WS01\\bob cmd 启动 bob；不要注销 labadmin。');
      item('同意与凭据两种提升均已记录',
        elevations.some(entry => entry.result === 'approved-consent')
          && elevations.some(entry => entry.result === 'approved-credentials'));
      item('Protected 中 elevated.txt 存在，normal.txt 不存在',
        !!uac.elevatedFile && !uac.normalFile);
      item('integrity.txt High 标签完好', uac.integrityLabel === 'High');
      const record = fsFileText(fsState(world, machineId), INVESTIGATION);
      item(`证据表存在于 ${INVESTIGATION}`,
        record != null && record.trim().length > 0,
        `将三窗口证据表写入 ${INVESTIGATION}。`);
      item('证据表引用了两个 SID、Medium/High 与 deny-only',
        containsAll(record, [adminSid ?? 'labadmin-sid', bobSid ?? 'bob-sid', 'medium', 'high'])
          && /(deny only|deny-only|仅拒绝|仅用于拒绝)/i.test(record ?? ''),
        '对每个窗口记录用户 SID、Administrators 属性与完整性级别。');
      item('记录回答了为何组成员关系不是进程权限',
        /(过滤|filtered|deny only|deny-only|仅拒绝)/i.test(record ?? '')
          && /(完整性|integrity|high)/i.test(record ?? '')
          && /(dacl|访问控制|对象)/i.test(record ?? ''),
        '回答两个问题：Administrators 成员关系与筛选令牌，'
        + '以及 High 完整性与对象 DACL。');
      return done();
    }
  }
};
