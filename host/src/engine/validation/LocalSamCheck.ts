import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, fsFileText, fsState, samAudit, sameText
} from './labAudit';

export const LOCAL_SAM_CHECK = 'machine.localSam';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'identity', 'enumerate', 'guest-state', 'groups', 'members',
    'token-groups', 'account'
  ]).optional(),
  user: z.string().min(1).optional(),
  enabled: z.boolean().optional(),
  group: z.string().min(1).optional(),
  fullName: z.string().optional(),
  description: z.string().optional(),
  mustChange: z.boolean().optional(),
  /** Re-enable tasks: current enabled state alone also matches
   *  "never disabled", so require a recorded disable of this exact
   *  account (same SID) in the SAM operation audit. */
  requireDisableHistory: z.boolean().optional()
});

const ANSWERS = 'C:\\Users\\labadmin\\lab01-answers.txt';

/**
 * Lab 01 (users and groups) checkpoints. State tasks read the real
 * local SAM; re-enable tasks additionally require the recorded
 * disable in the SAM operation audit (lab.sam), because the final
 * enabled snapshot is identical whether or not the account was ever
 * disabled. Observation tasks have a submission file
 * (lab01-answers.txt): each task's line must carry the concrete
 * values the learner observed, compared against the live SAM /
 * hostname, so "record X" is checked rather than assumed.
 */
export const checkLocalSam: CustomCheckHandler = async (input, { lab, world }) => {
  const params = parametersSchema.parse(input);
  const { machineId } = params;
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const sam = lab.runtimeState.machines[machineId]?.localSam;
  if (!sam) {
    item('本地 SAM 状态可用', false, `机器“${machineId}”没有本地 SAM 状态。`);
    return done();
  }
  const user = (name: string) => Object.values(sam.users).find(u => sameText(u.name, name));
  const group = (name: string) => Object.values(sam.groups).find(g => sameText(g.name, name));
  const answers = fsFileText(fsState(world, machineId), ANSWERS);
  const answerItem = (prefix: string, label: string, needles: string[], hint: string) => {
    const line = answerLine(answers, prefix);
    item(label, containsAll(line, needles),
      line == null
        ? `将 ${prefix} 结果行写入 ${ANSWERS}（${hint}）。`
        : `${ANSWERS} 的 ${prefix} 行必须记录：${hint}。`);
  };

  switch (params.mode) {
    case 'identity': {
      const host = world?.getMachine(machineId)?.identity.computerName ?? 'WS01';
      answerItem('T1', `提交文件记录了主机名 ${host} 与身份 ${host}\\labadmin`,
        [host, 'labadmin'], `主机名与 whoami 输出，例如“T1 ${host} ${host}\\labadmin”`);
      return done();
    }
    case 'enumerate': {
      const names = ['Administrator', 'Guest', 'labadmin'].filter(name => user(name));
      answerItem('T2', '提交文件列出了枚举到的本地用户',
        names, `net user 列表，例如“T2 ${names.join(' ')}”`);
      return done();
    }
    case 'guest-state': {
      const guest = user('Guest');
      item('Guest 帐户存在且已禁用', !!guest && !guest.enabled,
        'Guest 应保持禁用；不要启用内置 Guest 帐户。');
      const line = answerLine(answers, 'T3');
      item('提交文件说明 Guest 已禁用并写明 Account active 字段',
        containsAll(line, ['guest', 'account active'])
          && /(false|no\b|disabled|禁用|未启用)/i.test(line ?? ''),
        `例如将“T3 Guest disabled, Account active: No”写入 ${ANSWERS}。`);
      return done();
    }
    case 'groups': {
      answerItem('T4', '提交文件在本地组中列出了 Administrators 与 Users',
        ['administrators', 'users'], 'net localgroup 列表，例如“T4 Administrators Users ...”');
      return done();
    }
    case 'members': {
      const admins = group('Administrators');
      const memberNames = (admins?.members ?? [])
        .map(sid => Object.values(sam.users).find(u => sameText(u.sid, sid))?.name)
        .filter((name): name is string => !!name);
      item('Administrators 组存在且有成员', memberNames.length > 0);
      answerItem('T5', '提交文件记录了 Administrators 的全部成员',
        memberNames, `net localgroup Administrators 成员，例如“T5 ${memberNames.join(' ')}”`);
      return done();
    }
    case 'token-groups': {
      const line = answerLine(answers, 'T10');
      item('提交文件记录了 Administrators S-1-5-32-544 在筛选令牌中为 deny-only（仅拒绝）',
        containsAll(line, ['s-1-5-32-544'])
          && /(deny only|deny-only|仅拒绝|仅用于拒绝)/i.test(line ?? ''),
        '在普通（未提升）窗口运行 whoami /groups，例如将 '
        + `"T10 S-1-5-32-544 deny only" 写入 ${ANSWERS}。`);
      return done();
    }
    default: {
      const userName = params.user ?? '';
      const account = user(userName);
      item(`本地用户 ${userName} 存在`, !!account,
        `在 ${machineId} 上创建本地用户“${userName}”。`);
      if (!account) return done();
      if (params.enabled !== undefined) {
        item(`本地用户 ${userName} 已${params.enabled ? '启用' : '禁用'}`,
          account.enabled === params.enabled,
          `“${userName}”当前已${account.enabled ? '启用' : '禁用'}。`);
      }
      if (params.fullName !== undefined) {
        item(`${userName} 的全名为“${params.fullName}”`,
          sameText(account.fullName, params.fullName),
          `设置全名（lusrmgr 属性或 net user ${userName} /fullname:"${params.fullName}"）。`);
      }
      if (params.description !== undefined) {
        item(`${userName} 的描述为“${params.description}”`,
          sameText(account.description, params.description),
          `设置描述（net user ${userName} /comment:"${params.description}"）。`);
      }
      if (params.mustChange !== undefined) {
        item(`${userName} 的“下次登录须更改密码”已${params.mustChange ? '设置' : '取消设置'}`,
          !!account.mustChange === params.mustChange,
          params.mustChange
            ? '勾选“用户下次登录时须更改密码”。'
            : '不要勾选“用户下次登录时须更改密码”。');
      }
      if (params.group) {
        const grp = group(params.group);
        item(`本地组 ${params.group} 存在`, !!grp,
          `在 ${machineId} 上创建本地组“${params.group}”。`);
        if (grp) {
          item(`${userName} 是 ${params.group} 的成员`,
            grp.members.some(sid => sameText(sid, account.sid)),
            `将“${userName}”添加到本地组“${params.group}”。`);
        }
      }
      if (params.requireDisableHistory) {
        const audit = samAudit(world, machineId);
        const disabledAt = audit.findIndex(entry => entry.ok
          && entry.action === 'sam-user.update'
          && sameText(entry.detail, userName)
          && sameText(entry.targetSid, account.sid)
          && entry.targetEnabled === false);
        item(`${userName} 在重新启用前确实被禁用过`,
          disabledAt >= 0 && account.enabled,
          `先禁用 ${userName}（net user ${userName} /active:no），检查该任务，`
          + '然后重新启用；仅凭最终启用状态不能证明禁用发生过。');
      }
      return done();
    }
  }
};
