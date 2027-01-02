import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  queryAudit, ranQuery, samAudit, sameText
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

/**
 * Lab 01 (users and groups) checkpoints. State tasks read the real
 * local SAM; re-enable tasks additionally require the recorded
 * disable in the SAM operation audit (lab.sam), because the final
 * enabled snapshot is identical whether or not the account was ever
 * disabled. Observation tasks bind to command-execution evidence in
 * the tool-query audit (lab.query, published by recordQuery in
 * js/model/system.js): the learner must actually have run the
 * prescribed query (hostname / whoami / net user / net localgroup),
 * combined with live SAM state where the task is about that state
 * (Guest disabled, Administrators has members). No submission file.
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
  const queries = queryAudit(world, machineId);
  /** Successful recorded run of `action` (detail contains parts). */
  const ran = (action: string, ...detailParts: string[]) =>
    ranQuery(queries, action, ...detailParts).some(entry => entry.ok);
  /** Successful recorded run whose detail is exactly `detail`. */
  const ranExact = (action: string, detail: string) =>
    queries.some(entry => entry.ok && entry.action === action
      && sameText(entry.detail, detail));

  switch (params.mode) {
    case 'identity': {
      const host = world?.getMachine(machineId)?.identity.computerName ?? 'WS01';
      item(`已运行 hostname 查看主机名 ${host}`, ran('hostname'),
        '在命令提示符或 PowerShell 中运行 hostname，查看当前主机名。');
      item('已运行 whoami 查看当前用户身份',
        queries.some(entry => entry.ok && entry.action === 'whoami'
          && !(entry.detail ?? '').trim()),
        '运行不带参数的 whoami，查看当前安全上下文中的用户身份（whoami /groups 不算）。');
      return done();
    }
    case 'enumerate': {
      item('已运行 net user 枚举本地用户', ran('net-user-list'),
        '运行不带参数的 net user，列出本地用户帐户。');
      return done();
    }
    case 'guest-state': {
      item('已运行 net user Guest 查看 Guest 帐户属性',
        ranExact('net-user', 'Guest'),
        '运行 net user Guest，观察 Account active 字段判断 Guest 是否启用。');
      const guest = user('Guest');
      item('Guest 帐户存在且已禁用', !!guest && !guest.enabled,
        'Guest 应保持禁用；不要启用内置 Guest 帐户。');
      return done();
    }
    case 'groups': {
      item('已运行 net localgroup 列出本地组', ran('net-localgroup-list'),
        '运行不带参数的 net localgroup，列出本地组（含 Administrators 与 Users）。');
      return done();
    }
    case 'members': {
      const admins = group('Administrators');
      const memberNames = (admins?.members ?? [])
        .map(sid => Object.values(sam.users).find(u => sameText(u.sid, sid))?.name)
        .filter((name): name is string => !!name);
      item('Administrators 组存在且有成员', memberNames.length > 0,
        'Administrators 组应存在且至少有一名成员。');
      item('已运行 net localgroup Administrators 查看组成员',
        ranExact('net-localgroup', 'Administrators'),
        '运行 net localgroup Administrators，查看 Administrators 组的全部成员。');
      return done();
    }
    case 'token-groups': {
      item('已在普通（未提升）窗口运行 whoami /groups 查看令牌中的组',
        queries.some(entry => entry.ok && entry.action === 'whoami'
          && sameText(entry.detail, '/groups') && !entry.elevated),
        '在普通（未提升）窗口运行 whoami /groups，观察 Administrators '
        + '（S-1-5-32-544）在筛选令牌中为 deny only（仅拒绝）；'
        + '提升窗口运行的结果不算。');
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
