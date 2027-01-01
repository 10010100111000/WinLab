import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, fileOps, findFrom, fsFileText, fsNodeAt,
  fsState, samAudit, sameText
} from './labAudit';

export const SID_LAB_CHECK = 'machine.sidLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'identity-sid', 'sid-structure', 'compare-accounts', 'builtin-identities',
    'renamed-anna', 'acl-anna', 'acl-alice', 'recreated-alice',
    'users-group-grant', 'local-vs-domain', 'investigation'
  ])
});

const ADMINS_SID = 'S-1-5-32-544';
const USERS_SID = 'S-1-5-32-545';
const SYSTEM_SID = 'S-1-5-18';
const EVERYONE_SID = 'S-1-1-0';
const ANSWERS = 'C:\\Users\\labadmin\\lab02-answers.txt';
const INVESTIGATION = 'C:\\Users\\labadmin\\investigation.txt';
const NOTE = 'C:\\WinLab-SID\\note.txt';

/**
 * Lab 02 (SID) checkpoints. Observation tasks submit concrete SID
 * values in lab02-answers.txt, compared against the live SAM.
 * Sequence tasks bind identity through the SAM operation audit
 * (lab.sam): rename must be a recorded rename of the same SID
 * (delete+create a fresh anna fails), and delete+recreate must show
 * the deleted SID matching the stale ACE and the created SID
 * matching the new account. File reads are proven by the
 * file-operation audit (lab.fileOps) with the reader's principal
 * SID, so "actually read it as anna/alice" is checked, not assumed.
 */
export const checkSidLab: CustomCheckHandler = async (input, { lab, world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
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
  const fs = fsState(world, machineId);
  const folder = fsNodeAt(fs, 'C:\\WinLab-SID');
  const aces = folder?.security?.aces ?? [];
  const allowAce = (sid: string | undefined, rights?: string) => !!sid && aces.some(ace =>
    ace.type === 'allow' && sameText(ace.sid, sid) && (!rights || ace.rights === rights));
  const answers = fsFileText(fs, ANSWERS);
  const answerItem = (prefix: string, label: string, needles: string[], hint: string) => {
    const line = answerLine(answers, prefix);
    item(label, containsAll(line, needles),
      line == null
        ? `将 ${prefix} 结果行写入 ${ANSWERS}（${hint}）。`
        : `${ANSWERS} 的 ${prefix} 行必须记录：${hint}。`);
  };
  const audit = samAudit(world, machineId);
  const ops = fileOps(world, machineId);
  const readNote = (principal: string, ok: boolean, sid?: string) => ops.some(entry =>
    entry.action === 'read' && entry.ok === ok
    && sameText(entry.detail, NOTE)
    && sameText(entry.principalName, principal)
    && (!sid || sameText(entry.principalSid, sid)));
  const domainSid = sam.machineSid;

  switch (mode) {
    case 'identity-sid': {
      const admin = user('labadmin');
      answerItem('T1', '提交文件记录了 labadmin 帐户名与 SID',
        ['labadmin', admin?.sid ?? 'S-1-5-21-'],
        `whoami /user 输出，例如“T1 WS01\\labadmin ${admin?.sid ?? '<SID>'}”`);
      return done();
    }
    case 'sid-structure': {
      const admin = user('labadmin');
      const rid = admin?.sid.split('-').pop() ?? '';
      answerItem('T2', '提交文件将 SID 拆为帐户域 SID 与 RID',
        [domainSid, rid],
        `例如“T2 Revision 1 Authority 5 AccountDomainSid ${domainSid} RID ${rid}”`);
      return done();
    }
    case 'compare-accounts': {
      const alice = user('alice'), bob = user('bob');
      answerItem('T3', '提交文件记录了 alice 与 bob 的 SID 及其共享的帐户域 SID',
        [alice?.sid ?? 'alice-sid', bob?.sid ?? 'bob-sid', domainSid],
        'alice 与 bob 的 Get-LocalUser SID 以及 AccountDomainSid');
      return done();
    }
    case 'builtin-identities': {
      const builtinAdmin = Object.values(sam.users)
        .find(u => u.sid.toLowerCase() === `${domainSid}-500`.toLowerCase());
      item('内置 Administrator 在帐户域中的 RID 为 500', !!builtinAdmin);
      answerItem('T4', '提交文件记录了 RID 500 帐户 SID 与 Administrators S-1-5-32-544',
        [`${domainSid}-500`, ADMINS_SID],
        `例如“T4 Administrator ${domainSid}-500 Administrators ${ADMINS_SID}”`);
      return done();
    }
    case 'renamed-anna': {
      const anna = user('anna');
      item('anna 存在且已启用', !!anna && anna.enabled,
        '将 alice 重命名为 anna（lusrmgr 或 Rename-LocalUser）；重命名后的帐户保持启用。');
      item('alice 不再以旧名存在', !user('alice'),
        'alice 仍然存在；应重命名该帐户，而不是新建一个。');
      if (anna) {
        item('重命名已按同一 SID 记录（不是删除后重建）',
          audit.some(entry => entry.ok && entry.action === 'sam-user.rename'
            && sameText(entry.detail, 'alice -> anna')
            && sameText(entry.targetSid, anna.sid)),
          '重命名现有 alice 帐户以保留其 SID；删除 alice 再'
          + '新建 anna 会得到新 SID，无法通过。');
      }
      return done();
    }
    case 'acl-anna': {
      const anna = user('anna');
      item('anna 存在', !!anna, '先将 alice 重命名为 anna（Task 5）。');
      item('C:\\WinLab-SID 存在且已禁用继承（受保护 DACL）',
        !!folder?.security?.protected,
        '创建 C:\\WinLab-SID 并关闭继承：icacls C:\\WinLab-SID /inheritance:r');
      item('DACL 按 SID 授予 anna 恰好“读取和执行”(RX)',
        allowAce(anna?.sid, 'RX'),
        `授予 anna 的 SID RX：icacls C:\\WinLab-SID /grant:r "*<anna SID>:(OI)(CI)RX" `
        + '（完全控制或写入与任务不符）。');
      item('Administrators 与 SYSTEM 保留完全控制',
        allowAce(ADMINS_SID, 'F') && allowAce(SYSTEM_SID, 'F'),
        '授予 *S-1-5-32-544:(OI)(CI)F 与 *S-1-5-18:(OI)(CI)F。');
      item('DACL 未授予 Users 或 Everyone',
        !allowAce(USERS_SID) && !allowAce(EVERYONE_SID),
        '移除继承的 Users/Everyone 访问，使只有被授予的 SID 能读取。');
      const note = fsNodeAt(fs, NOTE);
      item('note.txt 存在且含 SID 实验内容',
        !!note && (note.content ?? '').includes('SID lab'),
        "创建包含 'SID lab' 的 C:\\WinLab-SID\\note.txt。");
      return done();
    }
    case 'acl-alice': {
      const alice = user('alice');
      item('anna 已改回 alice（alice 存在，anna 已消失）',
        !!alice && !user('anna'),
        '将 anna 改回 alice（Rename-LocalUser）。');
      if (alice) {
        item('改回已按同一 SID 记录',
          audit.some(entry => entry.ok && entry.action === 'sam-user.rename'
            && sameText(entry.detail, 'anna -> alice')
            && sameText(entry.targetSid, alice.sid)),
          '将同一帐户改回；不要删除后重建。');
        item('改回后 DACL ACE 仍授予 alice 恰好 RX',
          allowAce(alice.sid, 'RX'),
          '该 ACE 必须仍匹配 alice 未变的 SID。');
        item('note.txt 确实以 anna 身份读过、又以 alice 身份读过',
          readNote('anna', true, alice.sid) && readNote('alice', true, alice.sid),
          '改回前以 anna 身份（runas）读取 C:\\WinLab-SID\\note.txt，'
          + '然后再以 alice 身份读取；两次读取都必须成功。');
      }
      return done();
    }
    case 'recreated-alice': {
      const alice = user('alice');
      item('alice 存在且已启用', !!alice && alice.enabled,
        '删除 alice 并新建 alice（Remove-LocalUser / New-LocalUser），保持启用。');
      if (!alice) return done();
      const deletedAt = findFrom(audit, 0, entry => entry.ok
        && entry.action === 'sam-user.delete' && sameText(entry.detail, 'alice')
        && !!entry.targetSid && !sameText(entry.targetSid, alice.sid));
      const oldSid = deletedAt >= 0 ? audit[deletedAt].targetSid! : null;
      const createdAt = deletedAt >= 0 ? findFrom(audit, deletedAt + 1, entry => entry.ok
        && entry.action === 'sam-user.create' && sameText(entry.detail, 'alice')
        && sameText(entry.targetSid, alice.sid)) : -1;
      item('alice 已删除并重建为新帐户（新 SID）',
        deletedAt >= 0 && createdAt > deletedAt,
        '删除旧 alice 并新建 alice；用其他临时帐户制造'
        + '残留 ACE 无法通过。');
      item('DACL 保留已删除帐户 SID 的残留 RX ACE',
        !!oldSid && allowAce(oldSid, 'RX'),
        '原 ACE 必须仍指向旧 SID。');
      item('新 alice 的 SID 在文件夹上没有直接 ACE', !allowAce(alice.sid),
        '不要直接授予新 alice；要点是旧 ACE 不再匹配。');
      const users = group('Users'), admins = group('Administrators');
      item('新 alice 在 Users 中且不在 Administrators 中',
        !!users?.members.some(sid => sameText(sid, alice.sid))
          && !admins?.members.some(sid => sameText(sid, alice.sid)),
        '重建的普通帐户只属于 Users。');
      item('以新 alice 身份读取 note.txt 确实被拒绝',
        readNote('alice', false, alice.sid),
        '以新 alice 身份（runas）尝试读取 C:\\WinLab-SID\\note.txt；必须被拒绝。');
      return done();
    }
    case 'users-group-grant': {
      const alice = user('alice');
      item('DACL 授予 BUILTIN\\Users 恰好 RX',
        allowAce(USERS_SID, 'RX'),
        "授予组 SID：icacls C:\\WinLab-SID /grant '*S-1-5-32-545:(OI)(CI)RX' "
        + '（完全控制与任务不符）。');
      item('note.txt 已通过组 SID 以 alice 身份成功读取',
        !!alice && readNote('alice', true, alice.sid),
        '授予 Users 后，再以新 alice 身份读取 C:\\WinLab-SID\\note.txt。');
      return done();
    }
    case 'local-vs-domain': {
      const line = answerLine(answers, 'T10');
      item('提交文件判定 WS01\\alice、CLIENT01\\alice 与 CORP\\alice 为不同主体',
        containsAll(line, ['ws01\\alice', 'corp\\alice'])
          && /(不同|不是同一|not the same|different)/i.test(line ?? ''),
        `例如将“T10 WS01\\alice CLIENT01\\alice CORP\\alice 不是同一主体，RID 相同也不等价”写入 ${ANSWERS}。`);
      return done();
    }
    case 'investigation': {
      const alice = user('alice');
      const stale = aces.find(ace => ace.type === 'allow'
        && /^S-1-5-21-/i.test(ace.sid)
        && !Object.values(sam.users).some(u => sameText(u.sid, ace.sid)));
      const record = fsFileText(fs, INVESTIGATION);
      item(`调查记录存在于 ${INVESTIGATION}`, record != null && record.trim().length > 0,
        `将调查记录写入 ${INVESTIGATION}。`);
      item('记录引用了旧（残留 ACE）SID 与新 alice SID',
        containsAll(record, [stale?.sid ?? 'old-sid', alice?.sid ?? 'new-sid']),
        '写入 icacls / Get-LocalUser 的两个 SID，以证明不匹配。');
      item('记录引用了 Users 组 SID 并建议使用专用业务组',
        containsAll(record, [USERS_SID])
          && /(业务组|指定组|专用组|business group|dedicated group)/i.test(record ?? ''),
        '说明 Task 9 的组 SID 访问，并建议授予专用'
        + '业务组，而不是全部普通用户。');
      item('Users 组 RX 授权仍然存在', allowAce(USERS_SID, 'RX'),
        '保留 Task 9 的 Users RX 授权。');
      return done();
    }
  }
};
