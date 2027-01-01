import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, fileOps, findFrom, fsFileText, fsState, sameText,
  type FsNode
} from './labAudit';

export const ACCESS_LAB_CHECK = 'machine.accessLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'bob-read-write', 'descriptor-gui', 'department-permissions',
    'modify-not-full', 'inheritance-archive', 'deny-write',
    'owner-administrators', 'effective-access', 'review-investigation'
  ])
});

const ADMINS_SID = 'S-1-5-32-544';
const SYSTEM_SID = 'S-1-5-18';
const USERS_SID = 'S-1-5-32-545';
const RESEARCH = 'C:\\WinLab\\Research';
const NOTE = `${RESEARCH}\\note.txt`;
const REVIEW = 'C:\\WinLab\\Review';
const ANSWERS = 'C:\\Users\\labadmin\\lab04-answers.txt';
const BOB_RECORD = 'C:\\Users\\bob\\lab04-investigation.txt';

/**
 * Lab 04 (file access permissions) checkpoints. DACL state is read
 * from the real SAM + os.fs descriptors; the experiential parts
 * (bob reads but cannot write, alice creates/deletes but cannot
 * change the DACL, charlie reaches note.txt but not Archive, bob's
 * Deny Write in action, the review investigation) are proven by the
 * file-operation audit (lab.fileOps) with the acting principal, so a
 * passing check means those accesses really happened under those
 * tokens. The investigation record is a submission file checked
 * against the live fixture DACLs.
 */
export const checkAccessLab: CustomCheckHandler = async (input, { lab, world }) => {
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
  const root = fs?.drives?.C;
  if (!root) {
    item('WS01 文件系统已初始化', false,
      `先打开 WS01 桌面；${RESEARCH} 在机器文件系统首次创建时预置。`);
    return done();
  }
  const child = (node: FsNode | undefined, name: string) => node?.children?.[name.toLowerCase()];
  const at = (...segments: string[]) =>
    segments.reduce<FsNode | undefined>((node, segment) => child(node, segment), root);
  const research = at('WinLab', 'Research');
  const note = child(research, 'note.txt');
  const acesOf = (node: FsNode | undefined) => node?.security?.aces ?? [];
  const allow = (node: FsNode | undefined, sid: string | undefined, rights?: string) =>
    !!sid && acesOf(node).some(ace => ace.type === 'allow' && sameText(ace.sid, sid)
      && (!rights || ace.rights === rights));
  const ops = fileOps(world, machineId);
  const did = (action: string[], path: string, principal: string, ok: boolean, from = 0) =>
    findFrom(ops, from, entry => action.includes(entry.action) && entry.ok === ok
      && sameText(entry.detail, path) && sameText(entry.principalName, principal));
  const fixtureMissing = () => {
    item(`${RESEARCH} 存在且带 DACL`, false,
      `打开 WS01 桌面使 ${RESEARCH} 预置，或重置实验恢复预置文件。`);
    return done();
  };

  switch (mode) {
    case 'bob-read-write': {
      if (!note?.security) return fixtureMissing();
      item('bob 确实成功读取了 note.txt',
        did(['read'], NOTE, 'bob', true) >= 0,
        '以 bob 登录并读取 C:\\WinLab\\Research\\note.txt（Get-Content）。');
      item('bob 确实尝试写入 note.txt 并被拒绝',
        did(['write', 'append'], NOTE, 'bob', false) >= 0,
        '以 bob 身份对 note.txt 执行 Add-Content 必须以“拒绝访问”失败。');
      item('note.txt 内容未被拒绝的写入改变',
        (note.content ?? '').includes('Research draft') && !(note.content ?? '').includes('Bob edit'),
        '被拒绝的追加不得改变文件。');
      return done();
    }
    case 'descriptor-gui': {
      if (!note?.security) return fixtureMissing();
      item('已查看 note.txt 的安全描述符（Get-Acl / 安全选项卡）',
        did(['get-acl'], NOTE, 'labadmin', true) >= 0,
        '以 labadmin 对 note.txt 运行 Get-Acl，并打开“属性 > 安全 > 高级”。');
      item('note.txt 通过继承 ACE 授予 BUILTIN\\Users“读取和执行”',
        acesOf(note).some(ace => ace.type === 'allow' && sameText(ace.sid, USERS_SID)
          && ace.rights === 'RX' && !!ace.inherited),
        '这个继承的 Users ACE 就是 bob 未被点名也能读取的原因。');
      item('note.txt 的所有者为 Administrators',
        sameText(note.security.owner, ADMINS_SID),
        '在高级安全设置或 (Get-Acl).Owner 中查看所有者。');
      return done();
    }
    case 'department-permissions': {
      if (!research?.security || !note?.security) return fixtureMissing();
      const readers = group('ResearchReaders');
      const editors = group('ResearchEditors');
      item('ResearchReaders 组存在且 bob 为成员',
        !!readers && !!user('bob') && readers.members.includes(user('bob')!.sid),
        '预置 ResearchReaders 组应包含 bob；检查本地组成员关系。');
      item('ResearchEditors 组存在且 alice 为成员',
        !!editors && !!user('alice') && editors.members.includes(user('alice')!.sid),
        '预置 ResearchEditors 组应包含 alice；检查本地组成员关系。');
      item(`${RESEARCH} 授予 ResearchReaders“读取和执行”(OI)(CI)`,
        !!readers && acesOf(research).some(ace => ace.type === 'allow' && sameText(ace.sid, readers.sid)
          && ace.rights === 'RX' && ace.oi && ace.ci),
        '在 C:\\WinLab\\Research 上授予 ResearchReaders:(OI)(CI)RX（icacls 或安全选项卡“编辑”）。');
      item(`${RESEARCH} 授予 ResearchEditors“修改”(OI)(CI)`,
        !!editors && acesOf(research).some(ace => ace.type === 'allow' && sameText(ace.sid, editors.sid)
          && ace.rights === 'M' && ace.oi && ace.ci),
        '在 C:\\WinLab\\Research 上授予 ResearchEditors:(OI)(CI)M。');
      item('原 Users“读取和执行”ACE 已从 Research 移除',
        !allow(research, USERS_SID),
        '移除 Users ACE（icacls /remove:g *S-1-5-32-545），使 charlie 不再通过 Users 读取。');
      item('SYSTEM 与 Administrators 在 Research 上保留完全控制',
        allow(research, SYSTEM_SID, 'F') && allow(research, ADMINS_SID, 'F'),
        '在 C:\\WinLab\\Research 上保留 SYSTEM 与 Administrators 的完全控制。');
      item('note.txt 已继承部门权限（继承的 readers RX、editors M、无 Users）',
        !!readers && !!editors
          && acesOf(note).some(ace => ace.type === 'allow' && sameText(ace.sid, readers.sid)
            && ace.rights === 'RX' && !!ace.inherited)
          && acesOf(note).some(ace => ace.type === 'allow' && sameText(ace.sid, editors.sid)
            && ace.rights === 'M' && !!ace.inherited)
          && !allow(note, USERS_SID),
        'note.txt 必须继承新的 Research DACL（ACE 标为继承）；'
        + '在文件上显式设置相同权限无法通过。');
      return done();
    }
    case 'modify-not-full': {
      if (!research?.security || !note?.security) return fixtureMissing();
      const editors = group('ResearchEditors');
      const alice = user('alice');
      item('note.txt 的所有者为 Administrators',
        sameText(note.security.owner, ADMINS_SID),
        '本任务中 note.txt 必须仍归 Administrators 所有；不要取得所有权。');
      item('ResearchEditors 对 note.txt 只有“修改”，不是完全控制',
        !!editors && allow(note, editors.sid, 'M') && !allow(note, editors.sid, 'F')
          && !allow(note, alice?.sid, 'F'),
        'alice（通过 ResearchEditors）应只持有“修改”。');
      const testFile = `${RESEARCH}\\alice-test.txt`;
      const created = did(['write', 'append'], testFile, 'alice', true);
      item('alice 确实在 Research 中创建了 alice-test.txt', created >= 0,
        '以 alice 登录并创建 C:\\WinLab\\Research\\alice-test.txt。');
      item('alice 确实又删除了 alice-test.txt',
        created >= 0 && did(['delete'], testFile, 'alice', true, created + 1) >= 0
          && !child(research, 'alice-test.txt'),
        '以 alice 身份编辑后删除 alice-test.txt；删除后再检查。');
      item('alice 尝试更改 note.txt DACL 并被拒绝（“修改”不是完全控制）',
        did(['security-edit'], NOTE, 'alice', false) >= 0,
        '以 alice 身份尝试 icacls C:\\WinLab\\Research\\note.txt /grant alice:F —— '
        + '必须失败，因为“修改”不包含 WRITE_DAC。');
      return done();
    }
    case 'inheritance-archive': {
      if (!research?.security || !note?.security) return fixtureMissing();
      const archive = child(research, 'Archive');
      const old = child(archive, 'old.txt');
      const charlie = user('charlie');
      const readers = group('ResearchReaders');
      const editors = group('ResearchEditors');
      item('Research\\Archive\\old.txt 存在且含其内容',
        !!old && old.type === 'file' && (old.content ?? '').includes('old research'),
        "以 labadmin 创建 Archive 以及包含 'old research' 的 old.txt（Task 5）。");
      item('Archive 已禁用继承（受保护 DACL）',
        !!archive?.security?.protected,
        '在 Archive 上禁用继承（高级安全设置，或 icacls /inheritance:d）。');
      item('Archive 转换继承后保留 readers RX / editors M 为显式 ACE',
        !!readers && !!editors
          && acesOf(archive).some(ace => ace.type === 'allow' && sameText(ace.sid, readers.sid)
            && ace.rights === 'RX' && !ace.inherited)
          && acesOf(archive).some(ace => ace.type === 'allow' && sameText(ace.sid, editors.sid)
            && ace.rights === 'M' && !ace.inherited),
        '选择“将继承的权限转换为显式权限”，不要选择删除。');
      item('charlie 已在 Research 上被授予“读取和执行”并在 note.txt 上继承',
        !!charlie && allow(research, charlie.sid, 'RX')
          && acesOf(note).some(ace => ace.type === 'allow' && sameText(ace.sid, charlie.sid)
            && !!ace.inherited),
        '临时在 Research 上授予 charlie:(OI)(CI)RX，移除前先检查。');
      item('charlie 授权未传播到受保护的 Archive 分支',
        !!charlie && !allow(archive, charlie.sid) && !allow(old, charlie.sid),
        'Archive\\old.txt 不得通过受保护的 Archive 文件夹获得 charlie 访问。');
      const grantedAt = findFrom(ops, 0, entry => entry.action === 'security-edit' && entry.ok
        && sameText(entry.detail, RESEARCH)
        && (entry.newSddl ?? '').toLowerCase().includes((charlie?.sid ?? 'charlie').toLowerCase()));
      item('charlie 确实读了 note.txt 但被拒绝 Archive\\old.txt',
        grantedAt >= 0
          && did(['read'], NOTE, 'charlie', true, grantedAt + 1) >= 0
          && did(['read'], `${RESEARCH}\\Archive\\old.txt`, 'charlie', false, grantedAt + 1) >= 0,
        '临时授权后以 charlie 登录：note.txt 可读，'
        + 'Archive\\old.txt 被拒绝。移除授权前先检查。');
      return done();
    }
    case 'deny-write': {
      if (!note?.security) return fixtureMissing();
      const bob = user('bob');
      const editors = group('ResearchEditors');
      item('bob 暂时是 ResearchEditors 的成员',
        !!bob && !!editors && editors.members.includes(bob.sid),
        '将 bob 加入 ResearchEditors 并让 bob 重新登录，使新令牌携带'
        + '组 SID；清理前先检查。');
      item('note.txt 有针对 bob 的显式“拒绝写入”ACE',
        !!bob && acesOf(note).some(ace => ace.type === 'deny' && sameText(ace.sid, bob.sid)
          && (ace.rights === 'W' || ace.rights.split(',').includes('WD')) && !ace.inherited),
        '在 note.txt 上为 bob 添加显式拒绝写入（icacls /deny bob:W 或安全选项卡“编辑”）。');
      item('bob 仍有读取 note.txt 的路径（拒绝写入不拒绝读取）',
        !!bob && (allow(note, bob.sid) || allow(note, group('ResearchReaders')?.sid, 'RX')),
        '保留 ResearchReaders“读取和执行”ACE；只拒绝写入。');
      const denyAt = findFrom(ops, 0, entry => entry.action === 'security-edit' && entry.ok
        && sameText(entry.detail, NOTE)
        && (entry.newSddl ?? '').toLowerCase().includes((bob?.sid ?? 'bob').toLowerCase()));
      item('拒绝 ACE 后 bob 读了 note.txt 但追加被拒绝',
        denyAt >= 0
          && did(['read'], NOTE, 'bob', true, denyAt + 1) >= 0
          && did(['write', 'append'], NOTE, 'bob', false, denyAt + 1) >= 0,
        '让 bob 重新登录（带 ResearchEditors 的新令牌），读取 note.txt，'
        + '然后 Add-Content 必须失败。清理前先检查。');
      return done();
    }
    case 'owner-administrators': {
      if (!note?.security) return fixtureMissing();
      const bob = user('bob'), charlie = user('charlie');
      item('Task 6 清理完成：bob 已退出 ResearchEditors，拒绝 ACE 已移除',
        !!bob && !group('ResearchEditors')?.members.includes(bob.sid)
          && !acesOf(note).some(ace => ace.type === 'deny' && sameText(ace.sid, bob.sid)),
        '将 bob 从 ResearchEditors 移除并删除他的拒绝 ACE '
        + '（icacls C:\\WinLab\\Research\\note.txt /remove:d bob）。');
      item('Task 5 临时 charlie 授权已从 Research 移除',
        !allow(research, charlie?.sid),
        '移除临时 charlie ACE（icacls C:\\WinLab\\Research /remove:g charlie）。');
      item('note.txt 的所有者为 Administrators（alice 可修改内容但不拥有它）',
        sameText(note.security.owner, ADMINS_SID),
        '在高级安全设置或 (Get-Acl).Owner 中查看所有者；不要更改。');
      item('清理后确实查询了所有者',
        did(['get-acl'], NOTE, 'labadmin', true) >= 0,
        '以 labadmin 运行 (Get-Acl -LiteralPath C:\\WinLab\\Research\\note.txt).Owner。');
      return done();
    }
    case 'effective-access': {
      const line = answerLine(fsFileText(fs, ANSWERS), 'T8');
      item('提交文件记录了 bob 与 alice 的有效访问证据链',
        containsAll(line, ['bob', 'alice', ADMINS_SID])
          && /(read|读取)/i.test(line ?? '') && /(write|modify|写入|修改)/i.test(line ?? ''),
        `例如将“T8 owner ${ADMINS_SID} bob read yes write no, alice modify yes”写入 ${ANSWERS} `
        + '（先比较 bob 与 alice 的“有效访问”）。');
      return done();
    }
    case 'review-investigation': {
      const review = at('WinLab', 'Review');
      const bob = user('bob');
      const charlie = user('charlie');
      if (!review?.security) {
        item(`${REVIEW} 存在且带 DACL`, false,
          `打开 WS01 桌面使 ${REVIEW} 预置，或重置实验恢复预置文件。`);
        return done();
      }
      const pub = child(review, 'public.txt');
      const draft = child(review, 'draft.txt');
      const archive = child(review, 'archive');
      const old = child(archive, 'old.txt');
      item('bob 可列出 Review 但 Review ACE 不继承到文件',
        !!bob && acesOf(review).some(ace => ace.type === 'allow' && sameText(ace.sid, bob.sid) && !ace.oi && !ace.ci),
        '预置 Review DACL 授予 bob 仅此文件夹访问；若已被改请重置实验。');
      item('public.txt 授予 bob 读取且内容完好',
        !!bob && allow(pub, bob.sid, 'R') && (pub?.content ?? '').includes('public review content'),
        'public.txt 对 bob 只读；不要修改或删除。');
      item('draft.txt 授予 bob“修改”且含追加的 review-test 行',
        !!bob && allow(draft, bob.sid, 'M') && (draft?.content ?? '').includes('review-test'),
        '以 bob 身份向 C:\\WinLab\\Review\\draft.txt 追加 review-test（唯一允许的写入）。');
      item('archive 受保护且不授予 bob 也不授予 charlie',
        !!archive?.security?.protected && !allow(archive, bob?.sid) && !allow(old, bob?.sid)
          && !allow(old, charlie?.sid),
        'archive\\old.txt 仅管理员/SYSTEM 可访问；不要授予 bob 或 charlie。');
      item('bob 确实读了 public.txt、追加了 draft.txt 并被拒绝 archive\\old.txt',
        did(['read'], `${REVIEW}\\public.txt`, 'bob', true) >= 0
          && did(['write', 'append'], `${REVIEW}\\draft.txt`, 'bob', true) >= 0
          && did(['read'], `${REVIEW}\\archive\\old.txt`, 'bob', false) >= 0,
        '以 bob 身份调查：读 public.txt、向 draft.txt 追加 review-test，'
        + '并尝试 archive\\old.txt（被拒绝）。以 labadmin 追加无法通过。');
      const record = fsFileText(fs, BOB_RECORD);
      item(`调查记录存在于 ${BOB_RECORD}`,
        record != null && record.trim().length > 0,
        `将记录写入 ${BOB_RECORD}（bob 不能在 Review 内部创建文件）。`);
      item('记录涵盖 public.txt、draft.txt 与 archive\\old.txt 并附 ACE 证据',
        containsAll(record, ['public.txt', 'draft.txt', 'old.txt'])
          && /(explicit|显式|inherited|继承)/i.test(record ?? '')
          && containsAll(record, [bob?.sid ?? 'bob']),
        '对每个文件记录读取结果、写入判断、ACE（权限、'
        + '显式或继承）以及 bob 的 SID。');
      item('Task 5 后 Research 上的临时 charlie 授权已移除',
        !allow(research, charlie?.sid),
        '从 C:\\WinLab\\Research 移除临时 charlie ACE（icacls /remove:g charlie）。');
      item('Task 6 后 bob 已从 ResearchEditors 移除且拒绝 ACE 已清理',
        !!bob && !group('ResearchEditors')?.members.includes(bob.sid)
          && !acesOf(note).some(ace => ace.type === 'deny' && sameText(ace.sid, bob.sid)),
        'Task 6 后将 bob 从 ResearchEditors 移除并删除 note.txt 上他的拒绝 ACE。');
      return done();
    }
  }
};
