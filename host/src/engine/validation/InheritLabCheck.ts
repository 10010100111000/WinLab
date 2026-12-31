import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, fsFileText, fsState
} from './labAudit';

export const INHERIT_LAB_CHECK = 'machine.inheritLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'source', 'flags', 'explicit-inherited', 'convert-remove', 'propagation',
    'creator-owner', 'copy-move', 'dacl-sacl', 'investigate', 'restore'
  ])
});

interface AuditEntry {
  action: string; detail: string | null; ok: boolean;
  principalName: string | null; principalSid: string | null;
  isElevated: boolean; policy: number | null; right?: string;
  events?: number[]; sameVolume?: boolean;
  privileges?: Array<{ name: string; enabled: boolean }>;
  oldSddl?: string; newSddl?: string;
}
interface Ace {
  sid: string; type: string; rights: string;
  oi?: boolean; ci?: boolean; io?: boolean; np?: boolean; inherited?: boolean;
}
interface Sec {
  owner?: string; protected?: boolean; aces?: Ace[];
  saclProtected?: boolean; sacl?: Ace[];
}
interface Snapshot {
  audit?: AuditEntry[];
  users?: Array<{ name: string; sid: string }>;
  groups?: Array<{ name: string; sid: string; memberSids: string[] }>;
  tree?: Record<string, Sec | null>;
  events?: Array<{ id: number; level: string; data: Record<string, string> | null }>;
  demos?: { order?: { read?: { granted: boolean }; readWrite?: { granted: boolean; remaining: number }; denyFirst?: { granted: boolean } } };
  policy?: number | null;
}

const ANSWERS = 'C:\\Users\\labadmin\\lab18-answers.txt';
const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();
const holdsPriv = (a: AuditEntry, name: string) =>
  (a.privileges ?? []).some(p => p.name === name);

/**
 * Lab 18 (inheritance) checkpoints. Reads the real descriptor tree
 * after engine propagation, the operation audit (real reads/creates/
 * Get-Acl/copy/move/security edits with old/new SDDL) and Security
 * events. States that later tasks legitimately change (Task 5 adds
 * the inherited editors rule Task 3 proved absent; Task 10 restore
 * removes the editors rules) are judged from the historical
 * security-edit sequence, not the final tree. The icacls switch is
 * the real Windows /inheritance:d|r|e. The fixture preset enables
 * File System success auditing (disclosed in the task text); restore
 * turns it off and removes the editors rules added in Tasks 3/5 —
 * a defined subset, with lab reset for a full fixture restore.
 */
export const checkInheritLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<Snapshot>('lab.inherit');
  if (!machine || !snap || !snap.audit || !snap.tree) {
    item('WS01 继承状态可用', false,
      '先登录 WS01 并读取 C:\\WinLab-Inherit\\Department\\Reports\\january.txt。');
    return done();
  }
  const audit = snap.audit;
  const tree = snap.tree;
  const answers = fsFileText(fsState(world, machineId), ANSWERS);
  const user = (name: string) => (snap.users ?? []).find(u => u.name.toLowerCase() === name);
  const group = (name: string) => (snap.groups ?? []).find(g => g.name.toLowerCase() === name);
  const alice = user('alice'), bob = user('bob');
  const readers = group('winlabreaders'), editors = group('winlabeditors');
  const sec = (path: string) => tree[path.toLowerCase()] ?? null;
  const base = 'c:\\winlab-inherit';
  const ace = (path: string, sid: string | undefined, pred?: (a: Ace) => boolean) =>
    (sec(path)?.aces ?? []).some(a => same(a.sid, sid) && a.type === 'allow'
      && (pred ? pred(a) : true));
  const did = (action: string, name: string | null, frag: string, ok: boolean) =>
    audit.some(a => a.action === action
      && (name == null || (a.principalName || '').toLowerCase() === name)
      && (a.detail || '').toLowerCase().includes(frag.toLowerCase()) && a.ok === ok);
  const answer = (prefix: string, needles: string[], label: string) => {
    item(label, containsAll(answerLine(answers, prefix), needles),
      `在 ${ANSWERS} 中写入 ${prefix} 行，并引用：${needles.join(', ')}。`);
  };
  // Security edit on `frag` whose new SDDL gained an allow ACE for sid
  // with the given SDDL flag letters (e.g. 'OICI' or '').
  const gainedAce = (frag: string, sid: string | undefined, flags: string) =>
    audit.findIndex(a => a.action === 'security-edit' && a.ok && !!sid
      && (a.detail || '').toLowerCase().includes(frag)
      && new RegExp(`\\(A;${flags};[^)]*;;;${sid}\\)`).test(a.newSddl ?? '')
      && !new RegExp(`\\(A;${flags};[^)]*;;;${sid}\\)`).test(a.oldSddl ?? ''));

  if (mode === 'source') {
    item('Department：显式 WinLabReaders RX (OI)(CI)',
      ace(`${base}\\department`, readers?.sid,
        a => !a.inherited && !!a.oi && !!a.ci && a.rights === 'RX'),
      '该规则显式定义在 Department 上。');
    item('Reports 与 january.txt 以继承 (I) 形式携带它',
      ace(`${base}\\department\\reports`, readers?.sid, a => !!a.inherited && !a.io)
      && ace(`${base}\\department\\reports\\january.txt`, readers?.sid,
        a => !!a.inherited && !a.io && !a.oi && !a.ci),
      '继承副本标为 I；文件副本无传播标志。');
    item('alice（WinLabReaders）读到 january.txt',
      did('read', 'alice', 'january.txt', true),
      '以 alice 读取 january.txt。');
    item('已用 Get-Acl 查看描述符（Department/Reports/january.txt）',
      audit.some(a => a.action === 'get-acl' && a.ok
        && (a.detail || '').toLowerCase().includes('january.txt')),
      '以 labadmin 对 january.txt（及其父级）运行 Get-Acl。');
  } else if (mode === 'flags') {
    const matrix: Record<string, boolean[]> = {
      both: [true, true, true, true, true],
      folderonly: [false, false, true, false, true],
      fileonly: [false, true, false, true, false],
      childrenonly: [false, true, true, true, true],
      onelevel: [true, true, true, false, false]
    };
    const spots = ['', '\\direct.txt', '\\sub', '\\sub\\deep.txt', '\\sub\\deep'];
    for (const [name, expected] of Object.entries(matrix)) {
      const got = spots.map(spot => ace(`${base}\\flags\\${name}${spot}`, readers?.sid,
        a => !a.io && a.rights === 'RX'));
      item(`Flags\\${name} 有效 readers RX 矩阵 ${expected.map(v => v ? 'Y' : 'N').join('')}`,
        got.every((v, i) => v === expected[i]),
        `用 icacls 按 RX 授予该案例规则；实际得到 ${got.map(v => v ? 'Y' : 'N').join('')}。`);
    }
    item('FileOnly Sub 携带仅继承载体，不是授权',
      ace(`${base}\\flags\\fileonly\\sub`, readers?.sid, a => !!a.io && !!a.oi && !!a.inherited),
      'OI 以 (IO) 穿过目录，使深层文件能继承。');
  } else if (mode === 'explicit-inherited') {
    const reportsGrant = gainedAce('department\\reports', editors?.sid, '');
    const deptGrant = gainedAce('winlab-inherit\\department', editors?.sid, 'OICI');
    item('Reports 新增显式 WinLabEditors M，仅此文件夹（安全编辑 SDDL）',
      reportsGrant >= 0,
      'icacls Reports /grant WS01\\WinLabEditors:(M)（提升）。');
    item('该授权后、Department editors 规则前，bob 读 january.txt 被拒绝',
      reportsGrant >= 0 && audit.some((a, i) => i > reportsGrant
        && (deptGrant < 0 || i < deptGrant)
        && a.action === 'read'
        && (a.principalName || '').toLowerCase() === 'bob'
        && (a.detail || '').toLowerCase().includes('january.txt') && !a.ok),
      'Task 5 添加 Department 规则前以 bob 测试 january.txt。');
    const demo = snap.demos?.order;
    item('顺序演示已运行（审计）：显式允许在继承拒绝前满足 READ；READ|WRITE 被拒绝',
      audit.some(a => a.action === 'demo-order' && a.ok)
      && !!demo?.read?.granted && demo?.readWrite?.granted === false
      && (demo?.readWrite?.remaining ?? 0) !== 0 && demo?.denyFirst?.granted === false,
      '打开 inherit-inspector，运行顺序实验。');
    answer('T3', ['explicit', 'inherited'],
      'T3 答案说明了显式 ACE 在继承 ACE 前评估');
  } else if (mode === 'convert-remove') {
    const conv = sec(`${base}\\department\\privateconvert`);
    const rem = sec(`${base}\\department\\privateremove`);
    item('两个 Private 副本均经 /inheritance:d 与 /inheritance:r 成为 DACL 受保护 (D:P)',
      conv?.protected === true && rem?.protected === true,
      'icacls PrivateConvert /inheritance:d、PrivateRemove /inheritance:r（提升）。');
    item('转换把 readers RX 保留为显式；移除把它丢弃',
      ace(`${base}\\department\\privateconvert`, readers?.sid,
        a => !a.inherited && a.rights === 'RX')
      && !ace(`${base}\\department\\privateremove`, readers?.sid),
      '转换把继承 ACE 复制为显式；移除删除它们。');
    item('alice 读到 convert 的 test.txt，remove 的 test.txt 被拒绝（编辑后）',
      did('read', 'alice', 'privateconvert\\test.txt', true)
      && did('read', 'alice', 'privateremove\\test.txt', false),
      '禁用继承后以 alice 测试两个文件。');
  } else if (mode === 'propagation') {
    const deptGrant = gainedAce('winlab-inherit\\department', editors?.sid, 'OICI');
    item('Department 新增显式 WinLabEditors RX (OI)(CI)（安全编辑 SDDL）',
      deptGrant >= 0,
      'icacls Department /grant WS01\\WinLabEditors:(OI)(CI)(RX)（提升）。');
    item('传播到达 january.txt（授权后 bob 读取成功）；受保护副本被排除',
      deptGrant >= 0
      && audit.some((a, i) => i > deptGrant && a.action === 'read'
        && (a.principalName || '').toLowerCase() === 'bob'
        && (a.detail || '').toLowerCase().includes('january.txt') && a.ok)
      && !ace(`${base}\\department\\privateconvert`, editors?.sid)
      && !ace(`${base}\\department\\privateremove`, editors?.sid),
      '授权后以 bob 读取 january.txt；保护是继承边界。');
    item('new.txt 已在 Reports 与 PrivateConvert 中创建；仅 Reports 副本继承 editors',
      did('create', null, 'reports\\new.txt', true)
      && did('create', null, 'privateconvert\\new.txt', true)
      && !!sec(`${base}\\department\\privateconvert\\new.txt`)
      && !ace(`${base}\\department\\privateconvert\\new.txt`, editors?.sid),
      '在两个文件夹中创建 new.txt 并比较 ACL。');
  } else if (mode === 'creator-owner') {
    const aliceFile = sec(`${base}\\dropbox\\alice.txt`);
    const bobFile = sec(`${base}\\dropbox\\bob.txt`);
    item('alice.txt 由 alice 创建：所有者 alice，CREATOR OWNER Modify ACE 已替换',
      did('create', 'alice', 'dropbox\\alice.txt', true)
      && same(aliceFile?.owner, alice?.sid)
      && ace(`${base}\\dropbox\\alice.txt`, alice?.sid, a => a.rights === 'M' && !!a.inherited)
      && !ace(`${base}\\dropbox\\alice.txt`, 'S-1-3-0'),
      '以 alice 创建 alice.txt；占位符解析为所有者。');
    item('bob.txt 由 bob 创建：所有者 bob，Modify ACE 已替换，无占位符残留',
      did('create', 'bob', 'dropbox\\bob.txt', true)
      && same(bobFile?.owner, bob?.sid)
      && ace(`${base}\\dropbox\\bob.txt`, bob?.sid, a => a.rights === 'M' && !!a.inherited)
      && !ace(`${base}\\dropbox\\bob.txt`, 'S-1-3-0'),
      '以 bob 创建 bob.txt。');
    item('自己的文件可读，对方文件被拒绝（双向）',
      did('read', 'alice', 'dropbox\\alice.txt', true)
      && did('read', 'alice', 'dropbox\\bob.txt', false)
      && did('read', 'bob', 'dropbox\\bob.txt', true)
      && did('read', 'bob', 'dropbox\\alice.txt', false),
      '交叉读取两个文件。');
  } else if (mode === 'copy-move') {
    item('复制：Destination\\sample-copy.txt 继承 editors，无 readers 规则（新对象）',
      ace(`${base}\\destination\\sample-copy.txt`, editors?.sid, a => !!a.inherited)
      && !ace(`${base}\\destination\\sample-copy.txt`, readers?.sid)
      && did('copy', null, 'sample-copy.txt', true),
      'Copy-Item Source\\sample-copy.txt 到 Destination（新对象）。');
    item('同卷移动：sample-move.txt 保留其描述符（实验源 ACE 为显式 readers R）',
      ace(`${base}\\destination\\sample-move.txt`, readers?.sid, a => !a.inherited)
      && audit.some(a => a.action === 'move' && a.sameVolume === true
        && (a.detail || '').toLowerCase().includes('sample-move.txt')),
      '在 C: 内 Move-Item 保留原描述符。');
    item('跨卷移动：D:\\Destination\\sample-cross.txt 继承 editors',
      ace('d:\\destination\\sample-cross.txt', editors?.sid, a => !!a.inherited)
      && !ace('d:\\destination\\sample-cross.txt', readers?.sid)
      && audit.some(a => a.action === 'move' && a.sameVolume === false
        && (a.detail || '').toLowerCase().includes('sample-cross.txt')),
      'Move-Item 到 D: 是复制+删除；新对象在那里继承。');
    item('实际读取符合结果 DACL（alice 副本被拒绝、移动成功；bob 副本成功）',
      did('read', 'alice', 'destination\\sample-copy.txt', false)
      && did('read', 'alice', 'destination\\sample-move.txt', true)
      && did('read', 'bob', 'destination\\sample-copy.txt', true),
      '以 alice 与 bob 测试三个结果。');
  } else if (mode === 'dacl-sacl') {
    const child = sec(`${base}\\auditdemo\\child.txt`);
    item('child.txt 已在 AuditDemo 中创建，继承成功读取审核 ACE 与 readers DACL',
      did('create', null, 'auditdemo\\child.txt', true)
      && (child?.sacl ?? []).some(a => same(a.sid, readers?.sid) && a.type === 'success' && !!a.inherited)
      && ace(`${base}\\auditdemo\\child.txt`, readers?.sid, a => !!a.inherited),
      '在 AuditDemo 中创建 child.txt。');
    item('持有 SeSecurityPrivilege 的令牌已读回 SACL（Get-Acl -Audit）',
      audit.some(a => a.action === 'get-acl-audit' && a.ok
        && holdsPriv(a, 'SeSecurityPrivilege')),
      '在提升窗口运行 Get-Acl -Audit。');
    const daclChild = sec(`${base}\\auditparent\\daclchild`);
    const saclChild = sec(`${base}\\auditparent\\saclchild`);
    item('DaclChild：仅 DACL 受保护（/inheritance:d）；SaclChild：仅 SACL 受保护',
      daclChild?.protected === true && daclChild?.saclProtected !== true
      && saclChild?.saclProtected === true && saclChild?.protected !== true,
      '在 DaclChild 上禁用 DACL 继承，在 SaclChild 上禁用审核继承（保留现有）。');
    item('新的父级 editors 规则独立传播（DACL RX 与审核成功/ReadData，OI/CI）',
      !ace(`${base}\\auditparent\\daclchild`, editors?.sid)
      && (daclChild?.sacl ?? []).some(a => same(a.sid, editors?.sid) && !!a.inherited)
      && ace(`${base}\\auditparent\\saclchild`, editors?.sid, a => !!a.inherited)
      && !(saclChild?.sacl ?? []).some(a => same(a.sid, editors?.sid)),
      '保护子级后，在 AuditParent 上添加 editors DACL + 审核 ACE。');
    item('alice 读 child.txt 产生 4663（预置策略 + SACL + 访问）',
      (snap.events ?? []).some(e => e.id === 4663
        && (e.data?.SubjectUserName || '').toLowerCase() === 'alice'
        && (e.data?.ObjectName || '').toLowerCase().includes('auditdemo\\child.txt')),
      '文件系统成功审核开启时以 alice 读取 child.txt。');
  } else if (mode === 'investigate') {
    const cs = `${base}\\casestudy`;
    item('Current 继承 readers；Drop 受保护但保留 readers 显式',
      ace(`${cs}\\current\\report.txt`, readers?.sid, a => !!a.inherited)
      && sec(`${cs}\\drop`)?.protected === true
      && ace(`${cs}\\drop`, readers?.sid, a => !a.inherited),
      '比较四者的保护状态与 ACE 来源。');
    item('Legacy 受保护且有 editors 规则（文件夹与 report.txt）；Restricted 受保护，无 readers/editors',
      sec(`${cs}\\legacy`)?.protected === true
      && ace(`${cs}\\legacy`, editors?.sid, a => !a.inherited)
      && ace(`${cs}\\legacy\\report.txt`, editors?.sid)
      && sec(`${cs}\\restricted`)?.protected === true
      && !ace(`${cs}\\restricted`, readers?.sid) && !ace(`${cs}\\restricted`, editors?.sid),
      'Legacy 保留了外来规则；Restricted 移除了继承授权。');
    item('alice 实际读取：Current 与 Drop 成功，Legacy 与 Restricted 被拒绝',
      did('read', 'alice', 'casestudy\\current\\report.txt', true)
      && did('read', 'alice', 'casestudy\\drop\\report.txt', true)
      && did('read', 'alice', 'casestudy\\legacy\\report.txt', false)
      && did('read', 'alice', 'casestudy\\restricted\\report.txt', false),
      '以 alice 测试全部四个 report.txt 文件。');
    item('已以管理员用 Get-Acl/icacls 查看全部四个描述符',
      ['current', 'legacy', 'restricted', 'drop'].every(name =>
        audit.some(a => (a.action === 'get-acl' || a.action === 'icacls' || a.action === 'icacls-edit')
          && (a.detail || '').toLowerCase().includes(`casestudy\\${name}`))),
      '对每个 CaseStudy 文件夹运行 Get-Acl。');
    answer('T9', ['current', 'legacy', 'restricted', 'drop'],
      'T9 调查记录解释了全部四种情况');
  } else if (mode === 'restore') {
    item('文件系统审核子类别已恢复无审核（auditpol set + get）',
      snap.policy === 0
      && audit.some(a => a.action === 'auditpol-set' && a.ok)
      && audit.some(a => a.action === 'auditpol-get' && a.ok),
      'auditpol /set ... /success:disable /failure:disable（提升），然后 /get。');
    item('Task 3/5 的 editors 规则已移除：Department 与 Reports 无 WinLabEditors ACE，january.txt 也没有',
      !ace(`${base}\\department`, editors?.sid)
      && !ace(`${base}\\department\\reports`, editors?.sid)
      && !ace(`${base}\\department\\reports\\january.txt`, editors?.sid),
      'icacls Department /remove:g WS01\\WinLabEditors，Reports 同样处理。');
    const lastSet = audit.map((a, i) => [a, i] as const)
      .filter(([a]) => a.action === 'auditpol-set' && a.ok).pop()?.[1] ?? -1;
    item('恢复后已复测访问：alice january.txt 成功，bob 被拒绝',
      audit.some((a, i) => i > lastSet && a.action === 'read'
        && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('january.txt') && a.ok)
      && audit.some((a, i) => i > lastSet && a.action === 'read'
        && (a.principalName || '').toLowerCase() === 'bob'
        && (a.detail || '').toLowerCase().includes('january.txt') && !a.ok),
      '以 alice 重读 january.txt（成功）、以 bob 重读（被拒绝）；不要清除 Security 日志。');
    item('组成员关系完整（alice 在 readers，bob 在 editors）',
      (readers?.memberSids ?? []).some(s => same(s, alice?.sid))
      && (editors?.memberSids ?? []).some(s => same(s, bob?.sid)),
      '预置组未被拆解。');
  }
  return done();
};
