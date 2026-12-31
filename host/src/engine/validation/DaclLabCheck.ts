import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, fsFileText, fsState
} from './labAudit';

export const DACL_LAB_CHECK = 'machine.daclLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'identity', 'mask', 'generic', 'manual', 'order',
    'group-attr', 'edit', 'maximum-handle', 'types', 'review'
  ])
});

interface AuditEntry {
  action: string; detail: string | null; ok: boolean;
  principalName: string | null; principalSid: string | null;
  tokenSids: string[]; denyOnlySids: string[]; isElevated: boolean;
  oldSddl?: string; newSddl?: string;
}
interface Ace { sid: string; type: string; rights: string; inherited?: boolean }
interface Sec { owner?: string; protected?: boolean; aces?: Ace[] }
interface Check { granted: boolean; grantedMask: number; remaining: number }
interface Snapshot {
  audit?: AuditEntry[];
  users?: Array<{ name: string; sid: string }>;
  groups?: Array<{ name: string; sid: string; memberSids: string[] }>;
  report?: Sec | null; narrow?: Sec | null; edit?: Sec | null;
  handle?: Sec | null; review?: Sec | null;
  demos?: {
    mask?: { combined: number; readOnly: Check; readWrite: Check };
    generic?: { mapping: Record<string, { read: number; write: number; execute: number; all: number }>;
      narrowReadData: Check; narrowGenericRead: Check; reportGenericRead: Check };
    manual?: { twoAllows: Check; denySecond: Check; wrongBit: Check; readOnly: Check };
    order?: { orderA: { r1: Check; r2: Check; r3: Check };
      orderB: { r1: Check; r2: Check; r3: Check }; reportCanonical: boolean };
    'group-attr'?: Record<string, { allowOnly: Check; denyThenAllow: Check }>;
    maximum?: { explicit: Check; maximum: Check };
    types?: { mapping: Record<string, { all: number }>;
      semantics: { file: string; registry: string; service: string } };
    review?: { alice: { read: Check; write: Check; readWrite: Check };
      bob: { read: Check; write: Check; readWrite: Check } };
  };
}

const ADMIN = 'S-1-5-32-544';
const SYSTEM = 'S-1-5-18';
const ANSWERS = 'C:\\Users\\labadmin\\lab16-answers.txt';
const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();

/**
 * Lab 16 (DACL) checkpoints. The observer demos run the host SRM
 * sequential access check over the fixture ACE lists; they are
 * evidence only together with the demo-run audit and the learner's
 * answer line recording the predicted/observed masks and outcomes
 * (checked against the documented Windows values, not merely the
 * demo's own booleans). Real reads/writes/icacls edits/handle reads
 * carry the experiential tasks, with revocation timing taken from
 * the security-edit audit (old/new SDDL), so a handle read must
 * provably happen after the grant was removed.
 */
export const checkDaclLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<Snapshot>('lab.dacl');
  if (!machine || !snap || !snap.audit) {
    item('WS01 DACL 状态可用', false,
      '先登录 WS01 并读取 C:\\WinLab-DACL\\report.txt。');
    return done();
  }
  const audit = snap.audit;
  const answers = fsFileText(fsState(world, machineId), ANSWERS);
  const user = (name: string) => (snap.users ?? []).find(u => u.name.toLowerCase() === name);
  const alice = user('alice'), bob = user('bob');
  const readers = (snap.groups ?? []).find(g => g.name.toLowerCase() === 'winlabreaders');
  const idx = (action: string, name: string | null, file: string, ok: boolean) =>
    audit.findIndex(a => a.action === action
      && (name == null || (a.principalName || '').toLowerCase() === name)
      && (a.detail || '').toLowerCase().includes(file.toLowerCase()) && a.ok === ok);
  const did = (action: string, name: string | null, file: string, ok: boolean) =>
    idx(action, name, file, ok) >= 0;
  const demoRan = (kind: string) =>
    audit.some(a => a.action === 'demo-' + kind && a.ok);
  const ace = (sec: Sec | null | undefined, sid?: string, type = 'allow', rights?: string) =>
    (sec?.aces ?? []).some(a => a.type === type && same(a.sid, sid)
      && (rights == null || a.rights === rights));
  const answer = (prefix: string, needles: string[], label: string) => {
    item(label, containsAll(answerLine(answers, prefix), needles),
      `在 ${ANSWERS} 中写入 ${prefix} 行，并引用：${needles.join(', ')}。`);
  };
  // Index of the security edit on `file` whose new SDDL no longer
  // contains an allow ACE for `sid` while the old one did.
  const revokedAt = (file: string, sid?: string) => !sid ? -1 : audit.findIndex(a =>
    a.action === 'security-edit' && a.ok
    && (a.detail || '').toLowerCase().includes(file)
    && new RegExp(`\\(A;[^)]*;;;${sid}\\)`).test(a.oldSddl ?? '')
    && !new RegExp(`\\(A;[^)]*;;;${sid}\\)`).test(a.newSddl ?? ''));

  if (mode === 'identity') {
    item('alice 读到 report.txt（组 SID 匹配允许 ACE），bob 被拒绝',
      did('read', 'alice', 'report.txt', true) && did('read', 'bob', 'report.txt', false),
      '以 alice 读取 report.txt（成功），以 bob 读取（被拒绝）。');
    item('report.txt 授予 WinLabReaders R、SYSTEM/Administrators F；alice 在组内，bob 不在',
      ace(snap.report, readers?.sid, 'allow', 'R')
      && ace(snap.report, SYSTEM, 'allow', 'F') && ace(snap.report, ADMIN, 'allow', 'F')
      && !!readers && !!alice && !!bob
      && readers.memberSids.some(s => same(s, alice.sid))
      && !readers.memberSids.some(s => same(s, bob.sid)),
      '实验文件 DACL/组不在预期状态。');
    item('已查看描述符（对 report.txt 运行 Get-Acl/icacls）',
      did('get-acl', null, 'report.txt', true),
      '运行 Get-Acl -LiteralPath C:\\WinLab-DACL\\report.txt。');
  } else if (mode === 'mask') {
    const d = snap.demos?.mask;
    item('访问掩码演示已运行（审计）；read-data | write-data 合并为 0x3',
      demoRan('mask') && d?.combined === 0x3,
      '打开 dacl-inspector，运行「访问掩码」。');
    item('narrow.txt：alice 请求 0x1 被授予，0x3 被拒绝且剩余 0x2（无部分成功）',
      d?.readOnly.granted === true && d?.readWrite.granted === false
      && d?.readWrite.remaining === 0x2);
    item('Get-Acl 已读取 report 描述符（任务代码包含此步）',
      did('get-acl', null, 'report.txt', true),
      '运行 Get-Acl -LiteralPath C:\\WinLab-DACL\\report.txt。');
    answer('T2', ['0x3', '0x2'],
      'T2 答案记录了合并掩码 0x3 与剩余 0x2');
  } else if (mode === 'generic') {
    const d = snap.demos?.generic;
    item('通用映射演示已运行（审计）；文件 GENERIC_READ/WRITE/EXECUTE/ALL 映射到文档记载的 FILE_GENERIC_* 值',
      demoRan('generic')
      && d?.mapping.file.read === 0x120089 && d?.mapping.file.write === 0x120116
      && d?.mapping.file.execute === 0x1200a0 && d?.mapping.file.all === 0x1f01ff,
      '打开 dacl-inspector，运行「通用映射」。');
    item('narrow.txt：0x1 被授予但 GENERIC_READ 被拒绝；report.txt GENERIC_READ 被授予',
      d?.narrowReadData.granted === true && d?.narrowGenericRead.granted === false
      && d?.reportGenericRead.granted === true);
    item('注册表/服务通用映射为其文档记载的值（不只是“不同”）',
      !!d && d.mapping.registry.all === 0xf003f && d.mapping.service.all === 0xf01ff
      && d.mapping.registry.read !== d.mapping.file.read);
    answer('T3', ['0x00120089'],
      'T3 答案记录了 FILE_GENERIC_READ = 0x00120089');
  } else if (mode === 'manual') {
    const d = snap.demos?.manual;
    item('手动推导演示已在纸上推导后运行（审计）',
      demoRan('manual'), '打开 dacl-inspector，运行「手动推导」。');
    item('两条匹配的允许 ACE 满足 0x3；对未满足写入位的拒绝使其失败',
      d?.twoAllows.granted === true && d?.twoAllows.remaining === 0
      && d?.denySecond.granted === false);
    item('允许未请求的位留下剩余 0x2；仅请求 0x1 时尽管有写入拒绝仍成功',
      d?.wrongBit.granted === false && d?.wrongBit.remaining === 0x2
      && d?.readOnly.granted === true);
    answer('T4', ['granted', 'denied'],
      'T4 答案记录了四种预测结果（granted/denied 模式）');
  } else if (mode === 'order') {
    const d = snap.demos?.order;
    item('ACE 顺序演示已运行（审计）：order-a（拒绝在前）0x1 被授予，0x2/0x3 被拒绝',
      demoRan('order')
      && d?.orderA.r1.granted === true && d?.orderA.r2.granted === false
      && d?.orderA.r3.granted === false,
      '打开 dacl-inspector，运行「ACE 顺序」。');
    item('order-b（允许在前）：0x1、0x2、0x3 全部被授予（从未到达拒绝 ACE）',
      d?.orderB.r1.granted === true && d?.orderB.r2.granted === true
      && d?.orderB.r3.granted === true);
    item('report.txt DACL 为规范顺序且 icacls /verify 通过（结果 ok，不只是运行过）',
      d?.reportCanonical === true
      && audit.some(a => a.action === 'icacls-verify' && a.ok),
      '运行 icacls C:\\WinLab-DACL /verify /T。');
  } else if (mode === 'group-attr') {
    const d = snap.demos?.['group-attr'];
    item('组属性演示已运行（审计）：enabled 时允许被授予，拒绝在允许前则被拒绝',
      demoRan('group-attr')
      && d?.enabled.allowOnly.granted === true && d?.enabled.denyThenAllow.granted === false,
      '打开 dacl-inspector（普通 labadmin 窗口），运行「组属性」。');
    item('disabled 组：仅允许时被拒绝，拒绝在允许前时被授予',
      d?.disabled.allowOnly.granted === false && d?.disabled.denyThenAllow.granted === true);
    item('deny-only 组：仅允许时被拒绝，拒绝在允许前时也被拒绝',
      d?.denyOnly.allowOnly.granted === false && d?.denyOnly.denyThenAllow.granted === false);
    item('过滤的 labadmin 令牌带 Administrators deny-only（观察器从该窗口打开）',
      audit.some(a => a.action === 'inspector'
        && (a.principalName || '').toLowerCase() === 'labadmin'
        && !a.isElevated && a.denyOnlySids.some(s => same(s, ADMIN))),
      '从普通（非提升）labadmin 窗口打开 dacl-inspector。');
  } else if (mode === 'edit') {
    const denied1 = idx('read', 'bob', 'edit.txt', false);
    const granted = audit.findIndex((a, i) => i > denied1 && a.action === 'read'
      && (a.principalName || '').toLowerCase() === 'bob'
      && (a.detail || '').toLowerCase().includes('edit.txt') && a.ok);
    const denied2 = audit.findIndex((a, i) => i > granted && granted >= 0 && a.action === 'read'
      && (a.principalName || '').toLowerCase() === 'bob'
      && (a.detail || '').toLowerCase().includes('edit.txt') && !a.ok);
    item('bob 对 edit.txt 先被拒绝、再被授予、再被拒绝（按此顺序）',
      denied1 >= 0 && granted > denied1 && denied2 > granted,
      '在 edit.txt 上授予 WS01\\Bob (R)，以 bob 读取，移除后再读。');
    item('edit.txt 最终 DACL：WinLabReaders R，无 bob ACE；alice 通过组授权读取',
      ace(snap.edit, readers?.sid, 'allow', 'R') && !ace(snap.edit, bob?.sid)
      && did('read', 'alice', 'edit.txt', true),
      'edit.txt 最终 DACL 不在预期状态。');
  } else if (mode === 'maximum-handle') {
    const d = snap.demos?.maximum;
    item('MAXIMUM_ALLOWED 演示已运行（审计）：显式 0x3 被拒绝，最大授予掩码恰为 read-data 0x1',
      demoRan('maximum')
      && d?.explicit.granted === false && d?.maximum.granted === true
      && d.maximum.grantedMask === 0x1,
      '打开 dacl-inspector，运行「MAXIMUM_ALLOWED」。');
    const opened = idx('handle-open', 'alice', 'handle.txt', true);
    const revoked = revokedAt('handle.txt', alice?.sid);
    const handleReadAfter = audit.findIndex((a, i) => i > revoked && revoked >= 0
      && a.action === 'handle-read'
      && (a.detail || '').toLowerCase().includes('handle.txt') && a.ok);
    item('alice 打开了 handle.txt，其授权随后被移除（安全编辑 SDDL 差异）',
      opened >= 0 && revoked > opened && !ace(snap.handle, alice?.sid),
      '以 alice 打开 handle.txt，在句柄保持打开时移除她的 ACE。');
    item('撤销后旧句柄仍可读（句柄读取在编辑后，而非编辑前）',
      handleReadAfter > revoked,
      '移除授权后通过保留的句柄 ReadByte。');
    item('移除后 alice 新打开 handle.txt 被拒绝；已释放句柄读取被拒绝',
      audit.some((a, i) => i > revoked && a.action === 'read'
        && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('handle.txt') && !a.ok)
      && audit.some(a => a.action === 'handle-close'
        && (a.detail || '').toLowerCase().includes('handle.txt')),
      '移除后以 alice 尝试 Get-Content handle.txt，然后 Dispose 句柄。');
  } else if (mode === 'types') {
    const d = snap.demos?.types;
    item('对象类型演示已运行（审计）：掩码 0x2 分别是 FILE_WRITE_DATA / KEY_SET_VALUE / SERVICE_CHANGE_CONFIG',
      demoRan('types')
      && d?.semantics.file === 'FILE_WRITE_DATA'
      && d?.semantics.registry === 'KEY_SET_VALUE'
      && d?.semantics.service === 'SERVICE_CHANGE_CONFIG',
      '打开 dacl-inspector，运行「对象类型」。');
    item('GENERIC_ALL 映射：文件 0x1f01ff，注册表 0xf003f，服务 0xf01ff',
      !!d && d.mapping.file.all === 0x1f01ff && d.mapping.registry.all === 0xf003f
      && d.mapping.service.all === 0xf01ff);
    item('已读取注册表描述符（HKLM\\SOFTWARE\\WinLab\\DaclDemo）与服务描述符（sdshow）',
      audit.some(a => a.action === 'get-acl-registry'
        && (a.detail || '').toLowerCase().includes('dacldemo') && a.ok)
      && audit.some(a => a.action === 'sdshow' && a.ok),
      '对注册表项运行 Get-Acl，并运行 sc.exe sdshow WinLabDemo。');
  } else if (mode === 'review') {
    const d = snap.demos?.review;
    item('复查演示已运行（审计）：alice 读被授予、写/读写被拒绝；bob 读被授予、写被拒绝',
      demoRan('review')
      && d?.alice.read.granted === true && d?.alice.write.granted === false
      && d?.alice.readWrite.granted === false
      && d?.bob.read.granted === true && d?.bob.write.granted === false
      && d?.bob.readWrite.granted === false,
      '打开 dacl-inspector，运行「复查」。');
    item('真实读取：alice 与 bob 都读到 review.txt，bob 写入被拒绝',
      did('read', 'alice', 'review.txt', true) && did('read', 'bob', 'review.txt', true)
      && did('write', 'bob', 'review.txt', false),
      '以两个用户读取 review.txt；以 bob 尝试 Add-Content。');
    const revoked = revokedAt('review.txt', bob?.sid);
    item('bob 读取授权已撤销（安全编辑），deny WD 与 readers 授权保留',
      revoked >= 0 && !ace(snap.review, bob?.sid, 'allow')
      && ace(snap.review, bob?.sid, 'deny', 'WD')
      && ace(snap.review, readers?.sid, 'allow', 'R'),
      '从 review.txt 移除 bob 允许 ACE（icacls /remove:g）。');
    item('撤销后 bob 新打开被拒绝，alice 仍可读',
      revoked >= 0
      && audit.some((a, i) => i > revoked && a.action === 'read'
        && (a.principalName || '').toLowerCase() === 'bob'
        && (a.detail || '').toLowerCase().includes('review.txt') && !a.ok)
      && audit.some((a, i) => i > revoked && a.action === 'read'
        && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('review.txt') && a.ok),
      '移除 bob 授权后，以 bob 读取 review.txt（被拒绝）、以 alice 读取（成功）。');
  }
  return done();
};
