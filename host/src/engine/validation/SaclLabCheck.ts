import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, fsFileText, fsState
} from './labAudit';

export const SACL_LAB_CHECK = 'machine.saclLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'allow-vs-record', 'audit-ace', 'policy', 'read-events', 'subject-bits',
    'who-can-read', 'sddl', 'permission-change', 'investigate', 'restore'
  ])
});

interface AuditEntry {
  action: string; detail: string | null; ok: boolean;
  principalName: string | null; principalSid: string | null;
  isElevated: boolean; policy?: number; events?: number[];
  privileges?: Array<{ name: string; enabled: boolean }>;
  oldSddl?: string; newSddl?: string;
}
interface Ace { sid: string; type: string; rights: string; inherited?: boolean }
interface Sec { protected?: boolean; aces?: Ace[]; sacl?: Ace[] }
interface Evt {
  id: number; message: string; record?: number;
  data?: Record<string, string> | null;
}
interface Snapshot {
  audit?: AuditEntry[];
  users?: Array<{ name: string; sid: string }>;
  report?: Sec | null; quiet?: Sec | null; practice?: Sec | null;
  policy?: number;
  events?: Evt[];
}

const ANSWERS = 'C:\\Users\\labadmin\\lab17-answers.txt';
const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();
const holdsPriv = (a: AuditEntry, name: string) =>
  (a.privileges ?? []).some(p => p.name === name);
const rightsSet = (rights: string) => new Set(rights.split(','));
const maskBits = (value?: string) => {
  const n = parseInt((value ?? '0').replace(/^0x/i, ''), 16);
  return Number.isFinite(n) ? n : 0;
};

/**
 * Lab 17 (SACL) checkpoints. Historical task states are judged from
 * the security-edit audit (old/new SDDL) and the policy stamped on
 * each operation, so later legitimate changes (Task 5 narrows alice
 * to failure-only, Task 10 removes the audit ACEs) do not break
 * earlier tasks. SACL access is judged by the token actually
 * holding SeSecurityPrivilege. The investigation task binds to its
 * own record citing the real event RecordIds, and restore removes
 * the audit ACEs and the added Read-attributes grant, not only the
 * policy.
 */
export const checkSaclLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<Snapshot>('lab.sacl');
  if (!machine || !snap || !snap.audit) {
    item('WS01 SACL 状态可用', false,
      '先登录 WS01 并读取 C:\\WinLab-SACL\\report.txt。');
    return done();
  }
  const audit = snap.audit;
  const events = snap.events ?? [];
  const answers = fsFileText(fsState(world, machineId), ANSWERS);
  const user = (name: string) => (snap.users ?? []).find(u => u.name.toLowerCase() === name);
  const alice = user('alice'), bob = user('bob'), labadmin = user('labadmin');
  const op = (name: string, action: string, file: string, ok: boolean,
    policy?: number) => audit.findIndex(a =>
      (a.principalName || '').toLowerCase() === name && a.action === action
      && (a.detail || '').toLowerCase().includes(file) && a.ok === ok
      && (policy == null || a.policy === policy));
  const did = (...args: Parameters<typeof op>) => op(...args) >= 0;
  const evtFor = (id: number, name: string, file: string) => events.find(e =>
    e.id === id && (e.data?.SubjectUserName ?? '').toLowerCase() === name
    && (e.data?.ObjectName ?? '').toLowerCase().includes(file));
  // An audit ACE for `sid` of type AU with flags containing `flags`
  // and a rights token containing `rightsToken` appeared in a
  // security edit on `file`.
  const saclEdit = (file: string, sid: string | undefined, flags: string,
    rightsToken: string) => audit.findIndex(a => a.action === 'security-edit' && a.ok
      && (a.detail || '').toLowerCase().includes(file) && !!sid
      && new RegExp(`\\(AU;${flags};${rightsToken};;;${sid}\\)`).test(a.newSddl ?? ''));
  const saclAce = (sec: Sec | null | undefined, sid?: string, type?: string) =>
    (sec?.sacl ?? []).find(a => same(a.sid, sid) && (type == null || a.type === type));

  if (mode === 'allow-vs-record') {
    item('文件系统策略为无审核时 alice 读取了 report.txt',
      did('alice', 'read', 'report.txt', true, 0),
      '启用策略前以 alice 读取 report.txt。');
    item('alice 追加被 DACL 拒绝（不是被审核拒绝）',
      did('alice', 'write', 'report.txt', false, 0),
      '以 alice 尝试 Add-Content report.txt。');
    item('report.txt DACL：alice 只读，bob 读写',
      (snap.report?.aces ?? []).some(a => same(a.sid, alice?.sid)
        && a.type === 'allow' && rightsSet(a.rights).has('RD'))
      && (snap.report?.aces ?? []).some(a => same(a.sid, bob?.sid)
        && a.type === 'allow' && rightsSet(a.rights).has('WD')),
      '实验文件 DACL 不在预期状态。');
  } else if (mode === 'audit-ace') {
    const created = saclEdit('report.txt', alice?.sid, 'SAFA', '(?:RDWDAD|0x7)');
    item('已在 report.txt 上创建 alice 审核 ACE（成功+失败，RD|WD|AD = 0x7）（安全编辑 SDDL）',
      created >= 0,
      '在“高级安全设置 > 审核”中添加 alice 审核条目。');
    item('持有 SeSecurityPrivilege 的令牌已读回 SACL',
      audit.some(a => a.action === 'get-acl-audit' && a.ok
        && holdsPriv(a, 'SeSecurityPrivilege')
        && (a.detail || '').toLowerCase().includes('report.txt')),
      '在提升窗口运行 Get-Acl -Audit。');
    item('ACE 后 alice 重复读取（成功）与追加（被拒绝），策略仍关闭',
      created >= 0
      && audit.some((a, i) => i > created && a.action === 'read'
        && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('report.txt')
        && a.ok && a.policy === 0)
      && audit.some((a, i) => i > created && a.action === 'write'
        && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('report.txt')
        && !a.ok && a.policy === 0),
      '启用策略前以 alice 重复读取/追加。');
  } else if (mode === 'policy') {
    item('持有 SeSecurityPrivilege 的令牌已把文件系统策略设为成功+失败',
      audit.some(a => a.action === 'auditpol-set' && a.ok
        && holdsPriv(a, 'SeSecurityPrivilege')
        && (a.detail || '').toLowerCase().includes('file system')),
      '提升运行 auditpol /set /subcategory:"File System" /success:enable /failure:enable。');
    item('auditpol /get 已读回策略',
      audit.some(a => a.action === 'auditpol-get' && a.ok
        && (a.detail || '').toLowerCase().includes('file system')),
      '运行 auditpol /get /subcategory:"File System"。');
    item('策略开启时 alice 读取产生 4663；失败追加产生 4656 且无成功事件',
      did('alice', 'read', 'report.txt', true, 3)
      && !!evtFor(4663, 'alice', 'report.txt')
      && did('alice', 'write', 'report.txt', false, 3)
      && !!evtFor(4656, 'alice', 'report.txt'));
    item('策略开启但无 SACL ACE 时读 quiet.txt 未产生事件',
      did('alice', 'read', 'quiet.txt', true, 3)
      && !events.some(e => (e.data?.ObjectName ?? '').toLowerCase().includes('quiet.txt')));
  } else if (mode === 'read-events') {
    const success = evtFor(4663, 'alice', 'report.txt');
    item('Get-WinEvent 已查询 4656 与 4663',
      audit.some(a => a.action === 'get-winevent' && a.ok
        && (a.detail || '').includes('4656') && (a.detail || '').includes('4663')),
      '用 Get-WinEvent 查询 Security 4656,4663。');
    item('alice 在 report.txt 上的 4663 的 AccessMask 含 FILE_READ_DATA (0x1)',
      !!success && (maskBits(success.data?.AccessMask) & 0x1) === 0x1);
    item('失败追加表现为 4656，不是成功 4663',
      !!evtFor(4656, 'alice', 'report.txt')
      && !events.some(e => e.id === 4663
        && (e.data?.SubjectUserName ?? '').toLowerCase() === 'alice'
        && (e.data?.ObjectName ?? '').toLowerCase().includes('report.txt')
        && (maskBits(e.data?.AccessMask) & 0x2) === 0x2));
    item('已打开审核观察器对照 ACE、策略与事件',
      audit.some(a => a.action === 'inspector' && a.ok),
      '运行 sacl-inspector。');
  } else if (mode === 'subject-bits') {
    const bobAce = saclEdit('report.txt', bob?.sid, 'SA', '(?:WDAD|0x6)');
    const aliceNarrowed = saclEdit('report.txt', alice?.sid, 'FA', '(?:RDWDAD|0x7)');
    item('bob 在其审核 ACE 前追加未产生事件（策略开启）',
      bobAce > 0 && audit.some((a, i) => i < bobAce && a.action === 'write'
        && (a.principalName || '').toLowerCase() === 'bob'
        && (a.detail || '').toLowerCase().includes('report.txt')
        && a.ok && a.policy === 3 && (a.events ?? []).length === 0),
      '添加 bob 审核条目前先以 bob 追加一次。');
    item('bob 审核 ACE（成功，WD|AD = 0x6）已添加；其后 bob 读取无事件、追加被记录',
      bobAce >= 0
      && audit.some((a, i) => i > bobAce && a.action === 'read'
        && (a.principalName || '').toLowerCase() === 'bob'
        && (a.detail || '').toLowerCase().includes('report.txt')
        && a.ok && (a.events ?? []).length === 0)
      && audit.some((a, i) => i > bobAce && a.action === 'write'
        && (a.principalName || '').toLowerCase() === 'bob'
        && (a.detail || '').toLowerCase().includes('report.txt')
        && a.ok && (a.events ?? []).includes(4663)));
    item('alice 审核 ACE 已收窄为仅失败；其读取无事件，失败追加记录为 4656',
      aliceNarrowed >= 0
      && audit.some((a, i) => i > aliceNarrowed && a.action === 'read'
        && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('report.txt')
        && a.ok && (a.events ?? []).length === 0)
      && audit.some((a, i) => i > aliceNarrowed && a.action === 'write'
        && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('report.txt')
        && !a.ok && (a.events ?? []).includes(4656)));
    item('最终 SACL（恢复前）：bob 成功 WD,AD；alice 仅失败',
      (() => {
        const bobAceNow = saclAce(snap.report, bob?.sid, 'success');
        const aliceAceNow = saclAce(snap.report, alice?.sid, 'failure');
        const restored = (snap.report?.sacl ?? []).length === 0;
        return restored || (!!bobAceNow && rightsSet(bobAceNow.rights).has('WD')
          && !!aliceAceNow && !saclAce(snap.report, alice?.sid, 'success'));
      })());
  } else if (mode === 'who-can-read') {
    item('alice 读到 DACL，但 Get-Acl -Audit 被拒绝（令牌缺 SeSecurityPrivilege）',
      did('alice', 'get-acl', 'report.txt', true)
      && audit.some(a => a.action === 'get-acl-audit' && !a.ok
        && (a.principalName || '').toLowerCase() === 'alice'
        && !holdsPriv(a, 'SeSecurityPrivilege')),
      '以 alice：Get-Acl report.txt（成功），Get-Acl -Audit（被拒绝）。');
    item('提升的 labadmin 读到 SACL（令牌持有 SeSecurityPrivilege）',
      audit.some(a => a.action === 'get-acl-audit' && a.ok
        && (a.principalName || '').toLowerCase() === 'labadmin'
        && holdsPriv(a, 'SeSecurityPrivilege')),
      '在提升窗口运行 Get-Acl -Audit。');
    item('已比较 alice 与提升 labadmin 的 whoami /priv',
      audit.some(a => a.action === 'whoami'
        && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('/priv'))
      && audit.some(a => a.action === 'whoami'
        && (a.principalName || '').toLowerCase() === 'labadmin'
        && (a.detail || '').toLowerCase().includes('/priv') && a.isElevated),
      '在两个窗口运行 whoami /priv。');
  } else if (mode === 'sddl') {
    item('report.txt SDDL 已解析，含 AU 审核条目（SA/FA）',
      audit.some(a => a.action === 'sddl-parse' && a.ok
        && (a.detail || '').includes('AU;')),
      '用 RawSecurityDescriptor 解析 (Get-Acl -Audit report.txt).Sddl。');
    item('持有 SeSecurityPrivilege 的令牌已读取 SACL',
      audit.some(a => a.action === 'get-acl-audit' && a.ok
        && holdsPriv(a, 'SeSecurityPrivilege')),
      '在提升窗口运行 Get-Acl -Audit。');
    const line = answerLine(answers, 'T7');
    item('T7 记录把 SA/FA 对应到主体（bob 成功，alice 失败）',
      containsAll(line, ['bob', 'alice', 'sa', 'fa']),
      `在 ${ANSWERS} 中写入 T7 行：bob SA、alice FA 及各自掩码。`);
  } else if (mode === 'permission-change') {
    item('已在 report.txt 上创建 labadmin 的 WRITE_DAC 审核 ACE（成功，0x40000）',
      saclEdit('report.txt', labadmin?.sid, 'SA', '(?:WDAC|0x40000)') >= 0,
      '添加 labadmin 审核条目：成功、更改权限。');
    const change = events.find(e => e.id === 4670
      && (e.data?.ObjectName ?? '').toLowerCase().includes('report.txt'));
    item('DACL 变更已记录 4670（主体 labadmin，AccessMask 0x40000，新旧 SDDL 不同）',
      !!change
      && (change.data?.SubjectUserName ?? '').toLowerCase() === 'labadmin'
      && maskBits(change.data?.AccessMask) === 0x40000
      && !!change.data?.OldSd && !!change.data?.NewSd
      && change.data.OldSd !== change.data.NewSd);
    item('已用 Get-WinEvent 查询 4670；alice DACL 新增读取属性 (RA)',
      audit.some(a => a.action === 'get-winevent' && a.ok
        && (a.detail || '').includes('4670'))
      && ((snap.report?.aces ?? []).some(a => same(a.sid, alice?.sid)
          && a.type === 'allow' && rightsSet(a.rights).has('RA'))
        || audit.some(a => a.action === 'security-edit'
          && new RegExp(`\\(A;;[^)]*RA[^)]*;;;${alice?.sid}\\)`).test(a.newSddl ?? ''))),
      '授予 alice 读取属性并查询 4670。');
  } else if (mode === 'investigate') {
    const aliceRead = evtFor(4663, 'alice', 'practice.txt');
    const aliceFail = evtFor(4656, 'alice', 'practice.txt');
    const bobWrite = evtFor(4663, 'bob', 'practice.txt');
    item('practice.txt 操作产生了 alice 4663（读）、alice 4656（失败追加）、bob 4663（追加）',
      !!aliceRead && !!aliceFail && !!bobWrite,
      '策略开启时对 practice.txt 执行这三项操作。');
    item('读 quiet.txt 未产生事件，且不存在 quiet.txt 事件',
      did('alice', 'read', 'quiet.txt', true, 3)
      && !events.some(e => (e.data?.ObjectName ?? '').toLowerCase().includes('quiet.txt')));
    item('已用 Get-WinEvent 查询事件',
      audit.some(a => a.action === 'get-winevent' && a.ok),
      '写调查记录前先查询 Security 日志。');
    const line = answerLine(answers, 'T9');
    const recordIds = [aliceRead, aliceFail, bobWrite]
      .map(e => e?.record).filter((r): r is number => r != null);
    item('T9 调查记录引用了三个事件 RecordId 与 quiet.txt 无事件',
      recordIds.length === 3
      && recordIds.every(r => (line ?? '').includes(String(r)))
      && containsAll(line, ['quiet']),
      `在 ${ANSWERS} 中写入 T9 行，包含三个 practice.txt 事件的 RecordId。`);
  } else if (mode === 'restore') {
    item('文件系统策略已恢复无审核（auditpol set + get）',
      snap.policy === 0
      && audit.some(a => a.action === 'auditpol-set' && a.ok
        && (a.detail || '').toLowerCase().includes('file system'))
      && audit.some(a => a.action === 'auditpol-get' && a.ok),
      '禁用文件系统成功/失败，并用 auditpol /get 验证。');
    item('report.txt 审核 ACE 已移除（SACL 为空）',
      (snap.report?.sacl ?? []).length === 0,
      '在“高级安全设置 > 审核”中移除 alice/bob/labadmin 审核条目。');
    item('alice DACL 已恢复只读（RA 授权移除，RD 保留）',
      (snap.report?.aces ?? []).some(a => same(a.sid, alice?.sid)
        && a.type === 'allow' && rightsSet(a.rights).has('RD')
        && !rightsSet(a.rights).has('RA')),
      '移除 Task 8 添加的读取属性授权。');
    item('恢复后已复测访问：alice 读取成功，bob 追加成功',
      audit.some((a, i) => a.action === 'read'
        && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('report.txt')
        && a.ok && a.policy === 0 && i > audit.map((x, xi) => x.action === 'auditpol-set' ? xi : -1).reduce((m, v) => Math.max(m, v), -1))
      && audit.some(a => a.action === 'write'
        && (a.principalName || '').toLowerCase() === 'bob'
        && (a.detail || '').toLowerCase().includes('report.txt')
        && a.ok && a.policy === 0),
      '禁用策略后复测读/写。');
    item('历史事件保留（practice.txt 事件仍在日志中）',
      !!evtFor(4663, 'alice', 'practice.txt')
      && !!evtFor(4656, 'alice', 'practice.txt')
      && !!evtFor(4663, 'bob', 'practice.txt'));
  }
  return done();
};
