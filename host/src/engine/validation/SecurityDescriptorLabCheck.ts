import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, findFrom, fsFileText, fsState
} from './labAudit';

export const SECURITY_DESCRIPTOR_LAB_CHECK = 'machine.securityDescriptorLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'identity', 'gui-sd', 'owner', 'mask', 'three-states',
    'sacl', 'sddl', 'control', 'binary', 'review'
  ])
});

interface AuditEntry {
  action: string; detail: string | null; ok: boolean;
  principalName: string | null; principalSid: string | null;
  tokenSids: string[]; isElevated: boolean;
  privileges?: Array<{ name: string; enabled: boolean }>;
  oldSddl?: string; newSddl?: string;
}
interface Ace { sid: string; type: string; rights: string; inherited?: boolean }
interface Sec { owner?: string; group?: string; protected?: boolean; aces?: Ace[]; sacl?: Ace[] }
interface Snapshot {
  audit?: AuditEntry[];
  users?: Array<{ name: string; sid: string }>;
  groups?: Array<{ name: string; sid: string; memberSids: string[] }>;
  report?: Sec | null; private?: Sec | null; auditFile?: Sec | null;
  ownerTest?: Sec | null; inheritTest?: Sec | null;
  events?: Array<{ id: number; message: string }>;
  demos?: {
    virtual?: { subject: string | null; objects: Array<{ name: string; daclPresent: boolean;
      daclPointer: string; aceCount: number | null; readAllowed: boolean }> };
    sddl?: { owner: string; group: string; controlFlags: number; aceCount: number; invalidRejected: boolean };
    binary?: { length: number; revision: number; controlFlags: number;
      offsets: { owner: number; group: number; sacl: number; dacl: number };
      owner: string; group: string; daclAceCount: number };
  };
}

const ADMIN = 'S-1-5-32-544';
const SYSTEM = 'S-1-5-18';
const USERS = 'S-1-5-32-545';
const ANSWERS = 'C:\\Users\\labadmin\\lab15-answers.txt';
const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();
const holdsPriv = (a: AuditEntry, name: string) =>
  (a.privileges ?? []).some(p => p.name === name);

/**
 * Lab 15 (security descriptor) checkpoints. Evidence is the real
 * operation audit (reads/writes/Get-Acl/Get-WinEvent/inspector demos
 * with captured token privileges), the fixture descriptors, 4663
 * events and the answer file. SACL access is judged by the token
 * actually holding SeSecurityPrivilege, never by elevation alone.
 * The fixture preset enables File System success auditing (disclosed
 * in the task text) so the 4663 in Task 6 can be produced. The
 * review task binds to its own investigation record plus the
 * registry/service descriptor queries it names.
 */
export const checkSecurityDescriptorLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<Snapshot>('lab.sd');
  if (!machine || !snap || !snap.audit) {
    item('WS01 安全描述符状态可用', false,
      '先登录 WS01 并读取 C:\\WinLab-SD\\report.txt。');
    return done();
  }
  const audit = snap.audit;
  const answers = fsFileText(fsState(world, machineId), ANSWERS);
  const user = (name: string) => (snap.users ?? []).find(u => u.name.toLowerCase() === name);
  const alice = user('alice'), bob = user('bob'), labadmin = user('labadmin');
  const readers = (snap.groups ?? []).find(g => g.name.toLowerCase() === 'winlabreaders');
  const did = (action: string, name: string, file: string, ok: boolean) => audit.some(a =>
    a.action === action && (a.principalName || '').toLowerCase() === name
    && (a.detail || '').toLowerCase().includes(file.toLowerCase()) && a.ok === ok);
  const ace = (sec: Sec | null | undefined, sid?: string, rights?: string) =>
    (sec?.aces ?? []).some(a => a.type === 'allow' && same(a.sid, sid)
      && (rights == null || a.rights === rights));
  const answer = (prefix: string, needles: string[], label: string) => {
    item(label, containsAll(answerLine(answers, prefix), needles),
      `在 ${ANSWERS} 中写入 ${prefix} 行，并引用：${needles.join(', ')}。`);
  };

  if (mode === 'identity') {
    item('alice 已查询其令牌（whoami）并成功读取 report.txt',
      did('read', 'alice', 'report.txt', true));
    item('bob 读取 report.txt 被拒绝',
      did('read', 'bob', 'report.txt', false),
      '以 bob 运行 Get-Content C:\\WinLab-SD\\report.txt 并观察拒绝。');
    item('report.txt DACL 授予 WinLabReaders R，无 Users 授权；alice 在组内，bob 不在',
      ace(snap.report, readers?.sid, 'R') && !ace(snap.report, USERS)
      && !!readers && !!alice && !!bob
      && readers.memberSids.some(s => same(s, alice.sid))
      && !readers.memberSids.some(s => same(s, bob.sid)),
      '实验文件 DACL/组不在预期状态。');
  } else if (mode === 'gui-sd') {
    item('report.txt 所有者是 labadmin，主组是 Administrators',
      same(snap.report?.owner, labadmin?.sid) && same(snap.report?.group, ADMIN),
      '实验文件所有者/组不是 labadmin/Administrators。');
    item('report.txt DACL：SYSTEM + Administrators F，WinLabReaders R',
      ace(snap.report, SYSTEM, 'F') && ace(snap.report, ADMIN, 'F')
      && ace(snap.report, readers?.sid, 'R'),
      '实验文件 DACL 不在预期状态。');
    item('Get-Acl 已以 labadmin 读取描述符',
      did('get-acl', 'labadmin', 'report.txt', true),
      '运行 Get-Acl -LiteralPath C:\\WinLab-SD\\report.txt。');
    item('已从 labadmin 窗口打开安全描述符观察器',
      audit.some(a => a.action === 'inspector' && a.ok
        && (a.principalName || '').toLowerCase() === 'labadmin'),
      '运行 sd-inspector 并对照同一描述符。');
  } else if (mode === 'owner') {
    item('owner-test.txt 所有者是 alice，DACL 中无 alice 数据授权',
      same(snap.ownerTest?.owner, alice?.sid) && !ace(snap.ownerTest, alice?.sid),
      '实验文件所有者/DACL 不在预期状态。');
    item('alice 无法读取文件数据',
      did('read', 'alice', 'owner-test.txt', false),
      '以 alice 运行 Get-Content C:\\WinLab-SD\\owner-test.txt。');
    item('alice 能读取描述符（所有者隐含 READ_CONTROL）',
      did('get-acl', 'alice', 'owner-test.txt', true),
      '以 alice 运行 Get-Acl C:\\WinLab-SD\\owner-test.txt。');
    answer('T3', ['read_control', 'write_dac'],
      'T3 答案指明了所有者隐含的 READ_CONTROL/WRITE_DAC');
  } else if (mode === 'mask') {
    item('alice 已读取 report.txt（FILE_READ_DATA 已授予）',
      did('read', 'alice', 'report.txt', true), '以 alice 读取 report.txt。');
    item('alice 追加被拒绝（授予掩码中无写入位）',
      did('write', 'alice', 'report.txt', false),
      '以 alice 尝试 Add-Content C:\\WinLab-SD\\report.txt。');
    item('已用 Get-Acl/icacls 查看描述符；WinLabReaders ACE 仅 R',
      audit.some(a => a.action === 'get-acl' && a.ok
        && (a.detail || '').toLowerCase().includes('report.txt'))
      && ace(snap.report, readers?.sid, 'R'),
      '对 report.txt 运行 icacls / Get-Acl 并读取 ACE 掩码。');
    answer('T4', ['0x1', '0x2'],
      'T4 答案记录了 FILE_READ_DATA 0x1 与 FILE_WRITE_DATA/追加 0x2 的区别');
  } else if (mode === 'three-states') {
    const v = snap.demos?.virtual;
    const byName = (n: string) => v?.objects.find(o => o.name === n);
    item('三种状态演示已在观察器中运行（审计）',
      audit.some(a => a.action === 'virtual-demo' && a.ok),
      '打开 sd-inspector，运行「DACL 三种状态」。');
    item('不存在的 DACL：未呈现，bob 的 SRM DACL 检查通过',
      byName('absent-dacl')?.daclPresent === false && byName('absent-dacl')?.readAllowed === true);
    item('NULL DACL：呈现标志、空指针，SRM DACL 检查通过',
      byName('null-dacl')?.daclPresent === true && byName('null-dacl')?.daclPointer === 'null'
      && byName('null-dacl')?.readAllowed === true);
    item('空 DACL：呈现且 0 条 ACE，SRM DACL 检查失败；主体为 bob（非所有者）',
      byName('empty-dacl')?.aceCount === 0 && byName('empty-dacl')?.readAllowed === false
      && same(v?.subject, bob?.sid));
    answer('T5', ['null', 'empty'],
      'T5 答案区分了 NULL DACL（授予）与空 DACL（拒绝）');
  } else if (mode === 'sacl') {
    item('audit.txt SACL 有 WinLabReaders 的成功读取 ACE；report.txt 没有',
      (snap.auditFile?.sacl ?? []).some(a => a.type === 'success'
        && same(a.sid, readers?.sid) && (a.rights === 'R' || a.rights.split(',').includes('RD')))
      && (snap.report?.sacl ?? []).length === 0,
      '实验文件 SACL 不在预期状态。');
    item('alice 成功读取 audit.txt；bob 仍无法读取（SACL 不授予任何权限）',
      did('read', 'alice', 'audit.txt', true)
      && did('read', 'bob', 'audit.txt', false),
      '以 alice 读取 audit.txt（成功），以 bob 读取（被拒绝）。');
    item('audit.txt 已记录 4663 事件（预置成功策略 + SACL ACE + 访问）',
      (snap.events ?? []).some(e => e.id === 4663 && /audit\.txt/i.test(e.message)),
      '尚无匹配的 4663：策略、SACL 与访问必须全部匹配。');
    item('无 SeSecurityPrivilege 的令牌查询 SACL 被拒绝',
      audit.some(a => a.action === 'get-acl-audit' && !a.ok
        && !holdsPriv(a, 'SeSecurityPrivilege')),
      '先以 alice 或过滤的 labadmin 运行 Get-Acl -Audit。');
    item('持有 SeSecurityPrivilege 的令牌查询 SACL 成功',
      audit.some(a => a.action === 'get-acl-audit' && a.ok
        && holdsPriv(a, 'SeSecurityPrivilege')),
      '在提升窗口运行 Get-Acl -Audit（令牌持有 SeSecurityPrivilege）。');
    item('已用 Get-WinEvent 查询 4663',
      audit.some(a => a.action === 'get-winevent' && a.ok
        && (a.detail || '').includes('4663')),
      '运行 Get-WinEvent -FilterHashtable @{LogName=\'Security\';Id=4663}。');
  } else if (mode === 'sddl') {
    item('示例 SDDL 已解析（O:BA G:SY，2 条 ACE）',
      audit.some(a => a.action === 'sddl-parse' && a.ok
        && (a.detail || '').includes('O:BAG:SYD:P')),
      '用 RawSecurityDescriptor 解析教案 SDDL。');
    item('观察器 SDDL 演示：owner/group/ACE 数/控制标志已解析，非法输入被拒绝',
      snap.demos?.sddl?.invalidRejected === true
      && same(snap.demos?.sddl?.owner, ADMIN) && same(snap.demos?.sddl?.group, SYSTEM)
      && snap.demos?.sddl?.aceCount === 2
      && ((snap.demos?.sddl?.controlFlags ?? 0) & 0x1000) !== 0,
      '在 sd-inspector 中运行「SDDL 与二进制演示」。');
    item('已通过 Get-Acl 读取实际文件 SDDL',
      audit.some(a => a.action === 'get-acl' && a.ok
        && (a.detail || '').toLowerCase().includes('report.txt')),
      '运行 (Get-Acl C:\\WinLab-SD\\report.txt).Sddl。');
    answer('T7', ['s-1-5-32-544', 's-1-5-18'],
      'T7 答案把 BA/SY 展开为其 SID');
  } else if (mode === 'control') {
    const edited = findFrom(audit, 0, a => a.action === 'security-edit'
      && (a.detail || '').toLowerCase().includes('inherit-test.txt') && a.ok);
    item('inherit-test.txt 已禁用继承（安全编辑审计，D:P）',
      edited >= 0 && /D:P/.test(audit[edited].newSddl ?? ''),
      '提升运行 icacls C:\\WinLab-SD\\inherit-test.txt /inheritance:d。');
    item('inherit-test.txt DACL 已受保护，原继承 ACE 变为显式，readers R 保留',
      snap.inheritTest?.protected === true
      && (snap.inheritTest?.aces ?? []).length > 0
      && (snap.inheritTest?.aces ?? []).every(a => !a.inherited)
      && ace(snap.inheritTest, readers?.sid, 'R'),
      '转换（而非删除）继承的 ACE。');
    item('alice 在转换后（而非转换前）读取了 inherit-test.txt',
      edited >= 0 && audit.some((a, i) => i > edited
        && a.action === 'read' && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('inherit-test.txt') && a.ok),
      '禁用继承后以 alice 读取 inherit-test.txt。');
  } else if (mode === 'binary') {
    const b = snap.demos?.binary;
    item('已生成自相对二进制（revision 1，SE_SELF_RELATIVE）',
      !!b && b.revision === 1 && (b.controlFlags & 0x8000) !== 0 && b.length > 20,
      '在 sd-inspector 中运行「SDDL 与二进制演示」。');
    item('owner/group/DACL 偏移在缓冲区内；SACL 偏移为零（示例无 SACL）',
      !!b && b.offsets.dacl >= 20 && b.offsets.dacl < b.length
      && b.offsets.owner >= 20 && b.offsets.owner < b.length
      && b.offsets.group >= 20 && b.offsets.group < b.length
      && b.offsets.sacl === 0,
      '在 sd-inspector 中运行「SDDL 与二进制演示」。');
    item('往返转换保留了 owner/group/ACE 数',
      same(b?.owner, ADMIN) && same(b?.group, SYSTEM) && b?.daclAceCount === 2);
    item('已从 PowerShell 执行 GetBinaryForm',
      audit.some(a => a.action === 'binary-form' && a.ok),
      '运行 RawSecurityDescriptor GetBinaryForm 命令。');
  } else if (mode === 'review') {
    item('alice：report 可读，private 被拒绝，owner-test 数据被拒绝',
      did('read', 'alice', 'report.txt', true)
      && did('read', 'alice', 'private.txt', false)
      && did('read', 'alice', 'owner-test.txt', false),
      '以 alice 调查全部三个对象。');
    item('已读取注册表描述符（Get-Acl HKLM）与服务描述符（sc.exe sdshow）',
      audit.some(a => a.action === 'get-acl-registry' && a.ok)
      && audit.some(a => a.action === 'sdshow' && a.ok),
      '运行 Get-Acl HKLM:\\SOFTWARE 与 sc.exe sdshow WinLabDemo。');
    item('审核证据存在（audit.txt 的 4663）',
      (snap.events ?? []).some(e => e.id === 4663 && /audit\.txt/i.test(e.message)),
      '审核调查不完整。');
    const line = answerLine(answers, 'T10');
    item('T10 调查记录引用了 report/private/owner-test 及注册表/服务对象',
      containsAll(line, ['report', 'private', 'owner-test', 'hklm', 'winlabdemo']),
      `在 ${ANSWERS} 中写入 T10 行，覆盖全部五个对象；未获取的字段标为未获取。`);
  }
  return done();
};
