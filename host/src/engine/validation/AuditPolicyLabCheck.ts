import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import { fsFileText, fsState } from './labAudit';

export const AUDIT_POLICY_LAB_CHECK = 'machine.auditPolicyLab';
const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum(['missing-log', 'policy-kinds', 'success-failure', 'control-variable',
    'file-sacl', 'four-groups', 'policy-change', 'scope-capacity',
    'investigate', 'restore'])
});

interface Entry {
  id: number; action: string; detail: string | null; ok: boolean;
  principalName?: string | null; isElevated?: boolean;
  [k: string]: unknown;
}
interface Evt {
  log: string; record: number; id: number; level: string; source: string;
  time: string; message: string; data?: Record<string, string> | null;
}
interface Ace { sid: string; type: string; rights: string }
interface Snapshot {
  audit?: Entry[];
  events?: Record<string, Evt[]>;
  policies?: Array<{ guid: string; name: string; mode: number }>;
  users?: Array<{ name: string; sid: string }>;
  files?: Record<string, { aces?: Ace[]; sacl?: Ace[] } | null>;
}
const same = (a?: unknown, b?: string) =>
  typeof a === 'string' && !!b && a.toLowerCase() === b.toLowerCase();
const includesCi = (list: unknown, value: string) =>
  Array.isArray(list) && list.some(x => same(x, value));
const numList = (v: unknown): number[] =>
  Array.isArray(v) ? v.map(Number).filter(Number.isFinite) : [];
const LOGON_GUID = '0CCE9215-69AE-11D9-BED3-505054503030';

/**
 * Lab 32 checkpoints. Login/file evidence comes from audit-attempt
 * entries stamped with the subcategory mode in force at the moment
 * of the real logon/access, so "attempt happened, policy produced
 * no event" is distinguishable from "never tried". Policy changes
 * bind to auditpol evidence + the live GUID-keyed policy; file
 * events bind to the SACL descriptor and the generated 4656/4663
 * records with their structured fields.
 */
export const checkAuditPolicyLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(e => e.passed), items });
  const snap = world?.getMachine(machineId)?.getVolatile<Snapshot>('lab.auditPolicy');
  if (!snap || !snap.audit) {
    item('审核策略实验状态已发布', false, '先打开 SERVER01 桌面并运行 auditpol /get /category:*。');
    return done();
  }
  const audit = snap.audit;
  const events = Object.values(snap.events ?? {}).flat();
  const alice = (snap.users ?? []).find(u => same(u.name, 'alice'));
  const did = (action: string, ok = true, pred?: (a: Entry) => boolean) =>
    audit.filter(a => a.action === action && a.ok === ok && (!pred || pred(a)));
  const policyMode = (name: string) =>
    (snap.policies ?? []).find(p => same(p.name, name))?.mode;
  const attempts = (eventId: number, outcome: string, logonMode?: number) =>
    did('audit-attempt', true, a => a.eventId === eventId && a.outcome === outcome
      && same(a.targetUserName, 'alice')
      && (logonMode == null
        || (a.policy as { logon?: number } | undefined)?.logon === logonMode))
      .concat(did('audit-attempt', false, a => a.eventId === eventId
        && a.outcome === outcome && same(a.targetUserName, 'alice')
        && (logonMode == null
          || (a.policy as { logon?: number } | undefined)?.logon === logonMode)));
  const fileOp = (action: string, file: string, ok: boolean, policy?: number) =>
    audit.filter(a => a.action === action && a.ok === ok
      && same(a.principalName, 'alice')
      && String(a.path ?? '').toLowerCase().includes(file)
      && (policy == null || a.policy === policy));
  const eventByRecord = (record: number) => events.find(e => e.record === record);
  const opEventIds = (a: Entry) =>
    numList(a.events).map(r => eventByRecord(r)?.id).filter(Boolean) as number[];
  const setTo = (subcategory: string, modeAfter: number) =>
    did('auditpol-set', true, a => same(a.subcategory, subcategory)
      && a.modeAfter === modeAfter && a.isElevated === true);
  const aliceAuditAce = (file: string) => {
    const sacl = snap.files?.[file]?.sacl ?? [];
    return sacl.find(a => !!alice && same(a.sid, alice.sid));
  };
  const rightsHas = (rights: string, token: string) =>
    rights.split(/[,\s]+/).some(r => same(r, token)) || rights.includes(token);
  const noClear = !audit.some(a => a.action === 'log-clear'
    && same(a.log, 'Security'));

  if (mode === 'missing-log') {
    item('文件系统策略关闭时 alice 读取 report.txt 成功且无审计事件',
      fileOp('file-read', 'report.txt', true, 0)
        .some(a => opEventIds(a).length === 0),
      '开策略前先以 alice 读取 report.txt。');
    item('已查 Security 通道配置（通道启用与策略启用是两回事）',
      did('get-winevent', true, a => a.listLog === true
        && includesCi(a.logs, 'Security')).length > 0);
    item('已查询 4656/4663 并确认无对应记录',
      did('get-winevent', true, a => numList(a.ids).includes(4656)).length > 0
      || did('get-winevent', false, a => numList(a.ids).includes(4656)
        && Number(a.count) === 0).length > 0);
  } else if (mode === 'policy-kinds') {
    item('已打开本地安全策略 secpol.msc', did('secpol-open').length > 0);
    item('auditpol /get /category:* 列出全部类别子类别',
      did('auditpol-get', true, a =>
        Array.isArray(a.subcategories) && a.subcategories.length >= 8).length > 0);
    item('auditpol /list /subcategory:* /v 显示 GUID',
      did('auditpol-list', true, a => a.verbose === true).length > 0);
  } else if (mode === 'success-failure') {
    const backup = did('auditpol-backup', true,
      a => /baseline\.csv$/i.test(String(a.file ?? '')));
    item('已备份基线策略到 baseline.csv（文件系统子类别当时关闭）',
      backup.some(a => (a.modes as Record<string, number> | undefined)?.['File System'] === 0));
    item('登录子类别已设为成功+失败（提升令牌，GUID 定位）',
      setTo('Logon', 3).length > 0);
    item('Alice 正确密码登录产生 4624',
      attempts(4624, 'success', 3).some(a => a.record != null)
      && did('runas', true, a => same(a.targetUserName, 'alice')).length > 0);
    item('Alice 错误密码登录产生 4625',
      attempts(4625, 'failure', 3).some(a => a.record != null)
      && did('runas', false, a => same(a.targetUserName, 'alice')).length > 0);
    item('已查询最近 4624/4625 核对',
      did('get-winevent', true, a => numList(a.ids).includes(4624)
        && numList(a.ids).includes(4625)).length > 0);
  } else if (mode === 'control-variable') {
    const round = (logonMode: number, successRecord: boolean, failureRecord: boolean) =>
      attempts(4624, 'success', logonMode)
        .some(a => (a.record != null) === successRecord)
      && attempts(4625, 'failure', logonMode)
        .some(a => (a.record != null) === failureRecord);
    item('A 开/开：成功有 4624、失败有 4625', round(3, true, true));
    item('B 开/关：成功有记录、失败尝试无新记录', round(1, true, false),
      '关失败审核后用错误密码再试一次。');
    item('C 关/开：成功尝试无新记录、失败有记录', round(2, false, true));
    item('D 关/关：两种尝试都发生但都无记录（认证不受影响）', round(0, false, false));
    item('D 轮后已恢复登录成功+失败审核',
      policyMode('Logon') === 3
      && setTo('Logon', 3).some(a => a.modeBefore === 0));
    item('观察表已写入 lab32-observations.txt',
      (fsFileText(fsState(world, machineId),
        'C:\\WinLab\\Audit\\lab32-observations.txt') ?? '').length >= 20);
  } else if (mode === 'file-sacl') {
    const ace = aliceAuditAce('report');
    item('report.txt 上有 Alice 审核 ACE（成功+失败，读+写数据）',
      !!ace && (ace.type === 'both')
      && rightsHas(ace.rights, 'RD') && rightsHas(ace.rights, 'WD'),
      '高级安全设置→审核添加 Alice，类型全部，勾选读取/写入数据。');
    item('文件系统子类别已启用成功+失败', setTo('File System', 3).length > 0);
    const read = fileOp('file-read', 'report.txt', true, 3);
    item('alice 读取产生 4663（AccessMask 含读数据、对象为 report.txt）',
      read.some(a => numList(a.events).some(r => {
        const e = eventByRecord(r);
        return e?.id === 4663 && same(e.data?.SubjectUserName, 'alice')
          && /report\.txt$/i.test(e.data?.ObjectName ?? '');
      })));
    const write = fileOp('file-write', 'report.txt', false, 3);
    item('alice 追加被 DACL 拒绝，产生失败 4656 且无 4663',
      write.some(a => {
        const ids = opEventIds(a);
        return ids.includes(4656) && !ids.includes(4663)
          && numList(a.events).some(r => eventByRecord(r)?.level === 'Audit Failure');
      }));
    item('DACL 未被审核 ACE 改变（alice 仍只读）',
      (snap.files?.report?.aces ?? []).some(a => !!alice && same(a.sid, alice.sid)
        && rightsHas(a.rights, 'RD') && !rightsHas(a.rights, 'WD')));
  } else if (mode === 'four-groups') {
    item('策略开 + 无 ACE：alice 读 investigation.txt 成功无事件',
      fileOp('file-read', 'investigation.txt', true, 3)
        .some(a => opEventIds(a).length === 0));
    item('策略关 + 有 ACE：alice 读 report.txt 成功无事件',
      fileOp('file-read', 'report.txt', true, 0)
        .some(a => opEventIds(a).length === 0));
    item('策略关 + 无 ACE：alice 读 investigation.txt 成功无事件',
      fileOp('file-read', 'investigation.txt', true, 0)
        .some(a => opEventIds(a).length === 0));
    item('对照后文件系统成功+失败审核已恢复',
      policyMode('File System') === 3
      && setTo('File System', 3).some(a => a.modeBefore === 0));
    item('已提取 4656/4663 结构化字段查询',
      did('get-winevent', true, a => numList(a.ids).includes(4656)
        && numList(a.ids).includes(4663) && Number(a.count) >= 1).length > 0);
  } else if (mode === 'policy-change') {
    item('审核策略更改子类别已启用成功审核',
      did('auditpol-set', true, a => same(a.subcategory, 'Audit Policy Change')
        && ((Number(a.modeAfter) & 1) === 1)).length > 0);
    const changes = events.filter(e => e.id === 4719
      && same(e.data?.SubcategoryGuid, `{${LOGON_GUID}}`));
    item('登录子类别关/开各产生一条 4719（字段含子类别 GUID）',
      changes.length >= 2
      && changes.some(e => /removed/i.test(e.data?.AuditPolicyChanges ?? ''))
      && changes.some(e => /added/i.test(e.data?.AuditPolicyChanges ?? '')));
    item('已查询 4719', did('get-winevent', true,
      a => numList(a.ids).includes(4719) && Number(a.count) >= 1).length > 0);
    item('登录失败审核最终恢复启用', (policyMode('Logon') ?? 0) & 2 ? true : false);
  } else if (mode === 'scope-capacity') {
    item('wevtutil gl Security 查看容量/保留配置',
      did('wevtutil-gl', true, a => same(a.log, 'Security')).length > 0);
    item('alice 读取 Security 被拒绝（权限限制）',
      did('get-winevent', false, a => same(a.principalName, 'alice')
        && includesCi(a.denied, 'Security')).length > 0);
    item('管理员读取 Security 成功对照',
      did('get-winevent', true, a => includesCi(a.logs, 'Security')
        && Number(a.count) >= 1 && a.isElevated === true).length > 0);
    item('guard：未清空安全日志', noClear);
  } else if (mode === 'investigate') {
    const before = fileOp('file-read', 'investigation.txt', true, 3)
      .filter(a => opEventIds(a).length === 0);
    const edit = did('security-edit', true,
      a => /investigation\.txt$/i.test(String(a.path ?? '')));
    const after = fileOp('file-read', 'investigation.txt', true, 3)
      .filter(a => opEventIds(a).includes(4663));
    item('复现：alice 读 investigation.txt 成功但无事件（策略已开）',
      before.length > 0);
    item('已查当前文件系统子类别状态',
      did('auditpol-get', true, a => includesCi(a.subcategories, 'File System')).length > 0);
    item('最小修复：为 investigation.txt 补 Alice 审核 ACE',
      edit.length > 0 && !!aliceAuditAce('investigation'));
    item('修复后 alice 再读产生 4663（不补生成旧日志）',
      after.length > 0 && before.length > 0
      && after[after.length - 1].id > before[0].id);
    item('调查结论已写入 lab32-investigation.txt',
      (fsFileText(fsState(world, machineId),
        'C:\\WinLab\\Audit\\lab32-investigation.txt') ?? '').length >= 20);
  } else if (mode === 'restore') {
    const backup = did('auditpol-backup', true,
      a => /baseline\.csv$/i.test(String(a.file ?? '')));
    const restore = did('auditpol-restore', true,
      a => /baseline\.csv$/i.test(String(a.file ?? '')));
    item('已从 baseline.csv 恢复审核策略', restore.length > 0);
    const baseModes = backup[0]?.modes as Record<string, number> | undefined;
    item('恢复后有效策略与基线一致',
      !!baseModes && (snap.policies ?? []).every(p =>
        baseModes[p.name] === undefined || baseModes[p.name] === p.mode));
    item('report/investigation 上自加的 Alice 审核 ACE 已删除',
      !aliceAuditAce('report') && !aliceAuditAce('investigation'));
    item('结课答案已写入 lab32-answers.txt',
      (fsFileText(fsState(world, machineId),
        'C:\\WinLab\\Audit\\lab32-answers.txt') ?? '').length >= 40);
    item('guard：未删除安全日志，历史事件保留',
      noClear && events.some(e => e.log === 'Security' && e.id === 4624));
  }
  return done();
};
