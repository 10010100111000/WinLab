import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

export const SHARE_NTFS_LAB_CHECK = 'machine.shareNtfsLab';
const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum(['connect-vs-permission', 'share-dacl', 'ntfs-dacl', 'two-layer',
    'local-vs-remote', 'group-token', 'delete-handle', 'hidden-admin', 'logs',
    'investigate-restore'])
});

interface Audit { id: number; action: string; detail: string | null; ok: boolean;
  principalName?: string | null; [k: string]: unknown }
interface Access { id: number; share: string | null; path: string; right: string;
  ok: boolean; layer: string; identityName?: string | null; shareRight?: string | null }
interface Ace { sid: string; type: string; rights: string; inherited?: boolean }
interface Snapshot {
  audit?: Audit[]; accesses?: Access[];
  shares?: Array<{ name: string; path: string; special?: boolean;
    access: Array<{ account: string; right: string; type: string }> }>;
  ntfs?: Record<string, { protected?: boolean; aces?: Ace[] } | null>;
  present?: Record<string, boolean>;
  users?: Array<{ name: string; sid: string; enabled: boolean }>;
  groups?: Array<{ name: string; sid: string; memberSids: string[] }>;
  sessions?: Array<{ sessionId: string; userName: string; shareName: string }>;
  openFiles?: Array<{ id: number; path: string; smb?: unknown }>;
  events?: Array<{ record: number; id: number; data: Record<string, string> }>;
  auditPolicy?: { fileShare: number | null; detailedFileShare: number | null; fileSystem: number | null };
}
const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();

/** Lab 27 checkpoints: real SMB accesses with the deciding layer,
 *  sessions, share/NTFS descriptors and audit events. No preset
 *  state passes a task by itself; every mode needs operation
 *  evidence recorded during the lab. */
export const checkShareNtfsLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(e => e.passed), items });
  const snap = world?.getMachine(machineId)?.getVolatile<Snapshot>('lab.shareNtfs');
  if (!snap) {
    item('模拟状态已发布', false, '先打开实验桌面，运行 share-inspector 或 net use 连接共享。');
    return done();
  }
  const audit = snap.audit || [], accesses = snap.accesses || [], events = snap.events || [];
  const user = (n: string) => (snap.users || []).find(u => same(u.name, n));
  const group = (n: string) => (snap.groups || []).find(g => same(g.name, n));
  const alice = user('alice'), bob = user('bob');
  const readers = group('ReportReaders'), editors = group('ReportEditors');
  const did = (action: string, ok = true, pred?: (a: Audit) => boolean) =>
    audit.some(a => a.action === action && a.ok === ok && (!pred || pred(a)));
  const acc = (pred: (a: Access) => boolean) => accesses.filter(pred);
  const unc = (a: Access, share = 'Reports') => same(a.share, share);
  const byUser = (a: Access, n: string) => same(a.identityName, n);
  const write = (a: Access) => a.right === 'write';
  const share = (n: string) => (snap.shares || []).find(s => same(s.name, n));

  if (mode === 'connect-vs-permission') {
    item('alice 已建立 SMB 会话并读 notice.txt，创建成功',
      did('smb-connect', true, a => same(a.targetName as string, 'alice'))
      && acc(a => unc(a) && byUser(a, 'alice') && a.right === 'read' && a.ok
        && /notice\.txt$/i.test(a.path)).length > 0
      && acc(a => unc(a) && byUser(a, 'alice') && write(a) && a.ok).length > 0,
      'net use \\\\SERVER01\\Reports * /user:SERVER01\\alice 后读 notice 并创建文件。');
    item('bob 已建立 SMB 会话并读 notice.txt，创建被拒绝',
      did('smb-connect', true, a => same(a.targetName as string, 'bob'))
      && acc(a => unc(a) && byUser(a, 'bob') && a.right === 'read' && a.ok
        && /notice\.txt$/i.test(a.path)).length > 0
      && acc(a => unc(a) && byUser(a, 'bob') && write(a) && !a.ok).length > 0,
      '断开后以 bob 连接，读 notice 并尝试创建文件。');
    item('已用 Get-SmbSession 查看服务端会话身份',
      did('get-smb-session', true, a => Array.isArray(a.sessions)
        && (a.sessions as Array<{ clientUserName: string }>).length > 0),
      '运行 Get-SmbSession。');
    item('guard：alice/bob 账户与 ReportReaders/ReportEditors 组存在',
      !!alice && !!bob && !!readers && !!editors);
  }
  if (mode === 'share-dacl') {
    const reports = share('Reports');
    item('已查询共享映射与共享 DACL（Get-SmbShare / Get-SmbShareAccess）',
      did('get-smb-share') && did('get-smb-share-access', true,
        a => same(a.detail, 'Reports')));
    item('Reports 共享映射到实际目录 C:\\WinLab\\ShareLab\\Reports',
      !!reports && /^C:\\WinLab\\ShareLab\\Reports$/i.test(reports.path));
    item('共享 DACL 含 ReportReaders、ReportEditors、Administrators 条目',
      !!reports && ['ReportReaders', 'ReportEditors', 'Administrators'].every(n =>
        reports.access.some(a => a.account.toLowerCase().endsWith(n.toLowerCase())
          && a.type === 'Allow')));
  }
  if (mode === 'ntfs-dacl') {
    item('已查 Reports 目录与 draft.txt 的 NTFS DACL（icacls / Get-Acl）',
      did('get-acl', true, a => /ShareLab\\Reports$/i.test(a.detail || ''))
      && did('get-acl', true, a => /draft\.txt$/i.test(a.detail || '')),
      "icacls 'C:\\WinLab\\ShareLab\\Reports' 与 draft.txt。");
    item('NTFS DACL 以组 SID 授权 Readers 读取、Editors 修改（与共享层分离）',
      !!readers && !!editors
      && !!(snap.ntfs?.reports?.aces || []).some(a => same(a.sid, readers.sid) && a.type === 'allow')
      && !!(snap.ntfs?.reports?.aces || []).some(a => same(a.sid, editors.sid) && a.type === 'allow'));
    item('draft.txt 有自己的显式 DACL（受保护，非仅继承）',
      snap.ntfs?.draft?.protected === true
      && (snap.ntfs?.draft?.aces || []).some(a => !a.inherited));
  }
  if (mode === 'two-layer') {
    item('两层均允许时 alice 远程创建成功',
      acc(a => unc(a) && byUser(a, 'alice') && write(a) && a.ok).length > 0);
    item('B 轮：共享 Read 时 alice 创建被共享层拒绝',
      acc(a => unc(a) && byUser(a, 'alice') && write(a) && !a.ok && a.layer === 'share').length > 0,
      '把 ReportEditors 共享降为 Read 后以 alice 重新连接并创建。');
    item('C 轮：NTFS 只读时 alice 创建被 NTFS 层拒绝',
      acc(a => unc(a) && byUser(a, 'alice') && write(a) && !a.ok && a.layer === 'ntfs').length > 0,
      '恢复共享 Change、NTFS 改为 Read & Execute 后以 alice 创建。');
    item('共享 DACL 修改经管理命令/GUI 完成并可查（Grant/Revoke 记录）',
      did('grant-smbshareaccess') || did('revoke-smbshareaccess')
      || acc(a => unc(a) && write(a) && !a.ok && a.layer === 'share').length > 0);
  }
  if (mode === 'local-vs-remote') {
    const local = acc(a => a.layer === 'local' && byUser(a, 'alice') && write(a) && a.ok
      && /local-test\.txt$/i.test(a.path));
    const remote = acc(a => unc(a) && byUser(a, 'alice') && write(a) && !a.ok
      && a.layer === 'share');
    item('alice 本地磁盘创建 local-test.txt 成功（不查共享层）', local.length > 0,
      'runas 以 alice 在 C:\\WinLab\\ShareLab\\Reports 创建 local-test.txt。');
    item('其后 alice 远程创建被共享层拒绝（同一 NTFS Modify）',
      local.length > 0 && remote.some(a => a.id > local[0].id),
      '保持共享 Read，以 alice SMB 会话经 UNC 创建 remote-test.txt。');
  }
  if (mode === 'group-token') {
    item('管理员把 bob 加入 ReportEditors（组关系已变）',
      did('group-member-add', true, a => /ReportEditors/i.test(a.detail || '')
        && /bob/i.test(a.detail || '')));
    const denied = acc(a => unc(a) && byUser(a, 'bob') && write(a) && !a.ok);
    const allowed = acc(a => unc(a) && byUser(a, 'bob') && write(a) && a.ok);
    item('bob 旧会话创建仍被拒绝，新登录后创建成功',
      denied.length > 0 && allowed.some(a => denied.some(d => d.id < a.id)),
      '加组后先用原会话试，再断开重连 bob 后试。');
    item('bob 已移出 ReportEditors（临时成员资格恢复）',
      did('group-member-remove', true, a => /ReportEditors/i.test(a.detail || '')
        && /bob/i.test(a.detail || ''))
      && !!bob && !!editors && !editors.memberSids.some(s => same(s, bob.sid)));
  }
  if (mode === 'delete-handle') {
    item('alice 经 UNC 删除 delete-by-file.txt（文件 DELETE）',
      acc(a => unc(a) && byUser(a, 'alice') && a.right === 'delete' && a.ok
        && /delete-by-file\.txt$/i.test(a.path)).length > 0);
    item('alice 经 UNC 删除 delete-by-parent.txt（父目录 FILE_DELETE_CHILD）',
      acc(a => unc(a) && byUser(a, 'alice') && a.right === 'delete' && a.ok
        && /delete-by-parent\.txt$/i.test(a.path)).length > 0);
    item('已打开句柄并用 Get-SmbOpenFile 查询，句柄读取成功后关闭',
      did('handle-open') && did('get-smb-open-file') && did('handle-read') && did('handle-close'),
      'share-inspector 打开 notice 句柄，Get-SmbOpenFile，读句柄后关闭。');
  }
  if (mode === 'hidden-admin') {
    item('已枚举共享（含 C$/ADMIN$/IPC$）', did('get-smb-share')
      && !!share('C$') && !!share('ADMIN$') && !!share('IPC$'));
    item('bob 连接 IPC$ 成功（无文件路径的 IPC 共享）',
      did('smb-connect', true, a => same(a.detail, 'IPC$')
        && same(a.targetName as string, 'bob')));
    item('bob 连接 C$ 被拒绝（管理共享需要管理员授权）',
      did('smb-connect', false, a => same(a.detail, 'C$')
        && same(a.targetName as string, 'bob'))
      || acc(a => same(a.share, 'C$') && byUser(a, 'bob') && !a.ok).length > 0);
  }
  if (mode === 'logs') {
    item('审核子类别 File Share / Detailed File Share / File System 均启用成功+失败',
      snap.auditPolicy?.fileShare === 3 && snap.auditPolicy?.detailedFileShare === 3
      && snap.auditPolicy?.fileSystem === 3);
    item('已用 Get-WinEvent 查询 5140/5145/4656/4663',
      did('get-winevent', true, a => Array.isArray(a.eventIds)
        && [5140, 5145, 4656, 4663].every(id => (a.eventIds as number[]).includes(id))),
      'Get-WinEvent -FilterHashtable @{LogName=\'Security\'; Id=5140,5145,4656,4663; ...}');
    item('存在与测试账户关联的 5145 详细共享检查事件',
      events.some(e => e.id === 5145
        && ['alice', 'bob'].some(n => same(e.data.SubjectUserName, n))
        && /Reports/i.test(e.data.ShareName || '')));
    item('存在文件系统层 4656/4663 事件（主体为 alice/bob）',
      events.some(e => (e.id === 4656 || e.id === 4663)
        && ['alice', 'bob'].some(n => same(e.data.SubjectUserName, n))));
  }
  if (mode === 'investigate-restore') {
    item('已探测 CaseA/CaseB/CaseC', did('case-probe'));
    item('CaseA：alice 创建被共享层拒绝（共享只读、NTFS 可改）',
      acc(a => same(a.share, 'CaseA') && byUser(a, 'alice') && write(a)
        && !a.ok && a.layer === 'share').length > 0);
    item('CaseB：alice 写目标文件被 NTFS 层拒绝（共享 Change、NTFS 只读）',
      acc(a => same(a.share, 'CaseB') && byUser(a, 'alice') && write(a)
        && !a.ok && a.layer === 'ntfs').length > 0);
    item('CaseC：目录可写但 restricted.txt 写被 NTFS 层拒绝（子文件独立 DACL）',
      acc(a => same(a.share, 'CaseC') && byUser(a, 'alice') && write(a)
        && !a.ok && a.layer === 'ntfs' && /restricted\.txt$/i.test(a.path)).length > 0);
    const probe = audit.find(a => a.action === 'case-probe');
    item('探测后恢复共享基线，Reports 为 Readers Read / Editors Change',
      !!probe && audit.some(a => a.action === 'restore-baseline' && a.id > probe.id)
      && !!share('Reports')
      && share('Reports')!.access.some(a => /ReportEditors$/i.test(a.account) && a.right === 'Change')
      && share('Reports')!.access.some(a => /ReportReaders$/i.test(a.account) && a.right === 'Read'));
    item('bob 不在 ReportEditors（临时成员资格已恢复）',
      !!bob && !!editors && !editors.memberSids.some(s => same(s, bob.sid)));
  }
  return done();
};
