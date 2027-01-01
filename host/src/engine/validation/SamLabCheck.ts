import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

export const SAM_LAB_CHECK = 'machine.samLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'account-query', 'hive', 'rid-rename', 'password', 'disable-enable',
    'token-persistence', 'boundary', 'investigate', 'restore'
  ])
});

interface AuditEntry {
  action: string; detail: string | null; ok: boolean;
  principalName: string | null; principalSid: string | null;
  isElevated: boolean; targetSid?: string | null;
  targetEnabled?: boolean | null; code?: string | null;
  bySid?: boolean; memberSids?: string[]; partOfDomain?: boolean;
  passwordLastSetBefore?: string | null; passwordLastSetAfter?: string | null;
}
interface SamUser {
  name: string; sid: string; enabled: boolean; fullName: string;
  description: string; passwordLastSet: string | null; hasPassword: boolean;
}
interface Snapshot {
  audit?: AuditEntry[];
  users?: SamUser[];
  groups?: Array<{ name: string; sid: string; memberSids: string[] }>;
}

const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();
const ADMIN = 'S-1-5-32-544';
const USERS = 'S-1-5-32-545';

/**
 * Lab 20 (SAM) checkpoints. Reads the real SAM snapshot (users,
 * groups) and the operation audit published as lab.sam: account
 * queries through two interfaces, protected-hive denials, rename /
 * password / enable-disable mutations with before-after facts, and
 * runas logon outcomes. Never command text, never credential data.
 */
export const checkSamLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<Snapshot>('lab.sam');
  if (!machine || !snap || !snap.audit || !snap.users) {
    item('WS01 SAM 状态可用', false,
      '先登录 WS01 并运行 Get-LocalUser -Name SamStudent。');
    return done();
  }
  const audit = snap.audit;
  const user = (name: string) =>
    (snap.users ?? []).find(u => u.name.toLowerCase() === name.toLowerCase());
  const byRid = (rid: number) =>
    (snap.users ?? []).find(u => u.sid.endsWith(`-${rid}`));
  const group = (sid: string) => (snap.groups ?? []).find(g => same(g.sid, sid));
  const inGroup = (u: SamUser | undefined, sid: string) =>
    !!u && (group(sid)?.memberSids ?? []).some(m => same(m, u.sid));
  const did = (action: string, detail: string | null, ok: boolean,
    extra?: (a: AuditEntry) => boolean) =>
    audit.some(a => a.action === action && a.ok === ok
      && (detail == null || same(a.detail, detail))
      && (!extra || extra(a)));
  const idx = (action: string, detail: string | null, ok: boolean,
    extra?: (a: AuditEntry) => boolean) =>
    audit.findIndex(a => a.action === action && a.ok === ok
      && (detail == null || same(a.detail, detail))
      && (!extra || extra(a)));

  const student = user('SamStudent');
  const studentSid = student?.sid
    ?? audit.find(a => same(a.detail, 'SamStudent') && a.targetSid)?.targetSid;

  if (mode === 'account-query') {
    item('已通过 Get-LocalUser 查询 SamStudent',
      did('get-localuser', 'SamStudent', true, a => same(a.targetSid, studentSid)),
      '运行 Get-LocalUser -Name SamStudent | Format-List Name,FullName,Description,Enabled,SID,PasswordLastSet,LastLogon。');
    item('已通过 net user 查询 SamStudent（同一逻辑帐户）',
      did('net-user', 'SamStudent', true, a => same(a.targetSid, studentSid)),
      '运行 net user SamStudent 并与 cmdlet 输出比较。');
    item('已打开 lusrmgr.msc（同一 SAM 记录的 GUI 视图）',
      did('lusrmgr', 'open', true),
      '打开 lusrmgr.msc 并查看 SamStudent。');
    item('守护：SamStudent 已启用、在 Users 中、不在 Administrators 中',
      !!student && student.enabled && inGroup(student, USERS) && !inGroup(student, ADMIN),
      'SamStudent 应为已启用的普通帐户。');
  } else if (mode === 'hive') {
    item('HKLM\\SAM 枚举在普通与提升窗口均被拒绝（受保护配置单元）',
      did('registry-hive-denied', null, false,
        a => /\\SAM(\\|$)/i.test(a.detail || '') && !a.isElevated)
      && did('registry-hive-denied', null, false,
        a => /\\SAM(\\|$)/i.test(a.detail || '') && a.isElevated),
      '在普通窗口运行 reg query HKLM\\SAM，再提升运行——两者都被拒绝。');
    item('已观察 config\\SAM 配置单元文件元数据',
      did('hive-file-metadata', null, true,
        a => /config\\SAM$/i.test(a.detail || '')),
      '运行 Get-Item -LiteralPath "$env:SystemRoot\\System32\\config\\SAM" -Force。');
    item('帐户枚举仍可通过 API 工作',
      did('get-localuser', 'SamStudent', true) || did('net-user', 'SamStudent', true),
      '用 Get-LocalUser 或 net user 枚举帐户。');
  } else if (mode === 'rid-rename') {
    const renames = audit.filter(a => a.action === 'sam-user.rename' && a.ok);
    const toIdx = renames.findIndex(a => same(a.detail, 'SamStudent -> SamStudent2')
      && same(a.targetSid, studentSid));
    item('SamStudent 已重命名为 SamStudent2 后改回，SID 未变',
      toIdx >= 0
      && renames.some((a, i) => i > toIdx
        && same(a.detail, 'SamStudent2 -> SamStudent') && same(a.targetSid, studentSid)),
      'Rename-LocalUser SamStudent -> SamStudent2，比较 SID，然后改回。');
    item('已通过 Get-LocalUser 枚举观察 RID 500 与 501 内置帐户',
      !!byRid(500) && !!byRid(501)
      && did('get-localuser', byRid(500)!.name, true, a => same(a.targetSid, byRid(500)!.sid))
      && did('get-localuser', byRid(501)!.name, true, a => same(a.targetSid, byRid(501)!.sid)),
      '运行 Get-LocalUser 并按 SID 找到 RID 500/501 帐户。');
    item('已枚举本地组（Get-LocalGroup）',
      did('get-localgroup', 'Administrators', true, a => same(a.targetSid, ADMIN)),
      '运行 Get-LocalGroup。');
    item('已按 SID S-1-5-32-544 查询 Administrators',
      did('get-localgroupmember', 'Administrators', true, a => !!a.bySid),
      "运行 Get-LocalGroupMember -SID 'S-1-5-32-544'。");
  } else if (mode === 'password') {
    item('已查看 SAM Inspector（不显示凭据材料）',
      did('sam-inspector', 'open', true),
      '打开 sam-inspector，观察 CredentialPresent 且无任何哈希。');
    item('弱密码先被拒绝，然后重置成功（SID 未变，PasswordLastSet 已更新）',
      (() => {
        const rejectAt = idx('password-policy-reject', 'SamStudent', false);
        return rejectAt >= 0 && audit.some((a, i) => i > rejectAt
          && a.action === 'sam-user.set-password' && a.ok
          && same(a.targetSid, studentSid)
          && !!a.passwordLastSetAfter
          && a.passwordLastSetAfter !== a.passwordLastSetBefore);
      })(),
      '提升窗口：先弱密码（被拒绝），然后用合规密码 Set-LocalUser。记录新密码供 Task 5-6 使用。');
    item('SamStudent 仍启用且凭据存在',
      !!student && student.enabled && student.hasPassword,
      '重置后 SamStudent 应保持启用。');
  } else if (mode === 'disable-enable') {
    const disableAt = idx('sam-user.update', 'SamStudent', true,
      a => a.targetEnabled === false);
    const runasFailAt = audit.findIndex((a, i) => i > disableAt
      && a.action === 'runas' && !a.ok && same(a.detail, 'SamStudent')
      && a.code === 'ACCOUNT_DISABLED');
    const enableAt = audit.findIndex((a, i) => i > runasFailAt
      && a.action === 'sam-user.update' && a.ok && same(a.detail, 'SamStudent')
      && a.targetEnabled === true);
    const runasOkAt = audit.findIndex((a, i) => i > enableAt
      && a.action === 'runas' && a.ok && same(a.detail, 'SamStudent'));
    item('禁用帐户：新 runas 登录以 ACCOUNT_DISABLED 失败',
      disableAt >= 0 && runasFailAt > disableAt,
      'Disable-LocalUser SamStudent，然后 runas /user:WS01\\SamStudent cmd.exe。');
    item('重新启用帐户：runas 登录成功，whoami 显示 SamStudent',
      enableAt > runasFailAt && runasOkAt > enableAt
      && audit.some((a, i) => i > runasOkAt && a.action === 'whoami'
        && same(a.principalName, 'SamStudent')),
      'Enable-LocalUser SamStudent，再次 runas，在新窗口运行 whoami /user。');
    item('禁用/启用前后 SID 未变',
      !!student && same(student.sid, studentSid),
      '帐户记录与 SID 在启用/禁用后保留。');
  } else if (mode === 'token-persistence') {
    // Sequence: runas ok -> disable -> whoami as SamStudent (existing
    // token) -> new runas fails -> enable.
    const seq = audit.map((a, i) => ({ a, i }));
    const runasOk = seq.find(({ a }) => a.action === 'runas' && a.ok
      && same(a.detail, 'SamStudent'));
    const disable = runasOk && seq.find(({ a, i }) => i > runasOk.i
      && a.action === 'sam-user.update' && a.ok && same(a.detail, 'SamStudent')
      && a.targetEnabled === false);
    const whoamiAfter = disable && seq.find(({ a, i }) => i > disable.i
      && a.action === 'whoami' && same(a.principalName, 'SamStudent'));
    const runasFail = whoamiAfter && seq.find(({ a, i }) => i > whoamiAfter.i
      && a.action === 'runas' && !a.ok && a.code === 'ACCOUNT_DISABLED');
    const enable = runasFail && seq.find(({ a, i }) => i > runasFail.i
      && a.action === 'sam-user.update' && a.ok && same(a.detail, 'SamStudent')
      && a.targetEnabled === true);
    item('现有 SamStudent 令牌在禁用后保留（whoami 仍为 SamStudent）',
      !!whoamiAfter,
      '保持 SamStudent 窗口打开，禁用帐户，在其中运行 whoami /user。');
    item('禁用期间新登录失败，之后帐户已重新启用',
      !!runasFail && !!enable,
      '禁用期间尝试新的 runas，然后 Enable-LocalUser SamStudent。');
  } else if (mode === 'boundary') {
    item('Win32_ComputerSystem：工作组成员（PartOfDomain 为 false）',
      did('cim-computersystem', null, true, a => a.partOfDomain === false),
      'Get-CimInstance Win32_ComputerSystem | Select Name,Domain,PartOfDomain,DomainRole.');
    item('本地帐户命名空间：已查询 SamStudent，SID 在机器帐户域下',
      !!student && /^S-1-5-21-\d+-\d+-\d+-\d+$/.test(student.sid)
      && did('get-localuser', 'SamStudent', true, a => same(a.targetSid, student.sid)),
      'Get-LocalUser -Name SamStudent；SID 为机器域 SID + RID。');
    item('已按 SID 读取 Administrators 直接成员',
      did('get-localgroupmember', 'Administrators', true, a => !!a.bySid),
      "运行 Get-LocalGroupMember -SID 'S-1-5-32-544'。");
  } else if (mode === 'investigate') {
    const maintAdmin = byRid(500);
    const oldMaint = user('OldMaint');
    const helpDesk = user('HelpDesk');
    const maintSvc = user('MaintSvc');
    item('已在重命名名称下识别 RID 500 帐户',
      !!maintAdmin && maintAdmin.name.toLowerCase() !== 'administrator'
      && inGroup(maintAdmin, ADMIN),
      '内置管理员已重命名；按 RID 500 找到它。');
    item('已识别禁用的旧维护帐户',
      !!oldMaint && !oldMaint.enabled,
      'OldMaint 应存在且已禁用。');
    item('已识别普通名称的 Administrators 成员',
      !!helpDesk && helpDesk.enabled && inGroup(helpDesk, ADMIN),
      'HelpDesk 为已启用的 Administrators 直接成员。');
    item('已启用的普通维护帐户不是管理员',
      !!maintSvc && maintSvc.enabled && !inGroup(maintSvc, ADMIN),
      'MaintSvc 应已启用且在 Administrators 之外。');
    item('每个预置帐户已按名称/SID 查询（Get-LocalUser 目标绑定）',
      [maintAdmin, oldMaint, helpDesk, maintSvc].every(u => !!u
        && did('get-localuser', u!.name, true, a => same(a.targetSid, u!.sid)
          && a.targetEnabled === u!.enabled)),
      'Get-LocalUser 枚举必须涵盖 MaintAdmin/OldMaint/HelpDesk/MaintSvc。');
    item('对目标的第二界面（net user OldMaint + HelpDesk、按 SID 查组）',
      did('net-user', 'OldMaint', true, a => same(a.targetSid, oldMaint?.sid))
      && did('net-user', 'HelpDesk', true, a => same(a.targetSid, helpDesk?.sid))
      && did('get-localgroupmember', 'Administrators', true,
        a => !!a.bySid && (a.memberSids ?? []).some(m => same(m, helpDesk?.sid))
          && !(a.memberSids ?? []).some(m => same(m, maintSvc?.sid))),
      'net user OldMaint；net user HelpDesk；Get-LocalGroupMember -SID S-1-5-32-544。');
  } else if (mode === 'restore') {
    item('预置密码已恢复（第二次重置）且之后已重新查询 SamStudent',
      (() => {
        const resets = audit.map((a, i) => ({ a, i })).filter(({ a }) =>
          a.action === 'sam-user.set-password' && a.ok && same(a.targetSid, studentSid));
        if (resets.length < 2) return false;
        const last = resets[resets.length - 1].i;
        return audit.some((a, i) => i > last && a.action === 'get-localuser'
          && a.ok && same(a.detail, 'SamStudent'));
      })(),
      '提升窗口：Set-LocalUser 将 SamStudent 改回预置密码，然后 Get-LocalUser -Name SamStudent。');
    item('SamStudent 已恢复：名称、启用、凭据存在',
      !!student && student.enabled && student.hasPassword && inGroup(student, USERS),
      '恢复 SamStudent 名称/启用状态与预置密码。');
    item('预置帐户完好（RID 500 已重命名、OldMaint 已禁用、HelpDesk 为管理员）',
      !!byRid(500) && byRid(500)!.name.toLowerCase() !== 'administrator'
      && !!user('OldMaint') && !user('OldMaint')!.enabled
      && inGroup(user('HelpDesk'), ADMIN),
      '不要修改调查预置帐户。');
  }
  return done();
};
