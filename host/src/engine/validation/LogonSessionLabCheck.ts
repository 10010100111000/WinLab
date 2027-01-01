import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

export const LOGON_SESSION_LAB_CHECK = 'machine.logonSessionLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'multiple-logons', 'token-statistics', 'logon-sid-scope', 'enumerate',
    'terminal-vs-logon', 'lifecycle', 'events', 'netonly-cache',
    'investigate', 'restore'
  ])
});

interface AuthId { lowPart: number; highPart: number }
interface AuditEntry {
  action: string; detail: string | null; ok: boolean;
  principalName?: string | null; principalSid?: string | null;
  authenticationId?: AuthId | null; logonSid?: string | null;
  targetName?: string | null; logonType?: number; outboundUserName?: string | null;
  eventIds?: number[]; logonId?: string | number | null;
  processes?: Array<{ pid: number; image: string; user: string; sessionId: number }>;
}
interface Context {
  id: string; state: string; userName: string; userSid: string;
  logonType: number; logonTypeName: string; targetLogonId: string;
  authenticationId: AuthId; logonSid: string | null; sessionId: number;
  outboundUserName?: string | null; processRefs?: number[];
  userInitiatedLogoff?: boolean;
}
interface Proc {
  pid: number; ppid: number; image: string; title: string | null;
  user: string; session: number;
  token: {
    principalName: string; principalSid: string; tokenId: string | null;
    tokenIdLuid: AuthId | null; modifiedId: AuthId | null;
    authenticationId: AuthId | null; logonSid: string | null;
    tokenType: string; groupCount: number; privilegeCount: number;
    tokenSids: string[]; sessionId: number;
  } | null;
}
interface Snapshot {
  audit?: AuditEntry[];
  contexts?: Context[];
  processes?: Proc[];
  events?: Array<{ record: number; id: number; data: Record<string, string> }>;
  originalAliceAuth?: AuthId | null;
  users?: Array<{ name: string; sid: string; enabled: boolean }>;
  auditPolicy?: { logon: number; logoff: number } | null;
  userScope?: { aces: Array<{ sid: string; type: string; rights: string }> } | null;
  logonScope?: { aces: Array<{ sid: string; type: string; rights: string }> } | null;
  sessionDirPresent?: boolean;
}

const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();
const authKey = (id?: AuthId | null) => id ? `${id.highPart >>> 0}:${id.lowPart >>> 0}` : '';
const logonSidOf = (id?: AuthId | null) =>
  id ? `S-1-5-5-${id.highPart >>> 0}-${id.lowPart >>> 0}` : '';

/**
 * Lab 23 (logon session) checkpoints. Reads lab.logonSession: the
 * real logon-session registry (desktop + runas/netonly contexts),
 * live process primary tokens (TokenId/AuthenticationId/ModifiedId),
 * the UserScope/LogonScope DACLs, structured 4624/4634/4647 events
 * and the audit policy. No credential material is recorded.
 */
export const checkLogonSessionLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<Snapshot>('lab.logonSession');
  if (!snap) {
    item('登录会话状态已发布', false,
      '先打开实验桌面并运行 whoami / session-inspector。');
    return done();
  }
  const audit = snap.audit || [];
  const contexts = snap.contexts || [];
  const procs = snap.processes || [];
  const events = snap.events || [];
  const alice = (snap.users || []).find(u => same(u.name, 'alice'));
  const bob = (snap.users || []).find(u => same(u.name, 'bob'));
  const aliceCtx = contexts.filter(c => same(c.userName, 'alice') && c.logonType === 2);
  const original = aliceCtx.find(c => authKey(c.authenticationId) === authKey(snap.originalAliceAuth))
    || aliceCtx[0];
  const independentCandidates = aliceCtx.filter(c => original
    && authKey(c.authenticationId) !== authKey(original.authenticationId));
  const independent = independentCandidates.find(c => c.state !== 'Ended')
    || independentCandidates[independentCandidates.length - 1];
  const aliceProcs = procs.filter(p => p.token && alice && same(p.token.principalSid, alice.sid));
  const originalProcs = aliceProcs.filter(p => original
    && authKey(p.token!.authenticationId) === authKey(original.authenticationId));
  const did = (action: string, ok = true, pred?: (a: AuditEntry) => boolean) =>
    audit.some(a => a.action === action && a.ok === ok && (!pred || pred(a)));

  if (mode === 'multiple-logons') {
    item('存在两个 alice Interactive 登录会话（原始 + 独立 runas）',
      !!original && !!independent && same(original.userSid, independent.userSid),
      'runas alice，启动子窗口，然后再次 runas alice。');
    item('普通子进程共享原始 AuthenticationId',
      originalProcs.length >= 3,
      '从 SessionAlice：启动两次 cmd.exe（SessionChildA/B）。');
    item('已在两个 alice 上下文观察 whoami /user 与 /logonid',
      ['/user', '/logonid'].every(arg =>
        did('whoami', true, a => a.detail === arg && same(a.principalName, 'alice')
          && authKey(a.authenticationId) === authKey(original?.authenticationId))
        && did('whoami', true, a => a.detail === arg && same(a.principalName, 'alice')
          && authKey(a.authenticationId) === authKey(independent?.authenticationId))),
      '在 SessionAlice 与 SessionAliceIndependent 中运行 whoami /user 与 whoami /logonid。');
    item('相同用户 SID，不同登录 SID',
      !!original && !!independent && original.logonSid === logonSidOf(original.authenticationId)
      && independent.logonSid === logonSidOf(independent.authenticationId)
      && original.logonSid !== independent.logonSid);
  }

  if (mode === 'token-statistics') {
    item('已打开 Session Inspector', did('session-inspector'));
    item('已打开 Token Inspector（桌面令牌统计）', did('token-inspector'));
    item('alice 令牌带 TokenId/ModifiedId/GroupCount/PrivilegeCount',
      aliceProcs.length >= 2 && aliceProcs.every(p => !!p.token!.tokenIdLuid
        && !!p.token!.modifiedId && p.token!.groupCount > 0 && p.token!.privilegeCount > 0));
    item('独立登录有不同的 TokenId 与 AuthenticationId',
      !!original && !!independent
      && originalProcs.some(p => aliceProcs.some(q =>
        authKey(q.token!.authenticationId) === authKey(independent.authenticationId)
        && authKey(q.token!.tokenIdLuid) !== authKey(p.token!.tokenIdLuid))));
  }

  if (mode === 'logon-sid-scope') {
    const originalSid = logonSidOf(original?.authenticationId);
    item('UserScope DACL 授予 alice 用户 SID',
      !!alice && !!snap.userScope?.aces.some(a => same(a.sid, alice.sid) && a.type === 'allow'));
    item('LogonScope DACL 仅授予原始登录 SID（不是 alice）',
      !!snap.logonScope?.aces.some(a => same(a.sid, originalSid) && a.type === 'allow')
      && !!alice && !snap.logonScope.aces.some(a => same(a.sid, alice.sid)));
    item('原始登录已读两个 scope 文件',
      did('read', true, a => /UserScope\.txt$/i.test(a.detail || '')
        && authKey(a.authenticationId) === authKey(original?.authenticationId))
      && did('read', true, a => /LogonScope\.txt$/i.test(a.detail || '')
        && authKey(a.authenticationId) === authKey(original?.authenticationId)),
      '在 SessionAlice：type C:\\WinLab-Session 下两个文件。');
    item('独立登录读了 UserScope 但被拒绝 LogonScope',
      did('read', true, a => /UserScope\.txt$/i.test(a.detail || '')
        && authKey(a.authenticationId) === authKey(independent?.authenticationId))
      && did('read', false, a => /LogonScope\.txt$/i.test(a.detail || '')
        && authKey(a.authenticationId) === authKey(independent?.authenticationId)),
      '在 SessionAliceIndependent：type 两个文件；LogonScope 必须被拒绝。');
    item('已在原始登录观察 whoami /groups（真实 whoami 过滤登录 SID 组）',
      did('whoami', true, a => a.detail === '/groups' && same(a.principalName, 'alice')
        && authKey(a.authenticationId) === authKey(original?.authenticationId)),
      '在 SessionAlice：whoami /groups。若原始窗口已全部关闭，再以 alice 登录（scope 重新绑定）并重做 Task 1/3。');
  }

  if (mode === 'enumerate') {
    item('已通过 CIM 枚举 Win32_LogonSession',
      did('get-ciminstance', true, a => /Win32_LogonSession/i.test(a.detail || '')));
    item('已为 alice LogonId 查询 Win32_LoggedOnUser 关联',
      did('get-cimassociatedinstance', true, a => /Win32_LoggedOnUser/i.test(a.detail || '')
        && [original, independent].some(c => c
          && String(a.logonId) === String(c.authenticationId.lowPart >>> 0))));
    item('两个 alice 会话均为当前（未 Ended）登录会话',
      !!original && !!independent && original.state !== 'Ended' && independent.state !== 'Ended');
  }

  if (mode === 'terminal-vs-logon') {
    item('已观察 query user 与 query session',
      did('query-user') && did('query-session'));
    item('已在 alice 进程观察 Get-Process SessionId',
      did('get-process', true, a => (a.processes ?? [])
        .some(pr => /alice/i.test(pr.user || ''))),
      '在 alice PowerShell 窗口：Get-Process -Id $PID。');
    item('相同终端 SessionId，不同 AuthenticationId',
      !!original && !!independent && original.sessionId === independent.sessionId
      && authKey(original.authenticationId) !== authKey(independent.authenticationId));
  }

  if (mode === 'lifecycle') {
    item('原始 alice 会话通过子进程引用仍 Active',
      !!original && original.state === 'Active' && originalProcs.length >= 2
      && !originalProcs.some(p => /SessionAlice$/i.test(p.title || '')),
      '关闭 SessionAlice，保留 SessionChildA/B，刷新 session-inspector。');
    item('独立 alice 会话在最后引用释放后 Ended',
      !!independent && independent.state === 'Ended',
      '关闭 SessionAliceIndependent，然后刷新 session-inspector。');
    item('已为独立会话写入 4634（无 4647：不是用户注销）',
      !!independent && events.some(e => e.id === 4634
        && same(e.data.TargetLogonId, independent.targetLogonId)
        && e.data.LogonType === '2')
      && !events.some(e => e.id === 4647
        && same(e.data.TargetLogonId, independent.targetLogonId)));
  }

  if (mode === 'events') {
    const bobCtx = contexts.find(c => same(c.userName, 'bob'));
    item('已在 bob 登录中观察 whoami /user 与 /logonid',
      (() => {
        const bobCtx0 = contexts.find(c => same(c.userName, 'bob'));
        return !!bobCtx0 && ['/user', '/logonid'].every(arg =>
          did('whoami', true, a => a.detail === arg && same(a.principalName, 'bob')
            && authKey(a.authenticationId) === authKey(bobCtx0.authenticationId)));
      })(),
      '在 SessionBob：注销前 whoami /user 与 whoami /logonid。');
    item('bob 登录会话由用户启动注销结束',
      !!bobCtx && bobCtx.state === 'Ended' && !!bobCtx.userInitiatedLogoff,
      'runas bob，whoami /user，whoami /logonid，然后 logoff。');
    item('4647 有 TargetLogonId 且无 LogonType；4634 带 LogonType',
      !!bobCtx && events.some(e => e.id === 4647
        && same(e.data.TargetLogonId, bobCtx.targetLogonId) && !e.data.LogonType)
      && events.some(e => e.id === 4634
        && same(e.data.TargetLogonId, bobCtx.targetLogonId) && e.data.LogonType === '2'));
    item('4624 事件按 TargetLogonId 与 alice 和 bob 关联',
      !!original && !!bobCtx
      && events.some(e => e.id === 4624 && same(e.data.TargetLogonId, original.targetLogonId))
      && events.some(e => e.id === 4624 && same(e.data.TargetLogonId, bobCtx.targetLogonId)));
    item('已用 Get-WinEvent 查询安全事件（4624/4634/4647）',
      did('get-winevent', true, a => (a.eventIds || []).includes(4624)
        && (a.eventIds || []).includes(4634) && (a.eventIds || []).includes(4647)));
  }

  if (mode === 'netonly-cache') {
    const netonly = contexts.find(c => c.logonType === 9);
    item('NewCredentials 上下文：本地身份为 labadmin，出站为 alice',
      !!netonly && same(netonly.userName, 'labadmin')
      && same(netonly.outboundUserName, 'alice')
      && authKey(netonly.authenticationId) !== authKey(original?.authenticationId));
    item('netonly 窗口 whoami /user 与 /logonid 仍显示调用者',
      !!netonly && ['/user', '/logonid'].every(arg =>
        did('whoami', true, a => a.detail === arg && same(a.principalName, 'labadmin')
          && authKey(a.authenticationId) === authKey(netonly.authenticationId))),
      '在 netonly 窗口：whoami /user 与 whoami /logonid。');
    item('已观察 klist（工作组：无 Kerberos 票据为正常）',
      did('klist'));
  }

  if (mode === 'investigate') {
    const bobCtx = contexts.find(c => same(c.userName, 'bob'));
    item('两个存活 alice 进程共享原始登录会话',
      originalProcs.length >= 2 && !!original && original.state === 'Active');
    item('独立 alice 与 bob 会话已 Ended 并有 4634 证据',
      !!independent && independent.state === 'Ended'
      && !!bobCtx && bobCtx.state === 'Ended'
      && events.some(e => e.id === 4634 && same(e.data.TargetLogonId, independent.targetLogonId))
      && events.some(e => e.id === 4634 && same(e.data.TargetLogonId, bobCtx.targetLogonId)));
    item('已用 Session Inspector 调查', did('session-inspector'));
    item('netonly 上下文仍存在且已查询 CIM 枚举',
      contexts.some(c => c.logonType === 9 && c.state !== 'Ended')
      && did('get-ciminstance', true, a => /Win32_LogonSession/i.test(a.detail || '')),
      '保持 netonly 窗口打开；Get-CimInstance Win32_LogonSession。');
    item('十进制 CIM LogonId 转换为十六进制 TargetLogonId',
      !!original && BigInt(original.targetLogonId)
        === ((BigInt(original.authenticationId.highPart >>> 0) << 32n)
          | BigInt(original.authenticationId.lowPart >>> 0)));
  }

  if (mode === 'restore') {
    const live = contexts.filter(c => c.id !== 'desktop' && c.state !== 'Ended');
    item('辅助登录窗口已关闭（无存活 runas/netonly 上下文）',
      live.length === 0, '关闭 alice 子窗口与 netonly 窗口。');
    item('教学对象已删除', snap.sessionDirPresent === false,
      '删除 C:\\WinLab-Session。');
    item('注销审核已恢复为不审核，历史保留',
      snap.auditPolicy?.logoff === 0 && events.some(e => e.id === 4634),
      '提升窗口：auditpol /set /subcategory:Logoff /success:disable');
    item('alice 与 bob 帐户仍启用',
      !!alice?.enabled && !!bob?.enabled);
  }

  return done();
};
