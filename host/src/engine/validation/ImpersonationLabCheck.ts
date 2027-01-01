import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

export const IMPERSONATION_LAB_CHECK = 'machine.impersonationLab';
const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum(['service-vs-client', 'process-thread', 'lifecycle', 'levels',
    'privileges', 'duplicate', 'events', 'investigate', 'restore'])
});

interface Audit { action: string; detail: string | null; ok: boolean;
  principalName?: string | null; principalSid?: string | null; [k: string]: unknown }
interface Req { id: number; client: string; mode: string; level?: string;
  authenticated: boolean; ok: boolean; effectiveName?: string | null;
  effectiveSid?: string | null; processName?: string; processSid?: string;
  thread?: string; reverted?: boolean; handleClosed?: boolean;
  authenticationId?: { lowPart: number; highPart: number } | null;
  eventRecords?: number[];
  stages?: Array<{ stage: string; processSid: string; effectiveSid: string | null }>;
  code?: string }
interface Snapshot {
  audit?: Audit[]; requests?: Req[];
  users?: Array<{ name: string; sid: string; enabled: boolean }>;
  report?: { owner?: string; aces?: Array<{ sid: string; type: string; rights: string }>;
    sacl?: Array<{ sid: string; type: string; rights: string }> } | null;
  service?: { name: string; status: string; startName: string; processId: number;
    processUser: string; primaryToken: any } | null;
  threads?: Array<{ id: string; tid: number; token: any; effectiveName: string }>;
  levels?: Array<{ level: string; identifyOk: boolean; identifyName?: string | null;
    localReadOk: boolean; remoteOk: boolean; remoteCode?: string; code?: string;
    requestId?: number }>;
  duplicate?: any; privileges?: any; investigate?: any;
  events?: Array<{ record: number; id: number; data: Record<string, string> }>;
  auditPolicy?: number | null; openHandles?: number; requestsClosed?: boolean;
  reportPresent?: boolean;
}
const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();

/** Lab 24 checkpoints: real report DACL/SACL, service primary token,
 * per-thread impersonation tokens, request traces and 4656/4663. */
export const checkImpersonationLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(e => e.passed), items });
  const snap = world?.getMachine(machineId)?.getVolatile<Snapshot>('lab.impersonation');
  if (!snap) {
    item('模拟状态已发布', false,
      '先打开实验桌面并运行 impersonation-inspector。');
    return done();
  }
  const audit = snap.audit || [], reqs = snap.requests || [], events = snap.events || [];
  const user = (n: string) => (snap.users || []).find(u => same(u.name, n));
  const alice = user('alice'), bob = user('bob'), doc = user('DocService');
  const did = (action: string, ok = true, pred?: (a: Audit) => boolean) =>
    audit.some(a => a.action === action && a.ok === ok && (!pred || pred(a)));
  const req = (client: string, m: string, ok: boolean) =>
    reqs.some(r => same(r.client, client) && r.mode === m && r.ok === ok && r.authenticated);
  const reportEvents = events.filter(e =>
    /WinLab-Impersonation\\report\.txt$/i.test(e.data.ObjectName || ''));

  if (mode === 'service-vs-client') {
    item('已查看报告描述符（icacls / Get-Acl）',
      did('get-acl', true, a => /WinLab-Impersonation\\report\.txt$/i.test(a.detail || '')),
      "对报告运行 icacls 'C:\\WinLab-Impersonation\\report.txt' 或 Get-Acl。");
    item('已以 alice 与 bob 观察 whoami /user',
      did('whoami', true, a => a.detail === '/user' && same(a.principalName, 'alice'))
      && did('whoami', true, a => a.detail === '/user' && same(a.principalName, 'bob')),
      '在 alice 与 bob 窗口 whoami /user。');
    item('guard：报告 DACL 允许 alice 与 DocService，不允许 bob',
      !!alice && !!doc && !!bob
      && !!snap.report?.aces?.some(a => same(a.sid, alice.sid) && a.type === 'allow')
      && !!snap.report?.aces?.some(a => same(a.sid, doc.sid) && a.type === 'allow')
      && !snap.report?.aces?.some(a => same(a.sid, bob.sid) && a.type === 'allow'));
    item('直接读取：alice 允许，bob 拒绝（真实 DACL）',
      did('direct-read', true, a => same(a.principalName, 'alice'))
      && did('direct-read', false, a => same(a.principalName, 'bob')),
      '在 alice/bob 窗口：whoami /user；Get-Content 报告。');
    item('服务身份请求对两个客户端均以 DocService 成功',
      req('alice', 'service', true) && req('bob', 'service', true)
      && reqs.filter(r => r.mode === 'service').every(r => same(r.effectiveSid, doc?.sid)));
    item('客户端身份请求：alice 成功，bob 拒绝',
      req('alice', 'client', true) && req('bob', 'client', false)
      && reqs.some(r => same(r.client, 'alice') && r.mode === 'client' && same(r.effectiveSid, alice?.sid))
      && reqs.some(r => same(r.client, 'bob') && r.mode === 'client' && same(r.effectiveSid, bob?.sid)));
  }
  if (mode === 'process-thread') {
    item('已专门为 WinLabDocService 查询 Win32_Service',
      did('get-ciminstance', true, a => /Win32_Service/i.test(a.detail || '')
        && /WinLabDocService/i.test(a.detail || '')));
    item('服务以 DocService 运行并有进程 ID',
      !!snap.service && snap.service.status === 'Running'
      && /DocService/i.test(snap.service.startName) && snap.service.processId > 0
      && same(snap.service.processUser, 'DocService'));
    item('进程主令牌为 DocService Primary，不因请求改变',
      !!doc && same(snap.service?.primaryToken?.principalSid, doc.sid)
      && snap.service?.primaryToken?.tokenType === 'Primary'
      && reqs.every(r => !r.processSid || same(r.processSid, doc.sid)));
    item('存在两个工作线程；空闲线程无线程令牌',
      (snap.threads || []).length >= 2
      && (snap.threads || []).some(t => t.id === 'B' && !t.token
        && same(t.effectiveName, 'DocService')));
    item('客户端请求记录了线程模拟令牌（alice）',
      reqs.some(r => r.mode === 'client' && same(r.client, 'alice')
        && (r.stages || []).some(s => s.stage === 'impersonating'
          && same(s.effectiveSid, alice?.sid) && same(s.processSid, doc?.sid))));
  }
  if (mode === 'lifecycle') {
    // Fresh evidence: the unauthenticated attempt opens this task;
    // alice/bob client requests from Task 1 (before it) do not count.
    const cursor = reqs.find(r => !r.authenticated && r.code === 'UnauthenticatedClient')?.id ?? -1;
    const aliceReq = reqs.find(r => r.id > cursor
      && same(r.client, 'alice') && r.mode === 'client' && r.ok && r.authenticated);
    const bobReq = reqs.find(r => r.id > cursor
      && same(r.client, 'bob') && r.mode === 'client' && !r.ok && r.authenticated
      && r.code !== 'ResidualImpersonationBlocked');
    item('alice 请求（未验证尝试之后的新请求）阶段：等待 DocService -> 模拟 alice -> 恢复 DocService',
      !!aliceReq && !!doc && !!alice
      && (aliceReq.stages || []).some(s => s.stage === 'waiting' && same(s.effectiveSid, doc.sid))
      && (aliceReq.stages || []).some(s => s.stage === 'impersonating' && same(s.effectiveSid, alice.sid))
      && (aliceReq.stages || []).some(s => s.stage === 'reverted' && same(s.effectiveSid, doc.sid))
      && aliceReq.reverted === true && aliceReq.handleClosed === true);
    item('bob 失败请求仍已恢复并关闭其句柄状态',
      !!bobReq && bobReq.reverted === true && bobReq.handleClosed === true);
    item('仅未验证用户名得不到令牌',
      reqs.some(r => !r.authenticated && !r.ok && r.code === 'UnauthenticatedClient'));
    item('现在没有线程保留模拟令牌',
      (snap.threads || []).every(t => !t.token));
  }
  if (mode === 'levels') {
    const lv = (n: string) => (snap.levels || []).find(l => l.level === n);
    item('Anonymous 无法识别客户端',
      !!lv('Anonymous') && !lv('Anonymous')!.identifyOk && !lv('Anonymous')!.localReadOk);
    item('Identification 可识别 alice 但不能模拟/读取',
      !!lv('Identification') && lv('Identification')!.identifyOk
      && same(lv('Identification')!.identifyName, 'alice')
      && !lv('Identification')!.localReadOk
      && lv('Identification')!.code === 'BadImpersonationLevel');
    item('Impersonation 以 alice 在本地读取',
      !!lv('Impersonation') && lv('Impersonation')!.localReadOk);
    item('Delegation 本身不授予远程访问',
      !!lv('Delegation') && lv('Delegation')!.localReadOk && !lv('Delegation')!.remoteOk);
    item('级别无法通过观察器提升（真实复制尝试被拒绝）',
      did('level-raise', false)
      && (snap.levels || []).every(l => typeof l.requestId === 'number'));
  }
  if (mode === 'privileges') {
    item('已在自己终端观察 whoami /priv',
      did('whoami', true, a => a.detail === '/priv'));
    item('已查看 secpol.msc 用户权限分配',
      did('secpol', true),
      '打开 secpol.msc 并查看模拟特权。');
    item('已对 DocService 令牌运行特权观察器',
      did('privileges', true, a => same(a.detail, 'DocService')));
    item('DocService 令牌持有已启用 SeImpersonatePrivilege（SERVICE SID）',
      snap.privileges?.service?.SeImpersonatePrivilege === 'Enabled');
    item('DocService 令牌缺 SeAssignPrimaryTokenPrivilege（不可互换）',
      snap.privileges?.service?.SeAssignPrimaryTokenPrivilege === 'Absent');
    item('策略分配将 SeImpersonate 列给 SERVICE（S-1-5-6），不是普通用户',
      (snap.privileges?.assignment?.SeImpersonatePrivilege || [])
        .some((s: string) => same(s, 'S-1-5-6'))
      && !(snap.privileges?.assignment?.SeImpersonatePrivilege || [])
        .some((s: string) => same(s, 'S-1-5-32-545')));
    item('SeAssignPrimaryToken 分配不包含 SERVICE',
      Array.isArray(snap.privileges?.assignment?.SeAssignPrimaryTokenPrivilege)
      && !(snap.privileges.assignment.SeAssignPrimaryTokenPrivilege as string[])
        .some((s: string) => same(s, 'S-1-5-6')));
  }
  if (mode === 'duplicate') {
    const d = snap.duplicate || {};
    item('已运行复制观察器（审计证据，不是预设状态）',
      did('duplicate', true, a => same(a.detail, 'alice')));
    item('仅查询句柄不能复制（需要 TOKEN_DUPLICATE）',
      d.queryOnlyDuplicateOk === false);
    item('合法副本保留 SID + AuthenticationId，新 TokenId',
      !!alice && same(d.source?.principalSid, alice.sid)
      && same(d.copy?.principalSid, alice.sid)
      && JSON.stringify(d.source?.authenticationId) === JSON.stringify(d.copy?.authenticationId)
      && d.source?.tokenIdLuid && d.copy?.tokenIdLuid
      && JSON.stringify(d.source.tokenIdLuid) !== JSON.stringify(d.copy.tokenIdLuid));
    item('副本类型遵循请求；级别不得超过源',
      d.copy?.tokenType === 'Impersonation' && d.raiseLevelOk === false);
    item('普通子进程（真实生成）使用进程主令牌，不是线程令牌',
      typeof d.childPid === 'number' && d.childPid > 0
      && same(d.childProcessUser, 'DocService')
      && !!doc && same(d.childPrincipalSid, doc.sid)
      && d.childTokenType === 'Primary');
  }
  if (mode === 'events') {
    item('文件系统审核成功+失败已启用并带报告 SACL',
      snap.auditPolicy === 3 && (snap.report?.sacl || []).length >= 2);
    // Fresh requests for this task: client requests recorded after
    // the duplicate-token observer (Task 6) — Task 1/3 events alone
    // do not satisfy the re-run this task asks for. Each request
    // carries the Security records it produced.
    const dupAt = audit.map((a, i) => ({ a, i }))
      .filter(({ a }) => a.action === 'duplicate').pop()?.i ?? -1;
    const freshIds = new Set(audit.filter((a, i) => i > dupAt && a.action === 'request')
      .map(a => a.requestId as number));
    const freshAlice = reqs.find(r => freshIds.has(r.id)
      && same(r.client, 'alice') && r.mode === 'client' && r.ok);
    const freshBob = reqs.find(r => freshIds.has(r.id)
      && same(r.client, 'bob') && r.mode === 'client' && !r.ok
      && r.code !== 'ResidualImpersonationBlocked');
    const logonIdOf = (r?: Req) => r?.authenticationId
      ? '0x' + (r.authenticationId.lowPart >>> 0).toString(16) : '';
    item('alice 客户端重跑从服务进程产生了以 alice 身份的 4663',
      !!freshAlice && reportEvents.some(e => e.id === 4663
        && (freshAlice.eventRecords || []).includes(e.record)
        && same(e.data.SubjectUserName, 'alice')
        && /WinLabDocService\.exe$/i.test(e.data.ProcessName || '')
        && same(e.data.SubjectLogonId, logonIdOf(freshAlice))),
      '重跑 alice 客户端请求，然后查询 4656/4663。');
    item('bob 客户端重跑产生了失败 4656，无 bob 失败 4663',
      !!freshBob && reportEvents.some(e => e.id === 4656
        && (freshBob.eventRecords || []).includes(e.record)
        && same(e.data.SubjectUserName, 'bob')
        && same(e.data.SubjectLogonId, logonIdOf(freshBob)))
      && !reportEvents.some(e => e.id === 4663 && same(e.data.SubjectUserName, 'bob')),
      '重跑 bob 客户端请求，然后查询 4656/4663。');
    item('已用 Get-WinEvent 4656/4663 查询安全事件',
      did('get-winevent', true, a => Array.isArray(a.eventIds)
        && (a.eventIds as number[]).includes(4656)
        && (a.eventIds as number[]).includes(4663)));
  }
  if (mode === 'investigate') {
    const inv = snap.investigate || {};
    const byId = (id?: number) => reqs.find(r => r.id === id);
    const aReq = byId(inv.a?.requestId), bReq = byId(inv.b?.requestId);
    const cReq = byId(inv.c?.requestId);
    item('Trace A alice 成功+恢复，B bob 拒绝+恢复（真实请求）',
      !!aReq && aReq.ok && aReq.reverted === true && aReq.handleClosed === true
      && same(aReq.effectiveSid, alice?.sid)
      && !!bReq && !bReq.ok && bReq.reverted === true && bReq.handleClosed === true
      && same(bReq.effectiveSid, bob?.sid));
    item('Trace C 残留 alice 令牌在 bob 读取前被阻止，然后清理',
      !!cReq && cReq.code === 'ResidualImpersonationBlocked'
      && same(cReq.client, 'bob') && same(cReq.effectiveSid, alice?.sid)
      && cReq.reverted === true && cReq.handleClosed === true
      && (cReq.eventRecords || []).length === 0
      && inv.c?.blocked === true && inv.c?.readAttempted === false
      && inv.c?.cleaned === true
      && (snap.threads || []).every(t => !t.token));
    item('模拟 alice 时打开的句柄恢复后仍可读，然后关闭',
      inv.handleAfterRevertRead === true && inv.handleClosed === true);
  }
  if (mode === 'restore') {
    item('请求已关闭（已运行关闭操作），无残留线程令牌或打开句柄',
      did('close-requests', true)
      && snap.requestsClosed === true && snap.openHandles === 0
      && (snap.threads || []).every(t => !t.token));
    item('报告存在且 DACL 完整（bob 仍未授予）',
      snap.reportPresent === true && !!bob
      && !snap.report?.aces?.some(a => same(a.sid, bob.sid) && a.type === 'allow'));
    item('服务仍以 DocService 运行；帐户启用',
      snap.service?.status === 'Running'
      && [alice, bob, doc].every(u => !!u?.enabled));
  }
  return done();
};
