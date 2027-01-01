import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

export const LSA_LAB_CHECK = 'machine.lsaLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'process', 'rights', 'token-session', 'packages', 'lsa-logon',
    'runas', 'events', 'protection', 'investigate'
  ])
});

interface AuthId { lowPart: number; highPart: number }
interface AuditEntry {
  action: string; detail: string | null; ok: boolean;
  principalName?: string | null; principalSid?: string | null;
  logonSid?: string | null; authenticationId?: AuthId | null;
  targetName?: string | null; targetSid?: string | null;
  tokenIssued?: boolean; code?: string | null;
  callerName?: string | null; callerAuthenticationId?: AuthId | null;
  authenticationSucceeded?: boolean;
  processes?: Array<{ pid: number; image: string; user: string; sessionId: number }>;
  eventIds?: number[]; eventData?: Record<string, string>;
  protection?: Record<string, unknown>;
}
interface Snapshot {
  audit?: AuditEntry[];
  lsass?: { pid: number; image: string; user: string; sessionId: number } | null;
  desktop?: { principalName?: string; principalSid?: string; logonSid?: string;
    authenticationId?: AuthId | null };
  users?: Array<{ name: string; sid: string; enabled: boolean }>;
  userRights?: Record<string, string[]>;
  registryConfig?: { authenticationPackages?: unknown; securityPackages?: unknown;
    notificationPackages?: unknown; runAsPpl?: unknown };
  runtimePackages?: Array<{ name: string; source: string }>;
  events?: Array<{ record: number; id: number; data: Record<string, string> }>;
  rightsInfPresent?: boolean; rightsInf?: string | null;
  seclogon?: { status: string; startType: string } | null;
  protection?: { lsaProtectionRunning?: string; credentialGuardRunning?: number[];
    credentialGuardConfigured?: number[]; virtualizationBasedSecurityStatus?: number };
}

const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();
const sameAuth = (a?: AuthId | null, b?: AuthId | null) =>
  !!a && !!b && a.lowPart === b.lowPart && a.highPart === b.highPart;

/**
 * Lab 21 (LSA/LSASS) checkpoints. Reads lab.lsa: real lsass process,
 * desktop token, effective user rights, registry package config vs
 * simulated runtime registrations, LSA logon/runas audit and the
 * structured 4624/4625 events those logons produced. No credentials.
 */
export const checkLsaLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<Snapshot>('lab.lsa');
  if (!machine || !snap || !snap.audit) {
    item('WS01 LSA 状态可用', false,
      '先登录 WS01 并运行 Get-Process -Name lsass。');
    return done();
  }
  const audit = snap.audit;
  const user = (name: string) =>
    (snap.users ?? []).find(u => same(u.name, name));
  const did = (action: string, ok: boolean, extra?: (a: AuditEntry) => boolean) =>
    audit.some(a => a.action === action && a.ok === ok && (!extra || extra(a)));
  const alice = user('alice');
  const bob = user('bob');
  const desktop = snap.desktop ?? {};

  if (mode === 'process') {
    item('lsass.exe 进程记录：SYSTEM、SessionId 0',
      !!snap.lsass && /^lsass\.exe$/i.test(snap.lsass.image)
      && same(snap.lsass.user, 'SYSTEM') && snap.lsass.sessionId === 0 && snap.lsass.pid > 0,
      '在任务管理器 / Get-Process -Name lsass 中找到 lsass.exe。');
    item('Get-Process 已分别查询 lsass 与当前 PowerShell',
      did('get-process', true, a => (a.processes ?? []).some(p => /^lsass\.exe$/i.test(p.image) && p.sessionId === 0))
      && did('get-process', true, a => (a.processes ?? []).some(p => /powershell/i.test(p.image) && p.sessionId !== 0)),
      '运行 Get-Process -Name lsass 与 Get-Process -Id $PID。');
    item('已专门为 lsass 查询 CIM Win32_Process',
      did('get-ciminstance', true, a => /win32_process/i.test(a.detail || '')
        && /lsass/i.test(a.detail || '')),
      "Get-CimInstance Win32_Process -Filter \"Name='lsass.exe'\".");
  } else if (mode === 'rights') {
    const rights = snap.userRights ?? {};
    item('交互登录权利包含 Administrators 与 Users',
      (rights.SeInteractiveLogonRight ?? []).includes('S-1-5-32-544')
      && (rights.SeInteractiveLogonRight ?? []).includes('S-1-5-32-545'),
      '在 secpol.msc / lsa-inspector 中观察“允许本地登录”。');
    item('策略中存在拒绝交互与服务登录权利',
      Array.isArray(rights.SeDenyInteractiveLogonRight)
      && Array.isArray(rights.SeServiceLogonRight),
      '找到“拒绝本地登录”与“作为服务登录”。');
    item('已打开 secpol.msc 并比较 whoami /priv（权利不是令牌特权）',
      did('secpol', true)
      && did('whoami', true, a => /\/priv/i.test(a.detail || '')),
      '打开 secpol.msc 用户权限分配；运行 whoami /priv 对照。');
    item('secedit 已导出含三种登录权利的 USER_RIGHTS',
      did('secedit-export', true) && !!snap.rightsInfPresent
      && /^SeInteractiveLogonRight\s*=/m.test(snap.rightsInf || '')
      && /^SeDenyInteractiveLogonRight\s*=/m.test(snap.rightsInf || '')
      && /^SeServiceLogonRight\s*=/m.test(snap.rightsInf || ''),
      '提升窗口：secedit /export /cfg C:\\WinLab-LSA\\rights.inf /areas USER_RIGHTS。');
  } else if (mode === 'token-session') {
    item('已查询 whoami /user、/groups 与 /logonid',
      did('whoami', true, a => /\/user/i.test(a.detail || ''))
      && did('whoami', true, a => /\/groups/i.test(a.detail || ''))
      && did('whoami', true, a => /\/logonid/i.test(a.detail || '')),
      '运行 whoami /user、whoami /groups、whoami /logonid。');
    item('桌面令牌：用户 SID、登录 SID 与 AuthenticationId 各不相同',
      !!desktop.principalSid && !!desktop.logonSid
      && /^S-1-5-5-\d+-\d+$/.test(desktop.logonSid)
      && desktop.logonSid !== desktop.principalSid
      && !!desktop.authenticationId,
      '打开 lsa-inspector 并比较 TokenUser、LogonSid、AuthenticationId。');
    item('LSA Inspector 已查看当前令牌',
      did('lsa-inspector', true),
      '打开 lsa-inspector。');
  } else if (mode === 'packages') {
    const cfg = snap.registryConfig ?? {};
    item('已查询注册表 Authentication/Security/Notification Packages',
      did('registry-packages', true, a => /Control\\Lsa/i.test(a.detail || ''))
      && Array.isArray(cfg.authenticationPackages)
      && Array.isArray(cfg.securityPackages)
      && Array.isArray(cfg.notificationPackages),
      "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa'.");
    item('lsa-inspector 已比较配置包与运行时包',
      did('lsa-inspector', true),
      '打开 lsa-inspector。');
    item('配置包不是运行时清单',
      (snap.runtimePackages ?? []).some(p => p.name === 'Negotiate')
      && (snap.runtimePackages ?? []).every(p => /runtime/.test(p.source)),
      '在 lsa-inspector 中比较注册表配置与运行时注册。');
  } else if (mode === 'lsa-logon') {
    item('顺序：成功、错误密码、不受信任 LocalGroups、启动失败',
      (() => {
        const seq = audit.map((a, i) => ({ a, i }));
        const okAt = seq.find(({ a }) => a.action === 'lsa-logon' && a.ok
          && same(a.targetName, 'alice'))?.i ?? -1;
        const wrongAt = seq.find(({ a, i }) => i > okAt && a.action === 'lsa-logon'
          && !a.ok && same(a.targetName, 'alice') && a.tokenIssued === false)?.i ?? -1;
        const untrustedAt = seq.find(({ a, i }) => i > wrongAt
          && a.action === 'lsa-logon' && !a.ok && a.code === 'UntrustedLocalGroups')?.i ?? -1;
        return okAt >= 0 && wrongAt > okAt && untrustedAt > wrongAt
          && seq.some(({ a, i }) => i > untrustedAt && a.action === 'process-launch'
            && !a.ok && a.authenticationSucceeded === true);
      })(),
      '在 lsa-inspector 中按顺序：alice 成功、错误密码、Untrusted + LocalGroups、启动缺失程序。');
    item('alice LsaLogonUser 成功并颁发令牌（尚无进程）',
      did('lsa-logon', true, a => same(a.targetName, 'alice')
        && same(a.targetSid, alice?.sid) && a.tokenIssued === true
        && !!a.authenticationId && !!a.logonSid),
      '在 lsa-inspector 中以正确密码登录 alice。');
    item('错误密码登录失败且无令牌',
      did('lsa-logon', false, a => same(a.targetName, 'alice') && a.tokenIssued === false),
      '以错误密码重复并观察无令牌。');
    item('不受信任 LocalGroups 被拒绝',
      did('lsa-logon', false, a => a.code === 'UntrustedLocalGroups' && a.tokenIssued === false),
      '在 lsa-inspector 中尝试 Untrusted + LocalGroups。');
    item('进程启动失败与身份验证成功相互独立',
      did('process-launch', false, a => a.authenticationSucceeded === true),
      '成功登录后，尝试“启动缺失程序”。');
  } else if (mode === 'runas') {
    const runasOk = audit.find(a => a.action === 'runas' && a.ok && same(a.targetName, 'alice'));
    item('runas alice 建立了独立上下文（SAM SID 一致）',
      !!runasOk && same(runasOk.targetSid, alice?.sid) && runasOk.tokenIssued === true
      && !!runasOk.authenticationId
      && !sameAuth(runasOk.authenticationId, runasOk.callerAuthenticationId),
      'runas /user:WS01\\alice "cmd.exe"，然后在其中 whoami /user。');
    item('alice 窗口 whoami 显示 alice；桌面仍为 labadmin',
      did('whoami', true, a => same(a.principalName, 'alice'))
      && same(desktop.principalName, 'labadmin'),
      '在 alice 窗口与原窗口 whoami /user。');
    item('失败的 runas 未产生令牌',
      did('runas', false, a => a.tokenIssued === false),
      '以错误密码尝试一次 runas。');
    item('已通过 Get-Service 观察 Secondary Logon 服务',
      !!snap.seclogon && did('get-service', true, a => /^seclogon\|/i.test(a.detail || '')),
      'Get-Service -Name seclogon。');
    item('已查询 alice 帐户（Get-LocalUser）',
      did('get-localuser', true, a => same(a.targetName, 'alice') && same(a.targetSid, alice?.sid)),
      'Get-LocalUser -Name alice。');
  } else if (mode === 'events') {
    const events = snap.events ?? [];
    item('alice 的 4624 成功事件含登录类型/包/TargetLogonId',
      events.some(e => e.id === 4624 && same(e.data.TargetUserName, 'alice')
        && e.data.LogonType === '2' && !!e.data.AuthenticationPackageName
        && /^0x[0-9a-f]+$/i.test(e.data.TargetLogonId || '')
        && e.data.TargetLogonId !== '0x0'),
      'Get-WinEvent 安全日志 4624/4625 并查看 XML 字段。');
    item('alice 的 4625 失败事件无虚构的成功 LogonId',
      events.some(e => e.id === 4625 && same(e.data.TargetUserName, 'alice')
        && e.data.TargetLogonId === '0x0'
        && /^0xC00000/i.test(e.data.Status || '')),
      '找到 alice 登录失败事件；TargetLogonId 必须保持 0x0。');
    item('Get-WinEvent 已查询 4624 与 4625',
      did('get-winevent', true, a => (a.eventIds ?? []).includes(4624)
        && (a.eventIds ?? []).includes(4625)),
      '运行 Id 4624,4625 的 Get-WinEvent FilterHashtable 查询。');
  } else if (mode === 'protection') {
    item('已查询 Win32_DeviceGuard（配置与运行）',
      did('deviceguard-query', true),
      'Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard -ClassName Win32_DeviceGuard.');
    item('已查看 msinfo32（基于虚拟化的安全证据）',
      did('msinfo32', true),
      '打开 msinfo32。');
    item('保护状态如实标注（配置与运行分开）',
      typeof snap.protection?.lsaProtectionRunning === 'string'
      && snap.protection.lsaProtectionRunning.length > 0
      && Array.isArray(snap.protection?.credentialGuardConfigured)
      && Array.isArray(snap.protection?.credentialGuardRunning),
      '在 lsa-inspector / msinfo32 中记录配置与运行证据。');
  } else if (mode === 'investigate') {
    const events = snap.events ?? [];
    item('帐户 alice/bob 已查询且在本地命名空间启用',
      !!alice?.enabled && !!bob?.enabled
      && did('get-localuser', true, a => same(a.targetName, 'alice'))
      && did('get-localuser', true, a => same(a.targetName, 'bob')),
      'Get-LocalUser -Name alice,bob。');
    item('已重新查询 lsass 进程且 alice 登录会话已记录',
      !!snap.lsass
      && did('get-process', true, a => (a.processes ?? [])
        .some(pr => /^lsass\.exe$/i.test(pr.image) && pr.sessionId === 0))
      && did('runas', true, a => same(a.targetName, 'alice') && !!a.logonSid),
      'Get-Process -Name lsass；关联 alice SID、登录 SID、AuthenticationId。');
    item('alice 成功与 bob 失败事件与实验关联',
      events.some(e => e.id === 4624 && same(e.data.TargetUserName, 'alice'))
      && events.some(e => e.id === 4625 && same(e.data.TargetUserName, 'bob')
        && e.data.TargetLogonId === '0x0'),
      '制造一次受控 bob 登录失败；在安全日志中找到两个事件。');
    item('桌面身份未变（labadmin）',
      same(desktop.principalName, 'labadmin'),
      '原窗口必须仍为 labadmin。');
    item('rights.inf 已清理',
      !snap.rightsInfPresent,
      '删除 C:\\WinLab-LSA\\rights.inf；不要清除安全日志。');
  }
  return done();
};
