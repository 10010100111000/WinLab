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
    item('WS01 LSA state is available', false,
      'Log on to WS01 and run Get-Process -Name lsass first.');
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
    item('lsass.exe process record: SYSTEM, SessionId 0',
      !!snap.lsass && /^lsass\.exe$/i.test(snap.lsass.image)
      && same(snap.lsass.user, 'SYSTEM') && snap.lsass.sessionId === 0 && snap.lsass.pid > 0,
      'Find lsass.exe in Task Manager / Get-Process -Name lsass.');
    item('Get-Process queried lsass and current PowerShell separately',
      did('get-process', true, a => (a.processes ?? []).some(p => /^lsass\.exe$/i.test(p.image) && p.sessionId === 0))
      && did('get-process', true, a => (a.processes ?? []).some(p => /powershell/i.test(p.image) && p.sessionId !== 0)),
      'Run Get-Process -Name lsass and Get-Process -Id $PID.');
    item('CIM Win32_Process queried for lsass specifically',
      did('get-ciminstance', true, a => /win32_process/i.test(a.detail || '')
        && /lsass/i.test(a.detail || '')),
      "Get-CimInstance Win32_Process -Filter \"Name='lsass.exe'\".");
  } else if (mode === 'rights') {
    const rights = snap.userRights ?? {};
    item('interactive logon right includes Administrators and Users',
      (rights.SeInteractiveLogonRight ?? []).includes('S-1-5-32-544')
      && (rights.SeInteractiveLogonRight ?? []).includes('S-1-5-32-545'),
      'Observe Allow log on locally in secpol.msc / lsa-inspector.');
    item('deny-interactive and service logon rights present in policy',
      Array.isArray(rights.SeDenyInteractiveLogonRight)
      && Array.isArray(rights.SeServiceLogonRight),
      'Find Deny log on locally and Log on as a service.');
    item('secpol.msc opened and whoami /priv compared (rights are not token privileges)',
      did('secpol', true)
      && did('whoami', true, a => /\/priv/i.test(a.detail || '')),
      'Open secpol.msc user rights assignment; run whoami /priv for contrast.');
    item('secedit exported USER_RIGHTS with the three logon rights',
      did('secedit-export', true) && !!snap.rightsInfPresent
      && /^SeInteractiveLogonRight\s*=/m.test(snap.rightsInf || '')
      && /^SeDenyInteractiveLogonRight\s*=/m.test(snap.rightsInf || '')
      && /^SeServiceLogonRight\s*=/m.test(snap.rightsInf || ''),
      'Elevated: secedit /export /cfg C:\\WinLab-LSA\\rights.inf /areas USER_RIGHTS.');
  } else if (mode === 'token-session') {
    item('whoami /user, /groups and /logonid queried',
      did('whoami', true, a => /\/user/i.test(a.detail || ''))
      && did('whoami', true, a => /\/groups/i.test(a.detail || ''))
      && did('whoami', true, a => /\/logonid/i.test(a.detail || '')),
      'Run whoami /user, whoami /groups, whoami /logonid.');
    item('desktop token: user SID, logon SID and AuthenticationId are distinct',
      !!desktop.principalSid && !!desktop.logonSid
      && /^S-1-5-5-\d+-\d+$/.test(desktop.logonSid)
      && desktop.logonSid !== desktop.principalSid
      && !!desktop.authenticationId,
      'Open lsa-inspector and compare TokenUser, LogonSid, AuthenticationId.');
    item('LSA Inspector viewed current token',
      did('lsa-inspector', true),
      'Open lsa-inspector.');
  } else if (mode === 'packages') {
    const cfg = snap.registryConfig ?? {};
    item('registry Authentication/Security/Notification Packages queried',
      did('registry-packages', true, a => /Control\\Lsa/i.test(a.detail || ''))
      && Array.isArray(cfg.authenticationPackages)
      && Array.isArray(cfg.securityPackages)
      && Array.isArray(cfg.notificationPackages),
      "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa'.");
    item('lsa-inspector compared configured vs runtime packages',
      did('lsa-inspector', true),
      'Open lsa-inspector.');
    item('configured packages are not the runtime inventory',
      (snap.runtimePackages ?? []).some(p => p.name === 'Negotiate')
      && (snap.runtimePackages ?? []).every(p => /runtime/.test(p.source)),
      'Compare registry config with runtime registrations in lsa-inspector.');
  } else if (mode === 'lsa-logon') {
    item('sequence: success, wrong password, untrusted LocalGroups, launch failure',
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
      'In lsa-inspector, in order: alice success, wrong password, Untrusted + LocalGroups, launch missing program.');
    item('alice LsaLogonUser success issued a token (no process yet)',
      did('lsa-logon', true, a => same(a.targetName, 'alice')
        && same(a.targetSid, alice?.sid) && a.tokenIssued === true
        && !!a.authenticationId && !!a.logonSid),
      'In lsa-inspector, log on alice with the correct password.');
    item('wrong-password logon failed without a token',
      did('lsa-logon', false, a => same(a.targetName, 'alice') && a.tokenIssued === false),
      'Repeat with a wrong password and observe no token.');
    item('untrusted LocalGroups refused',
      did('lsa-logon', false, a => a.code === 'UntrustedLocalGroups' && a.tokenIssued === false),
      'Try Untrusted + LocalGroups in lsa-inspector.');
    item('process launch failure is separate from authentication success',
      did('process-launch', false, a => a.authenticationSucceeded === true),
      'After a successful logon, try Launch missing program.');
  } else if (mode === 'runas') {
    const runasOk = audit.find(a => a.action === 'runas' && a.ok && same(a.targetName, 'alice'));
    item('runas alice established an independent context (SAM SID matches)',
      !!runasOk && same(runasOk.targetSid, alice?.sid) && runasOk.tokenIssued === true
      && !!runasOk.authenticationId
      && !sameAuth(runasOk.authenticationId, runasOk.callerAuthenticationId),
      'runas /user:WS01\\alice "cmd.exe", then whoami /user there.');
    item('alice window whoami shows alice; desktop remains labadmin',
      did('whoami', true, a => same(a.principalName, 'alice'))
      && same(desktop.principalName, 'labadmin'),
      'whoami /user in the alice window and the original window.');
    item('failed runas produced no token',
      did('runas', false, a => a.tokenIssued === false),
      'Try runas once with a wrong password.');
    item('Secondary Logon service observed via Get-Service',
      !!snap.seclogon && did('get-service', true, a => /^seclogon\|/i.test(a.detail || '')),
      'Get-Service -Name seclogon.');
    item('alice account queried (Get-LocalUser)',
      did('get-localuser', true, a => same(a.targetName, 'alice') && same(a.targetSid, alice?.sid)),
      'Get-LocalUser -Name alice.');
  } else if (mode === 'events') {
    const events = snap.events ?? [];
    item('4624 success event for alice with logon type/package/TargetLogonId',
      events.some(e => e.id === 4624 && same(e.data.TargetUserName, 'alice')
        && e.data.LogonType === '2' && !!e.data.AuthenticationPackageName
        && /^0x[0-9a-f]+$/i.test(e.data.TargetLogonId || '')
        && e.data.TargetLogonId !== '0x0'),
      'Get-WinEvent Security 4624/4625 and inspect XML fields.');
    item('4625 failure event for alice without a fabricated success LogonId',
      events.some(e => e.id === 4625 && same(e.data.TargetUserName, 'alice')
        && e.data.TargetLogonId === '0x0'
        && /^0xC00000/i.test(e.data.Status || '')),
      'Find the alice failed logon event; TargetLogonId must stay 0x0.');
    item('Get-WinEvent queried both 4624 and 4625',
      did('get-winevent', true, a => (a.eventIds ?? []).includes(4624)
        && (a.eventIds ?? []).includes(4625)),
      'Run the Get-WinEvent FilterHashtable query for Id 4624,4625.');
  } else if (mode === 'protection') {
    item('Win32_DeviceGuard queried (configured vs running)',
      did('deviceguard-query', true),
      'Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard -ClassName Win32_DeviceGuard.');
    item('msinfo32 viewed (virtualization-based security evidence)',
      did('msinfo32', true),
      'Open msinfo32.');
    item('protection state honestly labelled (configured vs running kept apart)',
      typeof snap.protection?.lsaProtectionRunning === 'string'
      && snap.protection.lsaProtectionRunning.length > 0
      && Array.isArray(snap.protection?.credentialGuardConfigured)
      && Array.isArray(snap.protection?.credentialGuardRunning),
      'Record configured vs running evidence in lsa-inspector / msinfo32.');
  } else if (mode === 'investigate') {
    const events = snap.events ?? [];
    item('accounts alice/bob queried and enabled in local namespace',
      !!alice?.enabled && !!bob?.enabled
      && did('get-localuser', true, a => same(a.targetName, 'alice'))
      && did('get-localuser', true, a => same(a.targetName, 'bob')),
      'Get-LocalUser -Name alice,bob.');
    item('lsass process re-queried and alice logon session recorded',
      !!snap.lsass
      && did('get-process', true, a => (a.processes ?? [])
        .some(pr => /^lsass\.exe$/i.test(pr.image) && pr.sessionId === 0))
      && did('runas', true, a => same(a.targetName, 'alice') && !!a.logonSid),
      'Get-Process -Name lsass; correlate alice SID, logon SID, AuthenticationId.');
    item('alice success and bob failure events correlate with the experiment',
      events.some(e => e.id === 4624 && same(e.data.TargetUserName, 'alice'))
      && events.some(e => e.id === 4625 && same(e.data.TargetUserName, 'bob')
        && e.data.TargetLogonId === '0x0'),
      'Produce one controlled bob failed logon; find both events in the Security log.');
    item('desktop identity unchanged (labadmin)',
      same(desktop.principalName, 'labadmin'),
      'The original window must still be labadmin.');
    item('rights.inf cleaned up',
      !snap.rightsInfPresent,
      'Delete C:\\WinLab-LSA\\rights.inf; do not clear the Security log.');
  }
  return done();
};
