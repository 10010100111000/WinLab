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
    item('WS01 SAM state is available', false,
      'Log on to WS01 and run Get-LocalUser -Name SamStudent first.');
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
    item('SamStudent queried through Get-LocalUser',
      did('get-localuser', 'SamStudent', true, a => same(a.targetSid, studentSid)),
      'Run Get-LocalUser -Name SamStudent | Format-List Name,FullName,Description,Enabled,SID,PasswordLastSet,LastLogon.');
    item('SamStudent queried through net user (same logical account)',
      did('net-user', 'SamStudent', true, a => same(a.targetSid, studentSid)),
      'Run net user SamStudent and compare with the cmdlet output.');
    item('lusrmgr.msc opened (GUI view of the same SAM records)',
      did('lusrmgr', 'open', true),
      'Open lusrmgr.msc and view SamStudent.');
    item('guard: SamStudent enabled, in Users, not in Administrators',
      !!student && student.enabled && inGroup(student, USERS) && !inGroup(student, ADMIN),
      'SamStudent should be an enabled ordinary account.');
  } else if (mode === 'hive') {
    item('HKLM\\SAM enumeration denied in normal and elevated windows (protected hive)',
      did('registry-hive-denied', null, false,
        a => /\\SAM(\\|$)/i.test(a.detail || '') && !a.isElevated)
      && did('registry-hive-denied', null, false,
        a => /\\SAM(\\|$)/i.test(a.detail || '') && a.isElevated),
      'Run reg query HKLM\\SAM in a normal window and again elevated — both denied.');
    item('config\\SAM hive file metadata observed',
      did('hive-file-metadata', null, true,
        a => /config\\SAM$/i.test(a.detail || '')),
      'Run Get-Item -LiteralPath "$env:SystemRoot\\System32\\config\\SAM" -Force.');
    item('account enumeration still works through the API',
      did('get-localuser', 'SamStudent', true) || did('net-user', 'SamStudent', true),
      'Enumerate accounts with Get-LocalUser or net user.');
  } else if (mode === 'rid-rename') {
    const renames = audit.filter(a => a.action === 'sam-user.rename' && a.ok);
    const toIdx = renames.findIndex(a => same(a.detail, 'SamStudent -> SamStudent2')
      && same(a.targetSid, studentSid));
    item('SamStudent renamed to SamStudent2 and back, SID unchanged',
      toIdx >= 0
      && renames.some((a, i) => i > toIdx
        && same(a.detail, 'SamStudent2 -> SamStudent') && same(a.targetSid, studentSid)),
      'Rename-LocalUser SamStudent -> SamStudent2, compare SID, then rename back.');
    item('RID 500 and 501 built-in accounts observed via Get-LocalUser enumeration',
      !!byRid(500) && !!byRid(501)
      && did('get-localuser', byRid(500)!.name, true, a => same(a.targetSid, byRid(500)!.sid))
      && did('get-localuser', byRid(501)!.name, true, a => same(a.targetSid, byRid(501)!.sid)),
      'Run Get-LocalUser and find the RID 500/501 accounts by SID.');
    item('local groups enumerated (Get-LocalGroup)',
      did('get-localgroup', 'Administrators', true, a => same(a.targetSid, ADMIN)),
      'Run Get-LocalGroup.');
    item('Administrators queried by SID S-1-5-32-544',
      did('get-localgroupmember', 'Administrators', true, a => !!a.bySid),
      "Run Get-LocalGroupMember -SID 'S-1-5-32-544'.");
  } else if (mode === 'password') {
    item('SAM Inspector viewed (no credential material shown)',
      did('sam-inspector', 'open', true),
      'Open sam-inspector and observe CredentialPresent without any hash.');
    item('weak password rejected first, then reset succeeds (SID unchanged, PasswordLastSet updated)',
      (() => {
        const rejectAt = idx('password-policy-reject', 'SamStudent', false);
        return rejectAt >= 0 && audit.some((a, i) => i > rejectAt
          && a.action === 'sam-user.set-password' && a.ok
          && same(a.targetSid, studentSid)
          && !!a.passwordLastSetAfter
          && a.passwordLastSetAfter !== a.passwordLastSetBefore);
      })(),
      'Elevated: weak password first (rejected), then Set-LocalUser with a compliant password. Record the new password for Tasks 5-6.');
    item('SamStudent still enabled with credential present',
      !!student && student.enabled && student.hasPassword,
      'SamStudent should remain enabled after the reset.');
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
    item('disabled account: new runas logon fails as ACCOUNT_DISABLED',
      disableAt >= 0 && runasFailAt > disableAt,
      'Disable-LocalUser SamStudent, then runas /user:WS01\\SamStudent cmd.exe.');
    item('re-enabled account: runas logon succeeds, whoami shows SamStudent',
      enableAt > runasFailAt && runasOkAt > enableAt
      && audit.some((a, i) => i > runasOkAt && a.action === 'whoami'
        && same(a.principalName, 'SamStudent')),
      'Enable-LocalUser SamStudent, runas again, run whoami /user in the new window.');
    item('SID unchanged across disable/enable',
      !!student && same(student.sid, studentSid),
      'The account record and SID survive enable/disable.');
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
    item('existing SamStudent token survives disable (whoami still SamStudent)',
      !!whoamiAfter,
      'Keep the SamStudent window open, disable the account, run whoami /user there.');
    item('new logon fails while disabled, account re-enabled after',
      !!runasFail && !!enable,
      'Try a fresh runas while disabled, then Enable-LocalUser SamStudent.');
  } else if (mode === 'boundary') {
    item('Win32_ComputerSystem: workgroup member (PartOfDomain false)',
      did('cim-computersystem', null, true, a => a.partOfDomain === false),
      'Get-CimInstance Win32_ComputerSystem | Select Name,Domain,PartOfDomain,DomainRole.');
    item('local account namespace: SamStudent queried, SID under machine account domain',
      !!student && /^S-1-5-21-\d+-\d+-\d+-\d+$/.test(student.sid)
      && did('get-localuser', 'SamStudent', true, a => same(a.targetSid, student.sid)),
      'Get-LocalUser -Name SamStudent; SID is machine-domain SID + RID.');
    item('Administrators direct members read by SID',
      did('get-localgroupmember', 'Administrators', true, a => !!a.bySid),
      "Run Get-LocalGroupMember -SID 'S-1-5-32-544'.");
  } else if (mode === 'investigate') {
    const maintAdmin = byRid(500);
    const oldMaint = user('OldMaint');
    const helpDesk = user('HelpDesk');
    const maintSvc = user('MaintSvc');
    item('RID 500 account identified under its renamed name',
      !!maintAdmin && maintAdmin.name.toLowerCase() !== 'administrator'
      && inGroup(maintAdmin, ADMIN),
      'The built-in administrator is renamed; find it by RID 500.');
    item('disabled old maintenance account identified',
      !!oldMaint && !oldMaint.enabled,
      'OldMaint should be present and disabled.');
    item('ordinary-named Administrators member identified',
      !!helpDesk && helpDesk.enabled && inGroup(helpDesk, ADMIN),
      'HelpDesk is an enabled direct Administrators member.');
    item('enabled ordinary maintenance account is not an administrator',
      !!maintSvc && maintSvc.enabled && !inGroup(maintSvc, ADMIN),
      'MaintSvc should be enabled and outside Administrators.');
    item('each fixture account queried by name/SID (Get-LocalUser target-bound)',
      [maintAdmin, oldMaint, helpDesk, maintSvc].every(u => !!u
        && did('get-localuser', u!.name, true, a => same(a.targetSid, u!.sid)
          && a.targetEnabled === u!.enabled)),
      'Get-LocalUser enumeration must cover MaintAdmin/OldMaint/HelpDesk/MaintSvc.');
    item('second interface on the targets (net user OldMaint + HelpDesk, group by SID)',
      did('net-user', 'OldMaint', true, a => same(a.targetSid, oldMaint?.sid))
      && did('net-user', 'HelpDesk', true, a => same(a.targetSid, helpDesk?.sid))
      && did('get-localgroupmember', 'Administrators', true,
        a => !!a.bySid && (a.memberSids ?? []).some(m => same(m, helpDesk?.sid))
          && !(a.memberSids ?? []).some(m => same(m, maintSvc?.sid))),
      'net user OldMaint; net user HelpDesk; Get-LocalGroupMember -SID S-1-5-32-544.');
  } else if (mode === 'restore') {
    item('preset password restored (second reset) and SamStudent re-queried after it',
      (() => {
        const resets = audit.map((a, i) => ({ a, i })).filter(({ a }) =>
          a.action === 'sam-user.set-password' && a.ok && same(a.targetSid, studentSid));
        if (resets.length < 2) return false;
        const last = resets[resets.length - 1].i;
        return audit.some((a, i) => i > last && a.action === 'get-localuser'
          && a.ok && same(a.detail, 'SamStudent'));
      })(),
      'Elevated: Set-LocalUser SamStudent back to the preset password, then Get-LocalUser -Name SamStudent.');
    item('SamStudent restored: name, enabled, credential present',
      !!student && student.enabled && student.hasPassword && inGroup(student, USERS),
      'Restore SamStudent name/enabled state and preset password.');
    item('fixture accounts intact (RID 500 renamed, OldMaint disabled, HelpDesk admin)',
      !!byRid(500) && byRid(500)!.name.toLowerCase() !== 'administrator'
      && !!user('OldMaint') && !user('OldMaint')!.enabled
      && inGroup(user('HelpDesk'), ADMIN),
      'Do not modify the investigation fixture accounts.');
  }
  return done();
};
