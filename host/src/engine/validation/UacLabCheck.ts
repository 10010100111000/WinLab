import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import { readConfiguredUacPolicy } from '../security/UacPolicy';

export const UAC_LAB_CHECK = 'machine.uacLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'filtered-denied', 'elevated-write', 'dual-token', 'integrity-label',
    'credential-elevation', 'runas-verb', 'uac-policy', 'review-investigation'
  ])
});

interface ProcToken {
  principalSid?: string | null; denyOnlySids?: string[];
  integrityLevel?: string; isElevated?: boolean;
}
interface ProcRecord { pid: number; image: string; fixture?: boolean; token?: ProcToken | null }
interface UacSnapshot {
  policy?: Record<string, number> | null;
  elevationAudit?: Array<{ user?: string; result?: string }>;
  protectedDir?: boolean; elevatedFile?: boolean; normalFile?: boolean;
  integrityFile?: boolean; integrityLabel?: string | null;
}

const ADMINS_SID = 'S-1-5-32-544';
const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();

/**
 * Lab 06 (UAC) checkpoints. Reads the real process tokens (lab.processes
 * volatile snapshot), the host AppInfo elevation audit and Protected/
 * integrity fixture state (lab.uac snapshot), and UAC policy directly
 * from the registry authority. A passing
 * check means the filtered/elevated tokens, MIC label and policy values
 * really are what the lesson describes.
 */
export const checkUacLab: CustomCheckHandler = async (input, { lab, world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const procs = machine?.getVolatile<{ processes?: ProcRecord[] }>('lab.processes')?.processes;
  const uac = machine?.getVolatile<UacSnapshot>('lab.uac');
  if (!procs || !uac) {
    item('WS01 desktop is running', false, 'Log on to WS01 first.');
    return done();
  }
  const sam = lab.runtimeState.machines[machineId]?.localSam;
  const sidOf = (name: string) => sam
    ? Object.values(sam.users).find(u => same(u.name, name))?.sid : undefined;
  const adminSid = sidOf('labadmin');
  const bobSid = sidOf('bob');
  const shells = procs.filter(p => !p.fixture
    && ['cmd.exe', 'powershell.exe'].includes(p.image.toLowerCase()));
  const filtered = shells.filter(p => same(p.token?.principalSid, adminSid)
    && p.token?.integrityLevel === 'Medium'
    && (p.token?.denyOnlySids ?? []).some(s => same(s, ADMINS_SID)));
  const elevated = shells.filter(p => same(p.token?.principalSid, adminSid)
    && p.token?.integrityLevel === 'High' && p.token?.isElevated);
  const bobShells = shells.filter(p => same(p.token?.principalSid, bobSid) && !p.token?.isElevated);

  switch (mode) {
    case 'filtered-denied': {
      item('labadmin ordinary shell has Medium filtered token (Administrators deny-only)',
        filtered.length > 0, 'Open an ordinary CMD/PowerShell as labadmin.');
      item('C:\\WinLab\\Protected exists', !!uac.protectedDir);
      item('normal.txt was not created by the filtered token', !uac.normalFile,
        'The filtered-token write must fail with Access is denied.');
      return done();
    }
    case 'elevated-write': {
      item('Elevated labadmin shell has High full token', elevated.length > 0,
        'Run CMD/PowerShell as administrator and consent.');
      item('elevated.txt exists in Protected', !!uac.elevatedFile,
        'In the elevated window: echo elevated > C:\\WinLab\\Protected\\elevated.txt');
      item('Ordinary shell still filtered (elevation is per-process)', filtered.length > 0);
      return done();
    }
    case 'dual-token': {
      item('Same user SID in filtered and elevated shells',
        filtered.length > 0 && elevated.length > 0
        && same(filtered[0].token?.principalSid, elevated[0].token?.principalSid)
        && filtered[0].pid !== elevated[0].pid);
      item('Filtered token Medium, elevated token High',
        filtered.length > 0 && elevated.length > 0);
      return done();
    }
    case 'integrity-label': {
      item('C:\\WinLab\\integrity.txt exists', !!uac.integrityFile);
      item('integrity.txt carries High mandatory label', uac.integrityLabel === 'High',
        'icacls C:\\WinLab\\integrity.txt /setintegritylevel H (elevated).');
      return done();
    }
    case 'credential-elevation': {
      item('A credential elevation was approved', (uac.elevationAudit ?? [])
        .some(a => a.result === 'approved-credentials'),
        'As bob, Run as administrator and enter labadmin credentials.');
      item('Elevated shell runs as labadmin, not bob', elevated.length > 0);
      item('Bob ordinary shell token unchanged (not elevated)', bobShells.length > 0,
        'Keep bob ordinary CMD open.');
      return done();
    }
    case 'runas-verb': {
      item('A consent elevation was approved', (uac.elevationAudit ?? [])
        .some(a => a.result === 'approved-consent' || a.result === 'approved-credentials'));
      item('A cancelled elevation created no process (audit records cancellation)',
        (uac.elevationAudit ?? []).some(a => a.result === 'cancelled'),
        'Cancel one UAC prompt first, then approve.');
      item('Elevated shell present after approval', elevated.length > 0);
      return done();
    }
    case 'uac-policy': {
      // Policy is read by the host from the registry authority, not
      // from the desktop-published snapshot.
      const p = machine ? readConfiguredUacPolicy(machine) : (uac.policy ?? {});
      item('EnableLUA = 1 (Admin Approval Mode on)', p.EnableLUA === 1);
      item('ConsentPromptBehaviorAdmin = 5 (default)', p.ConsentPromptBehaviorAdmin === 5);
      item('ConsentPromptBehaviorUser = 3 (credentials)', p.ConsentPromptBehaviorUser === 3);
      item('PromptOnSecureDesktop = 1', p.PromptOnSecureDesktop === 1);
      item('FilterAdministratorToken = 0 (built-in Administrator exempt)',
        p.FilterAdministratorToken === 0);
      return done();
    }
    case 'review-investigation': {
      item('Consent and credential elevations both recorded',
        (uac.elevationAudit ?? []).some(a => a.result === 'approved-consent')
        && (uac.elevationAudit ?? []).some(a => a.result === 'approved-credentials'));
      item('Protected elevated.txt present, normal.txt absent',
        !!uac.elevatedFile && !uac.normalFile);
      item('integrity.txt High label intact', uac.integrityLabel === 'High');
      return done();
    }
  }
};
