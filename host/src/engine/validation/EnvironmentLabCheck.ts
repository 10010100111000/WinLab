import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import { queryAudit, ranQuery } from './labAudit';

export const ENVIRONMENT_LAB_CHECK = 'machine.environmentLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'observe', 'ps-vars', 'inherit', 'persistent', 'path',
    'search-order', 'expand', 'audit-acl', 'review'
  ])
});

interface RegValue { type: string; data: string }
interface AuditEntry {
  action: string; scope: string; name: string | null; value: string | null;
  ok: boolean; source: string | null; principalSid: string | null;
  principalName: string | null; pid: number | null; parentPid: number | null;
  detail: string | null;
}
interface EnvSnapshot {
  audit?: AuditEntry[];
  aliceSid?: string | null; bobSid?: string | null; labadminSid?: string | null;
  aliceUser?: Record<string, RegValue>; bobUser?: Record<string, RegValue>;
  machine?: Record<string, RegValue>;
  aliceBuilt?: Record<string, string>;
  reportDirectory?: RegValue | null;
  files?: { toolsA: string | null; toolsB: string | null; auditA: string | null;
    auditB: string | null; reportFiles: boolean; work: boolean };
  acl?: Record<string, { owner: string; aces: Array<{ sid: string; type: string; rights: string }> } | null>;
}

const USERS = 'S-1-5-32-545';
const get = (obj: Record<string, RegValue> | undefined, name: string) => {
  if (!obj) return undefined;
  const k = Object.keys(obj).find(x => x.toLowerCase() === name.toLowerCase());
  return k ? obj[k] : undefined;
};
const getEnv = (obj: Record<string, string> | undefined, name: string) => {
  if (!obj) return undefined;
  const k = Object.keys(obj).find(x => x.toLowerCase() === name.toLowerCase());
  return k ? obj[k] : undefined;
};

/**
 * Lab 10 (environment variables) checkpoints. Reads persistent registry
 * config, the built logon environment, process-environment audit events
 * (set/child/where/run-batch), fixture files and real ACLs published by
 * js/model/environment.js as lab.environment.
 */
export const checkEnvironmentLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<EnvSnapshot>('lab.environment');
  if (!machine || !snap) {
    item('WS01 environment state is available', false,
      'Log on to WS01 as alice and open a terminal first.');
    return done();
  }
  const audit = snap.audit ?? [];
  const queries = queryAudit(world, machineId);
  const aliceSid = (snap.aliceSid || '').toUpperCase();
  const byAlice = (a: AuditEntry) => (a.principalSid || '').toUpperCase() === aliceSid;
  const sets = (name: string, value?: string) => audit.filter(a =>
    a.action === 'set-process' && (a.name || '').toUpperCase() === name && byAlice(a)
    && (value == null || a.value === value));
  const wheres = (name: string) => audit.filter(a =>
    a.action === 'where' && (a.name || '').toLowerCase() === name.toLowerCase() && byAlice(a));
  const batches = () => audit.filter(a => a.action === 'run-batch' && byAlice(a));

  switch (mode) {
    case 'observe': {
      const built = snap.aliceBuilt;
      item('Alice logon environment: WS01 / alice / profile / SystemRoot / Temp',
        getEnv(built, 'COMPUTERNAME') === 'WS01'
        && getEnv(built, 'USERNAME') === 'alice'
        && getEnv(built, 'USERPROFILE') === 'C:\\Users\\alice'
        && getEnv(built, 'SystemRoot') === 'C:\\Windows'
        && (getEnv(built, 'TEMP') || '').endsWith('AppData\\Local\\Temp'));
      item('USERNAME was changed to TrainingName in one process only (identity unchanged)',
        sets('USERNAME', 'TrainingName').length >= 1
        && getEnv(built, 'USERNAME') === 'alice');
      item('whoami compared against the changed USERNAME string',
        queries.some(a => a.action === 'whoami'
          && (a.principalSid || '').toUpperCase() === aliceSid),
        'whoami (before and after set USERNAME=TrainingName)');
      return done();
    }
    case 'ps-vars': {
      item('WINLAB_MODE=Training was set then removed in PowerShell',
        sets('WINLAB_MODE', 'Training').length >= 1
        && audit.some(a => a.action === 'delete-process'
          && (a.name || '').toUpperCase() === 'WINLAB_MODE' && byAlice(a)));
      item('PowerShell local variable vs environment variable compared',
        sets('WINLAB_MODE', 'EnvironmentVariable').length >= 1);
      return done();
    }
    case 'inherit': {
      const children = audit.filter(a => a.action === 'child-process' && byAlice(a));
      const childEnv = (a: AuditEntry) => {
        try { return JSON.parse(a.value || '{}') as Record<string, string>; } catch { return {}; }
      };
      // Parent sets Parent in its own pid; a child (parentPid = that
      // pid) inherits it, sets Child in the child's pid only; the
      // parent then sets Second and a new child inherits Second.
      // Setting Child in the parent process does not satisfy this.
      const parentSet = audit.findIndex(a => a.action === 'set-process' && byAlice(a)
        && (a.name || '').toUpperCase() === 'WINLAB_SCOPE' && a.value === 'Parent' && a.pid);
      const parentPid = parentSet >= 0 ? audit[parentSet].pid : null;
      const childAt = audit.findIndex((a, i) => i > parentSet
        && a.action === 'child-process' && byAlice(a)
        && a.parentPid === parentPid && a.pid && a.pid !== parentPid
        && getEnv(childEnv(a), 'WINLAB_SCOPE') === 'Parent');
      const childPid = childAt >= 0 ? audit[childAt].pid : null;
      const childSet = audit.findIndex((a, i) => i > childAt
        && a.action === 'set-process' && byAlice(a)
        && (a.name || '').toUpperCase() === 'WINLAB_SCOPE' && a.value === 'Child'
        && a.pid === childPid);
      const secondSet = audit.findIndex((a, i) => i > childSet
        && a.action === 'set-process' && byAlice(a)
        && (a.name || '').toUpperCase() === 'WINLAB_SCOPE' && a.value === 'Second'
        && a.pid === parentPid);
      const secondChild = audit.findIndex((a, i) => i > secondSet
        && a.action === 'child-process' && byAlice(a)
        && a.parentPid === parentPid
        && getEnv(childEnv(a), 'WINLAB_SCOPE') === 'Second');
      item('Child inherited WINLAB_SCOPE=Parent from the parent process at creation',
        parentSet >= 0 && childAt > parentSet,
        'set WINLAB_SCOPE=Parent, then run cmd.exe (child) and read it.');
      item('Child changed only its own copy to Child (set recorded in the child pid)',
        childSet > childAt,
        'Inside the child CMD: set WINLAB_SCOPE=Child, then exit.');
      item('Parent was unaffected (still Parent, then Second) and a new child saw Second',
        secondSet > childSet && secondChild > secondSet,
        'Back in the parent: set WINLAB_SCOPE=Second; cmd.exe /d /c "set WINLAB_SCOPE"');
      return done();
    }
    case 'persistent': {
      // Current value, or the recorded write if Task 9 cleanup has
      // already removed it: re-checking after cleanup stays valid.
      const wrote = (name: string, value: string, source: string) =>
        audit.some(a => a.action === 'set-persistent' && a.scope === 'User'
          && (a.name || '').toUpperCase() === name && a.value === value
          && a.source === source && a.ok && byAlice(a));
      item('WINLAB_PROFILE=AliceProfile created in the Environment Variables GUI',
        wrote('WINLAB_PROFILE', 'AliceProfile', 'gui')
        && (get(snap.aliceUser, 'WINLAB_PROFILE')?.data === 'AliceProfile'
          || !get(snap.aliceUser, 'WINLAB_PROFILE')),
        'System Properties -> Environment Variables -> alice user variable (GUI, not setx).');
      item('setx WINLAB_PERSIST=SavedValue persisted in User scope only',
        wrote('WINLAB_PERSIST', 'SavedValue', 'setx')
        && (get(snap.aliceUser, 'WINLAB_PERSIST')?.data === 'SavedValue'
          || !get(snap.aliceUser, 'WINLAB_PERSIST'))
        && !get(snap.machine, 'WINLAB_PERSIST')
        && !get(snap.machine, 'WINLAB_PROFILE'));
      item('Bob user environment is separate (no alice variables)',
        !get(snap.bobUser, 'WINLAB_PROFILE') && !get(snap.bobUser, 'WINLAB_AUDIT_TAG'));
      return done();
    }
    case 'path': {
      item('where whoami resolves to System32 through PATH',
        wheres('whoami').some(a => (a.value || '').toLowerCase().includes('c:\\windows\\system32\\whoami.exe')));
      item('where where.exe resolves to System32 (PATHEXT not needed with extension)',
        wheres('where.exe').some(a => (a.value || '').toLowerCase().includes('c:\\windows\\system32\\where.exe')));
      item('Get-Command compared where (alias) with where.exe (application)',
        ranQuery(queries, 'get-command', 'whoami').length >= 1
        && ranQuery(queries, 'get-command', 'where').length >= 1,
        'Get-Command whoami -All; Get-Command where -All; where.exe where.exe');
      const path = getEnv(snap.aliceBuilt, 'Path') || '';
      item('Built Path = Machine Path then User Path (AuditA before AuditB), PATHEXT present',
        path.toLowerCase().indexOf('c:\\windows\\system32') >= 0
        && path.toLowerCase().indexOf('c:\\winlab-env\\audita') > path.toLowerCase().indexOf('c:\\windows\\system32')
        && path.toLowerCase().indexOf('c:\\winlab-env\\audita') < path.toLowerCase().indexOf('c:\\winlab-env\\auditb')
        && (getEnv(snap.aliceBuilt, 'PATHEXT') || '').includes('.CMD'));
      return done();
    }
    case 'search-order': {
      const hits = wheres('winlab-report.cmd').map(a => (a.value || '').toLowerCase());
      item('where listed ToolsA before ToolsB, then ToolsB before ToolsA after swap',
        hits.some(h => h.indexOf('toolsa') >= 0 && h.indexOf('toolsa') < h.indexOf('toolsb'))
        && hits.some(h => h.indexOf('toolsb') >= 0 && h.indexOf('toolsb') < h.indexOf('toolsa')));
      const bare = batches().filter(a => !/[\\/]/.test(a.value || ''))
        .map(a => (a.name || '').toLowerCase());
      const explicit = batches().filter(a => /[\\/]/.test(a.value || ''))
        .map(a => (a.name || '').toLowerCase());
      item('Bare-name runs followed PATH order (ToolsA first, then ToolsB after swap)',
        bare.some(r => r.includes('toolsa\\winlab-report.cmd'))
        && bare.some(r => r.includes('toolsb\\winlab-report.cmd')),
        'Run winlab-report.cmd by bare name in both PATH orders.');
      item('Explicit ToolsA path still ran ToolsA regardless of PATH order',
        explicit.some(r => r.includes('toolsa\\winlab-report.cmd')),
        'C:\\WinLab-Env\\ToolsA\\winlab-report.cmd');
      item('Fixture scripts are real files with their own source lines',
        (snap.files?.toolsA || '').includes('Report source: ToolsA')
        && (snap.files?.toolsB || '').includes('Report source: ToolsB')
        && snap.files?.work === true);
      return done();
    }
    case 'expand': {
      item('ReportDirectory is REG_EXPAND_SZ with raw %USERPROFILE% reference',
        snap.reportDirectory?.type === 'REG_EXPAND_SZ'
        && snap.reportDirectory?.data === '%USERPROFILE%\\Reports');
      item('WINLAB_ROOT set in process; Report Files directory exists',
        sets('WINLAB_ROOT', 'C:\\WinLab-Env').length >= 1
        && snap.files?.reportFiles === true);
      item('Expansion actually performed (ExpandEnvironmentVariables + Join-Path/Test-Path)',
        ranQuery(queries, 'expand-env', '%WINLAB_ROOT%').length >= 1
        && ranQuery(queries, 'join-path', 'Report Files').length >= 1
        && ranQuery(queries, 'test-path', 'Report Files').length >= 1,
        "[Environment]::ExpandEnvironmentVariables('%WINLAB_ROOT%\\ToolsA'); Join-Path + Test-Path -LiteralPath");
      item('ReportDirectory read raw vs expanded (GetValue options / reg query)',
        (ranQuery(queries, 'registry-getvalue', 'ReportDirectory', 'raw').length >= 1
          && ranQuery(queries, 'registry-getvalue', 'ReportDirectory', 'expanded').length >= 1)
        || ranQuery(queries, 'reg-query', 'ReportDirectory').length >= 1,
        'reg query HKCU\\Software\\WinLab\\Env /v ReportDirectory, plus GetValue raw/expanded.');
      return done();
    }
    case 'audit-acl': {
      item('PATH directories inspected with icacls (ToolsA vs System32) and sc qc',
        queries.some(a => a.action === 'icacls' && (a.principalSid || '').toUpperCase() === aliceSid
          && (a.detail || '').toLowerCase().includes('winlab-env\\toolsa'))
        && queries.some(a => a.action === 'icacls' && (a.principalSid || '').toUpperCase() === aliceSid
          && (a.detail || '').toLowerCase().includes('system32'))
        && ranQuery(queries, 'sc-qc', 'Winmgmt').length >= 1,
        'icacls "C:\\WinLab-Env\\ToolsA"; icacls "%SystemRoot%\\System32"; sc.exe qc Winmgmt');
      const tools = snap.acl?.toolsA;
      const sys32 = snap.acl?.system32;
      item('Teaching directory: Users Modify (alice can modify)',
        !!tools && tools.aces.some(a => a.sid.toUpperCase() === USERS && a.rights === 'M'));
      item('System32: Users Read & execute only, no Modify/Full',
        !!sys32 && sys32.aces.some(a => a.sid.toUpperCase() === USERS && a.rights === 'RX')
        && !sys32.aces.some(a => a.sid.toUpperCase() === USERS && (a.rights === 'M' || a.rights === 'F')));
      item('Machine Path/PATHEXT persisted in Session Manager Environment key',
        !!get(snap.machine, 'Path') && !!get(snap.machine, 'PATHEXT'));
      return done();
    }
    case 'review': {
      const hits = wheres('winlab-check.cmd').map(a => (a.value || '').toLowerCase());
      item('Audit candidates found in both orders (swap verified in-process)',
        hits.some(h => h.indexOf('audita') >= 0 && h.indexOf('audita') < h.indexOf('auditb'))
        && hits.some(h => h.indexOf('auditb') >= 0 && h.indexOf('auditb') < h.indexOf('audita')));
      const bareRuns = batches().filter(a => !/[\\/]/.test(a.value || ''))
        .map(a => (a.name || '').toLowerCase());
      const explicitRuns = batches().filter(a => /[\\/]/.test(a.value || ''))
        .map(a => (a.name || '').toLowerCase());
      item('Bare-name runs followed both PATH orders (AuditA, then AuditB after swap)',
        bareRuns.some(r => r.includes('audita\\winlab-check.cmd'))
        && bareRuns.some(r => r.includes('auditb\\winlab-check.cmd')),
        'Run winlab-check.cmd by bare name, swap PATH in this window, run again.');
      item('Both audit scripts also ran by absolute path',
        explicitRuns.some(r => r.includes('audita\\winlab-check.cmd'))
        && explicitRuns.some(r => r.includes('auditb\\winlab-check.cmd')));
      item('WINLAB_AUDIT_TAG queried from persistent config; identity confirmed',
        ranQuery(queries, 'reg-query', 'WINLAB_AUDIT_TAG').length >= 1
        && queries.some(a => a.action === 'whoami'
          && (a.principalSid || '').toUpperCase() === aliceSid),
        'whoami /user; reg query HKCU\\Environment /v WINLAB_AUDIT_TAG');
      item('Child CMD inherited the audit tag from the parent environment',
        audit.some(a => a.action === 'child-process' && byAlice(a)
          && (a.value || '').includes('Audit-2026')),
        'cmd.exe /d /c "set WINLAB_AUDIT_TAG"');
      item('Audit candidate directories inspected with icacls',
        queries.some(a => a.action === 'icacls'
          && (a.detail || '').toLowerCase().includes('winlab-env\\audita'))
        && queries.some(a => a.action === 'icacls'
          && (a.detail || '').toLowerCase().includes('winlab-env\\auditb')),
        'icacls C:\\WinLab-Env\\AuditA; icacls C:\\WinLab-Env\\AuditB');
      item('WINLAB_AUDIT_TAG preset preserved; own persistent variables cleaned up',
        get(snap.aliceUser, 'WINLAB_AUDIT_TAG')?.data === 'Audit-2026'
        && !get(snap.aliceUser, 'WINLAB_PROFILE')
        && !get(snap.aliceUser, 'WINLAB_PERSIST'));
      item('System Path was not modified to do the swap',
        !(get(snap.machine, 'Path')?.data || '').toLowerCase().includes('winlab-env'));
      return done();
    }
  }
};
