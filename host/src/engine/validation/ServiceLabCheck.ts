import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, fsFileText, fsState, queryAudit, ranQuery
} from './labAudit';

export const SERVICE_LAB_CHECK = 'machine.serviceLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'scm-observe', 'enumerate', 'service-process', 'startup-vs-state',
    'service-identity', 'config-storage', 'dependencies-failure',
    'service-dacl', 'review-investigation'
  ])
});

interface AuditEntry {
  action?: string; serviceName?: string; ok?: boolean; code?: number;
  callerSids?: string[]; detail?: string;
}
interface ServiceSnapshot {
  audit?: AuditEntry[];
  registry?: Record<string, Record<string, unknown>>;
  fileAcl?: { owner?: string; aces?: Array<{ sid: string; type: string; rights: string }> } | null;
  pids?: Record<string, number>;
  aliceSid?: string | null; labadminSid?: string | null;
}

const USERS_SID = 'S-1-5-32-545';
const ADMINS_SID = 'S-1-5-32-544';
const ANSWERS = 'C:\\Users\\labadmin\\lab07-answers.txt';

/**
 * Lab 07 (services) checkpoints. Reads the kernel SCM records
 * (machine.services), the SCM audit log (who did what, with caller
 * SIDs and config targets), the registry mirror, the service binary
 * DACL, tool-query audit (sc/Get-Service/CIM/tasklist actually ran)
 * and the learner's investigation answers. Preset state alone never
 * passes an observation task.
 */
export const checkServiceLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const demo = machine?.services.get('WinLabDemo');
  const report = machine?.services.get('WinLabReport');
  const eventLog = machine?.services.get('EventLog');
  const snapshot = machine?.getVolatile<ServiceSnapshot>('lab.services');
  if (!machine || !demo || !report || !eventLog) {
    item('WS01 SCM has the Lab 07 services', false, 'Log on to WS01 and open a terminal or services.msc first.');
    return done();
  }
  // Live SCM audit from the host manager; snapshot is the fallback.
  const audit: AuditEntry[] = machine.services.auditEntries?.() ?? snapshot?.audit ?? [];
  const queries = queryAudit(world, machineId);
  const aliceSid = (snapshot?.aliceSid || '').toUpperCase();
  const audited = (action: string, name: string, ok: boolean, code?: number) =>
    audit.some(a => a.action === action && a.serviceName === name && a.ok === ok
      && (code === undefined || a.code === code));
  const auditIndex = (from: number, pred: (a: AuditEntry) => boolean) => {
    for (let i = Math.max(0, from); i < audit.length; i++) if (pred(audit[i])) return i;
    return -1;
  };
  const configTo = (name: string, detail: string) => (a: AuditEntry) =>
    a.action === 'config' && a.serviceName === name && a.ok === true && a.detail === detail;

  switch (mode) {
    case 'scm-observe': {
      item('EventLog was queried with sc.exe (not just preset state)',
        ranQuery(queries, 'sc-query', 'EventLog').length >= 1
        || ranQuery(queries, 'get-service', 'EventLog').length >= 1,
        'sc.exe query EventLog');
      item('EventLog is Automatic and Running (shared process)',
        eventLog.startupType === 'auto' && eventLog.status === 'running'
        && eventLog.serviceType === 'share');
      item('WinLabDemo exists as a service object (own process)',
        demo.serviceType === 'own');
      return done();
    }
    case 'enumerate': {
      const kinds = [
        ranQuery(queries, 'sc-query', 'state=').length >= 1
          || ranQuery(queries, 'sc-query').some(a => /state=\s*all/i.test(a.detail || '')),
        ranQuery(queries, 'get-service', 'WinLabDemo').length >= 1,
        ranQuery(queries, 'get-ciminstance', 'Win32_Service').length >= 1
      ].filter(Boolean).length;
      item('Services enumerated with at least two different tools (sc/Get-Service/Win32_Service)',
        kinds >= 2,
        'sc.exe query type= service state= all, then Get-Service / Get-CimInstance Win32_Service');
      item('WinLabDemo configuration: LocalService, C:\\WinLab\\Service\\WinLabDemo.exe',
        demo.logonAccount === 'Local Service'
        && demo.binaryPath === 'C:\\WinLab\\Service\\WinLabDemo.exe');
      item('WinLabReport is present in the SCM database', !!report);
      return done();
    }
    case 'service-process': {
      item('WinLabDemo is Running after Start-Service', demo.status === 'running',
        'Elevated: Start-Service -Name WinLabDemo');
      const hostA = machine.services.get('WinLabHostA');
      const hostB = machine.services.get('WinLabHostB');
      const pidA = snapshot?.pids?.WinLabHostA ?? 0;
      const pidB = snapshot?.pids?.WinLabHostB ?? 0;
      item('Shared-host services WinLabHostA/B run in the same host process (same PID)',
        hostA?.status === 'running' && hostB?.status === 'running'
        && pidA > 0 && pidA === pidB,
        'tasklist /svc /fi "imagename eq svchost.exe"');
      item('Process association was actually queried (queryex/tasklist/Win32_Service)',
        ranQuery(queries, 'sc-queryex', 'WinLabDemo').length >= 1
        || ranQuery(queries, 'tasklist', '/svc').length >= 1
        || ranQuery(queries, 'get-ciminstance', 'Win32_Service').length >= 1,
        'sc.exe queryex WinLabDemo');
      return done();
    }
    case 'startup-vs-state': {
      // The lesson is the sequence: Automatic (still stopped) ->
      // Disabled -> start refused 1058 -> Manual -> start succeeds.
      const auto = auditIndex(0, configTo('WinLabDemo', 'auto'));
      const disabled = auditIndex(auto + 1, configTo('WinLabDemo', 'disabled'));
      const refused = auditIndex(disabled + 1, a =>
        a.action === 'start' && a.serviceName === 'WinLabDemo' && !a.ok && a.code === 1058);
      const manual = auditIndex(refused + 1, configTo('WinLabDemo', 'manual'));
      const started = auditIndex(manual + 1, a =>
        a.action === 'start' && a.serviceName === 'WinLabDemo' && a.ok === true);
      item('Sequence experienced: Automatic -> Disabled -> 1058 refusal -> Manual -> started',
        auto >= 0 && disabled > auto && refused > disabled && manual > refused && started > manual,
        'Set Automatic, then Disabled, try Start-Service (1058), restore Manual, start.');
      item('WinLabDemo restored to Manual and Running',
        demo.startupType === 'manual' && !demo.delayedAutoStart && demo.status === 'running',
        'Set-Service -Name WinLabDemo -StartupType Manual; Start-Service WinLabDemo');
      return done();
    }
    case 'service-identity': {
      item('WinLabDemo runs as Local Service, not the operator',
        demo.logonAccount === 'Local Service' && demo.status === 'running',
        'If stopped, start it first (elevated Start-Service WinLabDemo).');
      item('Process owner was queried (GetOwner shows the service identity)',
        ranQuery(queries, 'cim-getowner', 'LOCAL SERVICE').length >= 1,
        'Invoke-CimMethod Win32_Process GetOwner for the WinLabDemo PID');
      item('Operator identity compared with whoami',
        ranQuery(queries, 'whoami').length >= 1, 'whoami /user');
      item('WinLabReport runs as Network Service',
        report.logonAccount === 'Network Service');
      return done();
    }
    case 'config-storage': {
      const reg = snapshot?.registry?.WinLabDemo ?? {};
      const startFor = { auto: 2, manual: 3, disabled: 4 } as const;
      item('Configuration compared through both interfaces (sc qc + reg query)',
        ranQuery(queries, 'sc-qc', 'WinLabDemo').length >= 1
        && ranQuery(queries, 'reg-query', 'Services\\WinLabDemo').length >= 1,
        'sc.exe qc WinLabDemo; reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinLabDemo');
      item('Registry ImagePath matches SCM binary path',
        reg.ImagePath === demo.binaryPath, 'reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinLabDemo');
      item('Registry ObjectName is NT AUTHORITY\\LocalService',
        reg.ObjectName === 'NT AUTHORITY\\LocalService');
      item('Registry Start matches the current SCM startup type',
        reg.Start === startFor[demo.startupType]);
      return done();
    }
    case 'dependencies-failure': {
      item('WinLabReport depends on EventLog',
        report.dependsOn.includes('EventLog') && eventLog.dependents.includes('WinLabReport'));
      item('Dependency direction queried both ways (DependentServices + RequiredServices)',
        ranQuery(queries, 'get-service', 'EventLog', 'DependentServices').length >= 1
        && ranQuery(queries, 'get-service', 'WinLabReport', 'RequiredServices').length >= 1,
        'Get-Service -Name EventLog -DependentServices; Get-Service -Name WinLabReport -RequiredServices');
      item('Disabled-start failure is in the SCM audit (evidence, not invented)',
        audited('start', 'WinLabDemo', false, 1058),
        'Disable WinLabDemo, try to start it (1058), then restore Manual and start.');
      item('WinLabDemo recovered to Manual + Running',
        demo.startupType === 'manual' && demo.status === 'running');
      return done();
    }
    case 'service-dacl': {
      const deniedAt = auditIndex(0, a =>
        a.action === 'stop' && a.serviceName === 'WinLabDemo' && !a.ok && a.code === 5
        && !!aliceSid && (a.callerSids ?? []).some(s => s.toUpperCase() === aliceSid));
      item('Alice (not a filtered admin token) was denied stopping WinLabDemo (5)',
        deniedAt >= 0,
        'As alice: sc.exe stop WinLabDemo (expect Access is denied).');
      const stoppedAt = auditIndex(deniedAt + 1, a =>
        a.action === 'stop' && a.serviceName === 'WinLabDemo' && a.ok === true
        && (a.callerSids ?? []).some(s => s.toUpperCase() === ADMINS_SID));
      const restartedAt = auditIndex(stoppedAt + 1, a =>
        a.action === 'start' && a.serviceName === 'WinLabDemo' && a.ok === true);
      item('Admin then stopped and restarted the service (control restored)',
        deniedAt >= 0 && stoppedAt > deniedAt && restartedAt > stoppedAt
        && demo.status === 'running',
        'Elevated: sc.exe stop WinLabDemo; sc.exe start WinLabDemo');
      item('Service object SDDL and binary file ACL both inspected',
        ranQuery(queries, 'sc-sdshow', 'WinLabDemo').length >= 1
        && ranQuery(queries, 'icacls', 'WinLabDemo.exe').length >= 1,
        'sc.exe sdshow WinLabDemo; icacls C:\\WinLab\\Service\\WinLabDemo.exe');
      const aces = snapshot?.fileAcl?.aces ?? [];
      item('WinLabDemo.exe DACL: Users read/execute only, no modify',
        aces.some(a => a.sid === USERS_SID && a.rights === 'RX')
        && !aces.some(a => a.sid === USERS_SID && /[MWF]/.test(a.rights)));
      return done();
    }
    case 'review-investigation': {
      item('WinLabReport was investigated with real queries (CIM/sc/icacls)',
        ranQuery(queries, 'get-ciminstance', 'Win32_Service').length >= 1
        && ranQuery(queries, 'sc-sdshow', 'WinLabReport').length >= 1
        && ranQuery(queries, 'icacls', 'WinLabReport.exe').length >= 1);
      const answers = fsFileText(fsState(world, machineId), ANSWERS);
      const line = answerLine(answers, 'T9');
      item('Investigation record cites Report state/startup/account/path from live state',
        containsAll(line, [
          report.status === 'running' ? 'Running' : 'Stopped',
          report.startupType === 'manual' ? 'Manual' : report.startupType,
          'Network Service', 'WinLabReport.exe'
        ]),
        `Write one T9 line to ${ANSWERS}: state, startup type, account, binary path.`);
      item('WinLabReport: Manual, Running, Network Service, own process',
        report.startupType === 'manual' && report.status === 'running'
        && report.logonAccount === 'Network Service' && report.serviceType === 'own');
      item('WinLabDemo intact: Manual + Running + Local Service',
        demo.startupType === 'manual' && demo.status === 'running'
        && demo.logonAccount === 'Local Service');
      const pidA = snapshot?.pids?.WinLabHostA ?? 0;
      const pidB = snapshot?.pids?.WinLabHostB ?? 0;
      item('Shared host pair still Running in one process',
        machine.services.get('WinLabHostA')?.status === 'running'
        && machine.services.get('WinLabHostB')?.status === 'running'
        && pidA > 0 && pidA === pidB);
      return done();
    }
  }
};
