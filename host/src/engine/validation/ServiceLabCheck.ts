import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

export const SERVICE_LAB_CHECK = 'machine.serviceLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'scm-observe', 'enumerate', 'service-process', 'startup-vs-state',
    'service-identity', 'config-storage', 'dependencies-failure',
    'service-dacl', 'review-investigation'
  ])
});

interface AuditEntry { action?: string; serviceName?: string; ok?: boolean; code?: number }
interface ServiceSnapshot {
  audit?: AuditEntry[];
  registry?: Record<string, Record<string, unknown>>;
  fileAcl?: { owner?: string; aces?: Array<{ sid: string; type: string; rights: string }> } | null;
}

const USERS_SID = 'S-1-5-32-545';

/**
 * Lab 07 (services) checkpoints. Reads the kernel SCM records
 * (machine.services), the SCM audit log, the registry mirror of the
 * service configuration and the service binary DACL (lab.services
 * snapshot published by js/model/services.js). Passing means the
 * service object, its configuration and its access checks really are
 * in the state the lesson describes.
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
  const audit = snapshot?.audit ?? [];
  const audited = (action: string, name: string, ok: boolean, code?: number) =>
    audit.some(a => a.action === action && a.serviceName === name && a.ok === ok
      && (code === undefined || a.code === code));

  switch (mode) {
    case 'scm-observe': {
      item('EventLog is Automatic and Running (shared process)',
        eventLog.startupType === 'auto' && eventLog.status === 'running'
        && eventLog.serviceType === 'share');
      item('WinLabDemo exists as a service object (Manual, own process)',
        demo.startupType === 'manual' && demo.serviceType === 'own');
      return done();
    }
    case 'enumerate': {
      item('WinLabDemo configuration: LocalService, C:\\WinLab\\Service\\WinLabDemo.exe',
        demo.logonAccount === 'Local Service'
        && demo.binaryPath === 'C:\\WinLab\\Service\\WinLabDemo.exe');
      item('WinLabReport is present in the SCM database', !!report);
      item('Stopped services still exist as objects (demo or report queryable)',
        !!machine.services.get('WinLabDemo'));
      return done();
    }
    case 'service-process': {
      item('WinLabDemo is Running after Start-Service', demo.status === 'running',
        'Elevated: Start-Service -Name WinLabDemo');
      item('Shared-host services WinLabHostA/B are both Running',
        machine.services.get('WinLabHostA')?.status === 'running'
        && machine.services.get('WinLabHostB')?.status === 'running');
      return done();
    }
    case 'startup-vs-state': {
      item('WinLabDemo restored to Manual and Running',
        demo.startupType === 'manual' && !demo.delayedAutoStart && demo.status === 'running',
        'Set-Service -Name WinLabDemo -StartupType Manual; Start-Service WinLabDemo');
      item('A disabled-start attempt was refused by SCM (1058)',
        audited('start', 'WinLabDemo', false, 1058),
        'Set Disabled, try Start-Service, then restore Manual.');
      item('Startup type was changed through SCM (config audit)',
        audited('config', 'WinLabDemo', true));
      return done();
    }
    case 'service-identity': {
      item('WinLabDemo runs as Local Service, not the operator',
        demo.logonAccount === 'Local Service' && demo.status === 'running');
      item('WinLabReport runs as Network Service',
        report.logonAccount === 'Network Service');
      return done();
    }
    case 'config-storage': {
      const reg = snapshot?.registry?.WinLabDemo ?? {};
      item('Registry ImagePath matches SCM binary path',
        reg.ImagePath === demo.binaryPath, 'reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinLabDemo');
      item('Registry ObjectName is NT AUTHORITY\\LocalService',
        reg.ObjectName === 'NT AUTHORITY\\LocalService');
      item('Registry Start value matches Manual (3)', reg.Start === 3);
      return done();
    }
    case 'dependencies-failure': {
      item('WinLabReport depends on EventLog',
        report.dependsOn.includes('EventLog') && eventLog.dependents.includes('WinLabReport'));
      item('Disabled-start failure is in the SCM audit (evidence, not invented)',
        audited('start', 'WinLabDemo', false, 1058));
      item('WinLabDemo recovered to Manual + Running',
        demo.startupType === 'manual' && demo.status === 'running');
      return done();
    }
    case 'service-dacl': {
      item('A non-admin stop attempt on WinLabDemo was denied (5)',
        audited('stop', 'WinLabDemo', false, 5),
        'As alice: sc.exe stop WinLabDemo (expect Access is denied).');
      item('WinLabDemo is Running again after admin control',
        demo.status === 'running');
      const aces = snapshot?.fileAcl?.aces ?? [];
      item('Service binary DACL: Users read/execute only, no modify',
        aces.some(a => a.sid === USERS_SID && a.rights === 'RX')
        && !aces.some(a => a.sid === USERS_SID && /[MWF]/.test(a.rights)));
      return done();
    }
    case 'review-investigation': {
      item('WinLabReport: Manual, Running, Network Service, own process',
        report.startupType === 'manual' && report.status === 'running'
        && report.logonAccount === 'Network Service' && report.serviceType === 'own');
      item('WinLabReport binary path is C:\\WinLab\\Service\\WinLabReport.exe',
        report.binaryPath === 'C:\\WinLab\\Service\\WinLabReport.exe');
      item('WinLabDemo intact: Manual + Running + Local Service',
        demo.startupType === 'manual' && demo.status === 'running'
        && demo.logonAccount === 'Local Service');
      item('Shared host pair still Running (stopping one does not kill the host)',
        machine.services.get('WinLabHostA')?.status === 'running'
        && machine.services.get('WinLabHostB')?.status === 'running');
      return done();
    }
  }
};
