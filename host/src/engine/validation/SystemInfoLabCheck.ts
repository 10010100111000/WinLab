import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

export const SYSTEM_INFO_LAB_CHECK = 'machine.systemInfoLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'identity', 'version', 'arch', 'hardware', 'boot-time',
    'updates', 'cim', 'report', 'review'
  ])
});

interface AuditEntry {
  action: string; detail: string | null; ok: boolean;
  principalName: string | null; principalSid: string | null; elevated: boolean;
}
interface Info {
  computerName: string; workgroup: string; domain: string | null;
  partOfDomain: boolean; caption: string; productName: string;
  editionId: string; displayVersion: string; installationType: string;
  version: string; buildNumber: string; ubr: number; fullBuild: string;
  osArchitecture: string; productType: number;
  manufacturer: string; model: string; processorName: string;
  cores: number; logicalProcessors: number; totalPhysicalMemory: number;
  biosVersion: string; hypervisorPresent: boolean;
  installDate: string | null; lastBoot: string | null;
  timeZone: string; timeZoneId: string;
}
interface Snapshot {
  info?: Info; audit?: AuditEntry[];
  currentVersion?: Record<string, { type: string; data: unknown }>;
  aliceSid?: string | null; labadminSid?: string | null;
  hotfixes?: Array<{ kb: string; kind: string | null }>;
  packages?: Array<{ identity: string; state: string }>;
  reportCsv?: string | null; reviewCsv?: string | null;
  disk?: { size: number; free: number } | null;
}

/**
 * Lab 12 (system information) checkpoints. Reads the unified machine
 * info model, the CurrentVersion registry key, hotfix/package
 * projections, query audit (which tools actually ran, as whom) and
 * the exported CSV records published by js/model/system.js as
 * lab.systeminfo. Consistency across projections is the point:
 * GUI, systeminfo, CIM and registry must agree.
 */
export const checkSystemInfoLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<Snapshot>('lab.systeminfo');
  if (!machine || !snap || !snap.info) {
    item('WS01 system information state is available', false,
      'Log on to WS01 and run hostname / systeminfo first.');
    return done();
  }
  const info = snap.info;
  const audit = snap.audit ?? [];
  const ran = (action: string, detailPart?: string) => audit.filter(a =>
    a.action === action && (detailPart == null
      || (a.detail || '').toLowerCase().includes(detailPart.toLowerCase())));
  const cv = snap.currentVersion ?? {};
  const cvVal = (name: string) => {
    const k = Object.keys(cv).find(x => x.toLowerCase() === name.toLowerCase());
    return k ? cv[k] : undefined;
  };

  switch (mode) {
    case 'identity': {
      item('hostname + whoami identify WS01 and the logon account',
        ran('hostname', 'WS01').length >= 1 && ran('whoami').length >= 1);
      item('CIM Win32_ComputerSystem queried for domain membership',
        ran('get-ciminstance', 'Win32_ComputerSystem').length >= 1);
      item('Workgroup machine: PartOfDomain False although Domain shows WORKGROUP',
        info.computerName === 'WS01' && info.partOfDomain === false
        && info.workgroup === 'WORKGROUP' && !info.domain);
      return done();
    }
    case 'version': {
      item('systeminfo or winver + CIM Win32_OperatingSystem cross-checked',
        (ran('systeminfo').length >= 1 || ran('winver').length >= 1)
        && ran('get-ciminstance', 'Win32_OperatingSystem').length >= 1);
      item('Registry CurrentVersion agrees: ProductName/EditionID/CurrentBuild/UBR/InstallationType',
        cvVal('ProductName')?.data === info.productName
        && cvVal('EditionID')?.data === info.editionId
        && String(cvVal('CurrentBuild')?.data) === info.buildNumber
        && cvVal('UBR')?.type === 'REG_DWORD'
        && Number(cvVal('UBR')?.data) === info.ubr
        && cvVal('InstallationType')?.data === info.installationType);
      item('Full build is CurrentBuild.UBR; ProductType 1 = workstation',
        info.fullBuild === `${info.buildNumber}.${info.ubr}`
        && info.version === `10.0.${info.buildNumber}`
        && info.productType === 1 && info.osArchitecture === '64-bit');
      return done();
    }
    case 'arch': {
      item('64-bit OS and 64-bit process both reported True',
        ran('env-is64bit-os', 'True').length >= 1
        && ran('env-is64bit-process', 'True').length >= 1);
      item('SysWOW64 PowerShell is a 32-bit process on the same 64-bit OS',
        ran('env-is64bit-process', 'False').length >= 1);
      return done();
    }
    case 'hardware': {
      item('Hardware queried via CIM (ComputerSystem/Processor/BIOS) or msinfo32',
        (ran('get-ciminstance', 'Win32_Processor').length >= 1
          && ran('get-ciminstance', 'Win32_BIOS').length >= 1)
        || ran('msinfo32').length >= 1);
      item('CPU/memory/BIOS come from the machine model (4 logical, ~4 GiB)',
        info.logicalProcessors === 4 && info.cores >= 1
        && info.totalPhysicalMemory > 3.5 * 1073741824
        && info.totalPhysicalMemory < 4.5 * 1073741824
        && !!info.processorName && !!info.biosVersion);
      return done();
    }
    case 'boot-time': {
      item('Get-TimeZone read the machine time zone',
        ran('get-timezone', info.timeZoneId).length >= 1);
      item('Kernel-General event 12 (OS start) searched in System log',
        ran('get-winevent', 'Kernel-General').some(a => (a.detail || '').includes('12')));
      item('Last boot is a real past timestamp; install date present',
        !!info.lastBoot && Date.parse(info.lastBoot) <= Date.now()
        && !!info.installDate);
      return done();
    }
    case 'updates': {
      item('Get-HotFix listed CBS updates; nonexistent KB query missed cleanly',
        ran('get-hotfix', 'all').length >= 1
        && ran('get-hotfix', 'KB0000000').some(a => !a.ok)
        && (snap.hotfixes ?? []).length >= 2);
      item('DISM /Online /Get-Packages ran elevated and lists Installed packages',
        ran('dism-get-packages', 'elevated').some(a => a.ok && a.elevated)
        && (snap.packages ?? []).some(p => p.state === 'Installed'));
      item('Package projection is not a 1:1 KB list (identities carry package form)',
        (snap.packages ?? []).every(p => p.identity.startsWith('Package_for_')));
      return done();
    }
    case 'cim': {
      item('Get-CimClass inspected Win32_LogicalDisk definition',
        ran('get-cimclass', 'Win32_LogicalDisk').length >= 1);
      item('Fixed disks filtered server-side (DriveType = 3)',
        ran('get-ciminstance', 'Win32_LogicalDisk').some(a =>
          (a.detail || '').includes('DriveType')));
      item('C: is a real fixed disk with size and free space',
        !!snap.disk && snap.disk.size > 0 && snap.disk.free > 0
        && snap.disk.free <= snap.disk.size);
      return done();
    }
    case 'report': {
      const csv = snap.reportCsv || '';
      item('winlab-system.csv exported to the user profile',
        ran('export-csv', 'winlab-system.csv').length >= 1 && csv.length > 0);
      item('Record carries computer, product, full build, domain state from real state',
        csv.includes('WS01') && csv.includes(info.caption.replace(/^Microsoft /, ''))
        && csv.includes(info.fullBuild)
        && /False/.test(csv));
      return done();
    }
    case 'review': {
      const csv = snap.reviewCsv || '';
      item('Independent review exported to winlab-review.csv',
        ran('export-csv', 'winlab-review.csv').length >= 1 && csv.length > 0);
      item('Review record matches machine state (host, build, time zone)',
        csv.includes('WS01') && csv.includes(info.fullBuild)
        && csv.includes(info.timeZoneId));
      item('Cross-validation used at least two data sources',
        ran('systeminfo').length >= 1
        && ran('get-ciminstance').length >= 3
        && ran('get-hotfix').length >= 1);
      item('Advisory verdict is consistent: client product, not affected server build',
        info.installationType === 'Client' && info.productType === 1);
      return done();
    }
  }
};
