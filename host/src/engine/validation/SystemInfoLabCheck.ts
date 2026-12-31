import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, fsFileText, fsState
} from './labAudit';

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
  // CSVs are read from the real fs tree (any preset user's profile,
  // bob included); the snapshot copy is only a fallback.
  const csvText = (file: string, fallback?: string | null) => {
    const fs = fsState(world, machineId);
    for (const user of ['labadmin', 'alice', 'bob']) {
      const text = fsFileText(fs, `C:\\Users\\${user}\\${file}`);
      if (text) return text;
    }
    return fallback || '';
  };
  const parseCsv = (text: string): Record<string, string> => {
    const lines = text.split(/\r?\n/).filter(l => l.trim());
    if (lines.length < 2) return {};
    const split = (line: string) => {
      const out: string[] = []; let cur = ''; let quoted = false;
      for (let i = 0; i < line.length; i++) {
        const c = line[i];
        if (quoted && c === '"' && line[i + 1] === '"') { cur += '"'; i++; }
        else if (c === '"') quoted = !quoted;
        else if (c === ',' && !quoted) { out.push(cur); cur = ''; }
        else cur += c;
      }
      out.push(cur); return out;
    };
    const head = split(lines[0]).map(h => h.trim());
    const row = split(lines[1]);
    return Object.fromEntries(head.map((h, i) => [h, (row[i] || '').trim()]));
  };

  switch (mode) {
    case 'identity': {
      item('hostname + whoami /user identify WS01, account and SID',
        ran('hostname', 'WS01').length >= 1
        && ran('whoami', '/user').length >= 1,
        'hostname; whoami; whoami /user');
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
      item('CurrentVersion registry key actually queried',
        ran('get-itemproperty', 'CurrentVersion').length >= 1
        || ran('reg-query', 'CurrentVersion').length >= 1,
        "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'");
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
      item('Hardware queried via CIM (ComputerSystem + Processor + BIOS)',
        ran('get-ciminstance', 'Win32_ComputerSystem').length >= 1
        && ran('get-ciminstance', 'Win32_Processor').length >= 1
        && ran('get-ciminstance', 'Win32_BIOS').length >= 1,
        'msinfo32 alone is not enough: run the three CIM queries.');
      item('CPU/memory/BIOS/hypervisor facts are self-consistent machine state',
        info.logicalProcessors >= info.cores && info.cores >= 1
        && info.totalPhysicalMemory > 0
        && !!info.processorName && !!info.biosVersion
        && typeof info.hypervisorPresent === 'boolean');
      return done();
    }
    case 'boot-time': {
      item('Get-TimeZone read the machine time zone',
        ran('get-timezone', info.timeZoneId).length >= 1);
      item('Kernel-General event 12 (OS start) searched in System log',
        ran('get-winevent', 'Kernel-General').some(a => (a.detail || '').includes('12')));
      item('LastBootUpTime queried from Win32_OperatingSystem',
        ran('get-ciminstance', 'Win32_OperatingSystem').length >= 1);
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
      item('Object members inspected with Get-Member',
        ran('get-member').length >= 1,
        'Get-CimInstance -ClassName Win32_OperatingSystem | Get-Member');
      item('Fixed disks filtered server-side (DriveType = 3)',
        ran('get-ciminstance', 'Win32_LogicalDisk').some(a =>
          (a.detail || '').includes('DriveType')));
      item('C: is a real fixed disk with size and free space',
        !!snap.disk && snap.disk.size > 0 && snap.disk.free > 0
        && snap.disk.free <= snap.disk.size);
      return done();
    }
    case 'report': {
      const csv = csvText('winlab-system.csv', snap.reportCsv);
      const row = parseCsv(csv);
      item('winlab-system.csv exported to the user profile',
        ran('export-csv', 'winlab-system.csv').length >= 1 && csv.length > 0);
      item('CSV fields match live state (computer/account/product/build/arch/domain/boot/source)',
        row.Computer === info.computerName
        && /(labadmin|alice|bob)/i.test(row.Account || '')
        && (row.Product || '').includes(info.caption.replace(/^Microsoft /, ''))
        && row.Build === info.fullBuild
        && row.OS64Bit === 'True'
        && /^(True|False)$/.test(row.Process64Bit || '')
        && row.DomainJoined === String(info.partOfDomain).replace(/^./, c => c.toUpperCase())
        && !!row.CollectedAt && !Number.isNaN(Date.parse(row.CollectedAt))
        && !!row.LastBoot
        && /cim|registry/i.test(row.Source || ''),
        'Export the structured object from the lesson code, including Source.');
      return done();
    }
    case 'review': {
      const csv = csvText('winlab-review.csv', snap.reviewCsv);
      const row = parseCsv(csv);
      item('Independent review exported to winlab-review.csv',
        ran('export-csv', 'winlab-review.csv').length >= 1 && csv.length > 0);
      const diskFreeGB = Number(row.DiskFreeGB);
      const expectedFreeGB = snap.disk ? snap.disk.free / 1073741824 : NaN;
      item('Review CSV fields match live state (host/account/product/build/domain/tz/boot/disk/updates)',
        row.Computer === info.computerName
        && /(labadmin|alice|bob)/i.test(row.Account || '')
        && (row.Product || '').includes(info.caption.replace(/^Microsoft /, ''))
        && row.Build === info.fullBuild
        && row.DomainJoined === String(info.partOfDomain).replace(/^./, c => c.toUpperCase())
        && row.TimeZone === info.timeZoneId
        && !!row.LastBoot
        && Number.isFinite(diskFreeGB) && diskFreeGB > 0
        && (!Number.isFinite(expectedFreeGB)
          || Math.abs(diskFreeGB - expectedFreeGB) <= Math.max(1, expectedFreeGB * 0.2))
        && Number(row.HotFixCount) === (snap.hotfixes ?? []).length,
        'Export the review object from the lesson code; values must match this machine.');
      // Fresh cross-validation: at least two source kinds queried in
      // the window since the previous report export, before a review
      // export. Earlier tasks' queries alone do not satisfy this.
      const sourceKind = (a: AuditEntry) =>
        a.action === 'systeminfo' || a.action === 'winver' || a.action === 'get-computerinfo'
          ? 'tool'
          : a.action === 'get-ciminstance' ? 'cim'
          : a.action === 'get-hotfix' ? 'hotfix'
          : a.action === 'get-itemproperty' || a.action === 'reg-query' ? 'registry'
          : null;
      const fresh = audit.some((entry, reviewAt) => {
        if (entry.action !== 'export-csv'
          || !(entry.detail || '').toLowerCase().includes('winlab-review.csv')) return false;
        let windowStart = -1;
        for (let i = reviewAt - 1; i >= 0; i--) {
          if (audit[i].action === 'export-csv'
            && (audit[i].detail || '').toLowerCase().includes('winlab-system.csv')) {
            windowStart = i; break;
          }
        }
        const kinds = new Set(audit.slice(windowStart + 1, reviewAt)
          .map(sourceKind).filter(Boolean));
        return kinds.size >= 2;
      });
      item('Cross-validation re-queried at least two sources for this review',
        fresh,
        'Re-run e.g. systeminfo + CIM (or Get-HotFix) before exporting the review.');
      const answers = fsFileText(fsState(world, machineId),
        'C:\\Users\\labadmin\\lab12-answers.txt');
      const verdict = answerLine(answers, 'T9') || '';
      item('Advisory verdict recorded and correct (client product: not affected)',
        info.installationType === 'Client' && info.productType === 1
        && (/不适用/.test(verdict) || /not affected/i.test(verdict))
        && containsAll(verdict, [info.fullBuild]),
        'Write a T9 line to C:\\Users\\labadmin\\lab12-answers.txt: verdict + product + full build.');
      return done();
    }
  }
};
