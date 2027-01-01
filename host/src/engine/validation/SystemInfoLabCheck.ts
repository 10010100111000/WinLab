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
    item('WS01 系统信息状态可用', false,
      '先登录 WS01 并运行 hostname / systeminfo。');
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
      item('hostname + whoami /user 标识 WS01、帐户与 SID',
        ran('hostname', 'WS01').length >= 1
        && ran('whoami', '/user').length >= 1,
        'hostname; whoami; whoami /user');
      item('已查询 CIM Win32_ComputerSystem 的域成员关系',
        ran('get-ciminstance', 'Win32_ComputerSystem').length >= 1);
      item('工作组机器：Domain 显示 WORKGROUP 但 PartOfDomain 为 False',
        info.computerName === 'WS01' && info.partOfDomain === false
        && info.workgroup === 'WORKGROUP' && !info.domain);
      return done();
    }
    case 'version': {
      item('systeminfo 或 winver + CIM Win32_OperatingSystem 已交叉核对',
        (ran('systeminfo').length >= 1 || ran('winver').length >= 1)
        && ran('get-ciminstance', 'Win32_OperatingSystem').length >= 1);
      item('注册表 CurrentVersion 一致：ProductName/EditionID/CurrentBuild/UBR/InstallationType',
        cvVal('ProductName')?.data === info.productName
        && cvVal('EditionID')?.data === info.editionId
        && String(cvVal('CurrentBuild')?.data) === info.buildNumber
        && cvVal('UBR')?.type === 'REG_DWORD'
        && Number(cvVal('UBR')?.data) === info.ubr
        && cvVal('InstallationType')?.data === info.installationType);
      item('确实查询了 CurrentVersion 注册表项',
        ran('get-itemproperty', 'CurrentVersion').length >= 1
        || ran('reg-query', 'CurrentVersion').length >= 1,
        "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'");
      item('完整内部版本为 CurrentBuild.UBR；ProductType 1 = 工作站',
        info.fullBuild === `${info.buildNumber}.${info.ubr}`
        && info.version === `10.0.${info.buildNumber}`
        && info.productType === 1 && info.osArchitecture === '64-bit');
      return done();
    }
    case 'arch': {
      item('64 位 OS 与 64 位进程均报告 True',
        ran('env-is64bit-os', 'True').length >= 1
        && ran('env-is64bit-process', 'True').length >= 1);
      item('SysWOW64 PowerShell 在同一 64 位 OS 上为 32 位进程',
        ran('env-is64bit-process', 'False').length >= 1);
      return done();
    }
    case 'hardware': {
      item('已通过 CIM 查询硬件（ComputerSystem + Processor + BIOS）',
        ran('get-ciminstance', 'Win32_ComputerSystem').length >= 1
        && ran('get-ciminstance', 'Win32_Processor').length >= 1
        && ran('get-ciminstance', 'Win32_BIOS').length >= 1,
        '仅 msinfo32 不够：运行三个 CIM 查询。');
      item('CPU/内存/BIOS/虚拟机监控程序事实为自洽的机器状态',
        info.logicalProcessors >= info.cores && info.cores >= 1
        && info.totalPhysicalMemory > 0
        && !!info.processorName && !!info.biosVersion
        && typeof info.hypervisorPresent === 'boolean');
      return done();
    }
    case 'boot-time': {
      item('Get-TimeZone 已读取机器时区',
        ran('get-timezone', info.timeZoneId).length >= 1);
      item('已在系统日志中搜索 Kernel-General 事件 12（OS 启动）',
        ran('get-winevent', 'Kernel-General').some(a => (a.detail || '').includes('12')));
      item('已从 Win32_OperatingSystem 查询 LastBootUpTime',
        ran('get-ciminstance', 'Win32_OperatingSystem').length >= 1);
      item('上次启动为真实过去时间戳；安装日期存在',
        !!info.lastBoot && Date.parse(info.lastBoot) <= Date.now()
        && !!info.installDate);
      return done();
    }
    case 'updates': {
      item('Get-HotFix 列出了 CBS 更新；不存在的 KB 查询干净未找到',
        ran('get-hotfix', 'all').length >= 1
        && ran('get-hotfix', 'KB0000000').some(a => !a.ok)
        && (snap.hotfixes ?? []).length >= 2);
      item('DISM /Online /Get-Packages 已提升运行并列出已安装包',
        ran('dism-get-packages', 'elevated').some(a => a.ok && a.elevated)
        && (snap.packages ?? []).some(p => p.state === 'Installed'));
      item('包投影不是 1:1 KB 列表（标识带包形式）',
        (snap.packages ?? []).every(p => p.identity.startsWith('Package_for_')));
      return done();
    }
    case 'cim': {
      item('Get-CimClass 已查看 Win32_LogicalDisk 定义',
        ran('get-cimclass', 'Win32_LogicalDisk').length >= 1);
      item('已用 Get-Member 查看对象成员',
        ran('get-member').length >= 1,
        'Get-CimInstance -ClassName Win32_OperatingSystem | Get-Member');
      item('固定磁盘已在服务器端筛选（DriveType = 3）',
        ran('get-ciminstance', 'Win32_LogicalDisk').some(a =>
          (a.detail || '').includes('DriveType')));
      item('C: 为真实固定磁盘，有大小与可用空间',
        !!snap.disk && snap.disk.size > 0 && snap.disk.free > 0
        && snap.disk.free <= snap.disk.size);
      return done();
    }
    case 'report': {
      const csv = csvText('winlab-system.csv', snap.reportCsv);
      const row = parseCsv(csv);
      item('winlab-system.csv 已导出到用户配置文件',
        ran('export-csv', 'winlab-system.csv').length >= 1 && csv.length > 0);
      item('CSV 字段与实时状态一致（计算机/帐户/产品/内部版本/架构/域/启动/来源）',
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
        '导出课程代码中的结构化对象，包括 Source。');
      return done();
    }
    case 'review': {
      const csv = csvText('winlab-review.csv', snap.reviewCsv);
      const row = parseCsv(csv);
      item('独立审查已导出到 winlab-review.csv',
        ran('export-csv', 'winlab-review.csv').length >= 1 && csv.length > 0);
      const diskFreeGB = Number(row.DiskFreeGB);
      const expectedFreeGB = snap.disk ? snap.disk.free / 1073741824 : NaN;
      item('审查 CSV 字段与实时状态一致（主机/帐户/产品/内部版本/域/时区/启动/磁盘/更新）',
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
        '导出课程代码中的审查对象；值必须与本机一致。');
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
      item('交叉验证为本次审查重新查询了至少两个来源',
        fresh,
        '导出审查前重新运行例如 systeminfo + CIM（或 Get-HotFix）。');
      const answers = fsFileText(fsState(world, machineId),
        'C:\\Users\\labadmin\\lab12-answers.txt');
      const verdict = answerLine(answers, 'T9') || '';
      item('公告判定已记录且正确（客户端产品：不受影响）',
        info.installationType === 'Client' && info.productType === 1
        && (/不适用/.test(verdict) || /not affected/i.test(verdict))
        && containsAll(verdict, [info.fullBuild]),
        '向 C:\\Users\\labadmin\\lab12-answers.txt 写 T9 行：判定 + 产品 + 完整内部版本。');
      return done();
    }
  }
};
