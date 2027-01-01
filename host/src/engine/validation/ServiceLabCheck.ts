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
    item('WS01 SCM 中有 Lab 07 服务', false, '先登录 WS01 并打开终端或 services.msc。');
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
      item('已用 sc.exe 查询 EventLog（不只是预置状态）',
        ranQuery(queries, 'sc-query', 'EventLog').length >= 1
        || ranQuery(queries, 'get-service', 'EventLog').length >= 1,
        'sc.exe query EventLog');
      item('EventLog 为自动启动且正在运行（共享进程）',
        eventLog.startupType === 'auto' && eventLog.status === 'running'
        && eventLog.serviceType === 'share');
      item('WinLabDemo 作为服务对象存在（独立进程）',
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
      item('已用至少两种不同工具枚举服务（sc/Get-Service/Win32_Service）',
        kinds >= 2,
        'sc.exe query type= service state= all, then Get-Service / Get-CimInstance Win32_Service');
      item('WinLabDemo 配置：LocalService，C:\\WinLab\\Service\\WinLabDemo.exe',
        demo.logonAccount === 'Local Service'
        && demo.binaryPath === 'C:\\WinLab\\Service\\WinLabDemo.exe');
      item('WinLabReport 存在于 SCM 数据库', !!report);
      return done();
    }
    case 'service-process': {
      item('Start-Service 后 WinLabDemo 正在运行', demo.status === 'running',
        '提升窗口：Start-Service -Name WinLabDemo');
      const hostA = machine.services.get('WinLabHostA');
      const hostB = machine.services.get('WinLabHostB');
      const pidA = snapshot?.pids?.WinLabHostA ?? 0;
      const pidB = snapshot?.pids?.WinLabHostB ?? 0;
      item('共享宿主服务 WinLabHostA/B 运行在同一宿主进程（相同 PID）',
        hostA?.status === 'running' && hostB?.status === 'running'
        && pidA > 0 && pidA === pidB,
        'tasklist /svc /fi "imagename eq svchost.exe"');
      item('确实查询了进程关联（queryex/tasklist/Win32_Service）',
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
      item('已经历顺序：自动 -> 禁用 -> 1058 拒绝 -> 手动 -> 已启动',
        auto >= 0 && disabled > auto && refused > disabled && manual > refused && started > manual,
        '设为自动，再设为禁用，尝试 Start-Service（1058），恢复手动，启动。');
      item('WinLabDemo 已恢复为手动且正在运行',
        demo.startupType === 'manual' && !demo.delayedAutoStart && demo.status === 'running',
        'Set-Service -Name WinLabDemo -StartupType Manual；Start-Service WinLabDemo');
      return done();
    }
    case 'service-identity': {
      item('WinLabDemo 以 Local Service 运行，不是操作者',
        demo.logonAccount === 'Local Service' && demo.status === 'running',
        '若已停止，先启动它（提升窗口 Start-Service WinLabDemo）。');
      item('已查询进程所有者（GetOwner 显示服务身份）',
        ranQuery(queries, 'cim-getowner', 'LOCAL SERVICE').length >= 1,
        '对 WinLabDemo PID 执行 Invoke-CimMethod Win32_Process GetOwner');
      item('已用 whoami 比较操作者身份',
        ranQuery(queries, 'whoami').length >= 1, 'whoami /user');
      item('WinLabReport 以 Network Service 运行',
        report.logonAccount === 'Network Service');
      return done();
    }
    case 'config-storage': {
      const reg = snapshot?.registry?.WinLabDemo ?? {};
      const startFor = { auto: 2, manual: 3, disabled: 4 } as const;
      item('已通过两种界面比较配置（sc qc + reg query）',
        ranQuery(queries, 'sc-qc', 'WinLabDemo').length >= 1
        && ranQuery(queries, 'reg-query', 'Services\\WinLabDemo').length >= 1,
        'sc.exe qc WinLabDemo; reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinLabDemo');
      item('注册表 ImagePath 与 SCM 二进制路径一致',
        reg.ImagePath === demo.binaryPath, 'reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinLabDemo');
      item('注册表 ObjectName 为 NT AUTHORITY\\LocalService',
        reg.ObjectName === 'NT AUTHORITY\\LocalService');
      item('注册表 Start 与当前 SCM 启动类型一致',
        reg.Start === startFor[demo.startupType]);
      return done();
    }
    case 'dependencies-failure': {
      item('WinLabReport 依赖 EventLog',
        report.dependsOn.includes('EventLog') && eventLog.dependents.includes('WinLabReport'));
      item('已双向查询依赖方向（DependentServices + RequiredServices）',
        ranQuery(queries, 'get-service', 'EventLog', 'DependentServices').length >= 1
        && ranQuery(queries, 'get-service', 'WinLabReport', 'RequiredServices').length >= 1,
        'Get-Service -Name EventLog -DependentServices; Get-Service -Name WinLabReport -RequiredServices');
      item('禁用后启动失败已记入 SCM 审计（证据，非虚构）',
        audited('start', 'WinLabDemo', false, 1058),
        '禁用 WinLabDemo，尝试启动它（1058），然后恢复手动并启动。');
      item('WinLabDemo 已恢复为手动 + 正在运行',
        demo.startupType === 'manual' && demo.status === 'running');
      return done();
    }
    case 'service-dacl': {
      const deniedAt = auditIndex(0, a =>
        a.action === 'stop' && a.serviceName === 'WinLabDemo' && !a.ok && a.code === 5
        && !!aliceSid && (a.callerSids ?? []).some(s => s.toUpperCase() === aliceSid));
      item('alice（非筛选管理员令牌）停止 WinLabDemo 被拒绝（5）',
        deniedAt >= 0,
        '以 alice 身份：sc.exe stop WinLabDemo（预期拒绝访问）。');
      const stoppedAt = auditIndex(deniedAt + 1, a =>
        a.action === 'stop' && a.serviceName === 'WinLabDemo' && a.ok === true
        && (a.callerSids ?? []).some(s => s.toUpperCase() === ADMINS_SID));
      const restartedAt = auditIndex(stoppedAt + 1, a =>
        a.action === 'start' && a.serviceName === 'WinLabDemo' && a.ok === true);
      item('管理员随后停止并重启了服务（控制已恢复）',
        deniedAt >= 0 && stoppedAt > deniedAt && restartedAt > stoppedAt
        && demo.status === 'running',
        '提升窗口：sc.exe stop WinLabDemo；sc.exe start WinLabDemo');
      item('已查看服务对象 SDDL 与二进制文件 ACL',
        ranQuery(queries, 'sc-sdshow', 'WinLabDemo').length >= 1
        && ranQuery(queries, 'icacls', 'WinLabDemo.exe').length >= 1,
        'sc.exe sdshow WinLabDemo; icacls C:\\WinLab\\Service\\WinLabDemo.exe');
      const aces = snapshot?.fileAcl?.aces ?? [];
      item('WinLabDemo.exe DACL：Users 仅读取/执行，不能修改',
        aces.some(a => a.sid === USERS_SID && a.rights === 'RX')
        && !aces.some(a => a.sid === USERS_SID && /[MWF]/.test(a.rights)));
      return done();
    }
    case 'review-investigation': {
      item('已用真实查询调查 WinLabReport（CIM/sc/icacls）',
        ranQuery(queries, 'get-ciminstance', 'Win32_Service').length >= 1
        && ranQuery(queries, 'sc-sdshow', 'WinLabReport').length >= 1
        && ranQuery(queries, 'icacls', 'WinLabReport.exe').length >= 1);
      const answers = fsFileText(fsState(world, machineId), ANSWERS);
      const line = answerLine(answers, 'T9');
      item('调查记录引用了实时状态中的 Report 状态/启动/帐户/路径',
        containsAll(line, [
          report.status === 'running' ? 'Running' : 'Stopped',
          report.startupType === 'manual' ? 'Manual' : report.startupType,
          'Network Service', 'WinLabReport.exe'
        ]),
        `向 ${ANSWERS} 写一行 T9：状态、启动类型、帐户、二进制路径。`);
      item('WinLabReport：手动、正在运行、Network Service、独立进程',
        report.startupType === 'manual' && report.status === 'running'
        && report.logonAccount === 'Network Service' && report.serviceType === 'own');
      item('WinLabDemo 完好：手动 + 正在运行 + Local Service',
        demo.startupType === 'manual' && demo.status === 'running'
        && demo.logonAccount === 'Local Service');
      const pidA = snapshot?.pids?.WinLabHostA ?? 0;
      const pidB = snapshot?.pids?.WinLabHostB ?? 0;
      item('共享宿主对仍在一个进程中运行',
        machine.services.get('WinLabHostA')?.status === 'running'
        && machine.services.get('WinLabHostB')?.status === 'running'
        && pidA > 0 && pidA === pidB);
      return done();
    }
  }
};
