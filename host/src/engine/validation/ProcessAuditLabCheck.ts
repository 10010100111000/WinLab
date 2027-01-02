import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  PROCESS_AUDIT_SNAPSHOT_KEY, PROCESS_CREATION_GUID,
  PROCESS_TERMINATION_GUID, commandLineGateConsistent,
  creationAuditGateConsistent, creationEventMatchesProcess,
  parseHexPid, processAuditPolicyAt,
  type AuditActionFact, type ProcessAuditSnapshot,
  type ProcessFact, type SecurityEventFact
} from './process-audit-model';

export const PROCESS_AUDIT_LAB_CHECK = 'machine.processAuditLab';
const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum(['process-exit-history', 'enable-audit', 'dissect-4688',
    'cmdline-policy', 'search-events', 'structured-parent',
    'uac-integrity', 'exit-logon-correlation', 'investigate-report',
    'restore'])
});

const same = (a?: string | null, b?: string | null): boolean =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();
const base = (p?: string | null): string =>
  String(p || '').split('\\').pop()!.toLowerCase();
const userOf = (p: ProcessFact): string =>
  (p.token?.principalName || p.user || '').split('\\').pop()!;

/**
 * Lab 34 checkpoints. Evidence is the guest-published
 * `lab.processAudit` snapshot: real Security events (4688/4689/4624/
 * 4634 with EventData fields), live+exited processes with tokens, the
 * sampled audit/cmdline policy timeline, and recorded tool actions
 * (auditpol-*, get-winevent, wevtutil-qe, gpupdate, reg-query,
 * inspect-event-xml, start-process, get-process, whoami).
 * Every 4688 used below must agree with a real process record and
 * with the policy in force when it was written; an event whose
 * CommandLine appears while the cmdline policy was off, or that was
 * written while creation auditing was off, is treated as fabricated
 * and fails the gate items. Fixture (teacher preset) policy changes
 * are tagged actor='fixture' and never satisfy student actions.
 */
export const checkProcessAuditLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(e => e.passed), items });
  const snap = world?.getMachine(machineId)
    ?.getVolatile<ProcessAuditSnapshot>(PROCESS_AUDIT_SNAPSHOT_KEY);
  if (!snap) {
    item('模拟状态已发布', false,
      '先打开 SERVER01 桌面，运行 PowerShell / auditpol 产生进程审计证据。');
    return done();
  }
  const audit = snap.audit || [];
  const events = snap.events || [];
  const timeline = snap.policyTimeline || [];
  const allProcs = [...(snap.processes || []), ...(snap.history || [])];
  const did = (action: string, ok = true,
    pred?: (a: AuditActionFact) => boolean) =>
    audit.some(a => a.action === action && a.ok === ok && (!pred || pred(a)));
  const queried = (ids: number[]) => did('get-winevent', true, a =>
    Array.isArray(a.eventIds)
    && ids.every(id => (a.eventIds as number[]).includes(id)))
    || did('get-winevent', false, a => Array.isArray(a.eventIds)
      && ids.every(id => (a.eventIds as number[]).includes(id)));
  const created = events.filter(e => e.id === 4688);
  const exited = events.filter(e => e.id === 4689);
  /** 4688s that agree with a real process and both policy gates. */
  const sound = created.filter(e =>
    creationEventMatchesProcess(e, allProcs)
    && commandLineGateConsistent(e, timeline)
    && creationAuditGateConsistent(e, timeline));
  const soundFor = (pred: (e: SecurityEventFact, p: ProcessFact) => boolean) =>
    sound.filter(e => {
      const p = creationEventMatchesProcess(e, allProcs);
      return !!p && pred(e, p);
    });
  const cmdlineHas = (marker: string) => (e: SecurityEventFact) =>
    (e.data.CommandLine || '').includes(marker);

  if (mode === 'process-exit-history') {
    const started = audit.filter(a => a.action === 'start-process' && a.ok
      && /notepad/i.test(a.detail || '') && same(a.principalName, 'alice'));
    item('Alice 用 Start-Process 启动记事本', started.length > 0,
      'Alice 的 PowerShell: $p = Start-Process notepad.exe -PassThru');
    const pids = started.map(a => Number(a.pid)).filter(Number.isFinite);
    item('记事本已退出：进程列表查不到，历史中保留该 PID',
      (snap.history || []).some(p => base(p.image) === 'notepad.exe'
        && same(userOf(p), 'alice')
        && (pids.length === 0 || pids.includes(p.pid)))
      && !(snap.processes || []).some(p => pids.includes(p.pid)),
      '关闭记事本后再 Get-Process -Id $p.Id');
    item('已在 Security 日志中筛选 4688（查不到不等于没执行）',
      queried([4688]));
  }

  if (mode === 'enable-audit') {
    item('已备份审核策略（auditpol /backup）',
      did('auditpol-backup') || !!snap.files?.['C:\\WinLab\\audit-before.csv']);
    item('已列出子类别并查询 Process Creation 有效配置',
      did('auditpol-list') && did('auditpol-get', true, a =>
        (a.detail || '').toUpperCase().includes(PROCESS_CREATION_GUID)
        || /process creation/i.test(a.detail || '')));
    const studentSets = audit.filter(a => a.action === 'auditpol-set' && a.ok);
    item('已启用 Process Creation 与 Process Termination 成功审核',
      [PROCESS_CREATION_GUID, PROCESS_TERMINATION_GUID].every(guid =>
        studentSets.some(a => (a.detail || '').toUpperCase().includes(guid)
          && /success/i.test(a.detail || ''))));
    // Contrast: student turns creation auditing off, runs a process
    // (no 4688 for it), then turns it back on.
    const studentTimeline = timeline.filter(t => t.actor === 'student');
    let offWindow: { from: string; to: string } | null = null;
    for (let i = 0; i < studentTimeline.length; i++) {
      const t = studentTimeline[i];
      const wasOn = studentTimeline.slice(0, i)
        .some(x => (x.processCreation & 1) !== 0);
      if (wasOn && (t.processCreation & 1) === 0) {
        const backOn = studentTimeline.slice(i + 1)
          .find(x => (x.processCreation & 1) !== 0);
        if (backOn) offWindow = { from: t.at, to: backOn.at };
      }
    }
    item('对照完成：关闭创建审核期间启动的进程没有新 4688，恢复后重新产生',
      !!offWindow
      && allProcs.some(p => p.started && offWindow
        && p.started >= offWindow.from && p.started < offWindow.to
        && !created.some(e => parseHexPid(e.data.NewProcessId) === p.pid))
      && sound.some(e => offWindow && e.time >= offWindow.to),
      '关闭创建审核后启动一次记事本，再恢复开启并启动一次');
    item('4688 与 4689 成对出现（同一 PID 创建与退出）',
      soundFor((e,p) => !p.fixture).some(e => exited.some(x =>
        parseHexPid(x.data.ProcessId) === parseHexPid(e.data.NewProcessId))));
    item('已用 Get-WinEvent 查询 4688,4689', queried([4688, 4689]));
  }

  if (mode === 'dissect-4688') {
    const fields = ['SubjectUserSid', 'SubjectUserName', 'SubjectLogonId',
      'NewProcessId', 'NewProcessName', 'ProcessId', 'ParentProcessName',
      'TokenElevationType', 'MandatoryLabel'];
    item('存在字段完整的 4688（XML 命名字段齐全）',
      soundFor((e,p) => !p.fixture).some(e => fields.every(f => e.data[f])));
    item('NewProcessId（十六进制）与实际进程 PID 一致，创建者 PID 一致',
      sound.length > 0);
    item('已打开事件 XML 视图 / ToXml() 拆字段',
      did('inspect-event-xml', true, a => /4688/.test(a.detail || '')));
    item('已用 Get-WinEvent 查询 4688', queried([4688]));
  }

  if (mode === 'cmdline-policy') {
    const emptyRound = soundFor((e,p) => !p.fixture && base(e.data.NewProcessName) === 'cmd.exe'
      && same(e.data.SubjectUserName, 'alice')
      && !e.data.CommandLine
      && processAuditPolicyAt(timeline, e.time)?.includeCmdLine !== true);
    const markerRound = soundFor((e,p) => !p.fixture && same(e.data.SubjectUserName, 'alice')
      && cmdlineHas('WinLab-L34-marker')(e)
      && processAuditPolicyAt(timeline, e.time)?.includeCmdLine === true);
    item('命令行策略关闭轮：4688 存在但 CommandLine 为空', emptyRound.length > 0,
      '先禁用“在进程创建事件中包括命令行”，gpupdate 后 Alice 运行 marker 命令');
    item('命令行策略启用轮：新 4688 的 CommandLine 包含 marker',
      markerRound.length > 0
      && emptyRound.some(e => markerRound.some(m => m.time > e.time)),
      '启用策略，gpupdate /target:computer /force 后重跑同一命令');
    item('历史事件未被改写（关闭轮事件仍为空）', emptyRound.length > 0);
    item('已执行 gpupdate 并用 reg query 核对策略值',
      did('gpupdate') && did('reg-query', true, a =>
        /ProcessCreationIncludeCmdLine_Enabled/i.test(a.detail || '')));
    item('guard：没有在策略关闭时带命令行的伪造 4688',
      created.every(e => commandLineGateConsistent(e, timeline)));
  }

  if (mode === 'search-events') {
    item('已用 wevtutil qe 查询 Security 4688',
      did('wevtutil-qe', true, a => /security/i.test(a.detail || '')
        && /4688/.test(a.detail || '')));
    item('已用 Get-WinEvent -FilterHashtable 按 Provider/Id/StartTime 查询',
      did('get-winevent', true, a => Array.isArray(a.eventIds)
        && (a.eventIds as number[]).includes(4688)
        && a.provider === 'Microsoft-Windows-Security-Auditing'
        && a.startTime === true));
    item('查询命中的 4688 与真实进程一致', sound.length > 0);
  }

  if (mode === 'structured-parent') {
    const cmd = soundFor(e => base(e.data.NewProcessName) === 'cmd.exe'
      && base(e.data.ParentProcessName) === 'powershell.exe'
      && cmdlineHas('whoami')(e));
    const childOf = (image: string) => soundFor(e =>
      base(e.data.NewProcessName) === image
      && cmd.some(c => parseHexPid(e.data.ProcessId)
        === parseHexPid(c.data.NewProcessId)));
    item('PowerShell 创建 CMD 的 4688（CreatorImage 为 powershell.exe）',
      cmd.length > 0,
      'Alice: cmd.exe /d /c "whoami & hostname"（命令行策略保持启用）');
    item('CMD 创建 whoami.exe 与 hostname.exe（CreatorPID 指向该 CMD）',
      childOf('whoami.exe').length > 0 && childOf('hostname.exe').length > 0);
    item('已按结构化字段筛选 marker 事件',
      did('get-winevent', true, a => Array.isArray(a.eventIds)
        && (a.eventIds as number[]).includes(4688))
      && sound.some(cmdlineHas('WinLab-L34-marker')));
  }

  if (mode === 'uac-integrity') {
    item('Alice 普通令牌：%%1936 + Medium（S-1-16-8192）',
      soundFor((e,p) => !p.fixture).some(e => same(e.data.SubjectUserName, 'alice')
        && e.data.TokenElevationType === '%%1936'
        && e.data.MandatoryLabel === 'S-1-16-8192'));
    item('LabAdmin 未提升（受限令牌）：%%1938 + Medium，marker 可辨',
      soundFor((e,p) => !p.fixture).some(e => same(e.data.SubjectUserName, 'labadmin')
        && e.data.TokenElevationType === '%%1938'
        && e.data.MandatoryLabel === 'S-1-16-8192'
        && cmdlineHas('WinLab-L34-limited')(e)));
    item('LabAdmin 提升令牌：%%1937 + High（S-1-16-12288），marker 可辨',
      soundFor((e,p) => !p.fixture).some(e => same(e.data.SubjectUserName, 'labadmin')
        && e.data.TokenElevationType === '%%1937'
        && e.data.MandatoryLabel === 'S-1-16-12288'
        && cmdlineHas('WinLab-L34-elevated')(e)));
    item('两种 LabAdmin 上下文都执行了 whoami /groups',
      did('whoami', true, a => /\/groups/i.test(a.detail || '')
        && same(a.principalName, 'labadmin') && a.elevated === true)
      && did('whoami', true, a => /\/groups/i.test(a.detail || '')
        && same(a.principalName, 'labadmin') && a.elevated !== true));
  }

  if (mode === 'exit-logon-correlation') {
    const pair = soundFor((e,p) => !p.fixture).find(e => exited.some(x =>
      parseHexPid(x.data.ProcessId) === parseHexPid(e.data.NewProcessId)
      && base(x.data.ProcessName) === base(e.data.NewProcessName)
      && x.data.Status !== undefined && x.time >= e.time));
    item('4689 与 4688 同 PID/映像/时间顺序，含退出 Status', !!pair);
    item('4688 SubjectLogonId 能关联到同账户 4624 TargetLogonId',
      sound.some(e => events.some(x => x.id === 4624
        && same(x.data.TargetUserName, e.data.SubjectUserName)
        && x.data.TargetLogonId === e.data.SubjectLogonId)));
    item('已合并查询 4688,4689,4624,4634',
      queried([4688, 4689, 4624, 4634]));
  }

  if (mode === 'investigate-report') {
    item('Report-A：Alice 普通令牌活动，命令行可确认',
      sound.some(e => same(e.data.SubjectUserName, 'alice')
        && cmdlineHas('Report-A')(e)
        && e.data.MandatoryLabel === 'S-1-16-8192'));
    item('Report-B：LabAdmin 提升令牌活动（%%1937 + High）',
      sound.some(e => same(e.data.SubjectUserName, 'labadmin')
        && cmdlineHas('Report-B')(e)
        && e.data.TokenElevationType === '%%1937'
        && e.data.MandatoryLabel === 'S-1-16-12288'));
    item('Report-C：命令行记录关闭期间的活动，事件无参数可确认',
      allProcs.some(p => (p.cmdLine || '').includes('Report-C')
        && created.some(e => parseHexPid(e.data.NewProcessId) === p.pid
          && !e.data.CommandLine
          && processAuditPolicyAt(timeline, e.time)?.includeCmdLine !== true)));
    const evidence = snap.files?.['C:\\WinLab\\L34\\evidence.txt'] || '';
    item('证据表已提交：A/B/C、创建者与完整性、C 的参数无法确认',
      /Report-A/.test(evidence) && /Report-B/.test(evidence)
      && /Report-C/.test(evidence) && /alice/i.test(evidence)
      && /labadmin/i.test(evidence)
      && /(无法确定|无法确认|不能确认)/.test(evidence),
      '把证据表写入 C:\\WinLab\\L34\\evidence.txt');
    item('调查过程已查询 4688', queried([4688]));
  }

  if (mode === 'restore') {
    const original = snap.policy?.original;
    item('审核与命令行策略已恢复到实验前状态',
      !!original && !!snap.policy
      && snap.policy.processCreation === original.processCreation
      && snap.policy.processTermination === original.processTermination
      && snap.policy.includeCmdLine === original.includeCmdLine);
    item('已执行 auditpol /restore 并 gpupdate 后复查有效配置',
      did('auditpol-restore') && did('gpupdate')
      && audit.some(a => a.action === 'auditpol-get' && a.ok
        && audit.some(r => r.action === 'auditpol-restore' && r.id < a.id)));
    item('实验日志保留（Security 未清空，4688 仍可查）',
      snap.securityLogCleared !== true && created.length > 0);
  }
  return done();
};
