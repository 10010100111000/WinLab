import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  PS_CLASSIC_LOG, PS_LOGGING_SNAPSHOT_KEY, PS_OPERATIONAL_LOG,
  moduleLoggingApplies, psPolicyAt, reassembleScriptBlock,
  type PsAuditActionFact, type PsEventFact, type PsLoggingPolicy,
  type PsLoggingSnapshot
} from './ps-logging-model';

export const POWERSHELL_LOGGING_LAB_CHECK = 'machine.powershellLoggingLab';
const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum(['one-process-many-commands', 'channels',
    'module-logging-4103', 'scriptblock-4104', 'xml-reassembly',
    'transcription', 'history', 'amsi-boundary', 'investigate-report',
    'restore'])
});

const same = (a?: string | null, b?: string | null): boolean =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();
const base = (p?: string | null): string =>
  String(p || '').split('\\').pop()!.toLowerCase();
const policyEqual = (a?: PsLoggingPolicy | null, b?: PsLoggingPolicy | null) =>
  JSON.stringify(a ?? null) === JSON.stringify(b ?? null);

/**
 * Lab 35 checkpoints. Evidence is the guest-published
 * `lab.psLogging` snapshot: Operational 4103/4104 + classic 400/403 +
 * Security 4688 records with EventData fields, the cmdlet invocations
 * and script blocks the engine actually ran, transcripts, session /
 * PSReadLine history, channel state, the sampled policy timeline and
 * recorded tool actions (get-winevent, wevtutil-gl/qe, gpupdate,
 * get-command, get-history, get-psreadlineoption,
 * start/stop-transcript, get-mpcomputerstatus, inspect-event-xml).
 * 4103/4104 evidence must be consistent with the policy in force at
 * event time: a 4103 for a module that was not listed, or a benign
 * 4104 written while script-block logging was off, is fabricated and
 * fails the gate items. Fixture policy changes (actor='fixture')
 * never satisfy student configuration actions.
 */
export const checkPowerShellLoggingLab: CustomCheckHandler =
  async (input, { world }) => {
    const { machineId, mode } = parametersSchema.parse(input);
    const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
    const item = (label: string, passed: boolean, detail?: string) => {
      items.push({ label, passed, detail: passed ? undefined : detail });
    };
    const done = () => ({ passed: items.every(e => e.passed), items });
    const snap = world?.getMachine(machineId)
      ?.getVolatile<PsLoggingSnapshot>(PS_LOGGING_SNAPSHOT_KEY);
    if (!snap) {
      item('模拟状态已发布', false,
        '先打开 SERVER01 桌面，在 PowerShell 中产生日志证据。');
      return done();
    }
    const audit = snap.audit || [];
    const events = snap.events || [];
    const timeline = snap.policyTimeline || [];
    const invocations = snap.invocations || [];
    const did = (action: string, ok = true,
      pred?: (a: PsAuditActionFact) => boolean) =>
      audit.some(a => a.action === action && a.ok === ok && (!pred || pred(a)));
    const queriedIds = (ids: number[], log?: string) =>
      audit.some(a => a.action === 'get-winevent'
        && Array.isArray(a.eventIds)
        && ids.every(id => (a.eventIds as number[]).includes(id))
        && (!log || (a.logs as string[] | undefined)?.includes(log)));
    const e4103 = events.filter(e => e.id === 4103 && e.log === PS_OPERATIONAL_LOG);
    const e4104 = events.filter(e => e.id === 4104 && e.log === PS_OPERATIONAL_LOG);
    const e4688 = events.filter(e => e.id === 4688);
    const payloadHas = (e: PsEventFact, text: string) =>
      (e.data.Payload || '').includes(text);
    const textHas = (e: PsEventFact, text: string) =>
      (e.data.ScriptBlockText || '').includes(text);
    /** 4103 whose module was actually listed when it was written. */
    const sound4103 = e4103.filter(e => {
      const inv = invocations.find(i => i.processId === e.processId
        && payloadHas(e, `CommandInvocation(${i.command})`));
      return !!inv && moduleLoggingApplies(psPolicyAt(timeline, e.time), inv.module);
    });
    /** Benign-marker 4104 written while script-block logging was on. */
    const sound4104 = e4104.filter(e =>
      psPolicyAt(timeline, e.time)?.scriptBlockLogging?.enabled === true);
    const studentPolicy = (pred: (p: PsLoggingPolicy) => boolean) =>
      timeline.some(t => t.actor === 'student' && pred(t.policy));
    const evidence = snap.files?.['C:\\WinLab\\L35\\evidence.txt'] || '';

    if (mode === 'one-process-many-commands') {
      const alice = invocations.filter(i => same(i.principalName, 'alice')
        && !i.fixture);
      const byPid = new Map<number, Set<string>>();
      for (const i of alice) {
        if (!byPid.has(i.processId)) byPid.set(i.processId, new Set());
        byPid.get(i.processId)!.add(i.command.toLowerCase());
      }
      const hostPid = [...byPid.entries()].find(([, cmds]) =>
        ['get-date', 'get-location', 'get-childitem']
          .every(c => cmds.has(c)))?.[0];
      item('同一 PowerShell 宿主 PID 内执行 Get-Date/Get-Location/Get-ChildItem',
        hostPid !== undefined,
        'Alice 依次执行 $PID、Get-Date、Get-Location、Get-ChildItem C:\\WinLab\\L35、$PID');
      item('外部程序 whoami.exe 是该宿主的子进程（独立进程）',
        hostPid !== undefined && [...(snap.processes || []),
          ...(snap.history || [])].some(p =>
          base(p.image) === 'whoami.exe' && p.ppid === hostPid));
      item('cmdlet 本身没有各自的 4688（进程创建只记录宿主与外部程序）',
        !e4688.some(e => /get-date|get-location|get-childitem/i
          .test(e.data.NewProcessName || '')));
    }

    if (mode === 'channels') {
      item('已用 Get-WinEvent -ListLog 枚举 PowerShell 通道',
        did('get-winevent', true, a => a.listLog === true));
      item('已用 wevtutil gl 查询 Operational 通道配置',
        did('wevtutil-gl', true, a =>
          /Microsoft-Windows-PowerShell\/Operational/i.test(a.detail || '')));
      const channels = snap.channels || [];
      const oper = channels.find(c => c.logName === PS_OPERATIONAL_LOG);
      const classic = channels.find(c => c.logName === PS_CLASSIC_LOG);
      item('Operational 与经典 Windows PowerShell 是两个不同通道',
        !!oper && !!classic && oper.isClassic === false
        && classic.isClassic === true && oper.maximumSizeInBytes > 0);
      item('已记录模块/脚本块日志策略原始状态（注册表策略键）',
        did('reg-query', true, a => /ModuleLogging/i.test(a.detail || ''))
        && did('reg-query', true, a =>
          /ScriptBlockLogging/i.test(a.detail || '')));
    }

    if (mode === 'module-logging-4103') {
      item('学生已启用模块日志并列入 Microsoft.PowerShell.Utility',
        studentPolicy(p => p.moduleLogging?.enabled === true
          && p.moduleLogging.moduleNames.some(n =>
            same(n, 'Microsoft.PowerShell.Utility'))));
      item('已 gpupdate 并用 Get-Command 确认 Write-Output 的模块',
        did('gpupdate') && did('get-command', true, a =>
          /write-output|get-date/i.test(a.detail || '')));
      item('4103 记录 Write-Output 调用与教学标记参数',
        sound4103.some(e => payloadHas(e, 'CommandInvocation(Write-Output)')
          && payloadHas(e, 'WinLab-L35-MODULE')));
      item('已查询 Operational 4103', queriedIds([4103], PS_OPERATIONAL_LOG));
      // Contrast: module list switched to Management only; the same
      // Utility cmdlet then produces no 4103 for its marker.
      const contrast = invocations.find(i => !i.fixture
        && same(i.command, 'Write-Output')
        && Object.values(i.parameters).some(v => v.includes('WinLab-L35-MODULE2'))
        && !moduleLoggingApplies(psPolicyAt(timeline, i.at), i.module)
        && timeline.some(t => t.actor === 'student' && t.at <= i.at
          && t.policy.moduleLogging?.enabled === true
          && t.policy.moduleLogging.moduleNames.some(n =>
            same(n, 'Microsoft.PowerShell.Management'))));
      item('对照：模块列表改为 Management 后，Utility 命令不再产生 4103',
        !!contrast && !e4103.some(e => payloadHas(e, 'WinLab-L35-MODULE2')),
        '把模块列表改为仅 Microsoft.PowerShell.Management，gpupdate、新会话后执行 Write-Output WinLab-L35-MODULE2');
      item('guard：没有模块未列入时伪造的 4103',
        e4103.every(e => sound4103.includes(e)
          || invocations.some(i => i.fixture && i.processId === e.processId)));
    }

    if (mode === 'scriptblock-4104') {
      item('学生已启用脚本块日志记录',
        studentPolicy(p => p.scriptBlockLogging?.enabled === true));
      item('4104 记录交互脚本块原文（marker 与 param），Path 为空',
        sound4104.some(e => textHas(e, 'WinLab-L35-SCRIPT')
          && textHas(e, 'param($Label)') && !e.data.Path));
      item('未执行分支出现在脚本块文本中，但没有对应命令调用证据',
        sound4104.some(e => textHas(e, 'WinLab-UNREACHED'))
        && !invocations.some(i => Object.values(i.parameters)
          .some(v => v.includes('WinLab-UNREACHED'))));
      item('已查询 Operational 4104', queriedIds([4104], PS_OPERATIONAL_LOG));
      item('guard：良性标记 4104 只在策略启用期间产生',
        e4104.filter(e => textHas(e, 'WinLab-L35-SCRIPT')
          || textHas(e, 'WinLab-UNREACHED'))
          .every(e => sound4104.includes(e)));
    }

    if (mode === 'xml-reassembly') {
      const groups = new Map<string, PsEventFact[]>();
      for (const e of sound4104) {
        const id = e.data.ScriptBlockId;
        if (!groups.has(id)) groups.set(id, []);
        groups.get(id)!.push(e);
      }
      const complete = [...groups.entries()]
        .map(([id, parts]) => ({ id, parts, result: reassembleScriptBlock(parts) }))
        .filter(g => g.result.complete && g.parts.length >= 2
          && (g.result.text || '').includes('WinLab-L35-LONG'));
      item('长脚本被拆为多段 4104 且可按 MessageNumber 完整重组',
        complete.length > 0,
        '运行预置长脚本 C:\\WinLab\\L35\\long-report.ps1 后查询 4104');
      item('已查看 4104 的 XML 命名字段',
        did('inspect-event-xml', true, a => /4104/.test(a.detail || '')));
      item('证据表 T5 行记录了该 ScriptBlockId 与分段总数',
        complete.some(g => evidence.includes(g.id)
          && evidence.includes(String(g.parts.length))),
        '把 ScriptBlockId 与分段总数写入 C:\\WinLab\\L35\\evidence.txt 的 T5 行');
    }

    if (mode === 'transcription') {
      const transcript = (snap.transcripts || []).find(t =>
        same(t.principalName, 'alice')
        && /Alice-transcript\.txt$/i.test(t.path));
      item('转录已开始并停止，文件含头部（用户/计算机/进程）与标记输出',
        !!transcript && !!transcript.stopped
        && /transcript/i.test(transcript.content)
        && /alice/i.test(transcript.content)
        && /SERVER01/i.test(transcript.content)
        && transcript.content.includes('WinLab-L35-TRANSCRIPT')
        && did('start-transcript') && did('stop-transcript'));
      item('-NoClobber：对已有转录文件再次 Start-Transcript 被拒绝',
        did('start-transcript', false, a =>
          /Alice-transcript\.txt/i.test(a.detail || '')));
      item('该输出在 4688 中不可见（转录与进程创建是不同层）',
        !e4688.some(e => (e.data.CommandLine || '')
          .includes('WinLab-L35-TRANSCRIPT')));
    }

    if (mode === 'history') {
      const sessions = snap.sessionHistory || [];
      const withMarker = sessions.find(s => same(s.principalName, 'alice')
        && s.entries.some(e => e.includes('WinLab-L35-MODULE')
          || e.includes('WinLab-L35-SCRIPT')));
      item('当前会话历史（Get-History）含本会话输入的标记命令',
        !!withMarker && did('get-history'));
      item('新会话 Get-History 不恢复旧会话引擎历史',
        !!withMarker && sessions.some(s => s.processId !== withMarker.processId
          && same(s.principalName, 'alice')
          && !s.entries.some(e => e.includes('WinLab-L35-MODULE')
            || e.includes('WinLab-L35-SCRIPT')))
        && audit.some(a => a.action === 'get-history' && a.ok
          && a.processId != null && a.processId !== withMarker.processId));
      item('PSReadLine 状态已核实（可用时给出 HistorySavePath，不可用时明确）',
        did('get-psreadlineoption')
        || did('get-psreadlineoption', false)
        || did('get-module', true, a => /PSReadLine/i.test(a.detail || '')));
      if (snap.psReadLine?.available) {
        item('持久输入历史与会话历史分离（文件含标记、路径在用户配置下）',
          !!snap.psReadLine.historySavePath
          && snap.psReadLine.entries.some(e => e.includes('WinLab-L35')));
      }
    }

    if (mode === 'amsi-boundary') {
      item('已只读查看 Defender 状态（或组件不可用时明确记录）',
        did('get-mpcomputerstatus') || did('get-mpcomputerstatus', false));
      item('四层证据齐备：4688 进程、4104 脚本内容、4103 调用、转录输出',
        e4688.some(e => base(e.data.NewProcessName) === 'powershell.exe')
        && sound4104.length > 0 && sound4103.length > 0
        && (snap.transcripts || []).length > 0);
      item('证据表 T8 行写明 AMSI 不是日志、Defender 状态不能证明已扫描',
        /AMSI/.test(evidence)
        && /(不是|并非).{0,12}(日志|4104)/.test(evidence)
        && /(不能|无法).{0,12}(证明|推断)/.test(evidence),
        '在 C:\\WinLab\\L35\\evidence.txt 的 T8 行写结论');
    }

    if (mode === 'investigate-report') {
      item('A：交互活动有 4103/4104 证据（标记 WinLab-L35-A）',
        sound4103.some(e => payloadHas(e, 'WinLab-L35-A'))
        || sound4104.some(e => textHas(e, 'WinLab-L35-A')));
      item('B：powershell -File 报表脚本有 4688 启动参数与 4104 Path',
        e4688.some(e => base(e.data.NewProcessName) === 'powershell.exe'
          && /-File/i.test(e.data.CommandLine || '')
          && /report\.ps1/i.test(e.data.CommandLine || ''))
        && sound4104.some(e => /report\.ps1$/i.test(e.data.Path || '')));
      item('C：仅部分审核配置下有 4688 启动记录，但无脚本内容证据',
        e4688.some(e => base(e.data.NewProcessName) === 'powershell.exe'
          && /report-c\.ps1/i.test(e.data.CommandLine || ''))
        && !e4104.some(e => /report-c\.ps1$/i.test(e.data.Path || '')
          || textHas(e, 'WinLab-L35-C')));
      item('已用 wevtutil qe 查询 Operational 4103/4104',
        did('wevtutil-qe', true, a =>
          /Microsoft-Windows-PowerShell\/Operational/i.test(a.detail || '')
          && /4103/.test(a.detail || '') && /4104/.test(a.detail || '')));
      item('证据表 T9 行区分 A/B/C 并写明 C 无法确认的内容',
        /WinLab-L35-A/.test(evidence) && /report\.ps1/i.test(evidence)
        && /report-c\.ps1/i.test(evidence)
        && /(无法确定|无法确认|不能确认)/.test(evidence),
        '把证据表写入 C:\\WinLab\\L35\\evidence.txt 的 T9 行');
    }

    if (mode === 'restore') {
      const original = snap.policy?.original;
      item('模块/脚本块/转录策略已恢复到实验前状态（未配置恢复未配置）',
        original !== undefined && !!snap.policy
        && policyEqual(
          { moduleLogging: snap.policy.moduleLogging,
            scriptBlockLogging: snap.policy.scriptBlockLogging,
            transcription: snap.policy.transcription },
          original));
      item('恢复后 gpupdate 并在新会话验证：良性标记不再产生 4104',
        did('gpupdate')
        && invocations.some(i => !i.fixture
          && Object.values(i.parameters)
            .some(v => v.includes('WinLab-L35-RESTORED'))
          && psPolicyAt(timeline, i.at)?.scriptBlockLogging?.enabled !== true)
        && !e4104.some(e => textHas(e, 'WinLab-L35-RESTORED')));
      item('手工转录已结束，实验日志保留（4103/4104 仍可查）',
        snap.activeTranscript !== true
        && e4103.length > 0 && e4104.length > 0);
    }
    return done();
  };
