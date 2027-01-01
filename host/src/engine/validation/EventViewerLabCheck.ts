import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import { fsFileText, fsState } from './labAudit';

export const EVENT_VIEWER_LAB_CHECK = 'machine.eventViewerLab';
const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum(['open-logs', 'dissect', 'marker', 'provider-id', 'precise-query',
    'wevtutil', 'eventdata', 'retention-access', 'export-view', 'investigate'])
});

interface Entry {
  id: number; action: string; detail: string | null; ok: boolean;
  principalName?: string | null; isElevated?: boolean;
  [k: string]: unknown;
}
interface Evt {
  log: string; record: number; id: number; level: string; source: string;
  time: string; message: string; data?: Record<string, string> | null;
}
interface Snapshot {
  audit?: Entry[];
  events?: Record<string, Evt[]>;
  policies?: Array<{ guid: string; name: string; mode: number }>;
  customViews?: Array<{ name: string; filter?: Record<string, unknown> }>;
  seededRecords?: number[];
}
const same = (a?: unknown, b?: string) =>
  typeof a === 'string' && !!b && a.toLowerCase() === b.toLowerCase();
const includesCi = (list: unknown, value: string) =>
  Array.isArray(list) && list.some(x => same(x, value));
const numList = (v: unknown): number[] =>
  Array.isArray(v) ? v.map(Number).filter(Number.isFinite) : [];

/**
 * Lab 31 checkpoints. Every item binds to operation evidence from
 * js/model/event-audit-lab.js (which tool ran, as whom, which event
 * records it returned/produced) plus the live event store. Seeded
 * history (WinLab-Inventory Id 100, the 3-hour-old marker) is never
 * counted as student work; markers must come from eventcreate runs.
 */
export const checkEventViewerLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(e => e.passed), items });
  const snap = world?.getMachine(machineId)?.getVolatile<Snapshot>('lab.eventViewer');
  if (!snap || !snap.audit) {
    item('事件查看器实验状态已发布', false, '先打开 SERVER01 桌面并运行 Get-WinEvent -ListLog Application,System,Security。');
    return done();
  }
  const audit = snap.audit;
  const events = Object.values(snap.events ?? {}).flat();
  const seeded = new Set(snap.seededRecords ?? []);
  const did = (action: string, ok = true, pred?: (a: Entry) => boolean) =>
    audit.filter(a => a.action === action && a.ok === ok && (!pred || pred(a)));
  const queries = (pred: (a: Entry) => boolean) => did('get-winevent', true, pred);
  const markers = did('eventcreate', true,
    a => same(a.source, 'WinLab-L31') && a.eventId === 100);
  const markerRecords = markers.map(a => Number(a.record)).filter(Number.isFinite);
  const noClear = !audit.some(a => a.action === 'log-clear');

  if (mode === 'open-logs') {
    item('已打开事件查看器（eventvwr.msc）', did('eventvwr-open').length > 0,
      '运行 eventvwr.msc 并展开 Windows 日志。');
    item('Get-WinEvent -ListLog 枚举 Application/System/Security',
      queries(a => a.listLog === true && includesCi(a.logs, 'Application')
        && includesCi(a.logs, 'System') && includesCi(a.logs, 'Security')).length > 0,
      'Get-WinEvent -ListLog Application,System,Security');
    item('已定位 System 中 Service Control Manager 事件',
      queries(a => includesCi(a.logs, 'System') && includesCi(a.provider, 'Service Control Manager')
        && Number(a.count) >= 1).length > 0
      && events.some(e => e.log === 'System' && same(e.source, 'Service Control Manager')),
      '按 ProviderName=\'Service Control Manager\' 查询 System。');
    item('guard：未清除任何日志', noClear);
  } else if (mode === 'dissect') {
    item('已读取最近一条 System 事件（MaxEvents 1）',
      queries(a => includesCi(a.logs, 'System') && Number(a.maxEvents) === 1
        && Number(a.count) === 1).length > 0,
      '$e = Get-WinEvent -LogName System -MaxEvents 1');
    item('事件查看器中已打开事件详情（GUI 与命令行同一存储）',
      did('eventvwr-open').length > 0, '在事件查看器选中一条 System 事件看常规/XML。');
  } else if (mode === 'marker') {
    const first = markers.find(a => /WinLab Lab31 marker$/.test(String(a.message ?? '')));
    const second = markers.find(a => /second marker/.test(String(a.message ?? '')));
    item('eventcreate 生成第一条 WinLab-L31 / ID 100 标记', !!first,
      'eventcreate /T INFORMATION /ID 100 /L APPLICATION /SO WinLab-L31 /D "WinLab Lab31 marker"');
    item('eventcreate 生成第二条标记，RecordId 与第一条不同',
      !!second && !!first && second.record !== first.record,
      '再生成 "WinLab Lab31 second marker"。');
    item('两条标记都在 Application 实时日志中且非预置记录',
      [first, second].every(m => !!m && !seeded.has(Number(m.record))
        && events.some(e => e.record === Number(m.record)
          && same(e.source, 'WinLab-L31') && e.id === 100)));
    item('已用 FilterHashtable 按来源+ID 查回标记',
      queries(a => includesCi(a.provider, 'WinLab-L31') && numList(a.ids).includes(100)
        && numList(a.records).some(r => markerRecords.includes(r))).length > 0);
  } else if (mode === 'provider-id') {
    const byIdOnly = queries(a => numList(a.ids).includes(100)
      && (!Array.isArray(a.provider) || a.provider.length === 0));
    item('只按 Id=100 查询同时命中两个来源',
      byIdOnly.some(a => {
        const recs = numList(a.records);
        return events.some(e => recs.includes(e.record) && same(e.source, 'WinLab-Inventory'))
          && events.some(e => recs.includes(e.record) && same(e.source, 'WinLab-L31'));
      }), 'Get-WinEvent -FilterHashtable @{LogName=\'Application\'; Id=100}');
    item('加 ProviderName 后只剩 WinLab-L31 记录',
      queries(a => includesCi(a.provider, 'WinLab-L31') && numList(a.ids).includes(100)
        && numList(a.records).length > 0
        && numList(a.records).every(r =>
          events.find(e => e.record === r && same(e.source, 'WinLab-L31')))).length > 0);
    item('预置 Error 级别事件存在（级别不等于审核失败）',
      events.some(e => e.log === 'Application' && e.level === 'Error' && seeded.has(e.record)));
  } else if (mode === 'precise-query') {
    item('两小时窗口组合查询命中自己的两条标记、不含历史标记',
      queries(a => includesCi(a.provider, 'WinLab-L31') && numList(a.ids).includes(100)
        && !!a.startTime && !!a.endTime
        && markerRecords.slice(0, 2).every(r => numList(a.records).includes(r))
        && !numList(a.records).some(r => seeded.has(r))).length > 0,
      'FilterHashtable 同时给 StartTime 与 EndTime。');
    item('-Oldest -MaxEvents 1 取到最早一条',
      queries(a => a.oldest === true && Number(a.maxEvents) === 1
        && Number(a.count) === 1).length > 0);
    item('窗口外查询为无匹配（不是访问拒绝）',
      did('get-winevent', false, a => Number(a.count) === 0
        && (!Array.isArray(a.denied) || a.denied.length === 0) && !!a.endTime).length > 0,
      '把 StartTime/EndTime 都改到实验开始前再查一次。');
  } else if (mode === 'wevtutil') {
    item('wevtutil el 枚举通道', did('wevtutil-el').length > 0);
    item('wevtutil gl Application 查看日志配置',
      did('wevtutil-gl', true, a => same(a.log, 'Application')).length > 0);
    const qe = did('wevtutil-qe', true, a => same(a.log, 'Application')
      && /WinLab-L31/.test(String(a.xpath ?? '')));
    item('wevtutil qe XPath 文本格式命中标记',
      qe.some(a => same(a.format, 'text')
        && numList(a.records).some(r => markerRecords.includes(r))));
    item('wevtutil qe XPath XML 格式命中同一批记录',
      qe.some(a => same(a.format, 'xml')
        && numList(a.records).some(r => markerRecords.includes(r))));
  } else if (mode === 'eventdata') {
    const logon = events.find(e => e.log === 'Security' && e.id === 4624
      && e.data && e.data.TargetUserName && e.data.LogonType);
    item('Security 中存在带命名字段的真实 4624', !!logon,
      '先以管理员登录/运行 runas 产生登录事件。');
    item('已按 ProviderName+Id 查询 4624',
      queries(a => includesCi(a.logs, 'Security') && numList(a.ids).includes(4624)
        && Number(a.count) >= 1).length > 0);
    item('-FilterXPath 按 EventData LogonType 条件查询命中',
      queries(a => /EventData/.test(String(a.xpath ?? ''))
        && /LogonType/.test(String(a.xpath ?? '')) && Number(a.count) >= 1).length > 0,
      'Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4624] and EventData[Data[@Name=\'LogonType\']=\'2\']]"');
  } else if (mode === 'retention-access') {
    item('已查 Application/Security 通道配置（路径/容量/保留模式）',
      queries(a => a.listLog === true && includesCi(a.logs, 'Application')
        && includesCi(a.logs, 'Security')).length > 0);
    item('alice 读取 Application 成功',
      queries(a => same(a.principalName, 'alice') && includesCi(a.logs, 'Application')
        && Number(a.count) >= 1).length > 0);
    item('alice 读取 Security 被拒绝（Get-WinEvent）',
      did('get-winevent', false, a => same(a.principalName, 'alice')
        && includesCi(a.denied, 'Security')).length > 0,
      '在 alice 的 PowerShell 窗口执行 Get-WinEvent -LogName Security -MaxEvents 1。');
    item('alice 读取 Security 被拒绝（wevtutil qe）',
      did('wevtutil-qe', false, a => same(a.principalName, 'alice')
        && same(a.log, 'Security') && a.denied === true).length > 0);
  } else if (mode === 'export-view') {
    const view = (snap.customViews ?? []).find(v => same(v.name, 'WinLab Lab31'));
    const filterText = JSON.stringify(view?.filter ?? {});
    item('自定义视图 WinLab Lab31 已保存（Application/WinLab-L31/100）',
      !!view && /WinLab-L31/i.test(filterText) && /100/.test(filterText),
      '事件查看器「创建自定义视图」命名为 WinLab Lab31。');
    const epl = did('wevtutil-epl', true,
      a => /Lab31\.evtx$/i.test(String(a.file ?? '')));
    item('wevtutil epl 导出匹配事件到 Lab31.evtx',
      epl.some(a => numList(a.records).some(r => markerRecords.includes(r))));
    item('Get-WinEvent -Path 独立读回导出文件',
      queries(a => /Lab31\.evtx$/i.test(String(a.path ?? ''))
        && Number(a.count) >= 1).length > 0);
    item('已对导出文件计算 SHA256',
      did('get-filehash', true, a => /Lab31\.evtx$/i.test(String(a.path ?? ''))).length > 0);
    item('导出后新标记在实时日志中、不在导出快照内',
      epl.length > 0 && markers.some(m => m.id > epl[epl.length - 1].id
        && !numList(epl[epl.length - 1].records).includes(Number(m.record))
        && events.some(e => e.record === Number(m.record))),
      '导出后再 eventcreate 一条标记对照。');
  } else if (mode === 'investigate') {
    const text = fsFileText(fsState(world, machineId),
      'C:\\WinLab\\Evidence\\lab31-investigation.txt') ?? '';
    const firstTwo = markerRecords.slice(0, 2);
    item('调查记录引用自己两条标记的 RecordId',
      firstTwo.length === 2 && firstTwo.every(r =>
        new RegExp(`\\b${r}\\b`).test(text)),
      '把入选记录的 RecordId 写进 lab31-investigation.txt。');
    item('调查记录注明提供程序与查询范围',
      /WinLab-L31/.test(text) && /(Get-WinEvent|wevtutil)/.test(text));
    item('已按来源+时间窗口查询（排除异来源与窗口外）',
      queries(a => includesCi(a.provider, 'WinLab-L31') && !!a.startTime
        && numList(a.records).length > 0
        && !numList(a.records).some(r => seeded.has(r))).length > 0);
    item('guard：未清除日志、登录审核策略未被改动',
      noClear && (snap.policies ?? []).some(p =>
        same(p.name, 'Logon') && p.mode === 3));
  }
  return done();
};
