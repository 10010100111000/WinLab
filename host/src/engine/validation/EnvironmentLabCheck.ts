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
    item('WS01 环境状态可用', false,
      '先以 alice 登录 WS01 并打开终端。');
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
      item('alice 登录环境：WS01 / alice / 配置文件 / SystemRoot / Temp',
        getEnv(built, 'COMPUTERNAME') === 'WS01'
        && getEnv(built, 'USERNAME') === 'alice'
        && getEnv(built, 'USERPROFILE') === 'C:\\Users\\alice'
        && getEnv(built, 'SystemRoot') === 'C:\\Windows'
        && (getEnv(built, 'TEMP') || '').endsWith('AppData\\Local\\Temp'));
      item('USERNAME 仅在一个进程中改为 TrainingName（身份未变）',
        sets('USERNAME', 'TrainingName').length >= 1
        && getEnv(built, 'USERNAME') === 'alice');
      item('已将 whoami 与更改后的 USERNAME 字符串比较',
        queries.some(a => a.action === 'whoami'
          && (a.principalSid || '').toUpperCase() === aliceSid),
        'whoami（set USERNAME=TrainingName 前后）');
      return done();
    }
    case 'ps-vars': {
      item('WINLAB_MODE=Training 已在 PowerShell 中设置后删除',
        sets('WINLAB_MODE', 'Training').length >= 1
        && audit.some(a => a.action === 'delete-process'
          && (a.name || '').toUpperCase() === 'WINLAB_MODE' && byAlice(a)));
      item('已比较 PowerShell 本地变量与环境变量',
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
      item('子进程创建时从父进程继承 WINLAB_SCOPE=Parent',
        parentSet >= 0 && childAt > parentSet,
        'set WINLAB_SCOPE=Parent，然后运行 cmd.exe（子进程）并读取它。');
      item('子进程只将自己的副本改为 Child（set 记录在子 PID 中）',
        childSet > childAt,
        '在子 CMD 内：set WINLAB_SCOPE=Child，然后退出。');
      item('父进程未受影响（仍为 Parent，后为 Second）且新子进程看到 Second',
        secondSet > childSet && secondChild > secondSet,
        '回到父进程：set WINLAB_SCOPE=Second；cmd.exe /d /c "set WINLAB_SCOPE"');
      return done();
    }
    case 'persistent': {
      // Current value, or the recorded write if Task 9 cleanup has
      // already removed it: re-checking after cleanup stays valid.
      const wrote = (name: string, value: string, source: string) =>
        audit.some(a => a.action === 'set-persistent' && a.scope === 'User'
          && (a.name || '').toUpperCase() === name && a.value === value
          && a.source === source && a.ok && byAlice(a));
      item('WINLAB_PROFILE=AliceProfile 已在环境变量 GUI 中创建',
        wrote('WINLAB_PROFILE', 'AliceProfile', 'gui')
        && (get(snap.aliceUser, 'WINLAB_PROFILE')?.data === 'AliceProfile'
          || !get(snap.aliceUser, 'WINLAB_PROFILE')),
        '系统属性 -> 环境变量 -> alice 用户变量（GUI，不是 setx）。');
      item('setx WINLAB_PERSIST=SavedValue 仅持久化在用户范围',
        wrote('WINLAB_PERSIST', 'SavedValue', 'setx')
        && (get(snap.aliceUser, 'WINLAB_PERSIST')?.data === 'SavedValue'
          || !get(snap.aliceUser, 'WINLAB_PERSIST'))
        && !get(snap.machine, 'WINLAB_PERSIST')
        && !get(snap.machine, 'WINLAB_PROFILE'));
      item('bob 用户环境独立（无 alice 变量）',
        !get(snap.bobUser, 'WINLAB_PROFILE') && !get(snap.bobUser, 'WINLAB_AUDIT_TAG'));
      return done();
    }
    case 'path': {
      item('where whoami 通过 PATH 解析到 System32',
        wheres('whoami').some(a => (a.value || '').toLowerCase().includes('c:\\windows\\system32\\whoami.exe')));
      item('where where.exe 解析到 System32（带扩展名无需 PATHEXT）',
        wheres('where.exe').some(a => (a.value || '').toLowerCase().includes('c:\\windows\\system32\\where.exe')));
      item('Get-Command 已比较 where（别名）与 where.exe（应用程序）',
        ranQuery(queries, 'get-command', 'whoami').length >= 1
        && ranQuery(queries, 'get-command', 'where').length >= 1,
        'Get-Command whoami -All; Get-Command where -All; where.exe where.exe');
      const path = getEnv(snap.aliceBuilt, 'Path') || '';
      item('构建 Path = 机器 Path 后接用户 Path（AuditA 在 AuditB 前），PATHEXT 存在',
        path.toLowerCase().indexOf('c:\\windows\\system32') >= 0
        && path.toLowerCase().indexOf('c:\\winlab-env\\audita') > path.toLowerCase().indexOf('c:\\windows\\system32')
        && path.toLowerCase().indexOf('c:\\winlab-env\\audita') < path.toLowerCase().indexOf('c:\\winlab-env\\auditb')
        && (getEnv(snap.aliceBuilt, 'PATHEXT') || '').includes('.CMD'));
      return done();
    }
    case 'search-order': {
      const hits = wheres('winlab-report.cmd').map(a => (a.value || '').toLowerCase());
      item('where 先列 ToolsA 后 ToolsB，交换后先 ToolsB 后 ToolsA',
        hits.some(h => h.indexOf('toolsa') >= 0 && h.indexOf('toolsa') < h.indexOf('toolsb'))
        && hits.some(h => h.indexOf('toolsb') >= 0 && h.indexOf('toolsb') < h.indexOf('toolsa')));
      const bare = batches().filter(a => !/[\\/]/.test(a.value || ''))
        .map(a => (a.name || '').toLowerCase());
      const explicit = batches().filter(a => /[\\/]/.test(a.value || ''))
        .map(a => (a.name || '').toLowerCase());
      item('裸名运行遵循 PATH 顺序（先 ToolsA，交换后 ToolsB）',
        bare.some(r => r.includes('toolsa\\winlab-report.cmd'))
        && bare.some(r => r.includes('toolsb\\winlab-report.cmd')),
        '在两种 PATH 顺序下以裸名运行 winlab-report.cmd。');
      item('显式 ToolsA 路径不论 PATH 顺序仍运行 ToolsA',
        explicit.some(r => r.includes('toolsa\\winlab-report.cmd')),
        'C:\\WinLab-Env\\ToolsA\\winlab-report.cmd');
      item('预置脚本为真实文件且各有来源行',
        (snap.files?.toolsA || '').includes('Report source: ToolsA')
        && (snap.files?.toolsB || '').includes('Report source: ToolsB')
        && snap.files?.work === true);
      return done();
    }
    case 'expand': {
      item('ReportDirectory 为 REG_EXPAND_SZ 且含原始 %USERPROFILE% 引用',
        snap.reportDirectory?.type === 'REG_EXPAND_SZ'
        && snap.reportDirectory?.data === '%USERPROFILE%\\Reports');
      item('WINLAB_ROOT 已在进程中设置；Report Files 目录存在',
        sets('WINLAB_ROOT', 'C:\\WinLab-Env').length >= 1
        && snap.files?.reportFiles === true);
      item('确实执行了展开（ExpandEnvironmentVariables + Join-Path/Test-Path）',
        ranQuery(queries, 'expand-env', '%WINLAB_ROOT%').length >= 1
        && ranQuery(queries, 'join-path', 'Report Files').length >= 1
        && ranQuery(queries, 'test-path', 'Report Files').length >= 1,
        "[Environment]::ExpandEnvironmentVariables('%WINLAB_ROOT%\\ToolsA'); Join-Path + Test-Path -LiteralPath");
      item('ReportDirectory 已按原始与展开读取（GetValue 选项 / reg query）',
        (ranQuery(queries, 'registry-getvalue', 'ReportDirectory', 'raw').length >= 1
          && ranQuery(queries, 'registry-getvalue', 'ReportDirectory', 'expanded').length >= 1)
        || ranQuery(queries, 'reg-query', 'ReportDirectory').length >= 1,
        'reg query HKCU\\Software\\WinLab\\Env /v ReportDirectory，以及 GetValue 原始/展开。');
      return done();
    }
    case 'audit-acl': {
      item('已用 icacls 查看 PATH 目录（ToolsA 与 System32）并运行 sc qc',
        queries.some(a => a.action === 'icacls' && (a.principalSid || '').toUpperCase() === aliceSid
          && (a.detail || '').toLowerCase().includes('winlab-env\\toolsa'))
        && queries.some(a => a.action === 'icacls' && (a.principalSid || '').toUpperCase() === aliceSid
          && (a.detail || '').toLowerCase().includes('system32'))
        && ranQuery(queries, 'sc-qc', 'Winmgmt').length >= 1,
        'icacls "C:\\WinLab-Env\\ToolsA"; icacls "%SystemRoot%\\System32"; sc.exe qc Winmgmt');
      const tools = snap.acl?.toolsA;
      const sys32 = snap.acl?.system32;
      item('教学目录：Users“修改”（alice 可修改）',
        !!tools && tools.aces.some(a => a.sid.toUpperCase() === USERS && a.rights === 'M'));
      item('System32：Users 仅“读取和执行”，无“修改”/完全控制',
        !!sys32 && sys32.aces.some(a => a.sid.toUpperCase() === USERS && a.rights === 'RX')
        && !sys32.aces.some(a => a.sid.toUpperCase() === USERS && (a.rights === 'M' || a.rights === 'F')));
      item('机器 Path/PATHEXT 持久化在 Session Manager Environment 项',
        !!get(snap.machine, 'Path') && !!get(snap.machine, 'PATHEXT'));
      return done();
    }
    case 'review': {
      const hits = wheres('winlab-check.cmd').map(a => (a.value || '').toLowerCase());
      item('两种顺序都找到审计候选（交换已在进程内验证）',
        hits.some(h => h.indexOf('audita') >= 0 && h.indexOf('audita') < h.indexOf('auditb'))
        && hits.some(h => h.indexOf('auditb') >= 0 && h.indexOf('auditb') < h.indexOf('audita')));
      const bareRuns = batches().filter(a => !/[\\/]/.test(a.value || ''))
        .map(a => (a.name || '').toLowerCase());
      const explicitRuns = batches().filter(a => /[\\/]/.test(a.value || ''))
        .map(a => (a.name || '').toLowerCase());
      item('裸名运行遵循两种 PATH 顺序（AuditA，交换后 AuditB）',
        bareRuns.some(r => r.includes('audita\\winlab-check.cmd'))
        && bareRuns.some(r => r.includes('auditb\\winlab-check.cmd')),
        '以裸名运行 winlab-check.cmd，在此窗口交换 PATH，再运行。');
      item('两个审计脚本也已按绝对路径运行',
        explicitRuns.some(r => r.includes('audita\\winlab-check.cmd'))
        && explicitRuns.some(r => r.includes('auditb\\winlab-check.cmd')));
      item('已从持久配置查询 WINLAB_AUDIT_TAG；身份已确认',
        ranQuery(queries, 'reg-query', 'WINLAB_AUDIT_TAG').length >= 1
        && queries.some(a => a.action === 'whoami'
          && (a.principalSid || '').toUpperCase() === aliceSid),
        'whoami /user; reg query HKCU\\Environment /v WINLAB_AUDIT_TAG');
      item('子 CMD 从父环境继承了审计标记',
        audit.some(a => a.action === 'child-process' && byAlice(a)
          && (a.value || '').includes('Audit-2026')),
        'cmd.exe /d /c "set WINLAB_AUDIT_TAG"');
      item('已用 icacls 查看审计候选目录',
        queries.some(a => a.action === 'icacls'
          && (a.detail || '').toLowerCase().includes('winlab-env\\audita'))
        && queries.some(a => a.action === 'icacls'
          && (a.detail || '').toLowerCase().includes('winlab-env\\auditb')),
        'icacls C:\\WinLab-Env\\AuditA; icacls C:\\WinLab-Env\\AuditB');
      item('WINLAB_AUDIT_TAG 预置保留；自有持久变量已清理',
        get(snap.aliceUser, 'WINLAB_AUDIT_TAG')?.data === 'Audit-2026'
        && !get(snap.aliceUser, 'WINLAB_PROFILE')
        && !get(snap.aliceUser, 'WINLAB_PERSIST'));
      item('未修改系统 Path 来做交换',
        !(get(snap.machine, 'Path')?.data || '').toLowerCase().includes('winlab-env'));
      return done();
    }
  }
};
