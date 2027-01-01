import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import { RegistryEngine, type RegistryCaller } from '../objects/registry/RegistryEngine';
import { SYSTEM } from '../objects/registry/RegistryAccess';
import type { MachineKernel } from '../machine/MachineKernel';
import {
  answerLine, containsAll, fsFileText, fsState, queryAudit, ranQuery
} from './labAudit';

export const REGISTRY_LAB_CHECK = 'machine.registryLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'observe', 'user-scope', 'types', 'enumerate', 'key-acl',
    'wow64', 'service-config', 'startup', 'review'
  ])
});

interface RegValue { type: string; data: unknown }
interface AuditEntry { action?: string; path?: string; name?: string; ok?: boolean; principalSid?: string | null }
interface RegistrySnapshot {
  audit?: AuditEntry[];
  aliceSid?: string | null;
  bobSid?: string | null;
  currentVersion?: Record<string, RegValue>;
  machineKey?: Record<string, RegValue>;
  inventory64?: Record<string, RegValue>;
  inventory32?: Record<string, RegValue>;
  viewDemo64?: Record<string, RegValue>;
  viewDemo32?: Record<string, RegValue>;
  startupExample?: Record<string, RegValue>;
  run64?: Record<string, RegValue>;
  eventLog?: Record<string, RegValue>;
  acl?: { owner?: string; aces?: Array<{ sid: string; type: string; rights: string[]; inherited?: boolean }> } | null;
  alice?: Record<string, RegValue>;
  aliceClient?: Record<string, RegValue>;
  aliceClientExists?: boolean;
  aliceInventory?: Record<string, RegValue>;
  bob?: Record<string, RegValue>;
  bobInventory?: Record<string, RegValue>;
}

/** Build the checker view directly from the machine's sole registry state.
 * Nothing is published by the desktop or cached as a second registry copy. */
function readRegistrySnapshot(machine: MachineKernel): RegistrySnapshot {
  const reg = new RegistryEngine(machine);
  const caller: RegistryCaller = { subject: SYSTEM, userSid: null };
  try {
    const values = (path: string, view?: number): Record<string, RegValue> =>
      Object.fromEntries(reg.listValues(path, view ? { ...caller, view } : caller)
        .map(v => [v.name, { type: v.type, data: v.data }]));
    const findUser = (name: string): string | null => {
      for (const sid of reg.namespace.userHives()) {
        const owner = reg.getValue('HKU\\' + sid + '\\Software\\WinLab\\Registry\\Inventory', 'Owner', caller);
        if (owner?.data === name) return sid;
      }
      return null;
    };
    const aliceSid = findUser('alice'), bobSid = findUser('bob');
    const personal = (sid: string | null, tail: string) =>
      sid ? values('HKU\\' + sid + '\\' + tail) : {};
    return {
      audit: reg.getAudit(), aliceSid, bobSid,
      currentVersion: values('HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'),
      machineKey: values('HKLM\\SOFTWARE\\WinLab\\Registry'),
      inventory64: values('HKLM\\SOFTWARE\\WinLab\\Registry\\Inventory'),
      inventory32: values('HKLM\\SOFTWARE\\WinLab\\Registry\\Inventory', 32),
      viewDemo64: values('HKLM\\SOFTWARE\\WinLab\\Registry\\ViewDemo'),
      viewDemo32: values('HKLM\\SOFTWARE\\WinLab\\Registry\\ViewDemo', 32),
      startupExample: values('HKLM\\SOFTWARE\\WinLab\\Registry\\StartupExample'),
      run64: values('HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'),
      eventLog: values('HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog'),
      acl: reg.keyExists('HKLM\\SOFTWARE\\WinLab\\Registry', caller)
        ? reg.getSecurity('HKLM\\SOFTWARE\\WinLab\\Registry', caller) : null,
      alice: personal(aliceSid, 'Software\\WinLab\\Registry'),
      aliceClient: personal(aliceSid, 'Software\\WinLab\\Registry\\Client'),
      aliceClientExists: !!aliceSid && reg.keyExists('HKU\\' + aliceSid + '\\Software\\WinLab\\Registry\\Client', caller),
      aliceInventory: personal(aliceSid, 'Software\\WinLab\\Registry\\Inventory'),
      bob: personal(bobSid, 'Software\\WinLab\\Registry'),
      bobInventory: personal(bobSid, 'Software\\WinLab\\Registry\\Inventory')
    };
  } finally { reg.dispose(); }
}

const is = (v: RegValue | undefined, type: string, data: unknown) =>
  !!v && v.type === type && JSON.stringify(v.data) === JSON.stringify(data);

/** Lab 08 checks read actual Machine-owned registry facts and audit records. */
export const checkRegistryLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  if (!machine) {
    item('WS01 注册表状态可用', false, '找不到机器。');
    return done();
  }
  if (machine.getExtensionState('os.registry') === undefined) {
    item('WS01 注册表状态可用', false, '注册表尚未初始化。');
    return done();
  }
  const snap = readRegistrySnapshot(machine);
  const audit = snap.audit ?? [];
  const queries = queryAudit(world, machineId);
  const aliceSid = (snap.aliceSid || '').toUpperCase();
  const bobSid = (snap.bobSid || '').toUpperCase();
  const attempts = (action: string, name: string, ok: boolean, sid = aliceSid) =>
    audit.map((a, i) => ({ a, i })).filter(({ a }) =>
      a.action === action && (a.name || '').toLowerCase() === name.toLowerCase()
      && a.ok === ok && (a.principalSid || '').toUpperCase() === sid)
      .map(({ i }) => i);

  switch (mode) {
    case 'observe': {
      item('确实查询了 CurrentVersion（reg query / Get-ItemProperty）',
        ranQuery(queries, 'reg-query', 'CurrentVersion').length >= 1
        || ranQuery(queries, 'get-itemproperty', 'CurrentVersion').length >= 1,
        'reg query "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion" /v CurrentBuild');
      item('CurrentVersion ProductName 为 REG_SZ 值',
        snap.currentVersion?.ProductName?.type === 'REG_SZ');
      item('CurrentBuild 为 REG_SZ“26100”（看似数字的字符串，不是 DWORD）',
        is(snap.currentVersion?.CurrentBuild, 'REG_SZ', '26100'));
      return done();
    }
    case 'user-scope': {
      const bobMiss = queries.findIndex(a => a.action === 'reg-query' && !a.ok
        && (a.principalSid || '').toUpperCase() === bobSid
        && (a.detail || '').toLowerCase().includes('theme'));
      item('bob 在写入 Green 前查询 Theme 未找到（已观察隔离）',
        bobMiss >= 0,
        '以 bob 身份，写入前：reg query "HKCU\\Software\\WinLab\\Registry" /v Theme');
      item('alice 的 HKCU 与 HKU\\<SID> 为同一配置单元（已按真实 SID 查询）',
        !!aliceSid && queries.some(a => a.action === 'reg-query' && a.ok
          && (a.detail || '').toUpperCase().includes('HKU\\' + aliceSid)),
        'reg query "HKU\\<alice SID>\\Software\\WinLab\\Registry" /v Theme');
      item('alice HKCU Theme 为 REG_SZ Blue', is(snap.alice?.Theme, 'REG_SZ', 'Blue'),
        '以 alice 身份：reg add "HKCU\\Software\\WinLab\\Registry" /v Theme /t REG_SZ /d Blue /f');
      item('bob HKCU Theme 为 REG_SZ Green（独立配置单元）', is(snap.bob?.Theme, 'REG_SZ', 'Green'),
        '以 bob 身份：reg add "HKCU\\Software\\WinLab\\Registry" /v Theme /t REG_SZ /d Green /f');
      return done();
    }
    case 'types': {
      item('RetryCount 为 REG_DWORD 10', is(snap.alice?.RetryCount, 'REG_DWORD', 10));
      item('LogPath 为 REG_EXPAND_SZ 且保留原始 %TEMP%',
        is(snap.alice?.LogPath, 'REG_EXPAND_SZ', '%TEMP%\\WinLab.log'));
      item('Servers 为 REG_MULTI_SZ server01/server02',
        is(snap.alice?.Servers, 'REG_MULTI_SZ', ['server01', 'server02']));
      item('Marker 为 REG_BINARY 41 42', is(snap.alice?.Marker, 'REG_BINARY', [0x41, 0x42]));
      item('LogPath 已按原始与展开两种方式读取（展开取决于读取 API）',
        ranQuery(queries, 'registry-getvalue', 'LogPath', 'raw').length >= 1
        && ranQuery(queries, 'registry-getvalue', 'LogPath', 'expanded').length >= 1,
        '$key.GetValue(\'LogPath\', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); $key.GetValue(\'LogPath\')');
      return done();
    }
    case 'enumerate': {
      const seq = (name: string) => {
        const set = attempts('setValue', name, true);
        const del = attempts('deleteValue', name, true);
        return set.length >= 1 && del.some(d => d > set[0]);
      };
      item('Enabled 先创建后删除（审计顺序，不只是不存在）',
        seq('Enabled'),
        'reg add ...\\Client /v Enabled /t REG_DWORD /d 1 /f，然后 reg delete ... /v Enabled /f');
      item('Mode 先创建后删除（审计顺序，不只是不存在）',
        seq('Mode'),
        'reg add ... /v Mode /t REG_SZ /d Test /f，然后 reg delete ... /v Mode /f');
      item('已运行递归枚举与精确搜索',
        queries.some(a => a.action === 'reg-query' && a.ok
          && (a.detail || '').includes('/s') && !(a.detail || '').includes('/f'))
        && queries.some(a => a.action === 'reg-query' && a.ok
          && (a.detail || '').toLowerCase().includes('/f enabled')),
        'reg query "HKCU\\Software\\WinLab\\Registry" /s and /s /f Enabled /e');
      item('删除其值后 Client 子项仍存在', !!snap.aliceClientExists);
      item('Enabled 与 Mode 值已消失，父项完好',
        !snap.aliceClient?.Enabled && !snap.alice?.Mode);
      return done();
    }
    case 'key-acl': {
      item('Policy 最终为 Changed（授权写入生效，撤销后写入未生效）',
        is(snap.machineKey?.Policy, 'REG_SZ', 'Changed'));
      const denied = attempts('setValue', 'Policy', false);
      const granted = attempts('setValue', 'Policy', true);
      item('alice 在授权前与撤销后被拒绝，期间被允许',
        denied.length >= 2 && granted.length >= 1
        && denied[0] < granted[0] && granted[0] < denied[denied.length - 1],
        '先拒绝，在 regedit 权限中授予 SetValue，写入，撤销，再次拒绝。');
      item('alice 仅凭 SetValue 不能创建子项',
        attempts('createKey', 'Sub', false).length >= 1);
      const aces = snap.acl?.aces ?? [];
      item('该项上不再有 alice 的显式 ACE',
        !aces.some(a => !a.inherited && a.sid.toUpperCase() === aliceSid));
      item('已用 Get-Acl 查看项安全描述符',
        ranQuery(queries, 'get-acl', 'WinLab\\Registry').length >= 1,
        "Get-Acl 'HKLM:\\SOFTWARE\\WinLab\\Registry'");
      return done();
    }
    case 'wow64': {
      item('64 位视图 Architecture 为 Native64', is(snap.viewDemo64?.Architecture, 'REG_SZ', 'Native64'));
      item('32 位视图 Architecture 为 Compat32', is(snap.viewDemo32?.Architecture, 'REG_SZ', 'Compat32'));
      return done();
    }
    case 'service-config': {
      item('已通过两种界面比较（sc qc + reg query EventLog）',
        ranQuery(queries, 'sc-qc', 'EventLog').length >= 1
        && ranQuery(queries, 'reg-query', 'Services\\EventLog').length >= 1,
        'sc.exe qc EventLog; reg query "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog"');
      item('EventLog ImagePath 为 REG_EXPAND_SZ svchost 路径',
        snap.eventLog?.ImagePath?.type === 'REG_EXPAND_SZ'
        && String(snap.eventLog.ImagePath.data).includes('svchost.exe'));
      item('EventLog Start 为 REG_DWORD 2（自动）', is(snap.eventLog?.Start, 'REG_DWORD', 2));
      item('EventLog ObjectName 为 NT AUTHORITY\\LocalService',
        is(snap.eventLog?.ObjectName, 'REG_SZ', 'NT AUTHORITY\\LocalService'));
      return done();
    }
    case 'startup': {
      item('已查询 HKCU 与两个 HKLM 视图的 Run 项，样本只读查询',
        queries.some(a => a.action === 'reg-query'
          && /HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run/i.test(a.detail || ''))
        && queries.some(a => a.action === 'reg-query'
          && /HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run/i.test(a.detail || '')
          && (a.detail || '').includes('/reg:64'))
        && queries.some(a => a.action === 'reg-query'
          && /HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run/i.test(a.detail || '')
          && (a.detail || '').includes('/reg:32'))
        && ranQuery(queries, 'reg-query', 'StartupExample').length >= 1,
        '查询 HKCU Run、HKLM Run /reg:64 与 /reg:32，以及 StartupExample 样本。');
      const answers = fsFileText(fsState(world, machineId),
        'C:\\Users\\labadmin\\lab08-answers.txt');
      item('已记录证据边界判断（配置存在 != 已执行）',
        containsAll(answerLine(answers, 'T8'), ['ReportViewer'])
        && /not|no|未|不/.test((answerLine(answers, 'T8') || '').toLowerCase()),
        '向 C:\\Users\\labadmin\\lab08-answers.txt 写 T8 行，说明 ReportViewer 配置能证明什么、不能证明什么。');
      item('StartupExample ReportViewer 值完好（仅配置，未执行）',
        is(snap.startupExample?.ReportViewer, 'REG_SZ', '"C:\\Program Files\\WinLab\\viewer.exe" --report'));
      item('未向真实 Run 项写入 ReportViewer', !snap.run64?.ReportViewer);
      return done();
    }
    case 'review': {
      item('InventoryVersion 因视图不同（64 位 vs 32 位）',
        is(snap.inventory64?.InventoryVersion, 'REG_SZ', '64-bit')
        && is(snap.inventory32?.InventoryVersion, 'REG_SZ', '32-bit'));
      item('Inventory Count 为 REG_DWORD 7，LogPath 保留原始 %TEMP%',
        is(snap.inventory64?.Count, 'REG_DWORD', 7)
        && is(snap.inventory64?.LogPath, 'REG_EXPAND_SZ', '%TEMP%\\inventory.log'));
      item('每用户 Inventory 所有者分别为 alice 与 bob',
        is(snap.aliceInventory?.Owner, 'REG_SZ', 'alice')
        && is(snap.bobInventory?.Owner, 'REG_SZ', 'bob'));
      item('被拒绝的机器范围 Inventory 写入已记入审计',
        attempts('setValue', 'Count', false).length >= 1);
      item('导入将 Theme 恢复为 Blue 且 Extra 保留（合并，不是回滚）',
        is(snap.alice?.Theme, 'REG_SZ', 'Blue') && !!snap.alice?.Extra);
      const fs = fsState(world, machineId);
      const backup = ['alice', 'bob', 'labadmin']
        .map(u => fsFileText(fs, `C:\\Users\\${u}\\AppData\\Local\\Temp\\WinLabRegistry\\backup.reg`))
        .find(t => t != null) ?? null;
      item('backup.reg 存在且含导出的 Theme=Blue',
        !!backup && /"Theme"="Blue"/.test(backup),
        'reg export "HKCU\\Software\\WinLab\\Registry" "%TEMP%\\WinLabRegistry\\backup.reg" /y');
      const exported = queries.findIndex(a => a.action === 'reg-export'
        && (a.detail || '').toLowerCase().includes('backup.reg'));
      const orange = queries.findIndex((a, i) => i > exported && a.action === 'reg-add'
        && /theme=orange/i.test(a.detail || ''));
      const extra = queries.findIndex((a, i) => i > exported && a.action === 'reg-add'
        && /extra=/i.test(a.detail || ''));
      const imported = queries.findIndex((a, i) => i > Math.max(orange, extra)
        && a.action === 'reg-import' && (a.detail || '').toLowerCase().includes('backup.reg'));
      item('已经历导出 -> Theme 改 Orange + 添加 Extra -> 导入顺序',
        exported >= 0 && orange > exported && extra > exported && imported > orange,
        '先导出，然后 Theme=Orange 与 Extra，再 reg import backup.reg。');
      return done();
    }
  }
};
