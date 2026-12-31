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
    item('WS01 registry state is available', false, 'Machine not found.');
    return done();
  }
  if (machine.getExtensionState('os.registry') === undefined) {
    item('WS01 registry state is available', false, 'Registry has not been initialized.');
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
      item('CurrentVersion was actually queried (reg query / Get-ItemProperty)',
        ranQuery(queries, 'reg-query', 'CurrentVersion').length >= 1
        || ranQuery(queries, 'get-itemproperty', 'CurrentVersion').length >= 1,
        'reg query "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion" /v CurrentBuild');
      item('CurrentVersion ProductName is a REG_SZ value',
        snap.currentVersion?.ProductName?.type === 'REG_SZ');
      item('CurrentBuild is REG_SZ "26100" (numeric-looking string, not DWORD)',
        is(snap.currentVersion?.CurrentBuild, 'REG_SZ', '26100'));
      return done();
    }
    case 'user-scope': {
      const bobMiss = queries.findIndex(a => a.action === 'reg-query' && !a.ok
        && (a.principalSid || '').toUpperCase() === bobSid
        && (a.detail || '').toLowerCase().includes('theme'));
      item('Bob queried Theme and missed before writing Green (isolation observed)',
        bobMiss >= 0,
        'As bob, before writing: reg query "HKCU\\Software\\WinLab\\Registry" /v Theme');
      item('Alice HKCU and HKU\\<SID> are the same hive (queried by real SID)',
        !!aliceSid && queries.some(a => a.action === 'reg-query' && a.ok
          && (a.detail || '').toUpperCase().includes('HKU\\' + aliceSid)),
        'reg query "HKU\\<alice SID>\\Software\\WinLab\\Registry" /v Theme');
      item('Alice HKCU Theme is REG_SZ Blue', is(snap.alice?.Theme, 'REG_SZ', 'Blue'),
        'As alice: reg add "HKCU\\Software\\WinLab\\Registry" /v Theme /t REG_SZ /d Blue /f');
      item('Bob HKCU Theme is REG_SZ Green (separate hive)', is(snap.bob?.Theme, 'REG_SZ', 'Green'),
        'As bob: reg add "HKCU\\Software\\WinLab\\Registry" /v Theme /t REG_SZ /d Green /f');
      return done();
    }
    case 'types': {
      item('RetryCount is REG_DWORD 10', is(snap.alice?.RetryCount, 'REG_DWORD', 10));
      item('LogPath is REG_EXPAND_SZ with raw %TEMP% preserved',
        is(snap.alice?.LogPath, 'REG_EXPAND_SZ', '%TEMP%\\WinLab.log'));
      item('Servers is REG_MULTI_SZ server01/server02',
        is(snap.alice?.Servers, 'REG_MULTI_SZ', ['server01', 'server02']));
      item('Marker is REG_BINARY 41 42', is(snap.alice?.Marker, 'REG_BINARY', [0x41, 0x42]));
      item('LogPath read raw and expanded (expansion depends on the reading API)',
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
      item('Enabled was created then deleted (audit sequence, not just absent)',
        seq('Enabled'),
        'reg add ...\\Client /v Enabled /t REG_DWORD /d 1 /f, then reg delete ... /v Enabled /f');
      item('Mode was created then deleted (audit sequence, not just absent)',
        seq('Mode'),
        'reg add ... /v Mode /t REG_SZ /d Test /f, then reg delete ... /v Mode /f');
      item('Recursive enumeration and exact search were run',
        queries.some(a => a.action === 'reg-query' && a.ok
          && (a.detail || '').includes('/s') && !(a.detail || '').includes('/f'))
        && queries.some(a => a.action === 'reg-query' && a.ok
          && (a.detail || '').toLowerCase().includes('/f enabled')),
        'reg query "HKCU\\Software\\WinLab\\Registry" /s and /s /f Enabled /e');
      item('Client subkey still exists after deleting its value', !!snap.aliceClientExists);
      item('Enabled and Mode values are gone, parent key intact',
        !snap.aliceClient?.Enabled && !snap.alice?.Mode);
      return done();
    }
    case 'key-acl': {
      item('Policy ends as Changed (granted write stuck, revoked write did not)',
        is(snap.machineKey?.Policy, 'REG_SZ', 'Changed'));
      const denied = attempts('setValue', 'Policy', false);
      const granted = attempts('setValue', 'Policy', true);
      item('Alice was denied before the grant and after revocation, allowed between',
        denied.length >= 2 && granted.length >= 1
        && denied[0] < granted[0] && granted[0] < denied[denied.length - 1],
        'Deny, grant SetValue in regedit Permissions, write, revoke, deny again.');
      item('Alice could not create a subkey with only SetValue',
        attempts('createKey', 'Sub', false).length >= 1);
      const aces = snap.acl?.aces ?? [];
      item('No explicit ACE for alice remains on the key',
        !aces.some(a => !a.inherited && a.sid.toUpperCase() === aliceSid));
      item('Key security descriptor inspected with Get-Acl',
        ranQuery(queries, 'get-acl', 'WinLab\\Registry').length >= 1,
        "Get-Acl 'HKLM:\\SOFTWARE\\WinLab\\Registry'");
      return done();
    }
    case 'wow64': {
      item('64-bit view Architecture is Native64', is(snap.viewDemo64?.Architecture, 'REG_SZ', 'Native64'));
      item('32-bit view Architecture is Compat32', is(snap.viewDemo32?.Architecture, 'REG_SZ', 'Compat32'));
      return done();
    }
    case 'service-config': {
      item('Compared through both interfaces (sc qc + reg query EventLog)',
        ranQuery(queries, 'sc-qc', 'EventLog').length >= 1
        && ranQuery(queries, 'reg-query', 'Services\\EventLog').length >= 1,
        'sc.exe qc EventLog; reg query "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog"');
      item('EventLog ImagePath is REG_EXPAND_SZ svchost path',
        snap.eventLog?.ImagePath?.type === 'REG_EXPAND_SZ'
        && String(snap.eventLog.ImagePath.data).includes('svchost.exe'));
      item('EventLog Start is REG_DWORD 2 (Automatic)', is(snap.eventLog?.Start, 'REG_DWORD', 2));
      item('EventLog ObjectName is NT AUTHORITY\\LocalService',
        is(snap.eventLog?.ObjectName, 'REG_SZ', 'NT AUTHORITY\\LocalService'));
      return done();
    }
    case 'startup': {
      item('Run keys queried in HKCU and both HKLM views, sample queried read-only',
        queries.some(a => a.action === 'reg-query'
          && /HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run/i.test(a.detail || ''))
        && queries.some(a => a.action === 'reg-query'
          && /HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run/i.test(a.detail || '')
          && (a.detail || '').includes('/reg:64'))
        && queries.some(a => a.action === 'reg-query'
          && /HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run/i.test(a.detail || '')
          && (a.detail || '').includes('/reg:32'))
        && ranQuery(queries, 'reg-query', 'StartupExample').length >= 1,
        'Query HKCU Run, HKLM Run /reg:64 and /reg:32, and the StartupExample sample.');
      const answers = fsFileText(fsState(world, machineId),
        'C:\\Users\\labadmin\\lab08-answers.txt');
      item('Evidence-boundary judgment recorded (config exists != executed)',
        containsAll(answerLine(answers, 'T8'), ['ReportViewer'])
        && /not|no|未|不/.test((answerLine(answers, 'T8') || '').toLowerCase()),
        'Write a T8 line to C:\\Users\\labadmin\\lab08-answers.txt stating what the ReportViewer config does and does not prove.');
      item('StartupExample ReportViewer value is intact (config only, not executed)',
        is(snap.startupExample?.ReportViewer, 'REG_SZ', '"C:\\Program Files\\WinLab\\viewer.exe" --report'));
      item('No ReportViewer was written to the real Run key', !snap.run64?.ReportViewer);
      return done();
    }
    case 'review': {
      item('InventoryVersion differs by view (64-bit vs 32-bit)',
        is(snap.inventory64?.InventoryVersion, 'REG_SZ', '64-bit')
        && is(snap.inventory32?.InventoryVersion, 'REG_SZ', '32-bit'));
      item('Inventory Count is REG_DWORD 7, LogPath keeps raw %TEMP%',
        is(snap.inventory64?.Count, 'REG_DWORD', 7)
        && is(snap.inventory64?.LogPath, 'REG_EXPAND_SZ', '%TEMP%\\inventory.log'));
      item('Per-user Inventory owners are alice and bob respectively',
        is(snap.aliceInventory?.Owner, 'REG_SZ', 'alice')
        && is(snap.bobInventory?.Owner, 'REG_SZ', 'bob'));
      item('A denied machine-scope Inventory write is in the audit',
        attempts('setValue', 'Count', false).length >= 1);
      item('Import restored Theme to Blue and Extra survived (merge, not rollback)',
        is(snap.alice?.Theme, 'REG_SZ', 'Blue') && !!snap.alice?.Extra);
      const fs = fsState(world, machineId);
      const backup = ['alice', 'bob', 'labadmin']
        .map(u => fsFileText(fs, `C:\\Users\\${u}\\AppData\\Local\\Temp\\WinLabRegistry\\backup.reg`))
        .find(t => t != null) ?? null;
      item('backup.reg exists and contains the exported Theme=Blue',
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
      item('Export -> change Theme to Orange + add Extra -> import sequence experienced',
        exported >= 0 && orange > exported && extra > exported && imported > orange,
        'Export first, then Theme=Orange and Extra, then reg import backup.reg.');
      return done();
    }
  }
};
