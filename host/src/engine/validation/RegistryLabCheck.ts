import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import { RegistryEngine, type RegistryCaller } from '../objects/registry/RegistryEngine';
import { SYSTEM } from '../objects/registry/RegistryAccess';
import type { MachineKernel } from '../machine/MachineKernel';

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
  const aliceSid = (snap.aliceSid || '').toUpperCase();
  const attempts = (action: string, name: string, ok: boolean, sid = aliceSid) =>
    audit.map((a, i) => ({ a, i })).filter(({ a }) =>
      a.action === action && (a.name || '').toLowerCase() === name.toLowerCase()
      && a.ok === ok && (a.principalSid || '').toUpperCase() === sid)
      .map(({ i }) => i);

  switch (mode) {
    case 'observe': {
      item('CurrentVersion ProductName is a REG_SZ value',
        snap.currentVersion?.ProductName?.type === 'REG_SZ');
      item('CurrentBuild is REG_SZ "26100" (numeric-looking string, not DWORD)',
        is(snap.currentVersion?.CurrentBuild, 'REG_SZ', '26100'));
      return done();
    }
    case 'user-scope': {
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
      return done();
    }
    case 'enumerate': {
      item('Client subkey still exists after deleting its value', !!snap.aliceClientExists);
      item('Enabled value was deleted', !snap.aliceClient?.Enabled);
      item('Mode value was created and deleted, parent key intact', !snap.alice?.Mode);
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
      return done();
    }
    case 'wow64': {
      item('64-bit view Architecture is Native64', is(snap.viewDemo64?.Architecture, 'REG_SZ', 'Native64'));
      item('32-bit view Architecture is Compat32', is(snap.viewDemo32?.Architecture, 'REG_SZ', 'Compat32'));
      return done();
    }
    case 'service-config': {
      item('EventLog ImagePath is REG_EXPAND_SZ svchost path',
        snap.eventLog?.ImagePath?.type === 'REG_EXPAND_SZ'
        && String(snap.eventLog.ImagePath.data).includes('svchost.exe'));
      item('EventLog Start is REG_DWORD 2 (Automatic)', is(snap.eventLog?.Start, 'REG_DWORD', 2));
      item('EventLog ObjectName is NT AUTHORITY\\LocalService',
        is(snap.eventLog?.ObjectName, 'REG_SZ', 'NT AUTHORITY\\LocalService'));
      return done();
    }
    case 'startup': {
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
      return done();
    }
  }
};
