import type { MachineKernel } from '../../machine/MachineKernel';
import { RegistryNamespace, HIVE_NAMES, MACHINE_HIVE_NAMES, type RegistryState, type ResolvedRegistryPath } from './RegistryNamespace';
import { RegistryProviders, type RegistryProvider } from './RegistryProvider';
import { RegistryHandleTable } from './RegistryHandleTable';
import { emptyRegistryState } from './RegistryState';
import { defaultDescriptor, effectiveDescriptor, grantAccess, rightsMask, RIGHTS,
  SYSTEM, SYSTEM_SID, type RegistrySubject, type SecurityDescriptor, type RegistryRight } from './RegistryAccess';
import { validateValue, type RegistryValue } from './RegistryValue';

export type RegistryCaller = { subject: RegistrySubject; userSid: string | null; view?: number };
export interface RegistryValueRecord { name: string; type: RegistryValue['type']; data: RegistryValue['data'] }
const system = (userSid: string | null = null): RegistryCaller => ({ subject: SYSTEM, userSid });
/** SAM and SECURITY are writable only through their dedicated domain services. */
const RESTRICTED_WRITE_MASK = RIGHTS.SetValue | RIGHTS.CreateSubKey | RIGHTS.CreateLink |
  RIGHTS.Delete | RIGHTS.WriteDac | RIGHTS.WriteOwner;
const clone = <T>(value: T): T => structuredClone(value);
function fail(code: string, message: string): never { throw Object.assign(new Error(message), { code }); }
function fold(s: string): string { return s.toUpperCase(); }
// Audit name for key operations is the target key leaf name; value
// operations audit the value name. The full path stays in `path`.
function keyLeafName(path: string): string {
  return path.trim().replace(/\//g, '\\').replace(/\\+$/, '').split('\\').pop() ?? '';
}

/** Machine-owned registry. Persisted facts are stored only in os.registry.
 * Every public operation receives a caller token; SYSTEM is an explicit caller
 * and must pass the same DACL checks as interactive callers. */
/** Load (migrating if needed) the machine registry state and guarantee the
 * SAM/SECURITY hive roots are SYSTEM-only from provisioning, before any
 * logon. Shared by RegistryEngine and the SAM database binding. */
export function ensureRegistryState(machine: MachineKernel): RegistryState {
  const current = machine.getExtensionState<unknown>('os.registry');
  if (current === undefined) machine.setExtensionState('os.registry', emptyRegistryState());
  else if ((current as RegistryState).version !== 3) machine.setExtensionState('os.registry', emptyRegistryState());
  const state = machine.getOrCreatePluginState('os.registry', emptyRegistryState);
  for (const name of ['sam', 'security'] as const) {
    const root = state[name].keys.find(k => k.id === '0');
    if (root && !root.security) {
      root.security = { owner: SYSTEM_SID, protected: true,
        aces: [{ sid: SYSTEM_SID, type: 'allow', rights: ['FullControl'] }] };
      machine.markPluginStateDirty();
    }
  }
  return state;
}

export class RegistryEngine {
  readonly state: RegistryState;
  readonly namespace: RegistryNamespace;
  readonly handles = new RegistryHandleTable();
  private readonly providers: RegistryProviders;
  private readonly unsubscribe: () => void;
  /** Hashes and authentication secrets are never returned by the ordinary registry API. */
  private readonly hiddenSamValues = new Set(['NTHASH', 'NTPASSWORDHISTORY']);
  constructor(private readonly machine: MachineKernel) {
    this.state = ensureRegistryState(machine);
    this.namespace = new RegistryNamespace(this.state);
    this.providers = new RegistryProviders(this.state, () => machine.markPluginStateDirty(), () => machine.clock.now().getTime());
    this.unsubscribe = machine.events.on('volatile:cleared', () => this.handles.invalidateAll());
  }
  dispose(): void { this.unsubscribe(); this.handles.invalidateAll(); }
  private reference(path: string, caller: RegistryCaller): ResolvedRegistryPath {
    return this.namespace.resolve(path, caller.userSid, caller.view);
  }
  resolve(path: string, caller: RegistryCaller) {
    const ref = this.reference(path, caller);
    const machineHives = ['system', 'software', 'sam', 'security', 'machine-root', 'machine-unknown'];
    return { store: machineHives.includes(ref.hive) ? 'machine' : ref.hive === 'users-root' ? 'users-root' : 'user',
      sid: ref.sid, path: [...(ref.top ? [ref.top] : []), ...ref.parts].join('\\'),
      hive: ref.alias, ...(ref.classes ? { classes: true } : {}) };
  }
  /** SAM/SECURITY containers are managed only by their providers (SAMR/LSA);
   * ordinary registry writes must not bypass account or secret rules. */
  private rejectRestrictedWrite(ref: ResolvedRegistryPath): void {
    if (ref.hive === 'sam' || ref.hive === 'security')
      fail('AccessDenied', 'Access is denied.');
  }
  private provider(ref: ResolvedRegistryPath, create = false): RegistryProvider | undefined {
    if (ref.hive === 'users-root' || ref.hive === 'machine-root' || ref.hive === 'machine-unknown')
      return undefined;
    return this.providers.get(ref.hive, create);
  }
  private descriptor(provider: RegistryProvider, id: string, sid: string | null): SecurityDescriptor {
    const chain: SecurityDescriptor[] = [];
    let current = provider.hive.read(id);
    const keys = [current];
    while (current.parentId !== null) { current = provider.hive.read(current.parentId); keys.unshift(current); }
    let owner = sid || defaultDescriptor().owner;
    for (const key of keys) {
      if (key.security) { owner = key.security.owner; chain.push(key.security); }
      else if (key.parentId === null) {
        const initial = defaultDescriptor(sid || undefined);
        owner = initial.owner;
        chain.push(initial);
      } else chain.push({ owner, protected: false, aces: [] });
    }
    return effectiveDescriptor(chain);
  }
  private grant(provider: RegistryProvider, id: string, caller: RegistryCaller, mask: number): number {
    return grantAccess(this.descriptor(provider, id, provider.name.startsWith('user:') ? provider.name.slice(5) : null),
      caller.subject, mask);
  }
  private audit(action: string, path: string, name: string, ok: boolean, caller: RegistryCaller): void {
    this.state.audit.push({ action, path, name, ok, principalSid: caller.subject.principalSid, at: Date.now() });
    if (this.state.audit.length > 400) this.state.audit.splice(0, this.state.audit.length - 400);
    this.machine.markPluginStateDirty();
  }
  private perform<T>(action: string, path: string, name: string, caller: RegistryCaller, fn: () => T): T {
    try { const result = fn(); this.audit(action, path, name, true, caller); return result; }
    catch (e) { if ((e as {code?: string}).code === 'AccessDenied') this.audit(action, path, name, false, caller); throw e; }
  }
  open(path: string, requested: number, caller: RegistryCaller): number {
    const ref = this.reference(path, caller);
    if ((ref.hive === 'sam' || ref.hive === 'security') && (requested & RESTRICTED_WRITE_MASK)) {
      this.audit('open', path, keyLeafName(path), false, caller);
      fail('AccessDenied', 'Access is denied.');
    }
    if (ref.classes || ref.hive === 'users-root' || ref.hive === 'machine-root') fail('NotSupported', 'Virtual merged root cannot be opened as a physical key.');
    const provider = this.provider(ref);
    const id = provider?.locate(ref.parts);
    if (!provider || id === undefined) fail('KeyNotFound', 'Registry key not found.');
    return this.handles.open(provider.name, id, this.grant(provider, id, caller, requested), path, caller.subject.principalSid);
  }
  close(handle: number): void { this.handles.close(handle); }
  private handle(handle: number, rights: number): { provider: RegistryProvider; id: string } {
    const entry = this.handles.require(handle, rights);
    const provider = this.providers.get(entry.hive);
    if (!provider) fail('InvalidHandle', 'Registry hive was unloaded.');
    try { provider.hive.read(entry.keyId); }
    catch { fail('InvalidHandle', 'Registry key was deleted.'); }
    return { provider, id: entry.keyId };
  }
  queryHandle(handle: number, name = ''): RegistryValueRecord | null {
    const { provider, id } = this.handle(handle, RIGHTS.QueryValues);
    const key = provider.hive.read(id);
    const found = key.values.find(v => fold(v.name) === fold(name));
    return found && !this.hiddenValue(provider.name, found.name) ? { name: found.name, ...clone(found.value) } : null;
  }
  /** Even a forged or previously granted handle cannot bypass provider ownership. */
  private guardHandleWrite(handle: number, action: string, name: string): void {
    const entry = this.handles.require(handle, 0);
    if (entry.hive === 'sam' || entry.hive === 'security') {
      this.audit(action, entry.path, name, false, {
        subject: { principalSid: entry.principalSid, tokenSids: [entry.principalSid] }, userSid: null
      });
      fail('AccessDenied', 'Access is denied.');
    }
  }
  private hiddenValue(hive: string, name: string): boolean {
    // SECURITY private LSA material is readable only by LsaProvider, never
    // through ordinary RegistryEngine query/handle/value enumeration APIs.
    if (hive === 'security') return true;
    return hive === 'sam' && this.hiddenSamValues.has(fold(name));
  }
  setHandle(handle: number, name: string, value: RegistryValue): void {
    this.guardHandleWrite(handle, 'setValue', name);
    const checked = validateValue(value);
    const { provider, id } = this.handle(handle, RIGHTS.SetValue);
    provider.hive.set(id, name, checked);
  }
  deleteValueHandle(handle: number, name: string): boolean {
    this.guardHandleWrite(handle, 'deleteValue', name);
    const { provider, id } = this.handle(handle, RIGHTS.SetValue);
    return provider.hive.deleteValue(id, name);
  }
  enumerateHandle(handle: number): string[] {
    const { provider, id } = this.handle(handle, RIGHTS.EnumerateSubKeys);
    return provider.hive.children(id).map(k => k.name).sort((a,b) => a.localeCompare(b));
  }
  private withHandle<T>(path: string, rights: number, caller: RegistryCaller, fn: (handle: number) => T): T {
    const handle = this.open(path, rights, caller);
    try { return fn(handle); } finally { this.close(handle); }
  }
  keyExists(path: string, caller: RegistryCaller): boolean {
    const ref = this.reference(path, caller);
    if (ref.hive === 'users-root' || ref.hive === 'machine-root') return true;
    if (ref.hive === 'machine-unknown') return false;
    if (ref.classes) return this.findClass(ref) !== undefined;
    const provider = this.provider(ref);
    return !!provider && provider.locate(ref.parts) !== undefined;
  }
  private findClass(ref: ResolvedRegistryPath): {provider: RegistryProvider; id: string} | undefined {
    if (ref.sid) {
      const userProvider = this.providers.get('user:' + fold(ref.sid));
      const id = userProvider?.locate(['Software', ...ref.parts]);
      if (userProvider && id !== undefined) return { provider: userProvider, id };
    }
    const provider = this.providers.get('software')!;
    const id = provider.locate(ref.parts);
    return id === undefined ? undefined : { provider, id };
  }
  createKey(path: string, caller: RegistryCaller): {ok: true; path: string} {
    return this.perform('createKey', path, keyLeafName(path), caller, () => {
      const ref = this.reference(path, caller);
      if (ref.classes || ref.hive === 'users-root') fail('NotSupported', 'Cannot create this virtual registry root.');
      if (ref.hive === 'machine-root') return { ok: true as const, path };
      if (ref.hive === 'machine-unknown')
        fail('NotSupported', 'Cannot create a new top-level key under HKEY_LOCAL_MACHINE.');
      this.rejectRestrictedWrite(ref);
      const provider = this.provider(ref, true)!;
      provider.createPath(ref.parts, parent => this.grant(provider, parent, caller, RIGHTS.CreateSubKey));
      return { ok: true as const, path };
    });
  }
  setValue(path: string, name: string, type: RegistryValue['type'], data: RegistryValue['data'], caller: RegistryCaller): RegistryValueRecord & {ok: true; path: string} {
    const value = validateValue({ type, data } as RegistryValue);
    return this.perform('setValue', path, name, caller, () => {
      const ref = this.reference(path, caller);
      if (ref.classes || ref.hive === 'users-root' || ref.hive === 'machine-root')
        fail('NotSupported', 'Cannot write through a virtual registry root.');
      if (ref.hive === 'machine-unknown')
        fail('NotSupported', 'Cannot create a new top-level key under HKEY_LOCAL_MACHINE.');
      this.rejectRestrictedWrite(ref);
      let provider = this.provider(ref);
      let id = provider?.locate(ref.parts);
      if (!provider || id === undefined) {
        this.createKey(path, caller);
        provider = this.provider(ref)!;
        id = provider.locate(ref.parts)!;
      }
      const handle = this.open(path, RIGHTS.SetValue, caller);
      try { this.setHandle(handle, name, value); } finally { this.close(handle); }
      return { ok: true as const, path, name, type: value.type, data: clone(value.data) };
    });
  }
  getValue(path: string, name: string = '', caller: RegistryCaller): RegistryValueRecord | null {
    const ref = this.reference(path, caller);
    if (ref.classes) {
      const target = this.findClass(ref);
      if (!target) return null;
      this.grant(target.provider, target.id, caller, RIGHTS.QueryValues);
      const values = target.provider.hive.read(target.id).values;
      const record = values.find(v => fold(v.name) === fold(name));
      if (record) return { name: record.name, ...clone(record.value) };
        if (target.provider.name !== 'software') {
        const machine = this.providers.get('software')!;
        const keyId = machine.locate(ref.parts);
        if (keyId !== undefined) {
          this.grant(machine, keyId, caller, RIGHTS.QueryValues);
          const fallback = machine.hive.read(keyId).values.find(v => fold(v.name) === fold(name));
          if (fallback) return {name: fallback.name, ...clone(fallback.value)};
        }
      }
      return null;
    }
    if (ref.hive === 'machine-root') return null;
    if (!this.keyExists(path, caller)) return null;
    return this.withHandle(path, RIGHTS.QueryValues, caller, h => this.queryHandle(h, name));
  }
  listValues(path: string, caller: RegistryCaller): RegistryValueRecord[] {
    const ref = this.reference(path, caller);
    if (ref.classes) {
      const merged = new Map<string, RegistryValueRecord>();
      const machine = this.providers.get('software')!;
      const add = (provider?: RegistryProvider, parts: string[] = ref.parts) => {
        const id = provider?.locate(parts);
        if (!provider || id === undefined) return;
        this.grant(provider, id, caller, RIGHTS.QueryValues);
        for (const v of provider.hive.read(id).values) merged.set(fold(v.name), { name: v.name, ...clone(v.value) });
      };
      add(machine);
      if (ref.sid) add(this.providers.get('user:' + fold(ref.sid)), ['Software', ...ref.parts]);
      return [...merged.values()].sort((a,b) => a.name.localeCompare(b.name));
    }
    if (ref.hive === 'machine-root') return [];
    if (!this.keyExists(path, caller)) return [];
    return this.withHandle(path, RIGHTS.QueryValues, caller, h => {
      const {provider,id} = this.handle(h, RIGHTS.QueryValues);
      return provider.hive.read(id).values
        .filter(v => !this.hiddenValue(provider.name, v.name))
        .map(v => ({ name:v.name, ...clone(v.value) }))
        .sort((a,b) => a.name.localeCompare(b.name));
    });
  }
  listSubKeys(path: string, caller: RegistryCaller): string[] {
    const ref = this.reference(path, caller);
    if (ref.hive === 'users-root') return this.namespace.userHives();
    if (ref.hive === 'machine-root') return [...MACHINE_HIVE_NAMES];
    if (ref.classes) {
      const merged = new Map<string,string>();
        for (const name of ['software', ...(ref.sid ? ['user:' + fold(ref.sid)] : [])]) {
        const provider = this.providers.get(name);
        const id = provider?.locate(name === 'software' ? ref.parts : ['Software', ...ref.parts]);
        if (!provider || id === undefined) continue;
        this.grant(provider,id,caller,RIGHTS.EnumerateSubKeys);
        for (const key of provider.hive.children(id)) merged.set(fold(key.name),key.name);
      }
      return [...merged.values()].sort((a,b)=>a.localeCompare(b));
    }
    if (!this.keyExists(path, caller)) return [];
    return this.withHandle(path, RIGHTS.EnumerateSubKeys, caller, h => this.enumerateHandle(h));
  }
  deleteValue(path: string, name: string, caller: RegistryCaller): boolean {
    return this.perform('deleteValue', path, name, caller, () => {
      this.rejectRestrictedWrite(this.reference(path, caller));
      return this.keyExists(path, caller) ? this.withHandle(path, RIGHTS.SetValue, caller, h => this.deleteValueHandle(h,name)) : false;
    });
  }
  deleteKey(path: string, recursive: boolean, caller: RegistryCaller): boolean {
    return this.perform('deleteKey', path, keyLeafName(path), caller, () => {
      const ref = this.reference(path, caller);
      if (ref.classes || ref.hive === 'users-root' || ref.hive === 'machine-root')
        fail('NotSupported','Cannot delete virtual registry roots.');
      this.rejectRestrictedWrite(ref);
      const provider = this.provider(ref), id = provider?.locate(ref.parts);
      if (!provider || id === undefined || id === '0') return false;
      // Authorize the whole subtree before deleting anything: one denied
      // subkey rejects the operation with no partial deletion.
      const subtree: string[] = [];
      const collect = (keyId: string) => {
        subtree.push(keyId);
        for (const child of provider.hive.children(keyId)) collect(child.id);
      };
      collect(id);
      if (subtree.length > 1 && !recursive) throw new Error('The registry key has subkeys.');
      for (const keyId of subtree) this.grant(provider, keyId, caller, RIGHTS.Delete);
      for (const keyId of subtree.reverse()) {
        provider.hive.deleteKey(keyId);
        this.handles.invalidateObject(provider.name, keyId);
      }
      return true;
    });
  }
  getSecurity(path: string, caller: RegistryCaller): SecurityDescriptor {
    const ref = this.reference(path, caller);
    const provider = this.provider(ref), id = provider?.locate(ref.parts);
    if (!provider || id === undefined) fail('KeyNotFound','Registry key not found.');
    this.grant(provider,id,caller,RIGHTS.ReadControl);
    return this.descriptor(provider,id,ref.sid);
  }
  setSecurity(path: string, changes: Partial<SecurityDescriptor>, caller: RegistryCaller): SecurityDescriptor {
    return this.perform('writeSecurity',path,keyLeafName(path),caller,() => {
      const ref = this.reference(path,caller);
      this.rejectRestrictedWrite(ref);
      const provider = this.provider(ref), id = provider?.locate(ref.parts);
      if (!provider || id === undefined) fail('KeyNotFound','Registry key not found.');
      this.grant(provider,id,caller,RIGHTS.WriteDac);
      const before = provider.hive.read(id).security ?? { owner: this.descriptor(provider,id,ref.sid).owner, protected:false, aces:[] };
      if (changes.owner && fold(changes.owner) !== fold(before.owner))
        this.grant(provider,id,caller,RIGHTS.WriteOwner);
      const after = clone(before);
      if (changes.owner) after.owner = changes.owner;
      if (typeof changes.protected === 'boolean') after.protected = changes.protected;
      if (changes.aces) after.aces = changes.aces.filter(ace => !ace.inherited).map(ace => ({...ace, inherited:undefined}));
      provider.hive.setSecurity(id,after);
      return this.descriptor(provider,id,ref.sid);
    });
  }
  accessAllowed(path: string, right: RegistryRight, caller: RegistryCaller): boolean {
    try {
      const ref = this.reference(path,caller);
      const provider = this.provider(ref), id = provider?.locate(ref.parts);
      if (!provider || id === undefined) return false;
      this.grant(provider,id,caller,rightsMask([right]));
      return true;
    } catch(e) {
      if ((e as {code?:string}).code === 'AccessDenied') return false;
      throw e;
    }
  }
  snapshotValue(path: string, name: string, caller: RegistryCaller): RegistryValueRecord | null {
    return this.getValue(path,name,caller);
  }
  restoreValue(path: string, name: string, record: RegistryValueRecord | null, caller: RegistryCaller): boolean {
    if (!record) return this.deleteValue(path,name,caller);
    this.setValue(path,name,record.type,record.data,caller);
    return true;
  }
  listHives(): string[] { return [...HIVE_NAMES]; }
  getAudit(): RegistryState['audit'] { return clone(this.state.audit); }
  initialize(labId?: string, users?: {aliceSid?: string|null; bobSid?: string|null}): void {
    if (!this.state.seeded) {
      const set = (p:string,n:string,t:RegistryValue['type'],d:RegistryValue['data']) => this.setValue(p,n,t,d,system());
      const reg = (p:string) => this.createKey(p,system());
      const lsa='HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa';
      set(lsa,'Authentication Packages','REG_MULTI_SZ',['msv1_0']);
      set(lsa,'Security Packages','REG_MULTI_SZ',['kerberos','msv1_0','schannel','wdigest','tspkg','pku2u']);
      set(lsa,'Notification Packages','REG_MULTI_SZ',[]);
      set(lsa,'RunAsPPL','REG_DWORD',0);
      const cv='HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion';
      const ws=this.machine.kind==='windows-workstation'||this.machine.osProfileId==='windows-11-workstation';
      set(cv,'ProductName','REG_SZ',ws?'Windows 11 Pro':'Windows Server 2025 Datacenter');
      set(cv,'EditionID','REG_SZ',ws?'Professional':'ServerDatacenterEval');
      set(cv,'CurrentBuild','REG_SZ','26100');
      set(cv,'CurrentBuildNumber','REG_SZ','26100');
      set(cv,'DisplayVersion','REG_SZ','24H2');
      set(cv,'UBR','REG_DWORD',1742);
      set(cv,'InstallationType','REG_SZ',ws?'Client':'Server');
      reg('HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run');
      reg('HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run');
      const ev='HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog';
      set(ev,'Type','REG_DWORD',0x20); set(ev,'Start','REG_DWORD',2);
      set(ev,'ImagePath','REG_EXPAND_SZ','C:\\Windows\\system32\\svchost.exe -k LocalServiceNetworkRestricted -p');
      set(ev,'ObjectName','REG_SZ','NT AUTHORITY\\LocalService');
      set(ev,'DisplayName','REG_SZ','Windows Event Log');
      // UAC policy defaults at their real Windows location; the host
      // AppInfo/UacPolicyAuthority reads this key, Group Policy writes it.
      const uac='HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System';
      set(uac,'EnableLUA','REG_DWORD',1);
      set(uac,'FilterAdministratorToken','REG_DWORD',0);
      set(uac,'ConsentPromptBehaviorAdmin','REG_DWORD',5);
      set(uac,'ConsentPromptBehaviorUser','REG_DWORD',3);
      set(uac,'PromptOnSecureDesktop','REG_DWORD',1);
      set(uac,'LocalAccountTokenFilterPolicy','REG_DWORD',0);
      set(uac,'EnableVirtualization','REG_DWORD',1);
      this.state.seeded=true;this.machine.markPluginStateDirty();
    }
    if (labId==='windows-registry' && !this.state.labSeeded && users?.aliceSid && users?.bobSid) {
      this.createKey('HKLM\\SOFTWARE\\WinLab\\Registry',system());
      const set=(p:string,n:string,t:RegistryValue['type'],d:RegistryValue['data'])=>this.setValue(p,n,t,d,system());
      const inv='HKLM\\SOFTWARE\\WinLab\\Registry\\Inventory';
      set(inv,'Name','REG_SZ','WinLab Inventory');set(inv,'Count','REG_DWORD',7);
      set(inv,'LogPath','REG_EXPAND_SZ','%TEMP%\\inventory.log');
      set(inv,'InventoryVersion','REG_SZ','64-bit');
      const inv32='HKLM\\SOFTWARE\\WOW6432Node\\WinLab\\Registry\\Inventory';
      set(inv32,'Name','REG_SZ','WinLab Inventory');set(inv32,'Count','REG_DWORD',7);
      set(inv32,'LogPath','REG_EXPAND_SZ','%TEMP%\\inventory.log');
      set(inv32,'InventoryVersion','REG_SZ','32-bit');
      set('HKLM\\SOFTWARE\\WinLab\\Registry\\StartupExample','ReportViewer','REG_SZ','"C:\\Program Files\\WinLab\\viewer.exe" --report');
      set('HKU\\'+users.aliceSid+'\\Software\\WinLab\\Registry\\Inventory','Owner','REG_SZ','alice');
      set('HKU\\'+users.bobSid+'\\Software\\WinLab\\Registry\\Inventory','Owner','REG_SZ','bob');
      this.state.labSeeded=true;this.machine.markPluginStateDirty();
    }
    if (labId==='windows-dacl' && !this.state.lab16Seeded) {
      this.setValue('HKLM\\SOFTWARE\\WinLab\\DaclDemo','Purpose','REG_SZ','DACL object-type comparison',system());
      this.state.lab16Seeded=true;this.machine.markPluginStateDirty();
    }
  }
}
