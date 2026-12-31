import { describe, expect, it } from 'vitest';
import { MachineKernel } from '../machine/MachineKernel';
import { MachineSamEngine } from '../machine/MachineSamEngine';
import { RegistryEngine } from '../objects/registry/RegistryEngine';
import { SYSTEM, RIGHTS, SYSTEM_SID, type RegistrySubject } from '../objects/registry/RegistryAccess';
import { SecretVault, type SecretVaultRecord, type SecretVaultStorage } from '../../storage/SecretVault';
import { LsassSessionEngine } from '../security/LsassSessionEngine';
import { createDefaultLab } from '../../storage/LabRepository';
import { LabRecordSchema } from '../../storage/lab-schema';
import { ntHashHex, verifyNtHash } from './SamCredentialStore';
import { SamProvider } from './SamProvider';
import type { LabRecord } from '../../types';

class MemoryVaultStorage implements SecretVaultStorage {
  readonly records = new Map<string, SecretVaultRecord>();
  async get(id: string) { return this.records.get(id) || null; }
  async put(record: SecretVaultRecord) { this.records.set(record.id, structuredClone(record)); }
  async delete(id: string) { this.records.delete(id); }
}
class MemoryRepo {
  lab: LabRecord = createDefaultLab();
  async getLab(id: string) {
    if (id !== this.lab.metadata.id) throw new Error('Lab not found.');
    return structuredClone(this.lab);
  }
  async mutateLab<T>(id: string, mutate: (lab: LabRecord) => { value: T; changed: boolean }): Promise<T> {
    if (id !== this.lab.metadata.id) throw new Error('Lab not found.');
    const draft = structuredClone(this.lab);
    const result = mutate(draft);
    if (result.changed) this.lab = LabRecordSchema.parse(draft);
    return result.value;
  }
}
const labId = 'ad-lab-default';
function setup() {
  const repo = new MemoryRepo();
  const vaultStorage = new MemoryVaultStorage();
  const vault = new SecretVault(vaultStorage);
  const kernels = new Map<string, MachineKernel>();
  const machine = (id: string) => {
    if (!kernels.has(id)) kernels.set(id, new MachineKernel({
      id, kind: 'windows-server', osProfileId: 'windows-server-2025', computerName: id.toUpperCase()
    }));
    return kernels.get(id)!;
  };
  const sam = new MachineSamEngine(repo as any, vault, new LsassSessionEngine(), {
    now: () => Date.now(), policy: () => ({}), machine
  });
  return { repo, vault, vaultStorage, machine, sam };
}

describe('M2 SAM hive authority', () => {
  it('computes real NTOWFv1 NT hashes (published vectors)', () => {
    expect(ntHashHex('password')).toBe('8846f7eaee8fb117ad06bdd830b7586c');
    expect(ntHashHex('')).toBe('31d6cfe0d16ae931b73c59d7e0c089c0');
    expect(verifyNtHash('password', '8846F7EAEE8FB117AD06BDD830B7586C')).toBe(true);
    expect(verifyNtHash('Password', '8846f7eaee8fb117ad06bdd830b7586c')).toBe(false);
  });

  it('stores accounts once: SAMR and the HKLM\\SAM view read the same container', async () => {
    const { repo, machine, sam } = setup();
    await sam.ensureDefaultSam(labId, 'server-01', { username: 'alice', password: 'WinLab2026!' });
    const registry = new RegistryEngine(machine('server-01'));
    const provider = new SamProvider(registry);
    expect(provider.listUserNames()).toContain('alice');
    expect(provider.userField('alice', 'Name')).toBe('alice');
    expect(provider.userField('alice', 'NtHash')).toBeNull();
    expect(provider.machineSid()).toBe((await sam.getProjection(labId, 'server-01')).machineSid);
    // Rename through SAMR; the registry view sees it with no sync step.
    await sam.renameUser(labId, 'server-01', 'alice', 'anna');
    expect(provider.listUserNames()).toContain('anna');
    expect(provider.listUserNames()).not.toContain('alice');
    // LabRecord holds no authoritative copy and no credential material.
    expect(JSON.stringify(repo.lab)).not.toContain('WinLab2026!');
    expect(repo.lab.runtimeState.machines['server-01'].localSam).toBeUndefined();
    registry.dispose();
  });

  it('rejects ordinary registry writes into SAM and SECURITY containers', async () => {
    const { machine, sam } = setup();
    await sam.ensureDefaultSam(labId, 'server-01', { username: 'alice', password: 'WinLab2026!' });
    const registry = new RegistryEngine(machine('server-01'));
    const sys = { subject: SYSTEM, userSid: null };
    const admin: RegistrySubject = {
      principalSid: 'S-1-5-21-1-2-3-1101',
      tokenSids: ['S-1-5-21-1-2-3-1101', 'S-1-5-32-544']
    };
    const asAdmin = { subject: admin, userSid: admin.principalSid };
    for (const caller of [sys, asAdmin]) {
      expect(() => registry.setValue('HKLM\\SAM\\Domains\\Account', 'NextRid', 'REG_DWORD', 9999, caller))
        .toThrow(/Access is denied/);
      expect(() => registry.createKey('HKLM\\SAM\\Domains\\Account\\Users\\000003E9', caller))
        .toThrow(/Access is denied/);
      expect(() => registry.deleteKey('HKLM\\SAM\\Domains', true, caller))
        .toThrow(/Access is denied/);
      expect(() => registry.setValue('HKLM\\SECURITY\\Policy', 'X', 'REG_SZ', 'y', caller))
        .toThrow(/Access is denied/);
    }
    // Account data unchanged after the rejected writes.
    expect((await sam.authenticateLocal(labId, 'server-01', 'alice', 'WinLab2026!')).ok).toBe(true);
    registry.dispose();
  });

  it('does not import obsolete LabRecord.localSam or PBKDF2 verifier records', async () => {
    const { repo, vault, machine, sam } = setup();
    const oldRef = await vault.create(labId, 'local-user-password', 'OldPassword!2026', 'server-01');
    // An unsupported pre-release snapshot must not become a second authority.
    const runtime = repo.lab.runtimeState.machines['server-01'] as unknown as { localSam?: unknown };
    runtime.localSam = { machineSid:'S-1-5-21-1-2-3',nextRid:1100,users:{
      obsolete:{id:'old',name:'obsolete',sid:'S-1-5-21-1-2-3-1100',
        enabled:true,passwordNeverExpires:true,credentialRef:oldRef}
    },groups:{} };
    expect((await sam.authenticateLocal(labId,'server-01','obsolete','OldPassword!2026')).ok).toBe(false);
    const registry = new RegistryEngine(machine('server-01'));
    expect(new SamProvider(registry).listUserNames()).not.toContain('obsolete');
    registry.dispose();
  });

  it('updates only changed SAM keys, preserving other IDs, ACLs, timestamps and open handles', async () => {
    const { machine, sam } = setup();
    await sam.ensureDefaultSam(labId, 'server-01',
      { username:'alice', password:'WinLab2026!' },
      [{ username:'bob', password:'BobPassword2026!' }]);
    const kernel = machine('server-01');
    const registry = new RegistryEngine(kernel);
    const state = registry.state.sam;
    const userKey = (username: string) => {
      const nameKey = state.keys.find(k => k.name.toLowerCase() === username.toLowerCase()
        && state.keys.some(parent => parent.id === k.parentId && parent.name === 'Names'));
      expect(nameKey).toBeDefined();
      const rid = nameKey!.values.find(v => v.name === '')!.value.data;
      return state.keys.find(k => k.name === rid && k.values.some(v => v.name === 'Name' && v.value.data === username))!;
    };
    const aliceBefore = structuredClone(userKey('alice'));
    const bobBefore = structuredClone(userKey('bob'));
    const groupBefore = structuredClone(state.keys.find(k => k.values.some(v =>
      v.name === 'Name' && v.value.data === 'OpenSSH Users'))!);
    expect(groupBefore).toBeDefined();
    const bobPath = 'HKLM\\SAM\\Domains\\Account\\Users\\' + bobBefore.name;
    const alicePath = 'HKLM\\SAM\\Domains\\Account\\Users\\' + aliceBefore.name;
    const sys = { subject:SYSTEM, userSid:null };
    const bobHandle = registry.open(bobPath, RIGHTS.QueryValues, sys);
    const aliceHandle = registry.open(alicePath, RIGHTS.QueryValues, sys);
    await sam.updateUser(labId,'server-01','alice',{ description:'Changed description' });
    const aliceAfter = userKey('alice');
    const bobAfter = userKey('bob');
    const groupAfter = state.keys.find(k => k.id === groupBefore.id)!;
    expect(aliceAfter.id).toBe(aliceBefore.id);
    expect(aliceAfter.lastWriteTime).toBeGreaterThanOrEqual(aliceBefore.lastWriteTime);
    expect(aliceAfter.values.find(v => v.name === 'Description')?.value.data).toBe('Changed description');
    expect(bobAfter).toEqual(bobBefore);
    expect(groupAfter).toEqual(groupBefore);
    expect(registry.queryHandle(bobHandle,'Name')?.data).toBe('bob');
    expect(registry.queryHandle(aliceHandle,'Description')?.data).toBe('Changed description');
    registry.close(bobHandle);
    registry.close(aliceHandle);
    registry.dispose();
  });

  it('case-only rename updates the Names index casing without replacing the key', async () => {
    const { machine, sam } = setup();
    await sam.ensureDefaultSam(labId, 'server-01', { username:'alice', password:'WinLab2026!' });
    const registry = new RegistryEngine(machine('server-01'));
    const namesKey = () => registry.state.sam.keys.find(k => k.name === 'Names')!;
    const before = registry.state.sam.keys.find(k => k.parentId === namesKey().id && k.name === 'alice')!;
    expect(before).toBeDefined();
    await sam.renameUser(labId, 'server-01', 'alice', 'Alice');
    const after = registry.state.sam.keys.find(k => k.parentId === namesKey().id
      && k.name.toLowerCase() === 'alice')!;
    expect(after.id).toBe(before.id);
    expect(after.name).toBe('Alice');
    registry.dispose();
  });

  it('rejects protected-hive writes through both public opens and pre-granted handles, auditing denials', async () => {
    const { machine, sam } = setup();
    await sam.ensureDefaultSam(labId,'server-01',{username:'alice',password:'WinLab2026!'});
    const registry = new RegistryEngine(machine('server-01'));
    const caller = {subject:SYSTEM,userSid:null};
    const p = 'HKLM\\SAM\\Domains\\Account';
    expect(() => registry.open(p,RIGHTS.SetValue,caller)).toThrow(/Access is denied/);
    const read = registry.open(p,RIGHTS.QueryValues,caller);
    expect(() => registry.setHandle(read,'NextRid',{type:'REG_DWORD',data:1})).toThrow(/Access is denied/);
    expect(() => registry.deleteValueHandle(read,'NextRid')).toThrow(/Access is denied/);
    registry.close(read);
    const id = registry.state.sam.keys.find(k => k.values.some(v => v.name === 'MachineSid'))!.id;
    const forged = registry.handles.open('sam',id,RIGHTS.SetValue,p,SYSTEM_SID);
    expect(() => registry.setHandle(forged,'NextRid',{type:'REG_DWORD',data:2})).toThrow(/Access is denied/);
    expect(() => registry.deleteValueHandle(forged,'NextRid')).toThrow(/Access is denied/);
    const security = registry.handles.open('security','0',RIGHTS.SetValue,
      'HKLM\\SECURITY',SYSTEM_SID);
    expect(() => registry.setHandle(security,'Secret',{type:'REG_SZ',data:'bad'})).toThrow(/Access is denied/);
    const denied = registry.getAudit().filter(v => !v.ok &&
      (v.action === 'open' || v.action === 'setValue' || v.action === 'deleteValue'));
    expect(denied.map(v => v.action)).toEqual(['open','setValue','deleteValue','setValue','deleteValue','setValue']);
    expect(denied.every(v => v.principalSid === SYSTEM_SID)).toBe(true);
    expect(denied.every(v => v.path.startsWith('HKLM\\SAM') || v.path === 'HKLM\\SECURITY')).toBe(true);
    expect(registry.getValue(p,'NextRid',caller)?.data).not.toBe(1);
    registry.dispose();
  });

  it('never exposes NT hashes or password history via ordinary registry reads', async () => {
    const { machine, sam } = setup();
    await sam.ensureDefaultSam(labId,'server-01',{username:'alice',password:'WinLab2026!'});
    await sam.setUserPassword(labId,'server-01','alice','AnotherWinLab2026!');
    const registry = new RegistryEngine(machine('server-01'));
    const provider = new SamProvider(registry);
    const nameRid = provider.userRidHex('alice')!;
    const path = 'HKLM\\SAM\\Domains\\Account\\Users\\' + nameRid;
    const caller = {subject:SYSTEM,userSid:null};
    // The hash exists in SAM authority but is never exposed as a registry value.
    const stored = registry.state.sam.keys.find(k => k.name === nameRid)!;
    expect(stored.values.find(v => v.name === 'NtHash')?.value.data).toEqual(
      [...ntHashHex('AnotherWinLab2026!').matchAll(/[0-9a-f]{2}/g)].map(m => parseInt(m[0],16)));

    expect(registry.getValue(path,'NtHash',caller)).toBeNull();
    expect(registry.getValue(path,'NtPasswordHistory',caller)).toBeNull();
    expect(registry.listValues(path,caller).map(v => v.name)).not.toContain('NtHash');
    expect(registry.listValues(path,caller).map(v => v.name)).not.toContain('NtPasswordHistory');
    const handle = registry.open(path,RIGHTS.QueryValues,caller);
    expect(registry.queryHandle(handle,'NtHash')).toBeNull();
    expect(registry.queryHandle(handle,'NtPasswordHistory')).toBeNull();
    expect(provider.userField('alice','NtHash')).toBeNull();
    expect(provider.userField('alice','NtPasswordHistory')).toBeNull();
    registry.dispose();
  });

  it('places machine-domain OpenSSH Users in Account Aliases, and BUILTIN groups in Builtin Aliases', async () => {
    const {machine,sam}=setup();
    const projection=await sam.ensureDefaultSam(labId,'server-01');
    const state = new RegistryEngine(machine('server-01')).state.sam;
    const find = (name:string) => state.keys.find(k => k.name === name)!;
    const open = Object.values(projection.groups).find(g => g.name === 'OpenSSH Users')!;
    const administrators = Object.values(projection.groups).find(g => g.name === 'Administrators')!;
    const openKey = state.keys.find(k => k.values.some(v => v.name==='Sid'&&v.value.data===open.sid))!;
    const adminKey = state.keys.find(k => k.values.some(v => v.name==='Sid'&&v.value.data===administrators.sid))!;
    const parent = (key:typeof openKey) => state.keys.find(k => k.id === key.parentId)!;
    const grandparent = (key:typeof openKey) => state.keys.find(k => k.id === parent(key).parentId)!;
    expect(parent(openKey).name).toBe('Aliases');
    expect(grandparent(openKey).name).toBe('Account');
    expect(parent(adminKey).name).toBe('Aliases');
    expect(grandparent(adminKey).name).toBe('Builtin');
    expect(open.sid).toMatch(new RegExp('^'+projection.machineSid.replaceAll('-','\\-')+'-'));
    expect(administrators.sid).toBe('S-1-5-32-544');
    void find;
  });

});
