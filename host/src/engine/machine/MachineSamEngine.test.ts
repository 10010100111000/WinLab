import { GroupAttributes, TokenAccess } from '../security/TokenManager';
import { describe, expect, it } from 'vitest';
import { createDefaultLab } from '../../storage/LabRepository';
import { LabRecordSchema } from '../../storage/lab-schema';
import { SecretVault, type SecretVaultRecord, type SecretVaultStorage } from '../../storage/SecretVault';
import { LsassSessionEngine } from '../security/LsassSessionEngine';
import { DirectoryEngine } from '../directory/DirectoryEngine';
import { MachineStateEngine } from './MachineStateEngine';
import { MachineSamEngine } from './MachineSamEngine';
import { MachineKernel } from './MachineKernel';
import type { LabRecord } from '../../types';

class MemorySecretVaultStorage implements SecretVaultStorage {
  readonly records = new Map<string, SecretVaultRecord>();
  async get(id: string): Promise<SecretVaultRecord | null> { return this.records.get(id) || null; }
  async put(record: SecretVaultRecord): Promise<void> { this.records.set(record.id, structuredClone(record)); }
  async delete(id: string): Promise<void> { this.records.delete(id); }
}

class MemoryLabRepository {
  lab: LabRecord;
  constructor() {
    this.lab = createDefaultLab();
    this.lab.runtimeState.machines['server-01'].powerState = 'running';
    this.lab.runtimeState.machines['server-01'].bootState = 'ready';
    this.lab.runtimeState.machines['server-02'].powerState = 'running';
    this.lab.runtimeState.machines['server-02'].bootState = 'ready';
  }
  async getLab(labId: string): Promise<LabRecord> {
    if (labId !== this.lab.metadata.id) throw new Error('Lab not found.');
    return structuredClone(this.lab);
  }
  async mutateLab<T>(labId: string, mutate: (lab: LabRecord) => { value: T; changed: boolean }): Promise<T> {
    if (labId !== this.lab.metadata.id) throw new Error('Lab not found.');
    const draft = structuredClone(this.lab);
    const result = mutate(draft);
    if (result.changed) this.lab = LabRecordSchema.parse(draft);
    return result.value;
  }
}


// SAM authority is the machine SAM hive container; each test repository
// gets its own kernels so a fresh repository means a fresh installation.
const kernelsByRepo = new WeakMap<object, Map<string, MachineKernel>>();
function samEnv(repo: object, extra: Record<string, unknown> = {}) {
  let map = kernelsByRepo.get(repo);
  if (!map) { map = new Map(); kernelsByRepo.set(repo, map); }
  return {
    now: () => Date.now(), policy: () => ({}), ...extra,
    machine: (id: string) => {
      if (!map!.has(id)) map!.set(id, new MachineKernel({
        id, kind: 'windows-server', osProfileId: 'windows-server-2025',
        computerName: id.toUpperCase()
      }));
      return map!.get(id);
    }
  };
}

describe('MachineSamEngine — Host-authoritative Local SAM & Logon', () => {
  const labId = 'ad-lab-default';

  it('keeps a machine SID across reload and never recycles a deleted user RID', async () => {
    const repo = new MemoryLabRepository();
    const store = new MemorySecretVaultStorage();
    const create = (db: MemoryLabRepository) =>
      new MachineSamEngine(db as any, new SecretVault(store), new LsassSessionEngine(), samEnv(db));
    const machine = 'server-01';
    const sam = create(repo);
    const first = await sam.ensureDefaultSam(labId, machine);
    expect((await create(repo).getProjection(labId, machine)).machineSid).toEqual(first.machineSid);
    expect((await create(new MemoryLabRepository()).ensureDefaultSam(labId, machine)).machineSid)
      .not.toEqual(first.machineSid);
    const user = { name: 'student', password: 'Example!2026' };
    const initial = (await sam.createUser(labId, machine, user)).users.find(u => u.name === user.name)!;
    const renamed = await sam.renameUser(labId, machine, initial.sid, 'learner');
    expect(renamed.users.find(u => u.name === 'learner')?.sid).toEqual(initial.sid);
    await sam.deleteUser(labId, machine, initial.sid);
    expect(store.records.size).toBe(0);
    const next = await sam.createUser(labId, machine, user);
    expect(next.users.find(u => u.name === user.name)?.sid).not.toEqual(initial.sid);
  });

  it('persists failures, observes the reset window and blocks session creation during lockout', async () => {
    const repo = new MemoryLabRepository();
    const vault = new SecretVault(new MemorySecretVaultStorage());
    const sessions = new LsassSessionEngine();
    const machine = 'server-01';
    let now = Date.UTC(2026, 0, 1);
    const env = { now: () => now, policy: () => ({
      lockoutThreshold: 2, lockoutWindowMinutes: 1, lockoutMinutes: 5
    }) };
    const open = () => new MachineSamEngine(repo as any, vault, sessions, samEnv(repo, env));
    const sam = open();
    await sam.ensureDefaultSam(labId, machine);
    await sam.createUser(labId, machine, { name: 'student', password: 'Example!2026' });
    const attempt = (password: string) => open().authenticateLocal(labId, machine, 'student', password);
    expect(await attempt('wrong')).toMatchObject({ code: 'INVALID_CREDENTIALS' });
    now += 61_000;
    expect(await attempt('wrong')).toMatchObject({ code: 'INVALID_CREDENTIALS' });
    expect(await attempt('wrong')).toMatchObject({ code: 'ACCOUNT_LOCKED' });
    expect(await attempt('Example!2026')).toMatchObject({ code: 'ACCOUNT_LOCKED' });
    expect(sessions.listSessions(labId, machine)).toHaveLength(0);
    now += 300_000;
    expect(await attempt('Example!2026')).toMatchObject({ ok: true });
  });

  it('enforces password policy before issuing sessions and keeps history out of projections', async () => {
    const repo = new MemoryLabRepository();
    const vault = new SecretVault(new MemorySecretVaultStorage());
    const sessions = new LsassSessionEngine();
    const machine = 'server-01';
    let now = Date.UTC(2026, 0, 1);
    const sam = new MachineSamEngine(repo as any, vault, sessions, samEnv(repo, {
      now: () => now, policy: () => ({ minLength: 8, history: 2, minAgeDays: 1, maxAgeDays: 2 })
    }));
    await sam.ensureDefaultSam(labId, machine);
    await expect(sam.createUser(labId, machine, { name: 'student', password: 'Student!2026' }))
      .rejects.toMatchObject({ code: 'InvalidPassword' });
    await sam.createUser(labId, machine, { name: 'student', password: 'Example!2026', mustChange: true });
    expect(await sam.authenticateLocal(labId, machine, 'student', 'Example!2026'))
      .toMatchObject({ code: 'PASSWORD_MUST_CHANGE' });
    const view = await sam.changePassword(labId, machine, 'student', 'Example!2026', 'Another!2026');
    expect(JSON.stringify(view)).not.toMatch(/passwordHistory|credentialRef/);
    expect(view.users.find(user => user.name === 'student')).toMatchObject({
      passwordExpires: '2026-01-03T00:00:00.000Z',
      passwordChangeableDate: '2026-01-02T00:00:00.000Z'
    });
    await expect(sam.changePassword(labId, machine, 'student', 'Another!2026', 'Example!2026'))
      .rejects.toMatchObject({ code: 'AccessDenied' });
    now += 2 * 86400000;
    expect(await sam.authenticateLocal(labId, machine, 'student', 'Another!2026'))
      .toMatchObject({ code: 'PASSWORD_EXPIRED' });
    await expect(sam.changePassword(labId, machine, 'student', 'Another!2026', 'Example!2026'))
      .rejects.toMatchObject({ code: 'InvalidPassword' });
    expect(sessions.listSessions(labId, machine)).toHaveLength(0);
  });

  it('provisions default SAM, stores NT hashes in the SAM hive, and registers LSASS logon sessions', async () => {
    const repo = new MemoryLabRepository();
    const vaultStorage = new MemorySecretVaultStorage();
    const secretVault = new SecretVault(vaultStorage, globalThis.crypto, () => 1_800_000_000_000);
    const lsass = new LsassSessionEngine();
    const samEngine = new MachineSamEngine(repo as any, secretVault, lsass, samEnv(repo));

    const initial = await samEngine.ensureDefaultSam(labId, 'server-01');
    expect(initial.users.map(u => u.name)).toEqual(['Administrator', 'DefaultAccount', 'Guest', 'WDAGUtilityAccount']);
    expect(initial.groups).toHaveLength(22); // Windows Server 2025 built-in local groups
    expect(initial.groups.map(g => g.sid)).toEqual(
      expect.arrayContaining(['S-1-5-32-544', 'S-1-5-32-545', 'S-1-5-32-546', 'S-1-5-32-555', 'S-1-5-32-551', 'S-1-5-32-573'])
    );
    // Built-in Guest belongs to Guests (net user Guest shows *Guests, not *None)
    const guestUser = initial.users.find(u => u.name === 'Guest')!;
    expect(initial.groups.find(g => g.sid === 'S-1-5-32-546')!.members).toContain(guestUser.sid);

    // Create a local user with a password; verify no plaintext appears in LabRecord
    const afterCreate = await samEngine.createUser(labId, 'server-01', {
      name: 'ops',
      password: 'Example!2026',
      description: 'Local operator'
    });
    const opsUser = afterCreate.users.find(u => u.name === 'ops')!;
    expect(opsUser).toMatchObject({ name: 'ops', enabled: true, hasPassword: true });
    expect(JSON.stringify(repo.lab)).not.toContain('Example!2026');
    expect(vaultStorage.records.size).toBe(0); // NT hash lives in the SAM container, not the vault

    // Wrong password fails
    const badPw = await samEngine.authenticateLocal(labId, 'server-01', 'ops', 'WrongPass!');
    expect(badPw).toMatchObject({ ok: false, code: 'INVALID_CREDENTIALS' });

    // Correct password succeeds as standard user (non-admin) and registers LSASS session
    const userLogon = await samEngine.authenticateLocal(labId, 'server-01', 'ops', 'Example!2026');
    expect(userLogon.ok).toBe(true);
    if (!userLogon.ok) throw new Error('Expected ops logon to succeed');
    expect(userLogon.principal.isAdmin).toBe(false);
    expect(userLogon.principal.tokenSids).toContain('S-1-5-32-545');
    expect(userLogon.principal.tokenSids).not.toContain('S-1-5-32-544');
    expect(lsass.listSessions(labId, 'server-01').some(s => s.logonId === userLogon.session.logonId)).toBe(true);

    const scope = { labId, machineId: 'server-01' };
    const before = lsass.tokens.openTrusted(scope, userLogon.session.tokenId, TokenAccess.TOKEN_QUERY);
    // Existing handles preserve the logon snapshot when the SAM changes.
    await samEngine.addGroupMember(labId, 'server-01', 'Administrators', 'ops');
    expect(lsass.tokens.query(scope, before).groups.map(group => group.sid)).not.toContain('S-1-5-32-544');
    const adminLogon = await samEngine.authenticateLocal(labId, 'server-01', 'ops', 'Example!2026');
    expect(adminLogon.ok).toBe(true);
    if (!adminLogon.ok) throw new Error('Expected elevated ops logon to succeed');
    expect(adminLogon.principal.isAdmin).toBe(true);
    expect(adminLogon.principal.tokenSids).toContain('S-1-5-32-544');
    const after = lsass.tokens.openTrusted(scope, adminLogon.session.tokenId, TokenAccess.TOKEN_QUERY);
    expect(lsass.tokens.query(scope, after)).toMatchObject({
      authenticationId: adminLogon.session.logonId, userSid: opsUser.sid,
      groups: expect.arrayContaining([{ sid: 'S-1-5-32-544', attributes: GroupAttributes.SE_GROUP_USE_FOR_DENY_ONLY }])
    });
    expect(lsass.tokens.query(scope, before).groups.map(group => group.sid)).not.toContain('S-1-5-32-544');
    lsass.tokens.close(scope, before);
    lsass.tokens.close(scope, after);

    // Reopening a lab cannot restore the preset password over a saved SAM account.
    await samEngine.setUserPassword(labId, 'server-01', 'ops', 'Changed!2026');
    await samEngine.ensureDefaultSam(labId, 'server-01', { username: 'ops', password: 'Example!2026' });
    expect(await samEngine.authenticateLocal(labId, 'server-01', 'ops', 'Example!2026'))
      .toMatchObject({ ok: false, code: 'INVALID_CREDENTIALS' });
    expect(await samEngine.authenticateLocal(labId, 'server-01', 'ops', 'Changed!2026'))
      .toMatchObject({ ok: true });

    // Disabling account blocks logon
    await samEngine.setUserEnabled(labId, 'server-01', 'ops', false);
    const disabledLogon = await samEngine.authenticateLocal(labId, 'server-01', 'ops', 'Changed!2026');
    expect(disabledLogon).toMatchObject({ ok: false, code: 'ACCOUNT_DISABLED' });

    // Built-in accounts cannot be deleted; custom accounts can be deleted cleanly
    await expect(samEngine.deleteUser(labId, 'server-01', 'Administrator')).rejects.toThrow(/Built-in account/);
    const afterDelete = await samEngine.deleteUser(labId, 'server-01', 'ops');
    expect(afterDelete.users.find(u => u.name === 'ops')).toBeUndefined();
  });

  it('keeps built-in Administrator disabled on a workstation, enabled on a server', async () => {
    const repo = new MemoryLabRepository();
    // Workstation by kind alone (profile string absent/legacy) must still
    // seed the workstation SAM: Administrator disabled, 21 groups.
    repo.lab.blueprint.machines['server-01'].kind = 'windows-workstation';
    repo.lab.blueprint.machines['server-01'].osProfileId = 'legacy-profile';
    const samEngine = new MachineSamEngine(
      repo as any, new SecretVault(new MemorySecretVaultStorage(), globalThis.crypto, () => 1_800_000_000_000),
      new LsassSessionEngine(), samEnv(repo)
    );
    const workstation = await samEngine.ensureDefaultSam(labId, 'server-01', { username: 'labadmin', password: 'Password123!' });
    expect(workstation.users.find(u => u.name === 'Administrator')).toMatchObject({ enabled: false });
    expect(workstation.users.find(u => u.name === 'Guest')).toMatchObject({ enabled: false, fullName: '' });
    expect(workstation.users.find(u => u.name === 'labadmin')).toMatchObject({ enabled: true });
    expect(workstation.groups).toHaveLength(21);

    const server = await samEngine.ensureDefaultSam(labId, 'server-02');
    expect(server.users.find(u => u.name === 'Administrator')).toMatchObject({ enabled: true });
    expect(server.groups).toHaveLength(22);
  });

  it('seeds preset ordinary users enabled in Users only, after the preset admin RID', async () => {
    const repo = new MemoryLabRepository();
    repo.lab.blueprint.machines['server-01'].kind = 'windows-workstation';
    repo.lab.blueprint.machines['server-01'].osProfileId = 'windows-11-workstation';
    const samEngine = new MachineSamEngine(
      repo as any, new SecretVault(new MemorySecretVaultStorage(), globalThis.crypto, () => 1_800_000_000_000),
      new LsassSessionEngine(), samEnv(repo)
    );
    const sam = await samEngine.ensureDefaultSam(labId, 'server-01',
      { username: 'labadmin', password: 'Password123!' },
      [{ username: 'alice', password: 'WinLab2026!' }, { username: 'bob', password: 'WinLab2026!' }]);
    const rid = (name: string) => Number(sam.users.find(u => u.name === name)!.sid.split('-').pop());
    expect(rid('labadmin')).toBe(1002);
    expect(rid('alice')).toBe(1003);
    expect(rid('bob')).toBe(1004);
    const admins = sam.groups.find(g => g.sid === 'S-1-5-32-544')!;
    const users = sam.groups.find(g => g.sid === 'S-1-5-32-545')!;
    for (const name of ['alice', 'bob']) {
      const user = sam.users.find(u => u.name === name)!;
      expect(user.enabled).toBe(true);
      expect(users.members).toContain(user.sid);
      expect(admins.members).not.toContain(user.sid);
    }
  });

  it('seeds preset local groups with members, and never repairs membership edits back', async () => {
    const repo = new MemoryLabRepository();
    repo.lab.blueprint.machines['server-01'].kind = 'windows-workstation';
    repo.lab.blueprint.machines['server-01'].osProfileId = 'windows-11-workstation';
    const samEngine = new MachineSamEngine(
      repo as any, new SecretVault(new MemorySecretVaultStorage(), globalThis.crypto, () => 1_800_000_000_000),
      new LsassSessionEngine(), samEnv(repo)
    );
    const seed = () => samEngine.ensureDefaultSam(labId, 'server-01',
      { username: 'labadmin', password: 'Password123!' },
      [{ username: 'alice', password: 'WinLab2026!' }, { username: 'bob', password: 'WinLab2026!' }],
      [{ name: 'ResearchReaders', description: 'readers', members: ['bob'] },
       { name: 'ResearchEditors', description: 'editors', members: ['alice'] }]);
    const sam = await seed();
    const bob = sam.users.find(u => u.name === 'bob')!;
    const alice = sam.users.find(u => u.name === 'alice')!;
    const readers = sam.groups.find(g => g.name === 'ResearchReaders')!;
    const editors = sam.groups.find(g => g.name === 'ResearchEditors')!;
    expect(readers.members).toEqual([bob.sid]);
    expect(editors.members).toEqual([alice.sid]);
    expect(readers.sid).not.toBe(editors.sid);
    // Learner removes bob from ResearchReaders: re-seeding must not undo it.
    await samEngine.removeGroupMember(labId, 'server-01', 'ResearchReaders', 'bob');
    const again = await seed();
    expect(again.groups.find(g => g.name === 'ResearchReaders')!.members).toEqual([]);
    expect(again.groups.find(g => g.name === 'ResearchReaders')!.sid).toBe(readers.sid);
  });

  it('preset labadmin/alice/bob authenticate with the published passwords (runas path)', async () => {
    const repo = new MemoryLabRepository();
    repo.lab.blueprint.machines['server-01'].kind = 'windows-workstation';
    repo.lab.blueprint.machines['server-01'].osProfileId = 'windows-11-workstation';
    const vaultStorage = new MemorySecretVaultStorage();
    const samEngine = new MachineSamEngine(
      repo as any, new SecretVault(vaultStorage, globalThis.crypto, () => 1_800_000_000_000),
      new LsassSessionEngine(), samEnv(repo)
    );
    const seed = () => samEngine.ensureDefaultSam(labId, 'server-01',
      { username: 'labadmin', password: 'Password123!' },
      [{ username: 'alice', password: 'WinLab2026!' }, { username: 'bob', password: 'WinLab2026!' }]);
    await seed();
    for (const [name, password] of [['labadmin', 'Password123!'], ['alice', 'WinLab2026!'], ['bob', 'WinLab2026!']] as const) {
      const logon = await samEngine.authenticateLocal(labId, 'server-01', name, password);
      expect(logon.ok, `${name} logon`).toBe(true);
    }
    // Vault cleared (lab reset) while the SAM survives: NT hashes live in
    // the SAM container, so logon is unaffected and re-seeding is a no-op.
    vaultStorage.records.clear();
    expect((await samEngine.authenticateLocal(labId, 'server-01', 'alice', 'WinLab2026!')).ok).toBe(true);
    await seed();
    expect((await samEngine.authenticateLocal(labId, 'server-01', 'alice', 'WinLab2026!')).ok).toBe(true);
    expect((await samEngine.authenticateLocal(labId, 'server-01', 'labadmin', 'Password123!')).ok).toBe(true);
    // A learner-renamed account is not resurrected by re-seeding.
    await samEngine.renameUser(labId, 'server-01', 'alice', 'anna');
    await seed();
    const sam = await samEngine.getProjection(labId, 'server-01');
    expect(sam.users.find(u => u.name === 'alice')).toBeUndefined();
    expect((await samEngine.authenticateLocal(labId, 'server-01', 'anna', 'WinLab2026!')).ok).toBe(true);
  });

  it('switch user from lock screen: bob/alice fresh logon works, resume id is account-bound', async () => {
    const repo = new MemoryLabRepository();
    repo.lab.blueprint.machines['server-01'].kind = 'windows-workstation';
    repo.lab.blueprint.machines['server-01'].osProfileId = 'windows-11-workstation';
    const samEngine = new MachineSamEngine(
      repo as any, new SecretVault(new MemorySecretVaultStorage(), globalThis.crypto, () => 1_800_000_000_000),
      new LsassSessionEngine(), samEnv(repo)
    );
    await samEngine.ensureDefaultSam(labId, 'server-01',
      { username: 'labadmin', password: 'Password123!' },
      [{ username: 'alice', password: 'WinLab2026!' }, { username: 'bob', password: 'WinLab2026!' }]);
    const admin = await samEngine.authenticateLocal(labId, 'server-01', 'labadmin', 'Password123!');
    expect(admin.ok).toBe(true);
    const resumeLogonId = admin.ok ? admin.session.logonId : '';
    // Unlocking the locked labadmin session with bob's credentials is
    // rejected; switching user (fresh logon, no resume id) succeeds.
    expect((await samEngine.authenticateLocal(labId, 'server-01', 'bob', 'WinLab2026!', resumeLogonId)).ok).toBe(false);
    expect((await samEngine.authenticateLocal(labId, 'server-01', 'bob', 'WinLab2026!')).ok).toBe(true);
    expect((await samEngine.authenticateLocal(labId, 'server-01', 'alice', 'WinLab2026!')).ok).toBe(true);
    expect((await samEngine.authenticateLocal(labId, 'server-01', 'labadmin', 'Password123!')).ok).toBe(true);
  });

  it('rejects local SAM interactive logon on an active Domain Controller', async () => {
    const now = 1_800_000_000_000;
    const repo = new MemoryLabRepository();
    const secretVault = new SecretVault(new MemorySecretVaultStorage(), globalThis.crypto, () => now);
    const lsass = new LsassSessionEngine();
    const machineEngine = new MachineStateEngine(repo as any, () => now);
    const samEngine = new MachineSamEngine(repo as any, secretVault, lsass, samEnv(repo));
    const directoryEngine = new DirectoryEngine(repo as any, secretVault, () => now);

    await machineEngine.installRoles(labId, 'server-01', ['AD-Domain-Services', 'DNS']);
    const runtimeId = repo.lab.runtimeState.machineCapabilities['server-01'].runtimeId;
    const bootstrapped = await directoryEngine.execute(labId, 'server-01', runtimeId, 'forest.bootstrap', {
      domainDnsName: 'corp.local',
      netbiosName: 'CORP',
      dsrmPassword: 'DSRM-Lab-Pass!2026'
    }, 'corr-sam-dc-bootstrap');
    if (!bootstrapped.ok) throw new Error(JSON.stringify(bootstrapped));

    await machineEngine.setServiceState(labId, 'server-01', 'NTDS', 'running');
    const dc = Object.values(repo.lab.runtimeState.domainControllers)[0];
    const activated = await directoryEngine.execute(labId, 'server-01', runtimeId, 'dc.activate', {
      domainControllerId: dc.id
    }, 'corr-sam-dc-activate');
    if (!activated.ok) throw new Error(JSON.stringify(activated));

    const res = await samEngine.authenticateLocal(labId, 'server-01', 'Administrator', '');
    expect(res).toMatchObject({ ok: false, code: 'LOCAL_SAM_UNAVAILABLE_ON_DC' });
  });
});
