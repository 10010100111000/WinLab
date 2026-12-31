import { describe, expect, it } from 'vitest';
import { MachineKernel } from '../machine/MachineKernel';
import { MachineSamEngine } from '../machine/MachineSamEngine';
import { RegistryEngine } from '../objects/registry/RegistryEngine';
import { SYSTEM } from '../objects/registry/RegistryAccess';
import { InteractiveLogonPolicy } from '../security/InteractiveLogonPolicy';
import { LsassSessionEngine } from '../security/LsassSessionEngine';
import { TokenAccess } from '../security/TokenManager';
import { createDefaultLab } from '../../storage/LabRepository';
import { LabRecordSchema } from '../../storage/lab-schema';
import { SecretVault, type SecretVaultRecord, type SecretVaultStorage } from '../../storage/SecretVault';
import type { LabRecord } from '../../types';
import { LsaProvider } from './LsaProvider';

let next = 0;
const machine = (id = 'lsa-policy-' + (++next)) => new MachineKernel({
  id, kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01'
});

describe('SECURITY account-policy and user-rights authority', () => {
  it('applies a user-rights change to new logon tokens only, never to issued tokens', () => {
    const m = machine();
    const lsa = new LsaProvider(m);
    // Same wiring LabServices uses: logon evaluation and token construction
    // read the SECURITY overrides at logon time.
    const lsass = new LsassSessionEngine(Date.now,
      new InteractiveLogonPolicy(() => lsa.userRights()),
      () => ({ rights: lsa.userRights(), enableLUA: true, filterAdministratorToken: false }));
    const scope = { labId: 'lab', machineId: m.id };
    const logon = () => lsass.registerLogonSession({
      ...scope, username: 'alice', domain: 'WS01',
      principalSid: 'S-1-5-21-1-2-3-1101',
      tokenSids: ['S-1-5-21-1-2-3-1101', 'S-1-5-32-545'],
      logonType: 'Interactive', authPackage: 'NTLM', logonServer: 'WS01',
      desktop: false, replaceExisting: false
    });
    const privileges = (tokenId: string) => lsass.tokens
      .query(scope, lsass.tokens.openTrusted(scope, tokenId, TokenAccess.TOKEN_QUERY))
      .privileges.map(privilege => privilege.name);

    const before = logon();
    // Default assignment grants SeTimeZonePrivilege to BUILTIN\Users.
    expect(privileges(before.tokenId)).toContain('SeTimeZonePrivilege');

    lsa.replaceUserRights({ SeTimeZonePrivilege: ['S-1-5-32-544'] });
    const after = logon();
    expect(privileges(after.tokenId)).not.toContain('SeTimeZonePrivilege');
    // The already-issued token is a snapshot: it keeps the privilege.
    expect(privileges(before.tokenId)).toContain('SeTimeZonePrivilege');

    // Writing the guest slice cannot reopen the right for the next logon.
    m.setExtensionState('os.security', {
      userRights: { SeTimeZonePrivilege: ['S-1-5-32-545'] }
    });
    expect(privileges(logon().tokenId)).not.toContain('SeTimeZonePrivilege');
    expect(lsa.userRights()).toEqual({ SeTimeZonePrivilege: ['S-1-5-32-544'] });
  });

  it('validates SAM password changes against the SECURITY policy in force', async () => {
    const lab = createDefaultLab();
    lab.runtimeState.machines['server-01'].powerState = 'running';
    lab.runtimeState.machines['server-01'].bootState = 'ready';
    const repository = {
      lab,
      async getLab(labId: string): Promise<LabRecord> {
        if (labId !== this.lab.metadata.id) throw new Error('Lab not found.');
        return structuredClone(this.lab);
      },
      async mutateLab<T>(labId: string, mutate: (draft: LabRecord) => { value: T; changed: boolean }): Promise<T> {
        if (labId !== this.lab.metadata.id) throw new Error('Lab not found.');
        const draft = structuredClone(this.lab);
        const result = mutate(draft);
        if (result.changed) this.lab = LabRecordSchema.parse(draft);
        return result.value;
      }
    };
    const records = new Map<string, SecretVaultRecord>();
    const storage: SecretVaultStorage = {
      get: async id => records.get(id) ?? null,
      put: async record => { records.set(record.id, structuredClone(record)); },
      delete: async id => { records.delete(id); }
    };
    const kernel = new MachineKernel({
      id: 'server-01', kind: 'windows-server',
      osProfileId: 'windows-server-2025', computerName: 'SERVER-01'
    });
    const lsa = new LsaProvider(kernel);
    const sam = new MachineSamEngine(repository as never, new SecretVault(storage),
      new LsassSessionEngine(), {
        now: () => Date.UTC(2026, 0, 1),
        policy: () => lsa.accountPolicy(),
        machine: () => kernel
      });
    const labId = lab.metadata.id;
    await sam.ensureDefaultSam(labId, 'server-01');
    await sam.createUser(labId, 'server-01', { name: 'student', password: 'Example!2026' });

    // Tighten the policy in SECURITY: the next change must obey it.
    lsa.updateAccountPolicy({ minLength: 20 });
    await expect(sam.changePassword(labId, 'server-01', 'student', 'Example!2026', 'Another!2026'))
      .rejects.toMatchObject({ code: 'InvalidPassword' });
    await sam.changePassword(labId, 'server-01', 'student', 'Example!2026', 'Longer-Password!2026x');

    // A guest os.security copy claiming minLength 0 does not loosen SAM.
    kernel.setExtensionState('os.security', { policy: { minLength: 0, complexity: false } });
    await expect(sam.changePassword(labId, 'server-01', 'student', 'Longer-Password!2026x', 'Short!26'))
      .rejects.toMatchObject({ code: 'InvalidPassword' });

    // Relaxing through the host entry takes effect on the next change.
    lsa.updateAccountPolicy({ minLength: 0 });
    await sam.changePassword(labId, 'server-01', 'student', 'Longer-Password!2026x', 'Short!26');
  });

  it('keeps the guest projection read-only and the SECURITY values registry-redacted', () => {
    const m = machine();
    const lsa = new LsaProvider(m);
    lsa.updateAccountPolicy({ minLength: 14, lockoutThreshold: 5 });
    lsa.replaceUserRights({ SeDebugPrivilege: ['S-1-5-32-544'] });

    // Mutating returned projections writes nothing back.
    const policy = lsa.accountPolicy() as { minLength: number };
    policy.minLength = 0;
    const rights = lsa.userRights();
    rights.SeDebugPrivilege.push('S-1-5-32-545');
    rights.SeBackupPrivilege = ['S-1-5-32-545'];
    expect(lsa.accountPolicy().minLength).toBe(14);
    expect(lsa.userRights()).toEqual({ SeDebugPrivilege: ['S-1-5-32-544'] });

    // Ordinary registry reads (even as SYSTEM) see no policy plaintext,
    // and ordinary writes into SECURITY are denied.
    const registry = new RegistryEngine(m);
    const system = { subject: SYSTEM, userSid: null };
    expect(registry.getValue('HKLM\\SECURITY\\WinLab\\LSA\\Policy', 'AccountPolicy', system)).toBeNull();
    expect(registry.getValue('HKLM\\SECURITY\\WinLab\\LSA\\Policy', 'UserRights', system)).toBeNull();
    expect(registry.listValues('HKLM\\SECURITY\\WinLab\\LSA\\Policy', system)).toEqual([]);
    expect(() => registry.setValue('HKLM\\SECURITY\\WinLab\\LSA\\Policy',
      'AccountPolicy', 'REG_SZ', '{"minLength":0}', system)).toThrow(/Access is denied/);
    registry.dispose();

    // Export/import preserves the SECURITY authority; a legacy guest
    // policy/userRights copy in the snapshot is discarded, not migrated.
    const snapshot = m.exportConfiguration();
    snapshot.extensions['os.security'] = {
      policy: { minLength: 99 },
      userRights: { SeDebugPrivilege: ['S-1-5-32-545'] },
      fixtureCompleted: 'windows-privileges'
    };
    const reloaded = machine(m.id);
    reloaded.loadConfiguration(snapshot);
    const restored = new LsaProvider(reloaded);
    expect(restored.accountPolicy()).toMatchObject({ minLength: 14, lockoutThreshold: 5 });
    expect(restored.userRights()).toEqual({ SeDebugPrivilege: ['S-1-5-32-544'] });
    expect(reloaded.getExtensionState('os.security'))
      .toEqual({ fixtureCompleted: 'windows-privileges' });
  });

  it('rejects malformed policy writes instead of storing them', () => {
    const lsa = new LsaProvider(machine());
    expect(() => lsa.updateAccountPolicy({ minLength: 'long' })).toThrow(TypeError);
    expect(() => lsa.updateAccountPolicy({ unknownField: 1 })).toThrow(TypeError);
    expect(() => lsa.replaceUserRights({ NotARight: ['S-1-5-32-545'] })).toThrow(TypeError);
    expect(() => lsa.replaceUserRights({ SeDebugPrivilege: [''] })).toThrow(TypeError);
    expect(lsa.accountPolicy().minLength).toBe(0);
    expect(lsa.userRights()).toEqual({});
    // Editor ranges clamp like the previous guest adapter did.
    expect(lsa.updateAccountPolicy({ minLength: 999, history: -3 }))
      .toMatchObject({ minLength: 128, history: 0 });
  });
});
