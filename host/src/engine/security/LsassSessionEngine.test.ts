import { describe, expect, it } from 'vitest';
import {
  KerberosKeyVault,
  MemoryKerberosKeyVaultStorage,
  type KerberosKeyScope
} from '../../storage/KerberosKeyVault';
import { LsassSessionEngine } from './LsassSessionEngine';

describe('LsassSessionEngine', () => {
  const labId = 'lab-lsass';
  const machineId = 'vm-dc01';
  const adminScope: KerberosKeyScope = {
    labId,
    domainId: 'dom-corp',
    principalSid: 'S-1-5-21-100-200-300-500',
    principalName: 'Administrator',
    realm: 'corp.local',
    kind: 'user'
  };

  it('creates boot SYSTEM session and registers interactive user logon sessions', () => {
    const engine = new LsassSessionEngine(() => 1_800_000_000_000);
    const session = engine.registerLogonSession({
      labId,
      machineId,
      machineName: 'DC01',
      username: 'Administrator',
      domain: 'CORP',
      principalSid: adminScope.principalSid,
      logonType: 'Interactive',
      authPackage: 'Kerberos',
      logonServer: 'DC01',
      tokenSids: ['S-1-5-32-544']
    });

    const sessions = engine.listSessions(labId, machineId);
    expect(sessions.map(s => s.logonId)).toEqual(['0x3e7', session.logonId]);
    expect(sessions[0].username).toBe('DC01$');
    expect(engine.getCurrentInteractiveSession(labId, machineId)?.logonId).toBe(session.logonId);
  });

  it('enforces SeDebugPrivilege, RunAsPPL, and Credential Guard on LSASS credential reads', async () => {
    const vault = new KerberosKeyVault(new MemoryKerberosKeyVaultStorage());
    const keyRef = await vault.createPasswordKeySet(adminScope, 'password');

    const engine = new LsassSessionEngine();
    const standardUser = engine.registerLogonSession({
      labId,
      machineId,
      machineName: 'DC01',
      username: 'alice',
      domain: 'CORP',
      principalSid: 'S-1-5-21-100-200-300-1105',
      logonType: 'Interactive',
      authPackage: 'Kerberos',
      logonServer: 'DC01',
      tokenSids: ['S-1-5-32-545']
    });
    const adminUser = engine.registerLogonSession({
      labId,
      machineId,
      machineName: 'DC01',
      username: 'Administrator',
      domain: 'CORP',
      principalSid: adminScope.principalSid,
      logonType: 'Interactive',
      authPackage: 'Kerberos',
      logonServer: 'DC01',
      tokenSids: ['S-1-5-32-544'],
      keyVaultScope: adminScope,
      keyReferenceId: keyRef.id
    });

    // Standard user lacks SeDebugPrivilege entirely
    const deniedStandard = await engine.readSessionCredentials(labId, machineId, standardUser.logonId, vault);
    expect(deniedStandard.ok).toBe(false);
    expect(deniedStandard.errorCode).toBe('PRIVILEGE_NOT_HELD');
    expect(engine.enablePrivilege(labId, machineId, standardUser.logonId, 'SeDebugPrivilege').ok).toBe(false);

    // Admin holds SeDebugPrivilege but must enable it first
    const deniedDisabled = await engine.readSessionCredentials(labId, machineId, adminUser.logonId, vault);
    expect(deniedDisabled.ok).toBe(false);
    expect(deniedDisabled.errorCode).toBe('PRIVILEGE_NOT_ENABLED');

    // Enable SeDebugPrivilege -> succeeds and returns real NT hash + AES keys from KeyVault
    expect(engine.enablePrivilege(labId, machineId, adminUser.logonId, 'SeDebugPrivilege').ok).toBe(true);
    const allowed = await engine.readSessionCredentials(labId, machineId, adminUser.logonId, vault);
    expect(allowed.ok).toBe(true);
    const adminEntry = allowed.entries?.find(e => e.logonId === adminUser.logonId);
    expect(adminEntry?.ntHash).toBe('8846f7eaee8fb117ad06bdd830b7586c');
    expect(adminEntry?.aes256).toHaveLength(64);
    expect(adminEntry?.aes128).toHaveLength(32);

    // RunAsPPL blocks LSASS memory read even with SeDebugPrivilege
    engine.setMachineProtection(labId, machineId, { runAsPpl: true });
    const blockedPpl = await engine.readSessionCredentials(labId, machineId, adminUser.logonId, vault);
    expect(blockedPpl.ok).toBe(false);
    expect(blockedPpl.errorCode).toBe('LSASS_PPL_PROTECTED');

    // Credential Guard hides hashes/keys while allowing session enumeration
    engine.setMachineProtection(labId, machineId, { runAsPpl: false, credentialGuard: true });
    const guarded = await engine.readSessionCredentials(labId, machineId, adminUser.logonId, vault);
    expect(guarded.ok).toBe(true);
    const guardedAdmin = guarded.entries?.find(e => e.logonId === adminUser.logonId);
    expect(guardedAdmin?.protectedByCredentialGuard).toBe(true);
    expect(guardedAdmin?.ntHash).toBeUndefined();
    expect(guardedAdmin?.aes256).toBeUndefined();
  });

  it('derives local SAM NT hash without storing plaintext and clears on logoff/clearLab', async () => {
    const vault = new KerberosKeyVault(new MemoryKerberosKeyVaultStorage());
    const engine = new LsassSessionEngine();
    const localAdmin = engine.registerLogonSession({
      labId,
      machineId: 'vm-ws01',
      machineName: 'WS01',
      username: 'Administrator',
      domain: 'WS01',
      principalSid: 'S-1-5-21-999-888-777-500',
      logonType: 'Interactive',
      authPackage: 'NTLM',
      logonServer: 'WS01',
      tokenSids: ['S-1-5-32-544'],
      localPassword: 'password'
    });

    engine.enablePrivilege(labId, 'vm-ws01', localAdmin.logonId, 'SeDebugPrivilege');
    const result = await engine.readSessionCredentials(labId, 'vm-ws01', localAdmin.logonId, vault);
    expect(result.ok).toBe(true);
    expect(result.entries?.find(e => e.logonId === localAdmin.logonId)?.ntHash).toBe('8846f7eaee8fb117ad06bdd830b7586c');

    expect(engine.logoffSession(labId, 'vm-ws01', '0x3e7')).toBe(false);
    expect(engine.logoffSession(labId, 'vm-ws01', localAdmin.logonId)).toBe(true);
    expect(engine.getCurrentInteractiveSession(labId, 'vm-ws01')).toBeNull();

    engine.clearLab(labId);
    expect(engine.listSessions(labId)).toEqual([]);
  });
});
