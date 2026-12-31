import { desktopTokenAccess } from '../security/DesktopTokenAccess';
import 'fake-indexeddb/auto';
import { describe, expect, it } from 'vitest';
import { WINDOWS_USERS_GROUPS_LAB } from '../../labs/presets/windows-users-groups';
import { LabRepository } from '../../storage/LabRepository';
import { createPluginRegistry } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';
import { UnifiedProvisioner } from '../provisioning/UnifiedProvisioner';
import { InMemoryPersistenceDriver } from './PersistenceQueue';
import type { WorldConfiguration } from './LabWorld';
import { LabServices } from './LabServices';
import { LsaProvider } from '../lsa/LsaProvider';

describe('LabServices machine-bound clients', () => {
  it('authorizes before committing an interactive session and reuses it on unlock', async () => {
    const registry = createPluginRegistry();
    registerBuiltinPlugins(registry);
    const driver = new InMemoryPersistenceDriver<WorldConfiguration>();
    const { world } = await new UnifiedProvisioner(registry).provision(WINDOWS_USERS_GROUPS_LAB, { persistenceDriver: driver });
    const repository = new LabRepository();
    const services = new LabServices(world, repository, WINDOWS_USERS_GROUPS_LAB);
    const machine = world.requireMachine('ws-01');
    const client = services.clientFor(machine);
    const credentials = { username: 'labadmin', password: 'Password123!' };
    const login = { operation: 'interactive.logon', arguments: { ...credentials, username: '.\\labadmin' } };
    const sessions = () => services.lsassSessionEngine.listSessions(world.id, machine.id)
      .filter(item => item.logonType === 'Interactive');
    const lsa = new LsaProvider(machine);
    lsa.replaceUserRights({
      SeInteractiveLogonRight: ['*S-1-5-32-544'], SeDenyInteractiveLogonRight: ['*S-1-5-11']
    });
    expect(await client.auth({ operation: 'local.authenticate', arguments: credentials })).toMatchObject({ ok: true });
    expect(await client.auth(login)).toMatchObject({ ok: false, error: { code: 'LOGON_TYPE_NOT_GRANTED' } });
    expect(sessions()).toHaveLength(0);
    lsa.replaceUserRights({ SeInteractiveLogonRight: [] });
    expect((await client.auth(login)).ok).toBe(false);
    // A guest os.security copy is not authority and must not reopen logon.
    machine.setExtensionState('os.security', { userRights: {} });
    expect((await client.auth(login)).ok).toBe(false);
    lsa.replaceUserRights({});
    const first = await client.auth(login);
    expect(first.ok).toBe(true);
    const { logonId } = first.result as { logonId: string };
    expect(await client.auth({ ...login, arguments: { ...login.arguments, resumeLogonId: logonId } }))
      .toMatchObject({ ok: true, result: { logonId } });
    await client.auth({ operation: 'local.authenticate', arguments: credentials });
    expect(sessions().map(session => session.logonId)).toEqual([logonId]);
    await repository.close();
    await world.dispose();
  });

  it('authenticates local interactive logon via real MachineSamEngine with real SID and rejects wrong password', async () => {
    const registry = createPluginRegistry();
    registerBuiltinPlugins(registry);
    const provisioner = new UnifiedProvisioner(registry);
    const driver = new InMemoryPersistenceDriver<WorldConfiguration>();
    const { world } = await provisioner.provision(WINDOWS_USERS_GROUPS_LAB, { persistenceDriver: driver });

    const repository = new LabRepository();
    const services = new LabServices(world, repository, WINDOWS_USERS_GROUPS_LAB);
    const client = services.clientFor(world.getMachine('ws-01')!);

    // Valid credential seeded from WINDOWS_USERS_GROUPS_LAB
    const okResp = await client.auth({
      operation: 'interactive.logon',
      arguments: { username: 'labadmin', password: 'Password123!' }
    });
    expect(okResp.ok).toBe(true);
    const result = okResp.result as {
      authority: string;
      logonId: string;
      principal: { sid: string; username: string };
    };
    expect(result.authority).toBe('local');
    expect(result.logonId).toBeTruthy();
    expect(result.principal.sid).toMatch(/^S-1-5-21-/);
    expect(result.principal.sid).not.toBe('S-1-5-21-0-0-0-500');
    const machine = world.requireMachine('ws-01');
    const access = desktopTokenAccess(services.lsassSessionEngine, world.id, machine, services.appInfo);
    const admin = access.interactive(result.logonId)!;
    expect(admin.currentToken).toMatchObject({ principalSid: result.principal.sid, elevationType: 'Limited' });
    // The linked full token stays host-side; only AppInfo issues it.
    expect(admin.hasLinkedToken).toBe(true);
    expect(admin.linkedToken).toBeNull();
    const begin = access.beginElevation(admin.currentToken, { appName: 'cmd.exe' });
    expect(begin).toMatchObject({ ok: true, status: 'prompt-required', prompt: 'consent' });
    const done = await access.completeElevation(
      (begin as { requestId: string }).requestId, { decision: 'approve' });
    expect(done).toMatchObject({ ok: true, status: 'approved' });
    expect((done as { uac: { currentToken: object } }).uac.currentToken)
      .toMatchObject({ elevationType: 'Full', integrityLevel: 'High', isElevated: true });
    expect(admin.currentToken).toMatchObject({ elevationType: 'Limited', integrityLevel: 'Medium' });

    await services.machineSamEngine.createUser(world.id, machine.id, { name: 'student', password: 'Blue-Clover!2026' });
    const student = await client.auth({
      operation: 'interactive.logon',
      arguments: { username: 'student', password: 'Blue-Clover!2026', tokenSids: ['S-1-5-32-544'],
        isAdmin: true, integrityLevel: 'System', privileges: [{ name: 'SeDebugPrivilege', attributes: 2 }] }
    });
    expect(student.ok).toBe(true);
    const studentToken = access.interactive((student.result as { logonId: string }).logonId)!.currentToken;
    expect(studentToken).toMatchObject({ elevationType: 'Default', integrityLevel: 'Medium' });
    expect(studentToken.tokenSids).not.toContain('S-1-5-32-544');
    expect(studentToken.privileges.some(privilege => privilege.name === 'SeDebugPrivilege')).toBe(false);
    expect(await client.security({ operation: 'lsass.privilege.enable',
      arguments: { logonId: '0x3e7', privilege: 'SeDebugPrivilege' } }))
      .toMatchObject({ ok: false, error: { code: 'SESSION_NOT_FOUND' } });

    // Wrong password must fail authentication cleanly
    const badResp = await client.auth({
      operation: 'interactive.logon',
      arguments: { username: 'labadmin', password: 'WrongPassword!' }
    });
    expect(badResp.ok).toBe(false);

    expect(services.lsassSessionEngine.listSessions(world.id, machine.id).length).toBeGreaterThan(0);
    await machine.reboot();
    expect(() => admin.currentToken.tokenId).toThrow('Invalid token handle');
    expect(() => studentToken.tokenId).toThrow('Invalid token handle');
    access.dispose();
    expect(services.lsassSessionEngine.listSessions(world.id, machine.id)).toHaveLength(0);
    const login = { operation: 'interactive.logon', arguments: { username: 'labadmin', password: 'Password123!' } };
    expect(await client.auth(login)).toMatchObject({ ok: false, error: { code: 'RuntimeNotReady' } });
    expect((await services.clientFor(machine).auth(login)).ok).toBe(true);

    await repository.close();
  });

  it('serves local machine requests and rejects direct remote targets', async () => {
    const registry = createPluginRegistry();
    registerBuiltinPlugins(registry);
    const provisioner = new UnifiedProvisioner(registry);
    const driver = new InMemoryPersistenceDriver<WorldConfiguration>();
    const { world } = await provisioner.provision(WINDOWS_USERS_GROUPS_LAB, { persistenceDriver: driver });

    const repository = new LabRepository();
    const services = new LabServices(world, repository, WINDOWS_USERS_GROUPS_LAB);
    const client = services.clientFor(world.getMachine('ws-01')!);

    // Public directory metadata call succeeds
    const dirResp = await client.directory({
      operation: 'domain.list',
      arguments: {}
    });
    expect(dirResp.ok).toBe(true);

    // Unauthenticated directory object read is properly gated (AuthenticationRequired, NOT RuntimeNotReady)
    const gatedResp = await client.directory({
      operation: 'object.search',
      arguments: { filter: '(objectClass=user)' }
    });
    expect(gatedResp.ok).toBe(false);
    expect((gatedResp.error as { code?: string }).code).toBe('AuthenticationRequired');

    // Machine projection works
    const machineResp = await client.machine({
      operation: 'machine.get-state',
      arguments: {}
    });
    expect(machineResp.ok).toBe(true);
    const remoteResp = await client.machine({
      operation: 'machine.get-state',
      target: { machineId: 'another-machine' },
      arguments: {}
    });
    expect(remoteResp).toMatchObject({ ok: false, error: { code: 'InvalidReference' } });

    // LSASS session listing works
    const secResp = await client.security({
      operation: 'lsass.sessions.list',
      arguments: {}
    });
    expect(secResp.ok).toBe(true);

    await repository.close();
  });
});
