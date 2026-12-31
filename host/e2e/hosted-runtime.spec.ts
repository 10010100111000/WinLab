import { expect, test, type Page } from '@playwright/test';
import { exposeGuestWs } from './guest-ws';

// Single-runtime KVM: the desktop shell mounts in the same JS space as the
// host (no iframe), so desktop locators/evaluate run directly on the page.
async function getRuntimeFrame(page: Page, machineId: string): Promise<Page> {
  await expect(page.locator('.winlab-desktop-root #screen')).toBeVisible({ timeout: 60_000 });
  await expect.poll(
    () => page.evaluate(() => (window as any).WS?.runtime?.initPayload?.machineId),
    { timeout: 60_000 }
  ).toBe(machineId);
  return page;
}

async function setTestLocalPassword(frame: Page, password: string): Promise<void> {
  // Lab 01 preset: labadmin is the enabled local admin (built-in
  // Administrator stays disabled). Set each test's local password through
  // the SAM account service before testing interactive sign-in.
  await expect(frame.locator('#overlays .overlay.login')).toBeVisible();
  const result = await frame.evaluate(
    value => (window as any).WS.sam.setPassword('labadmin', value), password);
  expect(result.ok, result.error).toBe(true);
  // Registry/terminal models require an authenticated interactive token;
  // sign in through the real logon overlay with the password just set.
  const login = frame.locator('#overlays .overlay.login');
  await login.getByPlaceholder('Password', { exact: true }).fill(password);
  await login.getByTitle('Submit').click();
  await expect(login).toHaveCount(0, { timeout: 30_000 });
  await expect(frame.locator('#taskbar')).toBeVisible();
}

/**
 * HKLM\Software\Policies writes need an elevated token. Lab 01 signs in as
 * labadmin with a filtered token (the old preset's built-in Administrator
 * had none), so obtain the linked-token identity through the real UAC
 * consent prompt and hand it to the programmatic terminal sessions.
 */
async function elevateTestIdentity(frame: Page): Promise<void> {
  const pending = frame.evaluate(async () => {
    const identity = await (window as any).WS.sec.requestElevation('Registry Editor');
    (window as any).__testElevatedIdentity = identity;
    return !!identity;
  });
  const yes = frame.getByRole('button', { name: /^(Yes|是)$/ });
  await expect(yes).toBeVisible({ timeout: 30_000 });
  await yes.click();
  expect(await pending).toBe(true);
}

test.beforeEach(async ({ page }) => {
  await exposeGuestWs(page);
});


test('Hosted computer GPO preserves unspecified local security settings across apply, reload and revoke', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('.brand-name')).toHaveText('Lab 01：Windows 用户与组', { timeout: 45_000 });
  const runtime = await getRuntimeFrame(page, 'ws-01');
  await setTestLocalPassword(runtime, 'Simulated-Only-GPO-State!2026');

  const applied = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    // Resultant domain policy only survives a boot policy refresh on a
    // domain member; a standalone workstation reprocesses local policy and
    // overwrites the RSOP record. Join (membership state) like the
    // Add-Computer lifecycle tests do, then apply the resultant policy.
    ws.sys.setDomainMembership('corp.example.test');
    // User Rights Assignment is owned by the host SECURITY container;
    // seed and read it through the LSA entry, not the guest slice.
    ws.sec.replaceUserRights({
      SeDebugPrivilege: ['S-1-5-32-544'],
      SeInteractiveLogonRight: ['S-1-5-11']
    });
    ws.store.machineDomain('events').auditPolicy = { AuditLogonEvents: 3 };
    ws.registry.setValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'Managed', 'REG_DWORD', 7, { system: true });
    ws.registry.setValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'LocalOnly', 'REG_SZ', 'preserve', { system: true });
    ws.registry.setValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'Legacy', 'REG_SZ', 'remove-on-policy', { system: true });
    ws.registry.setValue('HKLM\\Software\\Policies\\TryToPwn\\ClearAll', 'First', 'REG_SZ', 'first', { system: true });
    ws.registry.setValue('HKLM\\Software\\Policies\\TryToPwn\\ClearAll', 'Second', 'REG_DWORD', 2, { system: true });
    const result = ws.gpo.applyResultantPolicy('computer', {
      targetObjectId: 'computer-object-gpo-state',
      category: 'computer',
      appliedGpos: [{
        gpoObjectId: 'gpo-user-rights-state',
        displayName: 'User Rights State Test',
        applicationOrder: 1,
        scopeObjectId: 'domain-root',
        linkOrder: 1,
        enforced: false
      }],
      ignoredGpos: [],
      resultantPolicy: [{
        key: 'Software\\Policies\\TryToPwn\\GpoState',
        valueName: 'Managed',
        type: 4,
        data: 1,
        winningGpoId: 'gpo-user-rights-state',
        winningGpoName: 'User Rights State Test',
        applicationOrder: 1
      }],
      resultantSecurityTemplate: [
        {
          section: 'Privilege Rights',
          name: 'SeInteractiveLogonRight',
          value: '*S-1-5-32-544',
          winningGpoId: 'gpo-user-rights-state',
          winningGpoName: 'User Rights State Test',
          applicationOrder: 1
        },
        {
          section: 'Event Audit',
          name: 'AuditAccountManage',
          value: '1',
          winningGpoId: 'gpo-user-rights-state',
          winningGpoName: 'User Rights State Test',
          applicationOrder: 1
        }
      ],
      deletedValues: [
        { key: 'Software\\Policies\\TryToPwn\\GpoState', valueName: 'Legacy', deleteAll: false, deletedByGpoId: 'gpo-user-rights-state', deletedByGpoName: 'User Rights State Test' },
        { key: 'Software\\Policies\\TryToPwn\\ClearAll', valueName: '*', deleteAll: true, deletedByGpoId: 'gpo-user-rights-state', deletedByGpoName: 'User Rights State Test' }
      ],
      unsupportedDirectives: []
    });
    await ws.runtime.flush();
    return {
      result,
      userRights: ws.sec.userRights(),
      auditPolicy: ws.store.machineDomain('events').auditPolicy,
      managed: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'Managed', { system: true }),
      localOnly: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'LocalOnly', { system: true }),
      legacy: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'Legacy', { system: true }),
      clearAll: ws.registry.listValues('HKLM\\Software\\Policies\\TryToPwn\\ClearAll', { system: true }),
      baseline: ws.store.machineDomain('gp').computerBaseline
    };
  });
  expect(applied.result).toMatchObject({ ok: true, changed: true });
  expect(applied.userRights).toMatchObject({
    SeDebugPrivilege: ['S-1-5-32-544'],
    SeInteractiveLogonRight: ['*S-1-5-32-544']
  });
  expect(applied.auditPolicy).toMatchObject({ AuditLogonEvents: 3, AuditAccountManage: 1 });
  expect(applied.managed).toMatchObject({ type: 'REG_DWORD', data: 1 });
  expect(applied.localOnly).toMatchObject({ type: 'REG_SZ', data: 'preserve' });
  expect(applied.legacy).toBeNull();
  expect(applied.clearAll).toEqual([]);
  expect(applied.baseline).toMatchObject({
    userRights: {
      SeDebugPrivilege: ['S-1-5-32-544'],
      SeInteractiveLogonRight: ['S-1-5-11']
    },
    auditPolicy: { AuditLogonEvents: 3 }
  });

  await page.reload();
  const restoredRuntime = await getRuntimeFrame(page, 'ws-01');
  const persisted = await restoredRuntime.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    return {
      applied: ws.store.machineDomain('gp').applied.computer?.applied,
      userRights: ws.sec.userRights(),
      auditPolicy: ws.store.machineDomain('events').auditPolicy,
      managed: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'Managed', { system: true }),
      localOnly: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'LocalOnly', { system: true }),
      legacy: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'Legacy', { system: true }),
      clearAll: ws.registry.listValues('HKLM\\Software\\Policies\\TryToPwn\\ClearAll', { system: true }),
      baseline: ws.store.machineDomain('gp').computerBaseline
    };
  });
  expect(persisted.applied).toEqual(expect.arrayContaining([
    expect.objectContaining({ id: 'gpo-user-rights-state' })
  ]));
  expect(persisted.userRights).toMatchObject({
    SeDebugPrivilege: ['S-1-5-32-544'],
    SeInteractiveLogonRight: ['*S-1-5-32-544']
  });
  expect(persisted.auditPolicy).toMatchObject({ AuditLogonEvents: 3, AuditAccountManage: 1 });
  expect(persisted.managed).toMatchObject({ type: 'REG_DWORD', data: 1 });
  expect(persisted.localOnly).toMatchObject({ type: 'REG_SZ', data: 'preserve' });
  expect(persisted.legacy).toBeNull();
  expect(persisted.clearAll).toEqual([]);
  expect(persisted.baseline).toMatchObject({
    userRights: { SeInteractiveLogonRight: ['S-1-5-11'] },
    auditPolicy: { AuditLogonEvents: 3 }
  });

  const deletionRemoved = await restoredRuntime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const result = ws.gpo.applyResultantPolicy('computer', {
      targetObjectId: 'computer-object-gpo-state',
      category: 'computer',
      appliedGpos: [{
        gpoObjectId: 'gpo-user-rights-state',
        displayName: 'User Rights State Test',
        applicationOrder: 1,
        scopeObjectId: 'domain-root',
        linkOrder: 1,
        enforced: false
      }],
      ignoredGpos: [],
      resultantPolicy: [{
        key: 'Software\\Policies\\TryToPwn\\GpoState',
        valueName: 'Managed',
        type: 4,
        data: 1,
        winningGpoId: 'gpo-user-rights-state',
        winningGpoName: 'User Rights State Test',
        applicationOrder: 1
      }],
      resultantSecurityTemplate: [
        { section: 'Privilege Rights', name: 'SeInteractiveLogonRight', value: '*S-1-5-32-544', winningGpoId: 'gpo-user-rights-state', winningGpoName: 'User Rights State Test', applicationOrder: 1 },
        { section: 'Event Audit', name: 'AuditAccountManage', value: '1', winningGpoId: 'gpo-user-rights-state', winningGpoName: 'User Rights State Test', applicationOrder: 1 }
      ],
      deletedValues: [],
      unsupportedDirectives: []
    });
    await ws.runtime.flush();
    return {
      result,
      legacy: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'Legacy', { system: true }),
      clearAll: ws.registry.listValues('HKLM\\Software\\Policies\\TryToPwn\\ClearAll', { system: true })
    };
  });
  expect(deletionRemoved.result).toMatchObject({ ok: true, changed: true });
  expect(deletionRemoved.legacy).toMatchObject({ type: 'REG_SZ', data: 'remove-on-policy' });
  expect(deletionRemoved.clearAll).toEqual(expect.arrayContaining([
    expect.objectContaining({ name: 'First', type: 'REG_SZ', data: 'first' }),
    expect.objectContaining({ name: 'Second', type: 'REG_DWORD', data: 2 })
  ]));

  const revoked = await restoredRuntime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const result = ws.gpo.applyResultantPolicy('computer', {
      targetObjectId: 'computer-object-gpo-state',
      category: 'computer',
      appliedGpos: [],
      ignoredGpos: [],
      resultantPolicy: [],
      resultantSecurityTemplate: [],
      deletedValues: [],
      unsupportedDirectives: []
    });
    await ws.runtime.flush();
    return {
      result,
      userRights: ws.sec.userRights(),
      auditPolicy: ws.store.machineDomain('events').auditPolicy,
      managed: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'Managed', { system: true }),
      localOnly: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'LocalOnly', { system: true }),
      legacy: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'Legacy', { system: true }),
      clearAll: ws.registry.listValues('HKLM\\Software\\Policies\\TryToPwn\\ClearAll', { system: true })
    };
  });
  expect(revoked.result).toMatchObject({ ok: true, changed: true });
  expect(revoked.userRights).toMatchObject({
    SeDebugPrivilege: ['S-1-5-32-544'],
    SeInteractiveLogonRight: ['S-1-5-11']
  });
  expect(revoked.auditPolicy).toMatchObject({ AuditLogonEvents: 3 });
  expect(revoked.auditPolicy).not.toHaveProperty('AuditAccountManage');
  expect(revoked.managed).toMatchObject({ type: 'REG_DWORD', data: 7 });
  expect(revoked.localOnly).toMatchObject({ type: 'REG_SZ', data: 'preserve' });
  expect(revoked.legacy).toMatchObject({ type: 'REG_SZ', data: 'remove-on-policy' });
  expect(revoked.clearAll).toEqual(expect.arrayContaining([
    expect.objectContaining({ name: 'First', type: 'REG_SZ', data: 'first' }),
    expect.objectContaining({ name: 'Second', type: 'REG_DWORD', data: 2 })
  ]));
});

test('Hosted CMD and PowerShell reg.exe share the same virtual Registry state', async ({ page }) => {
  await page.goto('/');
  const runtime = await getRuntimeFrame(page, 'ws-01');
  await setTestLocalPassword(runtime, 'Hosted-Registry-CLI!2026');
  await elevateTestIdentity(runtime);
  const result = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const identity = (window as any).__testElevatedIdentity;
    const key = 'HKLM\\Software\\Policies\\TryToPwn\\CliIntegration';
    const cmdConsole = new ws.term.TextConsole();
    const cmd = new ws.term.CmdSession({ console: cmdConsole, identity });
    await cmd.execute('reg add ' + key + ' /v Enabled /t REG_DWORD /d 1 /f');
    const cmdAdd = cmdConsole.text();
    cmdConsole.clear();
    await cmd.execute('reg query ' + key + ' /v Enabled');
    const cmdQuery = cmdConsole.text();
    const cmdAddExit = cmd.lastExit;
    cmdConsole.clear();
    await cmd.execute('reg add ' + key + '\\Invalid /v Bad /t REG_DWORD /d not-a-number /f');
    const invalidAddExit = cmd.lastExit;
    const invalidKeyCreated = ws.registry.keyExists(key + '\\Invalid', { system: true });
    cmdConsole.clear();

    const psConsole = new ws.term.TextConsole();
    const ps = new ws.ps.Session({ console: psConsole, identity });
    await ps.execute('reg query ' + key + ' /v Enabled');
    const psQuery = psConsole.text();
    const psErrors = ps.errors.map((item: any) => item.message);
    psConsole.clear();
    await ps.execute('reg add ' + key + ' /v FromPowerShell /t REG_SZ /d shared -f');
    const psAdd = psConsole.text();
    const psAddErrors = ps.errors.map((item: any) => item.message);

    const values = ws.registry.listValues(key, { system: true });
    cmdConsole.clear();
    await cmd.execute('reg delete ' + key + ' /v Enabled /f');
    const cmdDelete = cmdConsole.text();
    return {
      cmdAdd, cmdQuery, cmdAddExit, invalidAddExit, invalidKeyCreated, psQuery, psErrors, psAdd, psAddErrors,
      values, cmdDelete,
      deleted: ws.registry.getValue(key, 'Enabled', { system: true })
    };
  });
  expect(result.cmdAdd).toContain('The operation completed successfully.');
  expect(result.cmdAddExit).toBe(0);
  expect(result.invalidAddExit).toBe(1);
  expect(result.invalidKeyCreated).toBe(false);
  expect(result.cmdQuery).toContain('REG_DWORD');
  expect(result.cmdQuery).toContain('0x1');
  expect(result.psErrors).toEqual([]);
  expect(result.psQuery).toContain('0x1');
  expect(result.psAddErrors).toEqual([]);
  expect(result.psAdd).toContain('The operation completed successfully.');
  expect(result.values).toEqual(expect.arrayContaining([
    expect.objectContaining({ name: 'Enabled', type: 'REG_DWORD', data: 1 }),
    expect.objectContaining({ name: 'FromPowerShell', type: 'REG_SZ', data: 'shared' })
  ]));
  expect(result.cmdDelete).toContain('The operation completed successfully.');
  expect(result.deleted).toBeNull();
});

test('PowerShell Registry PSDrive and item-property cmdlets use the shared virtual Registry', async ({ page }) => {
  await page.goto('/');
  const runtime = await getRuntimeFrame(page, 'ws-01');
  await setTestLocalPassword(runtime, 'PowerShell-Registry!2026');
  await elevateTestIdentity(runtime);
  const result = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const console = new ws.term.TextConsole();
    const session = new ws.ps.Session({ console, identity: (window as any).__testElevatedIdentity });
    const commands = [];
    const execute = async (command: string) => {
      await session.execute(command);
      const location = session.getVar('PWD');
      commands.push({
        command, output: console.text(), errors: session.errors.map((e: any) => e.message),
        locationDrive: location && location.Drive,
        locationProvider: location && location.Provider
      });
      console.clear();
      session.errors.length = 0;
    };
    const path = 'HKLM:\\Software\\Policies\\TryToPwn\\PSProvider';
    await execute('New-Item -Path ' + path + ' -ItemType Directory -Force -Confirm:$false');
    await execute('New-ItemProperty -Path ' + path + ' -Name Enabled -Value 1 -PropertyType DWord -Force -Confirm:$false');
    await execute('Get-ItemPropertyValue -Path ' + path + ' -Name Enabled');
    await execute('Set-ItemProperty -Path ' + path + ' -Name Enabled -Value 2 -Confirm:$false');
    await execute('Get-ItemProperty -Path ' + path);
    await execute('Get-Item -Path ' + path);
    await execute('Test-Path ' + path);
    await execute('Test-Path HKLM:\\Software\\Policies\\TryToPwn\\Missing');
    await execute('Get-ChildItem HKLM:\\Software\\Policies\\TryToPwn');
    await execute('Set-Location ' + path);
    await execute('Get-Location');
    await execute('Get-ItemPropertyValue . -Name Enabled');
    await execute('Push-Location HKLM:\\Software');
    await execute('Get-Location');
    await execute('Pop-Location');
    await execute('Get-ItemPropertyValue . -Name Enabled');
    await execute('Remove-ItemProperty -Path ' + path + ' -Name Enabled -Confirm:$false');
    await execute('Get-ItemPropertyValue -Path ' + path + ' -Name Enabled');
    return {
      commands,
      finalValue: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\PSProvider', 'Enabled', { system: true }),
      keyExists: ws.registry.keyExists('HKLM\\Software\\Policies\\TryToPwn\\PSProvider', { system: true })
    };
  });
  expect(result.commands[0].errors).toEqual([]);
  expect(result.commands[1].errors).toEqual([]);
  expect(result.commands[2].errors).toEqual([]);
  expect(result.commands[2].output).toContain('1');
  expect(result.commands[3].errors).toEqual([]);
  expect(result.commands[4].errors).toEqual([]);
  expect(result.commands[4].output).toContain('2');
  expect(result.commands[5].errors).toEqual([]);
  expect(result.commands[6].errors).toEqual([]);
  expect(result.commands[6].output).toContain('True');
  expect(result.commands[7].errors).toEqual([]);
  expect(result.commands[7].output).toContain('False');
  expect(result.commands[8].errors).toEqual([]);
  expect(result.commands[8].output).toContain('PSProvider');
  expect(result.commands[9].errors).toEqual([]);
  expect(result.commands[10].errors).toEqual([]);
  expect(result.commands[10].locationDrive).toBe('HKLM');
  expect(result.commands[10].locationProvider).toContain('Registry');
  expect(result.commands[11].errors).toEqual([]);
  expect(result.commands[11].output).toContain('2');
  expect(result.commands[12].errors).toEqual([]);
  expect(result.commands[13].errors).toEqual([]);
  expect(result.commands[13].locationDrive).toBe('HKLM');
  expect(result.commands[13].locationProvider).toContain('Registry');
  expect(result.commands[14].errors).toEqual([]);
  expect(result.commands[15].errors).toEqual([]);
  expect(result.commands[15].output).toContain('2');
  expect(result.commands[16].errors).toEqual([]);
  expect(result.commands[17].errors).toHaveLength(1);
  expect(result.finalValue).toBeNull();
  expect(result.keyExists).toBe(true);
});

test('HKCU resolves the active local account SID and isolates user profiles', async ({ page }) => {
  await page.goto('/');
  const runtime = await getRuntimeFrame(page, 'ws-01');
  await setTestLocalPassword(runtime, 'HKCU-Identity-Isolation!2026');
  const result = await runtime.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    const originalUser = ws.session.user;
    const originalSid = ws.session.principalSid;
    const administrator = ws.sam.user('Administrator');
    const guest = ws.sam.user('Guest');
    // HKCU resolves from the session principal SID, not the display name.
    const switchUser = (account: any) => {
      ws.session.user = account.name;
      ws.session.principalSid = account.sid;
      ws.session.principalName = account.name;
    };
    switchUser(administrator);
    const administratorSid = ws.registry.currentUserSid();
    ws.registry.setValue('HKCU\\Software\\TryToPwn\\IdentityTest', 'Marker', 'REG_SZ', 'administrator', { system: true });
    switchUser(guest);
    const guestSid = ws.registry.currentUserSid();
    const guestBeforeWrite = ws.registry.getValue('HKCU\\Software\\TryToPwn\\IdentityTest', 'Marker', { system: true });
    ws.registry.setValue('HKCU\\Software\\TryToPwn\\IdentityTest', 'Marker', 'REG_SZ', 'guest', { system: true });
    switchUser(administrator);
    const administratorAfterSwitch = ws.registry.getValue('HKCU\\Software\\TryToPwn\\IdentityTest', 'Marker', { system: true });
    ws.session.user = originalUser;
    ws.session.principalSid = originalSid;
    return {
      administratorSid, guestSid,
      administratorExpectedSid: administrator && administrator.sid,
      guestExpectedSid: guest && guest.sid,
      guestBeforeWrite,
      administratorAfterSwitch
    };
  });
  expect(result.administratorSid).toBe(result.administratorExpectedSid);
  expect(result.guestSid).toBe(result.guestExpectedSid);
  expect(result.administratorSid).not.toBe(result.guestSid);
  expect(result.guestBeforeWrite).toBeNull();
  expect(result.administratorAfterSwitch).toMatchObject({ type: 'REG_SZ', data: 'administrator' });
});

test('Hosted user GPO records and Registry baselines are isolated by principal SID', async ({ page }) => {
  await page.goto('/');
  const runtime = await getRuntimeFrame(page, 'ws-01');
  await setTestLocalPassword(runtime, 'Per-User-GPO-State!2026');
  const result = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    // Signing in already stored a local-policy record for labadmin; assert
    // on the records this test adds, not on that pre-existing one.
    const preexistingUsers = Object.keys(ws.store.machineDomain('gp').applied.users || {});
    const sidA = 'S-1-5-21-100-200-300-1101';
    const sidB = 'S-1-5-21-100-200-300-1102';
    const policy = (sid: string, objectId: string, data: number) => ws.gpo.applyResultantPolicy('user', {
      targetObjectId: objectId,
      category: 'user',
      appliedGpos: [{ gpoObjectId: 'gpo-' + objectId, displayName: 'User Policy ' + objectId, applicationOrder: 1, scopeObjectId: 'domain-root', linkOrder: 1, enforced: false }],
      ignoredGpos: [],
      resultantPolicy: [{
        key: 'Software\\Policies\\TryToPwn\\PerUser',
        valueName: 'Marker',
        type: 4,
        data,
        winningGpoId: 'gpo-' + objectId,
        winningGpoName: 'User Policy ' + objectId,
        applicationOrder: 1
      }],
      resultantSecurityTemplate: [],
      deletedValues: [],
      unsupportedDirectives: []
    }, sid);
    const a = policy(sidA, 'user-object-a', 1);
    const b = policy(sidB, 'user-object-b', 2);
    const aValue = ws.registry.getValue('HKU\\' + sidA + '\\Software\\Policies\\TryToPwn\\PerUser', 'Marker', { system: true });
    const bValue = ws.registry.getValue('HKU\\' + sidB + '\\Software\\Policies\\TryToPwn\\PerUser', 'Marker', { system: true });
    ws.gpo.activateUserPolicy(sidA);
    const activeA = ws.store.machineDomain('gp').applied.user;
    const effectiveA = ws.gpo.effective('user', 'nonexistent');
    ws.gpo.activateUserPolicy(sidB);
    const activeB = ws.store.machineDomain('gp').applied.user;
    ws.gpo.activateUserPolicy(null);
    const noActiveUser = ws.store.machineDomain('gp').applied.user;
    ws.gpo.activateUserPolicy(sidA);
    return {
      a, b, aValue, bValue,
      activeASid: activeA && activeA.userSid,
      activeBSid: activeB && activeB.userSid,
      effectiveA,
      noActiveUser,
      storedUsers: Object.keys(ws.store.machineDomain('gp').applied.users).filter(sid => !preexistingUsers.includes(sid)).sort()
    };
  });
  expect(result.a).toMatchObject({ ok: true, changed: true, side: 'user' });
  expect(result.b).toMatchObject({ ok: true, changed: true, side: 'user' });
  expect(result.aValue).toMatchObject({ type: 'REG_DWORD', data: 1 });
  expect(result.bValue).toMatchObject({ type: 'REG_DWORD', data: 2 });
  expect(result.activeASid).toBe('S-1-5-21-100-200-300-1101');
  expect(result.activeBSid).toBe('S-1-5-21-100-200-300-1102');
  expect(result.noActiveUser).toBeNull();
  expect(result.storedUsers).toEqual([
    'S-1-5-21-100-200-300-1101',
    'S-1-5-21-100-200-300-1102'
  ]);
});

test('PowerShell Add-Computer and Remove-Computer drive the Hosted Domain lifecycle client', async ({ page }) => {
  await page.goto('/');
  const runtime = await getRuntimeFrame(page, 'ws-01');
  await setTestLocalPassword(runtime, 'PowerShell-Domain-Lifecycle!2026');
  const result = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const originalDirectory = ws.directory;
    const calls: any[] = [];
    ws.directory = {
      available: () => true,
      joinPreflight: async (args: any) => {
        calls.push(['preflight', args]);
        return { domainGuid: '00112233-4455-6677-8899-aabbccddeeff', directoryRevision: 10 };
      },
      prepareJoin: async (args: any) => {
        calls.push(['prepare', args]);
        return { computerObjectId: 'computer-object-1', directoryRevision: 11 };
      },
      enableJoinAccount: async (args: any) => {
        calls.push(['enable', args]);
        return { computerObjectId: 'computer-object-1', directoryRevision: 12 };
      },
      joinDomain: async (args: any) => {
        calls.push(['join', args]);
        return { joined: true, trustEstablished: true, computerObjectId: 'computer-object-1' };
      },
      joinStatus: async () => ({ joined: true, domainId: 'domain-1' }),
      domain: async (args: any) => {
        calls.push(['domain', args]);
        return { result: { domainGuid: '00112233-4455-6677-8899-aabbccddeeff', dnsName: 'corp.example.test' }, directoryRevision: 13 };
      },
      leaveDomain: async (args: any) => {
        calls.push(['leave', args]);
        return { joined: false, computerAccountRetained: true };
      }
    };
    const console = new ws.term.TextConsole();
    const session = new ws.ps.Session({ console });
    session.setVar('domainCred', {
      UserName: 'CORP\\Administrator',
      Password: new ws.ps.SecureString('Domain-Join-Test!2026')
    });
    await session.execute("Add-Computer -DomainName 'corp.example.test' -Credential $domainCred");
    const addErrors = session.errors.map((error: any) => error.message);
    const joinedLocal = { domain: ws.sys.info().domain, role: ws.sys.info().domainRole, pendingReboot: [...ws.sys.view().pendingReboot] };
    session.errors.length = 0;
    await session.execute("Remove-Computer -UnjoinDomainCredential $domainCred -WorkgroupName 'LAB' -PassThru");
    const removeErrors = session.errors.map((error: any) => error.message);
    const leftLocal = { domain: ws.sys.info().domain, role: ws.sys.info().domainRole, workgroup: ws.sys.info().workgroup };
    ws.directory = originalDirectory;
    return { calls, addErrors, removeErrors, joinedLocal, leftLocal };
  });
  expect(result.addErrors).toEqual([]);
  expect(result.removeErrors).toEqual([]);
  expect(result.joinedLocal).toMatchObject({ domain: 'corp.example.test', role: 'MemberWorkstation' });
  expect(result.leftLocal).toMatchObject({ domain: null, role: 'StandaloneWorkstation', workgroup: 'LAB' });
  // Leave now goes straight through joinStatus + leaveDomain with the
  // unjoin credential; it no longer re-reads the domain/revision first.
  expect(result.calls.map((call: any[]) => call[0])).toEqual([
    'preflight', 'prepare', 'enable', 'join', 'leave'
  ]);
  expect(result.calls[1][1]).toMatchObject({ expectedRevision: 10, username: 'CORP\\Administrator' });
  expect(result.calls[2][1]).toMatchObject({ expectedRevision: 11 });
  expect(result.calls[3][1]).toMatchObject({ expectedRevision: 12 });
  expect(result.calls[4][1]).toMatchObject({ username: 'CORP\\Administrator' });
});


test('System Properties joins and leaves a Hosted Domain through the native membership dialog', async ({ page }) => {
  await page.goto('/');
  const runtime = await getRuntimeFrame(page, 'ws-01');
  await setTestLocalPassword(runtime, 'System-Properties-Domain!2026');
  const result = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const originalDirectory = ws.directory;
    const originalDialog = ws.ui.dialog;
    const originalMsgbox = ws.ui.msgbox;
    const calls: any[] = [];
    let joined = false;
    const guid = '00112233-4455-6677-8899-aabbccddeeff';
    ws.directory = {
      available: () => true,
      joinStatus: async () => joined
        ? { kind: 'account-provisioned', joined: true, trustEstablished: true,
            domainDnsName: 'corp.example.test', domainGuid: guid, directoryRevision: 13 }
        : { kind: 'workgroup', joined: false, domainDnsName: null, directoryRevision: 10 },
      joinPreflight: async (args: any) => {
        calls.push(['preflight', args]);
        return { readyForPreparation: true, domainDnsName: args.domainDnsName, domainGuid: guid, directoryRevision: 10 };
      },
      prepareJoin: async (args: any) => {
        calls.push(['prepare', args]);
        return { directoryRevision: 11, computerObjectId: 'computer-1' };
      },
      enableJoinAccount: async (args: any) => {
        calls.push(['enable', args]);
        return { directoryRevision: 12, computerObjectId: 'computer-1' };
      },
      joinDomain: async (args: any) => {
        calls.push(['join', args]);
        joined = true;
        return { joined: true, trustEstablished: true, secureChannelState: 'established' };
      },
      leaveDomain: async (args: any) => {
        calls.push(['leave', args]);
        joined = false;
        return { joined: false, trustEstablished: false, computerAccountRetained: true };
      }
    };
    const radioSnapshots: boolean[][] = [];
    const messages: any[] = [];
    ws.ui.dialog = async (options: any) => {
      const inputs = Array.from(options.content.querySelectorAll('input')) as HTMLInputElement[];
      if (options.title === 'Computer Name/Domain Changes') {
        const textInputs = Array.from(options.content.querySelectorAll('input[type="text"]')) as HTMLInputElement[];
        const radios = Array.from(options.content.querySelectorAll('input[type="radio"]')) as HTMLInputElement[];
        radioSnapshots.push(radios.map(input => input.checked));
        if (radioSnapshots.length === 1) {
          textInputs[1].value = 'corp.example.test';
          radios[0].checked = true;
          radios[0].dispatchEvent(new Event('change', { bubbles: true }));
        } else {
          textInputs[2].value = 'LAB';
          radios[1].checked = true;
          radios[1].dispatchEvent(new Event('change', { bubbles: true }));
        }
        return 'OK';
      }
      if (options.title === 'Windows Security') {
        inputs[0].value = 'CORP\\Administrator';
        inputs[1].value = 'Synthetic-Domain-Join!2026';
        return 'OK';
      }
      throw new Error('Unexpected dialog: ' + options.title);
    };
    ws.ui.msgbox = async (options: any) => { messages.push({ title: options.title, message: options.message, detail: options.detail }); return 'OK'; };
    try {
      const joinedResult = await ws.cpl.nameDialog();
      const afterJoin = { domain: ws.sys.info().domain, role: ws.sys.info().domainRole, workgroup: ws.sys.info().workgroup };
      const leftResult = await ws.cpl.nameDialog();
      const afterLeave = { domain: ws.sys.info().domain, role: ws.sys.info().domainRole, workgroup: ws.sys.info().workgroup };
      return { joinedResult, leftResult, afterJoin, afterLeave, calls, radioSnapshots, messages };
    } finally {
      ws.directory = originalDirectory;
      ws.ui.dialog = originalDialog;
      ws.ui.msgbox = originalMsgbox;
    }
  });
  expect(result.joinedResult, JSON.stringify(result.messages)).toBe(true);
  expect(result.leftResult).toBe(true);
  expect(result.afterJoin).toMatchObject({ domain: 'corp.example.test', role: 'MemberWorkstation' });
  expect(result.afterLeave).toMatchObject({ domain: null, role: 'StandaloneWorkstation', workgroup: 'LAB' });
  expect(result.radioSnapshots).toEqual([[false, true], [true, false]]);
  expect(result.calls.map((call: any[]) => call[0])).toEqual(['preflight', 'prepare', 'enable', 'join', 'leave']);
  expect(result.calls[1][1]).toMatchObject({ expectedRevision: 10, username: 'CORP\\Administrator' });
  expect(result.calls[2][1]).toMatchObject({ expectedRevision: 11, expectedDomainGuid: '00112233-4455-6677-8899-aabbccddeeff' });
  expect(result.calls[3][1]).toMatchObject({ expectedRevision: 12, expectedDomainGuid: '00112233-4455-6677-8899-aabbccddeeff' });
  expect(result.calls[4][1]).toMatchObject({ username: 'CORP\\Administrator' });
});


