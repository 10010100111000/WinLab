import { expect, test, type Frame } from '@playwright/test';
import { webcrypto } from 'node:crypto';
import { createServer } from 'vite';

async function getRuntimeFrame(page: import('@playwright/test').Page, machineId: string): Promise<Frame> {
  const iframe = page.locator('iframe.runtime-frame');
  await expect(iframe).toHaveAttribute('src', new RegExp('machineId=' + machineId));
  await expect(page.locator('.runtime-status')).toHaveText('已连接', { timeout: 60_000 });

  const frame = page.frames().find(candidate => candidate.url().includes('machineId=' + machineId));
  expect(frame, 'Expected the selected WinLab Runtime iframe to be attached').toBeTruthy();
  return frame!;
}

async function setTestLocalPassword(frame: Frame, password: string): Promise<void> {
  // Host provisioning already completed OOBE. Set each test's local password
  // through the account service before testing interactive sign-in.
  await expect(frame.locator('#overlays .overlay.lock')).toBeVisible();
  const result = await frame.evaluate(value => (window as any).WS.local.setPassword('Administrator', value), password);
  expect(result.ok, result.error).toBe(true);
}

async function renameAndRestart(frame: Frame, newName: string): Promise<void> {
  const actualName = await frame.evaluate(async name => {
    const runtime = window as typeof window & { WS: any };
    const result = runtime.WS.sys.rename(name);
    if (!result.ok) throw new Error(result.error || 'Rename-Computer failed.');
    await runtime.WS.shell.restart();
    return runtime.WS.sys.name;
  }, newName);

  expect(actualName).toBe(newName);
  await expect(frame.locator('#overlays .overlay.lock')).toBeVisible();
}


async function expectPersistedPowerState(
  page: import('@playwright/test').Page,
  machineId: string,
  expected: string
): Promise<void> {
  await expect.poll(async () => page.evaluate(async id => {
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open('adlab-host-v1');
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    const record = await new Promise<any>((resolve, reject) => {
      const transaction = db.transaction('labs-v2', 'readonly');
      const request = transaction.objectStore('labs-v2').get('ad-lab-default');
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    db.close();
    return record?.runtimeState?.machines?.[id]?.powerState;
  }, machineId)).toBe(expected);
}

async function expectNoLegacySharedStorage(frame: Frame): Promise<void> {
  const legacyState = await frame.evaluate(() => localStorage.getItem('ws2025lab.state.v1'));
  expect(legacyState).toBeNull();
}

async function getPersistedNetworkState(page: import('@playwright/test').Page): Promise<any> {
  return page.evaluate(async () => {
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open('adlab-host-v1');
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    const record = await new Promise<any>((resolve, reject) => {
      const transaction = db.transaction('labs-v2', 'readonly');
      const request = transaction.objectStore('labs-v2').get('ad-lab-default');
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    db.close();
    return {
      networkRevision: record?.runtimeState?.networkRevision,
      firstArp: record?.runtimeState?.machineNetworks?.['server-01']?.arpCache || [],
      secondArp: record?.runtimeState?.machineNetworks?.['server-02']?.arpCache || [],
      firstRoutes: record?.runtimeState?.machineNetworks?.['server-01']?.routes || [],
      secondRoutes: record?.runtimeState?.machineNetworks?.['server-02']?.routes || [],
      eventTypes: (record?.runtimeState?.networkEvents || []).map((event: { type: string }) => event.type),
      networkEventPayloads: (record?.runtimeState?.networkEvents || []).map((event: { payload: Record<string, unknown> }) => event.payload),
      dnsService: record?.runtimeState?.services?.['dns-server-02'] || null,
      machineCapabilities: record?.runtimeState?.machineCapabilities || {},
      serviceEventTypes: (record?.runtimeState?.serviceEvents || []).map((event: { type: string }) => event.type),
      serviceEventPayloads: (record?.runtimeState?.serviceEvents || []).map((event: { payload: Record<string, unknown> }) => event.payload)
    };
  });
}

test('Standalone Settings and PowerShell use local adapter state', async ({ page }) => {
  await page.goto('http://127.0.0.1:4173/index.html?quick=1');
  await page.waitForFunction(() => (window as any).WS?.state?.network?.adapters?.length);
  expect(await page.evaluate(() => {
    const ws = (window as any).WS;
    const before = JSON.stringify(ws.state.features);
    const result = ws.features.install(['Hyper-V'], { includeManagementTools: true });
    return { error: result.error, unchanged: before === JSON.stringify(ws.state.features),
      registered: !!ws.apps.get('virtmgmt') || !!ws.apps.get('vmconnect'), modelLoaded: !!ws.hv };
  })).toEqual({ error: 'NotSupported: Hyper-V simulation is outside the scope of this lab platform.', unchanged: true, registered: false, modelLoaded: false });
  await page.evaluate(() => (window as any).WS.apps.launch('settings', { page: 'network-advancedsettings' }));
  await page.locator('.st-content button[data-action="disable"]').click();
  const status = await page.evaluate(async () => {
    const ws = (window as any).WS;
    const output = new ws.term.TextConsole();
    const ps = new ws.ps.Session({ console: output });
    await ps.execute('Get-NetAdapter -InterfaceIndex ' + ws.net.adapter().ifIndex);
    return output.text();
  });
  expect(status).toContain('Disabled');
  await page.locator('.st-content button[data-action="enable"]').click();
  expect(await page.evaluate(() => (window as any).WS.net.adapter().enabled)).toBe(true);
});

test('Hosted Settings and PowerShell share NIC state without local fallback', async ({ page }) => {
  await page.goto('/');
  const frame = await getRuntimeFrame(page, 'server-01');
  // The channel is ready before first boot finishes initializing the desktop.
  await expect(frame.locator('#overlays .overlay.lock')).toBeVisible();
  const local = await frame.evaluate(() => {
    const ws = (window as any).WS;
    ws.apps.launch('settings', { page: 'network-advancedsettings' });
    return JSON.stringify(ws.state.network);
  });
  await frame.evaluate(() => {
    const ws = (window as any).WS;
    ws.apps.launch('ncpa');
    ws.apps.launch('netcenter');
    ws.sm.open('local');
  });
  const disable = frame.locator('.st-content button[data-action="disable"]').first();
  const enable = frame.locator('.nc-items button[data-action="enable"]').first();
  const manager = frame.locator('.sm-nic');
  const ip = await frame.evaluate(async () => {
    const { interfaces } = await (window as any).WS.net.shared.listInterfaces();
    return interfaces[0].configuration.addresses[0].address;
  });
  await expect(manager).toContainText(ip);
  await frame.evaluate(() => (window as any).WS.sm.open('all'));
  await expect(frame.locator('.sm-sect').filter({ hasText: 'SERVERS' }).first()).toContainText(ip);
  await frame.evaluate(() => (window as any).WS.sm.open('local'));
  await expect(manager).toContainText(ip);
  await expect(disable).toBeAttached();
  await frame.evaluate(() => {
    const shared = (window as any).WS.net.shared;
    const original = shared.setAdminState;
    shared.setAdminState = async () => {
      shared.setAdminState = original;
      throw new Error('Host rejected update');
    };
  });
  await disable.evaluate(button => (button as HTMLButtonElement).click());
  await expect(frame.getByText('Host rejected update')).toBeAttached();
  await expect(disable).toBeEnabled();
  expect(await frame.evaluate(() => JSON.stringify((window as any).WS.state.network))).toBe(local);
  await disable.evaluate(button => (button as HTMLButtonElement).click());
  await expect(enable).toBeAttached();
  await expect(manager).toContainText('Disabled');
  await expect(frame.locator('.cp-main .st-card').first()).toContainText('Disabled');
  const read = () => frame.evaluate(async () => {
    const ws = (window as any).WS;
    const output = new ws.term.TextConsole();
    const ps = new ws.ps.Session({ console: output });
    await ps.execute('Get-NetAdapter -InterfaceIndex 6');
    return output.text();
  });
  expect(await read()).toContain('Disabled');
  await enable.evaluate(button => (button as HTMLButtonElement).click());
  await expect(disable).toBeAttached();
  await expect(manager).toContainText(ip);
  expect(await read()).toMatch(/\bUp\b/);
  await frame.evaluate(() => {
    const ws = (window as any).WS;
    const original = ws.net.shared.listInterfaces;
    ws.net.shared.listInterfaces = async () => { throw new Error('Host unavailable'); };
    try {
      ws.store.emit('change:sharedNetwork');
    } finally {
      ws.net.shared.listInterfaces = original;
    }
  });
  await expect(manager).toHaveText('Unavailable');
  await expect(frame.locator('.nc-items')).toContainText('Host unavailable');
  await frame.locator('.nc-items button').evaluate(button => (button as HTMLButtonElement).click());
  await expect(frame.locator('.nc-items')).toContainText(ip);
  expect(await frame.evaluate(() => JSON.stringify((window as any).WS.state.network))).toBe(local);
});

test('two WinLab Server runtimes keep independent state across switch and reload', async ({ page }) => {
  await page.goto('/');
  try {
    await expect(page.locator('.brand-name')).toHaveText('Active Directory Lab', { timeout: 45_000 });
  } catch (error) {
    const body = await page.locator('body').innerText();
    throw new Error('AD Lab Host did not initialize: ' + body + '\\n' + (error instanceof Error ? error.message : String(error)));
  }

  // SERVER01 first boot and local machine identity change.
  let runtime = await getRuntimeFrame(page, 'server-01');
  async function expectProvisioned(frame: Frame, name: string) {
    await expect(frame.locator('#overlays .overlay.lock')).toBeVisible();
    expect(await frame.evaluate(() => {
      const ws = (window as any).WS;
      return [ws.state.meta.oobeDone, ws.sys.name];
    })).toEqual([true, name]);
  }
  async function saveActiveMachine() {
    await page.locator('.machine-tab.active [aria-label^="Machine actions"]').click();
    await page.getByRole('button', { name: 'Take snapshot' }).click();
    await expect(page.locator('.toast.show')).toContainText('Saved snapshot for');
  }
  await expectProvisioned(runtime, 'SERVER01');
  const hostedUserRights = await runtime.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    const base = {
      targetObjectId: 'computer-object-1',
      category: 'computer',
      appliedGpos: [{ gpoObjectId: 'gpo-user-rights', displayName: 'User Rights Baseline', applicationOrder: 1, scopeObjectId: 'domain-root', linkOrder: 1, enforced: false }],
      ignoredGpos: [],
      resultantPolicy: [],
      deletedValues: [],
      unsupportedDirectives: []
    };
    const entry = (name: string, value: string) => ({
      section: 'Privilege Rights', name, value,
      winningGpoId: 'gpo-user-rights', winningGpoName: 'User Rights Baseline', applicationOrder: 1
    });
    const allow = entry('SeInteractiveLogonRight', '*S-1-5-32-544');
    ws.gpo.applyHostedResultantPolicy('computer', {
      ...base, resultantSecurityTemplate: [allow]
    });
    const allowed = ws.sec.userRightAllows('SeInteractiveLogonRight', 'SeDenyInteractiveLogonRight', ['S-1-5-32-544']);
    ws.gpo.applyHostedResultantPolicy('computer', {
      ...base, resultantSecurityTemplate: [
        allow,
        entry('SeDenyInteractiveLogonRight', '*S-1-5-32-544')
      ]
    });
    const denied = ws.sec.userRightAllows('SeInteractiveLogonRight', 'SeDenyInteractiveLogonRight', ['S-1-5-32-544']);
    ws.gpo.applyHostedResultantPolicy('computer', {
      ...base, resultantSecurityTemplate: [allow]
    });
    const restored = ws.sec.userRightAllows('SeInteractiveLogonRight', 'SeDenyInteractiveLogonRight', ['S-1-5-32-544']);
    return { allowed, denied, restored, stored: ws.state.security.userRights.SeInteractiveLogonRight };
  });
  expect(hostedUserRights).toMatchObject({
    allowed: true,
    denied: false,
    restored: true,
    stored: ['*S-1-5-32-544']
  });
  const hostedRegistrySecurityOption = await runtime.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    ws.gpo.applyHostedResultantPolicy('computer', {
      targetObjectId: 'computer-object-1',
      category: 'computer',
      appliedGpos: [{ gpoObjectId: 'gpo-security-options', displayName: 'Security Options', applicationOrder: 1, scopeObjectId: 'domain-root', linkOrder: 1, enforced: false }],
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
      resultantSecurityTemplate: [{
        section: 'Registry Values',
        name: 'MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\NoLMHash',
        value: '4,1',
        winningGpoId: 'gpo-security-options',
        winningGpoName: 'Security Options',
        applicationOrder: 1
      }],
      deletedValues: [],
      unsupportedDirectives: []
    });
    return ws.gpo.effective('computer', 'NoLMHash');
  });
  expect(hostedRegistrySecurityOption).toBe(true);
  const hostedAuditPolicy = await runtime.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    const base = {
      targetObjectId: 'computer-object-1', category: 'computer',
      appliedGpos: [{ gpoObjectId: 'gpo-audit', displayName: 'Audit Policy', applicationOrder: 1, scopeObjectId: 'domain-root', linkOrder: 1, enforced: false }],
      ignoredGpos: [], resultantPolicy: [], deletedValues: [], unsupportedDirectives: []
    };
    const entry = (value: string) => ({
      section: 'Event Audit', name: 'AuditAccountManage', value,
      winningGpoId: 'gpo-audit', winningGpoName: 'Audit Policy', applicationOrder: 1
    });
    const count = () => ws.state.events.logs.Security.filter((event: any) => event.id === 4720).length;
    const before = count();
    ws.gpo.applyHostedResultantPolicy('computer', { ...base, resultantSecurityTemplate: [entry('0')] });
    ws.evt.audit(4720, 'User Account Management', 'Hosted audit suppression test.');
    const suppressed = count() === before;
    ws.gpo.applyHostedResultantPolicy('computer', { ...base, resultantSecurityTemplate: [entry('1')] });
    ws.evt.audit(4720, 'User Account Management', 'Hosted audit success test.');
    const recorded = count() === before + 1;
    ws.gpo.applyHostedResultantPolicy('computer', { ...base, resultantSecurityTemplate: [] });
    ws.evt.audit(4720, 'User Account Management', 'Hosted audit revocation test.');
    const restored = count() === before + 2;
    return { suppressed, recorded, restored, policy: ws.state.events.auditPolicy };
  });
  expect(hostedAuditPolicy).toMatchObject({
    suppressed: true, recorded: true, restored: true, policy: {}
  });
  const hostedLogonAudit = await runtime.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    const base = {
      targetObjectId: 'computer-object-1', category: 'computer',
      appliedGpos: [{ gpoObjectId: 'gpo-logon-audit', displayName: 'Logon Audit', applicationOrder: 1, scopeObjectId: 'domain-root', linkOrder: 1, enforced: false }],
      ignoredGpos: [], resultantPolicy: [], deletedValues: [], unsupportedDirectives: []
    };
    const entry = (value: string) => ({
      section: 'Event Audit', name: 'AuditLogonEvents', value,
      winningGpoId: 'gpo-logon-audit', winningGpoName: 'Logon Audit', applicationOrder: 1
    });
    const count = (id: number) => ws.state.events.logs.Security.filter((event: any) => event.id === id).length;
    const successBefore = count(4624), failureBefore = count(4625);
    ws.gpo.applyHostedResultantPolicy('computer', { ...base, resultantSecurityTemplate: [entry('2')] });
    ws.evt.audit(4624, 'Logon', 'Success bit should be suppressed.');
    ws.evt.audit(4625, 'Logon', 'Failure bit should be recorded.');
    const failureOnly = count(4624) === successBefore && count(4625) === failureBefore + 1;
    ws.gpo.applyHostedResultantPolicy('computer', { ...base, resultantSecurityTemplate: [entry('1')] });
    ws.evt.audit(4624, 'Logon', 'Success bit should be recorded.');
    ws.evt.audit(4625, 'Logon', 'Failure bit should be suppressed.');
    const successOnly = count(4624) === successBefore + 1 && count(4625) === failureBefore + 1;
    ws.gpo.applyHostedResultantPolicy('computer', { ...base, resultantSecurityTemplate: [] });
    return { failureOnly, successOnly, policy: ws.state.events.auditPolicy };
  });
  expect(hostedLogonAudit).toMatchObject({ failureOnly: true, successOnly: true, policy: {} });
  const hostedOtherLogonAudit = await runtime.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    const base = {
      targetObjectId: 'computer-object-1', category: 'computer',
      appliedGpos: [{ gpoObjectId: 'gpo-other-logon-audit', displayName: 'Other Logon Audit',
        applicationOrder: 1, scopeObjectId: 'domain-root', linkOrder: 1, enforced: false }],
      ignoredGpos: [], resultantPolicy: [], deletedValues: [], unsupportedDirectives: []
    };
    const entry = (value: string) => ({
      section: 'Event Audit', name: 'AuditOtherLogonLogoffEvents', value,
      winningGpoId: 'gpo-other-logon-audit', winningGpoName: 'Other Logon Audit', applicationOrder: 1
    });
    const count = (id: number) => ws.state.events.logs.Security.filter((event: any) => event.id === id).length;
    const beforeLock = count(4800), beforeUnlock = count(4801);
    ws.gpo.applyHostedResultantPolicy('computer', { ...base, resultantSecurityTemplate: [entry('2')] });
    ws.evt.audit(4800, 'Other Logon/Logoff Events', 'Lock success must be suppressed.');
    ws.evt.audit(4801, 'Other Logon/Logoff Events', 'Unlock success must be suppressed.');
    const failureOnly = count(4800) === beforeLock && count(4801) === beforeUnlock;
    ws.gpo.applyHostedResultantPolicy('computer', { ...base, resultantSecurityTemplate: [entry('1')] });
    ws.evt.audit(4800, 'Other Logon/Logoff Events', 'Lock success must be recorded.');
    ws.evt.audit(4801, 'Other Logon/Logoff Events', 'Unlock success must be recorded.');
    const successOnly = count(4800) === beforeLock + 1 && count(4801) === beforeUnlock + 1;
    ws.gpo.applyHostedResultantPolicy('computer', { ...base, resultantSecurityTemplate: [] });
    return { failureOnly, successOnly, policy: ws.state.events.auditPolicy };
  });
  expect(hostedOtherLogonAudit).toMatchObject({ failureOnly: true, successOnly: true, policy: {} });
  const hostedSystemAudit = await runtime.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    const base = {
      targetObjectId: 'computer-object-1', category: 'computer',
      appliedGpos: [{ gpoObjectId: 'gpo-system-audit', displayName: 'System Audit', applicationOrder: 1, scopeObjectId: 'domain-root', linkOrder: 1, enforced: false }],
      ignoredGpos: [], resultantPolicy: [], deletedValues: [], unsupportedDirectives: []
    };
    const entry = (name: string, value: string) => ({
      section: 'Event Audit', name, value,
      winningGpoId: 'gpo-system-audit', winningGpoName: 'System Audit', applicationOrder: 1
    });
    const count = (id: number) => ws.state.events.logs.Security.filter((event: any) => event.id === id).length;
    const before = count(4608);
    ws.gpo.applyHostedResultantPolicy('computer', { ...base, resultantSecurityTemplate: [entry('AuditSystemEvents', '0')] });
    ws.evt.audit(4608, 'System', 'Suppressed startup audit test.');
    const suppressed = count(4608) === before;
    ws.gpo.applyHostedResultantPolicy('computer', { ...base, resultantSecurityTemplate: [entry('AuditSystemEvents', '1')] });
    ws.evt.audit(4608, 'System', 'Enabled startup audit test.');
    const recorded = count(4608) === before + 1;
    ws.gpo.applyHostedResultantPolicy('computer', { ...base, resultantSecurityTemplate: [] });
    ws.evt.audit(4608, 'System', 'Restored default startup audit test.');
    const restored = count(4608) === before + 2;
    return { suppressed, recorded, restored, policy: ws.state.events.auditPolicy };
  });
  expect(hostedSystemAudit).toMatchObject({ suppressed: true, recorded: true, restored: true, policy: {} });
  const hostedPolicyChangeAudit = await runtime.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    const base = {
      targetObjectId: 'computer-object-1', category: 'computer',
      appliedGpos: [{ gpoObjectId: 'gpo-policy-audit', displayName: 'Policy Change Audit', applicationOrder: 1, scopeObjectId: 'domain-root', linkOrder: 1, enforced: false }],
      ignoredGpos: [], resultantPolicy: [], deletedValues: [], unsupportedDirectives: []
    };
    const entry = (name: string, value: string) => ({
      section: 'Event Audit', name, value,
      winningGpoId: 'gpo-policy-audit', winningGpoName: 'Policy Change Audit', applicationOrder: 1
    });
    const before = ws.state.events.logs.Security.filter((event: any) => event.id === 4719).length;
    ws.gpo.applyHostedResultantPolicy('computer', {
      ...base, resultantSecurityTemplate: [entry('AuditPolicyChange', '1'), entry('AuditSystemEvents', '1')]
    });
    const emitted = ws.state.events.logs.Security.filter((event: any) => event.id === 4719).length === before + 1;
    ws.gpo.applyHostedResultantPolicy('computer', { ...base, resultantSecurityTemplate: [] });
    return { emitted, restored: Object.keys(ws.state.events.auditPolicy).length === 0 };
  });
  expect(hostedPolicyChangeAudit).toEqual({ emitted: true, restored: true });
  const hostedPrivilegeAudit = await runtime.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    const base = {
      targetObjectId: 'computer-object-1', category: 'computer',
      appliedGpos: [{ gpoObjectId: 'gpo-privilege-audit', displayName: 'Privilege Audit', applicationOrder: 1, scopeObjectId: 'domain-root', linkOrder: 1, enforced: false }],
      ignoredGpos: [], resultantPolicy: [], deletedValues: [], unsupportedDirectives: []
    };
    const entry = (value: string) => ({
      section: 'Event Audit', name: 'AuditPrivilegeUse', value,
      winningGpoId: 'gpo-privilege-audit', winningGpoName: 'Privilege Audit', applicationOrder: 1
    });
    const count = (id: number) => ws.state.events.logs.Security.filter((event: any) => event.id === id).length;
    const before = { success: count(4673), failure: count(4674) };
    ws.gpo.applyHostedResultantPolicy('computer', { ...base, resultantSecurityTemplate: [entry('1')] });
    ws.evt.auditPrivilegeUse('service', 'success', 'SeDebugPrivilege', 'OpenProcess');
    ws.evt.auditPrivilegeUse('object', 'failure', 'SeSecurityPrivilege', 'ReadSecurityDescriptor');
    const successOnly = count(4673) === before.success + 1 && count(4674) === before.failure;
    ws.gpo.applyHostedResultantPolicy('computer', { ...base, resultantSecurityTemplate: [entry('2')] });
    ws.evt.auditPrivilegeUse('service', 'success', 'SeDebugPrivilege', 'OpenProcess');
    ws.evt.auditPrivilegeUse('object', 'failure', 'SeSecurityPrivilege', 'ReadSecurityDescriptor');
    const failureOnly = count(4673) === before.success + 1 && count(4674) === before.failure + 1;
    ws.gpo.applyHostedResultantPolicy('computer', { ...base, resultantSecurityTemplate: [entry('3')] });
    ws.evt.auditPrivilegeUse('service', 'success', 'SeDebugPrivilege', 'OpenProcess');
    ws.evt.auditPrivilegeUse('object', 'failure', 'SeSecurityPrivilege', 'ReadSecurityDescriptor');
    const both = count(4673) === before.success + 2 && count(4674) === before.failure + 2;
    ws.gpo.applyHostedResultantPolicy('computer', { ...base, resultantSecurityTemplate: [] });
    return { successOnly, failureOnly, both, restored: Object.keys(ws.state.events.auditPolicy).length === 0 };
  });
  expect(hostedPrivilegeAudit).toEqual({
    successOnly: true, failureOnly: true, both: true, restored: true
  });
  await renameAndRestart(runtime, 'DC01');
  await expectNoLegacySharedStorage(runtime);
  await saveActiveMachine();
  await expectPersistedPowerState(page, 'server-01', 'running');

  // Switch to SERVER02. It must receive a fresh default OS state, not SERVER01's snapshot.
  await page.locator('.machine-tab').nth(1).click();
  runtime = await getRuntimeFrame(page, 'server-02');
  await expectProvisioned(runtime, 'SERVER02');
  await renameAndRestart(runtime, 'WS01');
  await expectNoLegacySharedStorage(runtime);
  await saveActiveMachine();
  await expectPersistedPowerState(page, 'server-02', 'running');

  // Active Machine is transient Lab Session state; reload selects the first Machine by default.
  // Both Machine Provider Snapshots and the canonical Lab Network must survive the reload.
  await page.reload();
  runtime = await getRuntimeFrame(page, 'server-01');
  await expect(runtime.locator('#overlays .overlay.lock')).toBeVisible();
  const restoredFirstName = await runtime.evaluate(() => (window as typeof window & { WS: any }).WS.sys.name);
  expect(restoredFirstName).toBe('DC01');
  await expectNoLegacySharedStorage(runtime);

  // The two independent WinLab Runtime instances now use the Host-owned Network Engine.
  const firstToSecond = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const interfaces = await ws.net.shared.listInterfaces();
    const ping = await ws.net.shared.ping('192.168.10.11', 2);
    return { interfaces, ping };
  });
  expect(firstToSecond.interfaces.interfaces[0].configuration.addresses[0].address).toBe('192.168.10.10');
  expect(firstToSecond.ping).toMatchObject({
    sourceMachineId: 'server-01',
    destinationMachineId: 'server-02',
    sourceAddress: '192.168.10.10',
    destinationAddress: '192.168.10.11',
    sent: 2,
    received: 2,
    lossPercent: 0
  });

  // CMD and PowerShell must use the same Host-owned route and ARP state. Syntax-check CI covers the shared Runtime command modules.
  const nativeRegistryType = await runtime.evaluate(() => typeof (window as typeof window & { WS: any }).WS.term.native);
  expect(nativeRegistryType).toBe('function');
  const networkCommands = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const cmdConsole = new ws.term.TextConsole();
    const cmd = new ws.term.CmdSession({ console: cmdConsole });
    await cmd.execute('arp -a');
    const arpBefore = cmdConsole.text();
    cmdConsole.clear();
    await cmd.execute('route print');
    const routePrint = cmdConsole.text();
    cmdConsole.clear();
    await cmd.execute('route add 10.30.0.0 mask 255.255.255.0 192.168.10.1 metric 5 if 6');
    const routeAdd = cmdConsole.text();
    cmdConsole.clear();
    await cmd.execute('route print');
    const routeAdded = cmdConsole.text();
    cmdConsole.clear();
    await cmd.execute('route delete 10.30.0.0 mask 255.255.255.0 192.168.10.1 if 6');
    const routeDelete = cmdConsole.text();
    cmdConsole.clear();
    await cmd.execute('route add 10.31.0.0 mask 255.255.255.0 if 6');
    const onLinkRouteAdd = cmdConsole.text();
    cmdConsole.clear();
    await cmd.execute('route print');
    const onLinkRoutePrint = cmdConsole.text();
    cmdConsole.clear();
    await cmd.execute('route delete 10.31.0.0 mask 255.255.255.0 if 6');
    const onLinkRouteDelete = cmdConsole.text();
    cmdConsole.clear();
    await cmd.execute('arp -d 192.168.10.11');
    const arpDelete = cmdConsole.text();
    cmdConsole.clear();
    await cmd.execute('arp -a');
    const arpAfter = cmdConsole.text();

    const psConsole = new ws.term.TextConsole();
    const ps = new ws.ps.Session({ console: psConsole });
    await ps.execute('Get-NetRoute');
    const getRoutes = psConsole.text();
    psConsole.clear();
    await ps.execute("New-NetRoute -DestinationPrefix '10.20.0.0/24' -InterfaceIndex 6 -NextHop 192.168.10.1 -RouteMetric 10 -PassThru");
    const newRoute = psConsole.text();
    psConsole.clear();
    await ps.execute("Get-NetRoute -DestinationPrefix '10.20.0.0/24'");
    const routeVisible = psConsole.text();
    psConsole.clear();
    await ps.execute("Remove-NetRoute -DestinationPrefix '10.20.0.0/24' -InterfaceIndex 6 -NextHop 192.168.10.1");
    const removeRoute = psConsole.text();
    psConsole.clear();
    await ps.execute("Get-NetRoute -DestinationPrefix '10.20.0.0/24'");
    const routeAfter = psConsole.text();
    psConsole.clear();
    await ps.execute("New-NetRoute -DestinationPrefix '10.20.0.0/24' -InterfaceIndex 6 -RouteMetric 20 -PassThru");
    const onLinkRoute = psConsole.text();
    psConsole.clear();
    await ps.execute("Get-NetRoute -DestinationPrefix '10.20.0.0/24'");
    const onLinkRouteVisible = psConsole.text();
    const errors = ps.errors.length;
    await ws.net.shared.ping('192.168.10.11', 1);
    return { arpBefore, routePrint, routeAdd, routeAdded, routeDelete, onLinkRouteAdd, onLinkRoutePrint, onLinkRouteDelete, arpDelete, arpAfter, getRoutes, newRoute, routeVisible, removeRoute, routeAfter, onLinkRoute, onLinkRouteVisible, errors };
  });
  expect(networkCommands.arpBefore).toContain('192.168.10.11');
  expect(networkCommands.routePrint).toContain('192.168.10.0');
  expect(networkCommands.routePrint).toContain('255.255.255.0');
  expect(networkCommands.routeAdd).toContain('OK!');
  expect(networkCommands.routeAdded).toContain('10.30.0.0');
  expect(networkCommands.routeDelete).toContain('OK!');
  expect(networkCommands.onLinkRouteAdd).toContain('OK!');
  expect(networkCommands.onLinkRoutePrint).toContain('10.31.0.0');
  expect(networkCommands.onLinkRouteDelete).toContain('OK!');
  expect(networkCommands.arpDelete).toContain('OK!');
  expect(networkCommands.arpAfter).not.toContain('192.168.10.11');
  expect(networkCommands.getRoutes).toContain('192.168.10.0/24');
  expect(networkCommands.newRoute).toContain('10.20.0.0/24');
  expect(networkCommands.routeVisible).toContain('10.20.0.0/24');
  expect(networkCommands.routeAfter).not.toContain('10.20.0.0/24');
  expect(networkCommands.onLinkRoute).toContain('10.20.0.0/24');
  expect(networkCommands.onLinkRouteVisible).toContain('10.20.0.0/24');
  expect(networkCommands.errors).toBe(0);

  // Install the DNS Server role on SERVER02. The Host Service Registry is synchronized from the Runtime role/service lifecycle.
  await page.locator('.machine-tab').nth(1).click();
  runtime = await getRuntimeFrame(page, 'server-02');
  const dnsRoleSetup = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const role = ws.features.isInstalled('DNS') ? { ok: true, alreadyInstalled: true } : ws.features.install(['DNS']);
    if (!role.ok) return { role, service: null, sync: null, errors: ['DNS role installation failed'] };
    const service = ws.svc.isRunning('DNS') ? { ok: true, alreadyRunning: true } : ws.svc.start('DNS');
    if (!service.ok) return { role, service, sync: null, errors: ['DNS service failed to start'] };
    const sync = await ws.protocol.dns.syncService();

    const console = new ws.term.TextConsole();
    const ps = new ws.ps.Session({ console });
    await ps.execute('Add-DnsServerPrimaryZone -Name example.test -PassThru -Confirm:$false');
    const zoneCreate = console.text();
    const zoneCreateErrors = ps.errors.map(item => item.message);
    const zones = await ws.protocol.dns.listZones(sync.serviceInstanceId);
    const exampleZone = zones.find((zone: { name: string }) => zone.name === 'example.test.');
    console.clear();
    await ps.execute('Get-DnsServerZone');
    const zonesAfterCreate = console.text();
    console.clear();
    await ps.execute('Add-DnsServerResourceRecordA -Name www -ZoneName example.test -IPv4Address 192.0.2.10 -PassThru -Confirm:$false');
    const wwwRecord = console.text();
    console.clear();
    await ps.execute('Add-DnsServerResourceRecordA -Name dc -ZoneName example.test -IPv4Address 192.168.10.11 -PassThru -Confirm:$false');
    const dcRecord = console.text();
    console.clear();
    await ps.execute('Add-DnsServerResourceRecordSrv -Name _ldap._tcp -ZoneName example.test -DomainName dc.example.test -Port 389 -Priority 0 -Weight 100 -PassThru -Confirm:$false');
    const srvRecord = console.text();
    return {
      role, service, sync, exampleZoneId: exampleZone?.id,
      zoneCreate, zoneCreateErrors, zonesAfterCreate, wwwRecord, dcRecord, srvRecord,
      errors: ps.errors.map(item => item.message)
    };
  });
  expect(dnsRoleSetup.role.ok).toBe(true);
  expect(dnsRoleSetup.service.ok).toBe(true);
  expect(dnsRoleSetup.sync).toMatchObject({
    installed: true,
    serviceInstanceId: 'dns-server-02',
    status: 'running'
  });
  expect(dnsRoleSetup.exampleZoneId).toMatch(/^zone-/);
  const exampleZoneId = dnsRoleSetup.exampleZoneId;
  expect(dnsRoleSetup.zoneCreate).toContain('example.test');
  expect(dnsRoleSetup.wwwRecord).toContain('192.0.2.10');
  expect(dnsRoleSetup.dcRecord).toContain('192.168.10.11');
  expect(dnsRoleSetup.srvRecord).toContain('dc.example.test');
  expect(dnsRoleSetup.errors).toEqual([]);

  // Configure SERVER01 to use SERVER02 through the canonical Lab Network Engine.
  await page.locator('.machine-tab').nth(0).click();
  runtime = await getRuntimeFrame(page, 'server-01');
  const dnsClientConfig = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    return ws.net.shared.setDns('nic-server-01', { dnsServers: ['192.168.10.11'] });
  });
  expect(dnsClientConfig).toMatchObject({ interfaceId: 'nic-server-01' });
  const dnsResult = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    return ws.protocol.dns.resolve('www.example.test', 'A');
  });
  expect(dnsResult).toMatchObject({
    serverAddress: '192.168.10.11',
    serverMachineId: 'server-02',
    serviceInstanceId: 'dns-server-02',
    question: { name: 'www.example.test.', type: 'A' },
    responseCode: 0,
    authoritative: true
  });
  expect(dnsResult.answers).toEqual([
    expect.objectContaining({ type: 'A', data: { address: '192.0.2.10' } })
  ]);

  const hostedDnsCommands = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const psConsole = new ws.term.TextConsole();
    const ps = new ws.ps.Session({ console: psConsole });
    await ps.execute('Resolve-DnsName www.example.test A');
    const psOutput = psConsole.text();
    const psErrorCount = ps.errors.length;
    const cmdConsole = new ws.term.TextConsole();
    const cmd = new ws.term.CmdSession({ console: cmdConsole });
    await cmd.execute('nslookup www.example.test');
    return { psOutput, psErrorCount, cmdOutput: cmdConsole.text() };
  });
  expect(hostedDnsCommands.psErrorCount).toBe(0);
  expect(hostedDnsCommands.psOutput).toContain('192.0.2.10');
  expect(hostedDnsCommands.cmdOutput).toContain('192.0.2.10');


  // Switching back to SERVER02 restores its own WinLab state and it can ping SERVER01.
  await page.locator('.machine-tab').nth(1).click();
  runtime = await getRuntimeFrame(page, 'server-02');
  await expect(runtime.locator('#overlays .overlay.lock')).toBeVisible();
  const restoredSecondName = await runtime.evaluate(() => (window as typeof window & { WS: any }).WS.sys.name);
  expect(restoredSecondName).toBe('WS01');
  const secondToFirst = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    return ws.net.shared.ping('192.168.10.10', 1);
  });
  expect(secondToFirst).toMatchObject({
    sourceMachineId: 'server-02',
    destinationMachineId: 'server-01',
    sent: 1,
    received: 1
  });
  await expectNoLegacySharedStorage(runtime);

  const dnsAdmin = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const services = await ws.protocol.dns.listServices();
    const zones = await ws.protocol.dns.listZones('dns-server-02');
    const createdZone = await ws.protocol.dns.createZone('dns-server-02', 'managed.example');
    const addedRecord = await ws.protocol.dns.addRecord('dns-server-02', createdZone.id, {
      ownerName: 'portal',
      ttl: 300,
      type: 'A',
      data: { address: '192.0.2.44' }
    });
    const records = await ws.protocol.dns.listRecords('dns-server-02', createdZone.id, { ownerName: 'portal', type: 'A' });
    return { services, zones, createdZone, addedRecord, records };
  });
  expect(dnsAdmin.services).toEqual(expect.arrayContaining([
    expect.objectContaining({ id: 'dns-server-02', serviceType: 'dns', status: 'running' })
  ]));
  expect(dnsAdmin.zones).toEqual(expect.arrayContaining([
    expect.objectContaining({ id: exampleZoneId, name: 'example.test.' })
  ]));
  expect(dnsAdmin.createdZone).toMatchObject({
    name: 'managed.example.',
    kind: 'primary',
    paused: false
  });
  expect(dnsAdmin.addedRecord).toMatchObject({
    ownerName: 'portal',
    fqdn: 'portal.managed.example.',
    type: 'A',
    data: { address: '192.0.2.44' }
  });
  expect(dnsAdmin.records).toEqual([
    expect.objectContaining({ fqdn: 'portal.managed.example.', type: 'A', data: { address: '192.0.2.44' } })
  ]);

  const dnsPowerShell = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const console = new ws.term.TextConsole();
    const ps = new ws.ps.Session({ console });
    await ps.execute('Get-DnsServerZone');
    const zoneList = console.text();
    console.clear();
    await ps.execute('Add-DnsServerPrimaryZone -Name powershell.example -PassThru');
    const zoneCreate = console.text();
    console.clear();
    await ps.execute('Add-DnsServerResourceRecordA -Name www -ZoneName powershell.example -IPv4Address 192.0.2.45 -PassThru');
    const recordCreate = console.text();
    console.clear();
    await ps.execute('Get-DnsServerResourceRecord -ZoneName powershell.example -Name www -RRType A');
    const recordList = console.text();
    return { zoneList, zoneCreate, recordCreate, recordList, errors: ps.errors.length };
  });
  expect(dnsPowerShell.errors).toBe(0);
  expect(dnsPowerShell.zoneList).toContain('example.test');
  expect(dnsPowerShell.zoneCreate).toContain('powershell.example');
  expect(dnsPowerShell.recordCreate).toContain('192.0.2.45');
  expect(dnsPowerShell.recordList).toContain('192.0.2.45');


  // Network mutations must survive a second Host reload, not only the WinLab Provider Snapshots.
  await page.reload();
  runtime = await getRuntimeFrame(page, 'server-01');
  await expect(runtime.locator('#overlays .overlay.lock')).toBeVisible();
  const dnsAfterReload = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    return ws.protocol.dns.resolve('www.example.test', 'A');
  });
  expect(dnsAfterReload).toMatchObject({
    serverMachineId: 'server-02',
    serviceInstanceId: 'dns-server-02',
    question: { name: 'www.example.test.', type: 'A' },
    responseCode: 0,
    authoritative: true
  });
  expect(dnsAfterReload.answers).toEqual([
    expect.objectContaining({ type: 'A', data: { address: '192.0.2.10' } })
  ]);

  const managedDnsAfterReload = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    return ws.protocol.dns.resolve('portal.managed.example', 'A');
  });
  expect(managedDnsAfterReload).toMatchObject({
    serverMachineId: 'server-02',
    serviceInstanceId: 'dns-server-02',
    question: { name: 'portal.managed.example.', type: 'A' },
    responseCode: 0,
    authoritative: true
  });
  expect(managedDnsAfterReload.answers).toEqual([
    expect.objectContaining({ type: 'A', data: { address: '192.0.2.44' } })
  ]);

  const powershellDnsAfterReload = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    return ws.protocol.dns.resolve('www.powershell.example', 'A');
  });
  expect(powershellDnsAfterReload).toMatchObject({
    serverMachineId: 'server-02',
    question: { name: 'www.powershell.example.', type: 'A' },
    responseCode: 0,
    authoritative: true
  });
  expect(powershellDnsAfterReload.answers).toEqual([
    expect.objectContaining({ type: 'A', data: { address: '192.0.2.45' } })
  ]);

  const persistedNetwork = await getPersistedNetworkState(page);
  expect(persistedNetwork.networkRevision).toBeGreaterThan(0);
  expect(persistedNetwork.firstArp).toEqual(expect.arrayContaining([
    expect.objectContaining({ interfaceId: 'nic-server-01', address: '192.168.10.11' })
  ]));
  expect(persistedNetwork.secondArp).toEqual(expect.arrayContaining([
    expect.objectContaining({ interfaceId: 'nic-server-02', address: '192.168.10.10' })
  ]));
  expect(persistedNetwork.firstRoutes).toEqual(expect.arrayContaining([
    expect.objectContaining({
      destination: '10.20.0.0/24',
      origin: 'static',
      interface: { kind: 'machine-nic', interfaceId: 'nic-server-01' }
    })
  ]));
  expect(persistedNetwork.firstRoutes.find((route: { destination: string }) => route.destination === '10.20.0.0/24')?.nextHop).toBeUndefined();
  expect(persistedNetwork.eventTypes).toContain('network.icmp.echo.request');
  expect(persistedNetwork.eventTypes).toContain('network.icmp.echo.reply');
  expect(persistedNetwork.eventTypes).toContain('network.udp.datagram.delivered');
  expect(persistedNetwork.machineCapabilities['server-01']).toMatchObject({
    machineId: 'server-01',
    providerId: 'winlab'
  });
  expect(persistedNetwork.machineCapabilities['server-01'].runtimeId).toBeTruthy();
  expect(persistedNetwork.machineCapabilities['server-01'].revision).toBeGreaterThan(0);
  expect(persistedNetwork.machineCapabilities['server-02']).toMatchObject({
    machineId: 'server-02',
    providerId: 'winlab'
  });
  expect(persistedNetwork.machineCapabilities['server-02'].installedRoles).toContain('DNS');
  expect(persistedNetwork.machineCapabilities['server-02'].windowsServices.DNS).toBe('running');
  expect(persistedNetwork.dnsService).toMatchObject({
    id: 'dns-server-02',
    hostMachineId: 'server-02',
    serviceType: 'dns',
    status: 'running'
  });
  expect(Object.values(persistedNetwork.dnsService.runtimeData.zones).map((zone: any) => zone.name))
    .toContain('managed.example.');
  expect(Object.values(persistedNetwork.dnsService.runtimeData.zones).map((zone: any) => zone.name))
    .toContain('powershell.example.');
  const managedZone = Object.values(persistedNetwork.dnsService.runtimeData.zones).find((zone: any) => zone.name === 'managed.example.') as any;
  expect(managedZone.records).toEqual(expect.arrayContaining([
    expect.objectContaining({ ownerName: 'portal', type: 'A', data: { address: '192.0.2.44' } })
  ]));
  expect(persistedNetwork.serviceEventTypes).toContain('protocol.dns.zone.created');
  expect(persistedNetwork.serviceEventTypes).toContain('protocol.dns.record.added');
  const persistedExampleZone = Object.values(persistedNetwork.dnsService.runtimeData.zones)
    .find((zone: any) => zone.id === exampleZoneId && zone.name === 'example.test.') as any;
  expect(persistedExampleZone).toBeDefined();
  expect(persistedExampleZone.records).toEqual(expect.arrayContaining([
    expect.objectContaining({ ownerName: 'www', type: 'A', data: { address: '192.0.2.10' } })
  ]));
  expect(persistedNetwork.serviceEventTypes).toContain('protocol.dns.query.received');
  expect(persistedNetwork.serviceEventTypes).toContain('protocol.dns.query.answered');
  expect(persistedNetwork.networkEventPayloads.every((payload: Record<string, unknown>) =>
    !Object.prototype.hasOwnProperty.call(payload, 'payload')
    && !Object.prototype.hasOwnProperty.call(payload, 'packet'))).toBe(true);
  expect(persistedNetwork.serviceEventPayloads.every((payload: Record<string, unknown>) =>
    !Object.prototype.hasOwnProperty.call(payload, 'payload')
    && !Object.prototype.hasOwnProperty.call(payload, 'packet'))).toBe(true);
  await expectNoLegacySharedStorage(runtime);
});


test('Hosted Directory client, ADUC and PowerShell share authorized Host reads and writes', async ({ page }) => {
  test.setTimeout(240_000);
  await page.goto('/');
  const runtime = await getRuntimeFrame(page, 'server-01');
  await setTestLocalPassword(runtime, 'Hosted-Test-Local!2026');
  await expectPersistedPowerState(page, 'server-01', 'running');

  const installation = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const role = ws.features.install(['AD-Domain-Services', 'RSAT-AD-PowerShell'], { includeManagementTools: true });
    if (!role.ok) throw new Error(role.error);
    if (role.restartNeeded === 'Yes') await ws.shell.restart();
    ws.runtime.publishMachineFacts();
    return { roleInstalled: ws.features.isInstalled('AD-Domain-Services'), moduleInstalled: ws.features.isInstalled('RSAT-AD-PowerShell') };
  });
  expect(installation).toEqual({ roleInstalled: true, moduleInstalled: true });
  await expect.poll(async () => {
    const state = await getPersistedNetworkState(page);
    return state.machineCapabilities['server-01']?.installedRoles || [];
  }).toContain('AD-Domain-Services');

  // Exercise the actual model entry point shared by the AD DS wizard and
  // Install-ADDSForest. No direct assignment of the Machine role, NTDS
  // capability facts, or domain Administrator credentials is permitted here.
  const domainInfo = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const options = {
      domainName: 'integration.example.test', netbios: 'INTEGRATION',
      safeModePassword: 'Hosted-Test-DSRM!2026',
      forestMode: 'Win2025', domainMode: 'Win2025', installDns: true, noReboot: true
    };
    const prerequisite = await ws.ad.checkForestPrerequisites(options);
    if (prerequisite.errors.length) throw new Error(prerequisite.errors.join('; '));
    const preflightDomain = await ws.directory.domain().then(() => true, () => false);
    const promoted = await ws.ad.installForest(options);
    if (!promoted.ok) throw new Error(promoted.error || 'Promotion failed.');
    const domain = await ws.directory.domain();
    const controllers = await ws.directory.controllers();
    const dc = controllers.result.find((item: any) => item.machineId === 'server-01');
    const duplicate = await ws.ad.installForest(options);
    return {
      domain: domain.result, revision: domain.directoryRevision, dc,
      legacyDirectory: ws.state.ad,
      promotion: ws.state.system.hostedPromotion,
      dnsZones: await ws.protocol.dns.listZones('dns-server-01'),
      dnsInterfaces: await ws.net.shared.listInterfaces(),
      preflightDomain, duplicate, restartNeeded: ws.sys.restartPending()
    };
  });
  expect(domainInfo.domain.dnsName).toBe('integration.example.test');
  expect(domainInfo.revision).toBeGreaterThan(0);
  expect(domainInfo.legacyDirectory).toBeNull();
  expect(domainInfo.preflightDomain).toBe(false);
  expect(domainInfo.duplicate.ok).toBe(false);
  expect(domainInfo.dc).toMatchObject({ promotionState: 'active', ntdsServiceState: 'running' });
  expect(domainInfo.promotion).toMatchObject({ status: 'complete', domainId: domainInfo.domain.id, domainControllerId: domainInfo.dc.id });
  expect(domainInfo.restartNeeded).toBe(true);
  expect(domainInfo.dnsZones).toEqual(expect.arrayContaining([
    expect.objectContaining({ name: 'integration.example.test.', storage: 'directory', replicationScope: 'domain' }),
    expect.objectContaining({ name: '_msdcs.integration.example.test.', storage: 'directory', replicationScope: 'forest' })
  ]));

  // A normal simulated restart must preserve the Host-created Forest.
  await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    await ws.shell.restart();
    await ws.runtime.publishMachineFactsAndWait();
  });
  await expectPersistedPowerState(page, 'server-01', 'running');
  await expect.poll(async () => {
    const state = await getPersistedNetworkState(page);
    return state.machineCapabilities['server-01']?.windowsServices?.NTDS;
  }).toBe('running');
  await expect(page.locator('.runtime-error-banner')).toHaveCount(0);

  // The separate Host Directory session does not unlock the simulated
  // Windows desktop. Complete the ordinary interactive logon first.
  await runtime.locator('#overlays .overlay.lock').click();
  const login = runtime.locator('#overlays .overlay.login');
  await login.getByPlaceholder('Password', { exact: true }).fill('Hosted-Test-Local!2026');
  await login.getByPlaceholder('Password', { exact: true }).press('Enter');
  await expect(login).toHaveCount(0);
  await expect(runtime.locator('#taskbar')).toBeVisible();

  // Re-query the persisted DNS application partitions after a real restart.
  const registeredZones = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const zones = await ws.protocol.dns.listZones('dns-server-01');
    const zone = zones.find((item: any) => item.replicationScope === 'forest');
    const records = await ws.protocol.dns.listRecords('dns-server-01', zone.id, { ownerName: '_ldap._tcp.dc', type: 'SRV' });
    const con = new ws.term.TextConsole();
    const ps = new ws.ps.Session({ console: con });
    await ps.execute('Get-DnsServerZone');
    return { zones, records, output: con.text(), errors: ps.errors.map((item: any) => item.message) };
  });
  expect(registeredZones.zones).toEqual(domainInfo.dnsZones);
  expect(registeredZones.records).toEqual([expect.objectContaining({
    type: 'SRV', data: { target: 'server01.integration.example.test.', port: 389, priority: 0, weight: 100 }
  })]);
  expect(registeredZones.errors).toEqual([]);
  expect(registeredZones.output).toContain('integration.example.test');

  const result = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const D = ws.directory;
    await D.signIn('Administrator', 'Hosted-Test-Local!2026');
    const domain = (await D.domain()).result;
    const before = await D.searchAll({ partitionId: domain.namingContextPartitionId, pageSize: 2 });
    const created = await D.create({
      partitionId: domain.namingContextPartitionId, parentObjectId: domain.rootObjectId,
      objectClass: 'organizationalUnit', rdnValue: 'AA-Hosted-Integration',
      attributes: { description: [{ type: 'string', value: 'Host-owned directory object' }] }
    }, before.directoryRevision);
    let conflict = '';
    try {
      await D.create({
        partitionId: domain.namingContextPartitionId, parentObjectId: domain.rootObjectId,
        objectClass: 'organizationalUnit', rdnValue: 'Stale-Revision-Must-Not-Commit'
      }, before.directoryRevision);
    } catch (cause: any) { conflict = cause.code; }

    const console = new ws.term.TextConsole();
    const ps = new ws.ps.Session({ console });
    await ps.execute("Get-ADOrganizationalUnit -Filter *");
    const psOutput = console.text();
    const psErrors = ps.errors.map((item: any) => item.message);
    console.clear();
    await ps.execute("Get-ADOrganizationalUnit -Identity '" + created.result.distinguishedName + "' -Properties Description");
    const identityOutput = console.text();

    ws.aduc.launch();
    const adsiedit = ws.adsiedit.launch();
    const gpmc = await ws.gpmc.launch();
    return { total: before.total, created: created.result, revision: created.directoryRevision,
      conflict, psOutput, psErrors, identityOutput, legacyDirectory: ws.state.ad, hostedGpmc: !!gpmc, hostedAdsiedit: !!adsiedit };
  });
  expect(result.total).toBeGreaterThan(2);
  expect(result.created).toMatchObject({ rdnValue: 'AA-Hosted-Integration', objectClasses: expect.arrayContaining(['organizationalUnit']) });
  expect(result.conflict).toBe('DIRECTORY_REVISION_CONFLICT');
  expect(result.psErrors).toEqual([]);
  expect(result.psOutput).toContain('AA-Hosted-Integration');
  expect(result.identityOutput).toContain('AA-Hosted-Integration');
  expect(result.legacyDirectory).toBeNull();
  expect(result.hostedGpmc).toBe(true);
  expect(result.hostedAdsiedit).toBe(true);
  const hostedAdsiedit = runtime.locator('.hosted-adsiedit');
  await expect(hostedAdsiedit).toBeVisible();
  const adsieditTree = hostedAdsiedit.locator('.mmc-tree');
  await expect(adsieditTree).toContainText('DC=integration,DC=example,DC=test');
  await expect(adsieditTree).toContainText('CN=Configuration,DC=integration,DC=example,DC=test');
  await expect(adsieditTree).toContainText('CN=Schema,CN=Configuration,DC=integration,DC=example,DC=test');
  const hostedGpmc = runtime.locator('.gpmc-hosted');
  await expect(hostedGpmc).toBeVisible();
  expect(await hostedGpmc.evaluate(element => !!element.closest('#dialogs')))
    .toBe(false);
  await expect(hostedGpmc).toContainText('integration.example.test');
  await hostedGpmc.getByRole('button', { name: 'New GPO', exact: true }).click();
  const gpoDialog = runtime.locator('.gpmc-dlg');
  await gpoDialog.getByLabel('name', { exact: true }).fill('Hosted UI Baseline');
  await gpoDialog.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(gpoDialog).toHaveCount(0);
  await expect(hostedGpmc).toContainText('Hosted UI Baseline');
  const hostedGpoRow = hostedGpmc.locator('.lv-row').filter({ hasText: 'Hosted UI Baseline' });
  await hostedGpoRow.click();
  await expect(hostedGpoRow).toHaveClass(/sel/);
  await expect.poll(async () => runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const domain = await ws.directory.domain();
    const scope = document.querySelector('.gpmc-hosted-scope select') as HTMLSelectElement | null;
    return scope?.value === domain.result.rootObjectId;
  })).toBe(true);
  await hostedGpmc.getByRole('button', { name: 'Link Existing', exact: true }).click();
  await expect.poll(async () => runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const inventory = await ws.directory.gpos();
    const item = inventory.result.find((entry: any) =>
      entry.object.attributes.displayName?.[0]?.value === 'Hosted UI Baseline');
    const status = document.querySelector('.gpmc-hosted-status') as HTMLElement | null;
    return {
      linked: !!item && item.links.length > 0,
      linkCount: item?.links.length ?? null,
      statusText: status?.textContent ?? null,
      operationError: status?.dataset.error ?? null
    };
  }), { message: 'Hosted GPMC Link Existing must create a Host-side gPLink; inspect statusText and operationError for the actual rejection.' })
    .toMatchObject({ linked: true });
  await expect(hostedGpmc.locator('.gpmc-hosted-status')).toHaveAttribute('data-error', '');
  const linkedOptions = async () => runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const inventory = await ws.directory.gpos();
    const item = inventory.result.find((entry: any) =>
      entry.object.attributes.displayName?.[0]?.value === 'Hosted UI Baseline');
    return item?.links.find((link: any) => link.sourceObject.objectClasses.some((name: string) =>
      name.toLowerCase() === 'domaindns'))?.options ?? null;
  });
  await hostedGpmc.getByRole('button', { name: 'Link Enabled', exact: true }).click();
  await expect.poll(async () => (await linkedOptions()) & 1).toBe(1);
  await hostedGpmc.getByRole('button', { name: 'Link Enabled', exact: true }).click();
  await expect.poll(async () => (await linkedOptions()) & 1).toBe(0);
  await hostedGpmc.getByRole('button', { name: 'Enforced', exact: true }).click();
  await expect.poll(async () => (await linkedOptions()) & 2).toBe(2);
  await hostedGpmc.getByRole('button', { name: 'Enforced', exact: true }).click();
  await expect.poll(async () => (await linkedOptions()) & 2).toBe(0);
  await expect(runtime.locator('.hosted-aduc .mmc-listwrap')).toContainText('AA-Hosted-Integration');
  const latestDirectoryRevision = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    return (await ws.directory.domain()).directoryRevision;
  });
  await expect(runtime.locator('.hosted-aduc .mmc-status'))
    .toContainText('Directory Revision ' + latestDirectoryRevision);

  const writes = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const D = ws.directory;
    const console = new ws.term.TextConsole();
    const ps = new ws.ps.Session({ console });
    const domain = (await D.domain()).result;
    const partitionId = domain.namingContextPartitionId;
    const revision = async () => (await D.domain()).directoryRevision;
    const root = (await D.get({ objectId: domain.rootObjectId, partitionId })).result;
    const ouDn = 'OU=PS-Engineering,' + root.distinguishedName;
    const run = async (command: string, expectedFailure = false) => {
      ps.errors.length = 0;
      console.clear();
      await ps.execute(command);
      const errors = ps.errors.map((item: any) => ({ message: item.message, id: item.id }));
      if (expectedFailure ? !errors.length : errors.length) throw new Error(JSON.stringify({ command: command.split(' ')[0], errors }));
      return { output: console.text(), errors };
    };
    const find = (identity: string, type: string) => D.findIdentity(identity, type, partitionId);
    const startRevision = await revision();
    const whatIf = await run("New-ADOrganizationalUnit -Name PS-WhatIf -WhatIf");
    if (await revision() !== startRevision) throw new Error('WhatIf wrote to the Host');
    const unsupported = await run("New-ADUser -Name PS-Unsupported -Department Research", true);
    if (await revision() !== startRevision) throw new Error('Unsupported parameter partially committed');

    await run("New-ADOrganizationalUnit -Name PS-Engineering -Description 'Engineering'");
    await run("New-ADGroup -Name PS-Readers -GroupScope Global -GroupCategory Security -Path '" + ouDn + "'");
    await run("New-ADUser -Name PS-Alice -SamAccountName ps-alice -GivenName Alice -Path '" + ouDn + "'");
    await run("New-ADComputer -Name PS-CLIENT -Path '" + ouDn + "'");
    const createdUser = await find('ps-alice', 'user');
    if (!createdUser || D.attribute(createdUser, 'userAccountControl')[0] !== 514) throw new Error('New User must begin disabled');
    await run("Set-ADUser -Identity ps-alice -DisplayName 'Alice Engineering' -Replace @{description='PS write'}");
    const changed = await find('ps-alice', 'user');
    const description = D.attribute(changed, 'description')[0];
    const displayName = D.attribute(changed, 'displayName')[0];

    const ldapAnd = await run("Get-ADUser -LDAPFilter '(&(objectCategory=person)(objectClass=user)(sAMAccountName=ps-*)(description=PS*))'");
    const ldapPersonCategory = await run("Get-ADUser -LDAPFilter '(objectCategory=person)'");
    const ldapOr = await run("Get-ADUser -LDAPFilter '(|(sAMAccountName=ps-alice)(sAMAccountName=missing))'");
    const ldapNot = await run("Get-ADUser -LDAPFilter '(!(description=not-this*))'");
    const ldapPresence = await run("Get-ADUser -LDAPFilter '(description=*)'");
    const ldapSubstring = await run("Get-ADUser -LDAPFilter '(description=*S write*)'");
    const ldapScope = await run("Get-ADObject -LDAPFilter '(objectClass=*)' -SearchBase '" + ouDn + "' -SearchScope OneLevel");
    const ldapBase = await run("Get-ADObject -LDAPFilter '(objectClass=organizationalUnit)' -SearchBase '" + ouDn + "' -SearchScope Base");
    const ldapSubtree = await run("Get-ADObject -LDAPFilter '(objectClass=*)' -SearchBase '" + ouDn + "' -SearchScope Subtree");
    if (!ldapAnd.output.includes('ps-alice') || !ldapPersonCategory.output.includes('ps-alice') || !ldapOr.output.includes('ps-alice')
      || !ldapNot.output.includes('ps-alice') || !ldapPresence.output.includes('ps-alice')
      || !ldapSubstring.output.includes('ps-alice') || !ldapScope.output.includes('PS-Readers')
      || !ldapBase.output.includes('PS-Engineering') || !ldapSubtree.output.includes('PS-Readers')) {
      throw new Error('Hosted LDAPFilter AND/OR/NOT/presence/substring or Base/OneLevel/Subtree search returned unexpected results.');
    }

    const beforeBatch = await revision();
    await run("Add-ADGroupMember -Identity PS-Readers -Members ps-alice,PS-CLIENT$", true);
    if (await revision() !== beforeBatch) throw new Error('Unsupported batch membership partially committed');
    await run("Add-ADGroupMember -Identity PS-Readers -Members ps-alice");
    const group = await find('PS-Readers', 'group');
    const members = (await D.members(group.id)).result.members.map((row: any) => row.object.id);
    if (!members.includes(createdUser.id)) throw new Error('Group member not persisted');
    const groupDn = group.distinguishedName;
    const userDn = createdUser.distinguishedName;
    const memberOfFilter = await run("Get-ADUser -LDAPFilter '(memberOf=" + groupDn + ")'");
    const memberFilter = await run("Get-ADGroup -LDAPFilter '(member=" + userDn + ")'");
    if (!memberOfFilter.output.includes('ps-alice') || !memberFilter.output.includes('PS-Readers')) {
      throw new Error('LDAP linked membership filters did not return the expected user and group.');
    }
    await run("Remove-ADGroupMember -Identity PS-Readers -Members ps-alice -Confirm:$false");
    const removedMembers = (await D.members(group.id)).result.members.map((row: any) => row.object.id);
    // Keep a separate domain-group membership for member-machine token refresh tests.
    await run("Add-ADGroupMember -Identity PS-Readers -Members Administrator");
    const logonTokenGroup = await find('PS-Readers', 'group');
    const logonTokenGroupSid = logonTokenGroup.objectSid;

    await run("Rename-ADObject -Identity '" + changed.distinguishedName + "' -NewName PS-Alice-Renamed");
    await run("Move-ADObject -Identity '" + (await find('ps-alice', 'user')).distinguishedName + "' -TargetPath 'CN=Users," + root.distinguishedName + "'");
    const moved = await find('ps-alice', 'user');
    const computer = await find('PS-CLIENT$', 'computer');
    if (!computer) throw new Error('Computer creation failed');
    const ldapComputerCategory = await run("Get-ADComputer -LDAPFilter '(objectCategory=computer)'");
    if (!ldapComputerCategory.output.includes('PS-CLIENT')) throw new Error('objectCategory=computer did not find the computer object.');
    await run("Set-ADObject -Identity '" + computer.distinguishedName + "' -Description 'Managed computer'");
    await run("Remove-ADComputer -Identity 'PS-CLIENT$' -Confirm:$false");
    const deletedComputer = await find('PS-CLIENT$', 'computer');

    // Credential creation and enabling are intentionally separate Host commits.
    // Use a synthetic Lab password only, never an actual user credential.
    const alicePassword = 'Hosted-PS-User!2026';
    await run("Set-ADAccountPassword -Identity ps-alice -Reset -NewPassword (ConvertTo-SecureString '" + alicePassword + "' -AsPlainText -Force)");
    await run("Enable-ADAccount -Identity ps-alice");
    // Configure the real Default Domain Policy through the Host GPO write path;
    // lockout is disabled by default, so the test must not assume a threshold.
    const defaultDomainPolicy = (await D.gpos()).result.find((item: any) =>
      item.object.attributes.displayName?.some((value: any) => value.value === 'Default Domain Policy'));
    if (!defaultDomainPolicy) throw new Error('Default Domain Policy was not found.');
    const lockoutTemplate = '[System Access]\r\nLockoutBadCount = 5\r\nLockoutDuration = 15\r\nResetLockoutCount = 15\r\n';
    const policyWrite = await D.updateGpoPolicy({
      gpoObjectId: defaultDomainPolicy.object.id, category: 'computer',
      relativePath: 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf',
      contentBase64: btoa(lockoutTemplate)
    }, await revision());
    if (!policyWrite.ok) throw new Error('Could not configure Default Domain Policy lockout settings: ' + JSON.stringify(policyWrite));
    const policy = await D.accountLockoutPolicy();
    if (policy.threshold !== 5 || policy.durationMs !== 900000 || policy.observationWindowMs !== 900000) {
      throw new Error('Unexpected effective lockout policy: ' + JSON.stringify(policy));
    }
    await D.signOut();
    await D.signIn('ps-alice', alicePassword);
    await D.signOut();
    for (let attempt = 0; attempt < 5; attempt += 1) {
      let failureCode: string | undefined;
      try { await D.signIn('ps-alice', 'Wrong-Hosted-Password!2026'); }
      catch (cause: any) { failureCode = cause?.code; }
      const expectedCode = attempt === 4 ? 'ACCOUNT_LOCKED' : 'INVALID_CREDENTIALS';
      if (failureCode !== expectedCode) throw new Error('Unexpected lockout response: ' + failureCode);
    }
    let lockedCorrectPasswordRejected = false;
    try { await D.signIn('ps-alice', alicePassword); }
    catch (cause: any) { lockedCorrectPasswordRejected = cause?.code === 'ACCOUNT_LOCKED'; }
    if (!lockedCorrectPasswordRejected) throw new Error('Correct password must be rejected while the Domain account is locked.');
    // Query and recover the locked account as a separate authorized administrator.
    await D.signIn('Administrator', 'Hosted-Test-Local!2026');
    const lockedUser = await find('ps-alice', 'user');
    const lockedTime = D.attribute(lockedUser, 'lockoutTime')[0];
    const badCount = D.attribute(lockedUser, 'badPwdCount')[0];
    if (!(lockedTime > 0) || badCount !== 5) {
      throw new Error('Host lockout attributes were missing from the authorized projection: ' + JSON.stringify({ lockedTime, badCount }));
    }
    const lockedSearch = await run('Search-ADAccount -LockedOut -UsersOnly');
    if (!lockedSearch.output.includes('ps-alice')) throw new Error('Search-ADAccount -LockedOut did not return the locked user: ' + lockedSearch.output);
    await run('Unlock-ADAccount -Identity ps-alice -Confirm:$false');
    const unlockedSearch = await run('Search-ADAccount -LockedOut -UsersOnly');
    if (unlockedSearch.output.includes('ps-alice')) throw new Error('Unlocked user was still listed as locked.');
    await D.signOut();
    await D.signIn('ps-alice', alicePassword);
    const ordinarySession = await D.session();
    if (!ordinarySession.authenticated || ordinarySession.principalSid !== createdUser.objectSid) {
      throw new Error('The denied-write test must run as the ordinary domain user.');
    }
    const beforeDenied = await revision();
    const denied = await run("Set-ADGroup -Identity PS-Readers -Description 'Unauthorized change'", true);
    if (await revision() !== beforeDenied) throw new Error('Denied write changed the directory revision');
    await D.signOut();
    await D.signIn('Administrator', 'Hosted-Test-Local!2026');
    await run("Disable-ADAccount -Identity ps-alice");
    const disabled = await find('ps-alice', 'user');
    return {
      whatIf: whatIf.output, unsupported: unsupported.errors.length, denied: denied.errors,
      displayName, description, memberAdded: members.includes(createdUser.id),
      memberRemoved: !removedMembers.includes(createdUser.id), movedDn: moved.distinguishedName,
      logonTokenGroupSid, deletedComputer, disabled: !!(D.attribute(disabled, 'userAccountControl')[0] & 2),
      revision: await revision(), legacyDirectory: ws.state.ad
    };
  });
  expect(writes.whatIf).toContain('What if:');
  expect(writes.unsupported).toBeGreaterThan(0);
  expect(writes.denied.some((error: any) => /DIRECTORY_NOT_AUTHORIZED|Write Property/i.test(JSON.stringify(error)))).toBe(true);
  expect(writes.displayName).toBe('Alice Engineering');
  expect(writes.description).toBe('PS write');
  expect(writes.memberAdded).toBe(true);
  expect(writes.memberRemoved).toBe(true);
  expect(writes.movedDn).toMatch(/^CN=PS-Alice-Renamed,CN=Users,/i);
  expect(writes.deletedComputer).toBeNull();
  expect(writes.disabled).toBe(true);
  expect(writes.legacyDirectory).toBeNull();
  // ADSI Edit must expose the same objects and paths written by PowerShell.
  // GPMC is a separate MMC window and may currently be the active top-level window.
  const adsieditWindow = hostedAdsiedit.locator('xpath=..');
  await adsieditWindow.locator('.win-titlebar .win-title').click();
  await expect(adsieditWindow).toHaveClass(/active/);
  await adsieditTree.getByText('DC=integration,DC=example,DC=test', { exact: true }).click();
  const adsieditList = hostedAdsiedit.locator('.mmc-listwrap');
  await expect(adsieditList).toContainText('AA-Hosted-Integration');
  await expect(adsieditList).toContainText('PS-Engineering');
  await adsieditTree.getByText('PS-Engineering', { exact: true }).click();
  await expect(adsieditList).toContainText('PS-Readers');
  await adsieditList.getByText('PS-Readers', { exact: true }).dblclick();
  const adsieditProperties = runtime.locator('.adsiedit-properties');
  await expect(adsieditProperties).toBeVisible();
  await expect(adsieditProperties).toContainText('CN=PS-Readers,OU=PS-Engineering,DC=integration,DC=example,DC=test');
  await expect(adsieditProperties).toContainText('groupType');
  await expect(adsieditProperties).toContainText('objectClass');
  await expect(adsieditProperties).toContainText('CN=Group,CN=Schema,CN=Configuration,DC=integration,DC=example,DC=test');
  await adsieditProperties.locator('button.btn-sm').filter({ hasText: 'Close' }).click();
  await expect(adsieditProperties).toHaveCount(0);

  // The ADUC window was opened before these PowerShell mutations. It must
  // refresh from the same Host directory without copying it into WS.state.ad.
  const aduc = runtime.locator('.hosted-aduc');
  const aducWindow = aduc.locator('xpath=..');
  // GPMC is a separate MMC window. Activate ADUC through its visible title bar
  // before interacting with the tree underneath the other console window.
  // Avoid the 12px top-left resize hit target; click the actual title label.
  await aducWindow.locator('.win-titlebar .win-title').click();
  await expect(aducWindow).toHaveClass(/active/);
  const tree = aduc.locator('.mmc-tree');
  const list = aduc.locator('.mmc-listwrap');
  await expect(aduc.locator('.mmc-status')).toContainText('Directory Revision ' + writes.revision);
  const usersTreeDiagnostics = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const domain = (await ws.directory.domain()).result;
    const objects = await ws.directory.searchAll({ partitionId: domain.namingContextPartitionId, scope: 'subtree' });
    const users = objects.objects.filter((object: any) => object.rdnValue.toLowerCase() === 'users');
    const tree = document.querySelector('.hosted-aduc .mmc-tree');
    return {
      treeText: tree?.textContent || '',
      users: users.map((object: any) => ({
        id: object.id, objectClasses: object.objectClasses,
        parentId: object.parentId, distinguishedName: object.distinguishedName
      }))
    };
  });
  if (!usersTreeDiagnostics.users.length) throw new Error('Host Directory has no Users container: ' + JSON.stringify(usersTreeDiagnostics));
  if (!usersTreeDiagnostics.treeText.includes('Users')) throw new Error('ADUC tree did not render the Host Users container: ' + JSON.stringify(usersTreeDiagnostics));
  await tree.getByText('Users', { exact: true }).click();
  await expect(list).toContainText('PS-Alice-Renamed');
  await tree.getByText('PS-Engineering', { exact: true }).click();
  await expect(list).toContainText('PS-Readers');
  await expect(list).not.toContainText('PS-CLIENT');

  // Exercise the production MMC tree and Win32 dialogs, not direct fixture
  // writes. PowerShell must immediately observe the objects created by ADUC.
  await tree.getByText('integration.example.test', { exact: true }).click();
  await aduc.locator('button[title="Create a new organizational unit in the current container"]').click();
  const dialog = runtime.locator('.aduc-dlg');
  await expect(dialog).toContainText('New Object - Organizational Unit');
  await dialog.getByLabel('name', { exact: true }).fill('GUI-Training');
  await dialog.getByLabel('description', { exact: true }).fill('Created using ADUC');
  await dialog.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(tree.getByText('GUI-Training', { exact: true })).toBeVisible();
  await tree.getByText('GUI-Training', { exact: true }).click();

  await aduc.locator('button[title="Create a new user in the current container"]').click();
  await expect(dialog).toContainText('New Object - User');
  await dialog.getByLabel('name', { exact: true }).fill('GUI-Student');
  await dialog.getByLabel('sam', { exact: true }).fill('gui-student');
  await dialog.getByLabel('givenName', { exact: true }).fill('Student');
  await dialog.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(list.getByText('GUI-Student', { exact: true })).toBeVisible();
  await list.getByText('GUI-Student', { exact: true }).dblclick();
  await expect(dialog).toContainText('GUI-Student Properties');
  await dialog.getByLabel('description', { exact: true }).fill('Edited using ADUC');
  await dialog.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(list).toContainText('Edited using ADUC');

  const guiResult = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const D = ws.directory;
    const domain = (await D.domain()).result;
    const user = await D.findIdentity('gui-student', 'user', domain.namingContextPartitionId);
    const console = new ws.term.TextConsole();
    const ps = new ws.ps.Session({ console });
    await ps.execute('Get-ADUser -Identity gui-student -Properties Description');
    return { dn: user.distinguishedName, description: D.attribute(user, 'description')[0],
      disabled: !!(D.attribute(user, 'userAccountControl')[0] & 2), output: console.text(),
      errors: ps.errors.map((item: any) => item.message), legacyDirectory: ws.state.ad };
  });
  expect(guiResult.dn).toMatch(/^CN=GUI-Student,OU=GUI-Training,/i);
  expect(guiResult.description).toBe('Edited using ADUC');
  expect(guiResult.disabled).toBe(true);
  expect(guiResult.errors).toEqual([]);
  expect(guiResult.output).toContain('gui-student');
  expect(guiResult.legacyDirectory).toBeNull();

  // Open the security projection in the existing ADUC MMC. Use the actual
  // permission-entry dialog and compare the resulting descriptor to Host.
  const security = runtime.locator('.hosted-aduc-security');
  const openSecurity = async () => {
    await list.getByText('GUI-Student', { exact: true }).click();
    await aduc.locator('button[title="Security settings"]').click();
    await expect(security).toContainText('GUI-Student - Security');
    await security.getByRole('button', { name: 'Advanced…', exact: true }).click();
    await expect(security).toContainText('Advanced Security Settings for GUI-Student');
  };
  const aclFixture = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const D = ws.directory;
    const domain = (await D.domain()).result;
    const user = await D.findIdentity('gui-student', 'user', domain.namingContextPartitionId);
    const trustee = await D.findIdentity('ps-alice', 'user', domain.namingContextPartitionId);
    const before = await D.effectiveSecurity(user.id);
    return { id: user.id, trusteeSid: trustee.objectSid, beforeDacl: before.result.explicit.dacl.length };
  });
  const readAcl = () => runtime.evaluate(async id => {
    const D = (window as typeof window & { WS: any }).WS.directory;
    return (await D.effectiveSecurity(id)).result;
  }, aclFixture.id);

  await openSecurity();
  await expect(security).toContainText('Owner:');
  await expect(security.locator('.hosted-acl-entries')).toContainText('Inherited');
  await security.getByRole('button', { name: 'Check access', exact: true }).click();
  await expect(security.locator('.hosted-effective-access-result')).toHaveValue(/^Granted/);
  await security.getByRole('button', { name: 'Add…', exact: true }).click();
  await expect(dialog).toContainText('Permission Entry for GUI-Student');
  await dialog.getByLabel('trusteeSid', { exact: true }).fill(aclFixture.trusteeSid);
  await dialog.getByLabel('accessMask', { exact: true }).fill('0x00000020');
  await dialog.getByLabel('objectTypeGuid', { exact: true }).fill('bf967950-0de6-11d0-a285-00aa003049e2');
  await dialog.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(security).toHaveCount(0);
  const added = await readAcl();
  expect(added.explicit.dacl).toHaveLength(aclFixture.beforeDacl + 1);
  expect(added.explicit.dacl.at(-1)).toMatchObject({
    trusteeSid: aclFixture.trusteeSid, aceType: 'allow', accessMask: 32,
    objectTypeGuid: 'bf967950-0de6-11d0-a285-00aa003049e2', inherited: false
  });

  await openSecurity();
  await security.locator('[data-id="dacl:explicit:' + aclFixture.beforeDacl + '"]').click();
  await security.getByRole('button', { name: 'Remove…', exact: true }).click();
  await expect(dialog).toContainText('Remove Permission Entry');
  await dialog.getByRole('button', { name: 'Yes', exact: true }).click();
  await expect(security).toHaveCount(0);
  expect((await readAcl()).explicit.dacl).toHaveLength(aclFixture.beforeDacl);

  await openSecurity();
  await security.getByRole('button', { name: 'Disable inheritance…', exact: true }).click();
  await dialog.getByRole('button', { name: 'Yes', exact: true }).click();
  await expect(security).toHaveCount(0);
  const protectedAcl = await readAcl();
  expect(protectedAcl.explicit.controlFlags).toContain('DACL_PROTECTED');
  expect(protectedAcl.inherited.dacl).toEqual([]);
  await openSecurity();
  await security.getByRole('button', { name: 'Enable inheritance…', exact: true }).click();
  await dialog.getByRole('button', { name: 'Yes', exact: true }).click();
  await expect(security).toHaveCount(0);
  expect((await readAcl()).inherited.dacl.length).toBeGreaterThan(0);

  // Exercise the Owner operation through the real Advanced Security dialog.
  // Host derives the owner SID from the current authenticated session.
  const administratorSid = await runtime.evaluate(async () =>
    (await (window as typeof window & { WS: any }).WS.directory.session()).principalSid);
  await openSecurity();
  await security.getByRole('button', { name: 'Take ownership…', exact: true }).click();
  await expect(dialog).toContainText('Take Ownership');
  await dialog.getByRole('button', { name: 'Yes', exact: true }).click();
  await expect(security).toHaveCount(0);
  expect((await readAcl()).explicit.ownerSid).toBe(administratorSid);

  // Legacy tools must not fabricate a second directory or report success
  // for domain capabilities that the Host has not implemented.
  const legacyBoundary = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const before = JSON.stringify(ws.state);
    const revision = (await ws.directory.domain()).directoryRevision;
    const outcomes = [];
    for (const [name, args] of [
      ['whoami', ['/all']], ['dcdiag', []], ['net', ['user']],
      ['net', ['group']], ['net', ['accounts', '/domain']],
      ['gpupdate', ['/force']], ['gpresult', ['/r']]
    ] as Array<[string, string[]]>) {
      let output = '';
      const code = await ws.term.native(name).run(args, { writeLine: (line: string) => { output += line + '\n'; } });
      outcomes.push({ command: [name, ...args].join(' '), code, output });
    }
    let rejectedImport = false;
    try { ws.store.importJSON(JSON.stringify({ meta: {}, ad: {} })); } catch { rejectedImport = true; }
    const reset = ws.labs.start('unused');
    let rejectedSnapshot = false;
    try {
      await ws.runtime.persistState({ ...ws.state, ad: { objects: [] } });
    } catch (cause: any) { rejectedSnapshot = cause.code === 'LegacyDirectoryNotSupported'; }
    return { outcomes, rejectedImport, rejectedSnapshot, reset, unchanged: before === JSON.stringify(ws.state),
      sameRevision: revision === (await ws.directory.domain()).directoryRevision };
  });
  const hostedReads = new Map([
    ['whoami /all', 'USER INFORMATION'],
    ['net user', 'User accounts for'],
    ['net group', 'Group Accounts for'],
    ['net accounts /domain', 'Lockout observation window']
  ]);
  for (const outcome of legacyBoundary.outcomes) {
    const heading = hostedReads.get(outcome.command);
    if (heading) {
      expect(outcome.code, outcome.command + outcome.output).toBe(0);
      expect(outcome.output).toContain(heading);
      continue;
    }
    expect(outcome.code).not.toBe(0);
    expect(outcome.output).toContain('not implemented for Hosted domain services');
  }
  expect(legacyBoundary).toMatchObject({
    rejectedImport: true, rejectedSnapshot: true, reset: { ok: false },
    unchanged: true, sameRevision: true
  });

  // An open property dialog must not survive a sign-out or keep the old
  // identity's writable fields visible.
  await list.getByText('GUI-Student', { exact: true }).dblclick();
  await expect(dialog).toBeVisible();
  await runtime.evaluate(async () => {
    await (window as typeof window & { WS: any }).WS.directory.signOut();
  });
  await expect(dialog).toHaveCount(0);
  await expect(aduc.locator('.mmc-status')).toContainText('Sign in');
  await expect(aduc).not.toContainText('GUI-Student');
  await expect(tree.getByText('GUI-Training', { exact: true })).toHaveCount(0);

  // A separate Machine discovers the DC without a directory session or
  // access to the DC's Runtime snapshot. DNS must use its configured NIC.
  await page.locator('.machine-tab').nth(1).click();
  let clientFrame = await getRuntimeFrame(page, 'server-02');
  await setTestLocalPassword(clientFrame, 'Hosted-Test-Client!2026');
  await expectPersistedPowerState(page, 'server-02', 'running');
  const discovered = await clientFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    await ws.net.shared.setDns('nic-server-02', { dnsServers: ['192.168.10.10'] });
    const session = await ws.directory.session();
    const result = await ws.directory.discoverControllers({
      domainDnsName: 'integration.example.test', siteName: 'Default-First-Site-Name'
    });
    const fallback = await ws.directory.discoverControllers({
      domainDnsName: 'integration.example.test', siteName: 'unregistered-site'
    });
    const validated = await ws.directory.locateController({ domainDnsName: 'integration.example.test', siteName: 'Default-First-Site-Name' });
    return { session, result, fallback, validated, legacyDirectory: ws.state.ad };
  });
  expect(discovered.session.authenticated).toBe(false);
  expect(discovered.result).toMatchObject({
    phase: 'dns-discovery', verified: false, ldapPing: 'not-implemented', dnsServer: '192.168.10.10',
    usedSiteName: 'default-first-site-name', usedGlobalFallback: false,
    candidates: [{ dnsHostName: 'server01.integration.example.test', addresses: ['192.168.10.10'], port: 389 }]
  });
  expect(discovered.fallback).toMatchObject({ usedGlobalFallback: true, srvQueryName: '_ldap._tcp.dc._msdcs.integration.example.test.' });
  expect(discovered.validated).toMatchObject({ phase: 'ldap-ping', verified: true, authenticated: false, trustEstablished: false,
    selected: { dnsHostName: 'server01.integration.example.test', address: '192.168.10.10', port: 389, dcSiteName: 'Default-First-Site-Name' } });
  expect(discovered.validated.selected.domainGuid).toMatch(/^[0-9a-f-]{36}$/i);
  expect(discovered.legacyDirectory).toBeNull();
  const preparation = await clientFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const originalDialog = ws.ui.dialog, originalMsgbox = ws.ui.msgbox;
    const messages: any[] = [];
    ws.ui.dialog = async (options: any) => {
      if (options.title === 'Computer Name/Domain Changes') {
        const fields = Array.from(options.content.querySelectorAll('input[type="text"]')) as HTMLInputElement[];
        const radios = Array.from(options.content.querySelectorAll('input[type="radio"]')) as HTMLInputElement[];
        fields[1].value = 'integration.example.test';
        radios[0].checked = true;
        radios[0].dispatchEvent(new Event('change', { bubbles: true }));
        return 'OK';
      }
      if (options.title === 'Windows Security') {
        const fields = Array.from(options.content.querySelectorAll('input')) as HTMLInputElement[];
        fields[0].value = 'Administrator';
        fields[1].value = 'Hosted-Test-Local!2026';
        return 'OK';
      }
      throw new Error('Unexpected System Properties dialog: ' + options.title);
    };
    ws.ui.msgbox = async (options: any) => { messages.push({ title: options.title, message: options.message, detail: options.detail }); return 'OK'; };
    try {
      const uiResult = await ws.cpl.nameDialog();
      if (!uiResult) throw new Error('System Properties did not complete Domain Join: ' + JSON.stringify(messages));
      const joinedStatus = await ws.directory.joinStatus();
      const localMembership = { domain: ws.state.system.domain, role: ws.state.system.domainRole };
      await ws.shell.restart();
      await ws.runtime.publishMachineFactsAndWait();
      const postRestartStatus = await ws.directory.joinStatus();
      const postRestartSystem = { domain: ws.state.system.domain, role: ws.state.system.domainRole,
        pendingReboot: [...ws.state.system.pendingReboot] };
      return { uiResult, joinedStatus, localMembership, postRestartStatus, postRestartSystem,
        session: await ws.directory.session(), legacyDirectory: ws.state.ad };
    } finally {
      ws.ui.dialog = originalDialog;
      ws.ui.msgbox = originalMsgbox;
    }
  });
  expect(preparation.uiResult).toBe(true);
  expect(preparation.joinedStatus).toMatchObject({ kind: 'account-provisioned', phase: 'joined',
    joined: true, trustEstablished: true, secureChannelState: 'established',
    domainDnsName: 'integration.example.test', domainNetbiosName: 'INTEGRATION' });
  expect(preparation.joinedStatus.domainGuid).toMatch(/^[0-9a-f-]{36}$/i);
  expect(Number.isSafeInteger(preparation.joinedStatus.directoryRevision)).toBe(true);
  expect(preparation.localMembership).toEqual({ domain: 'integration.example.test', role: 'MemberServer' });
  expect(preparation.postRestartStatus).toMatchObject({ joined: true, trustEstablished: true,
    domainDnsName: 'integration.example.test', domainNetbiosName: 'INTEGRATION',
    computerObjectId: preparation.joinedStatus.computerObjectId });
  expect(preparation.postRestartSystem).toMatchObject({ domain: 'integration.example.test', role: 'MemberServer', pendingReboot: [] });
  expect(preparation.session.authenticated).toBe(false);
  expect(preparation.legacyDirectory).toBeNull();

  // shell.restart() recreates the Hosted Runtime iframe. Reacquire the
  // member frame after the Host reports the persisted machine is running.
  clientFrame = await getRuntimeFrame(page, 'server-02');
  await expect(clientFrame.locator('#overlays .overlay.lock')).toBeVisible();

  // The member computer must accept a real Domain interactive logon after
  // restart, not only a local Administrator password.
  await clientFrame.locator('#overlays .overlay.lock').click();
  const memberLogin = clientFrame.locator('#overlays .overlay.login');
  await expect(memberLogin).toBeVisible();
  await memberLogin.locator('input[type="text"]').fill('INTEGRATION\\Administrator');
  await memberLogin.locator('input[type="password"]').fill('Hosted-Test-Local!2026');
  await memberLogin.locator('input[type="password"]').press('Enter');
  // The welcome message is transient and may be cleared during a Runtime
  // transition. The authoritative success condition is removal of the logon
  // overlay followed by the authenticated session assertions below.
  try {
    await expect(memberLogin).toHaveCount(0, { timeout: 20_000 });
  } catch {
    const diagnostic = await clientFrame.evaluate(async (input: { initial: string; afterFill: string }) => {
      const ws = (window as typeof window & { WS: any }).WS;
      return {
        session: { ...ws.session },
        directorySession: await ws.directory.session(),
        membership: await ws.directory.joinStatus(),
        machineDomain: ws.state.system.domain,
        machineRole: ws.state.system.domainRole
      };
    });
    throw new Error('Domain credentials were accepted but the sign-in overlay did not close: '
      + JSON.stringify(diagnostic));
  }
  const domainInteractiveLogon = await clientFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    return {
      session: { ...ws.session },
      directorySession: await ws.directory.session(),
      ticketCache: await ws.protocol.kerberos.listCache(),
      logonAudit: [...ws.state.events.logs.Security].reverse().find((event: any) => event.id === 4624)?.message || ''
    };
  });
  expect(domainInteractiveLogon.session).toMatchObject({
    loggedIn: true, principalName: 'Administrator', domain: 'integration.example.test',
    accountAuthority: 'domain', logonType: 2, logonTypeName: 'Interactive', authenticationType: 'kerberos'
  });
  expect(domainInteractiveLogon.session.principalSid).toMatch(/^S-1-5-21-/);
  expect(domainInteractiveLogon.session.tokenSids).toContain(domainInteractiveLogon.session.principalSid);
  expect(domainInteractiveLogon.session.tokenSids).toContain(writes.logonTokenGroupSid);
  expect(domainInteractiveLogon.directorySession).toMatchObject({
    authenticated: true, principalSid: domainInteractiveLogon.session.principalSid, authenticationType: 'kerberos'
  });
  expect(domainInteractiveLogon.ticketCache).toMatchObject({
    principalSid: domainInteractiveLogon.session.principalSid, realm: 'INTEGRATION.EXAMPLE.TEST'
  });
  expect(domainInteractiveLogon.ticketCache.tickets).toHaveLength(1);
  expect(domainInteractiveLogon.ticketCache.tickets[0]).toMatchObject({ kind: 'TGT', serverName: 'krbtgt/INTEGRATION.EXAMPLE.TEST' });
  const expectedDomainLogonId = '0x'
    + (domainInteractiveLogon.session.authenticationId.highPart >>> 0).toString(16).padStart(8, '0').toUpperCase()
    + ':0x'
    + (domainInteractiveLogon.session.authenticationId.lowPart >>> 0).toString(16).padStart(8, '0').toUpperCase();
  expect(domainInteractiveLogon.logonAudit).toContain('Logon Type:\t\t2 (Interactive)');
  expect(domainInteractiveLogon.logonAudit).toContain('Authentication Package:\t\tKerberos');
  expect(domainInteractiveLogon.logonAudit).toContain('Logon ID:\t\t' + expectedDomainLogonId);

  // Prepare the member's local RDP group and service while its domain session is live.
  const addedToRemoteDesktopUsers = await clientFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const domain = await ws.directory.domain();
    ws.sys.setRemoteDesktop(true, true);
    return ws.local.addDomainMember('Remote Desktop Users', domain.result.domainSid + '-512',
      'INTEGRATION\\\\Domain Admins');
  });
  expect(addedToRemoteDesktopUsers).toMatchObject({ ok: true });

  await page.locator('.machine-tab').nth(0).click();
  let rightsDcFrame = await getRuntimeFrame(page, 'server-01');
  const hostedRightsGpo = await rightsDcFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const D = ws.directory;
    if (!(await D.session()).authenticated) await D.signIn('Administrator', 'Hosted-Test-Local!2026');
    const domain = await D.domain();
    const created = await D.createGpo({
      displayName: 'Hosted User Rights Integration'
    }, domain.directoryRevision);
    const gpoObject = created.result.object;
    const policyText = '[Privilege Rights]\r\n'
      + 'SeRemoteInteractiveLogonRight = *' + domain.result.domainSid + '-512\r\n'
      + 'SeNetworkLogonRight = *' + domain.result.domainSid + '-512\r\n';
    const updated = await D.updateGpoPolicy({
      gpoObjectId: gpoObject.id,
      category: 'computer',
      relativePath: 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf',
      contentBase64: btoa(policyText)
    }, created.directoryRevision);
    const linked = await D.mutateGpoLink({
      action: 'link',
      scopeObjectId: domain.result.rootObjectId,
      gpoObjectId: gpoObject.id,
      order: 1,
      enabled: true,
      enforced: false
    }, updated.directoryRevision);
    return { gpoObjectId: gpoObject.id, domainSid: domain.result.domainSid };
  });

  const signInMemberDirectory = async () => {
    const session = await clientFrame.evaluate(async () => {
      const ws = (window as typeof window & { WS: any }).WS;
      await ws.directory.signIn('Administrator', 'Hosted-Test-Local!2026');
      return ws.directory.session();
    });
    expect(session).toMatchObject({ authenticated: true, authenticationType: 'kerberos' });
  };

  await page.locator('.machine-tab').nth(1).click();
  clientFrame = await getRuntimeFrame(page, 'server-02');
  await signInMemberDirectory();
  const firstHostedRightsRefresh = await clientFrame.evaluate(async (identity: any) => {
    const ws = (window as typeof window & { WS: any }).WS;
    const refresh = await ws.directory.refreshPolicies({ target: 'computer' });
    return {
      refresh,
      rights: ws.state.security.userRights,
      remoteInteractive: ws.sys.authorizeRemoteDesktopLogon(identity),
      network: ws.sec.authorizeLogonType(identity, 'Network'),
      interactive: ws.sec.authorizeLogonType(identity, 'Interactive')
    };
  }, domainInteractiveLogon.session);
  expect(firstHostedRightsRefresh.refresh.computer).toMatchObject({ ok: true });
  expect(firstHostedRightsRefresh.rights.SeRemoteInteractiveLogonRight)
    .toContain('*' + hostedRightsGpo.domainSid + '-512');
  expect(firstHostedRightsRefresh.rights.SeNetworkLogonRight)
    .toContain('*' + hostedRightsGpo.domainSid + '-512');
  expect(firstHostedRightsRefresh.remoteInteractive).toMatchObject({
    ok: true, logonType: 10, logonTypeName: 'RemoteInteractive'
  });
  expect(firstHostedRightsRefresh.network).toMatchObject({
    ok: true, logonType: 3, logonTypeName: 'Network'
  });
  expect(firstHostedRightsRefresh.interactive).toMatchObject({
    ok: true, logonType: 2, logonTypeName: 'Interactive'
  });

  await page.locator('.machine-tab').nth(0).click();
  rightsDcFrame = await getRuntimeFrame(page, 'server-01');
  await rightsDcFrame.evaluate(async (input: { gpoObjectId: string; domainSid: string }) => {
    const ws = (window as typeof window & { WS: any }).WS;
    const D = ws.directory;
    if (!(await D.session()).authenticated) await D.signIn('Administrator', 'Hosted-Test-Local!2026');
    const domain = await D.domain();
    const policyText = '[Privilege Rights]\r\n'
      + 'SeRemoteInteractiveLogonRight = *' + input.domainSid + '-512\r\n'
      + 'SeDenyRemoteInteractiveLogonRight = *' + input.domainSid + '-512\r\n'
      + 'SeNetworkLogonRight = *' + input.domainSid + '-512\r\n'
      + 'SeDenyNetworkLogonRight = *' + input.domainSid + '-512\r\n';
    await D.updateGpoPolicy({
      gpoObjectId: input.gpoObjectId,
      category: 'computer',
      relativePath: 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf',
      contentBase64: btoa(policyText)
    }, domain.directoryRevision);
  }, { gpoObjectId: hostedRightsGpo.gpoObjectId, domainSid: hostedRightsGpo.domainSid });

  await page.locator('.machine-tab').nth(1).click();
  clientFrame = await getRuntimeFrame(page, 'server-02');
  await signInMemberDirectory();
  const deniedHostedRightsRefresh = await clientFrame.evaluate(async (identity: any) => {
    const ws = (window as typeof window & { WS: any }).WS;
    const refresh = await ws.directory.refreshPolicies({ target: 'computer' });
    return {
      refresh,
      remoteInteractive: ws.sys.authorizeRemoteDesktopLogon(identity),
      network: ws.sec.authorizeLogonType(identity, 'Network')
    };
  }, domainInteractiveLogon.session);
  expect(deniedHostedRightsRefresh.refresh.computer).toMatchObject({ ok: true });
  expect(deniedHostedRightsRefresh.remoteInteractive)
    .toMatchObject({ ok: false, code: 'RemoteInteractiveLogonDenied' });
  expect(deniedHostedRightsRefresh.network)
    .toMatchObject({ ok: false, code: 'LogonTypeDenied', userRight: 'SeDenyNetworkLogonRight' });

  await page.locator('.machine-tab').nth(0).click();
  rightsDcFrame = await getRuntimeFrame(page, 'server-01');
  const unlinkedHostedRightsGpo = await rightsDcFrame.evaluate(async (gpoObjectId: string) => {
    const ws = (window as typeof window & { WS: any }).WS;
    const D = ws.directory;
    if (!(await D.session()).authenticated) await D.signIn('Administrator', 'Hosted-Test-Local!2026');
    const domain = await D.domain();
    return D.mutateGpoLink({
      action: 'unlink',
      scopeObjectId: domain.result.rootObjectId,
      gpoObjectId
    }, domain.directoryRevision);
  }, hostedRightsGpo.gpoObjectId);
  expect(unlinkedHostedRightsGpo).toMatchObject({
    ok: true,
    result: {
      action: 'unlink',
      scopeObjectId: expect.any(String),
      gpoObjectId: hostedRightsGpo.gpoObjectId,
      link: null
    }
  });

  await page.locator('.machine-tab').nth(1).click();
  clientFrame = await getRuntimeFrame(page, 'server-02');
  await signInMemberDirectory();
  const revokedHostedRightsRefresh = await clientFrame.evaluate(async (identity: any) => {
    const ws = (window as typeof window & { WS: any }).WS;
    const refresh = await ws.directory.refreshPolicies({ target: 'computer' });
    return {
      refresh,
      rights: ws.state.security.userRights,
      remoteInteractive: ws.sys.authorizeRemoteDesktopLogon(identity),
      network: ws.sec.authorizeLogonType(identity, 'Network')
    };
  }, domainInteractiveLogon.session);
  expect(revokedHostedRightsRefresh.refresh.computer).toMatchObject({ ok: true });
  expect(revokedHostedRightsRefresh.rights.SeRemoteInteractiveLogonRight).toBeUndefined();
  expect(revokedHostedRightsRefresh.rights.SeDenyRemoteInteractiveLogonRight).toBeUndefined();
  expect(revokedHostedRightsRefresh.rights.SeNetworkLogonRight).toBeUndefined();
  expect(revokedHostedRightsRefresh.rights.SeDenyNetworkLogonRight).toBeUndefined();
  expect(revokedHostedRightsRefresh.remoteInteractive).toMatchObject({
    ok: true, logonType: 10, logonTypeName: 'RemoteInteractive'
  });
  expect(revokedHostedRightsRefresh.network).toMatchObject({
    ok: true, logonType: 3, logonTypeName: 'Network'
  });

  // Switching the selected Machine destroys its old Runtime iframe. A
  // Directory Session is not an interactive Windows logon session, so restore
  // the member's shell identity before testing same-session Unlock semantics.
  // This test requires a fresh interactive logon, not a resume of any
  // stale shell session left by the prior iframe lifecycle.
  await clientFrame.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    ws.shell.signOut();
    ws.session = { loggedIn: false, user: null, domain: null, logonTime: null, resume: false };
  });
  const lockOverlay = clientFrame.locator('#overlays .overlay.lock');
  await expect(lockOverlay).toBeVisible();
  await lockOverlay.click();
  const shellLogin = clientFrame.locator('#overlays .overlay.login');
  await expect(shellLogin).toBeVisible();
  await shellLogin.getByPlaceholder('User name', { exact: true }).fill('INTEGRATION\\Administrator');
  await shellLogin.getByPlaceholder('Password', { exact: true }).fill('Hosted-Test-Local!2026');
  await shellLogin.getByPlaceholder('Password', { exact: true }).press('Enter');
  await expect(shellLogin).toHaveCount(0, { timeout: 20_000 });
  const domainUnlockSession = await clientFrame.evaluate(() => ({
    ...((window as typeof window & { WS: any }).WS.session)
  }));
  expect(domainUnlockSession).toMatchObject({
    loggedIn: true,
    accountAuthority: 'domain',
    authenticationType: 'kerberos',
    logonType: 2,
    logonTypeName: 'Interactive'
  });
  const expectedUnlockLogonId = '0x'
    + (domainUnlockSession.authenticationId.highPart >>> 0).toString(16).padStart(8, '0').toUpperCase()
    + ':0x'
    + (domainUnlockSession.authenticationId.lowPart >>> 0).toString(16).padStart(8, '0').toUpperCase();

  // A different valid account cannot unlock another principal's existing desktop.
  const logon4624BeforeUnlock = await clientFrame.evaluate(() =>
    (window as typeof window & { WS: any }).WS.state.events.logs.Security.filter((event: any) => event.id === 4624).length
  );
  await clientFrame.evaluate(() => (window as typeof window & { WS: any }).WS.shell.lockSession());
  await expect(clientFrame.locator('#overlays .overlay.lock')).toBeVisible();
  await clientFrame.locator('#overlays .overlay.lock').click();
  const unlockLogin = clientFrame.locator('#overlays .overlay.login');
  await expect(unlockLogin).toBeVisible();
  // Wait for the asynchronous Host join-status lookup to settle the initial
  // NetBIOS qualifier before entering an explicitly local identity.
  await expect(unlockLogin.getByPlaceholder('User name', { exact: true }))
    .toHaveValue('INTEGRATION\\Administrator');
  const localUnlockProbe = await clientFrame.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    const localAdmin = ws.local?.user('Administrator');
    return { machineName: ws.sys.name, isDomainController: ws.sys.isDC(),
      domainRole: ws.state.system.domainRole, localSamAvailable: ws.local?.available(),
      localAdminExists: !!localAdmin, localAdminEnabled: localAdmin?.enabled,
      localAdminPasswordMatches: ws.state.system.adminPassword === 'Hosted-Test-Client!2026',
      localAdminPasswordAccepted: ws.local?.verify('Administrator', 'Hosted-Test-Client!2026')?.ok === true,
      qualifiedLookupExists: !!ws.local?.user('.\\Administrator') };
  });
  expect(localUnlockProbe).toMatchObject({ isDomainController: false, localSamAvailable: true,
    localAdminExists: true, localAdminEnabled: true, localAdminPasswordMatches: true,
    localAdminPasswordAccepted: true, qualifiedLookupExists: true });
  await unlockLogin.getByPlaceholder('User name', { exact: true }).fill('.\\Administrator');
  await unlockLogin.getByPlaceholder('Password', { exact: true }).fill('Hosted-Test-Client!2026');
  await unlockLogin.getByPlaceholder('Password', { exact: true }).press('Enter');
  await expect(unlockLogin.locator('.msg')).toHaveText(/do not match the account that locked this session/i);
  const rejectedUnlock = await clientFrame.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    return { loggedIn: ws.session.loggedIn, resume: ws.session.resume, principalSid: ws.session.principalSid,
      latestFailure: [...ws.state.events.logs.Security].reverse().find((event: any) => event.id === 4625)?.message || '' };
  });
  expect(rejectedUnlock).toMatchObject({
    loggedIn: false, resume: true, principalSid: domainUnlockSession.principalSid
  });
  expect(rejectedUnlock.latestFailure).toContain('7 (Unlock)');

  // The same principal resumes the existing session and retains its AuthenticationId.
  await unlockLogin.getByPlaceholder('User name', { exact: true }).fill('INTEGRATION\\Administrator');
  await unlockLogin.getByPlaceholder('Password', { exact: true }).fill('Hosted-Test-Local!2026');
  await unlockLogin.getByPlaceholder('Password', { exact: true }).press('Enter');
  await expect(unlockLogin).toHaveCount(0, { timeout: 20_000 });
  const resumedSession = await clientFrame.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    return {
      session: { ...ws.session },
      successCount: ws.state.events.logs.Security.filter((event: any) => event.id === 4624).length,
      lockEvent: [...ws.state.events.logs.Security].reverse().find((event: any) => event.id === 4800)?.message || '',
      unlockEvent: [...ws.state.events.logs.Security].reverse().find((event: any) => event.id === 4801)?.message || ''
    };
  });
  expect(resumedSession.session.loggedIn).toBe(true);
  expect(resumedSession.session.principalSid).toBe(domainUnlockSession.principalSid);
  expect(resumedSession.session.authenticationId).toEqual(domainUnlockSession.authenticationId);
  expect(resumedSession.successCount).toBe(logon4624BeforeUnlock);
  expect(resumedSession.lockEvent).toContain(expectedUnlockLogonId);
  expect(resumedSession.unlockEvent).toContain(expectedUnlockLogonId);
  // Preserve the actual token snapshot before switching the selected Machine.
  // The Host UI replaces its Runtime iframe on machine switches, so the old
  // in-memory session cannot be inspected through the newly-created frame.
  const previouslyIssuedTokenSids = [...domainInteractiveLogon.session.tokenSids];

  // Changing group membership does not rewrite an already-issued logon token.
  // The Host Directory mutation is executed by the active DC Runtime. A member
  // Runtime may query the directory but cannot impersonate an AD DS service host.
  await page.locator('.machine-tab').nth(0).click();
  const membershipDcFrame = await getRuntimeFrame(page, 'server-01');
  const groupRemoval = await membershipDcFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    await ws.directory.signIn('Administrator', 'Hosted-Test-Local!2026');
    const domain = (await ws.directory.domain()).result;
    const partitionId = domain.namingContextPartitionId;
    const groupLookup = await ws.directory.findIdentityWithRevision('PS-Readers', 'group', partitionId);
    const administratorLookup = await ws.directory.findIdentityWithRevision('Administrator', 'user', partitionId);
    if (!groupLookup || !administratorLookup) throw new Error('The group or Administrator object was not found.');
    if (groupLookup.directoryRevision !== administratorLookup.directoryRevision) {
      throw new Error('The Directory changed while resolving the group membership mutation target.');
    }
    const removed = await ws.directory.removeMember(groupLookup.object.id, administratorLookup.object.id,
      groupLookup.directoryRevision);
    if (!removed || !removed.result || removed.result.ok === false) {
      throw new Error('Host Directory group membership removal failed: ' + JSON.stringify(removed));
    }
    const remaining = await ws.directory.members(groupLookup.object.id);
    return {
      removed: true,
      administratorStillMember: remaining.result.members.some((item: any) => item.object.id === administratorLookup.object.id)
    };
  });
  expect(groupRemoval).toEqual({ removed: true, administratorStillMember: false });
  // The already-issued token is an immutable snapshot; the machine switch
  // recreates its iframe, so do not pretend the new Runtime owns that session.
  expect(previouslyIssuedTokenSids).toContain(writes.logonTokenGroupSid);

  // Return to the member machine. Its fresh Runtime starts at the lock screen;
  // the next interactive logon must rebuild the token from current membership.
  await page.locator('.machine-tab').nth(1).click();
  clientFrame = await getRuntimeFrame(page, 'server-02');

  // A fresh interactive logon rebuilds the token from current directory membership.
  await clientFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    await ws.directory.signOut();
    ws.shell.signOut();
  });
  await expect(clientFrame.locator('#overlays .overlay.lock')).toBeVisible();
  await clientFrame.locator('#overlays .overlay.lock').click();
  const refreshedGroupLogin = clientFrame.locator('#overlays .overlay.login');
  const refreshedUserField = refreshedGroupLogin.getByPlaceholder('User name', { exact: true });
  const refreshedUserInitial = await refreshedUserField.inputValue();
  await refreshedUserField.fill('INTEGRATION\\Administrator');
  const refreshedUserAfterFill = await refreshedUserField.inputValue();
  await refreshedGroupLogin.getByPlaceholder('Password', { exact: true }).fill('Hosted-Test-Local!2026');
  await refreshedGroupLogin.getByPlaceholder('Password', { exact: true }).press('Enter');
  // Welcome is transient; verify the authoritative desktop transition and
  // capture Host/Runtime state if the interactive logon is rejected or stalls.
  try {
    await expect(refreshedGroupLogin).toHaveCount(0, { timeout: 20_000 });
  } catch (cause) {
    const diagnostic = await clientFrame.evaluate(async () => {
      const ws = (window as typeof window & { WS: any }).WS;
      const safe = async (work: () => Promise<any>) => {
        let timer: number | undefined;
        try {
          return await Promise.race([
            work(),
            new Promise(resolve => { timer = window.setTimeout(() => resolve({ timeout: true }), 2_000); })
          ]);
        } catch (error: any) {
          return { error: error?.code || error?.message || String(error) };
        } finally {
          if (timer !== undefined) window.clearTimeout(timer);
        }
      };
      return {
        message: document.querySelector('#overlays .overlay.login .msg')?.textContent || '',
        attemptedUser: (document.querySelector('#overlays .overlay.login input[type="text"]') as HTMLInputElement | null)?.value || '',
        userFieldInitial: input.initial,
        userFieldAfterFill: input.afterFill,
        systemDomain: ws.state.system.domain,
        computerName: ws.sys.name,
        domainRole: ws.state.system.domainRole,
        runtimeStatus: ws.runtime?.status,
        directoryAvailable: ws.directory?.available?.(),
        signInError: ws.directory?.getLastSignInError?.() || null,
        membership: await safe(() => ws.directory.joinStatus()),
        directorySession: await safe(() => ws.directory.session()),
        ticketCache: await safe(() => ws.protocol.kerberos.listCache()),
        session: { ...ws.session }
      };
    }, { initial: refreshedUserInitial, afterFill: refreshedUserAfterFill });
    throw new Error('Refreshed domain logon did not complete: ' + JSON.stringify(diagnostic), { cause });
  }
  const refreshedToken = await clientFrame.evaluate(() => ({
    ...((window as typeof window & { WS: any }).WS.session)
  }));
  expect(refreshedToken.tokenSids).not.toContain(writes.logonTokenGroupSid);

  // A successful online sign-in refreshes the cached domain token too.
  // An offline sign-in after this point must not restore the removed group SID.
  const cacheAfterSignOut = await clientFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    ws.__originalDirectorySignIn = ws.directory.signIn;
    ws.directory.signIn = async () => {
      throw Object.assign(new Error('DC unavailable'), { code: 'DC_LOCATOR_NO_VERIFIED_CANDIDATE' });
    };
    await ws.directory.signOut();
    ws.shell.signOut();
    return ws.protocol.kerberos.listCache();
  });
  expect(cacheAfterSignOut.tickets).toHaveLength(0);
  await expect(clientFrame.locator('#overlays .overlay.lock')).toBeVisible();
  await clientFrame.locator('#overlays .overlay.lock').click();
  const refreshedCachedLogin = clientFrame.locator('#overlays .overlay.login');
  await refreshedCachedLogin.getByPlaceholder('User name', { exact: true }).fill('INTEGRATION\\Administrator');
  await refreshedCachedLogin.getByPlaceholder('Password', { exact: true }).fill('Hosted-Test-Local!2026');
  await refreshedCachedLogin.getByPlaceholder('Password', { exact: true }).press('Enter');
  try {
    await expect(refreshedCachedLogin.locator('.msg')).toHaveText(/Welcome/, { timeout: 15_000 });
    await expect(refreshedCachedLogin).toHaveCount(0, { timeout: 5_000 });
  } catch (cause) {
    const diagnostic = await clientFrame.evaluate(async () => {
      const ws = (window as typeof window & { WS: any }).WS;
      const records = Array.isArray(ws.state.domainLogonCache) ? ws.state.domainLogonCache : [];
      const safeVerify = await ws.sec.verifyCachedDomainLogon(
        'Administrator', 'Hosted-Test-Local!2026', ws.state.system.domain
      ).catch((error: any) => ({ error: error?.code || error?.message || String(error) }));
      return {
        message: document.querySelector('#overlays .overlay.login .msg')?.textContent || '',
        systemDomain: ws.state.system.domain,
        attemptedUser: (document.querySelector('#overlays .overlay.login input[type="text"]') as HTMLInputElement | null)?.value || '',
        cachedLogonsCount: ws.gpo?.effective?.('computer', 'CachedLogonsCount'),
        localCachedLogonsCount: ws.sec.policy().cachedLogonsCount,
        cacheRecords: records.map((item: any) => ({
          domainDnsName: item.domainDnsName, principalName: item.principalName,
          loginNames: item.loginNames, principalSid: item.principalSid,
          tokenSids: item.tokenSids, iterations: item.iterations,
          cachedAt: item.cachedAt, lastUsed: item.lastUsed
        })),
        cacheVerification: safeVerify,
        signInError: ws.directory?.getLastSignInError?.() || null,
        session: { loggedIn: ws.session?.loggedIn, principalSid: ws.session?.principalSid,
          authenticationType: ws.session?.authenticationType }
      };
    });
    throw new Error('Offline cached domain logon did not complete: ' + JSON.stringify(diagnostic), { cause });
  }
  const refreshedCachedToken = await clientFrame.evaluate(() => ({
    ...((window as typeof window & { WS: any }).WS.session)
  }));
  expect(refreshedCachedToken).toMatchObject({
    authenticationType: 'cached-interactive', isCachedLogon: true
  });
  expect(refreshedCachedToken.tokenSids).not.toContain(writes.logonTokenGroupSid);
  await clientFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    ws.directory.signIn = ws.__originalDirectorySignIn;
    delete ws.__originalDirectorySignIn;
  });

  // The member's actual Windows sign-in UI must reject both a locked account
  // and a disabled account even when each supplied password is correct.
  const rejectedDomainLogons = [];
  for (const attempt of [
    { username: 'INTEGRATION\\ps-locked', password: 'Hosted-Locked-User!2026', label: 'locked' },
    { username: 'INTEGRATION\\ps-alice', password: 'Hosted-PS-User!2026', label: 'disabled' }
  ]) {
    await clientFrame.evaluate(async () => {
      const ws = (window as typeof window & { WS: any }).WS;
      await ws.directory.signOut();
      ws.shell.signOut();
    });
    await expect(clientFrame.locator('#overlays .overlay.lock')).toBeVisible();
    await clientFrame.locator('#overlays .overlay.lock').click();
    const rejected = clientFrame.locator('#overlays .overlay.login');
    await rejected.getByPlaceholder('User name', { exact: true }).fill(attempt.username);
    await rejected.getByPlaceholder('Password', { exact: true }).fill(attempt.password);
    // Exercise the sign-in button explicitly. Enter-key submission is
    // covered by the keyboard-focused login tests; here the purpose is to
    // verify the rejected account state and its visible feedback.
    await rejected.locator('.pw button[title="Submit"]').click();
    await expect(rejected).toBeVisible();
    // Sign-in is asynchronous: wait for the KDC/Host response to update the
    // message instead of reading the initially empty element immediately.
    await expect(rejected.locator('.msg')).toHaveText(/incorrect|locked|disabled|unavailable/i, { timeout: 15_000 });
    const message = await rejected.locator('.msg').textContent();
    rejectedDomainLogons.push({ label: attempt.label, message });
  }
  expect(rejectedDomainLogons).toHaveLength(2);

  // Restore a valid Domain logon before continuing the group-membership tests.
  await clientFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    await ws.directory.signOut();
    ws.shell.signOut();
  });
  await expect(clientFrame.locator('#overlays .overlay.lock')).toBeVisible();
  await clientFrame.locator('#overlays .overlay.lock').click();
  const restoreDomainLogin = clientFrame.locator('#overlays .overlay.login');
  await restoreDomainLogin.getByPlaceholder('User name', { exact: true }).fill('INTEGRATION\\Administrator');
  await restoreDomainLogin.getByPlaceholder('Password', { exact: true }).fill('Hosted-Test-Local!2026');
  await restoreDomainLogin.getByPlaceholder('Password', { exact: true }).press('Enter');
  await expect(restoreDomainLogin).toHaveCount(0);

  // Domain Admins membership in the Domain token does not itself grant local
  // Administrators membership on this member computer.
  expect(domainInteractiveLogon.session.tokenSids).toContain(domainInteractiveLogon.session.principalSid);
  expect(domainInteractiveLogon.session.tokenSids).not.toContain('S-1-5-32-544');

  // User-right policy is evaluated against the member's effective local
  // token. Domain Admins membership alone must not satisfy an allow-list
  // containing only this Machine's BUILTIN\\Administrators SID.
  await clientFrame.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    ws.gpo.applyHostedResultantPolicy('computer', {
      targetObjectId: 'member-computer-logon-rights',
      category: 'computer',
      appliedGpos: [{
        gpoObjectId: 'gpo-member-logon-rights',
        displayName: 'Member Logon Rights',
        applicationOrder: 1,
        scopeObjectId: 'domain-root',
        linkOrder: 1,
        enforced: false
      }],
      ignoredGpos: [],
      resultantPolicy: [],
      resultantSecurityTemplate: [{
        section: 'Privilege Rights',
        name: 'SeInteractiveLogonRight',
        value: '*S-1-5-32-544',
        winningGpoId: 'gpo-member-logon-rights',
        winningGpoName: 'Member Logon Rights',
        applicationOrder: 1
      }],
      deletedValues: [],
      unsupportedDirectives: []
    });
  });
  await clientFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    await ws.directory.signOut();
    ws.shell.signOut();
  });
  await expect(clientFrame.locator('#overlays .overlay.lock')).toBeVisible();
  await clientFrame.locator('#overlays .overlay.lock').click();
  const deniedByAllowList = clientFrame.locator('#overlays .overlay.login');
  await deniedByAllowList.getByPlaceholder('User name', { exact: true }).fill('INTEGRATION\\Administrator');
  await deniedByAllowList.getByPlaceholder('Password', { exact: true }).fill('Hosted-Test-Local!2026');
  await deniedByAllowList.getByPlaceholder('Password', { exact: true }).press('Enter');
  await expect(deniedByAllowList.locator('.msg')).toHaveText(/sign-in method.*not allowed/i, { timeout: 15_000 });

  // An explicit local alias membership adds the local Administrators SID,
  // making the same allow-list applicable to this Domain Admin.
  const localAdminMembership = await clientFrame.evaluate(async (issuedTokenSids: string[]) => {
    const ws = (window as typeof window & { WS: any }).WS;
    const domain = (await ws.directory.domain()).result;
    const sid = domain.domainSid + '-512';
    const added = ws.local.addDomainMember('Administrators', sid, domain.netbiosName + String.fromCharCode(92) + 'Domain Admins');
    const group = ws.local.group('Administrators');
    const projectedToken = ws.sec.memberLogonTokenSids(issuedTokenSids);
    const allowDecision = ws.sec.userRightAllows(
      'SeInteractiveLogonRight', 'SeDenyInteractiveLogonRight', projectedToken
    );
    await ws.directory.signOut();
    ws.shell.signOut();
    return {
      added, sid,
      issuedTokenContainsDomainAdmins: issuedTokenSids.some(value => value.toLowerCase() === sid.toLowerCase()),
      storedDomainMembers: group?.domainMembers || [],
      projectedToken,
      projectedTokenContainsLocalAdministrators: projectedToken.includes('S-1-5-32-544'),
      allowDecision,
      userRights: ws.state.security.userRights || {}
    };
  }, previouslyIssuedTokenSids);
  if (!localAdminMembership.added.ok || !localAdminMembership.issuedTokenContainsDomainAdmins
    || !localAdminMembership.projectedTokenContainsLocalAdministrators || !localAdminMembership.allowDecision) {
    throw new Error('Local Administrators SID expansion diagnostic: ' + JSON.stringify(localAdminMembership));
  }
  await expect(clientFrame.locator('#overlays .overlay.lock')).toBeVisible();
  await clientFrame.locator('#overlays .overlay.lock').click();
  const explicitAdminLogin = clientFrame.locator('#overlays .overlay.login');
  await expect(explicitAdminLogin).toBeVisible();
  await clientFrame.evaluate(() => {
    const target = window as typeof window & { __lastRuntimeError?: string | null; __lastRuntimeRejection?: string | null };
    target.__lastRuntimeError = null;
    target.__lastRuntimeRejection = null;
    window.addEventListener('error', event => {
      target.__lastRuntimeError = event.error?.stack || event.message || 'Runtime error';
    });
    window.addEventListener('unhandledrejection', event => {
      target.__lastRuntimeRejection = event.reason?.stack || event.reason?.message || String(event.reason);
    });
  });
  await explicitAdminLogin.getByPlaceholder('User name', { exact: true }).fill('INTEGRATION\\Administrator');
  await explicitAdminLogin.getByPlaceholder('Password', { exact: true }).fill('Hosted-Test-Local!2026');
  await explicitAdminLogin.getByPlaceholder('Password', { exact: true }).press('Enter');
  try {
    await expect(explicitAdminLogin).toHaveCount(0, { timeout: 20_000 });
  } catch (cause) {
    const diagnostic = await clientFrame.evaluate(async () => {
      const ws = (window as typeof window & { WS: any }).WS;
      const group = ws.local.group('Administrators');
      const bounded = async (work: () => Promise<any>) => {
        let timer: number | undefined;
        try {
          return await Promise.race([
            work(),
            new Promise(resolve => { timer = window.setTimeout(() => resolve({ timeout: true }), 2_000); })
          ]);
        } catch (error: any) {
          return { error: error?.code || error?.message || String(error) };
        } finally {
          if (timer !== undefined) window.clearTimeout(timer);
        }
      };
      const authProbe = await bounded(() => ws.directory.signIn('Administrator', 'Hosted-Test-Local!2026').then((value: any) => ({
        authenticated: value?.authenticated === true,
        principalSid: value?.principalSid || null,
        tokenSids: value?.tokenSids || [],
        authenticationType: value?.authenticationType || null
      })));
      const directorySession = await bounded(() => ws.directory.session());
      await bounded(() => ws.directory.signOut());
      return {
        authProbe,
        directorySession,
        message: document.querySelector('#overlays .overlay.login .msg')?.textContent || '',
        groupDomainMembers: group?.domainMembers || [],
        userRights: ws.state.security.userRights || {},
        projectedToken: ws.sec.memberLogonTokenSids(ws.session?.tokenSids || []),
        directorySession: await ws.directory.session().catch((error: any) => ({ error: error?.code || error?.message || String(error) })),
        lastSignInError: ws.directory.getLastSignInError?.() || null,
        lastRuntimeError: (window as typeof window & { __lastRuntimeError?: string | null }).__lastRuntimeError || null,
        lastRuntimeRejection: (window as typeof window & { __lastRuntimeRejection?: string | null }).__lastRuntimeRejection || null,
        session: { loggedIn: ws.session?.loggedIn, principalSid: ws.session?.principalSid,
          tokenSids: ws.session?.tokenSids, authenticationType: ws.session?.authenticationType }
      };
    });
    throw new Error('Domain Admin logon failed after local Administrators mapping: '
      + JSON.stringify(diagnostic), { cause });
  }
  const explicitAdminToken = await clientFrame.evaluate(() => ({ ...((window as typeof window & { WS: any }).WS.session) }));
  expect(explicitAdminToken.tokenSids).toContain('S-1-5-32-544');

  // Deny rights override allow rights even after the Domain Admins group is
  // explicitly mapped into this Machine's local Administrators alias.
  await clientFrame.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    ws.gpo.applyHostedResultantPolicy('computer', {
      targetObjectId: 'member-computer-logon-rights',
      category: 'computer',
      appliedGpos: [{
        gpoObjectId: 'gpo-member-logon-rights',
        displayName: 'Member Logon Rights',
        applicationOrder: 1,
        scopeObjectId: 'domain-root',
        linkOrder: 1,
        enforced: false
      }],
      ignoredGpos: [],
      resultantPolicy: [],
      resultantSecurityTemplate: [
        {
          section: 'Privilege Rights',
          name: 'SeInteractiveLogonRight',
          value: '*S-1-5-32-544',
          winningGpoId: 'gpo-member-logon-rights',
          winningGpoName: 'Member Logon Rights',
          applicationOrder: 1
        },
        {
          section: 'Privilege Rights',
          name: 'SeDenyInteractiveLogonRight',
          value: '*S-1-5-11',
          winningGpoId: 'gpo-member-logon-rights',
          winningGpoName: 'Member Logon Rights',
          applicationOrder: 1
        }
      ],
      deletedValues: [],
      unsupportedDirectives: []
    });
  });
  await clientFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    await ws.directory.signOut();
    ws.shell.signOut();
  });
  await expect(clientFrame.locator('#overlays .overlay.lock')).toBeVisible();
  await clientFrame.locator('#overlays .overlay.lock').click();
  const deniedByDenyList = clientFrame.locator('#overlays .overlay.login');
  await deniedByDenyList.getByPlaceholder('User name', { exact: true }).fill('INTEGRATION\\Administrator');
  await deniedByDenyList.getByPlaceholder('Password', { exact: true }).fill('Hosted-Test-Local!2026');
  await deniedByDenyList.getByPlaceholder('Password', { exact: true }).press('Enter');
  try {
    await expect(deniedByDenyList.locator('.msg')).toHaveText(/sign-in method.*not allowed/i, { timeout: 15_000 });
  } catch (cause) {
    const diagnostic = await clientFrame.evaluate(async () => {
      const ws = (window as typeof window & { WS: any }).WS;
      const safe = async (work: () => Promise<any>) => {
        let timer: number | undefined;
        try {
          return await Promise.race([
            work(),
            new Promise(resolve => { timer = window.setTimeout(() => resolve({ timeout: true }), 2_000); })
          ]);
        } catch (error: any) {
          return { error: error?.code || error?.message || String(error) };
        } finally {
          if (timer !== undefined) window.clearTimeout(timer);
        }
      };
      return {
        message: document.querySelector('#overlays .overlay.login .msg')?.textContent || '',
        domain: ws.state.system.domain,
        joinStatus: await safe(() => ws.directory.joinStatus()),
        directorySession: await safe(() => ws.directory.session()),
        signInError: ws.directory.getLastSignInError?.() || null,
        kerberosCache: await safe(() => ws.protocol.kerberos.listCache()),
        userRights: ws.state.security?.userRights || null,
        session: { loggedIn: ws.session?.loggedIn, principalSid: ws.session?.principalSid,
          authenticationType: ws.session?.authenticationType, tokenSids: ws.session?.tokenSids }
      };
    });
    throw new Error('Deny-list interactive logon failed before authorization feedback: '
      + JSON.stringify(diagnostic), { cause });
  }

  await clientFrame.evaluate(async (domainAdminSid: string) => {
    const ws = (window as typeof window & { WS: any }).WS;
    ws.gpo.applyHostedResultantPolicy('computer', {
      targetObjectId: 'member-computer-logon-rights',
      category: 'computer',
      appliedGpos: [],
      ignoredGpos: [],
      resultantPolicy: [],
      resultantSecurityTemplate: [],
      deletedValues: [],
      unsupportedDirectives: []
    });
    ws.local.removeDomainMember('Administrators', domainAdminSid);
    await ws.directory.signOut();
    ws.shell.signOut();
  }, localAdminMembership.sid);
  await expect(clientFrame.locator('#overlays .overlay.lock')).toBeVisible();

  // UPN is an alternate name for the same domain identity, not a local account.
  await clientFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    await ws.directory.signOut();
    ws.shell.signOut();
  });
  await expect(clientFrame.locator('#overlays .overlay.lock')).toBeVisible();
  await clientFrame.locator('#overlays .overlay.lock').click();
  const upnLogin = clientFrame.locator('#overlays .overlay.login');
  await expect(upnLogin).toBeVisible();
  await upnLogin.getByPlaceholder('User name', { exact: true }).fill('Administrator@integration.example.test');
  await upnLogin.getByPlaceholder('Password', { exact: true }).fill('Hosted-Test-Local!2026');
  await upnLogin.getByPlaceholder('Password', { exact: true }).press('Enter');
  try {
    await expect(upnLogin).toHaveCount(0);
  } catch (cause) {
    const message = await upnLogin.locator('.msg').textContent().catch(() => null);
    const signInError = await clientFrame.evaluate(() => (window as typeof window & { WS: any }).WS.directory.getLastSignInError());
    throw new Error('UPN logon did not complete. Login status: ' + (message || '(empty)') + '; Host error: ' + JSON.stringify(signInError), { cause });
  }
  const upnSession = await clientFrame.evaluate(() => ({ ...((window as typeof window & { WS: any }).WS.session) }));
  expect(upnSession).toMatchObject({ principalName: 'Administrator', domain: 'integration.example.test',
    accountAuthority: 'domain', logonType: 2, logonTypeName: 'Interactive', authenticationType: 'kerberos' });
  expect(upnSession.principalSid).toBe(domainInteractiveLogon.session.principalSid);

  // Local SAM logon is independent from the domain account and SID namespace.
  await clientFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    await ws.directory.signOut();
    ws.shell.signOut();
  });
  await expect(clientFrame.locator('#overlays .overlay.lock')).toBeVisible();
  await clientFrame.locator('#overlays .overlay.lock').click();
  const localLogin = clientFrame.locator('#overlays .overlay.login');
  await expect(localLogin).toBeVisible();
  await expect(localLogin.getByPlaceholder('User name', { exact: true }))
    .toHaveValue('INTEGRATION\\Administrator');
  await localLogin.getByPlaceholder('User name', { exact: true }).fill('.\\Administrator');
  await expect(localLogin.getByPlaceholder('User name', { exact: true })).toHaveValue('.\\Administrator');
  await localLogin.getByPlaceholder('Password', { exact: true }).fill('Hosted-Test-Client!2026');
  await localLogin.getByPlaceholder('Password', { exact: true }).press('Enter');
  try {
    await expect(localLogin).toHaveCount(0, { timeout: 20_000 });
  } catch (cause) {
    const diagnostic = await clientFrame.evaluate(() => {
      const ws = (window as typeof window & { WS: any }).WS;
      const attemptedUserName = document.querySelector<HTMLInputElement>('#overlays .overlay.login input[placeholder="User name"]')?.value || null;
      const verified = ws.local.verify('Administrator', 'Hosted-Test-Client!2026');
      const groups = [ws.local.user('Administrator')?.sid,
        ...ws.local.groupsOf('Administrator').map((name: string) => ws.local.group(name)?.sid)].filter(Boolean);
      return {
        message: document.querySelector('#overlays .overlay.login .msg')?.textContent || '',
        attemptedUserName,
        systemDomain: ws.state.system.domain,
        domainRole: ws.state.system.domainRole,
        localAccount: { exists: !!ws.local.user('Administrator'), enabled: ws.local.user('Administrator')?.enabled,
          passwordAccepted: verified?.ok === true, groups },
        userRights: ws.state.security.userRights || {},
        localAdminAllowed: ws.sec.userRightAllows('SeInteractiveLogonRight', 'SeDenyInteractiveLogonRight', groups),
        session: { loggedIn: ws.session?.loggedIn, principalSid: ws.session?.principalSid,
          logonType: ws.session?.logonType, authenticationType: ws.session?.authenticationType }
      };
    });
    throw new Error('Local SAM logon failed after domain policy cleanup: ' + JSON.stringify(diagnostic), { cause });
  }
  const localInteractiveLogon = await clientFrame.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    return { session: { ...ws.session }, computerName: ws.sys.name };
  });
  expect(localInteractiveLogon.session).toMatchObject({ principalName: 'Administrator',
    domain: localInteractiveLogon.computerName, accountAuthority: 'local', logonType: 2,
    logonTypeName: 'Interactive', authenticationType: 'local' });
  expect(localInteractiveLogon.session.principalSid).toMatch(/^S-1-5-21-/);
  expect(localInteractiveLogon.session.principalSid).not.toBe(domainInteractiveLogon.session.principalSid);

  const standardLocalUser = await clientFrame.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    // The test credential must satisfy the normal complexity policy and
    // must not contain the account name.
    const created = ws.local.createUser('local-standard', { password: 'Training-Desktop!2026' });
    if (created.ok) ws.shell.signOut();
    return created;
  });
  expect(standardLocalUser.ok).toBe(true);
  await expect(clientFrame.locator('#overlays .overlay.lock')).toBeVisible();
  await clientFrame.locator('#overlays .overlay.lock').click();
  const standardLocalLogin = clientFrame.locator('#overlays .overlay.login');
  await expect(standardLocalLogin).toBeVisible();
  await standardLocalLogin.getByPlaceholder('User name', { exact: true }).fill('.\\local-standard');
  await standardLocalLogin.getByPlaceholder('Password', { exact: true }).fill('Training-Desktop!2026');
  await standardLocalLogin.getByPlaceholder('Password', { exact: true }).press('Enter');
  try {
    await expect(standardLocalLogin).toHaveCount(0, { timeout: 15_000 });
  } catch (cause) {
    const diagnostic = await clientFrame.evaluate(() => {
      const ws = (window as typeof window & { WS: any }).WS;
      const user = ws.local.user('local-standard');
      const verified = ws.local.verify('local-standard', 'Training-Desktop!2026');
      return {
        message: document.querySelector('#overlays .overlay.login .msg')?.textContent || '',
        systemDomain: ws.state.system.domain,
        computerName: ws.sys.name,
        isDC: ws.sys.isDC(),
        localAvailable: ws.local.available(),
        localUser: user ? { name: user.name, sid: user.sid, enabled: user.enabled } : null,
        verification: { ok: !!verified?.ok, code: verified?.code || null },
        session: { loggedIn: ws.session?.loggedIn, user: ws.session?.user, resume: ws.session?.resume }
      };
    });
    throw new Error('Local SAM sign-in did not complete: ' + JSON.stringify(diagnostic), { cause });
  }
  const standardLocalSession = await clientFrame.evaluate(() => ({ ...((window as typeof window & { WS: any }).WS.session) }));
  expect(standardLocalSession).toMatchObject({ principalName: 'local-standard', accountAuthority: 'local', logonType: 2,
    logonTypeName: 'Interactive', authenticationType: 'local' });
  expect(standardLocalSession.tokenSids).toContain('S-1-5-32-545');
  expect(standardLocalSession.tokenSids).not.toContain('S-1-5-32-544');

  // A cached password must not override an explicit online rejection.
  // Cached credentials are an offline fallback only when the DC cannot be reached.
  await clientFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    ws.__originalDirectorySignIn = ws.directory.signIn;
    ws.__onlineSignInCalls = 0;
    ws.directory.signIn = async () => {
      ws.__onlineSignInCalls += 1;
      throw Object.assign(new Error('Kerberos pre-authentication failed'), {
        code: 'KRB_CLIENT_AS_EXCHANGE_FAILED', kerberosErrorCode: 24
      });
    };
    await ws.directory.signOut();
    ws.shell.signOut();
  });
  await expect(clientFrame.locator('#overlays .overlay.lock')).toBeVisible();
  await expect.poll(() => clientFrame.evaluate(() => (window as any).WS.directory.available())).toBe(true);
  await clientFrame.locator('#overlays .overlay.lock').click();
  const onlineRejectedCachedLogin = clientFrame.locator('#overlays .overlay.login');
  await onlineRejectedCachedLogin.getByPlaceholder('User name', { exact: true }).fill('Administrator@integration.example.test');
  await onlineRejectedCachedLogin.getByPlaceholder('Password', { exact: true }).fill('Hosted-Test-Local!2026');
  await onlineRejectedCachedLogin.getByPlaceholder('Password', { exact: true }).press('Enter');
  await expect.poll(() => clientFrame.evaluate(() => (window as any).WS.__onlineSignInCalls)).toBe(1);
  await expect(onlineRejectedCachedLogin.locator('.msg')).toHaveText(/incorrect/i, { timeout: 15_000 });
  await expect(onlineRejectedCachedLogin).toBeVisible();
  await clientFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    ws.directory.signIn = ws.__originalDirectorySignIn;
    delete ws.__originalDirectorySignIn;
  });

  // A previously successful domain interactive logon may use the local
  // cached verifier when the DC is unavailable; no plaintext password is stored.
  await clientFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    await ws.directory.signOut();
    ws.__originalDirectorySignIn = ws.directory.signIn;
    ws.directory.signIn = async () => { throw Object.assign(new Error('DC unavailable'), { code: 'DC_LOCATOR_NO_VERIFIED_CANDIDATE' }); };
    ws.shell.signOut();
  });
  await clientFrame.locator('#overlays .overlay.lock').click();
  const cachedLogin = clientFrame.locator('#overlays .overlay.login');
  await expect(cachedLogin).toBeVisible();
  await cachedLogin.getByPlaceholder('User name', { exact: true }).fill('INTEGRATION\\Administrator');
  await cachedLogin.getByPlaceholder('Password', { exact: true }).fill('Hosted-Test-Local!2026');
  await cachedLogin.getByPlaceholder('Password', { exact: true }).press('Enter');
  await expect(cachedLogin).toHaveCount(0);
  const cachedInteractiveLogon = await clientFrame.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    return { session: { ...ws.session }, records: ws.state.domainLogonCache };
  });
  expect(cachedInteractiveLogon.session).toMatchObject({ principalName: 'administrator',
    domain: 'integration.example.test', accountAuthority: 'domain', logonType: 11,
    logonTypeName: 'CachedInteractive', authenticationType: 'cached-interactive', isCachedLogon: true });
  expect(cachedInteractiveLogon.session.tokenSids).not.toContain('S-1-5-32-544');
  expect(cachedInteractiveLogon.records).toHaveLength(1);
  expect(cachedInteractiveLogon.records[0].tokenSids).not.toContain('S-1-5-32-544');
  expect(JSON.stringify(cachedInteractiveLogon.records)).not.toContain('Hosted-Test-Local!2026');

  // A DC Locator success does not guarantee that the KDC transport remains
  // reachable. A KDC network transport failure is also an offline condition,
  // while a Kerberos pre-authentication rejection is not.
  await clientFrame.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    ws.directory.signIn = async () => {
      throw Object.assign(new Error('KDC transport failed'), { code: 'KDC_TRANSPORT_FAILURE' });
    };
    ws.shell.signOut();
  });
  await expect(clientFrame.locator('#overlays .overlay.lock')).toBeVisible();
  await clientFrame.locator('#overlays .overlay.lock').click();
  const kdcOfflineLogin = clientFrame.locator('#overlays .overlay.login');
  await kdcOfflineLogin.getByPlaceholder('User name', { exact: true }).fill('INTEGRATION\\Administrator');
  await kdcOfflineLogin.getByPlaceholder('Password', { exact: true }).fill('Hosted-Test-Local!2026');
  await kdcOfflineLogin.getByPlaceholder('Password', { exact: true }).press('Enter');
  await expect(kdcOfflineLogin).toHaveCount(0);
  const kdcOfflineSession = await clientFrame.evaluate(() => ({ ...((window as typeof window & { WS: any }).WS.session) }));
  expect(kdcOfflineSession).toMatchObject({ authenticationType: 'cached-interactive', isCachedLogon: true });

  // Local Administrators membership is evaluated when each new token is built.
  // The cached domain verifier stores domain SIDs only, never this machine's alias SID.
  const localAdminAdded = await clientFrame.evaluate((principalSid: string) => {
    const ws = (window as typeof window & { WS: any }).WS;
    return ws.local.addDomainMember('Administrators', principalSid, 'INTEGRATION\\Administrator');
  }, cachedInteractiveLogon.session.principalSid);
  expect(localAdminAdded).toMatchObject({ ok: true });
  expect(cachedInteractiveLogon.session.tokenSids).not.toContain('S-1-5-32-544');

  await clientFrame.evaluate(() => (window as typeof window & { WS: any }).WS.shell.signOut());
  await expect(clientFrame.locator('#overlays .overlay.lock')).toBeVisible();
  await clientFrame.locator('#overlays .overlay.lock').click();
  const adminCachedLogin = clientFrame.locator('#overlays .overlay.login');
  await adminCachedLogin.getByPlaceholder('User name', { exact: true }).fill('INTEGRATION\\Administrator');
  await adminCachedLogin.getByPlaceholder('Password', { exact: true }).fill('Hosted-Test-Local!2026');
  await adminCachedLogin.getByPlaceholder('Password', { exact: true }).press('Enter');
  await expect(adminCachedLogin).toHaveCount(0);
  const adminCachedToken = await clientFrame.evaluate(() => ({ ...((window as typeof window & { WS: any }).WS.session) }));
  expect(adminCachedToken.authenticationType).toBe('cached-interactive');
  expect(adminCachedToken.tokenSids).toContain('S-1-5-32-544');

  const localAdminRemoved = await clientFrame.evaluate((principalSid: string) => {
    const ws = (window as typeof window & { WS: any }).WS;
    const removed = ws.local.removeDomainMember('Administrators', principalSid);
    ws.shell.signOut();
    return removed;
  }, cachedInteractiveLogon.session.principalSid);
  expect(localAdminRemoved).toMatchObject({ ok: true });
  await expect(clientFrame.locator('#overlays .overlay.lock')).toBeVisible();
  await clientFrame.locator('#overlays .overlay.lock').click();
  const standardCachedLogin = clientFrame.locator('#overlays .overlay.login');
  await standardCachedLogin.getByPlaceholder('User name', { exact: true }).fill('INTEGRATION\\Administrator');
  await standardCachedLogin.getByPlaceholder('Password', { exact: true }).fill('Hosted-Test-Local!2026');
  await standardCachedLogin.getByPlaceholder('Password', { exact: true }).press('Enter');
  await expect(standardCachedLogin).toHaveCount(0);
  const standardCachedToken = await clientFrame.evaluate(() => ({ ...((window as typeof window & { WS: any }).WS.session) }));
  expect(standardCachedToken.authenticationType).toBe('cached-interactive');
  expect(standardCachedToken.tokenSids).not.toContain('S-1-5-32-544');

  // A wrong password must not be accepted by the offline cache.
  await clientFrame.evaluate(() => (window as typeof window & { WS: any }).WS.shell.signOut());
  await expect(clientFrame.locator('#overlays .overlay.lock')).toBeVisible();
  await clientFrame.locator('#overlays .overlay.lock').click();
  const rejectedCachedLogin = clientFrame.locator('#overlays .overlay.login');
  await expect(rejectedCachedLogin).toBeVisible();
  await rejectedCachedLogin.getByPlaceholder('User name', { exact: true }).fill('INTEGRATION\\Administrator');
  await rejectedCachedLogin.getByPlaceholder('Password', { exact: true }).fill('Wrong-Password!2026');
  await rejectedCachedLogin.getByPlaceholder('Password', { exact: true }).press('Enter');
  await expect(rejectedCachedLogin).toBeVisible();
  await expect(rejectedCachedLogin).toContainText('no valid cached domain credentials');
  await clientFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    ws.directory.signIn = ws.__originalDirectorySignIn;
    delete ws.__originalDirectorySignIn;
  });

  // Create a dedicated HTTP service account on the DC. The member Runtime
  // remains the client; the Host HTTP endpoint will run on the separate DC.
  await page.locator('.machine-tab').nth(0).click();
  const dcFrame = await getRuntimeFrame(page, 'server-01');
  const httpSpnRegistration = await dcFrame.evaluate(async ({ password }) => {
    const ws = (window as typeof window & { WS: any }).WS;
    const login = await ws.directory.signIn('Administrator', password);
    if (!login.authenticated) throw new Error('Could not authenticate to provision the HTTP service account.');
    try {
      const domain = await ws.directory.domain();
      const console = new ws.term.TextConsole();
      const ps = new ws.ps.Session({ console });
      await ps.execute("New-ADUser -Name HTTP-SVC -SamAccountName http-svc -Path 'CN=Users,DC=integration,DC=example,DC=test'");
      await ps.execute("Set-ADAccountPassword -Identity http-svc -Reset -NewPassword (ConvertTo-SecureString 'Hosted-HTTP-Service!2026' -AsPlainText -Force)");
      await ps.execute('Enable-ADAccount -Identity http-svc');
      if (ps.errors.length) throw new Error('HTTP service account provisioning failed: ' + ps.errors.map((item: any) => item.message).join('; '));

      const account = await ws.directory.findIdentityWithRevision(
        'http-svc', 'user', domain.result.namingContextPartitionId
      );
      if (!account?.object?.objectSid) throw new Error('The HTTP service account was not created in the Domain.');
      const httpHost = 'web.integration.example.test';
      const httpSpn = 'HTTP/' + httpHost;
      const cifsSpn = 'CIFS/' + httpHost;
      const updated = await ws.directory.update(account.object.id, {
        servicePrincipalName: [
          { type: 'string', value: httpSpn },
          { type: 'string', value: cifsSpn }
        ]
      }, account.directoryRevision);
      if (!updated.ok) throw new Error('The DC rejected the HTTP/CIFS servicePrincipalName update.');
      return {
        httpHost, httpSpn, cifsSpn, serviceAccountSid: account.object.objectSid,
        directoryRevision: updated.directoryRevision, provisioningErrors: ps.errors.length
      };
    } finally {
      await ws.directory.signOut();
    }
  }, { password: 'Hosted-Test-Local!2026' });
  expect(httpSpnRegistration.httpSpn).toBe('HTTP/web.integration.example.test');
  expect(httpSpnRegistration.cifsSpn).toBe('CIFS/web.integration.example.test');
  expect(httpSpnRegistration.provisioningErrors).toBe(0);

  const httpServiceSetup = await dcFrame.evaluate(async ({ host }) => {
    const ws = (window as typeof window & { WS: any }).WS;
    const role = ws.features.isInstalled('Web-Server')
      ? { ok: true, alreadyInstalled: true }
      : ws.features.install(['Web-Server']);
    const was = ws.svc.isRunning('WAS') ? { ok: true, alreadyRunning: true } : ws.svc.start('WAS');
    const w3svc = ws.svc.isRunning('W3SVC') ? { ok: true, alreadyRunning: true } : ws.svc.start('W3SVC');
    const binding = ws.iis.setBinding('Default Web Site', 0, { host });
    const site = ws.iis.site('Default Web Site');
    const started = site?.state === 'Started' ? { ok: true, alreadyStarted: true } : ws.iis.startSite('Default Web Site');
    const sync = await ws.iis.syncHostedHttpService();
    return { role, was, w3svc, binding, started, sync };
  }, { host: httpSpnRegistration.httpHost });
  expect(httpServiceSetup.role.ok).toBe(true);
  expect(httpServiceSetup.was.ok).toBe(true);
  expect(httpServiceSetup.w3svc.ok).toBe(true);
  expect(httpServiceSetup.binding.ok).toBe(true);
  expect(httpServiceSetup.started.ok).toBe(true);
  expect(httpServiceSetup.sync).toMatchObject({
    installed: true,
    serviceInstanceId: 'http-server-01',
    status: 'running',
    servicePrincipalNames: [httpSpnRegistration.httpSpn]
  });
  const smbServiceSetup = await dcFrame.evaluate(async ({ spn }) => {
    const ws = (window as typeof window & { WS: any }).WS;
    return ws.protocol.smb.syncService(true, 'running', [spn]);
  }, { spn: httpSpnRegistration.cifsSpn });
  expect(smbServiceSetup).toMatchObject({
    installed: true,
    serviceInstanceId: 'smb-server-01',
    status: 'running',
    servicePrincipalNames: [httpSpnRegistration.cifsSpn],
    supportedDialects: [0x0210, 0x0202]
  });

  // Prepare a separate locked account so the member's interactive logon
  // path is tested against a real Host lockout state, not only Directory API.
  const lockedAccountSetup = await dcFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    await ws.directory.signIn('Administrator', 'Hosted-Test-Local!2026');
    try {
      const console = new ws.term.TextConsole();
      const ps = new ws.ps.Session({ console });
      await ps.execute("New-ADUser -Name PS-Locked -SamAccountName ps-locked -Path 'CN=Users,DC=integration,DC=example,DC=test'");
      await ps.execute("Set-ADAccountPassword -Identity ps-locked -Reset -NewPassword (ConvertTo-SecureString 'Hosted-Locked-User!2026' -AsPlainText -Force)");
      await ps.execute('Enable-ADAccount -Identity ps-locked');
      if (ps.errors.length) throw new Error(ps.errors.map((item: any) => item.message).join('; '));
      await ws.directory.signOut();
      const failures = [];
      for (let attempt = 0; attempt < 5; attempt += 1) {
        try {
          await ws.directory.signIn('ps-locked', 'Wrong-Locked-User!2026');
          failures.push('unexpected-success');
        } catch (cause: any) {
          failures.push(cause.code);
        }
      }
      const account = await ws.directory.signIn('Administrator', 'Hosted-Test-Local!2026');
      if (!account.authenticated) throw new Error('Administrator could not inspect locked test account.');
      const domain = (await ws.directory.domain()).result;
      const user = await ws.directory.findIdentity('ps-locked', 'user', domain.namingContextPartitionId);
      const attributes = {
        lockoutTime: ws.directory.attribute(user, 'lockoutTime')[0],
        badPwdCount: ws.directory.attribute(user, 'badPwdCount')[0],
        disabled: !!(ws.directory.attribute(user, 'userAccountControl')[0] & 2)
      };
      await ws.directory.signOut();
      return { failures, attributes };
    } finally {
      const session = await ws.directory.session();
      if (session.authenticated) await ws.directory.signOut();
    }
  });
  expect(lockedAccountSetup.failures).toEqual([
    'INVALID_CREDENTIALS', 'INVALID_CREDENTIALS', 'INVALID_CREDENTIALS',
    'INVALID_CREDENTIALS', 'ACCOUNT_LOCKED'
  ]);
  expect(lockedAccountSetup.attributes).toMatchObject({ badPwdCount: 5, disabled: false });
  expect(lockedAccountSetup.attributes.lockoutTime).toBeGreaterThan(0);

  await page.locator('.machine-tab').nth(1).click();
  clientFrame = await getRuntimeFrame(page, 'server-02');

  // A member Runtime must Bind to the DC over the Host Network Engine and
  // query the Directory through the same Host ACL projection as ADUC.
  const ldap = await clientFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const rootDse = await ws.protocol.ldap.rootDse('192.168.10.10', [
      'defaultNamingContext', 'namingContexts', 'supportedLDAPVersion', 'dnsHostName', 'dsServiceName'
    ]);
    const bind = await ws.protocol.ldap.bind('192.168.10.10', 'Administrator', 'Hosted-Test-Local!2026');
    const first = await ws.protocol.ldap.search({
      baseDn: 'DC=integration,DC=example,DC=test',
      scope: 'subtree',
      filter: { op: 'present', attribute: 'objectClass' },
      attributes: ['cn', 'sAMAccountName', 'objectGUID', 'objectSid'],
      pageSize: 1
    });
    const second = first.nextCookie ? await ws.protocol.ldap.search({
      baseDn: 'DC=integration,DC=example,DC=test',
      scope: 'subtree',
      filter: { op: 'present', attribute: 'objectClass' },
      attributes: ['cn', 'sAMAccountName', 'objectGUID', 'objectSid'],
      pageSize: 1,
      cookie: first.nextCookie
    }) : null;
    const unbound = await ws.protocol.ldap.unbind();
    const invalid = await ws.protocol.ldap.bind('192.168.10.10', 'Administrator', 'Incorrect-Password!2026');
    const memberLogin = await ws.directory.signIn('Administrator', 'Hosted-Test-Local!2026');
    const memberSession = await ws.directory.session();
    const domain = (await ws.directory.domain()).result;
    const memberSearch = await ws.directory.searchAll({
      partitionId: domain.namingContextPartitionId,
      scope: 'subtree',
      filter: { op: 'eq', attribute: 'sAMAccountName', value: { type: 'string', value: 'Administrator' } }
    });
    await ws.directory.signOut();
    const signedOut = await ws.directory.session();
    return { rootDse, bind, first, second, unbound, invalid, memberLogin, memberSession, memberSearch, signedOut, legacyDirectory: ws.state.ad };
  });
  expect(ldap.rootDse).toMatchObject({ resultCode: 0, total: 1 });
  expect(ldap.rootDse.entries[0].dn).toBe('');
  expect(ldap.rootDse.entries[0].attributes.defaultNamingContext).toEqual(['DC=integration,DC=example,DC=test']);
  expect(ldap.rootDse.entries[0].attributes.supportedLDAPVersion).toEqual(['3']);
  expect(ldap.bind).toMatchObject({
    authenticated: true, resultCode: 0, serverAddress: '192.168.10.10', serverMachineId: 'server-01'
  });
  expect(ldap.first).toMatchObject({ resultCode: 0, total: expect.any(Number) });
  expect(ldap.first.entries).toHaveLength(1);
  expect(ldap.first.total).toBeGreaterThan(1);
  expect(ldap.first.nextCookie).toBeTruthy();
  expect(ldap.second).toMatchObject({ resultCode: 0 });
  expect(ldap.second.entries).toHaveLength(1);
  expect(ldap.unbound).toEqual({ unbound: true });
  expect(ldap.invalid).toMatchObject({ authenticated: false, resultCode: 49 });
  // Explicit LDAP Simple Bind is covered by ldap.bind above; interactive
  // member sign-in now follows the separate Kerberos AS authentication path.
  expect(ldap.memberLogin).toMatchObject({ authenticated: true, authenticationType: 'kerberos' });
  expect(ldap.memberSession).toMatchObject({ authenticated: true, principalSid: ldap.memberLogin.principalSid });
  expect(ldap.memberSearch).toMatchObject({ total: 1, objects: [{ rdnValue: 'Administrator' }] });
  expect(ldap.signedOut).toMatchObject({ authenticated: false });
  expect(ldap.legacyDirectory).toBeNull();

  // The joined Machine must obtain a TGT and request a service ticket through
  // its own Runtime bridge. The high-level client drivers run in the test
  // harness, while every AS/TGS packet traverses the Hosted Runtime API,
  // Host adapter, simulated Network Engine and the modeled DC KDC.
  const serviceSpns = await clientFrame.evaluate(async ({ computerObjectId, password }) => {
    const ws = (window as typeof window & { WS: any }).WS;
    const login = await ws.directory.signIn('Administrator', password);
    if (!login.authenticated) throw new Error('Could not authenticate to inspect the joined Computer account.');
    try {
      const computer = await ws.directory.get({ objectId: computerObjectId });
      return ws.directory.attribute(computer.result, 'servicePrincipalName');
    } finally {
      await ws.directory.signOut();
    }
  }, {
    computerObjectId: preparation.joinedStatus.computerObjectId,
    password: 'Hosted-Test-Local!2026'
  });
  const hostSpn = serviceSpns.find((value: string) => value.toLowerCase().startsWith('host/'));
  expect(hostSpn).toBeTruthy();
  const httpHost = httpSpnRegistration.httpHost;
  const httpSpn = httpSpnRegistration.httpSpn;

  const moduleServer = await createServer({
    configFile: false,
    root: process.cwd(),
    logLevel: 'error',
    server: { middlewareMode: true },
    appType: 'custom'
  });
  try {
    const [{ KerberosAsClient }, { KerberosTgsClient }] = await Promise.all([
      moduleServer.ssrLoadModule('/src/engine/protocol/KerberosAsClient.ts'),
      moduleServer.ssrLoadModule('/src/engine/protocol/KerberosTgsClient.ts')
    ]);

    const exchangeLog: Array<{ operation: 'as' | 'tgs'; transport: 'udp' | 'tcp'; requestBytes: number }> = [];
    const exchange = async (
      operation: 'as' | 'tgs',
      serverAddress: string,
      selectedTransport: 'udp' | 'tcp',
      requestPayload: Uint8Array
    ) => {
      exchangeLog.push({ operation, transport: selectedTransport, requestBytes: requestPayload.length });
      try {
        const response = await clientFrame.evaluate(async args => {
          const ws = (window as typeof window & { WS: any }).WS;
          try {
            const result = args.operation === 'as'
              ? await ws.protocol.kerberos.exchangeAs(args.serverAddress, Uint8Array.from(args.requestPayload), args.transport)
              : await ws.protocol.kerberos.exchangeTgs(args.serverAddress, Uint8Array.from(args.requestPayload), args.transport);
            return {
              ok: true,
              result: { ...result, response: Array.from(result.response as Uint8Array) }
            };
          } catch (cause) {
            const error = cause as Error & { code?: string };
            return {
              ok: false,
              error: {
                code: error.code || 'KDC_RUNTIME_EXCHANGE_FAILED',
                message: error.message || 'Hosted Kerberos exchange failed.'
              }
            };
          }
        }, {
          operation,
          serverAddress,
          transport: selectedTransport,
          requestPayload: Array.from(requestPayload)
        });
        if (!response.ok) return response;
        return {
          ok: true as const,
          result: { ...response.result, response: Uint8Array.from(response.result.response) }
        };
      } catch (cause) {
        const error = cause as Error & { code?: string };
        return {
          ok: false as const,
          error: {
            code: error.code || 'KDC_RUNTIME_EXCHANGE_FAILED',
            message: error.message || 'Hosted Kerberos exchange failed.'
          }
        };
      }
    };

    const runtimeTransport = {
      exchangeAs: async (
        _labId: string, _callerMachineId: string, _runtimeId: string,
        serverAddress: string, selectedTransport: 'udp' | 'tcp', requestPayload: Uint8Array
      ) => exchange('as', serverAddress, selectedTransport, requestPayload),
      exchangeTgs: async (
        _labId: string, _callerMachineId: string, _runtimeId: string,
        serverAddress: string, selectedTransport: 'udp' | 'tcp', requestPayload: Uint8Array
      ) => exchange('tgs', serverAddress, selectedTransport, requestPayload)
    };

    const clientContext = {
      labId: 'ad-lab-default',
      callerMachineId: 'server-02',
      runtimeId: 'hosted-e2e-server-02',
      serverAddress: '192.168.10.10',
      realm: 'INTEGRATION.EXAMPLE.TEST'
    };
    const tgt = await new KerberosAsClient(runtimeTransport, () => Date.now(), webcrypto).requestTgt({
      ...clientContext,
      principal: 'Administrator',
      password: 'Hosted-Test-Local!2026'
    });
    expect(tgt.ok).toBe(true);
    if (!tgt.ok) throw new Error('Hosted AS exchange failed: ' + tgt.error.code + ': ' + tgt.error.message);
    expect(tgt.result).toMatchObject({
      realm: 'INTEGRATION.EXAMPLE.TEST',
      clientName: 'Administrator',
      sessionKey: { etype: 18 },
      ticket: { sname: { nameString: ['krbtgt', 'INTEGRATION.EXAMPLE.TEST'] } }
    });

    const serviceTicket = await new KerberosTgsClient(runtimeTransport, () => Date.now(), webcrypto)
      .requestServiceTicket({
        ...clientContext,
        tgt: tgt.result,
        servicePrincipalName: hostSpn
      });
    expect(serviceTicket.ok).toBe(true);
    if (!serviceTicket.ok) {
      tgt.result.sessionKey.value.fill(0);
      throw new Error('Hosted TGS exchange failed: ' + serviceTicket.error.code + ': ' + serviceTicket.error.message);
    }
    expect(serviceTicket.result).toMatchObject({
      realm: 'INTEGRATION.EXAMPLE.TEST',
      clientName: 'Administrator',
      servicePrincipalName: hostSpn
    });
    expect(serviceTicket.result.ticket.sname.nameString.join('/').toLowerCase()).toBe(hostSpn.toLowerCase());
    expect(serviceTicket.result.sessionKey.etype).toBe(18);
    expect(exchangeLog.filter(entry => entry.operation === 'tgs').map(entry => entry.transport)).toEqual(['udp', 'tcp']);
    tgt.result.sessionKey.value.fill(0);
    serviceTicket.result.sessionKey.value.fill(0);
    serviceTicket.result.ticket.encryptedPart.cipher.fill(0);
  } finally {
    await moduleServer.close();
  }

  // The Windows command surface uses the same Host-owned cache API. kinit is
  // explicitly a WinLab training helper; klist follows the Windows command
  // shape for listing, requesting a service ticket and purging the cache.
  const ticketCommands = await clientFrame.evaluate(async ({ serviceSpn, httpSpn, cifsSpn, httpHost, password }) => {
    const ws = (window as typeof window & { WS: any }).WS;
    const domainSid = (await ws.directory.domain()).result.domainSid;
    const console = new ws.term.TextConsole({ inputs: [password] });
    const cmd = new ws.term.CmdSession({ console });

    await cmd.execute('kinit Administrator');
    const kinitOutput = console.text();
    const kinitExitCode = cmd.lastExit;
    console.clear();

    await cmd.execute('klist');
    const tgtList = console.text();
    const listExitCode = cmd.lastExit;
    console.clear();

    await cmd.execute('klist get "' + serviceSpn + '"');
    const serviceOutput = console.text();
    const serviceExitCode = cmd.lastExit;
    console.clear();

    await cmd.execute('klist get "' + httpSpn + '"');
    const httpTicketOutput = console.text();
    const httpTicketExitCode = cmd.lastExit;
    console.clear();

    const challengePayload = new TextEncoder().encode(
      'GET /__winlab/whoami HTTP/1.1\r\n'
      + 'Host: ' + httpHost + '\r\n'
      + 'Connection: close\r\n\r\n'
    );
    const challenge = await ws.protocol.http.request('192.168.10.10', challengePayload);
    challengePayload.fill(0);
    const challengeText = new TextDecoder().decode(challenge.responsePayload);
    const challengeStatus = Number(/^HTTP\/1\.1 ([0-9]{3})/m.exec(challengeText)?.[1] || 0);
    const challengeHeader = /\r\nWWW-Authenticate: ([^\r\n]+)/i.exec(challengeText)?.[1] || '';

    const httpAuth = await ws.protocol.http.whoAmI('192.168.10.10', httpHost);
    const httpResponseText = new TextDecoder().decode(httpAuth.responsePayload);
    const httpBodyText = httpResponseText.slice(httpResponseText.indexOf('\r\n\r\n') + 4);
    const httpIdentity = JSON.parse(httpBodyText);

    await cmd.execute('klist get "' + cifsSpn + '"');
    const smbTicketOutput = console.text();
    const smbTicketExitCode = cmd.lastExit;
    console.clear();
    const smbSession = await ws.protocol.smb.sessionSetup('192.168.10.10', httpHost);

    await cmd.execute('klist');
    const serviceList = console.text();
    console.clear();

    const psConsole = new ws.term.TextConsole();
    const ps = new ws.ps.Session({ console: psConsole });
    await ps.execute('klist');
    const powershellList = psConsole.text();
    const powershellErrors = ps.errors.length;

    await cmd.execute('klist purge');
    const purgeOutput = console.text();
    const purgeExitCode = cmd.lastExit;
    console.clear();

    await cmd.execute('klist');
    const emptyList = console.text();
    const emptyCache = await ws.protocol.kerberos.listCache();
    return {
      kinitOutput, kinitExitCode, listExitCode, tgtList,
      serviceOutput, serviceExitCode, serviceList,
      httpTicketOutput, httpTicketExitCode,
      challengeStatus, challengeHeader,
      httpAuth: {
        status: httpAuth.status,
        authenticated: httpAuth.authenticated,
        serverMachineId: httpAuth.serverMachineId,
        principalSid: httpAuth.principalSid,
        servicePrincipalName: httpAuth.servicePrincipalName,
        containsSessionKey: JSON.stringify(httpAuth).includes('sessionKey')
      },
      httpIdentity, domainSid,
      smbTicketOutput, smbTicketExitCode, smbSession,
      powershellList, powershellErrors,
      purgeOutput, purgeExitCode, emptyList, emptyCache
    };
  }, { serviceSpn: hostSpn, httpSpn, cifsSpn: httpSpnRegistration.cifsSpn, httpHost, password: 'Hosted-Test-Local!2026' });

  expect(ticketCommands.kinitExitCode).toBe(0);
  expect(ticketCommands.kinitOutput).toContain('A Ticket-Granting Ticket has been acquired');
  expect(ticketCommands.kinitOutput).not.toContain('Hosted-Test-Local!2026');
  expect(ticketCommands.listExitCode).toBe(0);
  expect(ticketCommands.tgtList).toContain('Cached Tickets: (1)');
  expect(ticketCommands.tgtList).toContain('krbtgt/INTEGRATION.EXAMPLE.TEST');
  expect(ticketCommands.serviceExitCode).toBe(0);
  expect(ticketCommands.serviceOutput).toContain('has been retrieved successfully');
  expect(ticketCommands.httpTicketExitCode).toBe(0);
  expect(ticketCommands.httpTicketOutput).toContain('has been retrieved successfully');
  expect(ticketCommands.challengeStatus).toBe(401);
  expect(ticketCommands.challengeHeader).toBe('Negotiate');
  expect(ticketCommands.httpAuth).toMatchObject({
    status: 200,
    authenticated: true,
    serverMachineId: 'server-01',
    servicePrincipalName: httpSpn.toLowerCase(),
    containsSessionKey: false
  });
  expect(ticketCommands.httpIdentity).toMatchObject({
    authenticated: true,
    principalName: 'administrator',
    principalSid: ticketCommands.httpAuth.principalSid,
    realm: 'integration.example.test',
    servicePrincipalName: httpSpn.toLowerCase()
  });
  expect(ticketCommands.httpIdentity.groupSids).toContain(ticketCommands.domainSid + '-512');
  expect(ticketCommands.smbTicketExitCode).toBe(0);
  expect(ticketCommands.smbTicketOutput).toContain('has been retrieved successfully');
  expect(ticketCommands.smbSession).toMatchObject({
    serverAddress: '192.168.10.10',
    serverMachineId: 'server-01',
    serviceInstanceId: 'smb-server-01',
    dialect: 0x0210,
    authenticated: true
  });
  expect(ticketCommands.smbSession.sessionId).toMatch(/^[0-9a-f]{16}$/);
  expect(ticketCommands.serviceList).toContain('Cached Tickets: (4)');
  expect(ticketCommands.serviceList.toLowerCase()).toContain(hostSpn.toLowerCase());
  expect(ticketCommands.serviceList.toLowerCase()).toContain(httpSpn.toLowerCase());
  expect(ticketCommands.serviceList.toLowerCase()).toContain(httpSpnRegistration.cifsSpn.toLowerCase());
  expect(ticketCommands.powershellErrors).toBe(0);
  expect(ticketCommands.powershellList).toContain('Cached Tickets: (4)');
  expect(ticketCommands.powershellList.toLowerCase()).toContain(httpSpn.toLowerCase());
  expect(ticketCommands.powershellList.toLowerCase()).toContain(httpSpnRegistration.cifsSpn.toLowerCase());
  expect(ticketCommands.purgeExitCode).toBe(0);
  expect(ticketCommands.purgeOutput).toContain('Ticket(s) purged: 4');
  expect(ticketCommands.emptyList).toContain('Cached Tickets: (0)');
  expect(ticketCommands.emptyCache).toMatchObject({
    principalName: null, principalSid: null, realm: null, tickets: []
  });
  // SMB SESSION_SETUP returns a SessionId, not the client's SID or PAC. Verify
  // the authenticated identity only in the Host-owned service audit event.
  const smbAuditState = await getPersistedNetworkState(page);
  const smbAuditIndex = smbAuditState.serviceEventTypes.lastIndexOf('protocol.smb.session.authenticated');
  expect(smbAuditIndex).toBeGreaterThanOrEqual(0);
  expect(smbAuditState.serviceEventPayloads[smbAuditIndex]).toMatchObject({
    principalSid: ticketCommands.httpAuth.principalSid,
    servicePrincipalName: httpSpnRegistration.cifsSpn.toLowerCase()
  });
  expect(smbAuditState.serviceEventPayloads[smbAuditIndex].groupCount).toBeGreaterThan(0);

  // Leave through the real Host DomainJoinEngine after the member Machine
  // has completed LDAP and Kerberos work. The DC retains a disabled account.
  const leave = await clientFrame.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const originalDialog = ws.ui.dialog, originalMsgbox = ws.ui.msgbox;
    const originalLeaveDomain = ws.directory.leaveDomain;
    let leaveResult: any = null;
    ws.directory.leaveDomain = async (args: any) => {
      leaveResult = await originalLeaveDomain(args);
      return leaveResult;
    };
    ws.ui.dialog = async (options: any) => {
      if (options.title === 'Computer Name/Domain Changes') {
        const fields = Array.from(options.content.querySelectorAll('input[type="text"]')) as HTMLInputElement[];
        const radios = Array.from(options.content.querySelectorAll('input[type="radio"]')) as HTMLInputElement[];
        fields[2].value = 'WORKGROUP';
        radios[1].checked = true;
        radios[1].dispatchEvent(new Event('change', { bubbles: true }));
        return 'OK';
      }
      if (options.title === 'Windows Security') {
        const fields = Array.from(options.content.querySelectorAll('input')) as HTMLInputElement[];
        fields[0].value = 'Administrator';
        fields[1].value = 'Hosted-Test-Local!2026';
        return 'OK';
      }
      throw new Error('Unexpected System Properties dialog: ' + options.title);
    };
    ws.ui.msgbox = async () => 'OK';
    try {
      const uiResult = await ws.cpl.nameDialog();
      if (!uiResult) throw new Error('System Properties did not complete Domain Leave.');
      const local = { domain: ws.state.system.domain, role: ws.state.system.domainRole,
        workgroup: ws.state.system.workgroup };
      await ws.shell.restart();
      await ws.runtime.publishMachineFactsAndWait();
      return { uiResult, result: leaveResult, local: { ...local, pendingReboot: [...ws.state.system.pendingReboot] },
        status: await ws.directory.joinStatus() };
    } finally {
      ws.directory.leaveDomain = originalLeaveDomain;
      ws.ui.dialog = originalDialog;
      ws.ui.msgbox = originalMsgbox;
    }
  });
  expect(leave.result).toMatchObject({ joined: false, trustEstablished: false, computerAccountRetained: true });
  expect(leave.local).toMatchObject({ domain: null, role: 'StandaloneServer', workgroup: 'WORKGROUP', pendingReboot: [] });
  expect(leave.status).toMatchObject({ kind: 'workgroup', joined: false, trustEstablished: false });

  // After leaving the Domain and restarting, the local SAM account must still
  // sign in normally; it must not depend on a Domain session or DC availability.
  await expect(clientFrame.locator('#overlays .overlay.lock')).toBeVisible();
  await clientFrame.locator('#overlays .overlay.lock').click();
  const postLeaveLogin = clientFrame.locator('#overlays .overlay.login');
  await expect(postLeaveLogin).toBeVisible();
  // A standalone machine shows the default local account name when the
  // last-user-name policy is not enabled; only request the password then.
  const postLeaveUserName = postLeaveLogin.getByPlaceholder('User name', { exact: true });
  if (await postLeaveUserName.count()) await postLeaveUserName.fill('.\\Administrator');
  else await expect(postLeaveLogin).toContainText('Administrator');
  await postLeaveLogin.getByPlaceholder('Password', { exact: true }).fill('Hosted-Test-Client!2026');
  await postLeaveLogin.getByPlaceholder('Password', { exact: true }).press('Enter');
  await expect(postLeaveLogin).toHaveCount(0);
  const postLeaveIdentity = await clientFrame.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    return {
      session: { ...ws.session },
      domainStatus: ws.state.system.domain,
      role: ws.state.system.domainRole,
      workgroup: ws.state.system.workgroup
    };
  });
  expect(postLeaveIdentity.session).toMatchObject({
    loggedIn: true, principalName: 'Administrator',
    accountAuthority: 'local', logonType: 2, logonTypeName: 'Interactive', authenticationType: 'local'
  });
  expect(postLeaveIdentity.session.principalSid).toMatch(/^S-1-5-21-/);
  expect(postLeaveIdentity).toMatchObject({
    domainStatus: null, role: 'StandaloneServer', workgroup: 'WORKGROUP'
  });

});

test('Hosted computer GPO preserves unspecified local security settings across apply, reload and revoke', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('.brand-name')).toHaveText('Active Directory Lab', { timeout: 45_000 });
  const runtime = await getRuntimeFrame(page, 'server-01');
  await setTestLocalPassword(runtime, 'Simulated-Only-GPO-State!2026');

  const applied = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    ws.state.security.userRights = {
      SeDebugPrivilege: ['S-1-5-32-544'],
      SeInteractiveLogonRight: ['S-1-5-11']
    };
    ws.state.events.auditPolicy = { AuditLogonEvents: 3 };
    ws.registry.setValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'Managed', 'REG_DWORD', 7);
    ws.registry.setValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'LocalOnly', 'REG_SZ', 'preserve');
    ws.registry.setValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'Legacy', 'REG_SZ', 'remove-on-policy');
    ws.registry.setValue('HKLM\\Software\\Policies\\TryToPwn\\ClearAll', 'First', 'REG_SZ', 'first');
    ws.registry.setValue('HKLM\\Software\\Policies\\TryToPwn\\ClearAll', 'Second', 'REG_DWORD', 2);
    const result = ws.gpo.applyHostedResultantPolicy('computer', {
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
    await ws.store.save();
    return {
      result,
      userRights: ws.state.security.userRights,
      auditPolicy: ws.state.events.auditPolicy,
      managed: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'Managed'),
      localOnly: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'LocalOnly'),
      legacy: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'Legacy'),
      clearAll: ws.registry.listValues('HKLM\\Software\\Policies\\TryToPwn\\ClearAll'),
      baseline: ws.state.gp.hostedBaseline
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
  const restoredRuntime = await getRuntimeFrame(page, 'server-01');
  const persisted = await restoredRuntime.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    return {
      applied: ws.state.gp.applied.computer?.applied,
      userRights: ws.state.security.userRights,
      auditPolicy: ws.state.events.auditPolicy,
      managed: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'Managed'),
      localOnly: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'LocalOnly'),
      legacy: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'Legacy'),
      clearAll: ws.registry.listValues('HKLM\\Software\\Policies\\TryToPwn\\ClearAll'),
      baseline: ws.state.gp.hostedBaseline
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
    const result = ws.gpo.applyHostedResultantPolicy('computer', {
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
    await ws.store.save();
    return {
      result,
      legacy: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'Legacy'),
      clearAll: ws.registry.listValues('HKLM\\Software\\Policies\\TryToPwn\\ClearAll')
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
    const result = ws.gpo.applyHostedResultantPolicy('computer', {
      targetObjectId: 'computer-object-gpo-state',
      category: 'computer',
      appliedGpos: [],
      ignoredGpos: [],
      resultantPolicy: [],
      resultantSecurityTemplate: [],
      deletedValues: [],
      unsupportedDirectives: []
    });
    await ws.store.save();
    return {
      result,
      userRights: ws.state.security.userRights,
      auditPolicy: ws.state.events.auditPolicy,
      managed: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'Managed'),
      localOnly: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'LocalOnly'),
      legacy: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\GpoState', 'Legacy'),
      clearAll: ws.registry.listValues('HKLM\\Software\\Policies\\TryToPwn\\ClearAll')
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
  const runtime = await getRuntimeFrame(page, 'server-01');
  await setTestLocalPassword(runtime, 'Hosted-Registry-CLI!2026');
  const result = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const key = 'HKLM\\Software\\Policies\\TryToPwn\\CliIntegration';
    const cmdConsole = new ws.term.TextConsole();
    const cmd = new ws.term.CmdSession({ console: cmdConsole });
    await cmd.execute('reg add ' + key + ' /v Enabled /t REG_DWORD /d 1 /f');
    const cmdAdd = cmdConsole.text();
    cmdConsole.clear();
    await cmd.execute('reg query ' + key + ' /v Enabled');
    const cmdQuery = cmdConsole.text();
    const cmdAddExit = cmd.lastExit;
    cmdConsole.clear();
    await cmd.execute('reg add ' + key + '\\Invalid /v Bad /t REG_DWORD /d not-a-number /f');
    const invalidAddExit = cmd.lastExit;
    const invalidKeyCreated = ws.registry.keyExists(key + '\\Invalid');
    cmdConsole.clear();

    const psConsole = new ws.term.TextConsole();
    const ps = new ws.ps.Session({ console: psConsole });
    await ps.execute('reg query ' + key + ' /v Enabled');
    const psQuery = psConsole.text();
    const psErrors = ps.errors.map((item: any) => item.message);
    psConsole.clear();
    await ps.execute('reg add ' + key + ' /v FromPowerShell /t REG_SZ /d shared -f');
    const psAdd = psConsole.text();
    const psAddErrors = ps.errors.map((item: any) => item.message);

    const values = ws.registry.listValues(key);
    cmdConsole.clear();
    await cmd.execute('reg delete ' + key + ' /v Enabled /f');
    const cmdDelete = cmdConsole.text();
    return {
      cmdAdd, cmdQuery, cmdAddExit, invalidAddExit, invalidKeyCreated, psQuery, psErrors, psAdd, psAddErrors,
      values, cmdDelete,
      deleted: ws.registry.getValue(key, 'Enabled')
    };
  });
  expect(result.cmdAdd).toContain('The operation completed successfully.');
  expect(result.cmdAddExit).toBe(0);
  expect(result.invalidAddExit).toBe(1);
  expect(result.invalidKeyCreated).toBe(false);
  expect(result.cmdQuery).toContain('REG_DWORD');
  expect(result.cmdQuery).toContain('0x00000001 (1)');
  expect(result.psErrors).toEqual([]);
  expect(result.psQuery).toContain('0x00000001 (1)');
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
  const runtime = await getRuntimeFrame(page, 'server-01');
  await setTestLocalPassword(runtime, 'PowerShell-Registry!2026');
  const result = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const console = new ws.term.TextConsole();
    const session = new ws.ps.Session({ console });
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
      finalValue: ws.registry.getValue('HKLM\\Software\\Policies\\TryToPwn\\PSProvider', 'Enabled'),
      keyExists: ws.registry.keyExists('HKLM\\Software\\Policies\\TryToPwn\\PSProvider')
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
  const runtime = await getRuntimeFrame(page, 'server-01');
  await setTestLocalPassword(runtime, 'HKCU-Identity-Isolation!2026');
  const result = await runtime.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    const originalUser = ws.session.user;
    const administrator = ws.local.user('Administrator');
    const guest = ws.local.user('Guest');
    ws.session.user = 'Administrator';
    const administratorSid = ws.registry.currentUserSid();
    ws.registry.setValue('HKCU\\Software\\TryToPwn\\IdentityTest', 'Marker', 'REG_SZ', 'administrator');
    ws.session.user = 'Guest';
    const guestSid = ws.registry.currentUserSid();
    const guestBeforeWrite = ws.registry.getValue('HKCU\\Software\\TryToPwn\\IdentityTest', 'Marker');
    ws.registry.setValue('HKCU\\Software\\TryToPwn\\IdentityTest', 'Marker', 'REG_SZ', 'guest');
    ws.session.user = 'Administrator';
    const administratorAfterSwitch = ws.registry.getValue('HKCU\\Software\\TryToPwn\\IdentityTest', 'Marker');
    ws.session.user = originalUser;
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
  const runtime = await getRuntimeFrame(page, 'server-01');
  await setTestLocalPassword(runtime, 'Per-User-GPO-State!2026');
  const result = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const sidA = 'S-1-5-21-100-200-300-1101';
    const sidB = 'S-1-5-21-100-200-300-1102';
    const policy = (sid: string, objectId: string, data: number) => ws.gpo.applyHostedResultantPolicy('user', {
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
    const aValue = ws.registry.getValue('HKU\\' + sidA + '\\Software\\Policies\\TryToPwn\\PerUser', 'Marker');
    const bValue = ws.registry.getValue('HKU\\' + sidB + '\\Software\\Policies\\TryToPwn\\PerUser', 'Marker');
    ws.gpo.activateHostedUserPolicy(sidA);
    const activeA = ws.state.gp.applied.user;
    const effectiveA = ws.gpo.effective('user', 'nonexistent');
    ws.gpo.activateHostedUserPolicy(sidB);
    const activeB = ws.state.gp.applied.user;
    ws.gpo.activateHostedUserPolicy(null);
    const noActiveUser = ws.state.gp.applied.user;
    ws.gpo.activateHostedUserPolicy(sidA);
    return {
      a, b, aValue, bValue,
      activeASid: activeA && activeA.userSid,
      activeBSid: activeB && activeB.userSid,
      effectiveA,
      noActiveUser,
      storedUsers: Object.keys(ws.state.gp.applied.users).sort()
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
  const runtime = await getRuntimeFrame(page, 'server-01');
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
    const joinedLocal = { domain: ws.state.system.domain, role: ws.state.system.domainRole, pendingReboot: [...ws.state.system.pendingReboot] };
    session.errors.length = 0;
    await session.execute("Remove-Computer -UnjoinDomainCredential $domainCred -WorkgroupName 'LAB' -PassThru");
    const removeErrors = session.errors.map((error: any) => error.message);
    const leftLocal = { domain: ws.state.system.domain, role: ws.state.system.domainRole, workgroup: ws.state.system.workgroup };
    ws.directory = originalDirectory;
    return { calls, addErrors, removeErrors, joinedLocal, leftLocal };
  });
  expect(result.addErrors).toEqual([]);
  expect(result.removeErrors).toEqual([]);
  expect(result.joinedLocal).toMatchObject({ domain: 'corp.example.test', role: 'MemberServer' });
  expect(result.leftLocal).toMatchObject({ domain: null, role: 'StandaloneServer', workgroup: 'LAB' });
  expect(result.calls.map((call: any[]) => call[0])).toEqual([
    'preflight', 'prepare', 'enable', 'join', 'domain', 'leave'
  ]);
  expect(result.calls[1][1]).toMatchObject({ expectedRevision: 10, username: 'CORP\\Administrator' });
  expect(result.calls[2][1]).toMatchObject({ expectedRevision: 11 });
  expect(result.calls[3][1]).toMatchObject({ expectedRevision: 12 });
  expect(result.calls[5][1]).toMatchObject({
    domainDnsName: 'corp.example.test', expectedDomainGuid: '00112233-4455-6677-8899-aabbccddeeff',
    expectedRevision: 13, username: 'CORP\\Administrator'
  });
});



test('System Properties joins and leaves a Hosted Domain through the native membership dialog', async ({ page }) => {
  await page.goto('/');
  await page.locator('.machine-tab').nth(1).click();
  const runtime = await getRuntimeFrame(page, 'server-02');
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
      const afterJoin = { domain: ws.state.system.domain, role: ws.state.system.domainRole, workgroup: ws.state.system.workgroup };
      const leftResult = await ws.cpl.nameDialog();
      const afterLeave = { domain: ws.state.system.domain, role: ws.state.system.domainRole, workgroup: ws.state.system.workgroup };
      return { joinedResult, leftResult, afterJoin, afterLeave, calls, radioSnapshots, messages };
    } finally {
      ws.directory = originalDirectory;
      ws.ui.dialog = originalDialog;
      ws.ui.msgbox = originalMsgbox;
    }
  });
  expect(result.joinedResult, JSON.stringify(result.messages)).toBe(true);
  expect(result.leftResult).toBe(true);
  expect(result.afterJoin).toMatchObject({ domain: 'corp.example.test', role: 'MemberServer' });
  expect(result.afterLeave).toMatchObject({ domain: null, role: 'StandaloneServer', workgroup: 'LAB' });
  expect(result.radioSnapshots).toEqual([[false, true], [true, false]]);
  expect(result.calls.map((call: any[]) => call[0])).toEqual(['preflight', 'prepare', 'join', 'leave']);
  expect(result.calls[1][1]).toMatchObject({ expectedRevision: 10, username: 'CORP\\Administrator' });
  expect(result.calls[2][1]).toMatchObject({ expectedRevision: 11, expectedDomainGuid: '00112233-4455-6677-8899-aabbccddeeff' });
  expect(result.calls[3][1]).toMatchObject({ expectedRevision: 13, expectedDomainGuid: '00112233-4455-6677-8899-aabbccddeeff' });
});


test('member logon rights derive local Administrators only from this Machine alias membership', async ({ page }) => {
  await page.goto('/');
  await page.locator('.machine-tab').nth(1).click();
  const runtime = await getRuntimeFrame(page, 'server-02');
  await setTestLocalPassword(runtime, 'Member-Local-Group-Test!2026');
  const result = await runtime.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    const domainSid = 'S-1-5-21-101-202-303';
    const domainAdminSid = domainSid + '-512';
    const domainToken = [domainSid + '-500', domainAdminSid, 'S-1-5-11', 'S-1-5-32-544', 'S-1-5-32-545'];
    const before = ws.sec.memberLogonTokenSids(domainToken);
    const added = ws.local.addDomainMember('Administrators', domainAdminSid, 'CORP\\Domain Admins');
    const after = ws.sec.memberLogonTokenSids(domainToken);
    ws.state.security.userRights = {
      SeInteractiveLogonRight: ['*S-1-5-32-544'],
      SeDenyInteractiveLogonRight: ['S-1-5-32-545']
    };
    const allowedByLocalAlias = ws.sec.userRightAllows(
      'SeInteractiveLogonRight', 'SeDenyInteractiveLogonRight', after
    );
    const deniedWithoutLocalAlias = ws.sec.userRightAllows(
      'SeInteractiveLogonRight', 'SeDenyInteractiveLogonRight', before
    );
    const denyOverridesAllow = ws.sec.userRightAllows(
      'SeInteractiveLogonRight', 'SeDenyInteractiveLogonRight',
      [...after, 'S-1-5-32-545']
    );
    const removed = ws.local.removeDomainMember('Administrators', domainAdminSid);
    const afterRemoval = ws.sec.memberLogonTokenSids(domainToken);
    return {
      before,
      added,
      after,
      allowedByLocalAlias,
      deniedWithoutLocalAlias,
      denyOverridesAllow,
      removed,
      afterRemoval
    };
  });
  expect(result.before).not.toContain('S-1-5-32-544');
  expect(result.before).not.toContain('S-1-5-32-545');
  expect(result.added.ok).toBe(true);
  expect(result.after).toContain('S-1-5-32-544');
  expect(result.allowedByLocalAlias).toBe(true);
  expect(result.deniedWithoutLocalAlias).toBe(false);
  expect(result.denyOverridesAllow).toBe(false);
  expect(result.removed.ok).toBe(true);
  expect(result.afterRemoval).not.toContain('S-1-5-32-544');
});

test('Remote Desktop authorization enforces service state and User Rights Assignment', async ({ page }) => {
  await page.goto('/');
  const runtime = await getRuntimeFrame(page, 'server-01');
  await setTestLocalPassword(runtime, 'Remote-Interactive-Logon!2026');
  const result = await runtime.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    const tokenFor = (name: string) => {
      const user = ws.local.user(name);
      if (!user) throw new Error('Local test account was not found: ' + name);
      const groupSids = ws.local.groupsOf(name)
        .map((groupName: string) => ws.local.group(groupName))
        .filter(Boolean).map((group: any) => group.sid);
      return {
        principalSid: user.sid, principalName: user.name, accountAuthority: 'local',
        tokenSids: [user.sid, ...groupSids]
      };
    };

    const created = ws.local.createUser('rdp-standard', { password: 'N0vember!BlueSky-2026' });
    if (!created.ok) throw new Error('Could not create the RDP test account: ' + created.error);
    const admin = tokenFor('Administrator');
    const standard = tokenFor('rdp-standard');
    const disabled = ws.sys.authorizeRemoteDesktopLogon(admin);

    ws.sys.setRemoteDesktop(true, true);
    const administratorAllowed = ws.sys.authorizeRemoteDesktopLogon(admin);
    const standardDeniedByDefault = ws.sys.authorizeRemoteDesktopLogon(standard);
    const addedToRemoteDesktopUsers = ws.local.addMember('Remote Desktop Users', 'rdp-standard');
    const remoteDesktopUser = tokenFor('rdp-standard');
    const remoteDesktopGroupAllowed = ws.sys.authorizeRemoteDesktopLogon(remoteDesktopUser);

    const policyBase = {
      targetObjectId: 'rdp-user-rights-computer',
      category: 'computer',
      appliedGpos: [{
        gpoObjectId: 'gpo-rdp-user-rights',
        displayName: 'Remote Desktop Logon Rights',
        applicationOrder: 1,
        scopeObjectId: 'domain-root',
        linkOrder: 1,
        enforced: false
      }],
      ignoredGpos: [],
      resultantPolicy: [],
      deletedValues: [],
      unsupportedDirectives: []
    };
    const allowAdministrators = (value: string) => ({
      section: 'Privilege Rights',
      name: 'SeRemoteInteractiveLogonRight',
      value,
      winningGpoId: 'gpo-rdp-user-rights',
      winningGpoName: 'Remote Desktop Logon Rights',
      applicationOrder: 1
    });
    const allowOnlyAdministrators = ws.gpo.applyHostedResultantPolicy('computer', {
      ...policyBase,
      resultantSecurityTemplate: [allowAdministrators('*S-1-5-32-544')]
    });
    const deniedByGpoAllowList = ws.sys.authorizeRemoteDesktopLogon(remoteDesktopUser);

    const denyAdministrators = ws.gpo.applyHostedResultantPolicy('computer', {
      ...policyBase,
      resultantSecurityTemplate: [
        allowAdministrators('*S-1-5-32-544'),
        {
          ...allowAdministrators('*S-1-5-32-544'),
          name: 'SeDenyRemoteInteractiveLogonRight',
          value: '*S-1-5-32-544'
        }
      ]
    });
    const denyOverridesAllow = ws.sys.authorizeRemoteDesktopLogon(admin);

    const revoked = ws.gpo.applyHostedResultantPolicy('computer', {
      ...policyBase, appliedGpos: [], resultantSecurityTemplate: []
    });
    const administratorAfterRevoke = ws.sys.authorizeRemoteDesktopLogon(admin);
    const remoteDesktopUserAfterRevoke = ws.sys.authorizeRemoteDesktopLogon(remoteDesktopUser);

    const stopped = ws.svc.stop('TermService', { force: true });
    const unavailableService = ws.sys.authorizeRemoteDesktopLogon(admin);
    ws.sys.setRemoteDesktop(false);
    const disabledAfterPolicy = ws.sys.authorizeRemoteDesktopLogon(admin);

    // Service and batch logons use their own User Rights Assignment entries,
    // not the interactive or RemoteInteractive rights.
    const savedUserRights = ws.state.security.userRights;
    ws.state.security.userRights = {
      SeServiceLogonRight: [standard.principalSid]
    };
    const serviceAllowed = ws.sec.authorizeLogonType(standard, 'Service');
    ws.state.security.userRights = {
      SeServiceLogonRight: [standard.principalSid],
      SeDenyServiceLogonRight: [standard.principalSid]
    };
    const serviceDenyOverridesAllow = ws.sec.authorizeLogonType(standard, 'Service');
    ws.state.security.userRights = { SeBatchLogonRight: ['S-1-5-3'] };
    const batchAllowedByLogonGroup = ws.sec.authorizeLogonType(standard, 'Batch');
    ws.state.security.userRights = {
      SeBatchLogonRight: ['S-1-5-32-545'],
      SeDenyBatchLogonRight: ['S-1-5-11']
    };
    const batchDenyOverridesAllow = ws.sec.authorizeLogonType(standard, 'Batch');
    ws.state.security.userRights = { SeNetworkLogonRight: [standard.principalSid] };
    const networkLogon = ws.sec.authorizeLogonType(standard, 'Network');
    const networkCleartextLogon = ws.sec.authorizeLogonType(standard, 'NetworkCleartext');
    ws.state.security.userRights = {
      SeNetworkLogonRight: [standard.principalSid],
      SeDenyNetworkLogonRight: [standard.principalSid]
    };
    const networkDenyOverridesAllow = ws.sec.authorizeLogonType(standard, 'Network');

    ws.state.security.userRights = { SeInteractiveLogonRight: [standard.principalSid] };
    const unlockLogon = ws.sec.authorizeLogonType(standard, 'Unlock');
    const cachedUnlockLogon = ws.sec.authorizeLogonType(standard, 'CachedUnlock');
    ws.state.security.userRights = {
      SeInteractiveLogonRight: [standard.principalSid],
      SeDenyInteractiveLogonRight: [standard.principalSid]
    };
    const unlockDenyOverridesAllow = ws.sec.authorizeLogonType(standard, 'Unlock');
    ws.state.security.userRights = savedUserRights;

    return {
      disabled, administratorAllowed, standardDeniedByDefault,
      addedToRemoteDesktopUsers, remoteDesktopGroupAllowed,
      allowOnlyAdministrators, deniedByGpoAllowList,
      denyAdministrators, denyOverridesAllow, revoked,
      administratorAfterRevoke, remoteDesktopUserAfterRevoke,
      stopped, unavailableService, disabledAfterPolicy,
      serviceAllowed, serviceDenyOverridesAllow,
      batchAllowedByLogonGroup, batchDenyOverridesAllow,
      networkLogon, networkCleartextLogon, networkDenyOverridesAllow,
      unlockLogon, cachedUnlockLogon, unlockDenyOverridesAllow
    };
  });

  expect(result.disabled).toMatchObject({ ok: false, code: 'RemoteDesktopDisabled' });
  expect(result.administratorAllowed).toMatchObject({ ok: true, logonType: 10, logonTypeName: 'RemoteInteractive' });
  expect(result.standardDeniedByDefault).toMatchObject({ ok: false, code: 'RemoteInteractiveLogonDenied' });
  expect(result.addedToRemoteDesktopUsers).toMatchObject({ ok: true });
  expect(result.remoteDesktopGroupAllowed).toMatchObject({ ok: true, logonType: 10, logonTypeName: 'RemoteInteractive' });
  expect(result.allowOnlyAdministrators).toMatchObject({ ok: true, changed: true });
  expect(result.deniedByGpoAllowList).toMatchObject({ ok: false, code: 'RemoteInteractiveLogonDenied' });
  expect(result.denyAdministrators).toMatchObject({ ok: true, changed: true });
  expect(result.denyOverridesAllow).toMatchObject({ ok: false, code: 'RemoteInteractiveLogonDenied' });
  expect(result.revoked).toMatchObject({ ok: true, changed: true });
  expect(result.administratorAfterRevoke).toMatchObject({ ok: true, logonType: 10, logonTypeName: 'RemoteInteractive' });
  expect(result.remoteDesktopUserAfterRevoke).toMatchObject({ ok: true, logonType: 10, logonTypeName: 'RemoteInteractive' });
  expect(result.stopped).toMatchObject({ ok: true });
  expect(result.unavailableService).toMatchObject({ ok: false, code: 'RemoteDesktopServiceUnavailable' });
  expect(result.disabledAfterPolicy).toMatchObject({ ok: false, code: 'RemoteDesktopDisabled' });
  expect(result.serviceAllowed).toMatchObject({
    ok: true, logonType: 5, logonTypeName: 'Service', userRight: 'SeServiceLogonRight'
  });
  expect(result.serviceAllowed.tokenSids).toContain('S-1-5-6');
  expect(result.serviceDenyOverridesAllow).toMatchObject({
    ok: false, code: 'LogonTypeDenied', logonType: 5, userRight: 'SeDenyServiceLogonRight'
  });
  expect(result.batchAllowedByLogonGroup).toMatchObject({
    ok: true, logonType: 4, logonTypeName: 'Batch', userRight: 'SeBatchLogonRight'
  });
  expect(result.batchAllowedByLogonGroup.tokenSids).toContain('S-1-5-3');
  expect(result.batchDenyOverridesAllow).toMatchObject({
    ok: false, code: 'LogonTypeDenied', logonType: 4, userRight: 'SeDenyBatchLogonRight'
  });
  expect(result.networkLogon).toMatchObject({
    ok: true, code: 'Allowed', logonType: 3, logonTypeName: 'Network', userRight: 'SeNetworkLogonRight'
  });
  expect(result.networkLogon.tokenSids).toContain('S-1-5-2');
  expect(result.networkCleartextLogon).toMatchObject({
    ok: true, code: 'Allowed', logonType: 8, logonTypeName: 'NetworkCleartext', userRight: 'SeNetworkLogonRight'
  });
  expect(result.networkCleartextLogon.tokenSids).toContain('S-1-5-2');
  expect(result.networkDenyOverridesAllow).toMatchObject({
    ok: false, code: 'LogonTypeDenied', logonType: 3, userRight: 'SeDenyNetworkLogonRight'
  });
  expect(result.unlockLogon).toMatchObject({
    ok: true, code: 'Allowed', logonType: 7, logonTypeName: 'Unlock', userRight: 'SeInteractiveLogonRight'
  });
  expect(result.unlockLogon.tokenSids).toContain('S-1-5-4');
  expect(result.cachedUnlockLogon).toMatchObject({
    ok: true, code: 'Allowed', logonType: 13, logonTypeName: 'CachedUnlock', userRight: 'SeInteractiveLogonRight'
  });
  expect(result.cachedUnlockLogon.tokenSids).toContain('S-1-5-4');
  expect(result.unlockDenyOverridesAllow).toMatchObject({
    ok: false, code: 'LogonTypeDenied', logonType: 7, userRight: 'SeDenyInteractiveLogonRight'
  });
});

test('service logon rights create a dedicated service token and process identity', async ({ page }) => {
  await page.goto('/');
  const runtime = await getRuntimeFrame(page, 'server-01');
  await setTestLocalPassword(runtime, 'Service-Logon-Model!2026');
  const result = await runtime.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    const administrator = ws.local.user('Administrator');
    if (!administrator) throw new Error('The local Administrator account is missing.');
    const adminGroups = ws.local.groupsOf('Administrator')
      .map((name: string) => ws.local.group(name)).filter(Boolean).map((group: any) => group.sid);
    ws.shell.startSession('Administrator', {
      accountAuthority: 'local', principalName: 'Administrator', principalSid: administrator.sid,
      tokenSids: [administrator.sid, ...adminGroups], logonType: 2,
      logonTypeName: 'Interactive', authenticationType: 'local'
    });
    const created = ws.local.createUser('svc-logon', { password: 'Service-Account!2026' });
    if (!created.ok) throw new Error('Could not create the service test account: ' + created.error);
    const account = ws.local.user('svc-logon');
    const defined = ws.svc.define({
      name: 'WinLabSvcToken', display: 'WinLab Service Token', startup: 'Manual',
      status: 'Stopped', logon: 'Local System', path: 'C:\\Program Files\\WinLab\\svc.exe'
    });
    const configured = ws.svc.configureLogonAccount('WinLabSvcToken', '.' + String.fromCharCode(92) + 'svc-logon');
    ws.state.security.userRights = { SeDenyServiceLogonRight: [account.sid] };
    const denied = ws.svc.start('WinLabSvcToken');
    const deniedStatus = ws.svc.get('WinLabSvcToken').status;
    const deniedToken = ws.svc.logonToken('WinLabSvcToken');
    ws.state.security.userRights = { SeServiceLogonRight: [account.sid] };
    const allowed = ws.svc.start('WinLabSvcToken');
    const token = ws.svc.logonToken('WinLabSvcToken');
    const process = ws.proc.list().find((item: any) => item.services.includes('WinLabSvcToken'));
    const stopped = ws.svc.stop('WinLabSvcToken', { force: true });
    const tokenAfterStop = ws.svc.logonToken('WinLabSvcToken');
    return {
      defined, configured, denied, deniedStatus, deniedToken,
      allowed, token, process: process ? {
        image: process.image, user: process.user, session: process.session,
        tokenSids: process.tokenSids, authenticationId: process.authenticationId,
        logonType: process.logonType, principalSid: process.principalSid
      } : null,
      stopped, tokenAfterStop,
      storedState: JSON.stringify(ws.state.services)
    };
  });
  expect(result.defined).toMatchObject({ ok: true, status: 'Stopped' });
  expect(result.configured).toMatchObject({ ok: true, restartRequired: false });
  expect(result.denied).toMatchObject({ ok: false, code: 1385 });
  expect(result.deniedStatus).toBe('Stopped');
  expect(result.deniedToken).toBeNull();
  expect(result.allowed).toMatchObject({ ok: true, changed: true, logonType: 5 });
  expect(result.token).toMatchObject({
    accountAuthority: 'local', principalName: 'svc-logon',
    logonType: 5, logonTypeName: 'Service'
  });
  expect(result.token.tokenSids).toContain(result.token.principalSid);
  expect(result.token.tokenSids).toContain('S-1-5-6');
  expect(result.token.authenticationId).toBeTruthy();
  expect(result.process).toMatchObject({
    image: 'svc.exe', user: expect.stringMatching(/\\svc-logon$/i),
    session: 0, principalSid: result.token.principalSid,
    authenticationId: result.token.authenticationId, logonType: 5
  });
  expect(result.process.tokenSids).toContain('S-1-5-6');
  expect(result.stopped).toMatchObject({ ok: true, changed: true });
  expect(result.tokenAfterStop).toBeNull();
  expect(result.storedState).not.toContain('Service-Account!2026');
});

test('cached domain logons enforce the cached-logon count, replace old verifiers and have no wall-clock TTL', async ({ page }) => {
  await page.goto('/');
  await page.locator('.machine-tab').nth(1).click();
  const runtime = await getRuntimeFrame(page, 'server-02');
  await setTestLocalPassword(runtime, 'Cached-Logon-Policy-Test!2026');
  const result = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const domain = 'cache.example.test';
    const identity = (name: string, sid: string, domainName = domain) => ({
      accountAuthority: 'domain',
      domain: domainName,
      principalName: name,
      loginName: name + '@' + domain,
      principalSid: sid,
      tokenSids: [sid, 'S-1-5-11', 'S-1-5-32-544']
    });
    const setLimit = (count: number) => ws.sec.setPolicy({ cachedLogonsCount: count });
    setLimit(2);
    await ws.sec.cacheDomainLogon(identity('cache-one', 'S-1-5-21-1-2-3-1101'), 'Cache-One!Password2026');
    await ws.sec.cacheDomainLogon(identity('cache-two', 'S-1-5-21-1-2-3-1102'), 'Cache-Two!Password2026');
    await ws.sec.cacheDomainLogon(identity('cache-three', 'S-1-5-21-1-2-3-1103'), 'Cache-Three!Password2026');
    const afterEviction = ws.state.domainLogonCache.map((record: any) => record.principalName);
    const evicted = await ws.sec.verifyCachedDomainLogon('cache-one', 'Cache-One!Password2026', domain);
    const secondValid = await ws.sec.verifyCachedDomainLogon('cache-two', 'Cache-Two!Password2026', domain);
    const thirdValid = await ws.sec.verifyCachedDomainLogon('cache-three@' + domain, 'Cache-Three!Password2026', domain);
    // Identical SAM names in different Domains must never share cached verifiers.
    setLimit(3);
    await ws.sec.cacheDomainLogon(
      identity('cache-three', 'S-1-5-21-9-8-7-1103', 'other.example.test'),
      'Other-Domain-Cache!2026'
    );
    const crossDomainMain = await ws.sec.verifyCachedDomainLogon(
      'cache-three', 'Other-Domain-Cache!2026', domain
    );
    const crossDomainOther = await ws.sec.verifyCachedDomainLogon(
      'cache-three', 'Cache-Three!Password2026', 'other.example.test'
    );
    const correctOtherDomain = await ws.sec.verifyCachedDomainLogon(
      'cache-three', 'Other-Domain-Cache!2026', 'other.example.test'
    );
    await ws.sec.cacheDomainLogon(identity('cache-two', 'S-1-5-21-1-2-3-1102'), 'Cache-Two-Updated!Password2026');
    const afterUpdate = ws.state.domainLogonCache.filter((record: any) => record.principalName === 'cache-two').length;
    const oldPassword = await ws.sec.verifyCachedDomainLogon('cache-two', 'Cache-Two!Password2026', domain);
    const newPassword = await ws.sec.verifyCachedDomainLogon('cache-two@' + domain, 'Cache-Two-Updated!Password2026', domain);
    const updatedRecord = ws.state.domainLogonCache.find((record: any) => record.principalName === 'cache-two');
    updatedRecord.cachedAt = 1;
    const oldTimestampStillValid = await ws.sec.verifyCachedDomainLogon('cache-two', 'Cache-Two-Updated!Password2026', domain);
    setLimit(1);
    const newestUnderReducedLimit = !!(await ws.sec.verifyCachedDomainLogon('cache-two', 'Cache-Two-Updated!Password2026', domain));
    const olderUnderReducedLimit = await ws.sec.verifyCachedDomainLogon('cache-three', 'Cache-Three!Password2026', domain);
    const reducedLimit = {
      count: ws.state.domainLogonCache.length,
      newest: newestUnderReducedLimit,
      older: olderUnderReducedLimit
    };
    setLimit(0);
    await ws.sec.cacheDomainLogon(identity('cache-four', 'S-1-5-21-1-2-3-1104'), 'Cache-Four!Password2026');
    const zeroLimit = {
      count: ws.state.domainLogonCache.length,
      fourth: await ws.sec.verifyCachedDomainLogon('cache-four', 'Cache-Four!Password2026', domain),
      existing: await ws.sec.verifyCachedDomainLogon('cache-two', 'Cache-Two-Updated!Password2026', domain)
    };
    const serialized = JSON.stringify(ws.state.domainLogonCache);
    return {
      afterEviction,
      evicted,
      secondValid: !!secondValid,
      thirdValid: !!thirdValid,
      crossDomainMain,
      crossDomainOther,
      correctOtherDomain: !!correctOtherDomain,
      afterUpdate,
      reducedLimit,
      oldPassword,
      newPassword: !!newPassword,
      oldTimestampStillValid: !!oldTimestampStillValid,
      zeroLimit,
      containsPlaintext: serialized.includes('Cache-One!Password2026')
        || serialized.includes('Cache-Two-Updated!Password2026')
        || serialized.includes('Cache-Three!Password2026'),
      localBuiltinSidStored: ws.state.domainLogonCache.some((record: any) => record.tokenSids.includes('S-1-5-32-544'))
    };
  });
  expect(result.afterEviction).toEqual(['cache-three', 'cache-two']);
  expect(result.evicted).toBeNull();
  expect(result.secondValid).toBe(true);
  expect(result.thirdValid).toBe(true);
  expect(result.crossDomainMain).toBeNull();
  expect(result.crossDomainOther).toBeNull();
  expect(result.correctOtherDomain).toBe(true);
  expect(result.afterUpdate).toBe(1);
  expect(result.oldPassword).toBeNull();
  expect(result.newPassword).toBe(true);
  expect(result.oldTimestampStillValid).toBe(true);
  expect(result.reducedLimit).toEqual({ count: 1, newest: true, older: null });
  expect(result.zeroLimit).toEqual({ count: 0, fourth: null, existing: null });

  // A computer GPO setting must override the local cached-logon policy.
  const gpoLimit = await runtime.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    const applied = ws.gpo.applyHostedResultantPolicy('computer', {
      targetObjectId: 'computer-object-cache-policy',
      category: 'computer',
      appliedGpos: [{
        gpoObjectId: 'gpo-cached-logons',
        displayName: 'Cached Logons Policy',
        applicationOrder: 1,
        scopeObjectId: 'domain-root',
        linkOrder: 1,
        enforced: false
      }],
      ignoredGpos: [],
      resultantPolicy: [],
      resultantSecurityTemplate: [{
        section: 'Registry Values',
        name: 'MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\CachedLogonsCount',
        value: '1,1',
        winningGpoId: 'gpo-cached-logons',
        winningGpoName: 'Cached Logons Policy',
        applicationOrder: 1
      }],
      deletedValues: [],
      unsupportedDirectives: []
    });
    return {
      applied,
      effective: ws.gpo.effective('computer', 'CachedLogonsCount')
    };
  });
  expect(gpoLimit.applied).toMatchObject({ ok: true, changed: true });
  expect(gpoLimit.effective).toBe(1);
  // The preceding zero-limit assertion correctly purged every cached entry.
  // Seed one fresh verifier under the now-effective computer GPO limit (1),
  // while the local security policy remains set to zero.
  const gpoLimitResult = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    await ws.sec.cacheDomainLogon({
      accountAuthority: 'domain', domain: 'cache.example.test',
      principalName: 'cache-two', loginName: 'cache-two@cache.example.test',
      principalSid: 'S-1-5-21-1-2-3-1102',
      tokenSids: ['S-1-5-21-1-2-3-1102', 'S-1-5-11']
    }, 'Cache-Two-Updated!Password2026');
    return {
      count: ws.state.domainLogonCache.length,
      newest: !!(await ws.sec.verifyCachedDomainLogon('cache-two', 'Cache-Two-Updated!Password2026', 'cache.example.test')),
      older: await ws.sec.verifyCachedDomainLogon('cache-three', 'Cache-Three!Password2026', 'cache.example.test')
    };
  });
  expect(gpoLimitResult).toEqual({ count: 1, newest: true, older: null });

  // Removing the computer GPO must restore the local security policy value.
  // This test configured the local value as zero before applying the GPO.
  const revokedGpo = await runtime.evaluate(() => {
    const ws = (window as typeof window & { WS: any }).WS;
    const applied = ws.gpo.applyHostedResultantPolicy('computer', {
      targetObjectId: 'computer-object-cache-policy',
      category: 'computer',
      appliedGpos: [],
      ignoredGpos: [],
      resultantPolicy: [],
      resultantSecurityTemplate: [],
      deletedValues: [],
      unsupportedDirectives: []
    });
    return {
      applied,
      effective: ws.gpo.effective('computer', 'CachedLogonsCount'),
      local: ws.sec.policy().cachedLogonsCount
    };
  });
  expect(revokedGpo.applied).toMatchObject({ ok: true, changed: true });
  expect(revokedGpo.effective).toBeUndefined();
  expect(revokedGpo.local).toBe(0);
  const afterGpoRevocation = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const cached = await ws.sec.verifyCachedDomainLogon(
      'cache-two', 'Cache-Two-Updated!Password2026', 'cache.example.test'
    );
    const newCacheAttempt = await ws.sec.cacheDomainLogon({
      accountAuthority: 'domain', domain: 'cache.example.test',
      principalName: 'cache-five', loginName: 'cache-five@cache.example.test',
      principalSid: 'S-1-5-21-1-2-3-1105',
      tokenSids: ['S-1-5-21-1-2-3-1105', 'S-1-5-11']
    }, 'Cache-Five!Password2026');
    return { cached, count: ws.state.domainLogonCache.length, newCacheAttempt };
  });
  expect(afterGpoRevocation).toEqual({
    cached: null, count: 0, newCacheAttempt: { ok: true, cached: false }
  });
  expect(result.containsPlaintext).toBe(false);
  expect(result.localBuiltinSidStored).toBe(false);
});

test('interactive administrator logon models UAC split tokens and policy exceptions', async ({ page }) => {
  await page.goto('/');
  const runtime = await getRuntimeFrame(page, 'server-01');
  await setTestLocalPassword(runtime, 'UAC-Token-Model!2026');
  const result = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const domainSid = 'S-1-5-21-101-202-303';
    const admin = {
      principalSid: domainSid + '-1101',
      principalName: 'uac-admin',
      accountAuthority: 'local', logonType: 2, logonTypeName: 'Interactive',
      tokenSids: [domainSid + '-1101', 'S-1-5-32-544'],
      authenticationId: { lowPart: 77, highPart: 9 }
    };
    const standard = {
      principalSid: domainSid + '-1102',
      principalName: 'uac-user',
      accountAuthority: 'local', logonType: 2, logonTypeName: 'Interactive',
      tokenSids: [domainSid + '-1102', 'S-1-5-32-545']
    };
    const builtIn = {
      principalSid: domainSid + '-500',
      principalName: 'Administrator',
      accountAuthority: 'local', logonType: 2, logonTypeName: 'Interactive',
      tokenSids: [domainSid + '-500', 'S-1-5-32-544']
    };
    const adminPair = ws.sec.createUacTokenPair(admin);
    const standardPair = ws.sec.createUacTokenPair(standard);
    const builtInDefault = ws.sec.createUacTokenPair(builtIn);
    const sessionAdmin = { ...admin, authenticationId: null };

    ws.shell.startSession('uac-admin', sessionAdmin);
    const sessionPair = ws.session.uac;
    const sessionAuthenticationId = { ...ws.session.authenticationId };
    const logonConsole = new ws.term.TextConsole();
    const logonCmd = new ws.term.CmdSession({ console: logonConsole });
    await logonCmd.execute('whoami /logonid');
    const whoamiLogonId = logonConsole.text().trim();
    const expectedLogonId = '0x' + (sessionAuthenticationId.highPart >>> 0).toString(16).padStart(8, '0')
      + ':0x' + (sessionAuthenticationId.lowPart >>> 0).toString(16).padStart(8, '0');
    ws.shell.lockSession();
    const lockAuthenticationId = { ...ws.session.authenticationId };
    // A new sign-in after sign-out creates a new LSA logon session.
    ws.session.resume = false;
    ws.shell.startSession('uac-admin', sessionAdmin);
    const nextAuthenticationId = { ...ws.session.authenticationId };
    const console = new ws.term.TextConsole();
    const cmd = new ws.term.CmdSession({ console });
    await cmd.execute('whoami /groups');
    const whoamiGroups = console.text();

    const applyTemplate = (name: string, value: string) => ws.gpo.applyHostedResultantPolicy('computer', {
      targetObjectId: 'uac-policy-computer',
      category: 'computer',
      appliedGpos: [],
      ignoredGpos: [],
      resultantPolicy: [],
      resultantSecurityTemplate: [{
        section: 'Registry Values',
        name: 'MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\' + name,
        value: '4,' + value,
        winningGpoId: 'gpo-uac-policy',
        winningGpoName: 'UAC Policy',
        applicationOrder: 1
      }],
      deletedValues: [],
      unsupportedDirectives: []
    });
    const filterPolicy = applyTemplate('FilterAdministratorToken', '1');
    const builtInWithFilter = ws.sec.createUacTokenPair(builtIn);
    const disableLuaPolicy = applyTemplate('EnableLUA', '0');
    const adminWithLuaDisabled = ws.sec.createUacTokenPair(admin);

    return {
      adminPair, standardPair, builtInDefault, sessionPair, whoamiGroups,
      sessionAuthenticationId, lockAuthenticationId, nextAuthenticationId, whoamiLogonId, expectedLogonId,
      filterPolicy, builtInWithFilter, disableLuaPolicy, adminWithLuaDisabled
    };
  });
  expect(result.adminPair.currentToken.authenticationId).toEqual({ lowPart: 77, highPart: 9 });
  expect(result.adminPair.linkedToken.authenticationId).toEqual({ lowPart: 77, highPart: 9 });
  expect(result.sessionAuthenticationId).toMatchObject({ lowPart: expect.any(Number), highPart: expect.any(Number) });
  expect(result.lockAuthenticationId).toEqual(result.sessionAuthenticationId);
  expect(result.whoamiLogonId.toLowerCase()).toBe(result.expectedLogonId);
  expect(result.nextAuthenticationId).not.toEqual(result.sessionAuthenticationId);
  expect(result.nextAuthenticationId.lowPart).toBe(result.sessionAuthenticationId.lowPart + 1);
  expect(result.adminPair).toMatchObject({
    enabled: true,
    isAdministrator: true,
    isBuiltInAdministrator: false,
    adminApprovalMode: true,
    elevationType: 'Limited',
    currentToken: {
      elevationType: 'Limited',
      integrityLevel: 'Medium',
      denyOnlySids: ['S-1-5-32-544'],
      isElevated: false
    },
    linkedToken: {
      elevationType: 'Full',
      integrityLevel: 'High',
      denyOnlySids: [],
      isElevated: true
    }
  });
  expect(result.standardPair).toMatchObject({
    isAdministrator: false,
    adminApprovalMode: false,
    elevationType: 'Default',
    currentToken: { integrityLevel: 'Medium', denyOnlySids: [], isElevated: false },
    linkedToken: null
  });
  expect(result.builtInDefault).toMatchObject({
    isAdministrator: true,
    isBuiltInAdministrator: true,
    adminApprovalMode: false,
    elevationType: 'Default',
    currentToken: { integrityLevel: 'High', isElevated: true },
    linkedToken: null
  });
  expect(result.sessionPair).toMatchObject({
    adminApprovalMode: true,
    currentToken: { integrityLevel: 'Medium', denyOnlySids: ['S-1-5-32-544'] },
    linkedToken: { integrityLevel: 'High' }
  });
  expect(result.whoamiGroups).toContain('Group used for deny only');
  expect(result.whoamiGroups).toContain('Medium Mandatory Level');
  expect(result.filterPolicy.ok).toBe(true);
  expect(result.builtInWithFilter).toMatchObject({
    isBuiltInAdministrator: true,
    adminApprovalMode: true,
    elevationType: 'Limited'
  });
  expect(result.disableLuaPolicy.ok).toBe(true);
  expect(result.adminWithLuaDisabled).toMatchObject({
    enabled: false,
    adminApprovalMode: false,
    elevationType: 'Default',
    currentToken: { integrityLevel: 'High', isElevated: true },
    linkedToken: null
  });
});
