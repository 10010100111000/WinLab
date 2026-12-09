import { expect, test, type Frame } from '@playwright/test';

async function getRuntimeFrame(page: import('@playwright/test').Page, machineId: string): Promise<Frame> {
  const iframe = page.locator('iframe.runtime-frame');
  await expect(iframe).toHaveAttribute('src', new RegExp('machineId=' + machineId));
  await expect(page.locator('.runtime-status')).toHaveText('已连接', { timeout: 60_000 });

  const frame = page.frames().find(candidate => candidate.url().includes('machineId=' + machineId));
  expect(frame, 'Expected the selected WinLab Runtime iframe to be attached').toBeTruthy();
  return frame!;
}

async function finishOobe(frame: Frame, password: string): Promise<void> {
  await expect(frame.locator('#overlays .overlay.oobe')).toBeVisible();
  const fields = frame.locator('input[type="password"]');
  await fields.nth(0).fill(password);
  await fields.nth(1).fill(password);
  await frame.getByRole('button', { name: 'Finish' }).click();
  await expect(frame.locator('#overlays .overlay.lock')).toBeVisible();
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
      eventTypes: (record?.runtimeState?.networkEvents || []).map((event: { type: string }) => event.type)
    };
  });
}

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
  await finishOobe(runtime, 'Simulated-Only-DC01!');
  await renameAndRestart(runtime, 'DC01');
  await expectNoLegacySharedStorage(runtime);
  await page.getByRole('button', { name: '保存' }).click();
  await expect(page.locator('.revision')).not.toHaveText('—');
  await expectPersistedPowerState(page, 'server-01', 'running');

  // Switch to SERVER02. It must receive a fresh default OS state, not SERVER01's snapshot.
  await page.locator('.machine-tab').nth(1).click();
  runtime = await getRuntimeFrame(page, 'server-02');
  await expect(runtime.getByText('Customize settings', { exact: true })).toBeVisible();
  const initialSecondName = await runtime.evaluate(() => (window as typeof window & { WS: any }).WS.sys.name);
  expect(initialSecondName).not.toBe('DC01');

  await finishOobe(runtime, 'Simulated-Only-WS01!');
  await renameAndRestart(runtime, 'WS01');
  await expectNoLegacySharedStorage(runtime);
  await page.getByRole('button', { name: '保存' }).click();
  await expect(page.locator('.revision')).not.toHaveText('—');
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

  // Hosted DNS requests must cross the Runtime bridge and use the Lab-owned DNS server list.
  const dnsBridge = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    try {
      await ws.protocol.dns.resolve('www.example.test', 'A');
      return { ok: true };
    } catch (error) {
      return { ok: false, code: (error as any).code, message: (error as Error).message };
    }
  });
  expect(dnsBridge.ok).toBe(false);
  expect(dnsBridge.code).toBe('DNS_SERVER_NOT_CONFIGURED');

  const hostedDnsCommands = await runtime.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const psConsole = new ws.term.TextConsole();
    const ps = new ws.ps.Session({ console: psConsole });
    await ps.execute('Resolve-DnsName www.example.test');
    const psOutput = psConsole.text();
    const psErrorCount = ps.errors.length;
    const cmdConsole = new ws.term.TextConsole();
    const cmd = new ws.term.CmdSession({ console: cmdConsole });
    await cmd.execute('nslookup www.example.test');
    return { psOutput, psErrorCount, cmdOutput: cmdConsole.text() };
  });
  expect(hostedDnsCommands.psErrorCount).toBe(1);
  expect(hostedDnsCommands.psOutput).toContain('DNS_SERVER_NOT_CONFIGURED');
  expect(hostedDnsCommands.cmdOutput).toContain('DNS_SERVER_NOT_CONFIGURED');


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

  // Network mutations must survive a second Host reload, not only the WinLab Provider Snapshots.
  await page.reload();
  runtime = await getRuntimeFrame(page, 'server-01');
  await expect(runtime.locator('#overlays .overlay.lock')).toBeVisible();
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
  await expectNoLegacySharedStorage(runtime);
});
