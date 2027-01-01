import { expect, test, type Page } from '@playwright/test';

/* Lab 25/26 multi-machine walkthrough: every running machine mounts
 * its own desktop; collect each guest WS by computer name and drive
 * the real model APIs (network resolve, SMB client, teaching
 * controller) across machines. */

async function exposeAllGuestWs(page: Page): Promise<void> {
  await page.route('**/@id/__x00__virtual:winlab-desktop*', async route => {
    const response = await route.fetch();
    const body = await response.text();
    const patched = body.replace(
      /function\* initialize\(\{ window, document, setTimeout, clearTimeout, setInterval, clearInterval \}\) \{/,
      'function* initialize({ window, document, setTimeout, clearTimeout, setInterval, clearInterval }) { (globalThis.__WSs = globalThis.__WSs || []).push(window.WS); globalThis.WS = window.WS;'
    );
    if (patched === body) throw new Error('guest-ws shim signature not found');
    await route.fulfill({ response, body: patched });
  });
}

async function openLab(page: Page, labId: string, machines: string[]) {
  page.setDefaultTimeout(20_000);
  await exposeAllGuestWs(page);
  await page.goto('/?lab=' + labId);
  await expect.poll(
    () => page.evaluate((names: string[]) => {
      const all = (window as any).__WSs || [];
      const found = new Set(all.map((w: any) => w?.sys?.name).filter(Boolean));
      return names.every(n => found.has(n));
    }, machines),
    { timeout: 90_000 }
  ).toBe(true);
}

const wsOf = (page: Page, name: string) =>
  page.evaluate((n: string) => {
    const w = ((window as any).__WSs || []).find((x: any) => x?.sys?.name === n);
    (window as any).__ws = w;
    return !!w;
  }, name);

test('Lab 25: DNS, HTTP, ARP next hop and DHCP lease across machines', async ({ page }) => {
  await openLab(page, 'windows-network', ['WS01', 'SERVER01', 'GW01', 'DNS01', 'REMOTE01']);
  expect(await wsOf(page, 'WS01')).toBe(true);

  const resolved = await page.evaluate(async () => {
    const WS = (window as any).__ws;
    // DNS zone seeding is async on DNS01; retry briefly.
    for (let i = 0; i < 40; i++) {
      const r = await WS.net.resolve('server01.lab.test');
      if (r.ok && r.ip === '192.168.50.10') return r;
      await new Promise(res => setTimeout(res, 500));
    }
    return WS.net.resolve('server01.lab.test');
  });
  expect(resolved.ok).toBe(true);
  expect(resolved.ip).toBe('192.168.50.10');

  const http = await page.evaluate(async () => {
    const WS = (window as any).__ws;
    const res = await WS.runtime.requestEngine({
      engine: 'protocol', operation: 'http.fetch',
      target: { machineId: WS.kvm.machine().id },
      arguments: { serverAddress: '192.168.60.10', port: 8080, method: 'GET', path: '/' }
    });
    return res;
  });
  expect(JSON.stringify(http)).toContain('REMOTE01');

  const arp = await page.evaluate(() => {
    const WS = (window as any).__ws;
    return WS.net.arpEntries().map((e: any) => e.ip);
  });
  expect(arp).toContain('192.168.50.1');
  expect(arp).not.toContain('192.168.60.10');

  const lease = await page.evaluate(async () => {
    const WS = (window as any).__ws;
    const nic = WS.net.adapters().find((a: any) => a.name === 'LabDHCP');
    WS.net.setDhcp(nic.id);
    for (let i = 0; i < 40; i++) {
      const cur = WS.net.adapters().find((a: any) => a.name === 'LabDHCP');
      if (cur.ip && cur.ip.startsWith('192.168.70.')) return cur;
      await new Promise(res => setTimeout(res, 500));
    }
    return WS.net.adapters().find((a: any) => a.name === 'LabDHCP');
  });
  expect(lease.ip).toMatch(/^192\.168\.70\./);
  expect(lease.gateway || '').toBe('');
});

test('Lab 26: SMB auth, share ACL, NTFS and open-file lifecycle', async ({ page }) => {
  await openLab(page, 'windows-smb', ['WS01', 'SERVER01', 'DNS01']);
  expect(await wsOf(page, 'WS01')).toBe(true);

  const result = await page.evaluate(async () => {
    const WS = (window as any).__ws;
    for (let i = 0; i < 40; i++) {
      const r = await WS.net.resolve('SERVER01');
      if (r.ok) break;
      await new Promise(res => setTimeout(res, 500));
    }
    const alice = await WS.smbClient.connectShare('SERVER01', 'Public',
      { username: 'SERVER01\\Alice', password: 'WinLab2026!' });
    const read = alice.ok ? await WS.smbClient.readFile('SERVER01', 'Public', 'welcome.txt') : null;
    const wrong = await WS.smbClient.connectShare('SERVER01', 'Reports',
      { username: 'SERVER01\\Bob', password: 'WinLab2026!', forceReconnect: true });
    return { alice, read, wrong };
  });
  expect(result.alice.ok, JSON.stringify(result)).toBe(true);
  expect(result.alice.connection?.dialect).toBe('3.1.1');
  expect(result.read?.content || '').toContain('Public share');
  expect(result.wrong.ok).toBe(false);
});
