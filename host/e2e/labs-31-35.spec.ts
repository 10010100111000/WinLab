import { expect, test, type Page } from '@playwright/test';
import { exposeGuestWs } from './guest-ws';

/* Lab 31-35 (event viewer / audit policy / logon audit / process
 * audit / PowerShell logging) smoke coverage: each lab loads, its
 * first task is reachable, the Cheatsheet tab switches both ways,
 * and the guest fixture evidence the checkers rely on is present
 * (seeded marker, Report-A/B/C 4688s, fixture 4103/4104). Full
 * task walkthroughs are intentionally not duplicated here. */

if (process.env.WINLAB_E2E_URL) test.use({ baseURL: process.env.WINLAB_E2E_URL });

async function openLab(page: Page, labId: string) {
  page.setDefaultTimeout(20_000);
  await exposeGuestWs(page);
  await page.goto('/?lab=' + labId);
  await expect(page.locator('.task-title')).toBeVisible({ timeout: 60_000 });
  await expect(page.locator('.machine-tab').first()).toBeVisible();
  await expect.poll(async () =>
    (await page.locator('#taskbar:visible').count())
    + (await page.locator('input[placeholder="Password"]:visible').count()),
    { timeout: 60_000 }).toBeGreaterThan(0);
  const pw = page.locator('input[placeholder="Password"]:visible').first();
  if (await pw.count()) {
    await pw.fill('Password123!');
    await pw.press('Enter');
  }
  await expect(page.locator('#taskbar:visible').first())
    .toBeVisible({ timeout: 60_000 });
  await expect.poll(
    () => page.evaluate(() => !!(window as any).WS?.plugins),
    { timeout: 60_000 }).toBe(true);
}

async function cheatsheetSwitch(page: Page, firstTask: string) {
  await expect(page.locator('.task-title')).toContainText(firstTask);
  const sheetTab = page.locator('.panel-tabs')
    .getByRole('button', { name: 'Cheatsheet' });
  await expect(sheetTab).toBeVisible();
  await sheetTab.click();
  const sheet = page.locator('.cheatsheet-body');
  await expect(sheet).toBeVisible();
  await expect.poll(async () => (await sheet.innerText()).trim().length)
    .toBeGreaterThan(20);
  await page.locator('.panel-tab').first().click();
  await expect(page.locator('.cheatsheet-body')).toHaveCount(0);
  await expect(page.locator('.task-title')).toContainText(firstTask);
}

const LABS: Array<[string, string]> = [
  ['windows-event-viewer', 'Task 1'],
  ['windows-audit-policy', 'Task 1'],
  ['windows-logon-audit', 'Task 1'],
  ['windows-process-audit', 'Task 1'],
  ['windows-powershell-logging', 'Task 1']
];

for (const [labId, firstTask] of LABS) {
  test(`${labId} loads, first task reachable, cheatsheet switches`,
    async ({ page }) => {
      await openLab(page, labId);
      await cheatsheetSwitch(page, firstTask);
    });
}

test('lab31 seeded history exists', async ({ page }) => {
  await openLab(page, 'windows-event-viewer');
  await expect.poll(() => page.evaluate(() => {
    const WS = (window as any).WS;
    return (WS.evt.list('Application') || [])
      .some((e: any) => e.source === 'WinLab-L31' && e.id === 100);
  }), { timeout: 30_000 }).toBe(true);
});

test('lab32 audit files exist', async ({ page }) => {
  await openLab(page, 'windows-audit-policy');
  await expect.poll(() => page.evaluate(() => {
    const WS = (window as any).WS;
    try {
      return WS.fs.exists('C:\\WinLab\\Audit\\report.txt')
        && WS.fs.exists('C:\\WinLab\\Audit\\investigation.txt');
    } catch { return false; }
  }), { timeout: 30_000 }).toBe(true);
});

test('lab34 fixture Report-A/B/C 4688 evidence is present', async ({ page }) => {
  await openLab(page, 'windows-process-audit');
  await expect.poll(() => page.evaluate(() => {
    const WS = (window as any).WS;
    const created = (WS.evt.list('Security') || []).filter((e: any) => e.id === 4688);
    const has = (marker: string) => created.some((e: any) =>
      (e.data?.CommandLine || '').includes(marker));
    const reportC = created.some((e: any) => !e.data?.CommandLine
      && /cmd\.exe$/i.test(e.data?.NewProcessName || ''));
    return has('Report-A') && has('Report-B') && reportC
      && WS.fs.exists('C:\\WinLab\\L34');
  }), { timeout: 30_000 }).toBe(true);
});

test('lab35 fixture files and 4103/4104 evidence are present', async ({ page }) => {
  await openLab(page, 'windows-powershell-logging');
  await expect.poll(() => page.evaluate(() => {
    const WS = (window as any).WS;
    const oper = WS.evt.list('Microsoft-Windows-PowerShell/Operational') || [];
    const has4104 = oper.some((e: any) => e.id === 4104
      && /report\.ps1$/i.test(e.data?.Path || ''));
    const has4103 = oper.some((e: any) => e.id === 4103
      && (e.data?.Payload || '').includes('WinLab-L35-A'));
    const noC = !oper.some((e: any) => e.id === 4104
      && (/report-c\.ps1$/i.test(e.data?.Path || '')
        || (e.data?.ScriptBlockText || '').includes('WinLab-L35-C')));
    return has4104 && has4103 && noC
      && WS.fs.exists('C:\\WinLab\\L35\\long-report.ps1')
      && WS.fs.exists('C:\\WinLab\\L35\\report.ps1')
      && WS.fs.exists('C:\\WinLab\\L35\\report-c.ps1');
  }), { timeout: 30_000 }).toBe(true);
});
