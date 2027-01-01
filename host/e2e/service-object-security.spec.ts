import { expect, test, type Locator, type Page } from '@playwright/test';
import { exposeGuestWs, waitForGuestWs } from './guest-ws';

/* Service-object security descriptor end to end (Lab 07 machine):
 * sc.exe sdshow renders the host SCM descriptor as SDDL, sdset really
 * rewrites it (standard user denied, administrator round-trips),
 * named query/qc check SERVICE_QUERY_STATUS/CONFIG, PowerShell and
 * the services.msc Security view read the same descriptor, and the
 * change survives a page reload (IndexedDB persistence). */

const ADMIN_PW = 'Password123!';
let markerSeq = 0;

const DEFAULT_SDDL = 'O:BAG:BAD:'
  + '(A;;CCLCSWRPWPDTLOCRRC;;;SY)'
  + '(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)'
  + '(A;;CCLCSWLOCRRC;;;BU)'
  + '(A;;CCLCSWLOCRRC;;;AU)';
const CUSTOM_SDDL = 'O:BAG:BAD:'
  + '(A;;CCLCSWRPWPDTLOCRRC;;;SY)'
  + '(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)'
  + '(A;;CCLCSWLOCRRC;;;BU)';
const NO_USER_SDDL = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)'
  + '(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)';

async function login(page: Page) {
  const loginBox = page.locator('#overlays .overlay.login');
  await expect(loginBox).toBeVisible({ timeout: 60_000 });
  await loginBox.getByPlaceholder('Password', { exact: true }).fill(ADMIN_PW);
  await loginBox.getByTitle('Submit').click();
  await expect(loginBox).toHaveCount(0, { timeout: 30_000 });
  await expect(page.locator('#taskbar')).toBeVisible();
}

function term(page: Page): Locator {
  return page.locator('.term-page:visible').last();
}

async function openPowerShell(page: Page) {
  await page.getByRole('button', { name: 'Windows PowerShell' }).click();
  await expect(term(page)).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
}

async function run(page: Page, line: string): Promise<string> {
  const marker = 'DONE' + (++markerSeq) + 'X';
  const elev = page.locator('.win[data-e2e="elev"] .term-page:visible').last();
  const t = (await elev.count()) ? elev : term(page);
  const kbd = t.locator('.term-kbd');
  await kbd.fill('cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
  await kbd.press('Enter');
  await expect(t).toContainText(marker, { timeout: 30_000 });
  return t.innerText();
}

async function elevate(page: Page) {
  const before = await page.locator('.term-page:visible').count();
  const kbd = term(page).locator('.term-kbd');
  await kbd.fill('Start-Process powershell -Verb RunAs');
  await kbd.press('Enter');
  const yes = page.getByRole('button', { name: /^(Yes|是)$/ });
  await expect(yes).toBeVisible({ timeout: 30_000 });
  await yes.click();
  await expect.poll(() => page.locator('.term-page:visible').count(),
    { timeout: 30_000 }).toBeGreaterThan(before);
  await expect(term(page)).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
  await page.locator('.win:visible')
    .filter({ has: page.locator('.win-title', { hasText: 'Administrator' }) }).last()
    .evaluate(el => { (el as HTMLElement).dataset.e2e = 'elev'; });
}

async function runasCmd(page: Page, user: string, title: string): Promise<Locator> {
  const kbd = term(page).locator('.term-kbd');
  await kbd.fill(`runas /user:WS01\\${user} "cmd.exe /d /k title ${title}"`);
  await kbd.press('Enter');
  await expect(term(page)).toContainText('Enter the password for', { timeout: 30_000 });
  await kbd.fill('WinLab2026!');
  await kbd.press('Enter');
  const win = page.locator('.win:visible')
    .filter({ has: page.locator('.win-title', { hasText: title }) }).last();
  await expect(win).toBeVisible({ timeout: 30_000 });
  await win.evaluate((el, m) => { (el as HTMLElement).dataset.e2e = m; }, 'runas-' + title);
  return page.locator(`.win[data-e2e="runas-${title}"]`);
}

async function runCmdIn(win: Locator, line: string): Promise<string> {
  const marker = 'DONE' + (++markerSeq) + 'X';
  const kbd = win.locator('.term-kbd').last();
  await kbd.fill('cls & ' + line + ' & echo ' + marker);
  await kbd.press('Enter');
  await expect(win).toContainText(marker, { timeout: 30_000 });
  return win.innerText();
}

const sdshowSddl = (page: Page) => page.evaluate(
  () => (window as any).WS.svc.sdshow('WinLabDemo').sddl as string);

test('service object DACL: sdshow/sdset, query checks, GUI/PS consistency, persistence', async ({ page }) => {
  test.setTimeout(600_000);
  page.setDefaultTimeout(15_000);
  await exposeGuestWs(page);
  await page.goto('/?lab=windows-services');
  await login(page);
  await waitForGuestWs(page);
  await openPowerShell(page);
  await elevate(page);

  // sdshow: SUCCESS header + SDDL generated from the descriptor.
  let out = await run(page, 'sc.exe sdshow WinLabDemo');
  expect(out).toContain('[SC] QueryServiceObjectSecurity SUCCESS');
  expect(out).toContain('O:BAG:BAD:(A;;CCLCSWRPWPDTLOCRRC;;;SY)');
  expect(out).toContain('CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA');
  expect(await sdshowSddl(page)).toBe(DEFAULT_SDDL);

  // Standard user: query allowed, sdset denied with a real error,
  // descriptor unchanged afterwards.
  const alice = await runasCmd(page, 'alice', 'SvcSecAlice');
  out = await runCmdIn(alice, 'sc.exe query WinLabDemo');
  expect(out).toContain('SERVICE_NAME: WinLabDemo');
  out = await runCmdIn(alice, 'sc.exe sdset WinLabDemo D:(A;;GA;;;BU)');
  expect(out).toContain('[SC] SetServiceObjectSecurity FAILED 5');
  expect(out).toContain('Access is denied');
  expect(await sdshowSddl(page)).toBe(DEFAULT_SDDL);

  // Administrator removes BU/AU: alice's named query and qc are now
  // denied (SERVICE_QUERY_STATUS / SERVICE_QUERY_CONFIG), not shown.
  out = await run(page, `sc.exe sdset WinLabDemo '${NO_USER_SDDL}'`);
  expect(out).toContain('[SC] SetServiceObjectSecurity SUCCESS');
  out = await runCmdIn(alice, 'sc.exe query WinLabDemo');
  expect(out).toContain('FAILED 5');
  out = await runCmdIn(alice, 'sc.exe qc WinLabDemo');
  expect(out).toContain('FAILED 5');
  out = await runCmdIn(alice, 'sc.exe sdshow WinLabDemo');
  expect(out).toContain('QueryServiceObjectSecurity FAILED 5');

  // Administrator sets the custom descriptor: sdshow round-trips it,
  // PowerShell reads the same SDDL, and the services.msc Security
  // view shows the same owner/ACEs.
  out = await run(page, `sc.exe sdset WinLabDemo '${CUSTOM_SDDL}'`);
  expect(out).toContain('[SC] SetServiceObjectSecurity SUCCESS');
  expect(await sdshowSddl(page)).toBe(CUSTOM_SDDL);
  out = await run(page, '(Get-Service WinLabDemo).SecurityDescriptor');
  expect(out).toContain('O:BAG:BAD:(A;;CCLCSWRPWPDTLOCRRC;;;SY)');
  expect(out).toContain('CCLCSWLOCRRC;;;BU');
  expect(out).not.toContain(';;;AU');
  await page.evaluate(() => { (window as any).WS.services.properties('WinLabDemo'); });
  const sheet = page.locator('.psheet:visible').last();
  await expect(sheet).toBeVisible({ timeout: 30_000 });
  await sheet.locator('.ps-tab', { hasText: 'Security' }).click();
  await expect(sheet).toContainText('BUILTIN\\Administrators (S-1-5-32-544)');
  await expect(sheet).toContainText('SERVICE_QUERY_STATUS');
  await expect(sheet.locator('textarea').last()).toHaveValue(CUSTOM_SDDL);

  // SACL is not modelled: sdset with S: fails explicitly and the
  // descriptor does not move.
  out = await run(page,
    `sc.exe sdset WinLabDemo '${CUSTOM_SDDL}S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)'`);
  expect(out).toContain('[SC] SetServiceObjectSecurity FAILED 87');
  expect(out).toContain('SACL (S:) is not supported');
  expect(await sdshowSddl(page)).toBe(CUSTOM_SDDL);

  // Persistence: reload the page, log back in, descriptor survives.
  await page.waitForTimeout(1_000);
  await page.reload();
  await login(page);
  await waitForGuestWs(page);
  expect(await sdshowSddl(page)).toBe(CUSTOM_SDDL);
  await openPowerShell(page);
  out = await run(page, 'sc.exe sdshow WinLabDemo');
  expect(out).toContain('[SC] QueryServiceObjectSecurity SUCCESS');
  expect(out).toContain('CCLCSWLOCRRC;;;BU');
  expect(out).not.toContain(';;;AU');

  // Restore the default descriptor for a clean lab state.
  await elevate(page);
  out = await run(page, `sc.exe sdset WinLabDemo '${DEFAULT_SDDL}'`);
  expect(out).toContain('[SC] SetServiceObjectSecurity SUCCESS');
  expect(await sdshowSddl(page)).toBe(DEFAULT_SDDL);
});
