import { expect, test, type Locator, type Page } from '@playwright/test';
import { exposeGuestWs, waitForGuestWs } from './guest-ws';

/* Lab 19/20/22/23/24 regression for the task-quality fixes:
 * Lab 19 T6 alice label edit is really denied (WRITE_OWNER) before the
 * elevated edit sequence; Lab 20 T8 investigation evidence is bound to
 * the fixture accounts, not SamStudent history; Lab 22 T6 export happens
 * while the deny right is still in force; Lab 23 LogonScope rebinds when
 * the original logon's windows are all closed; Lab 24 lifecycle/events
 * need fresh requests, duplicate spawns a real child, trace C is really
 * blocked and close leaves zero open handles. */

const ADMIN_PW = 'Password123!';
let markerSeq = 0;

async function openLab(page: Page, labId: string) {
  page.setDefaultTimeout(15_000);
  await exposeGuestWs(page);
  await page.goto('/?lab=' + labId);
  const login = page.locator('#overlays .overlay.login');
  await expect(login).toBeVisible({ timeout: 60_000 });
  await login.getByPlaceholder('Password', { exact: true }).fill(ADMIN_PW);
  await login.getByTitle('Submit').click();
  await expect(login).toHaveCount(0, { timeout: 30_000 });
  await expect(page.locator('#taskbar')).toBeVisible();
  await expect(page.locator('.task-title')).toBeVisible();
  await waitForGuestWs(page);
}

function term(page: Page): Locator {
  return page.locator('.term-page:visible').last();
}

async function openPowerShell(page: Page) {
  await page.getByRole('button', { name: 'Windows PowerShell' }).click();
  await expect(term(page)).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
  await term(page).evaluate(el => {
    const win = el.closest('.win') as HTMLElement | null;
    if (win) win.dataset.e2e = 'ps';
  });
}

function psTerm(page: Page): Locator {
  return page.locator('.win[data-e2e="ps"] .term-page:visible').last();
}

async function pressEnter(kbd: Locator) {
  await kbd.evaluate(el => {
    (el as HTMLElement).focus();
    el.dispatchEvent(new KeyboardEvent('keydown',
      { key: 'Enter', code: 'Enter', bubbles: true, cancelable: true }));
  });
}

async function run(page: Page, line: string): Promise<string> {
  const marker = 'DONE' + (++markerSeq) + 'X';
  const elev = page.locator('.win[data-e2e="elev"] .term-page:visible').last();
  const t = (await elev.count()) ? elev : psTerm(page);
  const kbd = t.locator('.term-kbd');
  await kbd.fill('cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
  await pressEnter(kbd);
  await expect(t).toContainText(marker, { timeout: 30_000 });
  return t.innerText();
}

function termWindow(page: Page, title: string): Locator {
  return page.locator('.win:visible')
    .filter({ has: page.locator('.win-title', { hasText: title }) }).last();
}

async function elevate(page: Page) {
  const before = await page.locator('.term-page:visible').count();
  const kbd = psTerm(page).locator('.term-kbd');
  await kbd.fill('Start-Process powershell -Verb RunAs');
  await pressEnter(kbd);
  const yes = page.getByRole('button', { name: /^(Yes|是)$/ });
  await expect(yes).toBeVisible({ timeout: 30_000 });
  await yes.click();
  await expect.poll(() => page.locator('.term-page:visible').count(),
    { timeout: 30_000 }).toBeGreaterThan(before);
  await expect(term(page)).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
  await termWindow(page, 'Administrator').evaluate(
    el => { (el as HTMLElement).dataset.e2e = 'elev'; });
}

async function runasCmd(page: Page, user: string, title: string): Promise<Locator> {
  const kbd = psTerm(page).locator('.term-kbd');
  await kbd.fill(`runas /user:WS01\\${user} "cmd.exe /d /k title ${title}"`);
  await pressEnter(kbd);
  await expect(psTerm(page)).toContainText('Enter the password for', { timeout: 30_000 });
  await kbd.fill('WinLab2026!');
  await pressEnter(kbd);
  const win = termWindow(page, title);
  await expect(win).toBeVisible({ timeout: 30_000 });
  await win.evaluate((el, m) => { (el as HTMLElement).dataset.e2e = m; }, 'runas-' + title);
  return page.locator(`.win[data-e2e="runas-${title}"]`);
}

async function runCmdIn(win: Locator, line: string): Promise<string> {
  const marker = 'DONE' + (++markerSeq) + 'X';
  const kbd = win.locator('.term-kbd').last();
  await kbd.fill('cls & ' + line + ' & echo ' + marker);
  await pressEnter(kbd);
  await expect(win).toContainText(marker, { timeout: 30_000 });
  return win.innerText();
}

async function checkPass(page: Page, next: string | RegExp) {
  await page.locator('.primary-btn').click();
  const fb = page.locator('.check-feedback');
  for (let i = 0; i < 20; i++) {
    await page.waitForTimeout(500);
    if (await fb.count()) throw new Error('CHECK FEEDBACK: ' + await fb.innerText());
    if (next !== 'complete'
      && (await page.locator('.task-title').innerText()).match(next as RegExp)) return;
    if (next === 'complete' && await page.locator('.complete').count()) return;
    if (await page.getByText(/Task verified|任务已验证/).count()) {
      if (next === 'complete') return;
      break;
    }
  }
  if (next === 'complete') {
    await expect(page.locator('.complete, .task-list').first()
      .or(page.getByText(/Task verified|任务已验证/)))
      .toBeVisible({ timeout: 30_000 });
  } else {
    await expect(page.locator('.task-title')).toContainText(next, { timeout: 30_000 });
  }
}

async function checkFail(page: Page) {
  await page.locator('.primary-btn').click();
  await expect(page.locator('.check-feedback')).toBeVisible({ timeout: 30_000 });
}

async function goToTask(page: Page, index: number) {
  await page.locator('.all-tasks-link').click();
  await page.locator('.task-row').nth(index).click();
  await expect(page.locator('.task-title')).toBeVisible();
}

test.describe.configure({ mode: 'serial' });

test('Lab 19 T6: alice label edit denied (WRITE_OWNER), elevated sequence', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-mic');
  await openPowerShell(page);
  const alice = await runasCmd(page, 'alice', 'MicAlice');
  const denied = await runCmdIn(alice,
    "icacls C:\\WinLab-MIC\\medium.txt /setintegritylevel L");
  expect(denied.toLowerCase()).toContain('denied');
  await goToTask(page, 5);
  await checkFail(page); // denial alone is not the sequence
  await elevate(page);
  await run(page, "icacls.exe 'C:\\WinLab-MIC\\medium.txt' /setintegritylevel L");
  await run(page, 'mic-probe');
  await page.getByRole('button', { name: 'Run alice Low probe' }).click();
  await page.waitForTimeout(1500);
  await run(page, "icacls.exe 'C:\\WinLab-MIC\\medium.txt' /setintegritylevel M");
  await page.getByRole('button', { name: 'Run alice Low probe' }).click();
  await page.waitForTimeout(1500);
  await checkPass(page, /Task 7/);
});

test('Lab 20 T8: investigation evidence bound to fixture accounts', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-sam');
  await openPowerShell(page);
  await goToTask(page, 7);
  await run(page, 'Get-LocalUser -Name SamStudent');
  await checkFail(page); // SamStudent history must not satisfy T8
  await run(page, 'Get-LocalUser | Select-Object Name,SID,Enabled,PasswordLastSet');
  await run(page, "Get-LocalGroupMember -SID 'S-1-5-32-544'");
  await run(page, 'net user OldMaint');
  await run(page, 'net user HelpDesk');
  await checkPass(page, /Task 9/);
});

test('Lab 22 T6: export while deny in force, then remove and re-run', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-logon-types');
  await openPowerShell(page);
  await elevate(page);
  await run(page, "Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'BatchReport'");
  await page.waitForTimeout(1500);
  const sid = await page.evaluate(() => {
    const WS = (window as any).WS;
    const user = WS.sam.user('batchstudent');
    WS.sec.updateUserRights({ SeDenyBatchLogonRight: [user.sid] });
    return user.sid as string;
  });
  expect(sid).toMatch(/^S-1-5-21-/);
  await run(page, "Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'BatchReport'");
  await page.waitForTimeout(1500);
  await run(page, 'secpol.msc');
  await page.waitForTimeout(1500);
  await run(page, 'secedit /export /cfg C:\\WinLab\\rights.inf /areas USER_RIGHTS');
  const exported = await run(page,
    "Select-String -Path C:\\WinLab\\rights.inf -Pattern 'SeDenyBatchLogonRight'");
  expect(exported).toContain('SeDenyBatchLogonRight = *' + sid);
  await page.evaluate(() => {
    (window as any).WS.sec.updateUserRights({ SeDenyBatchLogonRight: [] });
  });
  await run(page, "Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'BatchReport'");
  await page.waitForTimeout(1500);
  await goToTask(page, 5);
  await checkPass(page, /Task 7/);
});

test('Lab 23 T3: LogonScope rebinds after original windows all close', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-logon-session');
  await openPowerShell(page);
  const original = await runasCmd(page, 'alice', 'SessionAlice');
  await runCmdIn(original, 'whoami /user & whoami /logonid');
  let out = await runCmdIn(original, 'type C:\\WinLab-Session\\LogonScope.txt');
  expect(out.toLowerCase()).not.toContain('denied');
  // Close the only window of the original logon: recovery path.
  await original.locator('button.close').first().click();
  await expect(original).toHaveCount(0, { timeout: 30_000 });
  await page.waitForTimeout(1000);
  const rebound = await runasCmd(page, 'alice', 'SessionAlice2');
  await runCmdIn(rebound, 'whoami /user & whoami /logonid & whoami /groups');
  out = await runCmdIn(rebound, 'type C:\\WinLab-Session\\UserScope.txt');
  expect(out.toLowerCase()).not.toContain('denied');
  out = await runCmdIn(rebound, 'type C:\\WinLab-Session\\LogonScope.txt');
  expect(out.toLowerCase()).not.toContain('denied');
  const independent = await runasCmd(page, 'alice', 'SessionAliceIndependent');
  await runCmdIn(independent, 'whoami /user & whoami /logonid');
  out = await runCmdIn(independent, 'type C:\\WinLab-Session\\UserScope.txt');
  expect(out.toLowerCase()).not.toContain('denied');
  out = await runCmdIn(independent, 'type C:\\WinLab-Session\\LogonScope.txt');
  expect(out.toLowerCase()).toContain('denied');
  await goToTask(page, 2);
  await checkPass(page, /Task 4/);
});

test('Lab 24: fresh lifecycle/events, real duplicate child, trace C, close', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-impersonation');
  await openPowerShell(page);
  await run(page, "icacls 'C:\\WinLab-Impersonation\\report.txt'");
  const alice = await runasCmd(page, 'alice', 'ImpAlice');
  await runCmdIn(alice, 'whoami /user');
  await runCmdIn(alice, 'type C:\\WinLab-Impersonation\\report.txt');
  const bob = await runasCmd(page, 'bob', 'ImpBob');
  await runCmdIn(bob, 'whoami /user');
  const bobOut = await runCmdIn(bob, 'type C:\\WinLab-Impersonation\\report.txt');
  expect(bobOut.toLowerCase()).toContain('denied');
  await run(page, 'impersonation-inspector');
  const click = async (name: string) => {
    // DOM click: the inspector window may sit under terminal windows.
    await page.getByRole('button', { name, exact: true })
      .evaluate(el => (el as HTMLElement).click());
    await page.waitForTimeout(1200);
  };
  await click('Service identity: alice');
  await click('Service identity: bob');
  await click('Client identity: alice');
  await click('Client identity: bob');
  await goToTask(page, 0);
  await checkPass(page, /Task 2/);
  // T3 must not pass on Task 1 requests alone.
  await goToTask(page, 2);
  await checkFail(page);
  await click('Unauthenticated username: alice');
  await click('Client identity: alice');
  await click('Client identity: bob');
  await checkPass(page, /Task 4/);
  // T6 duplicate spawns a real child under the service primary token.
  await click('Duplicate token');
  await goToTask(page, 5);
  await checkPass(page, /Task 7/);
  // T7 fresh requests after the duplicate observer + structured events.
  await click('Client identity: alice');
  await click('Client identity: bob');
  await elevate(page);
  await run(page,
    "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4656,4663}");
  await goToTask(page, 6);
  await checkPass(page, /Task 8/);
  // T8 trace C really blocked; T9 close leaves no open handles.
  await click('Investigate A/B/C + handle');
  await goToTask(page, 7);
  await checkPass(page, /Task 9/);
  await click('Close requests');
  await goToTask(page, 8);
  await checkPass(page, 'complete');
});
