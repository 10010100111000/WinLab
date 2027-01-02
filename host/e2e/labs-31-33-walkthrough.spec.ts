import { expect, test, type Locator, type Page } from '@playwright/test';

/* Lab 31/32/33 full task-by-task click walkthroughs. Every checkpoint
 * is satisfied by the operations the preset body / lesson prescribes:
 * Event Viewer GUI clicks, PowerShell/CMD on the named machine,
 * runas identities, secpol, Explorer security dialogs, SMB net use
 * and mstsc across the real machines. Command assertions check the
 * output fields the lesson tells the student to read (LogName /
 * RecordCount / IsEnabled, ProviderName vs RecordId, SubStatus,
 * LogonType, IpAddress, 4776 Status, ...), not just exit success. */

const ADMIN_PW = 'Password123!';
const USER_PW = 'WinLab2026!';
if (process.env.WINLAB_E2E_URL) test.use({ baseURL: process.env.WINLAB_E2E_URL });
let markerSeq = 0;

async function loginIfNeeded(page: Page) {
  const pw = page.locator('input[placeholder="Password"]:visible').first();
  if (await pw.count()) {
    await pw.fill(ADMIN_PW);
    await pw.press('Enter');
    await page.waitForTimeout(1500);
  }
}

async function openLab(page: Page, labId: string, machines: string[]) {
  page.setDefaultTimeout(20_000);
  await page.goto('/?lab=' + labId);
  await expect(page.locator('.task-title')).toBeVisible({ timeout: 60_000 });
  await expect(page.locator('.task-title')).toContainText('Task 1');
  const tabs = page.locator('.machine-tab');
  await expect(tabs).toHaveCount(machines.length, { timeout: 60_000 });
  for (const name of machines)
    await expect(tabs.filter({ hasText: name })).toHaveCount(1);
  await expect.poll(async () =>
    (await page.locator('#taskbar:visible').count())
    + (await page.locator('input[placeholder="Password"]:visible').count()),
    { timeout: 60_000 }).toBeGreaterThan(0);
  await loginIfNeeded(page);
  await expect(page.locator('#taskbar:visible').first())
    .toBeVisible({ timeout: 60_000 });
}

async function switchMachine(page: Page, name: string) {
  await page.locator('.machine-tab', { hasText: name }).first().click();
  await page.waitForTimeout(1500);
  await loginIfNeeded(page);
  await expect(page.locator('#taskbar:visible').first())
    .toBeVisible({ timeout: 60_000 });
}

function term(page: Page): Locator {
  return page.locator('.term-page:visible').last();
}

async function markTerm(page: Page, key: string): Promise<Locator> {
  await term(page).evaluate((el, k) => {
    const win = el.closest('.win') as HTMLElement | null;
    if (win) win.dataset.e2e = k;
  }, key);
  return page.locator(`.win[data-e2e="${key}"]`);
}

async function revealTaskbar(page: Page) {
  const screen = await page.locator('#screen:visible').first().boundingBox()
    .catch(() => null);
  if (screen) {
    await page.mouse.move(screen.x + screen.width / 2, screen.y + screen.height - 2);
    await page.waitForTimeout(400);
  }
}

async function openPowerShell(page: Page, key: string): Promise<Locator> {
  const existing = page.locator(`.win[data-e2e="${key}"]:visible`);
  if (await existing.count()) return existing;
  await revealTaskbar(page);
  await page.getByRole('button', { name: 'Windows PowerShell' }).last().click();
  await expect(term(page)).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
  return markTerm(page, key);
}

async function typeLine(win: Locator, line: string) {
  const kbd = win.locator('.term-kbd').last();
  await kbd.fill(line);
  await kbd.press('Enter');
}

/** PowerShell line in a marked window; unique completion marker. */
async function runPs(win: Locator, line: string): Promise<string> {
  const marker = 'DONE' + (++markerSeq) + 'X';
  await typeLine(win,
    'cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
  await expect(win).toContainText(marker, { timeout: 45_000 });
  return win.innerText();
}

/** CMD line in a marked window (caret-split marker cannot self-match). */
async function runCmd(win: Locator, line: string): Promise<string> {
  const marker = 'DONE' + (++markerSeq) + 'X';
  await typeLine(win, 'set WINLAB_MARK=' + marker);
  await win.page().waitForTimeout(300);
  await typeLine(win, 'cls & ' + line + ' & echo %WINLAB_MARK%');
  await expect(win).toContainText(marker, { timeout: 45_000 });
  return win.innerText();
}

async function elevate(page: Page, from: Locator, key: string): Promise<Locator> {
  const existing = page.locator(`.win[data-e2e="${key}"]:visible`);
  if (await existing.count()) return existing;
  const before = await page.locator('.term-page:visible').count();
  await typeLine(from, 'Start-Process powershell -Verb RunAs');
  const yes = page.getByRole('button', { name: /^(Yes|是)$/ }).last();
  await expect(yes).toBeVisible({ timeout: 30_000 });
  await yes.click();
  await expect.poll(() => page.locator('.term-page:visible').count(),
    { timeout: 30_000 }).toBeGreaterThan(before);
  await expect(term(page)).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
  const win = await markTerm(page, key);
  const out = await runPs(win, 'whoami /groups | Select-String S-1-16-12288');
  expect(out).toContain('S-1-16-12288');
  return win;
}

/** runas from a terminal; returns the new window (correct password). */
async function runas(page: Page, from: Locator, user: string, program: string,
  key: string, opts: { netonly?: boolean; password?: string } = {}): Promise<Locator> {
  const before = await page.locator('.term-page:visible').count();
  await typeLine(from,
    `runas ${opts.netonly ? '/netonly ' : ''}/user:${user} ${program}`);
  await expect(from).toContainText('Enter the password for', { timeout: 30_000 });
  const kbd = from.locator('.term-kbd').last();
  await kbd.fill(opts.password ?? USER_PW);
  await kbd.press('Enter');
  await expect.poll(() => page.locator('.term-page:visible').count(),
    { timeout: 30_000 }).toBeGreaterThan(before);
  await page.waitForTimeout(800);
  return markTerm(page, key);
}

/** runas expected to fail authentication; returns caller window text. */
async function runasFail(from: Locator, user: string, program: string,
  password: string): Promise<string> {
  await typeLine(from, `runas /user:${user} ${program}`);
  await expect(from).toContainText('Enter the password for', { timeout: 30_000 });
  const kbd = from.locator('.term-kbd').last();
  await kbd.fill(password);
  await kbd.press('Enter');
  await expect(from).toContainText(/1326|1331|logon failure|Logon failure|account.*disabled/i,
    { timeout: 30_000 });
  return from.innerText();
}

async function closeTerm(win: Locator) {
  await typeLine(win, 'exit');
  await expect(win).toHaveCount(0, { timeout: 30_000 }).catch(() => undefined);
}

async function checkPass(page: Page, next: string) {
  await page.locator('.primary-btn').click();
  const fb = page.locator('.check-feedback');
  for (let i = 0; i < 40; i++) {
    await page.waitForTimeout(500);
    if (next === 'complete') {
      if (await page.locator('.complete').count()) return;
    } else if ((await page.locator('.task-title').innerText()).includes(next)) return;
    if (await fb.count()) {
      const text = await fb.innerText();
      if (/还差一点|✗/.test(text) && text.length > 2)
        throw new Error('CHECK FEEDBACK: ' + text);
    }
  }
  throw new Error('check did not advance to ' + next
    + '; title=' + await page.locator('.task-title').innerText()
    + '; feedback=' + (await fb.count() ? await fb.innerText() : '(none)'));
}

async function signOutIn(page: Page, user: string, password: string) {
  await revealTaskbar(page);
  await page.getByTitle('Start', { exact: true }).last().click();
  await page.locator('.start-user:visible').last().click();
  await page.locator('.menu-item:visible')
    .getByText(/^(Sign out|注销)$/).last().click();
  const login = page.locator('#overlays .overlay.login:visible, #overlays .overlay.lock:visible').last();
  await expect(login).toBeVisible({ timeout: 30_000 });
  const other = login.getByText(/Other user|其他用户/);
  if (await other.count() && await other.first().isVisible())
    await other.first().click();
  const userIn = login.locator('input:not([type="password"])').first();
  if (await userIn.count() && await userIn.isVisible()) await userIn.fill(user);
  await login.getByPlaceholder('Password', { exact: true }).fill(password);
  await login.getByTitle('Submit').click();
  await expect(page.locator('#taskbar:visible').first())
    .toBeVisible({ timeout: 60_000 });
  await page.waitForTimeout(1000);
}

/* ---------------- Event Viewer GUI helpers ---------------- */

async function eventViewer(page: Page): Promise<Locator> {
  const ev = page.locator('.win:visible')
    .filter({ has: page.locator('.mmc-tree') })
    .filter({ hasText: /Event Viewer/ }).last();
  await expect(ev).toBeVisible({ timeout: 30_000 });
  await ev.evaluate(el => el.dispatchEvent(
    new PointerEvent('pointerdown', { bubbles: true, button: 0 })))
    .catch(() => undefined);
  await page.waitForTimeout(300);
  return ev;
}

async function evSelect(ev: Locator, nodeId: string) {
  await ev.evaluate(el => el.dispatchEvent(
    new PointerEvent('pointerdown', { bubbles: true, button: 0 })))
    .catch(() => undefined);
  const row = ev.locator(`.tv-row[data-id="${nodeId}"]`);
  await expect(row).toBeVisible({ timeout: 30_000 });
  await row.click();
  await ev.page().waitForTimeout(600);
}

async function evExpand(ev: Locator, nodeId: string) {
  await ev.evaluate(el => el.dispatchEvent(
    new PointerEvent('pointerdown', { bubbles: true, button: 0 })))
    .catch(() => undefined);
  const row = ev.locator(`.tv-row[data-id="${nodeId}"]`);
  await expect(row).toBeVisible({ timeout: 30_000 });
  await row.locator('.tv-exp').click();
  await ev.page().waitForTimeout(400);
}

/* ================================================================ Lab 31 */

test('Lab 31 Event Viewer walkthrough (SERVER01 only)', async ({ page }) => {
  test.setTimeout(900_000);
  await openLab(page, 'windows-event-viewer', ['SERVER01']);
  const ps = await openPowerShell(page, 'l31-ps');
  let out = await runPs(ps, 'hostname; whoami; ipconfig | Select-String IPv4');
  expect(out).toContain('SERVER01');
  expect(out).toMatch(/server01\\labadmin/i);
  expect(out).toContain('192.168.50.10');

  // T1 open Event Viewer, walk Windows Logs + PowerShell channel, ListLog
  await runPs(ps, 'eventvwr.msc');
  const ev = await eventViewer(page);
  await evExpand(ev, 'ev-wl');
  for (const log of ['Application', 'System', 'Security']) {
    await evSelect(ev, 'ev-log:' + log);
    await expect(ev.locator('.ev-hname')).toContainText(log);
    await expect(ev.locator('.ev-hcount')).toContainText(/Number of events: [\d,]+/);
  }
  await evExpand(ev, 'ev-asl');
  await evExpand(ev, 'ev-ms');
  await evExpand(ev, 'ev-ms:Windows');
  await expect(ev.locator('.tv-row', { hasText: 'PowerShell' }).first())
    .toBeVisible({ timeout: 30_000 });
  out = await runPs(ps, 'Get-WinEvent -ListLog Application,System,Security | Format-Table LogName,RecordCount,IsEnabled -AutoSize | Out-String -Width 200');
  for (const log of ['Application', 'System', 'Security']) expect(out).toContain(log);
  expect(out).toContain('RecordCount');
  expect(out).toContain('IsEnabled');
  expect(out).toContain('True');
  out = await runPs(ps, "Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'} -MaxEvents 5 | Select-Object TimeCreated,ProviderName,Id,RecordId");
  expect(out).toContain('Service Control Manager');
  expect(out).toContain('7036');
  await checkPass(page, 'Task 2');

  // T2 dissect one System event: GUI General/Details XML + PS fields/ToXml
  await evSelect(ev, 'ev-log:System');
  const firstRow = ev.locator('.lv-row, .mmc-list tbody tr').first();
  if (await firstRow.count()) await firstRow.click().catch(() => undefined);
  await expect(ev.locator('.ev-pv')).toContainText(/Event \d+,/, { timeout: 30_000 });
  await ev.getByText('Details', { exact: true }).last().click();
  await ev.getByText('XML View', { exact: true }).last().click();
  await expect(ev.locator('.ev-pv')).toContainText('<Event', { timeout: 30_000 });
  await expect(ev.locator('.ev-pv')).toContainText('Provider Name=');
  await expect(ev.locator('.ev-pv')).toContainText('EventRecordID');
  await ev.getByText('General', { exact: true }).last().click();
  out = await runPs(ps, '$e = Get-WinEvent -LogName System -MaxEvents 1; $e | Format-List TimeCreated,ProviderName,Id,Version,RecordId,LogName,MachineName,LevelDisplayName,Message; $e.ToXml()');
  for (const f of ['TimeCreated', 'ProviderName', 'Id', 'Version', 'RecordId',
    'LogName', 'MachineName', 'LevelDisplayName', 'Message'])
    expect(out, f).toContain(f);
  expect(out).toContain('SERVER01');
  expect(out).toContain('<Event');
  await checkPass(page, 'Task 3');

  // T3 two markers via elevated eventcreate, GUI filter, query back
  const elev = await elevate(page, ps, 'l31-elev');
  out = await runPs(elev, 'eventcreate /T INFORMATION /ID 100 /L APPLICATION /SO WinLab-L31 /D "WinLab Lab31 marker"');
  expect(out).toMatch(/SUCCESS|successfully/i);
  out = await runPs(elev, 'eventcreate /T INFORMATION /ID 100 /L APPLICATION /SO WinLab-L31 /D "WinLab Lab31 second marker"');
  expect(out).toMatch(/SUCCESS|successfully/i);
  await evSelect(ev, 'ev-log:Application');
  await expect(ev).toContainText('WinLab Lab31 second marker', { timeout: 30_000 });
  await eventViewer(page);
  // Filter Current Log: source WinLab-L31 + ID 100
  await ev.locator('.mmc-actions').getByText(/Filter Current Log/).first().click();
  const filterDlg = page.locator('.dlg-shade:visible, .win:visible')
    .filter({ hasText: 'Filter Current Log' }).last();
  await expect(filterDlg).toBeVisible({ timeout: 30_000 });
  await filterDlg.locator('.frow').filter({ hasText: 'Event sources:' })
    .locator('input').first().fill('WinLab-L31');
  await filterDlg.locator('input[value="<All Event IDs>"], .ev-fpage > input').first().fill('100');
  await filterDlg.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(ev).toContainText('Filtered: Log: Application; Source: WinLab-L31; Event ID: 100', { timeout: 30_000 });
  await expect(ev).toContainText('WinLab Lab31 second marker');
  await expect(ev).not.toContainText('WinLab-Inventory');
  out = await runPs(elev, "Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='WinLab-L31'; Id=100} -MaxEvents 5 | Select-Object TimeCreated,ProviderName,Id,RecordId,Message");
  expect(out).toContain('WinLab Lab31 marker');
  expect(out).toContain('second marker');
  out = await runPs(elev, "Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='WinLab-L31'; Id=100} -MaxEvents 5 | Select-Object RecordId,Message | Out-String -Width 200");
  const recIds = [...out.matchAll(/^\s*(\d+)\s+WinLab Lab31/gm)].map(m => m[1]);
  expect(new Set(recIds).size).toBeGreaterThanOrEqual(2);
  await checkPass(page, 'Task 4');

  // T4 Id-only hits two providers; provider narrows; GUI Error filter
  out = await runPs(ps, "Get-WinEvent -FilterHashtable @{LogName='Application'; Id=100} -MaxEvents 20 | Select-Object TimeCreated,ProviderName,Id,RecordId,Message | Out-String -Width 220");
  expect(out).toContain('WinLab-L31');
  expect(out).toContain('WinLab-Inventory');
  out = await runPs(ps, "Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='WinLab-L31'; Id=100} -MaxEvents 20 | Select-Object ProviderName,Id,RecordId");
  expect(out).toContain('WinLab-L31');
  expect(out).not.toContain('WinLab-Inventory');
  await eventViewer(page);
  // GUI: clear filter, filter Error level, then source
  await ev.locator('.mmc-actions').getByText(/Clear Filter/).first().click()
    .catch(() => undefined);
  await ev.locator('.mmc-actions').getByText(/Filter Current Log/).first().click();
  await expect(filterDlg).toBeVisible({ timeout: 30_000 });
  await filterDlg.locator('label').filter({ hasText: /^Error$/ })
    .locator('input[type="checkbox"]').check();
  await filterDlg.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(ev).toContainText('WinLab-Inventory', { timeout: 30_000 });
  await expect(ev).toContainText('101');
  await checkPass(page, 'Task 5');

  // T5 precise window, Oldest, out-of-window NoMatchingEventsFound
  out = await runPs(ps, "$start = (Get-Date).AddHours(-2); $end = Get-Date; Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='WinLab-L31'; Id=100; StartTime=$start; EndTime=$end} -MaxEvents 20 | Select-Object TimeCreated,RecordId,ProviderName,Message | Out-String -Width 220");
  expect(out).toContain('WinLab Lab31 marker');
  expect(out).toContain('second marker');
  out = await runPs(ps, "Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='WinLab-L31'; Id=100} -Oldest -MaxEvents 1 | Select-Object TimeCreated,RecordId,Message");
  expect(out).toMatch(/RecordId/);
  out = await runPs(ps, "Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='WinLab-L31'; Id=100; StartTime=(Get-Date).AddHours(-6); EndTime=(Get-Date).AddHours(-5)} -MaxEvents 20");
  expect(out).toMatch(/NoMatchingEventsFound|No events were found/i);
  await checkPass(page, 'Task 6');

  // T6 wevtutil in CMD (cheatsheet cmd block), text + xml, unsupported XPath
  await runPs(ps, 'Start-Process cmd');
  await expect(term(page)).toContainText(/[A-Z]:\\[^>]*>/, { timeout: 30_000 });
  const cmd = await markTerm(page, 'l31-cmd');
  out = await runCmd(cmd, 'wevtutil el');
  for (const log of ['Application', 'System', 'Security']) expect(out).toContain(log);
  out = await runCmd(cmd, 'wevtutil gl Application');
  expect(out).toMatch(/name:\s*Application/i);
  expect(out).toMatch(/enabled:\s*true/i);
  expect(out).toMatch(/maxSize:/i);
  out = await runCmd(cmd, `wevtutil qe Application /q:"*[System[Provider[@Name='WinLab-L31'] and EventID=100]]" /rd:true /c:5 /f:text`);
  expect(out).toContain('WinLab-L31');
  expect(out).toMatch(/Event ID:\s*100|EventID:?\s*100/i);
  expect(out).toMatch(/Log Name:\s*Application/);
  expect(out).toMatch(/Source:\s*WinLab-L31/);
  out = await runCmd(cmd, `wevtutil qe Application /q:"*[System[Provider[@Name='WinLab-L31'] and EventID=100]]" /rd:true /c:5 /f:xml`);
  expect(out).toContain('<Event');
  expect(out).toContain('WinLab-L31');
  expect(out).toContain('<EventID');
  expect(out).toMatch(/<EventRecordID>\d+<\/EventRecordID>/);
  out = await runCmd(cmd, `wevtutil qe Application /q:"*[System[EventID=100 or EventID=101]]" /c:5 /f:text`);
  // supported or-expression or an explicit error; never silent empty success
  expect(out.length).toBeGreaterThan(10);
  await checkPass(page, 'Task 7');

  // T7 structured EventData of a real 4624 + FilterXPath LogonType=2
  out = await runPs(elev, "$e = Get-WinEvent -FilterHashtable @{LogName='Security'; ProviderName='Microsoft-Windows-Security-Auditing'; Id=4624} -MaxEvents 1; [xml]$xml = $e.ToXml(); $xml.Event.EventData.Data | ForEach-Object { [pscustomobject]@{Name=$_.GetAttribute('Name'); Value=$_.InnerText} } | Format-Table -AutoSize | Out-String -Width 220");
  for (const f of ['TargetUserName', 'TargetLogonId', 'LogonType', 'SubjectUserName'])
    expect(out, f).toContain(f);
  expect(out).toMatch(/0x[0-9a-fA-F]+/);
  out = await runPs(elev, `Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4624] and EventData[Data[@Name='LogonType']='2']]" -MaxEvents 10 | Select-Object TimeCreated,Id,RecordId,ProviderName`);
  expect(out).toContain('4624');
  expect(out).toContain('Microsoft-Windows-Security-Auditing');
  await checkPass(page, 'Task 8');

  // T8 log properties GUI (observe only), ListLog fields, Get-TimeZone,
  // alice reads Application but is denied Security (both tools)
  await eventViewer(page);
  await ev.locator('.mmc-actions').getByText(/Clear Filter/).first().click()
    .catch(() => undefined);
  await evSelect(ev, 'ev-log:Application');
  await ev.locator(`.tv-row[data-id="ev-log:Application"]`).click({ button: 'right' });
  const ctx = page.locator('.menu.ctx:visible').last();
  await expect(ctx).toBeVisible({ timeout: 30_000 });
  await ctx.getByText(/^Properties$/).click();
  const logProps = page.locator('.dlg-shade:visible, .win:visible')
    .filter({ hasText: /Log Properties/ }).last();
  await expect(logProps).toBeVisible({ timeout: 30_000 });
  await expect(logProps).toContainText(/Maximum log size|Log path/i);
  await logProps.getByRole('button', { name: /^(Cancel|OK)$/ }).last().click();
  out = await runPs(ps, 'Get-WinEvent -ListLog Application,Security | Format-List LogName,LogFilePath,MaximumSizeInBytes,LogMode,RecordCount,IsEnabled');
  for (const f of ['LogName', 'LogFilePath', 'MaximumSizeInBytes', 'LogMode',
    'RecordCount', 'IsEnabled']) expect(out, f).toContain(f);
  expect(out).toMatch(/\.evtx/i);
  out = await runPs(ps, 'Get-TimeZone | Format-List Id,DisplayName,BaseUtcOffset');
  expect(out).toContain('Id');
  expect(out).toContain('BaseUtcOffset');
  const alicePs = await runas(page, ps, 'SERVER01\\alice', 'powershell', 'l31-alice');
  await expect(alicePs).toContainText(/PS [A-Z]:\\Users\\alice>/, { timeout: 30_000 });
  out = await runPs(alicePs, 'whoami; Get-WinEvent -LogName Application -MaxEvents 1 | Select-Object LogName,Id,RecordId');
  expect(out).toMatch(/server01\\alice/i);
  expect(out).toContain('Application');
  out = await runPs(alicePs, 'Get-WinEvent -LogName Security -MaxEvents 1');
  expect(out).toMatch(/denied|UnauthorizedAccess|not authorized/i);
  out = await runPs(alicePs, 'wevtutil qe Security /c:1 /f:text');
  expect(out).toMatch(/denied|Failed to read|access/i);
  await checkPass(page, 'Task 9');

  // T9 custom view GUI, export snapshot, read back, hash, post-export marker
  await eventViewer(page);
  await ev.locator('.mmc-actions').getByText(/Create Custom View/).first().click();
  const createDlg = page.locator('.dlg-shade:visible, .win:visible')
    .filter({ hasText: 'Create Custom View' }).last();
  await expect(createDlg).toBeVisible({ timeout: 30_000 });
  await createDlg.locator('.frow').filter({ hasText: 'Event logs:' })
    .locator('input').first().fill('Application');
  await createDlg.locator('.frow').filter({ hasText: 'Event sources:' })
    .locator('input').first().fill('WinLab-L31');
  await createDlg.locator('input[value="<All Event IDs>"], .ev-fpage > input').first().fill('100');
  await createDlg.getByRole('button', { name: 'OK', exact: true }).click();
  const saveDlg = page.locator('.dlg-shade:visible, .win:visible')
    .filter({ hasText: 'Save Filter to Custom View' }).last();
  await expect(saveDlg).toBeVisible({ timeout: 30_000 });
  await saveDlg.locator('.frow').filter({ hasText: /^Name/ })
    .locator('input').first().fill('WinLab Lab31');
  await saveDlg.getByRole('button', { name: 'OK', exact: true }).click();
  await evSelect(ev, 'ev-cv');
  await expect(ev).toContainText('WinLab Lab31', { timeout: 30_000 });
  out = await runPs(elev, 'New-Item -ItemType Directory -Path C:\\WinLab\\Evidence -Force | Select-Object FullName');
  expect(out).toContain('Evidence');
  out = await runPs(elev, `wevtutil epl Application C:\\WinLab\\Evidence\\Lab31.evtx '/q:*[System[Provider[@Name="WinLab-L31"] and EventID=100]]'; Get-Item C:\\WinLab\\Evidence\\Lab31.evtx | Select-Object Name,Length`);
  expect(out).toContain('Lab31.evtx');
  out = await runPs(elev, 'Get-WinEvent -Path C:\\WinLab\\Evidence\\Lab31.evtx | Select-Object TimeCreated,ProviderName,Id,RecordId');
  expect(out).toContain('WinLab-L31');
  expect(out).toContain('100');
  out = await runPs(elev, 'Get-FileHash C:\\WinLab\\Evidence\\Lab31.evtx -Algorithm SHA256 | Format-List Algorithm,Hash,Path');
  expect(out).toContain('SHA256');
  expect(out).toMatch(/[0-9A-F]{64}/i);
  out = await runPs(elev, 'eventcreate /T INFORMATION /ID 100 /L APPLICATION /SO WinLab-L31 /D "WinLab Lab31 after export marker"');
  expect(out).toMatch(/SUCCESS|successfully/i);
  out = await runPs(elev, "Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='WinLab-L31'; Id=100} -MaxEvents 5 | Select-Object RecordId,Message | Out-String -Width 220");
  expect(out).toContain('after export marker');
  out = await runPs(elev, 'Get-WinEvent -Path C:\\WinLab\\Evidence\\Lab31.evtx | Select-Object RecordId,Message | Out-String -Width 220');
  expect(out).not.toContain('after export marker');
  await checkPass(page, 'Task 10');

  // T10 investigation file bound to the two marker RecordIds + UTC + query
  out = await runPs(elev, "Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='WinLab-L31'; Id=100; StartTime=(Get-Date).AddHours(-2)} -MaxEvents 20 | Select-Object TimeCreated,ProviderName,Id,RecordId,Message | Out-String -Width 240");
  expect(out).toContain('WinLab Lab31 marker');
  expect(out).not.toContain('WinLab-Inventory');
  out = await runPs(elev, "Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='WinLab-L31'; Id=100; StartTime=(Get-Date).AddHours(-2)} -MaxEvents 20 | Select-Object RecordId,Message | Out-String -Width 200");
  const recs = [...out.matchAll(/^\s*(\d+)\s+WinLab Lab31 (?:second )?marker/gm)]
    .map(m => m[1]);
  expect(recs.length).toBeGreaterThanOrEqual(2);
  const [r1, r2] = recs.slice(-2);
  out = await runPs(elev,
    `@('Provider WinLab-L31 Id 100, last 2 hours, via Get-WinEvent -FilterHashtable StartTime window.',`
    + ` 'RecordId ${r1} and RecordId ${r2} are the selected markers (UTC times from TimeCreated).',`
    + ` 'Excluded WinLab-Inventory Id 100 and the 3-hour-old seeded marker.',`
    + ` 'Cannot prove: who intended the marker or that no other Application events occurred.')`
    + ` | Set-Content -LiteralPath C:\\WinLab\\Evidence\\lab31-investigation.txt;`
    + ` Get-Content C:\\WinLab\\Evidence\\lab31-investigation.txt;`
    + ` Get-FileHash C:\\WinLab\\Evidence\\Lab31.evtx -Algorithm SHA256 | Select-Object Algorithm,Hash`);
  expect(out).toContain(r1);
  expect(out).toContain(r2);
  expect(out).toContain('SHA256');
  await checkPass(page, 'complete');
});

/* ================================================================ Lab 32 */

const LOGON_GUID = '{0CCE9215-69AE-11D9-BED3-505054503030}';
const FS_GUID = '{0CCE921D-69AE-11D9-BED3-505054503030}';
const PC_GUID = '{0CCE922F-69AE-11D9-BED3-505054503030}';

async function bringFront(win: Locator) {
  await win.evaluate(el => el.dispatchEvent(
    new PointerEvent('pointerdown', { bubbles: true, button: 0 })))
    .catch(() => undefined);
  await win.page().waitForTimeout(300);
}

/** Explorer -> file Properties -> Security -> Advanced (Auditing tab). */
async function openFileAuditing(page: Page, ps: Locator, dir: string,
  fileBase: string): Promise<{ props: Locator; advanced: Locator }> {
  await runPs(ps, 'explorer');
  const explorer = page.locator('.win:visible').filter({ hasText: 'This PC' }).last();
  await expect(explorer).toBeVisible({ timeout: 30_000 });
  await bringFront(explorer);
  const address = explorer.getByRole('textbox', { name: 'address' });
  await address.fill(dir);
  await address.press('Enter');
  await expect(explorer.getByText(fileBase, { exact: true }).last())
    .toBeVisible({ timeout: 30_000 });
  await explorer.getByText(fileBase, { exact: true }).last().click({ button: 'right' });
  await page.getByText(/^(Properties|属性)$/).last().click();
  const props = page.locator('.dlg:visible, .win:visible')
    .filter({ hasText: /Security|安全/ }).last();
  await expect(props).toBeVisible({ timeout: 30_000 });
  await props.getByText(/^(Security|安全)$/).first().click();
  await expect(props.getByText(/Group or user names|组或用户名/))
    .toBeVisible({ timeout: 30_000 });
  await props.getByRole('button', { name: /^(Advanced|高级)$/ }).click();
  const yes = page.getByRole('button', { name: /^(Yes|是)$/ }).last();
  if (await yes.isVisible({ timeout: 3_000 }).catch(() => false)) await yes.click();
  const advanced = page.locator('.dlg:visible')
    .filter({ hasText: /Advanced Security Settings|高级安全设置/ }).last();
  await expect(advanced).toBeVisible({ timeout: 30_000 });
  await advanced.getByText(/^(Auditing|审核)$/).first().click();
  const yes2 = page.getByRole('button', { name: /^(Yes|是)$/ }).last();
  if (await yes2.isVisible({ timeout: 3_000 }).catch(() => false)) await yes2.click();
  return { props, advanced };
}

async function addAuditAce(page: Page, ps: Locator, dir: string, fileBase: string) {
  const { props, advanced } = await openFileAuditing(page, ps, dir, fileBase);
  await advanced.getByRole('button', { name: /^(Add|添加)$/ }).click();
  const entry = page.locator('.dlg:visible').filter({ hasText: /Auditing Entry/ }).last();
  await expect(entry).toBeVisible({ timeout: 30_000 });
  await entry.getByText(/Select a principal/).click();
  const picker = page.locator('.dlg:visible')
    .filter({ hasText: /Select Users or Groups/ }).last();
  await expect(picker).toBeVisible({ timeout: 30_000 });
  await picker.locator('input[type="text"], input:not([type])').last().fill('alice');
  await picker.getByRole('button', { name: /^(OK|确定)$/ }).click();
  await expect(entry).toContainText(/alice/i, { timeout: 30_000 });
  await entry.locator('select').first().selectOption({ label: 'All' });
  await entry.getByText(/Show advanced permissions/).click();
  for (const label of ['List folder / read data', 'Create files / write data']) {
    const box = entry.locator('label').filter({ hasText: label })
      .locator('input[type="checkbox"]');
    if (!(await box.isChecked())) await box.check();
  }
  await entry.getByRole('button', { name: /^(OK|确定)$/ }).click();
  await expect(advanced).toContainText(/alice/i, { timeout: 30_000 });
  await advanced.getByRole('button', { name: /^(OK|确定)$/ }).click();
  await expect(advanced).toHaveCount(0, { timeout: 30_000 });
  await props.getByRole('button', { name: /^(OK|确定|Cancel|取消)$/ }).last()
    .evaluate(el => (el as HTMLElement).click());
}

async function removeAuditAce(page: Page, ps: Locator, dir: string, fileBase: string) {
  const { props, advanced } = await openFileAuditing(page, ps, dir, fileBase);
  await advanced.locator('tr').filter({ hasText: /alice/i }).first().click();
  await advanced.getByRole('button', { name: /^(Remove|删除)$/ }).click();
  await advanced.getByRole('button', { name: /^(OK|确定)$/ }).click();
  await expect(advanced).toHaveCount(0, { timeout: 30_000 });
  await props.getByRole('button', { name: /^(OK|确定|Cancel|取消)$/ }).last()
    .evaluate(el => (el as HTMLElement).click());
}

test('Lab 32 Audit Policy walkthrough (SERVER01 tasks, WS01 client present)', async ({ page }) => {
  test.setTimeout(900_000);
  await openLab(page, 'windows-audit-policy', ['SERVER01', 'WS01']);
  // Topology: WS01 is the second machine; every task runs on SERVER01.
  await switchMachine(page, 'WS01');
  const wsPs = await openPowerShell(page, 'l32-ws-ps');
  let out = await runPs(wsPs, 'hostname; ipconfig | Select-String IPv4');
  expect(out).toContain('WS01');
  expect(out).toContain('192.168.50.20');
  await switchMachine(page, 'SERVER01');
  const ps = await openPowerShell(page, 'l32-ps');
  out = await runPs(ps, 'hostname; whoami; ipconfig | Select-String IPv4');
  expect(out).toContain('SERVER01');
  expect(out).toContain('192.168.50.10');
  const elev = await elevate(page, ps, 'l32-elev');
  await runPs(elev, 'Start-Process cmd -Verb RunAs').catch(() => '');
  const yesCmd = page.getByRole('button', { name: /^(Yes|是)$/ }).last();
  if (await yesCmd.isVisible({ timeout: 5_000 }).catch(() => false)) {
    await yesCmd.click();
    await page.waitForTimeout(1000);
  }
  const elevCmd = await markTerm(page, 'l32-elev-cmd');
  out = await runCmd(elevCmd, 'whoami');
  expect(out).toMatch(/server01\\labadmin/i);

  // T1 alice reads report.txt before any policy change: no 4656/4663
  const alicePs = await runas(page, ps, 'SERVER01\\alice', 'powershell', 'l32-alice');
  await expect(alicePs).toContainText(/PS [A-Z]:\\Users\\alice>/, { timeout: 30_000 });
  out = await runPs(alicePs, 'whoami; Get-Content C:\\WinLab\\Audit\\report.txt');
  expect(out).toMatch(/server01\\alice/i);
  expect(out.length).toBeGreaterThan(20);
  out = await runPs(elev, 'Get-WinEvent -ListLog Security | Format-List LogName,IsEnabled,RecordCount,MaximumSizeInBytes,LogMode');
  for (const f of ['LogName', 'IsEnabled', 'RecordCount', 'MaximumSizeInBytes', 'LogMode'])
    expect(out, f).toContain(f);
  expect(out).toContain('Security');
  expect(out).toContain('True');
  out = await runPs(elev, "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4656,4663; StartTime=(Get-Date).AddMinutes(-10)}");
  expect(out).toMatch(/NoMatchingEventsFound|No events were found/i);
  await checkPass(page, 'Task 2');

  // T2 secpol GUI trees + auditpol category/list with GUIDs (elevated CMD)
  await runPs(ps, 'secpol.msc');
  const secpol = page.locator('.win:visible')
    .filter({ hasText: /Local Security Policy|Local Group Policy/ }).last();
  await expect(secpol).toBeVisible({ timeout: 30_000 });
  await bringFront(secpol);
  const expandNode = async (label: string, child: string) => {
    const childRow = secpol.locator('.tv-row')
      .filter({ hasText: new RegExp('^' + child + '$') }).first();
    if (await childRow.isVisible().catch(() => false)) return;
    const node = secpol.locator('.tv-row')
      .filter({ hasText: new RegExp('^' + label + '$') }).first();
    await expect(node, label).toBeVisible({ timeout: 30_000 });
    await node.locator('.tv-exp').click();
    await expect(childRow, child).toBeVisible({ timeout: 30_000 });
  };
  await expandNode('Computer Configuration', 'Windows Settings');
  await expandNode('Windows Settings', 'Security Settings');
  await expandNode('Security Settings', 'Local Policies');
  await expandNode('Local Policies', 'Audit Policy');
  await secpol.locator('.tv-row')
    .filter({ hasText: /^Audit Policy$/ }).first().click();
  await page.waitForTimeout(600);
  await expect(secpol).toContainText(/Audit account logon events|Audit logon events/);
  const advNode = secpol.locator('.tv-row')
    .filter({ hasText: 'Advanced Audit Policy Configuration' }).first();
  if (await advNode.isVisible().catch(() => false)) {
    await advNode.locator('.tv-exp').click();
    await page.waitForTimeout(600);
    await expect(secpol).toContainText(/System Audit Policies|Logon\/Logoff|Object Access/);
  }
  const secOpt = secpol.locator('.tv-row').filter({ hasText: 'Security Options' }).first();
  if (await secOpt.isVisible().catch(() => false)) {
    await secOpt.click();
    await page.waitForTimeout(600);
    await expect(secpol).toContainText(/Force audit policy subcategory|替代|subcategory settings/i);
  }
  out = await runCmd(elevCmd, 'auditpol /get /category:*');
  expect(out).toMatch(/System audit policy/i);
  expect(out).toMatch(/Logon\/Logoff|Object Access/);
  expect(out).toMatch(/Logon\s+Success and Failure/);
  expect(out).toMatch(/File System\s+No Auditing/);
  out = await runCmd(elevCmd, 'auditpol /list /subcategory:* /v');
  expect(out).toContain('0CCE9215-69AE-11D9-BED3-505054503030');
  expect(out).toContain('0CCE921D-69AE-11D9-BED3-505054503030');
  expect(out).toMatch(/Logon/);
  await checkPass(page, 'Task 3');

  // T3 backup baseline, Logon success+failure, correct + wrong runas
  out = await runCmd(elevCmd, 'auditpol /backup /file:C:\\WinLab\\Audit\\baseline.csv');
  expect(out).toMatch(/successfully|The command was successfully executed/i);
  out = await runCmd(elevCmd, `auditpol /set /subcategory:${LOGON_GUID} /success:enable /failure:enable`);
  expect(out).toMatch(/successfully/i);
  out = await runCmd(elevCmd, `auditpol /get /subcategory:${LOGON_GUID}`);
  expect(out).toMatch(/Logon\s+Success and Failure/);
  const aliceCmd = await runas(page, ps, 'SERVER01\\Alice', 'cmd', 'l32-alice-cmd');
  out = await runCmd(aliceCmd, 'whoami');
  expect(out).toMatch(/server01\\alice/i);
  await closeTerm(aliceCmd);
  out = await runasFail(ps, 'SERVER01\\Alice', 'cmd', 'WrongPass1!');
  expect(out).toMatch(/1326/);
  out = await runPs(elev, "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625; StartTime=(Get-Date).AddMinutes(-5)} | Select-Object TimeCreated,Id,RecordId");
  expect(out).toContain('4624');
  expect(out).toContain('4625');
  await checkPass(page, 'Task 4');

  // T4 control-variable rounds B/C/D (A was Task 3), then restore + table
  const rounds: Array<[string, string, string]> = [
    ['B', '/success:enable /failure:disable', 'Success'],
    ['C', '/success:disable /failure:enable', 'Failure'],
    ['D', '/success:disable /failure:disable', 'No Auditing']
  ];
  for (const [name, flags, setting] of rounds) {
    out = await runCmd(elevCmd, `auditpol /set /subcategory:${LOGON_GUID} ${flags}`);
    expect(out, name).toMatch(/successfully/i);
    out = await runCmd(elevCmd, `auditpol /get /subcategory:${LOGON_GUID}`);
    expect(out, name).toContain(setting);
    const win = await runas(page, ps, 'SERVER01\\Alice', 'cmd', 'l32-round-' + name);
    out = await runCmd(win, 'whoami');
    expect(out, name + ' correct password still logs on').toMatch(/server01\\alice/i);
    await closeTerm(win);
    out = await runasFail(ps, 'SERVER01\\Alice', 'cmd', 'WrongPass1!');
    expect(out, name + ' wrong password still fails').toMatch(/1326/);
  }
  out = await runCmd(elevCmd, `auditpol /set /subcategory:${LOGON_GUID} /success:enable /failure:enable`);
  expect(out).toMatch(/successfully/i);
  out = await runCmd(elevCmd, `auditpol /get /subcategory:${LOGON_GUID}`);
  expect(out).toMatch(/Logon\s+Success and Failure/);
  out = await runPs(elev,
    `@('A success=on failure=on: 4624 yes, 4625 yes',`
    + ` 'B success=on failure=off: 4624 yes, 4625 no new record',`
    + ` 'C success=off failure=on: 4624 no new record, 4625 yes',`
    + ` 'D success=off failure=off: neither recorded, authentication unchanged')`
    + ` | Set-Content -LiteralPath C:\\WinLab\\Audit\\lab32-observations.txt;`
    + ` Get-Content C:\\WinLab\\Audit\\lab32-observations.txt`);
  expect(out).toContain('4624');
  await checkPass(page, 'Task 5');

  // T5 SACL ACE via Explorer GUI + File System subcategory + alice ops
  await addAuditAce(page, ps, 'C:\\WinLab\\Audit', 'report');
  out = await runCmd(elevCmd, `auditpol /set /subcategory:${FS_GUID} /success:enable /failure:enable`);
  expect(out).toMatch(/successfully/i);
  out = await runPs(alicePs, 'Get-Content C:\\WinLab\\Audit\\report.txt');
  expect(out.length).toBeGreaterThan(10);
  out = await runPs(alicePs, "Add-Content C:\\WinLab\\Audit\\report.txt -Value 'audit-test' -ErrorAction Stop");
  expect(out).toMatch(/denied|UnauthorizedAccess/i);
  out = await runPs(elev, "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4656,4663;StartTime=(Get-Date).AddMinutes(-5)} | Select-Object TimeCreated,Id,RecordId,KeywordsDisplayNames | Out-String -Width 220");
  expect(out).toContain('4663');
  expect(out).toContain('4656');
  expect(out).toMatch(/Audit Success/);
  expect(out).toMatch(/Audit Failure/);
  out = await runPs(elev,
    "$events = Get-WinEvent -FilterHashtable @{LogName='Security';Id=4656,4663;StartTime=(Get-Date).AddMinutes(-5)}; $rows = foreach ($e in $events) { [xml]$xml = $e.ToXml(); $d = @{}; "
    + "foreach ($item in $xml.Event.EventData.Data) { $d[$item.GetAttribute('Name')] = $item.InnerText }; "
    + "[pscustomobject]@{Id=$e.Id;User=$d.SubjectUserName;Object=$d.ObjectName;Mask=$d.AccessMask;Logon=$d.SubjectLogonId} } "
    + "; $rows | Format-Table -AutoSize | Out-String -Width 240");
  expect(out).toMatch(/4663\s+alice\s+C:\\WinLab\\Audit\\report\.txt/i);
  await checkPass(page, 'Task 6');

  // T6 four groups: on/no-ACE, off/ACE, off/no-ACE, restore, field script
  out = await runPs(alicePs, 'Get-Content C:\\WinLab\\Audit\\investigation.txt');
  expect(out.length).toBeGreaterThan(5);
  out = await runCmd(elevCmd, `auditpol /set /subcategory:${FS_GUID} /success:disable /failure:disable`);
  expect(out).toMatch(/successfully/i);
  out = await runPs(alicePs, 'Get-Content C:\\WinLab\\Audit\\report.txt; Get-Content C:\\WinLab\\Audit\\investigation.txt');
  expect(out.length).toBeGreaterThan(10);
  out = await runCmd(elevCmd, `auditpol /set /subcategory:${FS_GUID} /success:enable /failure:enable`);
  expect(out).toMatch(/successfully/i);
  out = await runPs(elev, "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4656,4663;StartTime=(Get-Date).AddMinutes(-15)} -MaxEvents 20 | Select-Object TimeCreated,Id,RecordId");
  expect(out).toContain('4663');
  // Lesson field-extraction script (single-line form of the doc block)
  out = await runPs(elev,
    "$events = Get-WinEvent -FilterHashtable @{LogName='Security';Id=4656,4663;StartTime=(Get-Date).AddMinutes(-15)}; "
    + "foreach ($e in $events) { [xml]$xml = $e.ToXml(); $d = @{}; "
    + "foreach ($item in $xml.Event.EventData.Data) { $d[$item.GetAttribute('Name')] = $item.InnerText }; "
    + "if ($d.ObjectName -eq 'C:\\WinLab\\Audit\\report.txt') { "
    + "[pscustomobject]@{Time=$e.TimeCreated;Id=$e.Id;Record=$e.RecordId;User=$d.SubjectUserName;Object=$d.ObjectName;Mask=$d.AccessMask;Handle=$d.HandleId;Process=$d.ProcessName;Logon=$d.SubjectLogonId} } }");
  expect(out).toContain('report.txt');
  expect(out).toMatch(/alice/i);
  expect(out).toMatch(/0x[0-9a-fA-F]+/);
  await checkPass(page, 'Task 7');

  // T7 Audit Policy Change subcategory + 4719 on Logon failure toggle
  out = await runCmd(elevCmd, `auditpol /set /subcategory:${PC_GUID} /success:enable`);
  expect(out).toMatch(/successfully/i);
  out = await runCmd(elevCmd, `auditpol /set /subcategory:${LOGON_GUID} /failure:disable`);
  expect(out).toMatch(/successfully/i);
  out = await runCmd(elevCmd, `auditpol /set /subcategory:${LOGON_GUID} /failure:enable`);
  expect(out).toMatch(/successfully/i);
  out = await runPs(elev, "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4719;StartTime=(Get-Date).AddMinutes(-5)} | Select-Object TimeCreated,Id,RecordId,Message | Out-String -Width 240");
  expect(out).toContain('4719');
  out = await runPs(elev,
    "$e = Get-WinEvent -FilterHashtable @{LogName='Security';Id=4719} -MaxEvents 1; "
    + "[xml]$xml = $e.ToXml(); $xml.Event.EventData.Data | ForEach-Object { "
    + "[pscustomobject]@{Name=$_.GetAttribute('Name'); Value=$_.InnerText} } "
    + "| Format-Table -AutoSize | Out-String -Width 240");
  for (const f of ['SubjectUserName', 'SubcategoryGuid', 'AuditPolicyChanges'])
    expect(out, f).toContain(f);
  expect(out).toContain('0CCE9215');
  await checkPass(page, 'Task 8');

  // T8 capacity/retention + alice denied Security vs admin allowed
  await runPs(ps, 'eventvwr.msc');
  const ev = await eventViewer(page);
  await evExpand(ev, 'ev-wl');
  await evSelect(ev, 'ev-log:Security');
  await ev.locator('.tv-row[data-id="ev-log:Security"]').click({ button: 'right' });
  const ctx = page.locator('.menu.ctx:visible').last();
  await expect(ctx).toBeVisible({ timeout: 30_000 });
  await ctx.getByText(/^Properties$/).click();
  const logProps = page.locator('.dlg-shade:visible, .win:visible')
    .filter({ hasText: /Log Properties/ }).last();
  await expect(logProps).toBeVisible({ timeout: 30_000 });
  await expect(logProps).toContainText(/Maximum log size|Log path/i);
  await logProps.getByRole('button', { name: /^(Cancel|OK)$/ }).last().click();
  out = await runCmd(elevCmd, 'wevtutil gl Security');
  expect(out).toMatch(/name:\s*Security/i);
  expect(out).toMatch(/enabled:\s*true/i);
  expect(out).toMatch(/maxSize:/i);
  expect(out).toMatch(/retention:/i);
  out = await runPs(alicePs, 'Get-WinEvent -LogName Security -MaxEvents 1');
  expect(out).toMatch(/denied|UnauthorizedAccess|not authorized/i);
  out = await runPs(elev, 'Get-WinEvent -LogName Security -MaxEvents 1 | Select-Object LogName,Id,RecordId');
  expect(out).toContain('Security');
  await checkPass(page, 'Task 9');

  // T9 investigation: reproduce, check policy, add ACE, retest, conclude
  out = await runPs(alicePs, 'Get-Content C:\\WinLab\\Audit\\investigation.txt');
  expect(out.length).toBeGreaterThan(5);
  out = await runCmd(elevCmd, `auditpol /get /subcategory:${FS_GUID}`);
  expect(out).toMatch(/File System\s+Success and Failure/);
  out = await runPs(elev, "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4656,4663;StartTime=(Get-Date).AddMinutes(-15)} -MaxEvents 20 | Select-Object TimeCreated,Id,RecordId");
  expect(out).toContain('4663');
  await addAuditAce(page, ps, 'C:\\WinLab\\Audit', 'investigation');
  out = await runPs(alicePs, 'Get-Content C:\\WinLab\\Audit\\investigation.txt');
  expect(out.length).toBeGreaterThan(5);
  out = await runPs(elev,
    `@('Cause: File System subcategory was on, but investigation.txt had no matching audit ACE.',`
    + ` 'Fix: added Alice audit ACE (All, read/write data); re-read produced a new 4663.',`
    + ` 'The fix affects later operations only; it does not recreate the missing historical record.')`
    + ` | Set-Content -LiteralPath C:\\WinLab\\Audit\\lab32-investigation.txt;`
    + ` Get-Content C:\\WinLab\\Audit\\lab32-investigation.txt`);
  expect(out).toContain('4663');
  await checkPass(page, 'Task 10');

  // T10 restore baseline, remove both ACEs, answers, history retained
  out = await runCmd(elevCmd, 'auditpol /restore /file:C:\\WinLab\\Audit\\baseline.csv');
  expect(out).toMatch(/successfully/i);
  out = await runCmd(elevCmd, 'auditpol /get /category:*');
  expect(out).toMatch(/File System\s+No Auditing/);
  expect(out).toMatch(/Logon\s+Success and Failure/);
  // Preset code mixes auditpol GUID lines with PowerShell; an
  // unquoted {GUID} is a PowerShell ParserError, so the preset
  // quotes it -- verify that exact form runs in PowerShell.
  out = await runPs(elev,
    'auditpol /get "/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}"');
  expect(out).toMatch(/Logon\s+Success and Failure/);
  await removeAuditAce(page, ps, 'C:\\WinLab\\Audit', 'report');
  await removeAuditAce(page, ps, 'C:\\WinLab\\Audit', 'investigation');
  out = await runPs(elev,
    `@('Success auditing records an outcome; it does not grant access (DACL decides).',`
    + ` 'File auditing also needs a matching SACL audit ACE on the object.',`
    + ` 'Current policy cannot prove the policy in force at an earlier time.',`
    + ` 'A missing log record cannot prove the operation never happened.')`
    + ` | Set-Content -LiteralPath C:\\WinLab\\Audit\\lab32-answers.txt;`
    + ` Get-Content C:\\WinLab\\Audit\\lab32-answers.txt;`
    + ` Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624} -MaxEvents 1 | Select-Object Id,RecordId`);
  expect(out).toContain('4624');
  await checkPass(page, 'complete');
});

/* ================================================================ Lab 33 */

async function mstscConnect(mstsc: Locator, user: string, pw: string) {
  const before = await mstsc.innerText();
  await mstsc.locator('input').nth(1).fill(user);
  await mstsc.getByPlaceholder('password').fill(pw);
  await mstsc.getByRole('button', { name: 'Connect', exact: true })
    .evaluate(el => (el as HTMLElement).click());
  await expect.poll(async () => {
    const t = await mstsc.innerText();
    return t !== before && /Connected:|Reconnected|Connection failed/.test(t) ? t : '';
  }, { timeout: 45_000 }).not.toBe('');
  return mstsc.innerText();
}

async function mstscButton(mstsc: Locator, name: string, expectText: RegExp) {
  await mstsc.getByRole('button', { name, exact: true })
    .evaluate(el => (el as HTMLElement).click());
  await expect(mstsc).toContainText(expectText, { timeout: 45_000 });
  return mstsc.innerText();
}

/** net use with * password prompt in a terminal window. */
async function netUse(win: Locator, share: string, user: string, pw: string) {
  await typeLine(win, `net use ${share} /user:${user} *`);
  await expect(win).toContainText(/Enter the password|password for/i,
    { timeout: 30_000 });
  const kbd = win.locator('.term-kbd').last();
  await kbd.fill(pw);
  await kbd.press('Enter');
  await win.page().waitForTimeout(2500);
  return win.innerText();
}

/** PS one-liner extracting named EventData fields for the given IDs. */
function fieldQuery(ids: string, minutes = 120) {
  return `$events = Get-WinEvent -FilterHashtable @{LogName='Security';Id=${ids};StartTime=(Get-Date).AddMinutes(-${minutes})} -MaxEvents 60; `
    + `$rows = foreach ($e in $events) { [xml]$x = $e.ToXml(); $d = @{}; `
    + `foreach ($i in $x.Event.EventData.Data) { $d[$i.GetAttribute('Name')] = $i.InnerText }; `
    + `[pscustomobject]@{Record=$e.RecordId;Id=$e.Id;Target=$d.TargetUserName;Subject=$d.SubjectUserName;Type=$d.LogonType;LogonId=$d.TargetLogonId;SubjectLogonId=$d.SubjectLogonId;Ip=$d.IpAddress;Status=$d.Status;SubStatus=$d.SubStatus;Package=$d.AuthenticationPackageName;Outbound=$d.TargetOutboundUserName;Workstation=$d.Workstation} }; `
    + `$rows | Sort-Object Record | Format-List Record,Id,Target,Subject,Type,LogonId,SubjectLogonId,Ip,Status,SubStatus,Package,Outbound,Workstation`;
}

type FieldRow = Record<string, string>;
function parseFieldRows(out: string): FieldRow[] {
  return out.split(/\n\s*\n/).map(block => {
    const row: FieldRow = {};
    for (const line of block.split('\n')) {
      const m = line.match(/^\s*(Record|Id|Target|Subject|Type|LogonId|SubjectLogonId|Ip|Status|SubStatus|Package|Outbound|Workstation)\s*:\s*(.*)$/);
      if (m) row[m[1]] = m[2].trim();
    }
    return row;
  }).filter(r => r.Id);
}

test('Lab 33 Logon Audit walkthrough (WS01 -> SERVER01 SMB/RDP)', async ({ page }) => {
  test.setTimeout(900_000);
  await openLab(page, 'windows-logon-audit', ['WS01', 'SERVER01']);

  // T1 Alice desktop logon on SERVER01, identity commands in CMD,
  // then LabAdmin + Event Viewer Security 4624 XML
  await switchMachine(page, 'SERVER01');
  await signOutIn(page, 'alice', USER_PW);
  const alicePs = await openPowerShell(page, 'l33-alice-ps');
  await runPs(alicePs, 'Start-Process cmd');
  await expect(term(page)).toContainText(/[A-Z]:\\[^>]*>/, { timeout: 30_000 });
  const aliceCmd = await markTerm(page, 'l33-alice-cmd');
  let out = await runCmd(aliceCmd, 'hostname & whoami & whoami /user & whoami /logonid');
  expect(out).toContain('SERVER01');
  expect(out).toMatch(/server01\\alice/i);
  expect(out).toMatch(/S-1-5-21-[\d-]+/);
  expect(out).toMatch(/S-1-5-5-\d+-\d+/);
  await signOutIn(page, 'LabAdmin', ADMIN_PW);
  const ps = await openPowerShell(page, 'l33-ps');
  out = await runPs(ps, 'hostname; whoami; ipconfig | Select-String IPv4');
  expect(out).toContain('SERVER01');
  expect(out).toContain('192.168.50.10');
  const elev = await elevate(page, ps, 'l33-elev');
  await runPs(ps, 'eventvwr.msc');
  const ev = await eventViewer(page);
  await evExpand(ev, 'ev-wl');
  await evSelect(ev, 'ev-log:Security');
  await ev.locator('.mmc-actions').getByText(/Filter Current Log/).first().click();
  const filterDlg = page.locator('.dlg-shade:visible, .win:visible')
    .filter({ hasText: 'Filter Current Log' }).last();
  await expect(filterDlg).toBeVisible({ timeout: 30_000 });
  await filterDlg.locator('input[value="<All Event IDs>"], .ev-fpage > input')
    .first().fill('4624');
  await filterDlg.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(ev).toContainText('4624', { timeout: 30_000 });
  await ev.locator('.lv-row').first().click();
  await expect(ev.locator('.ev-pv')).toContainText(/Event 4624,/, { timeout: 30_000 });
  await ev.getByText('Details', { exact: true }).last().click();
  await ev.getByText('XML View', { exact: true }).last().click();
  await expect(ev.locator('.ev-pv')).toContainText('TargetUserName', { timeout: 30_000 });
  await expect(ev.locator('.ev-pv')).toContainText('TargetLogonId');
  await expect(ev.locator('.ev-pv')).toContainText('LogonType');
  await checkPass(page, 'Task 2');

  // T2 structured query + Convert-LogonEvent (lesson function)
  out = await runPs(elev, "$since = (Get-Date).AddMinutes(-30); Get-WinEvent -FilterHashtable @{ LogName='Security'; ProviderName='Microsoft-Windows-Security-Auditing'; Id=4624,4625; StartTime=$since } -MaxEvents 30 | Select-Object TimeCreated,Id,RecordId,MachineName");
  expect(out).toContain('4624');
  expect(out).toContain('SERVER01');
  out = await runPs(elev,
    "function Convert-LogonEvent($Event) { [xml]$xml = $Event.ToXml(); $fields = @{}; "
    + "foreach ($node in $xml.Event.EventData.Data) { $fields[$node.GetAttribute('Name')] = $node.InnerText }; "
    + "[pscustomobject]@{ Time=$Event.TimeCreated; Computer=$Event.MachineName; EventId=$Event.Id; RecordId=$Event.RecordId; "
    + "User=$fields['TargetUserName']; Domain=$fields['TargetDomainName']; LogonId=$fields['TargetLogonId']; "
    + "Type=$fields['LogonType']; Package=$fields['AuthenticationPackageName']; IP=$fields['IpAddress']; "
    + "Status=$fields['Status']; SubStatus=$fields['SubStatus'] } }; "
    + "$since = (Get-Date).AddMinutes(-60); "
    + "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625;StartTime=$since} | "
    + "ForEach-Object { Convert-LogonEvent $_ } | Format-Table -AutoSize | Out-String -Width 260");
  expect(out).toMatch(/alice/i);
  expect(out).toMatch(/0x[0-9a-fA-F]+/);
  expect(out).toContain('SERVER01');
  await checkPass(page, 'Task 3');

  // T3 Alice wrong password, correct retry, disabled Carol; compare 4625
  out = await runasFail(ps, 'SERVER01\\Alice', 'cmd.exe', 'WrongPass1!');
  expect(out).toMatch(/1326/);
  const aliceRetry = await runas(page, ps, 'SERVER01\\Alice', 'cmd.exe', 'l33-alice-retry');
  out = await runCmd(aliceRetry, 'whoami');
  expect(out).toMatch(/server01\\alice/i);
  await closeTerm(aliceRetry);
  out = await runasFail(ps, 'SERVER01\\Carol', 'cmd.exe', USER_PW);
  expect(out).toMatch(/1331|1326|disabled/i);
  out = await runPs(elev, "Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4625; StartTime=(Get-Date).AddMinutes(-30) } -MaxEvents 10 | Select-Object TimeCreated,Id,RecordId");
  expect(out).toContain('4625');
  out = await runPs(elev, fieldQuery('4625', 30));
  expect(out).toMatch(/alice/i);
  expect(out).toMatch(/carol/i);
  expect(out).toMatch(/0x[cC]000006[aA]/);
  expect(out).toMatch(/0x[cC]0000072/);
  await checkPass(page, 'Task 4');

  // T4 SMB type 3 then RDP type 10 from WS01; events on SERVER01
  await switchMachine(page, 'WS01');
  const wsPs = await openPowerShell(page, 'l33-ws-ps');
  out = await runPs(wsPs, 'hostname; whoami; ipconfig | Select-String IPv4');
  expect(out).toContain('WS01');
  expect(out).toContain('192.168.50.20');
  out = await netUse(wsPs, '\\\\SERVER01\\Reports', 'SERVER01\\Alice', USER_PW);
  expect(out).toMatch(/completed successfully/i);
  out = await runPs(wsPs, 'dir \\\\SERVER01\\Reports');
  expect(out).toMatch(/report\.txt/i);
  await runPs(wsPs, 'mstsc /v:SERVER01');
  const mstsc = page.locator('.win:visible')
    .filter({ hasText: 'Remote Desktop Connection' }).last();
  await expect(mstsc).toBeVisible({ timeout: 30_000 });
  out = await mstscConnect(mstsc, 'SERVER01\\Alice', USER_PW);
  expect(out).toContain('Connected:');
  await switchMachine(page, 'SERVER01');
  out = await runPs(elev, fieldQuery('4624', 60));
  const t4rows = parseFieldRows(out);
  const smbRow = t4rows.find(r => /^alice$/i.test(r.Target) && r.Type === '3');
  const rdpRow = t4rows.find(r => /^alice$/i.test(r.Target) && r.Type === '10');
  expect(smbRow, out).toBeTruthy();
  expect(rdpRow, out).toBeTruthy();
  expect(smbRow!.Ip).toBe('192.168.50.20');
  expect(rdpRow!.Ip).toBe('192.168.50.20');
  expect(smbRow!.LogonId).toMatch(/^0x[0-9a-fA-F]+$/);
  expect(rdpRow!.LogonId).not.toBe(smbRow!.LogonId);
  await checkPass(page, 'Task 5');

  // T5 4672 correlation + XPath by Logon ID; RDP 4779 -> 4778 -> logoff
  out = await runPs(elev, "Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4624,4672,4634,4647; StartTime=(Get-Date).AddMinutes(-60) } | Select-Object TimeCreated,Id,RecordId");
  expect(out).toContain('4672');
  out = await runPs(elev, fieldQuery('4624,4672', 60));
  const adminRow = parseFieldRows(out)
    .find(r => r.Id === '4624' && /^labadmin$/i.test(r.Target));
  const adminLid = adminRow?.LogonId;
  expect(adminLid, out).toBeTruthy();
  out = await runPs(elev,
    `$lid = '${adminLid}'; `
    + `$xpath = "*[System[(EventID=4624 or EventID=4672 or EventID=4634 or EventID=4647)] and EventData[(Data[@Name='TargetLogonId']='$lid' or Data[@Name='SubjectLogonId']='$lid')]]"; `
    + `Get-WinEvent -LogName Security -FilterXPath $xpath | Sort-Object TimeCreated,RecordId | Select-Object TimeCreated,Id,RecordId`);
  expect(out).toContain('4624');
  expect(out).toContain('4672');
  await switchMachine(page, 'WS01');
  await bringFront(mstsc);
  out = await mstscButton(mstsc, 'Disconnect', /Disconnected/);
  out = await mstscConnect(mstsc, 'SERVER01\\Alice', USER_PW);
  expect(out).toMatch(/Reconnected|Connected:/);
  out = await mstscButton(mstsc, 'Log off', /Logged off/);
  await switchMachine(page, 'SERVER01');
  out = await runPs(elev, fieldQuery('4624,4634,4647,4778,4779', 60));
  const seq = parseFieldRows(out).map(r => r.Id);
  const i479 = seq.lastIndexOf('4779');
  const i478 = seq.lastIndexOf('4778');
  const i447 = seq.lastIndexOf('4647');
  const i434 = seq.lastIndexOf('4634');
  expect(i479, out).toBeGreaterThanOrEqual(0);
  expect(i478).toBeGreaterThan(i479);
  expect(i447).toBeGreaterThan(i478);
  expect(i434).toBeGreaterThanOrEqual(i447);
  await checkPass(page, 'Task 6');

  // T6 explicit credentials 4648 + netonly type 9, local identity stays
  const aliceExp = await runas(page, ps, 'SERVER01\\Alice', 'cmd.exe', 'l33-alice-exp');
  out = await runCmd(aliceExp, 'whoami');
  expect(out).toMatch(/server01\\alice/i);
  await closeTerm(aliceExp);
  out = await runPs(elev, fieldQuery('4648', 60));
  expect(out).toMatch(/alice/i);
  expect(out).toMatch(/labadmin/i);
  const netonly = await runas(page, ps, 'SERVER01\\Alice', 'cmd.exe',
    'l33-netonly', { netonly: true });
  out = await runCmd(netonly, 'whoami');
  expect(out).toMatch(/server01\\labadmin/i);
  expect(out).not.toMatch(/server01\\alice/i);
  await closeTerm(netonly);
  out = await runPs(elev, fieldQuery('4624', 60));
  const type9 = parseFieldRows(out).find(r => r.Type === '9');
  expect(type9, out).toBeTruthy();
  expect(type9!.Outbound).toMatch(/^alice$/i);
  expect(type9!.Target).not.toMatch(/^alice$/i);
  await checkPass(page, 'Task 7');

  // T7 4776 success (Alice/WS01) + Bob wrong-password SMB failure
  out = await runPs(elev, "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4776;StartTime=(Get-Date).AddMinutes(-60)} | Select-Object TimeCreated,Id,RecordId,Message | Out-String -Width 260");
  expect(out).toContain('4776');
  expect(out).toMatch(/MICROSOFT_AUTHENTICATION_PACKAGE_V1_0/);
  expect(out).toMatch(/alice/i);
  expect(out).toContain('WS01');
  await switchMachine(page, 'WS01');
  // Same client logon context already holds Alice's SMB session to
  // SERVER01: a Bob attempt now is refused client-side (1219) and
  // never reaches the server, so disconnect Alice first, fail as
  // Bob, then reconnect Alice for Tasks 9-10.
  out = await runPs(wsPs, 'net use \\\\SERVER01\\Reports /delete');
  expect(out).toMatch(/deleted successfully/i);
  out = await netUse(wsPs, '\\\\SERVER01\\Reports', 'SERVER01\\Bob', 'WrongPass1!');
  expect(out).toMatch(/1326|incorrect/i);
  expect(out).not.toMatch(/1219/);
  out = await netUse(wsPs, '\\\\SERVER01\\Reports', 'SERVER01\\Alice', USER_PW);
  expect(out).toMatch(/completed successfully/i);
  await switchMachine(page, 'SERVER01');
  out = await runPs(elev, fieldQuery('4624,4625,4776', 60));
  const t7rows = parseFieldRows(out);
  expect(t7rows.some(r => r.Id === '4776' && /^alice$/i.test(r.Target)
    && /^0x0+$/.test(r.Status) && r.Workstation === 'WS01'), out).toBe(true);
  expect(t7rows.some(r => r.Id === '4776' && /^bob$/i.test(r.Target)
    && /0xc000006a/i.test(r.Status)), out).toBe(true);
  expect(t7rows.some(r => r.Id === '4625' && /^bob$/i.test(r.Target)
    && r.Type === '3' && r.Ip === '192.168.50.20'), out).toBe(true);
  expect(out).not.toMatch(/Kerberos/i);
  out = await runPs(elev, "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4768,4769,4771;StartTime=(Get-Date).AddMinutes(-60)}");
  expect(out).toMatch(/NoMatchingEventsFound|No events were found/i);
  await checkPass(page, 'Task 8');

  // T8 wevtutil + FilterXPath exact TargetUserName, Alice failure, type 3
  await runPs(elev, 'Start-Process cmd -Verb RunAs').catch(() => '');
  const yesCmd = page.getByRole('button', { name: /^(Yes|是)$/ }).last();
  if (await yesCmd.isVisible({ timeout: 5_000 }).catch(() => false)) {
    await yesCmd.click();
    await page.waitForTimeout(1000);
  }
  const elevCmd = await markTerm(page, 'l33-elev-cmd');
  out = await runCmd(elevCmd,
    'wevtutil qe Security /q:"*[System[(EventID=4624 or EventID=4625)]]" /rd:true /c:10 /f:text');
  expect(out).toMatch(/Event ID:\s*462[45]/);
  expect(out).toMatch(/Log Name:\s*Security/);
  out = await runPs(elev,
    `Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4624] and EventData[Data[@Name='TargetUserName']='Alice']]" -MaxEvents 10 | Select-Object TimeCreated,Id,RecordId`);
  expect(out).toContain('4624');
  out = await runPs(elev,
    `Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4625] and EventData[Data[@Name='TargetUserName']='Alice']]" -MaxEvents 10 | Select-Object TimeCreated,Id,RecordId`);
  expect(out).toContain('4625');
  out = await runPs(elev,
    `Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4624] and EventData[Data[@Name='LogonType']='3']]" -MaxEvents 10 | Select-Object TimeCreated,Id,RecordId`);
  expect(out).toContain('4624');
  await checkPass(page, 'Task 9');

  // T9 Alice RDP login + disconnect (not logoff), investigation file
  await switchMachine(page, 'WS01');
  await bringFront(mstsc);
  out = await mstscConnect(mstsc, 'SERVER01\\Alice', USER_PW);
  expect(out).toMatch(/Connected:|Reconnected/);
  out = await mstscButton(mstsc, 'Disconnect', /Disconnected/);
  await switchMachine(page, 'SERVER01');
  out = await runPs(elev, "Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4624,4625,4672,4779; StartTime=(Get-Date).AddMinutes(-120) } | Select-Object TimeCreated,Id,RecordId");
  expect(out).toContain('4779');
  out = await runPs(elev, fieldQuery('4624,4625,4672,4776,4779', 120));
  const t9rows = parseFieldRows(out);
  const last = (pred: (r: FieldRow) => boolean) =>
    t9rows.filter(pred).pop() as FieldRow;
  const bobFail = last(r => r.Id === '4625' && /^bob$/i.test(r.Target) && r.Type === '3');
  const aliceNet = last(r => r.Id === '4624' && /^alice$/i.test(r.Target) && r.Type === '3');
  const aliceRdp = last(r => r.Id === '4624' && /^alice$/i.test(r.Target) && r.Type === '10');
  const special = last(r => r.Id === '4672');
  const netLid = aliceNet?.LogonId;
  const rdpLid = aliceRdp?.LogonId;
  expect(bobFail?.SubStatus, out).toMatch(/0xc000006a/i);
  expect(netLid, out).toBeTruthy();
  expect(rdpLid, out).toBeTruthy();
  expect(special?.Subject, out).toMatch(/labadmin/i);
  expect(out).toContain('4779');
  expect(out).toContain('192.168.50.20');
  out = await runPs(elev,
    `@('Bob type 3 failure from WS01, SubStatus 0xC000006A (wrong password).',`
    + ` 'Alice network logon type 3 from 192.168.50.20, Logon ID ${netLid}.',`
    + ` 'Alice remote interactive logon type 10, Logon ID ${rdpLid}; 4779 disconnect evidence, not proof of logoff.',`
    + ` 'LabAdmin 4672 correlates with its 4624 by the same Logon ID (SubjectLogonId = TargetLogonId).',`
    + ` '4624 alone cannot prove a Reports file was read; that needs 5140/5145 share access and file-audit SACL object-access evidence.')`
    + ` | Set-Content -LiteralPath C:\\WinLab\\LogonAudit\\investigation.txt;`
    + ` Get-Content C:\\WinLab\\LogonAudit\\investigation.txt`);
  expect(out).toContain(netLid as string);
  expect(out).toContain(rdpLid as string);
  await checkPass(page, 'Task 10');

  // T10 log off disconnected RDP session, delete SMB connection, policy kept
  await switchMachine(page, 'WS01');
  await bringFront(mstsc);
  out = await mstscConnect(mstsc, 'SERVER01\\Alice', USER_PW);
  expect(out).toMatch(/Reconnected|Connected:/);
  out = await mstscButton(mstsc, 'Log off', /Logged off/);
  out = await runPs(wsPs, 'net use \\\\SERVER01\\Reports /delete');
  expect(out).toMatch(/deleted successfully|completed successfully/i);
  await switchMachine(page, 'SERVER01');
  out = await runCmd(elevCmd, `auditpol /get /subcategory:${LOGON_GUID}`);
  expect(out).toMatch(/Logon\s+Success and Failure/);
  out = await runCmd(elevCmd, 'auditpol /get /category:*');
  expect(out).toMatch(/Logoff\s+Success/);
  expect(out).toMatch(/Special Logon\s+Success/);
  expect(out).toMatch(/Credential Validation\s+Success and Failure/);
  out = await runPs(elev, fieldQuery('4624,4634,4779', 120));
  expect(out).toContain('4634');
  out = await runPs(elev, "Get-WinEvent -FilterHashtable @{LogName='Security';Id=1102;StartTime=(Get-Date).AddMinutes(-120)}");
  expect(out).toMatch(/NoMatchingEventsFound|No events were found/i);
  await checkPass(page, 'complete');
});
