import { expect, test, type Locator, type Page } from '@playwright/test';

/* Lab 07/08/09/10/12 regression for the task-quality fixes: observation
 * tasks must not pass on preset state, sequences (startup type,
 * export/import, trigger toggle) must be experienced, identity-bound
 * denials must come from the right principal, parent/child environment
 * inheritance is pid-bound, and CSV/verdict submissions are parsed
 * against live state. Drives the real GUI login, terminals and the
 * task panel checker. */

const ADMIN_PW = 'Password123!';
let markerSeq = 0;

async function openLab(page: Page, labId: string) {
  page.setDefaultTimeout(15_000);
  await page.goto('/?lab=' + labId);
  const login = page.locator('#overlays .overlay.login');
  await expect(login).toBeVisible({ timeout: 60_000 });
  await login.getByPlaceholder('Password', { exact: true }).fill(ADMIN_PW);
  await login.getByTitle('Submit').click();
  await expect(login).toHaveCount(0, { timeout: 30_000 });
  await expect(page.locator('#taskbar')).toBeVisible();
  await expect(page.locator('.task-title')).toBeVisible();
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
  await termWindow(page, 'Administrator').evaluate(
    el => { (el as HTMLElement).dataset.e2e = 'elev'; });
}

function termWindow(page: Page, title: string): Locator {
  return page.locator('.win:visible')
    .filter({ has: page.locator('.win-title', { hasText: title }) }).last();
}

async function runasCmd(page: Page, user: string, title: string): Promise<Locator> {
  const kbd = term(page).locator('.term-kbd');
  await kbd.fill(`runas /user:WS01\\${user} "cmd.exe /d /k title ${title}"`);
  await kbd.press('Enter');
  await expect(term(page)).toContainText('Enter the password for', { timeout: 30_000 });
  await kbd.fill('WinLab2026!');
  await kbd.press('Enter');
  const win = termWindow(page, title);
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
    // Sequential completion shows .complete; a jumped-to final task
    // returns to the all-tasks list with no failure feedback.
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

test('Lab 07 services: query evidence, sequence, alice denial', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-services');
  // T1: preset state alone fails; sc query passes.
  await checkFail(page);
  await openPowerShell(page);
  await elevate(page);
  let out = await run(page, 'sc.exe query EventLog');
  expect(out).toContain('RUNNING');
  await checkPass(page, /Task 2/);

  // T2: two enumeration tools.
  await run(page, 'sc.exe query type= service state= all | Select-String WinLabDemo');
  await run(page, 'Get-Service -Name WinLabDemo');
  await run(page, "Get-CimInstance -ClassName Win32_Service -Filter \"Name='WinLabDemo'\"");
  await checkPass(page, /Task 3/);

  // T3: start + process association, shared host same PID.
  await run(page, 'Start-Service -Name WinLabDemo; sc.exe queryex WinLabDemo');
  out = await run(page, 'tasklist /svc /fi "imagename eq svchost.exe"');
  expect(out).toContain('WinLabHostA');
  await checkPass(page, /Task 4/);

  // T4: full startup-type sequence.
  await run(page, 'Stop-Service -Name WinLabDemo');
  await run(page, 'Set-Service -Name WinLabDemo -StartupType Automatic; Get-Service WinLabDemo');
  await run(page, 'Set-Service -Name WinLabDemo -StartupType Disabled');
  out = await run(page, 'Start-Service -Name WinLabDemo');
  expect(out.toLowerCase()).toContain('1058');
  await run(page, 'Set-Service -Name WinLabDemo -StartupType Manual; Start-Service -Name WinLabDemo');
  await checkPass(page, /Task 5/);

  // T5: GetOwner + whoami.
  out = await run(page,
    "$s = Get-CimInstance Win32_Service -Filter \"Name='WinLabDemo'\"; " +
    "$p = Get-CimInstance Win32_Process -Filter \"ProcessId=$($s.ProcessId)\"; " +
    'Invoke-CimMethod -InputObject $p -MethodName GetOwner; whoami /user');
  expect(out.toUpperCase()).toContain('LOCAL SERVICE');
  await checkPass(page, /Task 6/);

  // T6: sc qc + reg query.
  await run(page, 'sc.exe qc WinLabDemo');
  await run(page, 'reg query "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinLabDemo"');
  await checkPass(page, /Task 7/);

  // T7: dependency direction + own 1058 evidence.
  await run(page, 'Get-Service -Name EventLog -DependentServices');
  await run(page, 'Get-Service -Name WinLabReport -RequiredServices');
  await run(page, 'Set-Service -Name WinLabDemo -StartupType Disabled');
  await run(page, 'Start-Service -Name WinLabDemo');
  await run(page, 'Set-Service -Name WinLabDemo -StartupType Manual; Start-Service -Name WinLabDemo');
  await checkPass(page, /Task 8/);

  // T8: alice denied, admin stop/start restores.
  const alice = await runasCmd(page, 'alice', 'SvcAlice');
  await runCmdIn(alice, 'sc.exe query WinLabDemo');
  await runCmdIn(alice, 'sc.exe sdshow WinLabDemo');
  await runCmdIn(alice, 'icacls C:\\WinLab\\Service\\WinLabDemo.exe');
  out = await runCmdIn(alice, 'sc.exe stop WinLabDemo');
  expect(out.toLowerCase()).toContain('denied');
  await checkFail(page); // admin restore not done yet
  await run(page, 'sc.exe stop WinLabDemo');
  await run(page, 'sc.exe start WinLabDemo');
  await checkPass(page, /Task 9/);

  // T9: investigation queries + answer record.
  await run(page, "Get-CimInstance -ClassName Win32_Service -Filter \"Name='WinLabReport'\"");
  await run(page, 'sc.exe sdshow WinLabReport');
  await run(page, 'icacls C:\\WinLab\\Service\\WinLabReport.exe');
  await run(page,
    "echo 'T9 Running Manual Network Service C:\\WinLab\\Service\\WinLabReport.exe' >> C:\\Users\\labadmin\\lab07-answers.txt");
  await checkPass(page, 'complete');
});

test('Lab 08 registry: empty-key bypass closed, export/import sequence', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-registry');
  await openPowerShell(page);

  // T1 preset state alone fails.
  await checkFail(page);
  await run(page, 'reg query "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion" /v CurrentBuild');
  await checkPass(page, /Task 2/);

  // T2 alice Blue + HKU SID, bob miss then Green.
  const alice = await runasCmd(page, 'alice', 'RegAlice');
  out: {
    const who = await runCmdIn(alice, 'whoami /user');
    const sid = who.match(/S-1-5-21-[\d-]+/)?.[0];
    expect(sid).toBeTruthy();
    await runCmdIn(alice, 'reg add "HKCU\\Software\\WinLab\\Registry" /v Theme /t REG_SZ /d Blue /f');
    await runCmdIn(alice, `reg query "HKU\\${sid}\\Software\\WinLab\\Registry" /v Theme`);
  }
  const bob = await runasCmd(page, 'bob', 'RegBob');
  await runCmdIn(bob, 'reg query "HKCU\\Software\\WinLab\\Registry" /v Theme');
  await runCmdIn(bob, 'reg add "HKCU\\Software\\WinLab\\Registry" /v Theme /t REG_SZ /d Green /f');
  await checkPass(page, /Task 3/);

  // Jump to T4: empty Client key must not pass.
  await goToTask(page, 3);
  await runCmdIn(alice, 'reg add "HKCU\\Software\\WinLab\\Registry\\Client" /f');
  await runCmdIn(alice, 'reg query "HKCU\\Software\\WinLab\\Registry" /s');
  await checkFail(page);
  await runCmdIn(alice, 'reg add "HKCU\\Software\\WinLab\\Registry\\Client" /v Enabled /t REG_DWORD /d 1 /f');
  await runCmdIn(alice, 'reg query "HKCU\\Software\\WinLab\\Registry" /s /f Enabled /e');
  await runCmdIn(alice, 'reg delete "HKCU\\Software\\WinLab\\Registry\\Client" /v Enabled /f');
  await runCmdIn(alice, 'reg add "HKCU\\Software\\WinLab\\Registry" /v Mode /t REG_SZ /d Test /f');
  await runCmdIn(alice, 'reg delete "HKCU\\Software\\WinLab\\Registry" /v Mode /f');
  await checkPass(page, /Task 5/);

  // Jump to T9: docHtml renders, export -> Orange/Extra -> import.
  await goToTask(page, 8);
  await expect(page.locator('.task-body')).toContainText('导出');
  await runCmdIn(alice, 'mkdir "%TEMP%\\WinLabRegistry"');
  await runCmdIn(alice,
    'reg export "HKCU\\Software\\WinLab\\Registry" "%TEMP%\\WinLabRegistry\\backup.reg" /y');
  await runCmdIn(alice, 'reg add "HKCU\\Software\\WinLab\\Registry" /v Theme /t REG_SZ /d Orange /f');
  await runCmdIn(alice, 'reg add "HKCU\\Software\\WinLab\\Registry" /v Extra /t REG_SZ /d keep /f');
  await runCmdIn(alice, 'reg import "%TEMP%\\WinLabRegistry\\backup.reg"');
  await runCmdIn(alice, 'reg query "HKCU\\Software\\WinLab\\Registry" /v Theme');
  // Denied machine-scope write evidence.
  await runCmdIn(alice,
    'reg add "HKLM\\SOFTWARE\\WinLab\\Registry\\Inventory" /v Count /t REG_DWORD /d 99 /f');
  await checkPass(page, 'complete');
});

test('Lab 09 scheduled tasks: query, prediction, GUI create + trigger toggle', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-scheduled-tasks');
  await openPowerShell(page);
  await elevate(page);

  await checkFail(page);
  await run(page, 'schtasks /query /tn "\\WinLab\\DailyReport" /fo LIST /v');
  await run(page, 'sc.exe query Schedule');
  await checkPass(page, /Task 2/);

  await run(page, "Get-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'DailyReport'");
  await run(page,
    "echo 'T2 labadmin report.log 09:00' >> C:\\Users\\labadmin\\lab09-answers.txt");
  await checkPass(page, /Task 3/);

  // T3 GUI run + schtasks run.
  await run(page, 'taskschd.msc');
  const gui = termWindow(page, 'Task Scheduler');
  await expect(gui).toBeVisible({ timeout: 30_000 });
  await gui.locator('.ts-row', { hasText: 'DailyReport' }).first().click();
  await gui.locator('.ts-run').click();
  await run(page, 'schtasks /run /tn "\\WinLab\\DailyReport"');
  await checkPass(page, /Task 4/);

  // T4 create PracticeReport in the GUI form.
  await gui.locator('.ts-create').click();
  await page.locator('.ts-f-name').fill('PracticeReport');
  await page.locator('.ts-f-user').fill('WS01\\labadmin');
  await page.locator('.ts-f-exe').fill('C:\\Windows\\System32\\cmd.exe');
  await page.locator('.ts-f-args')
    .fill('/d /c "echo practice >> C:\\WinLab-Tasks\\Daily\\practice.log"');
  await page.locator('.ts-f-dir').fill('C:\\WinLab-Tasks\\Daily');
  await page.getByRole('button', { name: 'OK' }).click();
  await run(page, "Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'");
  // Disable only the trigger in Properties, demand run still works.
  await gui.locator('.ts-row', { hasText: 'PracticeReport' }).first().click();
  await gui.locator('.ts-props').click();
  await page.locator('.ts-f-trigon').uncheck();
  await page.getByRole('button', { name: 'OK' }).click();
  await run(page, "Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'");
  await gui.locator('.ts-row', { hasText: 'PracticeReport' }).first().click();
  await gui.locator('.ts-props').click();
  await page.locator('.ts-f-trigon').check();
  // Multiple-instances policy field exists and is settable.
  await expect(page.locator('.ts-f-multi')).toBeVisible();
  await page.locator('.ts-f-multi').selectOption('IgnoreNew');
  await page.getByRole('button', { name: 'OK' }).click();
  await run(page, "Disable-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'");
  await run(page, "Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'");
  await run(page, "Enable-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'");
  await checkPass(page, /Task 5/);
});

test('Lab 10 environment: pid inheritance, where.exe, invoked form', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-environment');
  await openPowerShell(page);
  const alice = await runasCmd(page, 'alice', 'EnvAlice');

  // T3 parent/child in one CMD window (nested cmd.exe).
  await goToTask(page, 2);
  const kbd = alice.locator('.term-kbd').last();
  for (const line of [
    'set "WINLAB_SCOPE=Parent"',
    'cmd.exe',
    'set WINLAB_SCOPE',
    'set "WINLAB_SCOPE=Child"',
    'exit',
    'set WINLAB_SCOPE',
    'set "WINLAB_SCOPE=Second"',
    'cmd.exe /d /c "set WINLAB_SCOPE"'
  ]) {
    await kbd.fill(line);
    await kbd.press('Enter');
    await page.waitForTimeout(400);
  }
  await expect(alice).toContainText('WINLAB_SCOPE=Second', { timeout: 30_000 });
  await checkPass(page, /Task 4/);

  // T5 code block now includes where.exe where.exe + Get-Command.
  await goToTask(page, 4);
  await runCmdIn(alice, 'where.exe whoami');
  await runCmdIn(alice, 'where.exe where.exe');
  // Get-Command must run as alice for the checker; use her window's PS.
  await runCmdIn(alice, 'powershell -NoProfile -Command "Get-Command whoami -All; Get-Command where -All"');
  await checkPass(page, /Task 6/);

  // T6 bare vs explicit invocation.
  await runCmdIn(alice, 'cd /d C:\\WinLab-Env\\Work');
  await runCmdIn(alice, 'set "WINLAB_OLD_PATH=%PATH%"');
  await runCmdIn(alice, 'set "PATH=C:\\WinLab-Env\\ToolsA;C:\\WinLab-Env\\ToolsB;%WINLAB_OLD_PATH%"');
  await runCmdIn(alice, 'where.exe winlab-report.cmd');
  let out = await runCmdIn(alice, 'winlab-report.cmd');
  expect(out).toContain('ToolsA');
  await runCmdIn(alice, 'set "PATH=C:\\WinLab-Env\\ToolsB;C:\\WinLab-Env\\ToolsA;%WINLAB_OLD_PATH%"');
  await runCmdIn(alice, 'where.exe winlab-report.cmd');
  out = await runCmdIn(alice, 'winlab-report.cmd');
  expect(out).toContain('ToolsB');
  out = await runCmdIn(alice, 'C:\\WinLab-Env\\ToolsA\\winlab-report.cmd');
  expect(out).toContain('ToolsA');
  await runCmdIn(alice, 'set "PATH=%WINLAB_OLD_PATH%"');
  await checkPass(page, /Task 7/);
});

test('Lab 12 system info: CSV fields, fresh cross-check, verdict', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-system-info');
  await openPowerShell(page);

  await checkFail(page);
  await run(page, 'hostname; whoami; whoami /user');
  await run(page,
    'Get-CimInstance -ClassName Win32_ComputerSystem | Select-Object Name, Domain, PartOfDomain, Workgroup');
  await checkPass(page, /Task 2/);

  // Jump to T8 export, then T9 must re-query (fresh window) + verdict.
  await goToTask(page, 7);
  await run(page,
    "$os = Get-CimInstance Win32_OperatingSystem; $cs = Get-CimInstance Win32_ComputerSystem; " +
    "$cv = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'; " +
    "$report = [pscustomobject]@{ CollectedAt = (Get-Date).ToString('o'); Computer = $cs.Name; " +
    'Account = (whoami); Product = $os.Caption; Build = "$($cv.CurrentBuild).$($cv.UBR)"; ' +
    'OS64Bit = [Environment]::Is64BitOperatingSystem; ' +
    'Process64Bit = [Environment]::Is64BitProcess; DomainJoined = $cs.PartOfDomain; ' +
    "LastBoot = $os.LastBootUpTime; Source = 'CIM+Registry' }; " +
    '$report | Export-Csv -Path "$env:USERPROFILE\\winlab-system.csv" -NoTypeInformation -Encoding UTF8');
  await checkPass(page, /Task 9/);

  // Exporting review without fresh queries/verdict fails.
  await run(page,
    "$disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType = 3' | Select-Object -First 1; " +
    '$review = [pscustomobject]@{ Computer = (hostname); Account = (whoami); ' +
    'Product = (Get-CimInstance Win32_OperatingSystem).Caption; ' +
    'Build = "$((Get-ItemProperty \'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\').CurrentBuild).$((Get-ItemProperty \'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\').UBR)"; ' +
    'DomainJoined = (Get-CimInstance Win32_ComputerSystem).PartOfDomain; ' +
    'TimeZone = (Get-TimeZone).Id; LastBoot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime; ' +
    'DiskFreeGB = [math]::Round($disk.FreeSpace / 1GB, 2); HotFixCount = @(Get-HotFix).Count }; ' +
    '$review | Export-Csv -Path "$env:USERPROFILE\\winlab-review.csv" -NoTypeInformation -Encoding UTF8');
  await checkFail(page); // no verdict recorded yet
  await run(page,
    "echo 'T9 不适用 Windows 11 Pro 26100.1742' >> C:\\Users\\labadmin\\lab12-answers.txt");
  await checkPass(page, 'complete');
});
