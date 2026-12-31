import { expect, test, type Locator, type Page } from '@playwright/test';

/* Lab 01-04 automated regression: local dev server (playwright.config
 * webServer), real GUI login/terminal/task-panel, assertions on command
 * output and on the lab checker advancing (the checker reads real engine
 * state: SAM, DACL, filesystem).
 *
 * Expected values follow real Windows behaviour per Microsoft docs:
 * - whoami prints <computer>\<user>; whoami /user prints the account SID
 *   (S-1-5-21-<machine>-<RID> for local accounts). [whoami]
 * - Well-known SIDs: BUILTIN\Administrators S-1-5-32-544, BUILTIN\Users
 *   S-1-5-32-545, NT AUTHORITY\SYSTEM S-1-5-18, Administrator RID 500,
 *   Guest RID 501. [Well-known security identifiers]
 * - Renaming a local account keeps its SID; delete+recreate gets a new
 *   RID. [Rename-LocalUser / New-LocalUser]
 * - icacls shows inherited ACEs as (I), rights F/M/RX/R/W and
 *   (OI)(CI) inheritance flags; /deny adds a (DENY) ACE. [icacls]
 * - Get-Acl exposes Owner / AreAccessRulesProtected / Sddl (O:/G:/D:).
 *   [Get-Acl]
 * - attrib +h hides from Get-ChildItem without -Force; +r is read-only.
 *   [attrib]
 * - Hard links share one file record: editing one name changes the
 *   other; fsutil hardlink list shows every name. [fsutil hardlink]
 * - Alternate data streams are addressed with -Stream. [Get-Item]
 */

const ADMIN_PW = 'Password123!';
let markerSeq = 0;

async function openLab(page: Page, labId: string) {
  page.setDefaultTimeout(15_000); // fail fast with a snapshot, not a hang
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

/** Taskbar auto-hides (3px sliver, 10px reveal band); sweep the guest
 * bottom edge to reveal. */
async function revealTaskbar(page: Page) {
  const screen = await page.locator('#screen').boundingBox();
  if (!screen) throw new Error('guest screen not found');
  await page.mouse.move(screen.x + screen.width / 2, screen.y + screen.height - 2);
  await page.waitForTimeout(400); // slide-up transition
}

async function openPowerShell(page: Page) {
  await revealTaskbar(page);
  await page.getByRole('button', { name: 'Windows PowerShell' }).click();
  await expect(term(page)).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
}

/** Run one PowerShell line in the front terminal; wait for a unique
 * completion marker so assertions read finished output, not a race. */
async function run(page: Page, line: string): Promise<string> {
  const marker = 'DONE' + (++markerSeq) + 'X';
  const t = term(page);
  const kbd = t.locator('.term-kbd');
  // Split the marker in the typed line so the echo of the command itself
  // does not satisfy the wait before output is produced.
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
  // UAC consent dialog (secure desktop) must appear; approve it.
  const yes = page.getByRole('button', { name: /^(Yes|是)$/ });
  await expect(yes).toBeVisible({ timeout: 30_000 });
  await yes.click();
  await expect.poll(() => page.locator('.term-page:visible').count(),
    { timeout: 30_000 }).toBeGreaterThan(before);
  await expect(term(page)).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
  const out = await run(page, 'whoami /groups | Select-String Administrators');
  expect(out).toContain('S-1-5-32-544');
  expect(out).not.toContain('deny only');
}

/** Click Check; the checker reads real engine state. Assert advance. */
async function check(page: Page, next: string | RegExp) {
  await page.locator('.primary-btn').click();
  // Surface checker feedback immediately instead of a bare title timeout.
  for (let i = 0; i < 60; i++) {
    if (next === 'complete' && await page.locator('.complete').count()) return;
    if (next !== 'complete') {
      const title = await page.locator('.task-title').innerText().catch(() => '');
      if (typeof next === 'string' ? title.includes(next) : next.test(title)) return;
    }
    const fb = page.locator('.check-feedback');
    if (await fb.count()) throw new Error('CHECK FEEDBACK: ' + await fb.innerText());
    await page.waitForTimeout(500);
  }
  if (next === 'complete') {
    await expect(page.locator('.complete')).toBeVisible({ timeout: 30_000 });
  } else {
    await expect(page.locator('.task-title')).toContainText(next, { timeout: 30_000 });
  }
}

/** run() variant pinned to a specific PowerShell window. */
async function runPsIn(win: Locator, line: string): Promise<string> {
  const marker = 'DONE' + (++markerSeq) + 'X';
  const t = win.locator('.term-page:visible').last();
  const kbd = t.locator('.term-kbd');
  await kbd.fill('cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
  await kbd.press('Enter');
  await expect(t).toContainText(marker, { timeout: 30_000 });
  return t.innerText();
}

/** Run one CMD line in a marked window and wait for its marker. */
async function runCmdIn(win: Locator, line: string): Promise<string> {
  const marker = 'DONE' + (++markerSeq) + 'X';
  const kbd = win.locator('.term-kbd').last();
  await kbd.fill('cls & ' + line + ' & echo ' + marker);
  await kbd.press('Enter');
  await expect(win).toContainText(marker, { timeout: 30_000 });
  return win.innerText();
}

/** runas a titled CMD as another local user from the given window. */
async function runasCmd(page: Page, from: Locator, user: string, title: string): Promise<Locator> {
  const kbd = from.locator('.term-kbd').last();
  await kbd.fill(`runas /user:WS01\\${user} "cmd.exe /d /k title ${title}"`);
  await kbd.press('Enter');
  await expect(from).toContainText('Enter the password for', { timeout: 30_000 });
  await kbd.fill('WinLab2026!');
  await kbd.press('Enter');
  await expect(termWindow(page, title)).toBeVisible({ timeout: 30_000 });
  return markWindow(page, title, 'runas-' + title.toLowerCase());
}

async function closeTermWin(win: Locator) {
  const kbd = win.locator('.term-kbd').last();
  await kbd.fill('exit');
  await kbd.press('Enter');
  await expect(win).toHaveCount(0, { timeout: 30_000 });
}

test.describe.configure({ mode: 'serial' });

test('Lab 01 users and groups', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-users-groups');
  await openPowerShell(page);

  // Task 1: identity
  let out = await run(page, 'hostname; whoami');
  expect(out).toContain('WS01');
  expect(out).toContain('ws01\\labadmin');
  await run(page, '"T1 $(hostname) $(whoami)" | Set-Content -LiteralPath \'C:\\Users\\labadmin\\lab01-answers.txt\'');
  await check(page, 'Task 2');

  // Task 2: enumerate + lusrmgr GUI (checker: window open)
  out = await run(page, 'net user');
  expect(out).toContain('Administrator');
  expect(out).toContain('Guest');
  expect(out).toContain('labadmin');
  await run(page, "('T2 ' + ((Get-LocalUser).Name -join ' ')) | Add-Content -LiteralPath 'C:\\Users\\labadmin\\lab01-answers.txt'");
  await run(page, 'lusrmgr.msc');
  const lusrmgr = page.locator('.win:visible').filter({ hasText: /Local Users and Groups|本地用户和组/ }).last();
  await expect(lusrmgr).toBeVisible({ timeout: 30_000 });
  await check(page, 'Task 3');

  // Task 3-5: account properties, groups, members
  out = await run(page, 'net user Administrator; net user Guest');
  expect(out).toMatch(/Account active\s+No/);
  await run(page, "'T3 Guest disabled Account active No' | Add-Content -LiteralPath 'C:\\Users\\labadmin\\lab01-answers.txt'");
  out = await run(page, 'net localgroup');
  expect(out).toContain('Administrators');
  expect(out).toContain('Users');
  await run(page, "('T4 ' + ((Get-LocalGroup).Name -join ' ')) | Add-Content -LiteralPath 'C:\\Users\\labadmin\\lab01-answers.txt'");
  out = await run(page, 'net localgroup Administrators');
  expect(out).toContain('labadmin');
  await run(page, "('T5 ' + ((Get-LocalGroupMember -Group Administrators).Name -join ' ')) | Add-Content -LiteralPath 'C:\\Users\\labadmin\\lab01-answers.txt'");
  await check(page, 'Task 4');
  await check(page, 'Task 5');
  await check(page, 'Task 6');

  // Task 6-9: alice lifecycle in Research (mutations need elevation)
  await elevate(page);
  out = await run(page, 'net user alice WinLab2026! /add /fullname:"Alice" /comment:"Research employee"; net user alice');
  expect(out).toMatch(/Account active\s+Yes/);
  expect(out).toMatch(/Full Name\s+Alice/);
  expect(out).toMatch(/Comment\s+Research employee/);
  await check(page, 'Task 7');
  out = await run(page, 'net localgroup Research /add; net localgroup Research alice /add; net localgroup Research');
  expect(out).toContain('alice');
  await check(page, 'Task 8');
  out = await run(page, 'net user alice /active:no; net user alice');
  expect(out).toMatch(/Account active\s+No/);
  await check(page, 'Task 9');
  out = await run(page, 'net user alice /active:yes; net user alice');
  expect(out).toMatch(/Account active\s+Yes/);
  await check(page, 'Task 10');

  // Task 10: token groups in the ordinary (filtered) window:
  // Administrators must be deny-only there.
  out = await runPs(page, 'whoami /groups');
  expect(out).toContain('S-1-5-32-544');
  expect(out).toContain('deny only');
  expect(out).toContain('S-1-2-1'); // CONSOLE LOGON
  expect(out).not.toContain('LogonSessionId_'); // real whoami filters the logon SID group
  await runPs(page, "'T10 S-1-5-32-544 deny only' | Add-Content -LiteralPath 'C:\\Users\\labadmin\\lab01-answers.txt'");
  await check(page, 'Task 11');

  // Task 11-13: bob exercise
  out = await run(page, 'net user bob WinLab2026! /add; net localgroup Research bob /add; net localgroup Research');
  expect(out).toContain('bob');
  await check(page, 'Task 12');
  await run(page, 'net user bob /active:no');
  await check(page, 'Task 13');
  await run(page, 'net user bob /active:yes');
  await check(page, 'complete');
});

test('Lab 02 SID', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-sid');
  await openPowerShell(page);

  let out = await run(page, 'whoami /user');
  expect(out).toMatch(/ws01\\labadmin\s+S-1-5-21-[\d-]+-1002/);
  await run(page, "$u = Get-LocalUser -Name labadmin; \"T1 WS01\\labadmin $($u.SID.Value)\" | Set-Content -LiteralPath 'C:\\Users\\labadmin\\lab02-answers.txt'");
  await check(page, 'Task 2');
  await run(page, "$sid = (Get-LocalUser -Name labadmin).SID.Value; $rid = $sid.Split('-')[-1]; $dom = $sid.Substring(0, $sid.Length - $rid.Length - 1); \"T2 Revision 1 Authority 5 AccountDomainSid $dom RID $rid\" | Add-Content -LiteralPath 'C:\\Users\\labadmin\\lab02-answers.txt'");
  await check(page, 'Task 3');
  out = await run(page, 'Get-LocalUser | Select-Object Name, Enabled, SID | Format-Table -AutoSize | Out-String -Width 200');
  expect(out).toMatch(/alice\s+True\s+S-1-5-21-[\d-]+-1003/);
  expect(out).toMatch(/bob\s+True\s+S-1-5-21-[\d-]+-1004/);
  await run(page, "$a = (Get-LocalUser -Name alice).SID.Value; $b = (Get-LocalUser -Name bob).SID.Value; $dom = $a.Substring(0, $a.Length - 5); \"T3 alice $a bob $b AccountDomainSid $dom\" | Add-Content -LiteralPath 'C:\\Users\\labadmin\\lab02-answers.txt'");
  await check(page, 'Task 4');
  out = await run(page, "Get-LocalGroup | Select-Object Name, SID | Format-Table -AutoSize | Out-String -Width 200");
  expect(out).toMatch(/Administrators\s+S-1-5-32-544/);
  expect(out).toMatch(/Users\s+S-1-5-32-545/);
  await run(page, "$adm = (Get-LocalUser -Name Administrator).SID.Value; $grp = (Get-LocalGroup -Name Administrators).SID.Value; \"T4 Administrator $adm Administrators $grp\" | Add-Content -LiteralPath 'C:\\Users\\labadmin\\lab02-answers.txt'");
  await check(page, 'Task 5');

  await elevate(page);
  const elevWin = await markWindow(page, /Administrator:.*PowerShell/, 'sid-elev');
  // Task 5: rename keeps SID
  out = await run(page, '$oldSid = (Get-LocalUser -Name alice).SID.Value; Rename-LocalUser -Name alice -NewName anna; $newSid = (Get-LocalUser -Name anna).SID.Value; $oldSid -eq $newSid; $newSid');
  expect(out).toContain('True');
  expect(out).toMatch(/-1003/);
  await check(page, 'Task 6');

  // Task 6: ACL stores SID
  out = await run(page, "New-Item -ItemType Directory -Path C:\\WinLab-SID -Force | Out-Null; Set-Content -Path C:\\WinLab-SID\\note.txt -Value 'SID lab'; $sid = (Get-LocalUser -Name anna).SID.Value; icacls C:\\WinLab-SID /inheritance:r; icacls C:\\WinLab-SID /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' \"*$sid`:(OI)(CI)RX\"; icacls C:\\WinLab-SID\\note.txt /reset; icacls C:\\WinLab-SID");
  expect(out).toContain('BUILTIN\\Administrators:(OI)(CI)(F)');
  expect(out).toContain('NT AUTHORITY\\SYSTEM:(OI)(CI)(F)');
  expect(out).toMatch(/WS01\\anna:\(OI\)\(CI\)\(RX\)/);
  await check(page, 'Task 7');

  // Task 7: read as anna, rename back, read as alice (same SID)
  const annaWin = await runasCmd(page, elevWin, 'anna', 'SidAnna');
  out = await runCmdIn(annaWin, 'type C:\\WinLab-SID\\note.txt');
  expect(out).toContain('SID lab');
  await closeTermWin(annaWin);
  out = await runPsIn(elevWin, 'Rename-LocalUser -Name anna -NewName alice; icacls C:\\WinLab-SID');
  expect(out).toMatch(/WS01\\alice:\(OI\)\(CI\)\(RX\)/);
  const aliceWin = await runasCmd(page, elevWin, 'alice', 'SidAlice');
  out = await runCmdIn(aliceWin, 'type C:\\WinLab-SID\\note.txt');
  expect(out).toContain('SID lab');
  await closeTermWin(aliceWin);
  await check(page, 'Task 8');

  // Task 8: delete + recreate same name -> new SID, old ACE orphaned
  out = await runPsIn(elevWin, "$before = (Get-LocalUser -Name alice).SID.Value; Remove-LocalUser -Name alice; $pw = ConvertTo-SecureString 'WinLab2026!' -AsPlainText -Force; New-LocalUser -Name alice -Password $pw | Out-Null; $after = (Get-LocalUser -Name alice).SID.Value; $before -eq $after; $after; icacls C:\\WinLab-SID");
  expect(out).toContain('False');
  expect(out).toMatch(/-1005/);
  expect(out).toMatch(/\(OI\)\(CI\)\(RX\)/); // orphan ACE still listed (unresolved SID)
  const newAliceWin = await runasCmd(page, elevWin, 'alice', 'SidNewAlice');
  out = await runCmdIn(newAliceWin, 'type C:\\WinLab-SID\\note.txt');
  expect(out).toContain('Access is denied');
  await check(page, 'Task 9');

  // Task 9: grant Users group SID, new alice reads through the group
  out = await runPsIn(elevWin, "icacls C:\\WinLab-SID /grant '*S-1-5-32-545:(OI)(CI)RX'; icacls C:\\WinLab-SID");
  expect(out).toContain('BUILTIN\\Users:(OI)(CI)(RX)');
  out = await runCmdIn(newAliceWin, 'type C:\\WinLab-SID\\note.txt');
  expect(out).toContain('SID lab');
  await closeTermWin(newAliceWin);
  await check(page, 'Task 10');

  // Task 10 + exercise: judgement line and investigation record
  await runPsIn(elevWin, "'T10 WS01\\alice CLIENT01\\alice CORP\\alice 不是同一主体，RID 相同也不等价' | Add-Content -LiteralPath 'C:\\Users\\labadmin\\lab02-answers.txt'");
  await check(page, '独立练习');
  await runPsIn(elevWin, "@(\"Stale ACE SID: $before (deleted alice)\", \"New alice SID: $after\", 'Access now comes from BUILTIN\\Users S-1-5-32-545 RX.', 'Recommendation: grant a dedicated business group instead of all Users.') | Set-Content -LiteralPath 'C:\\Users\\labadmin\\investigation.txt'");
  await check(page, 'complete');
});

test('Lab 03 filesystem', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-filesystem');
  await openPowerShell(page);

  let out = await run(page, 'Get-Volume -DriveLetter C | Format-List DriveLetter,FileSystemType | Out-String');
  expect(out).toContain('NTFS');
  await run(page, "\"T1 C: $((Get-Volume -DriveLetter C).FileSystemType)\" | Set-Content -LiteralPath 'C:\\Users\\labadmin\\lab03-answers.txt'");
  await check(page, 'Task 2');

  out = await run(page, "Set-Location -LiteralPath C:\\WinLab\\Filesystem; New-Item -ItemType Directory -Path reports -Force | Out-Null; Set-Content -LiteralPath .\\reports\\note.txt -Value 'training note'; Set-Location -LiteralPath .\\reports; Get-Content -LiteralPath .\\note.txt; Set-Location -LiteralPath ..");
  expect(out).toContain('training note');
  await check(page, 'Task 3');

  out = await run(page, "Set-Content -LiteralPath '.\\reports\\draft[1].txt' -Value 'draft'; Get-Content -LiteralPath '.\\reports\\draft[1].txt'; (Get-ChildItem -LiteralPath .\\reports -File).Name -join ','");
  expect(out).toContain('draft[1].txt');
  await check(page, 'Task 4');

  out = await run(page, "Set-Content -LiteralPath .\\reports\\invoice.pdf.txt -Value 'plain text'; Rename-Item -LiteralPath .\\reports\\invoice.pdf.txt -NewName invoice.pdf -Force; Get-Content -LiteralPath .\\reports\\invoice.pdf");
  expect(out).toContain('plain text');
  await check(page, 'Task 5');

  out = await run(page, "Set-Content -LiteralPath .\\reports\\hidden.txt -Value 'visible to inspection'; attrib +h .\\reports\\hidden.txt; (Get-ChildItem -LiteralPath .\\reports -File).Name -join ','; (Get-ChildItem -LiteralPath .\\reports -Force -File).Name -join ','");
  const lines = out.split('\n').filter(l => l.includes('hidden.txt') || l.includes('note.txt'));
  expect(lines.some(l => l.includes('note.txt') && !l.includes('hidden.txt'))).toBeTruthy();
  expect(lines.some(l => l.includes('hidden.txt'))).toBeTruthy();
  out = await run(page, 'attrib +r .\\reports\\hidden.txt; attrib .\\reports\\hidden.txt');
  expect(out).toMatch(/HR|RH/);
  await run(page, 'attrib -r -h .\\reports\\hidden.txt; attrib .\\reports\\hidden.txt');
  await check(page, 'Task 6');

  out = await run(page, "Copy-Item -LiteralPath .\\reports\\note.txt -Destination .\\reports\\copy.txt -Force; (Get-FileHash -LiteralPath .\\reports\\note.txt -Algorithm SHA256).Hash; (Get-FileHash -LiteralPath .\\reports\\copy.txt -Algorithm SHA256).Hash");
  const hashes = out.match(/[0-9A-F]{64}/g) || [];
  expect(hashes.length).toBeGreaterThanOrEqual(2);
  expect(hashes[0]).toBe(hashes[1]);
  expect(hashes[0]).not.toMatch(/^(.)\1+$/); // not a fake patterned hash
  await check(page, 'Task 7');

  out = await run(page, "Set-Content -LiteralPath .\\reports\\streams.txt -Value 'main content'; Set-Content -LiteralPath .\\reports\\streams.txt -Stream training -Value 'extra metadata'; Get-Content -LiteralPath .\\reports\\streams.txt -Stream training; Get-Item -LiteralPath .\\reports\\streams.txt -Stream * | Select-Object Stream | Format-Table | Out-String; Remove-Item -LiteralPath .\\reports\\streams.txt -Stream training; Get-Content -LiteralPath .\\reports\\streams.txt");
  expect(out).toContain('extra metadata');
  expect(out).toContain('training');
  expect(out).toContain('main content');
  await check(page, 'Task 8');

  out = await run(page, "Set-Content -LiteralPath .\\reports\\original.txt -Value 'original'; New-Item -ItemType HardLink -Path .\\reports\\alias.txt -Target .\\reports\\original.txt -Force | Out-Null; Add-Content -LiteralPath .\\reports\\alias.txt -Value 'changed through alias'; Get-Content -LiteralPath .\\reports\\original.txt; fsutil hardlink list C:\\WinLab\\Filesystem\\reports\\original.txt; New-Item -ItemType Directory -Path .\\archive -Force | Out-Null; New-Item -ItemType Junction -Path .\\archive-view -Target C:\\WinLab\\Filesystem\\archive -Force | Out-Null; (Get-Item -LiteralPath .\\archive-view).LinkType");
  expect(out).toContain('changed through alias');
  expect(out).toContain('original.txt');
  expect(out).toContain('alias.txt');
  expect(out).toContain('Junction');
  await check(page, 'Task 9');

  out = await run(page, '$env:SystemRoot; $env:USERPROFILE; $env:TEMP');
  expect(out).toContain('C:\\Windows');
  expect(out).toContain('C:\\Users\\labadmin');
  await run(page, "\"T9 USERPROFILE=$env:USERPROFILE TEMP=$env:TEMP\" | Add-Content -LiteralPath 'C:\\Users\\labadmin\\lab03-answers.txt'");
  await check(page, 'Task 10');

  // Investigation record generated from the real fixture: names,
  // attributes, SHA256 per file, hidden file, stream, -Force answer.
  out = await run(page, "$lines = Get-ChildItem -LiteralPath C:\\WinLab\\Filesystem\\review -Force -File | ForEach-Object { \"$($_.Name) SHA256 $((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash) attrs=$($_.Attributes)\" }; $lines += 'internal-notes.txt hidden'; $lines += 'summary.txt stream origin: ' + (Get-Content -LiteralPath C:\\WinLab\\Filesystem\\review\\summary.txt -Stream origin); $lines += 'Get-ChildItem -Force does not bypass access control; it only changes enumeration filtering.'; $lines | Set-Content -LiteralPath C:\\WinLab\\Filesystem\\review\\investigation.txt; Get-Content -LiteralPath C:\\WinLab\\Filesystem\\review\\investigation.txt");
  expect(out).toContain('internal-notes.txt hidden');
  expect(out).toContain('origin');
  await check(page, 'complete');
});

test('Lab 04 file access permissions', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-access');
  await openPowerShell(page);

  // Task 1: bob reads note.txt but cannot write it
  const psWin04 = await markWindow(page, /^Windows PowerShell$/, 'acc-ps');
  const bobWin04 = await runasCmd(page, psWin04, 'bob', 'AccBob');
  let out = await runCmdIn(bobWin04, 'type C:\\WinLab\\Research\\note.txt');
  expect(out).toContain('Research draft');
  out = await runCmdIn(bobWin04, 'echo Bob edit >> C:\\WinLab\\Research\\note.txt');
  expect(out).toContain('Access is denied');
  await closeTermWin(bobWin04);
  await check(page, 'Task 2');

  // Task 2: observe preset DACL as labadmin
  out = await run(page, "icacls C:\\WinLab\\Research\\note.txt");
  expect(out).toContain('BUILTIN\\Users:(I)(RX)');
  out = await run(page, "$acl = Get-Acl -LiteralPath 'C:\\WinLab\\Research\\note.txt'; $acl.Owner; $acl.AreAccessRulesProtected");
  expect(out).toContain('BUILTIN\\Administrators');
  expect(out).toContain('False');
  await check(page, 'Task 3');

  // GUI: Explorer -> note.txt Properties -> Security -> Advanced
  // (regression: Advanced button must open the dialog)
  await run(page, 'explorer');
  const explorer = page.locator('.win:visible').filter({ hasText: 'This PC' }).last();
  await expect(explorer).toBeVisible({ timeout: 30_000 });
  const address = explorer.getByRole('textbox', { name: 'address' });
  await address.fill('C:\\WinLab\\Research');
  await address.press('Enter');
  await expect(explorer.getByText('Text Document').first()).toBeVisible({ timeout: 30_000 });
  await explorer.getByText('note', { exact: true }).last().click({ button: 'right' });
  await page.getByText(/^(Properties|属性)$/).last().click();
  const props = page.locator('.dlg:visible, .win:visible').filter({ hasText: /Security|安全/ }).last();
  await expect(props).toBeVisible({ timeout: 30_000 });
  await props.getByText(/^(Security|安全)$/).first().click();
  await expect(props.getByText(/Group or user names|组或用户名/)).toBeVisible({ timeout: 30_000 });
  await props.getByRole('button', { name: /^(Advanced|高级)$/ }).click();
  const advanced = page.locator('.dlg:visible').filter({ hasText: /Advanced Security Settings|高级安全设置/ }).last();
  await expect(advanced).toBeVisible({ timeout: 30_000 });
  await expect(advanced.getByText(/^(Permissions|权限)$/).first()).toBeVisible();
  await expect(advanced.getByText(/^(Auditing|审核)$/).first()).toBeVisible();
  await expect(advanced.getByText(/^(Effective Access|有效访问)$/).first()).toBeVisible();
  await expect(advanced.getByText(/Owner|所有者/).first()).toBeVisible();
  await advanced.getByRole('button', { name: /^(Cancel|取消)$/ }).click();
  await expect(advanced).toHaveCount(0);
  await props.getByRole('button', { name: /^(Cancel|取消|OK|确定)$/ }).last().click();

  // Task 3: department permissions (elevated icacls; quoted for PS)
  await revealTaskbar(page);
  await page.getByRole('button', { name: 'Windows PowerShell' }).click();
  await elevate(page);
  out = await run(page, "icacls C:\\WinLab\\Research /grant 'ResearchReaders:(OI)(CI)RX'; icacls C:\\WinLab\\Research /grant 'ResearchEditors:(OI)(CI)M'; icacls C:\\WinLab\\Research /remove:g *S-1-5-32-545; icacls C:\\WinLab\\Research\\note.txt");
  expect(out).toMatch(/ResearchReaders:\(I\)\(RX\)/);
  expect(out).toMatch(/ResearchEditors:\(I\)\(M\)/);
  expect(out).not.toContain('BUILTIN\\Users');
  await check(page, 'Task 4');

  // Task 4: alice (Modify) creates/deletes but cannot change the DACL
  const elevWin04 = await markWindow(page, /Administrator:.*PowerShell/, 'acc-elev');
  const aliceWin04 = await runasCmd(page, elevWin04, 'alice', 'AccAlice');
  out = await runCmdIn(aliceWin04, 'echo alice-test > C:\\WinLab\\Research\\alice-test.txt & type C:\\WinLab\\Research\\alice-test.txt');
  expect(out).toContain('alice-test');
  out = await runCmdIn(aliceWin04, 'icacls C:\\WinLab\\Research\\note.txt /grant alice:F');
  expect(out).toContain('Access is denied');
  out = await runCmdIn(aliceWin04, 'del C:\\WinLab\\Research\\alice-test.txt');
  await closeTermWin(aliceWin04);
  out = await runPsIn(elevWin04, "(Get-Acl -LiteralPath 'C:\\WinLab\\Research\\note.txt').Owner");
  expect(out).toContain('BUILTIN\\Administrators');
  await check(page, 'Task 5');

  // Task 5: inheritance; check BEFORE removing charlie
  out = await runPsIn(elevWin04, "New-Item -ItemType Directory -Path C:\\WinLab\\Research\\Archive -Force | Out-Null; Set-Content -LiteralPath C:\\WinLab\\Research\\Archive\\old.txt -Value 'old research'; icacls C:\\WinLab\\Research\\Archive /inheritance:d; icacls C:\\WinLab\\Research /grant 'charlie:(OI)(CI)RX'; icacls C:\\WinLab\\Research\\note.txt; icacls C:\\WinLab\\Research\\Archive\\old.txt");
  expect(out).toMatch(/charlie:\(I\)\(RX\)/);
  const charlieWin = await runasCmd(page, elevWin04, 'charlie', 'AccCharlie');
  out = await runCmdIn(charlieWin, 'type C:\\WinLab\\Research\\note.txt');
  expect(out).toContain('Research draft');
  out = await runCmdIn(charlieWin, 'type C:\\WinLab\\Research\\Archive\\old.txt');
  expect(out).toContain('Access is denied');
  await closeTermWin(charlieWin);
  await check(page, 'Task 6');
  await runPsIn(elevWin04, 'icacls C:\\WinLab\\Research /remove:g charlie');

  // Task 6: allow + deny; bob re-logs on, reads, append denied.
  // Check BEFORE cleanup.
  out = await runPsIn(elevWin04, 'Add-LocalGroupMember -Group ResearchEditors -Member bob; icacls C:\\WinLab\\Research\\note.txt /deny bob:W; icacls C:\\WinLab\\Research\\note.txt');
  expect(out).toMatch(/bob:\(DENY\)\(W\)/);
  const bobWin04b = await runasCmd(page, elevWin04, 'bob', 'AccBobDeny');
  out = await runCmdIn(bobWin04b, 'type C:\\WinLab\\Research\\note.txt');
  expect(out).toContain('Research draft');
  out = await runCmdIn(bobWin04b, 'echo Bob edit >> C:\\WinLab\\Research\\note.txt');
  expect(out).toContain('Access is denied');
  await closeTermWin(bobWin04b);
  await check(page, 'Task 7');

  // Task 7: cleanup + owner
  out = await runPsIn(elevWin04, "icacls C:\\WinLab\\Research\\note.txt /remove:d bob; Remove-LocalGroupMember -Group ResearchEditors -Member bob; (Get-Acl -LiteralPath 'C:\\WinLab\\Research\\note.txt').Owner; icacls C:\\WinLab\\Research\\note.txt");
  expect(out).toContain('BUILTIN\\Administrators');
  expect(out).not.toContain('DENY');
  await check(page, 'Task 8');

  // Task 8: SDDL + effective-access evidence line
  out = await runPsIn(elevWin04, "(Get-Acl -LiteralPath 'C:\\WinLab\\Research\\note.txt').Sddl");
  expect(out).toMatch(/O:S-1-5-32-544G:[^D]*D:/);
  await runPsIn(elevWin04, "'T8 owner S-1-5-32-544 bob read yes write no, alice modify yes' | Set-Content -LiteralPath 'C:\\Users\\labadmin\\lab04-answers.txt'");
  await check(page, 'Task 9');

  // Task 9: investigate as bob (read public, append draft, denied old)
  out = await runPsIn(elevWin04, "(Get-LocalUser -Name bob).SID.Value");
  const bobSid = (out.match(/S-1-5-21-[\d-]+/) || [])[0];
  expect(bobSid).toBeTruthy();
  const bobWin04c = await runasCmd(page, elevWin04, 'bob', 'AccBobReview');
  out = await runCmdIn(bobWin04c, 'type C:\\WinLab\\Review\\public.txt');
  expect(out).toContain('public review content');
  out = await runCmdIn(bobWin04c, 'echo review-test >> C:\\WinLab\\Review\\draft.txt & type C:\\WinLab\\Review\\draft.txt');
  expect(out).toContain('review-test');
  out = await runCmdIn(bobWin04c, 'type C:\\WinLab\\Review\\archive\\old.txt');
  expect(out).toContain('Access is denied');
  await runCmdIn(bobWin04c,
    `echo public.txt read ok explicit R bob ${bobSid} > C:\\Users\\bob\\lab04-investigation.txt`
    + ` & echo draft.txt append ok explicit M bob ${bobSid} >> C:\\Users\\bob\\lab04-investigation.txt`
    + ` & echo archive\\old.txt read denied inherited administrators only bob ${bobSid} >> C:\\Users\\bob\\lab04-investigation.txt`);
  await closeTermWin(bobWin04c);
  await check(page, 'complete');
});

/* Lab 05: processes. Expected values per Microsoft docs:
 * - Get-Process returns System.Diagnostics.Process objects (Id,
 *   ProcessName, SessionId, WorkingSet64, CPU cumulative seconds);
 *   command line / parent PID come from Win32_Process via CIM.
 * - tasklist default columns: Image Name, PID, Session Name,
 *   Session#, Mem Usage; /v adds Status, User Name, CPU Time,
 *   Window Title.
 * - whoami /groups shows Mandatory Label S-1-16-8192 (Medium) in a
 *   filtered token and S-1-16-12288 (High) when elevated.
 * - FileShare.None makes other opens fail with a sharing violation
 *   until Dispose; Stop-Process on another user's process fails with
 *   Access is denied for a standard user. */
function termWindow(page: Page, title: string | RegExp): Locator {
  return page.locator('.win:visible')
    .filter({ has: page.locator('.win-title', { hasText: title }) }).last();
}

/** Tag a window element so later title changes (nested shell) keep it
 * addressable. */
async function markWindow(page: Page, title: string, mark: string): Promise<Locator> {
  await termWindow(page, title).evaluate((el, m) => { (el as HTMLElement).dataset.e2e = m; }, mark);
  return page.locator(`.win[data-e2e="${mark}"]`);
}

async function typeIn(page: Page, title: string | RegExp, line: string) {
  const win = termWindow(page, title);
  await expect(win).toBeVisible({ timeout: 30_000 });
  const kbd = win.locator('.term-kbd');
  await kbd.fill(line);
  await kbd.press('Enter');
  return win;
}


function psWindow(page: Page): Locator {
  return page.locator('.win:visible')
    .filter({ has: page.locator('.win-title', { hasText: /^Windows PowerShell$/ }) }).first();
}

/** run() variant pinned to the main PowerShell window (Lab 05 opens
 * several CMD windows; the last visible terminal is not PowerShell). */
async function runPs(page: Page, line: string): Promise<string> {
  const marker = 'DONE' + (++markerSeq) + 'X';
  const t = psWindow(page).locator('.term-page:visible').last();
  const kbd = t.locator('.term-kbd');
  await kbd.fill('cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
  await kbd.press('Enter');
  await expect(t).toContainText(marker, { timeout: 30_000 });
  return t.innerText();
}

async function typeInWin(win: Locator, line: string) {
  await expect(win).toBeVisible({ timeout: 30_000 });
  const kbd = win.locator('.term-kbd').last();
  await kbd.fill(line);
  await kbd.press('Enter');
  return win;
}

test('Lab 05 processes', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-processes');
  await openPowerShell(page);

  // Task 1: two cmd instances, close A, B stays
  await runPs(page, "Start-Process cmd -ArgumentList '/d','/k','title','WinLab-A'; Start-Process cmd -ArgumentList '/d','/k','title','WinLab-B'");
  await expect(termWindow(page, 'WinLab-A')).toBeVisible({ timeout: 30_000 });
  await expect(termWindow(page, 'WinLab-B')).toBeVisible({ timeout: 30_000 });
  let out = await runPs(page, "Get-Process -Name cmd | Select-Object Id, ProcessName, Path | Format-Table -AutoSize | Out-String -Width 200");
  expect(out).toContain('C:\\Windows\\System32\\cmd.exe');
  await typeIn(page, 'WinLab-A', 'exit');
  await expect(page.locator('.win-title', { hasText: /^WinLab-A$/ })).toHaveCount(0, { timeout: 30_000 });
  await check(page, 'Task 2');

  // Task 2: enumerate with tasklist + Get-Process
  out = await runPs(page, 'tasklist /fi "IMAGENAME eq cmd.exe"');
  expect(out).toContain('Image Name');
  expect(out).toContain('cmd.exe');
  expect(out).toContain('Console');
  out = await runPs(page, "Get-Process -Name cmd | Select-Object Id, ProcessName, SessionId, WorkingSet64 | Format-Table -AutoSize | Out-String -Width 200");
  expect(out).toContain('SessionId');
  await runPs(page, "$b = Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'title WinLab-B$' }; \"T2 pid=$($b.ProcessId) session=$($b.SessionId)\" | Set-Content -LiteralPath 'C:\\Users\\labadmin\\lab05-answers.txt'");
  await check(page, 'Task 3');

  // Task 3: command line via CIM + signature
  out = await runPs(page, "Get-CimInstance -ClassName Win32_Process -Filter \"Name = 'cmd.exe'\" | Select-Object ProcessId, ExecutablePath, CommandLine | Format-List | Out-String -Width 200");
  expect(out).toContain('title WinLab-B');
  expect(out).toContain('C:\\Windows\\System32\\cmd.exe');
  out = await runPs(page, "Get-AuthenticodeSignature -FilePath \"$env:windir\\System32\\cmd.exe\" | Select-Object Status | Format-List | Out-String");
  expect(out).toContain('Valid');
  await runPs(page, "'T3 C:\\Windows\\System32\\cmd.exe /k title WinLab-B signature Valid' | Add-Content -LiteralPath 'C:\\Users\\labadmin\\lab05-answers.txt'");
  await check(page, 'Task 4');

  // Task 4: nested PowerShell child of WinLab-B
  const winB = await markWindow(page, 'WinLab-B', 'winb');
  await typeInWin(winB, 'powershell.exe -NoProfile -NoExit');
  await expect(winB).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
  await typeInWin(winB, '$p = Get-CimInstance Win32_Process -Filter "ProcessId = $PID"; $p.ParentProcessId; (Get-CimInstance Win32_Process -Filter "ProcessId = $($p.ParentProcessId)").CommandLine');
  await expect(winB).toContainText('title WinLab-B', { timeout: 30_000 });
  await typeInWin(winB, 'exit');
  // Child must be gone from the live list (history only) before check.
  await expect(winB).toContainText(/>[^>]*$/, { timeout: 30_000 });
  await page.waitForTimeout(1500);
  await check(page, 'Task 5');

  // Task 5: runas bob
  const psWin = psWindow(page).locator('.term-page:visible').last();
  await psWin.locator('.term-kbd').fill('runas /user:WS01\\bob "cmd.exe /d /k title WinLab-Bob"');
  await psWin.locator('.term-kbd').press('Enter');
  await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
  await psWin.locator('.term-kbd').fill('WinLab2026!');
  await psWin.locator('.term-kbd').press('Enter');
  await expect(termWindow(page, 'WinLab-Bob')).toBeVisible({ timeout: 30_000 });
  const bobWin = await typeIn(page, 'WinLab-Bob', 'whoami /user');
  await expect(bobWin).toContainText(/ws01\\bob\s+S-1-5-21-[\d-]+-1004/, { timeout: 30_000 });
  out = await runPs(page, "Get-CimInstance Win32_Process -Filter \"Name = 'cmd.exe'\" | Where-Object { $_.CommandLine -match 'WinLab-Bob' } | ForEach-Object { Invoke-CimMethod -InputObject $_ -MethodName GetOwner } | Format-List | Out-String");
  expect(out).toContain('bob');
  expect(out).toMatch(/ReturnValue\s*:\s*0/);
  await check(page, 'Task 6');

  // Task 6: session + integrity (ordinary B = Medium, elevated = High)
  const winB2 = await typeInWin(page.locator('.win[data-e2e="winb"]'), 'whoami /groups');
  await expect(winB2).toContainText('S-1-16-8192', { timeout: 30_000 });
  await typeInWin(psWindow(page), 'Start-Process cmd -Verb RunAs');
  const yes = page.getByRole('button', { name: /^(Yes|是)$/ });
  await expect(yes).toBeVisible({ timeout: 30_000 });
  await yes.click();
  const elevWin = await typeIn(page, /Administrator:.*(Command Prompt|cmd)/, 'whoami /groups');
  await expect(elevWin).toContainText('S-1-16-12288', { timeout: 30_000 });
  await check(page, 'Task 7');

  // Task 7: handle sharing conflict, dispose, read, delete
  out = await runPs(page, "$path = Join-Path $env:TEMP 'winlab-handle.txt'; Set-Content -LiteralPath $path -Value 'training'; $f = [System.IO.File]::Open($path, 'Open', 'Read', 'None'); try { Get-Content -LiteralPath $path -ErrorAction Stop; 'READ-OK' } catch { 'SHARING-BLOCKED' }; $f.Dispose(); Get-Content -LiteralPath $path; Remove-Item -LiteralPath $path");
  expect(out).toContain('SHARING-BLOCKED');
  expect(out).not.toContain('READ-OK');
  expect(out).toContain('training');
  await check(page, 'Task 8');

  // Task 8: alice cannot terminate bob's process
  await psWin.locator('.term-kbd').fill('runas /user:WS01\\alice powershell.exe');
  await psWin.locator('.term-kbd').press('Enter');
  await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
  await psWin.locator('.term-kbd').fill('WinLab2026!');
  await psWin.locator('.term-kbd').press('Enter');
  const aliceWin = termWindow(page, /^Windows PowerShell$/);
  await expect(aliceWin).toContainText('PS C:\\Users\\alice>', { timeout: 30_000 });
  await page.waitForTimeout(1000);
  await typeInWin(aliceWin, "$bobPid = (Get-CimInstance Win32_Process -Filter \"Name = 'cmd.exe'\" | Where-Object { $_.CommandLine -match 'WinLab-Bob' }).ProcessId; Get-Process -Id $bobPid | Select-Object Id, ProcessName; try { Stop-Process -Id $bobPid -ErrorAction Stop; 'KILL'+'ED' } catch { 'DENIED' }");
  await expect(aliceWin).toContainText('DENIED', { timeout: 30_000 });
  await expect(aliceWin).not.toContainText(/\nKILLED\b/);
  await check(page, 'Task 9');
  await typeIn(page, 'WinLab-Bob', 'exit');

  // Task 9: fixture investigation + Task Manager Details columns
  out = await runPs(page, "Get-CimInstance -ClassName Win32_Process -Filter \"Name = 'cmd.exe'\" | Where-Object { $_.CommandLine -match 'WinLab-Review' } | Select-Object ProcessId, ParentProcessId, CommandLine, SessionId | Format-List | Out-String -Width 200");
  expect(out).toContain('WinLab-Review-1');
  expect(out).toContain('WinLab-Review-2');
  expect(out).toContain('WinLab-Review-3');
  out = await runPs(page, "$lines = Get-CimInstance -ClassName Win32_Process -Filter \"Name = 'cmd.exe'\" | Where-Object { $_.CommandLine -match 'WinLab-Review' } | ForEach-Object { $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner; \"$($_.ProcessId) $($_.CommandLine) $($o.User) session $($_.SessionId) parent $($_.ParentProcessId)\" }; $lines | Set-Content -LiteralPath 'C:\\Users\\labadmin\\lab05-investigation.txt'; Get-Content -LiteralPath 'C:\\Users\\labadmin\\lab05-investigation.txt'");
  expect(out).toContain('WinLab-Review-1');
  await runPs(page, 'taskmgr');
  const tm = page.locator('.win:visible').filter({ hasText: /Task Manager|任务管理器/ }).last();
  await expect(tm).toBeVisible({ timeout: 30_000 });
  await tm.getByText(/^(Details|详细信息)$/).first().click();
  await expect(tm.getByText('Command line')).toBeVisible({ timeout: 30_000 });
  await expect(tm.getByText(/WinLab-Review-1/).first()).toBeVisible({ timeout: 30_000 });
  await check(page, 'complete');
});

/* Lab 06: UAC. Expected values per Microsoft docs:
 * - Filtered token: Administrators S-1-5-32-544 deny-only, Medium
 *   S-1-16-8192; elevated: enabled, High S-1-16-12288, same user SID.
 * - Defaults: EnableLUA=1, ConsentPromptBehaviorAdmin=5,
 *   ConsentPromptBehaviorUser=3, PromptOnSecureDesktop=1,
 *   FilterAdministratorToken=0. [UAC group policy settings]
 * - icacls /setintegritylevel H sets High mandatory label; No Write
 *   Up blocks Medium writes even when DACL allows Modify. [icacls/MIC] */
async function signOutIn(page: Page, user: string, password: string) {
  await page.getByTitle('Start', { exact: true }).click();
  await page.locator('.start-user').click();
  await page.locator('.menu-item').getByText(/^(Sign out|注销)$/).click();
  const login = page.locator('#overlays .overlay.login, #overlays .overlay.lock').last();
  await expect(login).toBeVisible({ timeout: 30_000 });
  const other = login.getByText(/Other user|其他用户/);
  if (await other.count() && await other.first().isVisible()) await other.first().click();
  const userIn = login.locator('input:not([type="password"])').first();
  if (await userIn.count() && await userIn.isVisible()) await userIn.fill(user);
  await login.getByPlaceholder('Password', { exact: true }).fill(password);
  await login.getByTitle('Submit').click();
  await expect(page.locator('#taskbar')).toBeVisible({ timeout: 30_000 });
}

test('Lab 06 UAC', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-uac');
  await openPowerShell(page);

  // Task 1: filtered token denied write to Protected
  let out = await runPs(page, 'whoami /groups | Select-String "S-1-5-32-544|S-1-16-8192" | Out-String -Width 200');
  expect(out).toContain('S-1-5-32-544');
  expect(out).toContain('deny only');
  expect(out).toContain('S-1-16-8192');
  out = await runPs(page, "try { Set-Content -LiteralPath 'C:\\WinLab\\Protected\\normal.txt' -Value normal -ErrorAction Stop; 'WR'+'OTE' } catch { 'DENIED' }; Get-ChildItem C:\\WinLab\\Protected | Out-String");
  expect(out).toContain('DENIED');
  expect(out).not.toContain('WROTE');
  out = await runPs(page, 'net localgroup Administrators');
  expect(out).toContain('labadmin');
  await check(page, 'Task 2');

  // Task 2: consent elevation writes
  await typeInWin(psWindow(page), 'Start-Process powershell -Verb RunAs');
  let yes = page.getByRole('button', { name: /^(Yes|是)$/ });
  await expect(yes).toBeVisible({ timeout: 30_000 });
  await yes.click();
  const elevWin = termWindow(page, /Administrator:.*PowerShell/);
  await expect(elevWin).toBeVisible({ timeout: 30_000 });
  await markWindow(page, /Administrator:.*PowerShell/, 'uac-elev');
  await typeInWin(page.locator('.win[data-e2e="uac-elev"]'),
    "whoami /groups | Select-String 'S-1-16-12288'; Set-Content -LiteralPath 'C:\\WinLab\\Protected\\elevated.txt' -Value elevated; Get-Content -LiteralPath 'C:\\WinLab\\Protected\\elevated.txt'");
  await expect(page.locator('.win[data-e2e="uac-elev"]')).toContainText('S-1-16-12288', { timeout: 30_000 });
  await expect(page.locator('.win[data-e2e="uac-elev"]')).toContainText('elevated', { timeout: 30_000 });
  await check(page, 'Task 3');

  // Task 3: dual token + child processes inherit each token level
  out = await runPs(page, 'whoami /user');
  expect(out).toMatch(/ws01\\labadmin\s+S-1-5-21-/);
  await typeInWin(psWindow(page), 'Start-Process powershell');
  await page.waitForTimeout(1500);
  await typeInWin(page.locator('.win[data-e2e="uac-elev"]'), 'Start-Process powershell');
  await page.waitForTimeout(1500);
  await check(page, 'Task 4');

  // Task 4: integrity label, Medium append denied despite Modify DACL
  await typeInWin(page.locator('.win[data-e2e="uac-elev"]'),
    "Set-Content -LiteralPath 'C:\\WinLab\\integrity.txt' -Value integrity; icacls C:\\WinLab\\integrity.txt /grant '*S-1-5-32-545:(M)'; icacls C:\\WinLab\\integrity.txt /setintegritylevel H; icacls C:\\WinLab\\integrity.txt");
  await expect(page.locator('.win[data-e2e="uac-elev"]')).toContainText('High Mandatory Level', { timeout: 30_000 });
  out = await runPs(page, "Get-Content -LiteralPath 'C:\\WinLab\\integrity.txt'; try { Add-Content -LiteralPath 'C:\\WinLab\\integrity.txt' -Value test -ErrorAction Stop; 'APP'+'ENDED' } catch { 'MIC-DENIED' }");
  expect(out).toContain('integrity');
  expect(out).toContain('MIC-DENIED');
  expect(out).not.toContain('APPENDED');
  await typeInWin(page.locator('.win[data-e2e="uac-elev"]'),
    "Add-Content -LiteralPath 'C:\\WinLab\\integrity.txt' -Value 'high append'; Get-Content -LiteralPath 'C:\\WinLab\\integrity.txt'");
  await expect(page.locator('.win[data-e2e="uac-elev"]')).toContainText('high append', { timeout: 30_000 });
  out = await runPs(page, 'icacls C:\\WinLab\\integrity.txt');
  expect(out).toContain('BUILTIN\\Users:(M)');
  await check(page, 'Task 5');

  // Task 5: bob credential elevation
  await signOutIn(page, 'bob', 'WinLab2026!');
  await openPowerShell(page);
  out = await runPs(page, 'whoami');
  expect(out).toContain('ws01\\bob');
  await typeInWin(psWindow(page), 'Start-Process powershell -Verb RunAs');
  const no = page.getByRole('button', { name: /^(No|否)$/ });
  await expect(no).toBeVisible({ timeout: 30_000 });
  await no.click();
  await typeInWin(psWindow(page), 'Start-Process powershell -Verb RunAs');
  const uacDlg = page.locator('.uac-dlg');
  const userIn = uacDlg.getByPlaceholder(/User name|用户名/);
  await expect(userIn).toBeVisible({ timeout: 30_000 });
  await userIn.fill('labadmin');
  await uacDlg.getByPlaceholder('Password', { exact: true }).fill(ADMIN_PW);
  yes = uacDlg.getByRole('button', { name: /^(Yes|是)$/ });
  await expect(yes).toBeEnabled({ timeout: 30_000 });
  await yes.click();
  const bobElev = termWindow(page, /Administrator:.*PowerShell/);
  await expect(bobElev).toBeVisible({ timeout: 30_000 });
  await typeInWin(bobElev, 'whoami');
  await expect(bobElev).toContainText('ws01\\labadmin', { timeout: 30_000 });
  await check(page, 'Task 6');

  // Task 6: back to labadmin, cancel then approve RunAs
  await signOutIn(page, 'labadmin', ADMIN_PW);
  await openPowerShell(page);
  await typeInWin(psWindow(page), 'Start-Process cmd -Verb RunAs');
  await expect(page.getByRole('button', { name: /^(No|否)$/ })).toBeVisible({ timeout: 30_000 });
  await page.getByRole('button', { name: /^(No|否)$/ }).click();
  await typeInWin(psWindow(page), 'Start-Process cmd -Verb RunAs');
  yes = page.getByRole('button', { name: /^(Yes|是)$/ });
  await expect(yes).toBeVisible({ timeout: 30_000 });
  await yes.click();
  const elevCmd = termWindow(page, /Administrator:.*(Command Prompt|cmd)/);
  await expect(elevCmd).toBeVisible({ timeout: 30_000 });
  await typeInWin(elevCmd, 'whoami /groups');
  await expect(elevCmd).toContainText('S-1-16-12288', { timeout: 30_000 });
  await check(page, 'Task 7');

  // Task 7: policy registry values + secpol GUI opens
  out = await runPs(page, "Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' | Select-Object EnableLUA, ConsentPromptBehaviorAdmin, ConsentPromptBehaviorUser, PromptOnSecureDesktop, FilterAdministratorToken | Format-List | Out-String");
  expect(out).toMatch(/EnableLUA\s*:\s*1/);
  expect(out).toMatch(/ConsentPromptBehaviorAdmin\s*:\s*5/);
  expect(out).toMatch(/ConsentPromptBehaviorUser\s*:\s*3/);
  expect(out).toMatch(/PromptOnSecureDesktop\s*:\s*1/);
  expect(out).toMatch(/FilterAdministratorToken\s*:\s*0/);
  await runPs(page, "$p = Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'; \"T7 EnableLUA=$($p.EnableLUA) ConsentPromptBehaviorAdmin=$($p.ConsentPromptBehaviorAdmin) ConsentPromptBehaviorUser=$($p.ConsentPromptBehaviorUser) PromptOnSecureDesktop=$($p.PromptOnSecureDesktop) FilterAdministratorToken=$($p.FilterAdministratorToken)\" | Set-Content -LiteralPath 'C:\\Users\\labadmin\\lab06-answers.txt'");
  await runPs(page, 'secpol.msc');
  await expect(page.locator('.win:visible').filter({ hasText: /Local Security Policy|本地安全策略|Local Group Policy/ }).last())
    .toBeVisible({ timeout: 30_000 });
  await check(page, 'Task 8');

  // Task 8: rebuild three windows + evidence table
  out = await runPs(page, 'dir C:\\WinLab\\Protected; icacls C:\\WinLab\\integrity.txt');
  expect(out).toContain('elevated.txt');
  expect(out).toContain('High Mandatory Level');
  const bobWin06 = await runasCmd(page, psWindow(page), 'bob', 'UacBob');
  out = await runCmdIn(bobWin06, 'whoami /user');
  expect(out).toMatch(/ws01\\bob\s+S-1-5-21-/);
  await runPs(page, "$a = (Get-LocalUser -Name labadmin).SID.Value; $b = (Get-LocalUser -Name bob).SID.Value; @(\"labadmin ordinary $a Medium Administrators deny only (filtered token)\", \"labadmin elevated $a High Administrators enabled\", \"bob ordinary $b Medium\", 'Group membership is not process permission: the filtered token marks Administrators deny-only; High integrity still must pass the object DACL.') | Set-Content -LiteralPath 'C:\\Users\\labadmin\\lab06-investigation.txt'");
  await check(page, 'complete');
});

/* Lab 07: services. Expected values per Microsoft docs:
 * - sc.exe query STATE 4 RUNNING / 1 STOPPED, TYPE 10 own / 20 share;
 *   qc START_TYPE 2 AUTO_START (DELAYED) / 3 DEMAND_START / 4 DISABLED.
 * - Disabled service start fails 1058; stopping with running
 *   dependents fails 1051 without -Force. [sc / Stop-Service]
 * - Win32_Service ProcessId 0 when stopped; StartMode Auto/Manual.
 * - Service-object DACL: standard user query allowed, stop denied. */
test('Lab 07 services', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-services');
  await openPowerShell(page);

  // Task 1: EventLog shared/running + services.msc GUI tabs
  let out = await runPs(page, 'sc.exe query EventLog');
  expect(out).toContain('20  WIN32_SHARE_PROCESS');
  expect(out).toContain('4  RUNNING');
  await runPs(page, 'services.msc');
  const svcWin = page.locator('.win:visible').filter({ hasText: /Services \(Local\)|服务/ }).last();
  await expect(svcWin).toBeVisible({ timeout: 30_000 });
  await expect(svcWin.getByText('WinLab 教学服务').first()).toBeVisible({ timeout: 30_000 });
  await svcWin.getByText('WinLab 教学服务').first().dblclick();
  const props = page.locator('.dlg:visible, .win:visible').filter({ hasText: /WinLabDemo/ }).last();
  await expect(props).toBeVisible({ timeout: 30_000 });
  for (const tab of [/^(General|常规)$/, /^(Log On|登录)$/, /^(Recovery|恢复)$/, /^(Dependencies|依存关系)$/]) {
    await expect(props.getByText(tab).first()).toBeVisible();
  }
  await props.getByRole('button', { name: /^(Cancel|取消|OK|确定)$/ }).last().click();
  await check(page, 'Task 2');

  // Task 2: enumerate with two tools, stopped object exists with ProcessId 0
  await runPs(page, 'sc.exe query type= service state= all | Select-String WinLabDemo');
  await runPs(page, 'Get-Service -Name WinLabDemo');
  out = await runPs(page, "Get-CimInstance -ClassName Win32_Service -Filter \"Name='WinLabDemo'\" | Select-Object Name, State, StartMode, StartName, PathName, ProcessId | Format-List | Out-String -Width 200");
  expect(out).toMatch(/State\s*:\s*Stopped/);
  expect(out).toMatch(/StartMode\s*:\s*Manual/);
  expect(out).toContain('NT AUTHORITY\\LocalService');
  expect(out).toContain('C:\\WinLab\\Service\\WinLabDemo.exe');
  expect(out).toMatch(/ProcessId\s*:\s*0/);
  await check(page, 'Task 3');

  // Task 3: elevated start, PID association, shared host same PID
  await elevate(page);
  const elevWin = termWindow(page, /Administrator:.*PowerShell/);
  await expect(elevWin).toBeVisible({ timeout: 30_000 });
  const runElev = async (line: string): Promise<string> => {
    const marker = 'DONE' + (++markerSeq) + 'X';
    const t = elevWin.locator('.term-page:visible').last();
    const kbd = t.locator('.term-kbd');
    await kbd.fill('cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
    await kbd.press('Enter');
    await expect(t).toContainText(marker, { timeout: 30_000 });
    return t.innerText();
  };
  out = await runElev('Start-Service -Name WinLabDemo; sc.exe queryex WinLabDemo');
  expect(out).toContain('4  RUNNING');
  expect(out).toMatch(/PID\s*:\s*[1-9]\d*/);
  out = await runElev('tasklist /svc /fi "imagename eq svchost.exe"');
  expect(out).toContain('WinLabHostA');
  expect(out).toContain('WinLabHostB');
  await check(page, 'Task 4');

  // Task 4: startup type vs state, disabled 1058, restore manual
  out = await runElev('Stop-Service -Name WinLabDemo; Set-Service -Name WinLabDemo -StartupType Automatic; Get-Service WinLabDemo | Select-Object Name, Status, StartType | Format-List | Out-String');
  expect(out).toMatch(/Status\s*:\s*Stopped/);
  expect(out).toMatch(/StartType\s*:\s*Automatic/);
  out = await runElev("Set-Service -Name WinLabDemo -StartupType Disabled; sc.exe start WinLabDemo; Set-Service -Name WinLabDemo -StartupType Manual; Start-Service -Name WinLabDemo; Get-Service WinLabDemo | Select-Object Status, StartType | Format-List | Out-String");
  expect(out).toContain('1058');
  expect(out).toMatch(/Status\s*:\s*Running/);
  expect(out).toMatch(/StartType\s*:\s*Manual/);
  await check(page, 'Task 5');

  // Task 5: service identity LocalService vs operator labadmin
  out = await runElev("$s = Get-CimInstance Win32_Service -Filter \"Name='WinLabDemo'\"; $p = Get-CimInstance Win32_Process -Filter \"ProcessId=$($s.ProcessId)\"; Invoke-CimMethod -InputObject $p -MethodName GetOwner | Format-List | Out-String; whoami");
  expect(out).toMatch(/LOCAL SERVICE|LocalService/i);
  expect(out).toContain('ws01\\labadmin');
  await check(page, 'Task 6');

  // Task 6: registry mirror matches SCM config
  out = await runElev('sc.exe qc WinLabDemo; reg query "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinLabDemo"');
  expect(out).toContain('3   DEMAND_START');
  expect(out).toContain('C:\\WinLab\\Service\\WinLabDemo.exe');
  expect(out).toContain('NT AUTHORITY\\LocalService');
  expect(out).toMatch(/Start\s+REG_DWORD\s+0x0*3\b/);
  await check(page, 'Task 7');

  // Task 7: dependencies both directions
  out = await runElev('Get-Service -Name EventLog -DependentServices | Select-Object -ExpandProperty Name; Get-Service -Name WinLabReport -RequiredServices | Select-Object -ExpandProperty Name');
  expect(out).toContain('WinLabReport');
  expect(out).toContain('EventLog');
  await check(page, 'Task 8');

  // Task 8: alice query ok, sdshow, file RX, stop denied; admin restart
  const psWin = psWindow(page).locator('.term-page:visible').last();
  await psWin.locator('.term-kbd').fill('runas /user:WS01\\alice "cmd.exe /d /k title WinLab-Alice"');
  await psWin.locator('.term-kbd').press('Enter');
  await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
  await psWin.locator('.term-kbd').fill('WinLab2026!');
  await psWin.locator('.term-kbd').press('Enter');
  const aliceWin = await typeIn(page, 'WinLab-Alice', 'sc.exe query WinLabDemo & sc.exe sdshow WinLabDemo & icacls C:\\WinLab\\Service\\WinLabDemo.exe & sc.exe stop WinLabDemo');
  await expect(aliceWin).toContainText('4  RUNNING', { timeout: 30_000 });
  await expect(aliceWin).toContainText('D:(A;;', { timeout: 30_000 });
  await expect(aliceWin).toContainText('BUILTIN\\Users:(RX)', { timeout: 30_000 });
  await expect(aliceWin).toContainText(/FAILED 5|Access is denied/, { timeout: 30_000 });
  await typeIn(page, 'WinLab-Alice', 'exit');
  out = await runElev('sc.exe stop WinLabDemo; sc.exe start WinLabDemo; sc.exe query WinLabDemo');
  expect(out).toContain('4  RUNNING');
  await check(page, 'Task 9');

  // Task 9: independent investigation of WinLabReport
  out = await runElev("Get-CimInstance -ClassName Win32_Service -Filter \"Name='WinLabReport'\" | Select-Object Name, DisplayName, State, StartMode, StartName, PathName, ProcessId | Format-List | Out-String -Width 200; icacls C:\\WinLab\\Service\\WinLabReport.exe");
  expect(out).toMatch(/State\s*:\s*Running/);
  expect(out).toContain('NT AUTHORITY\\NetworkService');
  expect(out).toContain('C:\\WinLab\\Service\\WinLabReport.exe');
  expect(out).toMatch(/ProcessId\s*:\s*[1-9]\d*/);
  expect(out).toContain('BUILTIN\\Users:(RX)');
  await runElev('sc.exe sdshow WinLabReport');
  await runElev("echo 'T9 Running Manual Network Service C:\\WinLab\\Service\\WinLabReport.exe' >> C:\\Users\\labadmin\\lab07-answers.txt");
  await check(page, 'complete');
});

/* Lab 08: registry. Expected values per Microsoft docs:
 * - reg query prints key path, then "name    TYPE    data"; DWORD as
 *   0x<hex>; missing key/value errors and returns 1. [reg query]
 * - HKCU is the caller's hive; HKU\<SID> reaches the same loaded hive.
 * - New-ItemProperty -PropertyType DWord/ExpandString/MultiString/
 *   Binary map to REG_DWORD/REG_EXPAND_SZ/REG_MULTI_SZ/REG_BINARY;
 *   ExpandString expands on read, raw data keeps %TEMP%. [about_Registry_Provider]
 * - Users have ReadKey on HKLM\SOFTWARE; SetValue/CreateSubKey need an
 *   explicit grant. [Registry key security and access rights]
 * - /reg:32 redirects HKLM\SOFTWARE to WOW6432Node. [WOW64 registry]
 * - reg export/import merge; import does not delete extra values. */
test('Lab 08 registry', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-registry');
  await openPowerShell(page);

  // Task 1: regedit GUI + reg query agree on CurrentBuild REG_SZ
  await runPs(page, 'regedit');
  const regWin = page.locator('.win:visible').filter({ hasText: /Registry Editor/ }).last();
  await expect(regWin).toBeVisible({ timeout: 30_000 });
  await expect(regWin.locator('.re-list')).toContainText('CurrentBuild', { timeout: 30_000 });
  await expect(regWin.locator('.re-list')).toContainText('REG_SZ');
  let out = await runPs(page, 'reg query "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion" /v CurrentBuild');
  expect(out).toMatch(/CurrentBuild\s+REG_SZ\s+26100/);
  await check(page, 'Task 2');

  // Task 2: alice HKCU Blue, bob Green, HKU\<SID> same hive
  const psWin = psWindow(page).locator('.term-page:visible').last();
  const runasCmd = async (user: string, title: string) => {
    await psWin.locator('.term-kbd').fill(`runas /user:WS01\\${user} "cmd.exe /d /k title ${title}"`);
    await psWin.locator('.term-kbd').press('Enter');
    await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
    await psWin.locator('.term-kbd').fill('WinLab2026!');
    await psWin.locator('.term-kbd').press('Enter');
    const win = termWindow(page, title);
    await expect(win).toBeVisible({ timeout: 30_000 });
    return win;
  };
  const aliceCmd = await runasCmd('alice', 'WinLab-AliceReg');
  await typeIn(page, 'WinLab-AliceReg', 'whoami /user & reg add "HKCU\\Software\\WinLab\\Registry" /v Theme /t REG_SZ /d Blue /f & reg query "HKCU\\Software\\WinLab\\Registry" /v Theme');
  await expect(aliceCmd).toContainText(/Theme\s+REG_SZ\s+Blue/, { timeout: 30_000 });
  const aliceSid = (await aliceCmd.innerText()).match(/S-1-5-21-[\d-]+/)?.[0];
  expect(aliceSid).toBeTruthy();
  await typeIn(page, 'WinLab-AliceReg', `reg query "HKU\\${aliceSid}\\Software\\WinLab\\Registry" /v Theme`);
  await expect(aliceCmd).toContainText(new RegExp(`HKEY_USERS\\\\${aliceSid}`), { timeout: 30_000 });
  const bobCmd = await runasCmd('bob', 'WinLab-BobReg');
  await typeIn(page, 'WinLab-BobReg', 'reg query "HKCU\\Software\\WinLab\\Registry" /v Theme & reg add "HKCU\\Software\\WinLab\\Registry" /v Theme /t REG_SZ /d Green /f & reg query "HKCU\\Software\\WinLab\\Registry" /v Theme');
  await expect(bobCmd).toContainText(/Theme\s+REG_SZ\s+Green/, { timeout: 30_000 });
  await check(page, 'Task 3');

  // Task 3: alice PowerShell typed values, raw vs expanded
  await psWin.locator('.term-kbd').fill('runas /user:WS01\\alice powershell.exe');
  await psWin.locator('.term-kbd').press('Enter');
  await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
  await psWin.locator('.term-kbd').fill('WinLab2026!');
  await psWin.locator('.term-kbd').press('Enter');
  const alicePs = termWindow(page, /^Windows PowerShell$/);
  await expect(alicePs).toContainText('PS C:\\Users\\alice>', { timeout: 30_000 });
  await typeInWin(alicePs, "$p = 'HKCU:\\Software\\WinLab\\Registry'; New-Item -Path $p -Force | Out-Null; New-ItemProperty -Path $p -Name RetryCount -PropertyType DWord -Value 3 -Force | Out-Null; New-ItemProperty -Path $p -Name LogPath -PropertyType ExpandString -Value '%TEMP%\\WinLab.log' -Force | Out-Null; New-ItemProperty -Path $p -Name Servers -PropertyType MultiString -Value @('server01','server02') -Force | Out-Null; New-ItemProperty -Path $p -Name Marker -PropertyType Binary -Value ([byte[]](0x41,0x42)) -Force | Out-Null; Set-ItemProperty -Path $p -Name RetryCount -Value 10; $key = Get-Item -Path $p; $key.GetValueKind('LogPath'); $key.GetValue('LogPath', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); $key.GetValue('LogPath')");
  await expect(alicePs).toContainText('ExpandString', { timeout: 30_000 });
  await expect(alicePs).toContainText('%TEMP%\\WinLab.log');
  await expect(alicePs).toContainText(/AppData\\Local\\Temp\\WinLab\.log/);
  await typeIn(page, 'WinLab-AliceReg', 'reg query "HKCU\\Software\\WinLab\\Registry" /v RetryCount');
  await expect(aliceCmd).toContainText(/RetryCount\s+REG_DWORD\s+0xa/, { timeout: 30_000 });
  await typeIn(page, 'WinLab-AliceReg', 'reg query "HKCU\\Software\\WinLab\\Registry"');
  await expect(aliceCmd).toContainText(/Marker\s+REG_BINARY\s+4142/, { timeout: 30_000 });
  await expect(aliceCmd).toContainText(/Servers\s+REG_MULTI_SZ\s+server01/);
  await check(page, 'Task 4');

  // Task 4: recursive/search, delete value keeps key, Mode cycle
  await typeIn(page, 'WinLab-AliceReg', 'reg add "HKCU\\Software\\WinLab\\Registry\\Client" /v Enabled /t REG_DWORD /d 1 /f & reg query "HKCU\\Software\\WinLab\\Registry" /s /f Enabled /e & reg delete "HKCU\\Software\\WinLab\\Registry\\Client" /v Enabled /f & reg query "HKCU\\Software\\WinLab\\Registry\\Client" & reg add "HKCU\\Software\\WinLab\\Registry" /v Mode /t REG_SZ /d Test /f & reg delete "HKCU\\Software\\WinLab\\Registry" /v Mode /f');
  await expect(aliceCmd).toContainText(/Enabled\s+REG_DWORD\s+0x1/, { timeout: 30_000 });
  await typeIn(page, 'WinLab-AliceReg', 'reg query "HKCU\\Software\\WinLab\\Registry" /s');
  await expect(aliceCmd).toContainText('HKEY_CURRENT_USER\\Software\\WinLab\\Registry\\Client', { timeout: 30_000 });
  await check(page, 'Task 5');

  // Task 5: admin creates Policy, alice denied, GUI grant SetValue,
  // alice writes but cannot create subkey, revoke, denied again
  // Elevate from the labadmin window (alice terminals are also open)
  await psWin.locator('.term-kbd').fill('Start-Process powershell -Verb RunAs');
  await psWin.locator('.term-kbd').press('Enter');
  const uacYes = page.getByRole('button', { name: /^(Yes|是)$/ });
  await expect(uacYes).toBeVisible({ timeout: 30_000 });
  await uacYes.click();
  const elevWin = termWindow(page, /Administrator:.*PowerShell/);
  await expect(elevWin).toBeVisible({ timeout: 30_000 });
  const runElev = async (line: string): Promise<string> => {
    const marker = 'DONE' + (++markerSeq) + 'X';
    const t = elevWin.locator('.term-page:visible').last();
    const kbd = t.locator('.term-kbd');
    await kbd.fill('cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
    await kbd.press('Enter');
    await expect(t).toContainText(marker, { timeout: 30_000 });
    return t.innerText();
  };
  out = await runElev('reg add "HKLM\\SOFTWARE\\WinLab\\Registry" /v Policy /t REG_SZ /d ReadOnly /f');
  expect(out).toContain('The operation completed successfully.');
  await typeIn(page, 'WinLab-AliceReg', 'reg query "HKLM\\SOFTWARE\\WinLab\\Registry" /v Policy & reg add "HKLM\\SOFTWARE\\WinLab\\Registry" /v Policy /t REG_SZ /d Changed /f');
  await expect(aliceCmd).toContainText(/Policy\s+REG_SZ\s+ReadOnly/, { timeout: 30_000 });
  await expect(aliceCmd).toContainText('ERROR: Access is denied.');
  // Grant via regedit Permissions dialog (UAC consent on apply)
  await regWin.locator('.re-addr').fill('HKEY_LOCAL_MACHINE\\SOFTWARE\\WinLab\\Registry');
  await regWin.locator('.re-addr').press('Enter');
  await expect(regWin.locator('.re-list')).toContainText('Policy', { timeout: 30_000 });
  const grantOrRevoke = async (grant: boolean) => {
    await regWin.locator('.mb-item').filter({ hasText: /^Edit$/ }).first().dispatchEvent('pointerdown');
    await page.locator('.menu-item').filter({ hasText: /Permissions/ }).first().click();
    const dlg = page.locator('.dlg:visible').last();
    await expect(dlg).toContainText('Permissions for Registry', { timeout: 30_000 });
    if (grant) {
      await dlg.getByRole('button', { name: 'Add...' }).click();
      const pick = page.locator('.dlg:visible').last();
      await pick.locator('input').last().fill('alice');
      await pick.getByRole('button', { name: /^(OK|确定)$/ }).click();
      const rights = page.locator('.dlg:visible').last();
      await rights.locator('input').last().fill('SetValue');
      await rights.getByRole('button', { name: /^(OK|确定)$/ }).click();
      await expect(dlg).toContainText('SetValue', { timeout: 30_000 });
    } else {
      await dlg.locator('.re-row').filter({ hasText: /alice/ }).first().click();
      await dlg.getByRole('button', { name: 'Remove' }).click();
    }
    await dlg.getByRole('button', { name: /^(OK|确定)$/ }).click();
    const yes = page.getByRole('button', { name: /^(Yes|是)$/ });
    await expect(yes).toBeVisible({ timeout: 30_000 });
    await yes.click();
    await expect(dlg).toHaveCount(0, { timeout: 30_000 });
  };
  await grantOrRevoke(true);
  await typeIn(page, 'WinLab-AliceReg', 'reg add "HKLM\\SOFTWARE\\WinLab\\Registry" /v Policy /t REG_SZ /d Changed /f & reg add "HKLM\\SOFTWARE\\WinLab\\Registry\\Sub" /f & reg query "HKLM\\SOFTWARE\\WinLab\\Registry" /v Policy');
  await expect(aliceCmd).toContainText(/Policy\s+REG_SZ\s+Changed/, { timeout: 30_000 });
  await grantOrRevoke(false);
  await typeIn(page, 'WinLab-AliceReg', 'reg add "HKLM\\SOFTWARE\\WinLab\\Registry" /v Policy /t REG_SZ /d Again /f');
  await expect(aliceCmd).toContainText('ERROR: Access is denied.', { timeout: 30_000 });
  out = await runElev("(Get-Acl 'HKLM:\\SOFTWARE\\WinLab\\Registry').Access | Format-Table IdentityReference,RegistryRights,AccessControlType,IsInherited -AutoSize | Out-String -Width 200");
  expect(out).toContain('ReadKey');
  await check(page, 'Task 6');

  // Task 6: WOW64 views differ
  out = await runElev('reg add "HKLM\\SOFTWARE\\WinLab\\Registry\\ViewDemo" /v Architecture /t REG_SZ /d Native64 /f /reg:64; reg add "HKLM\\SOFTWARE\\WinLab\\Registry\\ViewDemo" /v Architecture /t REG_SZ /d Compat32 /f /reg:32; reg query "HKLM\\SOFTWARE\\WinLab\\Registry\\ViewDemo" /v Architecture /reg:64; reg query "HKLM\\SOFTWARE\\WinLab\\Registry\\ViewDemo" /v Architecture /reg:32; [Environment]::Is64BitOperatingSystem; [Environment]::Is64BitProcess');
  expect(out).toMatch(/Architecture\s+REG_SZ\s+Native64/);
  expect(out).toMatch(/Architecture\s+REG_SZ\s+Compat32/);
  await check(page, 'Task 7');

  // Task 7: EventLog service config in registry
  out = await runElev('sc.exe qc EventLog; reg query "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog"');
  expect(out).toMatch(/ImagePath\s+REG_EXPAND_SZ\s+.*svchost\.exe/);
  expect(out).toMatch(/Start\s+REG_DWORD\s+0x2/);
  expect(out).toContain('NT AUTHORITY\\LocalService');
  await check(page, 'Task 8');

  // Task 8: Run keys read-only, StartupExample is config only
  out = await runElev('reg query "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"; reg query "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" /reg:64; reg query "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" /reg:32; reg query "HKLM\\SOFTWARE\\WinLab\\Registry\\StartupExample" /v ReportViewer');
  expect(out).toContain('viewer.exe');
  await runElev("echo 'T8 ReportViewer config exists but does not prove it was executed' >> C:\\Users\\labadmin\\lab08-answers.txt");
  expect(out).not.toMatch(/Run\\ReportViewer/);
  await check(page, 'Task 9');

  // Task 9: export/import merge + Inventory investigation + denied write
  await typeIn(page, 'WinLab-AliceReg', 'mkdir "%TEMP%\\WinLabRegistry" & reg export "HKCU\\Software\\WinLab\\Registry" "%TEMP%\\WinLabRegistry\\backup.reg" /y & reg add "HKCU\\Software\\WinLab\\Registry" /v Theme /t REG_SZ /d Orange /f & reg add "HKCU\\Software\\WinLab\\Registry" /v Extra /t REG_SZ /d keep /f & reg import "%TEMP%\\WinLabRegistry\\backup.reg" & reg query "HKCU\\Software\\WinLab\\Registry" /v Theme & reg query "HKCU\\Software\\WinLab\\Registry" /v Extra');
  await expect(aliceCmd).toContainText(/Theme\s+REG_SZ\s+Blue/, { timeout: 30_000 });
  await expect(aliceCmd).toContainText(/Extra\s+REG_SZ\s+keep/);
  await typeIn(page, 'WinLab-AliceReg', 'reg query "HKLM\\SOFTWARE\\WinLab\\Registry\\Inventory" /v InventoryVersion /reg:64 & reg query "HKLM\\SOFTWARE\\WinLab\\Registry\\Inventory" /v InventoryVersion /reg:32 & reg add "HKLM\\SOFTWARE\\WinLab\\Registry\\Inventory" /v Count /t REG_DWORD /d 99 /f & reg query "HKLM\\SOFTWARE\\WinLab\\Registry\\Inventory" /v Count');
  await expect(aliceCmd).toContainText(/InventoryVersion\s+REG_SZ\s+64-bit/, { timeout: 30_000 });
  await expect(aliceCmd).toContainText(/InventoryVersion\s+REG_SZ\s+32-bit/);
  await expect(aliceCmd).toContainText(/Count\s+REG_DWORD\s+0x7/);
  await check(page, 'complete');
});

/* Lab 09 expected values per Microsoft docs: schtasks /query /fo LIST /v
 * fields (TaskName/Status/Logon Mode/Last Result/Task To Run/Run As
 * User), Get-ScheduledTask Principal LogonType Interactive vs
 * ServiceAccount and RunLevel Limited/Highest, LastTaskResult 0 on
 * success and 0x80070002 for a missing program, TaskScheduler
 * Operational events 100/102/200/201. */
test('Lab 09 scheduled tasks', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-scheduled-tasks');
  await openPowerShell(page);

  // Task 1: GUI folder/list + schtasks verbose + Schedule service
  await runPs(page, 'taskschd.msc');
  const tsWin = page.locator('.win:visible').filter({ hasText: /Task Scheduler/ }).last();
  await expect(tsWin).toBeVisible({ timeout: 30_000 });
  await expect(tsWin.locator('.ts-list')).toContainText('DailyReport', { timeout: 30_000 });
  await expect(tsWin.locator('.ts-list')).toContainText('MaintenanceReport');
  await expect(tsWin.locator('.ts-list')).toContainText('Ready');
  let out = await runPs(page, 'schtasks /query /tn "\\WinLab\\DailyReport" /fo LIST /v; sc.exe query Schedule');
  expect(out).toContain('TaskName:');
  expect(out).toContain('\\WinLab\\DailyReport');
  expect(out).toContain('Status:');
  expect(out).toContain('Ready');
  expect(out).toContain('Logon Mode:');
  expect(out).toContain('Interactive only');
  expect(out).toMatch(/STATE\s+:\s+4\s+RUNNING/);
  await check(page, 'Task 2');

  // Task 2: definition via cmdlets + XML
  out = await runPs(page, "$t = Get-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'DailyReport'; $t | Select-Object TaskName, TaskPath, State; $t.Principal | Format-List UserId, LogonType, RunLevel; $t.Actions | Format-List Execute, Arguments, WorkingDirectory; $t.Triggers | Format-List *");
  expect(out).toContain('WS01\\labadmin');
  expect(out).toContain('Interactive');
  expect(out).toContain('Limited');
  expect(out).toContain('C:\\Windows\\System32\\cmd.exe');
  expect(out).toContain('report.log');
  out = await runPs(page, 'schtasks /query /tn "\\WinLab\\DailyReport" /xml');
  expect(out).toContain('<Principals>');
  expect(out).toContain('<LogonType>Interactive</LogonType>');
  await runPs(page, "echo 'T2 labadmin report.log 09:00' >> C:\\Users\\labadmin\\lab09-answers.txt");
  await check(page, 'Task 3');

  // Task 3: run once from GUI, once via schtasks; append + result 0
  await tsWin.locator('.ts-row').filter({ hasText: 'DailyReport' }).first().click();
  await tsWin.locator('.ts-run').click();
  await expect.poll(async () =>
    (await runPs(page, '(Get-Content C:\\WinLab-Tasks\\Daily\\report.log).Count')),
    { timeout: 60_000 }).toContain('1');
  out = await runPs(page, 'schtasks /run /tn "\\WinLab\\DailyReport"');
  expect(out).toContain('SUCCESS: Attempted to run the scheduled task');
  await expect.poll(async () =>
    (await runPs(page, '(Get-Content C:\\WinLab-Tasks\\Daily\\report.log).Count')),
    { timeout: 60_000 }).toContain('2');
  out = await runPs(page, "Get-ScheduledTaskInfo -TaskPath '\\WinLab\\' -TaskName 'DailyReport' | Format-List LastRunTime, LastTaskResult, NextRunTime, NumberOfMissedRuns");
  expect(out).toMatch(/LastTaskResult\s+:\s+0/);
  await check(page, 'Task 4');

  // Task 4: create PracticeReport in the GUI, run, trigger vs task disable
  await tsWin.locator('.ts-create').click();
  const dlg = page.locator('.dlg:visible').last();
  await expect(dlg).toContainText('Create Task', { timeout: 30_000 });
  await dlg.locator('.ts-f-name').fill('PracticeReport');
  await dlg.locator('.ts-f-args').fill('/d /c "echo practice >> C:\\WinLab-Tasks\\Daily\\practice.log"');
  await dlg.locator('.ts-f-dir').fill('C:\\WinLab-Tasks\\Daily');
  await dlg.getByRole('button', { name: /^(OK|确定)$/ }).click();
  await expect(tsWin.locator('.ts-list')).toContainText('PracticeReport', { timeout: 30_000 });
  out = await runPs(page, "Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'; Start-Sleep -Milliseconds 500; Get-Content C:\\WinLab-Tasks\\Daily\\practice.log");
  expect(out).toContain('practice');
  await tsWin.locator('.ts-row').filter({ hasText: 'PracticeReport' }).first().click();
  await tsWin.locator('.ts-props').click();
  await page.locator('.ts-f-trigon').uncheck();
  await page.getByRole('button', { name: /^(OK|确定)$/ }).click();
  out = await runPs(page, "(Get-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport').Triggers.Enabled");
  expect(out).toContain('False');
  await runPs(page, "Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'");
  await tsWin.locator('.ts-row').filter({ hasText: 'PracticeReport' }).first().click();
  await tsWin.locator('.ts-props').click();
  await page.locator('.ts-f-trigon').check();
  await page.locator('.ts-f-multi').selectOption('IgnoreNew');
  await page.getByRole('button', { name: /^(OK|确定)$/ }).click();
  out = await runPs(page, "Disable-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport' | Select-Object TaskName, State");
  expect(out).toContain('Disabled');
  out = await runPs(page, "Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'");
  expect(out).toContain('disabled');
  out = await runPs(page, "Enable-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport' | Select-Object TaskName, State");
  expect(out).toContain('Ready');
  await check(page, 'Task 5');

  // Task 5: Limited vs Highest identity, restore
  out = await runPs(page, "Get-ScheduledTask -TaskPath '\\WinLab\\' | ForEach-Object { [pscustomobject]@{ Task = $_.TaskName; User = $_.Principal.UserId; LogonType = $_.Principal.LogonType; RunLevel = $_.Principal.RunLevel } } | Format-Table -AutoSize | Out-String -Width 200");
  expect(out).toContain('MaintenanceReport');
  expect(out).toContain('ServiceAccount');
  const whoamiAction = "$a = New-ScheduledTaskAction -Execute 'C:\\Windows\\System32\\cmd.exe' -Argument '/d /c \"whoami /all > C:\\WinLab-Tasks\\Daily\\identity-limited.txt\"' -WorkingDirectory 'C:\\WinLab-Tasks\\Daily'; Set-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport' -Action $a | Out-Null";
  await runPs(page, whoamiAction);
  await runPs(page, "Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'");
  await expect.poll(async () =>
    (await runPs(page, 'Get-Content C:\\WinLab-Tasks\\Daily\\identity-limited.txt')),
    { timeout: 60_000 }).toContain('S-1-16-8192');
  out = await runPs(page, 'Get-Content C:\\WinLab-Tasks\\Daily\\identity-limited.txt');
  expect(out).toContain('deny only');
  await runPs(page, "$a = New-ScheduledTaskAction -Execute 'C:\\Windows\\System32\\cmd.exe' -Argument '/d /c \"whoami /all > C:\\WinLab-Tasks\\Daily\\identity.txt\"' -WorkingDirectory 'C:\\WinLab-Tasks\\Daily'; $p = New-ScheduledTaskPrincipal -UserId 'WS01\\labadmin' -LogonType Interactive -RunLevel Highest; Set-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport' -Action $a -Principal $p | Out-Null; Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'");
  await expect.poll(async () =>
    (await runPs(page, 'Get-Content C:\\WinLab-Tasks\\Daily\\identity.txt')),
    { timeout: 60_000 }).toContain('S-1-16-12288');
  out = await runPs(page, "$a = New-ScheduledTaskAction -Execute 'C:\\Windows\\System32\\cmd.exe' -Argument '/d /c \"echo practice >> C:\\WinLab-Tasks\\Daily\\practice.log\"' -WorkingDirectory 'C:\\WinLab-Tasks\\Daily'; $p = New-ScheduledTaskPrincipal -UserId 'WS01\\labadmin' -LogonType Interactive -RunLevel Limited; Set-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport' -Action $a -Principal $p | Out-Null; (Get-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport').Principal.RunLevel");
  expect(out).toContain('Limited');
  await check(page, 'Task 6');

  // Task 6: running instance, IgnoreNew, stop keeps definition
  await runPs(page, "$a = New-ScheduledTaskAction -Execute 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe' -Argument '-NoProfile -NonInteractive -Command \"Start-Sleep -Seconds 30\"' -WorkingDirectory 'C:\\WinLab-Tasks\\Daily'; Set-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport' -Action $a | Out-Null; Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'");
  await expect.poll(async () =>
    (await runPs(page, "(Get-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport').State")),
    { timeout: 60_000 }).toContain('Running');
  out = await runPs(page, "Get-CimInstance Win32_Process -Filter \"Name = 'powershell.exe'\" | Select-Object ProcessId, ParentProcessId, SessionId, CommandLine | Format-List | Out-String -Width 300");
  expect(out).toContain('Start-Sleep');
  await runPs(page, "Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'");
  out = await runPs(page, "@(Get-CimInstance Win32_Process -Filter \"Name = 'powershell.exe'\" | Where-Object { $_.CommandLine -like '*Start-Sleep*' }).Count");
  expect(out).toMatch(/\b1\b/);
  await runPs(page, "Stop-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'");
  await expect.poll(async () =>
    (await runPs(page, "(Get-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport').State")),
    { timeout: 60_000 }).toContain('Ready');
  await runPs(page, "$a = New-ScheduledTaskAction -Execute 'C:\\Windows\\System32\\cmd.exe' -Argument '/d /c \"echo practice >> C:\\WinLab-Tasks\\Daily\\practice.log\"' -WorkingDirectory 'C:\\WinLab-Tasks\\Daily'; Set-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport' -Action $a | Out-Null");
  await check(page, 'Task 7');

  // Task 7: bob can query, cannot run, cannot write; COM SDDL as admin
  const psWin = psWindow(page).locator('.term-page:visible').last();
  await psWin.locator('.term-kbd').fill('runas /user:WS01\\bob "cmd.exe /d /k title WinLab-BobTasks"');
  await psWin.locator('.term-kbd').press('Enter');
  await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
  await psWin.locator('.term-kbd').fill('WinLab2026!');
  await psWin.locator('.term-kbd').press('Enter');
  const bobCmd = termWindow(page, 'WinLab-BobTasks');
  await expect(bobCmd).toBeVisible({ timeout: 30_000 });
  await typeIn(page, 'WinLab-BobTasks', 'whoami & schtasks /query /tn "\\WinLab\\MaintenanceReport" /fo LIST /v');
  await expect(bobCmd).toContainText('ws01\\bob', { timeout: 30_000 });
  await expect(bobCmd).toContainText('MaintenanceReport');
  await typeIn(page, 'WinLab-BobTasks', 'schtasks /run /tn "\\WinLab\\MaintenanceReport" & icacls C:\\WinLab-Tasks\\Maintenance & echo x > C:\\WinLab-Tasks\\Maintenance\\bob-test.txt');
  await expect(bobCmd).toContainText('ERROR: Access is denied.', { timeout: 30_000 });
  await expect(bobCmd).toContainText(/BUILTIN\\Users:.*\(RX\)/);
  out = await runPs(page, "$s = New-Object -ComObject 'Schedule.Service'; $s.Connect(); $r = $s.GetFolder('\\WinLab').GetTask('MaintenanceReport'); $r.GetSecurityDescriptor(4)");
  expect(out).toContain('D:');
  expect(out).toContain('BA');
  await check(page, 'Task 8');

  // Task 8: history events, missing program, restore
  out = await runPs(page, "Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-TaskScheduler/Operational'; Id = 100,102,200,201; StartTime = (Get-Date).AddMinutes(-30) } | Select-Object TimeCreated, Id, Message | Format-Table -AutoSize | Out-String -Width 300");
  expect(out).toContain('100');
  expect(out).toContain('201');
  await runPs(page, "$a = New-ScheduledTaskAction -Execute 'C:\\WinLab-Tasks\\Daily\\missing.exe' -WorkingDirectory 'C:\\WinLab-Tasks\\Daily'; Set-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport' -Action $a | Out-Null; Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'");
  await expect.poll(async () =>
    (await runPs(page, "(Get-ScheduledTaskInfo -TaskPath '\\WinLab\\' -TaskName 'PracticeReport').LastTaskResult")),
    { timeout: 60_000 }).toContain('2147942402');
  await runPs(page, "$a = New-ScheduledTaskAction -Execute 'C:\\Windows\\System32\\cmd.exe' -Argument '/d /c \"echo practice >> C:\\WinLab-Tasks\\Daily\\practice.log\"' -WorkingDirectory 'C:\\WinLab-Tasks\\Daily'; Set-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport' -Action $a | Out-Null; Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'");
  await expect.poll(async () =>
    (await runPs(page, "(Get-ScheduledTaskInfo -TaskPath '\\WinLab\\' -TaskName 'PracticeReport').LastTaskResult")),
    { timeout: 60_000 }).toMatch(/\b0\b/);
  await check(page, 'Task 9');

  // Task 9: investigate InventoryCheck, run it, delete PracticeReport
  out = await runPs(page, "Get-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'InventoryCheck' | Format-List TaskName, TaskPath, State; (Get-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'InventoryCheck').Principal | Format-List UserId, LogonType, RunLevel");
  expect(out).toContain('InventoryCheck');
  expect(out).toContain('SYSTEM');
  await runPs(page, "echo 'T9 07:15 SYSTEM ServiceAccount inventory.log' >> C:\\Users\\labadmin\\lab09-answers.txt");
  // SYSTEM task: filtered admin token cannot run it; elevate first
  await psWin.locator('.term-kbd').fill('Start-Process powershell -Verb RunAs');
  await psWin.locator('.term-kbd').press('Enter');
  const uacYes9 = page.getByRole('button', { name: /^(Yes|是)$/ });
  await expect(uacYes9).toBeVisible({ timeout: 30_000 });
  await uacYes9.click();
  const elevWin9 = termWindow(page, /Administrator:.*PowerShell/);
  await expect(elevWin9).toBeVisible({ timeout: 30_000 });
  await typeInWin(elevWin9, "Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'InventoryCheck'");
  await expect.poll(async () =>
    (await runPs(page, 'Get-Content C:\\WinLab-Tasks\\Inventory\\inventory.log')),
    { timeout: 60_000 }).toMatch(/\d{1,2}\/\d{1,2}\/\d{4}/);
  await runPs(page, "Unregister-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport' -Confirm:$false");
  out = await runPs(page, "Get-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'PracticeReport'");
  expect(out).toContain('No MSFT_ScheduledTask objects found');
  out = await runPs(page, 'Get-Content C:\\WinLab-Tasks\\Daily\\practice.log');
  expect(out).toContain('practice');
  await check(page, 'complete');
});

/* Lab 10 expected values per Microsoft docs: User variables in
 * HKCU\Environment, Machine in HKLM\...\Session Manager\Environment;
 * logon environment merges Machine+User Path (Machine first), User
 * wins otherwise; setx writes persistent config without changing the
 * calling process; where.exe searches cwd then PATH, PATHEXT appended
 * when no extension; PowerShell where is Where-Object alias. */
test('Lab 10 environment variables', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-environment');
  await openPowerShell(page);

  // alice CMD + PowerShell via runas (real logon identities)
  const psWin = psWindow(page).locator('.term-page:visible').last();
  await psWin.locator('.term-kbd').fill('runas /user:WS01\\alice "cmd.exe /d /k title WinLab-AliceEnv"');
  await psWin.locator('.term-kbd').press('Enter');
  await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
  await psWin.locator('.term-kbd').fill('WinLab2026!');
  await psWin.locator('.term-kbd').press('Enter');
  await expect(termWindow(page, 'WinLab-AliceEnv')).toBeVisible({ timeout: 30_000 });
  const aliceCmd = await markWindow(page, 'WinLab-AliceEnv', 'alice-env');
  await typeInWin(aliceCmd, 'whoami & echo %COMPUTERNAME% & echo %USERNAME% & echo %USERPROFILE% & echo %SystemRoot% & echo %TEMP% & set USER');
  await expect(aliceCmd).toContainText('ws01\\alice', { timeout: 30_000 });
  await expect(aliceCmd).toContainText('C:\\Users\\alice');
  await expect(aliceCmd).toContainText('C:\\Windows');
  await expect(aliceCmd).toContainText('USERNAME=alice');
  await typeInWin(aliceCmd, 'set "USERNAME=TrainingName" & echo %USERNAME% & whoami');
  await expect(aliceCmd).toContainText('TrainingName', { timeout: 30_000 });
  await expect(aliceCmd).toContainText('ws01\\alice');
  await check(page, 'Task 2');

  // alice PowerShell window
  await psWin.locator('.term-kbd').fill('runas /user:WS01\\alice powershell.exe');
  await psWin.locator('.term-kbd').press('Enter');
  await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
  await psWin.locator('.term-kbd').fill('WinLab2026!');
  await psWin.locator('.term-kbd').press('Enter');
  const alicePs = termWindow(page, /^Windows PowerShell$/);
  await expect(alicePs).toContainText('PS C:\\Users\\alice>', { timeout: 30_000 });
  const runAlicePs = async (line: string): Promise<string> => {
    const marker = 'DONE' + (++markerSeq) + 'X';
    const t = alicePs.locator('.term-page:visible').last();
    const kbd = t.locator('.term-kbd');
    await kbd.fill('cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
    await kbd.press('Enter');
    await expect(t).toContainText(marker, { timeout: 30_000 });
    return t.innerText();
  };
  let out = await runAlicePs('$env:USERPROFILE; $env:TEMP; Get-Item Env:USERPROFILE');
  expect(out).toContain('C:\\Users\\alice');
  out = await runAlicePs("$env:WINLAB_MODE = 'Training'; $env:WINLAB_MODE; Remove-Item Env:WINLAB_MODE; Test-Path Env:WINLAB_MODE");
  expect(out).toContain('Training');
  expect(out).toContain('False');
  out = await runAlicePs("$WinLabMode = 'LocalVariable'; $env:WINLAB_MODE = 'EnvironmentVariable'; $WinLabMode; $env:WINLAB_MODE");
  expect(out).toContain('LocalVariable');
  expect(out).toContain('EnvironmentVariable');
  await check(page, 'Task 3');

  // Parent/child inheritance in alice CMD (nested cmd.exe)
  await typeInWin(aliceCmd, 'set "USERNAME=alice"');
  await typeInWin(aliceCmd, 'set "WINLAB_SCOPE=Parent"');
  await typeInWin(aliceCmd, 'cmd.exe');
  await typeInWin(aliceCmd, 'set WINLAB_SCOPE');
  await expect(aliceCmd).toContainText('WINLAB_SCOPE=Parent', { timeout: 30_000 });
  await typeInWin(aliceCmd, 'set "WINLAB_SCOPE=Child"');
  await typeInWin(aliceCmd, 'set WINLAB_SCOPE');
  await expect(aliceCmd).toContainText('WINLAB_SCOPE=Child', { timeout: 30_000 });
  await typeInWin(aliceCmd, 'exit');
  await typeInWin(aliceCmd, 'set WINLAB_SCOPE');
  await typeInWin(aliceCmd, 'set "WINLAB_SCOPE=Second"');
  await typeInWin(aliceCmd, 'cmd.exe /d /c "set WINLAB_SCOPE"');
  await expect(aliceCmd).toContainText('WINLAB_SCOPE=Second', { timeout: 30_000 });
  out = await runAlicePs("$env:WINLAB_SCOPE = 'PowerShellParent'; cmd.exe /d /c 'set WINLAB_SCOPE'");
  expect(out).toContain('WINLAB_SCOPE=PowerShellParent');
  await check(page, 'Task 4');

  // Persistent: GUI user variable + setx, old process unchanged
  out = await runAlicePs("[Environment]::GetEnvironmentVariable('WINLAB_PROFILE','User'); [Environment]::GetEnvironmentVariable('WINLAB_PROFILE','Machine')");
  await typeInWin(aliceCmd, 'sysdm.cpl');
  const sysdm = page.locator('.win:visible, .dlg:visible').filter({ hasText: /System Properties/ }).last();
  await expect(sysdm).toBeVisible({ timeout: 30_000 });
  await sysdm.getByText(/^(Advanced|高级)$/).first().click();
  await sysdm.getByRole('button', { name: /Environment Variables/ }).click();
  const envDlg = page.locator('.dlg:visible').filter({ hasText: /User variables for alice/ }).last();
  await expect(envDlg).toBeVisible({ timeout: 30_000 });
  await expect(envDlg).toContainText('System variables');
  await envDlg.locator('.env-new-user').click();
  const newDlg = page.locator('.dlg:visible').filter({ hasText: /New User Variable/ }).last();
  await expect(newDlg).toBeVisible({ timeout: 30_000 });
  await newDlg.locator('.env-var-name').fill('WINLAB_PROFILE');
  await newDlg.locator('.env-var-value').fill('AliceProfile');
  await newDlg.getByRole('button', { name: /^(OK|确定)$/ }).click();
  await expect(envDlg).toContainText('WINLAB_PROFILE = AliceProfile', { timeout: 30_000 });
  await envDlg.getByRole('button', { name: /^(OK|确定)$/ }).last().click();
  await sysdm.getByRole('button', { name: /^(OK|确定|Cancel|取消)$/ }).last().click();
  out = await runAlicePs("[Environment]::GetEnvironmentVariable('WINLAB_PROFILE','Process'); [Environment]::GetEnvironmentVariable('WINLAB_PROFILE','User')");
  expect(out).toContain('AliceProfile');
  await typeInWin(aliceCmd, 'setx WINLAB_PERSIST SavedValue & reg query HKCU\\Environment /v WINLAB_PROFILE & reg query HKCU\\Environment /v WINLAB_PERSIST & reg query "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment" /v Path');
  await expect(aliceCmd).toContainText('SUCCESS: Specified value was saved.', { timeout: 30_000 });
  await expect(aliceCmd).toContainText(/WINLAB_PROFILE\s+REG_SZ\s+AliceProfile/);
  await expect(aliceCmd).toContainText(/WINLAB_PERSIST\s+REG_SZ\s+SavedValue/);
  await check(page, 'Task 5');

  // PATH / PATHEXT / where vs Get-Command
  await typeInWin(aliceCmd, 'where.exe whoami & where.exe cmd.exe & echo %PATHEXT%');
  await expect(aliceCmd).toContainText('C:\\Windows\\System32\\whoami.exe', { timeout: 30_000 });
  await expect(aliceCmd).toContainText('.CMD');
  out = await runAlicePs('Get-Command whoami -All | Select-Object CommandType,Name,Source | Format-Table -AutoSize | Out-String -Width 200; Get-Command where -All | Select-Object CommandType,Name,Definition | Format-Table -AutoSize | Out-String -Width 200; where.exe where.exe');
  expect(out).toContain('Application');
  expect(out).toContain('whoami.exe');
  expect(out).toContain('Alias');
  expect(out).toContain('Where-Object');
  expect(out).toContain('C:\\Windows\\System32\\where.exe');
  await check(page, 'Task 6');

  // Search order swap in-process
  await typeInWin(aliceCmd, 'cd /d C:\\WinLab-Env\\Work & set "WINLAB_OLD_PATH=%PATH%" & set "PATH=C:\\WinLab-Env\\ToolsA;C:\\WinLab-Env\\ToolsB;%WINLAB_OLD_PATH%" & where.exe winlab-report.cmd & winlab-report.cmd');
  await expect(aliceCmd).toContainText('Report source: ToolsA', { timeout: 30_000 });
  await typeInWin(aliceCmd, 'set "PATH=C:\\WinLab-Env\\ToolsB;C:\\WinLab-Env\\ToolsA;%WINLAB_OLD_PATH%" & where.exe winlab-report.cmd & winlab-report.cmd & C:\\WinLab-Env\\ToolsA\\winlab-report.cmd');
  await expect(aliceCmd).toContainText('Report source: ToolsB', { timeout: 30_000 });
  await typeInWin(aliceCmd, 'set "PATH=%WINLAB_OLD_PATH%" & set "WINLAB_OLD_PATH="');
  await check(page, 'Task 7');

  // Expansion + REG_EXPAND_SZ raw vs expanded
  out = await runAlicePs("$env:WINLAB_ROOT = 'C:\\WinLab-Env'; \"$env:WINLAB_ROOT\\ToolsA\"; '$env:WINLAB_ROOT\\ToolsA'; [Environment]::ExpandEnvironmentVariables('%WINLAB_ROOT%\\ToolsA'); $folder = Join-Path $env:WINLAB_ROOT 'Report Files'; Test-Path -LiteralPath $folder");
  expect(out).toContain('C:\\WinLab-Env\\ToolsA');
  expect(out).toContain('$env:WINLAB_ROOT\\ToolsA');
  expect(out).toContain('True');
  out = await runAlicePs("$key = Get-Item HKCU:\\Software\\WinLab\\Env; $key.GetValue('ReportDirectory',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); $key.GetValue('ReportDirectory')");
  expect(out).toContain('%USERPROFILE%\\Reports');
  expect(out).toContain('C:\\Users\\alice\\Reports');
  await typeInWin(aliceCmd, 'reg query HKCU\\Software\\WinLab\\Env /v ReportDirectory & dir "C:\\WinLab-Env\\Report Files"');
  await expect(aliceCmd).toContainText(/ReportDirectory\s+REG_EXPAND_SZ\s+%USERPROFILE%\\Reports/, { timeout: 30_000 });
  await check(page, 'Task 8');

  // ACL audit + service config read-only
  await typeInWin(aliceCmd, 'icacls "C:\\WinLab-Env\\ToolsA" & icacls "%SystemRoot%\\System32" & sc.exe qc Winmgmt');
  await expect(aliceCmd).toContainText(/BUILTIN\\Users:.*\(M\)/, { timeout: 30_000 });
  await expect(aliceCmd).toContainText(/BUILTIN\\Users:.*\(RX\)/);
  await expect(aliceCmd).toContainText('BINARY_PATH_NAME');
  out = await runAlicePs("$env:Path -split ';' | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Directory = $_; Exists = (Test-Path -LiteralPath $_ -PathType Container) } } | Format-Table -AutoSize | Out-String -Width 200");
  expect(out).toContain('AuditA');
  expect(out).toContain('True');
  await check(page, 'Task 9');

  // Independent investigation + cleanup
  await typeInWin(aliceCmd, 'reg query HKCU\\Environment /v WINLAB_AUDIT_TAG & icacls C:\\WinLab-Env\\AuditA & icacls C:\\WinLab-Env\\AuditB');
  await expect(aliceCmd).toContainText(/WINLAB_AUDIT_TAG\s+REG_SZ\s+Audit-2026/, { timeout: 30_000 });
  out = await runAlicePs("whoami /user; [Environment]::GetEnvironmentVariable('WINLAB_AUDIT_TAG','Process'); [Environment]::GetEnvironmentVariable('WINLAB_AUDIT_TAG','User')");
  expect(out).toMatch(/alice\s+S-1-5-21-[\d-]+-1003/);
  expect(out).toContain('Audit-2026');
  await typeInWin(aliceCmd, 'cd /d C:\\WinLab-Env\\Work & where.exe winlab-check.cmd & winlab-check.cmd & C:\\WinLab-Env\\AuditA\\winlab-check.cmd & C:\\WinLab-Env\\AuditB\\winlab-check.cmd');
  await expect(aliceCmd).toContainText('Check source: AuditA', { timeout: 30_000 });
  await expect(aliceCmd).toContainText('Check source: AuditB');
  await typeInWin(aliceCmd, 'set "PATH=C:\\WinLab-Env\\AuditB;C:\\WinLab-Env\\AuditA;%PATH%" & where.exe winlab-check.cmd & winlab-check.cmd & cmd.exe /d /c "set WINLAB_AUDIT_TAG"');
  await expect(aliceCmd).toContainText('WINLAB_AUDIT_TAG=Audit-2026', { timeout: 30_000 });
  out = await runAlicePs("[Environment]::SetEnvironmentVariable('WINLAB_PROFILE',$null,'User'); [Environment]::SetEnvironmentVariable('WINLAB_PERSIST',$null,'User'); Remove-Item Env:WINLAB_MODE -ErrorAction SilentlyContinue; Remove-Item Env:WINLAB_ROOT -ErrorAction SilentlyContinue; [Environment]::GetEnvironmentVariable('WINLAB_PROFILE','User'); [Environment]::GetEnvironmentVariable('WINLAB_AUDIT_TAG','User')");
  expect(out).toContain('Audit-2026');
  await check(page, 'complete');
});

/* Lab 12 expected values per Microsoft docs: systeminfo OS Version
 * shows base build only; full build = CurrentBuild.UBR (UBR is DWORD);
 * Get-HotFix reads Win32_QuickFixEngineering (CBS updates only), a
 * missing KB errors and does not prove absence; DISM /Online is the
 * running image and needs elevation (740 otherwise); SysWOW64
 * PowerShell is 32-bit (Is64BitProcess False, ARCHITEW6432=AMD64) on
 * 64-bit Windows; ProductType 1=workstation. */
test('Lab 12 system information', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-system-info');
  await openPowerShell(page);

  // Task 1 identity
  let out = await run(page, 'hostname; whoami; whoami /user');
  expect(out).toContain('WS01');
  expect(out).toContain('ws01\\labadmin');
  expect(out).toMatch(/labadmin\s+S-1-5-21-[\d-]+-1002/);
  out = await run(page, 'Get-CimInstance -ClassName Win32_ComputerSystem | Select-Object Name, Domain, PartOfDomain, Workgroup | Format-List | Out-String -Width 200');
  expect(out).toContain('WS01');
  expect(out).toContain('WORKGROUP');
  expect(out).toContain('False');
  await check(page, 'Task 2');

  // Task 2 version cross-check
  out = await run(page, 'ver; systeminfo');
  expect(out).toContain('Microsoft Windows 11 Pro');
  expect(out).toContain('10.0.26100 N/A Build 26100');
  out = await run(page, 'Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture, ProductType | Format-List | Out-String -Width 200');
  expect(out).toContain('Microsoft Windows 11 Pro');
  expect(out).toContain('26100');
  expect(out).toContain('64-bit');
  out = await run(page, "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' | Select-Object ProductName, EditionID, DisplayVersion, CurrentBuild, UBR, InstallationType | Format-List | Out-String -Width 200");
  expect(out).toContain('Windows 11 Pro');
  expect(out).toContain('Professional');
  expect(out).toContain('24H2');
  expect(out).toContain('1742');
  expect(out).toContain('Client');
  out = await run(page, 'Get-ComputerInfo -Property WindowsProductName, WindowsEditionId, WindowsVersion, OsBuildNumber, OsArchitecture | Format-List | Out-String -Width 200');
  expect(out).toContain('Windows 11 Pro');
  expect(out).toContain('26100');
  await check(page, 'Task 3');

  // Task 3 architecture incl. SysWOW64 nested PowerShell
  out = await run(page, '[Environment]::Is64BitOperatingSystem; [Environment]::Is64BitProcess; $env:PROCESSOR_ARCHITECTURE');
  expect(out).toContain('True');
  expect(out).toContain('AMD64');
  const t = term(page);
  await t.locator('.term-kbd').fill('& "$env:windir\\SysWOW64\\WindowsPowerShell\\v1.0\\powershell.exe" -NoProfile');
  await t.locator('.term-kbd').press('Enter');
  await expect(t).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
  out = await run(page, '[Environment]::Is64BitOperatingSystem; [Environment]::Is64BitProcess; $env:PROCESSOR_ARCHITECTURE; $env:PROCESSOR_ARCHITEW6432');
  expect(out).toContain('False');
  expect(out).toContain('x86');
  expect(out).toContain('AMD64');
  await t.locator('.term-kbd').fill('exit');
  await t.locator('.term-kbd').press('Enter');
  await expect(t).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
  await check(page, 'Task 4');

  // Task 4 hardware + msinfo32 GUI
  await run(page, 'msinfo32');
  const msinfo = page.locator('.win:visible').filter({ hasText: 'System Information' }).last();
  await expect(msinfo).toBeVisible({ timeout: 30_000 });
  await expect(msinfo).toContainText('Microsoft Windows 11 Pro');
  await expect(msinfo).toContainText('26100.1742');
  out = await run(page, 'Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer, Model, NumberOfLogicalProcessors, TotalPhysicalMemory | Format-List | Out-String -Width 200; Get-CimInstance Win32_Processor | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors, AddressWidth | Format-List | Out-String -Width 200; Get-CimInstance Win32_BIOS | Select-Object Manufacturer, SMBIOSBIOSVersion | Format-List | Out-String -Width 200');
  expect(out).toContain('Virtual Machine');
  expect(out).toContain('4294430720');
  expect(out).toContain('Xeon');
  expect(out).toContain('Hyper-V UEFI');
  out = await run(page, '$cs = Get-CimInstance Win32_ComputerSystem; [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)');
  expect(out).toContain('4');
  await check(page, 'Task 5');

  // Task 5 boot/timezone/event
  out = await run(page, '$os = Get-CimInstance Win32_OperatingSystem; $os | Select-Object LastBootUpTime, LocalDateTime, InstallDate | Format-List | Out-String -Width 200; Get-Date; Get-TimeZone | Format-List | Out-String -Width 200');
  expect(out).toContain('LastBootUpTime');
  expect(out).toContain('Pacific Standard Time');
  out = await run(page, "Get-WinEvent -FilterHashtable @{ LogName='System'; ProviderName='Microsoft-Windows-Kernel-General'; Id=12 } -MaxEvents 3 | Select-Object TimeCreated, Id, ProviderName | Format-List | Out-String -Width 200");
  expect(out).toContain('Microsoft-Windows-Kernel-General');
  await check(page, 'Task 6');

  // Task 6 updates: hotfix miss + DISM needs elevation
  out = await run(page, 'Get-HotFix | Select-Object HotFixID, Description, InstalledOn | Format-Table -AutoSize | Out-String -Width 200');
  expect(out).toContain('KB5044284');
  out = await run(page, 'Get-HotFix -Id KB0000000');
  expect(out).toContain('Cannot find the requested hotfix');
  out = await run(page, 'dism.exe /Online /Get-Packages /Format:Table');
  expect(out).toContain('Error: 740');
  await elevate(page);
  out = await run(page, 'dism.exe /Online /Get-Packages /Format:Table');
  expect(out).toContain('Package_for_KB5044284');
  expect(out).toContain('State : Installed');
  expect(out).toContain('26100.1742');
  await check(page, 'Task 7');

  // Task 7 CIM
  out = await run(page, '(Get-CimClass -ClassName Win32_LogicalDisk).CimClassProperties.Name');
  expect(out).toContain('FreeSpace');
  out = await run(page, 'Get-CimInstance -ClassName Win32_OperatingSystem | Get-Member');
  expect(out).toContain('Caption');
  out = await run(page, "Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType = 3' | Select-Object DeviceID, FileSystem, Size, FreeSpace | Format-List | Out-String -Width 200");
  expect(out).toContain('C:');
  expect(out).toContain('NTFS');
  await check(page, 'Task 8');

  // Task 8 report export
  out = await run(page, "$os = Get-CimInstance Win32_OperatingSystem; $cs = Get-CimInstance Win32_ComputerSystem; $cv = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'; $report = [pscustomobject]@{ CollectedAt = (Get-Date).ToString('o'); Computer = $cs.Name; Account = (whoami); Product = $os.Caption; Build = \"$($cv.CurrentBuild).$($cv.UBR)\"; OS64Bit = [Environment]::Is64BitOperatingSystem; Process64Bit = [Environment]::Is64BitProcess; DomainJoined = $cs.PartOfDomain; LastBoot = $os.LastBootUpTime; Source = 'CIM+Registry' }; $report | Export-Csv -Path \"$env:USERPROFILE\\winlab-system.csv\" -NoTypeInformation -Encoding UTF8; Get-Content \"$env:USERPROFILE\\winlab-system.csv\"");
  expect(out).toContain('WS01');
  expect(out).toContain('26100.1742');
  await check(page, 'Task 9');

  // Task 9 independent review
  out = await run(page, 'hostname; whoami /user; systeminfo');
  expect(out).toContain('Microsoft Windows 11 Pro');
  out = await run(page, "$disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType = 3' | Select-Object -First 1; $review = [pscustomobject]@{ Computer = (hostname); Account = (whoami); Product = (Get-CimInstance Win32_OperatingSystem).Caption; Build = \"$((Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion').CurrentBuild).$((Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion').UBR)\"; DomainJoined = (Get-CimInstance Win32_ComputerSystem).PartOfDomain; TimeZone = (Get-TimeZone).Id; LastBoot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime; DiskFreeGB = [math]::Round($disk.FreeSpace / 1GB, 2); HotFixCount = @(Get-HotFix).Count }; $review | Export-Csv -Path \"$env:USERPROFILE\\winlab-review.csv\" -NoTypeInformation -Encoding UTF8; Get-Content \"$env:USERPROFILE\\winlab-review.csv\"");
  expect(out).toContain('Pacific Standard Time');
  expect(out).toContain('26100.1742');
  await run(page, "echo 'T9 不适用 Windows 11 Pro 26100.1742' >> C:\\Users\\labadmin\\lab12-answers.txt");
  await check(page, 'complete');
});

/* Lab 13 expected values per Microsoft docs: whoami reads the captured
 * access token (user/groups/privileges), /logonid prints the logon SID
 * S-1-5-5-X-Y; group membership changes do not rewrite existing tokens
 * (new logon required); deny-only SIDs match deny ACEs only, never
 * allow ACEs; AdjustTokenPrivileges cannot add a privilege the token
 * does not hold; impersonation is thread-scoped and Identification
 * level cannot access objects as the client. */
test('Lab 13 access token', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-token');
  await openPowerShell(page);
  const psWin = psWindow(page).locator('.term-page:visible').last();
  const runasCmd = async (user: string, title: string) => {
    await psWin.locator('.term-kbd').fill(`runas /user:WS01\\${user} "cmd.exe /d /k title ${title}"`);
    await psWin.locator('.term-kbd').press('Enter');
    await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
    await psWin.locator('.term-kbd').fill('WinLab2026!');
    await psWin.locator('.term-kbd').press('Enter');
    const win = termWindow(page, title);
    await expect(win).toBeVisible({ timeout: 30_000 });
    return win;
  };

  // Task 1: alice token identity; USERNAME string does not change it
  await runasCmd('alice', 'TokenAliceOld');
  const aliceOld = await markWindow(page, 'TokenAliceOld', 'token-alice-old');
  await typeInWin(aliceOld, 'whoami & whoami /user & whoami /groups & whoami /priv');
  await expect(aliceOld).toContainText(/ws01\\alice\s+S-1-5-21-[\d-]+-1003/, { timeout: 30_000 });
  await expect(aliceOld).toContainText('SeChangeNotifyPrivilege');
  await typeInWin(aliceOld, 'set "USERNAME=Bob" & echo %USERNAME% & whoami');
  await expect(aliceOld).toContainText('ws01\\alice', { timeout: 30_000 });
  const aliceSid = (await aliceOld.innerText()).match(/S-1-5-21-[\d-]+-1003/)![0];
  await runPs(page, `Set-Content C:\\Users\\labadmin\\lab13-answers.txt 'T1 alice SID=${aliceSid} integrity=Medium'`);
  await check(page, 'Task 2');

  // Task 2: whoami /all + WindowsIdentity + Token Inspector GUI
  await typeInWin(aliceOld, 'whoami /all');
  await expect(aliceOld).toContainText('PRIVILEGES INFORMATION', { timeout: 30_000 });
  await typeInWin(aliceOld, 'powershell.exe -NoProfile -NoExit');
  await expect(aliceOld).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
  await typeInWin(aliceOld, "$id = [System.Security.Principal.WindowsIdentity]::GetCurrent(); $id | Select-Object Name, User, Owner, AuthenticationType, ImpersonationLevel | Format-List | Out-String -Width 200; $id.Groups | ForEach-Object { $_.Value }; $id.Dispose()");
  await expect(aliceOld).toContainText('ws01\\alice', { timeout: 30_000 });
  await expect(aliceOld).toContainText(/S-1-5-21-[\d-]+-1003/);
  await typeInWin(aliceOld, 'exit');
  await typeInWin(aliceOld, 'token-inspector');
  let out = '';
  const inspector = page.locator('.win:visible').filter({ hasText: 'Token Inspector' }).last();
  await expect(inspector).toBeVisible({ timeout: 30_000 });
  await expect(inspector).toContainText('TokenId');
  await expect(inspector).toContainText('DefaultDacl');
  await expect(inspector).toContainText('AuthenticationId');
  await check(page, 'Task 3');

  // Task 3: group membership vs captured token
  await psWin.locator('.term-kbd').fill('Start-Process powershell -Verb RunAs');
  await psWin.locator('.term-kbd').press('Enter');
  const uacYes = page.getByRole('button', { name: /^(Yes|是)$/ });
  await expect(uacYes).toBeVisible({ timeout: 30_000 });
  await uacYes.click();
  const elevWin = termWindow(page, /Administrator:.*PowerShell/);
  await expect(elevWin).toBeVisible({ timeout: 30_000 });
  const runElev = async (line: string): Promise<string> => {
    const marker = 'DONE' + (++markerSeq) + 'X';
    const t = elevWin.locator('.term-page:visible').last();
    const kbd = t.locator('.term-kbd');
    await kbd.fill('cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
    await kbd.press('Enter');
    await expect(t).toContainText(marker, { timeout: 30_000 });
    return t.innerText();
  };
  out = await runElev('net localgroup WinLabReaders /add; net localgroup WinLabReaders alice /add; net localgroup WinLabReaders; icacls C:\\WinLab-Token /grant "WS01\\WinLabReaders:(OI)(CI)RX"; icacls C:\\WinLab-Token\\report.txt');
  expect(out).toContain('WinLabReaders');
  expect(out).toContain('(RX)');
  await typeInWin(aliceOld, 'cls & whoami /groups & type C:\\WinLab-Token\\report.txt');
  await expect(aliceOld).toContainText(/Access is denied|denied/i, { timeout: 30_000 });
  await runasCmd('alice', 'TokenAliceNew');
  const aliceNew = await markWindow(page, 'TokenAliceNew', 'token-alice-new');
  await typeInWin(aliceNew, 'whoami /groups & type C:\\WinLab-Token\\report.txt');
  await expect(aliceNew).toContainText('WinLabReaders', { timeout: 30_000 });
  await expect(aliceNew).toContainText('Training report');
  const bobWin = await runasCmd('bob', 'TokenBob');
  await typeInWin(bobWin, 'whoami /user & type C:\\WinLab-Token\\report.txt');
  await expect(bobWin).toContainText(/bob\s+S-1-5-21-[\d-]+-1004/, { timeout: 30_000 });
  await expect(bobWin).toContainText(/Access is denied|denied/i);
  out = await runElev('net localgroup WinLabReaders alice /delete; net localgroup WinLabReaders');
  await typeInWin(aliceNew, 'type C:\\WinLab-Token\\report.txt');
  await expect(aliceNew).toContainText('Training report', { timeout: 30_000 });
  const aliceFresh = await runasCmd('alice', 'TokenAliceFresh');
  await typeInWin(aliceFresh, 'cls & whoami /groups & type C:\\WinLab-Token\\report.txt');
  await expect(aliceFresh).toContainText(/Access is denied|denied/i, { timeout: 30_000 });
  out = await runElev('net localgroup WinLabReaders; icacls C:\\WinLab-Token\\report.txt; whoami /groups');
  expect(out).toContain('WinLabReaders:(I)(RX)');
  await check(page, 'Task 4');

  // Task 4: filtered vs elevated labadmin
  out = await runPs(page, 'whoami /user; whoami /groups; whoami /priv');
  expect(out).toMatch(/labadmin\s+S-1-5-21-[\d-]+-1002/);
  expect(out).toContain('Group used for deny only');
  expect(out).toContain('S-1-16-8192');
  out = await runPs(page, 'Get-Content C:\\WinLab-Token\\report.txt');
  expect(out).toMatch(/denied/i);
  out = await runElev('whoami /user; whoami /groups; whoami /priv; Get-Content C:\\WinLab-Token\\report.txt');
  expect(out).toMatch(/labadmin\s+S-1-5-21-[\d-]+-1002/);
  expect(out).toContain('S-1-16-12288');
  expect(out).not.toContain('deny only');
  expect(out).toContain('Training report');
  await check(page, 'Task 5');

  // Task 5: privilege adjust demo in Inspector
  await inspector.getByRole('button', { name: 'Privilege adjust demo' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('ERROR_NOT_ALL_ASSIGNED (1300)', { timeout: 30_000 });
  await expect(inspector).toContainText('SeChangeNotifyPrivilege enable: ok');
  out = await runElev('whoami /priv');
  expect(out).toContain('SeDebugPrivilege');
  await check(page, 'Task 6');

  // Task 6: alice Start-Process child inherits her logon; bob differs
  await typeInWin(aliceNew, 'powershell.exe -NoProfile -NoExit');
  await expect(aliceNew).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
  await typeInWin(aliceNew, '$PID; Get-CimInstance Win32_Process -Filter "ProcessId=$PID" | Select-Object ProcessId, ParentProcessId, SessionId, Name | Format-List | Out-String -Width 200');
  await expect(aliceNew).toContainText('SessionId', { timeout: 30_000 });
  await typeInWin(aliceNew, 'Start-Process cmd.exe');
  const childWin = termWindow(page, /cmd\.exe|Command Prompt/i).last();
  await expect(childWin).toBeVisible({ timeout: 30_000 });
  await typeInWin(childWin, 'whoami /all');
  await expect(childWin).toContainText('PRIVILEGES INFORMATION', { timeout: 30_000 });
  await typeInWin(aliceNew, 'exit');
  await typeInWin(bobWin, 'whoami /user & whoami /logonid');
  await expect(bobWin).toContainText(/S-1-5-5-\d+-\d+/, { timeout: 30_000 });
  await check(page, 'Task 7');

  // Task 7: impersonation demo
  await inspector.getByRole('button', { name: 'Impersonation demo' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('Thread A impersonating bob', { timeout: 30_000 });
  await expect(inspector).toContainText('allowed');
  await expect(inspector).toContainText('BadImpersonationLevel');
  await runPs(page, "Add-Content C:\\Users\\labadmin\\lab13-answers.txt 'T7 thread A as bob read ok; Identification refused'");
  await check(page, 'Task 8');

  // Task 8: alice two logons + bob logonid + query session
  await typeInWin(aliceOld, 'whoami /logonid');
  await expect(aliceOld).toContainText(/S-1-5-5-\d+-\d+/, { timeout: 30_000 });
  await typeInWin(aliceNew, 'whoami /logonid');
  await expect(aliceNew).toContainText(/S-1-5-5-\d+-\d+/, { timeout: 30_000 });
  out = await runPs(page, 'query session');
  expect(out).toContain('console');
  await runPs(page, "Add-Content C:\\Users\\labadmin\\lab13-answers.txt 'T8 same SessionId, different AuthenticationId per logon'");
  await check(page, 'Task 9');

  // Task 9: default DACL vs file DACL (alice TEMP)
  await typeInWin(aliceOld, 'powershell.exe -NoProfile -NoExit');
  await expect(aliceOld).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
  await typeInWin(aliceOld, "Set-Content \"$env:TEMP\\WinLab-token-demo.txt\" 'demo'; Get-Acl \"$env:TEMP\\WinLab-token-demo.txt\" | Format-List Owner,AccessToString,Sddl | Out-String -Width 200; Remove-Item \"$env:TEMP\\WinLab-token-demo.txt\"; Test-Path \"$env:TEMP\\WinLab-token-demo.txt\"");
  await expect(aliceOld).toContainText('Sddl', { timeout: 30_000 });
  await expect(aliceOld).toContainText('False');
  await typeInWin(aliceOld, 'exit');
  await check(page, 'Task 10');

  // Task 10: three contexts review
  await typeInWin(aliceFresh, 'whoami /user & whoami /groups & whoami /priv & whoami /logonid & type C:\\WinLab-Token\\report.txt');
  await expect(aliceFresh).toContainText(/S-1-5-5-\d+-\d+/, { timeout: 30_000 });
  out = await runPs(page, 'whoami /user; whoami /groups; whoami /priv; whoami /logonid');
  expect(out).toContain('deny only');
  out = await runElev('whoami /user; whoami /groups; whoami /priv; whoami /logonid; Get-Content C:\\WinLab-Token\\report.txt');
  expect(out).toContain('Training report');
  const adminSid = out.match(/S-1-5-21-[\d-]+-1002/)![0];
  await runPs(page, `Add-Content C:\\Users\\labadmin\\lab13-answers.txt 'T10 alice=${aliceSid} Medium; labadmin=${adminSid} Medium deny-only / High elevated'`);
  await check(page, 'complete');
});

/* Lab 14 expected values per Microsoft docs: privileges are assigned by
 * User Rights Assignment and captured in the logon token (policy change
 * applies at next logon); logon rights never appear in whoami /priv;
 * AdjustTokenPrivileges cannot add a privilege, absent request returns
 * ERROR_NOT_ALL_ASSIGNED (1300) with partial success; LUIDs per
 * [MS-LSAD] (SeBackup 17, SeDebug 20, SeChangeNotify 23, SeTimeZone 34);
 * SeChangeNotifyPrivilege skips traverse checks only; backup/restore
 * intent (FILE_FLAG_BACKUP_SEMANTICS) overrides the DACL only with the
 * privilege enabled. */
test('Lab 14 privileges', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-privileges');
  await openPowerShell(page);
  const psWin = psWindow(page).locator('.term-page:visible').last();
  const runasCmd = async (user: string, title: string) => {
    await psWin.locator('.term-kbd').fill(`runas /user:WS01\\${user} "cmd.exe /d /k title ${title}"`);
    await psWin.locator('.term-kbd').press('Enter');
    await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
    await psWin.locator('.term-kbd').fill('WinLab2026!');
    await psWin.locator('.term-kbd').press('Enter');
    const win = termWindow(page, title);
    await expect(win).toBeVisible({ timeout: 30_000 });
    return win;
  };
  const elevatePs = async () => {
    await psWin.locator('.term-kbd').fill('Start-Process powershell -Verb RunAs');
    await psWin.locator('.term-kbd').press('Enter');
    const yes = page.getByRole('button', { name: /^(Yes|是)$/ });
    await expect(yes).toBeVisible({ timeout: 30_000 });
    await yes.click();
    const win = termWindow(page, /Administrator:.*PowerShell/);
    await expect(win).toBeVisible({ timeout: 30_000 });
    return win;
  };
  const runIn = async (win: Locator, line: string): Promise<string> => {
    const marker = 'DONE' + (++markerSeq) + 'X';
    const t = win.locator('.term-page:visible').last();
    const kbd = t.locator('.term-kbd');
    await kbd.fill('cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
    await kbd.press('Enter');
    await expect(t).toContainText(marker, { timeout: 30_000 });
    return t.innerText();
  };

  // Task 1: alice privileges vs readme DACL
  const aliceOld = await runasCmd('alice', 'PrivAliceOld');
  await typeInWin(aliceOld, 'whoami /user & whoami /priv & icacls C:\\WinLab-Privileges\\readme.txt & type C:\\WinLab-Privileges\\readme.txt');
  await expect(aliceOld).toContainText(/ws01\\alice\s+S-1-5-21-[\d-]+-1003/, { timeout: 30_000 });
  await expect(aliceOld).toContainText('SeChangeNotifyPrivilege');
  await expect(aliceOld).toContainText('BUILTIN\\Users:(RX)');
  await expect(aliceOld).toContainText('Privileges teaching directory');
  await expect(aliceOld).not.toContainText('SeBackupPrivilege');
  await expect(aliceOld).not.toContainText('SeTimeZonePrivilege');
  await check(page, 'Task 2');

  // Task 2: secpol GUI + secedit export from elevated token
  await runPs(page, 'secpol.msc');
  const secpol = page.locator('.win:visible').filter({ hasText: /Local Security Policy|Local Group Policy/ }).last();
  await expect(secpol).toBeVisible({ timeout: 30_000 });
  const elevWin = await elevatePs();
  let out = await runIn(elevWin, 'secedit /export /cfg C:\\WinLab-Privileges\\rights.inf /areas USER_RIGHTS; Select-String -Path C:\\WinLab-Privileges\\rights.inf -Pattern \'^SeTimeZonePrivilege\\s*=\'');
  expect(out).toContain('SeTimeZonePrivilege = *S-1-5-32-544');
  expect(out).toContain('*S-1-5-19');
  await runPs(page, "Set-Content C:\\Users\\labadmin\\lab14-answers.txt 'T2 SeNetworkLogonRight is a logon right, absent from whoami /priv'");
  await check(page, 'Task 3');

  // Task 3: add WinLabOperators in secpol, old token unchanged, new logon gains
  const openTimeZone = async () => {
    await secpol.locator('.win-title').first().click();
    const existingRow = secpol.getByText('Change the time zone', { exact: true }).first();
    for (const label of await existingRow.isVisible().catch(() => false)
      ? [] : ['Windows Settings', 'Security Settings', 'Local Policies', 'User Rights Assignment']) {
      const node = secpol.locator('.tv-row').filter({ hasText: label }).first();
      if (await node.isVisible().catch(() => false)) await node.dblclick();
    }
    const row = secpol.getByText('Change the time zone', { exact: true }).first();
    await expect(row).toBeVisible({ timeout: 30_000 });
    await row.dblclick();
    const dlg = page.locator('.win:visible, .dlg-shade:visible').filter({ hasText: 'Change the time zone Properties' }).last();
    await expect(dlg).toBeVisible({ timeout: 30_000 });
    return dlg;
  };
  let dlg = await openTimeZone();
  await dlg.getByRole('button', { name: /Add User or Group/ }).click();
  const picker = page.locator('.dlg-shade:visible').filter({ hasText: 'Select Users' }).last();
  await expect(picker).toBeVisible({ timeout: 30_000 });
  await picker.locator('.op-box').click();
  await page.keyboard.type('WinLabOperators');
  await picker.getByRole('button', { name: 'Check Names' }).click();
  await picker.getByRole('button', { name: 'OK' }).click();
  await expect(dlg).toContainText('WinLabOperators', { timeout: 30_000 });
  await dlg.getByRole('button', { name: 'OK' }).click();
  await typeInWin(aliceOld, 'cls & whoami /priv');
  await expect(aliceOld).toContainText('SeChangeNotifyPrivilege', { timeout: 30_000 });
  await expect(aliceOld).not.toContainText('SeTimeZonePrivilege');
  const aliceNew = await runasCmd('alice', 'PrivAliceNew');
  await typeInWin(aliceNew, 'whoami /priv');
  await expect(aliceNew).toContainText('SeTimeZonePrivilege', { timeout: 30_000 });
  // Revoke in secpol; retained token keeps it, fresh logon loses it
  dlg = await openTimeZone();
  await dlg.getByText(/WinLabOperators/).first().click();
  await dlg.getByRole('button', { name: 'Remove' }).click();
  await dlg.getByRole('button', { name: 'OK' }).click();
  await typeInWin(aliceNew, 'cls & whoami /priv');
  await expect(aliceNew).toContainText('SeTimeZonePrivilege', { timeout: 30_000 });
  const aliceFresh = await runasCmd('alice', 'PrivAliceFresh');
  await typeInWin(aliceFresh, 'whoami /priv');
  await expect(aliceFresh).toContainText('SeChangeNotifyPrivilege', { timeout: 30_000 });
  await expect(aliceFresh).not.toContainText('SeTimeZonePrivilege');
  await check(page, 'Task 4');

  // Task 4: filtered vs elevated privileges + Inspector LUID table
  out = await runPs(page, 'whoami /priv');
  expect(out).toContain('SeChangeNotifyPrivilege');
  expect(out).not.toContain('SeDebugPrivilege');
  out = await runIn(elevWin, 'whoami /priv');
  expect(out).toContain('SeDebugPrivilege');
  expect(out).toMatch(/SeDebugPrivilege\s+Debug programs\s+Disabled/);
  await runPs(page, 'privilege-inspector');
  const inspector = page.locator('.win:visible').filter({ hasText: 'Privilege Inspector' }).last();
  await expect(inspector).toBeVisible({ timeout: 30_000 });
  await expect(inspector).toContainText('SeChangeNotifyPrivilege');
  await expect(inspector).toContainText('{0,23}');
  await check(page, 'Task 5');

  // Task 5: adjust demo
  await inspector.getByRole('button', { name: 'Adjust demo' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('ERROR_NOT_ALL_ASSIGNED', { timeout: 30_000 });
  await expect(inspector).toContainText('partial success');
  await expect(inspector).toContainText('TOKEN_ADJUST_PRIVILEGES');
  await runPs(page, "Add-Content C:\\Users\\labadmin\\lab14-answers.txt 'T5 absent privilege: ERROR_NOT_ALL_ASSIGNED 1300, not added'");
  await check(page, 'Task 6');

  // Task 6: traverse known path vs list, demo disables privilege
  await typeInWin(aliceFresh, 'cls & dir C:\\WinLab-Privileges\\Traverse & type C:\\WinLab-Privileges\\Traverse\\Known\\note.txt');
  await expect(aliceFresh).toContainText('Known-path note', { timeout: 30_000 });
  await expect(aliceFresh).toContainText(/Access is denied|denied/i);
  await inspector.getByRole('button', { name: 'Traverse demo' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('SeChangeNotifyPrivilege Disabled', { timeout: 30_000 });
  await expect(inspector).toContainText('note.txt = denied');
  await check(page, 'Task 7');

  // Task 7: bob into Backup Operators, backup/restore intent demo
  out = await runIn(elevWin, 'net localgroup "Backup Operators" bob /add; net localgroup "Backup Operators"');
  expect(out).toContain('bob');
  const bobWin = await runasCmd('bob', 'PrivBob');
  await typeInWin(bobWin, 'whoami /priv & type C:\\WinLab-Privileges\\BackupDemo.txt');
  await expect(bobWin).toContainText(/SeBackupPrivilege\s+Back up files and directories\s+Disabled/, { timeout: 30_000 });
  await expect(bobWin).toContainText(/Access is denied|denied/i);
  await inspector.getByRole('button', { name: 'Backup demo' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('backup-intent read, privilege Enabled = allowed', { timeout: 30_000 });
  await expect(inspector).toContainText('ordinary read, privilege Enabled = denied');
  await expect(inspector).toContainText('restore-intent write, Enabled = allowed');
  await check(page, 'Task 8');

  // Task 8: service contexts
  await inspector.getByRole('button', { name: 'Service contexts' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('LOCAL SERVICE', { timeout: 30_000 });
  await expect(inspector).toContainText('SeImpersonatePrivilege');
  await runPs(page, "Add-Content C:\\Users\\labadmin\\lab14-answers.txt 'T8 SeImpersonatePrivilege in service contexts; verify reachable interface'");
  await check(page, 'Task 9');

  // Task 9: three contexts review
  await typeInWin(aliceFresh, 'whoami /user & whoami /groups & whoami /priv');
  await expect(aliceFresh).toContainText('SeChangeNotifyPrivilege', { timeout: 30_000 });
  out = await runPs(page, 'whoami /user; whoami /groups; whoami /priv');
  expect(out).toContain('deny only');
  out = await runIn(elevWin, 'whoami /user; whoami /groups; whoami /priv');
  expect(out).toContain('SeDebugPrivilege');
  const aliceSid14 = (await aliceFresh.innerText()).match(/S-1-5-21-[\d-]+-1003/)![0];
  const adminSid14 = out.match(/S-1-5-21-[\d-]+-1002/)![0];
  await runPs(page, `Add-Content C:\\Users\\labadmin\\lab14-answers.txt 'T9 alice=${aliceSid14} Medium; labadmin=${adminSid14} Medium deny-only / High SeDebugPrivilege'`);
  await check(page, 'Task 10');

  // Task 10: restore (bob out of Backup Operators, delete rights.inf)
  out = await runIn(elevWin, 'net localgroup "Backup Operators" bob /delete; net localgroup "Backup Operators"');
  out = await runIn(elevWin, 'del C:\\WinLab-Privileges\\rights.inf; Test-Path C:\\WinLab-Privileges\\rights.inf');
  expect(out).toContain('False');
  const aliceFinal = await runasCmd('alice', 'PrivAliceFinal');
  await typeInWin(aliceFinal, 'whoami /priv');
  await expect(aliceFinal).toContainText('SeChangeNotifyPrivilege', { timeout: 30_000 });
  await expect(aliceFinal).not.toContainText('SeTimeZonePrivilege');
  await check(page, 'complete');
});

/* Lab 15 expected values per Microsoft docs: a security descriptor
 * carries Owner/Group/DACL/SACL/control flags; SDDL sections O:/G:/D:/S:
 * with ACE fields type;flags;rights;object;inherited-object;trustee
 * [SDDL]; owner holds implicit READ_CONTROL/WRITE_DAC but no data
 * right without a DACL grant; NULL DACL grants all, empty DACL grants
 * none [DACL]; SACL read needs ACCESS_SYSTEM_SECURITY/SeSecurityPrivilege
 * and 4663 needs audit policy + matching SACL ACE + actual access;
 * self-relative header is 20 bytes with offsets, SE_SELF_RELATIVE
 * 0x8000 [SECURITY_DESCRIPTOR]. */
test('Lab 15 security descriptor', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-security-descriptor');
  await openPowerShell(page);
  const psWin = psWindow(page).locator('.term-page:visible').last();
  const runasCmd = async (user: string, title: string) => {
    await psWin.locator('.term-kbd').fill(`runas /user:WS01\\${user} "cmd.exe /d /k title ${title}"`);
    await psWin.locator('.term-kbd').press('Enter');
    await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
    await psWin.locator('.term-kbd').fill('WinLab2026!');
    await psWin.locator('.term-kbd').press('Enter');
    const win = termWindow(page, title);
    await expect(win).toBeVisible({ timeout: 30_000 });
    return win;
  };
  const elevatePs = async () => {
    await psWin.locator('.term-kbd').fill('Start-Process powershell -Verb RunAs');
    await psWin.locator('.term-kbd').press('Enter');
    const yes = page.getByRole('button', { name: /^(Yes|是)$/ });
    await expect(yes).toBeVisible({ timeout: 30_000 });
    await yes.click();
    const win = termWindow(page, /Administrator:.*PowerShell/);
    await expect(win).toBeVisible({ timeout: 30_000 });
    return win;
  };
  const runIn = async (win: Locator, line: string): Promise<string> => {
    const marker = 'DONE' + (++markerSeq) + 'X';
    const t = win.locator('.term-page:visible').last();
    const kbd = t.locator('.term-kbd');
    await kbd.fill('cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
    await kbd.press('Enter');
    await expect(t).toContainText(marker, { timeout: 30_000 });
    return t.innerText();
  };

  // Task 1: alice reads report, bob denied
  const aliceWin = await runasCmd('alice', 'SdAlice');
  await typeInWin(aliceWin, 'whoami /user & whoami /groups & type C:\\WinLab-SD\\report.txt');
  await expect(aliceWin).toContainText('WinLabReaders', { timeout: 30_000 });
  await expect(aliceWin).toContainText('Security descriptor report', { timeout: 30_000 });
  const bobWin = await runasCmd('bob', 'SdBob');
  await typeInWin(bobWin, 'whoami /user & type C:\\WinLab-SD\\report.txt');
  await expect(bobWin).toContainText(/Access is denied|denied/i, { timeout: 30_000 });
  await check(page, 'Task 2');

  // Task 2: Get-Acl + inspector same descriptor
  let out = await runPs(page, "$sd = Get-Acl -LiteralPath 'C:\\WinLab-SD\\report.txt'; $sd | Format-List Owner,Group,AccessToString,Sddl | Out-String -Width 200");
  expect(out).toContain('labadmin');
  expect(out).toContain('WinLabReaders');
  expect(out).toMatch(/O:S-1-5-21-[\d-]+G:S-1-5-32-544D:P/);
  await runPs(page, 'sd-inspector');
  const inspector = page.locator('.win:visible').filter({ hasText: 'Security Descriptor Inspector' }).last();
  await expect(inspector).toBeVisible({ timeout: 30_000 });
  await expect(inspector).toContainText('report.txt');
  await expect(inspector).toContainText('WinLabReaders');
  await check(page, 'Task 3');

  // Task 3: owner alice cannot read data, can read descriptor
  await typeInWin(aliceWin, 'cls & type C:\\WinLab-SD\\owner-test.txt & powershell -Command "(Get-Acl C:\\WinLab-SD\\owner-test.txt).Owner"');
  await expect(aliceWin).toContainText(/Access is denied|denied/i, { timeout: 30_000 });
  await expect(aliceWin).toContainText('alice', { timeout: 30_000 });
  out = await runPs(page, "$sd.GetOwner([System.Security.Principal.SecurityIdentifier]).Value; $sd.GetGroup([System.Security.Principal.SecurityIdentifier]).Value");
  expect(out).toMatch(/S-1-5-21-[\d-]+-1002/);
  expect(out).toContain('S-1-5-32-544');
  await runPs(page, "Set-Content C:\\Users\\labadmin\\lab15-answers.txt 'T3 owner implicit READ_CONTROL and WRITE_DAC, no data right'");
  await check(page, 'Task 4');

  // Task 4: mask read ok, append denied
  await typeInWin(aliceWin, 'cls & type C:\\WinLab-SD\\report.txt & echo extra>>C:\\WinLab-SD\\report.txt');
  await expect(aliceWin).toContainText('Security descriptor report', { timeout: 30_000 });
  await expect(aliceWin).toContainText(/Access is denied|denied/i, { timeout: 30_000 });
  out = await runPs(page, "icacls C:\\WinLab-SD\\report.txt; $sd.Access | ForEach-Object { '{0} {1} 0x{2:X8}' -f $_.IdentityReference, $_.AccessControlType, [int]$_.FileSystemRights }");
  expect(out).toContain('WinLabReaders:(R)');
  expect(out).toContain('0x00120089');
  await runPs(page, "Add-Content C:\\Users\\labadmin\\lab15-answers.txt 'T4 FILE_READ_DATA 0x1 granted, append 0x2 denied'");
  await check(page, 'Task 5');

  // Task 5: three DACL states
  await inspector.getByRole('button', { name: 'DACL three states' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('absent-dacl', { timeout: 30_000 });
  await expect(inspector).toContainText('null-dacl: DACL_PRESENT=true pointer=null');
  await expect(inspector).toContainText('empty-dacl: DACL_PRESENT=true pointer=present ACEs=0 -> DACL check failed');
  await runPs(page, "Add-Content C:\\Users\\labadmin\\lab15-answers.txt 'T5 NULL DACL grants, empty DACL denies'");
  await check(page, 'Task 6');

  // Task 6: SACL audit event + privilege-gated query
  await typeInWin(aliceWin, 'cls & type C:\\WinLab-SD\\audit.txt');
  await expect(aliceWin).toContainText('Audited document', { timeout: 30_000 });
  await typeInWin(bobWin, 'cls & type C:\\WinLab-SD\\audit.txt');
  await expect(bobWin).toContainText(/Access is denied|denied/i, { timeout: 30_000 });
  out = await runPs(page, "Get-Acl -LiteralPath 'C:\\WinLab-SD\\audit.txt' -Audit");
  expect(out).toMatch(/unauthorized|denied/i);
  const elevWin = await elevatePs();
  out = await runIn(elevWin, "(Get-Acl -LiteralPath 'C:\\WinLab-SD\\audit.txt' -Audit).Audit | Format-List IdentityReference,FileSystemRights,AuditFlags,IsInherited | Out-String -Width 200");
  expect(out).toContain('WinLabReaders');
  expect(out).toContain('Success');
  out = await runIn(elevWin, "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4663} | Select-Object -First 1 Id,Message | Format-List | Out-String -Width 200");
  expect(out, out).toContain('4663');
  await check(page, 'Task 7');

  // Task 7: SDDL parse + actual file SDDL
  out = await runPs(page, "$raw = [System.Security.AccessControl.RawSecurityDescriptor]::new('O:BAG:SYD:P(A;;FA;;;SY)(A;;FR;;;BU)'); $raw.Owner.Value; $raw.Group.Value; $raw.ControlFlags; $raw.DiscretionaryAcl | Format-Table AceType,AccessMask,SecurityIdentifier -AutoSize | Out-String -Width 200; (Get-Acl C:\\WinLab-SD\\report.txt).Sddl");
  expect(out).toContain('S-1-5-32-544');
  expect(out).toContain('S-1-5-18');
  expect(out).toContain('SelfRelative');
  expect(out).toContain('AccessAllowed');
  await inspector.getByRole('button', { name: 'SDDL + binary demo' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('Invalid SDDL rejected: true', { timeout: 30_000 });
  await runPs(page, "Add-Content C:\\Users\\labadmin\\lab15-answers.txt 'T7 BA=S-1-5-32-544 SY=S-1-5-18'");
  await check(page, 'Task 8');

  // Task 8: disable inheritance, convert explicit, alice still reads
  out = await runPs(page, "$sd2 = Get-Acl C:\\WinLab-SD\\inherit-test.txt; $sd2.AreAccessRulesProtected; $sd2.AreAccessRulesCanonical");
  expect(out).toContain('False');
  out = await runIn(elevWin, 'icacls C:\\WinLab-SD\\inherit-test.txt /inheritance:d; icacls C:\\WinLab-SD\\inherit-test.txt');
  expect(out).toContain('WinLabReaders:(R)');
  expect(out).not.toContain('(I)');
  await typeInWin(aliceWin, 'cls & type C:\\WinLab-SD\\inherit-test.txt');
  await expect(aliceWin).toContainText('Inheritance test document', { timeout: 30_000 });
  await check(page, 'Task 9');

  // Task 9: self-relative binary offsets
  out = await runPs(page, "$bytes = New-Object byte[] $raw.BinaryLength; $raw.GetBinaryForm($bytes,0); [pscustomobject]@{ Revision = $bytes[0]; Control = ('0x{0:X4}' -f [BitConverter]::ToUInt16($bytes,2)); OwnerOffset = [BitConverter]::ToUInt32($bytes,4); DaclOffset = [BitConverter]::ToUInt32($bytes,16) } | Format-List | Out-String");
  expect(out).toMatch(/Revision\s*:\s*1/);
  expect(out).toMatch(/Control\s*:\s*0x9[0-9A-F]{3}/i);
  expect(out).toMatch(/DaclOffset\s*:\s*20/);
  await inspector.getByRole('button', { name: 'SDDL + binary demo' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('Round-trip owner/group/ACEs: S-1-5-32-544 / S-1-5-18 / 2', { timeout: 30_000 });
  await check(page, 'Task 10');

  // Task 10: review three objects + registry/service descriptors
  await typeInWin(aliceWin, 'cls & type C:\\WinLab-SD\\private.txt');
  await expect(aliceWin).toContainText(/Access is denied|denied/i, { timeout: 30_000 });
  out = await runPs(page, "Get-Acl 'HKLM:\\SOFTWARE' | Format-List Owner,Group,Sddl | Out-String -Width 200; sc.exe sdshow WinLabDemo");
  expect(out).toContain('Sddl');
  expect(out).toContain('D:(A;;');
  await runPs(page, "Add-Content C:\\Users\\labadmin\\lab15-answers.txt 'T10 report readable, private denied, owner-test owner no data; HKLM registry, WinLabDemo service'");
  await check(page, 'complete');
});

/* Lab 16 expected values per Microsoft docs: AccessCheck walks ACEs
 * in stored order, shrinking RemainingAccess; a matching deny that
 * intersects the unsatisfied remainder denies, full satisfaction
 * grants and stops [How DACLs Control Access]; canonical order is
 * explicit deny, explicit allow, inherited deny, inherited allow
 * [Order of ACEs in a DACL]; FILE_GENERIC_READ 0x00120089,
 * FILE_GENERIC_WRITE 0x00120116, FILE_GENERIC_EXECUTE 0x001200A0,
 * FILE_ALL_ACCESS 0x001F01FF [File Security and Access Rights];
 * deny-only SIDs match deny ACEs only; MAXIMUM_ALLOWED 0x02000000
 * returns the granted set; an open handle keeps its granted access
 * after DACL edits. */
test('Lab 16 DACL', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-dacl');
  await openPowerShell(page);
  const psWin = psWindow(page).locator('.term-page:visible').last();
  const runasCmd = async (user: string, title: string) => {
    await psWin.locator('.term-kbd').fill(`runas /user:WS01\\${user} "cmd.exe /d /k title ${title}"`);
    await psWin.locator('.term-kbd').press('Enter');
    await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
    await psWin.locator('.term-kbd').fill('WinLab2026!');
    await psWin.locator('.term-kbd').press('Enter');
    const win = termWindow(page, title);
    await expect(win).toBeVisible({ timeout: 30_000 });
    return win;
  };
  const elevatePs = async () => {
    await psWin.locator('.term-kbd').fill('Start-Process powershell -Verb RunAs');
    await psWin.locator('.term-kbd').press('Enter');
    const yes = page.getByRole('button', { name: /^(Yes|是)$/ });
    await expect(yes).toBeVisible({ timeout: 30_000 });
    await yes.click();
    const win = termWindow(page, /Administrator:.*PowerShell/);
    await expect(win).toBeVisible({ timeout: 30_000 });
    return win;
  };
  const runIn = async (win: Locator, line: string): Promise<string> => {
    const marker = 'DONE' + (++markerSeq) + 'X';
    const t = win.locator('.term-page:visible').last();
    const kbd = t.locator('.term-kbd');
    await kbd.fill('cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
    await kbd.press('Enter');
    await expect(t).toContainText(marker, { timeout: 30_000 });
    return t.innerText();
  };

  // Task 1: alice reads report via group, bob denied
  const aliceWin = await runasCmd('alice', 'DaclAlice');
  await typeInWin(aliceWin, 'whoami /user & whoami /groups & type C:\\WinLab-DACL\\report.txt');
  await expect(aliceWin).toContainText('WinLabReaders', { timeout: 30_000 });
  await expect(aliceWin).toContainText('Quarterly training report', { timeout: 30_000 });
  const bobWin = await runasCmd('bob', 'DaclBob');
  await typeInWin(bobWin, 'whoami /user & type C:\\WinLab-DACL\\report.txt');
  await expect(bobWin).toContainText(/Access is denied|denied/i, { timeout: 30_000 });
  await runPs(page, "Get-Acl -LiteralPath 'C:\\WinLab-DACL\\report.txt' | Format-List Owner,AccessToString | Out-String -Width 200");
  await check(page, 'Task 2');

  // Task 2: mask arithmetic + raw ACE masks + observer
  let out = await runPs(page, "$read = 0x1; $write = 0x2; $request = $read -bor $write; '{0:X8}' -f $request; ($request -band $write) -eq $write");
  expect(out).toContain('00000003');
  expect(out).toContain('True');
  out = await runPs(page, "$p = 'C:\\WinLab-DACL\\report.txt'; (Get-Acl -LiteralPath $p).Access | Format-Table IdentityReference,AccessControlType,FileSystemRights,IsInherited -AutoSize | Out-String -Width 200; icacls $p");
  expect(out).toContain('WinLabReaders');
  expect(out).toContain('WinLabReaders:(R)');
  await runPs(page, 'dacl-inspector');
  const inspector = page.locator('.win:visible').filter({ hasText: 'Access Check Observer' }).last();
  await expect(inspector).toBeVisible({ timeout: 30_000 });
  await inspector.getByRole('button', { name: 'Access mask' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('narrow.txt alice request 0x1: GRANTED', { timeout: 30_000 });
  await expect(inspector).toContainText('narrow.txt alice request 0x3: DENIED');
  await runPs(page, "Set-Content C:\\Users\\labadmin\\lab16-answers.txt 'T2 request 0x3, remaining 0x2'");
  await check(page, 'Task 3');

  // Task 3: generic mapping
  await inspector.getByRole('button', { name: 'Generic mapping' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('file GENERIC_READ -> 0x00120089', { timeout: 30_000 });
  await expect(inspector).toContainText('narrow.txt alice request GENERIC_READ: DENIED');
  await expect(inspector).toContainText('report.txt alice request GENERIC_READ: GRANTED');
  await runPs(page, "Add-Content C:\\Users\\labadmin\\lab16-answers.txt 'T3 FILE_GENERIC_READ 0x00120089'");
  await check(page, 'Task 4');

  // Task 4: manual derivation
  await inspector.getByRole('button', { name: 'Manual derivation' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('two allows request 0x3: GRANTED', { timeout: 30_000 });
  await expect(inspector).toContainText('second ACE deny request 0x3: DENIED');
  await expect(inspector).toContainText('second ACE wrong bit request 0x3: DENIED');
  await expect(inspector).toContainText('deny write, request 0x1 only: GRANTED');
  await runPs(page, "Add-Content C:\\Users\\labadmin\\lab16-answers.txt 'T4 granted denied denied granted'");
  await check(page, 'Task 5');

  // Task 5: ACE order + canonical + verify
  await inspector.getByRole('button', { name: 'ACE order' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('order-a (deny first) request 0x1: GRANTED', { timeout: 30_000 });
  await expect(inspector).toContainText('order-a request 0x3: DENIED');
  await expect(inspector).toContainText('order-b request 0x3: GRANTED');
  out = await runPs(page, "(Get-Acl -LiteralPath 'C:\\WinLab-DACL\\report.txt').AreAccessRulesCanonical; icacls C:\\WinLab-DACL /verify /T");
  expect(out).toContain('True');
  expect(out).toContain('Successfully processed');
  await check(page, 'Task 6');

  // Task 6: group attributes
  await inspector.getByRole('button', { name: 'Group attributes' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('enabled group-allow only: GRANTED', { timeout: 30_000 });
  await expect(inspector).toContainText('disabled group-allow only: DENIED');
  await expect(inspector).toContainText('disabled group-deny then user-allow: GRANTED');
  await expect(inspector).toContainText('denyOnly group-allow only: DENIED');
  await expect(inspector).toContainText('denyOnly group-deny then user-allow: DENIED');
  await check(page, 'Task 7');

  // Task 7: edit DACL with native tools, verify by new opens
  await typeInWin(bobWin, 'cls & type C:\\WinLab-DACL\\edit.txt');
  await expect(bobWin).toContainText(/Access is denied|denied/i, { timeout: 30_000 });
  const elevWin = await elevatePs();
  out = await runIn(elevWin, "icacls C:\\WinLab-DACL\\edit.txt /grant 'WS01\\WinLabReaders:(R)'; icacls C:\\WinLab-DACL\\edit.txt /grant 'WS01\\Bob:(R)'; icacls C:\\WinLab-DACL\\edit.txt");
  expect(out).toContain('WinLabReaders:(R)');
  expect(out).toContain('bob:(R)');
  await typeInWin(bobWin, 'cls & type C:\\WinLab-DACL\\edit.txt');
  await expect(bobWin).toContainText('Editable DACL document', { timeout: 30_000 });
  await typeInWin(aliceWin, 'cls & type C:\\WinLab-DACL\\edit.txt');
  await expect(aliceWin).toContainText('Editable DACL document', { timeout: 30_000 });
  out = await runIn(elevWin, "icacls C:\\WinLab-DACL\\edit.txt /remove:g 'WS01\\Bob'; icacls C:\\WinLab-DACL\\edit.txt");
  expect(out).not.toContain('bob:(R)');
  await typeInWin(bobWin, 'cls & type C:\\WinLab-DACL\\edit.txt');
  await expect(bobWin).toContainText(/Access is denied|denied/i, { timeout: 30_000 });
  await check(page, 'Task 8');

  // Task 8: MAXIMUM_ALLOWED + open handle survives DACL removal
  await inspector.getByRole('button', { name: 'MAXIMUM_ALLOWED' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('explicit request 0x3: DENIED', { timeout: 30_000 });
  await expect(inspector).toContainText('MAXIMUM_ALLOWED: GRANTED grantedMask=0x00000001');
  const alicePs = await markWindow(page, 'DaclAlice', 'dacl-alice');
  await typeInWin(alicePs, 'powershell');
  await expect(alicePs).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
  await typeInWin(alicePs, "$h = [System.IO.File]::Open('C:\\WinLab-DACL\\handle.txt',[System.IO.FileMode]::Open,[System.IO.FileAccess]::Read,[System.IO.FileShare]::ReadWrite); $h.ReadByte()");
  await expect(alicePs).toContainText('72', { timeout: 30_000 });
  out = await runIn(elevWin, "icacls C:\\WinLab-DACL\\handle.txt /remove:g 'WS01\\Alice'; icacls C:\\WinLab-DACL\\handle.txt");
  expect(out).not.toContain('alice:(R)');
  await typeInWin(alicePs, '$h.ReadByte(); Get-Content -LiteralPath C:\\WinLab-DACL\\handle.txt');
  await expect(alicePs).toContainText('97', { timeout: 30_000 });
  await expect(alicePs).toContainText(/denied/i, { timeout: 30_000 });
  await typeInWin(alicePs, '$h.Dispose()');
  await check(page, 'Task 9');

  // Task 9: object types
  out = await runPs(page, "Get-Acl -LiteralPath 'HKLM:\\SOFTWARE\\WinLab\\DaclDemo' | Format-List Owner,Sddl | Out-String -Width 200; sc.exe sdshow WinLabDemo");
  expect(out).toContain('Sddl');
  expect(out).toContain('D:(A;;');
  await inspector.getByRole('button', { name: 'Object types' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('FILE_WRITE_DATA', { timeout: 30_000 });
  await expect(inspector).toContainText('KEY_SET_VALUE');
  await expect(inspector).toContainText('SERVICE_CHANGE_CONFIG');
  await check(page, 'Task 10');

  // Task 10: review investigation + revoke bob read
  await inspector.getByRole('button', { name: 'Review' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('review.txt alice read: GRANTED', { timeout: 30_000 });
  await expect(inspector).toContainText('review.txt bob read: GRANTED');
  await expect(inspector).toContainText('review.txt bob write: DENIED');
  await expect(inspector).toContainText('review.txt bob read+write: DENIED');
  await typeInWin(alicePs, 'cls; Get-Content C:\\WinLab-DACL\\review.txt');
  await expect(alicePs).toContainText('Review document', { timeout: 30_000 });
  await typeInWin(bobWin, 'cls & type C:\\WinLab-DACL\\review.txt & echo extra>>C:\\WinLab-DACL\\review.txt');
  await expect(bobWin).toContainText('Review document', { timeout: 30_000 });
  await expect(bobWin).toContainText(/Access is denied|denied/i, { timeout: 30_000 });
  out = await runIn(elevWin, "icacls C:\\WinLab-DACL\\review.txt /remove:g 'WS01\\Bob'; icacls C:\\WinLab-DACL\\review.txt");
  expect(out).toContain('(DENY)(WD)');
  await typeInWin(bobWin, 'cls & type C:\\WinLab-DACL\\review.txt');
  await expect(bobWin).toContainText(/Access is denied|denied/i, { timeout: 30_000 });
  await typeInWin(alicePs, 'cls; Get-Content C:\\WinLab-DACL\\review.txt');
  await expect(alicePs).toContainText('Review document', { timeout: 30_000 });
  await check(page, 'complete');
});

/* Lab 17 expected values per Microsoft docs: file-access auditing
 * needs BOTH the File System advanced audit subcategory
 * {0CCE921D-69AE-11D9-BED3-505054503030} and a matching SACL audit
 * ACE; 4656 = handle requested (success or failure), 4663 = access
 * used (success only), 4670 = permissions changed with OldSd/NewSd;
 * ACCESS_SYSTEM_SECURITY 0x01000000 + SeSecurityPrivilege gate SACL
 * reads. [Audit generation / SACL access right / event 4656/4663/4670] */
test('Lab 17 SACL', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-sacl');
  await openPowerShell(page);
  const psWin = psWindow(page).locator('.term-page:visible').last();
  const runasPs = async (user: string, title: string) => {
    await psWin.locator('.term-kbd').fill(`runas /user:WS01\\${user} "cmd.exe /d /k title ${title}"`);
    await psWin.locator('.term-kbd').press('Enter');
    await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
    await psWin.locator('.term-kbd').fill('WinLab2026!');
    await psWin.locator('.term-kbd').press('Enter');
    await expect(termWindow(page, title)).toBeVisible({ timeout: 30_000 });
    const win = await markWindow(page, title, 'sacl-' + user);
    await typeInWin(win, 'powershell');
    await expect(win).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
    return win;
  };
  const elevatePs = async () => {
    await psWin.locator('.term-kbd').fill('Start-Process powershell -Verb RunAs');
    await psWin.locator('.term-kbd').press('Enter');
    const yes = page.getByRole('button', { name: /^(Yes|是)$/ });
    await expect(yes).toBeVisible({ timeout: 30_000 });
    await yes.click();
    const win = termWindow(page, /Administrator:.*PowerShell/);
    await expect(win).toBeVisible({ timeout: 30_000 });
    return win;
  };
  const runIn = async (win: Locator, line: string): Promise<string> => {
    const marker = 'DONE' + (++markerSeq) + 'X';
    const t = win.locator('.term-page:visible').last();
    const kbd = t.locator('.term-kbd');
    await kbd.fill('cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
    await kbd.press('Enter');
    await expect(t).toContainText(marker, { timeout: 30_000 });
    return t.innerText();
  };
  const openAdvanced = async () => {
    await runPs(page, 'explorer');
    const explorer = page.locator('.win:visible').filter({ hasText: 'This PC' }).last();
    await expect(explorer).toBeVisible({ timeout: 30_000 });
    const address = explorer.getByRole('textbox', { name: 'address' });
    await address.fill('C:\\WinLab-Audit');
    await address.press('Enter');
    await expect(explorer.getByText('report', { exact: true }).last()).toBeVisible({ timeout: 30_000 });
    await explorer.getByText('report', { exact: true }).last().click({ button: 'right' });
    await page.getByText(/^(Properties|属性)$/).last().click();
    const props = page.locator('.dlg:visible, .win:visible').filter({ hasText: /Security|安全/ }).last();
    await expect(props).toBeVisible({ timeout: 30_000 });
    await props.getByText(/^(Security|安全)$/).first().click();
    await props.getByRole('button', { name: /^(Advanced|高级)$/ }).click();
    // Reading the SACL needs elevation (ACCESS_SYSTEM_SECURITY).
    const yes = page.getByRole('button', { name: /^(Yes|是)$/ }).first();
    if (await yes.isVisible({ timeout: 5_000 }).catch(() => false)) await yes.click();
    const advanced = page.locator('.dlg:visible').filter({ hasText: /Advanced Security Settings|高级安全设置/ }).last();
    await expect(advanced).toBeVisible({ timeout: 30_000 });
    return { props, advanced };
  };
  const addAuditAce = async (principal: string, type: string, labels: string[]) => {
    const { props, advanced } = await openAdvanced();
    await advanced.getByText(/^(Auditing|审核)$/).first().click();
    { const yes = page.getByRole('button', { name: /^(Yes|是)$/ }).first(); if (await yes.isVisible({ timeout: 5_000 }).catch(() => false)) await yes.click(); }
    await advanced.getByRole('button', { name: /^(Add|添加)$/ }).click();
    const entry = page.locator('.dlg:visible').filter({ hasText: /Auditing Entry/ }).last();
    await expect(entry).toBeVisible({ timeout: 30_000 });
    await entry.getByText(/Select a principal/).click();
    const picker = page.locator('.dlg:visible').filter({ hasText: /Select Users or Groups/ }).last();
    await expect(picker).toBeVisible({ timeout: 30_000 });
    await picker.locator('input[type="text"], input:not([type])').last().fill(principal);
    await picker.getByRole('button', { name: /^(OK|确定)$/ }).click();
    await expect(entry).toContainText(new RegExp(principal, 'i'), { timeout: 30_000 });
    await entry.locator('select').first().selectOption({ label: type });
    await entry.getByText(/Show advanced permissions/).click();
    for (const label of labels) {
      const box = entry.locator('label').filter({ hasText: label }).locator('input[type="checkbox"]');
      if (!(await box.isChecked())) await box.check();
    }
    await entry.getByRole('button', { name: /^(OK|确定)$/ }).click();
    await advanced.getByRole('button', { name: /^(OK|确定)$/ }).click();
    await expect(advanced).toHaveCount(0, { timeout: 30_000 });
    await props.getByRole('button', { name: /^(OK|确定|Cancel|取消)$/ }).last().evaluate(el => (el as HTMLElement).click());
  };

  // Task 1: alice read ok, append denied, policy off -> no events
  const aliceWin = await runasPs('alice', 'SaclAlice');
  let out = await runIn(aliceWin, 'whoami; Get-Content -LiteralPath C:\\WinLab-Audit\\report.txt; Add-Content -LiteralPath C:\\WinLab-Audit\\report.txt -Value \'Alice test\'');
  expect(out).toContain('Quarterly report');
  expect(out).toMatch(/denied/i);
  await check(page, 'Task 2');

  // Task 2: GUI audit ACE alice All RD/WD/AD; elevated Get-Acl -Audit
  await addAuditAce('alice', 'All',
    ['List folder / read data', 'Create files / write data', 'Create folders / append data']);
  const elevWin = await elevatePs();
  out = await runIn(elevWin, "$acl = Get-Acl -LiteralPath C:\\WinLab-Audit\\report.txt -Audit; $acl.Audit | Format-Table IdentityReference,FileSystemRights,AuditFlags,IsInherited -AutoSize | Out-String -Width 200");
  expect(out).toMatch(/alice/i);
  expect(out).toContain('ReadData, WriteData, AppendData');
  expect(out).toContain('Success, Failure');
  out = await runIn(aliceWin, 'Get-Content -LiteralPath C:\\WinLab-Audit\\report.txt; Add-Content -LiteralPath C:\\WinLab-Audit\\report.txt -Value \'Alice test\'');
  expect(out).toContain('Quarterly report');
  expect(out).toMatch(/denied/i);
  await check(page, 'Task 3');

  // Task 3: auditpol enable File System success+failure; alice ops; quiet
  out = await runIn(elevWin, 'auditpol /list /subcategory:* /v; auditpol /get "/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}"');
  expect(out).toContain('0CCE921D-69AE-11D9-BED3-505054503030');
  expect(out).toContain('No Auditing');
  out = await runIn(elevWin, 'auditpol /set "/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable; auditpol /get "/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}"');
  expect(out).toContain('Success and Failure');
  out = await runIn(aliceWin, 'Get-Content -LiteralPath C:\\WinLab-Audit\\report.txt; Add-Content -LiteralPath C:\\WinLab-Audit\\report.txt -Value \'Alice test\'; Get-Content -LiteralPath C:\\WinLab-Audit\\quiet.txt');
  expect(out).toContain('Quarterly report');
  expect(out).toContain('Quiet document');
  await check(page, 'Task 4');

  // Task 4: read events + inspector
  out = await runIn(elevWin, "Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4656,4663 } | Select-Object -First 10 TimeCreated,Id,RecordId | Format-Table -AutoSize | Out-String -Width 200");
  expect(out).toContain('4663');
  expect(out).toContain('4656');
  await runPs(page, 'sacl-inspector');
  const inspector = page.locator('.win:visible').filter({ hasText: 'Audit Observer' }).last();
  await expect(inspector).toBeVisible({ timeout: 30_000 });
  await expect(inspector).toContainText('Success and Failure');
  await expect(inspector).toContainText('4663');
  await check(page, 'Task 5');

  // Task 5: bob ops, bob write ACE, alice -> Failure only
  const bobWin = await runasPs('bob', 'SaclBob');
  out = await runIn(bobWin, 'Get-Content -LiteralPath C:\\WinLab-Audit\\report.txt; Add-Content -LiteralPath C:\\WinLab-Audit\\report.txt -Value \'Bob test\'');
  expect(out).toContain('Quarterly report');
  await addAuditAce('bob', 'Success',
    ['Create files / write data', 'Create folders / append data']);
  out = await runIn(bobWin, 'Get-Content -LiteralPath C:\\WinLab-Audit\\report.txt; Add-Content -LiteralPath C:\\WinLab-Audit\\report.txt -Value \'Bob test\'');
  expect(out).toContain('Quarterly report');
  // edit alice ACE type to Failure via GUI
  {
    const { props, advanced } = await openAdvanced();
    await advanced.getByText(/^(Auditing|审核)$/).first().click();
    { const yes = page.getByRole('button', { name: /^(Yes|是)$/ }).first(); if (await yes.isVisible({ timeout: 5_000 }).catch(() => false)) await yes.click(); }
    await advanced.locator('tr').filter({ hasText: /alice/i }).first().click();
    await advanced.getByRole('button', { name: /^(Edit|编辑)$/ }).click();
    const entry = page.locator('.dlg:visible').filter({ hasText: /Auditing Entry/ }).last();
    await expect(entry).toBeVisible({ timeout: 30_000 });
    await entry.locator('select').first().selectOption({ label: 'Failure' });
    await entry.getByRole('button', { name: /^(OK|确定)$/ }).click();
    await advanced.getByRole('button', { name: /^(OK|确定)$/ }).click();
    await expect(advanced).toHaveCount(0, { timeout: 30_000 });
    await props.getByRole('button', { name: /^(OK|确定|Cancel|取消)$/ }).last().evaluate(el => (el as HTMLElement).click());
  }
  out = await runIn(aliceWin, 'Get-Content -LiteralPath C:\\WinLab-Audit\\report.txt; Add-Content -LiteralPath C:\\WinLab-Audit\\report.txt -Value \'Alice test\'');
  expect(out).toContain('Quarterly report');
  await check(page, 'Task 6');

  // Task 6: alice Get-Acl ok, -Audit denied; elevated ok
  out = await runIn(aliceWin, 'whoami /priv; Get-Acl -LiteralPath C:\\WinLab-Audit\\report.txt | Select-Object Owner; Get-Acl -LiteralPath C:\\WinLab-Audit\\report.txt -Audit');
  expect(out).toMatch(/unauthorized|denied/i);
  out = await runIn(elevWin, 'whoami /priv | Select-String SeSecurityPrivilege; (Get-Acl -LiteralPath C:\\WinLab-Audit\\report.txt -Audit).Audit | Format-Table IdentityReference,AuditFlags -AutoSize | Out-String -Width 200');
  expect(out).toContain('SeSecurityPrivilege');
  expect(out).toMatch(/bob/i);
  await check(page, 'Task 7');

  // Task 7: SDDL + RawSecurityDescriptor SystemAcl
  out = await runIn(elevWin, "$acl = Get-Acl -LiteralPath C:\\WinLab-Audit\\report.txt -Audit; $sddl = $acl.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::All); $sddl; $raw = [System.Security.AccessControl.RawSecurityDescriptor]::new($sddl); $raw.SystemAcl | Format-List AceType,AceFlags,AccessMask,SecurityIdentifier | Out-String -Width 200");
  expect(out).toContain('(AU;');
  expect(out).toContain('SystemAudit');
  await runPs(page, "Set-Content C:\\Users\\labadmin\\lab17-answers.txt 'T7 bob SA success write, alice FA failure'");
  await check(page, 'Task 8');

  // Task 8: labadmin WRITE_DAC audit ACE, grant alice RA, 4670
  await addAuditAce('labadmin', 'Success', ['Change permissions']);
  out = await runIn(elevWin, "icacls C:\\WinLab-Audit\\report.txt /grant 'WS01\\Alice:(RA)'; Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4670 } | Select-Object -First 3 TimeCreated,Id,RecordId | Format-Table -AutoSize | Out-String -Width 200");
  expect(out).toContain('4670');
  await check(page, 'Task 9');

  // Task 9: practice investigation
  out = await runIn(aliceWin, 'Get-Content -LiteralPath C:\\WinLab-Audit\\practice.txt; Add-Content -LiteralPath C:\\WinLab-Audit\\practice.txt -Value \'Alice test\'; Get-Content -LiteralPath C:\\WinLab-Audit\\quiet.txt');
  expect(out).toContain('Practice report');
  out = await runIn(bobWin, 'Add-Content -LiteralPath C:\\WinLab-Audit\\practice.txt -Value \'Bob test\'; Get-Content -LiteralPath C:\\WinLab-Audit\\practice.txt');
  expect(out).toContain('Practice report');
  out = await runIn(elevWin, "Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4656,4663,4670 } | Where-Object { $_.Message -match 'practice' } | Select-Object Id,RecordId | Format-Table -AutoSize | Out-String -Width 200");
  const practiceIds = [...new Set([...out.matchAll(/^\s*(?:4656|4663|4670)\s+(\d+)\s*$/gm)]
    .map(m => m[1]))];
  expect(practiceIds.length).toBeGreaterThanOrEqual(3);
  await runPs(page, `Add-Content C:\\Users\\labadmin\\lab17-answers.txt 'T9 ${practiceIds.join(' ')} quiet none'`);
  await check(page, 'Task 10');

  // Task 10: restore policy off + remove audit ACEs + drop RA grant
  out = await runIn(elevWin, 'auditpol /set "/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}" /success:disable /failure:disable; auditpol /get "/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}"');
  expect(out).toContain('No Auditing');
  {
    const { props, advanced } = await openAdvanced();
    await advanced.getByText(/^(Auditing|审核)$/).first().click();
    { const yes = page.getByRole('button', { name: /^(Yes|是)$/ }).first(); if (await yes.isVisible({ timeout: 5_000 }).catch(() => false)) await yes.click(); }
    for (const name of [/alice/i, /bob/i, /labadmin/i]) {
      await advanced.locator('tr').filter({ hasText: name }).first().click();
      await advanced.getByRole('button', { name: /^(Remove|删除)$/ }).click();
    }
    await advanced.getByRole('button', { name: /^(OK|确定)$/ }).click();
    await expect(advanced).toHaveCount(0, { timeout: 30_000 });
    await props.getByRole('button', { name: /^(OK|确定|Cancel|取消)$/ }).last().evaluate(el => (el as HTMLElement).click());
  }
  out = await runIn(elevWin, "icacls C:\\WinLab-Audit\\report.txt /grant:r 'WS01\\Alice:(RD,RC)'; icacls C:\\WinLab-Audit\\report.txt");
  expect(out).not.toContain('(RA)');
  out = await runIn(aliceWin, 'Get-Content -LiteralPath C:\\WinLab-Audit\\report.txt; Add-Content -LiteralPath C:\\WinLab-Audit\\report.txt -Value \'Alice test\'');
  expect(out).toContain('Quarterly report');
  expect(out).toMatch(/denied/i);
  out = await runIn(bobWin, 'Get-Content -LiteralPath C:\\WinLab-Audit\\report.txt; Add-Content -LiteralPath C:\\WinLab-Audit\\report.txt -Value \'Bob test\'');
  expect(out).toContain('Quarterly report');
  await check(page, 'complete');
});

/* Lab 18 expected values per Microsoft docs: OI propagates to files,
 * CI to containers, IO does not apply to the object itself, NP stops
 * after direct children; an OI-only ACE reaches deep files through an
 * inherit-only carrier on intermediate directories; CREATOR OWNER
 * S-1-3-0 is substituted with the child owner on effective copies;
 * copy/cross-volume move inherits the destination, same-volume move
 * keeps the descriptor; DACL and SACL protection are independent.
 * [ACE inheritance rules / icacls / copy-move permissions] */
test('Lab 18 Inheritance', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-inheritance');
  await openPowerShell(page);
  const psWin = psWindow(page).locator('.term-page:visible').last();
  const runasPs = async (user: string, title: string) => {
    await psWin.locator('.term-kbd').fill(`runas /user:WS01\\${user} "cmd.exe /d /k title ${title}"`);
    await psWin.locator('.term-kbd').press('Enter');
    await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
    await psWin.locator('.term-kbd').fill('WinLab2026!');
    await psWin.locator('.term-kbd').press('Enter');
    await expect(termWindow(page, title)).toBeVisible({ timeout: 30_000 });
    const win = await markWindow(page, title, 'inherit-' + user);
    await typeInWin(win, 'powershell');
    await expect(win).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
    return win;
  };
  const elevatePs = async () => {
    await psWin.locator('.term-kbd').fill('Start-Process powershell -Verb RunAs');
    await psWin.locator('.term-kbd').press('Enter');
    const yes = page.getByRole('button', { name: /^(Yes|是)$/ });
    await expect(yes).toBeVisible({ timeout: 30_000 });
    await yes.click();
    const win = termWindow(page, /Administrator:.*PowerShell/);
    await expect(win).toBeVisible({ timeout: 30_000 });
    return win;
  };
  const runIn = async (win: Locator, line: string): Promise<string> => {
    const marker = 'DONE' + (++markerSeq) + 'X';
    const t = win.locator('.term-page:visible').last();
    const kbd = t.locator('.term-kbd');
    await kbd.fill('cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
    await kbd.press('Enter');
    await expect(t).toContainText(marker, { timeout: 30_000 });
    return t.innerText();
  };
  const openAdvanced = async (folder: string, item: string) => {
    await runPs(page, 'explorer');
    const explorer = page.locator('.win:visible').filter({ hasText: 'This PC' }).last();
    await expect(explorer).toBeVisible({ timeout: 30_000 });
    const address = explorer.getByRole('textbox', { name: 'address' });
    await address.fill(folder);
    await address.press('Enter');
    await expect(explorer.getByText(item, { exact: true }).last()).toBeVisible({ timeout: 30_000 });
    await explorer.getByText(item, { exact: true }).last().click({ button: 'right' });
    await page.getByText(/^(Properties|属性)$/).last().click();
    const props = page.locator('.dlg:visible, .win:visible').filter({ hasText: /Properties|属性/ }).last();
    await expect(props).toBeVisible({ timeout: 30_000 });
    await props.getByText(/^(Security|安全)$/).first().click();
    await props.getByRole('button', { name: /^(Advanced|高级)$/ }).click();
    const yes = page.getByRole('button', { name: /^(Yes|是)$/ }).first();
    if (await yes.isVisible({ timeout: 5_000 }).catch(() => false)) await yes.click();
    const advanced = page.locator('.dlg:visible').filter({ hasText: /Advanced Security Settings|高级安全设置/ }).last();
    await expect(advanced).toBeVisible({ timeout: 30_000 });
    return { props, advanced };
  };
  const closeProps = async (props: Locator) => {
    await props.getByRole('button', { name: /^(OK|确定|Cancel|取消)$/ }).last()
      .evaluate(el => (el as HTMLElement).click());
  };

  // Task 1: alice reads january; admin compares explicit vs inherited
  const aliceWin = await runasPs('alice', 'InheritAlice');
  const bobWin = await runasPs('bob', 'InheritBob');
  let out = await runIn(aliceWin, 'Get-Content -LiteralPath C:\\WinLab-Inherit\\Department\\Reports\\january.txt');
  expect(out).toContain('January report');
  const elevWin = await elevatePs();
  out = await runIn(elevWin, "$p='C:\\WinLab-Inherit\\Department'; (Get-Acl -LiteralPath $p).Access | Format-Table IdentityReference,FileSystemRights,IsInherited,InheritanceFlags -AutoSize | Out-String -Width 200; Get-Acl -LiteralPath \"$p\\Reports\\january.txt\" | Format-List Owner,AccessToString | Out-String -Width 200; icacls \"$p\\Reports\\january.txt\"");
  expect(out).toMatch(/WinLabReaders/i);
  expect(out).toContain('(I)(RX)');
  await check(page, 'Task 2');

  // Task 2: five flag cases
  out = await runIn(elevWin, "$base='C:\\WinLab-Inherit\\Flags'; icacls \"$base\\Both\" /grant 'WS01\\WinLabReaders:(OI)(CI)(RX)'; icacls \"$base\\FolderOnly\" /grant 'WS01\\WinLabReaders:(CI)(IO)(RX)'; icacls \"$base\\FileOnly\" /grant 'WS01\\WinLabReaders:(OI)(IO)(RX)'; icacls \"$base\\ChildrenOnly\" /grant 'WS01\\WinLabReaders:(OI)(CI)(IO)(RX)'; icacls \"$base\\OneLevel\" /grant 'WS01\\WinLabReaders:(OI)(CI)(NP)(RX)'; icacls \"$base\\FileOnly\\Sub\"; icacls \"$base\\OneLevel\\Sub\\deep.txt\"");
  expect(out).toContain('(I)(OI)(IO)(RX)');
  await check(page, 'Task 3');

  // Task 3: explicit editors M on Reports only; bob denied january; observer
  out = await runIn(elevWin, "icacls C:\\WinLab-Inherit\\Department\\Reports /grant 'WS01\\WinLabEditors:(M)'; icacls C:\\WinLab-Inherit\\Department\\Reports\\january.txt");
  expect(out).not.toMatch(/WinLabEditors/i);
  out = await runIn(bobWin, 'Get-Content -LiteralPath C:\\WinLab-Inherit\\Department\\Reports\\january.txt');
  expect(out).toMatch(/denied/i);
  await runPs(page, 'inherit-inspector');
  const inspector = page.locator('.win:visible').filter({ hasText: 'Inheritance Observer' }).last();
  await expect(inspector).toBeVisible({ timeout: 30_000 });
  await expect(inspector).toContainText('request READ        -> GRANTED');
  await expect(inspector).toContainText('request READ|WRITE  -> DENIED');
  await runPs(page, "Set-Content C:\\Users\\labadmin\\lab18-answers.txt 'T3 explicit ACEs evaluated before inherited ACEs'");
  await check(page, 'Task 4');

  // Task 4: convert vs remove
  out = await runIn(elevWin, "$p='C:\\WinLab-Inherit\\Department'; icacls \"$p\\PrivateConvert\" /inheritance:d; icacls \"$p\\PrivateRemove\" /inheritance:r; (Get-Acl \"$p\\PrivateConvert\").AreAccessRulesProtected; (Get-Acl \"$p\\PrivateRemove\").AreAccessRulesProtected; (Get-Acl \"$p\\PrivateConvert\").Sddl");
  expect(out).toContain('True');
  expect(out).toContain('D:P');
  out = await runIn(aliceWin, 'Get-Content -LiteralPath C:\\WinLab-Inherit\\Department\\PrivateConvert\\test.txt; Get-Content -LiteralPath C:\\WinLab-Inherit\\Department\\PrivateRemove\\test.txt');
  expect(out).toContain('Convert test');
  expect(out).toMatch(/denied/i);
  await check(page, 'Task 5');

  // Task 5: parent editors rule propagates except protected; new files
  out = await runIn(elevWin, "icacls C:\\WinLab-Inherit\\Department /grant 'WS01\\WinLabEditors:(OI)(CI)(RX)'; New-Item -ItemType File C:\\WinLab-Inherit\\Department\\Reports\\new.txt | Out-Null; New-Item -ItemType File C:\\WinLab-Inherit\\Department\\PrivateConvert\\new.txt | Out-Null; icacls C:\\WinLab-Inherit\\Department\\Reports\\new.txt; icacls C:\\WinLab-Inherit\\Department\\PrivateConvert\\new.txt");
  expect(out).toMatch(/WinLabEditors:\(I\)\(RX\)/i);
  out = await runIn(bobWin, 'Get-Content -LiteralPath C:\\WinLab-Inherit\\Department\\Reports\\january.txt');
  expect(out).toContain('January report');
  await check(page, 'Task 6');

  // Task 6: DropBox CREATOR OWNER
  out = await runIn(aliceWin, "Set-Content -LiteralPath C:\\WinLab-Inherit\\DropBox\\alice.txt -Value 'Alice file'; Get-Content -LiteralPath C:\\WinLab-Inherit\\DropBox\\alice.txt");
  expect(out).toContain('Alice file');
  out = await runIn(bobWin, "Set-Content -LiteralPath C:\\WinLab-Inherit\\DropBox\\bob.txt -Value 'Bob file'; Get-Content -LiteralPath C:\\WinLab-Inherit\\DropBox\\bob.txt");
  expect(out).toContain('Bob file');
  out = await runIn(aliceWin, 'Get-Content -LiteralPath C:\\WinLab-Inherit\\DropBox\\bob.txt');
  expect(out).toMatch(/denied/i);
  out = await runIn(bobWin, 'Get-Content -LiteralPath C:\\WinLab-Inherit\\DropBox\\alice.txt');
  expect(out).toMatch(/denied/i);
  out = await runIn(elevWin, 'Get-Acl C:\\WinLab-Inherit\\DropBox\\alice.txt | Format-List Owner,Sddl | Out-String -Width 200');
  expect(out).toMatch(/alice/i);
  expect(out).not.toContain('S-1-3-0');
  await check(page, 'Task 7');

  // Task 7: copy / same-volume move / cross-volume move
  out = await runIn(elevWin, 'Copy-Item C:\\WinLab-Inherit\\Source\\sample-copy.txt C:\\WinLab-Inherit\\Destination\\; Move-Item C:\\WinLab-Inherit\\Source\\sample-move.txt C:\\WinLab-Inherit\\Destination\\; Move-Item C:\\WinLab-Inherit\\Source\\sample-cross.txt D:\\Destination\\; Get-FileHash C:\\WinLab-Inherit\\Destination\\sample-copy.txt; icacls C:\\WinLab-Inherit\\Destination\\sample-copy.txt; icacls C:\\WinLab-Inherit\\Destination\\sample-move.txt; icacls D:\\Destination\\sample-cross.txt');
  expect(out).toMatch(/WinLabEditors:\(I\)\(RX\)/i);
  expect(out).toMatch(/WinLabReaders:\(R\)/i);
  out = await runIn(aliceWin, 'Get-Content -LiteralPath C:\\WinLab-Inherit\\Destination\\sample-copy.txt; Get-Content -LiteralPath C:\\WinLab-Inherit\\Destination\\sample-move.txt');
  expect(out).toMatch(/denied/i);
  expect(out).toContain('Sample content');
  out = await runIn(bobWin, 'Get-Content -LiteralPath C:\\WinLab-Inherit\\Destination\\sample-copy.txt');
  expect(out).toContain('Sample content');
  await check(page, 'Task 8');

  // Task 8: DACL/SACL independent inheritance
  out = await runIn(elevWin, "New-Item -ItemType File C:\\WinLab-Inherit\\AuditDemo\\child.txt | Out-Null; $sd=Get-Acl -LiteralPath C:\\WinLab-Inherit\\AuditDemo\\child.txt -Audit; $sd | Format-List AreAccessRulesProtected,AreAuditRulesProtected | Out-String -Width 200; $sd.Audit | Format-Table IdentityReference,AuditFlags,IsInherited -AutoSize | Out-String -Width 200");
  expect(out).toMatch(/WinLabReaders/i);
  expect(out).toContain('True');
  out = await runIn(elevWin, 'icacls C:\\WinLab-Inherit\\AuditParent\\DaclChild /inheritance:d');
  expect(out).toContain('Successfully processed 1 files');
  { // SaclChild: disable auditing inheritance (convert) in Advanced dialog
    const { props, advanced } = await openAdvanced('C:\\WinLab-Inherit\\AuditParent', 'SaclChild');
    await advanced.getByText(/^(Auditing|审核)$/).first().click();
    const yes = page.getByRole('button', { name: /^(Yes|是)$/ }).first();
    if (await yes.isVisible({ timeout: 5_000 }).catch(() => false)) await yes.click();
    await advanced.getByRole('button', { name: /^(Disable inheritance|禁用继承)$/ }).click();
    await page.getByRole('button', { name: /^Convert$/ }).click();
    await advanced.getByRole('button', { name: /^(OK|确定)$/ }).click();
    await expect(advanced).toHaveCount(0, { timeout: 30_000 });
    await closeProps(props);
  }
  out = await runIn(elevWin, "icacls C:\\WinLab-Inherit\\AuditParent /grant 'WS01\\WinLabEditors:(OI)(CI)(RX)'");
  expect(out).toContain('Successfully processed 1 files');
  { // AuditParent: add editors success-read audit ACE (OI)(CI) via GUI
    const { props, advanced } = await openAdvanced('C:\\WinLab-Inherit', 'AuditParent');
    await advanced.getByText(/^(Auditing|审核)$/).first().click();
    const yes = page.getByRole('button', { name: /^(Yes|是)$/ }).first();
    if (await yes.isVisible({ timeout: 5_000 }).catch(() => false)) await yes.click();
    await advanced.getByRole('button', { name: /^(Add|添加)$/ }).click();
    const entry = page.locator('.dlg:visible').filter({ hasText: /Auditing Entry/ }).last();
    await expect(entry).toBeVisible({ timeout: 30_000 });
    await entry.getByText(/Select a principal/).click();
    const picker = page.locator('.dlg:visible').filter({ hasText: /Select Users or Groups/ }).last();
    await expect(picker).toBeVisible({ timeout: 30_000 });
    await picker.locator('input[type="text"], input:not([type])').last().fill('WinLabEditors');
    await picker.getByRole('button', { name: /^(OK|确定)$/ }).click();
    await expect(entry).toContainText(/WinLabEditors/i, { timeout: 30_000 });
    await entry.locator('select').first().selectOption({ label: 'Success' });
    const applies = entry.locator('select').nth(1);
    if (await applies.count()) await applies.selectOption({ label: 'This folder, subfolders and files' }).catch(() => {});
    await entry.getByText(/Show advanced permissions/).click();
    const box = entry.locator('label').filter({ hasText: 'List folder / read data' }).locator('input[type="checkbox"]');
    if (!(await box.isChecked())) await box.check();
    await entry.getByRole('button', { name: /^(OK|确定)$/ }).click();
    await advanced.getByRole('button', { name: /^(OK|确定)$/ }).click();
    await expect(advanced).toHaveCount(0, { timeout: 30_000 });
    await closeProps(props);
  }
  out = await runIn(aliceWin, 'Get-Content -LiteralPath C:\\WinLab-Inherit\\AuditDemo\\child.txt; echo child-read-done');
  expect(out).toContain('child-read-done');
  out = await runIn(elevWin, "Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4663 } | Select-Object -First 5 Id,RecordId,Message | Format-List | Out-String -Width 200 | Select-String child");
  expect(out).toContain('child.txt');
  await check(page, 'Task 9');

  // Task 9: CaseStudy investigation
  out = await runIn(aliceWin, 'whoami /groups; Get-Content C:\\WinLab-Inherit\\CaseStudy\\Current\\report.txt; Get-Content C:\\WinLab-Inherit\\CaseStudy\\Legacy\\report.txt; Get-Content C:\\WinLab-Inherit\\CaseStudy\\Restricted\\report.txt; Get-Content C:\\WinLab-Inherit\\CaseStudy\\Drop\\report.txt');
  expect(out).toContain('Current report');
  expect(out).toContain('Drop report');
  expect(out).toMatch(/denied/i);
  out = await runIn(elevWin, "icacls C:\\WinLab-Inherit\\CaseStudy\\Current; icacls C:\\WinLab-Inherit\\CaseStudy\\Legacy; icacls C:\\WinLab-Inherit\\CaseStudy\\Restricted; icacls C:\\WinLab-Inherit\\CaseStudy\\Drop");
  expect(out).toMatch(/WinLabReaders/i);
  await runPs(page, "Add-Content C:\\Users\\labadmin\\lab18-answers.txt 'T9 Current inherited, Legacy foreign rule, Restricted removed, Drop converted'");
  await check(page, 'Task 10');

  // Task 10: restore audit policy + editors rules, retest january
  out = await runIn(elevWin, 'auditpol /set "/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}" /success:disable /failure:disable; auditpol /get "/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}"');
  expect(out).toContain('No Auditing');
  out = await runIn(elevWin, "icacls C:\\WinLab-Inherit\\Department /remove:g 'WS01\\WinLabEditors'; icacls C:\\WinLab-Inherit\\Department\\Reports /remove:g 'WS01\\WinLabEditors'; icacls C:\\WinLab-Inherit\\Department\\Reports\\january.txt");
  expect(out).not.toMatch(/WinLabEditors/i);
  out = await runIn(aliceWin, 'Get-Content -LiteralPath C:\\WinLab-Inherit\\Department\\Reports\\january.txt');
  expect(out).toContain('January report');
  out = await runIn(bobWin, 'Get-Content -LiteralPath C:\\WinLab-Inherit\\Department\\Reports\\january.txt');
  expect(out).toMatch(/denied/i);
  await check(page, 'complete');
});

/* Lab 19 expected values per Microsoft MIC docs: integrity SIDs
 * S-1-16-4096/8192/12288 (Low/Medium/High); the label is a
 * SYSTEM_MANDATORY_LABEL_ACE in the SACL, SDDL (ML;;NW;;;HI);
 * NW (0x1) is the default policy and blocks write-up only, NR
 * (0x2) blocks read-up, NX (0x4) blocks execute-up; an unlabeled
 * object is treated as Medium; icacls /setintegritylevel sets
 * L/M/H with NW only and does not touch the DACL.
 * [Mandatory Integrity Control / icacls] */
test('Lab 19 MIC', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-mic');
  await openPowerShell(page);
  const psWin = psWindow(page).locator('.term-page:visible').last();
  const runIn = async (win: Locator, line: string): Promise<string> => {
    const marker = 'DONE' + (++markerSeq) + 'X';
    const t = win.locator('.term-page:visible').last();
    const kbd = t.locator('.term-kbd');
    await kbd.fill('cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
    await kbd.press('Enter');
    await expect(t).toContainText(marker, { timeout: 30_000 });
    return t.innerText();
  };
  const elevatePs = async () => {
    await psWin.locator('.term-kbd').fill('Start-Process powershell -Verb RunAs');
    await psWin.locator('.term-kbd').press('Enter');
    const yes = page.getByRole('button', { name: /^(Yes|是)$/ });
    await expect(yes).toBeVisible({ timeout: 30_000 });
    await yes.click();
    const win = termWindow(page, /Administrator:.*PowerShell/);
    await expect(win).toBeVisible({ timeout: 30_000 });
    return win;
  };
  const runasPs = async (user: string, title: string) => {
    await psWin.locator('.term-kbd').fill(`runas /user:WS01\\${user} "cmd.exe /d /k title ${title}"`);
    await psWin.locator('.term-kbd').press('Enter');
    await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
    await psWin.locator('.term-kbd').fill('WinLab2026!');
    await psWin.locator('.term-kbd').press('Enter');
    await expect(termWindow(page, title)).toBeVisible({ timeout: 30_000 });
    const win = await markWindow(page, title, 'mic-' + user);
    await typeInWin(win, 'powershell');
    await expect(win).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
    return win;
  };

  // Task 1: labadmin filtered Medium vs elevated High, same SID
  let out = await runPs(page, 'whoami /user; whoami /groups');
  expect(out).toContain('S-1-16-8192');
  expect(out).toMatch(/deny only/i);
  const elevWin = await elevatePs();
  out = await runIn(elevWin, 'whoami /user; whoami /groups');
  expect(out).toContain('S-1-16-12288');
  await check(page, 'Task 2');

  // Task 2: process ids + MIC Probe token facts (alice Low)
  out = await runPs(page, '$PID; Get-Process -Id $PID | Select-Object Id,ProcessName,SessionId');
  expect(out).toMatch(/powershell/i);
  await runPs(page, 'mic-probe');
  const probe = page.locator('.win:visible').filter({ hasText: 'MIC Probe' }).last();
  await expect(probe).toBeVisible({ timeout: 30_000 });
  await probe.getByRole('button', { name: 'Show tokens / UIPI' }).evaluate(el => (el as HTMLElement).click());
  await expect(probe).toContainText('integrity Low S-1-16-4096');
  await check(page, 'Task 3');

  // Task 3: label location, SDDL ML ACE, unlabeled has no label line
  out = await runIn(elevWin, "icacls.exe 'C:\\WinLab-MIC\\high.txt'; (Get-Acl -LiteralPath 'C:\\WinLab-MIC\\high.txt').Sddl; icacls.exe 'C:\\WinLab-MIC\\private.txt'; icacls.exe 'C:\\WinLab-MIC\\unlabeled.txt'; icacls.exe 'C:\\WinLab-MIC\\low.txt'");
  expect(out).toContain('Mandatory Label\\High Mandatory Level:(NW)');
  expect(out).toContain('(ML;;NW;;;HI)');
  expect(out).toContain('Mandatory Label\\High Mandatory Level:(NW,NR)');
  expect(out).toContain('Mandatory Label\\Low Mandatory Level:(NW)');
  await check(page, 'Task 4');

  // Task 4: No Write Up — alice Medium read ok / append denied,
  // elevated append ok, alice Low probe matrix
  const aliceWin = await runasPs('alice', 'MicAlice');
  out = await runIn(aliceWin, "Get-Content -LiteralPath 'C:\\WinLab-MIC\\high.txt'; Add-Content -LiteralPath 'C:\\WinLab-MIC\\high.txt' -Value 'medium test'");
  expect(out).toContain('High report');
  expect(out).toMatch(/denied/i);
  out = await runIn(elevWin, "Add-Content -LiteralPath 'C:\\WinLab-MIC\\high.txt' -Value 'high test'; Get-Content -LiteralPath 'C:\\WinLab-MIC\\high.txt'");
  expect(out).toContain('high test');
  await probe.getByRole('button', { name: 'Run alice Low probe' }).evaluate(el => (el as HTMLElement).click());
  await expect(probe).toContainText('alice-Low read C:\\WinLab-MIC\\high.txt -> ALLOWED');
  await expect(probe).toContainText('alice-Low append C:\\WinLab-MIC\\low.txt -> ALLOWED');
  await expect(probe).toContainText('alice-Low append C:\\WinLab-MIC\\medium.txt -> DENIED');
  await expect(probe).toContainText('alice-Low append C:\\WinLab-MIC\\unlabeled.txt -> DENIED');
  await check(page, 'Task 5');

  // Task 5: No Read Up (private NW+NR) + execute demo (NX)
  out = await runIn(aliceWin, "Get-Content -LiteralPath 'C:\\WinLab-MIC\\private.txt'");
  expect(out).toMatch(/denied/i);
  out = await runIn(elevWin, "Get-Content -LiteralPath 'C:\\WinLab-MIC\\private.txt'");
  expect(out).toContain('Private report');
  await probe.getByRole('button', { name: 'Run execute demo' }).evaluate(el => (el as HTMLElement).click());
  await expect(probe).toContainText('NW    + Medium execute -> ALLOWED');
  await expect(probe).toContainText('NW+NX + Medium execute -> DENIED');
  await expect(probe).toContainText('NW+NX + High   execute -> ALLOWED');
  await check(page, 'Task 6');

  // Task 6: relabel medium.txt L (alice cannot, elevated can),
  // Low probe append succeeds, restore M, denied again
  out = await runIn(aliceWin, "icacls.exe 'C:\\WinLab-MIC\\medium.txt' /setintegritylevel L");
  expect(out).toMatch(/Access is denied/i);
  out = await runIn(elevWin, "icacls.exe 'C:\\WinLab-MIC\\medium.txt' /setintegritylevel L; icacls.exe 'C:\\WinLab-MIC\\medium.txt'");
  expect(out).toContain('Mandatory Label\\Low Mandatory Level:(NW)');
  await probe.getByRole('button', { name: 'Run alice Low probe' }).evaluate(el => (el as HTMLElement).click());
  await expect(probe).toContainText('alice-Low append C:\\WinLab-MIC\\medium.txt -> ALLOWED');
  out = await runIn(elevWin, "icacls.exe 'C:\\WinLab-MIC\\medium.txt' /setintegritylevel M; icacls.exe 'C:\\WinLab-MIC\\medium.txt'");
  expect(out).toContain('Mandatory Label\\Medium Mandatory Level:(NW)');
  expect(out).toMatch(/alice:\(M\)/i);
  await probe.getByRole('button', { name: 'Run alice Low probe' }).evaluate(el => (el as HTMLElement).click());
  await expect(probe).toContainText('alice-Low append C:\\WinLab-MIC\\medium.txt -> DENIED');
  await check(page, 'Task 7');

  // Task 7: MIC passes but DACL denies; bob High still DACL-denied
  out = await runIn(aliceWin, "Add-Content -LiteralPath 'C:\\WinLab-MIC\\denied-low.txt' -Value 'alice test'; Add-Content -LiteralPath 'C:\\WinLab-MIC\\low.txt' -Value 'alice test'; Get-Content -LiteralPath 'C:\\WinLab-MIC\\low.txt'");
  expect(out).toMatch(/denied/i);
  expect(out).toContain('alice test');
  await probe.getByRole('button', { name: 'Run bob High probe' }).evaluate(el => (el as HTMLElement).click());
  await expect(probe).toContainText('bob-High read C:\\WinLab-MIC\\low.txt -> DENIED');
  await check(page, 'Task 8');

  // Task 8: whoami /all both tokens, Token Inspector, UIPI boundary
  out = await runPs(page, 'whoami /all');
  expect(out).toContain('S-1-16-8192');
  out = await runIn(elevWin, 'whoami /all');
  expect(out).toContain('S-1-16-12288');
  await runPs(page, 'token-inspector');
  const inspector = page.locator('.win:visible').filter({ hasText: 'Token Inspector' }).last();
  await expect(inspector).toBeVisible({ timeout: 30_000 });
  await expect(inspector).toContainText('TokenMandatoryPolicy');
  await probe.getByRole('button', { name: 'Show tokens / UIPI' }).evaluate(el => (el as HTMLElement).click());
  await expect(probe).toContainText('UIPI boundary');
  await check(page, 'Task 9');

  // Task 9: investigate report-a (MIC) / report-b (DACL) / report-c (allow)
  out = await runIn(aliceWin, "Get-Content C:\\WinLab-MIC\\report-a.txt; Add-Content C:\\WinLab-MIC\\report-a.txt -Value 'alice test'; Get-Content C:\\WinLab-MIC\\report-b.txt; Add-Content C:\\WinLab-MIC\\report-b.txt -Value 'alice test'; Get-Content C:\\WinLab-MIC\\report-c.txt; Add-Content C:\\WinLab-MIC\\report-c.txt -Value 'alice test'; Get-Content C:\\WinLab-MIC\\report-c.txt");
  expect(out).toContain('Report A');
  expect(out).toContain('Report B');
  expect(out).toContain('alice test');
  expect(out).toMatch(/denied/i);
  out = await runIn(elevWin, "icacls C:\\WinLab-MIC\\report-a.txt; icacls C:\\WinLab-MIC\\report-b.txt; icacls C:\\WinLab-MIC\\report-c.txt; Add-Content C:\\WinLab-MIC\\report-a.txt -Value 'high test'");
  expect(out).toContain('Mandatory Label\\High Mandatory Level:(NW)');
  expect(out).toContain('Mandatory Label\\Low Mandatory Level:(NW)');
  await check(page, 'Task 10');

  // Task 10: restore state intact
  out = await runIn(elevWin, "icacls.exe 'C:\\WinLab-MIC\\medium.txt'");
  expect(out).toContain('Mandatory Label\\Medium Mandatory Level:(NW)');
  out = await runIn(aliceWin, "Get-Content -LiteralPath 'C:\\WinLab-MIC\\medium.txt'");
  expect(out).toContain('Medium report');
  await check(page, 'complete');
});

/* Lab 20 expected values per Microsoft SAM behaviour: local account
 * SID = machine account-domain SID + RID (500 built-in Administrator,
 * 501 Guest, custom >= 1000); built-in groups live in S-1-5-32
 * (Administrators 544); rename/password-reset keep the SID; a
 * disabled account fails new logons (1331) but existing tokens keep
 * working; HKLM\SAM is SYSTEM-only on a running system while account
 * APIs enumerate normally; config\SAM hive file is locked.
 * [SAM / LocalAccounts cmdlets / well-known SIDs] */
test('Lab 20 SAM', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-sam');
  await openPowerShell(page);
  const psWin = psWindow(page).locator('.term-page:visible').last();
  const runIn = async (win: Locator, line: string): Promise<string> => {
    const marker = 'DONE' + (++markerSeq) + 'X';
    const t = win.locator('.term-page:visible').last();
    const kbd = t.locator('.term-kbd');
    await kbd.fill('cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
    await kbd.press('Enter');
    await expect(t).toContainText(marker, { timeout: 30_000 });
    return t.innerText();
  };
  const elevatePs = async () => {
    await psWin.locator('.term-kbd').fill('Start-Process powershell -Verb RunAs');
    await psWin.locator('.term-kbd').press('Enter');
    const yes = page.getByRole('button', { name: /^(Yes|是)$/ });
    await expect(yes).toBeVisible({ timeout: 30_000 });
    await yes.click();
    const win = termWindow(page, /Administrator:.*PowerShell/);
    await expect(win).toBeVisible({ timeout: 30_000 });
    return win;
  };
  const runasCmd = async (password: string, title: string) => {
    await psWin.locator('.term-kbd').fill(`runas /user:WS01\\SamStudent "cmd.exe /d /k title ${title}"`);
    await psWin.locator('.term-kbd').press('Enter');
    await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
    await psWin.locator('.term-kbd').fill(password);
    await psWin.locator('.term-kbd').press('Enter');
  };

  // Task 1: two interfaces, same account record
  let out = await runPs(page, 'Get-LocalUser -Name SamStudent | Format-List Name,FullName,Description,Enabled,SID,PasswordLastSet,LastLogon');
  expect(out).toContain('SAM Training Account');
  expect(out).toMatch(/S-1-5-21-\d+-\d+-\d+-\d+/);
  out = await runPs(page, 'net user SamStudent');
  expect(out).toMatch(/Account active\s+Yes/);
  expect(out).toContain('Users');
  await runPs(page, 'lusrmgr.msc');
  await expect(page.locator('.win:visible').filter({ hasText: /Local Users and Groups|本地用户和组/ }).last())
    .toBeVisible({ timeout: 30_000 });
  await check(page, 'Task 2');

  // Task 2: protected hive denied, metadata visible, API works
  out = await runPs(page, 'reg query HKLM\\SAM');
  expect(out).toMatch(/denied/i);
  out = await runPs(page, 'Get-Item -LiteralPath "$env:SystemRoot\\System32\\config\\SAM" -Force | Select-Object FullName,Length,LastWriteTime,Attributes');
  expect(out).toContain('SAM');
  expect(out).toContain('262144');
  out = await runPs(page, "Get-Content -LiteralPath 'C:\\Windows\\System32\\config\\SAM'");
  expect(out).toMatch(/denied|being used by another process/i);
  const elevWin = await elevatePs();
  out = await runIn(elevWin, 'reg query HKLM\\SAM');
  expect(out).toMatch(/denied/i);
  await check(page, 'Task 3');

  // Task 3: RID/rename, group by SID
  out = await runIn(elevWin, "Get-LocalUser | Select-Object Name,SID,Enabled; Get-LocalGroup; Get-LocalGroupMember -SID 'S-1-5-32-544'");
  expect(out).toContain('Administrators');
  expect(out).toContain('MaintAdmin');
  expect(out).toMatch(/-500/);
  expect(out).toContain('HelpDesk');
  out = await runIn(elevWin, '$before = (Get-LocalUser -Name SamStudent).SID.Value; Rename-LocalUser -Name SamStudent -NewName SamStudent2; $after = (Get-LocalUser -Name SamStudent2).SID.Value; $before -eq $after; Rename-LocalUser -Name SamStudent2 -NewName SamStudent; (Get-LocalUser -Name SamStudent).SID.Value -eq $before');
  expect(out).toContain('True');
  await check(page, 'Task 4');

  // Task 4: inspector, weak password rejected, reset keeps SID
  await runPs(page, 'sam-inspector');
  const inspector = page.locator('.win:visible').filter({ hasText: 'SAM Inspector' }).last();
  await expect(inspector).toBeVisible({ timeout: 30_000 });
  await expect(inspector).toContainText('CredentialPresent');
  await expect(inspector).toContainText('SamStudent');
  out = await runIn(elevWin, "$weak = ConvertTo-SecureString '123' -AsPlainText -Force; Set-LocalUser -Name SamStudent -Password $weak");
  expect(out).toMatch(/password/i);
  out = await runIn(elevWin, "$pw = ConvertTo-SecureString 'Reset2026!x' -AsPlainText -Force; Set-LocalUser -Name SamStudent -Password $pw; Get-LocalUser -Name SamStudent | Select-Object SID,PasswordLastSet");
  expect(out).toMatch(/S-1-5-21-\d+-\d+-\d+-\d+/);
  await check(page, 'Task 5');

  // Task 5: disable blocks new logon (1331), enable restores
  out = await runIn(elevWin, 'Disable-LocalUser -Name SamStudent; Get-LocalUser -Name SamStudent | Select-Object Name,Enabled,SID');
  expect(out).toContain('False');
  await runasCmd('Reset2026!x', 'SamDisabled');
  await expect(psWin).toContainText('1331', { timeout: 30_000 });
  out = await runIn(elevWin, 'Enable-LocalUser -Name SamStudent');
  await runasCmd('Reset2026!x', 'SamWin1');
  await expect(termWindow(page, 'SamWin1')).toBeVisible({ timeout: 30_000 });
  const samWin1 = await markWindow(page, 'SamWin1', 'sam-win1');
  await typeInWin(samWin1, 'whoami /user');
  await expect(samWin1).toContainText(/samstudent/i, { timeout: 30_000 });
  await check(page, 'Task 6');

  // Task 6: existing token survives disable; new logon fails
  await typeInWin(samWin1, 'whoami /all');
  await expect(samWin1).toContainText(/S-1-5-21-/, { timeout: 30_000 });
  out = await runIn(elevWin, 'Disable-LocalUser -Name SamStudent');
  await typeInWin(samWin1, 'whoami /user');
  await expect(samWin1).toContainText(/samstudent/i, { timeout: 30_000 });
  await runasCmd('Reset2026!x', 'SamDisabled2');
  await expect(psWin).toContainText('1331', { timeout: 30_000 });
  out = await runIn(elevWin, 'Enable-LocalUser -Name SamStudent; Get-LocalUser -Name SamStudent | Select-Object Name,Enabled');
  expect(out).toContain('True');
  await check(page, 'Task 7');

  // Task 7: workgroup boundary
  out = await runPs(page, "Get-CimInstance -ClassName Win32_ComputerSystem | Select-Object Name,Domain,PartOfDomain,DomainRole; Get-LocalGroupMember -SID 'S-1-5-32-544'");
  expect(out).toContain('WS01');
  expect(out).toContain('False');
  expect(out).toContain('HelpDesk');
  await check(page, 'Task 8');

  // Task 8: investigate fixture accounts, two interfaces
  out = await runPs(page, 'Get-LocalUser | Select-Object Name,SID,Enabled,PasswordLastSet');
  expect(out).toContain('MaintAdmin');
  expect(out).toContain('OldMaint');
  expect(out).toContain('MaintSvc');
  out = await runPs(page, 'net user OldMaint; net user HelpDesk');
  expect(out).toMatch(/Account active\s+No/);
  expect(out).toContain('Administrators');
  await check(page, 'Task 9');

  // Task 9: restore preset password, fixture intact
  out = await runIn(elevWin, "$pw = ConvertTo-SecureString 'WinLab2026!' -AsPlainText -Force; Set-LocalUser -Name SamStudent -Password $pw; Get-LocalUser -Name SamStudent | Select-Object Name,Enabled,SID");
  expect(out).toContain('True');
  await check(page, 'complete');
});

/* Lab 21 expected values per Microsoft LSA behaviour: lsass.exe runs
 * as SYSTEM in Session 0; logon SID S-1-5-5-X-Y differs from account
 * SID and AuthenticationId LUID; logon rights are policy, not token
 * privileges; registry package config is not a runtime inventory;
 * failed logons issue no token and 4625 keeps TargetLogonId 0x0;
 * 4624 carries LogonType/AuthenticationPackageName/TargetLogonId;
 * LSA Protection (PPL) and Credential Guard (VBS isolation) are
 * distinct, configured != running. [LsaLogonUser / 4624 / 4625 /
 * Credential Guard] */
test('Lab 21 LSA and LSASS', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-lsa');
  await openPowerShell(page);
  const psWin = psWindow(page).locator('.term-page:visible').last();
  const runIn = async (win: Locator, line: string): Promise<string> => {
    const marker = 'DONE' + (++markerSeq) + 'X';
    const t = win.locator('.term-page:visible').last();
    const kbd = t.locator('.term-kbd');
    await kbd.fill('cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
    await kbd.press('Enter');
    await expect(t).toContainText(marker, { timeout: 30_000 });
    return t.innerText();
  };
  const elevatePs = async () => {
    await psWin.locator('.term-kbd').fill('Start-Process powershell -Verb RunAs');
    await psWin.locator('.term-kbd').press('Enter');
    const yes = page.getByRole('button', { name: /^(Yes|是)$/ });
    await expect(yes).toBeVisible({ timeout: 30_000 });
    await yes.click();
    const win = termWindow(page, /Administrator:.*PowerShell/);
    await expect(win).toBeVisible({ timeout: 30_000 });
    return win;
  };

  // Task 1: lsass process, session 0 vs interactive session 1
  let out = await runPs(page, 'Get-Process -Name lsass | Select-Object Id,ProcessName,SessionId');
  expect(out).toContain('lsass');
  out = await runPs(page, 'Get-Process -Id $PID | Select-Object Id,ProcessName,SessionId');
  expect(out).toContain('powershell');
  out = await runPs(page, "Get-CimInstance -ClassName Win32_Process -Filter \"Name='lsass.exe'\" | Select-Object Name,ProcessId,ExecutablePath,SessionId");
  expect(out).toContain('lsass.exe');
  await check(page, 'Task 2');

  // Task 2: user rights + secedit export
  const elevWin = await elevatePs();
  await runPs(page, 'secpol.msc');
  await expect(page.locator('.win:visible').filter({ hasText: /Local Group Policy Editor|Local Security Policy|本地安全策略/ }).last())
    .toBeVisible({ timeout: 30_000 });
  out = await runPs(page, 'whoami /priv');
  expect(out).toContain('SeChangeNotifyPrivilege');
  out = await runIn(elevWin, "New-Item -ItemType Directory -Path C:\\WinLab-LSA -Force; secedit /export /cfg C:\\WinLab-LSA\\rights.inf /areas USER_RIGHTS; Select-String -Path C:\\WinLab-LSA\\rights.inf -Pattern '^SeInteractiveLogonRight','^SeDenyInteractiveLogonRight','^SeServiceLogonRight'");
  expect(out).toContain('SeInteractiveLogonRight');
  expect(out).toContain('S-1-5-32-544');
  expect(out).toContain('SeServiceLogonRight');
  await check(page, 'Task 3');

  // Task 3: token / logon session identity
  out = await runPs(page, 'whoami /user; whoami /groups; whoami /logonid');
  expect(out).toMatch(/labadmin/i);
  expect(out).toMatch(/S-1-5-5-\d+-\d+/);
  await runPs(page, 'lsa-inspector');
  const inspector = page.locator('.win:visible').filter({ hasText: 'LSA Inspector' }).last();
  await expect(inspector).toBeVisible({ timeout: 30_000 });
  await expect(inspector).toContainText('AuthenticationId=');
  await expect(inspector).toContainText('lsass.exe PID=');
  await check(page, 'Task 4');

  // Task 4: configured vs runtime packages
  out = await runIn(elevWin, "Get-ItemProperty -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' | Select-Object 'Authentication Packages','Security Packages','Notification Packages'");
  expect(out).toContain('msv1_0');
  expect(out).toContain('kerberos');
  await inspector.getByRole('button', { name: 'Refresh' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('Negotiate');
  await expect(inspector).toContainText('not a runtime inventory');
  await check(page, 'Task 5');

  // Task 5: LsaLogonUser success/failure/untrusted/launch split
  const pass = inspector.getByPlaceholder('password');
  await pass.fill('WinLab2026!');
  await inspector.getByRole('button', { name: 'LsaLogonUser demo' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('SUCCESS TokenUser=alice', { timeout: 30_000 });
  await expect(inspector).toContainText('TokenIssued=true ProcessLaunched=false');
  await pass.fill('wrong-password');
  await inspector.getByRole('button', { name: 'LsaLogonUser demo' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('FAILURE', { timeout: 30_000 });
  await expect(inspector).toContainText('TokenIssued=false');
  await pass.fill('WinLab2026!');
  await inspector.getByRole('button', { name: 'Untrusted + LocalGroups' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('UntrustedLocalGroups', { timeout: 30_000 });
  await pass.fill('WinLab2026!');
  await inspector.getByRole('button', { name: 'LsaLogonUser demo' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('SUCCESS TokenUser=alice', { timeout: 30_000 });
  await inspector.getByRole('button', { name: 'Launch missing program' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('Process launch result: FAILURE');
  await expect(inspector).toContainText('AuthenticationSucceeded=true');
  await check(page, 'Task 6');

  // Task 6: runas alice independent context + failed attempt
  await psWin.locator('.term-kbd').fill('runas /user:WS01\\alice "cmd.exe /d /k title LsaAlice"');
  await psWin.locator('.term-kbd').press('Enter');
  await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
  await psWin.locator('.term-kbd').fill('WinLab2026!');
  await psWin.locator('.term-kbd').press('Enter');
  await expect(termWindow(page, 'LsaAlice')).toBeVisible({ timeout: 30_000 });
  const aliceWin = await markWindow(page, 'LsaAlice', 'lsa-alice');
  await typeInWin(aliceWin, 'whoami /user');
  await expect(aliceWin).toContainText(/alice/i, { timeout: 30_000 });
  await typeInWin(aliceWin, 'whoami /logonid');
  await expect(aliceWin).toContainText(/S-1-5-5-/, { timeout: 30_000 });
  out = await runPs(page, 'whoami /user; Get-Service -Name seclogon; Get-LocalUser -Name alice | Select-Object Name,Enabled,SID');
  expect(out).toMatch(/labadmin/i);
  expect(out).toContain('seclogon');
  await psWin.locator('.term-kbd').fill('runas /user:WS01\\alice "cmd.exe /d /k title LsaFail"');
  await psWin.locator('.term-kbd').press('Enter');
  await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
  await psWin.locator('.term-kbd').fill('wrong-password');
  await psWin.locator('.term-kbd').press('Enter');
  await expect(psWin).toContainText('1326', { timeout: 30_000 });
  await check(page, 'Task 7');

  // Task 7: 4624/4625 structured fields
  out = await runIn(elevWin, "$start = (Get-Date).AddMinutes(-15); Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625;StartTime=$start} | Select-Object TimeCreated,Id,RecordId");
  expect(out).toContain('4624');
  expect(out).toContain('4625');
  out = await runIn(elevWin, "$events = Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625}; foreach ($event in $events) { $xml = [xml]$event.ToXml(); foreach ($field in $xml.Event.EventData.Data) { if ($field.Name -eq 'TargetUserName' -and $field.'#text' -eq 'alice') { $event.Id } } }");
  expect(out).toContain('4624');
  await check(page, 'Task 8');

  // Task 8: protection evidence
  out = await runIn(elevWin, 'Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard -ClassName Win32_DeviceGuard | Select-Object VirtualizationBasedSecurityStatus,SecurityServicesConfigured,SecurityServicesRunning');
  expect(out).toContain('VirtualizationBasedSecurityStatus');
  await runPs(page, 'msinfo32');
  await expect(page.locator('.win:visible').filter({ hasText: 'System Information' }).last())
    .toBeVisible({ timeout: 30_000 });
  await inspector.getByRole('button', { name: 'Refresh' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('LSA Protection running=NotImplemented');
  await expect(inspector).toContainText('Credential Guard configured=');
  await check(page, 'Task 9');

  // Task 9: investigate + cleanup rights.inf
  out = await runPs(page, 'Get-LocalUser -Name alice,bob | Select-Object Name,Enabled,SID; Get-Process -Name lsass | Select-Object Id,SessionId');
  expect(out).toContain('alice');
  expect(out).toContain('bob');
  await psWin.locator('.term-kbd').fill('runas /user:WS01\\bob "cmd.exe /d /k title LsaBobFail"');
  await psWin.locator('.term-kbd').press('Enter');
  await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
  await psWin.locator('.term-kbd').fill('wrong-password');
  await psWin.locator('.term-kbd').press('Enter');
  await expect(psWin).toContainText('1326', { timeout: 30_000 });
  out = await runIn(elevWin, 'Remove-Item C:\\WinLab-LSA\\rights.inf; Test-Path C:\\WinLab-LSA\\rights.inf');
  expect(out).toContain('False');
  await check(page, 'complete');
});

/* Lab 22 expected values per Microsoft logon-type behaviour: console /
 * ordinary runas = Interactive (2); SMB share access = Network (3)
 * with no desktop and an SMB SessionId distinct from the LSA
 * TargetLogonId; Password scheduled task = Batch (4); dedicated
 * service account = Service (5); runas /netonly = NewCredentials (9),
 * local SID stays the caller and the outbound credential is only
 * verified at network access; RDP = RemoteInteractive (10), bob
 * without Remote Desktop Users is refused 0xC000015B, disconnect is
 * not logoff and reconnect reuses the session; deny logon rights beat
 * allow rights; 4625 keeps TargetLogonId 0x0. SMB/RDP here are the
 * labelled WinLab loopback chain on WS01. [4624 / 4625 / runas /
 * TASK_LOGON_TYPE] */
test('Lab 22 logon types', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-logon-types');
  await openPowerShell(page);
  const psWin = psWindow(page).locator('.term-page:visible').last();
  const runIn = async (win: Locator, line: string): Promise<string> => {
    const marker = 'DONE' + (++markerSeq) + 'X';
    const t = win.locator('.term-page:visible').last();
    const kbd = t.locator('.term-kbd');
    await kbd.fill('cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
    await kbd.press('Enter');
    await expect(t).toContainText(marker, { timeout: 30_000 });
    return t.innerText();
  };
  const elevatePs = async () => {
    await psWin.locator('.term-kbd').fill('Start-Process powershell -Verb RunAs');
    await psWin.locator('.term-kbd').press('Enter');
    const yes = page.getByRole('button', { name: /^(Yes|是)$/ });
    await expect(yes).toBeVisible({ timeout: 30_000 });
    await yes.click();
    const win = termWindow(page, /Administrator:.*PowerShell/);
    await expect(win).toBeVisible({ timeout: 30_000 });
    return win;
  };
  const runasWindow = async (args: string, password: string, title: string) => {
    await psWin.locator('.term-kbd').fill(`runas ${args} "cmd.exe /d /k title ${title}"`);
    await psWin.locator('.term-kbd').press('Enter');
    await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
    await psWin.locator('.term-kbd').fill(password);
    await psWin.locator('.term-kbd').press('Enter');
    const win = termWindow(page, title);
    await expect(win).toBeVisible({ timeout: 30_000 });
    return win;
  };

  // Task 1: ordinary runas alice = Interactive (2)
  const aliceWin = await runasWindow('/user:WS01\\alice', 'WinLab2026!', 'LogonAlice');
  await typeInWin(aliceWin, 'hostname & whoami & whoami /user & whoami /logonid');
  await expect(aliceWin).toContainText('WS01', { timeout: 30_000 });
  await expect(aliceWin).toContainText(/ws01\\alice/i, { timeout: 30_000 });
  await expect(aliceWin).toContainText(/S-1-5-5-\d+-\d+/, { timeout: 30_000 });
  await check(page, 'Task 2');

  // Task 2: structured 4624/4625 + one controlled failure
  const elevWin = await elevatePs();
  await psWin.locator('.term-kbd').fill('runas /user:WS01\\alice "cmd.exe /d /k title LogonFail"');
  await psWin.locator('.term-kbd').press('Enter');
  await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
  await psWin.locator('.term-kbd').fill('wrong-password');
  await psWin.locator('.term-kbd').press('Enter');
  await expect(psWin).toContainText('1326', { timeout: 30_000 });
  let out = await runIn(elevWin, "$start = (Get-Date).AddMinutes(-15); Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625;StartTime=$start} | Select-Object TimeCreated,Id,RecordId");
  expect(out).toContain('4624');
  expect(out).toContain('4625');
  await check(page, 'Task 3');

  // Task 3: loopback SMB = Network (3)
  await psWin.locator('.term-kbd').fill('net use \\\\WS01\\Reports /user:WS01\\alice *');
  await psWin.locator('.term-kbd').press('Enter');
  await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
  await psWin.locator('.term-kbd').fill('WinLab2026!');
  await psWin.locator('.term-kbd').press('Enter');
  await expect(psWin).toContainText('completed successfully', { timeout: 30_000 });
  out = await runPs(page, 'Get-Content \\\\WS01\\Reports\\report.txt; Get-SmbConnection | Format-Table ServerName,ShareName,UserName,Dialect; Get-SmbSession | Format-Table SessionId,ClientComputerName,ClientUserName,NumOpens; whoami');
  expect(out).toContain('Network (type 3)');
  expect(out).toContain('Reports');
  expect(out).toContain('alice');
  expect(out).toMatch(/ws01\\labadmin/i);
  await check(page, 'Task 4');

  // Task 4: mstsc loopback = RemoteInteractive (10); bob refused
  await runPs(page, 'mstsc');
  const mstsc = page.locator('.win:visible').filter({ hasText: 'Remote Desktop Connection' }).last();
  await expect(mstsc).toBeVisible({ timeout: 30_000 });
  const mstscUser = mstsc.locator('input').nth(1);
  const mstscPass = mstsc.getByPlaceholder('password');
  await mstscPass.fill('WinLab2026!');
  await mstsc.getByRole('button', { name: 'Connect', exact: true }).evaluate(el => (el as HTMLElement).click());
  await expect(mstsc).toContainText('RemoteInteractive, type 10', { timeout: 30_000 });
  await mstscUser.fill('WS01\\bob');
  await mstscPass.fill('WinLab2026!');
  await mstsc.getByRole('button', { name: 'Connect', exact: true }).evaluate(el => (el as HTMLElement).click());
  await expect(mstsc).toContainText('0xC000015B', { timeout: 30_000 });
  await mstscUser.fill('WS01\\alice');
  await mstsc.getByRole('button', { name: 'Disconnect' }).evaluate(el => (el as HTMLElement).click());
  await expect(mstsc).toContainText('not logoff', { timeout: 30_000 });
  out = await runPs(page, 'query user');
  expect(out).toContain('alice');
  expect(out).toContain('rdp-tcp#');
  expect(out).toContain('Disc');
  await mstscPass.fill('WinLab2026!');
  await mstsc.getByRole('button', { name: 'Connect', exact: true }).evaluate(el => (el as HTMLElement).click());
  await expect(mstsc).toContainText('Reconnected to session', { timeout: 30_000 });
  out = await runPs(page, 'query user');
  expect(out).toContain('Active');
  await check(page, 'Task 5');

  // Task 5: Batch (4) task + Service (5) dedicated account
  out = await runPs(page, "Get-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'BatchReport' | Select-Object -ExpandProperty Principal");
  expect(out).toContain('batchstudent');
  expect(out).toContain('Password');
  await runPs(page, "Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'BatchReport'");
  await expect.poll(async () => runPs(page, 'Get-Content C:\\WinLab-Logon\\batch.log'),
    { timeout: 30_000 }).toContain('batchstudent');
  out = await runPs(page, "Get-ScheduledTaskInfo -TaskPath '\\WinLab\\' -TaskName 'BatchReport'; Get-CimInstance Win32_Service -Filter \"Name='WinLabReport'\" | Select-Object Name,StartName,State,ProcessId");
  expect(out).toContain('WS01\\svcreport');
  out = await runIn(elevWin, "Start-Service -Name WinLabReport; Get-CimInstance Win32_Service -Filter \"Name='WinLabReport'\" | Select-Object Name,StartName,State,ProcessId");
  expect(out).toContain('Running');
  expect(out).toContain('WS01\\svcreport');
  await check(page, 'Task 6');

  // Task 6: deny batch right beats allow; secedit evidence; restore
  await runPs(page, 'secpol.msc');
  const secpol = page.locator('.win:visible').filter({ hasText: /Local Security Policy|Local Group Policy/ }).last();
  await expect(secpol).toBeVisible({ timeout: 30_000 });
  const openDenyBatch = async () => {
    await secpol.locator('.win-title').first().click();
    const existingRow = secpol.getByText('Deny log on as a batch job', { exact: true }).first();
    for (const label of await existingRow.isVisible().catch(() => false)
      ? [] : ['Windows Settings', 'Security Settings', 'Local Policies', 'User Rights Assignment']) {
      const node = secpol.locator('.tv-row').filter({ hasText: label }).first();
      if (await node.isVisible().catch(() => false)) await node.dblclick();
    }
    const row = secpol.getByText('Deny log on as a batch job', { exact: true }).first();
    await expect(row).toBeVisible({ timeout: 30_000 });
    await row.dblclick();
    const dlg = page.locator('.win:visible, .dlg-shade:visible')
      .filter({ hasText: 'Deny log on as a batch job Properties' }).last();
    await expect(dlg).toBeVisible({ timeout: 30_000 });
    return dlg;
  };
  let dlg = await openDenyBatch();
  await dlg.getByRole('button', { name: /Add User or Group/ }).click();
  const picker = page.locator('.dlg-shade:visible').filter({ hasText: 'Select Users' }).last();
  await expect(picker).toBeVisible({ timeout: 30_000 });
  await picker.locator('.op-box').click();
  await page.keyboard.type('batchstudent');
  await picker.getByRole('button', { name: 'Check Names' }).click();
  await picker.getByRole('button', { name: 'OK' }).click();
  await expect(dlg).toContainText('batchstudent', { timeout: 30_000 });
  await dlg.getByRole('button', { name: 'OK' }).click();
  await runPs(page, "Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'BatchReport'");
  await expect.poll(async () => runPs(page,
    "Get-ScheduledTaskInfo -TaskPath '\\WinLab\\' -TaskName 'BatchReport' | Select-Object LastTaskResult"),
    { timeout: 30_000 }).toContain('2147943785');
  out = await runIn(elevWin, "New-Item -ItemType Directory -Path C:\\WinLab -Force; secedit /export /cfg C:\\WinLab\\rights.inf /areas USER_RIGHTS; Select-String -Path C:\\WinLab\\rights.inf -Pattern 'SeBatchLogonRight','SeDenyBatchLogonRight'");
  expect(out).toContain('SeDenyBatchLogonRight');
  dlg = await openDenyBatch();
  await dlg.getByText(/batchstudent/).first().click();
  await dlg.getByRole('button', { name: 'Remove' }).click();
  await dlg.getByRole('button', { name: 'OK' }).click();
  await runPs(page, "Start-ScheduledTask -TaskPath '\\WinLab\\' -TaskName 'BatchReport'");
  await expect.poll(async () => runPs(page,
    "Get-ScheduledTaskInfo -TaskPath '\\WinLab\\' -TaskName 'BatchReport' | Select-Object LastTaskResult"),
    { timeout: 30_000 }).toMatch(/LastTaskResult\s+-+\s+0/);
  await check(page, 'Task 7');

  // Task 7: /netonly = NewCredentials (9); wrong password fails at access
  const netonlyWin = await runasWindow('/netonly /user:WS01\\alice', 'WinLab2026!', 'LogonNetonly');
  await typeInWin(netonlyWin, 'whoami /user & whoami /logonid & type \\\\WS01\\Reports\\report.txt');
  await expect(netonlyWin).toContainText(/ws01\\labadmin/i, { timeout: 30_000 });
  await expect(netonlyWin).toContainText('Network (type 3)', { timeout: 30_000 });
  const netonlyBad = await runasWindow('/netonly /user:WS01\\alice', 'wrong-password', 'LogonNetonlyBad');
  await typeInWin(netonlyBad, 'whoami & type \\\\WS01\\Reports\\report.txt');
  await expect(netonlyBad).toContainText(/ws01\\labadmin/i, { timeout: 30_000 });
  await expect(netonlyBad).toContainText('Access is denied', { timeout: 30_000 });
  await check(page, 'Task 8');

  // Task 8: concept types in the inspector, nothing fabricated
  await runPs(page, 'logon-inspector');
  const inspector = page.locator('.win:visible').filter({ hasText: 'Logon Inspector' }).last();
  await expect(inspector).toBeVisible({ timeout: 30_000 });
  await expect(inspector).toContainText('NetworkCleartext');
  await expect(inspector).toContainText('concept-only');
  await expect(inspector).toContainText('Type=10 (RemoteInteractive)');
  await check(page, 'Task 9');

  // Task 9: investigate (state already accumulated)
  out = await runPs(page, 'query user; whoami');
  expect(out).toContain('alice');
  expect(out).toMatch(/ws01\\labadmin/i);
  await check(page, 'Task 10');

  // Task 10: restore environment, keep audit history
  await mstscUser.fill('WS01\\alice');
  await mstsc.getByRole('button', { name: 'Log off' }).evaluate(el => (el as HTMLElement).click());
  await expect(mstsc).toContainText('Logged off', { timeout: 30_000 });
  out = await runPs(page, 'net use \\\\WS01\\Reports /delete; query user');
  expect(out).toContain('deleted successfully');
  expect(out).not.toContain('rdp-tcp#');
  out = await runIn(elevWin, 'Stop-Service -Name WinLabReport; Remove-Item C:\\WinLab\\rights.inf; Test-Path C:\\WinLab\\rights.inf');
  expect(out).toContain('False');
  await check(page, 'complete');
});

/* Lab 23 expected values per Microsoft logon-session behaviour: a
 * logon session is identified by the LSA AuthenticationId LUID
 * (TOKEN_STATISTICS), the logon SID S-1-5-5-X-Y carries
 * SE_GROUP_LOGON_ID, ordinary child processes share the parent logon
 * session while runas creates a new Interactive session even for the
 * same account, Win32_LogonSession.LogonId is decimal while event
 * TargetLogonId is hex, 4647 (user-initiated logoff) has no
 * LogonType and 4634 (session destroyed) does, the session ends when
 * the last token reference is released, terminal-services SessionId
 * is a different identifier, and runas /netonly keeps the caller as
 * the local identity (workgroup klist has no tickets). [TOKEN_STATISTICS
 * / Win32_LogonSession / 4624 / 4634 / 4647 / runas] */
test('Lab 23 logon session', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-logon-session');
  await openPowerShell(page);
  const psWin = psWindow(page).locator('.term-page:visible').last();
  const runIn = async (win: Locator, line: string): Promise<string> => {
    const marker = 'DONE' + (++markerSeq) + 'X';
    const t = win.locator('.term-page:visible').last();
    const kbd = t.locator('.term-kbd');
    await kbd.fill('cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
    await kbd.press('Enter');
    await expect(t).toContainText(marker, { timeout: 30_000 });
    return t.innerText();
  };
  const elevatePs = async () => {
    await psWin.locator('.term-kbd').fill('Start-Process powershell -Verb RunAs');
    await psWin.locator('.term-kbd').press('Enter');
    const yes = page.getByRole('button', { name: /^(Yes|是)$/ });
    await expect(yes).toBeVisible({ timeout: 30_000 });
    await yes.click();
    const win = termWindow(page, /Administrator:.*PowerShell/);
    await expect(win).toBeVisible({ timeout: 30_000 });
    return win;
  };
  const runasWindow = async (args: string, password: string, title: string, mark: string) => {
    await psWin.locator('.term-kbd').fill(`runas ${args} "cmd.exe /d /k title ${title}"`);
    await psWin.locator('.term-kbd').press('Enter');
    await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
    await psWin.locator('.term-kbd').fill(password);
    await psWin.locator('.term-kbd').press('Enter');
    await expect(termWindow(page, title)).toBeVisible({ timeout: 30_000 });
    return markWindow(page, title, mark);
  };
  const closeWin = async (win: Locator) => {
    await win.locator('.win-title').first().evaluate(el => (el as HTMLElement).click());
    await win.locator('button.close').first().evaluate(el => (el as HTMLElement).click());
    await expect(win).toHaveCount(0, { timeout: 30_000 });
  };

  // Task 1: original alice logon + two children + independent alice
  const aliceWin = await runasWindow('/user:WS01\\alice', 'WinLab2026!', 'SessionAlice', 'sess-alice');
  await typeInWin(aliceWin, 'whoami /user & whoami /logonid');
  await expect(aliceWin).toContainText(/ws01\\alice/i, { timeout: 30_000 });
  await expect(aliceWin).toContainText(/S-1-5-5-\d+-\d+/, { timeout: 30_000 });
  await typeInWin(aliceWin, 'start cmd.exe /d /k title SessionChildA');
  await expect(termWindow(page, 'SessionChildA')).toBeVisible({ timeout: 30_000 });
  const childA = await markWindow(page, 'SessionChildA', 'sess-child-a');
  await typeInWin(aliceWin, 'start cmd.exe /d /k title SessionChildB');
  await expect(termWindow(page, 'SessionChildB')).toBeVisible({ timeout: 30_000 });
  const childB = await markWindow(page, 'SessionChildB', 'sess-child-b');
  await typeInWin(childA, 'whoami /user & whoami /logonid');
  await expect(childA).toContainText(/ws01\\alice/i, { timeout: 30_000 });
  const indepWin = await runasWindow('/user:WS01\\alice', 'WinLab2026!', 'SessionAliceIndependent', 'sess-indep');
  await typeInWin(indepWin, 'whoami /user & whoami /logonid');
  await expect(indepWin).toContainText(/ws01\\alice/i, { timeout: 30_000 });
  await expect(indepWin).toContainText(/S-1-5-5-\d+-\d+/, { timeout: 30_000 });
  await check(page, 'Task 2');

  // Task 2: token statistics in the inspectors
  await runPs(page, 'session-inspector');
  const inspector = page.locator('.win:visible').filter({ hasText: 'Session Inspector' }).last();
  await expect(inspector).toBeVisible({ timeout: 30_000 });
  await expect(inspector).toContainText('AuthenticationId=0x');
  await expect(inspector).toContainText('TokenId=0x');
  await expect(inspector).toContainText('ModifiedId=0x');
  await expect(inspector).toContainText('GroupCount=');
  await runPs(page, 'token-inspector');
  const tokenInspector = page.locator('.win:visible').filter({ hasText: 'Token Inspector' }).last();
  await expect(tokenInspector).toBeVisible({ timeout: 30_000 });
  await expect(tokenInspector).toContainText('ModifiedId');
  await check(page, 'Task 3');

  // Task 3: user-SID scope vs logon-SID scope (real DACL)
  await typeInWin(aliceWin, 'cls & whoami /groups');
  await expect(aliceWin).toContainText('GROUP INFORMATION', { timeout: 30_000 });
  // Real whoami /groups filters the logon SID group; /logonid shows it.
  await expect(aliceWin).not.toContainText('LogonSessionId_');
  await expect(aliceWin).not.toContainText(/S-1-5-5-\d+-\d+/);
  await typeInWin(aliceWin, 'whoami /logonid & type C:\\WinLab-Session\\UserScope.txt & type C:\\WinLab-Session\\LogonScope.txt');
  await expect(aliceWin).toContainText(/S-1-5-5-\d+-\d+/, { timeout: 30_000 });
  await expect(aliceWin).toContainText('original alice logon SID', { timeout: 30_000 });
  await typeInWin(indepWin, 'type C:\\WinLab-Session\\UserScope.txt & type C:\\WinLab-Session\\LogonScope.txt');
  await expect(indepWin).toContainText('alice user SID', { timeout: 30_000 });
  await expect(indepWin).toContainText('Access is denied', { timeout: 30_000 });
  await check(page, 'Task 4');

  // Task 4: CIM enumeration + decimal/hex conversion + association
  const elevWin = await elevatePs();
  let out = await runIn(elevWin, "Get-CimInstance Win32_LogonSession | Select-Object LogonId,LogonType,StartTime,AuthenticationPackage");
  expect(out).toContain('LogonId');
  expect(out).toContain('Negotiate');
  out = await runIn(elevWin, "$s = Get-CimInstance Win32_LogonSession | Where-Object LogonType -eq 2 | Select-Object -First 1; '{0:X}' -f [uint64]$s.LogonId; Get-CimInstance Win32_LogonSession | Where-Object LogonType -eq 2 | ForEach-Object { Get-CimAssociatedInstance -InputObject $_ -Association Win32_LoggedOnUser }");
  expect(out).toMatch(/[0-9A-F]{3,}/);
  await check(page, 'Task 5');

  // Task 5: terminal SessionId is not the logon session
  out = await runPs(page, 'query user; query session');
  expect(out).toContain('console');
  out = await runPs(page, 'Get-Process -Id $PID | Select-Object Id,ProcessName,SessionId');
  expect(out).toContain('SessionId');
  await typeInWin(aliceWin, 'powershell -NoProfile -Command "Get-Process -Id $PID | Select-Object Id,ProcessName,SessionId"');
  await expect(aliceWin).toContainText('SessionId', { timeout: 30_000 });
  await check(page, 'Task 6');

  // Task 6: close original (children keep session), close independent
  await closeWin(aliceWin);
  await inspector.getByRole('button', { name: 'Refresh' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('[Active] alice', { timeout: 30_000 });
  await closeWin(indepWin);
  await inspector.getByRole('button', { name: 'Refresh' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('[Ended] alice', { timeout: 30_000 });
  await expect(inspector).toContainText('4634', { timeout: 30_000 });
  await check(page, 'Task 7');

  // Task 7: bob user-initiated logoff, 4647 without LogonType + 4634
  const bobWin = await runasWindow('/user:WS01\\bob', 'WinLab2026!', 'SessionBob', 'sess-bob');
  await typeInWin(bobWin, 'whoami /user & whoami /logonid');
  await expect(bobWin).toContainText(/ws01\\bob/i, { timeout: 30_000 });
  await typeInWin(bobWin, 'logoff');
  await expect(bobWin).toHaveCount(0, { timeout: 30_000 });
  out = await runIn(elevWin, "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4634,4647} | Select-Object Id,RecordId");
  expect(out).toContain('4624');
  expect(out).toContain('4634');
  expect(out).toContain('4647');
  await check(page, 'Task 8');

  // Task 8: netonly keeps caller identity; workgroup klist empty
  const netonlyWin = await runasWindow('/netonly /user:WS01\\alice', 'WinLab2026!', 'SessionNetonly', 'sess-netonly');
  await typeInWin(netonlyWin, 'whoami /user & whoami /logonid & klist');
  await expect(netonlyWin).toContainText(/ws01\\labadmin/i, { timeout: 30_000 });
  await expect(netonlyWin).toContainText(/Cached Tickets: \(0\)|Current LogonId/, { timeout: 30_000 });
  await check(page, 'Task 9');

  // Task 9: investigate across inspector + CIM + events
  await inspector.getByRole('button', { name: 'Refresh' }).evaluate(el => (el as HTMLElement).click());
  await expect(inspector).toContainText('SessionChildA', { timeout: 30_000 });
  await expect(inspector).toContainText('[Ended] bob', { timeout: 30_000 });
  await expect(inspector).toContainText('[Active] labadmin', { timeout: 30_000 });
  out = await runIn(elevWin, "Get-CimInstance Win32_LogonSession | Select-Object LogonId,LogonType,StartTime,AuthenticationPackage");
  expect(out).toContain('LogonId');
  await check(page, 'Task 10');

  // Task 10: restore (close windows, remove objects, audit off)
  await closeWin(childA);
  await closeWin(childB);
  await closeWin(netonlyWin);
  out = await runIn(elevWin, 'Remove-Item C:\\WinLab-Session -Recurse -Force; Test-Path C:\\WinLab-Session; auditpol /set /subcategory:Logoff /success:disable; auditpol /get /subcategory:Logoff');
  expect(out).toContain('False');
  expect(out).toMatch(/No Auditing|no auditing/i);
  await check(page, 'complete');
});

/* Lab 24 expected values per Microsoft impersonation behaviour:
 * process primary token vs thread impersonation token, levels
 * Anonymous/Identification/Impersonation/Delegation (Identification
 * cannot impersonate even with SeImpersonatePrivilege), ordinary
 * CreateProcess inherits the process primary token, DuplicateTokenEx
 * needs TOKEN_DUPLICATE and keeps AuthenticationId with a new
 * TokenId, 4663 success use / failure 4656 handle request.
 * [Impersonation Levels / ImpersonateLoggedOnUser / DuplicateTokenEx] */
test('Lab 24 impersonation', async ({ page }) => {
  test.setTimeout(300_000);
  await openLab(page, 'windows-impersonation');
  await openPowerShell(page);
  const psWin = psWindow(page).locator('.term-page:visible').last();
  const runIn = async (win: Locator, line: string): Promise<string> => {
    const marker = 'DONE' + (++markerSeq) + 'X';
    const t = win.locator('.term-page:visible').last();
    const kbd = t.locator('.term-kbd');
    await kbd.fill('cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'\" + marker.slice(4) + \"')");
    await kbd.press('Enter');
    await expect(t).toContainText(marker, { timeout: 30_000 });
    return t.innerText();
  };
  const runasWindow = async (user: string, title: string, mark: string) => {
    await psWin.locator('.term-kbd').fill(`runas /user:WS01\\${user} "cmd.exe /d /k title ${title}"`);
    await psWin.locator('.term-kbd').press('Enter');
    await expect(psWin).toContainText('Enter the password for', { timeout: 30_000 });
    await psWin.locator('.term-kbd').fill('WinLab2026!');
    await psWin.locator('.term-kbd').press('Enter');
    await expect(termWindow(page, title)).toBeVisible({ timeout: 30_000 });
    return markWindow(page, title, mark);
  };
  const clickBtn = async (win: Locator, name: string) => {
    await win.getByRole('button', { name, exact: true }).evaluate(el => (el as HTMLElement).click());
  };

  // Task 1: DACL + direct reads + service/client identity requests
  let out = await runPs(page, "icacls 'C:\\WinLab-Impersonation\\report.txt'; Get-Acl -LiteralPath 'C:\\WinLab-Impersonation\\report.txt' | Format-List Owner,AccessToString");
  expect(out).toContain('alice');
  expect(out).toContain('DocService');
  const aliceWin = await runasWindow('alice', 'ImpAlice', 'imp-alice');
  await typeInWin(aliceWin, 'whoami /user & type C:\\WinLab-Impersonation\\report.txt');
  await expect(aliceWin).toContainText(/ws01\\alice/i, { timeout: 30_000 });
  await expect(aliceWin).toContainText('alice and DocService may read', { timeout: 30_000 });
  const bobWin = await runasWindow('bob', 'ImpBob', 'imp-bob');
  await typeInWin(bobWin, 'whoami /user & type C:\\WinLab-Impersonation\\report.txt');
  await expect(bobWin).toContainText(/ws01\\bob/i, { timeout: 30_000 });
  await expect(bobWin).toContainText('Access is denied', { timeout: 30_000 });
  await runPs(page, 'impersonation-inspector');
  const inspector = page.locator('.win:visible').filter({ hasText: 'Impersonation Inspector' }).last();
  await expect(inspector).toBeVisible({ timeout: 30_000 });
  await expect(inspector).toContainText('Process primary token: DocService');
  await clickBtn(inspector, 'Service identity: alice');
  await expect(inspector).toContainText('mode=service level=Impersonation authenticated=true result=ALLOWED effective=DocService');
  await clickBtn(inspector, 'Service identity: bob');
  await expect(inspector).toContainText('client=bob mode=service level=Impersonation authenticated=true result=ALLOWED effective=DocService');
  await clickBtn(inspector, 'Client identity: alice');
  await expect(inspector).toContainText('client=alice mode=client level=Impersonation authenticated=true result=ALLOWED effective=alice');
  await clickBtn(inspector, 'Client identity: bob');
  await expect(inspector).toContainText('client=bob mode=client level=Impersonation authenticated=true result=DENIED effective=bob');
  await check(page, 'Task 2');

  // Task 2: service object + thread tokens
  out = await runPs(page, "Get-CimInstance -ClassName Win32_Service -Filter \"Name='WinLabDocService'\" | Select-Object Name,StartName,State,ProcessId");
  expect(out).toContain('WinLabDocService');
  expect(out).toContain('DocService');
  expect(out).toContain('Running');
  await clickBtn(inspector, 'Refresh');
  await expect(inspector).toContainText('Thread B');
  await expect(inspector).toContainText('ERROR_NO_TOKEN');
  await check(page, 'Task 3');

  // Task 3: lifecycle already traced; unauthenticated username denied
  await clickBtn(inspector, 'Unauthenticated username: alice');
  await expect(inspector).toContainText('UnauthenticatedClient');
  await clickBtn(inspector, 'Client identity: alice');
  await expect(inspector).toContainText('client=alice mode=client level=Impersonation authenticated=true result=ALLOWED effective=alice');
  await clickBtn(inspector, 'Client identity: bob');
  await expect(inspector).toContainText('client=bob mode=client level=Impersonation authenticated=true result=DENIED effective=bob');
  await check(page, 'Task 4');

  // Task 4: levels
  await clickBtn(inspector, 'Levels');
  await expect(inspector).toContainText('Identification: identify=alice localRead=false');
  await expect(inspector).toContainText('BadImpersonationLevel');
  await expect(inspector).toContainText('Delegation: identify=alice localRead=true remote=false');
  await check(page, 'Task 5');

  // Task 5: privileges
  out = await runPs(page, 'whoami /priv');
  expect(out).toContain('SeChangeNotifyPrivilege');
  await runPs(page, 'secpol.msc');
  await clickBtn(inspector, 'Privileges');
  await expect(inspector).toContainText('DocService SeImpersonatePrivilege=Enabled');
  await expect(inspector).toContainText('DocService SeAssignPrimaryTokenPrivilege=Absent');
  await check(page, 'Task 6');

  // Task 6: duplicate token
  await clickBtn(inspector, 'Duplicate token');
  await expect(inspector).toContainText('TOKEN_QUERY-only handle duplicate: DENIED');
  await expect(inspector).toContainText(/child PID=\d+ user=DOCSERVICE/);
  await check(page, 'Task 7');

  // Task 7: fresh client requests + structured events (elevated query)
  await clickBtn(inspector, 'Client identity: alice');
  await clickBtn(inspector, 'Client identity: bob');
  out = await runPs(page, "$start = (Get-Date).AddMinutes(-10); Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4656,4663; StartTime=$start} | Select-Object Id,RecordId");
  expect(out).toContain('4663');
  expect(out).toContain('4656');
  await check(page, 'Task 8');

  // Task 8: investigate traces + handle after revert
  await clickBtn(inspector, 'Investigate A/B/C + handle');
  await expect(inspector).toContainText('BLOCKED before read');
  await expect(inspector).toContainText('after RevertToSelf read=true');
  await check(page, 'Task 9');

  // Task 9: restore
  await clickBtn(inspector, 'Close requests');
  await expect(inspector).toContainText('RequestsClosed=true');
  await check(page, 'complete');
});

test('Start menu Run as administrator', async ({ page }) => {
  test.setTimeout(180_000);
  await openLab(page, 'windows-users-groups');
  const openStartMenuItem = async () => {
    await revealTaskbar(page);
    await page.locator('.tb-start').click();
    const tile = page.locator('.start-app[data-app="powershell"]');
    await expect(tile).toBeVisible({ timeout: 30_000 });
    await tile.click({ button: 'right' });
    const item = page.locator('.menu.ctx .menu-item', { hasText: /Run as administrator|以管理员身份运行/ });
    await expect(item).toBeVisible({ timeout: 30_000 });
    return item;
  };
  // Cancel at the UAC prompt: nothing launches.
  await (await openStartMenuItem()).click();
  const no = page.getByRole('button', { name: /^(No|否)$/ });
  await expect(no).toBeVisible({ timeout: 30_000 });
  await no.click();
  await expect(page.locator('.uac-dlg')).toHaveCount(0, { timeout: 30_000 });
  await expect(page.locator('.term-page:visible')).toHaveCount(0);
  // Approve: an elevated PowerShell opens (Administrators enabled).
  await (await openStartMenuItem()).click();
  const yes = page.getByRole('button', { name: /^(Yes|是)$/ });
  await expect(yes).toBeVisible({ timeout: 30_000 });
  await yes.click();
  await expect(term(page)).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
  const out = await run(page, 'whoami /groups | Select-String Administrators');
  expect(out).toContain('S-1-5-32-544');
  expect(out).not.toContain('deny only');

  // Terminal chrome: no Copy/Paste buttons; + and profile dropdown aligned.
  const strip = page.locator('.term-tabs:visible').last();
  await expect(strip.getByRole('button', { name: /^(Copy|Paste)$/ })).toHaveCount(0);
  const plusBox = await strip.locator('.term-add').boundingBox();
  const dropBox = await strip.locator('.term-dropdown').boundingBox();
  expect(plusBox && dropBox).toBeTruthy();
  expect(Math.abs((plusBox!.y + plusBox!.height / 2) - (dropBox!.y + dropBox!.height / 2))).toBeLessThan(2);

  // Typed command stays on the prompt line, including after Enter.
  const kbd = term(page).locator('.term-kbd');
  await kbd.pressSequentially('whoami');
  await kbd.press('Enter');
  await expect(term(page)).toContainText('ws01\\labadmin', { timeout: 30_000 });
  await kbd.pressSequentially('hostname');
  const line = term(page).locator('.term-line');
  await expect(line).toContainText(/PS [A-Z]:\\.*> hostname/);
  const spanYs = await line.evaluate(el =>
    [...el.querySelectorAll('span')].filter(sp => sp.textContent?.trim())
      .map(sp => sp.getBoundingClientRect().y));
  expect(Math.max(...spanYs) - Math.min(...spanYs)).toBeLessThan(2);

  // PSReadLine default token colours: command / parameter / string / variable differ.
  await kbd.press('Enter');
  await expect(term(page)).toContainText('WS01', { timeout: 30_000 });
  await kbd.pressSequentially("Get-LocalUser -Name 'alice' | Select-Object $env:COMPUTERNAME");
  const colors = await line.evaluate(el => Object.fromEntries(
    [...el.querySelectorAll('span')].filter(sp => sp.textContent?.trim())
      .map(sp => [sp.textContent!.trim(), getComputedStyle(sp).color])));
  expect(colors['Get-LocalUser']).toBeTruthy();
  expect(colors['-Name']).toBeTruthy();
  expect(colors["'alice'"]).toBeTruthy();
  expect(new Set([colors['Get-LocalUser'], colors['-Name'], colors["'alice'"]]).size).toBe(3);
});

test('right-click never leaks the browser menu inside the guest window', async ({ page }) => {
  test.setTimeout(180_000);
  await openLab(page, 'windows-users-groups');

  // Dispatch a real-shaped contextmenu (bubbles + composed, as the browser
  // sends it) on a target and report whether anything prevented the
  // browser menu. Guest handlers run first; the host display boundary
  // must catch whatever they leave.
  const prevented = (loc: Locator, shiftKey = false) => loc.evaluate((el, shift) => {
    const e = new MouseEvent('contextmenu',
      { bubbles: true, cancelable: true, composed: true, button: 2, shiftKey: shift });
    el.dispatchEvent(e);
    return e.defaultPrevented;
  }, shiftKey);

  // Desktop background: guest menu opens, browser menu suppressed.
  expect(await prevented(page.locator('#desktop'))).toBe(true);
  await expect(page.locator('.menu.ctx')).toBeVisible();
  await page.keyboard.press('Escape');

  // Shift+right-click is a guest right-click too, not a browser pass-through.
  expect(await prevented(page.locator('#desktop'), true)).toBe(true);
  await expect(page.locator('.menu.ctx')).toBeVisible();
  await page.keyboard.press('Escape');

  // Areas with no guest menu: taskbar, overlays layer, flyouts layer.
  expect(await prevented(page.locator('#taskbar'))).toBe(true);
  expect(await prevented(page.locator('#overlays'))).toBe(true);
  expect(await prevented(page.locator('#flyouts'))).toBe(true);

  // Inside an app window (no menu bound on the window body / terminal).
  await openPowerShell(page);
  expect(await prevented(page.locator('.win:visible').last())).toBe(true);
  expect(await prevented(term(page))).toBe(true);
  expect(await prevented(term(page).locator('.term-kbd'))).toBe(true);

  // Start menu search input.
  await revealTaskbar(page);
  await page.locator('.tb-start').click();
  const search = page.locator('.start-menu input');
  await expect(search).toBeVisible({ timeout: 30_000 });
  expect(await prevented(search)).toBe(true);
  await page.locator('.tb-start').click();
  await expect(page.locator('.start-menu')).toHaveCount(0);

  // Real right-click on empty taskbar space still opens the guest menu.
  await revealTaskbar(page);
  const spacer = await page.locator('.tb-spacer').boundingBox();
  if (!spacer) throw new Error('taskbar spacer not found');
  await page.mouse.click(spacer.x + spacer.width / 2, spacer.y + spacer.height / 2,
    { button: 'right' });
  await expect(page.locator('.menu.ctx')).toBeVisible();
  await page.keyboard.press('Escape');

  // Host UI outside the guest window keeps the browser menu.
  expect(await prevented(page.locator('.brand-name'))).toBe(false);
});

test('taskbar auto-hide reveals on fast sweep, hides after a grace delay', async ({ page }) => {
  test.setTimeout(180_000);
  await openLab(page, 'windows-users-groups');
  const screen = await page.locator('#screen').boundingBox();
  if (!screen) throw new Error('guest screen not found');
  const bottom = screen.y + screen.height;
  const barTop = async () => (await page.locator('#taskbar').boundingBox())!.y;
  const center = { x: screen.x + screen.width / 2, y: screen.y + screen.height / 2 };
  const edge = { x: screen.x + screen.width / 2, y: bottom - 2 };
  const hidden = async () => {
    await page.mouse.move(center.x, center.y, { steps: 1 });
    await page.waitForTimeout(1000);
    expect(await barTop()).toBeGreaterThan(bottom - 6);
  };

  // Start hidden: only the 3px sliver shows.
  await page.mouse.click(center.x, center.y);
  await hidden();

  // A single fast jump into the bottom 10px band (8px up, above the 3px
  // sliver a :hover-only trigger would need) reveals the bar at once.
  await page.mouse.move(edge.x, bottom - 8, { steps: 1 });
  await page.waitForTimeout(500);
  expect(await barTop()).toBeLessThan(bottom - 20);

  // Hovering the bar itself keeps it up.
  await page.mouse.move(edge.x, bottom - 20);
  await page.waitForTimeout(800);
  expect(await barTop()).toBeLessThan(bottom - 20);

  // Moving away hides it again, but only after the short grace delay.
  await page.mouse.move(center.x, center.y, { steps: 1 });
  await page.waitForTimeout(150);
  expect(await barTop()).toBeLessThan(bottom - 20);
  await page.waitForTimeout(900);
  expect(await barTop()).toBeGreaterThan(bottom - 6);

  // Rapid up/down sweeps: each single-step plunge to the bottom edge
  // reveals it again, no dwell and no flicker back to hidden.
  for (let i = 0; i < 3; i++) {
    await page.mouse.move(edge.x, edge.y, { steps: 1 });
    await page.waitForTimeout(400);
    expect(await barTop()).toBeLessThan(bottom - 20);
    await hidden();
  }

  // Fast exit clean through the bottom edge (next sample lands below
  // the guest, on the host bar) still reveals it.
  await page.mouse.move(edge.x, bottom + 18, { steps: 1 });
  await page.waitForTimeout(400);
  expect(await barTop()).toBeLessThan(bottom - 20);

  // Parking stationary in the edge band holds the bar up (regression:
  // it used to reveal, hide ~1s later, and stay hidden until the
  // pointer moved again).
  await hidden();
  await page.mouse.move(edge.x, bottom - 5, { steps: 1 });
  await page.waitForTimeout(500);
  expect(await barTop()).toBeLessThan(bottom - 20);
  await page.waitForTimeout(1500);
  expect(await barTop()).toBeLessThan(bottom - 20);

  // Parking just past the bottom edge holds it too; leaving the band
  // and the bar lets the grace delay hide it again.
  await page.mouse.move(edge.x, bottom + 5, { steps: 1 });
  await page.waitForTimeout(1200);
  expect(await barTop()).toBeLessThan(bottom - 20);
  await hidden();
});
