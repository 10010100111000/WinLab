import { expect, test, type Locator, type Page } from '@playwright/test';

/* Lab 29 (RDP) + Lab 30 (WinRM) full walkthroughs across real
 * machines: WS01 client, SERVER01 target, FILE01 second hop. Every
 * checkpoint is satisfied by the same operations the preset body
 * prescribes (mstsc GUI, PowerShell on the named machine, secpol). */

const PW = 'WinLab2026!';
if (process.env.WINLAB_E2E_URL) test.use({ baseURL: process.env.WINLAB_E2E_URL });
let markerSeq = 0;

async function openLab(page: Page, labId: string) {
  page.setDefaultTimeout(20_000);
  await page.goto('/?lab=' + labId);
  await expect(page.locator('.task-title')).toBeVisible({ timeout: 60_000 });
  await expect(page.locator('.machine-tab').first()).toBeVisible();
  await expect.poll(async () =>
    (await page.locator('#taskbar:visible').count())
    + (await page.locator('input[placeholder="Password"]:visible').count()),
    { timeout: 60_000 }).toBeGreaterThan(0);
  await loginIfNeeded(page);
  await expect(page.locator('#taskbar:visible').first())
    .toBeVisible({ timeout: 60_000 });
}

async function loginIfNeeded(page: Page) {
  const pw = page.getByPlaceholder('Password', { exact: true });
  // The active machine's logon screen, if present, takes the preset
  // administrator password (Password123! on every machine here).
  for (let i = 0; i < 10; i++) {
    const visible = await page
      .locator('input[placeholder="Password"]:visible').count()
      .catch(() => 0);
    if (!visible) return;
    const box = page.locator('input[placeholder="Password"]:visible').first();
    await box.fill('Password123!');
    await box.press('Enter');
    await page.waitForTimeout(2000);
    return;
  }
}

async function switchMachine(page: Page, name: string) {
  await page.locator('.machine-tab', { hasText: name }).first().click();
  await page.waitForTimeout(1500);
  await loginIfNeeded(page);
}

function term(page: Page): Locator {
  return page.locator('.term-page:visible').last();
}

async function openPowerShell(page: Page, key: string): Promise<Locator> {
  const existing = page.locator(`.win[data-e2e="${key}"]`);
  if (await existing.count()) return existing;
  await page.getByRole('button', { name: 'Windows PowerShell' }).click();
  await expect(term(page)).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
  await term(page).evaluate((el, k) => {
    const win = el.closest('.win') as HTMLElement | null;
    if (win) win.dataset.e2e = k;
  }, key);
  return page.locator(`.win[data-e2e="${key}"]`);
}

async function pressEnter(kbd: Locator) {
  await kbd.evaluate(el => {
    (el as HTMLElement).focus();
    el.dispatchEvent(new KeyboardEvent('keydown',
      { key: 'Enter', code: 'Enter', bubbles: true, cancelable: true }));
  });
}

async function typeLine(win: Locator, line: string) {
  const kbd = win.locator('.term-kbd').last();
  await kbd.fill(line);
  await pressEnter(kbd);
}

async function run(win: Locator, line: string): Promise<string> {
  const marker = 'DONE' + (++markerSeq) + 'X';
  await typeLine(win,
    'cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
  await expect(win).toContainText(marker, { timeout: 45_000 });
  return win.innerText();
}

async function runCred(win: Locator, page: Page, line: string, pw: string) {
  const marker = 'DONE' + (++markerSeq) + 'X';
  await typeLine(win,
    line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
  const dlg = page.locator('.dlg-shade:visible')
    .filter({ hasText: 'credential request' }).last();
  await expect(dlg).toBeVisible({ timeout: 30_000 });
  await dlg.locator('input').nth(1).fill(pw);
  await dlg.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(win).toContainText(marker, { timeout: 45_000 });
  return win.innerText();
}

async function elevate(page: Page, from: Locator, key: string): Promise<Locator> {
  const existing = page.locator(`.win[data-e2e="${key}"]`);
  if (await existing.count()) return existing;
  const before = await page.locator('.term-page:visible').count();
  await typeLine(from, 'Start-Process powershell -Verb RunAs');
  const yes = page.getByRole('button', { name: /^(Yes|是)$/ });
  await expect(yes).toBeVisible({ timeout: 30_000 });
  await yes.click();
  await expect.poll(() => page.locator('.term-page:visible').count(),
    { timeout: 30_000 }).toBeGreaterThan(before);
  await expect(term(page)).toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
  await term(page).evaluate((el, k) => {
    const win = el.closest('.win') as HTMLElement | null;
    if (win) win.dataset.e2e = k;
  }, key);
  return page.locator(`.win[data-e2e="${key}"]`);
}

async function checkPass(page: Page, next: string) {
  await page.locator('.primary-btn').click();
  const fb = page.locator('.check-feedback');
  for (let i = 0; i < 30; i++) {
    await page.waitForTimeout(500);
    if (await fb.count()) {
      const text = await fb.innerText();
      if (/还差一点|✗/.test(text) && text.length > 2)
        throw new Error('CHECK FEEDBACK: ' + text);
    }
    if (next === 'complete') {
      if (await page.locator('.complete').count()) return;
      if (await page.getByText(/Task verified|任务已验证|已完成/).count()) return;
    } else if ((await page.locator('.task-title').innerText()).includes(next)) return;
  }
  throw new Error('check did not advance to ' + next
    + '; title=' + await page.locator('.task-title').innerText()
    + '; feedback=' + (await fb.count() ? await fb.innerText() : '(none)'));
}

async function mstscConnect(page: Page, mstsc: Locator, user: string, pw: string) {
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

async function remoteCmd(mstsc: Locator, line: string, expectText: RegExp) {
  const input = mstsc.getByPlaceholder('hostname');
  await input.fill(line);
  await input.press('Enter');
  await expect(mstsc).toContainText(expectText, { timeout: 45_000 });
}

test('Lab 29 RDP walkthrough (WS01 -> SERVER01)', async ({ page }) => {
  test.setTimeout(600_000);
  await openLab(page, 'windows-rdp');
  const ws = await openPowerShell(page, 'ws-ps');

  // T1 connect
  let out = await run(ws, 'hostname; whoami');
  expect(out).toContain('WS01');
  await run(ws, 'mstsc');
  const mstsc = page.locator('.win:visible')
    .filter({ hasText: 'Remote Desktop Connection' }).last();
  await expect(mstsc).toBeVisible({ timeout: 30_000 });
  out = await mstscConnect(page, mstsc, 'SERVER01\\Alice', PW);
  expect(out).toContain('Connected:');
  await remoteCmd(mstsc, 'hostname', /SERVER01/);
  await remoteCmd(mstsc, 'whoami', /server01\\alice/i);
  await remoteCmd(mstsc, 'whoami /user', /S-1-5-21/);
  await checkPass(page, 'Task 2');

  // T2 service/listener
  await switchMachine(page, 'SERVER01');
  const srv = await openPowerShell(page, 'srv-ps');
  out = await run(srv, 'Get-Service -Name TermService');
  expect(out).toContain('Running');
  out = await run(srv,
    "Get-CimInstance Win32_Service -Filter \"Name='TermService'\" | Select-Object Name,State,StartMode,ProcessId,StartName");
  expect(out).toContain('TermService');
  out = await run(srv,
    'Get-NetTCPConnection -State Listen -LocalPort 3389 | Select-Object LocalAddress,LocalPort,State,OwningProcess');
  expect(out).toContain('3389');
  await switchMachine(page, 'WS01');
  out = await run(ws, 'Test-NetConnection SERVER01 -Port 3389');
  expect(out).toMatch(/TcpTestSucceeded\s*:\s*True/);
  await checkPass(page, 'Task 3');

  // T3 NLA: query, wrong password, correct reconnect
  await switchMachine(page, 'SERVER01');
  out = await run(srv,
    "Get-CimInstance -Namespace root/cimv2/TerminalServices -ClassName Win32_TSGeneralSetting -Filter \"TerminalName='RDP-tcp'\" | Select-Object TerminalName,UserAuthenticationRequired,SecurityLayer");
  expect(out).toContain('RDP-tcp');
  await switchMachine(page, 'WS01');
  out = await mstscConnect(page, mstsc, 'SERVER01\\Alice', 'WrongPass1!');
  expect(out).toContain('Connection failed');
  out = await mstscConnect(page, mstsc, 'SERVER01\\Alice', PW);
  expect(out).toMatch(/Connected:|Reconnected/);
  await checkPass(page, 'Task 4');

  // T4 group/rights
  out = await mstscConnect(page, mstsc, 'SERVER01\\Bob', PW);
  expect(out).toContain('Connection failed');
  await switchMachine(page, 'SERVER01');
  out = await run(srv, "Get-LocalGroup -SID 'S-1-5-32-555'; Get-LocalGroupMember -SID 'S-1-5-32-555'");
  expect(out).toMatch(/alice/i);
  const srvElev = await elevate(page, srv, 'srv-elev');
  out = await run(srvElev, "Add-LocalGroupMember -SID 'S-1-5-32-555' -Member 'SERVER01\\Bob'; Get-LocalGroupMember -SID 'S-1-5-32-555'");
  expect(out).toMatch(/bob/i);
  await switchMachine(page, 'WS01');
  out = await mstscConnect(page, mstsc, 'SERVER01\\Bob', PW);
  expect(out).toMatch(/Connected:|Reconnected/);
  await remoteCmd(mstsc, 'whoami /groups', /S-1-5-32-555/);
  // deny right via secpol on SERVER01
  await switchMachine(page, 'SERVER01');
  await run(srv, 'secpol.msc');
  const secpol = page.locator('.win:visible')
    .filter({ hasText: /Local Security Policy|Local Group Policy/ }).last();
  await expect(secpol).toBeVisible({ timeout: 30_000 });
  const openDeny = async () => {
    await secpol.locator('.win-title').first().click();
    const label = 'Deny log on through Remote Desktop Services';
    const existing = secpol.getByText(label, { exact: true }).first();
    if (!await existing.isVisible().catch(() => false)) {
      for (const nodeLabel of ['Windows Settings', 'Security Settings',
        'Local Policies', 'User Rights Assignment']) {
        const node = secpol.locator('.tv-row').filter({ hasText: nodeLabel }).first();
        if (await node.isVisible().catch(() => false)) await node.dblclick();
      }
    }
    const row = secpol.getByText(label, { exact: true }).first();
    await expect(row).toBeVisible({ timeout: 30_000 });
    await row.dblclick();
    const dlg = page.locator('.win:visible, .dlg-shade:visible')
      .filter({ hasText: label + ' Properties' }).last();
    await expect(dlg).toBeVisible({ timeout: 30_000 });
    return dlg;
  };
  let dlg = await openDeny();
  await dlg.getByRole('button', { name: /Add User or Group/ }).click();
  const picker = page.locator('.dlg-shade:visible').filter({ hasText: 'Select Users' }).last();
  await expect(picker).toBeVisible({ timeout: 30_000 });
  await picker.locator('.op-box').click();
  await page.keyboard.type('bob');
  await picker.getByRole('button', { name: 'Check Names' }).click();
  await picker.getByRole('button', { name: 'OK' }).click();
  await expect(dlg).toContainText(/bob/i, { timeout: 30_000 });
  await dlg.getByRole('button', { name: 'OK' }).click();
  // log off Bob, retest denied
  await switchMachine(page, 'WS01');
  await mstsc.getByRole('button', { name: 'Log off', exact: true })
    .evaluate(el => (el as HTMLElement).click());
  await page.waitForTimeout(1000);
  out = await mstscConnect(page, mstsc, 'SERVER01\\Bob', PW);
  expect(out).toContain('Connection failed');
  // secedit export while deny in force (elevated on SERVER01)
  await switchMachine(page, 'SERVER01');
  out = await run(srvElev,
    'secedit /export /cfg "$env:TEMP\\winlab-rights.inf" /areas USER_RIGHTS; Select-String -Path "$env:TEMP\\winlab-rights.inf" -Pattern \'^Se(RemoteInteractive|DenyRemoteInteractive)LogonRight\\s*=\'');
  expect(out).toContain('SeDenyRemoteInteractiveLogonRight');
  dlg = await openDeny();
  await dlg.getByText(/bob/i).first().click();
  await dlg.getByRole('button', { name: 'Remove' }).click();
  await dlg.getByRole('button', { name: 'OK' }).click();
  await switchMachine(page, 'WS01');
  out = await mstscConnect(page, mstsc, 'SERVER01\\Bob', PW);
  expect(out).toMatch(/Connected:|Reconnected/);
  await checkPass(page, 'Task 5');

  // T5 token
  out = await mstscConnect(page, mstsc, 'SERVER01\\Alice', PW);
  expect(out).toMatch(/Connected:|Reconnected/);
  await remoteCmd(mstsc, 'whoami /all', /Remote Desktop Users|SeChangeNotifyPrivilege/);
  await remoteCmd(mstsc, 'whoami /logonid', /S-1-5-5-0-\d+/);
  await switchMachine(page, 'SERVER01');
  out = await run(srv, 'query user; query session');
  expect(out).toMatch(/alice/i);
  await switchMachine(page, 'WS01');
  await checkPass(page, 'Task 6');

  // T6 disconnect/reconnect/lock/logoff
  await mstsc.getByRole('button', { name: 'Start Notepad on target' })
    .evaluate(el => (el as HTMLElement).click());
  await expect(mstsc).toContainText(/notepad\.exe started, PID \d+/i, { timeout: 45_000 });
  await mstsc.getByRole('button', { name: 'Disconnect', exact: true })
    .evaluate(el => (el as HTMLElement).click());
  await expect(mstsc).toContainText(/Disconnected/, { timeout: 45_000 });
  await switchMachine(page, 'SERVER01');
  out = await run(srv, 'query user');
  expect(out).toMatch(/alice/i);
  await switchMachine(page, 'WS01');
  out = await mstscConnect(page, mstsc, 'SERVER01\\Alice', PW);
  expect(out).toMatch(/Reconnected|Connected:/);
  await mstsc.getByRole('button', { name: 'Lock session' })
    .evaluate(el => (el as HTMLElement).click());
  await expect(mstsc).toContainText(/Session locked/, { timeout: 45_000 });
  out = await mstscConnect(page, mstsc, 'SERVER01\\Alice', PW);
  expect(out).toMatch(/Reconnected|Connected:/);
  await mstsc.getByRole('button', { name: 'Log off', exact: true })
    .evaluate(el => (el as HTMLElement).click());
  await expect(mstsc).toContainText(/Logged off/, { timeout: 45_000 });
  await checkPass(page, 'Task 7');

  // T7 redirection + policy deny
  out = await mstscConnect(page, mstsc, 'SERVER01\\Alice', PW);
  expect(out).toMatch(/Connected:|Reconnected/);
  await mstsc.getByRole('button', { name: /Copy .*hello\.txt/ })
    .evaluate(el => (el as HTMLElement).click());
  await expect(mstsc).toContainText(/hello\.txt copied/, { timeout: 45_000 });
  await mstsc.getByRole('button', { name: 'Log off', exact: true })
    .evaluate(el => (el as HTMLElement).click());
  await page.waitForTimeout(1000);
  await switchMachine(page, 'SERVER01');
  out = await run(srvElev,
    "New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services' -Force; New-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services' -Name fDisableCdm -PropertyType DWord -Value 1 -Force; Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services' -Name fDisableCdm");
  expect(out).toMatch(/fDisableCdm[\s\S]{0,40}\b1\b/);
  await switchMachine(page, 'WS01');
  out = await mstscConnect(page, mstsc, 'SERVER01\\Alice', PW);
  expect(out).toMatch(/Connected:|Reconnected/);
  await mstsc.getByRole('button', { name: /Copy .*hello\.txt/ })
    .evaluate(el => (el as HTMLElement).click());
  await expect(mstsc).toContainText(/Redirection copy failed/, { timeout: 45_000 });
  await mstsc.getByRole('button', { name: 'Log off', exact: true })
    .evaluate(el => (el as HTMLElement).click());
  await page.waitForTimeout(1000);
  await switchMachine(page, 'SERVER01');
  await run(srvElev,
    "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services' -Name fDisableCdm -Value 0");
  await switchMachine(page, 'WS01');
  await checkPass(page, 'Task 8');

  // T8 logs
  await switchMachine(page, 'SERVER01');
  out = await run(srvElev,
    "Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4624,4625; StartTime=(Get-Date).AddMinutes(-60) } | Select-Object TimeCreated,Id");
  expect(out).toContain('4624');
  out = await run(srv, "Get-WinEvent -ListLog '*TerminalServices*' | Select-Object LogName,IsEnabled,RecordCount");
  expect(out).toContain('TerminalServices');
  await checkPass(page, 'Task 9');

  // T9 firewall fault
  await run(srvElev, 'Disable-NetFirewallRule -Name RemoteDesktop-UserMode-In-TCP');
  await switchMachine(page, 'WS01');
  out = await run(ws, 'Test-NetConnection SERVER01 -Port 3389');
  expect(out).toMatch(/TcpTestSucceeded\s*:\s*False/);
  await switchMachine(page, 'SERVER01');
  await run(srvElev, 'Enable-NetFirewallRule -Name RemoteDesktop-UserMode-In-TCP');
  await switchMachine(page, 'WS01');
  out = await run(ws, 'Test-NetConnection SERVER01 -Port 3389');
  expect(out).toMatch(/TcpTestSucceeded\s*:\s*True/);
  out = await mstscConnect(page, mstsc, 'SERVER01\\Alice', PW);
  expect(out).toMatch(/Connected:|Reconnected/);
  await checkPass(page, 'Task 10');

  // T10 restore: log off Alice and Bob, remove Bob from group
  await mstsc.getByRole('button', { name: 'Log off', exact: true })
    .evaluate(el => (el as HTMLElement).click());
  await expect(mstsc).toContainText(/Logged off/, { timeout: 45_000 });
  out = await mstscConnect(page, mstsc, 'SERVER01\\Bob', PW);
  if (/Connected:|Reconnected/.test(out)) {
    await mstsc.getByRole('button', { name: 'Log off', exact: true })
      .evaluate(el => (el as HTMLElement).click());
    await expect(mstsc).toContainText(/Logged off/, { timeout: 45_000 });
  }
  await switchMachine(page, 'SERVER01');
  out = await run(srvElev,
    "Remove-LocalGroupMember -SID 'S-1-5-32-555' -Member 'SERVER01\\Bob'; Get-LocalGroupMember -SID 'S-1-5-32-555'");
  expect(out).toMatch(/alice/i);
  expect(out).not.toMatch(/bob/i);
  await checkPass(page, 'complete');
});

test('Lab 30 WinRM walkthrough (WS01 -> SERVER01 -> FILE01)', async ({ page }) => {
  test.setTimeout(600_000);
  await openLab(page, 'windows-winrm');
  const ws = await openPowerShell(page, 'ws-ps');

  // T1 where
  let out = await run(ws, 'hostname; whoami; $PID');
  expect(out).toContain('WS01');
  await runCred(ws, page, "$cred = Get-Credential 'SERVER01\\Alice'", PW);
  out = await run(ws,
    'Invoke-Command -ComputerName SERVER01 -UseSSL -Credential $cred -ScriptBlock { hostname; whoami; $PID; $env:COMPUTERNAME }');
  expect(out).toContain('SERVER01');
  expect(out).toMatch(/server01\\alice/i);
  await checkPass(page, 'Task 2');

  // T2 service/listener
  await switchMachine(page, 'SERVER01');
  const srv = await openPowerShell(page, 'srv-ps');
  out = await run(srv, 'Get-Service WinRM');
  expect(out).toContain('Running');
  out = await run(srv, 'winrm enumerate winrm/config/listener');
  expect(out).toContain('5986');
  expect(out).toContain('SERVER01');
  out = await run(srv, 'Get-NetTCPConnection -State Listen -LocalPort 5985,5986');
  expect(out).toContain('5986');
  await switchMachine(page, 'WS01');
  out = await run(ws, 'Test-NetConnection SERVER01 -Port 5986');
  expect(out).toMatch(/TcpTestSucceeded\s*:\s*True/);
  await checkPass(page, 'Task 3');

  // T3 WS-Man layers + listener fault
  out = await run(ws, 'Test-WSMan -ComputerName SERVER01 -UseSSL');
  expect(out).toMatch(/ProductVendor|ProtocolVersion|SERVER01/);
  out = await run(ws,
    'Test-WSMan -ComputerName SERVER01 -UseSSL -Authentication Negotiate -Credential $cred');
  expect(out).toMatch(/ProductVendor|ProtocolVersion|SERVER01/);
  await switchMachine(page, 'SERVER01');
  out = await run(srv,
    "Get-NetFirewallRule -Enabled True -Direction Inbound | Where-Object DisplayName -Match 'Remote Management'");
  expect(out).toMatch(/Remote Management/);
  const srvElev = await elevate(page, srv, 'srv-elev');
  out = await run(srvElev,
    'winrm set winrm/config/listener?Address=*+Transport=HTTPS \'@{Enabled="false"}\'');
  expect(out).toMatch(/Enabled\s*=\s*false/);
  await switchMachine(page, 'WS01');
  out = await run(ws, 'Test-WSMan -ComputerName SERVER01 -UseSSL');
  expect(out).toMatch(/failed|error|refused|timed out|Cannot/i);
  await switchMachine(page, 'SERVER01');
  await run(srvElev,
    'winrm set winrm/config/listener?Address=*+Transport=HTTPS \'@{Enabled="true"}\'');
  await switchMachine(page, 'WS01');
  out = await run(ws, 'Test-WSMan -ComputerName SERVER01 -UseSSL');
  expect(out).toMatch(/ProductVendor|ProtocolVersion|SERVER01/);
  await checkPass(page, 'Task 4');

  // T4 cert/trustedhosts
  out = await run(ws, 'Get-Item WSMan:\\localhost\\Client\\TrustedHosts');
  out = await run(ws, 'Get-Item WSMan:\\localhost\\Client\\Auth\\*');
  expect(out).toMatch(/Negotiate/);
  await switchMachine(page, 'SERVER01');
  out = await run(srv, 'winrm get winrm/config/service');
  expect(out).toContain('Negotiate');
  await switchMachine(page, 'WS01');
  out = await run(ws,
    'Invoke-Command -ComputerName 192.168.50.10 -UseSSL -Credential $cred -ScriptBlock { whoami }');
  expect(out).toMatch(/certificate/i);
  await checkPass(page, 'Task 5');

  // T5 endpoint
  await switchMachine(page, 'SERVER01');
  out = await run(srv,
    'Get-PSSessionConfiguration | Select-Object Name,Permission,RunAsUser');
  expect(out).toContain('WinLab.ReadOnly');
  out = await run(srv, "Get-LocalGroupMember -SID 'S-1-5-32-580'");
  expect(out).toMatch(/alice/i);
  await switchMachine(page, 'WS01');
  out = await run(ws,
    'Invoke-Command -ComputerName SERVER01 -UseSSL -Credential $cred -ConfigurationName WinLab.ReadOnly -ScriptBlock { whoami }');
  expect(out).toMatch(/server01\\alice/i);
  await runCred(ws, page, "$bobCred = Get-Credential 'SERVER01\\Bob'", PW);
  out = await run(ws,
    'Invoke-Command -ComputerName SERVER01 -UseSSL -Credential $bobCred -ConfigurationName WinLab.ReadOnly -ScriptBlock { whoami }');
  expect(out).toMatch(/denied|not authorized|Access/i);
  await checkPass(page, 'Task 6');

  // T6 sessions
  out = await run(ws,
    "Invoke-Command -ComputerName SERVER01 -UseSSL -Credential $cred -ScriptBlock { $lesson = 'first'; $lesson }");
  expect(out).toContain('first');
  out = await run(ws,
    'Invoke-Command -ComputerName SERVER01 -UseSSL -Credential $cred -ScriptBlock { Get-Variable lesson -ErrorAction SilentlyContinue }');
  out = await run(ws,
    '$s = New-PSSession -ComputerName SERVER01 -UseSSL -Credential $cred; Get-PSSession');
  expect(out).toMatch(/Opened|SERVER01/);
  await run(ws, "Invoke-Command -Session $s -ScriptBlock { $global:lesson = 'persistent' }");
  out = await run(ws, 'Invoke-Command -Session $s -ScriptBlock { $global:lesson }');
  expect(out).toContain('persistent');
  await typeLine(ws, 'Enter-PSSession -Session $s');
  await expect(ws).toContainText('[SERVER01]', { timeout: 45_000 });
  out = await run(ws, 'hostname');
  expect(out).toContain('SERVER01');
  await typeLine(ws, 'Exit-PSSession');
  await page.waitForTimeout(2000);
  out = await run(ws, 'Get-PSSession');
  expect(out).toMatch(/Opened/);
  await run(ws, 'Remove-PSSession $s');
  out = await run(ws, 'Invoke-Command -Session $s -ScriptBlock { hostname }');
  expect(out).toMatch(/closed|broken|not.*open|Cannot|error/i);
  await run(ws, '$s = New-PSSession -ComputerName SERVER01 -UseSSL -Credential $cred');
  await checkPass(page, 'Task 7');

  // T7 objects
  out = await run(ws,
    '$local = Get-Process -Id $PID; $remote = Invoke-Command -Session $s -ScriptBlock { Get-Process -Id $PID }; $local.PSObject.TypeNames; $remote.PSObject.TypeNames; $remote | Select-Object Id,ProcessName,PSComputerName,RunspaceId');
  expect(out).toMatch(/Deserialized/);
  out = await run(ws, "$label = 'WinLab'; Invoke-Command -Session $s -ScriptBlock { $using:label }");
  expect(out).toContain('WinLab');
  out = await run(ws,
    'Invoke-Command -Session $s -ScriptBlock { param($name) $name } -ArgumentList $label');
  expect(out).toContain('WinLab');
  await checkPass(page, 'Task 8');

  // T8 second hop
  out = await run(ws, 'Test-NetConnection FILE01 -Port 445');
  expect(out).toMatch(/TcpTestSucceeded\s*:\s*True/);
  out = await run(ws,
    "Invoke-Command -Session $s -ScriptBlock { Get-ChildItem '\\\\FILE01\\Public' -ErrorAction Stop }");
  expect(out).toMatch(/denied|credential|Access/i);
  await runCred(ws, page, "$fileCred = Get-Credential 'FILE01\\shareuser'", PW);
  out = await run(ws, "Get-ChildItem '\\\\FILE01\\Public' -Credential $fileCred");
  expect(out).toContain('hello.txt');
  await checkPass(page, 'Task 9');

  // T9 logs
  await switchMachine(page, 'SERVER01');
  out = await run(srv,
    "Get-WinEvent -ListLog '*WinRM*','*PowerShell*' | Select-Object LogName,IsEnabled,RecordCount");
  expect(out).toContain('WinRM');
  out = await run(srv,
    "Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-WinRM/Operational'; StartTime=(Get-Date).AddMinutes(-60) } -MaxEvents 30 | Select-Object TimeCreated,Id");
  out = await run(srv,
    "Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4624,4625; StartTime=(Get-Date).AddMinutes(-60) } -MaxEvents 50 | Select-Object TimeCreated,Id");
  expect(out).toContain('4624');
  await checkPass(page, 'Task 10');

  // T10 firewall fault + restore
  await run(srvElev, 'Disable-NetFirewallRule -Name WINRM-HTTPS-In-TCP');
  await switchMachine(page, 'WS01');
  out = await run(ws, 'Test-NetConnection SERVER01 -Port 5986');
  expect(out).toMatch(/TcpTestSucceeded\s*:\s*False/);
  await switchMachine(page, 'SERVER01');
  await run(srvElev, 'Enable-NetFirewallRule -Name WINRM-HTTPS-In-TCP');
  await switchMachine(page, 'WS01');
  out = await run(ws, 'Test-NetConnection SERVER01 -Port 5986');
  expect(out).toMatch(/TcpTestSucceeded\s*:\s*True/);
  await run(ws, 'Remove-PSSession $s');
  await checkPass(page, 'complete');
});
