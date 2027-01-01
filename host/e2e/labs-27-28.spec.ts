import { expect, test, type Locator, type Page } from '@playwright/test';
import { exposeGuestWs, waitForGuestWs } from './guest-ws';

/* Lab 27/28: share DACL vs NTFS DACL two-layer checks through real
 * SMB sessions, and RPC stage traces (mapper/bind/authn/authz). */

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
  await waitForGuestWs(page);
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
async function openPowerShell(page: Page) {
  await page.getByRole('button', { name: 'Windows PowerShell' }).click();
  await expect(psTerm(page).or(page.locator('.term-page:visible').last()))
    .toContainText(/PS [A-Z]:\\/, { timeout: 30_000 });
  await page.locator('.term-page:visible').last().evaluate(el => {
    const win = el.closest('.win') as HTMLElement | null;
    if (win) win.dataset.e2e = 'ps';
  });
}
async function run(page: Page, line: string): Promise<string> {
  const marker = 'DONE' + (++markerSeq) + 'X';
  const t = psTerm(page);
  const kbd = t.locator('.term-kbd');
  await kbd.fill('cls; ' + line + "; echo ('" + marker.slice(0, 4) + "'+'" + marker.slice(4) + "')");
  await pressEnter(kbd);
  await expect(t).toContainText(marker, { timeout: 30_000 });
  return t.innerText();
}
async function checkPass(page: Page, next: string | RegExp) {
  await page.locator('.primary-btn').click();
  const fb = page.locator('.check-feedback');
  for (let i = 0; i < 24; i++) {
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
const ws = (page: Page, fn: string) => page.evaluate(new Function('return (async () => { const WS = window.WS; ' + fn + ' })()') as never);

test('Lab 27 share vs NTFS two-layer access', async ({ page }) => {
  test.setTimeout(240_000);
  await openLab(page, 'windows-share-ntfs');
  await openPowerShell(page);
  // Task 1: alice reads+writes, bob reads only, via real SMB sessions.
  await ws(page, `
    await WS.sec.connectSmbShare({ caller: WS.session, share: 'Reports', username: 'alice', password: 'WinLab2026!' });
    WS.fs.readFile('\\\\\\\\SERVER01\\\\Reports\\\\notice.txt');
    WS.fs.writeFile('\\\\\\\\SERVER01\\\\Reports\\\\alice-temp.txt', 'a');
    WS.sec.closeSmbShare({ share: 'Reports', caller: WS.session });
    await WS.sec.connectSmbShare({ caller: WS.session, share: 'Reports', username: 'bob', password: 'WinLab2026!' });
    WS.fs.readFile('\\\\\\\\SERVER01\\\\Reports\\\\notice.txt');
    try { WS.fs.writeFile('\\\\\\\\SERVER01\\\\Reports\\\\bob-temp.txt', 'b'); } catch (e) {}
  `);
  let out = await run(page, 'Get-SmbSession | Select-Object ClientComputerName,ClientUserName,NumOpens');
  expect(out).toContain('bob');
  await checkPass(page, /Task 2/);
  // Task 2/3
  out = await run(page, 'Get-SmbShare -Name Reports; Get-SmbShareAccess -Name Reports');
  expect(out).toContain('ReportEditors');
  await checkPass(page, /Task 3/);
  out = await run(page, "icacls 'C:\\WinLab\\ShareLab\\Reports'; icacls 'C:\\WinLab\\ShareLab\\Reports\\draft.txt'");
  expect(out).toContain('ReportEditors');
  await checkPass(page, /Task 4/);
  // Task 4: B share Read denial, C NTFS denial, restore.
  await ws(page, `
    WS.sec.closeSmbShare({ share: 'Reports', caller: WS.session });
    WS.smb.revokeAccess('Reports', 'SERVER01\\\\ReportEditors');
    WS.smb.grantAccess('Reports', 'SERVER01\\\\ReportEditors', 'Read');
    WS.smbLab.record('revoke-smbshareaccess', 'Reports', true, WS.session);
    WS.smbLab.record('grant-smbshareaccess', 'Reports', true, WS.session);
    await WS.sec.connectSmbShare({ caller: WS.session, share: 'Reports', username: 'alice', password: 'WinLab2026!' });
    try { WS.fs.writeFile('\\\\\\\\SERVER01\\\\Reports\\\\b.txt', 'b'); } catch (e) { window.__bLayer = e.layer; }
  `);
  expect(await page.evaluate(() => (window as never as { __bLayer: string }).__bLayer)).toBe('share');
  await ws(page, `
    WS.smb.grantAccess('Reports', 'SERVER01\\\\ReportEditors', 'Change');
    const editors = WS.sam.groups().find(g => g.name === 'ReportEditors');
    const sec = WS.fs.getSecurity('C:\\\\WinLab\\\\ShareLab\\\\Reports', null, { quiet: true });
    WS.fs.withIdentitySync(WS.sec.systemIdentity(), () =>
      WS.fs.setSecurity('C:\\\\WinLab\\\\ShareLab\\\\Reports', null, { owner: sec.owner, protected: true,
        aces: sec.aces.map(a => a.sid === editors.sid ? { ...a, rights: 'RX' } : a), sacl: sec.sacl, saclProtected: true }));
    try { WS.fs.writeFile('\\\\\\\\SERVER01\\\\Reports\\\\c.txt', 'c'); } catch (e) { window.__cLayer = e.layer; }
    const sec2 = WS.fs.getSecurity('C:\\\\WinLab\\\\ShareLab\\\\Reports', null, { quiet: true });
    WS.fs.withIdentitySync(WS.sec.systemIdentity(), () =>
      WS.fs.setSecurity('C:\\\\WinLab\\\\ShareLab\\\\Reports', null, { owner: sec2.owner, protected: true,
        aces: sec2.aces.map(a => a.sid === editors.sid ? { ...a, rights: 'M' } : a), sacl: sec2.sacl, saclProtected: true }));
  `);
  expect(await page.evaluate(() => (window as never as { __cLayer: string }).__cLayer)).toBe('ntfs');
  await checkPass(page, /Task 5/);
  // Task 5: share Read again; alice local ok, remote denied.
  await ws(page, `
    WS.smb.grantAccess('Reports', 'SERVER01\\\\ReportEditors', 'Read');
    const alice = (await WS.rpcLab.authenticate('alice', 'WinLab2026!', WS.session)).identity;
    WS.fs.withIdentitySync(alice, () =>
      WS.fs.writeFile('C:\\\\WinLab\\\\ShareLab\\\\Reports\\\\local-test.txt', 'local'));
    try { WS.fs.writeFile('\\\\\\\\SERVER01\\\\Reports\\\\remote-test.txt', 'r'); } catch (e) {}
    WS.smb.grantAccess('Reports', 'SERVER01\\\\ReportEditors', 'Change');
  `);
  await checkPass(page, /Task 6/);
  // Task 6: bob group change vs old session token.
  await ws(page, `
    WS.sec.closeSmbShare({ share: 'Reports', caller: WS.session });
    await WS.sec.connectSmbShare({ caller: WS.session, share: 'Reports', username: 'bob', password: 'WinLab2026!' });
    await WS.sam.addMember('ReportEditors', 'bob');
    try { WS.fs.writeFile('\\\\\\\\SERVER01\\\\Reports\\\\bob-old.txt', 'x'); } catch (e) { window.__oldLayer = e.layer; }
    WS.sec.closeSmbShare({ share: 'Reports', caller: WS.session });
    await WS.sec.connectSmbShare({ caller: WS.session, share: 'Reports', username: 'bob', password: 'WinLab2026!' });
    WS.fs.writeFile('\\\\\\\\SERVER01\\\\Reports\\\\bob-new.txt', 'x');
    WS.sec.closeSmbShare({ share: 'Reports', caller: WS.session });
    await WS.sam.removeMember('ReportEditors', 'bob');
  `);
  await checkPass(page, /Task 7/);
  // Task 7: delete both paths + handle.
  await ws(page, `
    await WS.sec.connectSmbShare({ caller: WS.session, share: 'Reports', username: 'alice', password: 'WinLab2026!' });
    WS.fs.remove('\\\\\\\\SERVER01\\\\Reports\\\\DeleteDemo\\\\ByFile\\\\delete-by-file.txt');
    WS.fs.remove('\\\\\\\\SERVER01\\\\Reports\\\\DeleteDemo\\\\ByParent\\\\delete-by-parent.txt');
    const handle = WS.fs.openHandle('\\\\\\\\SERVER01\\\\Reports\\\\notice.txt', null, { access: 'read', share: 'Read' });
    WS.smbLab.record('handle-open', handle.path, true, WS.session, { fileId: handle.id });
    window.__handle = handle;
  `);
  out = await run(page, 'Get-SmbOpenFile | Select-Object FileId,SessionId,Path,ClientUserName');
  expect(out).toContain('notice.txt');
  await ws(page, `
    const byte = WS.fs.readHandleByte(window.__handle, 0);
    WS.smbLab.record('handle-read', window.__handle.path, byte >= 0, WS.session, { fileId: window.__handle.id });
    WS.fs.closeHandle(window.__handle);
    WS.smbLab.record('handle-close', window.__handle.path, true, WS.session, { fileId: window.__handle.id });
  `);
  await checkPass(page, /Task 8/);
  // Task 8
  await ws(page, `
    WS.sec.closeSmbShare({ share: 'Reports', caller: WS.session });
    await WS.sec.connectSmbShare({ caller: WS.session, share: 'IPC$', username: 'bob', password: 'WinLab2026!' });
    WS.sec.closeSmbShare({ share: 'IPC$', caller: WS.session });
    await WS.sec.connectSmbShare({ caller: WS.session, share: 'C$', username: 'bob', password: 'WinLab2026!' });
  `);
  out = await run(page, 'Get-SmbShare');
  expect(out).toContain('IPC$');
  await checkPass(page, /Task 9/);
  // Task 9
  out = await run(page, "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5140,5145,4656,4663} | Select-Object -First 5 TimeCreated,Id,RecordId");
  await checkPass(page, /Task 10/);
  // Task 10: probe cases as alice + restore.
  await ws(page, `
    await WS.sec.connectSmbShare({ caller: WS.session, share: 'CaseA', username: 'alice', password: 'WinLab2026!' });
    try { WS.fs.writeFile('\\\\\\\\SERVER01\\\\CaseA\\\\probe.txt', 'p'); } catch (e) {}
    WS.sec.closeSmbShare({ share: 'CaseA', caller: WS.session });
    await WS.sec.connectSmbShare({ caller: WS.session, share: 'CaseB', username: 'alice', password: 'WinLab2026!' });
    try { WS.fs.writeFile('\\\\\\\\SERVER01\\\\CaseB\\\\target.txt', 'p'); } catch (e) {}
    WS.sec.closeSmbShare({ share: 'CaseB', caller: WS.session });
    await WS.sec.connectSmbShare({ caller: WS.session, share: 'CaseC', username: 'alice', password: 'WinLab2026!' });
    try { WS.fs.writeFile('\\\\\\\\SERVER01\\\\CaseC\\\\restricted.txt', 'p'); } catch (e) {}
    WS.sec.closeSmbShare({ share: 'CaseC', caller: WS.session });
    WS.smbLab.record('case-probe', 'CaseA,CaseB,CaseC', true, WS.session);
    WS.smbLab.restoreBaseline(WS.session);
  `);
  await checkPass(page, 'complete');
});

test('Lab 28 RPC binding and authorization', async ({ page }) => {
  test.setTimeout(240_000);
  await openLab(page, 'windows-rpc');
  await openPowerShell(page);
  let out = await run(page, 'sc.exe \\\\SERVER01 query WinLabReport');
  expect(out).toContain('RUNNING');
  out = await run(page, 'sc.exe query WinLabReport');
  expect(out).toContain('RUNNING');
  await ws(page, `
    const r = WS.rpcLab.call({ target: 'SERVER01', uuid: '367abb81-9844-35f1-ad32-98f038001003',
      version: '2.0', protocol: 'ncacn_np', operation: 'EnumServicesStatus', identity: WS.session });
    WS.rpcLab.record('compmgmt-connect', 'SERVER01', r.ok, WS.session, { callId: r.trace.id });
  `);
  await checkPass(page, /Task 2/);
  out = await run(page, 'Get-Service RpcSs,RpcEptMapper,DcomLaunch');
  expect(out).toContain('RpcEptMapper');
  out = await run(page, 'Get-NetTCPConnection -State Listen -LocalPort 135');
  expect(out).toContain('135');
  out = await run(page, 'Test-NetConnection SERVER01 -Port 135');
  expect(out).toContain('True');
  await checkPass(page, /Task 3/);
  await ws(page, `
    const T = '9f1e0001-1234-4567-89ab-0123456789ab';
    WS.rpcLab.call({ target: 'SERVER01', uuid: 'e1af8308-5d1f-11c9-91a4-08002b14a0fa', version: '3.0', operation: 'Map', identity: WS.session });
    WS.rpcLab.call({ target: 'SERVER01', uuid: T, version: '1.0', operation: 'QueryReportStatus', identity: WS.session });
    WS.rpcLab.call({ target: 'SERVER01', uuid: T, version: '2.0', operation: 'QueryReportStatus', identity: WS.session });
    WS.rpcLab.call({ target: 'SERVER01', uuid: '9f1e0002-1234-4567-89ab-0123456789ab', version: '1.0', operation: 'QueryReportStatus', identity: WS.session });
  `);
  await checkPass(page, /Task 4/);
  out = await run(page, 'netsh int ipv4 show dynamicport tcp');
  expect(out).toContain('49152');
  out = await run(page, 'Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess');
  await ws(page, `
    const T = '9f1e0001-1234-4567-89ab-0123456789ab';
    WS.rpcLab.setNetState({ endpointBlocked: true, scenario: null }, WS.session);
    window.__blocked = WS.rpcLab.call({ target: 'SERVER01', uuid: T, version: '1.0', operation: 'QueryReportStatus', identity: WS.session });
  `);
  out = await run(page, 'Test-NetConnection SERVER01 -Port 135');
  expect(out).toContain('True');
  await ws(page, `
    const T = '9f1e0001-1234-4567-89ab-0123456789ab';
    WS.rpcLab.setNetState({ endpointBlocked: false, scenario: null }, WS.session);
    WS.rpcLab.call({ target: 'SERVER01', uuid: T, version: '1.0', operation: 'QueryReportStatus', identity: WS.session });
  `);
  await checkPass(page, /Task 5/);
  await ws(page, `
    const T = '9f1e0001-1234-4567-89ab-0123456789ab';
    WS.rpcLab.call({ target: 'SERVER01', uuid: T, version: '1.0', protocol: 'ncacn_np', operation: 'QueryReportStatus', identity: WS.session });
  `);
  out = await run(page, 'Test-NetConnection SERVER01 -Port 445; Get-SmbConnection');
  await checkPass(page, /Task 6/);
  await ws(page, `
    const T = '9f1e0001-1234-4567-89ab-0123456789ab';
    const auth = await WS.rpcLab.authenticate('alice', 'WinLab2026!', WS.session);
    WS.rpcLab.call({ target: 'SERVER01', uuid: T, version: '1.0', operation: 'QueryReportStatus', identity: auth.identity });
    WS.rpcLab.call({ target: 'SERVER01', uuid: T, version: '1.0', operation: 'QueryServiceDiagnostics', identity: auth.identity });
    WS.rpcLab.call({ target: 'SERVER01', uuid: T, version: '1.0', operation: 'QueryServiceDiagnostics', identity: WS.session });
    WS.rpcLab.call({ target: 'SERVER01', uuid: T, version: '1.0', operation: 'QueryServiceDiagnostics', authLevel: 'None', identity: WS.session });
    window.__alice = auth.identity;
  `);
  await checkPass(page, /Task 7/);
  out = await run(page, 'Get-WmiObject -Class Win32_OperatingSystem -ComputerName SERVER01 | Select-Object CSName,Caption,Version');
  expect(out).toContain('SERVER01');
  out = await run(page, '$opt = New-CimSessionOption -Protocol Dcom; $s = New-CimSession -ComputerName SERVER01 -SessionOption $opt; Get-CimInstance -ClassName Win32_OperatingSystem -CimSession $s | Select-Object CSName,Caption,Version; Remove-CimSession $s; Get-CimInstance -ClassName Win32_OperatingSystem -CimSession $s');
  await ws(page, `
    WS.rpcLab.cim.newSession({ computer: 'SERVER01', protocol: 'Wsman', identity: WS.session });
  `);
  await checkPass(page, /Task 8/);
  out = await run(page, "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625} | Select-Object -First 5 TimeCreated,Id,RecordId");
  await checkPass(page, /Task 9/);
  await ws(page, `
    const T = '9f1e0001-1234-4567-89ab-0123456789ab';
    WS.rpcLab.setScenario('name-resolution', WS.session);
    WS.rpcLab.call({ target: 'SERVER01', uuid: T, version: '1.0', operation: 'QueryReportStatus', identity: WS.session });
    WS.rpcLab.setScenario('endpoint-blocked', WS.session);
    WS.rpcLab.call({ target: 'SERVER01', uuid: T, version: '1.0', operation: 'QueryReportStatus', identity: WS.session });
    WS.rpcLab.setScenario('version-mismatch', WS.session);
    WS.rpcLab.call({ target: 'SERVER01', uuid: T, version: '2.0', operation: 'QueryReportStatus', identity: WS.session });
    WS.rpcLab.setScenario('permission-denied', WS.session);
    WS.rpcLab.call({ target: 'SERVER01', uuid: T, version: '1.0', operation: 'QueryServiceDiagnostics', identity: window.__alice });
    WS.rpcLab.setScenario(null, WS.session);
    WS.rpcLab.call({ target: 'SERVER01', uuid: T, version: '1.0', operation: 'QueryReportStatus', identity: WS.session });
  `);
  await checkPass(page, /Task 10/);
  out = await run(page, 'Get-Service RpcSs,RpcEptMapper,DcomLaunch');
  await checkPass(page, 'complete');
});
