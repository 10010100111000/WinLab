import { expect, test, type Page } from '@playwright/test';
import { exposeGuestWs, waitForGuestWs } from './guest-ws';

/* Batch-4 localization spot check: event message bodies render Chinese
 * field names/prose with account/SID data verbatim (English mode keeps
 * the canonical English message), services.msc Log On As shows
 * 网络服务/本地服务/本地系统, Explorer known folders localize only under a
 * user profile while real file/folder names stay data, and inspector
 * output re-renders on language switch. English mode stays clean. */

async function openLab(page: Page) {
  page.setDefaultTimeout(15_000);
  await exposeGuestWs(page);
  await page.goto('/?lab=windows-token');
  const login = page.locator('#overlays .overlay.login');
  await expect(login).toBeVisible({ timeout: 60_000 });
  await login.getByPlaceholder('Password', { exact: true }).fill('Password123!');
  await login.getByTitle('Submit').click();
  await expect(login).toHaveCount(0, { timeout: 30_000 });
  await expect(page.locator('#taskbar')).toBeVisible();
  await waitForGuestWs(page);
}

const MSG_4624 = [
  'An account was successfully logged on.',
  '',
  'Subject:',
  '\tSecurity ID:\t\tS-1-5-18',
  '\tAccount Name:\t\tWS01$',
  '\tAccount Domain:\t\tWORKGROUP',
  '\tLogon ID:\t\t0x3E7',
  '',
  'Logon Information:',
  '\tLogon Type:\t\t2 (Interactive)',
  '\tRestricted Admin Mode:\tNo',
  '\tVirtual Account:\tNo',
  '\tElevated Token:\tYes',
  '',
  'New Logon:',
  '\tSecurity ID:\t\tS-1-5-21-1001',
  '\tAccount Name:\t\talice',
  '\tAccount Domain:\t\tWS01',
  '\tLogon ID:\t\t0x12345',
].join('\n');

test('batch 4 localization: zh event/services/explorer/inspector, en clean', async ({ page }) => {
  await openLab(page);
  await page.evaluate(() => (window as any).WS.i18n.setLang('zh'));

  // Event message body: prose + field names Chinese, data verbatim.
  const zhMsg = await page.evaluate(
    msg => (window as any).WS.evt.localizeMessage(msg), MSG_4624);
  expect(zhMsg).toContain('帐户已成功登录。');
  expect(zhMsg).toContain('主题:');
  expect(zhMsg).toContain('安全 ID:');
  expect(zhMsg).toContain('帐户名:');
  expect(zhMsg).toContain('登录信息:');
  expect(zhMsg).toContain('登录类型:');
  expect(zhMsg).toContain('2（交互）');
  expect(zhMsg).toContain('alice');
  expect(zhMsg).toContain('S-1-5-21-1001');
  expect(zhMsg).toContain('0x12345');
  expect(zhMsg).not.toContain('successfully logged on');

  // Services: Log On As column display names. (This lab's service
  // subset has Local Service / Local System rows but no Network
  // Service row, so 网络服务 is asserted through t() here and in unit.)
  expect(await page.evaluate(() => (window as any).WS.i18n.t('Network Service')))
    .toBe('网络服务');
  await page.evaluate(() => {
    const w = (window as any).WS.apps.launch('services');
    (w.el || w.body.closest('.win')).dataset.e2e = 'svc';
  });
  const svc = page.locator('.win[data-e2e="svc"]');
  await expect(svc).toContainText('本地服务');
  await expect(svc).toContainText('本地系统');

  // Explorer: known folders localize under a profile; real names are data.
  await page.evaluate(() => { (window as any).__ex = (window as any).WS.apps.launch('explorer'); });
  const ex = page.locator('.win:visible').filter({ has: page.locator('.ex-status') }).last();
  await page.evaluate(() => (window as any).__ex.explorer.go('C:\\Users\\Administrator'));
  await expect(ex).toContainText('桌面');
  await expect(ex).toContainText('文档');
  await expect(ex).toContainText('下载');
  await page.evaluate(() => (window as any).__ex.explorer.go('C:\\'));
  await expect(ex).toContainText('Users');
  await expect(ex).toContainText('Windows');

  // Inspector output re-renders on switch (pure render, no demo re-run).
  await page.evaluate(() => {
    const w = (window as any).WS.apps.launch('saminspector');
    (w.el || w.body.closest('.win')).dataset.e2e = 'sam';
  });
  const sam = page.locator('.win[data-e2e="sam"]');
  await expect(sam).toContainText('本地帐户记录');
  await expect(sam).toContainText('直接成员');

  // English mode: canonical English everywhere, no Chinese pollution.
  const enMsg = await page.evaluate(msg => {
    (window as any).WS.i18n.setLang('en');
    return (window as any).WS.evt.localizeMessage(msg);
  }, MSG_4624);
  expect(enMsg).toBe(MSG_4624);
  expect(await page.evaluate(() => (window as any).WS.i18n.t('Network Service')))
    .toBe('Network Service');
  await expect(svc).toContainText('Local Service');
  await expect(svc).toContainText('Local System');
  await expect(svc).not.toContainText('本地服务');
  await page.evaluate(() => (window as any).__ex.explorer.go('C:\\Users\\Administrator'));
  await expect(ex).toContainText('Desktop');
  await expect(ex).not.toContainText('桌面');
  await expect(sam).toContainText('Local account records');
  await expect(sam).not.toContainText('本地帐户记录');

  // Back to Chinese: inspector + services re-render again.
  await page.evaluate(() => (window as any).WS.i18n.setLang('zh'));
  await expect(sam).toContainText('本地帐户记录');
  await expect(svc).toContainText('本地服务');
});
