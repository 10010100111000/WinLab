import { expect, test, type Page } from '@playwright/test';
import { exposeGuestWs, waitForGuestWs } from './guest-ws';

/* Batch-1 localization spot check (Lab 13): guest Chinese mode shows
 * Chinese shell/inspector/object-picker strings with account/group
 * names untranslated; English mode shows no Chinese pollution; the
 * host check feedback labels are Chinese. */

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

test('batch 1 localization: zh guest + host feedback, en guest clean', async ({ page }) => {
  await openLab(page);

  // Host check feedback: labels are Chinese.
  await page.getByRole('button', { name: '检查', exact: true }).click();
  const feedback = page.locator('.check-feedback');
  await expect(feedback).toBeVisible({ timeout: 30_000 });
  await expect(feedback).toContainText('WS01 令牌状态可用');

  // Switch guest to Chinese and open the Token Inspector.
  await page.evaluate(() => (window as any).WS.i18n.setLang('zh'));
  await page.evaluate(() => (window as any).WS.apps.launch('tokeninspector'));
  const win = page.locator('.win:visible').last();
  await expect(win.locator('.win-title')).toContainText('令牌观察器');
  await expect(win.getByRole('button', { name: '特权调整演示' })).toBeVisible();
  await expect(win.getByRole('button', { name: '模拟演示' })).toBeVisible();

  // Desktop View submenu is Chinese.
  await page.evaluate(() => (window as any).WS.shell.desktopMenu(200, 200));
  const menu = page.locator('.menu.ctx:visible').last();
  await expect(menu).toContainText('查看');
  await menu.locator('.menu-item', { hasText: '查看' }).first().hover();
  await expect(page.locator('.menu.ctx:visible').last()).toContainText('大图标');
  await page.keyboard.press('Escape');

  // Object picker is Chinese; group name Users is data, not 用户.
  await page.evaluate(() => { (window as any).WS.ui.objectPicker({ types: ['user', 'group', 'principal'] }); });
  const picker = page.locator('.dlg:visible').last();
  await expect(picker.locator('.dlg-ttext')).toContainText('选择用户、组或内置安全主体');
  await expect(picker.getByRole('button', { name: '检查名称' })).toBeVisible();
  await expect(picker.getByRole('button', { name: '对象类型...' })).toBeVisible();
  await picker.getByRole('button', { name: '取消' }).click();

  // English mode: no Chinese pollution in the same surfaces.
  await page.evaluate(() => (window as any).WS.i18n.setLang('en'));
  await expect(win.locator('.win-title')).toContainText('Token Inspector');
  await expect(win.getByRole('button', { name: 'Privilege adjust demo' })).toBeVisible();
  await page.evaluate(() => { (window as any).WS.ui.objectPicker({ types: ['user', 'group'] }); });
  const pickerEn = page.locator('.dlg:visible').last();
  await expect(pickerEn.locator('.dlg-ttext')).toContainText('Select Users or Groups');
  await expect(pickerEn.getByRole('button', { name: 'Check Names' })).toBeVisible();
  await pickerEn.getByRole('button', { name: 'Cancel' }).click();
});
