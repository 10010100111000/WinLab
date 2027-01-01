import { expect, test, type Page } from '@playwright/test';
import { exposeGuestWs, waitForGuestWs } from './guest-ws';

/* Batch-2 localization spot check: guest Chinese mode shows Chinese
 * Task Manager / Explorer / secpol policy subset / Notepad strings with
 * account/group names untranslated; English mode shows no Chinese
 * pollution in the same surfaces. */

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

test('batch 2 localization: zh guest surfaces, en guest clean', async ({ page }) => {
  await openLab(page);
  await page.evaluate(() => (window as any).WS.i18n.setLang('zh'));

  // Task Manager: navigation, command bar, group headers, search box.
  await page.evaluate(() => (window as any).WS.apps.launch('taskmgr'));
  const tm = page.locator('.win:visible').filter({ has: page.locator('.tm-nav') }).last();
  await expect(tm.locator('.win-title')).toContainText('任务管理器');
  await expect(tm.locator('.tm-nav')).toContainText('进程');
  await expect(tm.locator('.tm-nav')).toContainText('应用历史记录');
  await expect(tm.locator('.tm-nav')).toContainText('启动应用');
  await expect(tm.getByRole('button', { name: '运行新任务' })).toBeVisible();
  await expect(tm.getByRole('button', { name: '结束任务' })).toBeVisible();
  await expect(tm.locator('.tm-search')).toHaveAttribute('placeholder', '输入名称、发布者或 PID 进行搜索');
  await expect(tm.locator('.tm-group').first()).toContainText(/应用 \(\d+\)|后台进程 \(\d+\)|Windows 进程 \(\d+\)/);

  // Details columns + right-click menu, Performance, Settings.
  await page.evaluate(() => {
    const w = (window as any).WS.apps.launch('taskmgr');
    w.taskmgr.prefs().speed = 'Paused';
    w.taskmgr.go('details');
  });
  await expect(tm).toContainText('命令行');
  await expect(tm).toContainText('映像路径名称');
  await expect(tm).toContainText('会话 ID');
  await tm.locator('.lv-row').first().click({ button: 'right' });
  const menu = page.locator('.menu.ctx:visible').last();
  await expect(menu).toContainText('结束任务');
  await expect(menu).toContainText('设置优先级');
  await expect(menu).toContainText('转到服务');
  await page.keyboard.press('Escape');
  await page.evaluate(() => (window as any).WS.apps.launch('taskmgr').taskmgr.go('performance'));
  await expect(tm).toContainText('正常运行时间');
  await expect(tm).toContainText('基准速度');
  await page.evaluate(() => (window as any).WS.apps.launch('taskmgr').taskmgr.go('settings'));
  await expect(tm).toContainText('默认启动页');
  await expect(tm).toContainText('始终位于顶部');

  // Explorer: This PC groups, drive label, status bar, Recycle Bin columns.
  await page.evaluate(() => { (window as any).__ex = (window as any).WS.apps.launch('explorer'); });
  const ex = page.locator('.win:visible').filter({ has: page.locator('.ex-status') }).last();
  await expect(ex.locator('.ex-group').first()).toContainText('设备和驱动器');
  await expect(ex).toContainText('本地磁盘 (C:)');
  await expect(ex.locator('.ex-status')).toContainText('个项目');
  await page.evaluate(() => (window as any).__ex.explorer.go('Recycle Bin'));
  await expect(ex).toContainText('原始位置');
  await expect(ex).toContainText('删除日期');
  await expect(ex.getByRole('button', { name: '清空回收站' })).toBeVisible();
  await expect(ex.getByRole('button', { name: '还原所有项目' })).toBeVisible();

  // secpol: policy subset names in Chinese, account/group values are data.
  await page.evaluate(() => (window as any).WS.apps.launch('secpol'));
  const secpol = page.locator('.win:visible').filter({ has: page.locator('.mmc-tree') }).last();
  await expect(secpol.locator('.win-title')).toContainText('本地组策略编辑器');
  await page.evaluate(() => (window as any).WS.apps.launch('secpol').gpme.open('c.sec.ura'));
  await expect(secpol).toContainText('允许在本地登录');
  await expect(secpol).toContainText('拒绝作为批处理作业登录');
  await expect(secpol).toContainText('未定义');
  // A configured right shows its account/group list verbatim (data).
  await page.evaluate(() => {
    (window as any).WS.gpo.setSetting('local', 'computer', 'SeInteractiveLogonRight', ['Administrators', 'Users']);
    (window as any).WS.apps.launch('secpol').gpme.open('c.sec.ura');
  });
  await expect(secpol).toContainText('Administrators,Users');
  await page.evaluate(() => (window as any).WS.gpo.setSetting('local', 'computer', 'SeInteractiveLogonRight', null));
  await expect(secpol).not.toContainText('Allow log on locally');
  await page.evaluate(() => (window as any).WS.apps.launch('secpol').gpme.open('c.sec.opt'));
  await expect(secpol).toContainText('用户帐户控制: 以管理员批准模式运行所有管理员');
  await page.evaluate(() => (window as any).WS.apps.launch('secpol').gpme.open('c.sec.pw'));
  await expect(secpol).toContainText('强制密码历史');
  await expect(secpol).toContainText('密码最长使用期限');
  await page.evaluate(() => (window as any).WS.apps.launch('secpol').gpme.open('c.sec.audit'));
  await expect(secpol).toContainText('审核登录事件');

  // Notepad: title, menus, status bar.
  await page.evaluate(() => (window as any).WS.apps.launch('notepad'));
  const np = page.locator('.win:visible').filter({ has: page.locator('.np-text') }).last();
  await expect(np.locator('.win-title')).toContainText('无标题 - 记事本');
  await expect(np.locator('.np-status')).toContainText('第 1 行，第 1 列');
  await np.locator('.mb-item', { hasText: '编辑' }).first().click();
  const npMenu = page.locator('.menu.ctx:visible').last();
  await expect(npMenu).toContainText('全选');
  await expect(npMenu).toContainText('时间/日期');
  await page.keyboard.press('Escape');

  // English mode: no Chinese pollution in the same surfaces.
  await page.evaluate(() => (window as any).WS.i18n.setLang('en'));
  await expect(tm.locator('.win-title')).toContainText('Task Manager');
  await expect(tm.locator('.tm-nav')).toContainText('Processes');
  await expect(tm.locator('.tm-nav')).toContainText('App history');
  await expect(tm.locator('.tm-nav')).not.toContainText('进程');
  await expect(np.locator('.win-title')).toContainText('Untitled - Notepad');
  await expect(np.locator('.np-status')).toContainText('Ln 1, Col 1');
  await page.evaluate(() => (window as any).WS.apps.launch('secpol').gpme.open('c.sec.ura'));
  await expect(secpol).toContainText('Allow log on locally');
  await expect(secpol).not.toContainText('允许在本地登录');
  await page.evaluate(() => (window as any).__ex.explorer.go('This PC'));
  await expect(ex.locator('.ex-group').first()).toContainText('Devices and drives');
  await expect(ex.locator('.ex-status')).toContainText('items');
});
