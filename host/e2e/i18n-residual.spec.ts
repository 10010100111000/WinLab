import { expect, test, type Page } from '@playwright/test';
import { exposeGuestWs, waitForGuestWs } from './guest-ws';

/* Residual localization: surfaces opened in one guest language must
 * follow a language switch in both directions (zh chrome complete,
 * en chrome unpolluted). Batch specs only asserted zh substrings after
 * switching before opening, so unbound/one-shot text slipped through. */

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

test('residual localization: taskmgr + eventvwr follow language switch both ways', async ({ page }) => {
  await openLab(page);
  await page.evaluate(() => (window as any).WS.i18n.setLang('en'));
  await page.evaluate(() => {
    const w = (window as any).WS.apps.launch('taskmgr');
    w.taskmgr.prefs().speed = 'Paused';
    (window as any).WS.apps.launch('eventvwr');
  });
  const tm = page.locator('.win:visible').filter({ has: page.locator('.tm-nav') }).last();
  const ev = page.locator('.win:visible').filter({ has: page.locator('.ev-ovtop, .mmc-tree') }).last();
  await expect(tm.locator('.tm-nav')).toContainText('Processes');

  // Switch to Chinese with both windows already open, via the tray
  // language button (the deployed flow), without relaunching either.
  await page.locator('.tray-lang:visible').first().click();
  await expect(tm.locator('.tm-nav')).toContainText('进程');
  await expect(tm.locator('.tm-nav')).toContainText('应用历史记录');
  await expect(tm.locator('.tm-nav')).toContainText('启动应用');
  await expect(tm.locator('.tm-head h2')).toHaveText('进程');
  await expect(tm.locator('.tm-search')).toHaveAttribute('placeholder', '输入名称、发布者或 PID 进行搜索');
  await expect(tm.getByRole('button', { name: '运行新任务' })).toBeVisible();
  await expect(tm.getByRole('button', { name: '结束任务' })).toBeVisible();
  await expect(tm.getByRole('button', { name: '效率模式' })).toBeVisible();
  await expect(tm.locator('.tm-group').first()).toContainText(/应用 \(\d+\)|后台进程 \(\d+\)|Windows 进程 \(\d+\)/);
  await expect(tm.locator('.tm-table thead')).toContainText('内存');
  await expect(tm.locator('.tm-table thead')).not.toContainText('Memory');
  await expect(tm.locator('.tm-nav')).not.toContainText('Processes');
  await expect(tm.locator('.tm-nav')).not.toContainText('App history');
  // View menu (bring taskmgr to front first: eventvwr overlaps it)
  await page.evaluate(() => (window as any).WS.apps.launch('taskmgr'));
  await tm.getByRole('button', { name: '查看' }).click();
  const menu = page.locator('.menu.ctx:visible').last();
  await expect(menu).toContainText('按类型分组');
  await expect(menu).toContainText('全部展开');
  await expect(menu).toContainText('全部折叠');
  await expect(menu).not.toContainText('Group by type');
  await page.keyboard.press('Escape');
  // Performance page
  await page.evaluate(() => (window as any).WS.apps.launch('taskmgr').taskmgr.go('performance'));
  await expect(tm).toContainText('利用率');
  await expect(tm).toContainText('基准速度');
  await expect(tm.locator('.tm-perfside')).toContainText('内存');
  await expect(tm.locator('.tm-perfside')).toContainText(/磁盘 \d+/);
  await expect(tm.locator('.tm-perfside')).not.toContainText('Memory');
  await expect(tm.locator('.tm-perfside')).not.toContainText(/Disk \d+/);
  await expect(tm).not.toContainText('Utilization');
  await expect(tm).not.toContainText('Base speed');

  // Event Viewer overview + actions pane + menu bar in Chinese, scoped
  // to each surface so Chinese elsewhere cannot mask English residue.
  await expect(ev.locator('.ev-ovtime')).toContainText('上次刷新时间');
  await expect(ev.locator('.ev-ovtime')).not.toContainText('Last refreshed');
  const act = ev.locator('.mmc-actions');
  await expect(act).toContainText('打开保存的日志');
  await expect(act).toContainText('创建自定义视图');
  await expect(act).toContainText('导入自定义视图');
  await expect(act).toContainText('连接到另一台计算机');
  await expect(act).not.toContainText('Open Saved Log');
  await expect(act).not.toContainText('Create Custom View');
  await expect(act).not.toContainText('Import Custom View');
  await expect(act).not.toContainText('Connect to Another Computer');
  await expect(ev.locator('.menubar')).toContainText('文件');
  await expect(ev.locator('.menubar')).toContainText('操作');
  await expect(ev.locator('.menubar')).toContainText('查看');
  await expect(ev.locator('.menubar')).toContainText('帮助');
  await expect(ev.locator('.menubar')).not.toContainText('File');
  await expect(ev.locator('.menubar')).not.toContainText('Action');
  await expect(ev.locator('.menubar')).not.toContainText('View');
  await expect(ev.locator('.menubar')).not.toContainText('Help');

  // Switch back to English via the tray: no Chinese pollution.
  await page.locator('.tray-lang:visible').first().click();
  await expect(act).toContainText('Open Saved Log');
  await expect(act).toContainText('Create Custom View');
  await expect(act).toContainText('Import Custom View');
  await expect(act).toContainText('Connect to Another Computer');
  await expect(act).not.toContainText('打开保存的日志');
  await expect(act).not.toContainText('创建自定义视图');
  await expect(ev.locator('.ev-ovtime')).toContainText('Last refreshed');
  await expect(ev.locator('.ev-ovtime')).not.toContainText('上次刷新时间');
  await expect(ev.locator('.menubar')).toContainText('File');
  await expect(ev.locator('.menubar')).toContainText('Action');
  await expect(ev.locator('.menubar')).toContainText('View');
  await expect(ev.locator('.menubar')).toContainText('Help');
  await expect(ev.locator('.menubar')).not.toContainText('文件');
  await expect(ev.locator('.menubar')).not.toContainText('操作');
  await expect(ev.locator('.menubar')).not.toContainText('查看');
  await expect(ev.locator('.menubar')).not.toContainText('帮助');
  await expect(tm.locator('.tm-nav')).toContainText('Processes');
  await expect(tm.locator('.tm-nav')).not.toContainText('进程');
});

test('eventvwr follows language switch while its desktop is detached', async ({ page }) => {
  await openLab(page);
  await page.evaluate(() => (window as any).WS.i18n.setLang('en'));
  await page.evaluate(() => (window as any).WS.apps.launch('eventvwr'));
  const ev = page.locator('.win').filter({ has: page.locator('.ev-ovtop') }).last();
  await expect(ev.locator('.menubar')).toContainText('File');
  // Machine switch detaches the whole desktop from the document; a
  // language switch in that state must still reach the open console.
  await page.evaluate(() => {
    const el = (window as any).WS.wm.windows.find((w: any) => w.app === 'eventvwr').el as HTMLElement;
    (window as any).__evWin = el;
    (window as any).__evParent = el.parentElement;
    el.remove();
    (window as any).WS.i18n.setLang('zh');
    (window as any).__evParent.appendChild(el);
  });
  await expect(ev.locator('.menubar')).toContainText('文件');
  await expect(ev.locator('.menubar')).not.toContainText('File');
  await expect(ev.locator('.mmc-actions')).toContainText('打开保存的日志');
  await expect(ev.locator('.mmc-actions')).not.toContainText('Open Saved Log');
  await expect(ev.locator('.ev-ovtime')).toContainText('上次刷新时间');
  await expect(ev.locator('.ev-ovtime')).not.toContainText('Last refreshed');
});
