import { expect, test, type Page } from '@playwright/test';
import { exposeGuestWs, waitForGuestWs } from './guest-ws';

/* Batch-3 localization spot check: guest Chinese mode shows Chinese
 * regedit dialogs / taskschd columns+form / msinfo32 body / cpl System
 * Properties + Environment Variables / mstsc status / settings
 * (Accounts, System, Network) / control applets, with account/group
 * names untranslated; English mode shows no Chinese pollution. */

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

test('batch 3 localization: zh guest surfaces, en guest clean', async ({ page }) => {
  await openLab(page);
  await page.evaluate(() => (window as any).WS.i18n.setLang('zh'));

  // Registry Editor: columns, tree root, delete-confirmation dialog.
  await page.evaluate(() => (window as any).WS.apps.launch('regedit'));
  const re = page.locator('.win:visible').filter({ has: page.locator('.re-tree') }).last();
  await expect(re.locator('.win-title')).toContainText('注册表编辑器');
  await expect(re.locator('.re-head')).toContainText('名称');
  await expect(re.locator('.re-head')).toContainText('数据');
  await expect(re.locator('.re-tree')).toContainText('计算机');
  await expect(re.locator('.re-list')).toContainText('(默认)');
  await re.locator('.re-row').nth(1).click({ button: 'right' });
  const reMenu = page.locator('.menu.ctx:visible').last();
  await expect(reMenu).toContainText('修改');
  await reMenu.locator('.menu-item', { hasText: '删除' }).first().click();
  const reDlg = page.locator('.dlg:visible').last();
  await expect(reDlg.locator('.dlg-ttext')).toContainText('确认数值删除');
  await expect(reDlg).toContainText('确定要删除此数值吗？');
  await reDlg.getByRole('button', { name: '否', exact: true }).click();

  // Task Scheduler: tree, columns, tabs, create-task form.
  await page.evaluate(() => (window as any).WS.apps.launch('taskschd'));
  const ts = page.locator('.win:visible').filter({ has: page.locator('.ts-tree') }).last();
  await expect(ts.locator('.win-title')).toContainText('任务计划程序');
  await expect(ts.locator('.ts-tree')).toContainText('任务计划程序库');
  await expect(ts.locator('.ts-head')).toContainText('下次运行时间');
  await expect(ts.locator('.ts-head')).toContainText('上次运行结果');
  await expect(ts.locator('.ts-head')).toContainText('作者');
  await expect(ts.locator('.ts-tabs')).toContainText('触发器');
  await expect(ts.locator('.ts-tabs')).toContainText('条件');
  await expect(ts.locator('.ts-tabs')).toContainText('历史记录');
  await ts.getByRole('button', { name: '创建任务...' }).click();
  const tsDlg = page.locator('.dlg:visible').last();
  await expect(tsDlg.locator('.dlg-ttext')).toContainText('创建任务');
  await expect(tsDlg).toContainText('运行用户帐户：');
  await expect(tsDlg).toContainText('使用最高权限运行');
  await expect(tsDlg).toContainText('程序或脚本：');
  await tsDlg.getByRole('button', { name: '取消', exact: true }).click();

  // System Information body.
  await page.evaluate(() => (window as any).WS.apps.launch('msinfo32'));
  const ms = page.locator('.win:visible').filter({ hasText: '操作系统名称' }).last();
  await expect(ms.locator('.win-title')).toContainText('系统信息');
  await expect(ms).toContainText('系统摘要');
  await expect(ms).toContainText('已安装的物理内存(RAM)');
  await expect(ms).toContainText('项目');
  await expect(ms).toContainText('内部版本');

  // Remote Desktop Connection status sentences.
  await page.evaluate(() => (window as any).WS.apps.launch('mstsc'));
  const rd = page.locator('.win:visible').filter({ hasText: '远程桌面会话' }).last();
  await expect(rd.locator('.win-title')).toContainText('远程桌面连接');
  await expect(rd).toContainText('WS01 上的 WinLab loopback 远程桌面会话');
  await expect(rd.getByRole('button', { name: '注销', exact: true })).toBeVisible();

  // Settings: System / Accounts / Network pages.
  await page.evaluate(() => { (window as any).__st = (window as any).WS.apps.launch('settings', { page: 'system' }); });
  const st = page.locator('.win:visible').filter({ has: page.locator('.st-nav') }).last();
  await expect(st.locator('.st-nav')).toContainText('帐户');
  await expect(st.locator('.st-nav')).toContainText('网络和 Internet');
  await expect(st).toContainText('显示器、亮度、夜灯、显示配置文件');
  await expect(st).toContainText('启用和配置远程桌面');
  await page.evaluate(() => (window as any).__st.settings.go('accounts'));
  await expect(st.locator('.st-crumbs')).toContainText('帐户');
  await expect(st).toContainText('你的信息');
  await expect(st).toContainText('登录选项');
  await expect(st).toContainText('其他用户');
  await page.evaluate(() => (window as any).__st.settings.go('network'));
  await expect(st).toContainText('身份验证、IP 和 DNS 设置、按流量计费的网络');
  await page.evaluate(() => (window as any).__st.settings.go('about'));
  await expect(st).toContainText('设备规格');
  await expect(st).toContainText('重命名此电脑');

  // Control Panel: applet names and categories.
  await page.evaluate(() => { (window as any).__cp = (window as any).WS.apps.launch('control', { page: 'all' }); });
  const cp = page.locator('.win:visible').filter({ has: page.locator('.cp-main') }).last();
  await expect(cp).toContainText('所有控制面板项');
  await expect(cp).toContainText('凭据管理器');
  await expect(cp).toContainText('设备和打印机');
  await expect(cp).toContainText('程序和功能');
  await expect(cp).toContainText('用户帐户');
  await expect(cp).toContainText('Windows 工具');
  await page.evaluate(() => (window as any).__cp.cpanel.go('home'));
  await expect(cp).toContainText('系统和安全');
  await expect(cp).toContainText('外观和个性化');

  // System Properties + Environment Variables dialog.
  await page.evaluate(() => { (window as any).WS.apps.launch('sysdm'); });
  const sysdm = page.locator('.dlg:visible').filter({ has: page.locator('.ps-tabs') }).last();
  await expect(sysdm.locator('.dlg-ttext')).toContainText('系统属性');
  await expect(sysdm.locator('.ps-tabs')).toContainText('计算机名');
  await expect(sysdm.locator('.ps-tabs')).toContainText('远程');
  await expect(sysdm).toContainText('计算机全名：');
  await sysdm.locator('.ps-tab', { hasText: '高级' }).click();
  await sysdm.getByRole('button', { name: '环境变量...' }).click();
  const env = page.locator('.dlg:visible').filter({ has: page.locator('.env-var-list') }).last();
  await expect(env.locator('.dlg-ttext')).toContainText('环境变量');
  await expect(env).toContainText('的用户变量');
  await expect(env).toContainText('系统变量');
  await expect(env.getByRole('button', { name: '新建...' }).first()).toBeVisible();
  await env.getByRole('button', { name: '取消', exact: true }).click();
  await sysdm.getByRole('button', { name: '取消', exact: true }).click();

  // English mode: no Chinese pollution in the same surfaces.
  await page.evaluate(() => (window as any).WS.i18n.setLang('en'));
  await expect(re.locator('.win-title')).toContainText('Registry Editor');
  await expect(re.locator('.re-list')).toContainText('(Default)');
  await expect(re.locator('.re-list')).not.toContainText('(默认)');
  await expect(ts.locator('.ts-head')).toContainText('Next Run Time');
  await expect(ts.locator('.ts-head')).not.toContainText('下次运行时间');
  const msEn = page.locator('.win:visible').filter({ hasText: 'OS Name' }).last();
  await expect(msEn.locator('.win-title')).toContainText('System Information');
  await expect(msEn).not.toContainText('操作系统名称');
  await expect(st.locator('.st-nav')).toContainText('Accounts');
  await expect(st.locator('.st-nav')).not.toContainText('帐户');
  await page.evaluate(() => (window as any).__cp.cpanel.go('all'));
  await expect(cp).toContainText('Credential Manager');
  await expect(cp).not.toContainText('凭据管理器');
});
