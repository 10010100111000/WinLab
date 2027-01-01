import { expect, test, type Page } from '@playwright/test';

/* Task panel Cheatsheet tab (the Archer tab position in the right panel):
 * reference material extracted at build time from the same lesson docs.
 * Lab 07 Task 1 lesson contains `sc.exe query EventLog` plus parameter
 * bullets; Lab 08 has no cheatsheet attached yet and must show the empty
 * state instead of fabricated content. */

const ADMIN_PW = 'Password123!';

async function openLab(page: Page, labId: string) {
  page.setDefaultTimeout(15_000);
  await page.goto('/?lab=' + labId);
  const login = page.locator('#overlays .overlay.login');
  await expect(login).toBeVisible({ timeout: 60_000 });
  await login.getByPlaceholder('Password', { exact: true }).fill(ADMIN_PW);
  await login.getByTitle('Submit').click();
  await expect(login).toHaveCount(0, { timeout: 30_000 });
  await expect(page.locator('.task-title')).toBeVisible();
}

test('cheatsheet tab shows per-task reference and switches back', async ({ page }) => {
  await openLab(page, 'windows-services');

  const sheetTab = page.locator('.panel-tabs').getByRole('button', { name: 'Cheatsheet' });
  await expect(sheetTab).toBeVisible();
  await sheetTab.click();

  const sheet = page.locator('.cheatsheet-body');
  await expect(sheet).toBeVisible();
  await expect(sheet).toContainText('常用命令');
  await expect(sheet).toContainText('sc.exe query EventLog');
  await expect(sheet).toContainText('参数说明');
  await expect(sheet).toContainText('查询服务当前状态');
  // Reference only: the exercise prompt from the lesson is not included.
  await expect(sheet).not.toContainText('练习：');

  // Switch back to the task view.
  await page.locator('.panel-tab').first().click();
  await expect(page.locator('.cheatsheet-body')).toHaveCount(0);
  await expect(page.locator('.task-title')).toBeVisible();
});

test('lab without cheatsheet data shows empty state', async ({ page }) => {
  await openLab(page, 'windows-registry');
  await page.locator('.panel-tabs').getByRole('button', { name: 'Cheatsheet' }).click();
  await expect(page.locator('.cheatsheet-empty')).toBeVisible();
  await expect(page.locator('.cheatsheet-empty')).toContainText('暂无 cheatsheet');
});
