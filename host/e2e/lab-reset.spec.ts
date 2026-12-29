import { expect, test } from '@playwright/test';
import { ADD_SECOND_DC_LAB } from '../src/labs/presets/add-second-dc';

test('an aborted reset reconnects the previous runtime', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('.winlab-desktop-root #screen')).toBeVisible({ timeout: 60_000 });
  await page.evaluate(() => {
    const put = IDBObjectStore.prototype.put;
    IDBObjectStore.prototype.put = function (value, ...args) {
      const request = put.call(this, value, ...args);
      if (this.name === 'labs-v2' && this.transaction.objectStoreNames.contains('snapshots')) {
        IDBObjectStore.prototype.put = put;
        request.onsuccess = () => this.transaction.abort();
      }
      return request;
    };
  });
  await page.getByRole('button', { name: 'Reset', exact: true }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Reset lab' }).click();
  await expect(page.locator('.toast')).toContainText('Lab reset failed');
  await expect(page.locator('.winlab-desktop-root')).toBeAttached();
  await expect(page.locator('.winlab-desktop-root #screen')).toBeVisible({ timeout: 60_000 });
});

test('reset persists the declared baseline across reload', async ({ page }) => {
  await page.goto('/');
  const reset = page.getByRole('button', { name: 'Reset', exact: true });
  await expect(reset).toBeVisible();
  await page.evaluate(async id => {
    const { LabRepository } = await import('/src/storage/LabRepository.ts');
    const repo = new LabRepository();
    const lab = await repo.getLab(id);
    lab.metadata.name = 'Before reset';
    await repo.saveLab(lab);
    await repo.close();
  }, ADD_SECOND_DC_LAB.id);
  await page.reload();
  const name = page.locator('.brand-name');
  await expect(name).toHaveText('Before reset');
  await reset.click();
  await page.getByRole('dialog').getByRole('button', { name: 'Reset lab' }).click();
  await expect(name).toHaveText(ADD_SECOND_DC_LAB.title);
  await page.reload();
  await expect(name).toHaveText(ADD_SECOND_DC_LAB.title);
});
