import { expect, test } from '@playwright/test';

test('standalone slots follow repeated configuration changes in the same document', async ({ page }) => {
  await page.goto('http://127.0.0.1:4173/index.html');
  const visible = await page.evaluate(() => {
    const plugins = (window as any).WS.plugins;
    plugins.registerSlot('test', { id: 'directory', capability: 'ad' });
    const count = () => plugins.getSlotItems('test').length;
    return [count(), ...[['ad'], ['dns'], [], ['ad']].map(ids => {
      plugins.configure(ids);
      return count();
    })];
  });
  expect(visible).toEqual([1, 1, 0, 0, 1]);
});

test('hosted runtimes honor defaults, an empty list and explicit lab capabilities', async ({ page }) => {
  // Vary only the preset. Exercise the real adapter, message channel and Guest.
  let selected: string[] | undefined;
  await page.route('**/src/labs/presets/add-second-dc.ts*', async route => {
    const response = await route.fetch();
    const body = await response.text();
    await route.fulfill({ response, body: selected === undefined ? body :
      body + '\nADD_SECOND_DC_LAB.capabilities = ' + JSON.stringify(selected) + ';' });
  });
  for (const caps of [undefined, [], ['DNS'], ['ad'], ['DNS']]) {
    selected = caps;
    await page.goto('/');
    await expect(page.locator('.runtime-status.ready')).toBeAttached();
    const actual = await page.frameLocator('iframe.runtime-frame').locator('body').evaluate(() => {
      const plugins = (window as any).WS.plugins;
      return ['ad', 'dns', 'extra'].filter(id => plugins.hasCapability(id));
    });
    expect(actual).toEqual((caps ?? ['ad', 'dns']).map(id => id.toLowerCase()));
  }
});
