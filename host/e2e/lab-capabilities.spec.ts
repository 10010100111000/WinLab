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
  // Vary only the preset. Exercise the real same-space KVM desktop adapter.
  let selected: string[] | undefined;
  await page.route('**/src/labs/presets/windows-users-groups.ts*', async route => {
    const response = await route.fetch();
    const body = await response.text();
    await route.fulfill({ response, body: selected === undefined ? body :
      body + '\nWINDOWS_USERS_GROUPS_LAB.capabilities = ' + JSON.stringify(selected) + ';' });
  });
  for (const caps of [undefined, [], ['DNS'], ['ad'], ['DNS']]) {
    selected = caps;
    await page.goto('/');
    await expect(page.locator('.winlab-desktop-root #screen')).toBeVisible({ timeout: 60_000 });
    const actual = await page.evaluate(() => {
      const plugins = (window as any).WS.plugins;
      return ['local-sam', 'ad', 'dns', 'extra'].filter(id => plugins.hasCapability(id));
    });
    expect(actual).toEqual((caps ?? ['local-sam']).map(id => id.toLowerCase()));
  }
});
