import { expect, test } from '@playwright/test';
import { exposeGuestWs, waitForGuestWs } from './guest-ws';

test('default lab runtimes honor defaults, an empty list and explicit lab capabilities', async ({ page }) => {
  // Vary only the preset. Exercise the real same-space KVM desktop adapter.
  await exposeGuestWs(page);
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
    await waitForGuestWs(page);
    const actual = await page.evaluate(() => {
      const plugins = (window as any).WS.plugins;
      return ['local-sam', 'ad', 'dns', 'extra'].filter(id => plugins.hasCapability(id));
    });
    expect(actual).toEqual((caps ?? ['local-sam']).map(id => id.toLowerCase()));
  }
});
