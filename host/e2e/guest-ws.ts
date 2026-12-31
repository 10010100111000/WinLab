import { expect, type Page } from '@playwright/test';

/**
 * Test-only exposure of the guest desktop app (`WS`).
 *
 * The single-runtime KVM desktop runs in a scoped window proxy inside a
 * shadow root (host/src/kvm/KvmDesktopBridge.ts + the virtual:winlab-desktop
 * Vite module), so `window.WS` does not exist on the real window and
 * `page.evaluate(() => window.WS)` is always undefined, before and after
 * logon. These E2E specs drive the guest through its in-page model APIs
 * (WS.sam, WS.store.machineDomain, WS.gpo, ...), so install a route shim
 * that publishes the scoped app as `globalThis.WS` when the desktop module
 * initializes. This changes no product code and no assertions; it only
 * gives the test the same handle the desktop scripts themselves use.
 * Single-machine labs only: with several desktops the last mount wins.
 */
export async function exposeGuestWs(page: Page): Promise<void> {
  await page.route('**/@id/__x00__virtual:winlab-desktop*', async route => {
    const response = await route.fetch();
    const body = await response.text();
    const patched = body.replace(
      /function\* initialize\(\{ window, document, setTimeout, clearTimeout, setInterval, clearInterval \}\) \{/,
      'function* initialize({ window, document, setTimeout, clearTimeout, setInterval, clearInterval }) { globalThis.WS = window.WS;'
    );
    if (patched === body) {
      throw new Error('guest-ws shim: virtual:winlab-desktop initialize signature not found; update e2e/guest-ws.ts');
    }
    await route.fulfill({ response, body: patched });
  });
}

/** Wait until the mounted desktop has published WS with its plugin registry. */
export async function waitForGuestWs(page: Page): Promise<void> {
  await expect(page.locator('.winlab-desktop-root #screen')).toBeVisible({ timeout: 60_000 });
  await expect.poll(
    () => page.evaluate(() => !!(window as any).WS?.plugins),
    { timeout: 60_000 }
  ).toBe(true);
}
