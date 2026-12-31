import { expect, test } from '@playwright/test';
import { exposeGuestWs, waitForGuestWs } from './guest-ws';

test('records Host mount and repeated single-machine remount baseline', async ({ page, context }, testInfo) => {
  const cdp = await context.newCDPSession(page);
  await cdp.send('Performance.enable');
  await exposeGuestWs(page);
  const started = Date.now();
  await page.goto('/');
  await waitForGuestWs(page);
  await expect.poll(
    () => page.evaluate(() => (window as any).WS?.runtime?.initPayload?.machineId),
    { timeout: 60_000 }
  ).toBe('ws-01');
  const firstReadyMs = Date.now() - started;

  const heapBytes: number[] = [];
  const remountMs: number[] = [];
  for (let index = 0; index < 6; index++) {
    const remountedAt = Date.now();
    await page.reload();
    await waitForGuestWs(page);
    await expect.poll(
      () => page.evaluate(() => (window as any).WS?.runtime?.initPayload?.machineId),
      { timeout: 60_000 }
    ).toBe('ws-01');
    remountMs.push(Date.now() - remountedAt);
    await cdp.send('HeapProfiler.collectGarbage');
    const { metrics } = await cdp.send('Performance.getMetrics');
    heapBytes.push(metrics.find(metric => metric.name === 'JSHeapUsedSize')?.value ?? 0);
  }

  const resources = await page.evaluate(() => performance.getEntriesByType('resource')
    .filter(entry => /\/src\/|\/assets\//.test(entry.name))
    .reduce((sum, entry) => sum + (entry as PerformanceResourceTiming).transferSize, 0));
  const baseline = { firstReadyMs, remountMs, heapBytes, resourceTransferBytes: resources };
  await testInfo.attach('performance-baseline.json', {
    body: JSON.stringify(baseline, null, 2), contentType: 'application/json'
  });
  console.log('Performance baseline:', JSON.stringify(baseline));
});
