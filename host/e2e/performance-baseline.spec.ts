import { expect, test } from '@playwright/test';

test('records Host mount and repeated machine switch baseline', async ({ page, context }, testInfo) => {
  const cdp = await context.newCDPSession(page);
  await cdp.send('Performance.enable');
  const started = Date.now();
  await page.goto('/');
  await expect(page.locator('.runtime-status.ready')).toBeAttached();
  const firstReadyMs = Date.now() - started;

  const heapBytes: number[] = [];
  const switchMs: number[] = [];
  for (let index = 0; index < 6; index++) {
    const machineId = index % 2 === 0 ? 'server-02' : 'server-01';
    const switchedAt = Date.now();
    await page.locator('.machine-tab').nth(index % 2 === 0 ? 1 : 0).click();
    await expect(page.locator('iframe.runtime-frame')).toHaveAttribute('src', new RegExp(`machineId=${machineId}`));
    await expect(page.locator('.runtime-status.ready')).toBeAttached();
    switchMs.push(Date.now() - switchedAt);
    await cdp.send('HeapProfiler.collectGarbage');
    const { metrics } = await cdp.send('Performance.getMetrics');
    heapBytes.push(metrics.find(metric => metric.name === 'JSHeapUsedSize')?.value ?? 0);
  }

  const resources = await page.evaluate(() => performance.getEntriesByType('resource')
    .filter(entry => /\/src\/|\/assets\//.test(entry.name))
    .reduce((sum, entry) => sum + (entry as PerformanceResourceTiming).transferSize, 0));
  const baseline = { firstReadyMs, switchMs, heapBytes, resourceTransferBytes: resources };
  await testInfo.attach('performance-baseline.json', {
    body: JSON.stringify(baseline, null, 2), contentType: 'application/json'
  });
  console.log('Performance baseline:', JSON.stringify(baseline));
});
