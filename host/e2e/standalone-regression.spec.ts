import { expect, test } from '@playwright/test';

const suites = ['term', 'model', 'dns', 'net', 'gpo', 'tm'] as const;

for (const suite of suites) {
  test(`Standalone ${suite} regression suite`, async ({ page }) => {
    test.setTimeout(360_000);

    const output: string[] = [];
    const failures: string[] = [];
    const pageErrors: string[] = [];

    page.on('console', message => {
      const line = message.text();
      if (message.type() === 'log') output.push(line);
      if (/^FAIL /.test(line)) failures.push(line);
    });
    page.on('pageerror', error => pageErrors.push(error.stack || error.message));

    await page.goto(`http://127.0.0.1:4173/tests/${suite}-test.html?quick=1`, {
      waitUntil: 'load'
    });

    await expect.poll(
      () => output.find(line => /^RESULT [1-9]\d* passed, \d+ failed$/.test(line)) || null,
      { timeout: 300_000, message: `The Standalone ${suite} suite did not publish its result.` }
    ).not.toBeNull();

    const result = output.find(line => /^RESULT [1-9]\d* passed, \d+ failed$/.test(line));
    expect(failures, failures.join('\n') || 'No model-level FAIL lines were emitted.').toEqual([]);
    expect(pageErrors, pageErrors.join('\n')).toEqual([]);
    expect(result, 'Standalone suite result: ' + result).toMatch(/^RESULT [1-9]\d* passed, 0 failed$/);
  });
}
