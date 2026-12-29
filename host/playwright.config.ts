import { defineConfig, devices } from '@playwright/test';

const hostUrl = 'http://127.0.0.1:5173';
const runtimeUrl = 'http://127.0.0.1:4173/index.html';

export default defineConfig({
  testDir: './e2e',
  // Playwright gives each test an isolated browser context (and IndexedDB).
  // Parallelize independent test cases on CI, including the large hosted
  // runtime spec. Keep developer runs sequential for easier debugging.
  fullyParallel: !!process.env.CI,
  workers: process.env.CI ? 3 : 1,
  timeout: 120_000,
  expect: { timeout: 45_000 },
  reporter: 'list',
  use: {
    baseURL: hostUrl,
    browserName: 'chromium',
    headless: true,
    viewport: { width: 1600, height: 900 },
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure'
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: [
    {
      command: 'python3 -m http.server 4173 --bind 127.0.0.1',
      cwd: '..',
      url: runtimeUrl,
      reuseExistingServer: !process.env.CI,
      timeout: 30_000
    },
    {
      command: 'npm run dev -- --host 127.0.0.1 --port 5173 --strictPort',
      cwd: '.',
      url: hostUrl,
      env: {
        ...process.env,
        VITE_WINLAB_RUNTIME_URL: runtimeUrl
      },
      reuseExistingServer: !process.env.CI,
      timeout: 60_000
    }
  ]
});
