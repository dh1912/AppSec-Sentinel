import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: './tests/e2e',
  timeout: 30_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  retries: process.env.CI ? 1 : 0,
  reporter: [['list']],
  use: {
    baseURL: process.env.E2E_BASE_URL || 'http://127.0.0.1:3000',
    trace: 'retain-on-failure',
    headless: true,
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
  webServer: process.env.E2E_BASE_URL
    ? undefined
    : {
        command: 'node server.js',
        url: 'http://127.0.0.1:3000/api/health',
        timeout: 30_000,
        reuseExistingServer: !process.env.CI,
        env: {
          NODE_ENV: 'development',
          PORT: '3000',
          SOC_ADMIN_PASSWORD: process.env.E2E_ADMIN_PASSWORD || 'E2eStrongPass!2026',
          SOC_TOKEN_SECRET:
            process.env.E2E_TOKEN_SECRET || 'e2e_token_secret_at_least_32_characters_long_2026',
        },
      },
});
