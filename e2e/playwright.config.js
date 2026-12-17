// @ts-check
const { defineConfig } = require('@playwright/test');

// The binary is started by the tests themselves (one app and one data folder per test).
module.exports = defineConfig({
  testDir: '.',
  timeout: 90_000,
  fullyParallel: true,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  // the full Chromium (new headless mode), as a real browser: the stripped-down headless shell refuses notifications
  use: { channel: 'chromium', trace: 'off', viewport: { width: 1200, height: 900 } },
});
