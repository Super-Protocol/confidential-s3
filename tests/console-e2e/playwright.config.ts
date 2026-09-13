import { defineConfig, devices } from '@playwright/test';

const PORT = Number(process.env.CONSOLE_E2E_CONSOLE_PORT ?? 4310);

/**
 * The whole stack — PostgreSQL, Garage, the gateway, the control plane and the console —
 * is brought up by `run.sh` before this config is read, so there is no `webServer` here:
 * the bring-up needs a Garage layout and a control plane that has run its migrations,
 * neither of which is a one-line command Playwright could own.
 *
 * Serial, with one worker: every case shares one deployment, one workspace and one
 * bucket namespace, and parallel workers would seed over each other.
 */
export default defineConfig({
  testDir: './src',
  outputDir: './test-output',
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['github'], ['list']] : [['list']],
  timeout: 60_000,
  expect: { timeout: 15_000 },
  use: {
    baseURL: process.env.CONSOLE_E2E_BASE_URL ?? `http://127.0.0.1:${PORT}`,
    trace: 'on-first-retry',
    // A failure keeps its video; `PLAYWRIGHT_VIDEO=on` records every case, which is how
    // the console flows get recorded for a review without editing this file.
    video: process.env.PLAYWRIGHT_VIDEO === 'on' ? 'on' : 'retain-on-failure',
  },
  projects: [
    {
      // Redeems the deployment's bootstrap token — the one credential that exists on a
      // fresh install — and saves the session every other project signs in with.
      name: 'bootstrap',
      testMatch: /bootstrap\.setup\.ts/,
      use: { ...devices['Desktop Chrome'] },
    },
    {
      name: 'console',
      testIgnore: /bootstrap\.setup\.ts/,
      dependencies: ['bootstrap'],
      use: { ...devices['Desktop Chrome'] },
    },
  ],
});
