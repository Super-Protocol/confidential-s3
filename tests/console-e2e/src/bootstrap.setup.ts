import { expect, test } from '@playwright/test';
import { ADMIN_EMAIL, ADMIN_PASSWORD, ADMIN_STATE, BOOTSTRAP_TOKEN } from './fixtures';

/**
 * First sign-in, and the session every other case runs with.
 *
 * This is the whole of ADR-001 §7's bootstrap: the marketplace deployment seeds one
 * admin from `consumer.user.email` and surfaces a one-time token as a `type: secret`
 * output. There is no mailer and no other way in, so if this screen does not work the
 * deployment is unusable — which is why it is the suite's setup rather than one case
 * among many.
 */
test('redeems the deployment bootstrap token and lands in the console', async ({ page }) => {
  await page.goto('/login');

  await page.getByRole('link', { name: 'Redeem a token' }).click();
  await expect(page.getByRole('heading', { name: 'Redeem your token' })).toBeVisible();

  await page.getByLabel('Email').fill(ADMIN_EMAIL);
  await page.getByLabel('Token').fill(BOOTSTRAP_TOKEN);
  await page.getByLabel('New password', { exact: true }).fill(ADMIN_PASSWORD);
  await page.getByLabel('Repeat password').fill(ADMIN_PASSWORD);
  await page.getByRole('button', { name: 'Redeem and sign in' }).click();

  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
  // The admin sees the workspace sections; the navigation is role-aware.
  await expect(page.getByRole('link', { name: 'Members' })).toBeVisible();

  await page.context().storageState({ path: ADMIN_STATE });
});
