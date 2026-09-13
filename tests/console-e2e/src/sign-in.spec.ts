import { expect, test } from '@playwright/test';
import { ADMIN_EMAIL, ADMIN_PASSWORD } from './fixtures';

/** No stored session: these cases are about how one is obtained, and lost. */
test.use({ storageState: { cookies: [], origins: [] } });

test('refuses a wrong password without saying which half was wrong', async ({ page }) => {
  await page.goto('/login');

  await page.getByLabel('Email').fill(ADMIN_EMAIL);
  await page.getByLabel('Password').fill('not-the-password');
  await page.getByRole('button', { name: 'Sign in' }).click();

  // The form's own alert, not Next's route announcer — which is also `role="alert"`.
  await expect(page.locator('#sign-in-error')).toHaveText(/invalid email or password/i);
  await expect(page).toHaveURL(/\/login$/);
});

test('signs in with the password chosen at bootstrap, and signs out again', async ({ page }) => {
  await page.goto('/login');

  await page.getByLabel('Email').fill(ADMIN_EMAIL);
  await page.getByLabel('Password').fill(ADMIN_PASSWORD);
  await page.getByRole('button', { name: 'Sign in' }).click();

  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();

  await page
    .getByRole('button', { name: new RegExp(ADMIN_EMAIL) })
    .first()
    .click();
  await page.getByRole('menuitem', { name: 'Sign out' }).click();

  await expect(page).toHaveURL(/\/login$/);
  // The session cookie is httpOnly and server-side, so "signed out" means the console
  // sends anyone who asks for a page back to the sign-in screen.
  await page.goto('/buckets');
  await expect(page).toHaveURL(/\/login$/);
});

test('sends a signed-out visitor to the sign-in screen rather than an empty console', async ({ page }) => {
  await page.goto('/service-accounts');
  await expect(page).toHaveURL(/\/login$/);
});
