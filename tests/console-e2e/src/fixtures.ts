import { test as base, expect, type Page } from '@playwright/test';

/** Where `bootstrap.setup.ts` leaves the admin's session for every other case. */
export const ADMIN_STATE = 'src/.auth/admin.json';

/** Seeded by `run.sh` into the control plane's environment. */
export const ADMIN_EMAIL = process.env.CONSOLE_E2E_ADMIN_EMAIL ?? 'admin@example.com';
export const BOOTSTRAP_TOKEN = process.env.CONSOLE_E2E_BOOTSTRAP_TOKEN ?? 'console-e2e-bootstrap-token';
export const ADMIN_PASSWORD = 'console-e2e-password-1';

/**
 * A name nothing else in the suite will pick. Every case shares one deployment, and a
 * bucket name is unique across the whole of it — so a fixed name would make the second
 * run of a suite fail for a reason that has nothing to do with the code.
 */
export function uniqueName(prefix: string): string {
  return `${prefix}-${Date.now().toString(36)}-${Math.floor(Math.random() * 1e4)}`;
}

/** Signed in as the deployment's admin, which is what most of the console needs. */
export const test = base.extend<Record<never, never>>({
  storageState: ADMIN_STATE,
});

export { expect };

/** Create a bucket through the UI and return to its page. */
export async function createInternalBucket(page: Page, name: string): Promise<void> {
  await page.goto('/buckets');
  await page.getByRole('button', { name: 'New bucket' }).click();

  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Name', { exact: true }).fill(name);
  await dialog.getByRole('radio', { name: 'Internal', exact: true }).check();
  await dialog.getByRole('button', { name: 'Create bucket' }).click();

  await expect(dialog).toBeHidden();
  await expect(page.getByRole('link', { name })).toBeVisible();
}
