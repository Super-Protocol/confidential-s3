import { createInternalBucket, expect, test, uniqueName } from './fixtures';

/** Create a key and return the secret the dialog shows once. */
async function createKey(page: import('@playwright/test').Page, name: string): Promise<string> {
  await page.goto('/service-accounts');
  await page.getByRole('button', { name: 'New access key' }).click();

  const form = page.getByRole('dialog');
  await form.getByLabel('Name', { exact: true }).fill(name);
  await form.getByRole('button', { name: 'Create', exact: true }).click();

  const shown = page.getByRole('dialog').filter({ hasText: 'Copy the secret key now' });
  await expect(shown).toBeVisible();
  const secret = await shown.getByTestId('secret-key').innerText();
  await shown.getByRole('button', { name: 'I have copied it' }).click();

  return secret;
}

test('issues a credential once and never shows the secret again', async ({ page }) => {
  const name = uniqueName('robot');

  const secret = await createKey(page, name);
  expect(secret).toMatch(/^[0-9a-f]{64}$/);

  // Only the salt is stored, so there is no screen that could show it a second time.
  await page.goto('/service-accounts');
  await expect(page.getByText(secret)).toHaveCount(0);
  await page.getByRole('link', { name }).click();
  await expect(page.getByText(secret)).toHaveCount(0);
});

test('rotates a key, replacing the secret', async ({ page }) => {
  const name = uniqueName('rotating');
  const first = await createKey(page, name);

  await page.getByRole('link', { name }).click();
  await page.getByRole('button', { name: 'Rotate key' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Rotate now' }).click();

  const shown = page.getByRole('dialog').filter({ hasText: 'Copy the secret key now' });
  const second = await shown.getByTestId('secret-key').innerText();

  expect(second).not.toBe(first);
  expect(second).toMatch(/^[0-9a-f]{64}$/);
});

test('grants a bucket per action, and revokes by clearing the row', async ({ page }) => {
  const bucket = uniqueName('granted');
  const name = uniqueName('grantee');

  await createInternalBucket(page, bucket);
  await createKey(page, name);
  await page.getByRole('link', { name }).click();

  const row = page.locator('form').filter({ hasText: `Save ${bucket}` });
  await row.getByRole('checkbox', { name: 'List', exact: true }).check();
  await row.getByRole('checkbox', { name: 'Read', exact: true }).check();
  await row.getByRole('button', { name: `Save ${bucket}` }).click();
  // The row reports the outcome; reloading before it would race the server action and
  // read the state from before the save.
  await expect(page.getByText(`Grants for ${bucket} saved.`)).toBeVisible();

  await page.reload();
  const saved = page.locator('form').filter({ hasText: `Save ${bucket}` });
  await expect(saved.getByRole('checkbox', { name: 'List', exact: true })).toBeChecked();
  await expect(saved.getByRole('checkbox', { name: 'Read', exact: true })).toBeChecked();
  await expect(saved.getByRole('checkbox', { name: 'Delete', exact: true })).not.toBeChecked();

  // Clearing every action is how a grant is revoked — "may do nothing" and "has no
  // grant" are the same state.
  await saved.getByRole('checkbox', { name: 'List', exact: true }).uncheck();
  await saved.getByRole('checkbox', { name: 'Read', exact: true }).uncheck();
  await saved.getByRole('button', { name: `Save ${bucket}` }).click();
  await expect(page.getByText(`Grants for ${bucket} saved.`)).toBeVisible();

  await page.reload();
  await expect(
    page
      .locator('form')
      .filter({ hasText: `Save ${bucket}` })
      .getByRole('checkbox', { name: 'Read', exact: true }),
  ).not.toBeChecked();
});

test('says plainly that an unconfined key admits any caller', async ({ page }) => {
  const name = uniqueName('unconfined');
  await createKey(page, name);
  await page.getByRole('link', { name }).click();

  // The default of ADR-001 §8, and the extension point the gatekeeper stage fills in.
  await expect(page.getByText('Caller confinement')).toBeVisible();
  await expect(page.getByText(/Any client holding this key is admitted/)).toBeVisible();
});
