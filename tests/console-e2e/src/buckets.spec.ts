import { createInternalBucket, expect, test, uniqueName } from './fixtures';

test('creates an internal bucket and shows it as served by the built-in engine', async ({ page }) => {
  const name = uniqueName('bucket');

  await createInternalBucket(page, name);

  const row = page.getByRole('row', { name: new RegExp(name) });
  await expect(row.getByText('Internal')).toBeVisible();
  await expect(row.getByText('Built-in engine')).toBeVisible();
});

test('refuses a name the deployment already uses, and says so on the form', async ({ page }) => {
  const name = uniqueName('bucket');
  await createInternalBucket(page, name);

  await page.getByRole('button', { name: 'New bucket' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Name', { exact: true }).fill(name);
  await dialog.getByRole('button', { name: 'Create bucket' }).click();

  await expect(dialog.getByRole('alert')).toContainText(/already taken/i);
  await expect(dialog).toBeVisible();
});

test('asks for a backend only for the external modes, and says when none is registered', async ({ page }) => {
  await page.goto('/buckets');
  await page.getByRole('button', { name: 'New bucket' }).click();

  const dialog = page.getByRole('dialog');
  await expect(dialog.getByLabel('Bucket on the backend')).toBeHidden();

  await dialog.getByRole('radio', { name: 'External, encrypted', exact: true }).check();
  // Either the backend picker or the explanation of why there is none — both are the
  // honest answer, and which one appears depends on whether a sibling case registered
  // a storage first.
  await expect(
    dialog.getByLabel('Bucket on the backend').or(dialog.getByText(/No back storage is registered/)),
  ).toBeVisible();
});
