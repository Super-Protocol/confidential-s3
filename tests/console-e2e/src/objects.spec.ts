import { createInternalBucket, expect, test, uniqueName } from './fixtures';

/**
 * The file browser, end to end: the console signs an ordinary S3 request to the gateway,
 * which provisions the bucket in Garage on first touch and serves the bytes back. Nothing
 * on this path is stubbed — if these pass, the browser works against a real data plane.
 */
test('uploads, lists, downloads and deletes an object', async ({ page }) => {
  const bucket = uniqueName('objects');
  await createInternalBucket(page, bucket);

  await page.getByRole('link', { name: bucket }).click();
  await expect(page.getByText('This bucket is empty')).toBeVisible();

  const body = 'confidential-s3 console e2e\n';
  await page.getByLabel('Files to upload').setInputFiles({
    name: 'notes.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from(body),
  });

  const row = page.getByRole('row', { name: /notes\.txt/ });
  await expect(row).toBeVisible();
  await expect(row.getByText(`${body.length} B`)).toBeVisible();

  const download = await Promise.all([
    page.waitForEvent('download'),
    row.getByRole('link', { name: 'Download notes.txt' }).click(),
  ]).then(([event]) => event);
  expect(download.suggestedFilename()).toBe('notes.txt');

  await row.getByRole('button', { name: 'Delete notes.txt' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Delete object' }).click();

  await expect(page.getByText('This bucket is empty')).toBeVisible();
});

test('navigates into a folder and back out again', async ({ page }) => {
  const bucket = uniqueName('folders');
  await createInternalBucket(page, bucket);
  await page.getByRole('link', { name: bucket }).click();

  await page.getByRole('button', { name: 'New folder' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Name', { exact: true }).fill('reports');
  await dialog.getByRole('button', { name: 'Create folder' }).click();
  await expect(dialog).toBeHidden();

  await page.getByRole('link', { name: 'reports' }).click();
  await expect(page).toHaveURL(/prefix=reports%2F/);

  // A file uploaded here belongs to the folder, and shows under its own short name.
  await page.getByLabel('Files to upload').setInputFiles({
    name: 'q3.csv',
    mimeType: 'text/csv',
    buffer: Buffer.from('a,b\n1,2\n'),
  });
  await expect(page.getByRole('row', { name: /q3\.csv/ })).toBeVisible();

  await page.getByRole('link', { name: 'Up one level' }).click();
  await expect(page.getByRole('link', { name: 'reports' })).toBeVisible();
  await expect(page.getByRole('row', { name: /q3\.csv/ })).toBeHidden();

  // The breadcrumb is the other way back in, and names the bucket at the root.
  await page.getByRole('link', { name: 'reports' }).click();
  await page.getByRole('link', { name: bucket }).click();
  await expect(page.getByRole('link', { name: 'reports' })).toBeVisible();
});
