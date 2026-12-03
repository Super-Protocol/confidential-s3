import {
  createInternalBucket,
  createLockedBucket,
  escapeForRegExp,
  expect,
  isoDaysFromNow,
  signInAsNewMember,
  test,
  uniqueName,
  uploadFile,
} from './fixtures';

/**
 * Object Lock from the console, end to end (ADR-002, SUP-995).
 *
 * Nothing here is stubbed. Every lock these cases set is written by the real gateway into
 * the real `object_retention` table and read back through the real retention verbs, so a
 * case that passes is a case where the data plane agreed — which is the only claim worth
 * making about a retention. The browser is the subject: what a human can see, set and be
 * refused.
 *
 * The one scenario deliberately absent is the governance bypass of a *delete*. The
 * gateway does not check `DeleteObjects` yet (SUP-993 owns that), so an assertion that a
 * bypassed delete succeeded would pass today for the wrong reason — it would pass without
 * the bypass too. The bypass of a *retention* is checked below and is real: the gateway
 * refuses it without `lock_bypass` and serves it with the credential the console mints for
 * exactly that.
 */

test('creates a locked bucket, says the flag is creation-time only, and shows its settings', async ({ page }) => {
  const bucket = uniqueName('locked');

  await page.goto('/buckets');
  await page.getByRole('button', { name: 'New bucket' }).click();
  const dialog = page.getByRole('dialog');

  // The restriction stated on the form rather than discovered later: a reader who
  // skipped it here would go looking for the setting on a bucket that can never have it.
  const flag = dialog.getByLabel('Enable Object Lock — only possible now');
  await expect(dialog.getByText(/cannot be turned on later/)).toBeVisible();
  await expect(dialog.getByLabel('Maximum retention period (days)')).toBeHidden();

  await dialog.getByLabel('Name', { exact: true }).fill(bucket);
  await dialog.getByRole('radio', { name: 'Internal', exact: true }).check();
  await flag.check();

  // ADR-002 §6.1's recommendation: a finite ceiling by default, not "unlimited".
  await expect(dialog.getByLabel('Maximum retention period (days)')).toHaveValue('365');
  await dialog.getByLabel('Maximum retention period (days)').fill('60');
  await dialog.getByLabel('Lock every new object by default').check();
  await dialog.getByLabel('Default retention mode').selectOption('GOVERNANCE');
  await dialog.getByLabel('Default retention length (days)').fill('30');
  await dialog.getByRole('button', { name: 'Create bucket' }).click();
  await expect(dialog).toBeHidden();

  // Visible in the list beside the mode, because whether a bucket can hold a retention
  // at all is fixed at creation.
  await expect(page.getByRole('row', { name: new RegExp(bucket) }).getByText('Lock', { exact: true })).toBeVisible();

  await page.getByRole('link', { name: bucket }).click();
  await expect(page.getByText('60 day(s)')).toBeVisible();
  await expect(page.getByText(/Governance for 30 day\(s\)/)).toBeVisible();
  // The subset, said where it is used (ADR-002 §1.2).
  await expect(page.getByText(/one version per key/).first()).toBeVisible();
});

test('says locking cannot be enabled on a bucket that was created without it', async ({ page }) => {
  const bucket = uniqueName('plain');
  await createInternalBucket(page, bucket);
  await page.getByRole('link', { name: bucket }).click();

  // No lock card at all, no lock column: a screen with nothing to say about Object Lock
  // says nothing, rather than showing an empty one.
  await expect(page.getByRole('columnheader', { name: 'Object Lock' })).toHaveCount(0);
  await expect(page.getByRole('heading', { name: 'Object Lock' })).toHaveCount(0);
});

test("shows the lock the bucket's default rule put on an upload, and refuses to delete it", async ({ page }) => {
  const bucket = uniqueName('worm');
  const key = 'invoice.txt';
  await createLockedBucket(page, bucket, { maxRetentionDays: 365, defaultRetention: { mode: 'GOVERNANCE', days: 30 } });

  await page.getByRole('link', { name: bucket }).click();
  await uploadFile(page, key, 'locked by the default rule\n');

  // The lock was written by the gateway, not by this test: the upload carried no lock
  // header, so the row below is the bucket's own default rule applied to it.
  const row = page.getByRole('row', { name: new RegExp(escapeForRegExp(key)) });
  await expect(row.getByText(/Governance ·/)).toBeVisible();

  await row.getByRole('button', { name: `Delete ${key}` }).click();
  const refusal = page.getByRole('dialog');
  // The whole of ADR-002 §7's other half: the data plane answers an opaque `403`, and the
  // console — which authenticates a human — says what holds the object and until when.
  await expect(refusal.getByRole('heading', { name: `${key} is locked` })).toBeVisible();
  await expect(refusal.getByText(/A Governance retention holds it until/)).toBeVisible();
  await expect(refusal.getByText(/Access ?Denied/i)).toHaveCount(0);
  await refusal.getByRole('button', { name: 'Cancel' }).click();

  // Still there, and the refusal did not take the browser anywhere.
  await expect(row).toBeVisible();
});

test('refuses an upload over a locked object, and explains that too', async ({ page }) => {
  const bucket = uniqueName('overwrite');
  const key = 'ledger.txt';
  await createLockedBucket(page, bucket, { defaultRetention: { mode: 'GOVERNANCE', days: 30 } });

  await page.getByRole('link', { name: bucket }).click();
  await uploadFile(page, key, 'first write\n');

  // This refusal is the gateway's, not a pre-check: `PutObject` over a protected key is
  // ADR-002 §6's overwrite case, and it comes back through the upload's own error toast.
  await page.getByLabel('Files to upload').setInputFiles({
    name: key,
    mimeType: 'text/plain',
    buffer: Buffer.from('second write\n'),
  });
  await expect(page.getByText(/cannot be overwritten/)).toBeVisible();
  await expect(page.getByText(/retention holds it until/)).toBeVisible();
});

test('sets a retention through the dialog and reports back what the data plane stored', async ({ page }) => {
  const bucket = uniqueName('retain');
  const key = 'report.txt';
  await createLockedBucket(page, bucket, { maxRetentionDays: 365 });

  await page.getByRole('link', { name: bucket }).click();
  await uploadFile(page, key, 'not locked yet\n');

  const row = page.getByRole('row', { name: new RegExp(escapeForRegExp(key)) });
  await expect(row.getByText('Not locked')).toBeVisible();

  await row.getByRole('button', { name: `Object Lock for ${key}` }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Retain until (UTC)').fill(isoDaysFromNow(10));
  await dialog.getByRole('button', { name: 'Set retention' }).click();

  // The dialog's own state comes from a read-back through the retention verb, so this
  // asserts that the gateway stored it — "set the lock, then verify" (ADR-002 §6).
  await expect(dialog.getByText(/Governance retention holds this object until/)).toBeVisible();
  await dialog.getByRole('button', { name: 'Done' }).click();
  await expect(row.getByText(/Governance ·/)).toBeVisible();
});

test('refuses a retention past the bucket ceiling, and names the ceiling', async ({ page }) => {
  const bucket = uniqueName('ceiling');
  const key = 'capped.txt';
  await createLockedBucket(page, bucket, { maxRetentionDays: 30 });

  await page.getByRole('link', { name: bucket }).click();
  await uploadFile(page, key, 'bytes\n');

  const row = page.getByRole('row', { name: new RegExp(escapeForRegExp(key)) });
  await row.getByRole('button', { name: `Object Lock for ${key}` }).click();
  const dialog = page.getByRole('dialog');

  // The form's own `max` states it before a request is made, and the control plane
  // states it again if one is — ADR-002 §6.1 makes this the one refusal that says why.
  await expect(dialog.getByText(/at most 30 day\(s\) from now/)).toBeVisible();
  await expect(dialog.getByLabel('Retain until (UTC)')).toHaveAttribute('max', isoDaysFromNow(30));

  // Past the ceiling on purpose, with the input's own validation out of the way.
  await dialog.getByLabel('Retain until (UTC)').evaluate((input) => input.removeAttribute('max'));
  await dialog.getByLabel('Retain until (UTC)').fill(isoDaysFromNow(400));
  await dialog.getByRole('button', { name: 'Set retention' }).click();

  await expect(dialog.getByRole('alert')).toContainText('30 day(s)');
  await expect(dialog.getByRole('alert')).toContainText('maximum retention period');
});

test('places a legal hold, which outlives nothing and is cleared only by turning it off', async ({ page }) => {
  const bucket = uniqueName('hold');
  const key = 'held.txt';
  await createLockedBucket(page, bucket);

  await page.getByRole('link', { name: bucket }).click();
  await uploadFile(page, key, 'bytes\n');

  const row = page.getByRole('row', { name: new RegExp(escapeForRegExp(key)) });
  await row.getByRole('button', { name: `Object Lock for ${key}` }).click();
  const dialog = page.getByRole('dialog');

  await dialog.getByRole('button', { name: 'Place legal hold' }).click();
  await expect(dialog.getByText('Currently on.')).toBeVisible();
  await dialog.getByRole('button', { name: 'Done' }).click();
  await expect(row.getByText('Legal hold')).toBeVisible();

  // A hold protects on its own, with no retention anywhere near it.
  await row.getByRole('button', { name: `Delete ${key}` }).click();
  const refusal = page.getByRole('dialog');
  await expect(refusal.getByText(/A legal hold is on/)).toBeVisible();
  // ADR-002 §6: a hold is not bypassable, so an admin facing one is not offered an
  // override either.
  await expect(refusal.getByText('Override the retention and delete')).toHaveCount(0);
  await refusal.getByRole('button', { name: 'Cancel' }).click();

  await row.getByRole('button', { name: `Object Lock for ${key}` }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Clear legal hold' }).click();
  await expect(page.getByRole('dialog').getByText('Currently off.')).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Done' }).click();

  // Cleared, and therefore deletable again — the delete is the proof, not the badge.
  await expect(row.getByText('Not locked')).toBeVisible();
  await row.getByRole('button', { name: `Delete ${key}` }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Delete object' }).click();
  await expect(page.getByText('This bucket is empty')).toBeVisible();
});

test('bypasses a GOVERNANCE retention as a deliberate second step, with a credential of its own', async ({ page }) => {
  const bucket = uniqueName('bypass');
  const key = 'early.txt';
  await createLockedBucket(page, bucket, { defaultRetention: { mode: 'GOVERNANCE', days: 30 } });

  await page.getByRole('link', { name: bucket }).click();
  await uploadFile(page, key, 'locked for thirty days\n');

  const row = page.getByRole('row', { name: new RegExp(escapeForRegExp(key)) });
  await row.getByRole('button', { name: `Object Lock for ${key}` }).click();
  const dialog = page.getByRole('dialog');

  // Closed by default. ADR-002 §6 makes relaxing a retention separately grantable, so the
  // console treats it as a separate decision rather than a checkbox beside Save.
  const override = dialog.getByText('Override this Governance retention');
  await expect(override).toBeVisible();
  await expect(dialog.getByRole('button', { name: 'Override retention' })).toBeHidden();

  await override.click();
  // No date: lift it entirely. The gateway refuses this without `lock_bypass`, so it
  // succeeding is evidence that the bypass credential was the one that signed it.
  await dialog.getByRole('button', { name: 'Override retention' }).click();
  await expect(dialog.getByText('This object carries no Object Lock.')).toBeVisible();
  await dialog.getByRole('button', { name: 'Done' }).click();

  await expect(row.getByText('Not locked')).toBeVisible();
  await row.getByRole('button', { name: `Delete ${key}` }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Delete object' }).click();
  await expect(page.getByText('This bucket is empty')).toBeVisible();
});

test('will not shorten a COMPLIANCE retention for anyone, bypass or not', async ({ page }) => {
  const bucket = uniqueName('compliance');
  const key = 'sealed.txt';
  await createLockedBucket(page, bucket, {
    maxRetentionDays: 365,
    defaultRetention: { mode: 'COMPLIANCE', days: 60 },
  });

  await page.getByRole('link', { name: bucket }).click();
  await uploadFile(page, key, 'sealed\n');

  const row = page.getByRole('row', { name: new RegExp(escapeForRegExp(key)) });
  await row.getByRole('button', { name: `Object Lock for ${key}` }).click();
  const dialog = page.getByRole('dialog');

  // The sentence ADR-002 §11 bounds the feature with, in the console: no override is
  // offered, and the Governance option is not available to switch down to.
  await expect(dialog.getByText('Override this Governance retention')).toHaveCount(0);
  await expect(dialog.getByRole('radio', { name: 'Governance' })).toBeDisabled();
  await expect(dialog.getByText(/annot be shortened or removed before its date/).first()).toBeVisible();

  // Extending it is not a relaxation and is allowed; shortening it is refused by the
  // gateway, whatever the console offers.
  const date = dialog.getByLabel('Retain until (UTC)');
  await expect(date).toHaveAttribute('min', isoDaysFromNow(60));
  await date.evaluate((input) => input.removeAttribute('min'));
  await date.fill(isoDaysFromNow(5));
  await dialog.getByRole('button', { name: 'Extend retention' }).click();
  await expect(dialog.getByRole('alert')).toContainText('cannot be shortened or removed');
});

test('offers the lock grants on a lock-enabled bucket and nowhere else', async ({ page }) => {
  const locked = uniqueName('grants-locked');
  const plain = uniqueName('grants-plain');
  await createLockedBucket(page, locked);
  await createInternalBucket(page, plain);

  const account = uniqueName('lock-key');
  await page.goto('/service-accounts');
  await page.getByRole('button', { name: 'New access key' }).click();
  const form = page.getByRole('dialog');
  await form.getByLabel('Name', { exact: true }).fill(account);
  await form.getByRole('button', { name: 'Create', exact: true }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'I have copied it' }).click();

  await page.getByRole('link', { name: account }).click();

  // A lock grant on a bucket with no locking would be a grant with nothing behind it:
  // every verb it covers answers 400 or 404 there (ADR-002 §2).
  const lockedCard = page.locator('form').filter({ has: page.getByRole('button', { name: `Save ${locked}` }) });
  const plainCard = page.locator('form').filter({ has: page.getByRole('button', { name: `Save ${plain}` }) });

  await expect(lockedCard.getByLabel('Set locks')).toBeVisible();
  await expect(lockedCard.getByLabel('Bypass governance')).toBeVisible();
  await expect(plainCard.getByLabel('Set locks')).toHaveCount(0);

  await lockedCard.getByLabel('Read locks').check();
  await lockedCard.getByLabel('Set locks').check();
  await lockedCard.getByRole('button', { name: `Save ${locked}` }).click();
  await expect(page.getByText(`Grants for ${locked} saved.`)).toBeVisible();

  await page.reload();
  await expect(lockedCard.getByLabel('Read locks')).toBeChecked();
  await expect(lockedCard.getByLabel('Set locks')).toBeChecked();
  await expect(lockedCard.getByLabel('Bypass governance')).not.toBeChecked();
});

test('does not offer a user the bypass grant, and keeps one an admin set', async ({ page, browser }) => {
  const bucket = uniqueName('grants-role');
  const account = uniqueName('bypass-key');
  await createLockedBucket(page, bucket);

  await page.goto('/service-accounts');
  await page.getByRole('button', { name: 'New access key' }).click();
  const form = page.getByRole('dialog');
  await form.getByLabel('Name', { exact: true }).fill(account);
  await form.getByRole('button', { name: 'Create', exact: true }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'I have copied it' }).click();
  await page.getByRole('link', { name: account }).click();

  const card = page.locator('form').filter({ has: page.getByRole('button', { name: `Save ${bucket}` }) });
  await card.getByLabel('Delete', { exact: true }).check();
  await card.getByLabel('Bypass governance').check();
  await card.getByRole('button', { name: `Save ${bucket}` }).click();
  await expect(page.getByText(`Grants for ${bucket} saved.`)).toBeVisible();

  const { context, page: member } = await signInAsNewMember(page, browser, 'user');
  try {
    await member.goto('/service-accounts');
    await member.getByRole('link', { name: account }).click();
    const memberCard = member.locator('form').filter({ has: member.getByRole('button', { name: `Save ${bucket}` }) });

    // No checkbox: a grant carrying `lock_bypass` is an S3 key that overrides a
    // GOVERNANCE retention from any client, so an admin-only override in the file
    // browser would protect nothing if this were tickable.
    await expect(memberCard.getByLabel('Set locks')).toBeVisible();
    await expect(memberCard.getByLabel('Bypass governance')).toHaveCount(0);
    // Visible all the same, as a kept badge — "nothing ticked" must never mean "nothing
    // granted" without saying so.
    await expect(memberCard.getByText('Also granted, and kept by a save:')).toBeVisible();
    await expect(memberCard.getByText('lock_bypass')).toBeVisible();

    // And a save by the member keeps it rather than dropping it on the floor.
    await memberCard.getByLabel('Read', { exact: true }).check();
    await memberCard.getByRole('button', { name: `Save ${bucket}` }).click();
    await expect(member.getByText(`Grants for ${bucket} saved.`)).toBeVisible();
    await member.reload();
    await expect(memberCard.getByText('lock_bypass')).toBeVisible();
    await expect(memberCard.getByLabel('Read', { exact: true })).toBeChecked();
  } finally {
    await context.close();
  }

  // The admin's view still shows it as a ticked checkbox rather than a badge. Navigated
  // rather than reloaded: inviting the member above left this page on the roster.
  await page.goto('/service-accounts');
  await page.getByRole('link', { name: account }).click();
  await expect(card.getByLabel('Bypass governance')).toBeChecked();
});

test('lets a user set a lock and never offers them the override', async ({ page, browser }) => {
  const bucket = uniqueName('roles');
  const key = 'member.txt';
  await createLockedBucket(page, bucket, { defaultRetention: { mode: 'GOVERNANCE', days: 30 } });

  await page.getByRole('link', { name: bucket }).click();
  await uploadFile(page, key, 'written by the admin\n');

  const { context, page: member } = await signInAsNewMember(page, browser, 'user');
  try {
    await member.goto('/buckets');
    await member.getByRole('link', { name: bucket }).click();

    const row = member.getByRole('row', { name: new RegExp(escapeForRegExp(key)) });
    // A `user` sees the lock and may set one: the control plane's bucket and object
    // routes are open to both roles, and hiding them would be the console inventing a
    // restriction the API does not have.
    await expect(row.getByText(/Governance ·/)).toBeVisible();
    await row.getByRole('button', { name: `Object Lock for ${key}` }).click();
    const dialog = member.getByRole('dialog');
    await expect(dialog.getByRole('button', { name: 'Extend retention' })).toBeVisible();
    await expect(dialog.getByRole('button', { name: 'Place legal hold' })).toBeVisible();

    // The one thing the role decides (ADR-002 §6).
    await expect(dialog.getByText('Override this Governance retention')).toHaveCount(0);
    await expect(dialog.getByText(/Overriding a Governance retention needs the admin role/)).toBeVisible();
    await dialog.getByRole('button', { name: 'Done' }).click();

    await row.getByRole('button', { name: `Delete ${key}` }).click();
    const refusal = member.getByRole('dialog');
    await expect(refusal.getByText(/An admin can override it; your role cannot/)).toBeVisible();
    await expect(refusal.getByText('Override the retention and delete')).toHaveCount(0);
  } finally {
    await context.close();
  }
});

test('refuses to delete a bucket that still holds a locked object', async ({ page }) => {
  const bucket = uniqueName('bucket-guard');
  await createLockedBucket(page, bucket, { defaultRetention: { mode: 'GOVERNANCE', days: 30 } });

  await page.getByRole('link', { name: bucket }).click();
  await uploadFile(page, 'kept.txt', 'kept\n');

  await page.goto('/buckets');
  const row = page.getByRole('row', { name: new RegExp(bucket) });
  await row.getByRole('button', { name: `Delete ${bucket}` }).click();

  const dialog = page.getByRole('dialog');
  // Stated before the attempt, and again by the control plane after it: a lock one
  // bucket deletion away from gone is not a lock.
  await expect(dialog.getByText(/refused while any object in it is still under a retention/)).toBeVisible();
  await dialog.getByRole('button', { name: 'Delete bucket' }).click();
  await expect(dialog.getByRole('alert')).toContainText(/under an Object Lock retention or legal hold/);
  await expect(dialog).toBeVisible();
});
