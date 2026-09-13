import { expect, test, uniqueName } from './fixtures';

test('registers a back storage and offers it when creating an external bucket', async ({ page }) => {
  const name = uniqueName('backend');

  await page.goto('/storages');
  await page.getByRole('button', { name: 'Register back storage' }).click();

  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Name', { exact: true }).fill(name);
  await dialog.getByLabel('Endpoint').fill('http://127.0.0.1:9000');
  await dialog.getByLabel('Access key ID').fill('AKIAEXAMPLE');
  await dialog.getByLabel('Secret access key').fill('secret-example-value');
  await dialog.getByRole('button', { name: 'Register' }).click();
  await expect(dialog).toBeHidden();

  const row = page.getByRole('row', { name: new RegExp(name) });
  await expect(row).toBeVisible();
  // Credentials are sealed on the way in; only the last four characters come back.
  await expect(row.getByText('••••MPLE')).toBeVisible();

  await page.goto('/buckets');
  await page.getByRole('button', { name: 'New bucket' }).click();
  const create = page.getByRole('dialog');
  await create.getByRole('radio', { name: 'External', exact: true }).check();
  await expect(create.getByLabel('Back storage')).toContainText(name);
});

test('invites a member, who redeems their token and sees a console without the roster', async ({ page, browser }) => {
  const email = `${uniqueName('member')}@example.com`;

  await page.goto('/users');
  await page.getByRole('button', { name: 'Invite member' }).click();

  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Email').fill(email);
  await dialog.getByRole('button', { name: 'Invite', exact: true }).click();

  const shown = page.getByRole('dialog').filter({ hasText: `Invite for ${email}` });
  const token = await shown.getByTestId('invite-token').innerText();
  await shown.getByRole('button', { name: 'Done' }).click();
  await expect(page.getByRole('row', { name: new RegExp(email) })).toBeVisible();

  // A second browser context, because the invited member is a different session.
  const context = await browser.newContext();
  const member = await context.newPage();
  await member.goto(`/activate?email=${encodeURIComponent(email)}`);
  await member.getByLabel('Token').fill(token);
  await member.getByLabel('New password', { exact: true }).fill('member-password-1');
  await member.getByLabel('Repeat password').fill('member-password-1');
  await member.getByRole('button', { name: 'Redeem and sign in' }).click();

  await expect(member.getByRole('heading', { name: 'Overview' })).toBeVisible();
  // A `user` cannot see or change the roster, in the API and therefore in the console.
  await expect(member.getByRole('link', { name: 'Members' })).toHaveCount(0);
  await expect(member.getByRole('link', { name: 'Buckets' })).toBeVisible();

  // Not merely unlinked: the roster is admin-only in the API, so typing the URL gets the
  // screen's error boundary rather than a page that quietly renders nothing.
  await member.goto('/users');
  await expect(member.getByText('This screen could not be loaded')).toBeVisible();

  await context.close();
});

test('changes the signed-in member’s password', async ({ page, browser }) => {
  const email = `${uniqueName('rotator')}@example.com`;

  await page.goto('/users');
  await page.getByRole('button', { name: 'Invite member' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Email').fill(email);
  await dialog.getByRole('button', { name: 'Invite', exact: true }).click();
  const token = await page
    .getByRole('dialog')
    .filter({ hasText: `Invite for ${email}` })
    .getByTestId('invite-token')
    .innerText();
  await page.getByRole('button', { name: 'Done' }).click();

  const context = await browser.newContext();
  const member = await context.newPage();
  await member.goto(`/activate?email=${encodeURIComponent(email)}`);
  await member.getByLabel('Token').fill(token);
  await member.getByLabel('New password', { exact: true }).fill('first-password-11');
  await member.getByLabel('Repeat password').fill('first-password-11');
  await member.getByRole('button', { name: 'Redeem and sign in' }).click();
  await expect(member.getByRole('heading', { name: 'Overview' })).toBeVisible();

  await member.goto('/settings');
  await member.getByLabel('Current password').fill('first-password-11');
  await member.getByLabel('New password', { exact: true }).fill('second-password-22');
  await member.getByLabel('Repeat new password').fill('second-password-22');
  await member.getByRole('button', { name: 'Change password' }).click();
  await expect(member.getByText('Password changed.')).toBeVisible();

  // A user is not offered the workspace rename, which is admin-only in the API.
  await expect(member.getByRole('button', { name: 'Save', exact: true })).toHaveCount(0);

  await context.close();
});
