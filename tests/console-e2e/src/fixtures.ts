import { type Browser, type BrowserContext, test as base, expect, type Page } from '@playwright/test';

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

/** What `run.sh` gave the console as its deployment's evidence service. */
export function deploymentEvidenceSource(): string {
  const source = process.env.CONSOLE_E2E_EVIDENCE_SOURCE;
  if (!source) {
    throw new Error('CONSOLE_E2E_EVIDENCE_SOURCE is not set — run this suite through tests/console-e2e/run.sh');
  }
  return source;
}

/** The gateway's S3 endpoint, for the cases that check a policy the console just wrote. */
export function s3Endpoint(): string {
  const endpoint = process.env.CONSOLE_E2E_S3_ENDPOINT;
  if (!endpoint) {
    throw new Error('CONSOLE_E2E_S3_ENDPOINT is not set — run this suite through tests/console-e2e/run.sh');
  }
  return endpoint;
}

export type IssuedCredentials = { accessKey: string; secretKey: string };

/**
 * Read the display-once dialog and dismiss it.
 *
 * The secret exists nowhere else — only the salt is stored — so every case that needs to
 * sign a request has to capture it the moment it is minted, whichever flow minted it.
 */
export async function captureIssuedCredentials(page: Page): Promise<IssuedCredentials> {
  const shown = page.getByRole('dialog').filter({ hasText: 'Copy the secret key now' });
  await expect(shown).toBeVisible();
  const accessKey = await shown.getByTestId('access-key').innerText();
  const secretKey = await shown.getByTestId('secret-key').innerText();
  await shown.getByRole('button', { name: 'I have copied it' }).click();

  return { accessKey, secretKey };
}

/** Create an access key through the UI and return the credentials the dialog shows once. */
export async function createAccessKey(page: Page, name: string): Promise<IssuedCredentials> {
  await page.goto('/service-accounts');
  await page.getByRole('button', { name: 'New access key' }).click();

  const form = page.getByRole('dialog');
  await form.getByLabel('Name', { exact: true }).fill(name);
  await form.getByRole('button', { name: 'Create', exact: true }).click();

  return captureIssuedCredentials(page);
}

/**
 * Mint a credential carrying a caller's evidence, from the account's own page.
 *
 * The caller has to be on that page already: this is the other half of the confinement
 * flow and the card sits beside the policy editor, which is where a case that uses it
 * has just been.
 */
export async function mintAttestedCredentials(
  page: Page,
  evidence: { token: string; source: string },
): Promise<IssuedCredentials> {
  await page.getByLabel('Evidence token').fill(evidence.token);
  await page.getByLabel('Evidence service').fill(evidence.source);
  await page.getByRole('button', { name: 'Mint credential' }).click();

  return captureIssuedCredentials(page);
}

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

/** How a locked bucket is created: Object Lock, its ceiling and its default rule. */
export type LockOptions = {
  /** Days. Omitted leaves the form's own recommendation in place. */
  maxRetentionDays?: number;
  /** A default rule applied to every object written afterwards (ADR-002 §6). */
  defaultRetention?: { mode: 'GOVERNANCE' | 'COMPLIANCE'; days: number };
};

/**
 * Create an internal bucket *with* Object Lock, which is the only moment it can be set
 * (ADR-002 §10).
 */
export async function createLockedBucket(page: Page, name: string, options: LockOptions = {}): Promise<void> {
  await page.goto('/buckets');
  await page.getByRole('button', { name: 'New bucket' }).click();

  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Name', { exact: true }).fill(name);
  await dialog.getByRole('radio', { name: 'Internal', exact: true }).check();
  await dialog.getByLabel('Enable Object Lock — only possible now').check();

  if (options.maxRetentionDays !== undefined) {
    await dialog.getByLabel('Maximum retention period (days)').fill(String(options.maxRetentionDays));
  }
  if (options.defaultRetention) {
    await dialog.getByLabel('Lock every new object by default').check();
    await dialog.getByLabel('Default retention mode').selectOption(options.defaultRetention.mode);
    await dialog.getByLabel('Default retention length (days)').fill(String(options.defaultRetention.days));
  }

  await dialog.getByRole('button', { name: 'Create bucket' }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole('link', { name })).toBeVisible();
}

/** Upload one in-memory file into the folder currently being browsed. */
export async function uploadFile(page: Page, name: string, body: string): Promise<void> {
  await page.getByLabel('Files to upload').setInputFiles({
    name,
    mimeType: 'text/plain',
    buffer: Buffer.from(body),
  });
  await expect(page.getByRole('row', { name: new RegExp(escapeForRegExp(name)) })).toBeVisible();
}

/** `a.txt` holds a `.`, which a `RegExp` would otherwise read as "any character". */
export function escapeForRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** `YYYY-MM-DD`, `days` from now — what a `<input type="date">` takes. */
export function isoDaysFromNow(days: number): string {
  return new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
}

/**
 * Invite a member with the given role and sign them in, in a browser context of their
 * own. The caller closes the context.
 */
export async function signInAsNewMember(
  page: Page,
  browser: Browser,
  role: 'user' | 'admin',
): Promise<{ context: BrowserContext; page: Page; email: string }> {
  const email = `${uniqueName('member')}@example.com`;

  await page.goto('/users');
  await page.getByRole('button', { name: 'Invite member' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Email').fill(email);
  await dialog.getByRole('radio', { name: role, exact: true }).check();
  await dialog.getByRole('button', { name: 'Invite', exact: true }).click();

  const shown = page.getByRole('dialog').filter({ hasText: `Invite for ${email}` });
  const token = await shown.getByTestId('invite-token').innerText();
  await shown.getByRole('button', { name: 'Done' }).click();

  const context = await browser.newContext();
  const member = await context.newPage();
  await member.goto(`/activate?email=${encodeURIComponent(email)}`);
  await member.getByLabel('Token').fill(token);
  await member.getByLabel('New password', { exact: true }).fill('member-password-1');
  await member.getByLabel('Repeat password').fill('member-password-1');
  await member.getByRole('button', { name: 'Redeem and sign in' }).click();
  await expect(member.getByRole('heading', { name: 'Overview' })).toBeVisible();

  return { context, page: member, email };
}
