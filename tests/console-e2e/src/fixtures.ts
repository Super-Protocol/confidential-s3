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
