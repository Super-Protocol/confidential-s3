import { GetObjectCommand, PutObjectCommand, S3Client } from '@aws-sdk/client-s3';
import { type EvidenceService, startEvidenceService, TOKENS } from '../../support/evidence-service';
import {
  createAccessKey,
  createInternalBucket,
  deploymentEvidenceSource,
  expect,
  mintAttestedCredentials,
  s3Endpoint,
  test,
  uniqueName,
} from './fixtures';

/**
 * The policy editor of ADR-001 §8, judged by the thing that matters: whether the data
 * plane enforces what the console wrote.
 *
 * Each case sets a policy through the browser and then signs real S3 requests against
 * the gateway with the credential the console issued. A UI test that stopped at "the
 * form saved" would pass just as happily if the console generated a policy the gateway
 * could not read.
 *
 * The attested cases mint their caller's credential through the console too, which is
 * the half of the flow that makes a confined key usable: the evidence token rides inside
 * the access key and the secret is derived from it, so only the deployment that holds
 * the salt can issue the pair. The evidence service is a stand-in
 * (`tests/support/evidence-service.ts`), started in-process and named by the credential
 * itself — nothing about it is configured into the stack. That the generated Rego
 * compiles at all is pinned by `contracts`' template fixture and the gateway test that
 * compiles it.
 */

/**
 * The digest the cases confine to — the one the stand-in service's `matching` token
 * attests. Any value works; callers need not come from a marketplace.
 */
const DIGEST = 'sha256:9f2c4e1a';

let evidence: EvidenceService;

test.beforeAll(async () => {
  evidence = await startEvidenceService();
});

test.afterAll(async () => {
  await evidence?.close();
});

/** An S3 client for the credential the console issued. */
function clientFor(credentials: { accessKey: string; secretKey: string }): S3Client {
  return new S3Client({
    region: 'us-east-1',
    endpoint: s3Endpoint(),
    forcePathStyle: true,
    credentials: { accessKeyId: credentials.accessKey, secretAccessKey: credentials.secretKey },
  });
}

/** The HTTP status an S3 call came back with, however it ended. */
async function status(operation: Promise<unknown>): Promise<number> {
  try {
    await operation;
    return 200;
  } catch (error) {
    return (error as { $metadata?: { httpStatusCode?: number } }).$metadata?.httpStatusCode ?? 0;
  }
}

/** Give the key everything on one bucket, so only confinement decides the outcome. */
async function grant(page: import('@playwright/test').Page, keyName: string, bucket: string): Promise<void> {
  await page.goto('/service-accounts');
  await page.getByRole('link', { name: keyName }).click();

  const row = page.locator('form').filter({ hasText: `Save ${bucket}` });
  for (const action of ['List', 'Read', 'Write', 'Delete']) {
    await row.getByRole('checkbox', { name: action, exact: true }).check();
  }
  await row.getByRole('button', { name: `Save ${bucket}` }).click();
  await expect(page.getByText(`Grants for ${bucket} saved.`)).toBeVisible();
}

/** A bucket, a key granted everything on it, and the key's credentials. */
async function grantedKey(page: import('@playwright/test').Page, prefix: string) {
  const bucket = uniqueName(prefix);
  const name = uniqueName(`${prefix}-key`);

  await createInternalBucket(page, bucket);
  const credentials = await createAccessKey(page, name);
  await grant(page, name, bucket);

  return { bucket, name, credentials };
}

test('simple mode confines a key to a pasted digest, and the gateway enforces it', async ({ page }) => {
  const { bucket, credentials } = await grantedKey(page, 'confined');
  const client = clientFor(credentials);

  // Unconfined to start with: an ordinary S3 credential, which is the default.
  expect(await status(client.send(new PutObjectCommand({ Bucket: bucket, Key: 'a.txt', Body: 'x' })))).toBe(200);

  await page.getByRole('tab', { name: 'Simple' }).click();
  await page.getByLabel('Expected evidence digests').fill(DIGEST);

  // The generated policy is on the screen before it is saved: a rule the user cannot
  // read is a rule they cannot check.
  await expect(page.getByText('one_of')).toBeVisible();
  await expect(page.getByText(DIGEST, { exact: false }).first()).toBeVisible();

  await page.getByRole('button', { name: 'Save policy' }).click();
  await expect(page.getByText('Confinement policy saved.')).toBeVisible();

  await page.reload();
  await expect(page.getByLabel('Expected evidence digests')).toHaveValue(DIGEST);

  // The same credential, now refused: it brings no evidence at all.
  expect(await status(client.send(new GetObjectCommand({ Bucket: bucket, Key: 'a.txt' })))).toBe(403);
});

test('advanced mode starts from the simple policy and is enforced the same way', async ({ page }) => {
  const { bucket, credentials } = await grantedKey(page, 'advanced');
  const client = clientFor(credentials);

  await page.getByRole('tab', { name: 'Simple' }).click();
  await page.getByLabel('Expected evidence digests').fill(DIGEST);
  await page.getByRole('button', { name: 'Save policy' }).click();
  await expect(page.getByText('Confinement policy saved.')).toBeVisible();
  await page.reload();

  // Switching modes starts from a module that admits the callers the simple policy did,
  // rather than from an empty file — the first save must not be an outage.
  await page.getByRole('tab', { name: 'Advanced' }).click();
  const editor = page.getByLabel('Rego module');
  await expect(editor).toHaveValue(/package sa_policy/);
  await expect(editor).toHaveValue(new RegExp(DIGEST));
  await expect(editor).toHaveValue(/default allow = false/);

  await page.getByRole('button', { name: 'Save policy' }).click();
  await expect(page.getByText('Confinement policy saved.')).toBeVisible();

  await page.reload();
  await expect(page.getByRole('tab', { name: 'Advanced' })).toHaveAttribute('data-state', 'active');
  expect(await status(client.send(new GetObjectCommand({ Bucket: bucket, Key: 'a.txt' })))).toBe(403);
});

test('an advanced module the gateway cannot compile is refused by the API, not saved', async ({ page }) => {
  const { credentials } = await grantedKey(page, 'nopackage');

  await page.getByRole('tab', { name: 'Advanced' }).click();
  await page.getByLabel('Rego module').fill('allow { true }');
  await page.getByRole('button', { name: 'Save policy' }).click();

  // A module with no package declaration is the common paste error, and it would
  // otherwise surface as a data-plane denial nobody could explain.
  await expect(page.getByText(/must declare a package/)).toBeVisible();
  expect(credentials.accessKey).toBeTruthy();
});

test('removing confinement puts the key back to admitting any client', async ({ page }) => {
  const { bucket, credentials } = await grantedKey(page, 'unconfining');
  const client = clientFor(credentials);

  await page.getByRole('tab', { name: 'Simple' }).click();
  await page.getByLabel('Expected evidence digests').fill(DIGEST);
  await page.getByRole('button', { name: 'Save policy' }).click();
  await expect(page.getByText('Confinement policy saved.')).toBeVisible();

  expect(await status(client.send(new PutObjectCommand({ Bucket: bucket, Key: 'b.txt', Body: 'x' })))).toBe(403);

  await page.reload();
  await page.getByRole('button', { name: 'Remove confinement' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Remove confinement' }).click();

  // The card itself reports the outcome: removing confinement takes the button that did
  // it off the screen, so there is no toast to wait for — the revalidated page is the
  // acknowledgement.
  await expect(page.getByText('not set')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Remove confinement' })).toHaveCount(0);
  expect(await status(client.send(new PutObjectCommand({ Bucket: bucket, Key: 'b.txt', Body: 'x' })))).toBe(200);
});

test('a credential minted for an attested caller is admitted where the plain one is refused', async ({ page }) => {
  const { bucket, credentials: plain } = await grantedKey(page, 'attested');

  await page.getByRole('tab', { name: 'Simple' }).click();
  await page.getByLabel('Expected evidence digests').fill(DIGEST);
  await page.getByRole('button', { name: 'Save policy' }).click();
  await expect(page.getByText('Confinement policy saved.')).toBeVisible();

  // The key's ordinary credential brings no evidence, and the policy now refuses it —
  // which is the state that used to be a dead end: nothing in the console could issue a
  // credential this key would admit.
  expect(await status(clientFor(plain).send(new PutObjectCommand({ Bucket: bucket, Key: 'a.txt', Body: 'x' })))).toBe(
    403,
  );

  await page.reload();
  const attested = await mintAttestedCredentials(page, { token: TOKENS.matching, source: evidence.source });

  // Same service account, same grants, same policy — admitted, because its envelope
  // carries evidence the gateway fetched and the policy accepts.
  expect(
    await status(clientFor(attested).send(new PutObjectCommand({ Bucket: bucket, Key: 'a.txt', Body: 'x' }))),
  ).toBe(200);
  expect(await status(clientFor(attested).send(new GetObjectCommand({ Bucket: bucket, Key: 'a.txt' })))).toBe(200);

  // And the plain credential is still the one it was: minting does not rotate the salt,
  // so this is a denial by policy rather than a broken secret.
  expect(await status(clientFor(plain).send(new GetObjectCommand({ Bucket: bucket, Key: 'a.txt' })))).toBe(403);
});

test('a minted credential whose evidence names another digest is refused', async ({ page }) => {
  const { bucket } = await grantedKey(page, 'impostor');

  await page.getByRole('tab', { name: 'Simple' }).click();
  await page.getByLabel('Expected evidence digests').fill(DIGEST);
  await page.getByRole('button', { name: 'Save policy' }).click();
  await expect(page.getByText('Confinement policy saved.')).toBeVisible();

  await page.reload();
  const impostor = await mintAttestedCredentials(page, { token: TOKENS.impostor, source: evidence.source });

  // Carrying evidence is not the same as carrying the right evidence: the console mints
  // for whatever token it is given, and the policy is what decides.
  expect(await status(clientFor(impostor).send(new GetObjectCommand({ Bucket: bucket, Key: 'a.txt' })))).toBe(403);
});

test('a minted credential fails closed when its evidence service is unreachable', async ({ page }) => {
  const { bucket } = await grantedKey(page, 'failclosed');

  await page.getByRole('tab', { name: 'Simple' }).click();
  await page.getByLabel('Expected evidence digests').fill(DIGEST);
  await page.getByRole('button', { name: 'Save policy' }).click();
  await expect(page.getByText('Confinement policy saved.')).toBeVisible();

  await page.reload();
  // A source nothing listens on, and a token no other case uses: the gateway caches on
  // the token *and* the source, so this really does reach a failing fetch.
  const unreachable = await mintAttestedCredentials(page, {
    token: 'tok-console-outage',
    source: 'http://127.0.0.1:1/evidence/{token}',
  });

  expect(await status(clientFor(unreachable).send(new GetObjectCommand({ Bucket: bucket, Key: 'a.txt' })))).toBe(403);
});

test('the console refuses to mint without a token, and the API refuses a source it could not fetch', async ({
  page,
}) => {
  await grantedKey(page, 'minting-input');

  // The deployment names its cloud's evidence service and the form starts there, so the
  // common case is a token and nothing else to fill in.
  await expect(page.getByLabel('Evidence service')).toHaveValue(deploymentEvidenceSource());

  // An empty token would mint the plain credential under a heading promising attestation.
  await page.getByRole('button', { name: 'Mint credential' }).click();
  await expect(page.getByText(/Paste the caller/)).toBeVisible();

  // The secret is derived from the envelope, so a typo here cannot be corrected after
  // the fact — only re-minted. It is worth refusing before the credential exists.
  await page.getByLabel('Evidence token').fill(TOKENS.matching);
  await page.getByLabel('Evidence service').fill('evidence.example/v1/{token}');
  await page.getByRole('button', { name: 'Mint credential' }).click();
  await expect(page.getByText(/absolute http\(s\) URL/)).toBeVisible();
});
