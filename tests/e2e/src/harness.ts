/**
 * Wiring for the end-to-end suite: S3 clients built from the seeded service accounts,
 * and the handful of helpers the specs share.
 *
 * The credentials are derived exactly as the console would derive them — an access key
 * is the base64 envelope of the service-account id, and the secret is
 * `HMAC-SHA256(salt, access_key)` — so the SDK signs with a credential nobody special-
 * cased for the tests.
 *
 * `run.sh` supplies the endpoints; these tests are meant to be run through it.
 */

import { S3Client } from '@aws-sdk/client-s3';
import { deriveSecretKey, encodeAccessKey } from '@confidential-s3/contracts';
import { EXTERNAL_BUCKETS } from './external-fixture.mjs';

/** Ids seeded by `seed.sql`, repeated here so a spec can name what it is asserting on. */
export const SEED = {
  workspace: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
  buckets: {
    photos: 'a0000000-0000-4000-8000-000000000001',
    archive: 'a0000000-0000-4000-8000-000000000002',
    ungranted: 'a0000000-0000-4000-8000-000000000003',
    otherTenantPhotos: 'b0000000-0000-4000-8000-000000000001',
    /** Created with Object Lock on and a 365-day retention ceiling (ADR-002). */
    vault: 'a0000000-0000-4000-8000-000000000004',
  },
} as const;

/** The external buckets, seeded by `bootstrap-external.mjs` from the shared fixture. */
export const EXTERNAL = Object.fromEntries(EXTERNAL_BUCKETS.map((bucket) => [bucket.name, bucket])) as Record<
  'outsourced' | 'adopted' | 'sealed' | 'outsourced-vault' | 'sealed-vault',
  (typeof EXTERNAL_BUCKETS)[number]
>;

/**
 * The lock-enabled buckets, one per bucket mode (ADR-002 §9).
 *
 * The enforcement suite runs over this list for the same reason the CRUD suite runs over
 * {@link SERVED_BUCKETS}: a refusal that holds on `internal` and not on `external` is the
 * feature not working, and the only way to know is to ask all three the same questions.
 * `external_encrypted` is the one whose refusal is *inside* the index transaction rather
 * than before the forward, so it is the one most likely to drift.
 */
export const LOCK_BUCKETS = [
  { mode: 'internal', bucket: 'vault' },
  { mode: 'external', bucket: 'outsourced-vault' },
  { mode: 'external-encrypted', bucket: 'sealed-vault' },
] as const;

/**
 * The buckets the object API is exercised against, one per mode.
 *
 * Everything in the v1 subset has to behave identically whichever it is: the mode decides
 * where the bytes land and in what shape, and nothing else (ADR-001 §3). So the CRUD,
 * multipart and presigned suites run three times, over this list, rather than testing
 * each mode separately and hoping they stayed in agreement.
 *
 * `external_encrypted` earns its place here more than the others: it is the one mode the
 * gateway *serves* rather than proxies — its listings come from the Postgres index and
 * its bytes are sealed on the way past — so "the same suite passes" is the whole claim.
 */
export const SERVED_BUCKETS = [
  { mode: 'internal', bucket: 'photos' },
  { mode: 'external', bucket: EXTERNAL.outsourced.name },
  { mode: 'external-encrypted', bucket: EXTERNAL.sealed.name },
] as const;

/** The seeded service accounts and what each was granted. */
export const ACCOUNTS = {
  /**
   * read/write/delete/list on `photos`, read/list on `archive`, and on `vault`
   * everything including all three Object Lock actions.
   */
  full: { id: '11111111-1111-4111-8111-111111111111', salt: 'salt-full' },
  /**
   * read/list on `photos`; read/write/list on `vault` with **no** lock action, which is
   * what makes it the control for every lock refusal.
   */
  readonly: { id: '22222222-2222-4222-8222-222222222222', salt: 'salt-readonly' },
  /** A valid credential with no grants at all. */
  none: { id: '33333333-3333-4333-8333-333333333333', salt: 'salt-none' },
  /** Another tenant, owning its own bucket that is also called `photos`. */
  otherTenant: { id: '44444444-4444-4444-8444-444444444444', salt: 'salt-other' },
  /** Grants in the database, but the account is switched off. */
  disabled: { id: '55555555-5555-4555-8555-555555555555', salt: 'salt-disabled' },
  /** Confined in simple mode to `EXPECTED_DIGEST`; read/write/list on `photos`. */
  confined: { id: '66666666-6666-4666-8666-666666666666', salt: 'salt-confined' },
  /**
   * Confined on `photos` by a condition the engine cannot evaluate, and unconfined on
   * `archive`. The shape that used to answer 500 instead of denying.
   */
  broken: { id: '77777777-7777-4777-8777-777777777777', salt: 'salt-broken' },
  /** Confined in advanced mode by the tenant's own Rego; full grants on `photos`. */
  advanced: { id: '88888888-8888-4888-8888-888888888888', salt: 'salt-advanced' },
  /**
   * Everything the full account has on the three lock buckets **except** `lock_bypass`.
   * The control for every bypass case: it may write, delete and set locks, and still
   * cannot relax a GOVERNANCE retention (ADR-002 §4).
   */
  vaultWriter: { id: '12121212-1212-4212-8212-121212121212', salt: 'salt-vault-writer' },
} as const;

/** The digest the confined accounts' policies name, as `seed.sql` writes it. */
export const EXPECTED_DIGEST = 'sha256:9f2c4e1a';

export const REGION = 'us-east-1';

function endpoint(name: 'E2E_ENDPOINT' | 'E2E_GARAGE_ENDPOINT' | 'E2E_EXTERNAL_ENDPOINT'): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`${name} is not set — run this suite through tests/e2e/run.sh`);
  }
  return value;
}

export const gatewayEndpoint = (): string => endpoint('E2E_ENDPOINT');

export type Credentials = { accessKeyId: string; secretAccessKey: string };

/**
 * How a caller carries attestation: the evidence token and the URL to dereference it
 * against travel inside the access key itself (ADR-001 §2), so the SDK signing the
 * request knows nothing about any of it.
 */
export type Attestation = { token: string; source: string };

/** The access/secret pair the console would hand a service account's owner. */
export function credentialsFor(account: { id: string; salt: string }, attestation?: Attestation): Credentials {
  const accessKeyId = encodeAccessKey({
    saId: account.id,
    ...(attestation ? { evidenceToken: attestation.token, evidenceSource: attestation.source } : {}),
  });
  return { accessKeyId, secretAccessKey: deriveSecretKey(accessKeyId, account.salt) };
}

/**
 * An S3 client pointed at the gateway.
 *
 * Path style, because the suite reaches the gateway over an IP address and virtual-host
 * addressing would need wildcard DNS. The gateway understands both; the parsing side of
 * virtual-host addressing is covered by unit tests.
 */
export function clientFor(account: { id: string; salt: string }, attestation?: Attestation): S3Client {
  return new S3Client({
    region: REGION,
    endpoint: gatewayEndpoint(),
    forcePathStyle: true,
    credentials: credentialsFor(account, attestation),
  });
}

/** A client talking straight to the storage engine, to check what actually landed. */
export function engineClient(): S3Client {
  return new S3Client({
    region: 'garage',
    endpoint: endpoint('E2E_GARAGE_ENDPOINT'),
    forcePathStyle: true,
    credentials: {
      accessKeyId: process.env.E2E_ENGINE_ACCESS_KEY ?? '',
      secretAccessKey: process.env.E2E_ENGINE_SECRET_KEY ?? '',
    },
  });
}

/**
 * A client talking straight to the external backend, as its owner would.
 *
 * This is the tenant's own view of their S3: it is how the suite puts content there
 * before Confidential S3 has seen it, and how it checks that what went through the
 * gateway really landed on the backend and not in the internal engine.
 */
export function backendClient(): S3Client {
  return new S3Client({
    region: 'us-east-1',
    endpoint: endpoint('E2E_EXTERNAL_ENDPOINT'),
    forcePathStyle: true,
    credentials: {
      accessKeyId: process.env.E2E_EXTERNAL_ACCESS_KEY ?? '',
      secretAccessKey: process.env.E2E_EXTERNAL_SECRET_KEY ?? '',
    },
  });
}

/** What an AWS SDK error turns into once you strip the SDK's wrapping. */
export type S3Failure = {
  name: string;
  code: string | undefined;
  status: number | undefined;
  message: string | undefined;
};

/** Run `operation`, expecting it to fail, and return the S3 error it failed with. */
export async function failure(operation: Promise<unknown>): Promise<S3Failure> {
  try {
    await operation;
  } catch (error) {
    const err = error as { name?: string; message?: string; $metadata?: { httpStatusCode?: number } };
    return {
      name: err.name ?? 'Unknown',
      code: (error as { Code?: string }).Code ?? err.name,
      status: err.$metadata?.httpStatusCode,
      // ADR-002 §7 makes the *message* the contract for the refusals that name a field —
      // the retention ceiling says which ceiling, because the caller can act on it. A
      // helper that dropped it could only assert the status code, which those rows share
      // with every other wrong value.
      message: err.message,
    };
  }
  throw new Error('expected the operation to be refused, but it succeeded');
}

/** Collect a streamed S3 body into a Buffer. */
export async function body(stream: unknown): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of stream as AsyncIterable<Uint8Array>) {
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

/** Deterministic filler, so a range read can be checked against what was written. */
export function filler(size: number): Buffer {
  const buffer = Buffer.allocUnsafe(size);
  for (let i = 0; i < size; i += 1) {
    buffer[i] = i % 251;
  }
  return buffer;
}
