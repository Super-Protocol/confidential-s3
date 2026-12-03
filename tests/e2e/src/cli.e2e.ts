/**
 * The Object Lock and versioning surface driven by the **real** clients: `aws s3api` and
 * `mc`.
 *
 * Why this file exists at all, when `object-lock.e2e.ts` and `versioning.e2e.ts` already
 * drive the same verbs through the AWS SDK: ADR-002's constraint is that the feature has
 * to look first-class *from outside*, and the only witnesses to that are the tools a
 * customer actually points at a bucket. They differ from the SDK in ways that have bitten
 * this surface before — the CLI sends `Content-MD5` and `x-amz-sdk-checksum-algorithm` on
 * the lock verbs, and `mc retention` reads `GetBucketVersioning` first and gives up if the
 * bucket is not versioned, which is the whole reason §1 exists.
 *
 * `run.sh` fetches both clients into `tests/e2e/.bin`. With `E2E_SKIP_CLI=1` they are
 * absent and every test here is skipped — loudly, because a quiet skip is how an
 * acceptance criterion stops being true without anyone noticing.
 */

import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { copyFileSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { ACCOUNTS, credentialsFor, gatewayEndpoint, LOCKED_BUCKETS, REGION, SERVED_BUCKETS } from './harness';

const run = promisify(execFile);

const AWS = process.env.E2E_AWS_CLI;
const MC = process.env.E2E_MC;

/** The credential the console would hand `salt-full`'s owner, as both clients take it. */
const { accessKeyId, secretAccessKey } = credentialsFor(ACCOUNTS.full);

const awsEnv = {
  ...process.env,
  AWS_ACCESS_KEY_ID: accessKeyId,
  AWS_SECRET_ACCESS_KEY: secretAccessKey,
  AWS_DEFAULT_REGION: REGION,
  // The suite reaches the gateway over 127.0.0.1, where `bucket.127.0.0.1` resolves to
  // nothing; the gateway understands both styles.
  AWS_S3_ADDRESSING_STYLE: 'path',
  AWS_EC2_METADATA_DISABLED: 'true',
  AWS_PAGER: '',
  // No `AWS_REQUEST_CHECKSUM_CALCULATION` here, on purpose. The CLI's default frames the
  // body as `STREAMING-UNSIGNED-PAYLOAD-TRAILER`, which the re-sign path used to forward
  // verbatim — and Garage refuses the literal ("Invalid content sha256 hash"), so every
  // `aws s3 cp` below failed and the suite had to ask for the plain hex SHA-256 instead.
  // SUP-999 decodes the framing at the gateway, and the whole point of this file is that
  // the tools work the way a customer runs them, with nothing exported first.
};

/** `aws s3 …` — the high-level commands, which print prose rather than JSON. */
async function awsS3(...args: string[]): Promise<string> {
  const { stdout, stderr } = await run(AWS as string, ['--endpoint-url', gatewayEndpoint(), 's3', ...args], {
    env: awsEnv,
  });
  return `${stdout}${stderr}`;
}

/** `aws s3api …`, with the JSON it prints parsed. */
async function aws<T = Record<string, unknown>>(...args: string[]): Promise<T> {
  const { stdout } = await run(AWS as string, ['--endpoint-url', gatewayEndpoint(), 's3api', ...args], {
    env: awsEnv,
  });
  return (stdout.trim() === '' ? {} : JSON.parse(stdout)) as T;
}

/** The same, expecting a refusal, and returning what the CLI printed about it. */
async function awsFailure(...args: string[]): Promise<string> {
  try {
    await aws(...args);
  } catch (error) {
    const err = error as { stderr?: string; stdout?: string; message?: string };
    return `${err.stderr ?? ''}${err.stdout ?? ''}${err.message ?? ''}`;
  }
  throw new Error(`expected 'aws s3api ${args.join(' ')}' to be refused, but it succeeded`);
}

/** A local file to upload, so neither client has to be driven through a pipe. */
const PAYLOAD_TEXT = 'cli bytes';
const payload = join(mkdtempSync(join(tmpdir(), 'cs3-cli-')), 'payload.txt');
writeFileSync(payload, PAYLOAD_TEXT);

/**
 * A file past the AWS CLI's 8 MiB multipart threshold, so `aws s3 cp` takes the
 * `CreateMultipartUpload` / `UploadPart` / `CompleteMultipartUpload` route rather than a
 * single `PutObject` (SUP-999). Pseudo-random rather than zeroes, so a truncated or
 * reordered part cannot compare equal by accident.
 */
const bigPayload = join(mkdtempSync(join(tmpdir(), 'cs3-cli-big-src-')), 'big.bin');
writeFileSync(bigPayload, randomBytes(12 * 1024 * 1024));

/** A throwaway config directory, so `mc` never reads or writes the user's own aliases. */
const mcConfigDir = process.env.E2E_MC_CONFIG_DIR ?? mkdtempSync(join(tmpdir(), 'cs3-mc-'));
const ALIAS = 'cs3';

async function mc(...args: string[]): Promise<string> {
  const { stdout } = await run(MC as string, ['--config-dir', mcConfigDir, '--json', ...args], {
    env: process.env,
  });
  return stdout;
}

const describeCli = AWS && MC ? describe : describe.skip;

if (!AWS || !MC) {
  console.warn('skipping the aws/mc specs: E2E_AWS_CLI and E2E_MC are not set (E2E_SKIP_CLI=1?)');
}

describeCli('the AWS CLI with nothing configured', () => {
  // SUP-999. The default `request_checksum_calculation = when_supported` frames the body
  // as `aws-chunked` and announces `x-amz-content-sha256:
  // STREAMING-UNSIGNED-PAYLOAD-TRAILER`; the gateway used to forward both, and Garage —
  // behind every `internal` bucket — reads the literal as a hex digest and refuses the
  // upload. So `aws s3 cp` did not work out of the box on two of the three modes, and the
  // workaround was an environment variable a customer has no reason to know about.
  //
  // Every mode, because the failure was per-backend: `external_encrypted` already decoded
  // the framing (it has to seal the plaintext), so a suite that only used that one would
  // have passed throughout.
  describe.each(SERVED_BUCKETS)('on a $mode bucket', ({ bucket }) => {
    it('aws s3 cp uploads and downloads the file unchanged', async () => {
      const key = `cli-default/${bucket}.txt`;
      await awsS3('cp', payload, `s3://${bucket}/${key}`);

      const readBack = join(mkdtempSync(join(tmpdir(), 'cs3-cli-down-')), 'payload.txt');
      await awsS3('cp', `s3://${bucket}/${key}`, readBack);
      expect(readFileSync(readBack, 'utf8')).toBe(PAYLOAD_TEXT);
    });

    it('aws s3 cp round-trips a file past the multipart threshold', async () => {
      // The CLI switches to multipart above 8 MiB, and real customer data is over that.
      // Three more things carry the checksum intent there: `CreateMultipartUpload`
      // announces the algorithm (`CRC64NVME`, which Garage does not know — it knows
      // CRC32, CRC32C, SHA1 and SHA256), every `UploadPart` sends that part's checksum in
      // a trailer, and `CompleteMultipartUpload` restates them in the part list. The
      // gateway answers all three itself, so the backend's own set of algorithms does not
      // decide which uploads work.
      const key = `cli-default/${bucket}-multipart.bin`;
      await awsS3('cp', bigPayload, `s3://${bucket}/${key}`);

      const readBack = join(mkdtempSync(join(tmpdir(), 'cs3-cli-big-')), 'big.bin');
      await awsS3('cp', `s3://${bucket}/${key}`, readBack);
      // Byte for byte, because a reassembled multipart object is exactly where a
      // mishandled part boundary would show up.
      expect(readFileSync(readBack).equals(readFileSync(bigPayload))).toBe(true);
    });

    it('aws s3 sync uploads a whole directory', async () => {
      // `sync` is the command that uploads many objects in one go, each one framed the
      // same way — and the one a customer reaches for first with real data.
      const source = mkdtempSync(join(tmpdir(), 'cs3-cli-sync-'));
      writeFileSync(join(source, 'one.txt'), 'first');
      writeFileSync(join(source, 'two.txt'), 'second');
      // One file over the multipart threshold, so `sync` exercises both upload shapes in
      // the one command a customer actually runs over a directory of real data.
      copyFileSync(bigPayload, join(source, 'big.bin'));

      const prefix = `cli-sync/${bucket}`;
      await awsS3('sync', source, `s3://${bucket}/${prefix}`);

      const listed = await awsS3('ls', '--recursive', `s3://${bucket}/${prefix}/`);
      expect(listed).toContain('one.txt');
      expect(listed).toContain('two.txt');
      expect(listed).toContain('big.bin');
    });
  });
});

describeCli('the AWS CLI against a lock-enabled bucket', () => {
  beforeAll(async () => {
    for (const { bucket } of LOCKED_BUCKETS) {
      // Clear any default retention rule another spec left behind: it applies to objects
      // created after it is set, and would put every key below under a `GOVERNANCE` lock.
      await aws(
        'put-object-lock-configuration',
        '--bucket',
        bucket,
        '--object-lock-configuration',
        JSON.stringify({ ObjectLockEnabled: 'Enabled' }),
      );
    }
  });

  describe.each(LOCKED_BUCKETS)('on a $mode bucket', ({ bucket }) => {
    const key = `cli/${bucket}.txt`;

    beforeAll(async () => {
      await awsS3('cp', payload, `s3://${bucket}/${key}`);
    });

    it('get-bucket-versioning says Enabled', async () => {
      const answer = await aws<{ Status?: string }>('get-bucket-versioning', '--bucket', bucket);
      expect(answer.Status).toBe('Enabled');
    });

    it('get-object-lock-configuration reports the bucket is locked', async () => {
      const answer = await aws<{ ObjectLockConfiguration?: { ObjectLockEnabled?: string } }>(
        'get-object-lock-configuration',
        '--bucket',
        bucket,
      );
      expect(answer.ObjectLockConfiguration?.ObjectLockEnabled).toBe('Enabled');
    });

    it('list-object-versions reports one latest version per key', async () => {
      const answer = await aws<{
        Versions?: { Key?: string; VersionId?: string; IsLatest?: boolean }[];
        DeleteMarkers?: unknown[];
      }>('list-object-versions', '--bucket', bucket, '--prefix', key);

      expect(answer.Versions).toHaveLength(1);
      expect(answer.Versions?.[0]?.Key).toBe(key);
      expect(answer.Versions?.[0]?.IsLatest).toBe(true);
      expect(answer.Versions?.[0]?.VersionId).toBeTruthy();
      expect(answer.DeleteMarkers ?? []).toHaveLength(0);
    });

    it('put/get-object-retention round-trips, Content-MD5 and all', async () => {
      // The CLI sends a digest on these verbs where the SDK may not. ADR-002 §7.1:
      // verified when present, never required — so a digest the CLI computed has to be
      // accepted rather than ignored or refused.
      const until = new Date(Date.now() + 30 * 86_400_000).toISOString();
      await aws(
        'put-object-retention',
        '--bucket',
        bucket,
        '--key',
        key,
        '--retention',
        JSON.stringify({ Mode: 'GOVERNANCE', RetainUntilDate: until }),
      );

      const answer = await aws<{ Retention?: { Mode?: string; RetainUntilDate?: string } }>(
        'get-object-retention',
        '--bucket',
        bucket,
        '--key',
        key,
      );
      expect(answer.Retention?.Mode).toBe('GOVERNANCE');
      expect(new Date(answer.Retention?.RetainUntilDate ?? 0).getTime()).toBeCloseTo(new Date(until).getTime(), -4);
    });

    it('put/get-object-legal-hold round-trips', async () => {
      await aws(
        'put-object-legal-hold',
        '--bucket',
        bucket,
        '--key',
        key,
        '--legal-hold',
        JSON.stringify({ Status: 'ON' }),
      );
      const on = await aws<{ LegalHold?: { Status?: string } }>(
        'get-object-legal-hold',
        '--bucket',
        bucket,
        '--key',
        key,
      );
      expect(on.LegalHold?.Status).toBe('ON');

      await aws(
        'put-object-legal-hold',
        '--bucket',
        bucket,
        '--key',
        key,
        '--legal-hold',
        JSON.stringify({ Status: 'OFF' }),
      );
      const off = await aws<{ LegalHold?: { Status?: string } }>(
        'get-object-legal-hold',
        '--bucket',
        bucket,
        '--key',
        key,
      );
      expect(off.LegalHold?.Status).toBe('OFF');
    });

    it('accepts a --version-id the listing reported and refuses any other', async () => {
      const listed = await aws<{ Versions?: { VersionId?: string }[] }>(
        'list-object-versions',
        '--bucket',
        bucket,
        '--prefix',
        key,
      );
      const current = listed.Versions?.[0]?.VersionId as string;
      expect(current).toBeTruthy();

      const head = await aws<{ VersionId?: string }>(
        'head-object',
        '--bucket',
        bucket,
        '--key',
        key,
        '--version-id',
        current,
      );
      expect(head.VersionId).toBe(current);

      const refused = await awsFailure('head-object', '--bucket', bucket, '--key', key, '--version-id', 'null');
      expect(refused).toMatch(/404|Not Found|NoSuchVersion/);
    });
  });

  it('answers a bucket created without Object Lock the way AWS answers an unversioned one', async () => {
    const versioning = await aws<{ Status?: string }>('get-bucket-versioning', '--bucket', 'photos');
    expect(versioning.Status).toBeUndefined();

    const refused = await awsFailure('get-object-lock-configuration', '--bucket', 'photos');
    expect(refused).toContain('ObjectLockConfigurationNotFoundError');
  });
});

describeCli('mc against a lock-enabled bucket', () => {
  beforeAll(async () => {
    await mc('alias', 'set', ALIAS, gatewayEndpoint(), accessKeyId, secretAccessKey, '--api', 'S3v4');
  });

  it.each(LOCKED_BUCKETS)('sets and reads a retention on a $mode bucket', async ({ bucket }) => {
    const key = `mc/${bucket}.txt`;
    await mc('cp', payload, `${ALIAS}/${bucket}/${key}`);

    // `mc retention` reads `GetBucketVersioning` before it does anything, and refuses to
    // touch a bucket that is not versioned — which is exactly the tool ADR-002 §1 exists
    // for, and the reason this assertion is the acceptance criterion it is.
    await mc('retention', 'set', '--default', 'GOVERNANCE', '30d', `${ALIAS}/${bucket}`);
    await mc('retention', 'set', 'GOVERNANCE', '45d', `${ALIAS}/${bucket}/${key}`);

    const info = await mc('retention', 'info', `${ALIAS}/${bucket}/${key}`);
    expect(info).toContain('GOVERNANCE');

    // Clear the default rule again: it applies to objects created after it is set, and
    // the suite shares one deployment with every other spec.
    await mc('retention', 'clear', '--default', `${ALIAS}/${bucket}`);
  });

  it('lists the versions of a lock-enabled bucket', async () => {
    // `mc ls --versions` is `ListObjectVersions`, and mc only renders a `versionId` for
    // an entry the listing gave one — which is the whole of what ADR-002 §1 promises a
    // tool that gates on versioning.
    const listed = JSON.parse(await mc('ls', '--versions', `${ALIAS}/vault/mc/vault.txt`));
    expect(listed.key).toContain('vault.txt');
    expect(listed.versionId).toBeTruthy();
    expect(listed.versionId).not.toBe('null');
  });
});
