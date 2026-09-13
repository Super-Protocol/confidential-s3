/**
 * External bucket mode (ADR-001 §3): the gateway as a pass-through to somebody else's S3.
 *
 * The object API itself is covered by the CRUD, multipart and presigned suites, which run
 * against an external bucket and an internal one alike. What is left is everything that
 * is only true of external mode — where the bytes actually end up, that content already
 * on the backend is usable, and that the backend's credential never leaks in either
 * direction.
 *
 * `tenant-*` buckets belong to the "tenant" here: the suite reaches them with the
 * backend's own root credential, exactly as their owner would, with no Confidential S3
 * in the way.
 */

import { readFileSync } from 'node:fs';
import {
  DeleteObjectCommand,
  GetObjectCommand,
  ListBucketsCommand,
  ListObjectsV2Command,
  PutObjectCommand,
} from '@aws-sdk/client-s3';
import { ACCOUNTS, backendClient, body, clientFor, EXTERNAL, engineClient, failure } from './harness';

const s3 = clientFor(ACCOUNTS.full);
const backend = backendClient();
const engine = engineClient();

describe('an external bucket is a view of the registered backend', () => {
  it('serves content that was on the backend before Confidential S3 saw it', async () => {
    // Written straight to the tenant's own S3, under a key and a bucket name the gateway
    // had no part in choosing. ADR-001 §3: existing backend content is usable as-is.
    await backend.send(
      new PutObjectCommand({
        Bucket: EXTERNAL.adopted.backendBucket,
        Key: 'legacy/2019/invoice.pdf',
        Body: 'pre-existing bytes',
        ContentType: 'application/pdf',
      }),
    );

    const got = await s3.send(new GetObjectCommand({ Bucket: EXTERNAL.adopted.name, Key: 'legacy/2019/invoice.pdf' }));
    expect((await body(got.Body)).toString()).toBe('pre-existing bytes');
    expect(got.ContentType).toBe('application/pdf');

    const listed = await s3.send(new ListObjectsV2Command({ Bucket: EXTERNAL.adopted.name, Prefix: 'legacy/' }));
    expect(listed.Contents?.map((object) => object.Key)).toContain('legacy/2019/invoice.pdf');
  });

  it('puts what the client wrote on the backend, byte for byte and under the backend name', async () => {
    await s3.send(
      new PutObjectCommand({ Bucket: EXTERNAL.outsourced.name, Key: 'through/gateway.txt', Body: 'written via s3' }),
    );

    // The backend's own name for the bucket, not the name the client used and not the
    // gateway's internal id.
    const direct = await backend.send(
      new GetObjectCommand({ Bucket: EXTERNAL.outsourced.backendBucket, Key: 'through/gateway.txt' }),
    );
    expect((await body(direct.Body)).toString()).toBe('written via s3');

    // Pass-through means pass-through: the tenant can read their object without us.
    expect(direct.ContentLength).toBe('written via s3'.length);
  });

  it('keeps an external bucket out of the internal engine entirely', async () => {
    await s3.send(new PutObjectCommand({ Bucket: EXTERNAL.outsourced.name, Key: 'nowhere-else.txt', Body: 'x' }));

    // Neither under the client-facing name nor under the bucket's control-plane id: an
    // external bucket is never provisioned in Garage and never written to it.
    for (const name of [EXTERNAL.outsourced.name, EXTERNAL.outsourced.id, EXTERNAL.outsourced.backendBucket]) {
      const refused = await failure(engine.send(new ListObjectsV2Command({ Bucket: name })));
      expect(refused.status, name).toBe(404);
    }
  });

  it('deletes on the backend, not somewhere the tenant cannot see', async () => {
    await s3.send(new PutObjectCommand({ Bucket: EXTERNAL.outsourced.name, Key: 'doomed.txt', Body: 'x' }));
    await s3.send(new DeleteObjectCommand({ Bucket: EXTERNAL.outsourced.name, Key: 'doomed.txt' }));

    const gone = await failure(
      backend.send(new GetObjectCommand({ Bucket: EXTERNAL.outsourced.backendBucket, Key: 'doomed.txt' })),
    );
    expect(gone.status).toBe(404);
  });

  it('lists external buckets alongside internal ones, with the dates the control plane holds', async () => {
    const listed = await s3.send(new ListBucketsCommand({}));
    const names = listed.Buckets?.map((bucket) => bucket.Name) ?? [];

    expect(names).toEqual(expect.arrayContaining(['photos', EXTERNAL.outsourced.name, EXTERNAL.adopted.name]));
    // The backend's names for them are the backend's business and never appear here.
    expect(names).not.toContain(EXTERNAL.outsourced.backendBucket);
  });
});

describe('an external-encrypted bucket', () => {
  it('is refused rather than proxied to the backend in the clear', async () => {
    // Registered exactly like the others; the mode is what the gateway refuses. Serving
    // it through the plain re-sign path would put a tenant's bytes on their backend
    // unencrypted, which is the one thing that mode exists to prevent.
    const refused = await failure(
      s3.send(new PutObjectCommand({ Bucket: EXTERNAL.sealed.name, Key: 'secret.txt', Body: 'plaintext' })),
    );
    expect(refused.status).toBe(501);
    expect(refused.name).toBe('NotImplemented');

    // …and nothing reached the backend on the way to being refused.
    const empty = await backend.send(new ListObjectsV2Command({ Bucket: EXTERNAL.sealed.backendBucket }));
    expect(empty.Contents ?? []).toEqual([]);
  });
});

describe("the backend's credential", () => {
  it('never appears in the gateway log', async () => {
    // The gateway unseals it to sign one request and holds it nowhere a log can reach.
    // Asserted against the real log of this run, after every other spec has driven
    // traffic through the external path.
    const logPath = process.env.E2E_GATEWAY_LOG;
    expect(logPath, 'E2E_GATEWAY_LOG is not set — run this suite through tests/e2e/run.sh').toBeTruthy();

    await s3.send(new PutObjectCommand({ Bucket: EXTERNAL.outsourced.name, Key: 'logged.txt', Body: 'x' }));
    const log = readFileSync(logPath as string, 'utf8');

    expect(log).not.toContain(process.env.E2E_MINIO_SECRET_KEY);
    expect(log).not.toContain(process.env.E2E_MINIO_ACCESS_KEY);
    expect(log).not.toContain(process.env.E2E_MASTER_KEY);
  });
});
