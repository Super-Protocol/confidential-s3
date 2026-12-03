/**
 * Who may do what: per-service-account grants, tenant isolation, and the failures a
 * caller is allowed to observe.
 *
 * The grants under test are in `seed.sql`. Every refusal below is checked for the
 * *status and code an S3 client sees*, because that is the whole contract: a client
 * cannot tell "no such account" from "not allowed", and must not be able to.
 */

import {
  DeleteObjectCommand,
  DeleteObjectsCommand,
  GetObjectCommand,
  ListBucketsCommand,
  ListObjectsV2Command,
  PutObjectCommand,
} from '@aws-sdk/client-s3';
import { ACCOUNTS, body, clientFor, EXTERNAL, failure } from './harness';

const full = clientFor(ACCOUNTS.full);
const readonly = clientFor(ACCOUNTS.readonly);
const ungranted = clientFor(ACCOUNTS.none);
const otherTenant = clientFor(ACCOUNTS.otherTenant);
const disabled = clientFor(ACCOUNTS.disabled);

const BUCKET = 'photos';

beforeAll(async () => {
  await full.send(new PutObjectCommand({ Bucket: BUCKET, Key: 'shared.txt', Body: 'shared' }));
});

describe('per-bucket grants', () => {
  it('lets a read-only account read and list', async () => {
    const got = await readonly.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'shared.txt' }));
    expect((await body(got.Body)).toString()).toBe('shared');

    const listed = await readonly.send(new ListObjectsV2Command({ Bucket: BUCKET }));
    expect(listed.Contents?.length).toBeGreaterThan(0);
  });

  it('refuses a write from a read-only account', async () => {
    const refused = await failure(readonly.send(new PutObjectCommand({ Bucket: BUCKET, Key: 'nope.txt', Body: 'x' })));
    expect(refused.status).toBe(403);
    expect(refused.name).toBe('AccessDenied');
  });

  it('refuses both single and bulk deletes from a read-only account', async () => {
    const single = await failure(readonly.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: 'shared.txt' })));
    expect(single.status).toBe(403);

    // POST /photos?delete is a delete, not a write: a writer must not be able to empty
    // a bucket through it.
    const bulk = await failure(
      readonly.send(
        new DeleteObjectsCommand({
          Bucket: BUCKET,
          Delete: { Objects: [{ Key: 'shared.txt' }] },
        }),
      ),
    );
    expect(bulk.status).toBe(403);

    // The object is still there.
    await expect(readonly.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'shared.txt' }))).resolves.toBeDefined();
  });

  it('refuses a write to a bucket the account may only read', async () => {
    const refused = await failure(full.send(new PutObjectCommand({ Bucket: 'archive', Key: 'a.txt', Body: 'x' })));
    expect(refused.status).toBe(403);
  });

  it('gives a credential with no grants nothing at all', async () => {
    const refused = await failure(ungranted.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'shared.txt' })));
    expect(refused.status).toBe(403);
    expect(refused.name).toBe('AccessDenied');
  });
});

describe('tenant isolation', () => {
  it('resolves a shared bucket name inside the caller’s own workspace', async () => {
    // Both workspaces have a bucket called `photos`. The other tenant writes to its own.
    await otherTenant.send(new PutObjectCommand({ Bucket: BUCKET, Key: 'theirs.txt', Body: 'other tenant' }));

    const listed = await full.send(new ListObjectsV2Command({ Bucket: BUCKET }));
    expect(listed.Contents?.map((o) => o.Key)).not.toContain('theirs.txt');

    const theirs = await otherTenant.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'theirs.txt' }));
    expect((await body(theirs.Body)).toString()).toBe('other tenant');
  });

  it('hides a bucket that belongs to another workspace', async () => {
    const refused = await failure(otherTenant.send(new GetObjectCommand({ Bucket: 'archive', Key: 'a' })));
    expect(refused.status).toBe(404);
    expect(refused.name).toBe('NoSuchBucket');
  });
});

describe('credential failures', () => {
  it('refuses a disabled account without saying it exists', async () => {
    const refused = await failure(disabled.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'shared.txt' })));
    expect(refused.status).toBe(403);
    expect(refused.name).toBe('InvalidAccessKeyId');
  });

  it('refuses an access key that names nobody', async () => {
    const unknown = clientFor({ id: '99999999-9999-4999-8999-999999999999', salt: 'whatever' });
    const refused = await failure(unknown.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'shared.txt' })));
    expect(refused.status).toBe(403);
    expect(refused.name).toBe('InvalidAccessKeyId');
  });

  it('refuses a real account signing with the wrong secret', async () => {
    const wrongSecret = clientFor({ id: ACCOUNTS.full.id, salt: 'not-the-real-salt' });
    const refused = await failure(wrongSecret.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'shared.txt' })));
    expect(refused.status).toBe(403);
    expect(refused.name).toBe('SignatureDoesNotMatch');
  });
});

describe('ListBuckets', () => {
  it('shows exactly the buckets the credential may list', async () => {
    const listed = await full.send(new ListBucketsCommand({}));
    const names = listed.Buckets?.map((b) => b.Name).sort();

    // Every bucket this account was granted, whatever mode it is in: the listing comes
    // from the control plane, where a bucket's mode is a routing detail and not a reason
    // to hide it. `sealed` is here too — it is a bucket the user created, and the 501 its
    // objects answer with is about the mode being unimplemented, not about access.
    expect(names).toEqual(
      [
        'archive',
        'photos',
        'vault',
        EXTERNAL.adopted.name,
        EXTERNAL.outsourced.name,
        EXTERNAL.sealed.name,
        // The lock-enabled external buckets: the lock and versioning suites run over one
        // bucket per mode (ADR-002 §9), and they are ordinary buckets here.
        EXTERNAL['vault-external'].name,
        EXTERNAL['vault-sealed'].name,
      ].sort(),
    );
    // `ungranted` is in the workspace but granted to nobody.
    expect(names).not.toContain('ungranted');
  });

  it('narrows the listing to the grants of the account asking', async () => {
    const listed = await readonly.send(new ListBucketsCommand({}));
    // `salt-readonly` holds read/list on `photos` and `outsourced`, and read/write/list on
    // `vault` — but no lock action on any of them, which is what makes it the control for
    // the Object Lock refusals.
    expect(listed.Buckets?.map((b) => b.Name).sort()).toEqual(
      [
        EXTERNAL.outsourced.name,
        'photos',
        'vault',
        EXTERNAL['vault-external'].name,
        EXTERNAL['vault-sealed'].name,
      ].sort(),
    );
  });

  it('returns an empty listing rather than an error for a credential with no grants', async () => {
    const listed = await ungranted.send(new ListBucketsCommand({}));
    expect(listed.Buckets ?? []).toEqual([]);
  });

  it('carries a creation date the SDK can parse', async () => {
    const listed = await full.send(new ListBucketsCommand({}));
    const photos = listed.Buckets?.find((b) => b.Name === 'photos');
    expect(photos?.CreationDate).toBeInstanceOf(Date);
    expect(photos?.CreationDate?.toISOString()).toBe('2026-09-01T10:00:00.000Z');
  });
});
