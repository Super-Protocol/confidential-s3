/**
 * The single-version compatibility surface of ADR-002 §1, driven by the AWS SDK against
 * the real gateway.
 *
 * What it is for: a lock-enabled bucket has to look like a versioned bucket from outside,
 * because AWS requires versioning for Object Lock and MinIO enables it implicitly — so
 * `object-lock: Enabled` beside `versioning: not enabled` is a combination no real S3
 * emits, and backup and compliance tools check versioning first. Everything here is what
 * such a tool does before it configures anything.
 *
 * Run over **one bucket per mode**: `internal`, `external` and `external_encrypted` all
 * have to answer identically (§9), and the two external paths are the ones a suite driven
 * only by `vault` would leave untested — the encrypted bucket's version id comes from its
 * object index and the plaintext ones from the backend's own listing, which is two
 * implementations of one contract.
 */

import {
  DeleteObjectCommand,
  GetBucketVersioningCommand,
  GetObjectCommand,
  HeadObjectCommand,
  ListObjectVersionsCommand,
  PutBucketVersioningCommand,
  PutObjectCommand,
  PutObjectLockConfigurationCommand,
} from '@aws-sdk/client-s3';
import { ACCOUNTS, clientFor, failure, LOCKED_BUCKETS } from './harness';

/** Granted all three lock actions, and the ordinary four, on every lock bucket. */
const s3 = clientFor(ACCOUNTS.full);
/** Created without Object Lock: the control for every answer below. */
const PLAIN = 'photos';

/**
 * Clear each lock bucket's default retention rule before anything is written.
 *
 * The rule applies to objects created *after* it is set (§6), so a rule another spec left
 * behind would silently put every key below under a `GOVERNANCE` retention — and the
 * overwrite and delete cases here would be refused for a reason that has nothing to do
 * with versioning. The suite shares one deployment, so this is cheaper than ordering the
 * files.
 */
beforeAll(async () => {
  for (const { bucket } of LOCKED_BUCKETS) {
    await s3.send(
      new PutObjectLockConfigurationCommand({
        Bucket: bucket,
        ObjectLockConfiguration: { ObjectLockEnabled: 'Enabled' },
      }),
    );
  }
});

describe.each(LOCKED_BUCKETS)('the versioned presentation of a $mode lock bucket', ({ bucket }) => {
  const key = `versioning/${bucket}.txt`;

  beforeAll(async () => {
    await s3.send(new PutObjectCommand({ Bucket: bucket, Key: key, Body: 'one' }));
  });

  it('reports versioning as enabled', async () => {
    const answer = await s3.send(new GetBucketVersioningCommand({ Bucket: bucket }));
    expect(answer.Status).toBe('Enabled');
  });

  it('accepts the idempotent PutBucketVersioning a backup tool sends, and refuses Suspended', async () => {
    // The reason this verb is served at all: tools call it to *ensure* versioning before
    // configuring locking, and refusing the state the bucket is already in fails them.
    await expect(
      s3.send(new PutBucketVersioningCommand({ Bucket: bucket, VersioningConfiguration: { Status: 'Enabled' } })),
    ).resolves.toBeDefined();

    const refused = await failure(
      s3.send(new PutBucketVersioningCommand({ Bucket: bucket, VersioningConfiguration: { Status: 'Suspended' } })),
    );
    expect(refused.status).toBe(409);
    expect(refused.code).toBe('InvalidBucketState');
  });

  it('lists one version per key, latest and never a delete marker', async () => {
    const listed = await s3.send(new ListObjectVersionsCommand({ Bucket: bucket, Prefix: 'versioning/' }));

    expect(listed.DeleteMarkers ?? []).toHaveLength(0);
    expect(listed.Versions).toHaveLength(1);
    const [version] = listed.Versions ?? [];
    expect(version?.Key).toBe(key);
    expect(version?.IsLatest).toBe(true);
    expect(version?.Size).toBe(3);
    expect(version?.VersionId).toBeTruthy();
    expect(version?.VersionId).not.toBe('null');
    // An id that begins with `-` is read as the start of a flag by every command-line
    // client, which `cli.e2e.ts` would then be unable to pass at all.
    expect(version?.VersionId).toMatch(/^[A-Za-z0-9][A-Za-z0-9_-]{31}$/);
    expect(listed.IsTruncated).toBe(false);
  });

  it('accepts a versionId that names the current version on every verb that takes one', async () => {
    const read = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: key }));
    const current = read.VersionId;
    expect(current).toBeTruthy();

    // The id a read reports is the id a read accepts: cache it, re-GET by it.
    const byVersion = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: key, VersionId: current }));
    expect(byVersion.VersionId).toBe(current);
    const head = await s3.send(new HeadObjectCommand({ Bucket: bucket, Key: key, VersionId: current }));
    expect(head.VersionId).toBe(current);

    // And the listing agrees with both, which is what makes a listed id usable.
    const listed = await s3.send(new ListObjectVersionsCommand({ Bucket: bucket, Prefix: key }));
    expect(listed.Versions?.[0]?.VersionId).toBe(current);
  });

  it('serves a version-qualified read whose If-Match agrees with it', async () => {
    // The id is a condition on the stored bytes, not a hint: a plaintext read that names
    // one is forwarded with `If-Match` on the ETag the id was verified against, so a
    // client's own `If-Match` for those same bytes has to still be served (ADR-002 §1.1).
    const read = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: key }));
    const current = read.VersionId as string;

    const served = await s3.send(
      new GetObjectCommand({ Bucket: bucket, Key: key, VersionId: current, IfMatch: read.ETag }),
    );
    expect(served.VersionId).toBe(current);
  });

  it('answers NoSuchVersion for an id that is not the current version', async () => {
    for (const versionId of ['r9Qh2v1pL0sYc8KmTbN4wXeZ', 'null']) {
      const refused = await failure(s3.send(new GetObjectCommand({ Bucket: bucket, Key: key, VersionId: versionId })));
      expect(refused.status, versionId).toBe(404);
      expect(refused.code, versionId).toBe('NoSuchVersion');
    }
  });

  it('retires the version id an overwrite replaced', async () => {
    const overwritten = `versioning/${bucket}-overwritten.txt`;
    const first = await s3.send(new PutObjectCommand({ Bucket: bucket, Key: overwritten, Body: 'one' }));
    expect(first.VersionId).toBeTruthy();

    const second = await s3.send(new PutObjectCommand({ Bucket: bucket, Key: overwritten, Body: 'two different' }));
    expect(second.VersionId).toBeTruthy();
    expect(second.VersionId).not.toBe(first.VersionId);

    // §1.1's contract: a version id never addresses different bytes than it did when it
    // was minted, so the stale one stops addressing anything.
    const refused = await failure(
      s3.send(new GetObjectCommand({ Bucket: bucket, Key: overwritten, VersionId: first.VersionId })),
    );
    expect(refused.code).toBe('NoSuchVersion');

    const current = await s3.send(
      new GetObjectCommand({ Bucket: bucket, Key: overwritten, VersionId: second.VersionId }),
    );
    expect(current.VersionId).toBe(second.VersionId);
  });

  it('reports the version a delete removed, and no delete marker', async () => {
    const doomed = `versioning/${bucket}-doomed.txt`;
    const written = await s3.send(new PutObjectCommand({ Bucket: bucket, Key: doomed, Body: 'gone soon' }));

    const deleted = await s3.send(new DeleteObjectCommand({ Bucket: bucket, Key: doomed }));
    // §1.2: there is one version, so a delete is permanent and there is nothing for a
    // marker to hide. AWS would answer `DeleteMarker: true` here; this product must not.
    expect(deleted.DeleteMarker).toBeFalsy();
    expect(deleted.VersionId).toBe(written.VersionId);

    const listed = await s3.send(new ListObjectVersionsCommand({ Bucket: bucket, Prefix: doomed }));
    expect(listed.Versions ?? []).toHaveLength(0);
    expect(listed.DeleteMarkers ?? []).toHaveLength(0);
  });
});

// All three modes, which it did not used to be: the `external_encrypted` path served every
// read `200` and ignored the conditional headers entirely, because there is no backend
// behind it to evaluate them (SUP-1001). It decides them from the index row now, so this
// is one answer on every mode; `crud.e2e.ts` covers the four headers on their own.
describe.each(LOCKED_BUCKETS)(
  'a contradictory If-Match on a version-qualified read of a $mode bucket',
  ({ bucket }) => {
    const key = `versioning/${bucket}.txt`;

    it('is answered rather than quietly loosened', async () => {
      // On a plaintext bucket the gateway replaces `If-Match` with the ETag the version id
      // was verified against; on an encrypted one the id is the index row's backend key and
      // the client's `If-Match` is compared with the ETag that row presents. Either way
      // `If-Match` is a disjunction, so the substitution is equivalent only when the
      // client's own list contains that ETag — when it does not, the request cannot succeed
      // and the gateway gives it the 412 the backend would have.
      const read = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: key }));
      const refused = await failure(
        s3.send(
          new GetObjectCommand({
            Bucket: bucket,
            Key: key,
            VersionId: read.VersionId,
            IfMatch: '"not-this-object"',
          }),
        ),
      );
      expect(refused.status).toBe(412);
      expect(refused.code).toBe('PreconditionFailed');
    });
  },
);

describe('a bucket created without Object Lock', () => {
  const key = 'versioning/plain.txt';

  beforeAll(async () => {
    await s3.send(new PutObjectCommand({ Bucket: PLAIN, Key: key, Body: 'plain' }));
  });

  it('reports versioning as never enabled rather than refusing the question', async () => {
    // AWS's answer for a bucket where versioning was never enabled: an empty document.
    // More accurate than the `501` that preceded it, and the only part of ADR-002 that
    // changes anything for a deployment where no bucket has locking on.
    const answer = await s3.send(new GetBucketVersioningCommand({ Bucket: PLAIN }));
    expect(answer.Status).toBeUndefined();
    expect(answer.MFADelete).toBeUndefined();
  });

  it('lists its objects with a null version and no delete markers', async () => {
    const listed = await s3.send(new ListObjectVersionsCommand({ Bucket: PLAIN, Prefix: key }));
    expect(listed.Versions).toHaveLength(1);
    expect(listed.Versions?.[0]?.VersionId).toBe('null');
    expect(listed.Versions?.[0]?.IsLatest).toBe(true);
    expect(listed.DeleteMarkers ?? []).toHaveLength(0);
  });

  it('reports no version id on a response, as AWS does for an unversioned bucket', async () => {
    const read = await s3.send(new GetObjectCommand({ Bucket: PLAIN, Key: key }));
    expect(read.VersionId).toBeUndefined();
  });

  it('accepts versionId=null and nothing else', async () => {
    const byNull = await s3.send(new GetObjectCommand({ Bucket: PLAIN, Key: key, VersionId: 'null' }));
    expect(byNull.ETag).toBeTruthy();

    const refused = await failure(s3.send(new GetObjectCommand({ Bucket: PLAIN, Key: key, VersionId: 'abc' })));
    expect(refused.status).toBe(404);
    expect(refused.code).toBe('NoSuchVersion');
  });

  it('refuses PutBucketVersioning, naming where versioning is set', async () => {
    // Versioning here follows the bucket's object-lock flag, so there is nothing for a
    // client to switch on — and the *message* is the contract: a client that reads "not
    // supported" and one that reads this take different actions.
    const refused = await failure(
      s3.send(new PutBucketVersioningCommand({ Bucket: PLAIN, VersioningConfiguration: { Status: 'Enabled' } })),
    );
    expect(refused.status).toBe(501);
    expect(refused.code).toBe('NotImplemented');
    expect(refused.message).toContain('control plane');
  });
});

describe.each(LOCKED_BUCKETS)('pagination over the versions of a $mode bucket', ({ bucket }) => {
  const prefix = 'paged/';

  beforeAll(async () => {
    for (const name of ['a.txt', 'b.txt', 'tree/1.txt', 'tree/2.txt']) {
      await s3.send(new PutObjectCommand({ Bucket: bucket, Key: `${prefix}${name}`, Body: name }));
    }
  });

  it('walks every key exactly once through NextKeyMarker', async () => {
    const seen: string[] = [];
    let keyMarker: string | undefined;
    let versionIdMarker: string | undefined;

    for (let page = 0; page < 10; page += 1) {
      const listed = await s3.send(
        new ListObjectVersionsCommand({
          Bucket: bucket,
          Prefix: prefix,
          MaxKeys: 1,
          KeyMarker: keyMarker,
          VersionIdMarker: versionIdMarker,
        }),
      );
      seen.push(...(listed.Versions ?? []).map((version) => version.Key ?? ''));
      if (!listed.IsTruncated) {
        break;
      }
      expect(listed.NextKeyMarker).toBeTruthy();
      keyMarker = listed.NextKeyMarker;
      versionIdMarker = listed.NextVersionIdMarker;
    }

    expect(seen).toEqual([`${prefix}a.txt`, `${prefix}b.txt`, `${prefix}tree/1.txt`, `${prefix}tree/2.txt`]);
  });

  it('rolls a delimiter up and resumes past the run the marker names', async () => {
    // The case a listing gets wrong by never terminating: the marker handed back for a
    // delimited page *is* the common prefix, and the next page has to step over the whole
    // run rather than roll it up again.
    const first = await s3.send(
      new ListObjectVersionsCommand({ Bucket: bucket, Prefix: prefix, Delimiter: '/', MaxKeys: 2 }),
    );
    expect((first.Versions ?? []).map((version) => version.Key)).toEqual([`${prefix}a.txt`, `${prefix}b.txt`]);
    expect(first.IsTruncated).toBe(true);

    const second = await s3.send(
      new ListObjectVersionsCommand({
        Bucket: bucket,
        Prefix: prefix,
        Delimiter: '/',
        MaxKeys: 2,
        KeyMarker: first.NextKeyMarker,
      }),
    );
    expect((second.CommonPrefixes ?? []).map((group) => group.Prefix)).toEqual([`${prefix}tree/`]);
    expect(second.Versions ?? []).toHaveLength(0);
    expect(second.IsTruncated).toBe(false);

    // And a marker that *is* the run steps over it rather than rolling it up again — the
    // case a delimited listing gets wrong by never terminating.
    const resumed = await s3.send(
      new ListObjectVersionsCommand({
        Bucket: bucket,
        Prefix: prefix,
        Delimiter: '/',
        MaxKeys: 2,
        KeyMarker: `${prefix}tree/`,
      }),
    );
    expect(resumed.IsTruncated).toBe(false);
    expect(resumed.Versions ?? []).toHaveLength(0);
    expect(resumed.CommonPrefixes ?? []).toHaveLength(0);
  });

  it('still reports a run when the marker points inside it', async () => {
    // A marker a *delimited* listing would never hand out — a client can still send one,
    // by reusing a marker from an undelimited page. The run it points into has to come
    // back as its `CommonPrefix`, which sorts *before* the marker: a listing that filtered
    // on the marker byte-wise would answer an empty, non-truncated page for a bucket that
    // has more to list. Asserted on every mode, because the two paths resume differently —
    // one through the backend's `start-after`, one through the object index.
    const listed = await s3.send(
      new ListObjectVersionsCommand({
        Bucket: bucket,
        Prefix: prefix,
        Delimiter: '/',
        MaxKeys: 10,
        KeyMarker: `${prefix}tree/1.txt`,
      }),
    );
    expect((listed.CommonPrefixes ?? []).map((group) => group.Prefix)).toEqual([`${prefix}tree/`]);
    expect(listed.Versions ?? []).toHaveLength(0);
  });
});
