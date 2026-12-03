/**
 * ADR-002 §6 made to bite: an object under a retention or a legal hold cannot be
 * overwritten or deleted, by any write path, on any of the three bucket modes.
 *
 * The companion of `object-lock.e2e.ts`, which covers the *vocabulary* — the verbs, the
 * documents, the grants, the ceiling. This file covers the refusals, and it runs the whole
 * set against each of `LOCKED_BUCKETS` because a lock that holds on `internal` and not on
 * `external` is the feature not working. The modes do not share an implementation of the
 * refusal: on the plaintext two it sits immediately before the request is forwarded, and
 * on `external_encrypted` it is inside the index transaction that commits the write. Only
 * asking all three the same questions shows that they answer alike.
 *
 * Driven by the AWS SDK, because the answers are a contract with an SDK: a `403` on a
 * delete, a `200` whose body carries a per-key `<Error>` on a batch, and an
 * `x-amz-bypass-governance-retention` header the SDK computes a signature over.
 */

import {
  CompleteMultipartUploadCommand,
  CreateMultipartUploadCommand,
  DeleteObjectCommand,
  DeleteObjectsCommand,
  GetObjectCommand,
  HeadObjectCommand,
  PutObjectCommand,
  PutObjectLegalHoldCommand,
  PutObjectRetentionCommand,
  UploadPartCommand,
} from '@aws-sdk/client-s3';
import { ACCOUNTS, body, clientFor, failure, filler, LOCKED_BUCKETS } from './harness';

/** Holds all three lock actions, `lock_bypass` included. */
const s3 = clientFor(ACCOUNTS.full);
/** Holds read, write, delete, list, lock_read and lock_write — and **no** `lock_bypass`. */
const writer = clientFor(ACCOUNTS.vaultWriter);

/**
 * The same full-grant client, sending `x-amz-bypass-governance-retention: true` on every
 * request.
 *
 * `PutObject` needs this because the SDK does not model the header there: AWS has no
 * bypassable overwrite — a `PutObject` over a locked object creates a new version and
 * destroys nothing — while here it destroys the only version, so ADR-002 §4 accepts the
 * header on it. The middleware runs in the `build` step, which is before the signer, so
 * the header ends up inside `SignedHeaders` as the gateway requires (ADR-002 §4). Adding
 * it afterwards would be testing the signature check instead.
 */
function bypassing(account: (typeof ACCOUNTS)[keyof typeof ACCOUNTS]) {
  const client = clientFor(account);
  client.middlewareStack.add(
    (next) => (args) => {
      const request = args.request as { headers: Record<string, string> };
      request.headers['x-amz-bypass-governance-retention'] = 'true';
      return next(args);
    },
    { step: 'build', name: 'bypassGovernanceRetention' },
  );
  return client;
}

const bypasser = bypassing(ACCOUNTS.full);

function soon(days = 30): Date {
  return new Date(Date.now() + days * 86_400_000);
}

describe.each(LOCKED_BUCKETS)('object lock enforcement on a $mode bucket', ({ bucket: BUCKET }) => {
  /** Write an object and put a retention on it. Returns the key. */
  async function locked(key: string, mode: 'GOVERNANCE' | 'COMPLIANCE', until = soon()): Promise<string> {
    await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: key, Body: 'protected bytes' }));
    await s3.send(
      new PutObjectRetentionCommand({ Bucket: BUCKET, Key: key, Retention: { Mode: mode, RetainUntilDate: until } }),
    );
    return key;
  }

  it('refuses an overwrite and a delete of an object under retention', async () => {
    const key = await locked('enforce/retained.txt', 'COMPLIANCE');

    // ADR-002 D2 and §7: with exactly one version an overwrite destroys the protected
    // bytes as surely as a delete does, so both take AWS's permanent-delete answer.
    const overwrite = await failure(s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: key, Body: 'replacement' })));
    expect(overwrite.status).toBe(403);
    expect(overwrite.code).toBe('AccessDenied');

    const remove = await failure(s3.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: key })));
    expect(remove.status).toBe(403);
    expect(remove.code).toBe('AccessDenied');

    // Both refusals left the bytes exactly as they were — a refusal that had already
    // replaced them would be the defect this feature exists to prevent.
    const got = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key }));
    expect((await body(got.Body)).toString()).toBe('protected bytes');
  });

  it('leaves reads and listings alone — a lock restricts writes, never reads', async () => {
    const key = await locked('enforce/readable.txt', 'GOVERNANCE');
    await expect(s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key }))).resolves.toBeDefined();
  });

  it('becomes deletable once the retention expires', async () => {
    // The lock is a date, not a state: there is no unlock step for a GOVERNANCE or
    // COMPLIANCE retention that simply ran out, and an object nobody can ever delete
    // because its expired row outlived it would be the other failure mode.
    const key = 'enforce/short.txt';
    await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: key, Body: 'briefly protected' }));
    const until = new Date(Date.now() + 3_000);
    await s3.send(
      new PutObjectRetentionCommand({
        Bucket: BUCKET,
        Key: key,
        Retention: { Mode: 'COMPLIANCE', RetainUntilDate: until },
      }),
    );

    const refused = await failure(s3.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: key })));
    expect(refused.status).toBe(403);

    // The store keeps the date at second resolution, so wait past the second it rounds to
    // rather than past the millisecond that was asked for.
    await new Promise((resolve) => setTimeout(resolve, until.getTime() - Date.now() + 1_500));

    await expect(s3.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: key }))).resolves.toBeDefined();
    const gone = await failure(s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key })));
    expect(gone.status).toBe(404);
  });

  it('keeps a legal hold in force after the retention beside it has expired', async () => {
    // ADR-002 §6: a hold is independent of the retention and has no date of its own.
    const key = 'enforce/held.txt';
    await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: key, Body: 'held bytes' }));
    const until = new Date(Date.now() + 3_000);
    await s3.send(
      new PutObjectRetentionCommand({
        Bucket: BUCKET,
        Key: key,
        Retention: { Mode: 'GOVERNANCE', RetainUntilDate: until },
      }),
    );
    await s3.send(new PutObjectLegalHoldCommand({ Bucket: BUCKET, Key: key, LegalHold: { Status: 'ON' } }));

    await new Promise((resolve) => setTimeout(resolve, until.getTime() - Date.now() + 1_500));

    // The retention has lapsed; the hold has not, and there is no date at which it will.
    const refused = await failure(s3.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: key })));
    expect(refused.status).toBe(403);
    expect(refused.code).toBe('AccessDenied');

    // Not even the strongest caller the product has: bypass is for a retention, and a
    // hold is cleared by `PUT ?legal-hold OFF` and by nothing else.
    const bypassed = await failure(
      s3.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: key, BypassGovernanceRetention: true })),
    );
    expect(bypassed.status).toBe(403);

    // Through the verb that owns it, it lifts — and then the object goes.
    await s3.send(new PutObjectLegalHoldCommand({ Bucket: BUCKET, Key: key, LegalHold: { Status: 'OFF' } }));
    await expect(s3.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: key }))).resolves.toBeDefined();
  });

  it('honours a governance bypass only for a caller holding lock_bypass', async () => {
    // ADR-002 §4. The same request, twice, under two credentials: the grant is the whole
    // difference, and the refusal carries the same opaque body the operation gets without
    // the header so that sending it is not a way to ask which grants a credential holds.
    const key = await locked('enforce/bypassable.txt', 'GOVERNANCE');

    const refused = await failure(
      writer.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: key, BypassGovernanceRetention: true })),
    );
    expect(refused.status).toBe(403);
    expect(refused.code).toBe('AccessDenied');
    expect(refused.message).toBe('Access Denied');

    // The grant without the header relaxes nothing either: a `lock_bypass` holder does not
    // delete locked objects by accident.
    const unasked = await failure(s3.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: key })));
    expect(unasked.status).toBe(403);

    // Both halves: the delete goes through, and so does an overwrite.
    await expect(
      s3.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: key, BypassGovernanceRetention: true })),
    ).resolves.toBeDefined();

    const overwritten = await locked('enforce/bypass-overwrite.txt', 'GOVERNANCE');
    await bypasser.send(new PutObjectCommand({ Bucket: BUCKET, Key: overwritten, Body: 'replacement' }));
    const got = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: overwritten }));
    expect((await body(got.Body)).toString()).toBe('replacement');
  });

  it('does not let a bypass reach a COMPLIANCE retention', async () => {
    // The one operation in this product that no credential can undo. A workspace admin
    // cannot, and neither can the holder of every grant there is.
    const key = await locked('enforce/compliance.txt', 'COMPLIANCE');

    // Thunks, not promises. An array literal of `send()` calls starts both requests at
    // once, and the second one then rejects while the loop is still awaiting the first —
    // with no handler attached yet, which Node reports as an unhandled rejection and
    // Vitest fails the whole run over, after every assertion here has passed. Seen on
    // CI for this exact test; whether it happens depends on which 403 comes back first.
    for (const attempt of [
      () => s3.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: key, BypassGovernanceRetention: true })),
      () => bypasser.send(new PutObjectCommand({ Bucket: BUCKET, Key: key, Body: 'x' })),
    ]) {
      const refused = await failure(attempt());
      expect(refused.status).toBe(403);
      expect(refused.code).toBe('AccessDenied');
    }

    // And it cannot be shortened out of the way first, which is the other route to the
    // same place (ADR-002 §6).
    const shortened = await failure(
      s3.send(
        new PutObjectRetentionCommand({
          Bucket: BUCKET,
          Key: key,
          BypassGovernanceRetention: true,
          Retention: { Mode: 'COMPLIANCE', RetainUntilDate: new Date(Date.now() + 86_400_000) },
        }),
      ),
    );
    expect(shortened.status).toBe(403);
  });

  it('reports a bulk delete per key instead of failing or taking everything', async () => {
    // The hole this issue closed: `DeleteObjects` was unchecked on every mode, so
    // `aws s3 rm --recursive` over a vault deleted the locked objects with it. ADR-002 §6
    // wants `200` on the batch and `AccessDenied` on the keys that are locked, which is
    // what an SDK deleting a prefix expects.
    const retained = await locked('bulk/retained.txt', 'COMPLIANCE');
    const held = 'bulk/held.txt';
    await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: held, Body: 'held' }));
    await s3.send(new PutObjectLegalHoldCommand({ Bucket: BUCKET, Key: held, LegalHold: { Status: 'ON' } }));
    const free = 'bulk/free.txt';
    await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: free, Body: 'free' }));

    const result = await s3.send(
      new DeleteObjectsCommand({
        Bucket: BUCKET,
        Delete: { Objects: [{ Key: retained }, { Key: held }, { Key: free }] },
      }),
    );

    expect(result.Deleted?.map((entry) => entry.Key)).toEqual([free]);
    expect(result.Errors?.map((entry) => [entry.Key, entry.Code]).sort()).toEqual([
      [held, 'AccessDenied'],
      [retained, 'AccessDenied'],
    ]);

    // The document is not the only claim: the locked objects are still readable and the
    // unlocked one is gone.
    await expect(s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: retained }))).resolves.toBeDefined();
    await expect(s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: held }))).resolves.toBeDefined();
    expect((await failure(s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: free })))).status).toBe(404);

    // A batch that touches nothing locked still works, and on a plaintext bucket it is
    // the path that stays a single forwarded request rather than one delete per key.
    const spare = 'bulk/spare.txt';
    await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: spare, Body: 'spare' }));
    const second = await s3.send(new DeleteObjectsCommand({ Bucket: BUCKET, Delete: { Objects: [{ Key: spare }] } }));
    expect(second.Errors ?? []).toEqual([]);
    expect(second.Deleted?.map((entry) => entry.Key)).toEqual([spare]);
  });

  it('validates a bulk delete entry that names a version, as the single delete does', async () => {
    // ADR-002 §2: a batch names versions per entry as `DeleteObject` does in its query,
    // and the id is this deployment's — so it has to be validated here and must never
    // reach a backend that has never heard of that namespace.
    const named = 'bulk/named.txt';
    await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: named, Body: 'named' }));
    const head = await s3.send(new HeadObjectCommand({ Bucket: BUCKET, Key: named }));
    const current = head.VersionId;
    expect(current).toBeTruthy();

    const stale = 'bulk/stale.txt';
    await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: stale, Body: 'stale' }));
    // Two locked keys: one entry names a stale version, the other its current one. An
    // entry stands for the verb it names, so the order of the two refusals has to be the
    // order `DELETE /{key}?versionId=` takes — a stale id first, the lock second.
    const lockedStale = await locked('bulk/locked-stale.txt', 'COMPLIANCE');
    const lockedCurrent = await locked('bulk/locked-current.txt', 'COMPLIANCE');
    const lockedCurrentId = (await s3.send(new HeadObjectCommand({ Bucket: BUCKET, Key: lockedCurrent }))).VersionId;

    const result = await s3.send(
      new DeleteObjectsCommand({
        Bucket: BUCKET,
        Delete: {
          Objects: [
            { Key: named, VersionId: current },
            // A well-shaped id from another deployment names no current version here.
            { Key: stale, VersionId: 'r9Qh2v1pL0sYc8KmTbN4wXeZ' },
            { Key: lockedStale, VersionId: 'r9Qh2v1pL0sYc8KmTbN4wXeZ' },
            { Key: lockedCurrent, VersionId: lockedCurrentId },
          ],
        },
      }),
    );

    expect(result.Deleted?.map((entry) => entry.Key)).toEqual([named]);
    expect(result.Errors?.map((entry) => [entry.Key, entry.Code]).sort()).toEqual(
      [
        [lockedCurrent, 'AccessDenied'],
        [lockedStale, 'NoSuchVersion'],
        [stale, 'NoSuchVersion'],
      ].sort(),
    );

    // The same two answers from the single verb, which is what the batch stands for.
    expect(
      (
        await failure(
          s3.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: lockedStale, VersionId: 'r9Qh2v1pL0sYc8KmTbN4wXeZ' })),
        )
      ).code,
    ).toBe('NoSuchVersion');
    expect(
      (
        await failure(
          s3.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: lockedCurrent, VersionId: lockedCurrentId })),
        )
      ).code,
    ).toBe('AccessDenied');

    // The document and the bucket agree: the named version went, nothing else did.
    expect((await failure(s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: named })))).status).toBe(404);
    for (const survivor of [stale, lockedStale, lockedCurrent]) {
      await expect(s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: survivor }))).resolves.toBeDefined();
    }
  });

  it('refuses a multipart upload onto a locked key at create and again at complete', async () => {
    // Both halves of ADR-002 §6's pair. The first fails before megabytes are uploaded;
    // the second catches a lock that landed while they were going up, which is the only
    // one of the two that can be authoritative.
    const key = await locked('enforce/multipart.bin', 'COMPLIANCE');

    const created = await failure(s3.send(new CreateMultipartUploadCommand({ Bucket: BUCKET, Key: key })));
    expect(created.status).toBe(403);
    expect(created.code).toBe('AccessDenied');

    // The late case: start on a free key, upload a part, then lock the key.
    const racy = 'enforce/multipart-late.bin';
    await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: racy, Body: 'first' }));
    const upload = await s3.send(new CreateMultipartUploadCommand({ Bucket: BUCKET, Key: racy }));
    const part = await s3.send(
      new UploadPartCommand({
        Bucket: BUCKET,
        Key: racy,
        UploadId: upload.UploadId,
        PartNumber: 1,
        Body: filler(5 * 1024 * 1024),
      }),
    );
    await s3.send(
      new PutObjectRetentionCommand({
        Bucket: BUCKET,
        Key: racy,
        Retention: { Mode: 'COMPLIANCE', RetainUntilDate: soon() },
      }),
    );

    const completed = await failure(
      s3.send(
        new CompleteMultipartUploadCommand({
          Bucket: BUCKET,
          Key: racy,
          UploadId: upload.UploadId,
          MultipartUpload: { Parts: [{ PartNumber: 1, ETag: part.ETag }] },
        }),
      ),
    );
    expect(completed.status).toBe(403);
    expect(completed.code).toBe('AccessDenied');

    // The object the lock protects is the one that was there, not the upload's bytes.
    const got = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: racy }));
    expect((await body(got.Body)).toString()).toBe('first');
  });
});
