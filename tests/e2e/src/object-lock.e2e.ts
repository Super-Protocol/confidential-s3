/**
 * The Object Lock vocabulary of ADR-002, driven by the AWS SDK against the real gateway.
 *
 * Scope is this stage's: the verbs answer the documents §3 fixes, the retention store
 * round-trips, the upload-time headers create a lock the retention verbs then report, each
 * verb is authorized against its own action, the ceiling refuses what it must, and a bucket
 * created without locking is untouched. Refusing a write or a delete over a protected
 * object across every path of §6 — `DeleteObjects` per-key errors, multipart at `Create`
 * and again at `Complete`, the bypass relaxation — is `object-lock-enforcement.e2e.ts`,
 * which runs against one lock-enabled bucket per mode.
 *
 * The SDK is the point of running this at all. `PutObjectRetention` and friends are
 * modelled commands with their own XML and their own required headers, so "the gateway
 * answers the right document" and "the SDK can parse what the gateway answered" are
 * different claims, and only the second one is a working feature.
 */

import {
  AbortMultipartUploadCommand,
  CompleteMultipartUploadCommand,
  CreateMultipartUploadCommand,
  GetObjectCommand,
  GetObjectLegalHoldCommand,
  GetObjectLockConfigurationCommand,
  GetObjectRetentionCommand,
  HeadObjectCommand,
  PutObjectCommand,
  PutObjectLegalHoldCommand,
  PutObjectLockConfigurationCommand,
  PutObjectRetentionCommand,
  UploadPartCommand,
} from '@aws-sdk/client-s3';
import { ACCOUNTS, clientFor, failure } from './harness';

/** Granted all three lock actions on `vault`. */
const s3 = clientFor(ACCOUNTS.full);
/** Granted read, write and list on `vault`, and no lock action at all. */
const unlocked = clientFor(ACCOUNTS.readonly);

const VAULT = 'vault';
/** Created without Object Lock, and therefore the control for every case below. */
const PLAIN = 'photos';

/** A retain-until date inside `vault`'s 365-day ceiling. */
function soon(days = 30): Date {
  return new Date(Date.now() + days * 86_400_000);
}

describe('object lock on a bucket created with it', () => {
  it('reports the bucket configuration, and takes a default retention rule', async () => {
    const empty = await s3.send(new GetObjectLockConfigurationCommand({ Bucket: VAULT }));
    expect(empty.ObjectLockConfiguration?.ObjectLockEnabled).toBe('Enabled');

    await s3.send(
      new PutObjectLockConfigurationCommand({
        Bucket: VAULT,
        ObjectLockConfiguration: {
          ObjectLockEnabled: 'Enabled',
          Rule: { DefaultRetention: { Mode: 'GOVERNANCE', Days: 7 } },
        },
      }),
    );

    const configured = await s3.send(new GetObjectLockConfigurationCommand({ Bucket: VAULT }));
    expect(configured.ObjectLockConfiguration?.Rule?.DefaultRetention).toMatchObject({
      Mode: 'GOVERNANCE',
      Days: 7,
    });

    // Removing the rule leaves the bucket lock-enabled with no default, which is the
    // state every lock-enabled bucket starts in.
    await s3.send(
      new PutObjectLockConfigurationCommand({
        Bucket: VAULT,
        ObjectLockConfiguration: { ObjectLockEnabled: 'Enabled' },
      }),
    );
    const cleared = await s3.send(new GetObjectLockConfigurationCommand({ Bucket: VAULT }));
    expect(cleared.ObjectLockConfiguration?.Rule).toBeUndefined();
  });

  it('round-trips a retention and a legal hold through the store', async () => {
    const key = 'retention/round-trip.txt';
    const until = soon();
    await s3.send(new PutObjectCommand({ Bucket: VAULT, Key: key, Body: 'locked bytes' }));

    await s3.send(
      new PutObjectRetentionCommand({
        Bucket: VAULT,
        Key: key,
        Retention: { Mode: 'COMPLIANCE', RetainUntilDate: until },
      }),
    );

    const retention = await s3.send(new GetObjectRetentionCommand({ Bucket: VAULT, Key: key }));
    expect(retention.Retention?.Mode).toBe('COMPLIANCE');
    // Stored at second resolution, which is what the contract renders.
    expect(Math.floor((retention.Retention?.RetainUntilDate?.getTime() ?? 0) / 1000)).toBe(
      Math.floor(until.getTime() / 1000),
    );

    // An object under retention with no hold answers OFF rather than 404: it has a lock
    // record, and that is AWS's answer.
    const off = await s3.send(new GetObjectLegalHoldCommand({ Bucket: VAULT, Key: key }));
    expect(off.LegalHold?.Status).toBe('OFF');

    await s3.send(new PutObjectLegalHoldCommand({ Bucket: VAULT, Key: key, LegalHold: { Status: 'ON' } }));
    const on = await s3.send(new GetObjectLegalHoldCommand({ Bucket: VAULT, Key: key }));
    expect(on.LegalHold?.Status).toBe('ON');

    // The hold did not disturb the retention beside it.
    const still = await s3.send(new GetObjectRetentionCommand({ Bucket: VAULT, Key: key }));
    expect(still.Retention?.Mode).toBe('COMPLIANCE');
  });

  it('honours the upload-time headers, which used to be dropped silently', async () => {
    // The real defect ADR-002 was filed on: `aws s3 cp --object-lock-mode …` answered
    // 200 and nothing was locked, anywhere.
    const key = 'retention/at-upload.txt';
    const until = soon(10);

    await s3.send(
      new PutObjectCommand({
        Bucket: VAULT,
        Key: key,
        Body: 'locked on arrival',
        ObjectLockMode: 'GOVERNANCE',
        ObjectLockRetainUntilDate: until,
        ObjectLockLegalHoldStatus: 'ON',
      }),
    );

    const retention = await s3.send(new GetObjectRetentionCommand({ Bucket: VAULT, Key: key }));
    expect(retention.Retention?.Mode).toBe('GOVERNANCE');
    const hold = await s3.send(new GetObjectLegalHoldCommand({ Bucket: VAULT, Key: key }));
    expect(hold.LegalHold?.Status).toBe('ON');

    // And they come back on a read, to a caller holding `lock_read`.
    const head = await s3.send(new HeadObjectCommand({ Bucket: VAULT, Key: key }));
    expect(head.ObjectLockMode).toBe('GOVERNANCE');
    expect(head.ObjectLockLegalHoldStatus).toBe('ON');
  });

  it('keeps the lock headers off a read by a caller without lock_read', async () => {
    // ADR-002 §5: omitted rather than refused. A reader that may not inspect locks can
    // still read the bytes it was granted; emitting them to everyone would hand out a map
    // of which objects cannot be touched, and until when.
    const key = 'retention/hidden.txt';
    await s3.send(
      new PutObjectCommand({
        Bucket: VAULT,
        Key: key,
        Body: 'bytes',
        ObjectLockMode: 'GOVERNANCE',
        ObjectLockRetainUntilDate: soon(5),
      }),
    );

    const seen = await s3.send(new HeadObjectCommand({ Bucket: VAULT, Key: key }));
    expect(seen.ObjectLockMode).toBe('GOVERNANCE');

    const hidden = await unlocked.send(new GetObjectCommand({ Bucket: VAULT, Key: key }));
    expect(hidden.ObjectLockMode).toBeUndefined();
    expect(hidden.ObjectLockRetainUntilDate).toBeUndefined();
    // The read itself still succeeds, which is the whole point of omitting rather than
    // refusing.
    expect(hidden.ContentLength).toBe(5);
  });

  it('refuses an upload-time lock to a caller holding write but not lock_write', async () => {
    // Otherwise the upload path would be a way around the lock grant, and a write-only
    // credential could put a seven-year COMPLIANCE retention on a customer's storage.
    const key = 'retention/refused.txt';
    const refused = await failure(
      unlocked.send(
        new PutObjectCommand({
          Bucket: VAULT,
          Key: key,
          Body: 'bytes',
          ObjectLockMode: 'COMPLIANCE',
          ObjectLockRetainUntilDate: soon(5),
        }),
      ),
    );
    expect(refused.status).toBe(403);
    expect(refused.code).toBe('AccessDenied');

    // The same client can write the same object without the lock headers: it holds
    // `write`, and what it was refused is the lock.
    await unlocked.send(new PutObjectCommand({ Bucket: VAULT, Key: key, Body: 'bytes' }));
  });

  it('refuses each lock verb to a caller without its action, opaquely', async () => {
    const key = 'retention/ungranted.txt';
    await s3.send(new PutObjectCommand({ Bucket: VAULT, Key: key, Body: 'bytes' }));

    const refusals = await Promise.all([
      failure(unlocked.send(new GetObjectLockConfigurationCommand({ Bucket: VAULT }))),
      failure(unlocked.send(new GetObjectRetentionCommand({ Bucket: VAULT, Key: key }))),
      failure(unlocked.send(new GetObjectLegalHoldCommand({ Bucket: VAULT, Key: key }))),
      failure(
        unlocked.send(
          new PutObjectRetentionCommand({
            Bucket: VAULT,
            Key: key,
            Retention: { Mode: 'GOVERNANCE', RetainUntilDate: soon(5) },
          }),
        ),
      ),
      failure(unlocked.send(new PutObjectLegalHoldCommand({ Bucket: VAULT, Key: key, LegalHold: { Status: 'ON' } }))),
    ]);

    for (const refused of refusals) {
      // Always the same opaque 403: distinguishing "locked" from "no grant" would turn the
      // data plane into a probe for which objects are under retention.
      expect(refused.status).toBe(403);
      expect(refused.code).toBe('AccessDenied');
    }
  });

  it('refuses a retention past the bucket ceiling, naming the ceiling', async () => {
    const key = 'retention/too-long.txt';
    await s3.send(new PutObjectCommand({ Bucket: VAULT, Key: key, Body: 'bytes' }));

    const refused = await failure(
      s3.send(
        new PutObjectRetentionCommand({
          Bucket: VAULT,
          Key: key,
          Retention: { Mode: 'COMPLIANCE', RetainUntilDate: soon(400) },
        }),
      ),
    );
    expect(refused.status).toBe(400);
    expect(refused.code).toBe('InvalidArgument');
    // ADR-002 §6.1 makes this the one refusal that says *why*, because the caller can act
    // on it and the ceiling is a property of the bucket rather than of any object. The
    // status code alone would be satisfied by any wrong value.
    expect(refused.message).toContain('365');

    // Inside the ceiling the same request is served.
    await s3.send(
      new PutObjectRetentionCommand({
        Bucket: VAULT,
        Key: key,
        Retention: { Mode: 'COMPLIANCE', RetainUntilDate: soon(364) },
      }),
    );
  });

  it('will not shorten or remove a COMPLIANCE retention for anyone', async () => {
    // The sentence ADR-002 §11 bounds the whole feature with, end to end: COMPLIANCE
    // cannot be shortened or removed through any API this deployment exposes, by any
    // credential — and `s3` here holds `lock_bypass`.
    const key = 'retention/compliance.txt';
    await s3.send(new PutObjectCommand({ Bucket: VAULT, Key: key, Body: 'bytes' }));
    await s3.send(
      new PutObjectRetentionCommand({
        Bucket: VAULT,
        Key: key,
        Retention: { Mode: 'COMPLIANCE', RetainUntilDate: soon(60) },
      }),
    );

    const shortened = await failure(
      s3.send(
        new PutObjectRetentionCommand({
          Bucket: VAULT,
          Key: key,
          Retention: { Mode: 'COMPLIANCE', RetainUntilDate: soon(5) },
          BypassGovernanceRetention: true,
        }),
      ),
    );
    expect(shortened.status).toBe(403);

    // Extending it is not a relaxation, and is allowed.
    await s3.send(
      new PutObjectRetentionCommand({
        Bucket: VAULT,
        Key: key,
        Retention: { Mode: 'COMPLIANCE', RetainUntilDate: soon(90) },
      }),
    );
  });

  it('removes a GOVERNANCE retention only with the bypass header and the grant', async () => {
    const key = 'retention/governance.txt';
    await s3.send(new PutObjectCommand({ Bucket: VAULT, Key: key, Body: 'bytes' }));
    const set = () =>
      s3.send(
        new PutObjectRetentionCommand({
          Bucket: VAULT,
          Key: key,
          Retention: { Mode: 'GOVERNANCE', RetainUntilDate: soon(60) },
        }),
      );
    await set();

    // Without the header, the grant alone changes nothing.
    const refused = await failure(s3.send(new PutObjectRetentionCommand({ Bucket: VAULT, Key: key, Retention: {} })));
    expect(refused.status).toBe(403);

    await s3.send(
      new PutObjectRetentionCommand({
        Bucket: VAULT,
        Key: key,
        Retention: {},
        BypassGovernanceRetention: true,
      }),
    );
    const gone = await failure(s3.send(new GetObjectRetentionCommand({ Bucket: VAULT, Key: key })));
    expect(gone.status).toBe(404);
    expect(gone.code).toBe('NoSuchObjectLockConfiguration');
  });

  it('will not create a lock on a key that does not exist', async () => {
    // AWS answers 404 NoSuchKey. Without it a caller holding `lock_write` and not `write`
    // could put a COMPLIANCE row on any name it liked, and every later attempt to write
    // that name would be refused by a lock over nothing — a write denial needing no write
    // grant. On a plaintext bucket this is the backend HEAD answering, which is why it is
    // asserted here rather than only in the unit tests.
    const absent = 'retention/never-written.txt';

    for (const command of [
      new PutObjectRetentionCommand({
        Bucket: VAULT,
        Key: absent,
        Retention: { Mode: 'COMPLIANCE', RetainUntilDate: soon(5) },
      }),
      new PutObjectLegalHoldCommand({ Bucket: VAULT, Key: absent, LegalHold: { Status: 'ON' } }),
    ]) {
      const refused = await failure(s3.send(command));
      expect(refused.status).toBe(404);
      expect(refused.code).toBe('NoSuchKey');
    }

    // Written, then lockable — so the refusal was about the object and not the grant.
    await s3.send(new PutObjectCommand({ Bucket: VAULT, Key: absent, Body: 'now it exists' }));
    await s3.send(
      new PutObjectRetentionCommand({
        Bucket: VAULT,
        Key: absent,
        Retention: { Mode: 'GOVERNANCE', RetainUntilDate: soon(5) },
      }),
    );
  });

  it("does not hand an abandoned upload's lock to the next completion", async () => {
    // A holds lock_write and starts a COMPLIANCE upload, then abandons it. B holds write
    // only and completes its own upload on the same key. B's bytes must not come out under
    // A's irreversible lock — which is what an intent keyed by object name, and never
    // cleared, would have done.
    const key = 'retention/contested.bin';
    const part = Buffer.alloc(5 * 1024 * 1024, 7);

    const abandoned = await s3.send(
      new CreateMultipartUploadCommand({
        Bucket: VAULT,
        Key: key,
        ObjectLockMode: 'COMPLIANCE',
        ObjectLockRetainUntilDate: soon(300),
      }),
    );
    await s3.send(new AbortMultipartUploadCommand({ Bucket: VAULT, Key: key, UploadId: abandoned.UploadId }));

    // B's own upload, with no lock headers and no lock grant.
    const mine = await unlocked.send(new CreateMultipartUploadCommand({ Bucket: VAULT, Key: key }));
    const uploaded = await unlocked.send(
      new UploadPartCommand({
        Bucket: VAULT,
        Key: key,
        UploadId: mine.UploadId,
        PartNumber: 1,
        Body: part,
      }),
    );
    await unlocked.send(
      new CompleteMultipartUploadCommand({
        Bucket: VAULT,
        Key: key,
        UploadId: mine.UploadId,
        MultipartUpload: { Parts: [{ PartNumber: 1, ETag: uploaded.ETag }] },
      }),
    );

    const unlockedObject = await failure(s3.send(new GetObjectRetentionCommand({ Bucket: VAULT, Key: key })));
    expect(unlockedObject.status).toBe(404);
    expect(unlockedObject.code).toBe('NoSuchObjectLockConfiguration');

    // And B can still delete its own object, which it could not under a COMPLIANCE lock.
    await unlocked.send(new PutObjectCommand({ Bucket: VAULT, Key: key, Body: 'replaced' }));
  });

  it("carries a multipart upload's own lock through to its completion", async () => {
    const key = 'retention/multipart.bin';
    const part = Buffer.alloc(5 * 1024 * 1024, 3);

    const upload = await s3.send(
      new CreateMultipartUploadCommand({
        Bucket: VAULT,
        Key: key,
        ObjectLockMode: 'GOVERNANCE',
        ObjectLockRetainUntilDate: soon(20),
      }),
    );
    // Nothing is locked yet: there is no object, and an eager lock would make the
    // completion refuse its own upload.
    const beforeCompletion = await failure(s3.send(new GetObjectRetentionCommand({ Bucket: VAULT, Key: key })));
    expect(beforeCompletion.status).toBe(404);

    const uploaded = await s3.send(
      new UploadPartCommand({
        Bucket: VAULT,
        Key: key,
        UploadId: upload.UploadId,
        PartNumber: 1,
        Body: part,
      }),
    );
    await s3.send(
      new CompleteMultipartUploadCommand({
        Bucket: VAULT,
        Key: key,
        UploadId: upload.UploadId,
        MultipartUpload: { Parts: [{ PartNumber: 1, ETag: uploaded.ETag }] },
      }),
    );

    const retention = await s3.send(new GetObjectRetentionCommand({ Bucket: VAULT, Key: key }));
    expect(retention.Retention?.Mode).toBe('GOVERNANCE');
  });

  it('has nothing to report for an object nothing ever locked', async () => {
    const key = 'retention/never-locked.txt';
    await s3.send(new PutObjectCommand({ Bucket: VAULT, Key: key, Body: 'bytes' }));

    for (const command of [
      new GetObjectRetentionCommand({ Bucket: VAULT, Key: key }),
      new GetObjectLegalHoldCommand({ Bucket: VAULT, Key: key }),
    ]) {
      const absent = await failure(s3.send(command));
      expect(absent.status).toBe(404);
      expect(absent.code).toBe('NoSuchObjectLockConfiguration');
    }
  });
});

describe('a bucket created without object lock', () => {
  it('says so rather than pretending to lock anything', async () => {
    // Nothing about this bucket changed when ADR-002 landed, and these are the answers
    // that prove it — including the one that matters most: a `PutObject` carrying the lock
    // headers is an error, not a 200 with nothing locked.
    const key = 'plain/unlockable.txt';
    await s3.send(new PutObjectCommand({ Bucket: PLAIN, Key: key, Body: 'bytes' }));

    const configuration = await failure(s3.send(new GetObjectLockConfigurationCommand({ Bucket: PLAIN })));
    expect(configuration.status).toBe(404);
    expect(configuration.code).toBe('ObjectLockConfigurationNotFoundError');

    const enabling = await failure(
      s3.send(
        new PutObjectLockConfigurationCommand({
          Bucket: PLAIN,
          ObjectLockConfiguration: { ObjectLockEnabled: 'Enabled' },
        }),
      ),
    );
    expect(enabling.status).toBe(409);
    expect(enabling.code).toBe('InvalidBucketState');

    const retention = await failure(s3.send(new GetObjectRetentionCommand({ Bucket: PLAIN, Key: key })));
    expect(retention.status).toBe(400);
    expect(retention.code).toBe('InvalidRequest');

    const atUpload = await failure(
      s3.send(
        new PutObjectCommand({
          Bucket: PLAIN,
          Key: key,
          Body: 'bytes',
          ObjectLockMode: 'GOVERNANCE',
          ObjectLockRetainUntilDate: soon(5),
        }),
      ),
    );
    expect(atUpload.status).toBe(400);
    expect(atUpload.code).toBe('InvalidRequest');

    // And an ordinary read is exactly what it was.
    const read = await s3.send(new GetObjectCommand({ Bucket: PLAIN, Key: key }));
    expect(read.ContentLength).toBe(5);
    expect(read.ObjectLockMode).toBeUndefined();
  });
});
