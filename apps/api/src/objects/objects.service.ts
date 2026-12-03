import type { Readable } from 'node:stream';
import {
  DeleteObjectsCommand,
  GetObjectCommand,
  GetObjectLegalHoldCommand,
  GetObjectRetentionCommand,
  ListObjectsV2Command,
  PutObjectLegalHoldCommand,
  PutObjectRetentionCommand,
  type S3Client,
  S3ServiceException,
} from '@aws-sdk/client-s3';
import { Upload } from '@aws-sdk/lib-storage';
import {
  BadGatewayException,
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  InternalServerErrorException,
  NotFoundException,
} from '@nestjs/common';
import type { Principal } from '../auth/principal';
import type { BucketView } from '../buckets/bucket.view';
import { BucketsService } from '../buckets/buckets.service';
import type { RetentionMode } from '../db/entities';
import { isSyncPendingCode, syncPendingFailure } from './gateway-sync';
import { normalizePrefix, type ObjectListView, type ObjectLockView, relativeName } from './object.view';
import {
  classifyFailure,
  explainCeiling,
  explainLockNotRecorded,
  explainMalformed,
  explainRefusal,
  type LockIntent,
} from './object-lock.refusal';
import { ObjectLockStore } from './object-lock.store';
import { type ConsoleIdentity, S3GatewayService } from './s3-gateway.service';

/** One listing page. Large enough that a normal folder arrives whole. */
const PAGE_SIZE = 500;

/** Folder semantics: a listing stops at the first `/` below the browsed prefix. */
const DELIMITER = '/';

/** What a download without a better answer from the backend is served as. */
const DEFAULT_CONTENT_TYPE = 'application/octet-stream';

/** An object on its way in: its key, its bytes, and what the client called them. */
export type UploadedObject = { key: string; body: Readable; contentType?: string };

/**
 * A retention to store, or `null` to remove the one that is there.
 *
 * Removing is the request that needs a governance bypass, and is refused outright on a
 * `COMPLIANCE` retention (ADR-002 §6).
 */
export type RetentionChange = { mode: RetentionMode; retainUntil: Date } | null;

/** What a lock write asks for, and whether the caller is overriding governance to do it. */
export type LockWrite = { key: string; bypassGovernance?: boolean };

/** A retention write: the object, the override, and the retention itself. */
export type RetentionWrite = LockWrite & { retention: RetentionChange };

/** A delete: the keys, and whether a `GOVERNANCE` retention is being overridden. */
export type DeleteRequest = { keys: string[]; bypassGovernance?: boolean };

export type ObjectDownload = {
  body: Readable;
  contentType: string;
  contentLength: number | null;
  etag: string | null;
};

/**
 * The console's file browser, served through the S3 data plane.
 *
 * Every read and write here is an ordinary S3 call to the gateway, signed with the
 * workspace's console credential (see {@link ConsoleCredentialsService}). Routing,
 * re-signing to an external backend and — once it lands — decryption are the gateway's
 * to do, so the browser works the same on all three bucket modes without knowing which
 * one it is looking at.
 */
@Injectable()
export class ObjectsService {
  constructor(
    private readonly buckets: BucketsService,
    private readonly gateway: S3GatewayService,
    private readonly locks: ObjectLockStore,
  ) {}

  async list(
    principal: Principal,
    bucketId: string,
    query: { prefix?: string; continuationToken?: string },
  ): Promise<ObjectListView> {
    const prefix = normalizePrefix(query.prefix);
    const { client, bucket } = await this.connect(principal, bucketId);

    const response = await this.call(bucket, () =>
      client.send(
        new ListObjectsV2Command({
          Bucket: bucket.name,
          Prefix: prefix || undefined,
          Delimiter: DELIMITER,
          ContinuationToken: query.continuationToken,
          MaxKeys: PAGE_SIZE,
        }),
      ),
    );

    const entries = (response.Contents ?? [])
      .filter((entry): entry is typeof entry & { Key: string } => typeof entry.Key === 'string')
      // A key equal to the prefix is the folder marker some clients write, not a file
      // in it: showing it would put a nameless row at the top of every folder.
      .filter((entry) => entry.Key !== prefix);

    // One query for the whole page, and only on a bucket that can hold a lock. Asking
    // the data plane per object would be two signed round trips per row.
    const locks = bucket.objectLockEnabled
      ? await this.locks.forKeys(
          bucket.id,
          entries.map((entry) => entry.Key),
        )
      : new Map<string, ObjectLockView>();

    return {
      prefix,
      folders: (response.CommonPrefixes ?? [])
        .map((entry) => entry.Prefix)
        .filter((value): value is string => typeof value === 'string')
        .map((value) => ({ prefix: value, name: relativeName(value, prefix) })),
      objects: entries.map((entry) => ({
        key: entry.Key,
        name: relativeName(entry.Key, prefix),
        size: entry.Size ?? 0,
        lastModified: entry.LastModified?.toISOString() ?? null,
        etag: entry.ETag ?? null,
        lock: locks.get(entry.Key) ?? null,
      })),
      nextContinuationToken: response.IsTruncated ? (response.NextContinuationToken ?? null) : null,
    };
  }

  /**
   * Stream a body in. `Upload` switches to a multipart upload once the body passes its
   * part size, which is what makes a file too large for one request work at all — and
   * it is the same multipart path an SDK client would take (ADR-001 §6).
   */
  async put(principal: Principal, bucketId: string, object: UploadedObject): Promise<void> {
    const { client, bucket } = await this.connect(principal, bucketId);

    await this.call(
      bucket,
      async () => {
        const upload = new Upload({
          client,
          params: {
            Bucket: bucket.name,
            Key: object.key,
            Body: object.body,
            ContentType: object.contentType || DEFAULT_CONTENT_TYPE,
          },
        });
        await upload.done();
      },
      // An upload over a locked key is a delete of the protected bytes, and ADR-002 §6
      // refuses it with the delete's own code. Without this the uploader would see
      // "the storage gateway refused the request (AccessDenied)".
      { key: object.key, intent: 'overwrite' },
    );
  }

  async get(principal: Principal, bucketId: string, key: string): Promise<ObjectDownload> {
    const { client, bucket } = await this.connect(principal, bucketId);

    const response = await this.call(bucket, () =>
      client.send(new GetObjectCommand({ Bucket: bucket.name, Key: key })),
    );
    if (!response.Body) {
      throw new NotFoundException(`object "${key}" has no body`);
    }

    return {
      body: response.Body as Readable,
      contentType: response.ContentType ?? DEFAULT_CONTENT_TYPE,
      contentLength: response.ContentLength ?? null,
      etag: response.ETag ?? null,
    };
  }

  /**
   * Delete one key or many. `DeleteObjects` reports per-key failures in its body rather
   * than as an error, so the outcome is returned per key instead of collapsing into one
   * success: deleting a folder can partly fail, and the browser has to say which part.
   */
  async remove(
    principal: Principal,
    bucketId: string,
    request: DeleteRequest,
  ): Promise<{ deleted: string[]; errors: { key: string; message: string }[] }> {
    const bypassGovernance = this.authorizeBypass(principal, request);
    const { client, bucket } = await this.connect(principal, bucketId, bypassGovernance ? 'bypass' : 'browse');

    const locks = bucket.objectLockEnabled
      ? await this.locks.forKeys(bucket.id, request.keys)
      : new Map<string, ObjectLockView>();
    const held: string[] = [];
    const sendable: string[] = [];
    for (const key of request.keys) {
      (deletable(locks.get(key) ?? null, bypassGovernance) ? sendable : held).push(key);
    }

    // Every key in the batch is locked, so there is no request worth making.
    if (sendable.length === 0) {
      return { deleted: [], errors: held.map((key) => refusalFor(locks, key)) };
    }

    const response = await this.call(bucket, () =>
      client.send(
        new DeleteObjectsCommand({
          Bucket: bucket.name,
          Delete: { Objects: sendable.map((key) => ({ Key: key })), Quiet: false },
          // Honoured only with `lock_bypass`, which only the bypass credential holds —
          // and never against a `COMPLIANCE` retention or a legal hold (ADR-002 §6).
          BypassGovernanceRetention: bypassGovernance || undefined,
        }),
      ),
    );

    // `DeleteObjects` answers `200` with a per-key `AccessDenied` for a locked object
    // rather than failing the batch, so a refusal arrives here and not in the error path.
    const refused = (response.Errors ?? []).map((entry) => {
      const key = entry.Key ?? '';
      return entry.Code === 'AccessDenied'
        ? refusalFor(locks, key)
        : { key, message: entry.Message ?? entry.Code ?? 'the data plane refused the delete' };
    });

    return {
      deleted: (response.Deleted ?? [])
        .map((entry) => entry.Key)
        .filter((key): key is string => typeof key === 'string'),
      errors: [...held.map((key) => refusalFor(locks, key)), ...refused],
    };
  }

  /**
   * An object's lock, read through the data plane rather than out of the database.
   *
   * This is the "then verify" half of ADR-002 §6's safe sequence: a lock the gateway
   * reports back is one the gateway agrees it is enforcing, which a row the control
   * plane read a moment ago does not establish. Both verbs answer `404
   * NoSuchObjectLockConfiguration` when there is nothing to report, which is a lock of
   * `null` and not a failure.
   */
  async lockOf(principal: Principal, bucketId: string, key: string): Promise<ObjectLockView | null> {
    const bucket = await this.buckets.get(principal, bucketId);
    // Nothing to ask about, and nothing to ask: a bucket without locking answers `404`
    // to both verbs, and this way it does not need a reachable data plane to say so.
    if (!bucket.objectLockEnabled) return null;
    const client = await this.gateway.clientFor(principal.workspaceId, bucket.id);

    const retention = await this.optional(bucket, () =>
      client.send(new GetObjectRetentionCommand({ Bucket: bucket.name, Key: key })),
    );
    const hold = await this.optional(bucket, () =>
      client.send(new GetObjectLegalHoldCommand({ Bucket: bucket.name, Key: key })),
    );
    if (!retention && !hold) return null;

    const mode = (retention?.Retention?.Mode as RetentionMode | undefined) ?? null;
    const retainUntil = retention?.Retention?.RetainUntilDate ?? null;
    const legalHold = hold?.LegalHold?.Status === 'ON';

    return {
      mode,
      retainUntil: retainUntil ? retainUntil.toISOString() : null,
      legalHold,
      protected: legalHold || (retainUntil !== null && retainUntil.getTime() > Date.now()),
    };
  }

  /**
   * Store, extend or remove a retention, then report back what the data plane holds.
   *
   * The re-read is not decoration. ADR-002 §6 records that a lock set while a write is
   * in flight does not protect that write, so "set the lock, then verify what it
   * protects" is the only sequence that is safe against a concurrent writer — and a
   * console that returned its own request body as the result would be asserting the
   * opposite.
   */
  async setRetention(principal: Principal, bucketId: string, write: RetentionWrite): Promise<ObjectLockView | null> {
    const bypassGovernance = this.authorizeBypass(principal, write);
    // Both refusals before the data plane is touched: whether the caller may bypass, and
    // whether the bucket can hold a lock at all, are answerable here.
    const bucket = await this.buckets.get(principal, bucketId);
    this.requireLockEnabled(bucket);
    const client = await this.gateway.clientFor(
      principal.workspaceId,
      bucket.id,
      bypassGovernance ? 'bypass' : 'browse',
    );

    await this.call(
      bucket,
      () =>
        client.send(
          new PutObjectRetentionCommand({
            Bucket: bucket.name,
            Key: write.key,
            // An empty `Retention` is the removal (ADR-002 §3), which is the request that
            // needs the bypass and is refused outright on COMPLIANCE.
            Retention: write.retention
              ? { Mode: write.retention.mode, RetainUntilDate: write.retention.retainUntil }
              : {},
            BypassGovernanceRetention: bypassGovernance || undefined,
          }),
        ),
      { key: write.key, intent: 'retention' },
    );

    return this.lockOf(principal, bucketId, write.key);
  }

  /** Turn a legal hold on or off, then report back what the data plane holds. */
  async setLegalHold(
    principal: Principal,
    bucketId: string,
    hold: { key: string; status: 'ON' | 'OFF' },
  ): Promise<ObjectLockView | null> {
    const bucket = await this.buckets.get(principal, bucketId);
    this.requireLockEnabled(bucket);
    const client = await this.gateway.clientFor(principal.workspaceId, bucket.id);

    await this.call(
      bucket,
      () =>
        client.send(
          new PutObjectLegalHoldCommand({ Bucket: bucket.name, Key: hold.key, LegalHold: { Status: hold.status } }),
        ),
      { key: hold.key, intent: 'legal-hold' },
    );

    return this.lockOf(principal, bucketId, hold.key);
  }

  /**
   * A bypass is the one thing in the file browser that the signed-in role decides.
   *
   * Checked here rather than on the route so that the capability, and not one HTTP
   * handler, is what carries the gate. ADR-002 §6 makes a governance override separately
   * grantable; this console grants it to an `admin` and to nobody else, and a
   * `COMPLIANCE` retention is still beyond it — that refusal is the gateway's and
   * ADR-002 §11 promises it to every credential.
   */
  private authorizeBypass(principal: Principal, write: { bypassGovernance?: boolean }): boolean {
    if (!write.bypassGovernance) return false;
    if (principal.role !== 'admin') {
      throw new ForbiddenException('bypassing a GOVERNANCE retention requires the admin role');
    }
    return true;
  }

  private requireLockEnabled(bucket: BucketView): void {
    if (!bucket.objectLockEnabled) {
      throw new ConflictException(
        `bucket "${bucket.name}" was created without Object Lock, so its objects cannot carry a retention or a legal hold`,
      );
    }
  }

  /**
   * Resolve the bucket in the caller's workspace and build a client for it.
   *
   * The workspace check is here and not in the gateway's grant: the console credential
   * is workspace-wide, so this lookup — which 404s on a bucket belonging to another
   * tenant — is what keeps one workspace's session out of another's objects.
   */
  private async connect(
    principal: Principal,
    bucketId: string,
    identity: ConsoleIdentity = 'browse',
  ): Promise<{ client: S3Client; bucket: BucketView }> {
    // Authorize before anything else: a bucket in another workspace is a 404 here
    // whatever the state of this deployment's configuration.
    const bucket = await this.buckets.get(principal, bucketId);
    const client = await this.gateway.clientFor(principal.workspaceId, bucket.id, identity);
    return { client, bucket };
  }

  /**
   * Turn a data-plane failure into an answer the console can render.
   *
   * The S3 error carries a code but also an endpoint, a request id and sometimes a
   * backend's own message; only the code is safe and useful to show, so that is all that
   * crosses — except where `lock` is given, in which case the code is mapped to a
   * sentence this service composes from the control plane's own state. ADR-002 §7 makes
   * every lock refusal an opaque `403` on purpose, so the data plane cannot tell a
   * caller why; the console can, and this is where that happens.
   */
  private async call<T>(
    bucket: BucketView,
    operation: () => Promise<T>,
    lock?: { key: string; intent: LockIntent },
  ): Promise<T> {
    try {
      return await operation();
    } catch (error) {
      if (error instanceof S3ServiceException && lock) {
        await this.rethrowLockFailure(error, { bucket, ...lock });
      }
      throw await this.asFailure(error, bucket);
    }
  }

  /**
   * The failure to raise, which is the generic mapping unless the data plane is simply
   * behind.
   *
   * The control plane made the writes the gateway is missing, so it — and only it — can
   * tell "not provisioned yet" from "not allowed": inside the gateway's cache TTL an
   * `AccessDenied` or a `NoSuchBucket` on a bucket this service can see is propagation,
   * not refusal (SUP-1010). The grant read happens here, on the failure path, so a
   * listing that works costs nothing for it.
   */
  private async asFailure(error: unknown, bucket: BucketView): Promise<Error> {
    if (error instanceof S3ServiceException && isSyncPendingCode(codeOf(error))) {
      if (await this.gateway.syncPending(bucket)) return syncPendingFailure(bucket.name);
    }
    return asHttpFailure(error);
  }

  /**
   * Re-raise a lock-caused refusal as something readable, or return and let the generic
   * mapping have it.
   *
   * What a failure means is `classifyFailure`'s to decide — and it decides on the code,
   * not on the status, because `500` alone cannot tell "the bytes landed and the lock did
   * not" from an IO failure that wrote nothing.
   */
  private async rethrowLockFailure(
    error: S3ServiceException,
    lock: { bucket: BucketView; key: string; intent: LockIntent },
  ): Promise<void> {
    switch (classifyFailure({ status: error.$metadata.httpStatusCode, code: codeOf(error) })) {
      case 'protected': {
        const current = lock.bucket.objectLockEnabled ? await this.locks.forKey(lock.bucket.id, lock.key) : null;
        throw new ForbiddenException(explainRefusal(current, lock.key, lock.intent));
      }
      case 'ceiling':
        throw new BadRequestException(explainCeiling(lock.bucket));
      case 'malformed':
        throw new BadRequestException(explainMalformed(lock.key));
      case 'lock-not-recorded':
        throw new InternalServerErrorException(explainLockNotRecorded(lock.key));
      default:
        // Not about Object Lock. `asHttpFailure` has it.
        return;
    }
  }

  /**
   * A `GET` whose documented answer for "there is nothing here" is a `404`.
   *
   * Only a `404` is absence. A `403` is a missing `lock_read` grant and has to stay a
   * failure — reporting it as "no lock" would show an unlocked object to a caller that
   * is simply not allowed to see the lock.
   */
  private async optional<T>(bucket: BucketView, operation: () => Promise<T>): Promise<T | null> {
    try {
      return await operation();
    } catch (error) {
      if (error instanceof S3ServiceException && error.$metadata.httpStatusCode === 404) {
        return null;
      }
      throw await this.asFailure(error, bucket);
    }
  }
}

/**
 * Whether the control plane will ask the data plane to delete this key at all.
 *
 * **This is not what protects the object.** The gateway is: a retention check sits in the
 * proxy ahead of backend resolution, and an S3 client holding a key never comes through
 * here. What this is for is the console's own honesty — the browser has just rendered the
 * row as locked and told the reader why, so issuing the delete anyway would make the
 * screen a liar — and it is a deliberately exact copy of the gateway's decision rather
 * than a second policy: protected is refused, a `GOVERNANCE` retention yields to a
 * bypass, and a `COMPLIANCE` retention or a legal hold yields to nothing (ADR-002 §6).
 *
 * It also covers one gap while it exists: `DeleteObjects` is the verb the console uses
 * and the one the gateway does not check yet (SUP-993 closes it). When it does, this
 * function stops being the only thing standing between a console click and a locked
 * object, which is the point — it was never meant to be.
 */
function deletable(lock: ObjectLockView | null, bypassGovernance: boolean): boolean {
  if (!lock?.protected) return true;
  if (lock.legalHold) return false;
  return bypassGovernance && lock.mode === 'GOVERNANCE';
}

/** A per-key refusal in the shape `DeleteObjects` reports one, with the reason filled in. */
function refusalFor(locks: Map<string, ObjectLockView>, key: string): { key: string; message: string } {
  return { key, message: explainRefusal(locks.get(key) ?? null, key, 'delete') };
}

/**
 * The S3 error code the gateway sent.
 *
 * For a code the SDK does not model — which every one of ADR-002's is — `name` is the
 * code string. `Code` is read first anyway: it is what the XML actually carried, and a
 * future modelled code would change `name` and not it.
 */
function codeOf(error: S3ServiceException): string {
  return (error as unknown as { Code?: string }).Code ?? error.name;
}

/**
 * The generic mapping: a code the console can show, and nothing else from the response.
 *
 * The S3 error also carries an endpoint, a request id and sometimes a backend's own
 * message, none of which belongs in a browser.
 */
function asHttpFailure(error: unknown): Error {
  if (error instanceof S3ServiceException) {
    const status = error.$metadata.httpStatusCode;
    if (status === 404 || error.name === 'NoSuchKey' || error.name === 'NotFound') {
      return new NotFoundException('no such object');
    }
    return new BadGatewayException(`the storage gateway refused the request (${error.name})`);
  }
  return new BadGatewayException('the storage gateway could not be reached');
}
