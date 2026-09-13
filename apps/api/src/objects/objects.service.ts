import type { Readable } from 'node:stream';
import {
  DeleteObjectsCommand,
  GetObjectCommand,
  ListObjectsV2Command,
  S3Client,
  S3ServiceException,
} from '@aws-sdk/client-s3';
import { Upload } from '@aws-sdk/lib-storage';
import {
  BadGatewayException,
  Inject,
  Injectable,
  NotFoundException,
  ServiceUnavailableException,
} from '@nestjs/common';
import type { Principal } from '../auth/principal';
import type { BucketView } from '../buckets/bucket.view';
import { BucketsService } from '../buckets/buckets.service';
import { APP_CONFIG, type AppConfig } from '../config/env';
import { ConsoleCredentialsService } from './console-credentials.service';
import { normalizePrefix, type ObjectListView, relativeName } from './object.view';

/** One listing page. Large enough that a normal folder arrives whole. */
const PAGE_SIZE = 500;

/** Folder semantics: a listing stops at the first `/` below the browsed prefix. */
const DELIMITER = '/';

/** What a download without a better answer from the backend is served as. */
const DEFAULT_CONTENT_TYPE = 'application/octet-stream';

/** An object on its way in: its key, its bytes, and what the client called them. */
export type UploadedObject = { key: string; body: Readable; contentType?: string };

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
  /**
   * One S3 client per workspace, keyed by the credential it was built with.
   *
   * A client owns a keep-alive connection pool, so building one per request would leak
   * sockets on a long-running process — and destroying it after each request is not an
   * option either, because a download's body is still being read after the handler
   * returns. A deployment has a handful of workspaces at most, and the entry is replaced
   * the moment the credential behind it changes.
   */
  private readonly clients = new Map<string, { accessKey: string; client: S3Client }>();

  constructor(
    private readonly buckets: BucketsService,
    private readonly credentials: ConsoleCredentialsService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  async list(
    principal: Principal,
    bucketId: string,
    query: { prefix?: string; continuationToken?: string },
  ): Promise<ObjectListView> {
    const prefix = normalizePrefix(query.prefix);
    const { client, bucket } = await this.connect(principal, bucketId);

    const response = await this.call(() =>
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

    return {
      prefix,
      folders: (response.CommonPrefixes ?? [])
        .map((entry) => entry.Prefix)
        .filter((value): value is string => typeof value === 'string')
        .map((value) => ({ prefix: value, name: relativeName(value, prefix) })),
      objects: (response.Contents ?? [])
        .filter((entry): entry is typeof entry & { Key: string } => typeof entry.Key === 'string')
        // A key equal to the prefix is the folder marker some clients write, not a file
        // in it: showing it would put a nameless row at the top of every folder.
        .filter((entry) => entry.Key !== prefix)
        .map((entry) => ({
          key: entry.Key,
          name: relativeName(entry.Key, prefix),
          size: entry.Size ?? 0,
          lastModified: entry.LastModified?.toISOString() ?? null,
          etag: entry.ETag ?? null,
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

    await this.call(async () => {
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
    });
  }

  async get(principal: Principal, bucketId: string, key: string): Promise<ObjectDownload> {
    const { client, bucket } = await this.connect(principal, bucketId);

    const response = await this.call(() => client.send(new GetObjectCommand({ Bucket: bucket.name, Key: key })));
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
    keys: string[],
  ): Promise<{ deleted: string[]; errors: { key: string; message: string }[] }> {
    const { client, bucket } = await this.connect(principal, bucketId);

    const response = await this.call(() =>
      client.send(
        new DeleteObjectsCommand({
          Bucket: bucket.name,
          Delete: { Objects: keys.map((key) => ({ Key: key })), Quiet: false },
        }),
      ),
    );

    return {
      deleted: (response.Deleted ?? [])
        .map((entry) => entry.Key)
        .filter((key): key is string => typeof key === 'string'),
      errors: (response.Errors ?? []).map((entry) => ({
        key: entry.Key ?? '',
        message: entry.Message ?? entry.Code ?? 'the data plane refused the delete',
      })),
    };
  }

  /**
   * Resolve the bucket in the caller's workspace and build a client for it.
   *
   * The workspace check is here and not in the gateway's grant: the console credential
   * is workspace-wide, so this lookup — which 404s on a bucket belonging to another
   * tenant — is what keeps one workspace's session out of another's objects.
   */
  private async connect(principal: Principal, bucketId: string): Promise<{ client: S3Client; bucket: BucketView }> {
    // Authorize before anything else: a bucket in another workspace is a 404 here
    // whatever the state of this deployment's configuration.
    const bucket = await this.buckets.get(principal, bucketId);

    const endpoint = this.config.s3.endpoint;
    if (!endpoint) {
      throw new ServiceUnavailableException(
        'object browsing is not configured on this deployment: set GATEWAY_S3_ENDPOINT on the control plane',
      );
    }
    const credentials = await this.credentials.forBucket(principal.workspaceId, bucket.id);

    const cached = this.clients.get(principal.workspaceId);
    if (cached?.accessKey === credentials.accessKey) {
      return { client: cached.client, bucket };
    }

    const client = new S3Client({
      endpoint,
      region: this.config.s3.region,
      // The gateway addresses buckets by path unless a deployment configures S3 domains,
      // and the control plane reaches it by service name — never by a bucket hostname.
      forcePathStyle: true,
      credentials: { accessKeyId: credentials.accessKey, secretAccessKey: credentials.secretKey },
    });

    cached?.client.destroy();
    this.clients.set(principal.workspaceId, { accessKey: credentials.accessKey, client });
    return { client, bucket };
  }

  /**
   * Turn a data-plane failure into an answer the console can render.
   *
   * The S3 error carries a code but also an endpoint, a request id and sometimes a
   * backend's own message; only the code is safe and useful to show, so that is all
   * that crosses.
   */
  private async call<T>(operation: () => Promise<T>): Promise<T> {
    try {
      return await operation();
    } catch (error) {
      if (error instanceof S3ServiceException) {
        const status = error.$metadata.httpStatusCode;
        if (status === 404 || error.name === 'NoSuchKey' || error.name === 'NotFound') {
          throw new NotFoundException('no such object');
        }
        throw new BadGatewayException(`the storage gateway refused the request (${error.name})`);
      }
      throw new BadGatewayException('the storage gateway could not be reached');
    }
  }
}
