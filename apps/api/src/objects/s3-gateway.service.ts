import { S3Client } from '@aws-sdk/client-s3';
import { Inject, Injectable, ServiceUnavailableException } from '@nestjs/common';
import type { BucketView } from '../buckets/bucket.view';
import { APP_CONFIG, type AppConfig } from '../config/env';
import { ConsoleCredentialsService } from './console-credentials.service';
import { isSyncPending } from './gateway-sync';

/** Which of the workspace's two console credentials a request is signed with. */
export type ConsoleIdentity = 'browse' | 'bypass';

/**
 * The console's connection to the S3 data plane: one client per workspace per identity,
 * built from the credential the control plane mints for it.
 *
 * Its own service because the pool is the whole of the problem. A client owns a
 * keep-alive connection pool, so building one per request would leak sockets on a
 * long-running process — and destroying it after each request is not an option either,
 * because a download's body is still being read after the handler returns. A deployment
 * has a handful of workspaces at most, and an entry is replaced the moment the credential
 * behind it changes.
 *
 * Two slots per workspace, not one: the browsing credential and the bypass credential are
 * different keys, and a single slot would destroy one client every time the other was
 * used (ADR-002 §6).
 */
@Injectable()
export class S3GatewayService {
  private readonly clients = new Map<string, { accessKey: string; client: S3Client }>();

  constructor(
    private readonly credentials: ConsoleCredentialsService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  async clientFor(workspaceId: string, bucketId: string, identity: ConsoleIdentity = 'browse'): Promise<S3Client> {
    const endpoint = this.config.s3.endpoint;
    if (!endpoint) {
      throw new ServiceUnavailableException(
        'object browsing is not configured on this deployment: set GATEWAY_S3_ENDPOINT on the control plane',
      );
    }

    const credentials =
      identity === 'bypass'
        ? await this.credentials.bypassForBucket(workspaceId, bucketId)
        : await this.credentials.forBucket(workspaceId, bucketId);

    const slot = `${workspaceId}:${identity}`;
    const cached = this.clients.get(slot);
    if (cached?.accessKey === credentials.accessKey) {
      return cached.client;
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
    this.clients.set(slot, { accessKey: credentials.accessKey, client });
    return client;
  }

  /**
   * Whether a refusal on this bucket is the data plane not having caught up yet.
   *
   * Answered here because this service holds both halves already: the grants the console
   * credential was given, and the gateway's cache TTL as the deployment configured it.
   * What the answer is for is `ObjectsService`, which has an `AccessDenied` in hand and
   * has to decide whether it is a refusal or a propagation delay (see `gateway-sync.ts`).
   */
  async syncPending(bucket: BucketView): Promise<boolean> {
    const grantedAt = await this.credentials.lastGrantedAt(bucket.workspaceId, bucket.id);
    return isSyncPending({ bucketCreatedAt: bucket.createdAt, grantedAt }, this.config.s3.cacheTtlSeconds);
  }
}
