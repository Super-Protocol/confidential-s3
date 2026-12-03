/**
 * Telling a propagation delay apart from a refusal.
 *
 * The gateway serves the console's file browser, and it reads what it needs to answer —
 * the bucket, the console's service account, that account's policy rules — out of the
 * control plane's views through moka caches with a TTL. Nothing drops an entry early:
 * this service fires the `control_plane_changed` notification that
 * `docs/contracts/control-plane-state.md` specifies for exactly that purpose, and no
 * part of the gateway listens for it yet. The TTL is therefore how long a write made
 * here takes to reach the data plane — and even once a listener exists it stays the
 * backstop, because the contract has a listener that missed a notification converge on
 * its TTL.
 *
 * Two writes fall inside that window on the way to a bucket's first listing:
 *
 *   - the bucket row itself, which the gateway resolves by name and caches, negatives
 *     included — an unknown bucket is `NoSuchBucket`;
 *   - the grant that lets the console's own credential browse the bucket, which
 *     `ConsoleCredentialsService` creates the first time the bucket is browsed and the
 *     gateway reads as policy rules keyed by service account — a missing rule is
 *     `AccessDenied`.
 *
 * Neither code is true during the window: the bucket exists and the grant is there, the
 * gateway is simply still holding the view it had a moment before. `AccessDenied` is the
 * worse of the two to show a customer, because it is the one answer an operator cannot
 * act on correctly — it reads as "your grants are wrong" on the very first screen after
 * creating a bucket (SUP-1010).
 *
 * So the control plane, which knows when it made both writes, classifies the failure
 * before it crosses: inside the window it is a sync that has not happened yet, and
 * outside it the code stands as the data plane sent it.
 */

import { GATEWAY_SYNC_PENDING } from '@confidential-s3/contracts';
import { HttpStatus, ServiceUnavailableException } from '@nestjs/common';

/**
 * Slack added to the gateway's TTL before a failure stops counting as propagation.
 *
 * Two clocks are being compared: the control plane's `Date.now()` and the timestamps
 * Postgres wrote. A cache entry read a moment before our write also expires a full TTL
 * after it, so the honest window is the TTL plus whatever the two clocks disagree by.
 */
const CLOCK_SLACK_SECONDS = 2;

/** When the control plane made the two writes the data plane has to see for a listing. */
export type SyncSubject = {
  /** The bucket row's own age — what `NoSuchBucket` is about. */
  bucketCreatedAt: Date;
  /**
   * When the console credential was last granted this bucket, or `null` where no grant
   * exists at all — which is not a propagation delay but a genuine missing grant.
   */
  grantedAt: Date | null;
};

/**
 * Whether this S3 error code is one an un-synced bucket or grant comes back as.
 *
 * `AccessDenied` is deliberately included even though it is also what a real refusal
 * says. Inside the window the control plane cannot distinguish the two, and it would
 * rather describe a genuine refusal as a delay for a few seconds — the window closes and
 * the code stands — than describe every delay as a refusal forever. Lock refusals never
 * reach here: `ObjectsService` maps those from the control plane's own lock state first.
 */
export function isSyncPendingCode(code: string): boolean {
  return code === 'AccessDenied' || code === 'NoSuchBucket';
}

/**
 * Whether a write the data plane needs is still inside the gateway's cache TTL.
 *
 * `cacheTtlSeconds` is the control plane's copy of the gateway's `cache_ttl_seconds`; at
 * `0` — which is how the end-to-end suites run the gateway — there is no window and
 * nothing is ever classified as pending.
 */
export function isSyncPending(subject: SyncSubject, cacheTtlSeconds: number, now: Date = new Date()): boolean {
  if (cacheTtlSeconds <= 0) return false;

  const window = (cacheTtlSeconds + CLOCK_SLACK_SECONDS) * 1000;
  const fresh = (at: Date | null) => at !== null && now.getTime() - at.getTime() < window;
  return fresh(subject.bucketCreatedAt) || fresh(subject.grantedAt);
}

/**
 * The failure the console renders as "still being provisioned".
 *
 * A `503` and not the `502` an unreachable data plane gets: the deployment is working,
 * this one bucket is not ready yet, and the request is worth repeating as it stands. The
 * `reason` is what the console keys its own screen off, so the sentence stays a sentence
 * and not a contract.
 */
export function syncPendingFailure(bucketName: string): ServiceUnavailableException {
  return new ServiceUnavailableException({
    statusCode: HttpStatus.SERVICE_UNAVAILABLE,
    message: `bucket "${bucketName}" is still being provisioned on the storage gateway — this takes a few seconds, then it works`,
    reason: GATEWAY_SYNC_PENDING,
  });
}
