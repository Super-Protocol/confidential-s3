/**
 * Machine-readable reasons the control plane puts on a failure, next to its message.
 *
 * Nest's exception body is `{ statusCode, message }`, and a console that wants to render
 * one failure differently from another has nothing but the message to go on — which
 * makes the wording of a sentence load-bearing. A `reason` is the small set of failures
 * where that is not good enough: the console has a different screen for them, not a
 * different paragraph.
 *
 * Shared from here because both sides have to agree on the string, and neither is a
 * sensible place for the other to import it from.
 */

/**
 * The data plane has not caught up with a write this control plane has already made.
 *
 * The gateway reads buckets, service accounts and policy rules out of the control
 * plane's own views through caches whose entries live for its `cache_ttl_seconds`, and
 * nothing drops one early: the control plane does fire the `control_plane_changed`
 * notification that `docs/contracts/control-plane-state.md` specifies, and the gateway
 * does not listen for it yet. So for a few seconds after a bucket is created — or after
 * the console is granted access to one — the gateway still answers from the view it had
 * before. On the wire that is an `AccessDenied` or a `NoSuchBucket`, neither of which is
 * true: nothing was refused on the merits and the bucket does exist.
 *
 * A failure carrying this reason is a propagation delay. It is worth retrying, it needs
 * nothing fixed, and the console says so rather than quoting the data plane's code.
 */
export const GATEWAY_SYNC_PENDING = 'gateway-sync-pending';

/** Every reason the control plane sends. One member today; a union to grow into. */
export type ApiErrorReason = typeof GATEWAY_SYNC_PENDING;
