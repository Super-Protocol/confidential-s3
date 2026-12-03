import type { BucketView } from '../buckets/bucket.view';
import type { ObjectLockView } from './object.view';

/** What the caller was trying to do, which decides how a refusal is best explained. */
export type LockIntent = 'delete' | 'overwrite' | 'retention' | 'legal-hold';

/** A data-plane failure, reduced to the two fields that decide what it means. */
export type DataPlaneFailure = { status: number | undefined; code: string };

/**
 * Which readable answer a data-plane failure maps to, or `null` for "not about Object
 * Lock — let the generic mapping have it".
 */
export type RefusalKind = 'protected' | 'ceiling' | 'malformed' | 'lock-not-recorded' | null;

/**
 * Classify a data-plane failure on a lock path.
 *
 * **The code decides, never the message.** The gateway's `403` body is the fixed string
 * `Access Denied` and carries nothing else by design (ADR-002 §7); its `InvalidArgument`
 * message names a ceiling this service already knows; and `LockNotRecorded` has a code of
 * its own precisely so that nobody has to match prose to find it.
 *
 * That last one is the reason this is a function and not an inline chain of `if`s. The
 * gateway answers `InternalError` for a config, server, IO or policy failure, and a
 * failed multipart part is a `500` too — so "any `500` on a write to a lock-enabled
 * bucket" would report a failed upload as a successful one with a missing lock, which is
 * the opposite of what happened. Only the code tells them apart.
 */
export function classifyFailure(failure: DataPlaneFailure): RefusalKind {
  if (failure.status === 403) return 'protected';
  if (failure.code === 'LockNotRecorded') return 'lock-not-recorded';
  if (failure.code === 'InvalidArgument') return 'ceiling';
  if (failure.code === 'InvalidRequest') return 'malformed';
  return null;
}

/**
 * Why the data plane refused, in words.
 *
 * ADR-002 §7 makes every lock refusal an opaque `403 AccessDenied` with the body
 * `Access Denied` and nothing else, deliberately: a caller holding an S3 key learns that
 * it was denied and never why, or the data plane becomes a map of which objects are under
 * retention and until when. The console is the other side of that decision — it
 * authenticates a human against the control plane, which may read the lock — so this is
 * where the reason is put back.
 *
 * The sentence is composed here from state the control plane already holds rather than
 * forwarded from the gateway, which also means no backend's own error text can reach a
 * browser through this path.
 */
export function explainRefusal(lock: ObjectLockView | null, key: string, intent: LockIntent): string {
  if (!lock?.protected) {
    // Either the lock lapsed between the listing and the request, or the refusal was
    // never about Object Lock. Saying so is more use than inventing a lock.
    return intent === 'retention' || intent === 'legal-hold'
      ? `The data plane refused this change to "${key}". Reload the object's lock and try again.`
      : `The data plane refused this operation on "${key}". It may have been locked, or granted differently, since this page was loaded.`;
  }

  const held = heldBy(lock);

  switch (intent) {
    case 'delete':
      return `"${key}" cannot be deleted: ${held}. ${relief(lock)}`;
    case 'overwrite':
      return `"${key}" cannot be overwritten: ${held}. ${relief(lock)}`;
    case 'retention':
      return `The retention on "${key}" cannot be shortened or removed: ${held}. ${relief(lock)}`;
    case 'legal-hold':
      return `The legal hold on "${key}" could not be changed: ${held}.`;
  }
}

/** The `400 InvalidArgument` of ADR-002 §6.1, which is the one refusal that says why. */
export function explainCeiling(bucket: BucketView): string {
  return bucket.maxRetentionDays === null
    ? 'The retention date was refused. It has to be in the future.'
    : `A retention on a bucket in "${bucket.name}" may run at most ${bucket.maxRetentionDays} day(s) from now, which is this bucket's maximum retention period. Pick an earlier date, or raise the maximum first.`;
}

/** A retention the data plane would not accept at all, as opposed to a wrong value. */
export function explainMalformed(key: string): string {
  return `The data plane would not accept that lock on "${key}". A retention needs both a mode and a date in the future.`;
}

/**
 * ADR-002 §6: the write reached the backend and the lock it was to carry did not.
 *
 * It is a `5xx` rather than a refusal because the bytes have already replaced the object,
 * so "denied" would be false. The only useful thing to say is which half happened — and
 * this is said only for the gateway's own `LockNotRecorded` code, never for a `500` whose
 * code says something else.
 */
export function explainLockNotRecorded(key: string): string {
  return `"${key}" was written, but the Object Lock for it could not be recorded. The bytes landed; the lock did not. Check the object's lock before relying on it, and set it again if it is missing.`;
}

function heldBy(lock: ObjectLockView): string {
  const parts: string[] = [];
  if (lock.mode && lock.retainUntil) {
    parts.push(`a ${lock.mode} retention holds it until ${formatUtc(lock.retainUntil)}`);
  }
  if (lock.legalHold) parts.push('a legal hold is on');
  return parts.join(', and ');
}

/** What, if anything, the reader can do about it. */
function relief(lock: ObjectLockView): string {
  if (lock.legalHold) {
    return 'Clear the legal hold first — a hold has no expiry and is not lifted by a governance bypass.';
  }
  return lock.mode === 'COMPLIANCE'
    ? 'A COMPLIANCE retention cannot be shortened or removed by any credential this deployment issues, including one that may bypass governance. It lapses on its own date.'
    : 'An admin may override a GOVERNANCE retention by bypassing it, which is a separate, deliberate step.';
}

/**
 * `2027-01-01 00:00 UTC`. Explicitly UTC and explicitly not the reader's locale: this
 * string travels in an error body, so the console cannot re-format it, and a retention
 * deadline read in the wrong zone is the one thing worse than an awkward format.
 */
function formatUtc(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return `${date.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}
