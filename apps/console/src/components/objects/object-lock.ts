import { formatDate } from '../../lib/format';
import type { Bucket, DefaultRetention, ObjectLock, RetentionMode, UserRole } from '../../lib/types';

/**
 * How the console talks about Object Lock (ADR-002).
 *
 * Kept out of the components because every sentence here is a claim about what the
 * product guarantees, and §11 bounds two of them: a `COMPLIANCE` retention cannot be
 * shortened through any API this deployment exposes — it is *not* AWS's "not even the
 * account root" — and an `external` bucket's protection ends where the gateway's
 * monopoly on the backend ends. Those are testable strings rather than JSX.
 */

/** What the browser shows in a row's lock cell. */
export type LockBadge = {
  label: string;
  tone: 'warning' | 'success' | 'secondary';
  /** The row's accessible description, and the dialog's opening line. */
  detail: string;
};

export const RETENTION_MODE_LABELS: Record<RetentionMode, string> = {
  GOVERNANCE: 'Governance',
  COMPLIANCE: 'Compliance',
};

/**
 * One line per mode, in the console's own voice.
 *
 * `COMPLIANCE` is deliberately not described as absolute. ADR-002 §11: it means the
 * retention cannot be shortened or removed through any API this deployment exposes, by
 * any credential — not that the row could not be edited by someone with direct access to
 * the deployment's database, and not that destroying the deployment would not destroy it.
 */
export const RETENTION_MODE_SUMMARIES: Record<RetentionMode, string> = {
  GOVERNANCE: 'Can be shortened or lifted early by an admin, as a deliberate bypass that is recorded.',
  COMPLIANCE:
    'Cannot be shortened or removed before its date by any key this deployment issues, including one that may bypass governance.',
};

export function lockBadge(lock: ObjectLock | null): LockBadge | null {
  if (!lock) return null;

  if (lock.legalHold) {
    return {
      label: 'Legal hold',
      tone: 'warning',
      detail: lock.mode
        ? `A legal hold is on, and a ${RETENTION_MODE_LABELS[lock.mode]} retention runs until ${formatDate(lock.retainUntil)}. A hold has no expiry.`
        : 'A legal hold is on. It has no expiry and is lifted only by turning it off.',
    };
  }

  if (lock.mode && lock.protected) {
    return {
      label: `${RETENTION_MODE_LABELS[lock.mode]} · ${formatDate(lock.retainUntil)}`,
      tone: 'warning',
      detail: `A ${RETENTION_MODE_LABELS[lock.mode]} retention holds this object until ${formatDate(lock.retainUntil)}. ${RETENTION_MODE_SUMMARIES[lock.mode]}`,
    };
  }

  if (lock.mode) {
    // The row survives its date, and an expired retention protects nothing — saying
    // "locked" here would be the console claiming a guarantee it no longer has.
    return {
      label: 'Retention expired',
      tone: 'secondary',
      detail: `A ${RETENTION_MODE_LABELS[lock.mode]} retention ran until ${formatDate(lock.retainUntil)} and has lapsed. The object can be overwritten and deleted again.`,
    };
  }

  return null;
}

/** Whether a delete or an overwrite of this object is refused right now. */
export function isProtected(lock: ObjectLock | null): boolean {
  return lock?.protected === true;
}

/**
 * Whether the signed-in role may override this lock, and nothing about whether it
 * should.
 *
 * Only a `GOVERNANCE` retention, only for an `admin`, and never while a legal hold is
 * on: a hold is cleared by turning it off, never by a bypass (ADR-002 §6).
 */
export function canBypass(lock: ObjectLock | null, role: UserRole): boolean {
  if (role !== 'admin') return false;
  if (!lock?.protected) return false;
  if (lock.legalHold) return false;
  return lock.mode === 'GOVERNANCE';
}

/** Why a protected object cannot be deleted, and what the reader can do instead. */
export function refusalReason(lock: ObjectLock, role: UserRole): string {
  if (lock.legalHold) {
    return 'A legal hold is on. Turn the hold off first — a hold never expires, and a governance bypass does not lift it.';
  }
  if (lock.mode === 'COMPLIANCE') {
    return `A Compliance retention holds it until ${formatDate(lock.retainUntil)}. ${RETENTION_MODE_SUMMARIES.COMPLIANCE} It lapses on its own date and not before.`;
  }
  return role === 'admin'
    ? `A Governance retention holds it until ${formatDate(lock.retainUntil)}. You may override it below — that is a separate, deliberate step.`
    : `A Governance retention holds it until ${formatDate(lock.retainUntil)}. An admin can override it; your role cannot.`;
}

/**
 * The ceiling a retention set now may not pass, as a date for a `<input type="date">`.
 *
 * `null` when the bucket has no ceiling. The form offers the cap as the input's `max` so
 * the refusal of ADR-002 §6.1 is visible before the request is made — and the control
 * plane and the gateway both still enforce it, because a date input is a suggestion.
 */
export function latestRetainUntil(bucket: Bucket, now: Date = new Date()): string | null {
  if (bucket.maxRetentionDays === null) return null;
  return isoDate(new Date(now.getTime() + bucket.maxRetentionDays * 86_400_000));
}

/** Tomorrow: the earliest date a retention can name, since it has to be in the future. */
export function earliestRetainUntil(now: Date = new Date()): string {
  return isoDate(new Date(now.getTime() + 86_400_000));
}

/**
 * What the bucket's default rule would give an object uploaded now, as a date.
 *
 * Used to pre-fill the retention form: the default is what an object written by an S3
 * client gets, so offering anything else as the console's starting point would make the
 * two paths disagree for no reason.
 */
export function defaultRetainUntil(rule: DefaultRetention | null, now: Date = new Date()): string | null {
  if (!rule) return null;
  // A year is 365 days, which is what AWS does and what the gateway evaluates.
  const days = rule.days ?? (rule.years ?? 0) * 365;
  if (days <= 0) return null;
  return isoDate(new Date(now.getTime() + days * 86_400_000));
}

/** `Days` or `Years`, as a sentence. */
export function describeDefaultRetention(rule: DefaultRetention | null): string {
  if (!rule) return 'No default rule: an object is locked only when something asks for it.';
  const period = rule.years !== null ? `${rule.years} year(s)` : `${rule.days} day(s)`;
  return `${RETENTION_MODE_LABELS[rule.mode]} for ${period} from the moment an object is written.`;
}

/**
 * The limitation ADR-002 §11 requires wherever the console shows an `external` bucket's
 * lock settings. Stated as the middle case for `external_encrypted`, which is what it is:
 * nobody on the backend can single out one object to destroy, and anyone there can still
 * delete the whole prefix.
 */
export function modeLimitation(bucket: Bucket): string | null {
  switch (bucket.mode) {
    case 'internal':
      return null;
    case 'external':
      return 'This bucket’s bytes live on storage you registered. Object Lock refuses every delete and overwrite that arrives through this deployment, and it cannot stop someone holding the backend’s own credentials from deleting the objects there directly.';
    case 'external_encrypted':
      return 'The backend holds ciphertext under object names it cannot read, so nobody there can single out one object to destroy — but they can still delete the whole prefix, and that destroys locked data too.';
  }
}

/**
 * The subset, said where it is used rather than only in a document (ADR-002 §1.2).
 *
 * A client that expects AWS's "a delete on a versioned bucket just hides the object"
 * meets a `403` here instead, and that is the feature rather than a gap.
 */
export const SUBSET_NOTE =
  'This is write-once retention over the current object. The deployment stores one version per key, so a delete is permanent and is refused while the object is locked — there are no delete markers, and versioning is not something a client turns on here.';

function isoDate(date: Date): string {
  return date.toISOString().slice(0, 10);
}
