import type { RetentionMode } from '../db/entities';

/**
 * An object's Object Lock state, as the console reads it (ADR-002 §6).
 *
 * `mode` and `retainUntil` are set together or not at all — a mode with no deadline is
 * not a retention and a deadline with no mode does not say who may lift it. `legalHold`
 * is independent of both and has no expiry.
 */
export type ObjectLockView = {
  mode: RetentionMode | null;
  retainUntil: string | null;
  legalHold: boolean;
  /**
   * Whether a delete or an overwrite of this object is refused right now: a retention
   * whose date is still in the future, or a legal hold that is on. A lapsed retention
   * leaves its row behind, so "has a lock record" and "is protected" are different
   * questions and the console asks the second one.
   */
  protected: boolean;
};

/**
 * What the three lock routes answer.
 *
 * An envelope rather than `ObjectLockView | null`, because "no lock" is the common answer
 * and a bare `null` from a Nest handler is a `200` with an **empty body** — which every
 * JSON client then fails to parse. The field also leaves room to say more about a lock
 * later without changing the shape of the response.
 */
export type ObjectLockResponse = { lock: ObjectLockView | null };

/** One object under the prefix being browsed. */
export type ObjectView = {
  /** The full S3 key. */
  key: string;
  /** The key with the browsed prefix removed — what the file browser shows in the row. */
  name: string;
  size: number;
  lastModified: string | null;
  etag: string | null;
  /**
   * Null on a bucket without Object Lock, and on an object in a lock-enabled bucket that
   * carries no lock record — `object_retention` holds a row only while an object is
   * locked (ADR-002, stage 2).
   */
  lock: ObjectLockView | null;
};

/** A common prefix: a folder, as far as anyone looking at the browser is concerned. */
export type FolderView = {
  /** The full prefix, trailing `/` included — pass it back to descend. */
  prefix: string;
  name: string;
};

export type ObjectListView = {
  /** Echoed so the client can tell a stale response from the current one. */
  prefix: string;
  folders: FolderView[];
  objects: ObjectView[];
  /** Present while the listing is truncated; pass it back to fetch the next page. */
  nextContinuationToken: string | null;
};

/**
 * The part of a key or prefix that belongs to the folder being browsed.
 *
 * S3 has no directories: `a/b/c.txt` is one key, and `a/b/` is a "folder" only because
 * a listing with `delimiter=/` reports it as a common prefix. Stripping the browsed
 * prefix is what turns a flat namespace into the tree the console draws.
 */
export function relativeName(fullKey: string, prefix: string): string {
  const name = fullKey.startsWith(prefix) ? fullKey.slice(prefix.length) : fullKey;
  return name.endsWith('/') ? name.slice(0, -1) : name;
}

/**
 * Normalize a browse prefix: no leading slash, and a trailing one unless it is the
 * bucket root. `/photos` and `photos` name the same folder in the address bar, but
 * only `photos/` lists it in S3.
 */
export function normalizePrefix(raw: string | undefined): string {
  const trimmed = (raw ?? '').replace(/^\/+/, '');
  if (trimmed === '') return '';
  return trimmed.endsWith('/') ? trimmed : `${trimmed}/`;
}
