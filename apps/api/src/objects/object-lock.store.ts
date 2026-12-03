import { Injectable } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource } from 'typeorm';
import type { RetentionMode } from '../db/entities';
import type { ObjectLockView } from './object.view';

/** One `object_retention` row, as the control plane reads it back. */
type RetentionRow = {
  object_key: string;
  mode: RetentionMode | null;
  retain_until: Date | null;
  legal_hold: boolean;
};

/**
 * The file browser's bulk read of `object_retention`.
 *
 * **The data plane owns this table; the control plane only reads it.** Every write goes
 * through the gateway's `PUT ?retention` / `PUT ?legal-hold`, which is where ADR-002's
 * rules live — the bucket ceiling, `COMPLIANCE` immutability, the bypass grant. A second
 * writer here would be a second, subtly different implementation of the one thing this
 * feature is. Hence raw SQL and no entity: an entity would imply ownership this side
 * does not have. `BucketsService.remove` reads the same table the same way.
 *
 * Why read it at all, rather than asking the data plane per object: a page of a listing
 * is up to 500 keys, and `GET ?retention` plus `GET ?legal-hold` per key would be a
 * thousand signed round trips to draw one screen. It is also not a wider view than S3
 * would give the same caller — the console's credential holds `lock_read` on every
 * bucket it browses, and the caller's workspace is checked before this is reached.
 *
 * What it must not be used for is confirming a write. A row read here is what the
 * database held a moment ago; after setting a lock the console re-reads it through the
 * data plane, which is the only answer that also proves the gateway agrees.
 */
@Injectable()
export class ObjectLockStore {
  constructor(@InjectDataSource() private readonly dataSource: DataSource) {}

  /**
   * The lock state of the named keys, keyed by key. Keys with no row are absent from the
   * map rather than present and empty — "no lock" is the absence of a row.
   */
  async forKeys(bucketId: string, keys: string[]): Promise<Map<string, ObjectLockView>> {
    if (keys.length === 0) return new Map();

    const rows: RetentionRow[] = await this.dataSource.query(
      `SELECT object_key, mode, retain_until, legal_hold
         FROM object_retention
        WHERE bucket_id = $1 AND object_key = ANY($2::text[])`,
      [bucketId, keys],
    );

    return new Map(rows.map((row) => [row.object_key, toLockView(row)]));
  }

  /** The lock state of one key, or null when it carries no lock record. */
  async forKey(bucketId: string, key: string): Promise<ObjectLockView | null> {
    return (await this.forKeys(bucketId, [key])).get(key) ?? null;
  }
}

function toLockView(row: RetentionRow): ObjectLockView {
  const retainUntil = row.retain_until ? new Date(row.retain_until) : null;
  return {
    mode: row.mode,
    retainUntil: retainUntil ? retainUntil.toISOString() : null,
    legalHold: row.legal_hold,
    protected: isProtected({ retainUntil, legalHold: row.legal_hold }),
  };
}

/**
 * ADR-002 §6: an object is protected while its retention date is in the future, or while
 * a legal hold is on. A hold survives the retention's expiry and has no date of its own.
 */
export function isProtected(lock: { retainUntil: Date | null; legalHold: boolean }): boolean {
  if (lock.legalHold) return true;
  return lock.retainUntil !== null && lock.retainUntil.getTime() > Date.now();
}
