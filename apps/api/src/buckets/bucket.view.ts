import type { Bucket, BucketMode, ObjectLockRule, RetentionMode } from '../db/entities';

/** A bucket's default retention rule, as the API returns it (ADR-002 §3). */
export type DefaultRetentionView = {
  mode: RetentionMode;
  days: number | null;
  years: number | null;
};

/** A bucket as the API returns it. The wrapped KEK stays in the database. */
export type BucketView = {
  id: string;
  name: string;
  mode: BucketMode;
  backStorageId: string | null;
  backendBucket: string | null;
  workspaceId: string;
  createdAt: Date;
  /** ADR-002 §10: true only if it was true when the bucket was created. */
  objectLockEnabled: boolean;
  maxRetentionDays: number | null;
  /** Null when the bucket has no default rule, which is where every one of them starts. */
  defaultRetention: DefaultRetentionView | null;
};

export function toBucketView(bucket: Bucket, rule?: ObjectLockRule | null): BucketView {
  return {
    id: bucket.id,
    name: bucket.name,
    mode: bucket.mode,
    backStorageId: bucket.backStorageId,
    backendBucket: bucket.backendBucket,
    workspaceId: bucket.workspaceId,
    createdAt: bucket.createdAt,
    objectLockEnabled: bucket.objectLockEnabled,
    maxRetentionDays: bucket.maxRetentionDays,
    defaultRetention: rule ? { mode: rule.mode, days: rule.days, years: rule.years } : null,
  };
}
