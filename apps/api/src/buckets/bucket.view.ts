import type { Bucket, BucketMode } from '../db/entities';

/** A bucket as the API returns it. The wrapped KEK stays in the database. */
export type BucketView = {
  id: string;
  name: string;
  mode: BucketMode;
  backStorageId: string | null;
  backendBucket: string | null;
  workspaceId: string;
  createdAt: Date;
};

export function toBucketView(bucket: Bucket): BucketView {
  return {
    id: bucket.id,
    name: bucket.name,
    mode: bucket.mode,
    backStorageId: bucket.backStorageId,
    backendBucket: bucket.backendBucket,
    workspaceId: bucket.workspaceId,
    createdAt: bucket.createdAt,
  };
}
