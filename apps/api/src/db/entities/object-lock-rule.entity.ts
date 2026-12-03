import { Column, Entity, JoinColumn, OneToOne, PrimaryColumn, UpdateDateColumn } from 'typeorm';
import { Bucket } from './bucket.entity';

export const RETENTION_MODES = ['GOVERNANCE', 'COMPLIANCE'] as const;
export type RetentionMode = (typeof RETENTION_MODES)[number];

/**
 * A bucket's default retention rule (ADR-002 §3, §6).
 *
 * Its own table rather than columns on `buckets`, because `PUT /{bucket}?object-lock` is an
 * S3 verb: the gateway has to be able to write it, and the gateway reads the control plane
 * through views it holds nothing but SELECT on. `objectLockEnabled` and `maxRetentionDays`
 * stay on the bucket because neither is settable over S3 — the flag only at creation, the
 * ceiling only upward and only here.
 *
 * No row means no default rule, which is the state every lock-enabled bucket starts in.
 * `days` and `years` are mutually exclusive and one is required; a year is evaluated as 365
 * days, which is what AWS does. Both are kept rather than reduced to a day count so that
 * `GET ?object-lock` renders back the element the bucket was configured with.
 */
@Entity({ name: 'object_lock_rules' })
export class ObjectLockRule {
  @PrimaryColumn({ name: 'bucket_id', type: 'uuid' })
  bucketId: string;

  @OneToOne(() => Bucket, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'bucket_id' })
  bucket?: Bucket;

  @Column({ type: 'text' })
  mode: RetentionMode;

  @Column({ type: 'int', nullable: true })
  days: number | null;

  @Column({ type: 'int', nullable: true })
  years: number | null;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt: Date;
}
