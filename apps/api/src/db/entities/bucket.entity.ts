import {
  Column,
  CreateDateColumn,
  Entity,
  JoinColumn,
  ManyToOne,
  PrimaryGeneratedColumn,
  UpdateDateColumn,
} from 'typeorm';
import { BackStorage } from './back-storage.entity';
import { Workspace } from './workspace.entity';

export const BUCKET_MODES = ['internal', 'external', 'external_encrypted'] as const;
export type BucketMode = (typeof BUCKET_MODES)[number];

/**
 * A bucket and the mode chosen for it at creation time (ADR-001 §3). Which columns are
 * required follows from the mode; the CHECK constraints in the migration are the
 * authority, this entity only mirrors them.
 */
@Entity({ name: 'buckets' })
export class Bucket {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column({ name: 'workspace_id', type: 'uuid' })
  workspaceId: string;

  @ManyToOne(() => Workspace, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'workspace_id' })
  workspace?: Workspace;

  /** Unique across the deployment: an S3 request carries no tenant, only this name. */
  @Column({ type: 'text' })
  name: string;

  @Column({ type: 'text' })
  mode: BucketMode;

  @Column({ name: 'back_storage_id', type: 'uuid', nullable: true })
  backStorageId: string | null;

  @ManyToOne(() => BackStorage, { onDelete: 'RESTRICT', nullable: true })
  @JoinColumn({ name: 'back_storage_id' })
  backStorage?: BackStorage | null;

  /** The bucket's name on the registered backend; null for internal buckets. */
  @Column({ name: 'backend_bucket', type: 'text', nullable: true })
  backendBucket: string | null;

  /** Bucket KEK wrapped by the app master key — external-encrypted only (ADR-001 §5). */
  @Column({ name: 'wrapped_kek', type: 'text', nullable: true })
  wrappedKek: string | null;

  /**
   * Object Lock, settable only at creation and immutable afterwards (ADR-002 §10).
   *
   * AWS's and MinIO's restriction, kept so client expectations hold. Buckets here are
   * created by the control plane rather than by `PUT /bucket`, so this is a control-plane
   * property and not an S3 header — but the restriction is the same, and the answer to "I
   * need locking on this bucket" is a new bucket, which is also the answer AWS gives.
   */
  @Column({ name: 'object_lock_enabled', type: 'boolean', default: false })
  objectLockEnabled: boolean;

  /**
   * How far ahead a `RetainUntilDate` may be set, in days (ADR-002 §6.1). Null is no
   * ceiling, which is the default so that nothing changes for a bucket that does not ask.
   *
   * Raisable but never lowerable: lowering it would be a way to shorten locks already in
   * force. Enforced in {@link BucketsService}, not only in the console.
   */
  @Column({ name: 'max_retention_days', type: 'int', nullable: true })
  maxRetentionDays: number | null;

  @Column({ name: 'created_by', type: 'uuid', nullable: true })
  createdBy: string | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt: Date;
}
