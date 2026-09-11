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

  @Column({ name: 'created_by', type: 'uuid', nullable: true })
  createdBy: string | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt: Date;
}
