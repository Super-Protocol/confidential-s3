import type { PolicyAction } from '@confidential-s3/contracts';
import {
  Column,
  CreateDateColumn,
  Entity,
  JoinColumn,
  ManyToOne,
  PrimaryGeneratedColumn,
  UpdateDateColumn,
} from 'typeorm';
import { Bucket } from './bucket.entity';
import { ServiceAccount } from './service-account.entity';

/**
 * What one service account may do to one bucket. The gateway never reads this table: it
 * reads `gateway_policy_rules`, which expands each row into one rule per action.
 */
@Entity({ name: 'service_account_grants' })
export class ServiceAccountGrant {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column({ name: 'service_account_id', type: 'uuid' })
  serviceAccountId: string;

  @ManyToOne(
    () => ServiceAccount,
    (sa) => sa.grants,
    { onDelete: 'CASCADE' },
  )
  @JoinColumn({ name: 'service_account_id' })
  serviceAccount?: ServiceAccount;

  @Column({ name: 'bucket_id', type: 'uuid' })
  bucketId: string;

  @ManyToOne(() => Bucket, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'bucket_id' })
  bucket?: Bucket;

  /** A non-empty subset of read / write / delete / list. */
  @Column({ type: 'text', array: true })
  actions: PolicyAction[];

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt: Date;
}
