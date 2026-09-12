import type { PolicyConditions } from '@confidential-s3/contracts';
import {
  Column,
  CreateDateColumn,
  Entity,
  JoinColumn,
  OneToOne,
  PrimaryGeneratedColumn,
  UpdateDateColumn,
} from 'typeorm';
import { ServiceAccount } from './service-account.entity';

export const CONFINEMENT_MODES = ['simple', 'advanced'] as const;
export type ConfinementMode = (typeof CONFINEMENT_MODES)[number];

/**
 * Caller confinement for one service account (ADR-001 §8). The absence of a row is the
 * default and means unconfined — an ordinary S3 credential that admits any client.
 *
 * `simple` stores declarative conditions that the built-in Rego model interprets;
 * `advanced` stores a tenant's own Rego, evaluated as its own model. Exactly one of the
 * two columns is set, enforced by CHECK constraints.
 */
@Entity({ name: 'confinement_policies' })
export class ConfinementPolicy {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column({ name: 'service_account_id', type: 'uuid' })
  serviceAccountId: string;

  @OneToOne(
    () => ServiceAccount,
    (sa) => sa.confinement,
    { onDelete: 'CASCADE' },
  )
  @JoinColumn({ name: 'service_account_id' })
  serviceAccount?: ServiceAccount;

  @Column({ type: 'text' })
  mode: ConfinementMode;

  @Column({ type: 'jsonb', nullable: true })
  conditions: PolicyConditions | null;

  @Column({ type: 'text', nullable: true })
  rego: string | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt: Date;
}
