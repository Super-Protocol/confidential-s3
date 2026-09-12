import {
  Column,
  CreateDateColumn,
  Entity,
  JoinColumn,
  ManyToOne,
  OneToMany,
  OneToOne,
  PrimaryGeneratedColumn,
  UpdateDateColumn,
} from 'typeorm';
import { ConfinementPolicy } from './confinement-policy.entity';
import { ServiceAccountGrant } from './service-account-grant.entity';
import { Workspace } from './workspace.entity';

/**
 * A machine identity holding an access/secret key pair (ADR-001 §7).
 *
 * Only `salt` is stored: `secret_key = HMAC-SHA256(salt, access_key)`, so the secret is
 * recomputable by the gateway on every request and never has to be kept anywhere.
 * Rotation replaces the salt, which invalidates the previous secret immediately.
 */
@Entity({ name: 'service_accounts' })
export class ServiceAccount {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column({ name: 'workspace_id', type: 'uuid' })
  workspaceId: string;

  @ManyToOne(() => Workspace, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'workspace_id' })
  workspace?: Workspace;

  @Column({ type: 'text' })
  name: string;

  @Column({ type: 'text', nullable: true })
  description: string | null;

  @Column({ type: 'text', select: false })
  salt: string;

  @Column({ type: 'boolean' })
  enabled: boolean;

  /**
   * The console's own credential, created on demand so the file browser can reach the
   * data plane. Hidden from the service-account API: it is the console's, not a user's.
   */
  @Column({ type: 'boolean', default: false })
  system: boolean;

  @Column({ name: 'key_issued_at', type: 'timestamptz' })
  keyIssuedAt: Date;

  @Column({ name: 'created_by', type: 'uuid', nullable: true })
  createdBy: string | null;

  @OneToMany(
    () => ServiceAccountGrant,
    (grant) => grant.serviceAccount,
  )
  grants?: ServiceAccountGrant[];

  @OneToOne(
    () => ConfinementPolicy,
    (policy) => policy.serviceAccount,
  )
  confinement?: ConfinementPolicy | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt: Date;
}
