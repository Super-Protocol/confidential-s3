import {
  Column,
  CreateDateColumn,
  Entity,
  JoinColumn,
  ManyToOne,
  PrimaryGeneratedColumn,
  UpdateDateColumn,
} from 'typeorm';
import { Workspace } from './workspace.entity';

export const USER_ROLES = ['admin', 'user'] as const;
export type UserRole = (typeof USER_ROLES)[number];

export const USER_STATUSES = ['invited', 'active', 'disabled'] as const;
export type UserStatus = (typeof USER_STATUSES)[number];

/**
 * A console user. Authentication is password-based with no SMTP dependency
 * (ADR-001 §7), so a new user starts `invited` with a one-time token instead of a
 * mailed link: `password_hash` is null until that token is redeemed.
 */
@Entity({ name: 'users' })
export class User {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column({ name: 'workspace_id', type: 'uuid' })
  workspaceId: string;

  @ManyToOne(() => Workspace, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'workspace_id' })
  workspace?: Workspace;

  /** Stored lowercased; unique across the deployment, because login has no workspace picker. */
  @Column({ type: 'text' })
  email: string;

  /** `scrypt$…` — never leaves the process. Null while the invite is outstanding. */
  @Column({ name: 'password_hash', type: 'text', nullable: true })
  passwordHash: string | null;

  @Column({ type: 'text' })
  role: UserRole;

  @Column({ type: 'text' })
  status: UserStatus;

  /** SHA-256 of the one-time token; the token itself is shown once and never stored. */
  @Column({ name: 'bootstrap_token_hash', type: 'text', nullable: true })
  bootstrapTokenHash: string | null;

  @Column({ name: 'bootstrap_token_expires_at', type: 'timestamptz', nullable: true })
  bootstrapTokenExpiresAt: Date | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt: Date;
}
