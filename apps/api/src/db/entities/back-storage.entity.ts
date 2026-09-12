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

/**
 * An external S3 endpoint a workspace admin has registered (ADR-001 §7). Users pick
 * from the registered list when creating a bucket; they never see the credentials.
 *
 * The two `…Enc` columns are ciphertext under the app master key. They are deliberately
 * not typed as the plaintext they hold, so that handing one to a response serializer is
 * a visible mistake rather than a silent leak.
 */
@Entity({ name: 'back_storages' })
export class BackStorage {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column({ name: 'workspace_id', type: 'uuid' })
  workspaceId: string;

  @ManyToOne(() => Workspace, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'workspace_id' })
  workspace?: Workspace;

  @Column({ type: 'text' })
  name: string;

  @Column({ type: 'text' })
  endpoint: string;

  @Column({ type: 'text' })
  region: string;

  @Column({ name: 'force_path_style', type: 'boolean' })
  forcePathStyle: boolean;

  @Column({ name: 'access_key_id_enc', type: 'text' })
  accessKeyIdEnc: string;

  @Column({ name: 'secret_access_key_enc', type: 'text' })
  secretAccessKeyEnc: string;

  @Column({ name: 'created_by', type: 'uuid', nullable: true })
  createdBy: string | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt: Date;
}
