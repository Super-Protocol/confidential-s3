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

/**
 * One row per object in an external-encrypted bucket (ADR-001 §5).
 *
 * The backend holds only opaque keys and ciphertext, so this index — not a LIST against
 * the backend — is what answers `ListObjectsV2`, and it is where the wrapped DEK lives.
 * Written by the gateway's encryption stage; the control plane owns the schema and the
 * cascade, and reads it only to report bucket contents.
 */
@Entity({ name: 'encrypted_objects' })
export class EncryptedObject {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column({ name: 'bucket_id', type: 'uuid' })
  bucketId: string;

  @ManyToOne(() => Bucket, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'bucket_id' })
  bucket?: Bucket;

  /** The key the client uses. */
  @Column({ name: 'object_key', type: 'text' })
  objectKey: string;

  /** The opaque key under `__swarm_encrypted/` the ciphertext is stored at. */
  @Column({ name: 'backend_key', type: 'text' })
  backendKey: string;

  /** Plaintext length in bytes — what the client is told, not the ciphertext length. */
  @Column({ type: 'bigint' })
  size: string;

  @Column({ name: 'content_type', type: 'text', nullable: true })
  contentType: string | null;

  @Column({ type: 'text' })
  etag: string;

  /** Fixed chunk size the content was sealed in; a range GET decrypts only the covering chunks. */
  @Column({ name: 'chunk_size', type: 'integer' })
  chunkSize: number;

  /**
   * The chunk map: the object's parts in order, each with the nonce slot it was sealed
   * in and its plaintext length — `[{ slot, len }, …]`. One entry for a `PutObject`, one
   * per completed part for a multipart upload. Without it a range GET cannot tell which
   * ciphertext bytes cover a plaintext offset.
   */
  @Column({ type: 'jsonb' })
  parts: { slot: number; len: number }[];

  /** The object's DEK, wrapped by the bucket KEK. */
  @Column({ name: 'wrapped_dek', type: 'text' })
  wrappedDek: string;

  @Column({ name: 'user_metadata', type: 'jsonb' })
  userMetadata: Record<string, string>;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt: Date;
}
