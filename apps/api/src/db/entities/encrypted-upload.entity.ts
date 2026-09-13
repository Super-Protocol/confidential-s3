import { Column, CreateDateColumn, Entity, JoinColumn, ManyToOne, OneToMany, PrimaryGeneratedColumn } from 'typeorm';
import { Bucket } from './bucket.entity';
import { EncryptedUploadPart } from './encrypted-upload-part.entity';

/**
 * A multipart upload to an external-encrypted bucket, while it is in flight (ADR-001 §5).
 *
 * Multipart cannot be a pass-through here: the gateway holds the object's DEK, so it
 * issues its own upload id (this row's `id`) and remembers the backend's separately. The
 * row is transient — completing or aborting the upload removes it, and the completed
 * object lives in `encrypted_objects` instead.
 *
 * Written by the gateway; the control plane owns the schema and the cascade.
 */
@Entity({ name: 'encrypted_uploads' })
export class EncryptedUpload {
  /** Also the upload id the client sees. The backend's id never leaves the environment. */
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column({ name: 'bucket_id', type: 'uuid' })
  bucketId: string;

  @ManyToOne(() => Bucket, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'bucket_id' })
  bucket?: Bucket;

  /** The key the client is uploading to. */
  @Column({ name: 'object_key', type: 'text' })
  objectKey: string;

  /** The opaque key under `__swarm_encrypted/` the ciphertext is being written to. */
  @Column({ name: 'backend_key', type: 'text' })
  backendKey: string;

  @Column({ name: 'backend_upload_id', type: 'text' })
  backendUploadId: string;

  @Column({ name: 'chunk_size', type: 'integer' })
  chunkSize: number;

  /** The object's DEK, wrapped by the bucket KEK, from the moment the upload begins. */
  @Column({ name: 'wrapped_dek', type: 'text' })
  wrappedDek: string;

  @Column({ name: 'content_type', type: 'text', nullable: true })
  contentType: string | null;

  @Column({ name: 'user_metadata', type: 'jsonb' })
  userMetadata: Record<string, string>;

  /**
   * The next nonce slot this upload has not issued. Re-uploading a part number takes a
   * fresh slot rather than resealing at the old position — reusing an AES-GCM nonce
   * under the same key would leak both plaintexts.
   */
  @Column({ name: 'next_slot', type: 'integer' })
  nextSlot: number;

  @OneToMany(
    () => EncryptedUploadPart,
    (part) => part.upload,
  )
  parts?: EncryptedUploadPart[];

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;
}
