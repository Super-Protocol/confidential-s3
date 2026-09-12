import { Column, CreateDateColumn, Entity, JoinColumn, ManyToOne, PrimaryColumn } from 'typeorm';
import { EncryptedUpload } from './encrypted-upload.entity';

/** One uploaded part of an in-flight encrypted multipart upload. */
@Entity({ name: 'encrypted_upload_parts' })
export class EncryptedUploadPart {
  @PrimaryColumn({ name: 'upload_id', type: 'uuid' })
  uploadId: string;

  @ManyToOne(
    () => EncryptedUpload,
    (upload) => upload.parts,
    { onDelete: 'CASCADE' },
  )
  @JoinColumn({ name: 'upload_id' })
  upload?: EncryptedUpload;

  @PrimaryColumn({ name: 'part_number', type: 'integer' })
  partNumber: number;

  /** The nonce slot this part's chunks were sealed in. */
  @Column({ type: 'integer' })
  slot: number;

  /** Plaintext length — the ciphertext on the backend is longer by a tag per chunk. */
  @Column({ name: 'plain_size', type: 'bigint' })
  plainSize: string;

  /** What the backend called the ciphertext part; replayed when the upload completes. */
  @Column({ name: 'backend_etag', type: 'text' })
  backendEtag: string;

  /** What the client was told: the MD5 of the plaintext, which is what it can verify. */
  @Column({ type: 'text' })
  etag: string;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;
}
