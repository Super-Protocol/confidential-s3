import { randomBytes } from 'node:crypto';
import { BadRequestException, ConflictException, Injectable, NotFoundException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { QueryFailedError, Repository } from 'typeorm';
import type { Principal } from '../auth/principal';
import { SecretsService } from '../crypto/secrets.service';
import { BackStorage, Bucket, EncryptedObject } from '../db/entities';
import { type BucketView, toBucketView } from './bucket.view';
import type { CreateBucketDto } from './dto/bucket.dto';

const UNIQUE_VIOLATION = '23505';
const KEK_BYTES = 32;

@Injectable()
export class BucketsService {
  constructor(
    @InjectRepository(Bucket) private readonly buckets: Repository<Bucket>,
    private readonly secrets: SecretsService,
  ) {}

  async list(principal: Principal): Promise<BucketView[]> {
    const buckets = await this.buckets.find({
      where: { workspaceId: principal.workspaceId },
      order: { name: 'ASC' },
    });
    return buckets.map(toBucketView);
  }

  async get(principal: Principal, id: string): Promise<BucketView> {
    return toBucketView(await this.require(principal, id));
  }

  /**
   * Mode is chosen here and never changes (ADR-001 §3): the three modes store bytes in
   * different places and in different shapes, so "switching" one would be a migration of
   * the data, not an update of a column.
   */
  async create(principal: Principal, dto: CreateBucketDto): Promise<BucketView> {
    const bucket = this.buckets.create({
      workspaceId: principal.workspaceId,
      name: dto.name,
      mode: dto.mode,
      createdBy: principal.userId,
      ...(await this.backendFor(principal, dto)),
    });

    try {
      return toBucketView(await this.buckets.save(bucket));
    } catch (error) {
      if (error instanceof QueryFailedError && (error.driverError as { code?: string })?.code === UNIQUE_VIOLATION) {
        // Across the whole deployment, not just this workspace — see the migration.
        throw new ConflictException(`the bucket name "${dto.name}" is already taken`);
      }
      throw error;
    }
  }

  async remove(principal: Principal, id: string): Promise<void> {
    const bucket = await this.require(principal, id);

    // Deleting an external-encrypted bucket destroys its KEK, and with it every object
    // still on the backend — the ciphertext survives but nothing can open it again
    // (ADR-001 §5). Refuse while the index says there is something to lose. For internal
    // and external buckets the bytes are the data plane's to account for: the control
    // plane cannot see them, and says so rather than pretending to check.
    if (bucket.mode === 'external_encrypted') {
      const objects = await this.buckets.manager.count(EncryptedObject, { where: { bucketId: bucket.id } });
      if (objects > 0) {
        throw new ConflictException(
          `bucket "${bucket.name}" still holds ${objects} encrypted object(s); deleting it would make them unrecoverable`,
        );
      }
    }

    await this.buckets.remove(bucket);
  }

  private async require(principal: Principal, id: string): Promise<Bucket> {
    const bucket = await this.buckets.findOne({ where: { id, workspaceId: principal.workspaceId } });
    if (!bucket) {
      throw new NotFoundException(`bucket ${id} not found`);
    }
    return bucket;
  }

  /** The mode-dependent half of a new bucket: backend reference and, if sealed, its KEK. */
  private async backendFor(principal: Principal, dto: CreateBucketDto): Promise<Partial<Bucket>> {
    if (dto.mode === 'internal') {
      if (dto.backStorageId || dto.backendBucket) {
        throw new BadRequestException('an internal bucket is served by the built-in engine and takes no backend');
      }
      return { backStorageId: null, backendBucket: null, wrappedKek: null };
    }

    if (!dto.backStorageId || !dto.backendBucket) {
      throw new BadRequestException(`a ${dto.mode} bucket needs backStorageId and backendBucket`);
    }

    const storage = await this.buckets.manager.findOne(BackStorage, {
      where: { id: dto.backStorageId, workspaceId: principal.workspaceId },
    });
    if (!storage) {
      throw new BadRequestException(`back storage ${dto.backStorageId} is not registered in this workspace`);
    }

    return {
      backStorageId: storage.id,
      backendBucket: dto.backendBucket,
      // The bucket KEK is generated here, inside the confidential environment, and is
      // only ever stored wrapped by the app master key.
      wrappedKek:
        dto.mode === 'external_encrypted'
          ? this.secrets.seal('bucket.kek', randomBytes(KEK_BYTES).toString('base64'))
          : null,
    };
  }
}
