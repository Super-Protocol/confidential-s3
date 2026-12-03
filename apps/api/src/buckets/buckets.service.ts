import { randomBytes } from 'node:crypto';
import { BadRequestException, ConflictException, Injectable, NotFoundException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { In, QueryFailedError, Repository } from 'typeorm';
import type { Principal } from '../auth/principal';
import { SecretsService } from '../crypto/secrets.service';
import { BackStorage, Bucket, EncryptedObject, ObjectLockRule } from '../db/entities';
import { type BucketView, toBucketView } from './bucket.view';
import type { CreateBucketDto, DefaultRetentionDto, UpdateBucketObjectLockDto } from './dto/bucket.dto';

const UNIQUE_VIOLATION = '23505';
const KEK_BYTES = 32;

@Injectable()
export class BucketsService {
  constructor(
    @InjectRepository(Bucket) private readonly buckets: Repository<Bucket>,
    @InjectRepository(ObjectLockRule) private readonly rules: Repository<ObjectLockRule>,
    private readonly secrets: SecretsService,
  ) {}

  async list(principal: Principal): Promise<BucketView[]> {
    const buckets = await this.buckets.find({
      where: { workspaceId: principal.workspaceId },
      order: { name: 'ASC' },
    });
    // One query for every rule rather than one per bucket: most buckets have none.
    const rules = new Map(
      (await this.rules.find({ where: { bucketId: In(buckets.map((bucket) => bucket.id)) } })).map((rule) => [
        rule.bucketId,
        rule,
      ]),
    );
    return buckets.map((bucket) => toBucketView(bucket, rules.get(bucket.id)));
  }

  async get(principal: Principal, id: string): Promise<BucketView> {
    const bucket = await this.require(principal, id);
    return toBucketView(bucket, await this.rules.findOne({ where: { bucketId: bucket.id } }));
  }

  /**
   * Mode is chosen here and never changes (ADR-001 §3): the three modes store bytes in
   * different places and in different shapes, so "switching" one would be a migration of
   * the data, not an update of a column.
   */
  async create(principal: Principal, dto: CreateBucketDto): Promise<BucketView> {
    const objectLockEnabled = dto.objectLockEnabled === true;
    if (!objectLockEnabled && (dto.maxRetentionDays !== undefined || dto.defaultRetention !== undefined)) {
      throw new BadRequestException(
        'maxRetentionDays and defaultRetention need objectLockEnabled, which can only be set when the bucket is created',
      );
    }
    if (dto.defaultRetention) {
      assertDaysXorYears(dto.defaultRetention);
      assertWithinCeiling(dto.defaultRetention, dto.maxRetentionDays ?? null);
    }

    const bucket = this.buckets.create({
      workspaceId: principal.workspaceId,
      name: dto.name,
      mode: dto.mode,
      createdBy: principal.userId,
      objectLockEnabled,
      maxRetentionDays: dto.maxRetentionDays ?? null,
      ...(await this.backendFor(principal, dto)),
    });

    let saved: Bucket;
    try {
      saved = await this.buckets.save(bucket);
    } catch (error) {
      if (error instanceof QueryFailedError && (error.driverError as { code?: string })?.code === UNIQUE_VIOLATION) {
        // Across the whole deployment, not just this workspace — see the migration.
        throw new ConflictException(`the bucket name "${dto.name}" is already taken`);
      }
      throw error;
    }

    const rule = dto.defaultRetention ? await this.writeRule(saved.id, dto.defaultRetention) : null;
    return toBucketView(saved, rule);
  }

  /**
   * The only change a bucket accepts after creation (ADR-002 §10): its default retention
   * rule, and its ceiling — upward.
   *
   * `objectLockEnabled` is absent from the DTO on purpose rather than refused here. A
   * bucket created without locking cannot be converted, which is the restriction AWS and
   * MinIO have; the answer to "I need locking on this bucket" is a new bucket, which is
   * also the answer AWS gives.
   */
  async updateObjectLock(principal: Principal, id: string, dto: UpdateBucketObjectLockDto): Promise<BucketView> {
    const bucket = await this.require(principal, id);
    if (!bucket.objectLockEnabled) {
      throw new ConflictException(
        `bucket "${bucket.name}" was created without Object Lock, and locking cannot be enabled on an existing bucket`,
      );
    }

    if (dto.maxRetentionDays !== undefined) {
      // Enforced here and not only in the console: lowering the ceiling would shorten
      // locks already in force, which is precisely what a ceiling exists to prevent
      // anyone from doing (ADR-002 §6.1).
      if (bucket.maxRetentionDays !== null && dto.maxRetentionDays < bucket.maxRetentionDays) {
        throw new ConflictException(
          `the maximum retention period can be raised but not lowered: it is ${bucket.maxRetentionDays} days and cannot become ${dto.maxRetentionDays}`,
        );
      }
      bucket.maxRetentionDays = dto.maxRetentionDays;
      await this.buckets.save(bucket);
    }

    if (dto.defaultRetention === undefined) {
      return toBucketView(bucket, await this.rules.findOne({ where: { bucketId: bucket.id } }));
    }
    if (dto.defaultRetention === null) {
      await this.rules.delete({ bucketId: bucket.id });
      return toBucketView(bucket, null);
    }

    assertDaysXorYears(dto.defaultRetention);
    assertWithinCeiling(dto.defaultRetention, bucket.maxRetentionDays);
    return toBucketView(bucket, await this.writeRule(bucket.id, dto.defaultRetention));
  }

  /** Set or replace the bucket's default retention rule. No row means no rule. */
  private async writeRule(bucketId: string, dto: DefaultRetentionDto): Promise<ObjectLockRule> {
    await this.rules.upsert({ bucketId, mode: dto.mode, days: dto.days ?? null, years: dto.years ?? null }, [
      'bucketId',
    ]);
    // Non-null: the upsert just wrote it.
    return (await this.rules.findOne({ where: { bucketId } })) as ObjectLockRule;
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

/**
 * AWS's rule for a `DefaultRetention`: `Days` and `Years` are mutually exclusive, and one
 * of them is required. Checked here as well as by the table's CHECK constraint, so the
 * caller gets a message rather than a 500.
 */
function assertDaysXorYears(rule: DefaultRetentionDto): void {
  if ((rule.days === undefined) === (rule.years === undefined)) {
    throw new BadRequestException('either days or years must be specified in defaultRetention, but not both');
  }
}

/**
 * A default rule that could only ever produce a date past the bucket's ceiling is refused
 * when it is set, rather than once per object written under it.
 */
function assertWithinCeiling(rule: DefaultRetentionDto, maxRetentionDays: number | null): void {
  if (maxRetentionDays === null) return;
  // A year is 365 days, which is what AWS does and what the gateway evaluates.
  const days = rule.days ?? (rule.years ?? 0) * 365;
  if (days > maxRetentionDays) {
    throw new BadRequestException(
      `defaultRetention would run ${days} days, past this bucket's maximum retention period of ${maxRetentionDays} days`,
    );
  }
}
