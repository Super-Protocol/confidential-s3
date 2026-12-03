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
/** `object_retention` references `buckets` with RESTRICT, so a live lock surfaces here. */
const FK_VIOLATION = '23503';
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

    const backend = await this.backendFor(principal, dto);

    // One transaction for the bucket and its rule. Two statements would let a creation
    // whose rule fails leave a bucket behind with Object Lock on and no rule — and the
    // flag cannot be turned off afterwards, so the caller would be left with a bucket it
    // has to delete rather than fix.
    try {
      return await this.buckets.manager.transaction(async (tx) => {
        const bucket = await tx.save(
          tx.create(Bucket, {
            workspaceId: principal.workspaceId,
            name: dto.name,
            mode: dto.mode,
            createdBy: principal.userId,
            objectLockEnabled,
            maxRetentionDays: dto.maxRetentionDays ?? null,
            ...backend,
          }),
        );

        const rule = dto.defaultRetention
          ? await tx.save(
              tx.create(ObjectLockRule, {
                bucketId: bucket.id,
                mode: dto.defaultRetention.mode,
                days: dto.defaultRetention.days ?? null,
                years: dto.defaultRetention.years ?? null,
              }),
            )
          : null;

        return toBucketView(bucket, rule);
      });
    } catch (error) {
      if (error instanceof QueryFailedError && (error.driverError as { code?: string })?.code === UNIQUE_VIOLATION) {
        // Across the whole deployment, not just this workspace — see the migration.
        throw new ConflictException(`the bucket name "${dto.name}" is already taken`);
      }
      throw error;
    }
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
    await this.require(principal, id);

    // The whole change in one transaction. Reading, comparing in memory and then saving
    // was wrong twice over: two concurrent PATCHes to 400 and 380 against a ceiling of
    // 365 both passed their comparison and 380 could win, and a request that raised the
    // ceiling and then failed on its rule left the ceiling raised.
    return await this.buckets.manager.transaction(async (tx) => {
      const bucket = await tx.findOne(Bucket, {
        where: { id, workspaceId: principal.workspaceId },
        lock: { mode: 'pessimistic_write' },
      });
      if (!bucket) {
        throw new NotFoundException(`bucket ${id} not found`);
      }
      if (!bucket.objectLockEnabled) {
        throw new ConflictException(
          `bucket "${bucket.name}" was created without Object Lock, and locking cannot be enabled on an existing bucket`,
        );
      }

      if (dto.maxRetentionDays !== undefined) {
        // Raisable, never lowerable (ADR-002 §6.1): lowering it would be a way to shorten
        // locks already in force, which is the one thing a ceiling exists to prevent. The
        // row lock above is what makes the comparison safe against a concurrent PATCH;
        // the condition is repeated in the UPDATE so the database refuses it too.
        const raised = await tx
          .createQueryBuilder()
          .update(Bucket)
          .set({ maxRetentionDays: dto.maxRetentionDays })
          .where('id = :id', { id: bucket.id })
          .andWhere('(max_retention_days IS NULL OR max_retention_days <= :next)', {
            next: dto.maxRetentionDays,
          })
          .execute();
        if (raised.affected === 0) {
          throw new ConflictException(
            `the maximum retention period can be raised but not lowered: it is ${bucket.maxRetentionDays} days and cannot become ${dto.maxRetentionDays}`,
          );
        }
        bucket.maxRetentionDays = dto.maxRetentionDays;
      }

      const existing = await tx.findOne(ObjectLockRule, { where: { bucketId: bucket.id } });

      if (dto.defaultRetention === undefined) {
        // A ceiling can only have been raised, so an existing rule that fitted the old one
        // still fits — but check rather than assume, because a rule written before a
        // ceiling existed had nothing to fit.
        if (existing) {
          assertWithinCeiling(
            { mode: existing.mode, days: existing.days ?? undefined, years: existing.years ?? undefined },
            bucket.maxRetentionDays,
          );
        }
        return toBucketView(bucket, existing);
      }
      if (dto.defaultRetention === null) {
        await tx.delete(ObjectLockRule, { bucketId: bucket.id });
        return toBucketView(bucket, null);
      }

      assertDaysXorYears(dto.defaultRetention);
      assertWithinCeiling(dto.defaultRetention, bucket.maxRetentionDays);

      const rule = await tx.save(
        tx.create(ObjectLockRule, {
          bucketId: bucket.id,
          mode: dto.defaultRetention.mode,
          days: dto.defaultRetention.days ?? null,
          years: dto.defaultRetention.years ?? null,
        }),
      );
      return toBucketView(bucket, rule);
    });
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

    try {
      await this.buckets.manager.transaction(async (tx) => {
        if (bucket.objectLockEnabled) {
          // Deleting the bucket would otherwise erase every retention and legal hold in
          // it, including a COMPLIANCE row that ADR-002 §11 promises no credential can
          // lift — and on an internal or external bucket any workspace member can call
          // this. A lock one DELETE /api/buckets/:id away from gone is not Object Lock.
          const [{ locked }] = await tx.query(
            `SELECT count(*)::int AS locked FROM object_retention
             WHERE bucket_id = $1 AND (legal_hold OR retain_until > now())`,
            [bucket.id],
          );
          if (locked > 0) {
            throw new ConflictException(
              `bucket "${bucket.name}" still holds ${locked} object(s) under an Object Lock retention or legal hold, and cannot be deleted until they expire`,
            );
          }

          // Only the expired rows, and the predicate is repeated rather than inherited
          // from the count above. The two statements run under READ COMMITTED, so a
          // `PUT ?retention` can commit between them: an unconditional delete would erase
          // that live row, and RESTRICT could not stop it because the row would have been
          // deleted explicitly — which defeats the very guard the constraint is there for.
          await tx.query(
            `DELETE FROM object_retention
             WHERE bucket_id = $1 AND NOT (legal_hold OR retain_until > now())`,
            [bucket.id],
          );
        }

        // A lock that arrived in that window is still here, so the foreign key refuses
        // the bucket — which is the outcome the count above was aiming at, reached by the
        // database rather than by the check that lost the race.
        await tx.remove(bucket);
      });
    } catch (error) {
      if (error instanceof QueryFailedError && (error.driverError as { code?: string })?.code === FK_VIOLATION) {
        throw new ConflictException(
          `bucket "${bucket.name}" still holds object(s) under an Object Lock retention or legal hold, and cannot be deleted until they expire`,
        );
      }
      throw error;
    }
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
