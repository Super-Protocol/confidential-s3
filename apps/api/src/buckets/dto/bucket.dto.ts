import { Type } from 'class-transformer';
import {
  IsBoolean,
  IsIn,
  IsInt,
  IsNotEmpty,
  IsOptional,
  IsPositive,
  IsString,
  IsUUID,
  Max,
  Validate,
  ValidateNested,
  ValidationArguments,
  ValidatorConstraint,
  ValidatorConstraintInterface,
} from 'class-validator';
import { BUCKET_MODES, type BucketMode, RETENTION_MODES, type RetentionMode } from '../../db/entities';
import { bucketNameError } from '../bucket-name';

/**
 * A ceiling of a century, so that a typo in a console field cannot produce a number of
 * days that overflows a date. The product's own limit on how long a lock may run is
 * `maxRetentionDays` itself; this is only a limit on the limit.
 */
const MAX_RETENTION_DAYS_CEILING = 36_500;

/** A bucket's default retention rule — `<Rule><DefaultRetention>` of ADR-002 §3. */
export class DefaultRetentionDto {
  @IsIn(RETENTION_MODES)
  mode: RetentionMode;

  /** Mutually exclusive with {@link years}; exactly one is required. */
  @IsOptional()
  @IsInt()
  @IsPositive()
  @Max(MAX_RETENTION_DAYS_CEILING)
  days?: number;

  @IsOptional()
  @IsInt()
  @IsPositive()
  @Max(100)
  years?: number;
}

@ValidatorConstraint({ name: 'bucketName' })
export class BucketNameConstraint implements ValidatorConstraintInterface {
  validate(value: unknown): boolean {
    return typeof value === 'string' && bucketNameError(value) === null;
  }

  defaultMessage(args: ValidationArguments): string {
    const reason = typeof args.value === 'string' ? bucketNameError(args.value) : 'must be a string';
    return `bucket name ${reason}`;
  }
}

export class CreateBucketDto {
  @Validate(BucketNameConstraint)
  name: string;

  @IsIn(BUCKET_MODES)
  mode: BucketMode;

  /** Required for `external` and `external_encrypted`, rejected for `internal`. */
  @IsOptional()
  @IsUUID()
  backStorageId?: string;

  /** The bucket's name on the registered backend. Same rule as `backStorageId`. */
  @IsOptional()
  @IsString()
  @IsNotEmpty()
  backendBucket?: string;

  /**
   * Object Lock on this bucket (ADR-002 §10). **Only settable here**: a bucket created
   * without it cannot be converted, which is AWS's and MinIO's restriction and is kept so
   * client expectations hold.
   */
  @IsOptional()
  @IsBoolean()
  objectLockEnabled?: boolean;

  /** Requires `objectLockEnabled`. Raisable afterwards, never lowerable (ADR-002 §6.1). */
  @IsOptional()
  @IsInt()
  @IsPositive()
  @Max(MAX_RETENTION_DAYS_CEILING)
  maxRetentionDays?: number;

  /** Requires `objectLockEnabled`. Editable afterwards, unlike the flag. */
  @IsOptional()
  @ValidateNested()
  @Type(() => DefaultRetentionDto)
  defaultRetention?: DefaultRetentionDto;
}

/**
 * The only part of a bucket that can be changed after creation (ADR-002 §10): its default
 * retention rule, and its retention ceiling — upward.
 *
 * Deliberately not a general bucket update. Mode and backend are fixed at creation because
 * the three modes store bytes in different places and in different shapes, and
 * `objectLockEnabled` is fixed for the reason AWS fixes it.
 */
export class UpdateBucketObjectLockDto {
  /**
   * Raise the ceiling, or set one on a bucket that had none.
   *
   * A value below the current one is refused: lowering it would shorten locks already in
   * force. Allowing `null → N` is a deliberate reading of ADR-002 §6.1's "set at bucket
   * creation": no ceiling is *weaker* than any finite one, so introducing one tightens
   * what future retentions may ask for and cannot touch an existing lock. Removing a
   * ceiling is not expressible here, which is the asymmetry that keeps the setting
   * one-directional. Any change re-validates the bucket's default rule against the new
   * value, because a rule written while there was no ceiling had nothing to fit.
   */
  @IsOptional()
  @IsInt()
  @IsPositive()
  @Max(MAX_RETENTION_DAYS_CEILING)
  maxRetentionDays?: number;

  /**
   * The new default rule, or `null` to remove it. Absent leaves it alone — so a request
   * that only raises the ceiling does not silently clear the rule.
   */
  @IsOptional()
  @ValidateNested()
  @Type(() => DefaultRetentionDto)
  defaultRetention?: DefaultRetentionDto | null;
}
