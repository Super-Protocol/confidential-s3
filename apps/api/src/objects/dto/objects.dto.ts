import {
  ArrayMaxSize,
  ArrayNotEmpty,
  IsBoolean,
  IsDateString,
  IsIn,
  IsNotEmpty,
  IsOptional,
  IsString,
  IsUUID,
  MaxLength,
} from 'class-validator';
import { RETENTION_MODES, type RetentionMode } from '../../db/entities';

/** S3 caps a key at 1024 bytes; anything longer is a client bug, not a long name. */
const MAX_KEY_LENGTH = 1024;

/** S3's own `DeleteObjects` limit. The console deletes a page at a time. */
const MAX_DELETE_KEYS = 1000;

export class BucketObjectsParams {
  @IsUUID()
  bucketId: string;
}

export class ListObjectsQuery {
  /** Folder being browsed. Empty is the bucket root. */
  @IsOptional()
  @IsString()
  @MaxLength(MAX_KEY_LENGTH)
  prefix?: string;

  @IsOptional()
  @IsString()
  @IsNotEmpty()
  continuationToken?: string;
}

export class DeleteObjectsDto {
  @ArrayNotEmpty()
  @ArrayMaxSize(MAX_DELETE_KEYS)
  @IsString({ each: true })
  @IsNotEmpty({ each: true })
  @MaxLength(MAX_KEY_LENGTH, { each: true })
  keys: string[];

  /**
   * Override a `GOVERNANCE` retention for this delete (ADR-002 §6). Admin-only, and
   * never enough for a `COMPLIANCE` retention or a legal hold.
   */
  @IsOptional()
  @IsBoolean()
  bypassGovernance?: boolean;
}

/** The key a lock verb acts on, in the body rather than the path — a key holds slashes. */
class ObjectKeyDto {
  @IsString()
  @IsNotEmpty()
  @MaxLength(MAX_KEY_LENGTH)
  key: string;
}

/**
 * `PUT /{bucket}/{key}?retention`, as the console asks for it.
 *
 * `mode` and `retainUntil` are set together or both omitted: omitting both is the
 * removal, which is the request that needs a bypass and which a `COMPLIANCE` retention
 * refuses outright (ADR-002 §6). The pairing is checked in the controller rather than by
 * a decorator, because class-validator cannot express "both or neither" on its own.
 */
export class PutRetentionDto extends ObjectKeyDto {
  @IsOptional()
  @IsIn(RETENTION_MODES)
  mode?: RetentionMode;

  @IsOptional()
  @IsDateString()
  retainUntil?: string;

  @IsOptional()
  @IsBoolean()
  bypassGovernance?: boolean;
}

export class PutLegalHoldDto extends ObjectKeyDto {
  @IsIn(['ON', 'OFF'])
  status: 'ON' | 'OFF';
}

/** `?key=` on the one lock route that has no body to carry it. */
export class ObjectLockQuery {
  @IsString()
  @IsNotEmpty()
  @MaxLength(MAX_KEY_LENGTH)
  key: string;
}
