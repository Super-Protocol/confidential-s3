import { ArrayMaxSize, ArrayNotEmpty, IsNotEmpty, IsOptional, IsString, IsUUID, MaxLength } from 'class-validator';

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
}
