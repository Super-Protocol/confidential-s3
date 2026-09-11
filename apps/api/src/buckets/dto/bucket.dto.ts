import {
  IsIn,
  IsNotEmpty,
  IsOptional,
  IsString,
  IsUUID,
  Validate,
  ValidationArguments,
  ValidatorConstraint,
  ValidatorConstraintInterface,
} from 'class-validator';
import { BUCKET_MODES, type BucketMode } from '../../db/entities';
import { bucketNameError } from '../bucket-name';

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
}
